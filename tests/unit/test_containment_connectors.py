"""Connector contracts: the exact requests each containment action sends to Wazuh, Microsoft Defender/Entra and webhooks."""

import hashlib
import hmac
import json
from urllib.parse import parse_qs

import pytest

from socify.containment import connectors
from socify.containment.connectors import ConnectorConfig, ConnectorFailure


class Recorder:
    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls = []

    def __call__(self, method, url, headers, body):
        self.calls.append({"method": method, "url": url, "headers": headers, "body": body})
        return self.answers.pop(0)


def request(action, target_type, value, operation="execute", **extra):
    return {
        "action_id": 7,
        "operation": operation,
        "action": action,
        "target_type": target_type,
        "target_value": value,
        "comment": "SOCify CASE-1: contain",
        **extra,
    }


WAZUH = ConnectorConfig(
    "wazuh-lab",
    "wazuh",
    url="https://wazuh.lab:55000",
    user="api",
    password="pw",  # noqa: S106  # pragma: allowlist secret - synthetic test credential
    commands={"block_indicator": "firewall-drop", "isolate_host": "!isolate"},
    rollback_commands={"isolate_host": "!release"},
    agents={"block_indicator": "all"},
)
MICROSOFT = ConnectorConfig("defender", "microsoft", tenant="tenant-1", client_id="client", client_secret="secret")  # noqa: S106  # pragma: allowlist secret - synthetic test credential


def test_wazuh_blocks_an_address_through_active_response_on_the_configured_agents():
    transport = Recorder((200, {"data": {"token": "jwt"}}), (200, {"data": {"affected_items": ["000"]}}))
    result = connectors.run(WAZUH, transport, request("block_indicator", "ip", "198.51.100.8"))
    login, response = transport.calls
    assert (
        login["method"] == "POST"
        and login["url"] == "https://wazuh.lab:55000/security/user/authenticate"
        and login["headers"]["Authorization"].startswith("Basic ")
    )
    assert response["method"] == "PUT" and response["url"] == "https://wazuh.lab:55000/active-response?agents_list=all"
    assert response["headers"]["Authorization"] == "Bearer jwt"
    body = json.loads(response["body"])
    assert body["command"] == "firewall-drop" and body["alert"]["data"]["srcip"] == "198.51.100.8"
    assert result["reference"] == {"agents": "all", "command": "firewall-drop"} and len(result["response_sha256"]) == 64


def test_wazuh_isolates_one_agent_found_by_name_and_refuses_ambiguity():
    transport = Recorder((200, {"data": {"token": "jwt"}}), (200, {"data": {"affected_items": [{"id": "004"}]}}), (200, {}))
    connectors.run(WAZUH, transport, request("isolate_host", "host", "web-01"))
    assert transport.calls[1]["url"] == "https://wazuh.lab:55000/agents?name=web-01&select=id"
    assert transport.calls[2]["url"].endswith("agents_list=004") and json.loads(transport.calls[2]["body"])["alert"]["data"]["hostname"] == "web-01"
    with pytest.raises(ConnectorFailure) as ambiguous:
        connectors.run(
            WAZUH,
            Recorder((200, {"data": {"token": "jwt"}}), (200, {"data": {"affected_items": [{"id": "001"}, {"id": "002"}]}})),
            request("isolate_host", "host", "web-01"),
        )
    assert ambiguous.value.code == "CONTAINMENT_TARGET_AMBIGUOUS"


def test_wazuh_refuses_actions_without_a_configured_command_and_retries_server_errors():
    with pytest.raises(ConnectorFailure) as unsupported:
        connectors.run(WAZUH, Recorder(), request("disable_user_and_revoke_sessions", "user", "svc-vpn"))
    assert unsupported.value.code == "CONTAINMENT_ACTION_UNSUPPORTED"
    with pytest.raises(ConnectorFailure) as manual:
        connectors.run(WAZUH, Recorder(), request("block_indicator", "ip", "198.51.100.8", operation="rollback"))
    assert manual.value.code == "CONTAINMENT_ROLLBACK_MANUAL"
    with pytest.raises(ConnectorFailure) as busy:
        connectors.run(WAZUH, Recorder((503, None)), request("block_indicator", "ip", "198.51.100.8"))
    assert busy.value.code == "CONTAINMENT_AUTH_FAILED" and busy.value.retry is True


def test_microsoft_isolates_a_machine_found_by_dns_name_and_releases_it():
    transport = Recorder((200, {"access_token": "t"}), (200, {"value": [{"id": "abc123"}]}), (201, {"id": "act-1"}))
    result = connectors.run(MICROSOFT, transport, request("isolate_host", "host", "FIN-WS-07"))
    token, lookup, isolate = transport.calls
    form = parse_qs(token["body"].decode())
    assert token["url"] == "https://login.microsoftonline.com/tenant-1/oauth2/v2.0/token"
    assert form["grant_type"] == ["client_credentials"] and form["scope"] == ["https://api.security.microsoft.com/.default"]
    assert lookup["url"].startswith("https://api.security.microsoft.com/api/machines?$filter=") and "fin-ws-07" in lookup["url"]
    assert isolate["url"] == "https://api.security.microsoft.com/api/machines/abc123/isolate"
    assert json.loads(isolate["body"]) == {"Comment": "SOCify CASE-1: contain", "IsolationType": "Full"}
    assert result["reference"] == {"machine_id": "abc123", "machine_action_id": "act-1"}
    release = Recorder((200, {"access_token": "t"}), (200, {"value": [{"id": "abc123"}]}), (201, {"id": "act-2"}))
    connectors.run(MICROSOFT, release, request("isolate_host", "host", "FIN-WS-07", operation="rollback"))
    assert release.calls[2]["url"].endswith("/machines/abc123/unisolate")


def test_microsoft_disables_an_account_revokes_sessions_and_reenables_on_rollback():
    transport = Recorder((200, {"access_token": "t"}), (204, None), (200, {"value": True}))
    connectors.run(MICROSOFT, transport, request("disable_user_and_revoke_sessions", "user", "s.alharbi@corp.example"))
    token, patch, revoke = transport.calls
    assert parse_qs(token["body"].decode())["scope"] == ["https://graph.microsoft.com/.default"]
    assert (
        patch["method"] == "PATCH"
        and patch["url"] == "https://graph.microsoft.com/v1.0/users/s.alharbi%40corp.example"
        and json.loads(patch["body"]) == {"accountEnabled": False}
    )
    assert revoke["url"].endswith("/users/s.alharbi%40corp.example/revokeSignInSessions")
    back = Recorder((200, {"access_token": "t"}), (204, None))
    connectors.run(MICROSOFT, back, request("disable_user_and_revoke_sessions", "user", "s.alharbi@corp.example", operation="rollback"))
    assert json.loads(back.calls[1]["body"]) == {"accountEnabled": True} and len(back.calls) == 2


def test_microsoft_blocks_and_unblocks_an_indicator_and_quarantine_needs_sha1():
    transport = Recorder((200, {"access_token": "t"}), (200, {"id": 9921}))
    result = connectors.run(MICROSOFT, transport, request("block_indicator", "domain", "cdn-update.example.net"))
    body = json.loads(transport.calls[1]["body"])
    assert transport.calls[1]["url"] == "https://api.security.microsoft.com/api/indicators"
    assert body["indicatorType"] == "DomainName" and body["action"] == "AlertAndBlock" and body["indicatorValue"] == "cdn-update.example.net"
    assert result["reference"] == {"indicator_id": 9921}
    removal = Recorder((200, {"access_token": "t"}), (204, None))
    connectors.run(MICROSOFT, removal, request("block_indicator", "domain", "cdn-update.example.net", operation="rollback", reference={"indicator_id": 9921}))
    assert removal.calls[1]["method"] == "DELETE" and removal.calls[1]["url"].endswith("/indicators/9921")
    with pytest.raises(ConnectorFailure) as sha256:
        connectors.run(
            MICROSOFT, Recorder((200, {"access_token": "t"}), (200, {"value": [{"id": "m"}]})), request("quarantine_artifact", "sha256", "a" * 64, host="FS-02")
        )
    assert sha256.value.code == "CONTAINMENT_TARGET_INVALID"
    quarantine = Recorder((200, {"access_token": "t"}), (200, {"value": [{"id": "m"}]}), (201, {"id": "q1"}))
    connectors.run(MICROSOFT, quarantine, request("quarantine_artifact", "sha1", "b" * 40, host="FS-02"))
    assert quarantine.calls[2]["url"].endswith("/machines/m/StopAndQuarantineFile") and json.loads(quarantine.calls[2]["body"])["Sha1"] == "b" * 40
    with pytest.raises(ConnectorFailure) as manual:
        connectors.run(
            MICROSOFT,
            Recorder((200, {"access_token": "t"}), (200, {"value": [{"id": "m"}]})),
            request("quarantine_artifact", "sha1", "b" * 40, operation="rollback", host="FS-02"),
        )
    assert manual.value.code == "CONTAINMENT_ROLLBACK_MANUAL"


def test_a_webhook_connector_signs_what_it_sends():
    config = ConnectorConfig("edge-fw", "webhook", url="https://fw.lab/socify", secret="s" * 32)
    transport = Recorder((202, {"reference": "rule-55"}))
    result = connectors.run(config, transport, request("block_indicator", "ip", "203.0.113.77", case_reference="CASE-1"))
    call = transport.calls[0]
    expected = hmac.new(b"s" * 32, call["headers"]["X-SOCify-Timestamp"].encode() + b"." + call["body"], hashlib.sha256).hexdigest()
    assert call["headers"]["X-SOCify-Signature"] == f"sha256={expected}"
    assert json.loads(call["body"])["target_value"] == "203.0.113.77" and result["reference"] == {"remote": "rule-55"}


@pytest.mark.parametrize(
    ("target_type", "value"),
    [
        ("host", "web 01"),
        ("host", "web-01/../x"),
        ("ip", "999.1.1.1"),
        ("user", "a b"),
        ("user", ".."),
        ("user", "../me"),
        ("sha256", "z" * 64),
        ("domain", "example"),
        ("url", "javascript:alert(1)"),
    ],
)
def test_targets_are_validated_before_any_request(target_type, value):
    action = next(name for name, spec in connectors.ACTIONS.items() if target_type in spec["targets"])
    transport = Recorder()
    with pytest.raises(ConnectorFailure) as refused:
        connectors.run(MICROSOFT, transport, request(action, target_type, value, host="FS-02" if action == "quarantine_artifact" else None))
    assert refused.value.code == "CONTAINMENT_TARGET_INVALID" and transport.calls == []


def test_identifiers_returned_by_the_remote_system_are_checked_before_reuse_in_a_url():
    transport = Recorder((200, {"data": {"token": "jwt"}}), (200, {"data": {"affected_items": [{"id": "001&agents_list=all"}]}}))
    with pytest.raises(ConnectorFailure) as refused:
        connectors.run(WAZUH, transport, request("isolate_host", "host", "FIN-WS-07"))
    assert refused.value.code == "CONTAINMENT_LOOKUP_FAILED" and len(transport.calls) == 2
    transport = Recorder((200, {"access_token": "t"}), (200, {"value": [{"id": "../users/admin"}]}))
    with pytest.raises(ConnectorFailure) as refused:
        connectors.run(MICROSOFT, transport, request("isolate_host", "host", "FIN-WS-07"))
    assert refused.value.code == "CONTAINMENT_LOOKUP_FAILED" and len(transport.calls) == 2
    transport = Recorder((200, {"access_token": "t"}))
    with pytest.raises(ConnectorFailure) as refused:
        connectors.run(MICROSOFT, transport, request("block_indicator", "ip", "198.51.100.8", "rollback", reference={"indicator_id": "\u00b2"}))
    assert refused.value.code == "CONTAINMENT_ROLLBACK_MANUAL"


def test_the_catalog_and_credentials_are_read_strictly():
    assert connectors.catalog({"SOCIFY_CONTAINMENT_CONNECTORS": "wazuh-lab:wazuh, defender:microsoft"}) == {"wazuh-lab": "wazuh", "defender": "microsoft"}
    for bad in ("Wazuh Lab:wazuh", "lab:soar", "lab"):
        with pytest.raises(RuntimeError):
            connectors.catalog({"SOCIFY_CONTAINMENT_CONNECTORS": bad})
    environment = {
        "SOCIFY_CONTAINMENT_CONNECTORS": "wazuh-lab:wazuh",
        "SOCIFY_CONNECTOR_WAZUH_LAB_URL": "https://wazuh.lab:55000",
        "SOCIFY_CONNECTOR_WAZUH_LAB_USER": "api",
    }
    with pytest.raises(RuntimeError, match="SOCIFY_CONNECTOR_WAZUH_LAB_PASSWORD"):
        connectors.configs(environment)
    environment["SOCIFY_CONNECTOR_WAZUH_LAB_PASSWORD"] = "pw"  # noqa: S105  # pragma: allowlist secret - synthetic
    environment["SOCIFY_CONNECTOR_WAZUH_LAB_BLOCK_INDICATOR_COMMAND"] = "firewall-drop"
    config = connectors.configs(environment)["wazuh-lab"]
    assert config.commands == {"block_indicator": "firewall-drop"} and "pw" not in repr(config)
    assert connectors.supported("wazuh", environment, "wazuh-lab") == ["block_indicator"]
    declared = {"SOCIFY_CONTAINMENT_CONNECTORS": "wazuh-lab:wazuh:isolate_host+block_indicator,defender:microsoft:block_indicator"}
    assert connectors.supported("wazuh", declared, "wazuh-lab") == ["isolate_host", "block_indicator"]
    assert connectors.supported("microsoft", declared, "defender") == ["block_indicator"]
    with pytest.raises(RuntimeError):
        connectors.catalog({"SOCIFY_CONTAINMENT_CONNECTORS": "lab:webhook:format_disk"})
    with pytest.raises(RuntimeError, match="https"):
        connectors.configs({**environment, "SOCIFY_CONNECTOR_WAZUH_LAB_URL": "http://wazuh.lab"})
