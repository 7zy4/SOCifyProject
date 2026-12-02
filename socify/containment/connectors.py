"""Containment connectors: what each action does on Wazuh, Microsoft Defender + Entra, or a signed webhook.

The operator declares connectors in the environment. ``SOCIFY_CONTAINMENT_CONNECTORS`` (names and kinds, no secrets) is
read by the app to offer them to teams; credentials (``SOCIFY_CONNECTOR_<NAME>_*``) are given to the egress service only,
which is the one service with network access and no case database. Each connector is a set of functions that take a
``transport`` (method, url, headers, body) -> (status, parsed JSON or None); the egress service passes its pinned,
allowlisted HTTPS client, tests pass a recorder. A connector never builds a URL from free text: host names, user names,
hashes and addresses are validated against strict patterns first.
"""

import base64
import hashlib
import hmac
import json
import os
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, urlsplit

Transport = Callable[[str, str, dict[str, str], bytes | None], tuple[int, Any]]

ACTIONS: dict[str, dict[str, Any]] = {
    # target types the action accepts, and the MITRE D3FEND countermeasure it carries out
    "isolate_host": {"targets": ("host",), "d3fend": ("D3-NI", "Network Isolation")},
    "disable_user_and_revoke_sessions": {"targets": ("user",), "d3fend": ("D3-AL", "Account Locking")},
    "block_indicator": {"targets": ("ip", "domain", "url", "sha256", "sha1"), "d3fend": ("D3-ITF", "Inbound Traffic Filtering")},
    # D3FEND has no quarantine technique; File Removal is the closest eviction technique and is labelled as such.
    "quarantine_artifact": {"targets": ("sha1", "sha256"), "d3fend": ("D3-FR", "File Removal (closest)")},
}
KINDS = ("wazuh", "microsoft", "webhook")
# Rollbacks a connector kind cannot carry out itself: a person does them on the vendor's console. SOCify neither queues
# nor simulates them (socify.containment.rollback), and the stored rollback plan says so.
MANUAL_ROLLBACK = frozenset({("microsoft", "quarantine_artifact")})
# Target types a connector kind accepts where it is narrower than the action: Microsoft Defender's StopAndQuarantineFile
# takes a SHA-1 only. The request, the simulation and the live run all check this one table.
KIND_TARGETS: dict[tuple[str, str], tuple[str, ...]] = {("microsoft", "quarantine_artifact"): ("sha1",)}


def rollback_manual(kind: str, action: str) -> bool:
    return (kind, action) in MANUAL_ROLLBACK


def targets_for(kind: str, action: str) -> tuple[str, ...]:
    """The target types this connector kind can act on for ``action``."""
    return KIND_TARGETS.get((kind, action), ACTIONS[action]["targets"])


# Identifiers the remote system returns are placed in later URLs, so they are checked as strictly as user input.
REMOTE_ID = re.compile(r"[A-Za-z0-9-]{1,128}")
WAZUH_AGENT = re.compile(r"[0-9]{3,6}")
NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}")
PATTERNS = {
    "host": re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}"),
    "user": re.compile(r"[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}(@[A-Za-z0-9][A-Za-z0-9.-]{0,252})?"),
    "ip": re.compile(r"[0-9a-fA-F:.]{2,45}"),
    "domain": re.compile(r"(?=.{1,253}$)[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})+"),
    "url": re.compile(r"https?://[^\s\"'<>]{1,2000}"),
    "sha256": re.compile(r"[0-9a-fA-F]{64}"),
    "sha1": re.compile(r"[0-9a-fA-F]{40}"),
}


class ConnectorFailure(Exception):
    """The connector refused or the remote system did not do it; ``code`` is stored, ``retry`` says if it may be retried."""

    def __init__(self, code: str, retry: bool = False):
        super().__init__(code)
        self.code = code
        self.retry = retry


def valid_target(target_type: object, value: object) -> bool:
    pattern = PATTERNS.get(target_type) if isinstance(target_type, str) else None
    if pattern is None or not isinstance(value, str) or not pattern.fullmatch(value):
        return False
    if target_type == "ip":
        import ipaddress

        try:
            ipaddress.ip_address(value)
        except ValueError:
            return False
    return True


# Catalogue (app and egress) -------------------------------------------------------------------------------------


def _entries(environment: dict[str, str]) -> dict[str, tuple[str, list[str] | None]]:
    entries: dict[str, tuple[str, list[str] | None]] = {}
    for item in environment.get("SOCIFY_CONTAINMENT_CONNECTORS", "").split(","):
        if not item.strip():
            continue
        name, _, rest = item.strip().partition(":")
        kind, _, actions = rest.partition(":")
        name, kind = name.strip().lower(), kind.strip().lower()
        listed = [part.strip() for part in actions.split("+") if part.strip()] if actions.strip() else None
        if not NAME.fullmatch(name) or kind not in KINDS or (listed is not None and any(action not in ACTIONS for action in listed)):
            raise RuntimeError("SOCIFY_CONTAINMENT_CONNECTORS must list name:kind[:action+action] entries with kind wazuh, microsoft or webhook")
        entries[name] = (kind, listed)
    return entries


def catalog(environment: dict[str, str] | None = None) -> dict[str, str]:
    """Connector names and kinds from ``SOCIFY_CONTAINMENT_CONNECTORS`` (``name:kind[:action+action],...``); no secrets."""
    return {name: kind for name, (kind, _actions) in _entries(environment if environment is not None else dict(os.environ)).items()}


def supported(kind: str, environment: dict[str, str] | None = None, name: str | None = None) -> list[str]:
    """Actions a connector can carry out: the list declared with it, else every action (Wazuh: those with a command)."""
    environment = environment if environment is not None else dict(os.environ)
    declared = _entries(environment).get(name or "", (kind, None))[1]
    if declared is not None:
        return [action for action in ACTIONS if action in declared]
    if kind != "wazuh":
        return list(ACTIONS)
    prefix = _prefix(name or "")
    return [action for action in ACTIONS if environment.get(f"{prefix}{action.upper()}_COMMAND")]


def _prefix(name: str) -> str:
    return "SOCIFY_CONNECTOR_" + name.upper().replace("-", "_") + "_"


# Secrets (egress only) ------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class ConnectorConfig:
    name: str
    kind: str
    url: str = ""
    user: str = ""
    password: str = field(default="", repr=False)
    tenant: str = ""
    client_id: str = ""
    client_secret: str = field(default="", repr=False)
    secret: str = field(default="", repr=False)
    cafile: str | None = None
    internal: bool = False
    commands: dict[str, str] = field(default_factory=dict)
    rollback_commands: dict[str, str] = field(default_factory=dict)
    agents: dict[str, str] = field(default_factory=dict)

    @property
    def hosts(self) -> set[str]:
        if self.kind == "microsoft":
            return {"login.microsoftonline.com", "api.security.microsoft.com", "graph.microsoft.com"}
        return {urlsplit(self.url).hostname or ""}


def configs(environment: dict[str, str] | None = None) -> dict[str, ConnectorConfig]:
    """Every declared connector with its credentials, validated; raises RuntimeError naming the missing setting."""
    environment = environment if environment is not None else dict(os.environ)
    result: dict[str, ConnectorConfig] = {}
    for name, kind in catalog(environment).items():
        prefix = _prefix(name)

        def value(key: str, required: bool = True, prefix: str = prefix, kind: str = kind, name: str = name) -> str:
            found = environment.get(prefix + key, "").strip()
            if required and not found:
                raise RuntimeError(f"{prefix}{key} is required for the {kind} connector {name}")
            return found

        if kind == "microsoft":
            result[name] = ConnectorConfig(name, kind, tenant=value("TENANT"), client_id=value("CLIENT_ID"), client_secret=value("CLIENT_SECRET"))
            continue
        url = value("URL")
        if urlsplit(url).scheme != "https" or not urlsplit(url).hostname:
            raise RuntimeError(f"{prefix}URL must be an https:// address")
        common: dict[str, Any] = {
            "url": url.rstrip("/"),
            "cafile": value("CA_FILE", False) or None,
            "internal": value("INTERNAL", False).lower() in {"1", "true", "yes"},
        }
        if kind == "webhook":
            result[name] = ConnectorConfig(name, kind, secret=value("SECRET"), **common)
            continue
        commands = {
            action: environment[prefix + f"{action.upper()}_COMMAND"].strip()
            for action in ACTIONS
            if environment.get(prefix + f"{action.upper()}_COMMAND", "").strip()
        }
        rollbacks = {
            action: environment[prefix + f"{action.upper()}_ROLLBACK_COMMAND"].strip()
            for action in ACTIONS
            if environment.get(prefix + f"{action.upper()}_ROLLBACK_COMMAND", "").strip()
        }
        agents = {
            action: environment[prefix + f"{action.upper()}_AGENTS"].strip()
            for action in ACTIONS
            if environment.get(prefix + f"{action.upper()}_AGENTS", "").strip()
        }
        declared = _entries(environment)[name][1]
        missing = [action for action in declared or () if action not in commands]
        if missing:
            # The app offers what the declaration lists; egress must be able to run every one of them.
            raise RuntimeError(f"{prefix}{missing[0].upper()}_COMMAND is required: the wazuh connector {name} declares {missing[0]}")
        result[name] = ConnectorConfig(
            name, kind, user=value("USER"), password=value("PASSWORD"), commands=commands, rollback_commands=rollbacks, agents=agents, **common
        )
    return result


# Execution ------------------------------------------------------------------------------------------------------


def run(config: ConnectorConfig, transport: Transport, request: dict[str, Any]) -> dict[str, Any]:
    """Carry out ``request`` (operation, action, target_type, target_value, host, comment, reference) on one connector.

    Returns what the remote system said, reduced to identifiers needed for rollback and a response hash; raises
    ConnectorFailure with a stored code otherwise.
    """
    action, target_type, value = request["action"], request["target_type"], request["target_value"]
    if action not in ACTIONS or target_type not in targets_for(config.kind, action) or not valid_target(target_type, value):
        raise ConnectorFailure("CONTAINMENT_TARGET_INVALID")
    host = request.get("host")
    if host is not None and not valid_target("host", host):
        raise ConnectorFailure("CONTAINMENT_TARGET_INVALID")
    handler = {"wazuh": _wazuh, "microsoft": _microsoft, "webhook": _webhook}[config.kind]
    return handler(config, transport, request)


def _expect(status: int, body: Any, accepted: set[int], code: str) -> Any:
    if status in accepted:
        return body
    raise ConnectorFailure(code, retry=status in {408, 429} or status >= 500)


def _digest(body: Any) -> str:
    return hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()


def _wazuh(config: ConnectorConfig, transport: Transport, request: dict[str, Any]) -> dict[str, Any]:
    action, rollback = request["action"], request["operation"] == "rollback"
    command = (config.rollback_commands if rollback else config.commands).get(action)
    if not command:
        raise ConnectorFailure("CONTAINMENT_ROLLBACK_MANUAL" if rollback else "CONTAINMENT_ACTION_UNSUPPORTED")
    basic = base64.b64encode(f"{config.user}:{config.password}".encode()).decode()
    status, body = transport("POST", f"{config.url}/security/user/authenticate", {"Authorization": f"Basic {basic}"}, None)
    token = (_expect(status, body, {200}, "CONTAINMENT_AUTH_FAILED") or {}).get("data", {}).get("token")
    if not token:
        raise ConnectorFailure("CONTAINMENT_AUTH_FAILED")
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    host = request.get("host") or (request["target_value"] if request["target_type"] == "host" else None)
    if host:
        status, body = transport("GET", f"{config.url}/agents?name={quote(host, safe='')}&select=id", headers, None)
        items = (_expect(status, body, {200}, "CONTAINMENT_LOOKUP_FAILED") or {}).get("data", {}).get("affected_items", [])
        if len(items) != 1:
            raise ConnectorFailure("CONTAINMENT_TARGET_NOT_FOUND" if not items else "CONTAINMENT_TARGET_AMBIGUOUS")
        agents = str(items[0].get("id", "")) if isinstance(items[0], dict) else ""
        if not WAZUH_AGENT.fullmatch(agents):
            raise ConnectorFailure("CONTAINMENT_LOOKUP_FAILED")
    else:
        agents = config.agents.get(action, "")
        if not re.fullmatch(r"(all|[0-9]{3,6}(,[0-9]{3,6})*)", agents):
            raise ConnectorFailure("CONTAINMENT_AGENTS_NOT_CONFIGURED")
    field_name = {"ip": "srcip", "user": "dstuser", "host": "hostname"}.get(request["target_type"], "hash")
    payload = {"command": command, "alert": {"data": {field_name: request["target_value"], "socify_comment": request["comment"][:200]}}}
    status, body = transport("PUT", f"{config.url}/active-response?agents_list={agents}", headers, json.dumps(payload).encode())
    _expect(status, body, {200}, "CONTAINMENT_REMOTE_REFUSED")
    return {"reference": {"agents": agents, "command": command}, "response_sha256": _digest(body)}


MS_API = "https://api.security.microsoft.com/api"
GRAPH = "https://graph.microsoft.com/v1.0"
MS_INDICATOR_TYPES = {"ip": "IpAddress", "domain": "DomainName", "url": "Url", "sha256": "FileSha256", "sha1": "FileSha1"}


def _ms_token(config: ConnectorConfig, transport: Transport, scope: str) -> dict[str, str]:
    form = f"client_id={quote(config.client_id, safe='')}&client_secret={quote(config.client_secret, safe='')}&scope={quote(scope, safe='')}&grant_type=client_credentials"
    status, body = transport(
        "POST",
        f"https://login.microsoftonline.com/{quote(config.tenant, safe='')}/oauth2/v2.0/token",
        {"Content-Type": "application/x-www-form-urlencoded"},
        form.encode(),
    )
    token = (_expect(status, body, {200}, "CONTAINMENT_AUTH_FAILED") or {}).get("access_token")
    if not token:
        raise ConnectorFailure("CONTAINMENT_AUTH_FAILED")
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}


def _ms_machine(transport: Transport, headers: dict[str, str], host: str) -> str:
    name = host.replace("'", "")
    status, body = transport("GET", f"{MS_API}/machines?$filter={quote(f"computerDnsName eq '{name.lower()}'")}", headers, None)
    machines = (_expect(status, body, {200}, "CONTAINMENT_LOOKUP_FAILED") or {}).get("value", [])
    if len(machines) != 1:
        raise ConnectorFailure("CONTAINMENT_TARGET_NOT_FOUND" if not machines else "CONTAINMENT_TARGET_AMBIGUOUS")
    machine = str(machines[0].get("id", "")) if isinstance(machines[0], dict) else ""
    if not REMOTE_ID.fullmatch(machine):
        raise ConnectorFailure("CONTAINMENT_LOOKUP_FAILED")
    return machine


def _microsoft(config: ConnectorConfig, transport: Transport, request: dict[str, Any]) -> dict[str, Any]:
    action, rollback, value = request["action"], request["operation"] == "rollback", request["target_value"]
    comment = request["comment"][:1000]
    reference = request.get("reference") or {}
    if action == "disable_user_and_revoke_sessions":
        headers = _ms_token(config, transport, "https://graph.microsoft.com/.default")
        user = quote(value, safe="")
        status, body = transport("PATCH", f"{GRAPH}/users/{user}", headers, json.dumps({"accountEnabled": rollback}).encode())
        _expect(status, body, {200, 204}, "CONTAINMENT_REMOTE_REFUSED")
        if not rollback:
            status, body = transport("POST", f"{GRAPH}/users/{user}/revokeSignInSessions", headers, b"{}")
            _expect(status, body, {200, 204}, "CONTAINMENT_REMOTE_REFUSED")
        return {"reference": {"user": value}, "response_sha256": _digest(body)}
    headers = _ms_token(config, transport, "https://api.security.microsoft.com/.default")
    if action == "block_indicator":
        if rollback:
            indicator = str(reference.get("indicator_id", ""))
            if not re.fullmatch(r"[0-9]{1,20}", indicator):
                raise ConnectorFailure("CONTAINMENT_ROLLBACK_MANUAL")
            status, body = transport("DELETE", f"{MS_API}/indicators/{indicator}", headers, None)
            _expect(status, body, {200, 204}, "CONTAINMENT_REMOTE_REFUSED")
            return {"reference": reference, "response_sha256": _digest(body)}
        indicator_body = {
            "indicatorValue": value,
            "indicatorType": MS_INDICATOR_TYPES[request["target_type"]],
            "action": "Block" if request["target_type"] in {"sha256", "sha1"} else "AlertAndBlock",
            "title": f"SOCify containment {request.get('action_id')}",
            "description": comment,
            "severity": "High",
        }
        status, body = transport("POST", f"{MS_API}/indicators", headers, json.dumps(indicator_body).encode())
        created = _expect(status, body, {200, 201}, "CONTAINMENT_REMOTE_REFUSED") or {}
        return {"reference": {"indicator_id": created.get("id")}, "response_sha256": _digest(body)}
    host = request.get("host") or value
    machine = _ms_machine(transport, headers, host)
    if action == "isolate_host":
        path, payload = ("unisolate", {"Comment": comment}) if rollback else ("isolate", {"Comment": comment, "IsolationType": "Full"})
    elif rollback:
        # Restoring a quarantined file is a Live Response step; it is recorded as manual, not attempted.
        raise ConnectorFailure("CONTAINMENT_ROLLBACK_MANUAL")
    else:
        if request["target_type"] != "sha1":
            raise ConnectorFailure("CONTAINMENT_TARGET_INVALID")
        path, payload = "StopAndQuarantineFile", {"Comment": comment, "Sha1": value}
    status, body = transport("POST", f"{MS_API}/machines/{machine}/{path}", headers, json.dumps(payload).encode())
    created = _expect(status, body, {200, 201}, "CONTAINMENT_REMOTE_REFUSED") or {}
    return {"reference": {"machine_id": machine, "machine_action_id": created.get("id")}, "response_sha256": _digest(body)}


def _webhook(config: ConnectorConfig, transport: Transport, request: dict[str, Any]) -> dict[str, Any]:
    body = json.dumps(
        {
            "event": "socify.containment",
            "operation": request["operation"],
            "action_id": request.get("action_id"),
            "action": request["action"],
            "target_type": request["target_type"],
            "target_value": request["target_value"],
            "host": request.get("host"),
            "comment": request["comment"][:1000],
            "case_reference": request.get("case_reference"),
            "reference": request.get("reference"),
        },
        sort_keys=True,
    ).encode()
    stamp = str(int(time.time()))
    signature = hmac.new(config.secret.encode(), stamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    status, answer = transport(
        "POST", config.url, {"Content-Type": "application/json", "X-SOCify-Timestamp": stamp, "X-SOCify-Signature": f"sha256={signature}"}, body
    )
    _expect(status, answer, set(range(200, 300)), "CONTAINMENT_REMOTE_REFUSED")
    reference = answer.get("reference") if isinstance(answer, dict) and isinstance(answer.get("reference"), str | int) else None
    return {"reference": {"remote": str(reference)[:120]} if reference is not None else {}, "response_sha256": _digest(answer)}
