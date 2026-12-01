"""Approving containment on an important target needs the approver's password, however the target is reached:
from another case of the team, by a fully qualified or short host name, by another spelling of
an IP address, or as an account recorded under its principal name. A host or account whose importance nobody recorded
is treated as important; a target named only in a finished case lends nothing."""

import pytest

from socify.containment import connectors, targets
from tests.conftest import DEMO_LOGIN_VALUE


@pytest.fixture
def containment(app, tmp_path, client, login_as):
    app.config.update(CONTAINMENT_CONNECTORS={"edge-fw": {"kind": "webhook", "actions": list(connectors.ACTIONS)}}, OUTBOX_DATABASE=str(tmp_path / "outbox.db"))
    login_as("soc_manager")
    assert client.put("/api/containment/connectors/edge-fw", json={"enabled": True, "dry_run": True}).status_code == 200
    return app


def _record(client, case_id, kind, body):
    created = client.post(f"/api/cases/{case_id}/records/{kind}", json=body)
    assert created.status_code == 201, created.json
    return created.json["id"]


def _asset(client, case_id, name, importance, asset_type="database", **extra):
    return _record(client, case_id, "asset", {"name": name, "type": asset_type, "role": "affected", "importance": importance, **extra})


def _case(client, title="Second incident review"):
    created = client.post("/api/cases", json={"title": title, "reason": "alert_review", "objective": "Establish impact from retained evidence"})
    assert created.status_code == 201, created.json
    return created.json["id"]


def _ask(client, case_id, action, target_type, value):
    answer = client.post(
        f"/api/cases/{case_id}/containment",
        json={"action": action, "connector": "edge-fw", "target_type": target_type, "target_value": value, "reason": "Contain the target now"},
    )
    assert answer.status_code == 201, answer.json
    return answer.json["action"]


def _decide(client, login_as, action, password=None):
    login_as("soc_manager")
    body = {"decision": "approve", **({"current_password": password} if password else {})}
    answer = client.post(f"/api/containment/{action['id']}/decision", json=body)
    login_as("analyst")
    return answer


def _needs_password(client, login_as, action):
    assert action["step_up_required"] is True
    refused = _decide(client, login_as, action)
    assert (refused.status_code, refused.json["error"]["code"]) == (403, "REAUTHENTICATION_REQUIRED")
    approved = _decide(client, login_as, action, DEMO_LOGIN_VALUE)
    assert approved.status_code == 200 and approved.json["action"]["state"] == "succeeded"


def test_a_critical_asset_of_another_case_needs_the_password(containment, client, login_as, autopsy_case):
    login_as("analyst")
    _asset(client, autopsy_case, "dc-01", "critical")
    other = _case(client)
    action = _ask(client, other, "isolate_host", "host", "dc-01")
    assert action["criticality"] == "critical"
    assert action["blast_radius"]["criticality_from_other_case"] is True and action["blast_radius"]["other_open_cases"] == 1
    _needs_password(client, login_as, action)


@pytest.mark.parametrize(
    ("recorded", "typed"),
    [("dc-01", "dc-01.corp.example"), ("dc-01.corp.example", "DC-01"), ("DC-01.corp.example.", "dc-01.CORP.example")],
)
def test_a_host_written_another_way_is_the_same_host(containment, client, login_as, autopsy_case, recorded, typed):
    login_as("analyst")
    _asset(client, autopsy_case, recorded, "high")
    action = _ask(client, autopsy_case, "isolate_host", "host", typed)
    assert action["criticality"] == "high" and action["record_id"]
    _needs_password(client, login_as, action)


def test_an_address_written_another_way_is_the_same_address(containment, client, login_as, autopsy_case):
    login_as("analyst")
    _asset(client, autopsy_case, "core-db", "critical", address="10.20.30.40")
    other = _case(client)
    for value in ("10.20.30.40", "::ffff:10.20.30.40"):
        action = _ask(client, other, "block_indicator", "ip", value)
        assert action["criticality"] == "critical", value
        _needs_password(client, login_as, action)


@pytest.mark.parametrize("recorded", ["administrator@corp.example", "CORP\\administrator", "Administrator"])
def test_a_recorded_critical_account_needs_the_password(containment, client, login_as, autopsy_case, recorded):
    login_as("analyst")
    _asset(client, autopsy_case, recorded, "critical", asset_type="user_account")
    action = _ask(client, _case(client), "disable_user_and_revoke_sessions", "user", "administrator")
    assert action["criticality"] == "critical"
    _needs_password(client, login_as, action)


def test_an_unrated_host_or_account_needs_the_password_an_unrated_indicator_does_not(containment, client, login_as, autopsy_case):
    login_as("analyst")
    for action_name, target_type, value in (("isolate_host", "host", "unrated-host"), ("disable_user_and_revoke_sessions", "user", "nobody.rated")):
        action = _ask(client, autopsy_case, action_name, target_type, value)
        assert action["criticality"] == "unknown"
        _needs_password(client, login_as, action)
    blocked = _ask(client, autopsy_case, "block_indicator", "ip", "198.51.100.77")
    assert blocked["criticality"] == "unknown" and blocked["step_up_required"] is False
    assert _decide(client, login_as, blocked).status_code == 200


def test_a_low_target_needs_no_password_and_a_finished_case_lends_no_importance(containment, client, login_as, autopsy_case, database):
    login_as("analyst")
    _asset(client, autopsy_case, "kiosk-03", "low")
    low = _ask(client, autopsy_case, "isolate_host", "host", "kiosk-03.corp.example")
    assert low["criticality"] == "low" and low["step_up_required"] is False
    assert _decide(client, login_as, low).status_code == 200
    finished = _case(client, "Finished review")
    _asset(client, finished, "203.0.113.9", "critical")
    database.execute("UPDATE incident_cases SET status = 'closed' WHERE id = ?", (finished,))
    action = _ask(client, autopsy_case, "block_indicator", "ip", "203.0.113.9")
    assert action["criticality"] == "unknown" and action["blast_radius"]["other_open_cases"] == 0
    assert _decide(client, login_as, action).status_code == 200


def test_importance_raised_in_another_case_after_the_request_is_read_at_the_decision(containment, client, login_as, autopsy_case):
    login_as("analyst")
    _asset(client, autopsy_case, "app-07", "medium")
    action = _ask(client, autopsy_case, "isolate_host", "host", "app-07")
    assert action["criticality"] == "medium" and action["step_up_required"] is False
    _asset(client, _case(client), "app-07.corp.example", "critical")
    refused = _decide(client, login_as, action)
    assert refused.json["error"]["code"] == "REAUTHENTICATION_REQUIRED"


@pytest.mark.parametrize(
    ("kind", "first", "second", "same"),
    [
        ("host", "dc-01", "DC-01.corp.example.", True),
        ("host", "dc-01.corp-a.example", "dc-01.corp-b.example", False),
        ("host", "10.0.0.5", "::ffff:10.0.0.5", True),
        ("account", "jdoe@corp.example", "CORP\\jdoe", True),
        ("account", "jdoe", "jane", False),
        ("exact", "ABC", "abc", True),
    ],
)
def test_identities(kind, first, second, same):
    assert targets.same(targets.identity(kind, first), targets.identity(kind, second)) is same
