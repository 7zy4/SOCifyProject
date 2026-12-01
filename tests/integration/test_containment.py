"""Governed containment: request, independent approval, step-up for critical assets, dry run, egress execution, rollback."""

import json
import sqlite3

import pytest

from scripts import run_egress_worker
from socify.config import EgressSettings
from socify.containment import connectors
from socify.outbox import connect_outbox
from tests.conftest import DEMO_LOGIN_VALUE

ALL_ACTIONS = list(connectors.ACTIONS)


@pytest.fixture
def containment(app, tmp_path):
    app.config.update(
        CONTAINMENT_CONNECTORS={"edge-fw": {"kind": "webhook", "actions": ALL_ACTIONS}, "wazuh-lab": {"kind": "wazuh", "actions": ["block_indicator"]}},
        OUTBOX_DATABASE=str(tmp_path / "outbox.db"),
    )
    return app


def _asset(client, case_id, name, importance):
    # Through the records API, so the test sees the same fields a real asset has.
    created = client.post(f"/api/cases/{case_id}/records/asset", json={"name": name, "type": "database", "role": "affected", "importance": importance})
    assert created.status_code == 201, created.json
    return created.json["id"]


def _enable(client, login_as, name="edge-fw", dry_run=True):
    login_as("soc_manager")
    answer = client.put(f"/api/containment/connectors/{name}", json={"enabled": True, "dry_run": dry_run})
    assert answer.status_code == 200, answer.json


def _ask(client, case_id, **body):
    return client.post(
        f"/api/cases/{case_id}/containment",
        json={
            "action": "isolate_host",
            "connector": "edge-fw",
            "target_type": "host",
            "target_value": "web-01",
            "reason": "Ransomware spreading from web-01",
            **body,
        },
    )


def test_connectors_start_off_in_dry_run_and_only_the_manager_turns_them_on(containment, client, login_as, autopsy_case):
    login_as("analyst")
    catalog = client.get("/api/containment/catalog").json
    assert [(entry["name"], entry["enabled"], entry["dry_run"]) for entry in catalog["connectors"]] == [("edge-fw", False, True), ("wazuh-lab", False, True)]
    assert catalog["actions"]["isolate_host"]["d3fend"]["id"] == "D3-NI" and catalog["can_manage"] is False
    assert client.put("/api/containment/connectors/edge-fw", json={"enabled": True, "dry_run": False}).status_code == 403
    assert _ask(client, autopsy_case).json["error"]["code"] == "CONNECTOR_UNAVAILABLE"
    login_as("soc_manager")
    assert client.put("/api/containment/connectors/unknown", json={"enabled": True, "dry_run": True}).status_code == 404
    assert client.put("/api/containment/connectors/edge-fw", json={"enabled": "yes", "dry_run": True}).status_code == 422


def test_a_request_is_approved_by_another_person_and_a_dry_run_records_what_would_be_sent(containment, client, login_as, autopsy_case, database, user_ids):
    _enable(client, login_as)
    login_as("analyst")
    for bad in ({"target_value": "web 01"}, {"target_type": "ip"}, {"reason": "short"}, {"host": "web-01"}, {"script": "rm -rf"}):
        assert _ask(client, autopsy_case, **bad).status_code == 422, bad
    created = _ask(client, autopsy_case)
    assert created.status_code == 201 and created.json["action"]["state"] == "pending_approval" and created.json["action"]["dry_run"] is True
    action_id = created.json["action"]["id"]
    assert _ask(client, autopsy_case).json["error"]["code"] == "CONTAINMENT_DUPLICATE"
    assert client.post(f"/api/containment/{action_id}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE}).status_code == 403
    login_as("soc_manager")
    inbox = client.get("/api/containment/pending").json["items"]
    assert [item["id"] for item in inbox] == [action_id] and inbox[0]["case_reference"]
    assert client.post(f"/api/containment/{action_id}/decision", json={"decision": "reject"}).status_code == 422
    approved = client.post(
        f"/api/containment/{action_id}/decision", json={"decision": "approve", "reason": "Contain now", "current_password": DEMO_LOGIN_VALUE}
    )
    action = approved.json["action"]
    assert action["state"] == "succeeded" and action["reference"]["simulated"] is True and action["reference"]["would_send"]["target_value"] == "web-01"
    assert action["decided_by"] == user_ids["soc_manager"] and len(action["request_sha256"]) == 64
    events = [
        row[0] for row in database.execute("SELECT action FROM autopsy_custody WHERE case_id = ? AND action LIKE 'containment_%' ORDER BY id", (autopsy_case,))
    ]
    assert events == ["containment_requested", "containment_approved", "containment_succeeded"]
    login_as("analyst")
    kinds = {item["kind"] for item in client.get("/api/notifications").json["items"]}
    assert "containment_decided" in kinds


def test_the_requester_cannot_approve_and_critical_assets_need_the_password(containment, client, login_as, autopsy_case, database):
    _enable(client, login_as)
    login_as("analyst")
    record = _asset(client, autopsy_case, "dc-01", "critical")
    login_as("soc_manager")
    mine = _ask(client, autopsy_case, target_value="db-02").json["action"]["id"]
    assert (
        client.post(f"/api/containment/{mine}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE}).json["error"]["code"]
        == "CONTAINMENT_SELF_APPROVAL"
    )
    login_as("analyst")
    critical = _ask(client, autopsy_case, target_value="dc-01", record_id=record).json["action"]
    assert (
        critical["criticality"] == "critical" and critical["blast_radius"]["asset_type"] == "database" and critical["blast_radius"]["asset_role"] == "affected"
    )
    login_as("soc_manager")
    refused = client.post(f"/api/containment/{critical['id']}/decision", json={"decision": "approve"})
    assert refused.status_code == 403 and refused.json["error"]["code"] == "REAUTHENTICATION_REQUIRED"
    approved = client.post(f"/api/containment/{critical['id']}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE})
    assert approved.status_code == 200 and approved.json["action"]["state"] == "succeeded"


def test_real_execution_needs_egress_and_runs_through_the_egress_service(containment, client, login_as, autopsy_case, monkeypatch, tmp_path):
    _enable(client, login_as, dry_run=False)
    login_as("analyst")
    action_id = _ask(client, autopsy_case, action="block_indicator", target_type="ip", target_value="198.51.100.8").json["action"]["id"]
    login_as("soc_manager")
    blocked = client.post(f"/api/containment/{action_id}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE})
    assert blocked.json["error"]["code"] == "EGRESS_DISABLED"
    containment.config.update(EGRESS_ENABLED=True)
    queued = client.post(f"/api/containment/{action_id}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE}).json["action"]
    assert queued["state"] == "executing" and queued["outbox_id"]
    sent = []

    def fake_transport(settings, config):
        def transport(method, url, headers, body):
            sent.append((method, url, json.loads(body)))
            return 202, {"reference": "rule-55"}

        return transport

    monkeypatch.setattr(run_egress_worker, "connector_transport", fake_transport)
    settings = EgressSettings(
        outbox=containment.config["OUTBOX_DATABASE"],
        allowlist=frozenset({"fw.lab"}),
        webhooks={},
        webhook_secrets={},
        max_attempts=3,
        smtp={},
        relay_token=None,
        relay_port=8081,
        connectors={"edge-fw": connectors.ConnectorConfig("edge-fw", "webhook", url="https://fw.lab/socify", secret="s" * 32)},
    )
    outbox = connect_outbox(settings.outbox)
    assert run_egress_worker.deliver_one(outbox, settings) is True
    assert sent[0][0] == "POST" and sent[0][2]["action"] == "block_indicator" and sent[0][2]["operation"] == "execute"
    listed = client.get(f"/api/cases/{autopsy_case}/containment").json["items"][0]
    assert listed["state"] == "succeeded" and listed["reference"] == {"remote": "rule-55"} and len(listed["response_sha256"]) == 64
    assert client.post(f"/api/containment/{action_id}/rollback", json={"reason": "no"}).status_code == 422
    rolling = client.post(f"/api/containment/{action_id}/rollback", json={"reason": "False positive on the CDN"}).json["action"]
    assert rolling["state"] == "rolling_back" and rolling["rollback_outbox_id"]
    assert run_egress_worker.deliver_one(outbox, settings) is True and sent[1][2]["operation"] == "rollback"
    assert client.get(f"/api/cases/{autopsy_case}/containment").json["items"][0]["state"] == "rolled_back"
    assert client.post(f"/api/containment/{action_id}/rollback", json={"reason": "again please"}).status_code == 409
    outbox.close()


def test_a_failed_execution_is_recorded_and_unknown_connectors_fail_alone(containment, client, login_as, autopsy_case, monkeypatch):
    _enable(client, login_as, dry_run=False)
    containment.config.update(EGRESS_ENABLED=True)
    login_as("analyst")
    action_id = _ask(client, autopsy_case).json["action"]["id"]
    login_as("soc_manager")
    client.post(f"/api/containment/{action_id}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE})
    settings = EgressSettings(
        outbox=containment.config["OUTBOX_DATABASE"],
        allowlist=frozenset(),
        webhooks={},
        webhook_secrets={},
        max_attempts=3,
        smtp={},
        relay_token=None,
        relay_port=8081,
        connectors={},
    )
    outbox = connect_outbox(settings.outbox)
    run_egress_worker.deliver_one(outbox, settings)
    item = client.get(f"/api/cases/{autopsy_case}/containment").json["items"][0]
    assert item["state"] == "failed" and "not configured" in item["error_code"]
    outbox.close()


def test_requests_can_be_cancelled_and_stay_inside_the_case_team(containment, client, login_as, autopsy_case):
    _enable(client, login_as)
    login_as("analyst")
    action_id = _ask(client, autopsy_case).json["action"]["id"]
    login_as("instructor")
    assert client.get(f"/api/cases/{autopsy_case}/containment").status_code == 404
    assert client.post(f"/api/containment/{action_id}/cancel").status_code == 404
    login_as("analyst")
    assert client.post(f"/api/containment/{action_id}/cancel").json["action"]["state"] == "cancelled"
    assert client.post(f"/api/containment/{action_id}/cancel").status_code == 409
    login_as("soc_manager")
    assert client.post(f"/api/containment/{action_id}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE}).status_code == 409


def test_containment_messages_are_validated_and_old_outbox_databases_are_upgraded(app, tmp_path):
    from socify import outbox

    with pytest.raises(ValueError):
        outbox.validate_message(
            "containment",
            "edge-fw",
            {"operation": "execute", "action": "isolate_host", "target_type": "host", "target_value": "web 01", "comment": "x", "action_id": 1},
        )
    with pytest.raises(ValueError):
        outbox.validate_message(
            "containment",
            "Edge FW",
            {"operation": "execute", "action": "isolate_host", "target_type": "host", "target_value": "web-01", "comment": "x", "action_id": 1},
        )
    path = tmp_path / "old-outbox.db"
    old = sqlite3.connect(path)
    old.executescript(
        outbox.SCHEMA.replace("'webhook', 'email', 'containment'", "'webhook', 'email'").replace(
            ",\n    detail TEXT CHECK (detail IS NULL OR json_valid(detail))", ""
        )
    )
    old.execute(
        "INSERT INTO outbox_messages (workspace_id, kind, target, payload, status, next_attempt_at, created_at, updated_at) VALUES (1, 'webhook', 'ops', '{}', 'pending', 'x', 'x', 'x')"
    )
    old.commit()
    old.close()
    upgraded = connect_outbox(str(path))
    assert upgraded.execute("SELECT kind, target FROM outbox_messages").fetchone()[:] == ("webhook", "ops")
    upgraded.execute(
        "INSERT INTO outbox_messages (workspace_id, kind, target, payload, status, next_attempt_at, created_at, updated_at) VALUES (1, 'containment', 'edge-fw', '{}', 'pending', 'x', 'x', 'x')"
    )
    assert "detail" in {row[1] for row in upgraded.execute("PRAGMA table_info(outbox_results)")}
    assert {row[1] for row in upgraded.execute("PRAGMA index_list(outbox_messages)")} >= {"idx_outbox_due", "idx_outbox_workspace"}
    upgraded.close()


def test_typing_a_critical_asset_by_name_still_needs_the_password(containment, client, login_as, autopsy_case, database):
    _enable(client, login_as)
    login_as("analyst")
    _asset(client, autopsy_case, "dc-01", "critical")
    low = _asset(client, autopsy_case, "kiosk-03", "low")
    assert _ask(client, autopsy_case, target_value="dc-01", record_id=low).json["error"]["code"] == "INVALID_CONTAINMENT_REQUEST"
    typed = _ask(client, autopsy_case, target_value="DC-01").json["action"]
    assert typed["criticality"] == "critical" and typed["record_id"]
    login_as("soc_manager")
    assert client.post(f"/api/containment/{typed['id']}/decision", json={"decision": "approve"}).json["error"]["code"] == "REAUTHENTICATION_REQUIRED"


def test_an_asset_raised_to_critical_after_the_request_needs_the_password(containment, client, login_as, autopsy_case, database):
    _enable(client, login_as)
    login_as("analyst")
    record = _asset(client, autopsy_case, "app-02", "medium")
    action = _ask(client, autopsy_case, target_value="app-02").json["action"]
    assert action["criticality"] == "medium"
    database.execute("UPDATE autopsy_records SET payload = json_set(payload, '$.importance', 'critical') WHERE id = ?", (record,))
    login_as("soc_manager")
    assert client.post(f"/api/containment/{action['id']}/decision", json={"decision": "approve"}).json["error"]["code"] == "REAUTHENTICATION_REQUIRED"


def test_an_approval_uses_the_connector_as_the_team_has_it_at_decision_time(containment, client, login_as, autopsy_case):
    _enable(client, login_as, dry_run=False)
    containment.config.update(EGRESS_ENABLED=True)
    login_as("analyst")
    live = _ask(client, autopsy_case, action="block_indicator", target_type="ip", target_value="198.51.100.9").json["action"]
    other = _ask(client, autopsy_case).json["action"]
    assert live["dry_run"] is False
    # Back to simulation after the request: the old request must not run live.
    _enable(client, login_as, dry_run=True)
    simulated = client.post(f"/api/containment/{live['id']}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE}).json["action"]
    assert simulated["state"] == "succeeded" and simulated["dry_run"] is True and simulated["reference"]["simulated"] is True and not simulated["outbox_id"]
    assert client.put("/api/containment/connectors/edge-fw", json={"enabled": False, "dry_run": True}).status_code == 200
    refused = client.post(f"/api/containment/{other['id']}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE})
    assert refused.status_code == 409 and refused.json["error"]["code"] == "CONTAINMENT_CONNECTOR_DISABLED"
    assert (
        client.post(f"/api/containment/{other['id']}/decision", json={"decision": "reject", "reason": "Connector is off"}).json["action"]["state"] == "rejected"
    )
    containment.config.update(CONTAINMENT_CONNECTORS={"wazuh-lab": {"kind": "wazuh", "actions": ["block_indicator"]}})
    gone = client.post(f"/api/containment/{live['id']}/rollback", json={"reason": "Connector was removed"})
    assert gone.status_code == 409 and gone.json["error"]["code"] == "CONTAINMENT_CONNECTOR_DISABLED"


def _second_client(app, client):
    """Another browser of the same signed-in person, for two requests sent at once."""
    other = app.test_client()
    other.set_cookie("session", client.get_cookie("session").value)
    return other


def test_two_requests_sent_at_once_for_one_target_create_one(containment, client, login_as, autopsy_case, monkeypatch, database):
    """The open-request check and the insert share one write transaction: with a slow step between them (here the
    blast-radius lookup), the second request waits and then sees the first. Before the fix both were created."""
    import threading
    import time

    from socify import containment as module

    _enable(client, login_as)
    login_as("analyst")
    original = module._blast_radius

    def slow(*args):
        time.sleep(0.4)
        return original(*args)

    monkeypatch.setattr(module, "_blast_radius", slow)
    answers = []
    threads = [
        threading.Thread(target=lambda browser=browser: answers.append(_ask(browser, autopsy_case)))
        for browser in (client, _second_client(containment, client))
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert sorted(answer.status_code for answer in answers) == [201, 409]
    assert next(answer for answer in answers if answer.status_code == 409).json["error"]["code"] == "CONTAINMENT_DUPLICATE"
    assert database.execute("SELECT COUNT(*) FROM containment_actions WHERE case_id = ? AND state = 'pending_approval'", (autopsy_case,)).fetchone()[0] == 1


def test_the_database_itself_holds_one_open_request_per_target(containment, client, login_as, autopsy_case, database):
    _enable(client, login_as)
    login_as("analyst")
    row = database.execute("SELECT * FROM containment_actions WHERE id = ?", (_ask(client, autopsy_case).json["action"]["id"],)).fetchone()
    columns = [key for key in dict(row) if key != "id"]
    duplicate = {**dict(row), "target_value": "WEB-01"}
    with pytest.raises(sqlite3.IntegrityError):
        database.execute(
            f"INSERT INTO containment_actions({', '.join(columns)}) VALUES ({', '.join('?' for _ in columns)})", [duplicate[key] for key in columns]
        )
    # A closed request does not block a new one.
    database.execute("UPDATE containment_actions SET state = 'rejected' WHERE id = ?", (row["id"],))
    assert _ask(client, autopsy_case).status_code == 201


def test_an_upgrade_with_duplicate_open_requests_starts_and_adds_the_index_once_they_are_decided(containment, client, login_as, autopsy_case, database):
    from socify import containment as module
    from socify.db import get_db

    _enable(client, login_as)
    login_as("analyst")
    first = database.execute("SELECT * FROM containment_actions WHERE id = ?", (_ask(client, autopsy_case).json["action"]["id"],)).fetchone()
    database.execute("DROP INDEX idx_containment_active_unique")
    columns = [key for key in dict(first) if key != "id"]
    database.execute(f"INSERT INTO containment_actions({', '.join(columns)}) VALUES ({', '.join('?' for _ in columns)})", [first[key] for key in columns])
    indexes = lambda: {row[1] for row in database.execute("PRAGMA index_list(containment_actions)")}  # noqa: E731
    with containment.app_context():
        module.migrate(get_db())
    assert "idx_containment_active_unique" not in indexes()
    database.execute("UPDATE containment_actions SET state = 'cancelled' WHERE id = ?", (first["id"],))
    with containment.app_context():
        module.migrate(get_db())
    assert "idx_containment_active_unique" in indexes()


def test_an_approval_records_the_importance_it_was_decided_on(containment, client, login_as, autopsy_case, database):
    _enable(client, login_as)
    login_as("analyst")
    record = _asset(client, autopsy_case, "app-07", "medium")
    action = _ask(client, autopsy_case, target_value="app-07").json["action"]
    database.execute("UPDATE autopsy_records SET payload = json_set(payload, '$.importance', 'critical') WHERE id = ?", (record,))
    login_as("soc_manager")
    approved = client.post(f"/api/containment/{action['id']}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE}).json["action"]
    assert approved["criticality"] == "critical"
    custody = database.execute(
        "SELECT details FROM autopsy_custody WHERE case_id = ? AND action = 'containment_approved' ORDER BY id DESC LIMIT 1", (autopsy_case,)
    ).fetchone()[0]
    audit = database.execute(
        "SELECT details FROM security_audit_logs WHERE action = 'containment_approved' AND resource_id = ? ORDER BY id DESC LIMIT 1", (str(action["id"]),)
    ).fetchone()[0]
    assert json.loads(custody)["criticality"] == json.loads(audit)["criticality"] == "critical"


def test_the_connector_is_read_inside_the_write_transaction_of_every_decision(containment, client, login_as, autopsy_case, monkeypatch):
    """Requesting, approving and rolling back read the team's connector inside the transaction that acts on it, so a
    connector switched off by another manager at the same moment is never acted on from a stale read."""
    from socify import containment as module
    from socify.db import get_db

    _enable(client, login_as)
    seen = []
    original = module.team_connectors

    def spy(workspace):
        seen.append(get_db().in_transaction)
        return original(workspace)

    login_as("analyst")
    monkeypatch.setattr(module, "team_connectors", spy)
    action_id = _ask(client, autopsy_case).json["action"]["id"]
    login_as("soc_manager")
    assert (
        client.post(f"/api/containment/{action_id}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE}).json["action"]["state"]
        == "succeeded"
    )
    assert client.post(f"/api/containment/{action_id}/rollback", json={"reason": "Host cleaned and verified"}).json["action"]["state"] == "rolled_back"
    assert seen == [True, True, True]


def test_rollback_follows_the_connector_as_the_team_has_it_now(containment, client, login_as, autopsy_case, database):
    containment.config.update(
        CONTAINMENT_CONNECTORS={"edge-fw": {"kind": "webhook", "actions": ALL_ACTIONS}, "defender": {"kind": "microsoft", "actions": ALL_ACTIONS}},
        EGRESS_ENABLED=True,
    )
    _enable(client, login_as)
    _enable(client, login_as, name="defender")
    login_as("analyst")
    sha1 = "a" * 40
    quarantined = _ask(client, autopsy_case, action="quarantine_artifact", connector="defender", target_type="sha1", target_value=sha1, host="ws-07").json[
        "action"
    ]
    assert quarantined["rollback_plan"] == "quarantine_artifact:manual"
    isolated = _ask(client, autopsy_case).json["action"]
    assert isolated["rollback_plan"] == "isolate_host"
    login_as("soc_manager")
    for action in (quarantined, isolated):
        assert (
            client.post(f"/api/containment/{action['id']}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE}).json["action"]["state"]
            == "succeeded"
        )
    # Defender cannot restore a quarantined file: refused up front, never queued or simulated as done.
    manual = client.post(f"/api/containment/{quarantined['id']}/rollback", json={"reason": "File proved benign"})
    assert manual.status_code == 409 and manual.json["error"]["code"] == "CONTAINMENT_ROLLBACK_MANUAL"
    # A real action, with the connector now back in simulation: a simulated rollback would leave the host isolated.
    database.execute("UPDATE containment_actions SET dry_run = 0 WHERE id = ?", (isolated["id"],))
    simulated = client.post(f"/api/containment/{isolated['id']}/rollback", json={"reason": "Host cleaned and verified"})
    assert simulated.status_code == 409 and simulated.json["error"]["code"] == "CONTAINMENT_CONNECTOR_SIMULATION"
    # Switched off by the team: nothing runs through it.
    assert client.put("/api/containment/connectors/edge-fw", json={"enabled": False, "dry_run": False}).status_code == 200
    disabled = client.post(f"/api/containment/{isolated['id']}/rollback", json={"reason": "Host cleaned and verified"})
    assert disabled.status_code == 409 and disabled.json["error"]["code"] == "CONTAINMENT_CONNECTOR_DISABLED"
    states = {row[0]: row[1] for row in database.execute("SELECT id, state FROM containment_actions WHERE case_id = ?", (autopsy_case,))}
    assert states[quarantined["id"]] == states[isolated["id"]] == "succeeded"


def test_a_finished_result_read_by_two_requests_is_recorded_once(containment, client, login_as, autopsy_case, database, monkeypatch, user_ids):
    """Two case views open at once both read a finished outbox message. Only the one that moves the action on records
    it; before the fix both wrote the custody entry, the audit entry and the notifications."""
    from flask import g

    from socify import containment as module
    from socify import outbox

    _enable(client, login_as, dry_run=False)
    containment.config.update(EGRESS_ENABLED=True)
    login_as("analyst")
    action_id = _ask(client, autopsy_case, action="block_indicator", target_type="ip", target_value="198.51.100.10").json["action"]["id"]
    login_as("soc_manager")
    message = client.post(f"/api/containment/{action_id}/decision", json={"decision": "approve", "current_password": DEMO_LOGIN_VALUE}).json["action"][
        "outbox_id"
    ]
    finished = connect_outbox(containment.config["OUTBOX_DATABASE"])
    finished.execute("UPDATE outbox_messages SET status = 'sent' WHERE id = ?", (message,))
    finished.commit()
    finished.close()
    original = outbox.connect_outbox
    nested: list[int] = []
    started = []

    def other_request_first(path):
        # The other view reads and records the same result while this one holds its stale list of pending actions.
        if not started:
            started.append(True)
            nested.append(module.sync_results())
        return original(path)

    monkeypatch.setattr(outbox, "connect_outbox", other_request_first)
    with containment.test_request_context():
        g.current_user = {"id": user_ids["soc_manager"], "workspace_id": 1, "role": "soc_manager"}
        assert module.sync_results() == 0
    assert nested == [1]
    count = lambda sql: database.execute(sql, (str(action_id),) if "resource_id" in sql else (autopsy_case,)).fetchone()[0]  # noqa: E731
    assert count("SELECT COUNT(*) FROM autopsy_custody WHERE case_id = ? AND action = 'containment_succeeded'") == 1
    assert (
        count("SELECT COUNT(*) FROM security_audit_logs WHERE action = 'containment_succeeded' AND resource_type = 'containment_action' AND resource_id = ?")
        == 1
    )
    # One notification each for the requester and the approver.
    recipients = database.execute("SELECT user_id FROM notifications WHERE kind = 'containment_completed' AND case_id = ? ORDER BY user_id", (autopsy_case,))
    assert [row[0] for row in recipients] == sorted([user_ids["analyst"], user_ids["soc_manager"]])


def test_legacy_english_rollback_plans_become_keys(containment, client, login_as, autopsy_case, database):
    from socify import containment as module
    from socify.db import get_db

    _enable(client, login_as)
    login_as("analyst")
    first = _ask(client, autopsy_case).json["action"]["id"]
    second = _ask(client, autopsy_case, action="block_indicator", target_type="ip", target_value="198.51.100.11").json["action"]["id"]
    database.execute(
        "UPDATE containment_actions SET rollback_plan = ? WHERE id = ?", ("Release the host from isolation (unisolate) once eradication is verified.", first)
    )
    database.execute(
        "UPDATE containment_actions SET rollback_plan = ? WHERE id = ?",
        ("Restore the file from quarantine by hand on the endpoint console if it proves benign. Rollback is manual for this action.", second),
    )
    with containment.app_context():
        module.migrate(get_db())
    plans = dict(database.execute("SELECT id, rollback_plan FROM containment_actions WHERE id IN (?, ?)", (first, second)).fetchall())
    assert plans == {first: "isolate_host", second: "quarantine_artifact:manual"}
