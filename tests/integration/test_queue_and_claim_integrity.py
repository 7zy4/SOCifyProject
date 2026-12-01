"""Queues and claims that must never wedge or race: AI triage runs that crash every worker end as failed, an unreadable
evidence pack fails its own run only, terminal cases take no new work, two analysts cannot both claim an alert, the
egress relay cannot be held open, offline triage recommends a matching pack playbook, and managers include admins."""

import socket
import threading
from datetime import timedelta
from http.server import ThreadingHTTPServer

import pytest

from scripts import run_egress_worker as egress
from socify import ai_triage, playbook_pack
from socify.db import get_db, transaction
from socify.timeutils import utc_now
from tests.integration.test_ai_triage import ALERT, _deliver


@pytest.fixture
def offline(app):
    app.config.update(AI_PROVIDER="offline")
    return app


def _queued_run(app, client, login_as, body=ALERT):
    alert_id = _deliver(client, login_as, body=body)
    login_as("analyst")
    assert client.post(f"/api/intake/alerts/{alert_id}/ai-triage").status_code == 202
    return alert_id


# AI triage worker -----------------------------------------------------------------------------------------------------------


def test_a_run_whose_worker_died_three_times_is_failed_not_leased_again(offline, client, login_as, database):
    _queued_run(offline, client, login_as)
    expired = (utc_now() - timedelta(minutes=1)).isoformat().replace("+00:00", "Z")
    database.execute("UPDATE ai_triage_runs SET state = 'running', worker_id = 'dead', lease_expires_at = ?, attempts = ?", (expired, ai_triage.MAX_ATTEMPTS))
    with offline.app_context():
        assert ai_triage.run_once("test-worker") is None
    row = database.execute("SELECT state, error_code, worker_id, lease_expires_at FROM ai_triage_runs").fetchone()
    assert tuple(row) == ("failed", "AI_RUN_ATTEMPTS_EXHAUSTED", None, None)


def test_a_run_with_attempts_left_is_taken_again_after_its_lease_expires(offline, client, login_as, database):
    _queued_run(offline, client, login_as)
    expired = (utc_now() - timedelta(minutes=1)).isoformat().replace("+00:00", "Z")
    database.execute(
        "UPDATE ai_triage_runs SET state = 'running', worker_id = 'dead', lease_expires_at = ?, attempts = ?", (expired, ai_triage.MAX_ATTEMPTS - 1)
    )
    with offline.app_context():
        assert ai_triage.run_once("test-worker") is not None
    assert database.execute("SELECT state, attempts FROM ai_triage_runs").fetchone()[:] == ("completed", ai_triage.MAX_ATTEMPTS)


def test_an_unreadable_evidence_pack_fails_its_run_and_the_queue_goes_on(offline, client, login_as, database):
    first = _queued_run(offline, client, login_as)
    second = _deliver(client, login_as, body={"alerts": [{**ALERT["alerts"][0], "id": "ai-2", "title": "Second alert"}]})
    login_as("analyst")
    assert client.post(f"/api/intake/alerts/{second}/ai-triage").status_code == 202
    database.execute("UPDATE ai_triage_runs SET pack_ciphertext = 'not-a-token' WHERE subject_id = ?", (first,))
    with offline.app_context():
        assert ai_triage.run_once("test-worker") is not None
        assert ai_triage.run_once("test-worker") is not None
    states = {row[0]: row[1:] for row in database.execute("SELECT subject_id, state, error_code FROM ai_triage_runs")}
    assert states[first] == ("failed", "AI_PACK_UNREADABLE") and states[second] == ("completed", None)


@pytest.mark.parametrize("status", ["closed", "cancelled", "false_positive"])
def test_a_terminal_case_takes_no_new_triage(offline, client, login_as, autopsy_case, database, status):
    database.execute("UPDATE incident_cases SET status = ? WHERE id = ?", (status, autopsy_case))
    login_as("analyst")
    refused = client.post(f"/api/cases/{autopsy_case}/ai-triage")
    assert refused.status_code == 409 and refused.json["error"]["code"] == "CASE_CLOSED"
    assert database.execute("SELECT COUNT(*) FROM ai_triage_runs").fetchone()[0] == 0


def test_offline_triage_recommends_the_matching_pack_playbook(offline, client, login_as, database):
    with offline.app_context(), transaction():
        if not playbook_pack.installed(get_db(), 1):
            playbook_pack.install(get_db(), 1, 1)
    ransomware = database.execute("SELECT id FROM autopsy_templates WHERE workspace_id = 1 AND pack_key = 'ransomware' AND state = 'published'").fetchone()[0]
    body = {
        "alerts": [
            {
                **ALERT["alerts"][0],
                "id": "ai-r",
                "title": "Ransom note and encrypted files",
                "description": "vssadmin delete shadows; files encrypted",
                "mitre": ["T1486"],
            }
        ]
    }
    alert_id = _queued_run(offline, client, login_as, body=body)
    with offline.app_context():
        ai_triage.run_once("test-worker")
    run = client.get(f"/api/intake/alerts/{alert_id}/ai-triage").json["run"]
    assert run["result"]["playbook"] == f"template:{ransomware}"


def test_each_pack_playbook_offers_its_match_rules_to_triage(offline, database):
    with offline.app_context(), transaction():
        if not playbook_pack.installed(get_db(), 1):
            playbook_pack.install(get_db(), 1, 1)
    with offline.app_context():
        entries = {entry["id"]: entry["match"] for entry in ai_triage._playbooks(1)}
    by_key = {
        row[1]: f"template:{row[0]}" for row in database.execute("SELECT id, pack_key FROM autopsy_templates WHERE workspace_id = 1 AND state = 'published'")
    }
    for key, classification in ai_triage.PLAYBOOK_CLASSIFICATIONS.items():
        assert f"classification: {classification}" in entries[by_key[key]]
    assert all("techniques: T" in entries[by_key[key]] for key in by_key if key)


def test_manager_notifications_reach_admins_too(app, database, user_ids):
    from socify.notifications import managers

    with app.app_context():
        recipients = managers(1)
    assert user_ids["soc_manager"] in recipients and user_ids["admin"] in recipients
    assert user_ids["analyst"] not in recipients


# Intake alert claims ----------------------------------------------------------------------------------------------------------


def test_a_second_analyst_cannot_silently_take_a_claimed_alert(offline, client, login_as, database, user_ids, monkeypatch):
    from socify import intake

    alert_id = _deliver(client, login_as)
    original = intake._open

    def claimed_meanwhile(identifier):
        # This request read the alert as free; another analyst claims it before this one writes.
        row, refusal = original(identifier)
        database.execute("UPDATE intake_alerts SET claimed_by = ?, status = 'triaging' WHERE id = ?", (user_ids["auditor"], identifier))
        return row, refusal

    monkeypatch.setattr(intake, "_open", claimed_meanwhile)
    login_as("analyst")
    refused = client.post(f"/api/intake/alerts/{alert_id}/claim")
    assert refused.status_code == 409 and refused.json["error"]["code"] == "INTAKE_ALERT_CLAIMED"
    assert database.execute("SELECT claimed_by FROM intake_alerts WHERE id = ?", (alert_id,)).fetchone()[0] == user_ids["auditor"]


def test_a_manager_takeover_records_whom_it_was_taken_from(offline, client, login_as, database, user_ids):
    import json

    alert_id = _deliver(client, login_as)
    login_as("analyst")
    assert client.post(f"/api/intake/alerts/{alert_id}/claim").status_code == 200
    login_as("soc_manager")
    taken = client.post(f"/api/intake/alerts/{alert_id}/claim")
    assert taken.status_code == 200 and taken.json["claimed_by"] == user_ids["soc_manager"]
    audit = database.execute(
        "SELECT details FROM security_audit_logs WHERE action = 'claim' AND resource_type = 'intake_alert' ORDER BY id DESC LIMIT 1"
    ).fetchone()
    assert json.loads(audit[0])["previous"] == user_ids["analyst"]


# The egress relay -------------------------------------------------------------------------------------------------------------


@pytest.fixture
def relay_settings(tmp_path):
    from socify.config import EgressSettings

    return EgressSettings(
        outbox=str(tmp_path / "outbox.db"),
        allowlist=frozenset(),
        webhooks={},
        webhook_secrets={},
        max_attempts=3,
        smtp={},
        relay_token="r" * 40,  # noqa: S106  # pragma: allowlist secret - synthetic
        relay_port=0,
    )


def test_a_relay_client_that_stops_sending_is_dropped_after_the_timeout(relay_settings, monkeypatch):
    monkeypatch.setattr(egress, "RELAY_READ_TIMEOUT", 0.5)
    server = ThreadingHTTPServer(("127.0.0.1", 0), egress.relay_handler(relay_settings))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        connection = socket.create_connection(("127.0.0.1", server.server_port), timeout=5)
        connection.sendall(b"POST /relay HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer " + b"r" * 40 + b'\r\nContent-Length: 100\r\n\r\n{"type"')
        started = utc_now()
        answer = connection.recv(200)
        connection.close()
        # Closed by the server well before the client's own five seconds, with nothing relayed.
        assert answer == b"" and (utc_now() - started).total_seconds() < 4
    finally:
        server.shutdown()


@pytest.mark.parametrize("content_type", ["application/json", "application/JSON; charset=utf-8", "Application/Problem+Json"])
def test_a_json_answer_is_read_whatever_the_media_type_case(content_type):
    assert egress.json_body(b'{"ok": true}', content_type) == {"ok": True}


@pytest.mark.parametrize(
    ("body", "content_type"), [(b'{"ok": true}', "text/html"), (b"", "application/json"), (b"not json", "application/json"), (b"{}", None)]
)
def test_anything_else_is_no_json_answer(body, content_type):
    assert egress.json_body(body, content_type) is None


# The transaction helper -------------------------------------------------------------------------------------------------------


def test_a_transaction_interrupted_by_a_base_exception_is_rolled_back(app):
    with app.app_context():
        with pytest.raises(KeyboardInterrupt), transaction():
            get_db().execute("UPDATE users SET name = 'interrupted' WHERE id = 1")
            raise KeyboardInterrupt
        assert get_db().in_transaction is False
        assert get_db().execute("SELECT name FROM users WHERE id = 1").fetchone()[0] != "interrupted"
        # The connection is usable at once: the next transaction starts cleanly.
        with transaction():
            get_db().execute("SELECT 1")


def test_a_sample_job_on_a_cancelled_case_is_not_authorized(app, autopsy_case, database, user_ids):
    from socify.autopsy_worker import job_authorized

    job = {"case_id": autopsy_case, "created_by": user_ids["analyst"], "kind": "sample", "parameters": "{}"}
    with app.test_request_context():
        assert job_authorized(job) is True
        database.execute("UPDATE incident_cases SET status = 'cancelled' WHERE id = ?", (autopsy_case,))
        assert job_authorized(job) is False
