"""Log-source ingest keys and pulls: key rotation, disabling and pull guards.
A rotated key replaces the old one at once, a disabled source accepts nothing,
another team cannot rotate a source, and a pull is refused before any request leaves unless the source is an active
HTTP source on the operator's allowlist."""

import sqlite3

import pytest

from scripts.bootstrap_team import create_manager
from tests.conftest import issue_session

EVENTS = {"events": [{"title": "Repeated failed sign-in", "hostname": "WS-12", "source_ip": "198.51.100.7"}]}


def _source(client, login_as, **extra):
    login_as("soc_manager")
    body = {"name": "Gateway syslog", "type": "http", "endpoint": "https://siem.corp.example/api/events", "generate_ingest_key": True, **extra}
    created = client.post("/api/sources", json=body)
    assert created.status_code == 201, created.json
    return created.json


def _push(client, source_id, key):
    return client.post(f"/api/sources/{source_id}/ingest", headers={"X-SOCify-Source-Key": key}, json=EVENTS)


def test_a_rotated_key_replaces_the_old_one_at_once(client, login_as, database):
    source = _source(client, login_as)
    first = source["ingest_key"]
    assert _push(client, source["id"], first).status_code == 201
    login_as("soc_manager")
    rotated = client.post(f"/api/sources/{source['id']}/rotate-key")
    assert rotated.status_code == 200 and rotated.json["ingest_key"] != first
    assert _push(client, source["id"], first).status_code == 401
    assert _push(client, source["id"], rotated.json["ingest_key"]).status_code == 201
    stored = database.execute("SELECT ingest_token_hash FROM event_sources WHERE id = ?", (source["id"],)).fetchone()[0]
    assert rotated.json["ingest_key"] not in stored
    assert database.execute("SELECT COUNT(*) FROM security_audit_logs WHERE action = 'rotate_key' AND resource_type = 'source'").fetchone()[0] == 1


def test_a_disabled_source_accepts_nothing_and_cannot_be_pulled(client, login_as):
    source = _source(client, login_as)
    login_as("soc_manager")
    assert client.delete(f"/api/sources/{source['id']}").status_code in {200, 204}
    assert _push(client, source["id"], source["ingest_key"]).status_code == 401
    login_as("soc_manager")
    refused = client.post(f"/api/sources/{source['id']}/pull", json={})
    assert (refused.status_code, refused.json["error"]["code"]) == (409, "SOURCE_DISABLED")


def test_another_team_cannot_rotate_disable_or_pull_a_source(app, client, login_as):
    source = _source(client, login_as)
    manager = create_manager(app, "lead@other-team.test", "Other Lead", "Other team", "A-long-unique-pass-2026!")  # pragma: allowlist secret
    connection = sqlite3.connect(str(app.config["DATABASE"]))
    try:
        workspace = connection.execute("SELECT workspace_id FROM users WHERE id = ?", (manager,)).fetchone()[0]
    finally:
        connection.close()
    with client.session_transaction() as state:
        state.update(user_id=manager, workspace_id=workspace, user_role="soc_manager", session_id=issue_session(app, manager, workspace))
    for method, path in (("post", "rotate-key"), ("delete", ""), ("post", "pull")):
        answer = getattr(client, method)(f"/api/sources/{source['id']}" + (f"/{path}" if path else ""), json={})
        assert (answer.status_code, answer.json["error"]["code"]) == (404, "SOURCE_NOT_FOUND"), path


@pytest.mark.parametrize(
    ("extra", "allowlist", "status", "code"),
    [
        ({"type": "syslog"}, "siem.corp.example", 422, "SOURCE_PULL_UNSUPPORTED"),
        ({}, "", 422, "SOURCE_ALLOWLIST_REQUIRED"),
        ({}, "other.example", 422, "UNSAFE_SOURCE_ENDPOINT"),
    ],
)
def test_a_pull_is_refused_before_any_request_leaves(client, login_as, monkeypatch, extra, allowlist, status, code):
    from socify import sources

    def no_network(*_args, **_kwargs):
        raise AssertionError("a refused pull must not reach the network")

    monkeypatch.setattr(sources, "_fetch_remote_events_bytes", no_network)
    monkeypatch.setenv("SOCIFY_SOURCE_ALLOWLIST", allowlist)
    source = _source(client, login_as, **extra)
    login_as("soc_manager")
    answer = client.post(f"/api/sources/{source['id']}/pull", json={})
    assert (answer.status_code, answer.json["error"]["code"]) == (status, code)


def test_a_case_named_for_a_push_is_read_as_ascii_digits_only(client, login_as):
    source = _source(client, login_as)
    for value in ("١", "²", "1e3"):
        answer = client.post(f"/api/sources/{source['id']}/ingest?case_id={value}", headers={"X-SOCify-Source-Key": source["ingest_key"]}, json=EVENTS)
        assert (answer.status_code, answer.json["error"]["code"]) == (422, "INVALID_CASE"), value
