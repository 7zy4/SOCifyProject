"""MSSP isolation: a provider's staff reach a client team only through an active grant, see only that team while acting
there, and lose access the moment the grant is revoked; linked accounts cannot be used any other way."""

import sqlite3

import bcrypt
import pytest

from scripts.bootstrap_team import create_manager
from socify import mssp
from socify.db import get_db
from tests.conftest import issue_session

PASSWORD = "A-long-unique-pass-2026!"  # noqa: S105  # pragma: allowlist secret - synthetic test credential


def _sign_in(client, app, user_id, workspace, role):
    with client.session_transaction() as browser_session:
        browser_session.clear()
        browser_session["user_id"] = user_id
        browser_session["workspace_id"] = workspace
        browser_session["user_role"] = role
        browser_session["session_id"] = issue_session(app, user_id)


@pytest.fixture
def mssp_setup(app):
    provider_manager = create_manager(app, "lead@mssp.test", "MSSP Lead", "Provider SOC", PASSWORD)
    other_manager = create_manager(app, "lead@other-client.test", "Other Lead", "Other client", PASSWORD)
    connection = sqlite3.connect(str(app.config["DATABASE"]))
    try:
        provider = connection.execute("SELECT workspace_id FROM users WHERE id = ?", (provider_manager,)).fetchone()[0]
        other = connection.execute("SELECT workspace_id FROM users WHERE id = ?", (other_manager,)).fetchone()[0]
        encoded = bcrypt.hashpw(PASSWORD.encode(), bcrypt.gensalt(rounds=4)).decode()
        analyst = connection.execute(
            "INSERT INTO users(email, password_hash, name, role, team, workspace_id, created_at, password_changed_at, is_active) VALUES (?, ?, ?, 'l2_responder', 'Provider SOC', ?, '2026-11-27T00:00:00Z', '2026-11-27T00:00:00Z', 1)",
            ("analyst@mssp.test", encoded, "MSSP Analyst", provider),
        ).lastrowid
        connection.execute(
            "INSERT INTO incident_cases(reference, workspace_id, title, case_type, severity, priority, status, creator, created_at, updated_at, version) "
            "VALUES ('CASE-PROVIDER-1', ?, 'Provider internal case', 'incident', 'critical', 'high', 'open', ?, '2026-11-27T00:00:00Z', '2026-11-27T00:00:00Z', 1)",
            (provider, provider_manager),
        )
        connection.commit()
    finally:
        connection.close()
    with app.app_context():
        mssp.link(get_db(), provider, 1)
        get_db().commit()
    return {"provider": provider, "other": other, "manager": provider_manager, "analyst": analyst, "other_manager": other_manager}


def _grant(client, app, setup, role="l2_responder", tenant=1):
    _sign_in(client, app, setup["manager"], setup["provider"], "soc_manager")
    return client.post("/api/mssp/grants", json={"tenant_workspace_id": tenant, "user_id": setup["analyst"], "role": role})


def test_only_the_provider_manager_grants_and_only_to_linked_clients(app, client, login_as, mssp_setup):
    login_as("soc_manager")
    assert client.get("/api/mssp/grants").status_code == 403
    _sign_in(client, app, mssp_setup["analyst"], mssp_setup["provider"], "l2_responder")
    assert client.get("/api/mssp/grants").status_code == 403
    assert _grant(client, app, mssp_setup, tenant=mssp_setup["other"]).json["error"]["code"] == "TENANT_NOT_LINKED"
    assert client.post("/api/mssp/grants", json={"tenant_workspace_id": 1, "user_id": mssp_setup["analyst"], "role": "admin"}).status_code == 422
    view = client.get("/api/mssp/grants").json
    assert [item["workspace_id"] for item in view["tenants"]] == [1]
    created = _grant(client, app, mssp_setup)
    assert created.status_code == 201
    assert _grant(client, app, mssp_setup).json["error"]["code"] == "TENANT_GRANT_EXISTS"


def test_acting_in_a_client_shows_only_that_client_and_revoking_ends_it_at_once(app, client, mssp_setup, autopsy_case, database):
    _sign_in(client, app, mssp_setup["analyst"], mssp_setup["provider"], "l2_responder")
    assert client.post("/api/mssp/switch", json={"workspace_id": 1}).json["error"]["code"] == "TENANT_NOT_GRANTED"
    grant_id = _grant(client, app, mssp_setup).json["id"]
    _sign_in(client, app, mssp_setup["analyst"], mssp_setup["provider"], "l2_responder")
    context = client.get("/api/mssp/context").json
    assert context["acting"] is None and context["tenants"] == [{"workspace_id": 1, "name": context["tenants"][0]["name"], "role": "l2_responder"}]
    assert client.post("/api/mssp/switch", json={"workspace_id": mssp_setup["other"]}).status_code == 403
    switched = client.post("/api/mssp/switch", json={"workspace_id": 1})
    assert switched.status_code == 200
    acting = client.get("/api/mssp/context").json["acting"]
    assert acting["workspace_id"] == 1 and acting["role"] == "l2_responder"
    references = {item["reference"] for item in client.get("/api/cases?page_size=100").json["items"]}
    assert "CASE-PROVIDER-1" not in references
    members = client.get("/api/team").json["members"]
    assert any("(Provider SOC)" in member["name"] for member in members)
    assert all(member.get("email", "").endswith(("@socify.local", "@delegate.invalid")) for member in members)
    # The linked account cannot hold an API token that would outlive the grant.
    assert client.post("/api/tokens", json={"name": "Linked token", "scopes": ["cases:read"]}).status_code == 403
    with app.app_context():
        grant = get_db().execute("SELECT * FROM tenant_grants WHERE id = ?", (grant_id,)).fetchone()
        mssp.revoke(grant, mssp_setup["manager"])
        get_db().commit()
    assert client.get("/api/cases").status_code == 401
    _sign_in(client, app, mssp_setup["analyst"], mssp_setup["provider"], "l2_responder")
    assert client.post("/api/mssp/switch", json={"workspace_id": 1}).status_code == 403
    assert client.get("/api/mssp/overview").json["items"] == []
    audits = database.execute(
        "SELECT COUNT(*) FROM security_audit_logs WHERE resource_type = 'mssp_tenant' AND action IN ('grant', 'revoke') AND workspace_id = 1"
    ).fetchone()[0]
    assert audits == 2


def test_return_home_and_command_view_cover_only_granted_clients(app, client, mssp_setup, autopsy_case):
    _grant(client, app, mssp_setup)
    _sign_in(client, app, mssp_setup["analyst"], mssp_setup["provider"], "l2_responder")
    overview = client.get("/api/mssp/overview").json["items"]
    assert [item["workspace_id"] for item in overview] == [1] and overview[0]["open_cases"] >= 1
    assert all(case["reference"] != "CASE-PROVIDER-1" for case in overview[0]["top_cases"])
    client.post("/api/mssp/switch", json={"workspace_id": 1})
    assert client.post("/api/mssp/return").status_code == 200
    assert client.get("/api/mssp/context").json["acting"] is None
    assert client.post("/api/mssp/return").json["error"]["code"] == "NOT_ACTING"


def test_a_linked_account_cannot_be_used_without_its_owner_session(app, client, mssp_setup):
    _grant(client, app, mssp_setup)
    with app.app_context():
        delegate = get_db().execute("SELECT id, email FROM users WHERE delegate_of = ?", (mssp_setup["analyst"],)).fetchone()
    assert delegate["email"].endswith("@delegate.invalid")
    # A session for the linked account that its owner did not start is refused.
    _sign_in(client, app, delegate["id"], 1, "l2_responder")
    assert client.get("/api/cases").status_code == 401
    # It has no usable password, and password sign-in refuses linked accounts outright.
    with client.session_transaction() as browser_session:
        browser_session.clear()
    assert client.get("/api/auth/csrf").status_code == 200
    answer = client.post("/api/auth/login", json={"email": delegate["email"], "password": PASSWORD})
    assert answer.status_code in {401, 403}
