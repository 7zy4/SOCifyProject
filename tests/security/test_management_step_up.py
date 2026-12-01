"""Changes that hand out or take away management are confirmed with the acting person's password:
promoting a member to manager or administrator, switching a manager off, and an administrator's MFA reset.
A request without a password learns that one is needed and is not counted as a guess; a wrong one is."""

from tests.conftest import DEMO_LOGIN_VALUE

WRONG = "Wrong-Sample-Value-2026!"  # noqa: S105  # pragma: allowlist secret - synthetic value


def _failed_checks(database) -> int:
    return int(database.execute("SELECT COUNT(*) FROM login_attempts WHERE succeeded = 0").fetchone()[0])


def _code(answer):
    return answer.status_code, answer.json["error"]["code"]


def _another_manager(database, email: str) -> int:
    return int(
        database.execute(
            "INSERT INTO users(email, password_hash, name, role, team, workspace_id, created_at, password_changed_at, is_active) "
            "VALUES (?, 'x', 'Another Manager', 'soc_manager', 'SOC', 1, '2026-11-27T00:00:00Z', '2026-11-27T00:00:00Z', 1)",
            (email,),
        ).lastrowid
    )


def test_promoting_a_member_to_manager_needs_the_managers_password(client, database, login_as, user_ids):
    login_as("soc_manager")
    path = f"/api/team/members/{user_ids['analyst']}"
    before = _failed_checks(database)
    assert _code(client.patch(path, json={"role": "soc_manager"})) == (403, "REAUTHENTICATION_REQUIRED")
    assert _failed_checks(database) == before
    assert _code(client.patch(path, json={"role": "soc_manager", "current_password": WRONG})) == (403, "REAUTHENTICATION_REQUIRED")
    assert _failed_checks(database) == before + 1
    assert database.execute("SELECT role FROM users WHERE id = ?", (user_ids["analyst"],)).fetchone()[0] == "analyst"
    assert client.patch(path, json={"role": "soc_manager", "current_password": DEMO_LOGIN_VALUE}).status_code == 200
    assert database.execute("SELECT role FROM users WHERE id = ?", (user_ids["analyst"],)).fetchone()[0] == "soc_manager"
    # A change that hands out no management needs no password.
    assert client.patch(f"/api/team/members/{user_ids['auditor']}", json={"role": "reviewer"}).status_code == 200


def test_switching_a_manager_off_needs_the_password_on_both_pages(client, database, login_as, user_ids):
    second = _another_manager(database, "second-manager@socify.local")
    login_as("soc_manager")
    path = f"/api/team/members/{second}/deactivate"
    assert _code(client.post(path, json={"reason": "Leaving the team"})) == (403, "REAUTHENTICATION_REQUIRED")
    assert database.execute("SELECT is_active FROM users WHERE id = ?", (second,)).fetchone()[0] == 1
    assert client.post(path, json={"reason": "Leaving the team", "current_password": DEMO_LOGIN_VALUE}).status_code == 200
    third = _another_manager(database, "third-manager@socify.local")
    login_as("admin")
    target = f"/api/admin/users/{third}"
    assert _code(client.patch(target, json={"is_active": False})) == (403, "REAUTHENTICATION_REQUIRED")
    assert _code(client.patch(f"/api/admin/users/{user_ids['analyst']}", json={"role": "admin"})) == (403, "REAUTHENTICATION_REQUIRED")
    assert database.execute("SELECT role FROM users WHERE id = ?", (user_ids["analyst"],)).fetchone()[0] == "analyst"
    assert client.patch(target, json={"is_active": False, "current_password": DEMO_LOGIN_VALUE}).status_code == 200
    assert client.patch(f"/api/admin/users/{user_ids['analyst']}", json={"role": "admin", "current_password": DEMO_LOGIN_VALUE}).status_code == 200
    # Demoting or switching off a member who manages nothing needs no password.
    assert client.patch(f"/api/admin/users/{user_ids['auditor']}", json={"role": "reviewer"}).status_code == 200


def test_an_administrator_mfa_reset_needs_the_administrators_password(client, database, login_as, user_ids):
    login_as("admin")
    path = f"/api/admin/users/{user_ids['analyst']}/mfa"
    before = _failed_checks(database)
    assert _code(client.delete(path, json={"reason": "Verified recovery request"})) == (403, "REAUTHENTICATION_REQUIRED")
    assert _failed_checks(database) == before
    assert _code(client.delete(path, json={"reason": "Verified recovery request", "current_password": WRONG})) == (403, "REAUTHENTICATION_REQUIRED")
    assert client.delete(path, json={"reason": "Verified recovery request", "current_password": DEMO_LOGIN_VALUE}).status_code == 204
