"""MSSP: one provider team serving several client teams, each still a separate team (workspace).

The operator links a client team to a provider team (``python -m scripts.mssp link``); nobody can do that from the
web. The provider's manager then grants a member of the provider team a role in a linked client team. A grant creates
a linked account inside the client team: a real member of that team, visible in its member list, with no password.
Switching to a client moves the session onto that account, so every existing team-scoped query, case scope and
permission applies unchanged and nothing from another team is reachable. The linked account works only inside a
session started by its owner while the grant is active: it cannot sign in, cannot hold API tokens, and revoking the
grant deactivates it and ends its sessions at once. Nothing it does may outlive the grant: it issues no invitations and
changes no native member's role or activation, nor the team's role policy (socify.teams.delegate_persistence_refused),
and revoking withdraws any unused invitation it issued before that rule. A credential event on its owner (password
change, MFA removal or reset, role change, deactivation) ends its sessions too (socify.auth.end_person_sessions).

The command view shows the provider's member, for each client they hold a grant for, counts that need attention:
open and critical cases, missed response deadlines, regulatory deadlines and the load per analyst.
"""

import hashlib
import json
import secrets
import sqlite3
from typing import Any

import bcrypt
from flask import Blueprint, jsonify, request, session

from .audit import record_audit
from .case_states import SQL_NO_NEW_WORK
from .db import get_db, inserted_id, transaction
from .security import actor_id, current_user, error_response, login_required, require_permission
from .timeutils import iso_now

mssp_api = Blueprint("mssp", __name__)

MANAGER_ROLES = {"soc_manager", "admin"}
GRANT_ROLES = ("soc_manager", "l2_responder", "l1_analyst", "investigator", "reviewer", "auditor")

SCHEMA = """
CREATE TABLE IF NOT EXISTS mssp_tenants (
    provider_workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
    tenant_workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
    linked_at TEXT NOT NULL,
    PRIMARY KEY (provider_workspace_id, tenant_workspace_id),
    CHECK (provider_workspace_id != tenant_workspace_id)
);
CREATE TABLE IF NOT EXISTS tenant_grants (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    provider_workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
    tenant_workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
    user_id INTEGER NOT NULL REFERENCES users(id),
    delegate_user_id INTEGER NOT NULL REFERENCES users(id),
    role TEXT NOT NULL,
    granted_by INTEGER NOT NULL REFERENCES users(id),
    granted_at TEXT NOT NULL,
    revoked_by INTEGER REFERENCES users(id),
    revoked_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_tenant_grant_active ON tenant_grants(user_id, tenant_workspace_id) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_tenant_grant_delegate ON tenant_grants(delegate_user_id)
"""


def migrate(connection: sqlite3.Connection) -> None:
    for statement in SCHEMA.split(";"):
        if statement.strip():
            connection.execute(statement)
    if "delegate_of" not in {row[1] for row in connection.execute("PRAGMA table_info(users)")}:
        connection.execute("ALTER TABLE users ADD COLUMN delegate_of INTEGER REFERENCES users(id)")
    # A linked account re-granted with another role once kept its first role in the membership; the account's role
    # (set from the grant) is the one in force.
    connection.execute(
        "UPDATE workspace_memberships SET role = (SELECT u.role FROM users u WHERE u.id = workspace_memberships.user_id) "
        "WHERE EXISTS (SELECT 1 FROM users u WHERE u.id = workspace_memberships.user_id AND u.workspace_id = workspace_memberships.workspace_id "
        "AND u.delegate_of IS NOT NULL AND u.role != workspace_memberships.role)"
    )
    # A linked account carries its owner's own name; the provider is shown beside it, never inside it. Accounts created
    # before this rule had " (<provider>)" appended to every name field.
    connection.execute(
        "UPDATE users SET name = (SELECT o.name FROM users o WHERE o.id = users.delegate_of), "
        "name_ar = (SELECT o.name_ar FROM users o WHERE o.id = users.delegate_of), "
        "name_en = (SELECT o.name_en FROM users o WHERE o.id = users.delegate_of) "
        "WHERE delegate_of IS NOT NULL AND EXISTS (SELECT 1 FROM users o WHERE o.id = users.delegate_of AND "
        "(o.name IS NOT users.name OR o.name_ar IS NOT users.name_ar OR o.name_en IS NOT users.name_en))"
    )
    # Linked accounts once could invite members; an unused invitation from one would create a permanent member of the
    # client team after the grant ends. Linked accounts no longer invite, so every such invitation still open is withdrawn,
    # recorded in the client team it was for.
    for row in connection.execute(
        "SELECT u.id, u.workspace_id FROM users u WHERE u.delegate_of IS NOT NULL "
        "AND EXISTS (SELECT 1 FROM team_invitations i WHERE i.created_by = u.id AND i.consumed_at IS NULL)"
    ).fetchall():
        withdrawn = withdraw_delegate_invitations(int(row[0]), connection)
        record_audit(
            connection, "withdraw", "team_invitation", row[0], details={"invitations_withdrawn": withdrawn, "origin": "upgrade"}, workspace=int(row[1])
        )


def link(connection: sqlite3.Connection, provider: int, tenant: int) -> None:
    """Operator action: let a provider team serve a client team (both must exist and be active)."""
    for workspace in (provider, tenant):
        if not connection.execute("SELECT 1 FROM workspaces WHERE id = ? AND is_active = 1", (workspace,)).fetchone():
            raise ValueError(f"team {workspace} does not exist or is inactive")
    if provider == tenant:
        raise ValueError("a team cannot serve itself")
    connection.execute(
        "INSERT OR IGNORE INTO mssp_tenants(provider_workspace_id, tenant_workspace_id, linked_at) VALUES (?, ?, ?)", (provider, tenant, iso_now())
    )
    record_audit(connection, "link", "mssp_tenant", tenant, details={"provider_workspace_id": provider}, workspace=provider)


# Sessions ----------------------------------------------------------------------------------------------------------


def grant_active(delegate_user_id: int, owner: int) -> bool:
    """Whether a linked account is backed now: its owner's home account is active, the client is still linked to the
    provider, and a grant from that owner to this account has not been revoked."""
    return (
        get_db()
        .execute(
            "SELECT 1 FROM tenant_grants g JOIN users home ON home.id = g.user_id AND home.is_active = 1 AND home.delegate_of IS NULL "
            "JOIN mssp_tenants t ON t.provider_workspace_id = g.provider_workspace_id AND t.tenant_workspace_id = g.tenant_workspace_id "
            "WHERE g.delegate_user_id = ? AND g.user_id = ? AND g.revoked_at IS NULL",
            (delegate_user_id, owner),
        )
        .fetchone()
        is not None
    )


def delegate_allowed(user_row: Any) -> bool:
    """Whether a linked account may act now: its owner started this session and the grant is still active."""
    owner = user_row["delegate_of"]
    if owner is None:
        return True
    if session.get("mssp_home") != owner:
        return False
    return grant_active(int(user_row["id"]), int(owner))


def affiliations(user_ids: list[int]) -> dict[int, str]:
    """For each linked account among ``user_ids``, the name of the provider team it acts for (its latest grant)."""
    if not user_ids:
        return {}
    marks = ",".join("?" for _ in user_ids)
    rows = get_db().execute(
        f"SELECT g.delegate_user_id, w.name FROM tenant_grants g JOIN workspaces w ON w.id = g.provider_workspace_id "
        f"WHERE g.delegate_user_id IN ({marks}) AND g.id = (SELECT MAX(x.id) FROM tenant_grants x WHERE x.delegate_user_id = g.delegate_user_id)",
        list(user_ids),
    )
    return {int(row["delegate_user_id"]): row["name"] for row in rows}


def _home_id(user: dict[str, Any]) -> int:
    return int(user.get("delegate_of") or user["id"])


def _workspace_of(user_id: int) -> int:
    return int(get_db().execute("SELECT workspace_id FROM users WHERE id = ?", (user_id,)).fetchone()["workspace_id"])


def _switch_session(target_user_id: int, home: int | None) -> None:
    """End this session and start one for ``target_user_id``; ``home`` marks a linked-account session. The request's
    cached principal is dropped with the old session (``_start_session``), so nothing later in this request acts, or is
    recorded, as the account that was left."""
    from .auth import _start_session

    raw = session.get("session_id")
    if isinstance(raw, str):
        get_db().execute(
            "UPDATE auth_sessions SET revoked_at = ?, revoked_reason = 'switched' WHERE session_hash = ? AND revoked_at IS NULL",
            (iso_now(), hashlib.sha256(raw.encode()).hexdigest()),
        )
    row = get_db().execute("SELECT id, email, name, workspace_id, role FROM users WHERE id = ? AND is_active = 1", (target_user_id,)).fetchone()
    if row is None:
        raise PermissionError("account unavailable")
    _start_session(row)
    if home is not None:
        session["mssp_home"] = home


def _grants_for(home: int) -> list[sqlite3.Row]:
    return (
        get_db()
        .execute(
            "SELECT g.*, w.name AS tenant_name FROM tenant_grants g JOIN workspaces w ON w.id = g.tenant_workspace_id AND w.is_active = 1 "
            "JOIN mssp_tenants t ON t.provider_workspace_id = g.provider_workspace_id AND t.tenant_workspace_id = g.tenant_workspace_id "
            "WHERE g.user_id = ? AND g.revoked_at IS NULL ORDER BY w.name",
            (home,),
        )
        .fetchall()
    )


def _provider_manager(user: dict[str, Any]) -> bool:
    if user.get("delegate_of") or user.get("role") not in MANAGER_ROLES:
        return False
    return get_db().execute("SELECT 1 FROM mssp_tenants WHERE provider_workspace_id = ? LIMIT 1", (user["workspace_id"],)).fetchone() is not None


@mssp_api.get("/api/mssp/context")
@login_required
def context():
    """Where this person works now, and the client teams they may switch to."""
    user = current_user() or {}
    home = (
        get_db()
        .execute("SELECT u.id, u.workspace_id, w.name FROM users u JOIN workspaces w ON w.id = u.workspace_id WHERE u.id = ?", (_home_id(user),))
        .fetchone()
    )
    acting = None
    if user.get("delegate_of"):
        workspace = get_db().execute("SELECT name FROM workspaces WHERE id = ?", (user["workspace_id"],)).fetchone()
        acting = {"workspace_id": user["workspace_id"], "name": workspace["name"], "role": user["role"]}
    return jsonify(
        {
            "home": {"workspace_id": home["workspace_id"], "name": home["name"]},
            "acting": acting,
            "tenants": [{"workspace_id": row["tenant_workspace_id"], "name": row["tenant_name"], "role": row["role"]} for row in _grants_for(int(home["id"]))],
            "can_manage": _provider_manager(user),
        }
    )


@mssp_api.post("/api/mssp/switch")
@login_required
def switch():
    """Act in a client team through this person's linked account there (an active grant is required)."""
    user = current_user() or {}
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or set(data) != {"workspace_id"} or type(data["workspace_id"]) is not int:
        return error_response("INVALID_TENANT_SWITCH", "حدد الفريق العميل", 422)
    home = _home_id(user)
    home_workspace = _workspace_of(home)
    grant = next((row for row in _grants_for(home) if row["tenant_workspace_id"] == data["workspace_id"]), None)
    if grant is None:
        # A refused switch is the operator's own business: recorded in their home team only, never in the client asked
        # for nor in a client they are acting in now.
        with transaction():
            record_audit(get_db(), "switch", "mssp_tenant", data["workspace_id"], "denied", {"home_user_id": home}, actor=home, workspace=home_workspace)
        return error_response("TENANT_NOT_GRANTED", "لا تملك صلاحية العمل لدى هذا العميل", 403)
    left = int(user["workspace_id"]) if user.get("delegate_of") and int(user["workspace_id"]) != int(grant["tenant_workspace_id"]) else None
    with transaction():
        _switch_session(int(grant["delegate_user_id"]), home)
        if left is not None:
            # Moving straight from one client to another: the client left sees its linked account leave, and nothing
            # about the client it went to.
            record_audit(get_db(), "leave", "mssp_tenant", left, details={"home_user_id": home}, actor=home, workspace=left)
        details = {"home_user_id": home, "grant_id": grant["id"]}
        for workspace in (int(grant["provider_workspace_id"]), int(grant["tenant_workspace_id"])):
            record_audit(get_db(), "switch", "mssp_tenant", grant["tenant_workspace_id"], details=details, actor=home, workspace=workspace)
    return jsonify({"acting": {"workspace_id": grant["tenant_workspace_id"], "name": grant["tenant_name"], "role": grant["role"]}})


@mssp_api.post("/api/mssp/return")
@login_required
def return_home():
    user = current_user() or {}
    if not user.get("delegate_of"):
        return error_response("NOT_ACTING", "أنت في فريقك", 409)
    home = int(user["delegate_of"])
    client = int(user["workspace_id"])
    with transaction():
        _switch_session(home, None)
        # Both teams see the session end: the provider its member's return, the client its linked account leaving.
        for workspace in (_workspace_of(home), client):
            record_audit(get_db(), "return", "mssp_tenant", client, details={"home_user_id": home}, actor=home, workspace=workspace)
    return jsonify({"acting": None})


# Command view ------------------------------------------------------------------------------------------------------


def delegate_principal(grant: sqlite3.Row) -> dict[str, Any]:
    """The grant's linked account as the client team sees it: its id, the client team, the granted role and that team's
    policy for the role. Every count shown for the client is computed as this account would see it after switching."""
    principal: dict[str, Any] = {"id": int(grant["delegate_user_id"]), "workspace_id": int(grant["tenant_workspace_id"]), "role": grant["role"]}
    policy = (
        get_db()
        .execute("SELECT permissions FROM team_role_permissions WHERE workspace_id = ? AND role = ?", (principal["workspace_id"], principal["role"]))
        .fetchone()
    )
    if policy:
        principal["role_permissions"] = json.loads(policy["permissions"])
    return principal


def tenant_overview(viewer: dict[str, Any]) -> dict[str, Any]:
    """Counts that need attention in one client team, limited to what ``viewer`` (the linked account) may read there:
    nothing without ``cases.read``, and only the cases it is a member of unless its role sees the whole team."""
    from .compliance import AUTO_SEVERITIES, _state, _virtual, deadlines, gate_history, settings
    from .operational import case_scope
    from .security import has_permission

    if not has_permission(viewer, "cases.read"):
        return {"case_access": "none"}
    workspace = int(viewer["workspace_id"])
    scope, scope_args = case_scope(viewer)
    now = iso_now()
    open_cases = (
        get_db()
        .execute(
            "SELECT c.* FROM incident_cases c WHERE c.workspace_id = ? AND c.archived_at IS NULL "
            f"AND c.status NOT IN {SQL_NO_NEW_WORK}{scope} ORDER BY c.id DESC LIMIT 500",  # nosec B608  # scope is fixed SQL with bound values
            (workspace, *scope_args),
        )
        .fetchall()
    )
    team = settings(workspace)
    regulatory = {"overdue": 0, "due_soon": 0}
    for case in open_cases:
        state = _state(case["id"])
        if state is None and (not team["regulators"] or case["severity"] not in AUTO_SEVERITIES):
            continue
        current: Any = state or _virtual(case)
        if current["regulators"] == "[]":
            continue
        for item in deadlines(case, current, gate_history(case["id"])):
            if item["status"] in regulatory:
                regulatory[item["status"]] += 1
    load: dict[str, int] = {}
    for row in get_db().execute(
        "SELECT socify_user_name(u.name,u.name_ar,u.name_en) AS name, COUNT(*) AS total FROM incident_cases c JOIN users u ON u.id = c.assignee "
        f"WHERE c.workspace_id = ? AND c.archived_at IS NULL AND c.status NOT IN {SQL_NO_NEW_WORK}{scope} "  # nosec B608  # fixed SQL
        "GROUP BY u.id ORDER BY total DESC LIMIT 5",
        (workspace, *scope_args),
    ):
        load[row["name"]] = row["total"]
    critical = [
        {"reference": case["reference"], "title": case["title"], "title_en": case["title_en"], "severity": case["severity"], "status": case["status"]}
        for case in open_cases
        if case["severity"] in {"critical", "high"}
    ][:5]
    return {
        # "team": every open case in the client team; "member": only the cases this account is a member of.
        "case_access": "member" if scope else "team",
        "open_cases": len(open_cases),
        "critical_cases": sum(1 for case in open_cases if case["severity"] == "critical"),
        "high_cases": sum(1 for case in open_cases if case["severity"] == "high"),
        "response_overdue": sum(1 for case in open_cases if case["sla_due_at"] and case["sla_due_at"] < now),
        "regulatory": regulatory,
        "load": load,
        "top_cases": critical,
    }


@mssp_api.get("/api/mssp/overview")
@login_required
def overview():
    user = current_user() or {}
    grants = _grants_for(_home_id(user))
    return jsonify(
        {
            "items": [
                {
                    "workspace_id": row["tenant_workspace_id"],
                    "name": row["tenant_name"],
                    "role": row["role"],
                    **tenant_overview(delegate_principal(row)),
                }
                for row in grants
            ],
            "generated_at": iso_now(),
        }
    )


# Grants (the provider's manager) -------------------------------------------------------------------------------------


@mssp_api.get("/api/mssp/grants")
@require_permission("users.read")
def grants_view():
    user = current_user() or {}
    if not _provider_manager(user):
        return error_response("PERMISSION_DENIED", "إدارة العملاء لمدير الأمن السيبراني في الفريق المزود", 403)
    tenants = (
        get_db()
        .execute(
            "SELECT t.tenant_workspace_id, w.name FROM mssp_tenants t JOIN workspaces w ON w.id = t.tenant_workspace_id WHERE t.provider_workspace_id = ? ORDER BY w.name",
            (user["workspace_id"],),
        )
        .fetchall()
    )
    grants = (
        get_db()
        .execute(
            "SELECT g.id, g.tenant_workspace_id, g.role, g.granted_at, g.user_id, socify_user_name(u.name,u.name_ar,u.name_en) AS user_name FROM tenant_grants g "
            "JOIN users u ON u.id = g.user_id WHERE g.provider_workspace_id = ? AND g.revoked_at IS NULL ORDER BY g.granted_at",
            (user["workspace_id"],),
        )
        .fetchall()
    )
    members = (
        get_db()
        .execute(
            "SELECT id, socify_user_name(name,name_ar,name_en) AS name FROM users WHERE workspace_id = ? AND is_active = 1 AND delegate_of IS NULL ORDER BY name",
            (user["workspace_id"],),
        )
        .fetchall()
    )
    return jsonify(
        {
            "tenants": [{"workspace_id": row["tenant_workspace_id"], "name": row["name"]} for row in tenants],
            "grants": [dict(row) for row in grants],
            "members": [dict(row) for row in members],
            "roles": list(GRANT_ROLES),
        }
    )


@mssp_api.post("/api/mssp/grants")
@require_permission("users.read")
def grant_create():
    """Give a provider team member a role in a linked client team, through a linked account there."""
    user = current_user() or {}
    if not _provider_manager(user):
        return error_response("PERMISSION_DENIED", "إدارة العملاء لمدير الأمن السيبراني في الفريق المزود", 403)
    data = request.get_json(silent=True)
    if (
        not isinstance(data, dict)
        or set(data) != {"tenant_workspace_id", "user_id", "role"}
        or type(data["tenant_workspace_id"]) is not int
        or type(data["user_id"]) is not int
        or not isinstance(data["role"], str)
        or data["role"] not in GRANT_ROLES
    ):
        return error_response("INVALID_TENANT_GRANT", "حدد العميل والعضو والدور", 422)
    provider = int(user["workspace_id"])
    with transaction():
        if (
            not get_db()
            .execute("SELECT 1 FROM mssp_tenants WHERE provider_workspace_id = ? AND tenant_workspace_id = ?", (provider, data["tenant_workspace_id"]))
            .fetchone()
        ):
            return error_response("TENANT_NOT_LINKED", "هذا الفريق ليس عميلًا لفريقك", 404)
        member = (
            get_db()
            .execute(
                "SELECT id, email, name, name_ar, name_en FROM users WHERE id = ? AND workspace_id = ? AND is_active = 1 AND delegate_of IS NULL",
                (data["user_id"], provider),
            )
            .fetchone()
        )
        if member is None:
            return error_response("MEMBER_NOT_FOUND", "العضو ليس في فريقك", 404)
        if (
            get_db()
            .execute(
                "SELECT 1 FROM tenant_grants WHERE user_id = ? AND tenant_workspace_id = ? AND revoked_at IS NULL", (member["id"], data["tenant_workspace_id"])
            )
            .fetchone()
        ):
            return error_response("TENANT_GRANT_EXISTS", "لهذا العضو صلاحية قائمة لدى العميل؛ ألغها ثم امنح الدور الجديد", 409)
        delegate = _delegate(member, data["tenant_workspace_id"], data["role"])
        grant_id = inserted_id(
            get_db().execute(
                "INSERT INTO tenant_grants(provider_workspace_id, tenant_workspace_id, user_id, delegate_user_id, role, granted_by, granted_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (provider, data["tenant_workspace_id"], member["id"], delegate, data["role"], actor_id(), iso_now()),
            )
        )
        details = {"grant_id": grant_id, "user_id": member["id"], "role": data["role"], "provider_workspace_id": provider}
        record_audit(get_db(), "grant", "mssp_tenant", data["tenant_workspace_id"], details=details)
        record_audit(get_db(), "grant", "mssp_tenant", data["tenant_workspace_id"], details=details, workspace=data["tenant_workspace_id"])
    return jsonify({"id": grant_id}), 201


def _delegate(member: sqlite3.Row, tenant: int, role: str) -> int:
    """The member's linked account in the client team, reused if they had one, with an unusable password."""
    existing = get_db().execute("SELECT id FROM users WHERE delegate_of = ? AND workspace_id = ?", (member["id"], tenant)).fetchone()
    unusable = bcrypt.hashpw(secrets.token_bytes(48), bcrypt.gensalt(rounds=12)).decode()
    # The person's own name; the provider is shown beside it from the grant (``affiliations``), never appended to it.
    names = (member["name"], member["name_ar"], member["name_en"])
    if existing:
        identifier = int(existing["id"])
        get_db().execute(
            "UPDATE users SET role = ?, is_active = 1, password_hash = ?, name = ?, name_ar = ?, name_en = ? WHERE id = ?",
            (role, unusable, *names, identifier),
        )
    else:
        team = get_db().execute("SELECT name FROM workspaces WHERE id = ?", (tenant,)).fetchone()["name"]
        # Not an address anyone can receive mail at (.invalid is reserved); it only keeps the email column unique.
        email = f"mssp-{member['id']}-{tenant}-{secrets.token_hex(4)}@delegate.invalid"
        identifier = inserted_id(
            get_db().execute(
                "INSERT INTO users(email, password_hash, name, name_ar, name_en, role, team, workspace_id, created_at, password_changed_at, is_active, delegate_of) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)",
                (email, unusable, *names, role, team, tenant, iso_now(), iso_now(), member["id"]),
            )
        )
    # The membership carries the same role as the account, also when a reused account is granted a different one.
    get_db().execute(
        "INSERT INTO workspace_memberships(workspace_id, user_id, role, created_at) VALUES (?, ?, ?, ?) "
        "ON CONFLICT(workspace_id, user_id) DO UPDATE SET role = excluded.role",
        (tenant, identifier, role, iso_now()),
    )
    return identifier


@mssp_api.delete("/api/mssp/grants/<int:grant_id>")
@require_permission("users.read")
def grant_revoke(grant_id: int):
    user = current_user() or {}
    if not _provider_manager(user):
        return error_response("PERMISSION_DENIED", "إدارة العملاء لمدير الأمن السيبراني في الفريق المزود", 403)
    with transaction():
        grant = (
            get_db()
            .execute("SELECT * FROM tenant_grants WHERE id = ? AND provider_workspace_id = ? AND revoked_at IS NULL", (grant_id, user["workspace_id"]))
            .fetchone()
        )
        if grant is None:
            return error_response("TENANT_GRANT_NOT_FOUND", "الصلاحية غير موجودة", 404)
        open_work = revoke(grant, actor_id())
    return jsonify({"revoked": True, "open_work": open_work})


def withdraw_delegate_invitations(delegate_user_id: int, connection: sqlite3.Connection | None = None) -> int:
    """Delete the unused team invitations a linked account issued: whatever it set up must end with its grant, and an
    invitation would otherwise create a permanent member of the client team after the grant is gone. Linked accounts
    can no longer issue invitations (socify.teams.delegate_persistence_refused); this clears any issued before."""
    database = connection or get_db()
    return int(database.execute("DELETE FROM team_invitations WHERE created_by = ? AND consumed_at IS NULL", (delegate_user_id,)).rowcount)


def revoke(grant: sqlite3.Row, actor: int | None, *, origin: str = "provider", reason: str | None = None) -> dict[str, int]:
    """End a grant now: the linked account is deactivated and every session it has is ended, recorded in both teams.

    ``origin`` says who ended it: the provider's manager ("provider"), the provider deactivating the member themselves
    ("member_deactivated"), or the client team's own manager withdrawing the access ("client"). The
    client's manager hands the account's work over before withdrawing it (socify.teams); the provider cannot, since the
    work lives in the client team. So a provider revoke counts what the account still holds there, records it, and tells
    the client team's own managers, so no case, task or escalation is left with nobody. Returns that count."""
    from .teams import member_open_work, native_manager_ids

    now = iso_now()
    tenant, delegate = int(grant["tenant_workspace_id"]), int(grant["delegate_user_id"])
    _, open_work = member_open_work(tenant, delegate)
    get_db().execute("UPDATE tenant_grants SET revoked_at = ?, revoked_by = ? WHERE id = ?", (now, actor, grant["id"]))
    get_db().execute("UPDATE users SET is_active = 0 WHERE id = ?", (delegate,))
    get_db().execute("UPDATE auth_sessions SET revoked_at = ?, revoked_reason = 'grant_revoked' WHERE user_id = ? AND revoked_at IS NULL", (now, delegate))
    details: dict[str, Any] = {"grant_id": grant["id"], "user_id": grant["user_id"], "origin": origin}
    withdrawn = withdraw_delegate_invitations(delegate)
    if withdrawn:
        details["invitations_withdrawn"] = withdrawn
    if reason:
        details["reason"] = reason
    if any(open_work.values()):
        details["open_work"] = open_work
    record_audit(get_db(), "revoke", "mssp_tenant", tenant, details=details, actor=actor, workspace=grant["provider_workspace_id"])
    record_audit(get_db(), "revoke", "mssp_tenant", tenant, details=details, actor=actor, workspace=tenant)
    if origin != "client" and any(open_work.values()):
        from .notifications import notify

        name = get_db().execute("SELECT socify_user_name(name, name_ar, name_en) FROM users WHERE id = ?", (delegate,)).fetchone()[0]
        notify(
            native_manager_ids(tenant),
            "delegate_withdrawn_open_work",
            workspace=tenant,
            dedup_key=f"delegate-withdrawn:{grant['id']}",
            detail={"member": str(name or ""), **{key: str(value) for key, value in open_work.items()}},
        )
    return open_work


def revoke_member_grants(user_id: int, actor: int | None, reason: str | None) -> int:
    """A provider member deactivated in their home team: every grant they hold ends as a provider revoke would (both
    teams' audits, the client's managers told about work left open), and any linked account of theirs still active is
    stopped with its sessions. Runs inside the deactivation's transaction, so it all happens or none of it does."""
    grants = get_db().execute("SELECT * FROM tenant_grants WHERE user_id = ? AND revoked_at IS NULL ORDER BY id", (user_id,)).fetchall()
    for grant in grants:
        revoke(grant, actor, origin="member_deactivated", reason=reason)
    now = iso_now()
    get_db().execute(
        "UPDATE auth_sessions SET revoked_at = ?, revoked_reason = 'owner_deactivated' WHERE revoked_at IS NULL AND user_id IN (SELECT id FROM users WHERE delegate_of = ?)",
        (now, user_id),
    )
    for row in get_db().execute("SELECT id, workspace_id FROM users WHERE delegate_of = ?", (user_id,)).fetchall():
        # A linked account with no grant left still has its invitations withdrawn, recorded in its client team.
        withdrawn = withdraw_delegate_invitations(int(row["id"]))
        if withdrawn:
            record_audit(
                get_db(),
                "withdraw",
                "team_invitation",
                row["id"],
                details={"invitations_withdrawn": withdrawn},
                actor=actor,
                workspace=int(row["workspace_id"]),
            )
    get_db().execute("UPDATE users SET is_active = 0 WHERE delegate_of = ? AND is_active = 1", (user_id,))
    return len(grants)


def revoke_delegate(delegate_user_id: int, actor: int | None, reason: str | None) -> int:
    """The client team's manager withdraws a linked account: every active grant behind it ends, as a provider revoke would."""
    grants = get_db().execute("SELECT * FROM tenant_grants WHERE delegate_user_id = ? AND revoked_at IS NULL", (delegate_user_id,)).fetchall()
    for grant in grants:
        revoke(grant, actor, origin="client", reason=reason)
    return len(grants)
