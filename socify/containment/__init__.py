"""Governed containment: an analyst asks for an action on a case's asset or indicator, a manager approves it, and the
egress service carries it out through an operator-declared connector (or simulates it).

States: pending_approval -> approved (dry run: simulated at once) -> executing -> succeeded | failed;
pending_approval -> rejected | cancelled; succeeded -> rolling_back -> rolled_back | rollback_failed.

Rules that hold everywhere:
- The requester never approves their own request. Approving an action on a high or critical target needs the
  manager's password again (the same limited re-check as other sensitive actions). A target's importance is the
  highest recorded for it in any of the team's cases that still take work, matched on a normalised name
  (socify.containment.targets), read again inside the decision's transaction. Isolating a host or disabling an
  account whose importance nobody recorded needs the password too: an unknown target is treated as important.
- A team runs a connector only after its manager enabled it; each connector starts in dry-run, where nothing leaves
  SOCify and the result records exactly what would have been sent.
- Real execution needs SOCIFY_EGRESS_ENABLED=1: the request goes to the outbox, the egress service (the only one with
  network and connector credentials) executes it, and the result is read back. One outbox message per decision.
- Every step is in the case custody chain and the audit log with the request hash, response hash, requester, approver
  and time; the requester and approver are notified.
"""

import hashlib
import json
import logging
import sqlite3
from typing import Any

from flask import Blueprint, current_app, jsonify, request

from ..audit import record_audit
from ..case_states import NO_NEW_WORK, SQL_NO_NEW_WORK
from ..db import get_db, inserted_id, transaction
from ..security import actor_id, current_user, error_response, has_permission, login_required, require_permission, workspace_id
from ..timeutils import iso_now, parse_timestamp, utc_now
from ..validation import ValidationError
from . import connectors, targets

containment_api = Blueprint("containment", __name__)
logger = logging.getLogger(__name__)

MANAGER_ROLES = {"soc_manager", "admin"}
CRITICAL = {"high", "critical"}
# A case that takes no new work takes no containment step either (socify.case_states).
CLOSED_STATUSES = NO_NEW_WORK
# Cutting a host off or locking an account out: an unknown target is treated as important, so the approver confirms
# with their password unless the target's importance is recorded as low or medium.
STEP_UP_WHEN_UNKNOWN = frozenset({"isolate_host", "disable_user_and_revoke_sessions"})
STEP_UP_MESSAGE = "هدف مهم أو غير مصنف: أدخل كلمة مرورك لاعتماد الإجراء"


def step_up_required(action: str, importance: str) -> bool:
    """Whether approving ``action`` on a target of this importance needs the approver's password again."""
    return importance in CRITICAL or (importance == "unknown" and action in STEP_UP_WHEN_UNKNOWN)


# An approved order (or a rollback) that has no outbox message this long after the decision lost it on the way.
DISPATCH_GRACE_SECONDS = 300
STATES = ("pending_approval", "rejected", "cancelled", "approved", "executing", "succeeded", "failed", "rolling_back", "rolled_back", "rollback_failed")

SCHEMA = """
CREATE TABLE IF NOT EXISTS containment_settings (
    workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
    connector TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    dry_run INTEGER NOT NULL DEFAULT 1 CHECK (dry_run IN (0, 1)),
    updated_by INTEGER REFERENCES users(id),
    updated_at TEXT NOT NULL,
    PRIMARY KEY (workspace_id, connector)
);
CREATE TABLE IF NOT EXISTS containment_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
    case_id INTEGER NOT NULL REFERENCES incident_cases(id),
    connector TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('isolate_host', 'disable_user_and_revoke_sessions', 'block_indicator', 'quarantine_artifact')),
    target_type TEXT NOT NULL,
    target_value TEXT NOT NULL,
    host TEXT,
    record_id INTEGER,
    criticality TEXT NOT NULL CHECK (criticality IN ('unknown', 'low', 'medium', 'high', 'critical')),
    blast_radius TEXT NOT NULL CHECK (json_valid(blast_radius)),
    reason TEXT NOT NULL,
    rollback_plan TEXT NOT NULL,
    dry_run INTEGER NOT NULL CHECK (dry_run IN (0, 1)),
    state TEXT NOT NULL,
    requested_by INTEGER NOT NULL REFERENCES users(id),
    requested_at TEXT NOT NULL,
    decided_by INTEGER REFERENCES users(id),
    decided_at TEXT,
    decision_reason TEXT,
    outbox_id INTEGER,
    request_sha256 TEXT,
    response_sha256 TEXT,
    reference TEXT CHECK (reference IS NULL OR json_valid(reference)),
    error_code TEXT,
    executed_at TEXT,
    rollback_by INTEGER REFERENCES users(id),
    rollback_reason TEXT,
    rollback_outbox_id INTEGER,
    rolled_back_at TEXT,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_containment_case ON containment_actions(case_id, id);
CREATE INDEX IF NOT EXISTS idx_containment_pending ON containment_actions(workspace_id, state)
"""
# One open request per action and target in a case. The request path checks it inside its write transaction; the index
# holds it for any other writer too.
ACTIVE_UNIQUE = """CREATE UNIQUE INDEX IF NOT EXISTS idx_containment_active_unique ON containment_actions(case_id, action, lower(target_value))
WHERE state IN ('pending_approval', 'approved', 'executing')"""
# The rollback plan is stored as the action's key (":manual" when the connector cannot roll it back) and worded in the
# reader's language where it is shown. Earlier versions stored these English sentences.
LEGACY_PLANS = {
    "Release the host from isolation (unisolate) once eradication is verified.": "isolate_host",
    "Re-enable the account after a password reset and MFA re-registration; sessions stay revoked.": "disable_user_and_revoke_sessions",
    "Remove the block indicator once the threat is closed or if it causes false positives.": "block_indicator",
    "Restore the file from quarantine by hand on the endpoint console if it proves benign.": "quarantine_artifact",
}
MANUAL_SUFFIX = " Rollback is manual for this action."


def migrate(connection: sqlite3.Connection) -> None:
    for statement in SCHEMA.split(";"):
        if statement.strip():
            connection.execute(statement)
    for sentence, key in LEGACY_PLANS.items():
        connection.execute("UPDATE containment_actions SET rollback_plan = ? WHERE rollback_plan = ?", (key, sentence))
        connection.execute("UPDATE containment_actions SET rollback_plan = ? WHERE rollback_plan = ?", (f"{key}:manual", sentence + MANUAL_SUFFIX))
    try:
        connection.execute(ACTIVE_UNIQUE)
    except sqlite3.IntegrityError:
        # Two open requests for one target, filed before requests were checked inside their transaction. Nothing is
        # cancelled behind the team's back: the index is created at a later start, once a manager has decided them.
        logger.warning("containment: duplicate open requests exist; the one-open-request index waits until they are decided")


def _text(value: object, limit: int, minimum: int = 0, message: str = "النص أطول أو أقصر من المسموح") -> str:
    text = str(value).strip() if isinstance(value, str) else ""
    if len(text) < minimum or len(text) > limit:
        raise ValidationError(message)
    return text


def _manager(user: dict[str, Any]) -> bool:
    return user.get("role") in MANAGER_ROLES and has_permission(user, "cases.assign")


# Connectors available to the team -------------------------------------------------------------------------------


def team_connectors(workspace: int) -> list[dict[str, Any]]:
    settings = {row["connector"]: row for row in get_db().execute("SELECT * FROM containment_settings WHERE workspace_id = ?", (workspace,))}
    entries = []
    for name, declared in (current_app.config.get("CONTAINMENT_CONNECTORS") or {}).items():
        row = settings.get(name)
        entries.append(
            {
                "name": name,
                "kind": declared["kind"],
                "actions": list(declared["actions"]),
                # Per action, the target types this connector kind takes (Defender quarantines by SHA-1 only).
                "targets": {action: list(connectors.targets_for(declared["kind"], action)) for action in declared["actions"] if action in connectors.ACTIONS},
                "enabled": bool(row["enabled"]) if row else False,
                "dry_run": bool(row["dry_run"]) if row else True,
            }
        )
    return entries


def _catalog_view(workspace: int) -> dict[str, Any]:
    return {
        "connectors": team_connectors(workspace),
        "actions": {
            name: {"targets": list(spec["targets"]), "d3fend": {"id": spec["d3fend"][0], "name": spec["d3fend"][1]}}
            for name, spec in connectors.ACTIONS.items()
        },
        "egress_enabled": bool(current_app.config.get("EGRESS_ENABLED")),
    }


@containment_api.get("/api/containment/catalog")
@require_permission("cases.read")
def catalog_view():
    user = current_user() or {}
    return jsonify({**_catalog_view(workspace_id()), "can_manage": _manager(user)})


@containment_api.put("/api/containment/connectors/<name>")
@require_permission("cases.assign")
def configure_connector(name: str):
    user = current_user() or {}
    if not _manager(user):
        return error_response("PERMISSION_DENIED", "تفعيل موصلات الاحتواء لمدير الأمن السيبراني", 403)
    if name not in (current_app.config.get("CONTAINMENT_CONNECTORS") or {}):
        return error_response("CONNECTOR_NOT_FOUND", "الموصل غير معرّف في إعدادات الخادم", 404)
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or set(data) != {"enabled", "dry_run"} or type(data["enabled"]) is not bool or type(data["dry_run"]) is not bool:
        return error_response("INVALID_CONNECTOR_SETTINGS", "حدد التفعيل ووضع المحاكاة", 422)
    with transaction():
        get_db().execute(
            """INSERT INTO containment_settings(workspace_id, connector, enabled, dry_run, updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(workspace_id, connector) DO UPDATE SET enabled = excluded.enabled, dry_run = excluded.dry_run,
            updated_by = excluded.updated_by, updated_at = excluded.updated_at""",
            (workspace_id(), name, int(data["enabled"]), int(data["dry_run"]), actor_id(), iso_now()),
        )
        record_audit(get_db(), "configure", "containment_connector", name, details=data)
    # The same shape as reading the catalogue, so the page can redraw from the answer.
    return jsonify({**_catalog_view(workspace_id()), "can_manage": _manager(user)})


# Requests -------------------------------------------------------------------------------------------------------


IMPORTANCE_RANK = {"unknown": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _recorded_importance(payload: dict[str, Any]) -> str:
    # Assets record their importance (socify.autopsy_domain); indicators carry none, so theirs is unknown.
    return str(payload["importance"]) if payload.get("importance") in {"low", "medium", "high", "critical"} else "unknown"


def _target_records(case_id: int, workspace: int, target_type: str, value: str) -> list[tuple[sqlite3.Row, dict[str, Any]]]:
    """Every asset and indicator of the team that is this target (socify.containment.targets): in this case, and in each
    other case of the team that still takes work (an archived or finished case lends no importance)."""
    target = targets.target_identity(target_type, value)
    rows = (
        get_db()
        .execute(
            f"""SELECT r.id, r.case_id, r.kind, r.payload FROM autopsy_records r JOIN incident_cases c ON c.id = r.case_id
        WHERE c.workspace_id = ? AND r.kind IN ('asset', 'indicator')
        AND (r.case_id = ? OR (c.archived_at IS NULL AND c.status NOT IN {SQL_NO_NEW_WORK})) ORDER BY r.id""",  # nosec B608  # fixed SQL list
            (workspace, case_id),
        )
        .fetchall()
    )
    found = []
    for row in rows:
        payload = json.loads(row["payload"])
        if targets.matches(target, row["kind"], payload):
            found.append((row, payload))
    return found


def _ranked(entries: list[tuple[sqlite3.Row, dict[str, Any]]]) -> tuple[sqlite3.Row, dict[str, Any]] | None:
    return max(entries, key=lambda entry: (IMPORTANCE_RANK.get(_recorded_importance(entry[1]), 0), entry[0]["kind"] == "asset"), default=None)


def _matching_record(case_id: int, workspace: int, target_type: str, value: str) -> sqlite3.Row | None:
    """This case's asset or indicator that is the target; the most important one when several match."""
    best = _ranked([entry for entry in _target_records(case_id, workspace, target_type, value) if int(entry[0]["case_id"]) == case_id])
    return best[0] if best else None


def _blast_radius(case_id: int, workspace: int, target_type: str, value: str) -> tuple[str, dict[str, Any]]:
    """What the approver should weigh: the target's importance (the highest the team recorded for it in any case that
    still takes work), its role as this case records it, and how many other open cases name it."""
    found = _target_records(case_id, workspace, target_type, value)
    strongest = _ranked(found)
    criticality = _recorded_importance(strongest[1]) if strongest else "unknown"
    own = _ranked([entry for entry in found if int(entry[0]["case_id"]) == case_id])
    # What the target is (its type, role, assessment and owner) comes only from this case's own record: another case may
    # be closed to the requester, so only its importance, never its words, informs the decision.
    payload = own[1] if own else {}
    own_rank = IMPORTANCE_RANK.get(_recorded_importance(own[1]), 0) if own else 0
    radius = {
        "target_type": target_type,
        "target": value,
        "asset_type": payload.get("type"),
        "asset_role": payload.get("role"),
        "assessment": payload.get("assessment"),
        "owner": payload.get("owner"),
        "criticality": criticality,
        # The importance came from another of the team's open cases; which one is not named (the requester may not see it).
        "criticality_from_other_case": IMPORTANCE_RANK.get(criticality, 0) > own_rank,
        "other_open_cases": len({int(row["case_id"]) for row, _ in found if int(row["case_id"]) != case_id}),
    }
    return criticality, radius


def _importance(row: sqlite3.Row) -> str:
    """The higher of the importance recorded with the request and the target's importance across the team now."""
    current = _blast_radius(int(row["case_id"]), int(row["workspace_id"]), row["target_type"], row["target_value"])[0]
    return max(row["criticality"], current, key=lambda value: IMPORTANCE_RANK.get(value, 0))


def _rollback_plan(action: str, connector_kind: str) -> str:
    """The plan's key: the action, marked ":manual" when this connector kind cannot roll it back (the interface words it)."""
    return f"{action}:manual" if connectors.rollback_manual(connector_kind, action) else action


def _view(row: sqlite3.Row) -> dict[str, Any]:
    names = {
        key: get_db().execute("SELECT socify_user_name(name, name_ar, name_en) FROM users WHERE id = ?", (row[key],)).fetchone()[0] if row[key] else None
        for key in ("requested_by", "decided_by", "rollback_by")
    }
    spec = connectors.ACTIONS[row["action"]]
    return {
        **{key: value for key, value in dict(row).items() if key not in {"blast_radius", "reference"}},
        # Whether approving it now asks for the approver's password; the interface shows the field from this alone.
        "step_up_required": row["state"] == "pending_approval" and step_up_required(row["action"], _importance(row)),
        "dry_run": bool(row["dry_run"]),
        "blast_radius": json.loads(row["blast_radius"]),
        "reference": json.loads(row["reference"]) if row["reference"] else None,
        "d3fend": {"id": spec["d3fend"][0], "name": spec["d3fend"][1]},
        "requested_by_name": names["requested_by"],
        "decided_by_name": names["decided_by"],
        "rollback_by_name": names["rollback_by"],
    }


def _case_locked(case_id: int) -> bool:
    """Read inside a write transaction: a closed, cancelled or archived case takes no new containment step."""
    row = get_db().execute("SELECT status, archived_at FROM incident_cases WHERE id = ?", (case_id,)).fetchone()
    return row is None or row["status"] in CLOSED_STATUSES or row["archived_at"] is not None


def _case(case_id: int):
    from ..cases import _case_row
    from ..notifications import _sees_case

    case = _case_row(case_id)
    return case if case is not None and _sees_case(current_user() or {}, case_id) else None


@containment_api.get("/api/cases/<int:case_id>/containment")
@require_permission("cases.read")
def case_actions(case_id: int):
    if _case(case_id) is None:
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    sync_results()
    rows = get_db().execute("SELECT * FROM containment_actions WHERE case_id = ? ORDER BY id DESC", (case_id,)).fetchall()
    user = current_user() or {}
    return jsonify(
        {
            "items": [_view(row) for row in rows],
            **_catalog_view(workspace_id()),
            "can_request": has_permission(user, "cases.update"),
            "can_approve": _manager(user),
        }
    )


@containment_api.post("/api/cases/<int:case_id>/containment")
@require_permission("cases.update")
def request_action(case_id: int):
    case = _case(case_id)
    if case is None:
        return error_response("CASE_NOT_FOUND", "القضية غير متاحة", 404)
    if case["status"] in CLOSED_STATUSES:
        return error_response("CASE_CLOSED", "القضية مغلقة", 409)
    data = request.get_json(silent=True)
    allowed = {"action", "connector", "target_type", "target_value", "host", "record_id", "reason"}
    try:
        if not isinstance(data, dict) or set(data) - allowed:
            raise ValidationError("حقول غير معروفة في طلب الاحتواء")
        action, connector_name, target_type = data.get("action"), data.get("connector"), data.get("target_type")
        # Types first: a list or object here must be a 422, never an unhashable lookup.
        if not all(isinstance(value, str) for value in (action, connector_name, target_type)):
            raise ValidationError("الإجراء أو نوع الهدف غير مدعوم")
        if action not in connectors.ACTIONS or target_type not in connectors.ACTIONS[action]["targets"]:
            raise ValidationError("الإجراء أو نوع الهدف غير مدعوم")
        target_value = _text(data.get("target_value"), 2000, 1, "اكتب قيمة الهدف (حتى 2000 محرف)")
        if not connectors.valid_target(target_type, target_value):
            raise ValidationError("قيمة الهدف لا تطابق نوعه")
        host = data.get("host")
        if action == "quarantine_artifact":
            host = _text(host, 253, 1, "اسم الجهاز غير صالح")
            if not connectors.valid_target("host", host):
                raise ValidationError("اسم الجهاز غير صالح")
        elif host is not None:
            raise ValidationError("اسم الجهاز لا يُطلب إلا للحجر")
        reason = _text(data.get("reason"), 1000, 10, "اكتب سبب الطلب (10 محارف على الأقل)")
        record_id = data.get("record_id")
        if record_id is not None and (type(record_id) is not int or not 1 <= record_id <= 9223372036854775807):
            raise ValidationError("السجل المختار غير صالح")
    except ValidationError as exc:
        return error_response("INVALID_CONTAINMENT_REQUEST", exc.public_message, 422)
    if record_id is not None:
        # A chosen record must be the target itself, so a low-importance record cannot stand in for a critical asset.
        chosen = (
            get_db()
            .execute("SELECT id, kind, payload FROM autopsy_records WHERE id = ? AND case_id = ? AND kind IN ('asset', 'indicator')", (record_id, case_id))
            .fetchone()
        )
        if chosen is None:
            return error_response("RECORD_NOT_FOUND", "الأصل أو المؤشر غير موجود في القضية", 404)
        payload = json.loads(chosen["payload"])
        if not targets.matches(targets.target_identity(str(target_type), target_value), chosen["kind"], payload):
            return error_response("INVALID_CONTAINMENT_REQUEST", "السجل المختار لا يطابق الهدف", 422)
    now = iso_now()
    # The connector, the open-request check and the insert share one write transaction: two requests sent at once for the
    # same target cannot both pass, and a connector switched off meanwhile is seen.
    with transaction():
        # The case may have been closed between the first read and this write.
        if _case_locked(case_id):
            return error_response("CASE_CLOSED", "القضية مغلقة", 409)
        connector = next((entry for entry in team_connectors(workspace_id()) if entry["name"] == connector_name), None)
        if connector is None or not connector["enabled"] or action not in connector["actions"]:
            return error_response("CONNECTOR_UNAVAILABLE", "الموصل غير مفعّل للفريق أو لا يدعم هذا الإجراء", 409)
        if target_type not in connectors.targets_for(connector["kind"], action):
            # Checked before anything is queued or simulated: a simulation must never record what the live run refuses.
            return error_response("CONTAINMENT_TARGET_UNSUPPORTED", "هذا الموصل لا ينفذ الإجراء على هذا النوع من الأهداف؛ اختر نوع هدف يدعمه", 422)
        duplicate = (
            get_db()
            .execute(
                "SELECT id FROM containment_actions WHERE case_id = ? AND action = ? AND lower(target_value) = lower(?) AND state IN ('pending_approval', 'approved', 'executing')",
                (case_id, action, target_value),
            )
            .fetchone()
        )
        if duplicate:
            return error_response("CONTAINMENT_DUPLICATE", "يوجد طلب مفتوح للإجراء نفسه على الهدف نفسه", 409, {"action_id": duplicate["id"]})
        record = _matching_record(case_id, workspace_id(), str(target_type), target_value)
        criticality, radius = _blast_radius(case_id, workspace_id(), str(target_type), target_value)
        action_id = inserted_id(
            get_db().execute(
                """INSERT INTO containment_actions(workspace_id, case_id, connector, action, target_type, target_value, host, record_id, criticality,
                blast_radius, reason, rollback_plan, dry_run, state, requested_by, requested_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending_approval', ?, ?, ?)""",
                (
                    workspace_id(),
                    case_id,
                    connector_name,
                    action,
                    target_type,
                    target_value,
                    host,
                    record["id"] if record else None,
                    criticality,
                    json.dumps(radius, ensure_ascii=False),
                    reason,
                    _rollback_plan(action, connector["kind"]),
                    int(connector["dry_run"]),
                    actor_id(),
                    now,
                    now,
                ),
            )
        )
        _trail(
            case_id,
            action_id,
            "containment_requested",
            {"action": action, "target": target_value, "connector": connector_name, "dry_run": connector["dry_run"]},
        )
        from ..notifications import managers, notify

        notify(managers(workspace_id()), "containment_requested", workspace=workspace_id(), case_id=case_id, actor=actor_id())
    return jsonify({"action": _view(_row(action_id))}), 201


def _row(action_id: int) -> sqlite3.Row:
    row = get_db().execute("SELECT * FROM containment_actions WHERE id = ?", (action_id,)).fetchone()
    if row is None:
        raise LookupError(action_id)
    return row


def _trail(case_id: int, action_id: int, event: str, details: dict[str, Any], result: str = "success") -> None:
    from ..autopsy_domain import custody

    custody(case_id, event, {"containment_action_id": action_id, **details})
    record_audit(get_db(), event, "containment_action", action_id, result, {"case_id": case_id, **details})


def _owned(action_id: int):
    row = get_db().execute("SELECT * FROM containment_actions WHERE id = ? AND workspace_id = ?", (action_id, workspace_id())).fetchone()
    if row is None or _case(int(row["case_id"])) is None:
        return None
    return row


@containment_api.post("/api/containment/<int:action_id>/cancel")
@require_permission("cases.update")
def cancel_action(action_id: int):
    row = _owned(action_id)
    if row is None:
        return error_response("CONTAINMENT_NOT_FOUND", "طلب الاحتواء غير موجود", 404)
    if row["requested_by"] != actor_id() and not _manager(current_user() or {}):
        return error_response("PERMISSION_DENIED", "يلغي الطلب صاحبه أو المدير", 403)
    with transaction():
        changed = (
            get_db()
            .execute("UPDATE containment_actions SET state = 'cancelled', updated_at = ? WHERE id = ? AND state = 'pending_approval'", (iso_now(), action_id))
            .rowcount
        )
        if changed != 1:
            return error_response("CONTAINMENT_STATE_CONFLICT", "تغيرت حالة الطلب", 409)
        _trail(int(row["case_id"]), action_id, "containment_cancelled", {})
    return jsonify({"action": _view(_row(action_id))})


@containment_api.post("/api/containment/<int:action_id>/decision")
@login_required
def decide(action_id: int):
    """Approve (and start) or reject a request. Never by its requester; a password re-check for an important target."""
    from ..auth import step_up_refusal

    user = current_user() or {}
    row = _owned(action_id)
    if row is None:
        return error_response("CONTAINMENT_NOT_FOUND", "طلب الاحتواء غير موجود", 404)
    if not _manager(user):
        return error_response("PERMISSION_DENIED", "اعتماد الاحتواء لمدير الأمن السيبراني", 403)
    if row["requested_by"] == user["id"]:
        return error_response("CONTAINMENT_SELF_APPROVAL", "لا يعتمد صاحب الطلب طلبه؛ يلزم مدير آخر", 403)
    data = request.get_json(silent=True)
    if (
        not isinstance(data, dict)
        or set(data) - {"decision", "reason", "current_password"}
        or not isinstance(data.get("decision"), str)
        or data["decision"] not in {"approve", "reject"}
    ):
        return error_response("INVALID_CONTAINMENT_DECISION", "اختر الاعتماد أو الرفض", 422)
    try:
        reason = _text(data.get("reason"), 1000, 3 if data["decision"] == "reject" else 0)
    except ValidationError:
        return error_response("INVALID_CONTAINMENT_DECISION", "اكتب سبب الرفض", 422)
    approve = data["decision"] == "approve"
    if _case_locked(int(row["case_id"])):
        # Nothing to confirm on a case that takes no new step; checked again inside the write transaction below.
        return error_response("CASE_CLOSED", "القضية مغلقة؛ لا يُعتمد أو يُرفض طلب فيها. يمكن إلغاء الطلب", 409)
    importance = _importance(row)
    verified = False
    if approve and step_up_required(row["action"], importance):
        # A linked MSSP manager confirms with the password of their own (home) account, while its grant stands.
        refused = step_up_refusal(user, data.get("current_password"), STEP_UP_MESSAGE)
        if refused is not None:
            return refused
        verified = True
    now = iso_now()
    with transaction():
        if _case_locked(int(row["case_id"])):
            return error_response("CASE_CLOSED", "القضية مغلقة؛ لا يُعتمد أو يُرفض طلب فيها. يمكن إلغاء الطلب", 409)
        # Read again inside the write transaction: the target's importance and the team's connector as they stand at
        # the decision, not as they stood before the password check.
        importance = _importance(row)
        if approve and step_up_required(row["action"], importance) and not verified:
            return error_response("REAUTHENTICATION_REQUIRED", STEP_UP_MESSAGE, 403)
        # A connector switched off or back to simulation after the request was filed must not run live on an old approval.
        connector = next((item for item in team_connectors(int(row["workspace_id"])) if item["name"] == row["connector"]), None)
        if approve and (connector is None or not connector["enabled"] or row["action"] not in connector["actions"]):
            return error_response("CONTAINMENT_CONNECTOR_DISABLED", "الموصل غير مفعّل للفريق الآن؛ لا يمكن اعتماد الطلب", 409)
        dry_run = int(bool(row["dry_run"]) or bool(connector and connector["dry_run"]))
        if approve and not dry_run and not current_app.config.get("EGRESS_ENABLED"):
            return error_response("EGRESS_DISABLED", "الإرسال الخارجي معطّل؛ لا يمكن تنفيذ إجراء حقيقي. فعّل المحاكاة أو اطلب من مسؤول الخادم تفعيل الإرسال", 409)
        target = "approved" if approve else "rejected"
        changed = (
            get_db()
            .execute(
                "UPDATE containment_actions SET state = ?, decided_by = ?, decided_at = ?, decision_reason = ?, dry_run = ?, criticality = ?, updated_at = ? "
                "WHERE id = ? AND state = 'pending_approval'",
                (target, user["id"], now, reason or None, dry_run, importance, now, action_id),
            )
            .rowcount
        )
        if changed != 1:
            return error_response("CONTAINMENT_STATE_CONFLICT", "تغيرت حالة الطلب", 409)
        _trail(int(row["case_id"]), action_id, f"containment_{target}", {"reason": reason, "criticality": importance})
        from ..notifications import notify

        notify([row["requested_by"]], "containment_decided", workspace=workspace_id(), case_id=int(row["case_id"]), actor=user["id"])
        if target == "approved" and dry_run:
            _simulate(_row(action_id), "execute")
    if target == "approved" and not dry_run:
        # Only after the approval is committed does the order go to the outbox (its own database).
        _dispatch(action_id, "execute")
    return jsonify({"action": _view(_row(action_id))})


@containment_api.post("/api/containment/<int:action_id>/rollback")
@require_permission("cases.update")
def rollback(action_id: int):
    user = current_user() or {}
    row = _owned(action_id)
    if row is None:
        return error_response("CONTAINMENT_NOT_FOUND", "طلب الاحتواء غير موجود", 404)
    if not _manager(user):
        return error_response("PERMISSION_DENIED", "التراجع عن الاحتواء لمدير الأمن السيبراني", 403)
    data = request.get_json(silent=True)
    try:
        if not isinstance(data, dict) or set(data) != {"reason"}:
            raise ValidationError("اكتب سبب التراجع")
        reason = _text(data["reason"], 1000, 5)
    except ValidationError:
        return error_response("INVALID_CONTAINMENT_ROLLBACK", "اكتب سبب التراجع (5 محارف على الأقل)", 422)
    declared = (current_app.config.get("CONTAINMENT_CONNECTORS") or {}).get(row["connector"])
    if declared is None:
        return error_response("CONTAINMENT_CONNECTOR_DISABLED", "الموصل لم يعد معرّفًا في الخادم؛ نفّذ التراجع يدويًا", 409)
    if connectors.rollback_manual(declared["kind"], row["action"]):
        return error_response("CONTAINMENT_ROLLBACK_MANUAL", "لا يتراجع هذا الموصل عن هذا الإجراء؛ نفّذ التراجع يدويًا من منصة المورد", 409)
    with transaction():
        if _case_locked(int(row["case_id"])):
            return error_response("CASE_CLOSED", "القضية مغلقة؛ أعد فتحها قبل التراجع عن الإجراء", 409)
        # The rollback runs through the connector as the team has it now.
        connector = next((item for item in team_connectors(int(row["workspace_id"])) if item["name"] == row["connector"]), None)
        if connector is None or not connector["enabled"]:
            return error_response("CONTAINMENT_CONNECTOR_DISABLED", "الموصل غير مفعّل للفريق الآن؛ لا يمكن التراجع عبره", 409)
        if not row["dry_run"] and connector["dry_run"]:
            # A real action is never "rolled back" by a simulation that leaves it in place.
            return error_response(
                "CONTAINMENT_CONNECTOR_SIMULATION", "نُفذ الإجراء فعليًا والموصل الآن في وضع المحاكاة؛ أعده إلى التنفيذ الفعلي أو تراجع يدويًا", 409
            )
        if not row["dry_run"] and not current_app.config.get("EGRESS_ENABLED"):
            return error_response("EGRESS_DISABLED", "الإرسال الخارجي معطّل؛ لا يمكن تنفيذ التراجع", 409)
        changed = (
            get_db()
            .execute(
                "UPDATE containment_actions SET state = 'rolling_back', rollback_by = ?, rollback_reason = ?, updated_at = ? WHERE id = ? AND state = 'succeeded'",
                (user["id"], reason, iso_now(), action_id),
            )
            .rowcount
        )
        if changed != 1:
            return error_response("CONTAINMENT_STATE_CONFLICT", "التراجع متاح لإجراء نُفذ بنجاح فقط", 409)
        _trail(int(row["case_id"]), action_id, "containment_rollback_requested", {"reason": reason})
        if row["dry_run"]:
            _simulate(_row(action_id), "rollback")
    if not row["dry_run"]:
        _dispatch(action_id, "rollback")
    return jsonify({"action": _view(_row(action_id))})


# Execution ------------------------------------------------------------------------------------------------------


def _request_body(row: sqlite3.Row, operation: str) -> dict[str, Any]:
    case = get_db().execute("SELECT reference FROM incident_cases WHERE id = ?", (row["case_id"],)).fetchone()
    return {
        "action_id": row["id"],
        "operation": operation,
        "action": row["action"],
        "target_type": row["target_type"],
        "target_value": row["target_value"],
        "host": row["host"],
        "comment": f"SOCify {case['reference']}: {row['reason']}"[:1000],
        "case_reference": case["reference"],
        "reference": json.loads(row["reference"]) if row["reference"] else None,
    }


def _simulate(row: sqlite3.Row, operation: str) -> None:
    """Inside the decision's transaction: a dry run is recorded at once with exactly what would have been sent."""
    body = _request_body(row, operation)
    digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
    now = iso_now()
    done = "rolled_back" if operation == "rollback" else "succeeded"
    reference = json.dumps({"simulated": True, "would_send": {key: body[key] for key in ("operation", "action", "target_type", "target_value", "host")}})
    if operation == "rollback":
        get_db().execute("UPDATE containment_actions SET state = ?, rolled_back_at = ?, updated_at = ? WHERE id = ?", (done, now, now, row["id"]))
    else:
        get_db().execute(
            "UPDATE containment_actions SET state = ?, request_sha256 = ?, reference = ?, executed_at = ?, updated_at = ? WHERE id = ?",
            (done, digest, reference, now, now, row["id"]),
        )
    _trail(int(row["case_id"]), int(row["id"]), f"containment_{done}", {"dry_run": True, "request_sha256": digest})


DISPATCH = {
    # operation: (state while waiting for the outbox message, outbox column, state once queued, state when it cannot be queued)
    "execute": ("approved", "outbox_id", "executing", "failed"),
    "rollback": ("rolling_back", "rollback_outbox_id", "rolling_back", "rollback_failed"),
}


def _dispatch(action_id: int, operation: str) -> None:
    """After the decision is committed: write the order to the outbox, then link it to the action. The outbox is a
    separate database that commits on its own, so it is never written inside SOCify's transaction: a decision rolled
    back can then never leave an order behind it. An order that cannot be queued fails the action at once (recorded
    and notified); one lost between the two writes is found again, or failed, by sync_results."""
    from ..outbox import enqueue

    waiting, column, queued_state, failed_state = DISPATCH[operation]
    row = _row(action_id)
    if row["state"] != waiting or row[column] is not None or row["dry_run"]:
        return
    body = _request_body(row, operation)
    digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
    try:
        message = enqueue(int(row["workspace_id"]), "containment", row["connector"], body)
    except (sqlite3.Error, OSError, ValueError):
        logger.exception("containment: action %s could not be queued", action_id)
        message = None
    with transaction():
        if message is None:
            _fail_dispatch(row, operation, "CONTAINMENT_QUEUE_FAILED")
            return
        _link_dispatch(row, operation, message, digest)


def _link_dispatch(row: sqlite3.Row, operation: str, message: int, digest: str | None) -> bool:
    waiting, column, queued_state, _ = DISPATCH[operation]
    now = iso_now()
    linked = (
        get_db()
        .execute(
            f"UPDATE containment_actions SET state = ?, {column} = ?, request_sha256 = COALESCE(?, request_sha256), updated_at = ? "  # nosec B608  # fixed column names
            f"WHERE id = ? AND state = ? AND {column} IS NULL",
            (queued_state, message, digest if operation == "execute" else None, now, row["id"], waiting),
        )
        .rowcount
    )
    if linked == 1:
        _trail(int(row["case_id"]), int(row["id"]), f"containment_{operation}_queued", {"outbox_id": message, "request_sha256": digest})
    return linked == 1


def _fail_dispatch(row: sqlite3.Row, operation: str, code: str) -> None:
    waiting, column, _, failed_state = DISPATCH[operation]
    now = iso_now()
    failed = (
        get_db()
        .execute(
            f"UPDATE containment_actions SET state = ?, error_code = ?, updated_at = ? WHERE id = ? AND state = ? AND {column} IS NULL",  # nosec B608  # fixed column names
            (failed_state, code, now, row["id"], waiting),
        )
        .rowcount
    )
    if failed == 1:
        _trail(int(row["case_id"]), int(row["id"]), f"containment_{failed_state}", {"error_code": code}, "failure")
        from ..notifications import notify

        notify([row["requested_by"], row["decided_by"]], "containment_completed", workspace=int(row["workspace_id"]), case_id=int(row["case_id"]))


def _reconcile_dispatch(connection: sqlite3.Connection, workspace: int) -> int:
    """Live actions approved (or rolling back) with no outbox message linked: link the message if the outbox has it,
    or fail the action once the grace period has passed, so nothing waits for ever on an order that was never sent."""
    rows = (
        get_db()
        .execute(
            "SELECT * FROM containment_actions WHERE workspace_id = ? AND dry_run = 0 AND ((state = 'approved' AND outbox_id IS NULL) "
            "OR (state = 'rolling_back' AND rollback_outbox_id IS NULL))",
            (workspace,),
        )
        .fetchall()
    )
    changed = 0
    for row in rows:
        operation = "execute" if row["state"] == "approved" else "rollback"
        found = connection.execute(
            "SELECT id FROM outbox_messages WHERE workspace_id = ? AND kind = 'containment' AND json_extract(payload, '$.action_id') = ? "
            "AND json_extract(payload, '$.operation') = ? ORDER BY id DESC LIMIT 1",
            (workspace, row["id"], operation),
        ).fetchone()
        with transaction():
            if found is not None:
                # The same request hash the normal path records: the body is rebuilt from the same row.
                digest = hashlib.sha256(json.dumps(_request_body(row, operation), sort_keys=True).encode()).hexdigest()
                changed += int(_link_dispatch(row, operation, int(found["id"]), digest))
            elif (utc_now() - parse_timestamp(row["updated_at"])).total_seconds() > DISPATCH_GRACE_SECONDS:
                _fail_dispatch(row, operation, "CONTAINMENT_QUEUE_LOST")
                changed += 1
    return changed


def sync_results() -> int:
    """Read finished containment messages back from the outbox; returns how many actions changed."""
    if not current_app.config.get("EGRESS_ENABLED"):
        return 0
    from ..outbox import connect_outbox

    rows = (
        get_db()
        .execute(
            "SELECT * FROM containment_actions WHERE workspace_id = ? AND (state IN ('executing', 'rolling_back') OR (state = 'approved' AND dry_run = 0))",
            (workspace_id(),),
        )
        .fetchall()
    )
    if not rows:
        return 0
    connection = connect_outbox(str(current_app.config["OUTBOX_DATABASE"]))
    changed = 0
    try:
        unlinked = any(
            (row["state"] == "approved" and row["outbox_id"] is None) or (row["state"] == "rolling_back" and row["rollback_outbox_id"] is None) for row in rows
        )
        if unlinked:
            changed += _reconcile_dispatch(connection, workspace_id())
        pending = [row for row in rows if (row["state"] == "executing" and row["outbox_id"]) or (row["state"] == "rolling_back" and row["rollback_outbox_id"])]
        for row in pending:
            message_id = row["rollback_outbox_id"] if row["state"] == "rolling_back" else row["outbox_id"]
            message = connection.execute(
                "SELECT status, last_error FROM outbox_messages WHERE id = ? AND workspace_id = ?", (message_id, workspace_id())
            ).fetchone()
            if message is None or message["status"] not in {"sent", "failed"}:
                continue
            result = connection.execute("SELECT detail FROM outbox_results WHERE message_id = ? ORDER BY id DESC LIMIT 1", (message_id,)).fetchone()
            detail = json.loads(result["detail"]) if result and result["detail"] else {}
            ok = message["status"] == "sent"
            now = iso_now()
            with transaction():
                if row["state"] == "executing":
                    state = "succeeded" if ok else "failed"
                    updated = (
                        get_db()
                        .execute(
                            """UPDATE containment_actions SET state = ?, response_sha256 = ?, reference = ?, error_code = ?, executed_at = ?, updated_at = ?
                        WHERE id = ? AND state = 'executing'""",
                            (
                                state,
                                detail.get("response_sha256"),
                                json.dumps(detail.get("reference") or {}),
                                None if ok else (message["last_error"] or "CONTAINMENT_FAILED")[:80],
                                now,
                                now,
                                row["id"],
                            ),
                        )
                        .rowcount
                    )
                else:
                    state = "rolled_back" if ok else "rollback_failed"
                    updated = (
                        get_db()
                        .execute(
                            "UPDATE containment_actions SET state = ?, error_code = ?, rolled_back_at = ?, updated_at = ? WHERE id = ? AND state = 'rolling_back'",
                            (state, None if ok else (message["last_error"] or "CONTAINMENT_FAILED")[:80], now if ok else None, now, row["id"]),
                        )
                        .rowcount
                    )
                if updated != 1:
                    # Another request read this result first and recorded it; recording it again would duplicate the
                    # custody entry, the audit entry and the notifications.
                    continue
                _trail(
                    int(row["case_id"]),
                    int(row["id"]),
                    f"containment_{state}",
                    {"response_sha256": detail.get("response_sha256")},
                    "success" if ok else "failure",
                )
                from ..notifications import notify

                notify([row["requested_by"], row["decided_by"]], "containment_completed", workspace=int(row["workspace_id"]), case_id=int(row["case_id"]))
                changed += 1
    finally:
        connection.close()
    return changed


@containment_api.get("/api/containment/pending")
@require_permission("cases.assign")
def pending_inbox():
    """Requests waiting for this manager across the team's cases they can see, oldest first."""
    from ..notifications import _sees_case

    user = current_user() or {}
    if not _manager(user):
        return error_response("PERMISSION_DENIED", "قائمة الاعتماد لمدير الأمن السيبراني", 403)
    rows = (
        get_db()
        .execute(
            """SELECT a.*, c.reference AS case_reference, socify_case_title(c.title, c.title_en) AS case_title FROM containment_actions a
        JOIN incident_cases c ON c.id = a.case_id WHERE a.workspace_id = ? AND a.state = 'pending_approval' ORDER BY a.id LIMIT 100""",
            (workspace_id(),),
        )
        .fetchall()
    )
    items = [{**_view(row), "case_reference": row["case_reference"], "case_title": row["case_title"]} for row in rows if _sees_case(user, int(row["case_id"]))]
    return jsonify({"items": items})
