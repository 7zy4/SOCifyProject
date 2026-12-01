"""Every audit action, resource and detail key, and every custody and case-history event the server records, has a
label in the interface's audit catalogue (static/app.js) with an English translation, so the audit log, the custody
chain and a case's activity never show a raw internal key."""

import ast
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# Calls whose arguments name an audit action, resource or event: (function name, path part or None) -> argument
# positions. ``_trail`` exists twice with different signatures (compliance: case, event, details; containment: case,
# action id, event, details).
EVENT_ARGUMENTS = {
    ("record_audit", None): (1, 2),
    ("custody", None): (1,),
    ("_history", None): (2,),
    ("_trail", "compliance.py"): (1,),
    ("_trail", "containment"): (2,),
}
DETAIL_ARGUMENTS = {
    ("record_audit", None): (5,),
    ("custody", None): (2,),
    ("_trail", "compliance.py"): (2,),
    ("_trail", "containment"): (3,),
}

# Events whose name is built at run time, with every value the code can produce. A new dynamic site fails the test
# until it is listed here with its values.
DYNAMIC = {
    ("ai_triage.py", "f\"ai_triage_{data['decision']}\""): {"ai_triage_accepted", "ai_triage_dismissed"},
    ("ai_triage.py", "row['subject_type']"): {"intake_alert", "case"},
    ("autopsy_domain.py", "action"): set(),  # custody() itself, mirroring its caller's literal event.
    ("compliance.py", "event"): set(),  # compliance _trail() itself.
    ("__init__.py", "event"): set(),  # containment _trail() itself.
    ("autopsy_reports.py", "'job_' + action"): {"job_cancel", "job_retry"},
    ("autopsy_workspace.py", "'case_' + data['decision']"): {"case_approved", "case_rejected"},
    ("__init__.py", "f'containment_{target}'"): {"containment_approved", "containment_rejected"},
    ("__init__.py", "f'containment_{done}'"): {"containment_succeeded", "containment_rolled_back"},
    ("__init__.py", "f'containment_{operation}_queued'"): {"containment_execute_queued", "containment_rollback_queued"},
    ("__init__.py", "f'containment_{state}'"): {"containment_succeeded", "containment_failed", "containment_rolled_back", "containment_rollback_failed"},
    ("__init__.py", "f'containment_{failed_state}'"): {"containment_failed", "containment_rollback_failed"},
    ("cases.py", "case_id"): set(),  # the case id argument of _history, not an event name
    ("teams.py", "case['id']"): set(),
    ("teams.py", "row['case_id']"): set(),
    ("autopsy_api.py", "case_id"): set(),
    ("autopsy_reports.py", "case_id"): set(),
    ("autopsy_workspace.py", "case_id"): set(),
}

# Detail keys added outside a literal ``details={...}``: socify.audit (API token), socify.mssp.revoke (with the open
# work a provider revoke leaves, socify.teams.member_open_work) and socify.teams.deactivate_member.
EXTRA_DETAIL_KEYS = {
    "api_token_id",
    "origin",
    "reason",
    "grants_revoked",
    "handoff_to",
    "cases",
    "user_id",
    "grant_id",
    "open_work",
    "open_cases",
    "open_tasks",
    "open_assignments",
    "open_corrective",
    "open_escalations",
    # socify.mssp.retire_delegate_setup (what a linked account set up, ended with its grant) and
    # socify.auth.revoke_session (whose session ended).
    "invitations_withdrawn",
    "integrations_disabled",
    "ingest_keys_withdrawn",
    "session_user_id",
    "linked",
}
# Enumerated detail values the audit page shows as words.
DETAIL_VALUES = {"client", "provider", "approved", "accepted", "dismissed", "rejected", "success", "denied", "failure", "error"}


def _matches(call: ast.Call, path: Path, table: dict) -> tuple[int, ...]:
    name = getattr(call.func, "id", getattr(call.func, "attr", None))
    for (function, part), positions in table.items():
        if name == function and (part is None or part in str(path)):
            return positions
    return ()


def _scan():
    events, keys, unknown = set(), set(EXTRA_DETAIL_KEYS), []
    for path in sorted((ROOT / "socify").rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for call in ast.walk(tree):
            if not isinstance(call, ast.Call):
                continue
            for position in _matches(call, path, EVENT_ARGUMENTS):
                if len(call.args) <= position:
                    continue
                argument = call.args[position]
                if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
                    events.add(argument.value)
                    continue
                site = (path.name, ast.unparse(argument))
                if site in DYNAMIC:
                    events |= DYNAMIC[site]
                else:
                    unknown.append(f"{path.relative_to(ROOT)}:{call.lineno} {site[1]}")
            candidates = [keyword.value for keyword in call.keywords if keyword.arg == "details"]
            candidates += [call.args[position] for position in _matches(call, path, DETAIL_ARGUMENTS) if len(call.args) > position]
            for candidate in candidates:
                if isinstance(candidate, ast.Dict):
                    keys |= {key.value for key in candidate.keys if isinstance(key, ast.Constant) and isinstance(key.value, str)}
    return events, keys, unknown


def _catalogs():
    app = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
    labels = json.JSONDecoder().raw_decode(app.split("const auditLabels = ", 1)[1])[0]
    script = (ROOT / "static" / "localization.js").read_text(encoding="utf-8")
    english = json.JSONDecoder().raw_decode(script.split("const english = ", 1)[1])[0]
    return labels, english


def test_every_recorded_event_and_detail_key_has_a_label():
    events, keys, unknown = _scan()
    assert not unknown, "Event names built at run time need their values listed in DYNAMIC:\n" + "\n".join(unknown)
    assert len(events) > 150, len(events)  # the scan really found the server's events
    labels, _ = _catalogs()
    missing = sorted((events | keys | DETAIL_VALUES) - labels.keys())
    assert not missing, "Missing audit labels in static/app.js auditLabels:\n" + "\n".join(missing)


def test_every_audit_label_is_arabic_with_an_english_translation():
    labels, english = _catalogs()
    for key, value in labels.items():
        assert re.fullmatch(r"[a-z][a-z0-9_]*", key), key
        assert re.search(r"[؀-ۿ]", value), (key, value)
        assert value in english, (key, value)
        assert not re.search(r"[؀-ۿ]", english[value]), (key, english[value])
        assert "_" not in english[value], (key, english[value])


def test_audit_page_custody_and_case_activity_use_the_catalogue():
    app = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
    autopsy = (ROOT / "static" / "autopsy.js").read_text(encoding="utf-8")
    assert "const label = auditLabel;" in app
    # Recorded report values (template, language, sharing profile, regulator, step) read as the case activity reads them:
    # the demo's audit page once showed "sama_formal" for a regulatory report.
    assert "autopsyReportValue(key, value)" in app
    reports = (ROOT / "static" / "autopsy_reports.js").read_text(encoding="utf-8")
    for value in ("investigation", "executive_brief", "nca_notification", "sama_formal", "full", "metadata_only_v1"):
        assert f"{value}: SOCifyLocale.text(" in reports, value
    assert autopsy.count("auditLabel(row.action)") == 2
