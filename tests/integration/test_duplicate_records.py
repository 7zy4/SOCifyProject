"""One host or value is one record in a case: the records API refuses a duplicate asset as it refuses a duplicate
indicator, alerts attached to a case add no second copy, and a report counts an asset once even in a case recorded
before the rule (demo case 1 once held five identical FIN-WS-07 assets from repeated runs)."""

import json
import re

from socify import regulatory_reports
from socify.autopsy_report_render import render_markdown

WORKSTATION = {"name": "FIN-WS-07", "type": "workstation", "role": "affected", "importance": "high"}


def _asset(client, case_id, **changes):
    return client.post(f"/api/cases/{case_id}/records/asset", json={**WORKSTATION, **changes})


def test_a_duplicate_asset_is_refused_by_name_and_type(client, login_as, autopsy_case, database):
    login_as("analyst")
    first = _asset(client, autopsy_case)
    assert first.status_code == 201
    for name in ("FIN-WS-07", "fin-ws-07", "  FIN-WS-07 "):
        refused = _asset(client, autopsy_case, name=name, importance="low")
        assert refused.status_code == 409, name
        assert refused.json["error"]["code"] == "DUPLICATE_ASSET" and refused.json["error"]["details"]["record_id"] == first.json["id"]
    # The same name as another type of asset is another asset.
    assert _asset(client, autopsy_case, type="web_server").status_code == 201
    assert database.execute("SELECT COUNT(*) FROM autopsy_records WHERE case_id = ? AND kind = 'asset'", (autopsy_case,)).fetchone()[0] == 2


def test_renaming_an_asset_onto_another_is_refused(client, login_as, autopsy_case):
    login_as("analyst")
    _asset(client, autopsy_case)
    other = _asset(client, autopsy_case, name="FIN-WS-08").json
    renamed = client.patch(
        f"/api/cases/{autopsy_case}/records/{other['id']}", json={"version": other["version"], "payload": {**WORKSTATION, "name": "fin-ws-07"}}
    )
    assert renamed.status_code == 409 and renamed.json["error"]["code"] == "DUPLICATE_ASSET"
    # Editing an asset without renaming it onto another stays possible.
    kept = client.patch(
        f"/api/cases/{autopsy_case}/records/{other['id']}",
        json={"version": other["version"], "payload": {**WORKSTATION, "name": "FIN-WS-08", "importance": "critical"}},
    )
    assert kept.status_code == 200


def test_a_report_counts_an_asset_recorded_twice_once():
    records = {
        "asset": [{"payload": WORKSTATION}, {"payload": {**WORKSTATION, "name": "fin-ws-07 "}}, {"payload": {**WORKSTATION, "name": "FIN-WS-08"}}],
        "indicator": [{"payload": {"type": "ip", "value": "198.51.100.42"}}, {"payload": {"type": "ip", "value": "198.51.100.42"}}],
    }
    assert [item["name"] for item in regulatory_reports._records({"records": records}, "asset")] == ["FIN-WS-07", "FIN-WS-08"]
    assert len(regulatory_reports._records({"records": records}, "indicator")) == 1
    payload = {
        "schema": "socify-report/1",
        "revision": 1,
        "template": "executive_brief",
        "language": "en",
        "case": {"reference": "CASE-1", "title": "حادثة", "title_en": "Incident", "severity": "high", "status": "investigating", "closed_at": None},
        "context": {},
        "metrics": {"milestones": {}},
        "records": records,
        "compliance": {"regulators": [], "controls": [], "gates": {}, "deadlines": [], "figures": {}},
        "containment": [],
    }
    brief = render_markdown(payload)
    assert re.search(r"Assets affected \| 2 \|", brief), brief
    listed = render_markdown({**payload, "template": "nca_notification"})
    assert listed.count("FIN-WS-07") == 1 and listed.count("FIN-WS-08") == 1
    # The snapshot itself keeps every record: only the report reads distinct assets.
    assert len(json.loads(json.dumps(payload))["records"]["asset"]) == 3
