"""The isolated renderer imports the report modules, then blocks file access: rendering must not import anything new."""

import json
import subprocess
import sys

SCRIPT = r"""
import json, sys
import socify.autopsy_report_render as render
before = {name for name in sys.modules if name.startswith("socify")}
payload = json.loads(sys.argv[1])
for template in ("executive_brief", "nca_notification", "sama_formal"):
    for language in ("ar", "en"):
        render.render_html({**payload, "template": template, "language": language})
        render.render_docx({**payload, "template": template, "language": language})
after = {name for name in sys.modules if name.startswith("socify")}
print(json.dumps(sorted(after - before)))
"""


def test_regulatory_rendering_imports_no_socify_module_after_the_renderer_loads():
    payload = {
        "schema": "socify-report/1",
        "revision": 1,
        "case": {"reference": "CASE-1", "title": "حادثة", "title_en": "Incident", "severity": "high", "status": "investigating", "closed_at": None},
        "context": {"classification": "confidential", "attack_outcome": "unknown"},
        "metrics": {"milestones": {"first_evidenced_activity": "2026-11-20T07:00:00Z"}},
        "records": {"asset": [{"payload": {"name": "FS-02", "type": "database", "role": "affected", "importance": "critical"}}]},
        "compliance": {
            "regulators": ["nca", "sama"],
            "controls": [
                {
                    "catalog": "nca-ecc-2-2024",
                    "id": "2-13-3-3",
                    "code": "ECC-2:2024",
                    "authority": "NCA",
                    "text": {"ar": "تبليغ الهيئة", "en": "Reporting to the NCA."},
                }
            ],
            "clock_started_at": "2026-11-20T08:00:00Z",
            "figures": {"estimated_cost": 1000, "currency": "SAR"},
            "gates": {"nca_haseen_reference": {"value": "HSN-1", "occurred_at": "2026-11-20T09:00:00Z"}},
            "deadlines": [{"regulator": "nca", "step": "initial", "status": "met", "due_at": "2026-11-20T09:00:00Z", "done_at": "2026-11-20T08:30:00Z"}],
        },
        "containment": [],
    }
    result = subprocess.run([sys.executable, "-c", SCRIPT, json.dumps(payload)], capture_output=True, text=True, check=True)  # noqa: S603 - this interpreter and a fixed script
    assert json.loads(result.stdout.strip().splitlines()[-1]) == []
