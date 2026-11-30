"""Regulatory compliance: verified catalogues, suggested controls, team deadlines, audited NCA and SAMA steps."""

import contextlib
import io
import json
from datetime import timedelta

import pytest

from socify import compliance
from socify.timeutils import utc_now


def _iso(moment):
    return moment.isoformat().replace("+00:00", "Z")


def test_builtin_catalogues_hold_the_verified_structure():
    catalogs = compliance.builtin_catalogs()
    assert set(catalogs) == {"nca-ecc-2-2024", "nca-ccc-2-2024", "sama-csf-1-0"}
    ecc = {item["id"]: item for item in catalogs["nca-ecc-2-2024"]["controls"]}
    assert len([item for item in ecc.values() if item["level"] == "domain"]) == 4
    assert len([item for item in ecc.values() if item["level"] == "subdomain"]) == 28
    assert ecc["2-13-3-3"]["text"]["en"] == "Reporting cybersecurity incidents to the NCA."
    assert ecc["2-12-3-5"]["text"]["en"] == "Retention period of cybersecurity event logs (shall be at least 12 months)."
    assert all(item["name"]["ar"] and item["name"]["en"] for item in ecc.values() if item["level"] in {"domain", "subdomain"})
    sama = catalogs["sama-csf-1-0"]
    assert [field["id"] for field in sama["report_fields"]] == list("abcdefghijk") and sama["source"]["summarised"] is True
    assert catalogs["nca-ccc-2-2024"]["source"]["translated"] == ["ar"]
    for catalog in catalogs.values():
        assert catalog["source"]["url"].startswith("https://") and catalog["source"]["checked"] == "2026-11-27"
        for item in catalog["controls"]:
            assert item.get("parent") is None or item["parent"] in {other["id"] for other in catalog["controls"]}
    for technique, controls in compliance.TECHNIQUE_CONTROLS.items():
        assert all(control in ecc for control in controls), technique


@pytest.mark.parametrize(
    "document",
    [
        {},
        {"id": "x", "authority": "NCA", "code": "C", "name": {"ar": "a", "en": "b"}, "source": {"url": "https://nca.gov.sa"}, "controls": []},
        {
            "id": "team-std",
            "authority": "NCA",
            "code": "C",
            "name": {"ar": "a", "en": "b"},
            "source": {"url": "http://nca.gov.sa"},
            "controls": [{"id": "1", "level": "domain", "name": {"ar": "a", "en": "b"}}],
        },
        {
            "id": "team-std",
            "authority": "NCA",
            "code": "C",
            "name": {"ar": "a", "en": "b"},
            "source": {"url": "https://nca.gov.sa"},
            "controls": [{"id": "1-1", "level": "subdomain", "parent": "1", "name": {"ar": "a", "en": "b"}}],
        },
        {
            "id": "team-std",
            "authority": "NCA",
            "code": "C",
            "name": {"ar": "a", "en": "b"},
            "source": {"url": "https://nca.gov.sa"},
            "controls": [{"id": "1", "level": "domain", "name": {"ar": "a", "en": "b"}, "script": "x"}],
        },
    ],
)
def test_imported_catalogues_are_validated(document):
    with pytest.raises(compliance.ValidationError):
        compliance.validate_catalog(document)


def _settings(client, regulators=("nca", "sama"), deadlines=None):
    body = {
        "regulators": list(regulators),
        "cloud_role": "tenant",
        "deadlines": deadlines
        or {"nca": {"initial": 60, "report": 60 * 24 * 3, "closure": None}, "sama": {"initial": 30, "report": 60 * 24 * 5, "closure": None}},
    }
    answer = client.put("/api/compliance/settings", json=body)
    assert answer.status_code == 200, answer.json
    return answer.json


def test_only_the_manager_sets_regulators_and_deadlines(client, login_as):
    login_as("analyst")
    assert client.put("/api/compliance/settings", json={"regulators": [], "cloud_role": "none", "deadlines": {}}).status_code == 403
    login_as("soc_manager")
    for bad in (
        {"regulators": ["cma"], "cloud_role": "none", "deadlines": {}},
        {"regulators": [], "cloud_role": "edge", "deadlines": {}},
        {"regulators": [], "cloud_role": "none", "deadlines": {"nca": {"initial": -1}}},
        {"regulators": [], "cloud_role": "none", "deadlines": {"nca": {"later": 5}}},
        {"regulators": [], "cloud_role": "none"},
    ):
        assert client.put("/api/compliance/settings", json=bad).status_code == 422, bad
    saved = _settings(client)
    assert saved["regulators"] == ["nca", "sama"] and saved["deadlines"]["nca"] == {"initial": 60, "report": 4320, "closure": None}
    assert {item["id"] for item in saved["catalogs"]} >= {"nca-ecc-2-2024", "nca-ccc-2-2024", "sama-csf-1-0"}


def test_a_case_gets_suggested_controls_from_its_techniques_and_the_team_regulators(client, login_as, autopsy_case, database):
    login_as("soc_manager")
    _settings(client)
    database.execute("UPDATE incident_cases SET mitre_ids = ?, severity = 'high' WHERE id = ?", (json.dumps(["T1566.002", "T1486"]), autopsy_case))
    database.commit()
    login_as("analyst")
    view = client.get(f"/api/cases/{autopsy_case}/compliance").json
    controls = {(item["catalog"], item["id"]): item for item in view["controls"]}
    assert ("nca-ecc-2-2024", "2-4") in controls and controls[("nca-ecc-2-2024", "2-4")]["reason"] == "T1566.002"
    assert ("nca-ecc-2-2024", "2-9") in controls and ("nca-ecc-2-2024", "2-13-3-3") in controls
    assert ("nca-ccc-2-2024", "2-11-T-1") in controls and ("sama-csf-1-0", "3.3.15-5") in controls
    assert controls[("nca-ecc-2-2024", "2-13-3-3")]["text"]["en"] == "Reporting cybersecurity incidents to the NCA."
    assert view["regulators"] == ["nca", "sama"] and view["can_update"] is True
    # The analyst drops a suggestion and adds a control; the dropped one is not suggested again.
    kept = [{key: item[key] for key in ("catalog", "id", "source", "reason")} for item in view["controls"] if item["id"] != "2-9"]
    kept.append({"catalog": "nca-ecc-2-2024", "id": "2-10", "source": "manual"})
    updated = client.put(
        f"/api/cases/{autopsy_case}/compliance",
        json={"version": view["version"], "controls": kept, "dismissed": [{"catalog": "nca-ecc-2-2024", "id": "2-9"}]},
    )
    assert updated.status_code == 200, updated.json
    again = client.get(f"/api/cases/{autopsy_case}/compliance").json
    assert all(item["id"] != "2-9" for item in again["controls"]) and all(item["id"] != "2-9" for item in again["suggested"])
    assert any(item["id"] == "2-10" and item["source"] == "manual" for item in again["controls"])
    stale = client.put(f"/api/cases/{autopsy_case}/compliance", json={"version": view["version"], "regulators": ["nca"]})
    assert stale.status_code == 409
    for bad in (
        {"controls": [{"catalog": "nca-ecc-2-2024", "id": "9-99"}]},
        {"regulators": ["cma"]},
        {"clock_started_at": _iso(utc_now() + timedelta(days=1)), "reason": "typo fix"},
        {"figures": {"customers_impacted": -3}},
    ):
        answer = client.put(f"/api/cases/{autopsy_case}/compliance", json={"version": again["version"], **bad})
        assert answer.status_code == 422, (bad, answer.json)
    login_as("instructor")
    assert client.get(f"/api/cases/{autopsy_case}/compliance").status_code == 404


def test_deadlines_run_from_the_clock_start_and_gates_stop_them(client, login_as, autopsy_case, database):
    login_as("soc_manager")
    _settings(client)
    database.execute("UPDATE incident_cases SET severity = 'high' WHERE id = ?", (autopsy_case,))
    database.commit()
    login_as("analyst")
    view = client.get(f"/api/cases/{autopsy_case}/compliance").json
    started = utc_now() - timedelta(minutes=50)
    moved = client.put(
        f"/api/cases/{autopsy_case}/compliance", json={"version": view["version"], "clock_started_at": _iso(started), "reason": "Detection was 50 minutes ago"}
    )
    assert moved.status_code == 200, moved.json
    items = {(item["regulator"], item["step"]): item for item in moved.json["deadlines"]}
    assert items[("sama", "initial")]["status"] == "overdue" and items[("nca", "initial")]["status"] == "due_soon"
    assert items[("nca", "report")]["status"] == "running" and items[("nca", "closure")]["status"] == "not_configured"
    login_as("soc_manager")
    listed = client.get("/api/compliance/deadlines").json["items"]
    assert listed[0]["case_id"] == autopsy_case and listed[0]["regulator"] == "sama" and listed[0]["status"] == "overdue"
    login_as("analyst")
    recorded = client.post(
        f"/api/cases/{autopsy_case}/compliance/gates", json={"gate": "nca_initial_notification", "occurred_at": _iso(utc_now() - timedelta(minutes=5))}
    )
    assert recorded.status_code == 201
    items = {(item["regulator"], item["step"]): item for item in recorded.json["deadlines"]}
    assert items[("nca", "initial")]["status"] == "met"
    late = client.post(f"/api/cases/{autopsy_case}/compliance/gates", json={"gate": "sama_it_risk_notified"}).json
    assert {(item["regulator"], item["step"]): item for item in late["deadlines"]}[("sama", "initial")]["status"] == "met_late"
    haseen = client.post(f"/api/cases/{autopsy_case}/compliance/gates", json={"gate": "nca_haseen_reference", "value": "HSN-2026-00412"}).json
    assert haseen["gates"]["nca_haseen_reference"]["value"] == "HSN-2026-00412" and haseen["gates"]["nca_haseen_reference"]["recorded_by_name"]
    media = client.post(
        f"/api/cases/{autopsy_case}/compliance/gates", json={"gate": "sama_media_no_objection", "value": "requested", "note": "Press office asked"}
    ).json
    assert media["gates"]["sama_media_no_objection"]["value"] == "requested"
    for bad in (
        {"gate": "nca_haseen_reference", "value": "<script>"},
        {"gate": "sama_media_no_objection", "value": "maybe"},
        {"gate": "nca_initial_notification", "value": "x"},
        {"gate": "nca_initial_notification", "occurred_at": _iso(utc_now() + timedelta(days=2))},
        {"gate": "unknown"},
    ):
        assert client.post(f"/api/cases/{autopsy_case}/compliance/gates", json=bad).status_code == 422, bad
    custody = [
        row[0] for row in database.execute("SELECT action FROM autopsy_custody WHERE case_id = ? AND action LIKE 'regulatory_%' ORDER BY id", (autopsy_case,))
    ]
    assert custody == ["regulatory_gate_recorded"] * 4


def test_a_low_incident_does_not_start_the_sama_notification_clock_and_unapplied_regulators_refuse_gates(client, login_as, autopsy_case, database):
    login_as("soc_manager")
    _settings(client, regulators=("sama",))
    database.execute("UPDATE incident_cases SET severity = 'low' WHERE id = ?", (autopsy_case,))
    database.commit()
    login_as("analyst")
    view = client.get(f"/api/cases/{autopsy_case}/compliance").json
    # Below high severity the team's regulators are not applied until someone decides the case is reportable.
    assert view["regulators"] == [] and view["deadlines"] == [] and view["version"] == 0
    applied = client.put(f"/api/cases/{autopsy_case}/compliance", json={"version": 0, "regulators": ["sama"]}).json
    assert {(item["regulator"], item["step"]): item["status"] for item in applied["deadlines"]}[("sama", "initial")] == "not_required"
    refused = client.post(f"/api/cases/{autopsy_case}/compliance/gates", json={"gate": "nca_initial_notification"})
    assert refused.status_code == 409 and refused.json["error"]["code"] == "REGULATOR_NOT_APPLIED"


def test_a_manager_imports_a_framework_from_its_official_text(client, login_as):
    document = {
        "id": "team-cscc-1-2019",
        "authority": "NCA",
        "code": "CSCC-1:2019",
        "name": {"ar": "ضوابط الأمن السيبراني للأنظمة الحساسة", "en": "Critical Systems Cybersecurity Controls"},
        "source": {"url": "https://nca.gov.sa/", "checked": "2026-11-27"},
        "controls": [{"id": "2", "level": "domain", "name": {"ar": "تعزيز الأمن السيبراني", "en": "Cybersecurity Defense"}}],
    }
    upload = {"file": (io.BytesIO(json.dumps(document).encode()), "cscc.json")}
    login_as("analyst")
    assert client.post("/api/compliance/catalogs", data=upload, content_type="multipart/form-data").status_code == 403
    login_as("soc_manager")
    upload = {"file": (io.BytesIO(json.dumps(document).encode()), "cscc.json")}
    assert client.post("/api/compliance/catalogs", data=upload, content_type="multipart/form-data").status_code == 201
    builtin = {**document, "id": "nca-ecc-2-2024"}
    upload = {"file": (io.BytesIO(json.dumps(builtin).encode()), "ecc.json")}
    assert client.post("/api/compliance/catalogs", data=upload, content_type="multipart/form-data").json["error"]["code"] == "CATALOG_BUILTIN"
    listed = {item["id"]: item for item in client.get("/api/compliance/settings").json["catalogs"]}
    assert listed["team-cscc-1-2019"]["builtin"] is False and client.get("/api/compliance/catalogs/team-cscc-1-2019").json["code"] == "CSCC-1:2019"


@pytest.mark.parametrize("language", ["ar", "en"])
def test_regulatory_report_templates_render_from_the_case_and_its_compliance(client, login_as, autopsy_case, database, language):
    from socify.autopsy_report_render import render_docx, render_html

    login_as("soc_manager")
    _settings(client)
    database.execute("UPDATE incident_cases SET severity = 'high', title_en = 'Invoice phishing' WHERE id = ?", (autopsy_case,))
    database.commit()
    base = f"/api/cases/{autopsy_case}"
    for kind, body in (
        ("asset", {"name": "FIN-WS-07", "type": "workstation", "role": "affected", "importance": "high"}),
        ("indicator", {"type": "domain", "value": "invoice-update.example", "classification": "observable", "source": "Proxy log"}),
    ):
        assert client.post(f"{base}/records/{kind}", json=body).status_code == 201, kind
    view = client.get(f"{base}/compliance").json
    client.put(
        f"{base}/compliance",
        json={
            "version": view["version"],
            "figures": {
                "customers_impacted": 1200,
                "estimated_cost": 85000,
                "corrective_cost": 12000.5,
                "currency": "SAR",
                "impact": "Mailbox access for two days",
            },
        },
    )
    client.post(f"{base}/compliance/gates", json={"gate": "nca_haseen_reference", "value": "HSN-2026-00412"})
    client.post(f"{base}/compliance/gates", json={"gate": "sama_media_no_objection", "value": "granted"})
    version = client.get(base).json["version"]
    assert client.post(f"{base}/reports", json={"version": version, "template": "sama_formal", "profile": "metadata_only_v1"}).status_code == 422
    assert client.post(f"{base}/reports", json={"version": version, "template": "board_pack"}).status_code == 422
    expected = {
        "executive_brief": ("ملخص الحادثة", "Incident summary"),
        "nca_notification": ("حزمة مؤشرات الاختراق", "IoC package"),
        "sama_formal": ("(ك) التكلفة التقديرية للإجراءات التصحيحية", "(k) Estimated cost of corrective actions"),
    }
    for template, headings in expected.items():
        created = client.post(f"{base}/reports", json={"version": client.get(base).json["version"], "template": template, "language": language})
        assert created.status_code == 202, created.json
        snapshot = client.get(f"{base}/reports/{created.json['id']}").json["payload"]
        assert snapshot["template"] == template and snapshot["language"] == language and snapshot["compliance"]["figures"]["customers_impacted"] == 1200
        html = render_html(snapshot)
        assert headings[0 if language == "ar" else 1] in html and created.json["sha256"] in html
        assert f'lang="{language}" dir="{"rtl" if language == "ar" else "ltr"}"' in html
        assert render_docx(snapshot)[:2] == b"PK"
        if template == "nca_notification":
            assert "invoice-update.example" in html and "HSN-2026-00412" in html and "2-13-3-3" in html
        if template == "sama_formal":
            assert "12,000.50 SAR" in html and "85,000.00 SAR" in html and "FIN-WS-07" in html
            assert ("مُنحت" if language == "ar" else "Granted") in html


VALID_CATALOG = {
    "id": "team-std",
    "authority": "NCA",
    "code": "STD-1:2026",
    "name": {"ar": "معيار الفريق", "en": "Team standard"},
    "source": {"url": "https://nca.gov.sa/", "documents": ["https://nca.gov.sa/std.pdf"], "checked": "2026-11-29", "translated": ["ar"], "summarised": False},
    "controls": [
        {"id": "1", "level": "domain", "name": {"ar": "أ", "en": "A"}},
        {"id": "1-1", "level": "control", "parent": "1", "text": {"ar": "ب", "en": "B"}},
    ],
    "report_fields": [{"id": "a", "name": {"ar": "حقل", "en": "Field"}}],
}
# Every place a malformed value used to reach code that crashed (500) or was silently cut or dropped.
MALFORMED = [
    ("authority", 7),
    ("authority", " "),
    ("authority", "N" * 41),
    ("code", ["CSCC"]),
    ("code", ""),
    ("source", {"url": "https://nca.gov.sa/", "documents": 5}),
    ("source", {"url": "https://nca.gov.sa/", "documents": ["http://nca.gov.sa/x.pdf"]}),
    ("source", {"url": "https://nca.gov.sa/", "documents": [f"https://nca.gov.sa/{n}.pdf" for n in range(11)]}),
    ("source", {"url": "https://nca.gov.sa/", "translated": 1}),
    ("source", {"url": "https://nca.gov.sa/", "translated": [["ar"]]}),
    ("source", {"url": "https://nca.gov.sa/", "translated": ["fr"]}),
    ("source", {"url": "https://nca.gov.sa/", "checked": 20261129}),
    ("source", {"url": "https://nca.gov.sa/", "checked": "yesterday"}),
    ("source", {"url": "https://nca.gov.sa/", "summarised": "yes"}),
    ("source", {"url": "https://nca.gov.sa/", "mirror": "https://example.test"}),
    ("report_fields", {"id": "a"}),
    ("report_fields", [{"name": {"ar": "حقل", "en": "Field"}}]),
    ("report_fields", [{"id": ["a"], "name": {"ar": "حقل", "en": "Field"}}]),
    ("report_fields", [{"id": "abcde", "name": {"ar": "حقل", "en": "Field"}}]),
    ("report_fields", [{"id": "a", "name": {"ar": "حقل", "en": "Field"}}, {"id": "a", "name": {"ar": "حقل", "en": "Field"}}]),
    ("report_fields", [{"id": "a", "name": "Field"}]),
    ("report_fields", [{"id": "a", "name": {"ar": "حقل", "en": "Field"}, "extra": 1}]),
    ("report_fields", [{"id": str(n), "name": {"ar": "حقل", "en": "Field"}} for n in range(21)]),
    ("controls", [{"id": "1", "level": ["domain"], "name": {"ar": "أ", "en": "A"}}]),
    (
        "controls",
        [{"id": "1", "level": "domain", "name": {"ar": "أ", "en": "A"}}, {"id": "2", "level": "control", "parent": ["1"], "text": {"ar": "ب", "en": "B"}}],
    ),
    ("controls", [{"id": "1", "level": "domain", "name": {"ar": "أ", "en": "A"}, "audience": ["provider"]}]),
    ("controls", [{"id": "1", "level": "domain", "name": {"ar": "أ", "en": "A"}, "audience": "everyone"}]),
]


def test_a_valid_catalogue_is_kept_whole():
    assert compliance.validate_catalog(VALID_CATALOG)["report_fields"] == [{"id": "a", "name": {"ar": "حقل", "en": "Field"}}]


@pytest.mark.parametrize(("field", "value"), MALFORMED)
def test_a_malformed_catalogue_field_is_refused_never_cut_or_crashed(field, value):
    with pytest.raises(compliance.ValidationError):
        compliance.validate_catalog({**VALID_CATALOG, field: value})


@pytest.mark.parametrize(("field", "value"), MALFORMED)
def test_importing_a_malformed_catalogue_answers_422(client, login_as, field, value):
    login_as("soc_manager")
    upload = {"file": (io.BytesIO(json.dumps({**VALID_CATALOG, field: value}).encode()), "catalog.json")}
    answer = client.post("/api/compliance/catalogs", data=upload, content_type="multipart/form-data")
    assert answer.status_code == 422 and answer.json["error"]["code"] == "INVALID_CATALOG"


def test_any_json_value_in_any_catalogue_field_is_refused_or_accepted_never_a_crash():
    from hypothesis import given, settings
    from hypothesis import strategies as st

    values = st.recursive(
        st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False) | st.text(max_size=8),
        lambda children: (
            st.lists(children, max_size=3) | st.dictionaries(st.sampled_from(["id", "ar", "en", "name", "url", "level", "x"]), children, max_size=3)
        ),
        max_leaves=6,
    )
    paths = [
        ("authority",),
        ("code",),
        ("name",),
        ("source",),
        ("source", "documents"),
        ("source", "translated"),
        ("source", "checked"),
        ("source", "note"),
        ("report_fields",),
        ("controls",),
        ("controls", 1, "parent"),
        ("controls", 1, "level"),
        ("controls", 0, "audience"),
    ]

    @settings(max_examples=300, deadline=None)
    @given(st.sampled_from(paths), values)
    def check(path, value):
        document = json.loads(json.dumps(VALID_CATALOG))
        target = document
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value
        # Refused (ValidationError) or accepted: anything else raised here fails the test.
        with contextlib.suppress(compliance.ValidationError):
            compliance.validate_catalog(document)

    check()
