"""An English investigation report is English throughout (cover, revision, notice, section titles, field labels, worded
values, metrics, limitations, quick-report answers, task titles) in HTML, the PDF's page, DOCX and Markdown; regulatory
reports word every case status. Evidence and user text are never translated."""

import io
import json
import re
from pathlib import Path

import pytest
from docx import Document

from socify import regulatory_reports
from socify.autopsy_report_render import ENUM_LABELS, ENUM_LABELS_EN, LABELS, LABELS_EN, _render_html, prepare, render_docx, render_html, render_markdown
from socify.autopsy_reports import STATES, build_snapshot
from socify.cases import _case_row
from socify.report_language import ENGLISH

ARABIC = re.compile(r"[؀-ۿݐ-ݿࢠ-ࣿﭐ-﷿ﹰ-ﻼ]")
ROOT = Path(__file__).resolve().parents[2]


def test_the_report_vocabulary_is_complete_english_and_matches_the_interface():
    catalog = json.JSONDecoder().raw_decode((ROOT / "static" / "localization.js").read_text(encoding="utf-8").split("const english = ", 1)[1])[0]
    assert not [value for value in ENGLISH.values() if ARABIC.search(value)]
    # The same Arabic reads the same in the report and on the screens.
    assert {key: (value, catalog[key]) for key, value in ENGLISH.items() if key in catalog and catalog[key] != value} == {}
    assert not [label for label in LABELS_EN.values() if ARABIC.search(label)]
    assert not [label for label in ENUM_LABELS_EN.values() if ARABIC.search(label)]
    assert set(LABELS_EN) == set(LABELS) and set(ENUM_LABELS_EN) >= set(ENUM_LABELS)


@pytest.fixture
def english_snapshot(app, client, login_as, autopsy_case, database):
    login_as("analyst")
    base = f"/api/cases/{autopsy_case}"
    database.execute(
        "UPDATE incident_cases SET title = 'Phishing against finance', title_en = 'Phishing against finance', status = 'awaiting_review' WHERE id = ?",
        (autopsy_case,),
    )
    assert client.post(base + "/records/asset", json={"name": "FIN-WS-07", "type": "workstation", "role": "affected", "importance": "high"}).status_code == 201
    indicator = {"type": "ip", "value": "203.0.113.7", "classification": "observable", "source": "Mail gateway"}
    assert client.post(base + "/records/indicator", json=indicator).status_code == 201
    guide = client.get(base + "/quick-report").json
    answers = {question["id"]: question["options"][1]["value"] for question in guide["questions"]}
    assert client.put(base + "/quick-report", json={"answers": answers}).status_code == 200
    login_as("soc_manager")
    with app.test_request_context():
        from flask import session

        with client.session_transaction() as saved:
            session.update(dict(saved))
        payload = build_snapshot(_case_row(autopsy_case), 3, "full", "investigation", "en")
    # A metrics diagnostic as the snapshot records it, so its English wording is exercised too.
    payload["metrics"]["issues"] = ["detection: future timestamp"]
    return payload


def _english_only(text, where):
    # Every piece of Arabic text, between tags or line breaks, so one run lists all of them.
    pieces = sorted({piece.strip() for piece in re.split(r"<[^>]+>|\n", text) if ARABIC.search(piece)})
    assert not pieces, f"Arabic in the English {where}:\n" + "\n".join(pieces)


def test_an_english_investigation_report_has_no_arabic_chrome_in_any_format(english_snapshot):
    payload = english_snapshot
    page = render_html(payload)
    _english_only(page, "HTML")
    assert 'lang="en" dir="ltr"' in page and "Revision 3" in page and "Security incident triage" in page
    assert "Awaiting review" in page and "awaiting_review" not in page
    # The PDF is drawn from this page (print fonts), so its text is the same.
    _english_only(_render_html(payload, prepare(payload), True), "PDF page")
    markdown = render_markdown(payload)
    _english_only(markdown, "Markdown")
    assert "Investigation report" in markdown
    document = Document(io.BytesIO(render_docx(payload)))
    text = "\n".join(
        [*(paragraph.text for paragraph in document.paragraphs), *(cell.text for table in document.tables for row in table.rows for cell in row.cells)]
    )
    _english_only(text, "DOCX")
    assert "Investigation report" in text and "Revision 3" in text
    titles = [title for title, _ in prepare(payload)["sections"]]
    assert LABELS_EN["limitations"] in titles and LABELS_EN["metrics"] in titles
    assert any(title.startswith("1. ") for title in titles), titles


def test_the_arabic_report_is_unchanged_in_its_own_language(english_snapshot):
    payload = {**english_snapshot, "language": "ar"}
    page = render_html(payload)
    assert 'lang="ar" dir="rtl"' in page and "تقرير فرز وتحقيق سريع في حادثة أمنية" in page and "الإصدار 3" in page
    assert LABELS["limitations"] in page and "بانتظار المراجعة" in page


def test_user_text_is_never_translated(english_snapshot):
    # A case titled with a word the report also uses as a label keeps its own title.
    payload = {**english_snapshot, "case": {**english_snapshot["case"], "title": "مفتوحة", "title_en": None}}
    page = render_html(payload)
    assert "مفتوحة" in page


def test_every_case_status_has_words_in_regulatory_reports():
    assert set(STATES) <= set(regulatory_reports.CASE_STATUS)


@pytest.mark.parametrize("template", ["executive_brief", "nca_notification", "sama_formal"])
@pytest.mark.parametrize("language", ["ar", "en"])
def test_an_awaiting_review_case_reads_in_words_in_every_regulatory_report(english_snapshot, template, language):
    payload = {
        **english_snapshot,
        "template": template,
        "language": language,
        "compliance": {"regulators": ["nca", "sama"], "controls": [], "deadlines": [], "gates": {}, "figures": {}},
    }
    word = regulatory_reports.CASE_STATUS["awaiting_review"][0 if language == "ar" else 1]
    document = Document(io.BytesIO(render_docx(payload)))
    docx_text = "\n".join(cell.text for table in document.tables for row in table.rows for cell in row.cells)
    for name, text in (("HTML", render_html(payload)), ("Markdown", render_markdown(payload)), ("DOCX", docx_text)):
        assert "awaiting_review" not in text, name
        # The SAMA formal report does not print the case status; the brief and the NCA notification do, in words.
        if template != "sama_formal":
            assert word in text, name
