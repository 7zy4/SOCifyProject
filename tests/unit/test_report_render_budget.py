"""The isolated report renderer's budget: configurable within safe bounds, the PDF drawn from the bundled TrueType
faces (checked against their manifest) so no render spends its CPU decompressing WOFF2 fonts, every format built from
one canonicalisation and one document model, and the next report process prepared before its request."""

import copy
import hashlib
import io
import json
import sys
import time
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from socify import analysis_sandbox, autopsy_worker
from socify import autopsy_report_render as render
from socify.autopsy_worker import analysis_limit, report_timeout
from socify.report_brand import PRINT_FACES, print_font_files, report_style

ROOT = Path(__file__).resolve().parents[2]


def large_investigation(records=240):
    """A demo-sized investigation (about 1,400 report lines): evidence, timeline and indicators mixing Arabic notes with
    Latin identifiers, hashes, addresses and times."""
    evidence = [
        {
            "id": index,
            "title": f"Evidence INV-{index:03d}",
            "details": f"ملاحظة المحلل رقم {index} على الرسالة / Analyst note {index}",
            "sha256": hashlib.sha256(str(index).encode()).hexdigest(),
            "original_filename": f"mailbox-{index}.eml",
            "collected_at": "2026-11-26T12:37:53.396550Z",
            "status": "verified",
        }
        for index in range(records)
    ]
    timeline = [
        {"id": 1000 + index, "payload": {"title": f"حدث دخول {index}", "event_time": "2026-11-02T09:00:00Z", "source_ip": f"10.0.{index % 250}.7"}}
        for index in range(records // 2)
    ]
    indicators = [
        {"id": 2000 + index, "payload": {"value": f"https://invoice-{index}.example/review?id={index}", "type": "url"}} for index in range(records // 2)
    ]
    return {
        "schema": "socify-report/1",
        "revision": 7,
        "case": {"title": "رسالة الفاتورة المشبوهة - INV-042", "title_en": "Suspicious invoice message - INV-042", "reference": "CASE-2026-000001"},
        "summary": {"alert_verdict": "undetermined", "counts": {"alerts": 5, "evidence": records}},
        "records": {"timeline": timeline, "indicator": indicators},
        "evidence": evidence,
    }


def counted(monkeypatch, name):
    calls = []
    original = getattr(render, name)

    def wrapper(*args, **kwargs):
        calls.append(name)
        return original(*args, **kwargs)

    monkeypatch.setattr(render, name, wrapper)
    return calls


@pytest.mark.parametrize("template", ["investigation", "executive_brief", "nca_notification", "sama_formal"])
def test_render_files_canonicalises_and_builds_the_document_model_once(monkeypatch, template):
    payload = {**large_investigation(30), "template": template, "language": "ar"}
    before = copy.deepcopy(payload)
    investigation = template == "investigation"
    # One report_blocks call per section: each section's lines are built once and shared by HTML, PDF, Markdown and Word.
    expected = {"canonical": 1, "sections": 1, "report_blocks": sum(1 for _ in render.sections(payload)), "regulatory_document": 0}
    if not investigation:
        expected = {"canonical": 1, "sections": 0, "report_blocks": 0, "regulatory_document": 1}
    monkeypatch.setattr(render, "_pdf_bytes", lambda printable: b"%PDF-" + hashlib.sha256(printable.encode()).hexdigest().encode())
    calls = {name: counted(monkeypatch, name) for name in expected}
    files = render.render_files(payload)
    assert {name: len(found) for name, found in calls.items()} == expected
    assert payload == before, "rendering must never change the snapshot"
    assert files["json"] == json.dumps(before, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


@pytest.mark.parametrize("template", ["investigation", "nca_notification"])
@pytest.mark.parametrize("language", ["ar", "en"])
def test_render_files_matches_each_public_renderer(monkeypatch, template, language):
    payload = {**large_investigation(12), "template": template, "language": language}
    monkeypatch.setattr(render, "_pdf_bytes", lambda printable: printable.encode())
    files = render.render_files(payload)
    assert files["html"].decode() == render.render_html(payload)
    assert files["md"].decode() == render.render_markdown(payload)
    assert files["pdf"].decode() == render.render_html(payload, print_fonts=True)
    assert files["pdf"] == render.render_pdf(payload)

    def body(content):
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            return archive.read("word/document.xml")

    assert body(files["docx"]) == body(render.render_docx(payload))


def test_large_investigation_text_formats_stay_within_a_small_cpu_budget():
    """HTML, Markdown and Word for a demo-sized case: the Word rows were quadratic, then seconds of python-docx element
    building; they are now written as XML once per table."""
    payload = large_investigation()
    model = render.prepare(payload)
    lines = sum(len(content) for _, blocks in model["sections"] for _, content, _ in blocks)
    assert lines >= 1200
    started = time.process_time()
    render._render_html(payload, model, False)
    render._render_html(payload, model, True)
    render._render_markdown(payload, model)
    document = render._render_docx(payload, model)
    spent = time.process_time() - started
    assert spent < 6, f"text formats took {spent:.2f}s of CPU for {lines} lines"
    with zipfile.ZipFile(io.BytesIO(document)) as archive:
        xml = archive.read("word/document.xml").decode()
    assert xml.count("<w:tr>") + xml.count("<w:tr ") >= lines


def test_line_isolates_are_single_and_only_where_direction_can_change():
    # A value that is one Latin run is one left-to-right isolate, never an auto isolate around it.
    assert render.line_html("مرجع القضية: CASE-2026-000001") == 'مرجع القضية: <bdi dir="ltr">CASE-2026-000001</bdi>'
    # A mixed value keeps its auto isolate with the Latin run isolated inside it.
    assert render.line_html("العنوان: رسالة - INV-042", rtl=True) == 'العنوان: <bdi dir="auto">رسالة - <bdi dir="ltr">INV-042</bdi></bdi>'
    # A purely Arabic value needs no isolate in an Arabic document, but keeps it in a left-to-right one.
    assert render.line_html("الحالة: قيد التحقيق", rtl=True) == "الحالة: قيد التحقيق"
    assert render.line_html("الحالة: قيد التحقيق") == 'الحالة: <bdi dir="auto">قيد التحقيق</bdi>'
    # An invisible left-to-right mark is a left-to-right character: the value stays isolated.
    assert render.line_html("الحالة: قيد‎ التحقيق", rtl=True).startswith('الحالة: <bdi dir="auto">')
    # Markup in retained text stays escaped on every path.
    assert render.line_html("الدليل: <script>", rtl=True) == 'الدليل: <bdi dir="ltr">&lt;script&gt;</bdi>'
    # An English line in an English report has nothing whose direction can change: no isolate at all, markup escaped.
    assert render.line_html("Case reference: CASE-2026-000001") == "Case reference: CASE-2026-000001"
    assert render.line_html("Evidence: <script>") == "Evidence: &lt;script&gt;"
    # A line with Arabic user text in it keeps the isolates, as in an Arabic report.
    assert render.line_html("Title: رسالة - INV-042") == '<bdi dir="ltr">Title</bdi>: <bdi dir="auto">رسالة - <bdi dir="ltr">INV-042</bdi></bdi>'


def test_the_pdf_resolves_auto_isolates_as_a_browser_does():
    """WeasyPrint gives dir="auto" its parent's direction; the PDF markup resolves it from the first strong character."""
    # An English sentence in an Arabic report, an Arabic one in an English report.
    assert render.printable_isolates('<bdi dir="auto">Disable the account.</bdi>') == '<bdi dir="ltr">Disable the account.</bdi>'
    assert render.printable_isolates('<bdi dir="auto">عطّل الحساب.</bdi>') == '<bdi dir="rtl">عطّل الحساب.</bdi>'
    # Nested isolates are skipped when looking for the first strong character, and stay as they are.
    nested = '<bdi dir="auto"><bdi dir="ltr">INV-042</bdi> - رسالة</bdi>'
    assert render.printable_isolates(nested) == '<bdi dir="rtl"><bdi dir="ltr">INV-042</bdi> - رسالة</bdi>'
    # Only neutral characters outside the nested isolates: left to right, as for a bdi element in HTML.
    assert render.printable_isolates('<bdi dir="auto"><bdi dir="ltr">phishing</bdi>، <bdi dir="ltr">INV-042</bdi></bdi>').startswith('<bdi dir="ltr">')
    # A bdi without dir is an auto isolate; other attributes and escaped text are kept; explicit directions are untouched.
    assert render.printable_isolates("<bdi>&lt;ملاحظة&gt;</bdi>") == '<bdi dir="rtl">&lt;ملاحظة&gt;</bdi>'
    assert render.printable_isolates('<bdi dir="auto" data-ui-copy>مرحبا</bdi>') == '<bdi dir="rtl" data-ui-copy>مرحبا</bdi>'
    for explicit in ('<bdi dir="ltr">مرحبا</bdi>', '<bdi dir="rtl" class="report-time">12:00 UTC</bdi>'):
        assert render.printable_isolates(explicit) == explicit


def test_every_pdf_is_laid_out_from_resolved_isolates(monkeypatch):
    seen = []

    class Recorder:
        def __init__(self, string, url_fetcher):
            seen.append(string)

        def write_pdf(self):
            return b"%PDF"

    monkeypatch.setitem(sys.modules, "weasyprint", SimpleNamespace(HTML=Recorder))
    for template in ("investigation", "nca_notification"):
        payload = {**large_investigation(3), "template": template, "language": "en"}
        assert render.render_pdf(payload) == b"%PDF"
        printable = render.render_html(payload, print_fonts=True)
        assert 'dir="auto"' in printable
        assert seen[-1] == render.printable_isolates(printable)
        assert 'dir="auto"' not in seen[-1]


def test_docx_writes_xml_unsafe_characters_visibly_instead_of_failing():
    payload = large_investigation(2)
    payload["evidence"][0]["details"] = "ملاحظة\x01 مع محرف تحكم\x0b"
    with zipfile.ZipFile(io.BytesIO(render.render_docx(payload))) as archive:
        xml = archive.read("word/document.xml").decode()
    assert "\\u0001" in xml and "\\u000b" in xml and "\x01" not in xml


class FakeChild:
    def __init__(self, operation="report", waiting=True):
        self.operation, self._waiting, self.closed, self.ran = operation, waiting, False, None

    def waiting(self):
        return self._waiting

    def run(self, encoded, formats, timeout):
        self.ran = (json.loads(encoded), list(formats), timeout)
        return {kind: b"x" for kind in formats}

    def close(self):
        self.closed = True


def test_a_prepared_report_process_serves_the_next_request_once(monkeypatch):
    monkeypatch.delenv("SOCIFY_ANALYSIS_SOCKET", raising=False)
    monkeypatch.setattr(autopsy_worker.sys, "platform", "linux")
    started = []
    monkeypatch.setattr(autopsy_worker, "AnalysisChild", lambda operation, isolated: started.append((operation, isolated)) or FakeChild(operation))
    prepared = FakeChild()
    assert autopsy_worker.compute_artifacts({"case": 1}, "report", ["json"], 50, isolated_container=True, child=prepared) == {"json": b"x"}
    assert prepared.ran == ({"case": 1}, ["json"], 50) and started == []
    # A process that already ended, or one prepared for another operation, is stopped and a new one serves the request.
    for unusable in (FakeChild(waiting=False), FakeChild(operation="sample")):
        autopsy_worker.compute_artifacts({"case": 1}, "report", ["json"], 50, isolated_container=True, child=unusable)
        assert unusable.closed and unusable.ran is None
    assert started == [("report", True), ("report", True)]


def test_the_analysis_service_prepares_and_stops_report_processes(monkeypatch):
    from scripts import run_analysis_service as service

    monkeypatch.setattr(service, "AnalysisChild", lambda operation, isolated_container: SimpleNamespace(operation=operation, isolated=isolated_container))
    prepared = service.prepared_report_process()
    assert (prepared.operation, prepared.isolated) == ("report", True)

    def unavailable(*_args, **_kwargs):
        raise autopsy_worker.AnalysisUnavailableError("no procfs")

    monkeypatch.setattr(service, "AnalysisChild", unavailable)
    assert service.prepared_report_process() is None
    child = FakeChild()
    assert service.stop_process(child) is None and child.closed
    assert service.stop_process(None) is None
    source = (ROOT / "scripts" / "run_analysis_service.py").read_text(encoding="utf-8")
    # Scratch storage is cleared before the next process is prepared, so its directory survives the clearing.
    assert source.index("clear_scratch(scratch_roots)\n                        waiting = prepared_report_process()") > 0


@pytest.mark.parametrize(("value", "timeout", "cpu"), [(None, 50, 40), ("120", 120, 120), ("20", 20, 20), ("600", 600, 600)])
def test_budgets_are_configurable_within_bounds(monkeypatch, value, timeout, cpu):
    for name in ("SOCIFY_ANALYSIS_TIMEOUT_SECONDS", "SOCIFY_ANALYSIS_CPU_SECONDS"):
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)
    assert report_timeout() == timeout
    assert analysis_limit("SOCIFY_ANALYSIS_CPU_SECONDS") == cpu
    # The sandboxed process reads the CPU budget the coordinator passes it, with the same bounds.
    assert analysis_sandbox.cpu_budget() == cpu


@pytest.mark.parametrize("value", ["14", "601", "abc", "1e3", "٣٠"])
def test_a_budget_outside_its_bounds_stops_the_analysis_service_naming_it(monkeypatch, value):
    """A typo once fell back to the default in silence; now it stops start-up."""
    monkeypatch.setenv("SOCIFY_ANALYSIS_TIMEOUT_SECONDS", value)
    with pytest.raises(RuntimeError, match="SOCIFY_ANALYSIS_TIMEOUT_SECONDS"):
        report_timeout()
    service = (ROOT / "scripts" / "run_analysis_service.py").read_text(encoding="utf-8")
    assert service.index("analysis_limit(name)") < service.index("scratch_roots = verify_container()")
    # The sandboxed process itself only ever receives a value the coordinator checked; it keeps its own default.
    monkeypatch.setenv("SOCIFY_ANALYSIS_CPU_SECONDS", value)
    assert analysis_sandbox.cpu_budget() == 40


def test_the_sandbox_receives_the_cpu_budget_in_its_minimal_environment():
    source = (ROOT / "socify" / "autopsy_worker.py").read_text(encoding="utf-8")
    assert '"SOCIFY_ANALYSIS_CPU_SECONDS": str(analysis_limit("SOCIFY_ANALYSIS_CPU_SECONDS"))' in source
    service = (ROOT / "scripts" / "run_analysis_service.py").read_text(encoding="utf-8")
    assert 'report_timeout() if operation == "report" else 30' in service


def test_print_fonts_are_the_manifest_checked_truetype_files():
    manifest = {item["file"]: item["sha256"] for item in json.loads((ROOT / "static" / "fonts" / "report" / "manifest.json").read_text())}
    files = print_font_files()
    assert {path.name for path in files.values()} == {filename for _, filename, _ in PRINT_FACES}
    for path in files.values():
        assert hashlib.sha256(path.read_bytes()).hexdigest() == manifest[path.name]
        assert path.read_bytes()[:4] in {b"\x00\x01\x00\x00", b"true", b"OTTO"}
    style = report_style(print_fonts=True)
    assert "data:font/woff2" not in style and style.count('format("truetype")') == len(PRINT_FACES) + sum(family == "Kufam" for family, _, _ in PRINT_FACES)
    assert all(url in style for url in files)
    # The downloadable HTML keeps the self-contained WOFF2 faces.
    assert "data:font/woff2;base64," in report_style() and "file:" not in report_style()


@pytest.mark.skipif(sys.platform != "linux", reason="WeasyPrint's fetcher types need the native rendering libraries")
def test_the_fetcher_serves_only_the_exact_print_font_files():
    from weasyprint.urls import URLFetchingError

    from socify.autopsy_report_render import bundled_report_asset_fetcher

    for url, path in print_font_files().items():
        assert bundled_report_asset_fetcher(url).read() == path.read_bytes()
    neighbour = (ROOT / "static" / "fonts" / "report" / "manifest.json").as_uri()
    for url in (neighbour, (ROOT / "static" / "fonts" / "kufam-OFL.txt").as_uri(), "file:///etc/passwd"):
        with pytest.raises(URLFetchingError):
            bundled_report_asset_fetcher(url)
    # An inline WOFF2 face is served only when its bytes are exactly one of the bundled files.
    import base64

    from socify.report_brand import report_fonts

    face = (ROOT / "static" / "fonts" / report_fonts()[0]["file"]).read_bytes()
    assert bundled_report_asset_fetcher("data:font/woff2;base64," + base64.b64encode(face).decode()).read() == face
    for altered in (face[:-1] + bytes([face[-1] ^ 1]), b"wOF2 not a bundled face"):
        with pytest.raises(URLFetchingError):
            bundled_report_asset_fetcher("data:font/woff2;base64," + base64.b64encode(altered).decode())
    with pytest.raises(URLFetchingError):
        bundled_report_asset_fetcher("data:font/woff2;base64,***")
