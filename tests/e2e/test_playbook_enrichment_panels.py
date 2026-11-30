"""An analyst follows a suggested pack playbook, opens its containment step, and reads the enrichment of the case indicators."""

import json
import threading

import pytest
from conftest import DEMO_LOGIN_VALUE
from playwright.sync_api import expect
from werkzeug.serving import make_server

from socify.containment import connectors
from tests.e2e.browser_helpers import assert_accessible, launch_browser, shared_playwright

SHA = "c" * 64


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_follow_a_suggested_playbook_and_read_indicator_enrichment(app, client, login_as, autopsy_case, database, tmp_path, language):
    app.config.update(
        CONTAINMENT_CONNECTORS={"edge-fw": {"kind": "webhook", "actions": list(connectors.ACTIONS)}},
        ENRICHMENT_PROVIDERS=["virustotal"],
        EGRESS_ENABLED=True,
        OUTBOX_DATABASE=str(tmp_path / "outbox.db"),
    )
    login_as("soc_manager")
    assert client.put("/api/containment/connectors/edge-fw", json={"enabled": True, "dry_run": True}).status_code == 200
    assert client.post("/api/autopsy/procedures/seed").json["added"] == 8
    assert client.put("/api/enrichment/settings", json={"providers": ["virustotal"], "internal_domains": []}).status_code == 200
    workspace = database.execute("SELECT workspace_id FROM incident_cases WHERE id = ?", (autopsy_case,)).fetchone()[0]
    database.execute(
        "UPDATE incident_cases SET title = ?, mitre_ids = ? WHERE id = ?", ("Phishing invoice reported by finance", json.dumps(["T1566.002"]), autopsy_case)
    )
    database.execute(
        "INSERT INTO enrichment_results(workspace_id, provider, indicator_type, indicator_value, state, summary, requested_at, completed_at, expires_at) "
        "VALUES (?, 'virustotal', 'sha256', ?, 'found', ?, '2026-11-27T12:00:00Z', '2026-11-27T12:00:00Z', '2099-01-01T00:00:00Z')",
        (workspace, SHA, json.dumps({"malicious": 41, "suspicious": 2, "harmless": 0, "undetected": 29})),
    )
    database.commit()
    login_as("analyst")
    for kind, value in (("sha256", SHA), ("ip", "10.0.0.5")):
        created = client.post(
            f"/api/cases/{autopsy_case}/records/indicator", json={"type": kind, "value": value, "classification": "observable", "source": "Proxy log"}
        )
        assert created.status_code == 201, created.json
    app.config.update(WTF_CSRF_ENABLED=True)
    server = make_server("127.0.0.1", 0, app)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def text(ar, en):
        return ar if language == "ar" else en

    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            context = browser.new_context(locale="ar-SA" if language == "ar" else "en-US", viewport={"width": 1440, "height": 1000})
            page = context.new_page()
            page.set_default_timeout(15000)
            page.add_init_script(path="node_modules/axe-core/axe.min.js")
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(base + "/login")
            page.locator("#email").fill("analyst@socify.local")
            page.locator("#password").fill(DEMO_LOGIN_VALUE)
            page.locator("button[type=submit]").click()
            page.wait_for_url("**/cases")
            page.goto(base + f"/cases/{autopsy_case}?tab=response")
            suggestions = page.locator(".procedure-suggestions")
            expect(suggestions).to_contain_text(text("التصيد الاحتيالي واختراق البريد التجاري", "Phishing and business email compromise"))
            expect(suggestions).to_contain_text("T1566.002")
            assert_accessible(page)
            suggestions.get_by_role("button", name=text("اتباع هذا الكتيب", "Follow this playbook"), exact=True).first.click()
            expect(page.locator(".procedure-suggestions")).to_have_count(0)
            step = page.locator(".procedure-step").filter(has_text=text("حظر نطاق المرسل والروابط", "Block the sender domain and the links"))
            expect(step).to_contain_text(text("الأدلة المطلوبة", "Evidence to collect"))
            step.get_by_role("button", name=text("طلب احتواء: حظر مؤشر", "Request containment: Block indicator"), exact=True).click()
            request = page.locator("#containment details.containment-request")
            expect(request).to_have_attribute("open", "")
            expect(request.locator("select[name=action]")).to_have_value("block_indicator")
            page.set_viewport_size({"width": 390, "height": 900})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.set_viewport_size({"width": 1440, "height": 1000})
            page.evaluate(
                "(id) => fetch('/api/investigation-selection', {method: 'POST', headers: {'Content-Type': 'application/json', 'X-CSRFToken': document.querySelector('meta[name=csrf-token]').content}, body: JSON.stringify({case_ids: [id]})})",
                autopsy_case,
            )
            page.goto(base + "/threat-intel")
            enrichment = page.locator("section.panel").filter(has=page.locator(".enrichment-list"))
            private = enrichment.locator(".enrichment-item").filter(has_text="10.0.0.5")
            expect(private).to_contain_text(text("عنوان خاص أو محجوز؛ لا يُرسل", "Private or reserved address; not sent"))
            expect(private.get_by_role("button", name=text("إثراء", "Enrich"), exact=True)).to_have_count(0)
            hashed = enrichment.locator(".enrichment-item").filter(has_text=SHA)
            expect(hashed).to_contain_text(text("41 من 72 محركًا عدّته ضارًا", "41 of 72 engines flagged it malicious"))
            assert_accessible(page)
            page.set_viewport_size({"width": 390, "height": 900})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()
        thread.join(timeout=5)
