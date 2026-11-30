"""An analyst requests isolation of a case asset, a manager approves it from the case list, sees the simulation and rolls it back."""

import threading

import pytest
from conftest import DEMO_LOGIN_VALUE
from playwright.sync_api import expect
from werkzeug.serving import make_server

from socify.containment import connectors
from tests.e2e.browser_helpers import assert_accessible, launch_browser, shared_playwright


def _login(browser, base, email, language):
    context = browser.new_context(locale="ar-SA" if language == "ar" else "en-US", viewport={"width": 1440, "height": 1000})
    page = context.new_page()
    page.set_default_timeout(15000)
    page.add_init_script(path="node_modules/axe-core/axe.min.js")
    page.goto(base + "/login")
    page.locator("#email").fill(email)
    page.locator("#password").fill(DEMO_LOGIN_VALUE)
    page.locator("button[type=submit]").click()
    page.wait_for_url("**/cases")
    return context, page


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_request_approve_and_roll_back_a_simulated_isolation(app, client, login_as, autopsy_case, database, language):
    app.config.update(CONTAINMENT_CONNECTORS={"edge-fw": {"kind": "webhook", "actions": list(connectors.ACTIONS)}})
    login_as("soc_manager")
    assert client.put("/api/containment/connectors/edge-fw", json={"enabled": True, "dry_run": True}).status_code == 200
    login_as("analyst")
    created = client.post(f"/api/cases/{autopsy_case}/records/asset", json={"name": "web-01", "type": "web_server", "role": "affected", "importance": "medium"})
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
            errors = []
            context, page = _login(browser, base, "analyst@socify.local", language)
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(base + f"/cases/{autopsy_case}?tab=response")
            panel = page.locator("#containment")
            request = panel.locator("details.containment-request")
            # With nothing requested yet the request form starts open.
            expect(request).to_have_attribute("open", "true")
            expect(request.locator("select[name=target_choice]")).to_contain_text("web-01")
            request.get_by_label(text("السبب", "Reason"), exact=True).fill("Ransomware spreading from web-01")
            assert_accessible(page)
            request.get_by_role("button", name=text("طلب الإجراء", "Request action"), exact=True).click()
            card = panel.locator(".containment-item").first
            expect(card).to_contain_text(text("بانتظار الاعتماد", "Awaiting approval"))
            expect(card.get_by_role("button", name=text("اعتماد الطلب", "Approve request"), exact=True)).to_have_count(0)
            context.close()
            context, page = _login(browser, base, "manager@socify.local", language)
            page.on("pageerror", lambda error: errors.append(str(error)))
            pending = page.locator("section.panel").filter(has_text=text("احتواء بانتظار اعتمادك", "Containment awaiting your approval"))
            pending.get_by_role("link").first.click()
            page.wait_for_url(f"**/cases/{autopsy_case}?tab=response#containment")
            card = page.locator("#containment .containment-item").first
            card.get_by_role("button", name=text("اعتماد الطلب", "Approve request"), exact=True).click()
            card.get_by_role("button", name=text("اعتماد وتنفيذ", "Approve and run"), exact=True).click()
            card = page.locator("#containment .containment-item").first
            expect(card).to_contain_text(text("نُفذ", "Done"))
            expect(card).to_contain_text(text("نتيجة المحاكاة", "Simulation result"))
            for width in (390, 1440):
                page.set_viewport_size({"width": width, "height": 1000})
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                assert_accessible(page)
            card.get_by_role("button", name=text("تراجع", "Roll back"), exact=True).click()
            card.get_by_label(text("سبب التراجع", "Reason for rollback"), exact=True).fill("Contained after patching")
            card.get_by_role("button", name=text("تنفيذ التراجع", "Run rollback"), exact=True).click()
            expect(page.locator("#containment .containment-item").first).to_contain_text(text("تم التراجع", "Rolled back"))
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()
        thread.join(timeout=5)


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_request_containment_from_an_indicator_and_an_asset_card(app, client, login_as, autopsy_case, database, language):
    """ "Request containment" on an indicator or asset card opens the response tab with the form chosen for that record."""
    app.config.update(CONTAINMENT_CONNECTORS={"edge-fw": {"kind": "webhook", "actions": list(connectors.ACTIONS)}})
    login_as("soc_manager")
    assert client.put("/api/containment/connectors/edge-fw", json={"enabled": True, "dry_run": True}).status_code == 200
    login_as("analyst")
    indicator = client.post(
        f"/api/cases/{autopsy_case}/records/indicator",
        json={"value": "198.51.100.40", "type": "ip", "classification": "observable", "confidence": 70, "source": "Mail gateway"},
    )
    asset = client.post(f"/api/cases/{autopsy_case}/records/asset", json={"name": "web-01", "type": "web_server", "role": "affected", "importance": "medium"})
    assert indicator.status_code == 201 and asset.status_code == 201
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
            context, page = _login(browser, base, "analyst@socify.local", language)
            for path, record, action, kind in (
                (f"/threat-intel?case_id={autopsy_case}", indicator.json["id"], "block_indicator", "ip"),
                (f"/cases/{autopsy_case}?tab=analysis&analysis=endpoints", asset.json["id"], "isolate_host", "host"),
            ):
                page.goto(base + path)
                page.locator('#workspace[aria-busy="false"]').wait_for()
                card = page.locator(".record-card").filter(has=page.locator(f'a[href*="contain={record}"]'))
                card.get_by_role("link", name=text("طلب احتواء", "Request containment"), exact=True).click()
                page.wait_for_url(f"**/cases/{autopsy_case}?tab=response&contain={record}*")
                request = page.locator("#containment details.containment-request")
                expect(request).to_have_attribute("open", "true")
                expect(request.locator("select[name=action]")).to_have_value(action)
                expect(request.locator("select[name=target_type]")).to_have_value(kind)
                expect(request.locator("select[name=target_choice]")).to_have_value(str(record))
                expect(request.locator("textarea[name=reason]")).to_be_focused()
                assert_accessible(page)
            browser.close()
    finally:
        server.shutdown()
        thread.join(timeout=5)
