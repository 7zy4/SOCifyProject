"""An analyst records the NCA notification for a high-severity case; the countdown, the step and the controls show."""

import threading

import pytest
from conftest import DEMO_LOGIN_VALUE
from playwright.sync_api import expect, sync_playwright
from werkzeug.serving import make_server

from tests.e2e.browser_helpers import assert_accessible, launch_browser


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_record_a_regulatory_step_and_read_the_deadlines(app, client, login_as, autopsy_case, database, language):
    login_as("soc_manager")
    settings = {"regulators": ["nca"], "cloud_role": "none", "deadlines": {"nca": {"initial": 60, "report": 4320, "closure": None}, "sama": {}}}
    assert client.put("/api/compliance/settings", json=settings).status_code == 200
    database.execute("UPDATE incident_cases SET severity = 'high' WHERE id = ?", (autopsy_case,))
    database.commit()
    app.config.update(WTF_CSRF_ENABLED=True)
    server = make_server("127.0.0.1", 0, app)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def text(ar, en):
        return ar if language == "ar" else en

    try:
        with sync_playwright() as playwright:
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
            page.goto(base + f"/cases/{autopsy_case}?tab=compliance")
            panel = page.locator("#compliance")
            expect(page.locator(".case-context-bar .compliance-badge").first).to_contain_text(text("الإشعار الأولي (NCA)", "Initial notification (NCA)"))
            expect(panel.locator(".compliance-controls")).to_contain_text("2-13-3-3")
            assert_accessible(page)
            gate = panel.locator(".compliance-gate").filter(has_text=text("إبلاغ الهيئة الوطنية للأمن السيبراني", "NCA notified"))
            gate.get_by_role("button", name=text("تسجيل", "Record"), exact=True).click()
            gate.get_by_role("button", name=text("تسجيل", "Record"), exact=True).last.click()
            gate = page.locator("#compliance .compliance-gate").filter(has_text=text("إبلاغ الهيئة الوطنية للأمن السيبراني", "NCA notified"))
            expect(gate.get_by_role("button", name=text("تحديث التسجيل", "Update record"), exact=True)).to_be_visible()
            deadline = page.locator("#compliance .compliance-deadlines li").filter(has_text=text("الإشعار الأولي (NCA)", "Initial notification (NCA)"))
            expect(deadline).to_contain_text(text("أُنجز في الموعد", "Done on time"))
            page.set_viewport_size({"width": 390, "height": 900})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            assert_accessible(page)
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()
        thread.join(timeout=5)
