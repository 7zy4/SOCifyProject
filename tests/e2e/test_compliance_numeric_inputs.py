"""Numeric compliance fields are read strictly in the browser: "abc", "1,500" or "4h" stop the save with the field marked
and a message, and the saved figures and deadlines stay exactly as they were; Arabic-Indic digits are accepted."""

import threading

import pytest
from conftest import DEMO_LOGIN_VALUE
from playwright.sync_api import expect
from werkzeug.serving import make_server

from tests.e2e.browser_helpers import launch_browser, shared_playwright


def _sign_in(page, base, email):
    page.goto(base + "/login")
    page.locator("#email").fill(email)
    page.locator("#password").fill(DEMO_LOGIN_VALUE)
    page.locator("button[type=submit]").click()
    page.wait_for_url("**/cases")


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_invalid_numbers_never_replace_saved_compliance_values(app, client, login_as, autopsy_case, database, language):
    login_as("soc_manager")
    settings = {"regulators": ["sama"], "cloud_role": "none", "deadlines": {"nca": {}, "sama": {"initial": 240, "report": None, "closure": None}}}
    assert client.put("/api/compliance/settings", json=settings).status_code == 200
    state = client.get(f"/api/cases/{autopsy_case}/compliance").json
    figures = {"customers_impacted": 12, "estimated_cost": 5000, "corrective_cost": 800, "currency": "SAR", "impact": "Payments delayed"}
    saved = client.put(f"/api/cases/{autopsy_case}/compliance", json={"version": state["version"], "regulators": ["sama"], "figures": figures})
    assert saved.status_code == 200, saved.json
    app.config.update(WTF_CSRF_ENABLED=True)
    server = make_server("127.0.0.1", 0, app)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            base = f"http://127.0.0.1:{server.server_port}"
            context = browser.new_context(locale="ar-SA" if language == "ar" else "en-US", viewport={"width": 1440, "height": 1000})
            page = context.new_page()
            page.set_default_timeout(15000)
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            requests = []
            page.on("request", lambda request: requests.append(request.method) if request.url.endswith(f"/api/cases/{autopsy_case}/compliance") else None)
            _sign_in(page, base, "analyst@socify.local")
            page.goto(base + f"/cases/{autopsy_case}?tab=compliance")
            form = page.locator("#compliance form").filter(has=page.locator("input[name=estimated_cost]"))
            expect(form.locator("input[name=estimated_cost]")).to_have_value("5000")
            form.locator("input[name=estimated_cost]").fill("abc")
            form.locator("input[name=customers_impacted]").fill("1,500")
            form.locator("button[type=submit]").click()
            alert = form.locator(".notice.error[role=alert]")
            expect(alert).to_be_visible()
            expect(form.locator("input[name=estimated_cost]")).to_have_attribute("aria-invalid", "true")
            expect(form.locator("input[name=customers_impacted]")).to_have_attribute("aria-invalid", "true")
            expect(form.locator("input[name=corrective_cost]")).not_to_have_attribute("aria-invalid", "true")
            assert "PUT" not in requests
            assert client.get(f"/api/cases/{autopsy_case}/compliance").json["figures"] == figures
            # Arabic-Indic digits and a decimal point are numbers: saved as such.
            form.locator("input[name=estimated_cost]").fill("7500.5")
            form.locator("input[name=customers_impacted]").fill("١٢٠٠")
            with page.expect_response(lambda response: response.url.endswith(f"/api/cases/{autopsy_case}/compliance") and response.request.method == "PUT"):
                form.locator("button[type=submit]").click()
            stored = client.get(f"/api/cases/{autopsy_case}/compliance").json["figures"]
            assert stored["estimated_cost"] == 7500.5 and stored["customers_impacted"] == 1200 and stored["corrective_cost"] == 800

            # The team's deadline hours on the Team page, as its manager.
            page.context.clear_cookies()
            _sign_in(page, base, "manager@socify.local")
            page.goto(base + "/team")
            deadlines = page.locator("form").filter(has=page.locator("input[name='sama-initial']"))
            expect(deadlines.locator("input[name='sama-initial']")).to_have_value("4")
            deadlines.locator("input[name='sama-initial']").fill("4h")
            deadlines.locator("button[type=submit]").click()
            expect(deadlines.locator("[role=alert]")).to_be_visible()
            expect(deadlines.locator("input[name='sama-initial']")).to_have_attribute("aria-invalid", "true")
            assert client.get("/api/compliance/settings").json["deadlines"]["sama"]["initial"] == 240
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()
        thread.join(timeout=5)
