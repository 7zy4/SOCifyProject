"""An analyst runs AI triage on an incoming alert, reads the cited result, accepts it, and the manager sees it counted."""

import hashlib
import hmac
import json
import threading
import time

import pytest
from conftest import DEMO_LOGIN_VALUE
from playwright.sync_api import expect
from werkzeug.serving import make_server

from socify import ai_triage
from tests.e2e.browser_helpers import assert_accessible, launch_browser, shared_playwright
from tests.waiting import playwright_pause, wait_until


def _deliver(login_as, client):
    login_as("soc_manager")
    created = client.post("/api/intake/integrations", json={"kind": "generic", "name": "Lab SIEM", "auth_mode": "hmac"}).json
    body = json.dumps(
        {
            "alerts": [
                {
                    "id": "ui-1",
                    "title": "Brute force against VPN",
                    "severity": "high",
                    "time": "2026-11-20T07:00:00Z",
                    "entities": {"ips": ["198.51.100.8"]},
                    "mitre": ["T1110"],
                }
            ]
        }
    ).encode()
    stamp = str(int(time.time()))
    signature = hmac.new(created["hmac_secret"].encode(), stamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    assert (
        client.post(created["item"]["endpoint"], data=body, headers={"X-SOCify-Timestamp": stamp, "X-SOCify-Signature": f"sha256={signature}"}).status_code
        == 202
    )


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_analyst_runs_reads_and_accepts_ai_triage(app, client, login_as, language):
    _deliver(login_as, client)
    app.config.update(WTF_CSRF_ENABLED=True, AI_PROVIDER="offline")
    server = make_server("127.0.0.1", 0, app)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def text(ar, en):
        return ar if language == "ar" else en

    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            page = browser.new_page(locale="ar-SA" if language == "ar" else "en-US", viewport={"width": 1440, "height": 1000})
            page.set_default_timeout(15000)
            page.add_init_script(path="node_modules/axe-core/axe.min.js")
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            base = f"http://127.0.0.1:{server.server_port}"
            page.goto(base + "/login")
            page.locator("#email").fill("analyst@socify.local")
            page.locator("#password").fill(DEMO_LOGIN_VALUE)
            page.locator("button[type=submit]").click()
            page.wait_for_url("**/cases")
            page.goto(base + "/monitoring?channel=intake")
            page.locator("tbody tr[data-intake-row] .alert-name").first.click()
            assistant = page.locator(".intake-detail .ai-panel")
            assistant.get_by_role("button", name=text("تشغيل الفرز الذكي", "Run AI triage"), exact=True).click()
            expect(assistant.get_by_role("status")).to_be_visible()
            with app.app_context():
                wait_until(lambda: ai_triage.run_once("e2e-worker") is not None, 10, pause=playwright_pause(page), message="the triage run was not queued")
            expect(assistant.locator(".ai-verdict")).to_be_visible(timeout=20000)
            expect(assistant.locator(".ai-citation").first).to_be_visible()
            assistant.locator(".ai-evidence summary").click()
            expect(assistant.locator(".ai-evidence dd").first).not_to_be_empty()
            for width in (390, 1440):
                page.set_viewport_size({"width": width, "height": 1000})
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                assert_accessible(page)
            page.set_viewport_size({"width": 1440, "height": 1000})
            assistant.get_by_role("button", name=text("اعتماد", "Accept"), exact=True).click()
            expect(assistant.locator("p.ai-decision")).to_contain_text(text("اعتُمد", "Accepted"))
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()
        thread.join(timeout=5)
