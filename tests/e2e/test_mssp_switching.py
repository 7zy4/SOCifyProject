"""A provider analyst opens the Clients page, works for the client with the banner shown, and returns to the provider team."""

import sqlite3
import threading

import bcrypt
import pytest
from playwright.sync_api import expect, sync_playwright
from werkzeug.serving import make_server

from scripts.bootstrap_team import create_manager
from socify import mssp
from socify.db import get_db
from tests.e2e.browser_helpers import assert_accessible, launch_browser

PASSWORD = "A-long-unique-pass-2026!"  # noqa: S105  # pragma: allowlist secret - synthetic test credential


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_switch_to_a_client_and_back(app, client, autopsy_case, language):
    manager = create_manager(app, "lead@mssp.test", "MSSP Lead", "Provider SOC", PASSWORD)
    connection = sqlite3.connect(str(app.config["DATABASE"]))
    provider = connection.execute("SELECT workspace_id FROM users WHERE id = ?", (manager,)).fetchone()[0]
    analyst = connection.execute(
        "INSERT INTO users(email, password_hash, name, role, team, workspace_id, created_at, password_changed_at, is_active) VALUES (?, ?, 'MSSP Analyst', 'l2_responder', 'Provider SOC', ?, '2026-11-27T00:00:00Z', '2026-11-27T00:00:00Z', 1)",
        ("analyst@mssp.test", bcrypt.hashpw(PASSWORD.encode(), bcrypt.gensalt(rounds=4)).decode(), provider),
    ).lastrowid
    connection.commit()
    connection.close()
    with app.app_context():
        mssp.link(get_db(), provider, 1)
        get_db().execute(
            "INSERT INTO tenant_grants(provider_workspace_id, tenant_workspace_id, user_id, delegate_user_id, role, granted_by, granted_at) VALUES (?, 1, ?, ?, 'l2_responder', ?, '2026-11-27T00:00:00Z')",
            (
                provider,
                analyst,
                mssp._delegate(get_db().execute("SELECT * FROM users WHERE id = ?", (analyst,)).fetchone(), "Provider SOC", 1, "l2_responder"),
                manager,
            ),
        )
        get_db().commit()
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
            page.locator("#email").fill("analyst@mssp.test")
            page.locator("#password").fill(PASSWORD)
            page.locator("button[type=submit]").click()
            page.wait_for_url("**/cases")
            nav = page.locator('#primary-nav [data-section="mssp"]')
            expect(nav).to_be_visible()
            nav.click()
            card = page.locator(".mssp-tenant").first
            expect(card).to_contain_text(text("قضايا مفتوحة", "Open cases"))
            assert_accessible(page)
            card.get_by_role("button", name=text("العمل لدى هذا العميل", "Work for this client"), exact=True).click()
            page.wait_for_url("**/cases")
            banner = page.locator(".mssp-banner")
            expect(banner).to_contain_text(text("تعمل الآن لدى", "You are working for"))
            page.goto(base + "/team")
            expect(page.locator(".mssp-banner")).to_be_visible()
            expect(page.locator("#workspace")).to_have_attribute("aria-busy", "false")
            page.set_viewport_size({"width": 390, "height": 900})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.set_viewport_size({"width": 1440, "height": 1000})
            page.locator(".mssp-banner").get_by_role("button").click()
            page.wait_for_url("**/mssp")
            expect(page.locator(".mssp-banner")).to_have_count(0)
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()
        thread.join(timeout=5)
