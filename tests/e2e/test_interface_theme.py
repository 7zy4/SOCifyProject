"""Exercise theme preferences and operational surfaces using synthetic data."""

import threading
from pathlib import Path

import pytest
from conftest import DEMO_LOGIN_VALUE
from playwright.sync_api import expect
from werkzeug.serving import make_server

from tests.e2e.browser_helpers import account_menu, assert_accessible, keep_request_interception, launch_browser, shared_playwright


@pytest.mark.e2e
def test_theme_system_persistence_languages_and_operational_surfaces(app):
    app.config.update(WTF_CSRF_ENABLED=True)
    server = make_server("127.0.0.1", 0, app)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    screenshots = Path("artifacts/e2e/interface-theme")
    screenshots.mkdir(parents=True, exist_ok=True)
    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            page = browser.new_page(locale="ar-SA", viewport={"width": 1440, "height": 1000}, color_scheme="dark")
            page.add_init_script(path=str(Path("node_modules/axe-core/axe.min.js").resolve()))
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            base = f"http://127.0.0.1:{server.server_port}"
            page.goto(base + "/")
            assert page.locator("html").get_attribute("data-theme") == "dark"
            page.goto(base + "/login")
            assert page.locator("html").get_attribute("data-theme") == "dark"
            page.get_by_label("البريد الإلكتروني", exact=True).fill("manager@socify.local")
            page.get_by_label("كلمة المرور", exact=True).fill(DEMO_LOGIN_VALUE)
            page.get_by_role("button", name="دخول", exact=True).click()
            page.wait_for_url("**/cases")
            page.wait_for_function("() => document.querySelector('#workspace').getAttribute('aria-busy') === 'false'")
            assert page.locator('[data-theme-option="dark"]').get_attribute("aria-pressed") == "true"
            account_menu(page).locator('[data-theme-option="system"]').click()
            page.emulate_media(color_scheme="light")
            page.wait_for_function("() => document.documentElement.dataset.theme === 'light'")
            account_menu(page).locator('[data-theme-option="dark"]').click()
            page.reload()
            assert page.locator("html").get_attribute("data-theme") == "dark"
            case = page.evaluate("""async () => {
                const c = await api('/api/cases', {method:'POST', body:{
                    title:'تحقيق في نشاط تسجيل دخول مشتبه به', reason:'alert_review',
                    objective:'التحقق من نطاق النشاط وربط النتائج بالأدلة الأصلية', severity:'high'
                }});
                await api(`/api/cases/${c.id}/records/asset`, {method:'POST', body:{name:'بوابة الهوية',type:'identity_provider',role:'defender',address:'192.0.2.20'}});
                return c;
            }""")
            page.goto(base + f"/cases/{case['id']}")
            editor = page.locator("section.panel").filter(has=page.get_by_role("heading", name="سبب القضية وهدفها ونتيجتها", exact=True))
            editor.locator("summary").click()
            updated_objective = "التحقق من نطاق النشاط وتوثيق الاستنتاجات من الأدلة الأصلية"
            editor.locator("textarea[name=objective]").fill(updated_objective)
            editor.get_by_role("button", name="حفظ", exact=True).click()
            page.locator(".case-overview").get_by_text(updated_objective, exact=True).wait_for()
            routes = ["/cases", "/my-tasks", "/team", "/playbooks", "/analysis-library", "/profile"]
            routes += [
                "/monitoring",
                *[
                    f"/{section}?case_id={case['id']}"
                    for section in ("log-management", "endpoint-security", "threat-intel", "email-security", "sandbox", "reports")
                ],
            ]
            routes += [f"/cases/{case['id']}?tab={tab}" for tab in ("summary", "logs", "analysis", "investigation", "response", "activity", "reports")]
            for language in ("ar", "en"):
                page.evaluate("language => localStorage.setItem('socify-interface-language', language)", language)
                for theme in ("light", "dark"):
                    page.evaluate("theme => localStorage.setItem('socify-interface-theme', theme)", theme)
                    for route in routes:
                        page.set_viewport_size({"width": 1440, "height": 1000})
                        page.goto(base + route)
                        if page.locator("#workspace").count():
                            page.wait_for_function("() => document.querySelector('#workspace').getAttribute('aria-busy') === 'false'")
                        page.evaluate("document.fonts.ready")
                        assert page.locator("html").get_attribute("data-theme") == theme
                        assert page.locator("html").get_attribute("lang") == language
                        assert page.locator("html").get_attribute("dir") == ("rtl" if language == "ar" else "ltr")
                        assert "IBM Plex Sans Arabic" in page.evaluate("getComputedStyle(document.body).fontFamily")
                        assert page.evaluate('document.fonts.check(`600 15px "IBM Plex Sans Arabic"`)')
                        assert "Kufam" in page.evaluate("getComputedStyle(document.querySelector('h1, h2')).fontFamily")
                        assert page.evaluate("document.fonts.check('700 20px Kufam', 'SOCify')")
                        assert_accessible(page)
                        name = route.strip("/").replace("/", "-").replace("?tab=", "-") or "landing"
                        if route in ("/", "/login", "/cases") or "tab=summary" in route:
                            page.screenshot(path=str(screenshots / f"{name}-{language}-{theme}-desktop.png"), full_page=True)
                        for width in (390, 768, 1280):
                            page.set_viewport_size({"width": width, "height": 900})
                            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), (route, language, theme, width)
                        page.set_viewport_size({"width": 390, "height": 844})
                        if route in ("/", "/login", "/cases") or "tab=summary" in route:
                            page.screenshot(path=str(screenshots / f"{name}-{language}-{theme}-mobile.png"), full_page=True)
            assert not errors
            browser.close()
    finally:
        server.shutdown()
        thread.join(timeout=5)


@pytest.mark.e2e
@pytest.mark.parametrize("language", ["ar", "en"])
def test_mobile_operational_navigation_opens_inside_viewport(app, language):
    app.config.update(WTF_CSRF_ENABLED=True)
    server = make_server("127.0.0.1", 0, app)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            page = browser.new_page(locale="ar-SA", viewport={"width": 360, "height": 844})
            base = f"http://127.0.0.1:{server.server_port}"
            page.goto(base + "/login")
            page.evaluate("value => localStorage.setItem('socify-interface-language', value)", language)
            page.reload()
            page.locator("input[name=email]").fill("manager@socify.local")
            page.locator("input[name=password]").fill(DEMO_LOGIN_VALUE)
            page.locator("button[type=submit]").click()
            page.wait_for_url("**/cases")
            page.locator('#workspace[aria-busy="false"]').wait_for()
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.locator("#menu-toggle").click()
            team = page.locator('#primary-nav [data-section="team"]')
            team.scroll_into_view_if_needed()
            bounds = team.bounding_box()
            assert bounds and bounds["x"] >= 0 and bounds["x"] + bounds["width"] <= 360
            team.click()
            page.wait_for_url("**/team")
            page.locator('#workspace[aria-busy="false"]').wait_for()
            page.locator("#menu-toggle").click()
            page.keyboard.press("Escape")
            expect(page.locator(".sidebar")).not_to_be_visible()
            assert page.locator(".sidebar").evaluate("element => element.inert")
            assert page.locator("#menu-toggle").get_attribute("aria-expanded") == "false"
            browser.close()
    finally:
        server.shutdown()
        thread.join(timeout=5)


@pytest.mark.e2e
def test_theme_control_works_when_browser_storage_is_unavailable(app):
    server = make_server("127.0.0.1", 0, app)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            page = browser.new_page(locale="ar-SA", color_scheme="dark")
            page.add_init_script("Storage.prototype.getItem = Storage.prototype.setItem = () => { throw new Error('Storage unavailable'); };")
            page.goto(f"http://127.0.0.1:{server.server_port}/login")
            assert page.locator("html").get_attribute("data-theme") == "dark"
            page.get_by_label("البريد الإلكتروني", exact=True).fill("manager@socify.local")
            page.get_by_label("كلمة المرور", exact=True).fill(DEMO_LOGIN_VALUE)
            page.get_by_role("button", name="دخول", exact=True).click()
            page.wait_for_url("**/cases")
            page.wait_for_function("() => document.querySelector('#workspace').getAttribute('aria-busy') === 'false'")
            assert page.locator("html").get_attribute("data-theme") == "dark"
            account_menu(page).locator('[data-theme-option="light"]').click()
            assert page.locator("html").get_attribute("data-theme") == "light"
            browser.close()
    finally:
        server.shutdown()
        thread.join(timeout=5)


@pytest.mark.e2e
def test_theme_change_swaps_every_colour_at_once(app):
    """Text never fades in the old theme's colour against the new background, which axe reads as low contrast."""
    server = make_server("127.0.0.1", 0, app)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            page = browser.new_page(locale="ar-SA", color_scheme="dark")
            page.goto(f"http://127.0.0.1:{server.server_port}/login")
            page.get_by_label("البريد الإلكتروني", exact=True).fill("manager@socify.local")
            page.get_by_label("كلمة المرور", exact=True).fill(DEMO_LOGIN_VALUE)
            page.get_by_role("button", name="دخول", exact=True).click()
            page.wait_for_url("**/cases")
            page.wait_for_function("() => document.querySelector('#workspace').getAttribute('aria-busy') === 'false'")
            switch = """theme => {
                const link = document.querySelector('#primary-nav [data-section="my-tasks"]');
                document.querySelector(`[data-theme-option="${theme}"]`).click();
                return [getComputedStyle(link).color, getComputedStyle(link).transitionProperty];
            }"""
            light, transition = page.evaluate(switch, "light")
            assert light == "rgb(82, 82, 82)" and transition == "none", (light, transition)
            page.wait_for_function("() => !('themeSwitching' in document.documentElement.dataset)")
            dark, _ = page.evaluate(switch, "dark")
            assert dark == "rgb(161, 161, 166)", dark
            page.wait_for_function("() => !('themeSwitching' in document.documentElement.dataset)")
            restored = page.evaluate("getComputedStyle(document.querySelector('#primary-nav [data-section=\"my-tasks\"]')).transitionProperty")
            assert "color" in restored, restored
            browser.close()
    finally:
        server.shutdown()
        thread.join(timeout=5)


@pytest.mark.e2e
def test_public_pages_theme_typography_and_responsive_layout(app):
    server = make_server("127.0.0.1", 0, app)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    screenshots = Path("artifacts/e2e/interface-theme")
    screenshots.mkdir(parents=True, exist_ok=True)
    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            page = browser.new_page(locale="ar-SA", viewport={"width": 1440, "height": 1000})
            page.add_init_script(path=str(Path("node_modules/axe-core/axe.min.js").resolve()))
            base = f"http://127.0.0.1:{server.server_port}"
            page.goto(base + "/login")
            for language in ("ar", "en"):
                page.evaluate("language => localStorage.setItem('socify-interface-language', language)", language)
                for theme in ("light", "dark"):
                    page.evaluate("theme => localStorage.setItem('socify-interface-theme', theme)", theme)
                    for route, name in (("/login", "login"), ("/register", "register")):
                        page.set_viewport_size({"width": 1440, "height": 1000})
                        page.goto(base + route)
                        page.evaluate("document.fonts.ready")
                        assert page.locator("html").get_attribute("data-theme") == theme
                        assert_accessible(page)
                        page.screenshot(path=str(screenshots / f"{name}-{language}-{theme}-desktop.png"), full_page=True)
                        page.set_viewport_size({"width": 390, "height": 844})
                        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), (route, language, theme)
                        page.screenshot(path=str(screenshots / f"{name}-{language}-{theme}-mobile.png"), full_page=True)
            browser.close()
    finally:
        server.shutdown()
        thread.join(timeout=5)


@pytest.mark.e2e
def test_operational_governance_routes_render_their_authorized_content(app):
    app.config.update(WTF_CSRF_ENABLED=True)
    server = make_server("127.0.0.1", 0, app)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with shared_playwright() as playwright:
            browser = launch_browser(playwright)
            page = browser.new_page(locale="ar-SA")
            base = f"http://127.0.0.1:{server.server_port}"
            page.goto(base + "/login")
            page.get_by_label("البريد الإلكتروني", exact=True).fill("admin@socify.local")
            page.get_by_label("كلمة المرور", exact=True).fill(DEMO_LOGIN_VALUE)
            page.get_by_role("button", name="دخول", exact=True).click()
            page.wait_for_url("**/cases")
            for route, heading in (("audit", "التدقيق"), ("admin", "الصلاحيات")):
                page.goto(base + "/" + route)
                page.locator('#workspace[aria-busy="false"]').wait_for()
                assert page.locator("#workspace .workspace-head h1").inner_text() == heading
                assert page.locator("#workspace table").count() >= 1
                assert page.locator(f'#primary-nav [data-section="{route}"]').is_visible()
            keep_request_interception(page)
            page.route(
                "**/api/audit?*",
                lambda route: route.fulfill(
                    status=503, content_type="application/json", body='{"error":{"code":"TEMPORARY_UNAVAILABLE","message":"Synthetic temporary outage"}}'
                ),
            )
            page.goto(base + "/audit")
            page.locator('#workspace[aria-busy="false"]').wait_for()
            page.get_by_text("تعذر تحميل مساحة العمل", exact=True).wait_for()
            page.unroute("**/api/audit?*")
            page.get_by_role("button", name="إعادة المحاولة", exact=True).click()
            page.locator("#workspace table").wait_for()
            assert page.locator("#workspace .workspace-head h1").inner_text() == "التدقيق"
            page.evaluate("localStorage.setItem('socify-interface-language', 'en')")
            for route, heading in (("audit", "Audit"), ("admin", "Permissions")):
                page.goto(base + "/" + route)
                page.locator('#workspace[aria-busy="false"]').wait_for()
                assert page.locator("#workspace .workspace-head h1").inner_text() == heading
                if route == "audit":
                    page.get_by_text("Activity", exact=True).wait_for()
                    assert page.locator(".workspace-head").inner_text() == heading
                    assert page.locator(".workspace-head p").count() == 0
            browser.close()
    finally:
        server.shutdown()
        thread.join(timeout=5)
