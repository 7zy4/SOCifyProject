"""Browser launch and accessibility helpers shared by the browser journeys.

One Playwright driver and one Chromium per test process (per pytest-xdist worker), started on first use: a journey
opens its own browser contexts in it, never another browser. A context has its own cookies, storage, cache and
permissions, so a journey sees nothing another left behind; ``close()`` on the browser a journey was given closes
exactly the contexts that journey opened. Before this, every journey started its own driver and Chromium.
"""

import contextlib
import os
import shutil
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from playwright.sync_api import Browser, Playwright, sync_playwright

_SHARED: dict[str, Any] = {}


@contextlib.contextmanager
def shared_playwright() -> Iterator[Playwright]:
    """The process's Playwright driver, started on first use and stopped when the test session ends (conftest)."""
    if "playwright" not in _SHARED:
        manager = sync_playwright()
        _SHARED["manager"], _SHARED["playwright"] = manager, manager.start()
    yield _SHARED["playwright"]


def stop_shared_playwright() -> None:
    browser = _SHARED.pop("browser", None)
    if browser is not None and browser.is_connected():
        browser.close()
    if _SHARED.pop("playwright", None) is not None:
        _SHARED.pop("manager").__exit__(None, None, None)


def _launch(playwright: Playwright) -> Browser:
    channel = os.environ.get("SOCIFY_BROWSER_CHANNEL")
    if channel:
        return playwright.chromium.launch(channel=channel)
    executable = shutil.which("chromium") or shutil.which("google-chrome")
    return playwright.chromium.launch(executable_path=executable) if executable else playwright.chromium.launch()


class LentBrowser:
    """The process's Chromium lent to one journey: what it opens is its own, and ``close()`` closes only that."""

    def __init__(self, browser: Browser):
        self._browser = browser
        self._contexts: list[Any] = []

    def new_context(self, **options: Any) -> Any:
        context = self._browser.new_context(**options)
        self._contexts.append(context)
        return context

    def new_page(self, **options: Any) -> Any:
        # Playwright opens such a page in a context of its own, closed with it.
        page = self._browser.new_page(**options)
        self._contexts.append(page.context)
        return page

    @property
    def contexts(self) -> list[Any]:
        return list(self._contexts)

    def close(self) -> None:
        while self._contexts:
            with contextlib.suppress(Exception):  # a context the journey already closed
                self._contexts.pop().close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._browser, name)


def launch_browser(playwright: Playwright) -> LentBrowser:
    """This process's Chromium (launched once, again only if it went away), lent to the calling journey."""
    browser = _SHARED.get("browser")
    if browser is None or not browser.is_connected():
        browser = _SHARED["browser"] = _launch(playwright)
    return LentBrowser(browser)


# Matches no request the app makes; see keep_request_interception().
KEEP_INTERCEPTION_URL = "**/__keep-request-interception__"


def keep_request_interception(page) -> None:
    """Keep the page's request interception on until the page closes; call it before a journey's first route.

    Playwright turns Chromium's request interception on with a page's first route and off when its last route goes,
    through ``unroute()`` or a route whose ``times`` ran out. A request the page starts while interception is being
    turned off is never continued, and the interception update never returns either (Playwright 1.55): the journey
    waits on a request that cannot finish. Answering a routed request is the worst moment, because the page reacts to the
    answer with its next request just as the expired route is removed. This route never matches, so the routes a
    journey adds and removes later never turn interception off.
    """
    page.route(KEEP_INTERCEPTION_URL, lambda route: route.fallback())


def account_menu(page):
    """Open the sidebar account menu, which holds the theme and language controls, and return the page."""
    menu = page.locator("details.account-menu")
    if menu.count() and not menu.evaluate("element => element.open"):
        toggle = page.locator("#menu-toggle")
        if toggle.is_visible() and toggle.get_attribute("aria-expanded") != "true":
            toggle.click()
        menu.locator("summary").click()
    return page


def new_page(browser, **kwargs):
    axe_path = Path("node_modules/axe-core/axe.min.js").resolve()
    if not axe_path.exists():
        raise AssertionError("axe-core is required for browser accessibility tests")
    page = browser.new_page(locale="ar-SA", **kwargs)
    page.add_init_script(path=str(axe_path))
    return page


def assert_accessible(page) -> None:
    # Check the settled interface: a menu still fading in reads as low contrast to axe, never to a reader.
    # Finish running animations at once instead of waiting: a page in a background window has its animations paused
    # and would never get there. Endless animations such as spinners are left running.
    page.evaluate(
        """() => {
            for (const animation of document.getAnimations()) {
                if (animation.playState !== "running" || animation.effect?.getComputedTiming().endTime === Infinity) continue;
                try { animation.finish(); } catch (_) { /* An animation that cannot jump to its end is left as it is. */ }
            }
        }"""
    )
    results = page.evaluate("async () => await axe.run(document, {resultTypes: ['violations']})")
    violations = [item for item in results["violations"] if item["impact"] in {"serious", "critical"}]
    assert not violations, [(item["id"], item["impact"], [node["target"] for node in item["nodes"]]) for item in violations]
