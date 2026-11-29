"""A request the browser drops while the page is being left is never reported, and never swallowed when the page stays.

The earlier rule cleared "leaving" after three seconds, so a next page slower than that turned the old page's dropped
requests into "Unable to connect" errors (seen as an intermittent console error on /cases under load).
"""

import threading

import pytest
from conftest import DEMO_LOGIN_VALUE
from playwright.sync_api import sync_playwright
from werkzeug.serving import make_server

from tests.e2e.browser_helpers import launch_browser

PROBE = """async () => {
  const outcome = (request) => {
    const state = { value: "pending" };
    request.then(() => { state.value = "resolved"; }, (error) => { state.value = error.name; });
    return state;
  };
  const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  const results = {};

  // Leaving (nothing held the navigation back): a failed request waits, longer than any time limit would allow.
  window.dispatchEvent(new Event("beforeunload", { cancelable: true }));
  let request = outcome(api("/api/leave-probe"));
  await wait(4000);
  results.whileLeaving = request.value;
  // The person uses the page again: it stayed, so the failure is reported.
  window.dispatchEvent(new PointerEvent("pointerdown"));
  await wait(100);
  results.afterStaying = request.value;

  // The same on pagehide, ended by pageshow (the page came back).
  window.dispatchEvent(new Event("pagehide"));
  request = outcome(api("/api/leave-probe"));
  await wait(500);
  results.whilePageHidden = request.value;
  window.dispatchEvent(new Event("pageshow"));
  await wait(100);
  results.afterPageShow = request.value;

  // An answer that cannot be read (cut off mid-body while the page is left): the same wait, then the same report.
  window.dispatchEvent(new Event("pagehide"));
  request = outcome(api("/api/leave-probe-body"));
  await wait(500);
  results.bodyWhileLeaving = request.value;
  window.dispatchEvent(new PointerEvent("pointerdown"));
  await wait(100);
  results.bodyAfterStaying = request.value;

  // An unsaved-changes prompt held the navigation back: the page stays, so the failure is reported at once.
  window.__holdLeave = true;
  window.dispatchEvent(new Event("beforeunload", { cancelable: true }));
  window.__holdLeave = false;
  request = outcome(api("/api/leave-probe"));
  await wait(300);
  results.whenHeldBack = request.value;
  return results;
}"""


@pytest.mark.e2e
def test_dropped_requests_wait_for_the_page_to_stay(app):
    server = make_server("127.0.0.1", 0, app, threaded=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with sync_playwright() as playwright:
            browser = launch_browser(playwright)
            page = browser.new_page(locale="ar-SA")
            # Registered before the page's own scripts, like drafts.js: a held-back navigation is prevented before the
            # app's own listener (added on load) runs. Listeners on window run in the order they were added.
            page.add_init_script("addEventListener('beforeunload', (event) => { if (window.__holdLeave) event.preventDefault(); })")
            errors: list[str] = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            base = f"http://127.0.0.1:{server.server_port}"
            page.goto(base + "/login")
            page.locator("input[name=email]").fill("manager@socify.local")
            page.locator("input[name=password]").fill(DEMO_LOGIN_VALUE)
            page.locator("button[type=submit]").click()
            page.wait_for_url("**/cases")
            page.locator('#workspace[aria-busy="false"]').wait_for()
            page.wait_for_load_state("load")
            # The request fails at the network level, as a request dropped by a navigation does.
            page.route("**/api/leave-probe", lambda route: route.abort())
            page.route("**/api/leave-probe-body", lambda route: route.fulfill(status=200, content_type="application/json", body="{"))
            results = page.evaluate(PROBE)
            browser.close()
    finally:
        server.shutdown()
        thread.join(timeout=5)
    assert results == {
        "whileLeaving": "pending",
        "afterStaying": "Error",
        "whilePageHidden": "pending",
        "afterPageShow": "Error",
        "bodyWhileLeaving": "pending",
        "bodyAfterStaying": "Error",
        "whenHeldBack": "Error",
    }, results
    assert not errors, errors
