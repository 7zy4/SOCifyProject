"""The draft tracker keeps unsaved forms that a refresh carries into the new view, however many there are."""

from pathlib import Path

import pytest

from tests.e2e.browser_helpers import launch_browser, shared_playwright

DRAFTS = Path(__file__).resolve().parents[2] / "static" / "drafts.js"

# A refresh builds the new view off the page, moves each form that holds unsaved work into it, then shows it, all in one
# task; the next refresh asks again which forms hold unsaved work.
REFRESH_TWICE = """async () => {
  const pause = () => new Promise(resolve => setTimeout(resolve, 20));
  const refresh = () => {
    const view = document.createElement("main");
    for (const old of document.querySelectorAll("main form")) {
      const fresh = SOCifyDrafts.track(document.createElement("form"));
      fresh.dataset.name = old.dataset.name;
      view.append(fresh);
    }
    for (const form of document.querySelectorAll("main form")) {
      if (SOCifyDrafts.hasChanges(form)) view.querySelector(`[data-name="${form.dataset.name}"]`).replaceWith(form);
    }
    document.querySelector("main").replaceWith(view);
  };
  const forms = [...document.querySelectorAll("main form")].map(form => SOCifyDrafts.track(form));
  await pause();
  forms[0].elements.objective.value = "First unsaved objective";
  forms[1].elements.name.value = "Second unsaved name";
  refresh();
  await pause();
  const afterFirst = forms.map(form => SOCifyDrafts.hasChanges(form));
  refresh();
  await pause();
  return { afterFirst, afterSecond: forms.map(form => SOCifyDrafts.hasChanges(form)), shown: forms.map(form => form.isConnected) };
}"""


@pytest.mark.e2e
def test_every_unsaved_form_a_refresh_carries_over_stays_unsaved():
    with shared_playwright() as playwright:
        browser = launch_browser(playwright)
        page = browser.new_page()
        try:
            page.set_content(
                "<main>"
                '<form data-name="context"><textarea name="objective"></textarea></form>'
                '<form data-name="yara"><input name="name"></form>'
                '<form data-name="capsule"><input name="file"></form>'
                "</main>"
            )
            page.add_script_tag(path=str(DRAFTS))
            outcome = page.evaluate(REFRESH_TWICE)
        finally:
            page.close()
            browser.close()
    assert outcome["afterFirst"] == [True, True, False]
    assert outcome["afterSecond"] == [True, True, False]
    assert outcome["shown"] == [True, True, False]
