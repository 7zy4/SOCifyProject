"use strict";

// Resolve the saved appearance before first paint. The pressed button shows the choice; nothing else moves.
(() => {
  const key = "socify-interface-theme";
  const root = document.documentElement;
  const system = window.matchMedia("(prefers-color-scheme: dark)");
  const options = ["light", "system", "dark"];
  const controls = [];
  // Dark is the default appearance, both before anything is saved and when the saved value is cleared or unknown.
  const fallback = "dark";
  let preference = fallback;
  try {
    const saved = localStorage.getItem(key);
    if (options.includes(saved)) preference = saved;
  } catch (_) { /* The control works without browser storage. */ }

  function apply() {
    const resolved = preference === "system" ? (system.matches ? "dark" : "light") : preference;
    // Without this, colour transitions would briefly show text in the old theme's colour on the new background.
    const switching = Boolean(root.dataset.theme) && root.dataset.theme !== resolved && document.body;
    if (switching) root.dataset.themeSwitching = "";
    root.dataset.theme = resolved;
    root.dataset.themePreference = preference;
    root.style.colorScheme = resolved;
    document.querySelector('meta[name="theme-color"]')?.setAttribute("content", resolved === "dark" ? "#141415" : "#FAFAFA");
    controls.forEach(control => control.update());
    if (switching) {
      void document.body.offsetHeight; // apply the new colours while transitions are off
      requestAnimationFrame(() => requestAnimationFrame(() => { delete root.dataset.themeSwitching; }));
    }
  }
  function choose(value) {
    preference = value;
    try { localStorage.setItem(key, preference); } catch (_) { /* Keep the in-memory choice. */ }
    apply();
  }
  apply();
  system.addEventListener("change", () => { if (preference === "system") apply(); });
  window.addEventListener("storage", event => {
    if (event.key !== key && event.key !== null) return;
    preference = options.includes(event.newValue) ? event.newValue : fallback;
    apply();
  });

  function mount() {
    const t = window.SOCifyLocale.text;
    const icons = {
      light: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5"/>',
      system: '<rect x="3" y="4" width="18" height="13" rx="1"/><path d="M8 21h8m-4-4v4"/>',
      dark: '<path d="M20.4 14.4A8.6 8.6 0 0 1 9.6 3.6 8.6 8.6 0 1 0 20.4 14.4Z"/>'
    };
    document.querySelectorAll("[data-theme-control]").forEach(container => {
      const group = document.createElement("div");
      group.className = "theme-switch";
      group.dataset.themeSwitch = "";
      group.setAttribute("role", "group");
      group.setAttribute("aria-label", t("المظهر"));
      group.dir = "ltr";
      const buttons = options.map((value, index) => {
        const button = document.createElement("button");
        button.type = "button";
        button.dataset.themeOption = value;
        button.setAttribute("aria-label", t(["فاتح", "حسب النظام", "داكن"][index]));
        button.title = button.getAttribute("aria-label");
        button.innerHTML = `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${icons[value]}</svg>`;
        button.addEventListener("click", () => choose(value));
        group.append(button);
        return button;
      });
      const update = () => {
        buttons.forEach(button => button.setAttribute("aria-pressed", String(button.dataset.themeOption === preference)));
      };
      controls.push({update});
      container.replaceChildren(group);
      update();
    });
  }
  document.addEventListener("DOMContentLoaded", mount, {once:true});
})();
