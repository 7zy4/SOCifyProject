"use strict";

// Drafts stay in the current document, never in browser storage.
window.SOCifyDrafts = (() => {
  // form -> { initial, attached, waiting }. A form that was on the page and has left it (the view was replaced) is
  // dropped, so the tracker never holds every form a long session has shown. One tracked before it is inserted gets a
  // grace period: a check that finds it still outside the page notes the time, and a later check at least GRACE
  // afterwards drops it (a view built while loading and then discarded). The check runs after the current task: a
  // refresh that keeps a draft lifts its form out and puts it back in one task, and that form is still the same draft.
  const GRACE = 10_000;
  const forms = new Map();
  let pruneQueued = false;
  const prune = () => {
    pruneQueued = false;
    const now = Date.now();
    for (const [form, entry] of forms) {
      if (form.isConnected) { entry.attached = true; entry.waiting = null; }
      else if (entry.attached || (entry.waiting !== null && now - entry.waiting >= GRACE)) forms.delete(form);
      else entry.waiting ??= now;
    }
  };
  const queuePrune = () => {
    if (pruneQueued) return;
    pruneQueued = true;
    setTimeout(prune, 0);
  };
  const snapshot = (form) => JSON.stringify([...form.querySelectorAll("input,textarea,select")]
    .filter(input => !["submit", "button", "hidden"].includes(input.type))
    .map(input => [input.name, input.type === "file" ? [...input.files].map(file => [file.name, file.size, file.lastModified]) : ["checkbox", "radio"].includes(input.type) ? input.checked : input.value]));
  const dirty = (scope = document, excludeSaving = false) => {
    queuePrune();
    return [...forms].filter(([form, entry]) =>
      form.isConnected && scope.contains(form) && !(excludeSaving && form.dataset.saving === "true") && snapshot(form) !== entry.initial).map(([form]) => form);
  };
  const saved = (form) => { if (forms.has(form)) forms.get(form).initial = snapshot(form); };
  const confirmDiscard = (scope = document, excludeSaving = false) => {
    const pending = dirty(scope, excludeSaving);
    if (!pending.length) return true;
    if (!window.confirm(SOCifyLocale.text("لديك تعديلات غير محفوظة. هل تريد مغادرتها؟"))) return false;
    pending.forEach(saved);
    return true;
  };
  window.addEventListener("beforeunload", (event) => {
    if (!dirty().length) return;
    event.preventDefault();
    event.returnValue = "";
  });
  return Object.freeze({
    track: (form) => { queuePrune(); forms.set(form, { initial: snapshot(form), attached: form.isConnected, waiting: null }); queueMicrotask(() => saved(form)); return form; },
    saved,
    hasChanges: (scope = document) => dirty(scope).length > 0,
    confirmDiscard,
  });
})();
