"use strict";

// Containment on the case's response tab: request an action on an asset or indicator, approve or reject it (managers,
// never the requester), see the dry-run result or the real one, and roll it back. The Integrations page lists the
// connectors the server declared, for the manager to switch on and take out of simulation; the case list shows a
// manager what waits for approval.
window.SOCifyContainment = (() => {
  const t = (value) => SOCifyLocale.text(value);
  const CLOSED_STATUSES = new Set(["closed", "cancelled"]);
  const actionLabels = {
    isolate_host: () => t("عزل جهاز"),
    disable_user_and_revoke_sessions: () => t("تعطيل حساب وإلغاء جلساته"),
    block_indicator: () => t("حظر مؤشر"),
    quarantine_artifact: () => t("حجر ملف"),
  };
  const stateLabels = {
    pending_approval: () => t("بانتظار الاعتماد"), rejected: () => t("مرفوض"), cancelled: () => t("ملغى"), approved: () => t("معتمد"),
    executing: () => t("قيد التنفيذ"), succeeded: () => t("نُفذ"), failed: () => t("فشل التنفيذ"), rolling_back: () => t("قيد التراجع"),
    rolled_back: () => t("تم التراجع"), rollback_failed: () => t("فشل التراجع"),
  };
  const stateTone = { pending_approval: "medium", failed: "critical", rollback_failed: "critical", succeeded: "low", rolled_back: "low" };
  const targetLabels = {
    host: () => t("جهاز"), user: () => t("حساب"), ip: () => t("عنوان IP"), domain: () => t("نطاق"), url: () => t("رابط"), sha256: () => t("بصمة SHA-256"), sha1: () => t("بصمة SHA-1"),
  };
  const kindLabels = { wazuh: "Wazuh", microsoft: "Microsoft Defender + Entra", webhook: () => t("Webhook موقّع") };
  const kindLabel = (kind) => (typeof kindLabels[kind] === "function" ? kindLabels[kind]() : kindLabels[kind] || kind);
  const indicatorTarget = { ip: "ip", domain: "domain", url: "url", sha256: "sha256", sha1: "sha1", hostname: "host" };
  // The rollback plan is stored as the action's key, ":manual" when the connector cannot roll it back
  // (socify.containment._rollback_plan), and read here in the interface language.
  const rollbackPlans = {
    isolate_host: () => t("أطلق الجهاز من العزل بعد التحقق من إزالة التهديد."),
    disable_user_and_revoke_sessions: () => t("أعد تفعيل الحساب بعد إعادة تعيين كلمة المرور وإعادة تسجيل المصادقة متعددة العوامل؛ تبقى الجلسات ملغاة."),
    block_indicator: () => t("أزل حظر المؤشر بعد إغلاق التهديد أو إن تسبب في تنبيهات كاذبة."),
    quarantine_artifact: () => t("أعد الملف من الحجر من منصة حماية الأجهزة إن ثبت أنه سليم."),
  };
  function rollbackPlan(stored) {
    const [action, mode] = String(stored || "").split(":");
    const text = rollbackPlans[action] ? rollbackPlans[action]() : String(stored || "—");
    return mode === "manual" ? `${text} ${t("لا يتراجع الموصل عن هذا الإجراء؛ يُنفذ التراجع يدويًا.")}` : text;
  }
  // A list the panel can work without (suggestions, the approval list): a failure is logged, never silent.
  const orEmpty = (code) => (error) => {
    if (error?.name !== "AbortError") console.error(code, error?.status || "", error?.code || "", error?.message || "");
    return { items: [] };
  };

  // Values already recorded in the case, offered for each target type so the analyst rarely types one.
  async function suggestions(caseId) {
    const [assets, indicators] = await Promise.all([
      api(`/api/cases/${caseId}/records?kind=asset&limit=100`).catch(orEmpty("CONTAINMENT_SUGGESTIONS_UNAVAILABLE")),
      api(`/api/cases/${caseId}/records?kind=indicator&limit=100`).catch(orEmpty("CONTAINMENT_SUGGESTIONS_UNAVAILABLE")),
    ]);
    const byType = {};
    for (const record of assets.items) if (record.payload?.name) (byType.host ||= []).push({ value: record.payload.name, record: record.id });
    for (const record of indicators.items) {
      const type = indicatorTarget[record.payload?.type];
      if (type && record.payload?.value) (byType[type] ||= []).push({ value: record.payload.value, record: record.id });
    }
    return byType;
  }

  function requestForm(caseId, data, known, refresh) {
    const usable = data.connectors.filter((connector) => connector.enabled && connector.actions.length);
    // The order a responder thinks in, not the order the server's JSON happens to use.
    const actions = Object.keys(actionLabels).filter((action) => data.actions[action] && usable.some((connector) => connector.actions.includes(action)));
    if (!actions.length) return null;
    const action = node("select", { name: "action" }, actions.map((value) => node("option", { value, text: `${actionLabels[value]()} | ${data.actions[value].d3fend.id}` })));
    const connector = node("select", { name: "connector" });
    const targetType = node("select", { name: "target_type" });
    const choice = node("select", { name: "target_choice" });
    const custom = node("input", { name: "target_value", maxlength: 2000, autocomplete: "off", dir: "ltr" });
    const host = node("input", { name: "host", maxlength: 253, autocomplete: "off", dir: "ltr" });
    const reason = node("textarea", { name: "reason", required: true, minlength: 10, maxlength: 1000, rows: 3 });
    const hostField = field(t("الجهاز الذي يحمل الملف"), host);
    const customField = field(t("القيمة"), custom);
    const simulation = node("p", { class: "field-hint span-2", role: "note" });
    // The target types the chosen connector takes for the action (Microsoft Defender quarantines by SHA-1 only).
    const connectorTargets = () => {
      const selected = usable.find((entry) => entry.name === connector.value);
      return selected?.targets?.[action.value] || data.actions[action.value].targets;
    };
    const syncTargetTypes = () => {
      const current = targetType.value;
      const allowed = connectorTargets();
      targetType.replaceChildren(...allowed.map((value) => node("option", { value, text: targetLabels[value]() })));
      if (allowed.includes(current)) targetType.value = current;
    };
    const sync = () => {
      const options = usable.filter((entry) => entry.actions.includes(action.value));
      connector.replaceChildren(...options.map((entry) => node("option", { value: entry.name, text: `${entry.name} | ${kindLabel(entry.kind)}` })));
      syncTargetTypes();
      hostField.hidden = action.value !== "quarantine_artifact";
      host.required = !hostField.hidden;
      syncTargets();
    };
    const syncTargets = () => {
      const values = known[targetType.value] || [];
      choice.replaceChildren(...values.map((entry) => node("option", { value: `${entry.record}`, text: entry.value })), node("option", { value: "", text: t("قيمة أخرى") }));
      customField.hidden = values.length > 0 && choice.value !== "";
      custom.required = !customField.hidden;
      const selected = usable.find((entry) => entry.name === connector.value);
      simulation.textContent = selected?.dry_run ? t("هذا الموصل في وضع المحاكاة: يُسجل ما كان سيُرسل دون تنفيذه.") : t("هذا الموصل ينفذ فعليًا بعد الاعتماد.");
    };
    action.addEventListener("change", sync);
    targetType.addEventListener("change", syncTargets);
    connector.addEventListener("change", () => { syncTargetTypes(); syncTargets(); });
    choice.addEventListener("change", () => { customField.hidden = choice.value !== ""; custom.required = !customField.hidden; });
    const errors = node("p", { class: "notice span-2", role: "alert", hidden: true });
    const submit = node("button", { type: "submit", class: "button primary", text: t("طلب الإجراء") });
    // Opened from an asset or indicator card: choose the action that fits it, its type and the record itself.
    const prefill = (recordId) => {
      const type = Object.keys(known).find((key) => (known[key] || []).some((entry) => `${entry.record}` === `${recordId}`));
      if (!type) return false;
      const wanted = { host: "isolate_host", user: "disable_user_and_revoke_sessions" }[type] || "block_indicator";
      const fitting = [wanted, ...actions].find((candidate) => actions.includes(candidate) && usable.some((entry) => entry.actions.includes(candidate) && (entry.targets?.[candidate] || data.actions[candidate].targets).includes(type)));
      if (!fitting) return false;
      action.value = fitting;
      sync();
      // A connector that takes this target type for the action, so the type can be chosen.
      const able = usable.find((entry) => entry.actions.includes(fitting) && (entry.targets?.[fitting] || data.actions[fitting].targets).includes(type));
      if (able) { connector.value = able.name; syncTargetTypes(); }
      targetType.value = type;
      syncTargets();
      choice.value = `${recordId}`;
      choice.dispatchEvent(new Event("change"));
      return true;
    };
    const form = SOCifyDrafts.track(node("form", { class: "form-grid", "aria-label": t("طلب احتواء") }, [
      field(t("الإجراء"), action), field(t("الموصل"), connector), field(t("نوع الهدف"), targetType), field(t("الهدف"), choice),
      customField, hostField, field(t("السبب"), reason, true), simulation, errors, node("div", { class: "action-row span-2" }, submit),
    ]));
    sync();
    form.prefill = prefill;
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      errors.hidden = true;
      const picked = (known[targetType.value] || []).find((entry) => `${entry.record}` === choice.value);
      const body = { action: action.value, connector: connector.value, target_type: targetType.value, target_value: picked ? picked.value : custom.value.trim(), reason: reason.value.trim() };
      if (picked) body.record_id = picked.record;
      if (!hostField.hidden) body.host = host.value.trim();
      submit.disabled = true;
      try { await api(`/api/cases/${caseId}/containment`, { method: "POST", body }); SOCifyDrafts.saved(form); await refresh(); }
      catch (error) { errors.textContent = error.message; errors.hidden = false; }
      finally { submit.disabled = false; }
    });
    return form;
  }

  function decisionControls(item, data, refresh) {
    const holder = node("div", { class: "containment-decision" });
    const errors = node("p", { class: "notice", role: "alert", hidden: true });
    const call = (path, body, control) => async (event) => {
      event?.preventDefault();
      control.disabled = true;
      errors.hidden = true;
      try { await api(`/api/containment/${item.id}/${path}`, { method: "POST", body }); await refresh(); }
      catch (error) { errors.textContent = error.message; errors.hidden = false; control.disabled = false; }
    };
    const mine = item.requested_by === state.user?.id;
    const buttons = [];
    const slot = node("div", { class: "intake-action-form" });
    // A closed or cancelled case is read-only: nothing is approved or rolled back from it (the server refuses it too).
    if (item.state === "pending_approval" && data.can_approve && !mine && !data.case_locked) {
      const password = node("input", { type: "password", name: "current_password", autocomplete: "current-password", required: true });
      const approveSubmit = node("button", { type: "submit", class: "button primary", text: t("اعتماد وتنفيذ") });
      // A linked MSSP account has no password of its own: its owner confirms with their provider account's password.
      // The server says when the password is needed (an important target, or a host or account nobody rated).
      const passwordLabel = state.user?.is_delegate ? t("كلمة مرور حسابك في الفريق المزوّد لتأكيد الإجراء") : t("كلمة مرورك لتأكيد الإجراء");
      const approveForm = node("form", { class: "inline-action" }, [item.step_up_required ? field(passwordLabel, password) : null, approveSubmit]);
      approveForm.addEventListener("submit", (event) => call("decision", { decision: "approve", ...(approveForm.contains(password) ? { current_password: password.value } : {}) }, approveSubmit)(event));
      const reason = node("input", { name: "reason", required: true, minlength: 3, maxlength: 1000, autocomplete: "off" });
      const rejectSubmit = node("button", { type: "submit", class: "button", text: t("تأكيد الرفض") });
      const rejectForm = node("form", { class: "inline-action" }, [field(t("سبب الرفض"), reason), rejectSubmit]);
      rejectForm.addEventListener("submit", (event) => call("decision", { decision: "reject", reason: reason.value.trim() }, rejectSubmit)(event));
      buttons.push(button(t("اعتماد الطلب"), () => slot.replaceChildren(approveForm), "primary"), button(t("رفض الطلب"), () => { slot.replaceChildren(rejectForm); reason.focus(); }));
    }
    if (item.state === "pending_approval" && (mine || data.can_approve)) {
      const cancel = button(t("إلغاء الطلب"), null);
      cancel.addEventListener("click", call("cancel", {}, cancel));
      buttons.push(cancel);
    }
    if (item.state === "succeeded" && data.can_approve && !data.case_locked) {
      const reason = node("input", { name: "reason", required: true, minlength: 5, maxlength: 1000, autocomplete: "off" });
      const rollbackSubmit = node("button", { type: "submit", class: "button", text: t("تنفيذ التراجع") });
      const rollbackForm = node("form", { class: "inline-action" }, [field(t("سبب التراجع"), reason), rollbackSubmit]);
      rollbackForm.addEventListener("submit", (event) => call("rollback", { reason: reason.value.trim() }, rollbackSubmit)(event));
      buttons.push(button(t("تراجع"), () => { slot.replaceChildren(rollbackForm); reason.focus(); }));
    }
    if (!buttons.length) return null;
    holder.append(node("div", { class: "action-row" }, buttons), slot, errors);
    return holder;
  }

  function actionCard(item, data, refresh) {
    const radius = item.blast_radius;
    const facts = [
      [t("الهدف"), node("bdi", { dir: "ltr", "data-user-content": "true", text: item.target_value })],
      [t("نوع الهدف"), targetLabels[item.target_type]()],
      [t("الموصل"), metaLine([node("bdi", { dir: "ltr", text: item.connector }), item.dry_run ? t("محاكاة") : null], "")],
      [t("أهمية الأصل"), item.criticality === "unknown" ? t("غير مسجلة") : autopsyLabel(item.criticality)],
      [t("قضايا مفتوحة أخرى تذكره"), String(radius.other_open_cases)],
      [t("طلبه"), metaLine([node("bdi", { "data-user-content": "true", text: item.requested_by_name }), timeNode(item.requested_at)], "")],
    ];
    if (item.host) facts.splice(1, 0, [t("الجهاز"), node("bdi", { dir: "ltr", text: item.host })]);
    if (item.decided_by_name) facts.push([item.state === "rejected" ? t("رفضه") : t("اعتمده"), metaLine([node("bdi", { "data-user-content": "true", text: item.decided_by_name }), timeNode(item.decided_at)], "")]);
    if (item.decision_reason) facts.push([t("السبب"), item.decision_reason]);
    if (item.error_code) facts.push([t("الخطأ"), node("bdi", { dir: "ltr", text: item.error_code })]);
    if (item.reference?.simulated) {
      // What a live run would have asked the connector to do, in words; nothing left SOCify.
      const sent = item.reference.would_send || {};
      const operation = sent.operation === "rollback" ? t("التراجع عن") : "";
      facts.push([t("نتيجة المحاكاة"), node("span", {}, [
        t("لم يُرسل شيء؛ كان سيُطلب") + ": ", [operation, actionLabels[sent.action] ? actionLabels[sent.action]() : sent.action].filter(Boolean).join(" "), " ",
        node("bdi", { dir: "ltr", text: sent.target_value }), sent.host ? [" @ ", node("bdi", { dir: "ltr", text: sent.host })] : null,
      ].flat().filter((part) => part !== null))]);
    }
    return node("li", { class: "containment-item", "data-containment-id": item.id }, [
      node("div", { class: "containment-head" }, [
        node("strong", { text: actionLabels[item.action]() }),
        node("span", { class: "badge", dir: "ltr", title: item.d3fend.name, text: item.d3fend.id }),
        node("span", { class: `badge badge-severity ${stateTone[item.state] || ""}`.trim(), text: stateLabels[item.state]() }),
      ]),
      node("p", { class: "containment-reason", "data-user-content": "true", text: item.reason }),
      node("dl", { class: "containment-facts" }, facts.flatMap(([label, value]) => [node("dt", { text: label }), node("dd", {}, value)])),
      node("details", {}, [node("summary", { text: t("خطة التراجع") }), node("p", { text: rollbackPlan(item.rollback_plan) })]),
      decisionControls(item, data, refresh),
    ]);
  }

  async function panelFor(caseId, current) {
    const body = node("div", { class: "panel-body containment" });
    const refresh = async () => {
      const [data, known] = await Promise.all([api(`/api/cases/${caseId}/containment`), suggestions(caseId)]);
      data.case_locked = CLOSED_STATUSES.has(current.status);
      const parts = [];
      if (!data.connectors.length && !data.items.length) {
        parts.push(node("p", { class: "panel-caption", text: t("لا توجد موصلات احتواء معرّفة في إعدادات الخادم.") }));
      } else {
        if (data.can_request && !data.case_locked) {
          const form = requestForm(caseId, data, known, refresh);
          // ?contain=<record id> comes from "Request containment" on an asset or indicator card.
          const requested = Number(new URLSearchParams(location.search).get("contain"));
          const prefilled = Boolean(form && Number.isSafeInteger(requested) && requested > 0 && form.prefill(requested));
          parts.push(form ? node("details", { class: "containment-request", open: !data.items.length || prefilled }, [node("summary", { text: t("طلب إجراء احتواء") }), form])
            : node("p", { class: "panel-caption", text: t("لم يفعّل مدير الأمن السيبراني موصلًا للاحتواء بعد.") }));
          if (prefilled) {
            // The panel is built before the page shows it: bring the form into view once the page is in place.
            const reveal = () => { body.closest("#containment")?.scrollIntoView({ block: "start" }); form.querySelector("textarea[name=reason]")?.focus({ preventScroll: true }); };
            if (body.isConnected) reveal(); else document.addEventListener("socify:workspace-ready", () => requestAnimationFrame(reveal), { once: true });
          }
          else if (requested > 0) parts.unshift(node("p", { class: "notice", role: "status", text: t("لا يوجد موصل مفعّل يدعم هذا الهدف؛ اختر الإجراء والهدف يدويًا أو اطلب من المدير تفعيل موصل.") }));
        }
        parts.push(data.items.length ? node("ul", { class: "containment-list" }, data.items.map((item) => actionCard(item, data, refresh))) : node("p", { class: "panel-caption", text: t("لا توجد إجراءات احتواء في هذه القضية") }));
      }
      body.replaceChildren(...parts);
    };
    try { await refresh(); } catch (error) { body.replaceChildren(node("p", { class: "notice", role: "alert", text: error.message })); }
    const section = panel(t("الاحتواء"), body, true);
    section.id = "containment";
    return section;
  }

  // Integrations page: the connectors the operator declared, for the manager to enable and take out of simulation.
  async function connectorsPanel() {
    const data = await api("/api/containment/catalog");
    const body = node("div", { class: "panel-body" });
    if (!data.connectors.length) {
      body.append(node("p", { class: "panel-caption", text: t("لا توجد موصلات احتواء معرّفة؛ يعرّفها مسؤول الخادم في بيئة خدمة الإرسال.") }));
      return panel(t("موصلات الاحتواء"), body, true);
    }
    if (!data.egress_enabled) body.append(node("p", { class: "panel-caption", text: t("الإرسال الخارجي معطّل؛ تعمل الموصلات في المحاكاة فقط.") }));
    const statusText = (item) => (item.enabled ? (item.dry_run ? t("مفعّل في المحاكاة") : t("مفعّل للتنفيذ")) : t("موقوف"));
    // Each row's status badge, so a save shows the connector's new state at once (from the server's answer).
    const badges = new Map();
    body.append(stackedTable([
      { label: t("الموصل"), value: (item) => metaLine([node("bdi", { dir: "ltr", text: item.name }), kindLabel(item.kind)], "") },
      { label: t("الإجراءات"), value: (item) => node("div", { class: "tag-list" }, item.actions.map((action) => node("span", { class: "badge", text: actionLabels[action]() }))) },
      { label: t("الحالة"), value: (item) => { const badge = node("span", { class: "badge", "data-connector-state": item.name, text: statusText(item) }); badges.set(item.name, badge); return badge; } },
      { label: t("إجراء"), value: (item) => {
        if (!data.can_manage) return "—";
        const enabled = node("input", { type: "checkbox", name: `enabled-${item.name}`, checked: item.enabled });
        const dryRun = node("input", { type: "checkbox", name: `dry-${item.name}`, checked: item.dry_run });
        const save = button(t("حفظ"), async () => {
          if (!dryRun.checked && !window.confirm(t("سيُنفذ هذا الموصل الإجراءات المعتمدة فعليًا على الأنظمة. هل تريد المتابعة؟"))) return;
          try {
            const saved = await api(`/api/containment/connectors/${encodeURIComponent(item.name)}`, { method: "PUT", body: { enabled: enabled.checked, dry_run: dryRun.checked } });
            const current = saved.connectors.find((entry) => entry.name === item.name);
            if (current) {
              badges.get(item.name).textContent = statusText(current);
              enabled.checked = current.enabled;
              dryRun.checked = current.dry_run;
            }
            showMessage(t("حُفظ الموصل"), "success");
          }
          catch (error) { handleError(error); }
        });
        return node("div", { class: "containment-toggles" }, [field(t("مفعّل"), enabled), field(t("محاكاة"), dryRun), save]);
      } },
    ], data.connectors));
    return panel(t("موصلات الاحتواء"), body, true);
  }

  // Case list: what waits for this manager's approval.
  async function pendingPanel() {
    if (!permission("cases.assign") || !["soc_manager", "admin"].includes(state.user?.role)) return null;
    const data = await api("/api/containment/pending").catch(orEmpty("CONTAINMENT_PENDING_UNAVAILABLE"));
    if (!data.items.length) return null;
    // One row per request: the action and its target (isolated left to right), then case, requester and time as
    // separate isolated facts, so "UTC" and the separators keep their places in Arabic.
    const list = node("ul", { class: "containment-pending" }, data.items.map((item) => node("li", {}, [
      node("a", { class: "containment-pending-link", href: `/cases/${item.case_id}?tab=response#containment` }, [
        node("span", { text: actionLabels[item.action]() }),
        node("bdi", { class: "mono", dir: "ltr", "data-user-content": "true", text: item.target_value }),
      ]),
      metaLine([
        node("bdi", { class: "case-reference", dir: "ltr", text: item.case_reference }),
        node("bdi", { "data-user-content": "true", text: item.requested_by_name }),
        timeNode(item.requested_at),
      ]),
    ])));
    return panel(SOCifyLocale.template`احتواء بانتظار اعتمادك (${data.items.length})`, node("div", { class: "panel-body" }, list), true);
  }

  // A playbook step that names an action opens the request form with that action chosen; without the form (no enabled
  // connector, or no right to request) it brings the panel, which says why, into view.
  function focus(actionName) {
    const section = document.getElementById("containment");
    if (!section) return;
    const request = section.querySelector(".containment-request");
    const select = request?.querySelector("select[name=action]");
    if (request && select && [...select.options].some((option) => option.value === actionName)) {
      request.open = true;
      select.value = actionName;
      select.dispatchEvent(new Event("change"));
      section.scrollIntoView({ block: "start" });
      select.focus();
      return;
    }
    section.scrollIntoView({ block: "start" });
    if (request && select) showMessage(t("لا يوجد موصل مفعّل يدعم هذا الإجراء؛ اطلب من مدير الأمن السيبراني تفعيله."));
  }

  // Words for a recorded containment value (the report preview shows the snapshot's actions with these).
  function label(kind, value) {
    const table = { action: actionLabels, state: stateLabels, target_type: targetLabels }[kind];
    return table && Object.prototype.hasOwnProperty.call(table, value) ? table[value]() : null;
  }

  // "Request containment" on an asset or indicator card: the response tab, its containment form chosen for that record.
  const containable = { host: true, ip: true, domain: true, url: true, sha256: true, sha1: true, hostname: true };
  function requestButton(caseId, record) {
    if (!["asset", "indicator"].includes(record.kind)) return null;
    if (record.kind === "indicator" && !containable[record.payload?.type]) return null;
    return linkedButton(t("طلب احتواء"), `/cases/${Number(caseId)}?tab=response&contain=${Number(record.id)}#containment`, "ghost compact");
  }

  return Object.freeze({ panel: panelFor, connectorsPanel, pendingPanel, focus, label, requestButton });
})();
