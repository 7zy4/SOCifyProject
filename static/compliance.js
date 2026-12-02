"use strict";

// Regulatory compliance. In a case: which regulators apply, the clock and the deadlines it starts, the NCA and SAMA
// steps recorded with time and author, the impacted controls, and the figures the SAMA report needs. Around the app:
// countdown badges in the case header and list, a deadlines panel on the case list, and the team's settings.
window.SOCifyCompliance = (() => {
  const t = (value) => SOCifyLocale.text(value);
  // A catalog's source as a link only when it is an http(s) address; anything else (a malformed or a javascript: address in
  // an imported catalog) is shown as plain text, never followed.
  const sourceLink = (raw) => {
    let url = null;
    try { url = new URL(String(raw ?? "")); } catch (_) { url = null; }
    if (!url || !["http:", "https:"].includes(url.protocol)) return node("bdi", { dir: "ltr", text: raw ? String(raw) : "—" });
    return node("a", { href: url.href, target: "_blank", rel: "noopener noreferrer", dir: "ltr", text: url.hostname });
  };
  const english = () => SOCifyLocale.language === "en";
  const pair = (value) => (value ? (english() ? value.en || value.ar : value.ar || value.en) : "");
  const regulators = { nca: "NCA", sama: "SAMA" };
  const steps = { initial: () => t("الإشعار الأولي"), report: () => t("التقرير التفصيلي"), closure: () => t("تقرير الإغلاق") };
  const statusLabels = {
    running: () => t("يجري العد"), due_soon: () => t("يقترب الموعد"), overdue: () => t("تجاوز الموعد"), met: () => t("أُنجز في الموعد"),
    met_late: () => t("أُنجز بعد الموعد"), not_configured: () => t("لم يحدد المدير المهلة"), not_required: () => t("غير مطلوب لهذه الخطورة"),
    missed: () => t("فات الموعد"), open: () => t("مفتوح"),
  };
  const tones = { overdue: "critical", missed: "critical", due_soon: "medium", met: "low", met_late: "high" };
  const gateLabels = {
    nca_initial_notification: () => t("إبلاغ الهيئة الوطنية للأمن السيبراني"), nca_detailed_report: () => t("التقرير التفصيلي للهيئة"),
    nca_closure_report: () => t("تقرير الإغلاق للهيئة"), nca_haseen_reference: () => t("الرقم المرجعي في منصة حصين"),
    nca_ioc_sharing: () => t("مشاركة مؤشرات الاختراق مع الهيئة"), sama_it_risk_notified: () => t("إبلاغ الإشراف على مخاطر التقنية في البنك المركزي"),
    sama_formal_report: () => t("التقرير الرسمي للبنك المركزي"), sama_closure_report: () => t("تقرير الإغلاق للبنك المركزي"),
    sama_media_no_objection: () => t("عدم الممانعة قبل التواصل الإعلامي"),
  };
  const choiceLabels = {
    not_shared: () => t("لم تُشارك"), shared: () => t("شوركت"), not_applicable: () => t("لا تنطبق"),
    not_needed: () => t("لا يلزم تواصل إعلامي"), requested: () => t("طُلبت"), granted: () => t("مُنحت"), refused: () => t("رُفضت"),
  };
  const reasonLabels = { incident: () => t("إدارة الحادثة"), reporting: () => t("الإبلاغ"), cloud: () => t("الحوسبة السحابية") };

  // Time left (or past) in days, hours and minutes; every countdown on the page is refreshed each minute.
  function remaining(due) {
    const seconds = Math.round((new Date(due).getTime() - Date.now()) / 1000);
    const total = Math.abs(seconds);
    const days = Math.floor(total / 86400), hours = Math.floor((total % 86400) / 3600), minutes = Math.floor((total % 3600) / 60);
    const parts = [days ? SOCifyLocale.template`${days} ي` : null, hours ? SOCifyLocale.template`${hours} س` : null, !days ? SOCifyLocale.template`${minutes} د` : null].filter(Boolean).join(" ");
    return seconds < 0 ? SOCifyLocale.template`متأخر ${parts}` : SOCifyLocale.template`متبقٍ ${parts}`;
  }
  function countdown(due) {
    return node("time", { "data-countdown": due, datetime: due, dir: "auto", text: remaining(due) });
  }
  window.setInterval(() => document.querySelectorAll("time[data-countdown]").forEach((element) => { element.textContent = remaining(element.dataset.countdown); }), 60000);

  // A regulator code is a Latin token inside Arabic text: isolated in its own left-to-right run and drawn as a small
  // tag, so it never pulls a colon or a bracket to the wrong side in either direction.
  function regulatorTag(code) {
    return node("bdi", { class: "compliance-regulator", dir: "ltr", text: regulators[code] || code });
  }
  // A step and its regulator as one label: "Initial notice [SAMA]".
  function stepLabel(item) {
    return node("span", { class: "compliance-step" }, [node("span", { text: steps[item.step]() }), " ", regulatorTag(item.regulator)]);
  }
  const counting = (item) => item.due_at && ["running", "due_soon", "overdue"].includes(item.status);
  // A badge is built from separate parts (the regulator or step, then the countdown or state) with a drawn divider
  // between them, never one "SAMA: ..." string whose colon the bidi algorithm would move in Arabic.
  function badge(item, { short = false, status = false } = {}) {
    const tone = `badge compliance-badge ${tones[item.status] || ""}`.trim();
    const state = node("span", { class: "compliance-due" }, counting(item) ? countdown(item.due_at) : statusLabels[item.status]());
    if (status) return node("span", { class: tone }, state);
    const label = short ? regulatorTag(item.regulator) : stepLabel(item);
    return node("span", { class: tone, title: `${steps[item.step]()} (${regulators[item.regulator]})` }, [label, " ", state]);
  }

  // Case header: what needs attention (overdue or due soon), else the nearest deadline; at most two badges.
  function headerBadges(caseId) {
    const holder = node("span", { class: "compliance-badges" });
    api(`/api/cases/${caseId}/compliance`).then((data) => {
      const running = data.deadlines.filter((item) => ["running", "due_soon", "overdue"].includes(item.status)).sort((a, b) => a.due_at.localeCompare(b.due_at));
      const urgent = running.filter((item) => item.status !== "running");
      holder.replaceChildren(...(urgent.length ? urgent : running).slice(0, 2).map((item) => badge(item)));
    }).catch((error) => {
      // No compliance record for the case is a normal state (no badge). Anything else is reported, as deadlineItems()
      // does, and the header shows that the deadlines could not be read instead of silently showing none.
      if (error?.name === "AbortError") return;
      if (error?.status === 404) { holder.remove(); return; }
      console.error("COMPLIANCE_BADGES_UNAVAILABLE", error?.status || "", error?.code || "");
      holder.replaceChildren(node("span", { class: "badge compliance-badge", role: "status", title: t("تعذر قراءة المهل التنظيمية"), text: t("المهل غير متاحة") }));
    });
    return holder;
  }

  function gateForm(caseId, gate, kind, choices, done) {
    const value = kind === "reference" ? node("input", { name: "value", required: true, maxlength: 64, dir: "ltr", autocomplete: "off" })
      : kind === "choice" ? node("select", { name: "value" }, choices.map((choice) => node("option", { value: choice, text: choiceLabels[choice]() })))
      : null;
    const occurred = node("input", { name: "occurred_at", type: "datetime-local" });
    const note = node("input", { name: "note", maxlength: 1000, autocomplete: "off" });
    const submit = node("button", { type: "submit", class: "button primary", text: t("تسجيل") });
    const errors = node("p", { class: "notice", role: "alert", hidden: true });
    const form = node("form", { class: "inline-action compliance-gate-form" }, [
      value ? field(kind === "reference" ? t("الرقم المرجعي") : t("الحالة"), value) : null,
      field(t("الوقت (اتركه فارغًا للآن)"), occurred), field(t("ملاحظة"), note), submit, errors,
    ].filter(Boolean));
    onSubmit(form, async (event) => {
      event.preventDefault();
      errors.hidden = true;
      submit.disabled = true;
      const body = { gate };
      if (value) body.value = value.value.trim();
      if (occurred.value) {
        const moment = new Date(occurred.value);
        if (!Number.isFinite(moment.getTime())) { errors.textContent = t("وقت غير صالح"); errors.hidden = false; occurred.focus(); return; }
        body.occurred_at = moment.toISOString();
      }
      if (note.value.trim()) body.note = note.value.trim();
      try { done(await api(`/api/cases/${caseId}/compliance/gates`, { method: "POST", body })); }
      catch (error) { errors.textContent = error.message; errors.hidden = false; }
      finally { submit.disabled = false; }
    });
    return form;
  }

  function gateRow(caseId, data, gate, kind, choices, refresh) {
    const current = data.gates[gate];
    // What was recorded, when and by whom: separate isolated items, so the UTC time never trades places with a name.
    const shown = current
      ? metaLine([
        current.value ? node("bdi", { dir: kind === "reference" ? "ltr" : "auto", text: kind === "choice" ? choiceLabels[current.value]() : current.value }) : t("تم"),
        timeNode(current.occurred_at),
        current.recorded_by_name ? node("bdi", { "data-user-content": "true", text: current.recorded_by_name }) : "—",
      ], "compliance-gate-state")
      : node("span", { class: "cell-meta compliance-gate-state", text: t("لم يُسجل بعد") });
    const slot = node("div", { class: "compliance-gate-slot" });
    const action = data.can_update ? button(current ? t("تحديث التسجيل") : t("تسجيل"), () => slot.replaceChildren(gateForm(caseId, gate, kind, choices, refresh)), "ghost compact") : node("span", { class: "compliance-gate-action" });
    return node("li", { class: "compliance-gate" }, [node("div", { class: "compliance-gate-head" }, [node("strong", { text: gateLabels[gate]() }), shown, action]), slot]);
  }

  async function casePanel(caseId) {
    const body = node("div", { class: "panel-body compliance" });
    const render = (data) => {
      const parts = [];
      parts.push(node("p", { class: "panel-caption", text: t("تُطبق الجهات التي اختارها مدير الأمن السيبراني تلقائيًا على القضايا العالية والحرجة؛ عدّلها لهذه القضية عند الحاجة. المهل من إعدادات الفريق، وتبدأ من وقت اكتشاف الحادثة.") }));
      // Every form below saves through onSubmit, so a second press while a save is in flight sends nothing.
      const save = async (changes) => {
        try { render(await api(`/api/cases/${caseId}/compliance`, { method: "PUT", body: { version: data.version, ...changes } })); showMessage(t("حُفظ الامتثال"), "success"); }
        catch (error) { handleError(error); }
      };
      // Regulators for this case.
      // One row: the title, the two regulator choices and the save action, instead of a half-empty framed box.
      const boxes = Object.keys(regulators).map((key) => node("input", { type: "checkbox", name: `regulator-${key}`, value: key, checked: data.regulators.includes(key), disabled: !data.can_update }));
      const regulatorForm = node("form", { class: "compliance-regulators", "aria-labelledby": "compliance-regulators-title" }, [
        node("strong", { id: "compliance-regulators-title", text: t("الجهات التنظيمية لهذه القضية") }),
        node("div", { class: "compliance-regulator-choices" }, boxes.map((box) => node("label", { class: "check-field" }, [box, regulatorTag(box.value)]))),
        data.can_update ? node("button", { type: "submit", class: "button ghost compact", text: t("حفظ الجهات") }) : null,
      ].filter(Boolean));
      onSubmit(regulatorForm, () => save({ regulators: boxes.filter((box) => box.checked).map((box) => box.value) }));
      parts.push(regulatorForm);
      // Clock start.
      const clockSlot = node("div");
      const clock = node("div", { class: "compliance-clock" }, [node("span", { text: t("بدء العد") }), node("strong", {}, timeNode(data.clock_started_at))]);
      if (data.can_update) clock.append(button(t("تعديل"), () => {
        const when = node("input", { type: "datetime-local", required: true });
        const reason = node("input", { required: true, minlength: 5, maxlength: 500, autocomplete: "off" });
        const form = node("form", { class: "inline-action" }, [field(t("وقت اكتشاف الحادثة"), when), field(t("سبب التعديل"), reason), node("button", { type: "submit", class: "button primary", text: t("حفظ") })]);
        onSubmit(form, () => {
          const moment = new Date(when.value);
          if (!Number.isFinite(moment.getTime())) { when.setCustomValidity(t("وقت غير صالح")); when.reportValidity(); when.setCustomValidity(""); return undefined; }
          return save({ clock_started_at: moment.toISOString(), reason: reason.value.trim() });
        });
        clockSlot.replaceChildren(form);
      }));
      parts.push(clock, clockSlot);
      // Deadlines and the steps that meet them.
      if (data.deadlines.length) {
        parts.push(node("h3", { text: t("المهل") }), node("ul", { class: "compliance-deadlines" }, data.deadlines.map((item) => node("li", {}, [
          node("div", { class: "compliance-deadline-head" }, [node("strong", {}, stepLabel(item)), badge(item, { status: true })]),
          metaLine(item.due_at || item.done_at ? [
            item.due_at ? metaPair(t("الموعد"), timeNode(item.due_at)) : null,
            item.done_at ? metaPair(t("أُنجز"), timeNode(item.done_at)) : null,
          ] : ["—"]),
        ]))));
      } else if (data.regulators.length) {
        parts.push(node("p", { class: "panel-caption", text: t("لم يحدد مدير الأمن السيبراني مهلًا للجهات المختارة.") }));
      }
      const gates = [];
      if (data.regulators.includes("nca")) {
        gates.push(...["nca_initial_notification", "nca_detailed_report", "nca_closure_report"].map((gate) => gateRow(caseId, data, gate, "done", null, render)));
        gates.push(gateRow(caseId, data, "nca_haseen_reference", "reference", null, render), gateRow(caseId, data, "nca_ioc_sharing", "choice", ["not_shared", "shared", "not_applicable"], render));
      }
      if (data.regulators.includes("sama")) {
        gates.push(...["sama_it_risk_notified", "sama_formal_report", "sama_closure_report"].map((gate) => gateRow(caseId, data, gate, "done", null, render)));
        gates.push(gateRow(caseId, data, "sama_media_no_objection", "choice", ["not_needed", "requested", "granted", "refused"], render));
      }
      if (gates.length) parts.push(node("h3", { text: t("الخطوات التنظيمية") }), node("ul", { class: "compliance-gates" }, gates));
      // Figures the SAMA formal report asks for.
      if (data.regulators.includes("sama")) {
        const figures = data.figures || {};
        const inputs = {
          customers_impacted: node("input", { name: "customers_impacted", inputmode: "numeric", pattern: "[0-9]*", value: figures.customers_impacted ?? "", "data-numeric": "" }),
          estimated_cost: node("input", { name: "estimated_cost", inputmode: "decimal", value: figures.estimated_cost ?? "", "data-numeric": "" }),
          corrective_cost: node("input", { name: "corrective_cost", inputmode: "decimal", value: figures.corrective_cost ?? "", "data-numeric": "" }),
          currency: node("input", { name: "currency", maxlength: 3, dir: "ltr", value: figures.currency || "SAR" }),
          impact: node("textarea", { name: "impact", maxlength: 2000, rows: 3 }, figures.impact || ""),
        };
        const figureErrors = node("p", { class: "notice error span-2", role: "alert", hidden: true });
        // novalidate: the strict check below marks every bad field at once with a message in the interface's language,
        // instead of the browser's own tooltip (in the browser's language) for the first one only.
        const form = node("form", { class: "form-grid", novalidate: true }, [
          field(t("عدد العملاء المتأثرين"), inputs.customers_impacted), field(t("العملة"), inputs.currency),
          field(t("إجمالي التكلفة التقديرية للحادثة"), inputs.estimated_cost), field(t("التكلفة التقديرية للإجراءات التصحيحية"), inputs.corrective_cost),
          field(t("وصف الأثر"), inputs.impact, true),
          figureErrors,
          data.can_update ? node("div", { class: "action-row span-2" }, node("button", { type: "submit", class: "button", text: t("حفظ الأرقام") })) : null,
        ].filter(Boolean));
        onSubmit(form, () => {
          // Strict: a value that does not read as a number stops the save with the field marked, so a typo never
          // replaces a saved figure with nothing.
          const parsed = {
            customers_impacted: parseNumberField(inputs.customers_impacted.value, { integer: true, max: 1e9 }),
            estimated_cost: parseNumberField(inputs.estimated_cost.value, { max: 1e13 }),
            corrective_cost: parseNumberField(inputs.corrective_cost.value, { max: 1e13 }),
          };
          const invalid = markInvalidNumbers(Object.entries(parsed).map(([key, result]) => [inputs[key], result]));
          figureErrors.hidden = !invalid;
          if (invalid) {
            figureErrors.textContent = t("أدخل أرقامًا فقط في الحقول المعلّمة، دون حروف أو فواصل آلاف (عدد العملاء رقم صحيح).");
            invalid.focus();
            return undefined;
          }
          return save({ figures: { customers_impacted: parsed.customers_impacted.value, estimated_cost: parsed.estimated_cost.value, corrective_cost: parsed.corrective_cost.value, currency: inputs.currency.value.trim(), impact: inputs.impact.value.trim() } });
        });
        parts.push(node("h3", { text: t("أرقام الأثر لتقرير البنك المركزي") }), form);
      }
      // Impacted controls.
      const keep = (list) => list.map((item) => ({ catalog: item.catalog, id: item.id, source: item.source, reason: item.reason || "" }));
      const reason = (item) => (reasonLabels[item.reason] ? reasonLabels[item.reason]() : item.reason || (item.source === "manual" ? t("أضيف يدويًا") : ""));
      const grouped = {};
      for (const item of data.controls) (grouped[item.code] ||= []).push(item);
      parts.push(node("h3", { text: t("الضوابط المتأثرة") }));
      parts.push(data.controls.length ? node("div", { class: "compliance-controls" }, Object.entries(grouped).map(([code, items]) => node("section", {}, [
        node("h4", {}, node("bdi", { dir: "ltr", text: code })),
        node("ul", {}, items.map((item) => node("li", {}, [
          node("div", {}, [node("bdi", { class: "mono", dir: "ltr", text: item.id }), " ", node("span", { text: pair(item.name) })]),
          item.text ? node("p", { class: "compliance-control-text", text: pair(item.text) }) : null,
          node("div", { class: "action-row" }, [
            reason(item) ? node("span", { class: "badge", dir: /^T\d/.test(item.reason || "") ? "ltr" : "auto", text: reason(item) }) : null,
            data.can_update ? button(t("إزالة"), () => save({ controls: keep(data.controls.filter((other) => !(other.catalog === item.catalog && other.id === item.id))), dismissed: [...data.dismissed, { catalog: item.catalog, id: item.id }] })) : null,
          ].filter(Boolean)),
        ].filter(Boolean)))),
      ]))) : node("p", { class: "panel-caption", text: t("لا توجد ضوابط مسجلة لهذه القضية.") }));
      if (data.can_update && data.suggested?.length) {
        parts.push(node("details", { class: "compliance-suggested" }, [
          node("summary", { text: SOCifyLocale.template`ضوابط مقترحة (${data.suggested.length})` }),
          node("ul", {}, data.suggested.map((item) => node("li", {}, [
            node("bdi", { class: "mono", dir: "ltr", text: `${item.catalog} ${item.id}` }),
            button(t("إضافة"), () => save({ controls: [...keep(data.controls), { catalog: item.catalog, id: item.id, source: "suggested", reason: item.reason }], dismissed: data.dismissed.filter((other) => !(other.catalog === item.catalog && other.id === item.id)) })),
          ]))),
        ]));
      }
      if (data.can_update) {
        const catalog = node("select", { name: "catalog" }, data.catalogs.map((item) => node("option", { value: item.id, text: `${item.code} | ${pair(item.name)}` })));
        const control = node("select", { name: "control" });
        const load = async () => {
          const full = await api(`/api/compliance/catalogs/${encodeURIComponent(catalog.value)}`);
          control.replaceChildren(...full.controls.filter((item) => item.level !== "domain").map((item) => node("option", { value: item.id, text: `${item.id} | ${pair(item.name || item.text).slice(0, 90)}` })));
        };
        catalog.addEventListener("change", () => load().catch(handleError));
        const add = node("form", { class: "inline-action" }, [field(t("الكتالوج"), catalog), field(t("الضابط"), control), node("button", { type: "submit", class: "button", text: t("إضافة الضابط") })]);
        onSubmit(add, () => {
          if (!control.value || data.controls.some((item) => item.catalog === catalog.value && item.id === control.value)) return undefined;
          return save({ controls: [...keep(data.controls), { catalog: catalog.value, id: control.value, source: "manual" }] });
        });
        const details = node("details", {}, [node("summary", { text: t("إضافة ضابط من كتالوج") }), add]);
        details.addEventListener("toggle", () => { if (details.open && !control.options.length) load().catch(handleError); }, { once: true });
        parts.push(details);
      }
      const history = Object.entries(data.history || {}).flatMap(([gate, entries]) => entries.map((entry) => ({ gate, ...entry }))).sort((a, b) => a.recorded_at.localeCompare(b.recorded_at));
      if (history.length) parts.push(node("details", {}, [
        node("summary", { text: t("سجل الخطوات التنظيمية") }),
        node("ul", { class: "compliance-history" }, history.map((entry) => node("li", {}, metaLine([
          node("strong", { text: gateLabels[entry.gate]() }),
          entry.value ? (choiceLabels[entry.value] ? choiceLabels[entry.value]() : node("bdi", { dir: "auto", text: entry.value })) : t("تم"),
          timeNode(entry.occurred_at),
          entry.recorded_by_name ? node("bdi", { "data-user-content": "true", text: entry.recorded_by_name }) : "—",
          entry.note ? node("bdi", { "data-user-content": "true", text: entry.note }) : null,
        ], "")))),
      ]));
      body.replaceChildren(...parts);
    };
    try { render(await api(`/api/cases/${caseId}/compliance`)); } catch (error) { body.replaceChildren(node("p", { class: "notice", role: "alert", text: error.message })); }
    const section = panel(t("الامتثال التنظيمي"), body, true);
    section.id = "compliance";
    return section;
  }

  // The open deadlines of the team. The case list stays usable without them, but a failure is reported, never silent.
  function deadlineItems() {
    return api("/api/compliance/deadlines").catch((error) => {
      if (error.name !== "AbortError") console.error("COMPLIANCE_DEADLINES_UNAVAILABLE", error.status || "", error.code || "");
      return { items: [] };
    });
  }

  // Case list: the nearest deadline of each open case, as a panel and as a badge beside each case. The list asks once
  // (deadlineItems) and hands the same answer to the panel and to the badges.
  function deadlinesPanel(data) {
    if (!data.items.length) return null;
    const name = (item) => (english() ? item.title_en || item.title : item.title);
    // Each row: the case (its reference isolated left-to-right, then its title) and the nearest deadline's badge.
    const list = node("ul", { class: "compliance-list" }, data.items.slice(0, 10).map((item) => node("li", {}, [
      node("a", { class: "compliance-case", href: `/cases/${item.case_id}?tab=compliance` }, [
        node("bdi", { class: "case-reference", dir: "ltr", text: item.reference }),
        node("span", { "data-user-content": "true", dir: "auto", text: name(item) }),
      ]),
      badge(item),
    ])));
    return panel(SOCifyLocale.template`مهل الجهات التنظيمية (${data.items.length})`, node("div", { class: "panel-body" }, list), true);
  }

  // The nearest regulatory deadline of each listed case: on a case card it goes into the card's own deadline slot
  // (between the facts and the Open action, so every card keeps its action on the bottom line); in a table, beside the link.
  function decorate(root, data) {
    for (const item of data.items) {
      const slot = root.querySelector(`.case-selection-card[data-case-id="${Number(item.case_id)}"] [data-case-sla]`);
      const link = root.querySelector(`a.case-link[href^="/cases/${item.case_id}?"], a.case-link[href="/cases/${item.case_id}"]`);
      const target = slot || link?.parentElement;
      if (target && !target.querySelector(".compliance-badge")) target.append(badge(item, { short: true }));
    }
  }

  // Team page: regulators, cloud role, deadline minutes per step, and the catalogues with their sources.
  async function settingsPanel() {
    const data = await api("/api/compliance/settings");
    const body = node("div", { class: "panel-body" });
    const render = (current) => {
      const parts = [node("p", { class: "panel-caption", text: t("نصوص الجهات تقول «فورًا» أو لا تحدد ساعة، فالمهل هنا يحددها فريقك بحسب ما يلزمه. تُطبق الجهات تلقائيًا على القضايا العالية والحرجة.") })];
      const boxes = Object.keys(regulators).map((key) => node("input", { type: "checkbox", name: `team-regulator-${key}`, value: key, checked: current.regulators.includes(key), disabled: !current.can_manage }));
      const role = node("select", { name: "cloud_role", disabled: !current.can_manage }, ["none", "provider", "tenant", "both"].map((value) => node("option", { value, selected: current.cloud_role === value, text: { none: t("لا ينطبق"), provider: t("مقدم خدمة سحابية"), tenant: t("مستأجر خدمة سحابية"), both: t("مقدم ومستأجر") }[value] })));
      // One framed group per regulator, its three steps side by side, so NCA and SAMA never share a wrapped row.
      const hours = {};
      const grid = node("div", { class: "compliance-deadline-groups" }, Object.keys(regulators).map((regulator) => node("fieldset", { class: "compliance-deadline-grid" }, [
        node("legend", {}, [node("span", { text: t("المهل بالساعات") }), " ", regulatorTag(regulator)]),
        ...Object.keys(steps).map((step) => {
          const minutes = current.deadlines[regulator][step];
          const input = node("input", { name: `${regulator}-${step}`, inputmode: "decimal", dir: "ltr", value: minutes === null || minutes === undefined ? "" : String(Math.round((minutes / 60) * 100) / 100), "data-numeric": "", disabled: !current.can_manage, "aria-label": `${steps[step]()} (${regulators[regulator]})` });
          hours[`${regulator}.${step}`] = input;
          return field(steps[step](), input);
        }),
      ])));
      const errors = node("p", { class: "notice span-2", role: "alert", hidden: true });
      const form = node("form", { class: "form-grid" }, [
        node("fieldset", { class: "span-2 check-grid" }, [node("legend", { text: t("الجهات التنظيمية للفريق") }), ...boxes.map((box) => field(regulators[box.value], box))]),
        field(t("الدور في الحوسبة السحابية (ضوابط CCC)"), role),
        node("div", { class: "span-2" }, grid),
        errors,
        current.can_manage ? node("div", { class: "action-row span-2" }, node("button", { type: "submit", class: "button primary", text: t("حفظ") })) : null,
      ].filter(Boolean));
      onSubmit(form, async (event) => {
        event.preventDefault();
        errors.hidden = true;
        const deadlines = {};
        const checked = [];
        for (const regulator of Object.keys(regulators)) {
          deadlines[regulator] = {};
          for (const step of Object.keys(steps)) {
            // Hours, up to a year; a value that does not read as a number is never sent as an empty deadline.
            const result = parseNumberField(hours[`${regulator}.${step}`].value, { max: 8784 });
            checked.push([hours[`${regulator}.${step}`], result]);
            deadlines[regulator][step] = result.value === null || result.invalid ? null : Math.round(result.value * 60);
          }
        }
        const invalid = markInvalidNumbers(checked);
        if (invalid) {
          errors.textContent = t("المهلة عدد ساعات بأرقام فقط (مثل 4 أو 1.5)، حتى سنة؛ صحّح الحقول المعلّمة.");
          errors.hidden = false;
          invalid.focus();
          return;
        }
        try { render(await api("/api/compliance/settings", { method: "PUT", body: { regulators: boxes.filter((box) => box.checked).map((box) => box.value), cloud_role: role.value, deadlines } })); showMessage(t("حُفظت إعدادات الامتثال"), "success"); }
        catch (error) { errors.textContent = error.message; errors.hidden = false; }
      });
      parts.push(form);
      parts.push(node("h3", { text: t("الكتالوجات") }), stackedTable([
        { label: t("الإطار"), value: (item) => node("div", { class: "cell-title" }, [node("bdi", { dir: "ltr", text: item.code }), node("small", { text: pair(item.name) })]) },
        { label: t("الجهة"), value: (item) => item.authority },
        { label: t("الضوابط"), value: (item) => String(item.controls) },
        { label: t("المصدر"), value: (item) => sourceLink(item.source?.url) },
        { label: t("النوع"), value: (item) => (item.builtin ? t("مدمج") : t("مستورد")) },
      ], current.catalogs));
      if (current.can_manage) {
        const file = node("input", { type: "file", accept: "application/json,.json", hidden: true });
        file.addEventListener("change", async () => {
          if (!file.files.length) return;
          const upload = new FormData();
          upload.append("file", file.files[0]);
          try { await api("/api/compliance/catalogs", { method: "POST", body: upload }); render(await api("/api/compliance/settings")); showMessage(t("استُورد الكتالوج"), "success"); }
          catch (error) { handleError(error); }
          finally { file.value = ""; }
        });
        parts.push(node("p", { class: "field-hint", text: t("لإطار آخر يلزم فريقك (مثل ضوابط الأنظمة الحساسة)، استورد ملف كتالوج بصيغة SOCify تكتبه من النص الرسمي.") }), node("div", { class: "action-row" }, [button(t("استيراد كتالوج"), () => file.click()), file]));
      }
      body.replaceChildren(...parts);
    };
    render(data);
    return panel(t("الامتثال التنظيمي"), body, true);
  }

  // Words for a recorded compliance value (regulator, step, deadline state, regulatory step, choice).
  function label(kind, value) {
    if (kind === "regulator") return regulators[value] || null;
    const table = { step: steps, status: statusLabels, gate: gateLabels, value: choiceLabels, reason: reasonLabels }[kind];
    return table && Object.prototype.hasOwnProperty.call(table, value) ? table[value]() : null;
  }

  return Object.freeze({ casePanel, headerBadges, deadlineItems, deadlinesPanel, decorate, settingsPanel, badge, label, gateLabel: (gate) => (gateLabels[gate] ? gateLabels[gate]() : null) });
})();
