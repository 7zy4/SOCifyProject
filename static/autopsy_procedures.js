"use strict";

Object.assign(autopsyLabels, { draft: SOCifyLocale.text("مسودة"), published: SOCifyLocale.text("منشور") });

Object.assign(autopsyLabels, { any: SOCifyLocale.text("أي عضو مخول"), manager: SOCifyLocale.text("المدير"), analysis: SOCifyLocale.text("التحليل"), review: SOCifyLocale.text("المراجعة"), pending: SOCifyLocale.text("بانتظار التنفيذ"), awaiting_approval: SOCifyLocale.text("بانتظار اعتماد المدير"), notes: SOCifyLocale.text("ملاحظة القرار أو النتيجة"), override_reason: SOCifyLocale.text("سبب استثناء استقلال المراجع إن لزم"), user_id: SOCifyLocale.text("عضو الفريق"), responsibility: SOCifyLocale.text("المسؤولية") });

// Pack and custom templates carry Arabic text with optional English beside it; older templates rely on the catalogue.
const procedureEnglish = () => SOCifyLocale.language === "en";
const procedureName = (item) => (procedureEnglish() ? item.name_en || item.template_name_en || SOCifyLocale.text(item.name || item.template_name) : item.name || item.template_name);
const procedureTitle = (step) => (procedureEnglish() ? step.title_en || SOCifyLocale.text(step.title) : step.title);
const procedureDescription = (step) => (procedureEnglish() ? step.description_en || step.description : step.description);
const procedurePair = (item) => (procedureEnglish() ? item.en || item.ar : item.ar);
const procedureContainment = {
  isolate_host: () => SOCifyLocale.text("عزل جهاز"),
  disable_user_and_revoke_sessions: () => SOCifyLocale.text("تعطيل حساب وإلغاء جلساته"),
  block_indicator: () => SOCifyLocale.text("حظر مؤشر"),
  quarantine_artifact: () => SOCifyLocale.text("حجر ملف"),
};

function procedureEvidence(step) {
  if (!step.evidence?.length) return null;
  return node("div", { class: "procedure-evidence" }, [
    node("p", { class: "procedure-evidence-title", text: SOCifyLocale.text("الأدلة المطلوبة") }),
    node("ul", {}, step.evidence.map((item) => node("li", { text: procedurePair(item) }))),
  ]);
}

function procedureEscalation(items) {
  if (!items?.length) return null;
  return node("details", { class: "procedure-escalation" }, [
    node("summary", { text: SOCifyLocale.text("متى تصعّد") }),
    node("ul", {}, items.map((item) => node("li", { text: procedurePair(item) }))),
  ]);
}

function procedureReasons(reasons) {
  return node("div", { class: "tag-list" }, reasons.map((reason) => node("span", { class: "badge", dir: reason.kind === "technique" ? "ltr" : "auto", text: reason.value })));
}

async function autopsyProcedureLibrary() {
  if (!SOCifyDrafts.confirmDiscard(workspace, true)) return;
  begin("playbooks");
  const library = await api("/api/autopsy/procedures");
  let copyTemplate = null;
  const root = node("div", {}, pageHead(SOCifyLocale.text("الكتيبات"), null));
  if (library.can_manage) {
    const installed = library.pack?.installed;
    const outcome = node("p", { class: "field-hint", role: "status" });
    const install = button(SOCifyLocale.text(installed ? "التحقق من تحديث كتيبات SOCify" : "إضافة كتيبات SOCify"), async () => {
      try {
        const result = await api("/api/autopsy/procedures/seed", { method: "POST", body: {} });
        await autopsyProcedureLibrary();
        showMessage(result.added || result.updated ? SOCifyLocale.template`أضيف ${result.added} كتيبًا منشورًا، و${result.updated} إصدارًا جديدًا مسودةً للمراجعة` : SOCifyLocale.text("كتيبات SOCify محدثة"));
      } catch (error) { handleError(error); }
    }, installed ? "" : "primary");
    outcome.textContent = installed
      ? SOCifyLocale.template`كتيبات SOCify ${library.pack.version} مضافة. التحديث اللاحق يصل مسودةً لتراجعها قبل النشر.`
      : SOCifyLocale.text("ثمانية كتيبات استجابة جاهزة بالعربية والإنجليزية: الفدية، والتصيد واختراق البريد التجاري، والحساب المخترق، وسرقة الجلسة، والبرمجية الخبيثة، وتسرب البيانات، واستغلال تطبيقات الويب، والحركة الجانبية. تُضاف منشورة ويمكنك تعديلها بإصدار جديد.");
    root.append(panel(SOCifyLocale.text("كتيبات SOCify"), node("div", { class: "panel-body" }, [outcome, node("div", { class: "action-row" }, install)]), true));
    const name = node("input", { required: true, maxlength: 160 });
    const nameEn = node("input", { maxlength: 160, dir: "ltr" });
    const steps = node("div");
    let templateDetails = null;
    const add = (initial = {}) => {
      const title = node("input", { required: true, maxlength: 255, value: initial.title || "" });
      const titleEn = node("input", { maxlength: 255, dir: "ltr", value: initial.title_en || "" });
      const description = node("textarea", { maxlength: 2000 }, initial.description || "");
      const descriptionEn = node("textarea", { maxlength: 2000, dir: "ltr" }, initial.description_en || "");
      const evidence = node("textarea", { maxlength: 6000, rows: 3 }, (initial.evidence || []).map((item) => (item.en ? `${item.ar} | ${item.en}` : item.ar)).join("\n"));
      const containment = node("select", {}, [node("option", { value: "", text: SOCifyLocale.text("لا يوجد") }), ...Object.entries(procedureContainment).map(([value, label]) => node("option", { value, selected: initial.containment === value, text: label() }))]);
      const phase = autopsySelect("phase", ["triage", "analysis", "containment", "eradication", "recovery", "validation", "review"], initial.phase || "analysis");
      const role = autopsySelect("role", ["any", "l1", "l2", "investigator", "reviewer", "manager"], initial.role || "any");
      const required = node("input", { type: "checkbox", checked: initial.required !== false });
      const approval = node("input", { type: "checkbox", checked: !!initial.approval_required });
      const row = node("fieldset", { class: "form-grid" }, [
        node("legend", { text: SOCifyLocale.text("خطوة موثقة") }),
        field(SOCifyLocale.text("العنوان"), title), field(SOCifyLocale.text("العنوان بالإنجليزية"), titleEn),
        field(SOCifyLocale.text("التفاصيل"), description), field(SOCifyLocale.text("التفاصيل بالإنجليزية"), descriptionEn),
        field(SOCifyLocale.text("المرحلة"), phase), field(SOCifyLocale.text("دور المنفذ"), role),
        field(SOCifyLocale.text("الأدلة المطلوبة، سطر لكل دليل: النص العربي | English"), evidence, true),
        field(SOCifyLocale.text("إجراء احتواء مرتبط"), containment),
        field(SOCifyLocale.text("إلزامية"), required), field(SOCifyLocale.text("تتطلب اعتماد المدير"), approval),
      ]);
      row.autopsyValue = () => ({
        title: title.value, title_en: titleEn.value, description: description.value, description_en: descriptionEn.value,
        phase: phase.value, role: role.value, required: required.checked, approval_required: approval.checked,
        evidence: evidence.value.split("\n").map((line) => line.trim()).filter(Boolean).map((line) => { const [ar, ...rest] = line.split(" | "); return { ar: ar.trim(), en: rest.join(" | ").trim() }; }),
        containment: containment.value || null,
      });
      row.append(button(SOCifyLocale.text("حذف الخطوة"), () => row.remove()));
      steps.append(row);
    };
    add();
    copyTemplate = (template) => {
      if (!SOCifyDrafts.confirmDiscard(form)) return;
      name.value = template.name; nameEn.value = template.name_en || ""; templateDetails = template.details || null;
      steps.replaceChildren(); template.steps.forEach(add); name.focus(); name.scrollIntoView({ block: "center" });
    };
    const save = node("button", { type: "submit", class: "button primary", text: SOCifyLocale.text("حفظ إصدار مسودة") });
    const errors = node("p", { class: "notice", role: "alert", hidden: true });
    const form = SOCifyDrafts.track(node("form", { class: "panel-body" }, [field(SOCifyLocale.text("اسم القالب أو اسم الإصدار السابق"), name), field(SOCifyLocale.text("الاسم بالإنجليزية"), nameEn), steps, errors, node("div", { class: "action-row" }, [button(SOCifyLocale.text("إضافة خطوة"), () => { if (steps.children.length < 30) add(); }), save])]));
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (save.disabled) return;
      save.disabled = true;
      save.setAttribute("aria-busy", "true");
      form.dataset.saving = "true";
      errors.hidden = true;
      try {
        const body = { name: name.value, steps: [...steps.children].map((row) => row.autopsyValue()) };
        if (nameEn.value.trim()) body.name_en = nameEn.value.trim();
        if (templateDetails) body.details = templateDetails;
        await api("/api/autopsy/procedures", { method: "POST", body });
        SOCifyDrafts.saved(form);
        await autopsyProcedureLibrary();
      } catch (error) { errors.textContent = error.message; errors.hidden = false; handleError(error); }
      finally { delete form.dataset.saving; save.disabled = false; save.removeAttribute("aria-busy"); }
    });
    root.append(panel(SOCifyLocale.text("إنشاء إصدار جديد"), form, true));
  }
  for (const template of library.items) {
    const card = node("article", { class: "card procedure-card" }, [
      node("h3", { text: SOCifyLocale.template`${procedureName(template)} | الإصدار ${template.version}` }),
      node("p", { text: template.pack_key ? `${autopsyLabel(template.state)} | SOCify ${template.pack_version}` : autopsyLabel(template.state) }),
    ]);
    if (template.details?.summary && procedurePair(template.details.summary)) card.append(node("div", { class: "procedure-summary", text: procedurePair(template.details.summary) }));
    card.append(node("ol", {}, template.steps.map((step) => node("li", { text: `${procedureTitle(step)} | ${autopsyLabel(step.phase)} | ${autopsyLabel(step.role)}${step.containment ? ` | ${procedureContainment[step.containment]?.() || step.containment}` : ""}` }))));
    const escalation = procedureEscalation(template.details?.escalate);
    if (escalation) card.append(escalation);
    if (library.can_manage && template.state === "draft") card.append(button(SOCifyLocale.text("اعتماد ونشر هذا الإصدار"), async () => { try { await api(`/api/autopsy/procedures/${template.id}/publish`, { method: "POST", body: {} }); await autopsyProcedureLibrary(); } catch (error) { handleError(error); } }));
    if (library.can_manage) card.append(button(SOCifyLocale.text("إنشاء إصدار قابل للتعديل من هذا القالب"), () => copyTemplate(template)));
    root.append(card);
  }
  finish(root);
}

window.SOCifyAutopsy.procedures = async (caseId) => {
  const [library, records, suggested] = await Promise.all([
    api("/api/autopsy/procedures"),
    api(`/api/cases/${caseId}/records?kind=playbook&limit=100`),
    api(`/api/cases/${caseId}/procedures/recommendations`).catch(() => ({ items: [] })),
  ]);
  const body = node("div", { class: "panel-body" }, [linkedButton(SOCifyLocale.text("إدارة القوالب وإصداراتها"), "/playbooks")]);
  const published = library.items.filter((item) => item.state === "published");
  const open = autopsy.current.status !== "closed";
  const apply = async (templateId) => { try { await api(`/api/cases/${caseId}/procedures`, { method: "POST", body: { template_id: templateId } }); await autopsyCase(caseId); } catch (error) { handleError(error); } };
  if (suggested.items.length && open) {
    body.append(node("section", { class: "procedure-suggestions", "aria-label": SOCifyLocale.text("كتيبات مقترحة لهذه القضية") }, [
      node("h3", { text: SOCifyLocale.text("كتيبات مقترحة لهذه القضية") }),
      ...suggested.items.map((item) => node("div", { class: "procedure-suggestion" }, [
        node("div", {}, [node("strong", { text: procedureName(item) }), node("p", { class: "field-hint", text: SOCifyLocale.text("سبب الاقتراح") }), procedureReasons(item.reasons)]),
        permission("playbooks.request") ? button(SOCifyLocale.text("اتباع هذا الكتيب"), () => apply(item.template_id)) : null,
      ])),
    ]));
  }
  if (permission("playbooks.request") && open) {
    const choice = autopsyChoice("template", published.map((item) => ({ value: item.id, label: `${procedureName(item)} | ${item.version}` })), "", true);
    body.append(field(SOCifyLocale.text("قالب منشور"), choice.control), button(SOCifyLocale.text("إضافة نسخة للقضية"), () => apply(choice.input.autopsyValue())));
  }
  const canContain = open && permission("cases.update") && window.SOCifyContainment?.focus;
  for (const record of records.items) {
    const card = node("article", { class: "card" }, node("h3", { text: SOCifyLocale.template`${procedureName(record.payload)} | الإصدار ${record.payload.template_version}` }));
    if (record.payload.summary && procedurePair(record.payload.summary)) card.append(node("div", { class: "procedure-summary", text: procedurePair(record.payload.summary) }));
    const escalation = procedureEscalation(record.payload.escalate);
    if (escalation) card.append(escalation);
    record.payload.steps.forEach((step, index) => {
      const row = node("div", { class: "procedure-step" }, [node("h4", { text: `${index + 1}. ${procedureTitle(step)}` }), node("p", { text: procedureDescription(step) }), node("p", { text: `${autopsyLabel(step.status)} | ${autopsyLabel(step.role)}${step.required ? SOCifyLocale.text(" | إلزامية") : ""}${step.approval_required ? SOCifyLocale.text(" | اعتماد المدير") : ""}` })]);
      const evidenceList = procedureEvidence(step);
      if (evidenceList) row.append(evidenceList);
      const outcome = node("dl", { class: "procedure-result" });
      if (step.notes) outcome.append(node("dt", { text: autopsyLabel("notes") }), node("dd", {}, node("bdi", { text: step.notes, "data-user-content": "true" })));
      if (step.evidence_id) {
        const evidence = autopsy.current.evidence.find(item => item.id === step.evidence_id);
        const openEvidence = button(evidence?.title || SOCifyLocale.text("الدليل المرتبط"), async () => {
          try {
            const item = await api(`/api/incidents/${caseId}/evidence/${step.evidence_id}`);
            const details = node("dl", { class: "procedure-result" }, [
              node("dt", { text: SOCifyLocale.text("الدليل") }), node("dd", {}, node("bdi", { text: item.title })),
              node("dt", { text: "SHA-256" }), node("dd", {}, node("bdi", { text: item.sha256 })),
              node("dt", { text: SOCifyLocale.text("أضيف") }), node("dd", { text: formatTime(item.added_at) }),
            ]);
            if (item.content_available && permission("evidence.download")) details.append(node("dt", { text: SOCifyLocale.text("الأصل") }), node("dd", {}, linkedButton(SOCifyLocale.text("تنزيل الأصل"), `/api/incidents/${caseId}/evidence/${step.evidence_id}/content`)));
            autopsyModal(SOCifyLocale.text("الدليل المرتبط"), details);
          } catch (error) { handleError(error); }
        });
        outcome.append(node("dt", { text: SOCifyLocale.text("الدليل المرتبط") }), node("dd", {}, openEvidence));
      }
      if (outcome.children.length) row.append(outcome);
      const actions = node("div", { class: "action-row" });
      if (step.containment && canContain && !["completed", "not_applicable"].includes(step.status)) {
        actions.append(button(SOCifyLocale.template`طلب احتواء: ${procedureContainment[step.containment]?.() || step.containment}`, () => window.SOCifyContainment.focus(step.containment)));
      }
      const role = { analyst: "l1", l1_analyst: "l1", l2_responder: "l2", investigator: "investigator", reviewer: "reviewer" }[state.user.role];
      const editable = autopsy.current.can_manage || (["any", role].includes(step.role) && !["completed", "not_applicable"].includes(step.status));
      if (autopsy.current.can_update && open && editable) actions.append(button(SOCifyLocale.text("تحديث الخطوة"), () => {
        let dialog;
        const form = autopsyForm({ status: { required: true, choices: ["pending", "in_progress", "completed", "failed", "not_applicable"] }, evidence_id: { evidence: true }, notes: { max: 2000 } }, async (payload) => {
          await api(`/api/cases/${caseId}/procedures/${record.id}/steps/${index + 1}`, { method: "PATCH", body: { ...payload, version: record.version } });
          dialog.close();
          await autopsyCase(caseId);
        }, step);
        dialog = autopsyModal(procedureTitle(step), form);
      }));
      if (actions.children.length) row.append(actions);
      card.append(row);
    });
    body.append(card);
  }
  return panel(SOCifyLocale.text("كتيب استجابة القضية"), body, true);
};

window.SOCifyAutopsy.procedureLibrary = autopsyProcedureLibrary;
