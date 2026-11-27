"use strict";

// Indicator enrichment. On a case's indicators view: what each indicator would send, the cached claims of the team's
// providers, local intelligence, and the KEV catalogue for CVEs. On the Integrations page: the providers the server
// offers, the team's internal domains that never leave, and the team's copy of the CISA KEV catalogue.
window.SOCifyEnrichment = (() => {
  const t = (value) => SOCifyLocale.text(value);
  const names = { virustotal: "VirusTotal", abuseipdb: "AbuseIPDB", threatfox: "ThreatFox", urlhaus: "URLhaus", malwarebazaar: "MalwareBazaar" };
  const typeLabels = { ip: () => t("عنوان IP"), domain: () => t("نطاق"), sha256: () => t("بصمة SHA-256"), cve: () => "CVE" };
  const skipLabels = {
    private_address: () => t("عنوان خاص أو محجوز؛ لا يُرسل"),
    internal_domain: () => t("نطاق داخلي؛ لا يُرسل"),
    invalid_value: () => t("قيمة غير صالحة؛ لا تُرسل"),
  };
  const number = (value) => (value === null || value === undefined ? "—" : String(value));

  // One provider's claim in a sentence; the numbers are the provider's, at the time shown.
  function claim(result) {
    const summary = result.summary || {};
    if (result.state === "pending") return t("قيد الطلب");
    if (result.state === "failed") return SOCifyLocale.template`تعذر الحصول على رد (${result.error_code || "ENRICHMENT_FAILED"})`;
    if (result.state === "not_found") return t("لا توجد بيانات لدى المزود عن هذه القيمة");
    if (result.provider === "virustotal") {
      const total = ["malicious", "suspicious", "harmless", "undetected"].reduce((sum, key) => sum + (summary[key] || 0), 0);
      return SOCifyLocale.template`${number(summary.malicious)} من ${total} محركًا عدّته ضارًا، و${number(summary.suspicious)} مشبوهًا`;
    }
    if (result.provider === "abuseipdb") {
      const where = [summary.country, summary.isp].filter(Boolean).join(" | ");
      return SOCifyLocale.template`ثقة البلاغات ${number(summary.abuse_confidence)}% من ${number(summary.total_reports)} بلاغًا` + (where ? ` | ${where}` : "");
    }
    if (result.provider === "threatfox") return SOCifyLocale.template`${number(summary.matches)} مؤشرًا مطابقًا: ${(summary.malware || []).join("، ") || "—"}`;
    if (result.provider === "urlhaus") return SOCifyLocale.template`${number(summary.url_count)} رابطًا ضارًا على هذا المضيف، ${number(summary.online)} منها نشط`;
    if (result.provider === "malwarebazaar") return SOCifyLocale.template`عينة معروفة: ${summary.signature || "—"} (${summary.file_type || "—"})`;
    return "";
  }

  function local(entry) {
    if (!entry) return null;
    if (entry.status === "not_configured") return t("لا توجد حزمة استخبارات محلية مفعّلة");
    if (entry.status === "no_match") return t("لا مطابقة في الاستخبارات المحلية");
    return SOCifyLocale.template`${autopsyLabel(entry.verdict)} | مطابقات الاستخبارات المحلية: ${entry.matches}`;
  }

  function kev(entry, status) {
    if (!status || status.state !== "ready") return t("لا توجد نسخة من كتالوج الثغرات المستغلة؛ أضفها من صفحة التكاملات");
    if (!entry) return t("غير مدرجة في نسخة الكتالوج الحالية");
    const ransomware = entry.ransomware === "Known" ? t(" | استُخدمت في حملات فدية") : "";
    return SOCifyLocale.template`مستغلة فعليًا: ${entry.name || entry.cve} | ${entry.vendor || ""} ${entry.product || ""} | أُدرجت ${entry.date_added || "—"} | الموعد ${entry.due_date || "—"}` + ransomware;
  }

  function itemCard(item, data, request) {
    const rows = [];
    if (item.type === "cve") rows.push([t("كتالوج CISA KEV"), kev(item.kev, data.kev)]);
    else {
      const text = local(item.local);
      if (text) rows.push([t("الاستخبارات المحلية"), text]);
      for (const result of item.results) {
        rows.push([names[result.provider] || result.provider, node("span", {}, [
          node("span", { text: claim(result) }),
          result.completed_at ? node("time", { class: "cell-meta enrichment-time", datetime: result.completed_at, text: formatTime(result.completed_at) }) : null,
        ].filter(Boolean))]);
      }
    }
    const supported = data.providers.some((provider) => provider.types.includes(item.type));
    const actions = [];
    if (!item.skip_reason && item.type !== "cve" && supported && data.can_request && data.egress_enabled) {
      actions.push(button(t("إثراء"), () => request({ type: item.type, value: item.value })));
    }
    return node("li", { class: "enrichment-item" }, [
      node("div", { class: "enrichment-head" }, [
        node("bdi", { class: "mono", dir: "ltr", "data-user-content": "true", text: item.value }),
        node("span", { class: "badge", text: typeLabels[item.type] ? typeLabels[item.type]() : item.type }),
        item.skip_reason ? node("span", { class: "badge", text: skipLabels[item.skip_reason] ? skipLabels[item.skip_reason]() : item.skip_reason }) : null,
      ].filter(Boolean)),
      rows.length ? node("dl", { class: "enrichment-facts" }, rows.flatMap(([label, value]) => [node("dt", { text: label }), node("dd", {}, value)])) : null,
      actions.length ? node("div", { class: "action-row" }, actions) : null,
    ].filter(Boolean));
  }

  async function casePanel(caseId) {
    const body = node("div", { class: "panel-body enrichment" });
    const refresh = async () => {
      const data = await api(`/api/cases/${caseId}/enrichment`);
      const request = async (payload) => {
        try {
          const answer = await api(`/api/cases/${caseId}/enrichment`, { method: "POST", body: payload });
          showMessage(answer.queued ? SOCifyLocale.template`طُلب ${answer.queued} بحثًا؛ تظهر النتائج عند وصولها` : t("النتائج المحفوظة ما زالت صالحة"), "success");
          await refresh();
        } catch (error) { handleError(error); }
      };
      let status;
      if (!data.egress_enabled) status = t("الإثراء الخارجي غير متاح لأن الإرسال الخارجي معطّل في الخادم. تظهر هنا الاستخبارات المحلية وكتالوج الثغرات.");
      else if (!data.providers.length) status = t("لم يفعّل مدير الفريق مزود إثراء خارجيًا بعد.");
      else status = SOCifyLocale.template`المزودون: ${data.providers.map((provider) => names[provider.name] || provider.name).join("، ")} | تبقى النتائج ${data.ttl_hours} ساعة`;
      const parts = [node("p", { class: "panel-caption", text: status })];
      const any = data.items.some((item) => !item.skip_reason && item.type !== "cve");
      if (any && data.can_request && data.egress_enabled && data.providers.length) parts.push(node("div", { class: "action-row" }, button(t("إثراء كل المؤشرات"), () => request({ all: true }), "primary")));
      parts.push(data.items.length
        ? node("ul", { class: "enrichment-list" }, data.items.map((item) => itemCard(item, data, request)))
        : node("p", { class: "panel-caption", text: t("لا توجد مؤشرات قابلة للإثراء في القضية: عناوين IP أو نطاقات أو بصمات SHA-256 أو أرقام CVE.") }));
      parts.push(node("p", { class: "field-hint", text: t("ما يظهر هنا ادعاء المزود في وقته، ولا يغيّر تقييم المؤشر. لا يُرسل إلا القيمة نفسها، ولا تُرسل العناوين الخاصة والنطاقات الداخلية.") }));
      body.replaceChildren(...parts);
    };
    try { await refresh(); } catch (error) { body.replaceChildren(node("p", { class: "notice", role: "alert", text: error.message })); }
    return panel(t("إثراء المؤشرات"), body, true);
  }

  async function settingsPanel() {
    const data = await api("/api/enrichment/settings");
    const body = node("div", { class: "panel-body" });
    const render = (current) => {
      const parts = [];
      if (!current.egress_enabled) parts.push(node("p", { class: "panel-caption", text: t("الإرسال الخارجي معطّل في الخادم؛ لا يُرسل شيء، ويمكنك رفع كتالوج الثغرات يدويًا.") }));
      if (!current.providers.length) parts.push(node("p", { class: "panel-caption", text: t("لم يعرّف مسؤول الخادم مزودي إثراء خارجيين.") }));
      if (current.providers.length) {
        const boxes = current.providers.map((provider) => node("input", { type: "checkbox", name: `provider-${provider.name}`, value: provider.name, checked: provider.enabled, disabled: !current.can_manage }));
        const domains = node("textarea", { name: "internal_domains", rows: 3, dir: "ltr", disabled: !current.can_manage }, current.internal_domains.join("\n"));
        const errors = node("p", { class: "notice span-2", role: "alert", hidden: true });
        const save = node("button", { type: "submit", class: "button primary", text: t("حفظ") });
        const form = node("form", { class: "form-grid" }, [
          node("fieldset", { class: "span-2 check-grid" }, [
            node("legend", { text: t("المزودون") }),
            ...current.providers.map((provider, index) => field(`${names[provider.name] || provider.name} | ${provider.types.map((type) => typeLabels[type]()).join("، ")}`, boxes[index])),
          ]),
          field(t("النطاقات الداخلية التي لا تُرسل، نطاق في كل سطر"), domains, true),
          node("p", { class: "field-hint span-2", text: t("VirusTotal بمفتاحك المرخص: الواجهة العامة لا تُستخدم في منتج أو خدمة تجارية. ThreatFox وURLhaus وMalwareBazaar تحتاج مفتاح abuse.ch، والاستخدام التجاري قد يحتاج اشتراكًا.") }),
          errors,
          current.can_manage ? node("div", { class: "action-row span-2" }, save) : null,
        ].filter(Boolean));
        form.addEventListener("submit", async (event) => {
          event.preventDefault();
          errors.hidden = true;
          save.disabled = true;
          try {
            const providers = boxes.filter((box) => box.checked).map((box) => box.value);
            const internal = domains.value.split("\n").map((line) => line.trim()).filter(Boolean);
            render(await api("/api/enrichment/settings", { method: "PUT", body: { providers, internal_domains: internal } }));
            showMessage(t("حُفظت إعدادات الإثراء"), "success");
          } catch (error) { errors.textContent = error.message; errors.hidden = false; }
          finally { save.disabled = false; }
        });
        parts.push(form);
      }
      parts.push(kevSection(current, render));
      body.replaceChildren(...parts);
    };
    render(data);
    return panel(t("إثراء المؤشرات"), body, true);
  }

  function kevSection(current, render) {
    const status = current.kev;
    let text = t("لا توجد نسخة من الكتالوج بعد.");
    if (status?.state === "pending") text = t("تجري المزامنة عبر خدمة الإرسال.");
    else if (status?.state === "failed") text = SOCifyLocale.template`تعذرت آخر مزامنة (${status.error_code || "KEV_FAILED"}).`;
    if (status?.entry_count) text = SOCifyLocale.template`الإصدار ${status.catalog_version || "—"} | ${status.entry_count} ثغرة | حُدّث ${formatTime(status.updated_at)} | ${status.source === "upload" ? t("رفع يدوي") : t("مزامنة")}` + (status.state === "pending" ? ` | ${t("تجري المزامنة عبر خدمة الإرسال.")}` : "");
    const parts = [node("h3", { text: t("كتالوج الثغرات المستغلة (CISA KEV)") }), node("p", { class: "panel-caption", text })];
    if (current.can_manage) {
      const actions = node("div", { class: "action-row" });
      if (current.egress_enabled) actions.append(button(t("مزامنة الآن"), async () => {
        try { await api("/api/enrichment/kev/sync", { method: "POST", body: {} }); render(await api("/api/enrichment/settings")); } catch (error) { handleError(error); }
      }));
      // A hidden file input behind the button: the browser's own picker text would not follow the interface language.
      const file = node("input", { type: "file", name: "file", accept: "application/json,.json", hidden: true });
      file.addEventListener("change", async () => {
        if (!file.files.length) return;
        const form = new FormData();
        form.append("file", file.files[0]);
        try { await api("/api/enrichment/kev", { method: "POST", body: form }); render(await api("/api/enrichment/settings")); showMessage(t("حُدّث كتالوج الثغرات"), "success"); }
        catch (error) { handleError(error); }
        finally { file.value = ""; }
      });
      actions.append(button(t("رفع ملف الكتالوج"), () => file.click()), file);
      parts.push(node("p", { class: "field-hint", text: t("ارفع ملف known_exploited_vulnerabilities.json كما تنشره CISA، أو زامن عبر خدمة الإرسال إن كانت مفعّلة.") }));
      parts.push(actions);
    }
    return node("section", { class: "enrichment-kev" }, parts);
  }

  return Object.freeze({ casePanel, settingsPanel });
})();
