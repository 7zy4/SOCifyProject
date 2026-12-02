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
      return metaLine([SOCifyLocale.template`ثقة البلاغات ${number(summary.abuse_confidence)}% من ${number(summary.total_reports)} بلاغًا`, summary.country ? node("bdi", { dir: "ltr", text: summary.country }) : null, summary.isp ? node("bdi", { dir: "auto", text: summary.isp }) : null], "");
    }
    if (result.provider === "threatfox") return SOCifyLocale.template`${number(summary.matches)} مؤشرًا مطابقًا: ${(summary.malware || []).join(SOCifyLocale.text("، ")) || "—"}`;
    if (result.provider === "urlhaus") return SOCifyLocale.template`${number(summary.url_count)} رابطًا ضارًا على هذا المضيف، ${number(summary.online)} منها نشط`;
    if (result.provider === "malwarebazaar") return SOCifyLocale.template`عينة معروفة: ${summary.signature || "—"} (${summary.file_type || "—"})`;
    return "";
  }

  // Local intelligence: "nothing configured" and "no match" are quiet one-liners; a match names the verdict and count.
  function local(entry) {
    if (!entry) return null;
    if (entry.status === "not_configured") return t("لا توجد حزمة استخبارات محلية مفعّلة");
    if (entry.status === "no_match") return t("لا مطابقة في الاستخبارات المحلية");
    // The server names the matched feeds (an uploaded STIX 2.1 bundle or MISP event) in ``sources``; each name is the
    // feed's own text, isolated so an English feed name keeps its order in Arabic.
    const feeds = entry.sources || [];
    return metaLine([
      autopsyLabel(entry.verdict),
      metaPair(t("مطابقات"), node("strong", { text: String(entry.matches) })),
      feeds.length ? metaPair(t("موجز محلي"), metaLine(feeds.map((name) => node("bdi", { dir: "auto", "data-user-content": "true", text: name })), "")) : null,
    ], "");
  }

  function kev(entry, status) {
    if (!status || status.state !== "ready") return t("لا توجد نسخة من كتالوج الثغرات المستغلة؛ أضفها من صفحة التكاملات");
    if (!entry) return t("غير مدرجة في نسخة الكتالوج الحالية");
    return metaLine([
      metaPair(t("مستغلة فعليًا"), node("bdi", { dir: "ltr", text: entry.name || entry.cve })),
      entry.vendor || entry.product ? node("bdi", { dir: "ltr", text: `${entry.vendor || ""} ${entry.product || ""}`.trim() }) : null,
      metaPair(t("أُدرجت"), node("bdi", { dir: "ltr", text: entry.date_added || "—" })),
      metaPair(t("الموعد"), node("bdi", { dir: "ltr", text: entry.due_date || "—" })),
      entry.ransomware === "Known" ? t("استُخدمت في حملات فدية") : null,
    ], "");
  }

  // One row per indicator: the value and its type, a one-line state (skipped, no local match, nothing requested yet) and
  // the action at the end. Provider claims and KEV entries, when there are any, follow as a compact list under it.
  function itemCard(item, data, request) {
    const rows = [];
    let note = null;
    if (item.type === "cve") rows.push([t("كتالوج CISA KEV"), kev(item.kev, data.kev)]);
    else {
      const text = local(item.local);
      const quiet = ["not_configured", "no_match"].includes(item.local?.status);
      if (text && quiet && !item.results.length) note = text;
      else if (text) rows.push([t("الاستخبارات المحلية"), text]);
      for (const result of item.results) {
        const said = claim(result);
        rows.push([names[result.provider] || result.provider, node("span", { class: "enrichment-claim" }, [
          typeof said === "string" ? node("span", { text: said }) : said,
          result.completed_at ? timeNode(result.completed_at, { class: "cell-meta enrichment-time" }) : null,
        ].filter(Boolean))]);
      }
    }
    if (item.skip_reason) note = skipLabels[item.skip_reason] ? skipLabels[item.skip_reason]() : item.skip_reason;
    const supported = data.providers.some((provider) => provider.types.includes(item.type));
    const action = !item.skip_reason && item.type !== "cve" && supported && data.can_request && data.egress_enabled ? button(t("إثراء"), () => request({ type: item.type, value: item.value }), "ghost compact") : null;
    return node("li", { class: `enrichment-item${rows.length ? "" : " compact"}` }, [
      node("div", { class: "enrichment-head" }, [
        node("span", { class: "enrichment-subject" }, [
          node("bdi", { class: "mono", dir: "ltr", "data-user-content": "true", text: item.value }),
          node("span", { class: "badge", text: typeLabels[item.type] ? typeLabels[item.type]() : item.type }),
        ]),
        note ? node("span", { class: "cell-meta enrichment-note", text: note }) : null,
        action,
      ].filter(Boolean)),
      rows.length ? node("dl", { class: "enrichment-facts" }, rows.flatMap(([label, value]) => [node("dt", { text: label }), node("dd", {}, value)])) : null,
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
      else if (!data.providers.length) status = t("لم يفعّل مدير الأمن السيبراني مزود إثراء خارجيًا بعد.");
      else status = metaLine([metaPair(t("المزودون"), data.providers.map((provider) => names[provider.name] || provider.name).join(SOCifyLocale.text("، "))), SOCifyLocale.template`تبقى النتائج ${data.ttl_hours} ساعة`], "");
      const parts = [node("p", { class: "panel-caption" }, status)];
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
            ...current.providers.map((provider, index) => field(metaLine([node("bdi", { dir: "auto", text: names[provider.name] || provider.name }), provider.types.map((type) => typeLabels[type]()).join(SOCifyLocale.text("، "))], ""), boxes[index])),
          ]),
          field(t("النطاقات الداخلية التي لا تُرسل، نطاق في كل سطر"), domains, true),
          node("p", { class: "field-hint span-2" }, sentenceNodes(t("{0} بمفتاحك المرخص: الواجهة العامة لا تُستخدم في منتج أو خدمة تجارية. {1} و {2} و {3} تحتاج مفتاح {4}، والاستخدام التجاري قد يحتاج اشتراكًا."), ["VirusTotal", "ThreatFox", "URLhaus", "MalwareBazaar", "abuse.ch"].map((name) => node("bdi", { dir: "ltr", text: name })))),
          errors,
          current.can_manage ? node("div", { class: "action-row span-2" }, save) : null,
        ].filter(Boolean));
        onSubmit(form, async (event) => {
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
      parts.push(feedsSection());
      body.replaceChildren(...parts);
    };
    render(data);
    return panel(t("إثراء المؤشرات"), body, true);
  }

  // Threat-intelligence feeds the team uploads itself (STIX 2.1 bundles, MISP event exports): nothing is fetched, so
  // this works with outbound delivery off. Active feeds are matched against case logs as they are imported, against
  // case indicators on the Indicators view, and against alert and case evidence in AI triage.
  function feedsSection() {
    const section = node("section", { class: "enrichment-kev" }, [
      node("h3", { text: t("موجزات استخبارات التهديد المحلية (STIX 2.1 و MISP)") }),
      node("p", { class: "panel-caption", text: t("ارفع حزمة STIX 2.1 أو تصدير حدث MISP بصيغة JSON (حتى 2 MiB). لا يُجلب شيء من الشبكة؛ يُتحقق من كل مؤشر ويُحفظ إصدارًا ثابتًا لفريقك وحده.") }),
    ]);
    const list = node("div");
    section.append(list);
    const load = async () => {
      const data = await api("/api/autopsy/intelligence");
      const feeds = data.items;
      list.replaceChildren(feeds.length ? stackedTable([
        { label: t("الموجز"), value: (item) => node("div", { class: "cell-title" }, [node("strong", { "data-user-content": "true", text: item.name }), node("small", { dir: "ltr", text: item.version })]) },
        { label: t("المؤشرات"), value: (item) => String(item.entries) },
        { label: t("تنتهي"), value: (item) => timeNode(item.expires_at) },
        { label: t("الحالة"), value: (item) => (item.active ? node("span", { class: "badge low", text: t("مفعّل") }) : permission("intel.manage") ? button(t("تفعيل"), async () => {
          try { await api(`/api/autopsy/intelligence/${item.id}/activate`, { method: "POST", body: {} }); await load(); } catch (error) { handleError(error); }
        }, "ghost compact") : t("غير مفعّل")) },
      ], feeds) : node("p", { class: "panel-caption", text: t("لا توجد موجزات مرفوعة بعد.") }));
    };
    if (permission("intel.manage")) {
      const file = node("input", { type: "file", name: "feed", accept: "application/json,.json", hidden: true });
      const license = node("input", { name: "license", maxlength: 500, required: true, autocomplete: "off", value: "TLP:CLEAR" });
      const days = node("input", { name: "days", inputmode: "numeric", dir: "ltr", "data-numeric": "", value: "90", maxlength: 3 });
      const activate = node("input", { type: "checkbox", name: "activate", checked: true });
      const errors = node("p", { class: "notice", role: "alert", hidden: true });
      file.addEventListener("change", async () => {
        if (!file.files.length) return;
        errors.hidden = true;
        const chosen = file.files[0];
        try {
          if (chosen.size > 2 * 1024 * 1024) throw new Error(t("الملف أكبر من 2 MiB"));
          const content = JSON.parse(await chosen.text());
          // The format follows the file: a STIX bundle, or a MISP event export.
          const format = content?.type === "bundle" ? "stix21" : content?.Event ? "misp" : null;
          if (!format) throw new Error(t("الملف ليس حزمة STIX 2.1 ولا تصدير حدث MISP"));
          const parsedSpan = parseNumberField(days.value, { integer: true, min: 1, max: 365 });
          if (parsedSpan.invalid || parsedSpan.value === null) throw new Error(t("مدة الصلاحية من 1 إلى 365 يومًا"));
          const span = parsedSpan.value;
          const name = chosen.name.replace(/\.json$/i, "").slice(0, 160) || (format === "stix21" ? "STIX 2.1" : "MISP");
          const version = (format === "stix21" ? content.id : content.Event.uuid || content.Event.id) || new Date().toISOString();
          const body = {
            name, version: String(version).slice(0, 80), format, content,
            source: format === "stix21" ? t("حزمة STIX 2.1 مرفوعة") : t("تصدير حدث MISP مرفوع"),
            license: license.value.trim() || "TLP:CLEAR",
            expires_at: new Date(Date.now() + span * 86400000).toISOString().replace(/\.\d{3}Z$/, "Z"),
          };
          const created = await api("/api/autopsy/intelligence", { method: "POST", body });
          if (activate.checked) await api(`/api/autopsy/intelligence/${created.id}/activate`, { method: "POST", body: {} });
          showMessage(SOCifyLocale.template`استُورد ${created.entries} مؤشرًا`, "success");
          await load();
        } catch (error) { errors.textContent = error instanceof SyntaxError ? t("الملف ليس JSON صالحًا") : error.message; errors.hidden = false; }
        finally { file.value = ""; }
      });
      section.append(node("div", { class: "form-grid" }, [
        field(t("الرخصة أو علامة المشاركة"), license),
        field(t("الصلاحية بالأيام"), days),
        field(t("فعّله بعد الاستيراد"), activate),
        node("div", { class: "action-row span-2" }, [button(t("رفع موجز STIX أو MISP"), () => file.click()), file]),
        errors,
      ]));
    }
    load().catch((error) => list.replaceChildren(node("p", { class: "notice", role: "alert", text: error.message })));
    return section;
  }

  function kevSection(current, render) {
    const status = current.kev;
    let text = t("لا توجد نسخة من الكتالوج بعد.");
    if (status?.state === "pending") text = t("تجري المزامنة عبر خدمة الإرسال.");
    else if (status?.state === "failed") text = SOCifyLocale.template`تعذرت آخر مزامنة (${status.error_code || "KEV_FAILED"}).`;
    if (status?.entry_count) text = metaLine([
      metaPair(t("الإصدار"), node("bdi", { dir: "ltr", text: status.catalog_version || "—" })),
      SOCifyLocale.template`${status.entry_count} ثغرة`,
      metaPair(t("حُدّث"), timeNode(status.updated_at)),
      status.source === "upload" ? t("رفع يدوي") : t("مزامنة"),
      status.state === "pending" ? t("تجري المزامنة عبر خدمة الإرسال.") : null,
    ], "");
    const parts = [node("h3", { text: t("كتالوج الثغرات المستغلة (CISA KEV)") }), node("p", { class: "panel-caption" }, text)];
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
