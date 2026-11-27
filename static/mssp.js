"use strict";

// MSSP. A banner while acting in a client team with the way back; the Clients page with each granted client's counts
// that need attention and a switch button; and, for the provider's manager, the grants of provider staff per client.
window.SOCifyMssp = (() => {
  const t = (value) => SOCifyLocale.text(value);
  const roleLabel = (role) => autopsyLabel(role);
  let contextPromise = null;
  const context = () => (contextPromise ||= api("/api/mssp/context", { background: true }).catch(() => null));

  async function switchTo(workspaceId) {
    try { await api("/api/mssp/switch", { method: "POST", body: { workspace_id: workspaceId } }); window.location.assign("/cases"); }
    catch (error) { handleError(error); }
  }

  async function returnHome() {
    try { await api("/api/mssp/return", { method: "POST", body: {} }); window.location.assign("/mssp"); }
    catch (error) { handleError(error); }
  }

  // Shell: show the Clients link to people with grants or a provider manager, and the banner while acting.
  async function decorateShell() {
    const data = await context();
    if (!data) return;
    const link = document.querySelector('#primary-nav [data-section="mssp"]');
    if (link && (data.tenants.length || data.can_manage || data.acting)) link.hidden = false;
    if (!data.acting) return;
    // Every page render replaces the workspace, so the banner is put back each time a page is ready.
    const place = () => {
      const workspace = document.getElementById("workspace");
      if (!workspace || workspace.querySelector(".mssp-banner")) return;
      workspace.prepend(node("div", { class: "mssp-banner", role: "status" }, [
        node("span", { text: SOCifyLocale.template`تعمل الآن لدى ${data.acting.name} بدور ${roleLabel(data.acting.role)}` }),
        button(SOCifyLocale.template`العودة إلى ${data.home.name}`, returnHome),
      ]));
    };
    document.addEventListener("socify:workspace-ready", place);
    place();
  }

  function metric(label, value, tone = "") {
    return node("div", { class: `mssp-metric ${tone}`.trim() }, [node("strong", { class: "numeric", text: String(value) }), node("span", { text: label })]);
  }

  function tenantCard(item, acting) {
    const name = (row) => (SOCifyLocale.language === "en" ? row.title_en || row.title : row.title);
    const cases = item.top_cases.length ? node("ul", { class: "mssp-cases" }, item.top_cases.map((row) => node("li", {}, [
      node("bdi", { class: "case-reference", text: row.reference }), " ", node("span", { "data-user-content": "true", dir: "auto", text: name(row) }), " ", autopsyBadge(row.severity),
    ]))) : node("p", { class: "panel-caption", text: t("لا توجد قضايا حرجة أو عالية مفتوحة") });
    const load = Object.entries(item.load);
    return node("article", { class: "card mssp-tenant" }, [
      node("div", { class: "mssp-tenant-head" }, [node("h3", { "data-user-content": "true", text: item.name }), node("span", { class: "badge", text: roleLabel(item.role) })]),
      node("div", { class: "mssp-metrics" }, [
        metric(t("قضايا مفتوحة"), item.open_cases),
        metric(t("حرجة"), item.critical_cases, item.critical_cases ? "critical" : ""),
        metric(t("عالية"), item.high_cases, item.high_cases ? "high" : ""),
        metric(t("تجاوزت مهلة الاستجابة"), item.response_overdue, item.response_overdue ? "critical" : ""),
        metric(t("مهل تنظيمية متأخرة"), item.regulatory.overdue, item.regulatory.overdue ? "critical" : ""),
        metric(t("مهل تنظيمية تقترب"), item.regulatory.due_soon, item.regulatory.due_soon ? "medium" : ""),
      ]),
      node("h4", { text: t("القضايا الحرجة والعالية") }), cases,
      load.length ? node("p", { class: "cell-meta", text: `${t("الحمل")}: ${load.map(([who, total]) => `${who} ${total}`).join("، ")}` }) : null,
      acting?.workspace_id === item.workspace_id ? node("p", { class: "panel-caption", text: t("أنت تعمل لدى هذا العميل الآن") }) : node("div", { class: "action-row" }, button(t("العمل لدى هذا العميل"), () => switchTo(item.workspace_id), "primary")),
    ].filter(Boolean));
  }

  async function grantsPanel() {
    const data = await api("/api/mssp/grants");
    const body = node("div", { class: "panel-body" });
    const render = (current) => {
      const tenantName = (id) => current.tenants.find((item) => item.workspace_id === id)?.name || String(id);
      const tenant = node("select", { name: "tenant" }, current.tenants.map((item) => node("option", { value: item.workspace_id, text: item.name })));
      const member = node("select", { name: "member" }, current.members.map((item) => node("option", { value: item.id, text: item.name })));
      const role = node("select", { name: "role" }, current.roles.map((value) => node("option", { value, text: roleLabel(value) })));
      const errors = node("p", { class: "notice", role: "alert", hidden: true });
      const form = node("form", { class: "inline-action" }, [field(t("العميل"), tenant), field(t("العضو"), member), field(t("الدور"), role), node("button", { type: "submit", class: "button primary", text: t("منح الصلاحية") }), errors]);
      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        errors.hidden = true;
        try {
          await api("/api/mssp/grants", { method: "POST", body: { tenant_workspace_id: Number(tenant.value), user_id: Number(member.value), role: role.value } });
          render(await api("/api/mssp/grants"));
          showMessage(t("مُنحت الصلاحية"), "success");
        } catch (error) { errors.textContent = error.message; errors.hidden = false; }
      });
      body.replaceChildren(
        node("p", { class: "panel-caption", text: t("الصلاحية تنشئ حسابًا مرتبطًا في فريق العميل يظهر في قائمة أعضائه، ولا يُستخدم إلا بالتبديل من حساب صاحبه. الإلغاء يوقفه وينهي جلساته فورًا.") }),
        current.tenants.length ? form : node("p", { class: "panel-caption", text: t("لم يربط مسؤول الخادم عملاء بفريقك بعد.") }),
        current.grants.length ? stackedTable([
          { label: t("العميل"), value: (item) => node("span", { "data-user-content": "true", text: tenantName(item.tenant_workspace_id) }) },
          { label: t("العضو"), value: (item) => node("span", { "data-user-content": "true", text: item.user_name }) },
          { label: t("الدور"), value: (item) => roleLabel(item.role) },
          { label: t("منذ"), value: (item) => formatTime(item.granted_at) },
          { label: t("إجراء"), value: (item) => button(t("إلغاء الصلاحية"), async () => {
            if (!window.confirm(t("يتوقف الحساب المرتبط وتنتهي جلساته فورًا. هل تريد المتابعة؟"))) return;
            try { await api(`/api/mssp/grants/${item.id}`, { method: "DELETE" }); render(await api("/api/mssp/grants")); } catch (error) { handleError(error); }
          }) },
        ], current.grants) : node("p", { class: "panel-caption", text: t("لا توجد صلاحيات ممنوحة") }),
      );
    };
    render(data);
    return panel(t("صلاحيات فريقك لدى العملاء"), body, true);
  }

  async function page() {
    begin("mssp");
    const data = await context();
    const root = node("div", { class: "mssp-view" }, pageHead(t("العملاء"), null));
    if (!data || (!data.tenants.length && !data.can_manage && !data.acting)) {
      finish(node("div", {}, [root, emptyState(t("لا توجد لديك صلاحية لدى عملاء"), null)]));
      return;
    }
    if (data.acting) root.append(node("p", { class: "notice", text: SOCifyLocale.template`تعمل الآن لدى ${data.acting.name}. عد إلى فريقك لترى لوحة العملاء كاملة.` }), node("div", { class: "action-row" }, button(SOCifyLocale.template`العودة إلى ${data.home.name}`, returnHome, "primary")));
    else {
      const overview = await api("/api/mssp/overview");
      root.append(overview.items.length
        ? node("div", { class: "mssp-grid" }, overview.items.map((item) => tenantCard(item, data.acting)))
        : node("p", { class: "panel-caption", text: t("لا توجد لديك صلاحية لدى عملاء") }));
    }
    if (data.can_manage) root.append(await grantsPanel());
    finish(root);
  }

  return Object.freeze({ page, decorateShell });
})();
