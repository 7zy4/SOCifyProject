"use strict";

// The team's report identity on the Team page: the name, accent colour, header and footer lines and the PNG logo
// that every report of this team carries (an MSSP client keeps its own).
window.SOCifyBranding = (() => {
  const t = (value) => SOCifyLocale.text(value);

  async function brandingPanel() {
    const data = await api("/api/team/branding");
    const body = node("div", { class: "panel-body" });
    const render = (current) => {
      const disabled = !current.can_manage;
      const name = node("input", { name: "display_name", maxlength: 80, value: current.display_name || "", disabled });
      const accent = node("input", { name: "accent", type: "color", value: current.accent || "#1f3a8a", disabled });
      const header = node("input", { name: "header", maxlength: 200, value: current.header || "", disabled });
      const footer = node("input", { name: "footer", maxlength: 200, value: current.footer || "", disabled });
      const errors = node("p", { class: "notice span-2", role: "alert", hidden: true });
      const form = node("form", { class: "form-grid" }, [
        field(t("الاسم على التقارير"), name), field(t("لون الهوية"), accent), field(t("سطر الترويسة"), header), field(t("سطر التذييل"), footer), errors,
        current.can_manage ? node("div", { class: "action-row span-2" }, node("button", { type: "submit", class: "button primary", text: t("حفظ") })) : null,
      ].filter(Boolean));
      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        errors.hidden = true;
        try {
          render(await api("/api/team/branding", { method: "PUT", body: { display_name: name.value.trim(), accent: accent.value, header: header.value.trim(), footer: footer.value.trim() } }));
          showMessage(t("حُفظت هوية التقارير"), "success");
        } catch (error) { errors.textContent = error.message; errors.hidden = false; }
      });
      const parts = [node("p", { class: "panel-caption", text: t("تظهر على غلاف كل تقرير يصدره الفريق وفي تذييله. للعميل في الخدمة المدارة هويته الخاصة.") }), form];
      const preview = current.logo ? node("img", { class: "branding-logo", src: current.logo, alt: t("شعار الفريق") }) : node("p", { class: "panel-caption", text: t("لا يوجد شعار") });
      parts.push(node("div", { class: "branding-logo-row" }, [preview]));
      if (current.can_manage) {
        const file = node("input", { type: "file", accept: "image/png", hidden: true });
        file.addEventListener("change", async () => {
          if (!file.files.length) return;
          const upload = new FormData();
          upload.append("file", file.files[0]);
          try { render(await api("/api/team/branding/logo", { method: "POST", body: upload })); } catch (error) { handleError(error); }
          finally { file.value = ""; }
        });
        parts.push(node("p", { class: "field-hint", text: t("الشعار PNG حتى 200 KiB وأبعاده حتى 1200 × 600.") }), node("div", { class: "action-row" }, [
          button(t("رفع الشعار"), () => file.click()), file,
          current.logo ? button(t("إزالة الشعار"), async () => { try { render(await api("/api/team/branding/logo", { method: "DELETE" })); } catch (error) { handleError(error); } }) : null,
        ].filter(Boolean)));
      }
      body.replaceChildren(...parts);
    };
    render(data);
    return panel(t("هوية التقارير"), body, true);
  }

  return Object.freeze({ panel: brandingPanel });
})();
