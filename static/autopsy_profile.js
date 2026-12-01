"use strict";

function securityForm(fields, action, submitLabel, { stacked = false } = {}) {
  const form = node("form", { class: stacked ? "form-grid form-stack" : "form-grid" });
  const controls = Object.create(null);
  for (const spec of fields) {
    const input = node("input", { name: spec.name, type: spec.type || "text", required: true, maxlength: spec.max || 128, minlength: spec.min || 1, autocomplete: spec.autocomplete || "off", inputmode: spec.inputmode });
    controls[spec.name] = input;
    const hint = spec.hint ? node("small", { class: "field-hint", id: `hint-${crypto.randomUUID()}`, text: spec.hint }) : null;
    if (hint) input.setAttribute("aria-describedby", hint.id);
    form.append(field(spec.label, hint ? node("span", { class: "field-control" }, [input, hint]) : input));
  }
  const status = node("p", { role: "status", class: "span-2" });
  const submit = node("button", { type: "submit", class: "button primary", text: submitLabel });
  form.append(status, submit);
  form.addEventListener("submit", async (event) => {
    event.preventDefault(); submit.disabled = true; status.textContent = "";
    try { await action(Object.fromEntries(Object.entries(controls).map(([name, input]) => [name, input.value])), form); }
    catch (error) { status.textContent = error.message; }
    finally { submit.disabled = false; for (const input of Object.values(controls)) if (input.type === "password") input.value = ""; }
  });
  return form;
}

// The sessions of this person: each time its own isolated element, the current one marked beside its number, and a
// session in a client team (through a linked MSSP account) named by that team, so it can be ended from here too.
function profileSessionLabel(item) {
  const parts = [String(item.id)];
  if (item.is_current) parts.push(SOCifyLocale.text("الحالية"));
  if (item.is_linked) parts.push(metaPair(SOCifyLocale.text("لدى العميل"), node("bdi", { "data-user-content": "true", text: item.team_name || "—" })));
  return parts.length > 1 ? metaLine(parts, "") : item.id;
}

function profileSessions(sessions) {
  return panel(SOCifyLocale.text("جلساتي"), table([{ label: SOCifyLocale.text("الجلسة"), value: profileSessionLabel }, { label: SOCifyLocale.text("بدأت"), value: (item) => timeNode(item.created_at) }, { label: SOCifyLocale.text("آخر نشاط"), value: (item) => timeNode(item.last_seen_at) }, { label: SOCifyLocale.text("تنتهي"), value: (item) => timeNode(item.expires_at) }, { label: SOCifyLocale.text("الحالة"), value: (item) => item.revoked_at ? SOCifyLocale.text("ملغاة") : SOCifyLocale.text("نشطة") }, { label: SOCifyLocale.text("إدارة"), value: (item) => !item.revoked_at ? button(SOCifyLocale.text("إلغاء الجلسة"), async () => { try { await api(`/api/auth/sessions/${item.id}`, { method: "DELETE" }); if (item.is_current) window.location.assign("/login"); else await window.SOCifyAutopsy.profile(); } catch (error) { handleError(error); } }) : "—" }], sessions.items), true);
}

window.SOCifyAutopsy.profile = async () => {
  begin("profile");
  const root = node("div", {}, pageHead(SOCifyLocale.text("الملف الشخصي"), null));
  if (state.user?.is_delegate) {
    // A linked MSSP account is kept in step from the provider-side account: its name, password and MFA change there.
    const sessions = await api("/api/auth/sessions");
    root.append(panel(SOCifyLocale.text("حساب مرتبط بمزود الخدمة"), node("div", { class: "panel-body" }, [
      node("p", { class: "notice" }, SOCifyLocale.text("اسم هذا الحساب وكلمة مروره ومصادقته تدار في فريق مزود الخدمة.")),
      state.user.provider_name ? node("p", {}, metaPair(SOCifyLocale.text("مزود الخدمة"), node("bdi", { "data-user-content": "true", text: state.user.provider_name }))) : null,
    ]), true));
    root.append(profileSessions(sessions));
    finish(root);
    return;
  }
  const [status, sessions] = await Promise.all([api("/api/auth/mfa/status"), api("/api/auth/sessions")]);
  const names = node("form", { class: "form-grid", "data-display-name-form": true });
  for (const [key, title, direction] of [["name_ar", "الاسم بالعربية", "rtl"], ["name_en", "الاسم بالإنجليزية", "ltr"]]) {
    names.append(field(SOCifyLocale.text(title), node("input", { name: key, maxlength: 100, value: state.user[key] || "", placeholder: state.user.account_name, dir: direction, autocomplete: "off" })));
  }
  const nameStatus = node("p", { role: "status", class: "span-2" });
  const saveName = node("button", { type: "submit", class: "button primary", text: SOCifyLocale.text("حفظ الاسم") });
  names.append(nameStatus, saveName);
  names.addEventListener("submit", async event => {
    event.preventDefault(); saveName.disabled = true;
    try { await api("/api/profile/display-name", { method: "PUT", body: Object.fromEntries(new FormData(names)) }); location.reload(); }
    catch (error) { nameStatus.textContent = error.message; saveName.disabled = false; }
  });
  root.append(panel(SOCifyLocale.text("اسم العرض"), node("div", { class: "panel-body" }, names), true));
  const mfa = node("div", { class: "panel-body" }, status.enabled ? node("p", {}, metaLine([SOCifyLocale.text("المصادقة متعددة العوامل مفعّلة"), metaPair(SOCifyLocale.text("رموز استرداد غير مستخدمة"), String(status.recovery_codes_remaining))], "")) : node("p", { text: status.pending ? SOCifyLocale.text("إعداد المصادقة لم يكتمل. ابدأ إعدادًا جديدًا ثم أكد الرمز من تطبيقك المحلي.") : SOCifyLocale.text("المصادقة متعددة العوامل غير مفعّلة.") }));
  if (!status.enabled) {
    mfa.append(securityForm([{ name: "current_password", label: SOCifyLocale.text("كلمة المرور الحالية لبدء الإعداد"), type: "password", autocomplete: "current-password" }], async (body) => {
      const enrollment = await api("/api/auth/mfa/enroll", { method: "POST", body });
      let dialog;
      const secret = node("input", { readonly: true, value: enrollment.secret, dir: "ltr", autocomplete: "off", "aria-label": SOCifyLocale.text("مفتاح إعداد المصادقة") });
      const verify = securityForm([{ name: "code", label: SOCifyLocale.text("رمز التطبيق المحلي من ستة أرقام"), min: 6, max: 6, inputmode: "numeric", autocomplete: "one-time-code" }], async (payload) => {
        const enabled = await api("/api/auth/mfa/verify", { method: "POST", body: payload });
        dialog.close();
        const codes = node("textarea", { readonly: true, rows: 10, dir: "ltr", "aria-label": SOCifyLocale.text("رموز الاسترداد لمرة واحدة") }, enabled.backup_codes.join("\n"));
        const recovery = autopsyModal(SOCifyLocale.text("احفظ رموز الاسترداد في مكان آمن داخل الشركة؛ تظهر مرة واحدة"), node("div", {}, [node("p", { text: SOCifyLocale.text("كل رمز يستخدم مرة واحدة. لا تحفظها في ملاحظات قضية أو ترسلها في تقرير.") }), codes]));
        recovery.addEventListener("close", () => { codes.value = ""; window.SOCifyAutopsy.profile().catch(handleError); }, { once: true });
      }, SOCifyLocale.text("تأكيد وتفعيل المصادقة"));
      dialog = autopsyModal(SOCifyLocale.text("أدخل هذا المفتاح يدويًا في تطبيق مصادقة محلي ثم تحقق من الرمز"), node("div", {}, [node("p", { text: SOCifyLocale.text("المفتاح سري لحسابك. لا يرسل إلى أي خدمة خارجية ولا يحتاج إلى مولد QR خارجي.") }), secret, verify]));
      dialog.addEventListener("close", () => { secret.value = ""; }, { once: true });
    }, SOCifyLocale.text("بدء إعداد MFA")));
  } else {
    mfa.append(securityForm([{ name: "current_password", label: SOCifyLocale.text("كلمة المرور الحالية"), type: "password", autocomplete: "current-password" }, { name: "code", label: SOCifyLocale.text("رمز MFA أو رمز استرداد غير مستخدم"), max: 64, autocomplete: "one-time-code" }], async (body) => { await api("/api/auth/mfa", { method: "DELETE", body }); await window.SOCifyAutopsy.profile(); }, SOCifyLocale.text("إلغاء MFA بعد التحقق")));
  }
  root.append(panel(SOCifyLocale.text("المصادقة متعددة العوامل"), mfa, true));
  root.append(panel(SOCifyLocale.text("تغيير كلمة المرور"), node("div", { class: "panel-body" }, securityForm([{ name: "current_password", label: SOCifyLocale.text("كلمة المرور الحالية"), type: "password", autocomplete: "current-password" }, { name: "new_password", label: SOCifyLocale.text("كلمة المرور الجديدة"), hint: SOCifyLocale.text("12 محرفًا على الأقل"), type: "password", min: 12, autocomplete: "new-password" }, { name: "confirmation", label: SOCifyLocale.text("تأكيد كلمة المرور الجديدة"), type: "password", min: 12, autocomplete: "new-password" }], async (body) => {
    if (body.new_password !== body.confirmation) throw new Error(SOCifyLocale.text("تأكيد كلمة المرور غير مطابق"));
    await api("/api/profile/password", { method: "POST", body: { current_password: body.current_password, new_password: body.new_password } });
    await window.SOCifyAutopsy.profile();
  }, SOCifyLocale.text("حفظ كلمة المرور وإلغاء الجلسات الأخرى"), { stacked: true })), true));
  root.append(profileSessions(sessions));
  finish(root);
};
