"use strict";

const state = {
  section: document.querySelector('meta[name="section"]').content,
  csrf: document.querySelector('meta[name="csrf-token"]').content,
  permissions: new Set(),
  user: null
};

const workspace = document.getElementById("workspace");
const messageBox = document.getElementById("global-message");
const titles = {
  dashboard: [SOCifyLocale.text("مركز العمليات"), "SECURITY OPERATIONS"],
  playbooks: [SOCifyLocale.text("الكتيبات"), "PLAYBOOKS"],
  audit: [SOCifyLocale.text("التدقيق"), "AUDIT"],
  admin: [SOCifyLocale.text("الإدارة"), "ADMIN"],
  profile: [SOCifyLocale.text("الملف الشخصي"), "PROFILE"],
  "analysis-library": [SOCifyLocale.text("مكتبة القواعد"), "RULE LIBRARY"],
  team: [SOCifyLocale.text("الفريق"), "TEAM"],
  integrations: [SOCifyLocale.text("التكاملات"), "INTEGRATIONS"],
  mssp: [SOCifyLocale.text("العملاء"), "CLIENTS"]
};

function displayText(value) {
  const text = value == null ? "—" : String(value);
  return text.replace(/[\u202a-\u202e\u2066-\u2069]/gu, (character) => `\\u${character.charCodeAt(0).toString(16).padStart(4, "0")}`);
}

// Chrome draws a number field's digits in the page's language, so an Arabic page shows Arabic-Indic digits whatever the
// field's own lang. The interface uses Western digits everywhere: numeric fields are text fields with a numeric keypad,
// and digits typed on an Arabic keyboard are converted. The server validates every number.
const arabicDigits = /[٠-٩۰-۹]/g;
function westernDigits(value) {
  return String(value).replace(arabicDigits, (digit) => String(digit.charCodeAt(0) & 0xf)).replace(/٫/g, ".").replace(/٬/g, "");
}

// A number typed in a text field, read strictly: Western or Arabic-Indic digits and (unless integer) one decimal point,
// nothing else. A blank field is { value: null }; "abc", "1,500", "12px" or a value outside [min, max] is
// { invalid: true }. Parsing loosely would send NaN (JSON null, which clears a saved value) or 1 for "1,500".
function parseNumberField(raw, { integer = false, min = 0, max = Number.MAX_SAFE_INTEGER } = {}) {
  const text = westernDigits(raw).trim();
  if (text === "") return { value: null };
  if (!(integer ? /^\d+$/ : /^\d+(?:\.\d+)?$/).test(text)) return { invalid: true };
  const value = Number(text);
  return Number.isFinite(value) && value >= min && value <= max ? { value } : { invalid: true };
}

// Mark the fields whose value did not parse; returns the first one so the form can focus it, or null when all parsed.
function markInvalidNumbers(entries) {
  let first = null;
  for (const [input, result] of entries) {
    if (result.invalid) {
      input.setAttribute("aria-invalid", "true");
      first ||= input;
    } else input.removeAttribute("aria-invalid");
  }
  return first;
}

function node(tag, attributes = {}, children = []) {
  if (tag === "input" && attributes.type === "number") {
    const decimal = String(attributes.step ?? "").includes(".");
    attributes = { ...attributes, type: "text", inputmode: decimal ? "decimal" : "numeric", pattern: decimal ? "[0-9]+([.][0-9]+)?" : "[0-9]+", dir: attributes.dir ?? "ltr", autocomplete: attributes.autocomplete ?? "off", "data-numeric": "" };
  }
  const element = document.createElement(tag);
  if (attributes["data-numeric"] !== undefined) element.addEventListener("input", () => { const value = westernDigits(element.value); if (value !== element.value) element.value = value; });
  Object.entries(attributes).forEach(([key, value]) => {
    if (key === "class") element.className = value;
    else if (key === "text") element.textContent = displayText(value);
    else if (key.startsWith("on") && typeof value === "function") element.addEventListener(key.slice(2), value);
    else if (value !== false && value != null) element.setAttribute(key, String(value));
  });
  const values = Array.isArray(children) ? children : [children];
  values.filter((value) => value != null).forEach((value) => element.append(value instanceof Node ? value : document.createTextNode(displayText(value))));
  // Text a person writes may be Arabic or English whatever the interface language: let its own first strong character set
  // the direction, so English in the Arabic interface (and the reverse) keeps its punctuation and shows its beginning.
  // Browsers give an empty dir=auto field a left-to-right direction that CSS cannot override, which would push an Arabic
  // placeholder to the left; so a field follows its own text only while it holds some.
  const freeText = tag === "textarea" || (tag === "input" && ["", "text", "search"].includes(String(attributes.type || "")));
  if (!element.hasAttribute("dir") && freeText) {
    const follow = () => (element.value ? element.setAttribute("dir", "auto") : element.removeAttribute("dir"));
    follow();
    element.addEventListener("input", follow);
    element.addEventListener("change", follow);
    queueMicrotask(() => element.form?.addEventListener("reset", () => setTimeout(follow)));
  } else if (!element.hasAttribute("dir") && element.hasAttribute("data-user-content")) element.setAttribute("dir", "auto");
  return element;
}

function formatTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  // One calendar and one digit system in both languages: Gregorian dates with Western digits, always in UTC.
  return Number.isNaN(date.getTime()) ? String(value) : new Intl.DateTimeFormat(window.SOCifyLocale?.language === "en" ? "en-GB" : "ar-u-ca-gregory-nu-latn", { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" }).format(date) + " UTC";
}

// A timestamp as its own element. Joined into a sentence with names or references, the trailing "UTC" of an Arabic date
// would be reordered by the bidi algorithm; a <time> is isolated, so it always reads as one unit. Its direction comes
// from its own text (dir="auto"): the Arabic format starts with right-to-left marks ("28‏/11‏/2026، 3:40 م UTC") and
// forcing it left to right would move the day to the far end; the English format resolves left to right.
function timeNode(value, attributes = {}) {
  return node("time", { ...attributes, datetime: value || null, dir: "auto", text: formatTime(value) });
}

// A line of facts (a reference, a person, a time, a state) as separate isolated items with a separator between them.
// One string joined with " | " lets an English reference or name pull its Arabic neighbours to the wrong side.
function metaLine(parts, className = "cell-meta") {
  const items = parts.filter((part) => part !== null && part !== undefined && part !== "" && part !== false);
  const children = [];
  items.forEach((part, index) => {
    // Spaced so the line reads "a | b" when copied, and is named "a | b" by assistive technology: a heading, cell,
    // button or link holding a meta line keeps the same accessible name as the single string it replaced. The flex
    // gap spaces it on screen.
    if (index) children.push(node("span", { class: "meta-separator", text: " | " }));
    children.push(part instanceof Node ? part : node("bdi", { text: part }));
  });
  return node("span", { class: `meta-line ${className}`.trim() }, children);
}

// A label and its value inside a meta line ("Due" + a time), kept together on one line.
function metaPair(label, value) {
  return node("span", { class: "meta-pair" }, [node("span", { text: label }), value instanceof Node ? value : node("bdi", { text: value })]);
}

// An analyst's name as a tag with the same height and frame as the status tag; the full name stays in the tooltip.
function personChip(name) {
  const text = name || SOCifyLocale.text("غير مسند");
  return node("span", { class: `badge badge-person${name ? "" : " unassigned"}`, title: text, "data-user-content": name ? "true" : null, text });
}

// "Linked account" with the provider's name isolated, so an English provider name keeps its order in Arabic.
function delegateBadge(provider) {
  return node("span", { class: "delegate-affiliation" }, [node("span", { class: "badge badge-delegate", text: SOCifyLocale.text("حساب مرتبط") }), provider ? node("bdi", { "data-user-content": "true", text: provider }) : null]);
}

// The audit log's vocabulary: every action, resource, result and detail key the server records, and the custody and case
// history events shown on a case. Values are the Arabic labels; English comes from localization.js like every other
// label. tests/unit/test_audit_label_catalog.py scans the server code and fails when an event has no entry here.
const auditLabels = {
  "archive": "الأرشيف",
  "auto_case_actor_invalid": "إنشاء تلقائي متوقف لمنشئ غير مخول",
  "creator": "المنشئ",
  "ingest_keys_withdrawn": "مفاتيح استقبال مسحوبة",
  "intake_follow_up_failed": "تعذرت خطوة بعد استلام التنبيهات",
  "integrations_disabled": "تكاملات تنبيهات موقوفة",
  "invitations_withdrawn": "دعوات مسحوبة",
  "linked": "حساب مرتبط",
  "session_user_id": "حساب الجلسة",
  "sessions_ended": "جلسات منتهية",
  "step": "الخطوة",
  "team_invitation": "دعوة فريق",
  "withdraw": "سحب",
  "acknowledge_quick_report": "إقرار استلام التقرير السريع",
  "activate": "تفعيل",
  "admin_reset": "إعادة تعيين من المسؤول",
  "ai_triage_requested": "طلب فرز ذكي",
  "ai_triage_accepted": "اعتماد نتيجة الفرز الذكي",
  "ai_triage_dismissed": "استبعاد نتيجة الفرز الذكي",
  "ai_triage_applied": "تطبيق الفرز الذكي على القضية",
  "assign": "إسناد",
  "attach": "إرفاق",
  "auto_case_failed": "تعذر إنشاء قضية تلقائيًا",
  "cancel": "إلغاء",
  "case_from_intake": "قضية من تنبيه وارد",
  "case_linked": "ربط القضايا",
  "claim": "استلام",
  "complete": "إكمال",
  "configure": "ضبط الإعدادات",
  "create": "إنشاء",
  "create_case_connector": "قضية أنشأها موصل",
  "deactivate": "إيقاف الحساب",
  "delete": "حذف",
  "demo_account_switch": "تبديل حساب التجربة",
  "disable": "تعطيل",
  "disabled": "عُطّل",
  "dismiss": "استبعاد",
  "download": "تنزيل",
  "enabled": "فُعّل",
  "enroll_started": "بدء تسجيل المصادقة متعددة العوامل",
  "escalate_quick_report": "تصعيد التقرير السريع",
  "grant": "منح صلاحية",
  "import": "استيراد",
  "ingest": "استقبال السجلات",
  "ingest_retry": "إعادة إرسال السجلات",
  "install": "تثبيت",
  "invite": "دعوة",
  "kev_sync_requested": "طلب مزامنة كتالوج الثغرات",
  "kev_updated": "تحديث كتالوج الثغرات",
  "link": "ربط",
  "link_intake_alert": "ربط تنبيه وارد",
  "login": "تسجيل الدخول",
  "login_throttled": "إبطاء الدخول لكثرة الأخطاء",
  "logout": "خروج",
  "onboarding_dismissed": "إخفاء قائمة البدء",
  "onboarding_step": "خطوة من قائمة البدء",
  "password_change": "تغيير كلمة المرور",
  "permissions_change": "تغيير الصلاحيات",
  "publish": "نشر",
  "read": "عرض",
  "reauthentication_limited": "تجاوز حد إعادة التحقق",
  "register": "تسجيل حساب",
  "release": "إفراج",
  "resume": "استئناف",
  "retry": "إعادة المحاولة",
  "return": "العودة إلى الفريق الأصلي",
  "leave": "مغادرة فريق العميل",
  "review": "مراجعة",
  "revoke": "سحب",
  "revoke_all": "سحب جميع رموز الحساب",
  "role_change": "تغيير الدور",
  "rotate_key": "تجديد مفتاح المصدر",
  "selection_changed": "تحديد نطاق التحقيق",
  "shift_handoff": "تسليم المناوبة",
  "switch": "العمل لدى عميل",
  "test": "اختبار",
  "update": "تعديل",
  "upload": "رفع",
  "verify": "تحقق",
  "alert_reviewed": "مراجعة تنبيه",
  "capsule_exported": "تصدير حزمة القضية",
  "capsule_imported": "استيراد حزمة قضية",
  "capsule_member_downloaded": "تنزيل عنصر من حزمة القضية",
  "case_claimed": "استلام القضية",
  "case_transition": "تغيير حالة القضية",
  "context_updated": "تعديل سياق القضية",
  "derived_import_activated": "تفعيل استيراد مشتق",
  "derived_import_activation_reason": "سبب تفعيل الاستيراد المشتق",
  "detection": "فحص السجلات",
  "import_batch_access_changed": "تغيير الوصول إلى دفعة السجلات",
  "import_completed": "اكتمال الاستيراد",
  "import_execution_reauthorized": "إعادة تفويض معالجة الاستيراد",
  "indicators_enrichment_requested": "طلب إثراء المؤشرات",
  "intake_alert_attached": "إرفاق تنبيه وارد",
  "intake_entities_skipped": "تخطي كيانات من التنبيه الوارد",
  "log_selected_as_exhibit": "اختيار سجل دليلًا",
  "logs_exported": "تصدير السجلات",
  "member_access_revoked": "سحب وصول عضو",
  "member_assigned": "إسناد عضو",
  "member_responsibilities_handed_off": "تسليم مسؤوليات عضو",
  "observable_enriched_locally": "إثراء محلي لقيمة مرصودة",
  "original_downloaded": "تنزيل الأصل",
  "original_import_received": "استلام الأصل المستورد",
  "procedure_step_updated": "تحديث خطوة الكتيب",
  "quick_dropdown_report_saved": "حفظ التقرير السريع",
  "quick_email_triage_completed": "اكتمال فرز البريد السريع",
  "quick_report_escalated_to_manager": "تصعيد التقرير السريع إلى المدير",
  "quick_report_manager_acknowledged": "إقرار المدير بالتقرير السريع",
  "quick_static_triage_completed": "اكتمال الفحص الساكن السريع",
  "record_added": "إضافة سجل تحقيق",
  "record_responsibility_handed_off": "تسليم مسؤولية سجل",
  "record_updated": "تعديل سجل تحقيق",
  "report_approved": "اعتماد التقرير",
  "report_downloaded": "تنزيل التقرير",
  "report_rendered": "إعداد ملفات التقرير",
  "report_snapshot_created": "إنشاء نسخة التقرير",
  "sample_analysis_queued": "إدراج عينة للتحليل",
  "sample_downloaded": "تنزيل العينة",
  "sample_quarantined": "حجر العينة",
  "shift_handed_off": "تسليم المناوبة",
  "siem_stream_ingested": "استقبال دفق من SIEM",
  "watchlist_retroactive_scan": "فحص رجعي بقائمة المراقبة",
  "workflow_record_updated": "تحديث دورة التحقيق",
  "job_cancel": "إلغاء مهمة معالجة",
  "job_retry": "إعادة مهمة معالجة",
  "case_approved": "اعتماد القضية",
  "case_rejected": "رفض طلب القضية",
  "compliance_updated": "تعديل الامتثال التنظيمي",
  "regulatory_gate_recorded": "تسجيل خطوة تنظيمية",
  "containment_requested": "طُلب احتواء",
  "containment_cancelled": "إلغاء طلب الاحتواء",
  "containment_approved": "اعتماد الاحتواء",
  "containment_rejected": "رفض الاحتواء",
  "containment_rollback_requested": "طلب التراجع عن الاحتواء",
  "containment_succeeded": "نجاح الاحتواء",
  "containment_failed": "فشل الاحتواء",
  "containment_rolled_back": "التراجع عن الاحتواء",
  "containment_rollback_failed": "فشل التراجع عن الاحتواء",
  "containment_execute_queued": "إرسال الاحتواء للتنفيذ",
  "containment_rollback_queued": "إرسال التراجع للتنفيذ",
  "case_created": "إنشاء القضية",
  "case_updated": "تعديل القضية",
  "note_added": "إضافة ملاحظة",
  "evidence_added": "إضافة دليل",
  "alert_attached": "إرفاق تنبيه",
  "evidence_accessed": "عرض دليل",
  "evidence_downloaded": "تنزيل دليل",
  "import_attached": "إرفاق سجلات مستوردة",
  "technique_annotated": "توثيق تقنية ATT&CK",
  "task_added": "إضافة مهمة",
  "task_updated": "تحديث مهمة",
  "logs_assigned": "إسناد دفعة سجلات",
  "assigned_logs_updated": "تحديث دفعة سجلات مسندة",
  "status_changed": "تغيير الحالة",
  "ai_settings": "إعدادات الفرز الذكي",
  "api_token": "رمز واجهة برمجية",
  "auth": "المصادقة",
  "auth_session": "جلسة دخول",
  "autopsy_case": "قضية",
  "autopsy_procedure": "كتيب استجابة",
  "case": "قضية",
  "case_alert": "تنبيه قضية",
  "case_compliance": "امتثال القضية",
  "case_event": "سجل قضية",
  "case_evidence": "دليل",
  "case_import": "استيراد للقضية",
  "case_note": "ملاحظة قضية",
  "case_task": "مهمة قضية",
  "case_report": "تقرير",
  "case_technique_annotation": "توثيق تقنية",
  "compliance_catalog": "كتالوج امتثال",
  "compliance_settings": "إعدادات الامتثال",
  "containment_action": "إجراء احتواء",
  "containment_connector": "موصل احتواء",
  "display_name": "الاسم الظاهر",
  "enrichment_settings": "إعدادات الإثراء",
  "intake_alert": "تنبيه وارد",
  "intake_integration": "تكامل التنبيهات",
  "investigation": "نطاق التحقيق",
  "kev_catalog": "كتالوج الثغرات المستغلة",
  "local_intelligence": "الاستخبارات المحلية",
  "mfa": "المصادقة متعددة العوامل",
  "mssp_tenant": "عميل الخدمة المدارة",
  "outbox_message": "رسالة صادرة",
  "playbook_pack": "حزمة الكتيبات",
  "report_branding": "هوية التقارير",
  "report_branding_logo": "شعار التقارير",
  "rule": "قاعدة كشف",
  "sigma_rule": "قاعدة Sigma",
  "source": "مصدر السجلات",
  "team": "الفريق",
  "team_logs": "سجلات الفريق",
  "team_role": "دور في الفريق",
  "team_sla_policy": "سياسة مهلة الاستجابة",
  "threat_feed": "موجز استخبارات تهديد",
  "user": "عضو",
  "watchlist": "قائمة المراقبة",
  "watchlist_scan": "فحص القضية مقابل قائمة المراقبة",
  "workspace": "مساحة العمل",
  "yara_pack": "حزمة YARA",
  "success": "نجاح",
  "denied": "مرفوض",
  "failure": "فشل",
  "error": "خطأ",
  "accent": "لون الهوية",
  "accepted": "المقبول",
  "action": "الإجراء",
  "added": "المضاف",
  "alert_id": "التنبيه",
  "alerts": "التنبيهات",
  "alerts_created": "التنبيهات المنشأة",
  "alerts_triggered": "التنبيهات المطلقة",
  "analysis_id": "التحليل",
  "api_token_id": "رمز الواجهة البرمجية",
  "archive_id": "الأرشيف",
  "assessment": "التقييم",
  "assignee": "المسند إليه",
  "attachments": "المرفقات",
  "attack_ids": "تقنيات ATT&CK",
  "attempt": "المحاولة",
  "auth_mode": "طريقة المصادقة",
  "bytes": "الحجم بالبايت",
  "capsule_id": "حزمة القضية",
  "case_id": "القضية",
  "case_ids": "القضايا",
  "cases": "القضايا المنقولة",
  "catalog": "الكتالوج",
  "checkpoint": "نقطة التحقق",
  "clock_started_at": "بدء العد",
  "cloud_role": "الدور في الحوسبة السحابية",
  "compiler": "المجمّع",
  "connector": "الموصل",
  "containment_action_id": "إجراء الاحتواء",
  "controls": "الضوابط",
  "count": "العدد",
  "created": "المنشأ",
  "credential_configured": "بيانات الاعتماد مهيأة",
  "criticality": "أهمية الأصل",
  "deadlines": "المهل",
  "decision": "القرار",
  "done": "المنجز",
  "dry_run": "محاكاة",
  "edited": "عُدّل",
  "escalated_at": "وقت التصعيد",
  "escalated_by": "صعّده",
  "event_id": "السجل",
  "events": "السجلات",
  "events_scanned": "السجلات المفحوصة",
  "evidence_id": "الدليل",
  "executor": "منفذ الإجراء",
  "expires_in_days": "الصلاحية بالأيام",
  "failures": "الإخفاقات",
  "fields": "الحقول",
  "foreign_workflow": "دورة من فريق آخر",
  "format": "الصيغة",
  "formats": "الصيغ",
  "from": "من",
  "gate": "الخطوة التنظيمية",
  "grant_id": "صلاحية العميل",
  "grants_revoked": "الصلاحيات المسحوبة",
  "grouped": "المجمّع",
  "handoff_to": "سُلّمت إلى",
  "home_user_id": "الحساب الأصلي",
  "intake_alert_id": "التنبيه الوارد",
  "integration_id": "التكامل",
  "internal_domains": "النطاقات الداخلية",
  "is_active": "نشط",
  "item": "العنصر",
  "job_id": "مهمة المعالجة",
  "kind": "النوع",
  "manager_id": "المدير",
  "member": "العضو",
  "members": "الأعضاء",
  "minutes": "الدقائق",
  "mode": "الوضع",
  "model": "النموذج",
  "name": "الاسم",
  "observable_id": "القيمة المرصودة",
  "occurred_at": "وقت الحدوث",
  "origin": "الجهة المنفذة",
  "open_work": "الأعمال المفتوحة",
  "open_cases": "القضايا المفتوحة",
  "open_tasks": "المهام المفتوحة",
  "open_assignments": "إسنادات السجلات المفتوحة",
  "open_corrective": "الإجراءات التصحيحية المفتوحة",
  "open_escalations": "التصعيدات المفتوحة",
  "original_sha256": "بصمة الأصل",
  "original_uploader": "رافع الأصل",
  "outbox_id": "الرسالة الصادرة",
  "override_reason": "سبب الاستثناء",
  "owner": "المالك",
  "pack_version": "إصدار الحزمة",
  "path": "المسار",
  "permissions": "الصلاحيات",
  "policy": "السياسة",
  "policy_sha256": "بصمة السياسة",
  "previous": "السابق",
  "previous_access": "الوصول السابق",
  "previous_severity": "الخطورة السابقة",
  "profile": "سياسة المشاركة",
  "provider_workspace_id": "فريق المزود",
  "providers": "المزودون",
  "reactivated": "إعادة التفعيل",
  "reason": "السبب",
  "record_id": "السجل",
  "redacted": "منقح",
  "regulators": "الجهات التنظيمية",
  "rejected": "المرفوض",
  "related_case_id": "القضية المرتبطة",
  "report_id": "التقرير",
  "error_code": "رمز الخطأ",
  "request_sha256": "بصمة الطلب",
  "response_sha256": "بصمة الرد",
  "responsibility": "المسؤولية",
  "restricted": "مقيد",
  "retained_job_id": "المهمة المحتفظ بها",
  "retry_after": "إعادة المحاولة بعد",
  "revision": "الإصدار",
  "risk_score": "درجة الخطر",
  "role": "الدور",
  "rows": "الصفوف",
  "rule_count": "عدد القواعد",
  "run_id": "تشغيل الفرز",
  "sample_id": "العينة",
  "scope": "النطاق",
  "scopes": "نطاقات الرمز",
  "selected_by": "اختاره",
  "session_ended": "انتهت الجلسة",
  "severity": "الخطورة",
  "sha256": "بصمة SHA-256",
  "size": "الحجم",
  "skipped": "المتخطى",
  "source_id": "المصدر",
  "source_reference": "مرجع المصدر",
  "source_version": "إصدار المصدر",
  "status": "الحالة",
  "step_id": "الخطوة",
  "target": "هدف الإجراء",
  "technique_id": "التقنية",
  "template": "القالب",
  "to": "إلى",
  "tokens": "الرموز",
  "type": "النوع",
  "urgency": "الإلحاح",
  "user_id": "العضو",
  "value": "القيمة",
  "verdict": "الحكم",
  "version": "الإصدار",
  "client": "فريق العميل",
  "provider": "مزود الخدمة المدارة",
  "dismissed": "مستبعد",
  "approved": "معتمد"
};

// A recorded key in words. An unknown key (a field added by a newer server) is still never shown as raw snake_case.
function auditLabel(value) {
  const key = String(value ?? "");
  if (Object.prototype.hasOwnProperty.call(auditLabels, key)) return SOCifyLocale.text(auditLabels[key]);
  if (typeof autopsyLabels !== "undefined" && Object.prototype.hasOwnProperty.call(autopsyLabels, key)) return autopsyLabels[key];
  return key.replace(/_/g, " ");
}

function badge(value) {
  return node("span", { class: `badge ${String(value || "").toLowerCase()}`, text: value || "—" });
}

let messageTimer = null;
function showMessage(text, type = "error", { persist = false } = {}) {
  messageBox.replaceChildren(text instanceof Node ? text : displayText(text));
  messageBox.className = `global-message ${type}`;
  messageBox.hidden = false;
  window.clearTimeout(messageTimer);
  // A persistent message (a security notice) stays until the next message replaces it.
  if (!persist) messageTimer = window.setTimeout(() => { messageBox.hidden = true; }, 5500);
}

// Sign in again and come back to the same page; a session ended for inactivity says so on the sign-in page.
function signInAgainURL(idle = false) {
  return `/login?next=${encodeURIComponent(location.pathname + location.search)}${idle ? "&reason=idle" : ""}`;
}

let signingInAgain = false;
function recoverSession({ idle = false } = {}) {
  // Several requests can find the ended session at once; one navigation to sign-in, so none aborts another.
  if (!state.user || !window.SOCifyDrafts?.hasChanges()) {
    if (signingInAgain) return;
    signingInAgain = true;
    window.location.assign(signInAgainURL(idle));
    return;
  }
  const existing = document.getElementById("session-recovery");
  if (existing) { if (!existing.open) existing.showModal(); return; }
  const principal = { id: state.user.id, workspace_id: state.user.workspace_id };
  const previous = document.activeElement;
  const errors = node("p", { role: "alert", class: "notice", hidden: true });
  const login = node("a", { href: "/login", target: "_blank", rel: "noopener", class: "button primary", text: SOCifyLocale.text("تسجيل الدخول") });
  const dialog = node("dialog", { id: "session-recovery", class: "autopsy-modal", "aria-label": SOCifyLocale.text("تجديد الجلسة") });
  const resume = button(SOCifyLocale.text("متابعة العمل"), async () => {
    resume.disabled = true;
    errors.hidden = true;
    try {
      const current = await fetch("/api/auth/me", { credentials: "same-origin", headers: { Accept: "application/json" } });
      if (!current.ok) { await current.text(); throw new Error(SOCifyLocale.text("سجّل الدخول أولًا ثم تابع العمل.")); }
      const identity = await current.json();
      if (identity.user.id !== principal.id || identity.user.workspace_id !== principal.workspace_id) throw new Error(SOCifyLocale.text("سجّل الدخول بالحساب نفسه لمتابعة هذه المسودة."));
      const token = identity.csrf_token;
      if (typeof token !== "string" || !token) throw new Error(SOCifyLocale.text("تعذر تجديد الجلسة. أعد المحاولة."));
      state.csrf = token;
      state.permissions = new Set(identity.permissions);
      state.user = identity.user;
      dialog.close();
      // Background checks that stopped when the session ended (the notification count) start again.
      document.dispatchEvent(new CustomEvent("socify:session-renewed"));
    } catch (error) {
      errors.textContent = error instanceof TypeError ? SOCifyLocale.text("تعذر الاتصال. أعد المحاولة.") : error.message;
      errors.hidden = false;
    } finally { resume.disabled = false; }
  });
  dialog.append(node("h2", { text: SOCifyLocale.text("تجديد الجلسة") }), node("p", { text: SOCifyLocale.text("مسودتك باقية هنا. سجّل الدخول في النافذة الجديدة ثم تابع العمل.") }), node("div", { class: "action-row" }, [login, resume, button(SOCifyLocale.text("إغلاق"), () => dialog.close())]), errors);
  dialog.addEventListener("close", () => { dialog.remove(); if (previous?.isConnected) previous.focus(); });
  document.body.append(dialog);
  dialog.showModal();
}

// A request the browser drops because this page is being left is not a failure to show or log: the next page loads.
// The page counts as leaving on "pagehide", or on "beforeunload" when nothing (an unsaved-changes prompt, drafts.js)
// held the navigation back; that listener is added after load, so it runs after every other beforeunload listener.
// A request that fails meanwhile waits on pageLeaving, which settles only once the page turns out to stay: a download
// link fires beforeunload without leaving, and a navigation can be stopped. A page that really leaves never settles
// it, so its dropped requests are never reported, and a page that stays still reports a real failure, never swallows
// it. There is no time limit: a slow server must not turn the next page's wait into an error on this one.
let pageLeaving = null;
let pageStayed = () => {};
function pageLeft() {
  if (!pageLeaving) pageLeaving = new Promise((resolve) => { pageStayed = resolve; });
}
function pageStays() {
  if (!pageLeaving) return;
  pageLeaving = null;
  pageStayed();
}
window.addEventListener("load", () => window.addEventListener("beforeunload", (event) => { if (!event.defaultPrevented) pageLeft(); }));
window.addEventListener("pagehide", pageLeft);
window.addEventListener("pageshow", pageStays);
// The person using the page again (after a download, or after stopping a navigation) shows that it stayed.
for (const type of ["pointerdown", "keydown"]) window.addEventListener(type, pageStays, true);

async function api(path, options = {}) {
  // Status polling passes background: true. The server still checks the session, but polling does not keep it alive.
  const { background = false, ...request } = options;
  const config = { credentials: "same-origin", ...request, headers: { Accept: "application/json", "X-SOCify-Language": SOCifyLocale.language, ...(background ? { "X-SOCify-Activity": "background" } : {}), ...(request.headers || {}) } };
  if (config.body && !(config.body instanceof FormData) && typeof config.body !== "string") {
    config.headers["Content-Type"] = "application/json";
    config.body = JSON.stringify(config.body);
  }
  if (config.method && !["GET", "HEAD"].includes(config.method.toUpperCase())) config.headers["X-CSRFToken"] = state.csrf;
  // A request, or its answer while it is being read, cut off: reported once the page turns out to stay (pageLeaving).
  const dropped = async (error, message) => {
    if (error.name === "AbortError") throw error;
    while (pageLeaving) await pageLeaving;
    throw new Error(SOCifyLocale.text(message));
  };
  let response;
  try { response = await fetch(path, config); }
  catch (error) { await dropped(error, "تعذر الاتصال. أعد المحاولة."); }
  if (response.status === 401) {
    const ended = await response.json().catch(() => null);
    recoverSession({ idle: ended?.error?.details?.reason === "idle" });
    const error = new Error(SOCifyLocale.text("انتهت الجلسة"));
    error.status = 401;
    throw error;
  }
  if (!background) window.SOCifySessionIdle?.activity();
  let payload = null;
  if (response.status !== 204) {
    const contentType = response.headers.get("content-type") || "";
    if (response.ok && !contentType.includes("json")) throw new Error(SOCifyLocale.text("تعذر قراءة الرد. أعد المحاولة."));
    try { payload = contentType.includes("json") ? await response.json() : await response.text(); }
    catch (error) { await dropped(error, "تعذر قراءة الرد. أعد المحاولة."); }
  }
  if (!response.ok) {
    const renewalRequired = ["CSRF_FAILED", "CSRF_VALIDATION_FAILED"].includes(payload?.error?.code);
    // A session ended after too many failed password checks must sign in again, like an expired one.
    if (renewalRequired || payload?.error?.details?.session_ended === true) recoverSession();
    const error = new Error(renewalRequired ? SOCifyLocale.text("تحتاج الجلسة إلى تجديد. سجّل الدخول ثم أعد محاولة الحفظ.") : SOCifyLocale.error(payload?.error?.code, payload?.error?.message) || SOCifyLocale.template`تعذر إكمال الطلب (${response.status})`);
    error.code = payload?.error?.code;
    error.status = response.status;
    error.details = payload?.error?.details;
    throw error;
  }
  return payload;
}

// The sidebar links scroll on a short screen. While links remain below, the list carries .has-more and fades at its
// lower edge (socify.css): a link half in view then reads as "more below", never as a link sliced by the footer.
function trackNavigationOverflow() {
  const nav = document.getElementById("primary-nav");
  if (!nav) return;
  const update = () => nav.classList.toggle("has-more", nav.scrollTop + nav.clientHeight < nav.scrollHeight - 2);
  nav.addEventListener("scroll", update, { passive: true });
  if (window.ResizeObserver) new ResizeObserver(update).observe(nav);
  new MutationObserver(update).observe(nav, { subtree: true, childList: true, attributes: true, attributeFilter: ["hidden"] });
  update();
}

function setHeading(section) {
  const [title] = titles[section] || titles.dashboard;
  document.getElementById("section-title").textContent = title;
  document.title = `${title} | SOCify`;
  document.querySelectorAll("#primary-nav a").forEach((link) => {
    const active = link.dataset.section === section || (section === "case" && link.dataset.section === "cases");
    link.classList.toggle("active", active);
    if (active) link.setAttribute("aria-current", "page"); else link.removeAttribute("aria-current");
  });
}

function begin(section) {
  setHeading(section);
  workspace.setAttribute("aria-busy", "true");
  workspace.replaceChildren(node("div", { class: "loading" }, [node("span"), node("p", { text: SOCifyLocale.text("جارٍ التحميل…") })]));
}

function finish(content) {
  workspace.replaceChildren(content);
  workspace.setAttribute("aria-busy", "false");
  document.dispatchEvent(new CustomEvent("socify:workspace-ready"));
}

// Callers pass a page description as the second argument; the header shows only the title and actions. The title is the
// page's one <h1>: the narrow-screen top bar repeats it visually only (aria-hidden), so it is never announced twice.
function pageHead(title, _description, actions = []) {
  return node("div", { class: "workspace-head" }, [node("div", {}, [node("h1", { text: title })]), node("div", { class: "action-row" }, actions)]);
}

function emptyState(title, description, actions = []) {
  return node("div", { class: "empty" }, [node("strong", { text: title }), ...(description ? [node("p", { text: description })] : []), node("div", { class: "action-row" }, actions)]);
}

// An unbroken run this long is a hash, URL or key rather than a word: only such a cell may break inside a run.
const LONG_TOKEN = /\S{24,}/;

function table(columns, rows) {
  const head = node("thead", {}, node("tr", {}, columns.map((column) => node("th", { text: column.label, scope: "col", class: rows.some((row) => typeof (typeof column.value === "string" ? row[column.value] : undefined) === "number") ? "numeric-cell" : "" }))));
  const body = node("tbody");
  rows.forEach((row) => {
    body.append(node("tr", {}, columns.map((column) => {
      const value = typeof column.value === "function" ? column.value(row) : row[column.value];
      const text = value instanceof Node ? value.textContent : value == null ? "" : String(value);
      const style = [typeof value === "number" ? "numeric-cell" : "", LONG_TOKEN.test(text) ? "token-cell" : ""].filter(Boolean).join(" ");
      return node("td", { class: style }, value instanceof Node ? value : value == null || value === "" ? "—" : String(value));
    })));
  });
  return node("div", { class: "table-wrap", tabindex: "0", role: "region", "aria-label": SOCifyLocale.template`جدول بيانات: ${columns.map((column) => column.label).join(SOCifyLocale.text("، "))}` }, node("table", {}, [head, body]));
}

// A translated sentence whose {0}, {1} placeholders take nodes: a product, team or provider name goes in as its own
// isolate, so a Latin name keeps its place in an Arabic sentence and the sentence stays one catalogue entry.
function sentenceNodes(sentence, values) {
  return sentence.split(/(\{\d+\})/).filter(Boolean).map((part) => {
    const slot = /^\{(\d+)\}$/.exec(part);
    return slot ? values[Number(slot[1])] : part;
  });
}

// A label given as text, or as a node such as a meta line of separately isolated parts.
function labelled(attributes, label) {
  return label instanceof Node ? [attributes, label] : [{ ...attributes, text: label }, []];
}

function panel(title, content, wide = false, extra = null) {
  return node("section", { class: `panel${wide ? " wide" : ""}` }, [node("header", { class: "panel-head" }, [node("h2", ...labelled({}, title)), extra]), content]);
}

function stackedTable(columns, rows) {
  const content = table(columns, rows);
  content.classList.add("assignment-table");
  content.querySelector("table").setAttribute("role", "table");
  content.querySelectorAll("thead,tbody").forEach(group => group.setAttribute("role", "rowgroup"));
  content.querySelectorAll("tr").forEach(row => row.setAttribute("role", "row"));
  content.querySelectorAll("th").forEach(cell => cell.setAttribute("role", "columnheader"));
  content.querySelectorAll("tbody tr").forEach(row => [...row.cells].forEach((cell, index) => { cell.setAttribute("role", "cell"); cell.prepend(node("span", { class: "assignment-cell-label", "aria-hidden": "true", text: columns[index].label })); }));
  return content;
}

// A table that becomes one card per row on a narrow screen (.card-table in socify.css): every cell carries its column's
// label, the column marked card: "lead" opens the card across its width and the one marked card: "action" closes it.
// The table roles stay explicit, since a table laid out as a grid loses its semantics in some browsers.
function cardTable(columns, rows, name = "") {
  const content = table(columns, rows);
  content.classList.add("card-table", ...name.split(/\s+/).filter(Boolean));
  content.querySelector("table").setAttribute("role", "table");
  content.querySelectorAll("thead,tbody").forEach((group) => group.setAttribute("role", "rowgroup"));
  content.querySelectorAll("tr").forEach((row) => row.setAttribute("role", "row"));
  content.querySelectorAll("th").forEach((cell) => cell.setAttribute("role", "columnheader"));
  content.querySelectorAll("tbody tr").forEach((row) => [...row.cells].forEach((cell, index) => {
    cell.setAttribute("role", "cell");
    cell.dataset.label = columns[index].label;
    if (columns[index].card) cell.classList.add(`card-${columns[index].card}`);
  }));
  return content;
}

function metric(label, value, style = "", detail = SOCifyLocale.text("من قاعدة البيانات")) {
  return node("article", { class: `metric ${style}` }, [node("span", { text: label }), node("strong", { text: Number(value || 0).toLocaleString(SOCifyLocale.locale) }), node("small", { text: detail })]);
}

// Every action button runs one action at a time: a second click while the first is still running is ignored, and a
// failure the action did not handle itself (a thrown error or a rejected promise) is shown instead of being lost.
function button(label, handler, style = "ghost") {
  const element = node("button", ...labelled({ type: "button", class: `button ${style}` }, label));
  if (handler) element.addEventListener("click", (event) => {
    if (element.getAttribute("aria-busy") === "true") return;
    let result;
    try { result = handler(event); } catch (error) { handleError(error); return; }
    if (!result || typeof result.then !== "function") return;
    element.setAttribute("aria-busy", "true");
    Promise.resolve(result).catch(handleError).finally(() => element.removeAttribute("aria-busy"));
  });
  return element;
}

// The same rule for a hand-built form: its submit buttons are disabled until the handler settles, a second submission
// meanwhile is ignored, and a failure the handler did not catch is shown.
function onSubmit(form, handler) {
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (form.getAttribute("aria-busy") === "true") return;
    const controls = [...form.querySelectorAll('button[type="submit"], button:not([type])')].filter((control) => !control.disabled);
    form.setAttribute("aria-busy", "true");
    controls.forEach((control) => { control.disabled = true; });
    try { await handler(event); }
    catch (error) { handleError(error); }
    finally {
      form.removeAttribute("aria-busy");
      controls.forEach((control) => { control.disabled = false; });
    }
  });
}

function linkedButton(label, href, style = "ghost") {
  return node("a", ...labelled({ class: `button ${style}`, href }, label));
}

function field(label, control, wide = false) {
  const caption = node("span", ...labelled({ id: `field-label-${crypto.randomUUID()}` }, label));
  const input = control.matches?.("input,select,textarea") ? control : control.querySelector?.("input,select,textarea");
  if (input && !input.hasAttribute("aria-label") && !input.hasAttribute("aria-labelledby")) input.setAttribute("aria-labelledby", caption.id);
  // A checkbox or radio reads as one line: the box first, then its label.
  if (control === input && ["checkbox", "radio"].includes(input.type)) return node("label", { class: `check-field${wide ? " span-2" : ""}` }, [control, caption]);
  return node("label", { class: wide ? "span-2" : "" }, [caption, control]);
}

function permission(name) {
  return state.permissions.has("*") || state.permissions.has(name);
}

async function renderAudit() {
  begin("audit");
  const t = SOCifyLocale.text;
  const url = new URL(location.href);
  const applied = Object.fromEntries(["q", "action", "resource", "result"].map(key => [key, url.searchParams.get(key) || ""]));
  const requestedPage = Number(url.searchParams.get("page") || 1);
  const page = Number.isSafeInteger(requestedPage) && requestedPage > 0 && requestedPage <= 1000000 ? requestedPage : 1;
  const params = new URLSearchParams({...applied, page, page_size:25});
  const data = await api(`/api/audit?${params}`);
  const label = auditLabel;
  // Enumerated values (a decision, a state, who initiated) read as words; booleans as yes/no; times in UTC; anything
  // else is the recorded value itself, isolated.
  const enumerated = new Set(["decision","result","status","state","origin","verdict","role","responsibility","severity","kind","mode","action","gate","from","to","previous"]);
  const reportValueKeys = new Set(["template","language","profile","regulator","step"]);
  const detailValue = (value, key = "") => {
    if (Array.isArray(value)) return value.length ? node("ul", {}, value.map(item => node("li", {}, detailValue(item,key)))) : node("span", {text:"—"});
    if (value && typeof value === "object") return node("dl", {}, Object.entries(value).flatMap(([name, item]) => [node("dt", {text:label(name)}),node("dd", {}, detailValue(item,name))]));
    if (typeof value === "boolean") return node("span", {text:value ? t("نعم") : t("لا")});
    if (typeof value === "string" && /_at$/.test(key) && Number.isFinite(Date.parse(value))) return timeNode(value);
    // Report templates, languages, sharing profiles, regulators and regulatory steps: the same words as the case
    // activity and custody views (autopsy_reports.js).
    const worded = typeof value === "string" && reportValueKeys.has(key) && typeof autopsyReportValue === "function" ? autopsyReportValue(key, value) : null;
    if (worded) return node("span", {text:worded});
    // A case member's responsibility: the same words as the case's members panel (autopsy.js).
    if (typeof value === "string" && key === "responsibility" && typeof caseResponsibilityLabel === "function") return node("span", {text:caseResponsibilityLabel(value)});
    if (typeof value === "string" && enumerated.has(key) && /^[a-z][a-z0-9_]*$/.test(value)) return node("span", {text:label(value)});
    return node("bdi", {text:String(value ?? "—")});
  };
  const navigate = async (filters, nextPage = 1) => {
    const next = new URL(location.href);
    for (const key of ["q", "action", "resource", "result"]) {
      if (filters[key]) next.searchParams.set(key, filters[key]); else next.searchParams.delete(key);
    }
    if (nextPage > 1) next.searchParams.set("page", nextPage); else next.searchParams.delete("page");
    history.replaceState(null, "", next.pathname + next.search + next.hash);
    try { await renderAudit(); } catch (error) { handleError(error); }
  };
  const query = node("input", {name:"q",type:"search",maxlength:200,value:applied.q});
  const controls = {};
  for (const [key, facet] of [["action","actions"],["resource","resources"],["result","results"]]) {
    const values = [...new Set([...(data.filters?.[facet] || []), ...(applied[key] ? [applied[key]] : [])])];
    controls[key] = node("select", {name:key}, [node("option", {value:"",text:t("الكل")}), ...values.map(value => node("option", {value,selected:value === applied[key],text:label(value)}))]);
  }
  const filters = node("form", {class:"filter-row", "aria-label":t("بحث سجل التدقيق")}, [field(t("بحث"),query),field(t("العملية"),controls.action),field(t("المورد"),controls.resource),field(t("النتيجة"),controls.result),node("button", {type:"submit",class:"button ghost",text:t("بحث")}),button(t("مسح المرشحات"), () => navigate({}))]);
  filters.addEventListener("submit", event => { event.preventDefault(); navigate({q:query.value.trim(),action:controls.action.value,resource:controls.resource.value,result:controls.result.value}); });
  const columns = [
    {label:t("الوقت"),value:row => timeNode(row.created_at)},
    {label:t("الفاعل"),value:row => row.actor_name ? node("span", {"data-user-content":"true",text:row.actor_name}) : t("النظام")},
    {label:t("العملية"),value:row => label(row.action)},
    {label:t("المورد"),value:row => node("div", {class:"cell-title"}, [node("strong", {text:row.resource_title || label(row.resource_type)}),node("bdi", {dir:"ltr",class:"cell-meta",text:row.resource_reference || (row.resource_id ? `#${row.resource_id}` : "—")})])},
    {label:t("النتيجة"),value:row => node("span", {class:`badge ${String(row.result).replace(/[^a-z_]/g, "")}`,text:label(row.result)})},
    {label:t("التفاصيل"),value:row => node("details", {class:"audit-entry-details"}, [node("summary", {text:t("تفاصيل العملية")}),node("dl", {}, [node("dt", {text:t("معرف التتبع")}),node("dd", {}, node("bdi", {text:row.correlation_id}))]),...(row.details && typeof row.details === "object" && Object.keys(row.details).length ? [detailValue(row.details)] : [])])}
  ];
  const pages = node("div", {class:"action-row pagination"}, node("p", {role:"status"}, metaLine([SOCifyLocale.template`${data.total} عملية`, SOCifyLocale.template`الصفحة ${page}`], "")));
  if (page > 1) pages.append(button(t("السابق"), () => navigate(applied,page - 1)));
  if (page * data.page_size < data.total) pages.append(button(t("التالي"), () => navigate(applied,page + 1)));
  const root = node("div", {class:"audit-view"}, [pageHead(t("التدقيق"),null),filters,panel(t("النشاط"),data.items.length ? table(columns,data.items) : emptyState(t("لا توجد نتائج"),null),true),pages]);
  finish(root);
}

async function renderAdmin() {
  begin("admin");
  const [users, roles] = await Promise.all([api("/api/admin/users"), api("/api/admin/role-matrix")]);
  const root = node("div");
  const userColumns = [{ label: SOCifyLocale.text("المستخدم"), value: (row) => node("div", { class: "cell-title" }, [node("strong", { "data-user-content": "true", text: row.name }), row.is_delegate ? delegateBadge(row.provider_name) : node("small", { dir: "ltr", text: row.email })]) }, { label: SOCifyLocale.text("الدور"), value: (row) => roleBadge(row.role) }, { label: SOCifyLocale.text("الفريق"), value: (row) => node("bdi", { "data-user-content": "true", text: row.team || "—" }) }, { label: SOCifyLocale.text("نشط"), value: (row) => row.is_active ? SOCifyLocale.text("نعم") : SOCifyLocale.text("لا") }, { label: SOCifyLocale.text("آخر دخول"), value: (row) => timeNode(row.last_login) }];
  const roleColumns = [{ label: SOCifyLocale.text("الدور"), value: (row) => roleBadge(row.role) }, { label: SOCifyLocale.text("الصلاحيات"), value: (row) => node("ul", { class: "permission-list" }, row.permissions.map((name) => node("li", { text: permissionLabel(name) }))) }];
  root.append(pageHead(SOCifyLocale.text("الصلاحيات"), null), node("div", { class: "panel-grid" }, [panel(SOCifyLocale.text("المستخدمون"), stackedTable(userColumns, users.items), true), panel(SOCifyLocale.text("مصفوفة الصلاحيات"), stackedTable(roleColumns, roles.items), true)]));
  finish(root);
}

function handleError(error) {
  // An aborted request (a replaced search) is not an error the person needs to see.
  if (error?.name === "AbortError") return;
  const message = error.message || SOCifyLocale.text("حدث خطأ غير متوقع");
  // Technical details are left-to-right data: kept apart from the sentence so they never reorder it.
  showMessage(error.details ? metaLine([message, node("bdi", { dir: "ltr", text: JSON.stringify(error.details) })], "") : message);
  console.error(error.code || error.name, error.status || "", error.message);
}

// A secondary request whose failure must not block the page it decorates: its fallback stands in, and the failure is
// still reported. A refusal for this role (403) or an absent feature (404) is an expected empty answer and only logged.
function optional(request, fallback) {
  return request.catch((error) => {
    if (error?.name === "AbortError" || [403, 404].includes(error?.status)) console.warn(error.code || error.name, error.status || "", error.message);
    else handleError(error);
    return fallback;
  });
}

async function initialize() {
  trackNavigationOverflow();
  const me = await api("/api/auth/me");
  state.user = me.user;
  state.permissions = new Set(me.permissions);
  const missed = Number(me.security_notice?.failed_sign_ins);
  if (Number.isSafeInteger(missed) && missed > 0) showMessage(SOCifyLocale.template`سُجلت ${missed} محاولة دخول خاطئة لحسابك منذ آخر دخول. إن لم تكن أنت، غيّر كلمة المرور وفعّل المصادقة متعددة العوامل.`, "error", { persist: true });
  // MSSP staff: the Clients link and, while acting in a client team, the banner with the way back.
  // The shell works without the MSSP decoration (its API failure is already logged inside), but any other failure in
  // drawing it is reported, never swallowed, and the page still starts.
  window.SOCifyMssp?.decorateShell().catch((error) => {
    if (error?.name !== "AbortError") console.error("MSSP_SHELL_UNAVAILABLE", error?.name || "", error?.message || "");
  });
  await window.SOCifyAutopsy.start();
}

const menu = document.getElementById("menu-toggle");
const navigationSidebar = document.querySelector(".sidebar");
const navigationCompact = window.matchMedia(document.body.classList.contains("autopsy-shell") ? "(max-width:1099px)" : "(max-width:900px)");
navigationSidebar.inert = navigationCompact.matches;
const navigationShade = node("div", { class: "navigation-shade", hidden: true, "aria-hidden": "true" });
document.body.append(navigationShade);
const navigationWorkspace = document.getElementById("workspace");
// One place sets the drawer's state. Below the compact breakpoint the open drawer is modal: the page behind the shade
// takes no focus, click or screen-reader browsing until it closes; on a wide screen nothing is ever inert.
function syncNavigation(open) {
  const compact = navigationCompact.matches;
  navigationSidebar.classList.toggle("open", open);
  menu.setAttribute("aria-expanded", String(open));
  navigationSidebar.inert = !open && compact;
  navigationShade.hidden = !open || !compact;
  navigationWorkspace.inert = Boolean(open && compact);
}
menu.addEventListener("click", () => {
  const open = !navigationSidebar.classList.contains("open");
  syncNavigation(open);
  if (open) document.querySelector(".account-menu")?.removeAttribute("open");
});
function closeNavigation() {
  syncNavigation(false);
}
menu.addEventListener("keydown", event => {
  if (event.key !== "ArrowDown") return;
  event.preventDefault();
  if (menu.getAttribute("aria-expanded") !== "true") menu.click();
  navigationSidebar.querySelector("nav a:not([hidden])")?.focus();
});
navigationCompact.addEventListener("change", () => {
  const focused = navigationSidebar.contains(document.activeElement);
  closeNavigation();
  if (navigationCompact.matches && focused) menu.focus();
});
// Focus moving elsewhere closes whichever of the two is open; with both closed, a focus change touches nothing.
document.addEventListener("focusin", event => {
  if (navigationSidebar.classList.contains("open") && !event.target.closest(".sidebar, #menu-toggle")) closeNavigation();
  const accountMenu = document.querySelector(".account-menu[open]");
  if (accountMenu && !event.target.closest(".account-menu")) accountMenu.removeAttribute("open");
});
// Escape closes the innermost layer first: the account menu, then the navigation drawer around it.
document.addEventListener("keydown", (event) => {
  if (event.key !== "Escape") return;
  const account = document.querySelector(".account-menu[open]");
  if (account) { account.open = false; account.querySelector("summary").focus(); return; }
  if (document.querySelector(".sidebar.open")) { closeNavigation(); menu.focus(); }
});
document.addEventListener("click", (event) => {
  if (!event.target.closest(".sidebar, #menu-toggle")) closeNavigation();
  if (!event.target.closest(".account-menu")) document.querySelector(".account-menu")?.removeAttribute("open");
});

document.addEventListener("DOMContentLoaded", () => initialize().catch((error) => {
  handleError(error);
  finish(emptyState(SOCifyLocale.text("تعذر تحميل مساحة العمل"), error.message || SOCifyLocale.text("حدث خطأ غير متوقع"), [button(SOCifyLocale.text("إعادة المحاولة"), () => window.location.reload(), "primary")]));
}), { once: true });
