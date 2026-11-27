"""Regulatory report templates: an executive brief, the NCA incident notification and closure report, and the SAMA
formal cyber incident report (control 3.3.15 fields a to k), each in Arabic or English.

They read the same frozen snapshot as the investigation report and only arrange it: the case, its milestones,
assets, indicators, containment, corrective actions, root causes, the compliance record (regulators, impacted
controls, recorded steps and deadlines) and the impact figures the team entered. A field the case does not hold is
printed as not recorded, never inferred. The SHA-256 of the canonical snapshot closes every report so a reader can
check it against SOCify.
"""

from typing import Any

from .timeutils import parse_timestamp

TEMPLATES = ("investigation", "executive_brief", "nca_notification", "sama_formal")
LANGUAGES = ("ar", "en")

SEVERITY = {"critical": ("حرجة", "Critical"), "high": ("عالية", "High"), "medium": ("متوسطة", "Medium"), "low": ("منخفضة", "Low")}
STATUS = {
    "pending": ("بانتظار", "Pending"),
    "open": ("مفتوح", "Open"),
    "in_progress": ("قيد التنفيذ", "In progress"),
    "completed": ("مكتمل", "Completed"),
    "validated": ("مكتمل ومتحقق منه", "Completed and validated"),
    "planned": ("مخطط", "Planned"),
    "succeeded": ("نُفذ", "Done"),
    "failed": ("فشل", "Failed"),
    "pending_approval": ("بانتظار الاعتماد", "Awaiting approval"),
    "approved": ("معتمد", "Approved"),
    "executing": ("قيد التنفيذ", "Running"),
    "rejected": ("مرفوض", "Rejected"),
    "cancelled": ("ملغى", "Cancelled"),
    "rolling_back": ("قيد التراجع", "Rolling back"),
    "rolled_back": ("تم التراجع", "Rolled back"),
    "rollback_failed": ("فشل التراجع", "Rollback failed"),
}
CONTAINMENT = {
    "isolate_host": ("عزل جهاز", "Isolate device"),
    "disable_user_and_revoke_sessions": ("تعطيل حساب وإلغاء جلساته", "Disable account and revoke sessions"),
    "block_indicator": ("حظر مؤشر", "Block indicator"),
    "quarantine_artifact": ("حجر ملف", "Quarantine file"),
}
GATE_TITLES = {
    "nca_initial_notification": ("إبلاغ الهيئة", "NCA notified"),
    "nca_detailed_report": ("التقرير التفصيلي للهيئة", "Detailed report to the NCA"),
    "nca_closure_report": ("تقرير الإغلاق للهيئة", "Closure report to the NCA"),
    "nca_haseen_reference": ("الرقم المرجعي في منصة حصين", "Haseen portal reference"),
    "nca_ioc_sharing": ("مشاركة مؤشرات الاختراق مع الهيئة", "IoC sharing with the NCA"),
    "sama_it_risk_notified": ("إبلاغ الإشراف على مخاطر التقنية", "SAMA IT Risk Supervision informed"),
    "sama_formal_report": ("التقرير الرسمي للبنك المركزي", "Formal report to SAMA"),
    "sama_closure_report": ("تقرير الإغلاق للبنك المركزي", "Closure report to SAMA"),
    "sama_media_no_objection": ("عدم الممانعة قبل التواصل الإعلامي", "Media no-objection"),
}
CHOICES = {
    "not_shared": ("لم تُشارك", "Not shared"),
    "shared": ("شوركت", "Shared"),
    "not_applicable": ("لا تنطبق", "Not applicable"),
    "not_needed": ("لا يلزم تواصل إعلامي", "No media contact needed"),
    "requested": ("طُلبت", "Requested"),
    "granted": ("مُنحت", "Granted"),
    "refused": ("رُفضت", "Refused"),
}
STEPS = {
    "initial": ("الإشعار الأولي", "Initial notification"),
    "report": ("التقرير التفصيلي", "Detailed report"),
    "closure": ("تقرير الإغلاق", "Closure report"),
}
DEADLINE_STATUS = {
    "running": ("يجري العد", "Running"),
    "due_soon": ("يقترب الموعد", "Due soon"),
    "overdue": ("تجاوز الموعد", "Overdue"),
    "met": ("أُنجز في الموعد", "Done on time"),
    "met_late": ("أُنجز بعد الموعد", "Done late"),
    "not_configured": ("لم تحدد المهلة", "No deadline set"),
    "not_required": ("غير مطلوب لهذه الخطورة", "Not required at this severity"),
    "missed": ("فات الموعد", "Missed"),
    "open": ("مفتوح", "Open"),
}
CASE_STATUS = {
    "new": ("جديدة", "New"), "open": ("مفتوحة", "Open"), "triaged": ("مفروزة", "Triaged"), "investigating": ("قيد التحقيق", "Investigating"),
    "escalated": ("مصعّدة", "Escalated"), "contained": ("محتواة", "Contained"), "remediated": ("معالجة", "Remediated"), "recovered": ("متعافية", "Recovered"),
    "closed": ("مغلقة", "Closed"), "reopened": ("أعيد فتحها", "Reopened"), "false_positive": ("إنذار كاذب", "False positive"), "cancelled": ("ملغاة", "Cancelled"),
}  # fmt: skip
CLASSIFICATION = {"internal": ("داخلي", "Internal"), "confidential": ("سري", "Confidential"), "restricted": ("مقيد", "Restricted")}
OUTCOME = {"successful": ("ناجح", "Successful"), "blocked": ("محجوب", "Blocked"), "partial": ("جزئي", "Partial"), "unknown": ("غير معروف", "Unknown")}
ROLE = {
    "suspected_attacker": ("مشتبه بأنه للمهاجم", "Suspected attacker"), "defender": ("دفاعي", "Defender"), "affected": ("متأثر", "Affected"),
    "intermediary": ("وسيط", "Intermediary"), "unknown": ("غير معروف", "Unknown"),
}  # fmt: skip
IMPORTANCE = {**SEVERITY, "unknown": ("غير مسجلة", "Not recorded")}
INDICATOR_CLASS = {"observable": ("قيمة مرصودة", "Observable"), "ioc": ("مؤشر اختراق", "IoC")}
# Asset types, phases and root-cause categories with the interface's own Arabic labels.
ASSET_TYPE = {
    "web_server": ("خادم ويب", "Web server"), "application_server": ("خادم تطبيق", "Application server"), "database": ("قاعدة بيانات", "Database"),
    "workstation": ("جهاز مستخدم", "Workstation"), "router": ("راوتر", "Router"), "switch": ("محول شبكة", "Switch"), "firewall": ("جدار ناري", "Firewall"),
    "security_appliance": ("جهاز أمني", "Security appliance"), "container": ("حاوية", "Container"), "cloud_asset": ("أصل سحابي", "Cloud asset"),
    "identity_provider": ("مزود الهوية", "Identity provider"), "email_gateway": ("بوابة البريد", "Email gateway"), "mobile_device": ("جهاز محمول", "Mobile device"),
    "storage": ("نظام تخزين", "Storage"), "virtual_machine": ("آلة افتراضية", "Virtual machine"), "industrial_device": ("جهاز صناعي", "Industrial device"),
    "other": ("أخرى", "Other"), "unknown": ("غير معروف", "Unknown"),
}  # fmt: skip
PHASE = {
    "triage": ("الفرز", "Triage"), "analysis": ("التحليل", "Analysis"), "containment": ("الاحتواء", "Containment"), "eradication": ("الإزالة", "Eradication"),
    "recovery": ("التعافي", "Recovery"), "validation": ("التحقق من الفاعلية", "Validation"), "review": ("المراجعة", "Review"),
}  # fmt: skip
CAUSE = {
    "compromised_credentials": ("اعتماد مخترق", "Compromised credentials"), "misconfiguration": ("ضعف إعداد", "Misconfiguration"),
    "exploited_vulnerability": ("استغلال ثغرة", "Exploited vulnerability"), "phishing": ("تصيد أو هندسة اجتماعية", "Phishing or social engineering"),
    "excessive_privileges": ("صلاحيات زائدة", "Excessive privileges"), "monitoring_gap": ("فجوة مراقبة", "Monitoring gap"), "supply_chain": ("سلسلة توريد", "Supply chain"),
    "unpatched_software": ("برمجيات غير محدثة", "Unpatched software"), "weak_authentication": ("مصادقة ضعيفة", "Weak authentication"),
    "insecure_remote_access": ("وصول بعيد غير آمن", "Insecure remote access"), "insufficient_segmentation": ("تقسيم شبكي غير كاف", "Insufficient segmentation"),
    "data_exposure": ("انكشاف بيانات", "Data exposure"), "process_gap": ("فجوة في الإجراءات", "Process gap"), "unknown": ("غير معروف", "Unknown"), "other": ("أخرى", "Other"),
}  # fmt: skip

TITLES = {
    "executive_brief": ("موجز تنفيذي للحادثة", "Executive incident brief"),
    "nca_notification": ("تقرير إبلاغ الهيئة الوطنية للأمن السيبراني وإغلاق الحادثة", "NCA incident notification and closure report"),
    "sama_formal": ("التقرير الرسمي لحادثة الأمن السيبراني إلى البنك المركزي السعودي", "SAMA formal cyber incident report"),
}


def title(template: str, language: str) -> str:
    return TITLES[template][0 if language == "ar" else 1]


def _choose(language: str):
    def pick(pair: tuple[str, str]) -> str:
        return pair[0] if language == "ar" else pair[1]

    return pick


def when(value: Any) -> Any:
    """A recorded time as YYYY-MM-DD HH:MM UTC; the snapshot keeps the exact value."""
    if not isinstance(value, str) or len(value) < 16:
        return value
    try:
        return parse_timestamp(value).strftime("%Y-%m-%d %H:%M UTC")
    except ValueError:
        return value


def _records(payload: dict[str, Any], kind: str) -> list[dict[str, Any]]:
    return [record.get("payload", {}) for record in payload.get("records", {}).get(kind, [])]


def sections(payload: dict[str, Any]) -> list[tuple[str, Any]]:
    """The ordered sections of a regulatory template, with labels already in the report's language."""
    language = payload.get("language", "ar")
    pick = _choose(language)
    missing = pick(("غير مسجل", "Not recorded"))
    case = payload["case"]
    milestones = (payload.get("metrics") or {}).get("milestones") or {}
    compliance = payload.get("compliance") or {}
    figures = compliance.get("figures") or {}
    gates = compliance.get("gates") or {}

    def value(item: Any) -> Any:
        return missing if item in (None, "", []) else item

    def name() -> str:
        return (case.get("title_en") or case["title"]) if language == "en" else case["title"]

    def severity() -> str:
        return pick(SEVERITY.get(case.get("severity"), (str(case.get("severity")), str(case.get("severity")))))

    def gate(key: str) -> str:
        entry = gates.get(key)
        if not entry:
            return missing
        shown = pick(CHOICES[entry["value"]]) if entry.get("value") in CHOICES else entry.get("value") or pick(("تم", "Done"))
        return f"{shown} | {when(entry['occurred_at'])}"

    def enum(table: dict[str, tuple[str, str]], item: Any) -> str:
        return pick(table[item]) if item in table else value(item)

    def joined(*parts: Any) -> str:
        return " | ".join(str(part) for part in parts if part not in (None, "", missing)) or missing

    # Each list is one line per item, keyed by its name, so a report reads as a register rather than nested records.
    def assets() -> dict[str, str] | str:
        items = {
            str(item.get("name")): joined(
                enum(ASSET_TYPE, item.get("type")), enum(ROLE, item.get("role")), enum(IMPORTANCE, item.get("importance") or "unknown"), item.get("owner")
            )
            for item in _records(payload, "asset")
        }
        return items or missing

    def indicators() -> dict[str, str] | str:
        items = {
            str(item.get("value")): joined(
                item.get("type"),
                enum(INDICATOR_CLASS, item.get("classification")),
                f"{item['confidence']}%" if item.get("confidence") is not None else None,
                item.get("source"),
            )
            for item in _records(payload, "indicator")
        }
        return items or missing

    def containment() -> dict[str, str] | str:
        items = {}
        for item in payload.get("containment") or []:
            label = f"{pick(CONTAINMENT.get(item['action'], (item['action'], item['action'])))}: {item['target_value']}"
            items[label] = joined(
                pick(STATUS.get(item["state"], (item["state"], item["state"]))),
                when(item.get("executed_at")),
                pick(("محاكاة", "Simulation")) if item.get("dry_run") else None,
            )
        for item in _records(payload, "response"):
            status = item.get("status")
            items[str(item.get("title"))] = joined(
                enum(PHASE, item.get("phase")), pick(STATUS.get(str(status), (str(status), str(status)))), when(item.get("performed_at"))
            )
        return items or missing

    def corrective(states: set[str] | None = None) -> dict[str, str] | str:
        items = {}
        for item in _records(payload, "corrective"):
            if states is not None and item.get("status") not in states:
                continue
            status = item.get("status")
            items[str(item.get("title"))] = joined(pick(STATUS.get(str(status), (str(status), str(status)))), when(item.get("due_at")))
        return items or missing

    def causes() -> dict[str, str] | str:
        items = {
            enum(CAUSE, item.get("category")): joined(item.get("conclusion"), f"{item['confidence']}%" if item.get("confidence") is not None else None)
            for item in _records(payload, "root_cause")
        }
        return items or missing

    def controls(authority: str | None) -> dict[str, str] | str:
        items = {}
        for item in compliance.get("controls") or []:
            if authority is not None and item.get("authority") != authority:
                continue
            text = item.get("text") or item.get("name") or {}
            items[f"{item['code']} {item['id']}"] = text.get(language) or text.get("ar") or missing
        return items or missing

    def deadlines(regulator: str | None = None) -> dict[str, str] | str:
        items = {}
        for item in compliance.get("deadlines") or []:
            if regulator is not None and item["regulator"] != regulator:
                continue
            due, done = when(item.get("due_at")), when(item.get("done_at"))
            items[f"{pick(STEPS[item['step']])} ({item['regulator'].upper()})"] = joined(
                pick(DEADLINE_STATUS.get(item["status"], (item["status"], item["status"]))),
                f"{pick(('الموعد', 'Due'))} {due}" if due else None,
                f"{pick(('أُنجز', 'Done'))} {done}" if done else None,
            )
        return items or missing

    summary = {
        pick(("الحادثة", "Incident")): name(),
        pick(("المرجع", "Reference")): case["reference"],
        pick(("الخطورة", "Severity")): severity(),
        pick(("الحالة", "Status")): enum(CASE_STATUS, case.get("status")),
        pick(("وقت الاكتشاف", "Detected")): value(when(compliance.get("clock_started_at") or milestones.get("detection"))),
    }
    template = payload.get("template")
    if template == "executive_brief":
        assessment = payload.get("investigation_assessment") or {}
        return [
            (pick(("ملخص الحادثة", "Incident summary")), summary),
            (
                pick(("ما حدث", "What happened")),
                {pick(("الخلاصة", "Summary")): value(assessment.get("executive_note") or (payload.get("context") or {}).get("objective"))},
            ),
            (pick(("السبب الجذري", "Root cause")), causes()),
            (
                pick(("الأثر", "Impact")),
                {
                    pick(("وصف الأثر", "Impact")): value(figures.get("impact")),
                    pick(("العملاء المتأثرون", "Customers impacted")): value(figures.get("customers_impacted")),
                    pick(("التكلفة التقديرية", "Estimated cost")): _money(figures.get("estimated_cost"), figures.get("currency"), missing),
                    pick(("الأصول المتأثرة", "Assets affected")): len(_records(payload, "asset")),
                },
            ),
            (pick(("ما نُفذ", "Actions taken")), containment()),
            (pick(("الموقف التنظيمي", "Regulatory status")), deadlines()),
            (pick(("الخطوات التالية", "Next steps")), corrective({"open", "in_progress"})),
        ]
    if template == "nca_notification":
        timeline = {
            pick(("أقدم نشاط مثبت", "Earliest evidenced activity")): value(when(milestones.get("first_evidenced_activity"))),
            pick(("الاكتشاف", "Detection")): value(when(compliance.get("clock_started_at") or milestones.get("detection"))),
            pick(("الاحتواء", "Containment")): value(when(milestones.get("containment"))),
            pick(("التعافي", "Recovery")): value(when(milestones.get("recovery"))),
            pick(("الإغلاق", "Closure")): value(when(case.get("closed_at"))),
        }
        return [
            (
                pick(("التصنيف", "Classification")),
                {
                    **summary,
                    pick(("تصنيف المعلومات", "Information classification")): enum(CLASSIFICATION, (payload.get("context") or {}).get("classification")),
                    pick(("نتيجة الهجوم", "Attack outcome")): enum(OUTCOME, (payload.get("context") or {}).get("attack_outcome")),
                },
            ),
            (pick(("الخط الزمني", "Timeline")), timeline),
            (pick(("الأصول المتأثرة", "Affected assets")), assets()),
            (pick(("حزمة مؤشرات الاختراق", "IoC package")), indicators()),
            (pick(("الاحتواء والتعافي", "Containment and recovery")), containment()),
            (pick(("ضوابط الهيئة المتأثرة", "Impacted NCA controls")), controls("NCA")),
            (pick(("الإجراءات التصحيحية", "Corrective actions")), corrective()),
            (
                pick(("سجل الإبلاغ", "Reporting record")),
                {
                    pick(GATE_TITLES[key]): gate(key)
                    for key in ("nca_initial_notification", "nca_haseen_reference", "nca_ioc_sharing", "nca_detailed_report", "nca_closure_report")
                },
            ),
            (pick(("المهل", "Deadlines")), deadlines("nca")),
        ]
    if template == "sama_formal":
        fields = {field: pick(names) for field, names in SAMA_FIELDS.items()}
        classification = {"critical": ("عالية", "High"), "high": ("عالية", "High"), "medium": ("متوسطة", "Medium")}.get(case.get("severity"))
        performed = corrective({"completed", "validated"})
        planned = corrective({"open", "in_progress"})
        return [
            (fields["a"], name()),
            (fields["b"], pick(classification) if classification else pick(("دون حد الإبلاغ (منخفضة)", "Below the reporting threshold (low)"))),
            (fields["c"], value(when(milestones.get("first_evidenced_activity")))),
            (fields["d"], value(when(compliance.get("clock_started_at") or milestones.get("detection")))),
            (fields["e"], assets()),
            (
                fields["f"],
                {
                    pick(("الهدف والنطاق", "Objective and scope")): value((payload.get("context") or {}).get("objective")),
                    pick(("نقاط الدخول", "Footholds")): [item.get("title") for item in _records(payload, "foothold")] or missing,
                    pick(("الإجراءات", "Actions")): containment(),
                },
            ),
            (fields["g"], causes()),
            (fields["h"], {pick(("المنفذة", "Performed")): performed, pick(("المخطط لها", "Planned")): planned}),
            (
                fields["i"],
                {
                    pick(("الوصف", "Description")): value(figures.get("impact")),
                    pick(("العملاء المتأثرون", "Customers impacted")): value(figures.get("customers_impacted")),
                },
            ),
            (fields["j"], _money(figures.get("estimated_cost"), figures.get("currency"), missing)),
            (fields["k"], _money(figures.get("corrective_cost"), figures.get("currency"), missing)),
            (
                pick(("الإبلاغ وعدم الممانعة", "Notification and media clearance")),
                {pick(GATE_TITLES[key]): gate(key) for key in ("sama_it_risk_notified", "sama_media_no_objection", "sama_formal_report")},
            ),
            (pick(("المهل", "Deadlines")), deadlines("sama")),
        ]
    raise ValueError("unknown report template")


def _money(amount: Any, currency: Any, missing: str) -> str:
    if amount is None:
        return missing
    return f"{amount:,.2f} {currency or ''}".strip()


SAMA_FIELDS = {
    "a": ("(أ) عنوان الحادثة", "(a) Title of the incident"),
    "b": ("(ب) تصنيف الحادثة", "(b) Classification of the incident"),
    "c": ("(ج) تاريخ ووقت وقوع الحادثة", "(c) Date and time the incident occurred"),
    "d": ("(د) تاريخ ووقت اكتشاف الحادثة", "(d) Date and time the incident was detected"),
    "e": ("(هـ) الأصول المعلوماتية المتأثرة", "(e) Information assets involved"),
    "f": ("(و) التفاصيل الفنية", "(f) Technical details"),
    "g": ("(ز) تحليل السبب الجذري", "(g) Root-cause analysis"),
    "h": ("(ح) الإجراءات التصحيحية المنفذة والمخطط لها", "(h) Corrective activities performed and planned"),
    "i": ("(ط) وصف الأثر وعدد العملاء المتأثرين", "(i) Impact, including customers impacted"),
    "j": ("(ي) إجمالي التكلفة التقديرية للحادثة", "(j) Total estimated cost of the incident"),
    "k": ("(ك) التكلفة التقديرية للإجراءات التصحيحية", "(k) Estimated cost of corrective actions"),
}
