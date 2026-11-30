import base64
import hashlib
import html
import io
import re
import unicodedata
from functools import lru_cache
from pathlib import Path

from .autopsy_domain import canonical

# Imported here, not on first use: the isolated renderer loads this module before it blocks file access.
from .regulatory_reports import document as regulatory_document
from .regulatory_reports import sections as regulatory_sections
from .regulatory_reports import title as template_title
from .report_brand import design_tokens, png_logo, print_font_files, report_fonts, report_style
from .report_docx import (
    add_report_run,
    append_rows,
    cell_xml,
    configure_style,
    embed_report_fonts,
    is_arabic,
    paragraph_xml,
    row_xml,
    run_xml,
    set_direction,
)
from .roles import BY_SLUG, ROLES
from .task_titles import TITLES, task_title

FORMATS = {
    "json": "application/json",
    "html": "text/html",
    "md": "text/markdown",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "pdf": "application/pdf",
}
LABELS = {
    "payload": "تفاصيل التحقيق",
    "notes": "ملاحظات التحقيق",
    "body": "الملاحظة أو القرار",
    "five_whys": "أسئلة السبب الجذري",
    "prepared_by": "أعدّه العضو",
    "manager_decision": "قرار المدير",
    "manager_comment": "تعليق المدير",
    "acknowledged_by": "اعتمده العضو",
    "acknowledged_at": "وقت الاعتماد",
    "logon_events": "تسجيل الدخول",
    "outcome": "النتيجة",
    "windows_event_id": "معرف حدث Windows",
    "account_domain": "نطاق الحساب",
    "logon_type": "نوع الدخول",
    "logon_type_code": "رمز نوع الدخول",
    "authentication_package": "آلية المصادقة",
    "logon_id": "معرف جلسة الدخول",
    "source_workstation": "جهاز المصدر",
    "logon_status": "رمز الحالة",
    "logon_substatus": "رمز الحالة الفرعي",
    "network_alerts": "تنبيهات الشبكة",
    "ids_rule": "معرف قاعدة الرصد",
    "ids_priority": "أولوية الرصد",
    "ids_classification": "تصنيف التنبيه",
    "ids_signature": "وصف التنبيه",
    "packet_number": "رقم الحزمة",
    "source_timestamp": "توقيت المصدر",
    "source_type": "نوع المصدر",
    "source_port": "منفذ المصدر",
    "source_ip": "عنوان المصدر",
    "destination_ip": "عنوان الوجهة",
    "source_ports": "منافذ المصدر",
    "event_ids": "معرفات السجلات المرتبطة",
    "hostname": "الجهاز",
    "username": "الحساب",
    "content_inspection": "فحص المحتوى والترميزات",
    "network_analysis": "تحليل الشبكة",
    "endpoint_results": "نتائج الأجهزة",
    "runtime_events": "أمن الأنظمة والحاويات",
    "runtime_rule": "قاعدة الرصد",
    "runtime_priority": "أولوية الرصد",
    "runtime_source": "مصدر الحدث",
    "sensor_hostname": "حساس الجمع",
    "container_id": "معرف الحاوية",
    "container_name": "الحاوية",
    "container_image": "صورة الحاوية",
    "container_image_tag": "وسم الصورة",
    "kubernetes_namespace": "نطاق الحاويات",
    "kubernetes_pod": "مجموعة الحاويات",
    "kubernetes_node": "عقدة التشغيل",
    "process_name": "العملية",
    "parent_process": "العملية الأم",
    "process_id": "معرف العملية",
    "parent_process_id": "معرف العملية الأم",
    "process_path": "مسار العملية",
    "command_line": "سطر الأوامر",
    "file_path": "مسار الملف",
    "connection_count": "عدد الاتصالات",
    "periodic_count": "الاتصالات الدورية",
    "pair_count": "أزواج الاتصال",
    "median_interval_seconds": "وسيط الفاصل بالثواني",
    "interval_mad_seconds": "الانحراف المطلق الوسيط بالثواني",
    "regularity_percent": "انتظام الفواصل %",
    "periodic": "اتصال دوري",
    "bytes_sent": "البايتات المرسلة",
    "bytes_received": "البايتات المستقبلة",
    "timed_connections": "الاتصالات ذات الوقت المعروف",
    "items": "النتائج",
    "event_count": "عدد السجلات",
    "destination_port": "منفذ الوجهة",
    "protocol": "البروتوكول",
    "first_seen": "أول اتصال",
    "last_seen": "آخر اتصال",
    "events_truncated": "روابط الأدلة مقتصرة على أول 50 سجلًا",
    "names": "النطاقات",
    "byte_measurements": "الاتصالات ذات قياس حجم",
    "longest_connection_seconds": "أطول اتصال بالثواني",
    "action": "الإجراء",
    "query": "الاستعلام",
    "columns": "الحقول",
    "event_id": "معرف السجل",
    "raw_hash": "بصمة السجل",
    "engine": "محرك الفحص",
    "findings": "النتائج",
    "decoded": "النصوص المفكوكة",
    "kind": "النوع",
    "field": "الحقل",
    "offset": "إزاحة الأحرف",
    "length": "عدد الأحرف",
    "layer": "الطبقة",
    "layers": "الطبقات",
    "depth": "رقم الطبقة",
    "encoding": "الترميز",
    "text": "النص",
    "value": "القيمة",
    "truncated": "تجاوز حد الفحص",
    "depth_limit_reached": "بلوغ حد الطبقات",
    "decoded_threat_count": "مطابقات أنماط التهديد بعد فك الترميز",
    "entry_type": "نوع عنصر الخط الزمني",
    "time_basis": "أساس التوقيت",
    "actor_id": "معرف المسجل",
    "key": "مرجع العنصر",
    "decision": "القرار الموثق",
    "task_id": "المهمة المرتبطة",
    "scope": "نطاق الفحص وحدود الاستنتاج",
    "counts_by_assessment": "تقييم أصول النطاق",
    "asset_records": "عدد الأصول الموثقة",
    "confirmed": "متأثر مؤكد",
    "suspected": "مشتبه",
    "checked_clear": "فُحص ضمن نطاق موثق",
    "unexamined": "لم يُفحص",
    "undetermined": "غير محسوم",
    "excluded_observations": "الملاحظات المستبعدة من تحديد أقدم نشاط",
    "earliest_retained_observation": "أقدم ملاحظة محفوظة مدعومة بدليل",
    "counts": "موجز الأدلة المتاحة",
    "normalized_logs": "السجلات المطبعّة",
    "historical_normalized_logs": "السجلات المرتبطة تاريخيًا",
    "status_at_preparation": "حالة القضية عند إعداد النسخة",
    "created_at": "وقت الإنشاء",
    "closed_at": "وقت الإغلاق",
    "updated_at": "آخر تعديل",
    "priority": "الأولوية",
    "severity": "درجة الخطورة",
    "version": "الإصدار",
    "name": "الاسم",
    "role": "الدور",
    "responsibility": "المسؤولية",
    "user_id": "معرف العضو",
    "created_by": "معرف المؤلف",
    "updated_by": "معرف آخر محرر",
    "created_by_name": "المؤلف",
    "updated_by_name": "آخر محرر",
    "first_response_delay_seconds": "المدة حتى أول استجابة بالثواني",
    "closure_delay_seconds": "المدة من الرصد حتى الإغلاق بالثواني",
    "first_response": "وقت أول استجابة مثبتة",
    "milestones": "مراحل الاستجابة",
    "added_by": "أضافه العضو",
    "added_at": "وقت حفظ الدليل",
    "id": "المعرف",
    "basis": "أساس حساب القياسات وحدودها",
    "first_evidenced_activity": "أقدم نشاط مثبت بالدليل",
    "detection": "وقت الرصد المثبت",
    "acknowledgement": "وقت إقرار الاستلام",
    "containment": "وقت الاحتواء المثبت",
    "recovery": "وقت التعافي المثبت",
    "detection_delay_seconds": "المدة حتى الرصد بالثواني",
    "acknowledgement_delay_seconds": "المدة حتى الإقرار بالثواني",
    "containment_delay_seconds": "المدة حتى الاحتواء بالثواني",
    "recovery_delay_seconds": "المدة حتى التعافي بالثواني",
    "missing_or_inconsistent_times": "الأوقات الناقصة أو غير المتسقة",
    "issues": "ملاحظات القياس",
    "evidence_type": "نوع الدليل",
    "source": "المصدر",
    "confidence": "الثقة",
    "details": "تفاصيل التحقيق",
    "legal_hold": "الحجز القانوني",
    "retention_until": "الاحتفاظ حتى",
    "format": "الصيغة",
    "original_filename": "اسم الأصل",
    "parser_version": "إصدار المحلل",
    "accepted": "السجلات المقبولة",
    "rejected": "السجلات المرفوضة",
    "head_sha256": "بصمة رأس سلسلة الحيازة",
    "entries": "عدد حركات الحيازة",
    "summary": "الملخص التنفيذي",
    "case": "بيانات القضية ونطاق التحقيق",
    "context": "الهدف وقرار التنبيه ونتيجة الهجوم",
    "metrics": "قياسات مراحل الاستجابة",
    "members": "المسؤوليات",
    "asset": "الأصول ونطاق الأثر",
    "indicator": "المؤشرات المرصودة والمثبتة",
    "timeline": "الخط الزمني والتعليقات",
    "hypothesis": "الفرضيات والأدلة",
    "foothold": "أقدم نقطة اختراق مثبتة وحدود الاستنتاج",
    "root_cause": "الأسباب الجذرية و5 Whys",
    "playbook": "كتيبات الاستجابة ونتائج الخطوات",
    "response": "الاستجابة والاحتواء والتحقق",
    "escalation": "سجل التصعيد والاستلام والاستجابة",
    "war_room": "قرارات غرفة التحقيق المشتركة",
    "corrective": "التوصيات والإجراءات التصحيحية",
    "reputation": "نتائج السمعة المستوردة يدويًا",
    "analysis": "التحليل المحلي",
    "alerts": "التنبيهات",
    "tasks": "المهام",
    "evidence": "فهرس الأدلة وبصماتها",
    "imports": "الأصول المستوردة وإصدارات المعالجة",
    "custody": "سلامة سلسلة الحيازة",
    "history": "تاريخ حالات القضية",
    "limitations": "حدود التقرير والتحليل",
    "title": "العنوان",
    "title_en": "العنوان بالإنجليزية",
    "reason": "السبب",
    "objective": "الهدف",
    "status": "الحالة",
    "classification": "تصنيف السرية",
    "attack_outcome": "نتيجة الهجوم",
    "alert_verdict": "قرار التنبيه",
    "sha256": "بصمة SHA-256",
    "source_version": "إصدار القضية",
    "generated_at": "وقت إعداد النسخة",
    "evidence_id": "مرجع الدليل",
    "performed_at": "وقت التنفيذ",
    "performed_by": "من نفذ الإجراء",
    "conclusion": "الاستنتاج",
    "limitations_text": "حدود الاستنتاج",
    "event_time": "وقت الحدث",
    "question": "السؤال",
    "answer": "الإجابة",
    "reference": "مرجع القضية",
    "revision": "إصدار التقرير",
    "profile": "سياسة مشاركة التقرير",
    "integrity_valid": "سلامة السلسلة عند إعداد التقرير",
}
ENUM_LABELS = {
    "interactive": "دخول تفاعلي",
    "network_logon": "دخول عبر الشبكة",
    "batch_logon": "دخول مهمة مجدولة",
    "service_logon": "دخول خدمة",
    "unlock_logon": "فتح القفل",
    "network_cleartext": "مصادقة شبكة بكلمة مرور غير مجزأة",
    "new_credentials": "بيانات اعتماد جديدة",
    "remote_interactive": "دخول تفاعلي عن بُعد",
    "cached_interactive": "دخول تفاعلي ببيانات مخزنة",
    "cached_remote_interactive": "دخول بعيد ببيانات مخزنة",
    "cached_unlock": "فتح القفل ببيانات مخزنة",
    "would_drop": "كان سيُحظر (would_drop)",
    "drop": "أُسقطت الحزمة (drop)",
    "credential_assignment": "بيانات اعتماد مكشوفة",
    "bearer_token": "رمز وصول مكشوف",
    "private_key": "مفتاح خاص مكشوف",
    "payment_card": "رقم بطاقة",
    "iban": "IBAN",
    "log": "سجل مصدر",
    "record": "سجل تحقيق أو إجراء",
    "note": "ملاحظة تحقيق",
    "documentation_time": "وقت التوثيق؛ ليس وقت وقوع الهجوم",
    "reported_action_time": "وقت إجراء مسجل بواسطة المنفذ",
    "investigator_observation_time": "وقت ملاحظة أدخله المحقق",
    "hypothesis_time": "توقيت فرضية غير مؤكدة",
    "escalation_time": "وقت إحالة داخل الفريق؛ ليس وقت وقوع الهجوم",
    "source": "وقت مسجل في المصدر",
    "source_year_and_zone_declared": "وقت المصدر مع سنة ومنطقة زمنية معلنتين",
    "source_year_assumed_not_verified": "سنة المصدر مفترضة وغير متحققة",
    "ingestion_fallback_not_observed_time": "وقت استيراد بديل؛ لا يثبت وقت الحدث",
    "new": "مسودة",
    "open": "مفتوحة",
    "investigating": "قيد التحقيق",
    "triaged": "تم الفرز",
    "escalated": "مصعّدة",
    "contained": "تم الاحتواء",
    "remediated": "تمت المعالجة",
    "recovered": "تم التعافي",
    "resolved": "تم الحل",
    "cancelled": "ملغاة",
    "awaiting_review": "بانتظار المراجعة",
    "closed": "مغلقة",
    "reopened": "أعيد فتحها",
    "successful": "ناجح",
    "success": "ناجح",
    "failed": "فشل",
    "blocked": "محجوب أو فاشل",
    "partial": "نجاح جزئي",
    "unknown": "غير معروف",
    "undetermined": "غير محسوم",
    "malicious": "خبيث",
    "benign": "حميد",
    "false_positive": "إيجابي كاذب",
    "internal": "داخلي",
    "confidential": "سري",
    "restricted": "مقيد",
    "critical": "حرجة",
    "high": "عالية",
    "medium": "متوسطة",
    "low": "منخفضة",
    "owner": "مسؤول القضية",
    "previous_shift": "المناوبة السابقة",
    "monitoring": "المراقبة",
    # Roles read as their SCyWF job titles (socify.roles); escalation levels, case responsibilities and playbook step
    # roles name the role that holds them.
    **{role.slug: role.title_ar for role in ROLES},
    "l1": BY_SLUG["l1_analyst"].title_ar,
    "l2": BY_SLUG["l2_responder"].title_ar,
    "investigation": BY_SLUG["investigator"].title_ar,
    "management": BY_SLUG["soc_manager"].title_ar,
    "manager": BY_SLUG["soc_manager"].title_ar,
}


def display(value) -> str:
    text = str(value) if value is not None else "غير مسجل"
    return re.sub("[\u202a-\u202e\u2066-\u2069]", lambda match: f"\\u{ord(match[0]):04x}", text)


INTERNAL_FIELDS = {"schema", "revision", "version", "source_version", "parser_version", "system_key", "display_title"}


def lines(value, depth=0):
    if isinstance(value, dict):
        for key, item in value.items():
            if key in INTERNAL_FIELDS:
                continue
            if isinstance(item, list) and all(not isinstance(cell, (dict, list)) for cell in item):
                yield depth, f"{LABELS.get(key, key)}: " + ("، ".join(display(cell) for cell in item) if item else "—")
            elif isinstance(item, (dict, list)):
                yield depth, "عناصر الخط الزمني" if key == "entries" and isinstance(item, list) else LABELS.get(key, key)
                yield from lines(item, depth + 1)
            else:
                value = "غير قابل للحساب" if item is None and key.endswith("_seconds") else display(item)
                if key in {
                    "status",
                    "status_at_preparation",
                    "severity",
                    "priority",
                    "classification",
                    "attack_outcome",
                    "alert_verdict",
                    "role",
                    "responsibility",
                    "from_level",
                    "to_level",
                    "time_basis",
                    "entry_type",
                    "kind",
                    "action",
                    "logon_type",
                    "outcome",
                } and isinstance(item, str):
                    value = ENUM_LABELS.get(item, item)
                yield depth, f"{LABELS.get(key, key)}: {value}"
    elif isinstance(value, list):
        if not value:
            yield depth, "لا توجد عناصر مسجلة"
        if all(not isinstance(item, (dict, list)) for item in value):
            if value:
                yield depth, "، ".join(display(item) for item in value)
        else:
            for item in value:
                if isinstance(item, dict):
                    yield depth, record_heading(item)
                    heading_key = record_heading_key(item)
                    item = {key: cell for key, cell in item.items() if key != heading_key}
                yield from lines(item, depth + 1)
    else:
        yield depth, display(value)


def network_report_content(value):
    """Retain engine and grouping identities in the snapshot, not the reader's tables."""
    return {
        key: [{field: cell for field, cell in item.items() if field != "key"} for item in entry] if key == "items" else entry
        for key, entry in value.items()
        if key != "engine"
    }


def record_heading_key(item):
    for key in ("event_id", "reference", "title", "name", "question", "original_filename", "id"):
        if item.get(key) not in (None, ""):
            return key
    return None


def record_heading(item):
    key = record_heading_key(item)
    if key:
        return f"{LABELS.get(key, key)}: {display(item[key])}"
    if item.get("source_ip") and item.get("destination_ip"):
        return f"{item['source_ip']} → {item['destination_ip']}"
    return "تفاصيل العنصر"


def report_table(value, *, localize=False):
    """Render structured evidence as labelled cells, never ordinal-only rows."""
    rows = []

    def row(label, cell, translate_value=False):
        label_copy = " data-ui-copy" if localize and label in LABELS.values() else ""
        value_copy = " data-ui-copy" if localize and translate_value else ""
        rows.append(
            f'<tr><th scope="row"{label_copy}>{html.escape(display(label))}</th><td><bdi dir="auto"{value_copy}>{html.escape(display(cell))}</bdi></td></tr>'
        )

    def group(label, record=None):
        content = html.escape(display(label))
        if localize:
            if record:
                key = record_heading_key(record)
                if key:
                    caption = html.escape(LABELS.get(key, key))
                    system_copy = " data-ui-copy" if key == "title" and TITLES.get(record.get("system_key"), (None, None))[1] == record[key] else ""
                    content = f'<span data-ui-copy>{caption}</span>: <bdi dir="auto"{system_copy}>{html.escape(display(record[key]))}</bdi>'
            elif label in LABELS.values() or label == "تفاصيل العنصر":
                content = f"<span data-ui-copy>{content}</span>"
        rows.append(f'<tr class="report-group"><th colspan="2">{content}</th></tr>')

    def walk(item, label="التفاصيل"):
        if isinstance(item, dict):
            for key, cell in item.items():
                if key in INTERNAL_FIELDS:
                    continue
                caption = LABELS.get(key) or str(key)
                if isinstance(cell, dict):
                    group(caption)
                    walk(cell, caption)
                elif isinstance(cell, list):
                    walk(cell, caption)
                else:
                    text = next(lines({key: cell}))[1][len(caption) + 2 :]
                    row(caption, text, cell is None or (text != display(cell) and text in ENUM_LABELS.values()))
        elif isinstance(item, list):
            if all(not isinstance(cell, (dict, list)) for cell in item):
                row(label, "، ".join(display(cell) for cell in item) if item else "—")
            else:
                for cell in item:
                    group(record_heading(cell) if isinstance(cell, dict) else label, cell if isinstance(cell, dict) else None)
                    if isinstance(cell, dict):
                        heading_key = record_heading_key(cell)
                        cell = {key: value for key, value in cell.items() if key != heading_key}
                    walk(cell, label)
        else:
            row(label, item)

    walk(value)
    copy = " data-ui-copy" if localize else ""
    return f'<table class="qa-table report-facts"><thead><tr><th{copy}>الحقل</th><th{copy}>القيمة</th></tr></thead><tbody>' + "".join(rows) + "</tbody></table>"


def section_content(section, value):
    """Translate generated decisions and diagnostics, never retained evidence text."""
    if section == "context":
        reasons = {
            "alert_review": "مراجعة تنبيه",
            "suspicious_activity": "نشاط مشتبه به",
            "threat_hunt": "صيد تهديد",
            "user_report": "بلاغ مستخدم",
            "forensic_review": "فحص أدلة رقمية",
            "other": "أخرى",
        }
        return {key: reasons.get(cell, cell) if key == "reason" and isinstance(cell, str) else cell for key, cell in value.items()}
    if section == "metrics" and isinstance(value.get("issues"), list):
        phases = {key: LABELS[key] for key in ("first_evidenced_activity", "detection", "acknowledgement", "containment", "recovery", "first_response")}
        phases["closure"] = LABELS["closed_at"]
        explanations = {
            "future timestamp": "طابع زمني مستقبلي؛ استُبعد من القياس",
            "missing or invalid timestamp": "الوقت مفقود أو غير صالح؛ لم تُحسب المدة",
            "negative interval excluded": "نهاية الفترة تسبق بدايتها؛ لم تُحسب المدة",
        }
        issues = []
        for issue in value["issues"]:
            phase, separator, explanation = issue.partition(": ") if isinstance(issue, str) else (None, None, None)
            issues.append(f"{phases[phase]}: {explanations[explanation]}" if separator and phase in phases and explanation in explanations else issue)
        return {**value, "issues": issues}
    return value


def sections(payload):
    if payload.get("template") not in (None, "investigation"):
        yield from regulatory_sections(payload)
        english = payload.get("language") == "en"
        digest = hashlib.sha256(canonical(payload).encode()).hexdigest()
        yield (
            ("Verification" if english else "التحقق"),
            {
                ("SHA-256 of the canonical snapshot" if english else "بصمة SHA-256 للنسخة المعيارية"): digest,
                ("How to verify" if english else "طريقة التحقق"): (
                    "Compare this value with the report record in SOCify; it covers the canonical JSON snapshot, not the PDF bytes."
                    if english
                    else "طابق هذه القيمة مع سجل التقرير في SOCify؛ تغطي نسخة JSON المعيارية لا بايتات PDF."
                ),
            },
        )
        return
    assessment = payload.get("investigation_assessment")
    if assessment:
        yield "قرارات التحقيق", {"status": assessment["status"], "updated_at": assessment["updated_at"], "prepared_by": assessment["prepared_by"]}
        for question in assessment["resolved_questions"]:
            yield question["question"], question["answer_label"]
        if assessment.get("executive_note"):
            yield "خلاصة المحقق", assessment["executive_note"]
        if assessment.get("manager_decision"):
            yield "مراجعة المدير", {key: assessment[key] for key in ("manager_decision", "manager_comment", "acknowledged_by", "acknowledged_at")}
    for key in ("summary", "case", "context", "metrics", "scope", "members", "alerts"):
        if payload.get(key):
            yield LABELS[key], section_content(key, payload[key])
    for kind in (
        "asset",
        "indicator",
        "timeline",
        "hypothesis",
        "foothold",
        "root_cause",
        "playbook",
        "response",
        "escalation",
        "war_room",
        "reputation",
        "analysis",
        "corrective",
    ):
        records = payload.get("records", {}).get(kind, [])
        if records:
            yield (
                LABELS[kind],
                [
                    {**record.get("payload", {}), **{key: value for key, value in record.items() if key not in {"payload", "kind", "created_by", "updated_by"}}}
                    for record in records
                ],
            )
    for title, key in (
        ("فحص المحتوى والترميزات", "content_inspection"),
        ("تحليل الشبكة", "network_analysis"),
        ("نتائج الأجهزة", "endpoint_results"),
        ("أمن الأنظمة والحاويات", "runtime_events"),
        ("تنبيهات الشبكة", "network_alerts"),
        ("تسجيل الدخول", "logon_events"),
        ("الخط الزمني المشترك للأدلة والتحقيق والإجراءات", "chronology"),
        ("الإثراء المحلي ومصادر السمعة وإصداراتها", "observables"),
        ("مهلة الاستجابة وجمع الأدلة ومراجعة ما بعد الحادثة", "workflow"),
        ("توثيق MITRE ATT&CK وإصداره وأدلته", "techniques"),
        ("خط زمني للسجلات المختارة كأدلة وتوقيت مصادرها", "evidenced_timeline"),
        ("الملاحظات المشتركة الموروثة", "shared_notes"),
        ("نتائج الإغلاق الموروثة محفوظة بتاريخها", "legacy_closure"),
    ):
        if payload.get(key):
            yield title, network_report_content(payload[key]) if key == "network_analysis" else payload[key]
    for key in ("tasks", "evidence", "imports", "custody", "history", "limitations"):
        if payload.get(key):
            content = payload[key]
            if key == "tasks":
                content = [{**task, "title": task_title(task["title"], task.get("system_key"), "ar")} for task in content]
            yield LABELS[key], content


SEPARATOR_PREFIX = re.compile(r"[-\u2013\u2014|:;,]+ +")
SEPARATOR_SUFFIX = re.compile(r" +[-\u2013\u2014|:;,]+$")


def directional_fragments(text):
    """Isolate printable Latin runs without inserting controls into retained text."""
    start = 0
    while start < len(text):
        latin = " " <= text[start] <= "~"
        end = start + 1
        while end < len(text) and (" " <= text[end] <= "~") == latin:
            end += 1
        fragment = text[start:end]
        if latin and any(character.isalnum() for character in fragment):
            leading = len(fragment) - len(fragment.lstrip(" "))
            if start and fragment[leading:].startswith(": "):
                leading += 2
            # A separator between Arabic and Latin text (" - ", " | ", ": ") stays outside the isolated Latin run, so it
            # keeps its place between the two instead of travelling with the Latin text to the far side.
            separator = SEPARATOR_PREFIX.match(fragment, leading)
            if start and separator:
                leading = separator.end()
            trailing = len(fragment) - len(fragment.rstrip(" "))
            suffix = SEPARATOR_SUFFIX.search(fragment[: len(fragment) - trailing])
            if end < len(text) and suffix and suffix.start() > leading:
                trailing = len(fragment) - suffix.start()
            if leading:
                yield fragment[:leading], False
            yield fragment[leading : len(fragment) - trailing], True
            if trailing:
                yield fragment[-trailing:], False
        else:
            yield fragment, False
        start = end


def directional_html(text):
    return "".join(f'<bdi dir="ltr">{html.escape(fragment)}</bdi>' if latin else html.escape(fragment) for fragment, latin in directional_fragments(text))


def report_blocks(value):
    """Keep only bounded, short records together; long evidence stays splittable."""
    records = value if isinstance(value, list) and value and all(isinstance(item, dict) for item in value) else None
    for record in records or [None]:
        content_lines = list(lines([record] if record is not None else value))
        compact = record is not None and len(content_lines) <= 6 and sum(len(text) for _, text in content_lines) <= 900
        yield record, content_lines, compact


def integrity_reference(record, text):
    label, separator, value = text.partition(": ")
    if record is not None and separator and label == LABELS["sha256"] and len(value) == 64 and all(c in "0123456789abcdefABCDEF" for c in value):
        return record_heading(record)
    return None


# Bidi classes of a value that is right to left with no left-to-right character in it (Arabic letters and digits,
# marks, spaces and punctuation): in a right-to-left line such a value reads the same with or without an isolate.
RIGHT_TO_LEFT_ONLY = frozenset({"R", "AL", "AN", "NSM", "WS", "ON", "CS", "ET", "ES", "BN", "S"})


def value_html(text, rtl=False):
    """A line's value in one isolate. A value that is a single Latin run (an identifier, time, hash or URL) is one LTR
    isolate: wrapping it in an auto isolate as well rendered the same but doubled the inline boxes the PDF lays out. In
    a right-to-left document a purely right-to-left value needs no isolate at all."""
    if rtl and text and all(unicodedata.bidirectional(character) in RIGHT_TO_LEFT_ONLY for character in text):
        return html.escape(text)
    fragments = list(directional_fragments(text))
    if len(fragments) == 1 and fragments[0][1]:
        return f'<bdi dir="ltr">{html.escape(text)}</bdi>'
    return '<bdi dir="auto">' + "".join(f'<bdi dir="ltr">{html.escape(part)}</bdi>' if latin else html.escape(part) for part, latin in fragments) + "</bdi>"


def line_html(text, rtl=False):
    label, separator, value = text.partition(": ")
    if separator:
        return f"{directional_html(label)}: {value_html(value, rtl)}"
    return value_html(text, rtl)


LOGO_URL = re.compile(r"data:image/png;base64,[A-Za-z0-9+/]+={0,2}")
ACCENT = re.compile(r"#[0-9a-fA-F]{6}")


def brand_cover(payload, cover):
    """The team's name, logo, accent, header and footer on an HTML report; the cover unchanged when it set none."""
    brand = payload.get("brand")
    if not isinstance(brand, dict):
        return cover, ""
    name = html.escape(display(brand.get("display_name") or "SOCify"))
    logo = brand.get("logo")
    image = f'<img class="report-logo" src="{logo}" alt="{name}">' if isinstance(logo, str) and LOGO_URL.fullmatch(logo) else ""
    cover = cover.replace(
        '<p class="report-wordmark" lang="en" dir="ltr">SOCify</p>',
        f'<div class="report-brand">{image}<p class="report-wordmark" dir="auto">{name}</p></div>',
        1,
    )
    accent = brand.get("accent")
    if isinstance(accent, str) and ACCENT.fullmatch(accent):
        cover = cover.replace('<header class="report-cover"', f'<header class="report-cover" style="border-inline-start:6pt solid {accent}"', 1)
    if brand.get("header"):
        cover = cover.replace("</header>", f'<p class="report-brand-header" dir="auto">{html.escape(display(brand["header"]))}</p></header>', 1)
    footer = f'<footer class="report-brand-footer" dir="auto">{html.escape(display(brand["footer"]))}</footer>' if brand.get("footer") else ""
    return cover, footer


REGULATORY_STYLE = (
    ".report-section{break-before:auto}.report-section h2{margin-block-start:12pt;font-size:13pt}.report-cover{padding:14pt 18pt;margin-block-end:10pt}"
    ".report-cover h1{font-size:17pt;margin-block-end:6pt}.report-cover p{margin-block-end:4pt}.report-wordmark{font-size:15pt}"
    ".report-logo{display:block;max-height:36pt;max-width:180pt;width:auto;margin-block-end:6pt}.report-brand-header{font-size:10pt}"
    ".report-type{font-size:11pt;margin:0 0 4pt}.report-text{margin:4pt 0 8pt;white-space:pre-wrap}.report-note{margin-block-end:4pt}"
    ".report-time{white-space:nowrap}"
    ".report-table{width:100%;table-layout:fixed;border-collapse:collapse;border:0.75pt solid var(--line);font-size:9.5pt;margin:6pt 0 10pt}"
    ".report-table th,.report-table td{border:0.75pt solid var(--line);padding:5pt 7pt;vertical-align:top;overflow-wrap:anywhere;line-height:1.5}"
    ".report-table thead th{background:var(--panel-2);color:var(--paper-text);font-weight:700}"
    ".report-table tbody th[scope=row]{background:var(--panel-2);color:var(--paper-text);font-weight:600}"
    ".report-table tr{break-inside:avoid}.report-table td bdi[dir=ltr]{direction:ltr;unicode-bidi:isolate;font-variant-numeric:tabular-nums}"
    ".report-verification{margin-block-start:18pt;padding:10pt 12pt;border:1pt solid var(--line);border-inline-start:4pt solid #1E3A8A;border-radius:4pt;break-inside:avoid}"
    ".report-verification h2{margin:0 0 4pt;padding:0;border:0;font-size:11pt}.report-verification p{margin:0 0 6pt;font-size:9.5pt;color:var(--paper-muted)}"
    ".report-verification code{display:block;direction:ltr;unicode-bidi:isolate;text-align:left;word-break:break-all;font-size:9.5pt;padding:6pt 8pt;"
    "border:0.75pt solid var(--line-soft);border-radius:3pt;background:var(--panel-2);color:var(--paper-text)}"
)


RECORDED_TIME = re.compile(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC")
LATIN_ALPHANUMERIC = re.compile(r"[A-Za-z0-9]")
ARABIC_LETTER = re.compile(r"[\u0600-\u06ff\u0750-\u077f\u08a0-\u08ff\ufb50-\ufdff\ufe70-\ufefc]")


def ltr_value(text: str) -> bool:
    """Whether a value in a left-to-right column (address, hash, reference, time) really is left to right: Latin letters
    or digits and no Arabic. A localized fallback such as «غير مسجل» keeps its own right-to-left direction."""
    return bool(LATIN_ALPHANUMERIC.search(text)) and not ARABIC_LETTER.search(text)


def regulatory_cell(cell, ltr=False) -> str:
    text = display(cell)
    if RECORDED_TIME.fullmatch(text):
        # A recorded time stays on one line: "2026-11-27 17:17 UTC" never breaks before its zone.
        return f'<bdi dir="ltr" class="report-time">{html.escape(text)}</bdi>'
    if ltr and ltr_value(text):
        return f'<bdi dir="ltr">{html.escape(text)}</bdi>'
    return f'<bdi dir="auto">{directional_html(text)}</bdi>'


def regulatory_block_html(block) -> str:
    """One block of a regulatory document as a bordered table (or a paragraph)."""
    if block["kind"] == "text":
        return f'<p class="report-text">{regulatory_cell(block["text"])}</p>'
    if block["kind"] == "facts":
        rows = "".join(f'<tr><th scope="row">{directional_html(display(label))}</th><td>{regulatory_cell(cell)}</td></tr>' for label, cell in block["rows"])
        return (
            f'<table class="report-table report-facts-table"><colgroup><col style="width:32%"><col style="width:68%"></colgroup><tbody>{rows}</tbody></table>'
        )
    columns = "".join(f'<col style="width:{share}%">' for _, share in block["columns"])
    head = "".join(f'<th scope="col">{directional_html(display(header))}</th>' for header, _ in block["columns"])
    body = "".join(
        "<tr>" + "".join(f"<td>{regulatory_cell(cell, index in block['ltr'])}</td>" for index, cell in enumerate(row)) + "</tr>" for row in block["rows"]
    )
    return f'<table class="report-table"><colgroup>{columns}</colgroup><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>'


def verification_text(language):
    if language == "en":
        return (
            "Verification",
            "SHA-256 of the canonical JSON snapshot this report was drawn from. Compare it with the report record in SOCify; it covers the data, not the PDF bytes.",
        )
    return ("التحقق", "بصمة SHA-256 لنسخة JSON المعيارية التي أُعد منها هذا التقرير. طابقها مع سجل التقرير في المنصة؛ البصمة تخص البيانات لا بايتات PDF.")


LABEL_TEXTS = frozenset(LABELS.values())


def prepare(payload) -> dict:
    """What every format of one report shares, computed once: the canonical snapshot, its digest and the document model
    (the investigation's sections as blocks of lines, or the regulatory template's sections). The payload is read,
    never changed."""
    snapshot = canonical(payload)
    template = payload.get("template") or "investigation"
    model = {
        "canonical": snapshot,
        "digest": hashlib.sha256(snapshot.encode()).hexdigest(),
        "template": template,
        "language": payload.get("language") or "ar",
    }
    if template == "investigation":
        model["sections"] = [(title, list(report_blocks(value))) for title, value in sections(payload)]
    else:
        model["document"] = list(regulatory_document(payload))
    return model


def regulatory_html(payload, print_fonts=False) -> str:
    """A regulatory template: a compact cover, then each section as bordered tables, then the verification box. No
    contents list and no forced page breaks, so the executive brief fits on one or two pages."""
    return _regulatory_html(payload, prepare(payload), print_fonts)


def _regulatory_html(payload, model, print_fonts) -> str:
    case = payload["case"]
    template, language = model["template"], model["language"]
    english = language == "en"
    digest = model["digest"]
    content = []
    for index, part in enumerate(model["document"], 1):
        blocks = "".join(regulatory_block_html(block) for block in part["blocks"])
        content.append(f'<section id="report-section-{index}" class="report-section"><h2>{directional_html(part["title"])}</h2>{blocks}</section>')
    name = (case.get("title_en") or case["title"]) if english else case["title"]
    title_class = ' class="report-title-long"' if len(name) > 100 else ""
    revision = f"Revision {payload['revision']}" if english else f"الإصدار {payload['revision']}"
    note = (
        "A fixed copy of the case at preparation time. Approval is recorded separately in SOCify."
        if english
        else "نسخة ثابتة من بيانات القضية عند إعدادها. اعتماد هذه النسخة محفوظ منفصلًا في سجل المنصة."
    )
    cover = (
        f'<header class="report-cover"><p class="report-wordmark" lang="en" dir="ltr">SOCify</p><p class="report-type">{html.escape(template_title(template, language))}</p>'
        f'<h1{title_class}><bdi dir="auto">{directional_html(display(name))}</bdi></h1><p><bdi dir="ltr">{html.escape(case["reference"])}</bdi> | {revision}</p></header>'
        f'<p class="report-note">{html.escape(note)}</p>'
    )
    cover, footer = brand_cover(payload, cover)
    heading, explanation = verification_text(language)
    verification = f'<section class="report-verification"><h2>{heading}</h2><p>{html.escape(explanation)}</p><code>SHA-256: {digest}</code></section>'
    style = report_style(print_fonts) + REGULATORY_STYLE
    direction = "ltr" if english else "rtl"
    return (
        f'<!doctype html><html lang="{language}" dir="{direction}"><head><meta charset="utf-8"><title>{html.escape(case["reference"])}</title>'
        f"<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; font-src data:; img-src data:\"><style>{style}</style></head>"
        f"<body>{cover}{''.join(content)}{verification}{footer}</body></html>"
    )


def render_html(payload, print_fonts=False) -> str:
    """The report page. ``print_fonts`` draws it from the TrueType files for the PDF instead of the inline WOFF2 faces."""
    return _render_html(payload, prepare(payload), print_fonts)


def _render_html(payload, model, print_fonts) -> str:
    if model["template"] != "investigation":
        return _regulatory_html(payload, model, print_fonts)
    case = payload["case"]
    rtl = model["language"] != "en"
    content = []
    outline = []
    for index, (title, blocks) in enumerate(model["sections"], 1):
        outline.append(f'<li><a href="#report-section-{index}">{directional_html(title)}</a></li>')
        rows = []
        for record, content_lines, compact in blocks:
            block = []
            for line_index, (depth, text) in enumerate(content_lines):
                heading = " report-group-heading" if line_index + 1 < len(content_lines) and content_lines[line_index + 1][0] > depth else ""
                row = f'<p class="report-line depth-{min(depth, 3)}{heading}">{line_html(text, rtl)}</p>'
                reference = integrity_reference(record, text) if not compact else None
                if reference:
                    row = f'<div class="report-integrity"><p class="report-integrity-reference">{line_html(reference, rtl)}</p>{row}</div>'
                block.append(row)
            record_class = "report-entry report-entry-compact" if compact else "report-entry"
            rows.append(f'<div class="{record_class}">{"".join(block)}</div>')
        content.append(f'<section id="report-section-{index}" class="report-section"><h2>{directional_html(title)}</h2>{"".join(rows)}</section>')
    digest = model["digest"]
    title_class = ' class="report-title-long"' if len(case["title"]) > 100 else ""
    language = model["language"]
    # The case keeps the English name its creator gave, under the Arabic one.
    english_title = f'<p class="report-title-en" lang="en" dir="ltr">{html.escape(case["title_en"])}</p>' if case.get("title_en") else ""
    cover = f'<header class="report-cover"><p class="report-wordmark" lang="en" dir="ltr">SOCify</p><p>تقرير فرز وتحقيق سريع في حادثة أمنية</p><h1{title_class}><bdi dir="auto">{directional_html(display(case["title"]))}</bdi></h1>{english_title}<p><bdi dir="ltr">{html.escape(case["reference"])}</bdi> | الإصدار {payload["revision"]}</p></header><p class="report-note">نسخة ثابتة من بيانات القضية عند إعدادها. اعتماد هذه النسخة محفوظ منفصلًا في سجل المنصة. البصمة أدناه تخص JSON المعياري، لا بايتات PDF.</p><p dir="ltr">SHA-256: <bdi>{digest}</bdi></p>'
    contents = ("Report sections", "Contents") if language == "en" else ("أقسام التقرير", "محتويات التقرير")
    navigation = f'<nav class="report-outline" aria-label="{contents[0]}"><h2>{contents[1]}</h2><ul>' + "".join(outline) + "</ul></nav>"
    cover, footer = brand_cover(payload, cover)
    style = (
        report_style(print_fonts)
        + ".report-cover{break-inside:avoid}.report-cover h1.report-title-long{font-size:20pt;line-height:1.5}.report-section{break-before:auto}.report-section:first-of-type{break-before:page}.report-line{white-space:pre-wrap;overflow-wrap:anywhere;margin:0 0 10pt;font-size:14pt}.report-group-heading{break-after:avoid;font-weight:700}.depth-1{padding-inline-start:10pt}.depth-2,.depth-3{padding-inline-start:18pt}"
        + '.report-section + .report-section h2{margin-top:18pt}.report-entry-compact,.report-integrity{break-inside:avoid}.report-integrity-reference{font-size:12pt;font-weight:700;margin-bottom:4pt}.report-entry bdi[dir="ltr"],.report-section h2 bdi[dir="ltr"]{unicode-bidi:isolate;direction:ltr}'
    )
    direction = "ltr" if language == "en" else "rtl"
    return f'<!doctype html><html lang="{language}" dir="{direction}"><head><meta charset="utf-8"><title>{html.escape(case["reference"])}</title><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; font-src data:; img-src data:"><style>{style}</style></head><body>{cover}{navigation}{"".join(content)}{footer}</body></html>'


# WeasyPrint does not resolve dir="auto": such an isolate took its parent's direction, so an English sentence in an
# Arabic report (or an Arabic one in an English report) ended with its full stop on the wrong side, and an Arabic title
# with a Latin reference read in the wrong order. The PDF therefore gets each auto isolate's direction from its first
# strong character, skipping nested isolates and falling back to left-to-right, as a browser does for the HTML copy.
AUTO_ISOLATE = re.compile(r'<bdi(?: dir="auto")?((?: (?!dir=)[\w-]+(?:="[^"]*")?)*)>((?:[^<]|<bdi dir="(?:ltr|rtl)"[^>]*>[^<]*</bdi>)*)</bdi>')
NESTED_ISOLATE = re.compile(r"<bdi[^>]*>[^<]*</bdi>")


def first_strong_direction(markup: str) -> str:
    for character in html.unescape(NESTED_ISOLATE.sub("", markup)):
        kind = unicodedata.bidirectional(character)
        if kind == "L":
            return "ltr"
        if kind in ("R", "AL"):
            return "rtl"
    return "ltr"


def printable_isolates(markup: str) -> str:
    """The PDF's markup with every auto isolate given the direction a browser would resolve for it."""
    return AUTO_ISOLATE.sub(lambda match: f'<bdi dir="{first_strong_direction(match[2])}"{match[1]}>{match[2]}</bdi>', markup)


WOFF2_URL = "data:font/woff2;base64,"


@lru_cache(maxsize=1)
def bundled_woff2_faces() -> dict[str, bytes]:
    """The bundled WOFF2 faces by their SHA-256, read once per process (the fetcher used to re-read and re-encode
    every face on every request, seconds of the renderer's CPU budget)."""
    root = Path(__file__).resolve().parent.parent / "static" / "fonts"
    faces = {}
    for filename in sorted({font["file"] for font in report_fonts()}):
        content = (root / filename).read_bytes()
        faces[hashlib.sha256(content).hexdigest()] = content
    return faces


def bundled_report_asset_fetcher(url, timeout=10, ssl_context=None):
    from weasyprint.urls import URLFetcherResponse, URLFetchingError

    # The PDF's TrueType faces: only these exact files, by their file URL.
    print_font = print_font_files().get(url)
    if print_font is not None:
        return URLFetcherResponse(url, body=print_font.read_bytes(), headers={"Content-Type": "font/ttf"})
    # A bundled WOFF2 face inlined as a data URL: served only when its bytes are exactly one of the bundled files.
    if url.startswith(WOFF2_URL):
        try:
            content = base64.b64decode(url[len(WOFF2_URL) :], validate=True)
        except ValueError:
            content = b""
        face = bundled_woff2_faces().get(hashlib.sha256(content).hexdigest())
        if face is not None and face == content:
            return URLFetcherResponse(url, body=face, headers={"Content-Type": "font/woff2"})
    # The team logo travels in the snapshot as a data URL; it is checked again here before WeasyPrint reads it.
    if url.startswith("data:image/png;base64,") and len(url) <= 300 * 1024:
        try:
            content = png_logo(base64.b64decode(url.split(",", 1)[1], validate=True))
        except ValueError:
            content = b""
        if content:
            return URLFetcherResponse(url, body=content, headers={"Content-Type": "image/png"})
    raise URLFetchingError("Only bundled SOCify report fonts and the team logo are permitted")


def run_fragments(text):
    """A line's Word runs: each Latin fragment its own left-to-right run, and the text between them one run. Arabic
    words and the spaces or punctuation between them stay one right-to-left run, instead of a run per word with the
    spaces marked left to right."""
    pending = ""
    for fragment, latin in directional_fragments(text):
        if not latin:
            pending += fragment
            continue
        if pending:
            yield pending
            pending = ""
        yield fragment
    if pending:
        yield pending


def docx_text_xml(text, bold=False, size=None) -> str:
    """Runs for one line of report text, as add_text writes them."""
    return "".join(run_xml(fragment, bold, size) for fragment in run_fragments(text))


def regulatory_docx_tables(document, model, add_text, rtl):
    """A regulatory template's sections as bordered Word tables with a shaded header row and fitted column widths."""
    from docx.enum.table import WD_TABLE_DIRECTION
    from docx.shared import Pt

    width = 507  # A4 width less the margins, in points

    def cell(text, share, bold=False, ltr=False, shade=False, size=10):
        shown = display(text)
        # A left-to-right column sets its paragraph left to right only for a value that is; «غير مسجل» stays Arabic.
        paragraph = paragraph_xml(docx_text_xml(shown, bold, size), rtl and not (ltr and ltr_value(shown)), after=2)
        return cell_xml(width * share / 100, paragraph, shade=shade)

    def table_for(shares):
        table = document.add_table(rows=0, cols=len(shares))
        table.style = "Table Grid"
        table.table_direction = WD_TABLE_DIRECTION.RTL if rtl else WD_TABLE_DIRECTION.LTR
        table.autofit = False
        for column, share in zip(table.columns, shares, strict=True):
            column.width = Pt(width * share / 100)
        return table

    for part in model["document"]:
        heading = document.add_paragraph(style="Heading 2")
        set_direction(heading, rtl)
        heading.paragraph_format.keep_with_next = True
        add_text(heading, part["title"], True)
        for block in part["blocks"]:
            if block["kind"] == "text":
                paragraph = document.add_paragraph()
                set_direction(paragraph, rtl)
                add_text(paragraph, display(block["text"]))
                continue
            if block["kind"] == "facts":
                table = table_for([32, 68])
                append_rows(table, [row_xml(cell(label, 32, bold=True, shade=True) + cell(value, 68)) for label, value in block["rows"]])
            else:
                shares = [share for _, share in block["columns"]]
                table = table_for(shares)
                rows = [row_xml("".join(cell(title, share, bold=True, shade=True) for title, share in block["columns"]), header=True)]
                rows.extend(
                    row_xml("".join(cell(value, shares[index], ltr=index in block["ltr"]) for index, value in enumerate(values))) for values in block["rows"]
                )
                append_rows(table, rows)
            document.add_paragraph().paragraph_format.space_after = Pt(2)
    heading_text, explanation = verification_text(model["language"])
    verification = (
        paragraph_xml(docx_text_xml(heading_text, True, 10), rtl, after=2)
        + paragraph_xml(docx_text_xml(explanation, size=10), rtl, after=2)
        + paragraph_xml(run_xml("SHA-256: " + model["digest"], size=9), False)
    )
    append_rows(table_for([100]), [row_xml(cell_xml(width, verification, shade=True))])


def investigation_docx_rows(blocks, rtl) -> list[str]:
    """One section's lines as two-column rows (label, value); a group heading or a line without a known label spans both
    columns. Short records keep together, and the row carrying a long record's digest repeats the record's identity."""
    rows = []
    for record, content_lines, compact in blocks:
        for line_index, (depth, text) in enumerate(content_lines):
            is_heading = line_index + 1 < len(content_lines) and content_lines[line_index + 1][0] > depth
            keep_next = is_heading or (compact and line_index + 1 < len(content_lines))
            label, separator, value = text.partition(": ")
            digest_identity = integrity_reference(record, text)
            if is_heading or not separator or label not in LABEL_TEXTS:
                paragraph = paragraph_xml(docx_text_xml(text, is_heading), rtl, keep_next, before=8)
                rows.append(row_xml(cell_xml(507, paragraph, span=2), cant_split=bool(digest_identity)))
                continue
            cells = []
            for index, (content, width) in enumerate(((label, 145), (value, 362))):
                runs = docx_text_xml(content, index == 0)
                if index == 0 and digest_identity and not compact:
                    runs += "<w:r><w:br/></w:r>" + docx_text_xml(digest_identity)
                cells.append(cell_xml(width, paragraph_xml(runs, is_arabic(content) if rtl else False, keep_next, after=6)))
            rows.append(row_xml("".join(cells), cant_split=bool(digest_identity)))
    return rows


def render_docx(payload) -> bytes:
    return _render_docx(payload, prepare(payload))


def _render_docx(payload, model) -> bytes:
    from docx import Document
    from docx.enum.table import WD_TABLE_DIRECTION
    from docx.shared import Pt

    def add_text(paragraph, text, bold=False):
        for fragment in run_fragments(text):
            add_report_run(paragraph, fragment, bold)

    document = Document()
    section = document.sections[0]
    section.page_width, section.page_height = Pt(595), Pt(842)
    section.top_margin, section.bottom_margin = Pt(42), Pt(40)
    section.left_margin, section.right_margin = Pt(44), Pt(44)
    tokens = design_tokens()
    ink = tokens["colors"]["paper-text"][0].lstrip("#")
    body, heading = tokens["typography"]["body"]["family"], tokens["typography"]["heading"]["family"]
    for name, size in [("Normal", 14), ("Title", 24), ("Heading 1", 20), ("Heading 2", 18)]:
        family = body if name == "Normal" else heading
        configure_style(document.styles[name], family, family, size, ink, name != "Normal")
    embed_report_fonts(document)
    brand = payload.get("brand") if isinstance(payload.get("brand"), dict) else {}
    logo = brand.get("logo")
    if isinstance(logo, str) and LOGO_URL.fullmatch(logo):
        document.add_picture(io.BytesIO(png_logo(base64.b64decode(logo.split(",", 1)[1]))), width=Pt(120))
    wordmark = document.add_paragraph().add_run(display(brand.get("display_name") or "SOCify"))
    wordmark.font.name = tokens["typography"]["heading"]["family"]
    wordmark.font.size = Pt(26)
    template, language = model["template"], model["language"]
    rtl = language != "en"
    if template == "investigation":
        document.add_heading("تقرير التحقيق | Investigation report", 0)
    else:
        heading_title = document.add_heading(template_title(template, language), 0)
        set_direction(heading_title, rtl)
    title = document.add_paragraph(style="Heading 1")
    set_direction(title, rtl)
    case_name = (payload["case"].get("title_en") or payload["case"]["title"]) if not rtl else payload["case"]["title"]
    add_text(title, display(case_name), True)
    if payload["case"].get("title_en") and template == "investigation":
        document.add_paragraph(display(payload["case"]["title_en"]))
    document.add_paragraph(display(payload["case"]["reference"]))
    if brand.get("header"):
        document.add_paragraph(display(brand["header"]))
    if brand.get("footer"):
        section.footer.paragraphs[0].text = display(brand["footer"])
    notice = document.add_paragraph()
    set_direction(notice, rtl)
    add_text(
        notice,
        "A fixed copy; see the approval record in SOCify. Times are shown as recorded; the preparation time is not the detection time."
        if not rtl
        else "نسخة ثابتة؛ راجع سجل الاعتماد في المنصة. تعرض الأوقات كما سجلت، ولا يعني وقت إعداد التقرير وقت اكتشاف الحادث.",
    )
    if template != "investigation":
        regulatory_docx_tables(document, model, add_text, rtl)
    else:
        for section_index, (title_text, blocks) in enumerate(model["sections"]):
            heading = document.add_paragraph(style="Heading 1")
            set_direction(heading, rtl)
            add_text(heading, title_text, True)
            if section_index == 0:
                heading.paragraph_format.page_break_before = True
            table = document.add_table(rows=0, cols=2)
            table.table_direction = WD_TABLE_DIRECTION.RTL if rtl else WD_TABLE_DIRECTION.LTR
            table.autofit = False
            table.columns[0].width, table.columns[1].width = Pt(145), Pt(362)
            append_rows(table, investigation_docx_rows(blocks, rtl))
    output = io.BytesIO()
    document.save(output)
    return output.getvalue()


def markdown_cell(value) -> str:
    """A table cell for Markdown: escaped like the rest of the copy, with pipes and line breaks kept inside the cell."""
    return html.escape(display(value)).replace("`", "\\u0060").replace("|", "\\|").replace("\r", " ").replace("\n", "<br>")


def render_markdown(payload) -> str:
    return _render_markdown(payload, prepare(payload))


def _render_markdown(payload, model) -> str:
    template, language = model["template"], model["language"]
    english = language == "en"
    case = payload["case"]
    name = (case.get("title_en") or case["title"]) if english and template != "investigation" else case["title"]
    markdown = [
        "# SOCify",
        "",
        *([html.escape(template_title(template, language)), ""] if template != "investigation" else []),
        html.escape(display(name)).replace("`", "\\u0060"),
        *([html.escape(display(case["title_en"])).replace("`", "\\u0060"), ""] if case.get("title_en") and template == "investigation" else []),
        "",
        "A fixed copy; see the approval record in SOCify." if english else "نسخة ثابتة؛ راجع سجل الاعتماد في المنصة.",
        "",
    ]
    if template == "investigation":
        for title, blocks in model["sections"]:
            markdown.extend([f"## {title}", "", "```text"])
            # The blocks' lines are exactly lines(value): one record per block, in order.
            markdown.extend(text.replace("`", "\\u0060") for _, content_lines, _ in blocks for _, text in content_lines)
            markdown.extend(["```", ""])
        return "\n".join(markdown)
    # Regulatory templates: each block as a Markdown table, the verification hash last.
    for part in model["document"]:
        markdown.extend([f"## {markdown_cell(part['title'])}", ""])
        for block in part["blocks"]:
            if block["kind"] == "text":
                markdown.extend([markdown_cell(block["text"]), ""])
                continue
            if block["kind"] == "facts":
                headers, rows = ["", ""], [[label, cell] for label, cell in block["rows"]]
            else:
                headers, rows = [header for header, _ in block["columns"]], block["rows"]
            markdown.append("| " + " | ".join(markdown_cell(header) for header in headers) + " |")
            markdown.append("|" + "|".join("---" for _ in headers) + "|")
            markdown.extend("| " + " | ".join(markdown_cell(cell) for cell in row) + " |" for row in rows)
            markdown.append("")
    heading, explanation = verification_text(language)
    markdown.extend([f"## {heading}", "", explanation, "", f"`SHA-256: {model['digest']}`", ""])
    return "\n".join(markdown)


def _pdf_bytes(printable: str) -> bytes:
    from weasyprint import HTML

    return HTML(string=printable_isolates(printable), url_fetcher=bundled_report_asset_fetcher).write_pdf()


def render_pdf(payload) -> bytes:
    # The PDF reads the TrueType faces directly instead of decompressing the HTML copy's WOFF2 fonts.
    return _pdf_bytes(_render_html(payload, prepare(payload), True))


def render_files(payload):
    """Every format of one report from a single canonicalisation and document model: the snapshot is serialised and its
    sections built once, not once per format."""
    model = prepare(payload)
    return {
        "json": model["canonical"].encode(),
        "html": _render_html(payload, model, False).encode(),
        "md": _render_markdown(payload, model).encode(),
        "docx": _render_docx(payload, model),
        # The PDF reads the TrueType faces directly instead of decompressing the HTML copy's WOFF2 fonts.
        "pdf": _pdf_bytes(_render_html(payload, model, True)),
    }
