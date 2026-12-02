<div dir="rtl">

# التشغيل في Codespaces

## تجهيز البيئة

- افتح Codespace خاصًا من مستودع SOCifyProject.
- للتحديث: `git pull --ff-only` من الفرع الذي تعمل عليه.
- اختر **Codespaces: Rebuild Container** إذا تغيّرت الحاوية أو متطلباتها.
- احتفظ بقاعدة البيانات و`instance/codespaces.env`؛ تغيير المفاتيح يمنع فك الأدلة القديمة.
- استخدم بيانات غير حساسة في البيئة الخاصة؛ بيانات المؤسسة تُعالج في بنيتها المعتمدة.

## أول تشغيل

<div dir="ltr">

```bash
bash scripts/try_codespace.sh owner@example.com --create-manager
```

</div>

- يجهز المشغّل خدمة التحليل المعزولة ثم التطبيق والعمال.
- يعرض مسار ملف بيانات الدخول الخاص داخل بيئتك.
- افتح **Ports → 5000 → Open in Browser** وأبق المنفذ **Private**.
- سجّل الدخول، أنشئ قضية، وارفع سجلاتها.

## التشغيل التالي

<div dir="ltr">

```bash
bash scripts/try_codespace.sh owner@example.com
```

</div>

- تبقى الحسابات والبيانات محفوظة.
- أوقف التطبيق بـ Ctrl+C من طرفيته.
- إذا كان المنفذ مشغولًا، أوقف التطبيق السابق أو اختر منفذًا آخر:

<div dir="ltr">

```bash
SOCIFY_PORT=5001 bash scripts/try_codespace.sh owner@example.com
```

</div>

## عرض ببيانات جاهزة

لتجربة المنصة كاملة قبل رفع بياناتك:

<div dir="ltr">

```bash
bash scripts/try_demo.sh
```

</div>

- ينشئ مساحة معزولة في `instance/demo` ببيانات وهمية: أربعة حسابات (مدير ومحلل ومستجيب ومراجع)، وقضايا بسجلاتها وتنبيهاتها وأدلتها، وتقرير جاهز.
- يطبع رابط الدخول ومسار ملف الحسابات `instance/demo/accounts.json`؛ افتحه في محرر Codespaces لقراءة كلمات المرور.
- قائمة الحساب في العرض تبدّل بين الأدوار دون تسجيل خروج، لترى ما يتاح لكل دور.
- التشغيل التالي يعيد استخدام العرض نفسه. يعمل على المنفذ 5000؛ إن كان مشغولًا: `SOCIFY_PORT=5001 bash scripts/try_demo.sh`.

## استعادة الدخول

- لتعيين كلمة مرور تفاعليًا مع إلغاء الجلسات السابقة:

<div dir="ltr">

```bash
bash scripts/try_codespace.sh owner@example.com --reset-password
```

</div>

- لإيداع كلمة مرور مولدة في ملف محلي خاص:

<div dir="ltr">

```bash
bash scripts/try_codespace.sh owner@example.com --recover-access
```

</div>

- لا تغيّر استعادة كلمة المرور إعداد MFA أو دور الحساب أو أدلة القضية.
- لا ترفع ملف الدخول أو المفاتيح إلى المستودع.

## التحقق

<div dir="ltr">

```bash
docker info
curl -fsS http://127.0.0.1:5000/health/ready
```

</div>

- إذا غاب Docker، أعد بناء الحاوية.
- إذا فشل فك الأدلة، استعد المفاتيح الأصلية بدل إنشاء مفاتيح جديدة.
- [استكشاف الأعطال](troubleshooting.md) | [التشغيل المؤسسي](operations.md).

</div>
