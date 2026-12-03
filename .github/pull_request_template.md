<div dir="rtl">

## ما الذي يتغير ولماذا

<!-- جملة أو جملتان عن أثر التغيير على المستخدم أو المشغّل، وربط الـIssue إن وجدت. -->

## ما مر قبل طلب الدمج

الفحوص نفسها في [دليل المساهمة](https://github.com/7zy4/SOCifyProject/blob/final/CONTRIBUTING.md#ما-يجب-أن-يمر-قبل-طلب-الدمج) و[بوابات الجودة](https://github.com/7zy4/SOCifyProject/blob/final/.github/workflows/enterprise-quality.yml):

- [ ] التنسيق والفحص: <code dir="ltr">python -m ruff format --check .</code> و<code dir="ltr">python -m ruff check .</code>
- [ ] فحص الأنواع: `python -m mypy socify scripts tools app.py run.py`
- [ ] رموز الواجهة والهوية: `python -m tools.generate_interface_tokens --check` و`python -m tools.audit_brand --tokens-only`
- [ ] مواصفة الواجهة البرمجية: `python -m tools.generate_openapi` دون فرق في `docs/api/openapi.yaml`، أو الفرق مضمّن في التغيير
- [ ] الفحص الأمني: `python -m bandit -c pyproject.toml -r socify scripts tools app.py run.py`
- [ ] الأسرار: `detect-secrets-hook` على الملفات المتتبعة بخط الأساس <code dir="ltr">.secrets.baseline</code> كما في [دليل المساهمة](https://github.com/7zy4/SOCifyProject/blob/final/CONTRIBUTING.md#ما-يجب-أن-يمر-قبل-طلب-الدمج)
- [ ] الاعتماديات (إن تغيّر ملف قفل): `python -m pip_audit --disable-pip -r` على `requirements.txt` و`requirements-dev.txt` و`requirements-audit.txt`
- [ ] الاختبارات: `python -m pytest -q --cov=socify --cov-branch --cov-fail-under=90`، و`python -m pytest -m e2e tests/e2e` لتغييرات الواجهة

## قواعد التغيير

- [ ] لكل إصلاح اختبار انحدار يفشل قبله ويمر بعده
- [ ] كل نص جديد في الواجهة بالعربية والإنجليزية في `static/localization.js`
- [ ] الصلاحيات تُفحص على الخادم، وتغيير البيانات يُسجل في سجل التدقيق داخل المعاملة نفسها
- [ ] لا مفاتيح ولا بيانات حقيقية في الاختبارات والعينات
- [ ] التغيير الظاهر للمستخدم أو المشغّل مسجل في `CHANGELOG.md` والدليل المعني في <code dir="ltr">docs/</code>
- [ ] لا يصف هذا الطلب ثغرة أمنية غير معالجة؛ الثغرات عبر [الإبلاغ الخاص](https://github.com/7zy4/SOCifyProject/security/advisories/new)

</div>
