<div dir="rtl">

# المساهمة في SOCify

## قبل أن تبدأ

- لا تفتح Issue عامة لثغرة أمنية؛ اتبع [سياسة الأمان](SECURITY.md).
- في بلاغ الخطأ اذكر الخطوات والسلوك المتوقع والفعلي ورقم الإصدار الذي يعيده `GET /health/live`، دون كلمات مرور أو سجلات حقيقية.
- للتغيير الكبير افتح Issue أولًا لنتفق على النطاق قبل كتابة الكود.

## بيئة التطوير

Python 3.12 وDocker مع Compose. من مجلد المشروع:

<div dir="ltr">

```bash
python -m venv .venv
.venv/bin/pip install --require-hashes -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

</div>

على Windows استخدم <span dir="ltr">`.venv\Scripts\`</span> بدل <code dir="ltr">.venv/bin/</code>. لتشغيل الاختبارات في حاويات كما في CI، بما فيها اختبارات المتصفح وخدمة التحليل المعزولة، استخدم `scripts/run_tests_docker.sh` (أو <code dir="ltr">.ps1</code> على Windows) كما في [الجودة والاختبارات](README.md#الجودة-والاختبارات).

## ما يجب أن يمر قبل طلب الدمج

الفحوص نفسها التي تشغّلها [بوابات الجودة](.github/workflows/enterprise-quality.yml):

<div dir="ltr">

```bash
python -m ruff format --check .
python -m ruff check .
python -m mypy socify scripts tools app.py run.py
python -m tools.generate_interface_tokens --check
python -m tools.audit_brand --tokens-only
python -m tools.generate_openapi && git diff --exit-code docs/api/openapi.yaml
python -m bandit -c pyproject.toml -r socify scripts tools app.py run.py
python -m pytest -q
```

</div>

## قواعد التغيير

- كل إصلاح يأتي باختبار انحدار يفشل قبله ويمر بعده.
- كل رفض من API برمز ثابت ورسالة عربية، وموثق في [مواصفات OpenAPI](docs/api/openapi.yaml) عبر `tools/generate_openapi.py`.
- كل نص في الواجهة بالعربية والإنجليزية (`static/localization.js`)، والرموز اللاتينية داخل النص العربي معزولة بـ<span dir="ltr">`<bdi dir="ltr">`</span>.
- الصلاحيات تُفحص على الخادم، وكل تغيير في البيانات يُسجل في سجل التدقيق داخل المعاملة نفسها.
- لا مفاتيح ولا بيانات حقيقية في الاختبارات والعينات؛ القيمة التجريبية التي تشبه سرًا تُعلَّم بـ`pragma: allowlist secret` لفحص detect-secrets.
- التغيير الذي يراه المستخدم أو المشغّل يُسجل في [سجل التغييرات](CHANGELOG.md) تحت <span dir="ltr">`[Unreleased]`</span>، ويُحدَّث الدليل المعني في <code dir="ltr">docs/</code>.
- رسالة commit جملة إنجليزية بصيغة الأمر تصف أثر التغيير.

## الترخيص

المساهمة في المشروع تُرخّص بـ[MIT](LICENSE) مثل بقيته.

</div>
