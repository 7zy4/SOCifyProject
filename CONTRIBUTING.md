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

على Windows استخدم <code dir="ltr">.venv\Scripts\</code> بدل <code dir="ltr">.venv/bin/</code>. لتشغيل الاختبارات في حاويات كما في CI، بما فيها اختبارات المتصفح وخدمة التحليل المعزولة، استخدم `scripts/run_tests_docker.sh` (أو <code dir="ltr">.ps1</code> على Windows) كما في [الجودة والاختبارات](README.md#الجودة-والاختبارات).

## ما يجب أن يمر قبل طلب الدمج

طلب الدمج يستهدف الفرع `final` (لا يوجد فرع `main`). الفحوص نفسها التي تشغّلها [بوابات الجودة](.github/workflows/enterprise-quality.yml):

<div dir="ltr">

```bash
python -m ruff format --check .
python -m ruff check .
for script in scripts/*.sh; do bash -n "$script"; done
python -m mypy socify scripts tools app.py run.py
python -m tools.generate_interface_tokens --check
python -m tools.audit_brand --tokens-only
python -m tools.generate_openapi && git diff --exit-code docs/api/openapi.yaml
python -m bandit -c pyproject.toml -r socify scripts tools app.py run.py
git ls-files -z | xargs -0 detect-secrets-hook -c 1 --baseline .secrets.baseline --exclude-files '^(data/enterprise-attack-v20.0.json|tests/fixtures/windows/sysmon-sample.evtx.b64)$'
python -m pip_audit --disable-pip -r requirements.txt
python -m pip_audit --disable-pip -r requirements-dev.txt
python -m pip_audit --disable-pip -r requirements-audit.txt
python -m pytest -q --cov=socify --cov-branch --cov-fail-under=90
```

</div>

### اختبارات المتصفح وتدقيق الهوية

- لتغييرات الواجهة: ثبّت Chromium لـPlaywright وجلب axe-core المتحقق من بصمته، ثم شغّل اختبارات المتصفح وتدقيق الهوية الكامل. كثير منها يحتاج خدمة التحليل المعزولة على Linux، فالأسهل تشغيلها في حاويات كما في CI.

<div dir="ltr">

```bash
python -m playwright install chromium
python tools/fetch_axe_core.py
python -m pytest -m e2e tests/e2e
python -m tools.audit_brand
scripts/run_tests_docker.sh e2e
scripts/run_tests_docker.sh geometry
```

</div>

### تحديث الاعتماديات

- لا يوجد تحديث آلي للاعتماديات. عدّل الإصدار في `requirements.in` أو `requirements-dev.in` أو `requirements-audit.in`، ثم أعد توليد ملف القفل المقابل بالبصمات (`pip-compile --generate-hashes`، والأمر الدقيق في رأس كل ملف <code dir="ltr">.txt</code>)، وأرسل الملفين معًا في التغيير نفسه.
- يجب أن يمر `pip-audit` على ملفات القفل الثلاثة، ولا تُثبَّت حزمة دون <code dir="ltr">--require-hashes</code>.

## قواعد التغيير

- كل إصلاح يأتي باختبار انحدار يفشل قبله ويمر بعده.
- كل رفض من API برمز ثابت ورسالة عربية، وموثق في [مواصفات OpenAPI](docs/api/openapi.yaml) عبر `tools/generate_openapi.py`. ولكل رسالة عربية يرسلها `error_response` مقابل إنجليزي في `static/localization.js`؛ يفحص ذلك `tests/unit/test_server_error_catalog.py`.
- كل نص في الواجهة بالعربية والإنجليزية (`static/localization.js`)، والرموز اللاتينية داخل النص العربي معزولة بـ<span dir="ltr">`<bdi dir="ltr">`</span>.
- الصلاحيات تُفحص على الخادم، وكل تغيير في البيانات يُسجل في سجل التدقيق داخل المعاملة نفسها.
- لا مفاتيح ولا بيانات حقيقية في الاختبارات والعينات؛ القيمة التجريبية التي تشبه سرًا تُعلَّم بـ`pragma: allowlist secret` لفحص detect-secrets.
- التغيير الذي يراه المستخدم أو المشغّل يُسجل في [سجل التغييرات](CHANGELOG.md) تحت <span dir="ltr">`[Unreleased]`</span>، ويُحدَّث الدليل المعني في <code dir="ltr">docs/</code>.
- رسالة commit جملة إنجليزية بصيغة الأمر تصف أثر التغيير.

## الترخيص

المساهمة في المشروع تُرخّص بـ[MIT](LICENSE) مثل بقيته.

</div>
