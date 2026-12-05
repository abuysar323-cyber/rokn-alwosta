# ركن الوسطى — النسخة المطوّرة

تتضمن النسخة واجهة الموقع الحالية وخادم API بسيطًا لتخزين الطلبات والاستفسارات في SQLite، وتتبع الطلبات، وموافقة العميل على السعر، ورفع الملفات إلى مجلد خاص، ودخول إدارة واحد مضبوط عبر متغيرات بيئة الخادم.

## التشغيل محليًا على Windows

1. ثبّت Python 3.11 أو أحدث.
2. افتح PowerShell داخل مجلد المشروع وأنشئ بيئة افتراضية:

   ```powershell
   py -m venv .venv
   .venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```

3. أنشئ ملف `.env` من `.env.example`، ثم أدخل كلمة مرور إدارة قوية وسر جلسة عشوائيًا. لا ترفع `.env` إلى Git أو تشاركه.
4. اضبط القيم في جلسة PowerShell، أو استخدم مدير أسرار خدمة الاستضافة:

   ```powershell
   $env:APP_ENV = "development"
   $env:SESSION_SECRET = "ضع-هنا-سرًا-عشوائيًا-طويلًا"
   $env:ADMIN_PASSWORD = "ضع-هنا-كلمة-مرور-فريدة-طويلة"
   $env:RUKN_DATA_DIR = "$PWD\data"
   uvicorn app:app --host 127.0.0.1 --port 8000
   ```

5. افتح `http://127.0.0.1:8000`. لا تفتح `index.html` مباشرة؛ الصفحة تتصل بالخادم الموجود على نفس النطاق.

## النشر

- استخدم HTTPS، واضبط `APP_ENV=production`، وعيّن `SESSION_SECRET` عشوائيًا بطول 32 محرفًا على الأقل، و`ADMIN_PASSWORD` فريدة بطول 16 محرفًا على الأقل.
- اضبط `FORWARDED_ALLOW_IPS` على عناوين الوكيل العكسي الموثوق فقط إذا كانت الاستضافة تمرر عناوين العملاء. لا تستخدم `*` ما لم تكن الخدمة معزولة بحيث لا يمكن الوصول إلى التطبيق إلا عبر ذلك الوكيل.
- اربط تخزينًا دائمًا بمسار `/data`. قاعدة البيانات والمرفقات تحفظ هناك؛ حذف هذا التخزين يحذف الطلبات والملفات.
- قيّد وصول لوحة الإدارة على مستوى الحساب وكلمة المرور، واحتفظ بنسخ احتياطية مشفرة خارج الخادم.
- ضع حدًا لحجم الطلبات في الوكيل العكسي لا يقل عن 22MB للسماح بمرفق حجمه 20MB مع بيانات النموذج.
- اضبط رقم واتساب الحقيقي من لوحة الإدارة. الروابط لا تظهر إذا بقي الرقم غير مضبوط.

للخادم الذي يدعم Docker Compose: انسخ `.env.example` إلى `.env`، واملأ القيم السرية، ثم نفّذ `docker compose up -d --build`. اربط نطاقًا وHTTPS من خلال الوكيل العكسي أو خدمة الاستضافة، ولا تفتح المنفذ 8000 مباشرة على الإنترنت دون HTTPS.

## حدود النسخة

- حساب إدارة واحد فقط؛ إدارة حسابات الموظفين وأدوارهم غير مفعلة. استخدم مزود مصادقة أو أضف نظام حسابات خادمي قبل منح موظفين آخرين صلاحية الدخول.
- قاعدة البيانات SQLite مناسبة لبداية صغيرة على خادم ذي تخزين دائم. عند نمو الاستخدام، انقل البيانات إلى PostgreSQL وخدمة تخزين ملفات خاصة.
- لا يوجد إرسال بريد أو رسائل نصية تلقائي؛ الطلبات والاستفسارات تظهر في لوحة الإدارة.
- الملفات تُحفظ خاصة ويستطيع تنزيلها المدير بعد الدخول. يلزم إضافة فحص مضاد للبرمجيات الضارة قبل استخدامها مع ملفات حساسة.
- هذا إعداد أولي للنشر؛ راجع سياسة الخصوصية، وإجراءات الاحتفاظ والحذف، وإعدادات النسخ الاحتياطي ومراقبة الخدمة قبل استقبال بيانات فعلية.

## تحديث مراجعة التشغيل
- أصلح إرسال البريد في نموذج الإدارة، وحقول القسم والموافقة وطريقة الدفع في الطلب، وشريط تقدم رفع الملف وحجمه، وتمرير إصدار عرض السعر عند الموافقة.
- تحديث حالة الطلب والسعر من API مخصص، لا من حفظ نسخة الحالة المحلية. تحديث الكتالوج من الخادم عند الدخول، وحجب قسم الإدارة في واجهة الزائر.
- أضيفت فهارس تحديد المعدل ورفض الموافقات المكررة وتقييد حقول الكتالوج العام.
- اختبار `python tests/readiness.py` ناجح على قاعدة SQLite مؤقتة وملفات اصطناعية فقط. اختبار المتصفح `python tests/browser_check.py` لم يكتمل بسبب حظر التنقل في بيئة التنفيذ؛ يتطلب Chromium وPlaywright وبيئة تسمح بالوصول إلى عنوان الاختبار. اختبار المطابقة البصرية والترجمة غير مكتمل.
- هذه الحزمة مستعادة من نسخة 29 نوفمبر، ولا تشمل جميع خصائص الإصدارات السابقة: لا يوجد نظام حسابات عملاء أو تفويض موظفين فعلي أو ربط Botpress أو بوابة دفع. لا تنشرها بدل نسخة أخرى دون مقارنة البيانات والكود. لا تسمح باستقبال طلبات إنتاجية حاليًا؛ إعداد ALLOW_TEST_ORDERS=1 يعمل خارج وضع الإنتاج فقط. لا تعتبر أرقام الحاسبة الافتراضية أسعارًا معتمدة. لا يوجد فحص برمجيات ضارة للملفات، ولا يوجد تسعير سلة خادمي نهائي. لم تُراجع قاعدة الاستضافة الفعلية ولم يُنشر هذا التحديث.

### مراجعة الصلاحيات والتوجيه — 4 ديسمبر 2026
حسابات فريق مستقلة بالبريد، كلمات مرور PBKDF2-SHA256، جلسات فريق مخزنة في SQLite وتلغى عند تعديل الحساب. المالك وحده يدير الكتالوج والإعدادات؛ المدير يفوض الموظفين ضمن صلاحياته، والطلبات والمرفقات تخضع للصلاحيات والنطاق. تعيين مختص نشط لكل قسم من تبويب حسابات الفريق؛ لا إسناد تلقائي إذا تعطل المختص. اختبار `python tests/team.py` واختبار `python tests/readiness.py` باستخدام بيانات مؤقتة. لا تشمل هذه الدفعة نشرًا فعليًا أو ترحيل بيانات إنتاج أو اختبار متصفح أو ربط الدفع وBotpress. إسناد يدوي عبر API فقط حاليًا؛ لا يوجد توجيه تلقائي للاستفسارات. بيانات واتساب القسم تُحفظ عند حفظ إعدادات التوجيه وتحتاج إعادة حفظ إذا تغير الرقم. لا تستخدم بيانات حقيقية.

## Consolidation update (2026-12-04)
- Optional `/account` with Arabic/English account form, normalized Saudi mobile or email and hashed passwords. Test-only: no verification/OTP/reset; no real identity or account linking by phone. Only orders created during the customer's authenticated session appear in the account. Existing guest orders remain guest orders.
- `/api/cart/estimate` recomputes structured service and print items from server-configured rates with Decimal rounding. Missing prices stay unknown, and estimates are explicitly nonbinding. Existing browser-only cart items must be re-added. Owner must publish the catalog/rates before estimates can work for all items; no final payment amount, tax or shipping is represented.
- Manual assignment is restricted to permitted staff and active specialists of the same department. Public contact directory uses current team data; disabled specialists' numbers are not shown. Removed misleading admin WhatsApp status link that pointed to the business number instead of the customer. No WhatsApp API or Botpress connection.
- Local tests: `python tests/readiness.py`, `python tests/team.py`, `python tests/accounts_cart.py`. Main interface remains partly Arabic-only; browser/responsive test not certified. Live checkout, real customer registration and uploads remain blocked. No live database migration or production deployment performed. Production use requires verified accounts, MFA, malware scanning, retention/backup, legal review, approved payments, and browser/end-to-end testing. No credentials included.

## Release candidate 2026.12.04-rc1
- Docker healthcheck and `/healthz` release marker; restricted production preview rejects registration, order and contact submission even if `ALLOW_TEST_ORDERS=1` is configured. Public catalog remains available. Private downloads use attachment disposition and generic binary MIME.
- `python tests/release.py` exercises HTTPS cookies, unauthorized administration, production gates and offline backup/restore. All four local suites passed. Browser navigation remains blocked by the execution environment; no external deployment or real database audit certified.
- Before deployment: provision a persistent `/data` volume, HTTPS, strong unique `SESSION_SECRET`, `ADMIN_EMAIL`, `ADMIN_PASSWORD`; configure Railway port/healthcheck `/healthz`, use one instance with SQLite, and keep checkout disabled. Rotate credentials previously shared in chat. Do not attach an unrelated PostgreSQL service or migrate its data automatically; this release uses SQLite.
- Offline backup: stop every application writer first, then `python maintenance.py backup /data /secure-backups/rukn.zip --offline-confirmed`. The destination must not exist and must be outside `/data`. Archive contains SQLite data (including password hashes and potentially personal information) plus referenced files and SHA-256 checksums. It is **not encrypted**: keep access restricted, encrypt externally before transfer, and configure retention and offsite storage. Do not place it in a public repository.
- Restore: `python maintenance.py restore /secure-backups/rukn.zip /restore-test --offline-confirmed`. Never restore over a running database. Restores to a new directory only, validates checksums and referential integrity, revokes persisted customer/staff sessions. Rotate `SESSION_SECRET` before serving any restored instance to invalidate signed owner cookies as well. Verify ownership/permissions of the restored volume for the container user. The checksums detect accidental corruption, not malicious tampering; restore only trusted archives. Backup/restore tests use synthetic data only, no production data accessed. This is a candidate for protected preview, not production approval.
