# DotDecoy — النسخة المعتمدة (Prototype)

منصة خداع مبنية على OpenCanary. الأحداث **حقيقية**: يلتقطها OpenCanary فعلي يعمل على الجهاز، والهجمات ينفذها الفريق داخل المختبر. الحظر **تجريبي (dry-run)**: يُعرض أمر الجدار الناري ولا يُنفَّذ.

**Setup wizard ← OpenCanary ← opencanary.log ← Collector ← SQLite ← Risk score ← حظر (dry-run) ← Dashboard**

## المتطلبات

- Windows مع Python 3.12 من python.org (`winget install Python.Python.3.12`).
- لا يحتاج WSL ولا Docker. OpenCanary يعمل مباشرة على Windows بالوحدات http وftp وmysql وtelnet.
- يُفضَّل تشغيله من نسخة **خارج OneDrive** (مثلاً `C:\Users\<user>\dev\`)، لأن قاعدة البيانات والسجلات تتغير باستمرار أثناء التشغيل.

## التثبيت والتشغيل

1. **مرة واحدة:** شغّل `Setup.cmd`. ينشئ `.venv` داخل المجلد ويثبّت fastapi وuvicorn وopencanary 0.9.10، ثم passlib 1.7.4.
   (OpenCanary يثبّت passlib 1.7.1 التي تتوقف على Python الحديث بسبب `time.clock`. تحذير pip عن الإصدار متوقع.)
2. **كل مرة:** شغّل `Start.cmd`، وافتح http://127.0.0.1:8000. للإيقاف اضغط **Ctrl+C** في نافذته.

`Start.cmd` يستخدم `.venv` الخاص بالمجلد. إذا لم يوجد، يستخدم بيئة نسخة التطوير `%USERPROFILE%\dev\dotdecoy-live\.venv` إن وُجدت ويطبع تنبيهاً. وإذا لم يوجد أي منهما يطلب تشغيل `Setup.cmd`.

`Start.cmd` يشغّل `launch.py`، وهذا الملف:
- يتأكد أن المنفذ 8000 فاضٍ، فلا تشتغل نسختان معاً.
- يصحّح مسار مجلد الطُعم في `opencanary.conf` إلى مكان المجلد الحالي، فتعمل النسخة بعد نقلها.
- يشغّل `app.py`، الذي يشغّل اللوحة وOpenCanary والـ collector معاً.

التشغيل اليدوي بدلاً من `Start.cmd`:

```powershell
.\.venv\Scripts\python.exe -B launch.py
```

الاختبارات (28 اختباراً):

```powershell
.\.venv\Scripts\python.exe -B -m unittest discover tests -v
```

## الصفحات

| القسم | الصفحة | ماذا تعرض |
|---|---|---|
| Monitoring | **Overview** | عدد المصادر عالية الخطورة والأحداث والمصادر وتفعيلات الـ Honeytoken، ومخطط النشاط (1/6/24 ساعة)، وتوزيع الخطورة، وآخر الأحداث، وأعلى المصادر، وحالة الخدمات |
| | **Event log** | كل الأحداث مع بحث وفلاتر (النوع، المصدر، الوقت). الضغط على حدث يفتح تفاصيله، ومرجعه، و«Log record»: السطر الأصلي من `opencanary.log` مع إخفاء كلمات المرور |
| | **Sources** | كل IP بدرجته ومستوى خطورته. الضغط عليه يعرض تفصيل الدرجة والأحداث المرتبطة |
| Deception | **Honeytokens** | ملفات الطُعم: حالتها، وعدد التنزيلات والفتح، وآخر فتح |
| | **Credentials** | بيانات الدخول المزروعة، وأين زُرعت، وعدد مرات استخدامها |
| Response | **Blocks** | قرارات الحظر (Active/Removed)، والأمر الذي كان سيُنفَّذ، وزر Remove block |
| Management | **Services** | حالة OpenCanary (Verified عندما تكون كل المنافذ مفتوحة فعلاً)، وأزرار Start/Stop/Restart، ووقت آخر فحص، والأسطر المقروءة والتالفة، و«View logs» |
| | **Setup wizard** | اختيار الخدمات والمنافذ وعنوان الاستماع، ثم **Review settings** للمعاينة، ثم **Apply and restart** |
| | **Settings** | قواعد Table 4 وإعدادات كشف المسح، وزر **Clear data** لمسح بيانات اللوحة (السجل الأصلي يبقى) |

أعلى كل صفحة شريط «Lab data» يوضّح أن البيانات من المختبر وأن الحظر تجريبي، والقائمة الجانبية تعرض حالة OpenCanary و«Blocking dry-run». وإذا انقطع الخادم تظهر «Updates paused» و«OpenCanary · Unknown».

## توليد الهجمات

بأدوات حقيقية، وكلها تُلتقط:
- المتصفح على `http://127.0.0.1/`.
- عميل FTP على `127.0.0.1:21` (مثلاً `ftp 127.0.0.1`).
- `Test-NetConnection 127.0.0.1 -Port 3306` ثم `-Port 23`، فيُكشف ذلك كمسح.
- `nmap -sT 127.0.0.1 -p 21,23,80,3306`.

أو بعميل الاختبار، ولكل مهاجم عنوان مصدر مختلف داخل `127.0.0.0/8`:

```powershell
.\.venv\Scripts\python.exe attack_client.py scenario
.\.venv\Scripts\python.exe attack_client.py scan --src 127.0.0.30
.\.venv\Scripts\python.exe attack_client.py bruteforce --src 127.0.0.30 --count 5
.\.venv\Scripts\python.exe attack_client.py fakecred --src 127.0.0.30
.\.venv\Scripts\python.exe attack_client.py adminpage --src 127.0.0.31
.\.venv\Scripts\python.exe attack_client.py honeytoken --src 127.0.0.32
```

ملاحظة: كل ما تفعله يدوياً من نفس الجهاز يظهر كمصدر واحد `127.0.0.1` وتتجمع نقاطه.

## كيف تتحول الاتصالات إلى أحداث

| ما يحدث في الشبكة | ما يكتبه OpenCanary (logtype) | الحدث | النقاط |
|---|---|---|---|
| اتصال TCP بقاعدة البيانات أو Telnet | 9003 / 6002 | `connection` | 0 |
| اتصالات بمنفذين مختلفين أو أكثر من نفس المصدر خلال 60 ثانية | (يستنتجها DotDecoy) | `port_scan` | +10 |
| تسجيل دخول خاطئ على FTP أو الويب أو Telnet أو MySQL | 2000 / 3001 / 6001 / 8001 | `login_failed` | +20 عند 5 محاولات |
| فتح صفحة الدخول الوهمية (NAS) | 3000 | `admin_page` | +15 |
| دخول ببيانات مزروعة (`backup_admin` / `db_service`) | 2000 / 3001 / 6001 / 8001 | `fake_credential` | +40 |
| تنزيل ملف طُعم من `/backup/` | سطر وصول في `opencanary_process.txt` | `bait_download` | 0 (دليل) |
| فتح ملف الطُعم، فيطلب الرابط `/t/<token>` | (من DotDecoy) | `honeytoken` | +50 |

- كل قاعدة تُحسب مرة واحدة لكل IP، والدرجة لا تتجاوز 100، والحظر عند 70 (Table 4).
- رسائل تشغيل OpenCanary (1000–1009) لا تُحسب.
- MySQL لا يرسل كلمة المرور نصاً واضحاً، فيكفي اسم المستخدم المزروع.

## ملفات الطُعم

`baits.py` ينسخ واجهة NAS الخاصة بـ OpenCanary إلى `decoy_web/` ويضيف فيها:

| الرابط | ما فيه |
|---|---|
| `http://127.0.0.1/robots.txt` | `Disallow: /backup/` |
| `http://127.0.0.1/backup/` | صفحة «Index of /backup» وهمية |
| `/backup/backup.docx` | ملف Word فيه بيانات `db_service`، وصورة مرتبطة بالرابط `/t/backup-docx` |
| `/backup/passwords.html` | قائمة كلمات مرور فيها `backup_admin` و`db_service`، وصورة 1×1 من `/t/passwords-html` |

- فتح نفس الملف من نفس العنوان خلال 10 ثوانٍ يُحسب مرة واحدة، والرمز غير المعروف يُتجاهل (UT-08).
- Word يفتح الملف المنزَّل في Protected View: اضغط **Enable Editing** ليصل الطلب.

## تطبيق الإعداد بأمان

1. **Review settings:** يتحقق من الإجابات ويعرض `opencanary.conf` بدون حفظ. الخطأ يذكر الحقل: منفذ مكرر، منفذ يستخدمه برنامج آخر، المنفذ 8000، عنوان غير موجود في الجهاز، أو عدم اختيار أي خدمة.
2. **Apply and restart:** ينسخ الإعداد الحالي إلى `opencanary.conf.bak`، ويحفظ الجديد، ويعيد تشغيل OpenCanary.
3. **التحقق:** النجاح يعني أن العملية حيّة **وكل منفذ مفتوح فعلاً**. الفحص يحجز المنفذ لحظة بدون اتصال، فلا يسجّل OpenCanary شيئاً.
4. **التراجع:** إذا فشل التشغيل يعود الإعداد القديم، ويُعاد تشغيل OpenCanary به إذا كان يعمل.

## سيناريو العرض (3 دقائق)

قبل العرض: شغّل `Start.cmd`، وافتح http://127.0.0.1:8000، ومن **Settings** اضغط **Clear data**.

1. **(0:00–0:30) الفكرة.** أشر إلى شريط «Lab data»، ثم افتح **Services**: OpenCanary بحالة Verified والخدمات الأربع Listening. اضغط **View logs** لترى السجل الخام.
2. **(0:30–1:00) Setup wizard.** غيّر منفذ Remote access إلى 2323، ثم **Review settings** ثم **Apply and restart**. ارجع إلى Services: TELNET على 2323. أعد المنفذ إلى 23.
3. **(1:00–1:50) الهجوم.** شغّل `attack_client.py scenario` وافتح **Overview**. النتائج:
   - `127.0.0.21` مسح ← 10
   - `127.0.0.22` مسح + 6 تخمينات ← 30
   - `127.0.0.23` مسح + 5 تخمينات + `backup_admin` ← **70 فيُحظر**
   - `127.0.0.24` صفحة الدخول + `backup_admin` ← 55
   - `127.0.0.25` تنزيل ملف طُعم وفتحه ← 50

   افتح **Sources** واضغط `127.0.0.23` لترى تفصيل الدرجة والأحداث المرتبطة.
4. **(1:50–2:20) الدليل.** افتح **Event log**، اختر حدث Fake credential used، وافتح **Log record**: السطر الأصلي من OpenCanary، وكلمة المرور مخفية.
5. **(2:20–2:50) الخداع والحظر.** افتح **Honeytokens** (تنزيل وفتح) و**Credentials**، ثم **Blocks**: افتح القرار لترى أمر `netsh advfirewall …`، ثم **Remove block**.
6. **(2:50–3:00) الخاتمة.** في GP2: تنفيذ الحظر فعلياً داخل المختبر، والخريطة، وتقرير PDF.

## وظيفة كل ملف

| الملف | الوظيفة |
|---|---|
| `Setup.cmd` | تثبيت لمرة واحدة: ينشئ `.venv` ويثبّت المكتبات. |
| `Start.cmd` | تشغيل بضغطة واحدة (يشغّل `launch.py`). |
| `launch.py` | يتأكد أن المنفذ 8000 فاضٍ، ويصحّح مسار `decoy_web` في `opencanary.conf`، ثم يشغّل `app.py`. |
| `app.py` | خادم FastAPI: يشغّل OpenCanary والـ collector ويوقفهما، ويوفّر رابط الـ Honeytoken، وبيانات اللوحة، والتحكم بـ OpenCanary، والـ Wizard. |
| `monitor.py` | واجهات قراءة فقط: كل الأحداث، والسجل الأصلي لحدث معيّن مع إخفاء كلمات المرور. لا يقبل مسار ملف من المتصفح. |
| `config.py` | كل الإعدادات: المنافذ، ملفات OpenCanary، كشف المسح، نقاط Table 4، الحد 70، dry-run، البيانات المزروعة، الـ Honeytokens. |
| `wizard.py` | يولّد `opencanary.conf` ويتحقق من الإجابات مع اسم الحقل الخاطئ. يعمل من الطرفية أيضاً (`python wizard.py`). |
| `canary.py` | الموصل: تشغيل وإيقاف OpenCanary، والتحقق من المنافذ، وتطبيق الإعداد مع التراجع. |
| `collector.py` | يقرأ الأسطر الجديدة من `opencanary.log` و`opencanary_process.txt`، ويحوّلها لأحداث، ويكشف المسح، ويحدّث الدرجة والحظر. لا يستورد سطراً مرتين. |
| `baits.py` | ينشئ `decoy_web/` (واجهة NAS + الطُعم). |
| `attack_client.py` | عميل اختبار ينفذ هجمات حقيقية على OpenCanary. |
| `database.py` | SQLite: جداول `events` و`blocks` و`state`. |
| `scoring.py` | حساب الدرجة حسب Table 4. |
| `blocker.py` | الحظر dry-run: `netsh` على Windows و`iptables` على Linux. |
| `static/*.html` | صفحات متطابقة، كل صفحة تحمّل `common.js` الذي يرسم المحتوى حسب اسم الصفحة. |
| `static/common.js` | كل الواجهة: القائمة، والجداول، والفلاتر، ونافذة التفاصيل، والـ Wizard. |
| `static/style.css`، `icons.js`، `Inter.ttf` | التصميم، وأيقونات Lucide، وخط Inter (الرخص في `icons-license.txt` و`Inter-OFL.txt`). |
| `tests/` | 28 اختباراً: الدرجة والحظر (10)، والـ collector (10)، والـ Wizard وملفات الطُعم (5)، والـ Honeytoken (3). |
| `opencanary.conf` | إعداد OpenCanary الحالي. |
| `opencanary.log` | سجل OpenCanary الخام، الدليل على أن البيانات حقيقية. لا يُحذف عند Clear data. |
| `opencanary_process.txt` | مخرجات عملية OpenCanary، وفيها سطور الوصول لصفحة الطُعم. |
| `dotdecoy.db` | قاعدة البيانات (تُنشأ تلقائياً). |
| `decoy_web/` | واجهة الطُعم وملفاته (تُنشأ تلقائياً). |

## حدود هذه النسخة

- الحظر dry-run: الأمر يُعرض ولا يُنفَّذ.
- كشف المسح يعتمد على خدمتي Database وRemote access، لأنهما تسجّلان الاتصال المجرد.
- دخول نفس المصدر على MySQL ثم Telnet خلال دقيقة قد يُحسب مسحاً (+10).
- OpenCanary غير مدعوم رسمياً على Windows، لكن الوحدات الأربع المستخدمة جُرّبت وتعمل. وحدتا `portscan` و`smb` تحتاجان Linux.
- لا يوجد تسجيل دخول للوحة لأنها على 127.0.0.1 فقط.
- ملفات الطُعم تتصل بـ `http://127.0.0.1:8000`، فتعمل عند فتحها على نفس الجهاز.
- فتح `backup.docx` في Word لم يُجرَّب آلياً؛ ملف HTML جُرّب في المتصفح.
- إنشاء ملفات طُعم جديدة من الواجهة غير موجود.
- لا توجد خريطة ولا تقارير PDF ولا تنبيهات (ضمن GP2).
