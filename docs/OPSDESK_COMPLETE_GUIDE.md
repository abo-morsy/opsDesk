# دليل OpsDesk الشامل — الإضافات الجديدة وطريقة التشغيل

هذا الدليل يجمع كل ما تمت إضافته وتطويره في مشروع **OpsDesk** مع خطوات التشغيل الكاملة للسيرفر والعميل (Standalone Remote Agent) والاختبارات.

---

## أولاً: ملخص المكونات والإضافات الجديدة

### 1. نظام المصادقة والجلسات والصلاحيات (Authentication, Sessions & RBAC)
- **تشفير كلمات المرور (`CryptoUtils.java`, `DatabaseManager.java`):** ترقية كلمات المرور إلى **PBKDF2WithHmacSHA256** (`120,000` iteration + Salt عشوائي 16 بايت).
- **إدارة الجلسات (`SessionManager.java`):** إصدار جلسات بتوكن عشوائي 32 بايت (`SecureRandom`) في Cookie آمن (`OPSDESK_SESSION` مع `HttpOnly` و`SameSite=Lax`) ومدة صلاحية 30 دقيقة.
- **حماية الـ APIs و CSRF (`ApiAuthenticationGuard.java`):**
  - فرض تسجيل الدخول على جميع مسارات `/api/*` الخاصة.
  - فرض `X-CSRF-Token` على جميع طلبات التعديل (`POST`, `PUT`, `PATCH`, `DELETE`).
  - فصل الصلاحيات (`Employee` مقابل `IT_Support`) على السيرفر، ومنع التسجيل العام من منح صلاحيات `IT_Support`.

### 2. التحصين الأمني الشامل (Security Hardening)
- **منع Path Traversal:** التحقق من المسارات وتطبيعها (Canonicalization) في `StaticFileHandler` و`FileDownloadHandler` و`FileUploadHandler`.
- **تأمين H2 Console:** حصر لوحة تحكم قاعدة البيانات على `localhost` فقط (منفذ `8082`) بدون `-webAllowOthers`.
- **تأمين CORS و UDP:**
  - إزالة `Access-Control-Allow-Origin: *` غير المشروط.
  - إضافة Rate Limiting وفحص حجم وصيغة رسائل `PING:` في محرك الـ UDP (منفذ `8081`).

### 3. نظام الدعم عن بُعد (Remote Support System)
- **طبقة الاتصال المشفر (`RemoteRelayServer.java`):** خادم WebSocket متوافق مع RFC 6455 يعمل عبر **`wss://`** (منفذ `8443`، `TLSv1.3`/`TLSv1.2`) مع التحقق من الفريمات وحدود الحجم ومعدل الإرسال.
- **منطق الجلسات والموافقات (`RemoteSupportManager.java`):**
  - تسجيل الأجهزة (Enrollment) عبر توكن استخدام واحد صالح لـ 5 دقائق (`POST /api/remote/enroll-token` ← `POST /api/remote/enroll`).
  - حفظ بيانات اعتماد الوكيل على جهاز الموظف باستخدام **Windows DPAPI** (`AgentCredentialStore.java`).
  - **موافقة الموظف الصريحة (Consent):** لا تبدأ أي جلسة مشاهدة أو بث شاشة إلا بعد ضغط الموظف على **Approve** في البوابة.
- **البث المباشر للشاشة (`ScreenCaptureService.java`):**
  - التقاط الشاشات المتعددة عبر `java.awt.Robot` وضغطها إلى JPEG (`1280x720`) مع منع التراكم والالتزام بالموافقة.
- **التحكم عن بُعد بالماوس والكيبورد (`RemoteInputController.java`):**
  - دورة موافقة منفصلة تماماً للتحكم (`CONTROL_AWAITING_CONSENT` ← `CONTROL_ACTIVE`).
  - صلاحية مؤقتة للتحكم، وإيقاف فوري بضغطة زر من الموظف (**Stop Control Immediately**)، مع تحرير أي أزرار مضغوطة تلقائياً (`releaseAllPressedKeys()`) عند الفصل أو الإلغاء.

### 4. التكامل مع التذاكر والاعتمادية (Tickets Integration & Reliability)
- ربط جلسة الدعم عن بُعد برقم التذكرة (`ticketId`) والتحقق من وجود التذكرة وصلاحية المهندس ومطابقة مالك الجهاز.
- إنهاء أي جلسة دعم عن بُعد وإيقاف التحكم تلقائياً بمجرد حل التذكرة (**Resolve**).
- معالجة انقطاع الاتصال المفاجئ وتنظيف الجلسات/الأجهزة المعلّقة عند إعادة تشغيل السيرفر (`resetStaleRemoteStatesOnStartup`).
- دمج أزرار **Remote** وعمود التذكرة والمدة ومؤشر **SCREEN SHARING ACTIVE** داخل واجهة [web/index.html](file:///c:/Users/hp/Desktop/Lab-Tasks%20and%20Their%20Answers/Helpdesk_Chat_Project/web/index.html).

### 5. حزمة الوكيل المستقلة (Standalone Remote Agent Package)
- مجلد جاهز للنقل على جهاز الموظف: [deployment/OpsDesk-Agent/](file:///c:/Users/hp/Desktop/Lab-Tasks%20and%20Their%20Answers/Helpdesk_Chat_Project/deployment/OpsDesk-Agent/README.md)
- يحتوي على `lib/opsdesk-agent.jar` و`config/agent.properties` و`start-agent.bat` بدون أي ملفات سيرفر أو مفاتيح خاصة (`opsdesk.p12`).

---

## ثانياً: طريقة التشغيل (خطوة بخطوة)

### أ) تشغيل السيرفر محلياً للتجربة (Development HTTP Mode)
1. تأكد من تثبيت **Java 21 LTS**.
2. شغّل الملف التالي بالضغط المزدوج أو من الـ Terminal:
   ```bat
   run_project.bat
   ```
3. افتح المتصفح على: `http://localhost:8080`
   - حسابات افتراضية للتجربة:
     - **IT_Support:** `admin` / `123`
     - **Employee:** `user_1` / `123`

---

### ب) تشغيل السيرفر على الشبكة المحلية (LAN Production HTTPS + WSS)
على جهاز السيرفر (مثال: IP `192.168.1.3`):

1. **إنشاء شهادة السيرفر (`opsdesk.p12`) شاملة للـ IP:**
   ```bat
   keytool -genkeypair -alias opsdesk -keyalg RSA -keysize 2048 ^
     -storetype PKCS12 -keystore opsdesk.p12 ^
     -dname "CN=OpsDesk-Server, OU=IT, O=OpsDesk, C=EG" ^
     -ext "SAN=dns:localhost,ip:127.0.0.1,ip:192.168.1.3" -validity 365
   ```
2. **تصدير الشهادة العامة فقط وبناء TrustStore للموظف (لا تنسخ `opsdesk.p12` أبداً للموظف):**
   ```bat
   keytool -exportcert -alias opsdesk -keystore opsdesk.p12 -rfc -file opsdesk-server.cer
   keytool -importcert -noprompt -alias opsdesk-server -file opsdesk-server.cer ^
     -keystore opsdesk-truststore.p12 -storetype PKCS12
   ```
3. **ترجمة وتشغيل السيرفر بوضع TLS:**
   ```bat
   javac -cp ".;h2.jar;remote-agent" *.java remote-agent\*.java
   set OPSDESK_KEYSTORE_PATH=opsdesk.p12
   set OPSDESK_KEYSTORE_PASS=<كلمة_سر_الـKeystore>
   java -cp ".;h2.jar;remote-agent" EnterpriseWebServer
   ```
4. تأكد من فتح المنافذ التالية في **Windows Firewall** على جهاز السيرفر:
   - `8080/TCP` (HTTPS Portal)
   - `8443/TCP` (WSS Remote Relay)

---

### ج) تشغيل الوكيل المستقل على جهاز الموظف (مثال: `192.168.1.6`)
1. انسخ مجلد `deployment\OpsDesk-Agent` إلى جهاز الموظف (مثلاً `C:\OpsDesk-Agent`).
2. ضع ملف الشهادة العامة `opsdesk-truststore.p12` في المسار:
   `C:\OpsDesk-Agent\certs\opsdesk-truststore.p12`
3. تأكد من إعدادات `C:\OpsDesk-Agent\config\agent.properties`:
   ```properties
   serverHost=192.168.1.3
   httpsPort=8080
   wsPort=8443
   truststorePath=certs/opsdesk-truststore.p12
   devInsecure=false
   ```
4. سجّل الدخول في بوابة OpsDesk (`https://192.168.1.3:8080`)، وادخل على تبويب **Remote Support** واضغط **Generate Enrollment Token**.
5. على جهاز الموظف شغّل:
   ```bat
   cd C:\OpsDesk-Agent
   start-agent.bat --enroll <ENROLLMENT_TOKEN>
   ```
   وأدخل كلمة سر الـ TrustStore عند الطلب (أو ضعها في متغير البيئة `OPSDESK_TRUSTSTORE_PASS`).
6. في المرات القادمة يكفي تشغيل:
   ```bat
   start-agent.bat
   ```
   وللإيقاف اضغط `Ctrl+C` داخل نافذة الوكيل.

---

### د) تشغيل الاختبارات الآلية (Automated Tests)
لتجميع المشروع وتشغيل جميع الاختبارات في مجلد مؤقت نظيف:

```powershell
$buildDir = Join-Path $env:TEMP "opsdesk_test_build"
New-Item -ItemType Directory -Force -Path $buildDir | Out-Null
javac --release 21 -cp ".;h2.jar;remote-agent" -d $buildDir *.java remote-agent\*.java tests\*.java

java -cp "$buildDir;h2.jar" Phase1AuthTest
java -cp "$buildDir;h2.jar" Phase121ApiAuthTest
java -cp "$buildDir;h2.jar" Phase122RbacTest
java -cp "$buildDir;h2.jar" Phase13SecurityHardeningTest
java -cp "$buildDir;h2.jar" Phase2RemoteCommunicationTest
java -cp "$buildDir;h2.jar" Phase3ScreenStreamingTest
java -cp "$buildDir;h2.jar" Phase4RemoteInputTest
java -cp "$buildDir;h2.jar" Phase5IntegrationTest
java -cp "$buildDir;h2.jar" StandaloneAgentPackageTest
```
