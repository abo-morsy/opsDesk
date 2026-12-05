# OpsDesk — التعديلات المضافة ودليل التشغيل

## 1. نظرة عامة
مشروع **OpsDesk** مبني بـ **Java 21 SE** مع قاعدة بيانات **H2** مدمجة وواجهة ويب في `web/index.html`.
خلال مراحل التطوير الأخيرة تم استكمال الجانب الأمني للنظام وإضافة وحدة الدعم عن بُعد (**Remote Support**) مع حزمة تشغيل مستقلة لجهاز الموظف.

---

## 2. الإضافات والتعديلات الأساسية

### 2.1 المصادقة والجلسات والصلاحيات
- **تشفير كلمات المرور (`CryptoUtils.java`, `DatabaseManager.java`):** تخزين كلمات المرور باستخدام `PBKDF2WithHmacSHA256` (`120,000` iteration) مع Salt عشوائي 16 بايت.
- **إدارة الجلسات (`SessionManager.java`):** إنشاء جلسة بـ Token عشوائي 32 بايت يُرسل في Cookie (`OPSDESK_SESSION`) بخصائص `HttpOnly` و`SameSite=Lax` وصلاحية 30 دقيقة.
- **حماية الـ APIs (`ApiAuthenticationGuard.java`):**
  - التحقق من الجلسة في كل مسارات `/api/*` المحمية وإرجاع `401` عند غيابها أو انتهائها.
  - فرض `X-CSRF-Token` على طلبات `POST / PUT / PATCH / DELETE`.
  - فصل الصلاحيات بين `Employee` و`IT_Support` من السيرفر، ومنع التسجيل العام (`/api/register`) من إنشاء حسابات دعم فني.

### 2.2 تأمين الملفات والشبكة
- **حماية المسارات (`EnterpriseWebServer.java`):** التحقق من المسار الحقيقي (Canonical Path) في `StaticFileHandler` و`FileDownloadHandler` و`FileUploadHandler` لمنع الوصول خارج المجلد المحدد.
- **قاعدة البيانات (`DatabaseManager.java`):** قصر H2 Console على `localhost:8082` فقط.
- **الشبكة:** إزالة `Access-Control-Allow-Origin: *` المفتوح، وتحديد معدل استقبال رسائل `PING:` في محرك UDP (`8081`).

### 2.3 وحدة الدعم عن بُعد (Remote Support)
- **قناة الاتصال (`RemoteRelayServer.java`):** خادم WebSocket (`wss://`) على منفذ `8443` باستخدام `TLSv1.3` / `TLSv1.2`.
- **التسجيل والموافقات (`RemoteSupportManager.java`):**
  - إصدار Token تسجيل لمرة واحدة صالح لـ 5 دقائق (`POST /api/remote/enroll-token`).
  - تشفير بيانات اعتماد الوكيل محلياً عبر **Windows DPAPI** (`AgentCredentialStore.java`).
  - **موافقة الموظف:** لا يبدأ البث إلا بعد موافقة الموظف على الجلسة، ولا يبدأ التحكم بالماوس أو الكيبورد إلا بموافقة ثانية منفصلة.
- **البث والتحكم (`ScreenCaptureService.java`, `RemoteInputController.java`):**
  - التقاط الشاشة بـ `java.awt.Robot` وضغطها بصيغة JPEG (`1280x720`).
  - تحرير جميع الأزرار المضغوطة تلقائياً (`releaseAllPressedKeys`) عند إنهاء الجلسة أو إلغاء الصلاحية.
- **الربط مع التذاكر:** ربط الجلسة برقم التذكرة (`ticketId`)، وإغلاق الجلسة تلقائياً عند حل التذكرة، وتنظيف الجلسات المعلّقة عند إعادة تشغيل السيرفر.

### 2.4 حزمة الوكيل المستقلة (`deployment/OpsDesk-Agent/`)
مجلد جاهز للنسخ على جهاز الموظف يحتوي فقط على:
- `lib/opsdesk-agent.jar`
- `config/agent.properties`
- `certs/README.md`
- `start-agent.bat`

---

## 3. طريقة التشغيل

### 3.1 تشغيل السيرفر محلياً (للتجربة على نفس الجهاز)
```bat
run_project.bat
```
ثم افتح المتصفح على `http://localhost:8080`.
حسابات التجربة الافتراضية: `admin / 123` (دعم فني) و`user_1 / 123` (موظف).

### 3.2 تشغيل السيرفر على الشبكة المحلية (جهازان على نفس الشبكة — HTTPS + WSS)
لربط جهاز الدعم الفني (السيرفر) بجهاز الموظف، يجب أن يكون **الجهازان متصلين على نفس الشبكة المحلية (نفس الراوتر / Wi-Fi / LAN)**، مثلاً:
- **جهاز السيرفر (الدعم الفني):** `192.168.1.3` (يستضيف البوابة على منفذ `8080` والـ WebSocket Relay على منفذ `8443`).
- **جهاز الموظف (الوكيل):** `192.168.1.6` (يتصل بالسيرفر على `192.168.1.3:8080` و`192.168.1.3:8443`، ويفتح البوابة من المتصفح عبر `https://192.168.1.3:8080`).

على جهاز السيرفر (`192.168.1.3`):
```bat
keytool -genkeypair -alias opsdesk -keyalg RSA -keysize 2048 ^
  -storetype PKCS12 -keystore opsdesk.p12 ^
  -dname "CN=OpsDesk-Server, OU=IT, O=OpsDesk, C=EG" ^
  -ext "SAN=dns:localhost,ip:127.0.0.1,ip:192.168.1.3" -validity 365

keytool -exportcert -alias opsdesk -keystore opsdesk.p12 -rfc -file opsdesk-server.cer
keytool -importcert -noprompt -alias opsdesk-server -file opsdesk-server.cer ^
  -keystore opsdesk-truststore.p12 -storetype PKCS12
```
ثم شغّل السيرفر:
```bat
javac -cp ".;h2.jar;remote-agent" *.java remote-agent\*.java
set OPSDESK_KEYSTORE_PATH=opsdesk.p12
set OPSDESK_KEYSTORE_PASS=<PASSWORD>
java -cp ".;h2.jar;remote-agent" EnterpriseWebServer
```
تأكد من السماح للمنفذين `8080` و`8443` (TCP) في Windows Firewall.

### 3.3 تشغيل الوكيل على جهاز الموظف (مثلاً `192.168.1.6`)
1. انسخ `deployment\OpsDesk-Agent` إلى جهاز الموظف (مثلاً `C:\OpsDesk-Agent`).
2. ضع `opsdesk-truststore.p12` داخل `C:\OpsDesk-Agent\certs\opsdesk-truststore.p12` (لا تنسخ `opsdesk.p12`).
3. من البوابة (`https://192.168.1.3:8080`) استخرج Enrollment Token من قسم **Remote Support**.
4. شغّل على جهاز الموظف:
```bat
cd C:\OpsDesk-Agent
start-agent.bat --enroll <ENROLLMENT_TOKEN>
```
في المرات التالية يكفي تشغيل `start-agent.bat` فقط، وللإيقاف اضغط `Ctrl+C`.

### 3.4 تشغيل الاختبارات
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
