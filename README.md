# 🌐 OpsDesk - Enterprise IT Helpdesk & Operations Platform
> **نظام متكامل لإدارة عمليات وتذاكر الدعم الفني والمراقبة اللحظية للشبكات**  
> مبني بالكامل بـ **Java Standard Edition (Java SE)** ومدعوم بقاعدة بيانات علائقية **H2 Relational SQL Database** مع واجهة ويب عصرية.

---

## 📚 التوثيق الشامل ودليل المناقشة:
تم إعداد ملف توثيق تفصيلي كامل يشرح فكرة المشروع، التكنولوجيات، المخطط المعماري (Architecture)، جداول قاعدة البيانات، وخوارزميات التشفير مع دليل أسئلة وإجابات للمناقشة:
👉 **[اقرأ التوثيق الشامل في PROJECT_DOCUMENTATION.md](file:///c:/Users/hp/Desktop/Lab-Tasks%20and%20Their%20Answers/Helpdesk_Chat_Project/PROJECT_DOCUMENTATION.md)**

---

## ⚡ التشغيل السريع (1-Click Run):
لتشغيل السيرفر وقاعدة البيانات وفتح المتصفح تلقائياً:
👉 اضغط دبل كليك على ملف **[run_project.bat](file:///c:/Users/hp/Desktop/Lab-Tasks%20and%20Their%20Answers/Helpdesk_Chat_Project/run_project.bat)**

أو من خلال الـ Terminal:
```cmd
cd "c:\Users\hp\Desktop\Lab-Tasks and Their Answers\Helpdesk_Chat_Project"
java EnterpriseWebServer
```

---

## 🌐 روابط النظام:
* **بوابة النظام والشات والـ Tickets:** [http://localhost:8080](http://localhost:8080)
* **لوحة تحكم قاعدة البيانات (H2 SQL Console):** [http://localhost:8082](http://localhost:8082)  
  *(JDBC URL: `jdbc:h2:./opsdesk_db` | User Name: `sa` | Password: فارغة)*

---

## 🛠️ أبرز التقنيات المستخدمة:
- **Core Backend:** Native Java SE `HttpServer` (Zero frameworks - مبني من الصفر).
- **Concurrency:** `ThreadPoolExecutor` (16 Threads) لمعالجة الطلبات المتزامنة.
- **Hybrid Networking:** 
  - **TCP (Port 8080):** لنقل الرسائل، التذاكر، والملفات بشكل موثوق (Reliable).
  - **UDP (Port 8081):** لإرسال نبضات الفحص اللحظي وقياس سرعة الشبكة (Latency Heartbeat).
- **Security & Integrity:** تشفير متناظر **AES-128** للرسائل + بصمة **SHA-256 Checksum** للملفات المنقولة.
- **Relational Database:** محرك **H2 SQL** مدمج ومتصل عبر **JDBC**.
- **Modern UI:** واجهة ويب عصرية بالوضع الداكن (Dark Theme) مستوحاة من Slack و Linear.
