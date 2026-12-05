# OpsDesk — Phase 1.3 Report
## Complete Security Hardening & Network Readiness

**Repository:** `C:\Users\hp\Desktop\Lab-Tasks and Their Answers\Helpdesk_Chat_Project`  
**Date:** 2026-12-05  
**Final Status:** `COMPLETE — SECURITY HARDENING VERIFIED`

---

## 1. Exact Files Inspected
- `EnterpriseWebServer.java`
- `SessionManager.java`
- `ApiAuthenticationGuard.java`
- `DatabaseManager.java`
- `CryptoUtils.java`
- `web/index.html`
- `run_project.bat`
- `tests/Phase1AuthTest.java`
- `tests/Phase121ApiAuthTest.java`
- `tests/Phase122RbacTest.java`

---

## 2. Exact Files Created & Modified

### Created
1. `tests/Phase13SecurityHardeningTest.java` — Automated security test suite verifying path traversal protection, H2 Console localhost-only binding, CSRF protection, HTTPS/TLS 1.2+ enforcement, `; Secure` cookie behavior, and no silent HTTP fallback.
2. `research/remote-support/phase1.3-security-hardening.md` — This Phase 1.3 verification report.

### Modified
1. `SessionManager.java` — Added a per-session 256-bit `SecureRandom` `csrfToken` bound to each `Session` instance.
2. `ApiAuthenticationGuard.java` — Added constant-time `X-CSRF-Token` validation (`MessageDigest.isEqual`) on all state-changing authenticated HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`), rejecting missing/invalid/cross-session CSRF tokens with HTTP `403`.
3. `EnterpriseWebServer.java` —
   - Added `resolveSafeChildPath(Path baseDir, String rawRelativeInput, boolean singleFilenameOnly)` and applied it to `StaticFileHandler`, `FileDownloadHandler`, and `FileUploadHandler`.
   - Hardened `startH2Console()` by removing `-webAllowOthers`, passing `-properties null` (preventing inherited `webAllowOthers=true` from `~/.h2.server.properties`), and supporting disablement via `-Dopsdesk.h2.console=false` / `OPSDESK_H2_CONSOLE=false`.
   - Updated `LoginHandler`, `SessionHandler`, and `LogoutHandler` to issue/validate `csrfToken` and set `; Secure` on `OPSDESK_SESSION` cookies when running over TLS.
   - Added `createConfiguredServer(...)` and `createHttpsServer(...)` using `HttpsServer` + `SSLContext` enforcing `TLSv1.3` and `TLSv1.2`, configurable via `-Dopsdesk.keystore.path` / `-Dopsdesk.keystore.pass` (or `OPSDESK_KEYSTORE_PATH` / `OPSDESK_KEYSTORE_PASS`), refusing silent fallback to plaintext HTTP unless `-Dopsdesk.dev.insecureHttp=true` / `OPSDESK_DEV_INSECURE_HTTP=true` is explicitly set.
4. `DatabaseManager.java` — Made DB username and password configurable via `-Dopsdesk.db.user` / `OPSDESK_DB_USER` and `-Dopsdesk.db.pass` / `OPSDESK_DB_PASS` (defaulting to local dev `sa`/`""` without hardcoding production credentials).
5. `web/index.html` — Updated `submitLogin()`, `restoreSession()`, `logout()`, `handleSendChat()`, `submitNewTicket()`, `claimTicket()`, `resolveTicket()`, `handleSendPrivateChat()`, and `handleFileUpload()` to store `csrfToken` in JS memory (never `localStorage`) and transmit it via `X-CSRF-Token` on `POST` requests.
6. `run_project.bat` — Explicitly passes `-Dopsdesk.dev.insecureHttp=true` for local 1-click development launches when no keystore is configured.
7. `tests/Phase1AuthTest.java`, `tests/Phase121ApiAuthTest.java`, `tests/Phase122RbacTest.java` — Updated authenticated `POST` test requests to send the session-bound `X-CSRF-Token` header.

---

## 3. Implementation Details

### Task 1 — Path Traversal Protection
- `EnterpriseWebServer.resolveSafeChildPath(...)` performs:
  1. Null-byte rejection (`\0` and `%00`).
  2. Single-pass URL decoding (`URLDecoder.decode`) followed by rejection of residual `%` (blocks double-encoding such as `%252e%252e`), backslashes (`\`), and colons (`:` Windows drive prefixes / ADS).
  3. Segment validation rejecting empty, `.`, and `..` path segments (and `/` when `singleFilenameOnly = true` on `FileDownloadHandler` / `FileUploadHandler`).
  4. Canonicalization (`toRealPath()` / `normalize()`) and strict containment verification (`candidate.startsWith(canonicalBase)`).
  5. Symlink rejection (`!Files.isSymbolicLink(candidate)`), regular-file check, and real-path containment re-check.
- Error responses return generic `403 Forbidden path` / `404 File not found` without leaking local filesystem paths.

### Task 2 — H2 Console Hardening
- Removed `-webAllowOthers` and added `-properties null` in `startH2Console()` so H2 cannot load legacy `webAllowOthers=true` settings from `%USERPROFILE%\.h2.server.properties`.
- Verified `WebServer.getAllowOthers() == false`, localhost `127.0.0.1:8082` returns `200`, and non-loopback interface access (`192.168.233.1:8082`) is rejected.
- Added `-Dopsdesk.h2.console=false` / `OPSDESK_H2_CONSOLE=false` toggle to disable the console completely when not needed.

### Task 3 — CSRF Protection
- Each authenticated `Session` generates an independent 256-bit `SecureRandom` `csrfToken` while keeping `OPSDESK_SESSION` `HttpOnly` and inaccessible to JavaScript.
- `ApiAuthenticationGuard` validates `X-CSRF-Token` using constant-time `MessageDigest.isEqual` on all `POST`, `PUT`, `PATCH`, and `DELETE` requests to protected endpoints; `LogoutHandler` also validates `X-CSRF-Token` when an active session is present.
- Missing, forged, or cross-session CSRF tokens are rejected with HTTP `403`.

### Task 4 — HTTPS / TLS
- `createHttpsServer(...)` configures `com.sun.net.httpserver.HttpsServer` with `PKCS12` or `JKS` keystores and enforces `TLSv1.3` and `TLSv1.2` via `SSLParameters.setProtocols(...)`.
- `createConfiguredServer(...)` fails closed (`IllegalStateException`) if keystore configuration is missing and `-Dopsdesk.dev.insecureHttp=true` is not explicitly provided.
- When TLS is active, `OPSDESK_SESSION` cookies include the `; Secure` attribute.

---

## 4. Security & Regression Test Results

### Exact Commands Executed
```powershell
cd "c:\Users\hp\Desktop\Lab-Tasks and Their Answers\Helpdesk_Chat_Project"
javac -cp ".;h2.jar" *.java tests\Phase1AuthTest.java tests\Phase121ApiAuthTest.java tests\Phase122RbacTest.java tests\Phase13SecurityHardeningTest.java
java -cp ".;h2.jar;tests" Phase13SecurityHardeningTest
java -cp ".;h2.jar;tests" Phase122RbacTest
java -cp ".;h2.jar;tests" Phase121ApiAuthTest
java -cp ".;h2.jar;tests" Phase1AuthTest
```

### Observed Results
| Suite | Passed | Failed | Exit Code |
| :--- | :---: | :---: | :---: |
| `Phase13SecurityHardeningTest` | `42` | `0` | `0` |
| `Phase122RbacTest` | `23` | `0` | `0` |
| `Phase121ApiAuthTest` | `40` | `0` | `0` |
| `Phase1AuthTest` | `39` | `0` | `0` |
| **Total** | **`144`** | **`0`** | **`0`** |

Key Phase 1.3 assertions verified:
- Static and download traversal payloads (`../`, `%2e%2e`, `..%5c`, `%252e%252e`, `%00`, `C:\Windows\win.ini`, nested paths) all returned `403` with zero file leakage.
- Legitimate static assets, file uploads, downloads, tickets, chat, rooms, and audit reports all succeeded (`200`).
- Missing, forged, and cross-session `X-CSRF-Token` headers on `POST` endpoints (including authenticated `/api/logout`) returned `403`; valid tokens returned `200`.
- H2 Console reported `webAllowOthers=false`, served `127.0.0.1:8082` (`200`), and rejected non-loopback IP `192.168.233.1:8082`.
- `createConfiguredServer` refused silent HTTP fallback (`IllegalStateException`), started `HttpsServer` with a `keytool`-generated PKCS12 keystore, negotiated `TLSv1.3`, set `; Secure` + `HttpOnly` on `OPSDESK_SESSION`, and rejected plaintext HTTP requests on the HTTPS port.

---

## 5. Windows HTTPS Certificate Setup & Trust Instructions

1. **Generate a PKCS12 development/LAN keystore (outside Git repo or in a gitignored path):**
   ```powershell
   keytool -genkeypair -alias opsdesk -keyalg RSA -keysize 2048 -storetype PKCS12 ^
     -keystore C:\opsdesk-certs\opsdesk.p12 -storepass "<STRONG_PASSWORD>" -keypass "<STRONG_PASSWORD>" ^
     -dname "CN=localhost, OU=OpsDesk, O=Lab, C=EG" ^
     -ext "SAN=dns:localhost,ip:127.0.0.1,ip:<YOUR_LAN_IP>" -validity 365
   ```
2. **Export and trust the certificate on Windows (if testing from browsers without warnings):**
   ```powershell
   keytool -exportcert -alias opsdesk -keystore C:\opsdesk-certs\opsdesk.p12 -storepass "<STRONG_PASSWORD>" -rfc -file C:\opsdesk-certs\opsdesk.cer
   ```
   Double-click `opsdesk.cer` -> **Install Certificate** -> **Current User** (or Local Machine) -> **Place all certificates in the following store** -> **Trusted Root Certification Authorities**.
3. **Run OpsDesk in HTTPS mode (without committing secrets):**
   ```powershell
   java -Dopsdesk.keystore.path="C:\opsdesk-certs\opsdesk.p12" -Dopsdesk.keystore.pass="<STRONG_PASSWORD>" -Dopsdesk.h2.console=false -cp ".;h2.jar" EnterpriseWebServer
   ```
   Access at `https://localhost:8080` (or `https://<YOUR_LAN_IP>:8080`).

---

## 6. Remaining Limitations & Trusted-LAN Readiness Assessment

### Remaining Limitations
1. **Unauthenticated UDP Telemetry Port (`8081`):** `startUDPEngine()` echoes `PING:` packets in plaintext without authentication or rate limiting.
2. **CORS Wildcard Header (`Access-Control-Allow-Origin: *`):** `sendResponse(...)` sets `*`; while `OPSDESK_SESSION` is `HttpOnly` and CSRF-protected, tightening `Access-Control-Allow-Origin` to the configured origin is recommended before exposing beyond a trusted LAN.
3. **Unbounded Thread Pool & Non-Atomic Metrics:** `HttpServer` still uses `Executors.newCachedThreadPool()` and `totalPackets` / `totalBytes` are non-atomic counters.
4. **H2 DB Credentials Default:** If `OPSDESK_DB_PASS` is unset on localhost dev, `DatabaseManager` uses the pre-existing `sa`/`""` credential; for LAN/shared deployments, configure `OPSDESK_DB_USER` and `OPSDESK_DB_PASS` after setting the H2 user password.
5. **External CDN Assets in `web/index.html`:** Tailwind CSS (`cdn.tailwindcss.com`) and Google Fonts load from external CDNs when online.

### Is OpsDesk Safe to Test Over a Trusted LAN?
**Yes — when started in HTTPS mode** (`-Dopsdesk.keystore.path` & `-Dopsdesk.keystore.pass` configured, with H2 Console disabled or localhost-only). Under HTTPS mode:
- Credentials, `OPSDESK_SESSION` cookies (`HttpOnly; SameSite=Lax; Secure`), and `X-CSRF-Token` values are protected in transit by TLS 1.2/1.3.
- All private endpoints enforce server-side session auth, RBAC, and CSRF validation.
- File upload/download and static serving enforce canonical path containment.
- H2 Web Console cannot be accessed by other LAN hosts.

*(It is **not** safe over a LAN if launched with `-Dopsdesk.dev.insecureHttp=true`, which is strictly for single-machine localhost development.)*
