# OpsDesk — Phase 1.1 Report
## Server-Side Authentication & Session Foundation

**Repository:** `c:\Users\hp\Desktop\Lab-Tasks and Their Answers\Helpdesk_Chat_Project`  
**Date:** 2026-12-05  
**Final Status:** `COMPLETE — AUTHENTICATION VERIFIED`

---

## 1. Files Inspected
- `EnterpriseWebServer.java`
- `DatabaseManager.java`
- `CryptoUtils.java`
- `TicketModel.java`
- `web/index.html`
- `run_project.bat`
- `README.md`

---

## 2. Files Created
1. `SessionManager.java` — Dedicated server-side session token generator, store, validator, expiration enforcer, and `Set-Cookie` / token-extraction helper.
2. `tests/Phase1AuthTest.java` — Automated Java 21 integration and unit test suite covering all 12 required authentication/session checks plus regression verification over real `HttpServer` and H2 JDBC.
3. `research/remote-support/phase1.1-authentication.md` — This verification report.

---

## 3. Files Modified
1. `CryptoUtils.java` — Added salted `PBKDF2WithHmacSHA256` password hashing (`hashPassword`, `verifyPassword`, `isPasswordHashed`) using `SecureRandom` salts and constant-time `MessageDigest.isEqual` verification.
2. `DatabaseManager.java` — Updated `seedDefaultData()`, `registerUser()`, and `authenticateUser()` to store and verify salted PBKDF2 hashes; added `migrateLegacyPasswords()` to safely upgrade legacy plaintext passwords in H2; added optional `opsdesk.db.url` system property override (defaulting to `jdbc:h2:./opsdesk_db;AUTO_SERVER=TRUE`) for isolated test runs.
3. `EnterpriseWebServer.java` — Extracted `createHttpServer(int port, SessionManager sessionManager)`, updated `LoginHandler` (`POST /api/login`) and `RegisterHandler` (`POST /api/register`), added `LogoutHandler` (`POST /api/logout`) and `SessionHandler` (`GET /api/session`), and fixed `parseSimpleJson()` to handle quoted special characters cleanly without breaking passwords containing `,` or `:`.
4. `web/index.html` — Minimal authentication-only adjustment: updated `logout()` to call `POST /api/logout` and added `restoreSession()` on `DOMContentLoaded` using `GET /api/session` so browser page refreshes maintain server-verified login state.

*(No ticket, chat, file-transfer, UDP telemetry, or UI redesign changes were made; no new ports were added; no external dependencies were installed; no git commits or pushes were performed.)*

---

## 4. Authentication Architecture
- **Credential Verification:** `POST /api/login` delegates exclusively to `DatabaseManager.authenticateUser(username, password)`.
- **Server-Authoritative Identity:** `DatabaseManager.authenticateUser` queries `SELECT id, username, password, role FROM users WHERE LOWER(username) = LOWER(?)`, verifies the submitted password against the stored PBKDF2 hash in Java using constant-time comparison, and returns the canonical `username` and `role` stored in H2. Any frontend-supplied role or identity is never trusted.
- **Role Normalization on Registration:** `DatabaseManager.registerUser` restricts `role` strictly to `"IT_Support"` or `"Employee"`, defaulting any unrecognized value to `"Employee"`.
- **Zero Credential Leakage:** Neither `DatabaseManager.authenticateUser` nor `/api/login`, `/api/session`, or `/api/register` ever returns password strings or PBKDF2 hashes in API responses.

---

## 5. Session Lifecycle
Implemented in `SessionManager.java`:
1. **Creation & Entropy:** On successful authentication, `SessionManager.createSession(username, role, previousToken)` uses `java.security.SecureRandom` to generate `32` random bytes (`256` bits of entropy), URL-safe Base64 encoded without padding (`43` characters).
2. **Session Fixation Prevention:** If the incoming login request presents an existing `OPSDESK_SESSION` cookie or Bearer token, that prior token is immediately removed before issuing a new token.
3. **Storage & Validation:** Active sessions live in a thread-safe `ConcurrentHashMap<String, Session>` mapping each token to `(username, role, createdAt, expiresAt, lastAccessedAt)`. Default TTL is `30` minutes (`1,800,000 ms`, configurable via constructor for testing).
4. **Expiration & Revocation:** `validateSession(token)` checks existence and `System.currentTimeMillis() <= expiresAt`; expired sessions are purged and rejected (`null`). `invalidateSession(token)` removes tokens immediately upon `POST /api/logout`.
5. **Cookie Configuration:**
   - Set on login: `OPSDESK_SESSION=<token>; Path=/; HttpOnly; SameSite=Lax; Max-Age=<ttlSeconds>`
   - Cleared on logout: `OPSDESK_SESSION=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`
   - Also sets `Cache-Control: no-store` on `/api/login`, `/api/logout`, and `/api/session`.

---

## 6. Password Storage Implementation
- **Algorithm:** `PBKDF2WithHmacSHA256` (`javax.crypto.SecretKeyFactory`) — plain SHA-256 is **not** used.
- **Parameters:** `120,000` iterations, `16`-byte (`128`-bit) `SecureRandom` salt per password, `256`-bit derived key.
- **Storage Format:** Self-describing string stored in `users.password` (`VARCHAR(255)`):  
  `pbkdf2_sha256$120000$<base64Salt>$<base64DerivedKey>`
- **Constant-Time Verification:** `MessageDigest.isEqual(expectedHash, actualHash)` prevents timing side channels during verification.
- **Legacy Account Migration:**
  - `DatabaseManager.migrateLegacyPasswords(conn)` runs during `DatabaseManager.initDatabase()` and upgrades any existing row in `users` whose `password` does not start with `pbkdf2_sha256$` to a salted PBKDF2 hash in-place.
  - As a fallback, `authenticateUser()` also supports constant-time verification + on-the-fly PBKDF2 upgrade if an un-migrated row is encountered at runtime.
  - Confirmed on the live `opsdesk_db.mv.db`: startup logged `Migrated 4 legacy user password(s) to salted PBKDF2 hashes.` and `admin` / `123` authenticated successfully afterward.

---

## 7. Database Changes
- **Schema:** No existing tables were deleted or structurally altered (`users.password` was already `VARCHAR(255)`, which accommodates the `~98`-character PBKDF2 formatted string).
- **Data Migration:** Existing user rows in `opsdesk_db.mv.db` (`4` accounts including seeded `admin`, `tech_lead`, `user_1`) were migrated in-place from plaintext passwords to salted PBKDF2 hashes without deleting tickets, messages, room messages, or file records.

---

## 8. API Behavior

| Endpoint | Method | Auth Required | Behavior & Responses |
| :--- | :--- | :--- | :--- |
| `/api/login` | `POST` | No | Validates non-empty `username` & `password` (`400` if blank). On valid credentials: rotates any prior session, sets `HttpOnly` cookie, returns `200` `{"status":"OK","username":"...","role":"...","expiresAt":...}`. On invalid credentials: returns `401` `{"status":"FAIL","message":"Invalid username or password!"}` without setting a cookie. Non-POST returns `405`. |
| `/api/logout` | `POST` | Optional | Invalidates the presented session token (if any) in `SessionManager`, clears `OPSDESK_SESSION` via `Max-Age=0`, and returns `200` `{"status":"OK","message":"Logged out successfully"}`. Non-POST returns `405`. |
| `/api/session` | `GET` | Yes (Cookie / Bearer) | Validates token via `SessionManager`. Returns `200` `{"status":"OK","authenticated":true,"username":"...","role":"...","expiresAt":...}` if valid, or `401` `{"status":"FAIL","authenticated":false,"message":"Unauthenticated or expired session"}` with zero user metadata if missing, forged, expired, or revoked. Non-GET returns `405`. |

---

## 9. Test Cases & Actual Results

### Automated Integration & Unit Suite (`tests/Phase1AuthTest.java`)
Command executed:
```powershell
javac -cp ".;h2.jar" *.java tests\Phase1AuthTest.java
java -cp ".;h2.jar;tests" Phase1AuthTest
```
Result: **`SUMMARY: PASSED=39, FAILED=0`** (exit code `0`).

| Requirement | Verified Assertions & Observed Outcome |
| :--- | :--- |
| 1. Successful login | `POST /api/login` with valid `admin`/`123` returned `200`, `status:OK`, canonical username & `IT_Support` role. |
| 2. Invalid password | `POST /api/login` with wrong password returned `401` and no `Set-Cookie` header. |
| 3. Unknown username | `POST /api/login` with `nobody_xyz` returned `401`. |
| 4. Session creation | Verified `Set-Cookie` includes `OPSDESK_SESSION=`, `HttpOnly`, `SameSite=Lax`, `Path=/`. |
| 5. Session validation | `GET /api/session` with valid cookie returned `200`, `authenticated:true`, `username:admin`, `role:IT_Support`. |
| 6. Invalid session token | Forged cookie and unauthenticated `GET /api/session` both returned `401` with `authenticated:false` and no identity disclosure. |
| 7. Expired session | Real `HttpServer` configured with `SessionManager(150ms)` accepted login (`200`), waited `230ms`, and rejected `GET /api/session` with `401` while purging active session count to `0`. |
| 8. Logout | `POST /api/logout` returned `200` and cleared cookie (`Max-Age=0`). |
| 9. Reuse of revoked token | `GET /api/session` reusing the post-logout token returned `401`. |
| 10. Token unpredictability & entropy + fixation | `1,000` generated tokens decoded to `32` bytes (`256` bits), were `100%` unique, and every one of the `256` bit positions fell within `[400, 600]` set bits out of `1,000`. Re-logging in with an existing cookie immediately revoked the prior token and issued a new one. |
| 11. No password hashes exposed | Verified all `users.password` DB values use `pbkdf2_sha256$...`, identical inputs yield different salted hashes, and `/api/login` & `/api/session` bodies contain no hash or password strings. |
| 12. Existing login compatibility | Pre-seeded plaintext user (`oldPass:with,specials` containing `:` and `,`) was migrated during `initDatabase()` and authenticated with `200`. |

### Live Application Verification (`EnterpriseWebServer` on Port `8080` with `opsdesk_db.mv.db`)
- Startup log confirmed H2 initialization, migration of `4` existing user rows (`Migrated 4 legacy user password(s) to salted PBKDF2 hashes.`), HTTP on `8080`, UDP on `8081`, and H2 Console on `8082`.
- Live HTTP calls verified:
  - `GET /api/session` (unauthenticated) -> `401`
  - `POST /api/login` (`admin`/`123`) -> `200` with `43`-char `OPSDESK_SESSION` cookie
  - `GET /api/session` (authenticated) -> `200`
  - `POST /api/logout` -> `200`
  - `GET /api/session` (after logout & manual replay of old cookie) -> `401`

---

## 10. Regression Test Results
Verified against both the isolated `HttpServer` test run (`Phase1AuthTest`) and the live `EnterpriseWebServer` instance on port `8080`:
- `GET /` -> `200` (`web/index.html` served intact)
- `POST /api/register` + subsequent PBKDF2 login -> `200`
- `POST /api/messages` & `GET /api/messages` -> `200`
- `POST /api/tickets` & `GET /api/tickets` -> `200`
- `POST /api/files/upload` & `GET /api/files/download` -> `200` (exact payload bytes matched)
- `GET /api/metrics` & `GET /api/audit/report` -> `200`

---

## 11. Known Limitations & Security Considerations
1. **Plaintext HTTP Transport (Critical Limitation):** `EnterpriseWebServer` currently uses `com.sun.net.httpserver.HttpServer` over unencrypted HTTP (`http://localhost:8080`). Consequently, **login credentials and `OPSDESK_SESSION` cookies are NOT encrypted in transit**, and the `Secure` cookie attribute is intentionally omitted so HTTP sessions function on localhost/LAN. Switching to `HttpsServer` (TLS) is required before production or untrusted-network deployment.
2. **In-Memory Session Store:** `SessionManager` stores active sessions in JVM memory (`ConcurrentHashMap`); restarting `EnterpriseWebServer` invalidates active user sessions and requires re-login.
3. **Existing API Endpoints Still Unauthenticated by Scope:** Per Phase 1.1 restrictions (*"Do not modify existing ticket functionality. Do not modify existing chat functionality."*), `/api/messages`, `/api/tickets*`, `/api/room_messages`, `/api/files*`, `/api/metrics`, and `/api/audit/report` have not yet been wrapped with session/RBAC enforcement. Enforcing `SessionManager` guards on privileged and Remote Support endpoints should occur in the next hardening/session-authorization phase before enabling Remote Desktop actions.
4. **H2 Console Exposure:** Port `8082` still uses `-webAllowOthers` with empty `sa` password as inherited from the pre-existing setup.
