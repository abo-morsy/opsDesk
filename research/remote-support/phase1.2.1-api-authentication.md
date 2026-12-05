# OpsDesk — Phase 1.2.1 Report
## Central Server-Side API Authentication Enforcement

**Repository:** `c:\Users\hp\Desktop\Lab-Tasks and Their Answers\Helpdesk_Chat_Project`  
**Date:** 2026-12-05  
**Final Status:** `COMPLETE — API AUTHENTICATION VERIFIED`

---

## 1. Complete HTTP API Inventory & Classification

Every HTTP route registered in `EnterpriseWebServer.createHttpServer(int, SessionManager)`:

| Route | Methods | Classification | Guard / Handler | Identity Handling |
| :--- | :--- | :--- | :--- | :--- |
| `/` (and static paths) | `GET` | **PUBLIC** | `StaticFileHandler` | Serves `web/index.html` and static frontend assets |
| `/api/login` | `POST` | **PUBLIC** | `LoginHandler` | Verifies credentials against H2 PBKDF2 hashes; sets `OPSDESK_SESSION` `HttpOnly` cookie |
| `/api/logout` | `POST` | **PUBLIC (Idempotent)** | `LogoutHandler` | Invalidates presented session token (if any) and clears `OPSDESK_SESSION` cookie |
| `/api/register` | `POST` | **PUBLIC** | `RegisterHandler` | Registers new user with PBKDF2 hash and normalized role |
| `/api/session` | `GET` | **PROTECTED** | `ApiAuthenticationGuard` -> `SessionHandler` | Returns server-verified `username` and `role` |
| `/api/messages` | `GET`, `POST` | **PROTECTED** | `ApiAuthenticationGuard` -> `MessagesHandler` | `POST` uses `session.getUsername()` & `session.getRole()` |
| `/api/tickets` | `GET`, `POST` | **PROTECTED** | `ApiAuthenticationGuard` -> `TicketsHandler` | `POST` uses `session.getUsername()` as `creator` |
| `/api/tickets/claim` | `POST` | **PROTECTED** | `ApiAuthenticationGuard` -> `TicketClaimHandler` | Uses `session.getUsername()` as assigned engineer |
| `/api/tickets/resolve` | `POST` | **PROTECTED** | `ApiAuthenticationGuard` -> `TicketResolveHandler` | Uses `session.getUsername()` as resolving engineer |
| `/api/room_messages` | `GET`, `POST` | **PROTECTED** | `ApiAuthenticationGuard` -> `RoomMessagesHandler` | `POST` uses `session.getUsername()` as `sender` |
| `/api/files` | `GET` | **PROTECTED** | `ApiAuthenticationGuard` -> `FilesHandler` | Lists file metadata from H2 |
| `/api/files/upload` | `POST` | **PROTECTED** | `ApiAuthenticationGuard` -> `FileUploadHandler` | Records `session.getUsername()` as `uploader` |
| `/api/files/download` | `GET` | **PROTECTED** | `ApiAuthenticationGuard` -> `FileDownloadHandler` | Downloads stored file |
| `/api/metrics` | `GET` | **PROTECTED** | `ApiAuthenticationGuard` -> `MetricsHandler` | Returns system telemetry counters |
| `/api/audit/report` | `GET` | **PROTECTED** | `ApiAuthenticationGuard` -> `AuditReportHandler` | Exports H2 audit report |

---

## 2. Files Created & Modified

### Created
1. `ApiAuthenticationGuard.java` — Central `HttpHandler` wrapper enforcing `OPSDESK_SESSION` cookie authentication via `SessionManager` and passing server-verified `SessionManager.Session` to protected handlers.
2. `tests/Phase121ApiAuthTest.java` — Automated HTTP integration test suite verifying `401` fail-closed behavior and `200` authenticated operation across every private and public endpoint.
3. `research/remote-support/phase1.2.1-api-authentication.md` — This verification report.

### Modified
1. `EnterpriseWebServer.java` — Wrapped all 11 protected endpoints with `ApiAuthenticationGuard.protect(sessionManager, ...)`, refactored protected handlers to implement `ApiAuthenticationGuard.AuthenticatedHandler`, and replaced client-supplied `sender`, `role`, `creator`, `engineer`, and hardcoded `"Uploader"` values with server-verified `session.getUsername()` and `session.getRole()`.
2. `web/index.html` — Minimal compatibility update: added `credentials: 'same-origin'` on polling fetches and `handleUnauthorizedResponse(res)` to stop polling timers, clear local UI state, and re-display `#authModal` on HTTP `401`. No UI redesign, no `localStorage`, and no token exposure to JavaScript.
3. `tests/Phase1AuthTest.java` — Updated regression requests for `/api/messages`, `/api/tickets`, `/api/files/*`, and `/api/audit/report` to include the authenticated `OPSDESK_SESSION` cookie now required by those protected endpoints.

*(No RemoteAgent, screen capture, mouse/keyboard control, WebSockets, new network ports, database schema changes, password-hashing changes, RBAC rules, external dependencies, or git commits were introduced.)*

---

## 3. Authentication Guard Architecture

`ApiAuthenticationGuard` uses the Decorator / Wrapper pattern around `HttpHandler`:
1. **Cookie-Only Extraction:** `extractSessionCookie(HttpExchange)` reads `Cookie` request headers and extracts `OPSDESK_SESSION`. Non-cookie `Authorization: Bearer` headers are rejected on protected API endpoints (verified by test `14b`).
2. **Central Validation:** Calls `sessionManager.validateSession(token)` which checks existence, expiration, and revocation.
3. **Fail-Closed Rejection:** Missing, forged, expired, or revoked tokens immediately receive HTTP `401` with `Cache-Control: no-store` and `{"status":"FAIL","authenticated":false,"message":"Authentication required"}` without invoking the underlying handler or leaking user data.
4. **Server-Authoritative Identity:** Passes the validated `SessionManager.Session` to `AuthenticatedHandler.handle(exchange, session)`, ensuring handlers derive `username` and `role` solely from the server-side session rather than request JSON fields.

---

## 4. Test Cases & Actual Results

### Phase 1.2.1 Suite (`tests/Phase121ApiAuthTest.java`)
Command executed:
```powershell
javac -cp ".;h2.jar" *.java tests\Phase1AuthTest.java tests\Phase121ApiAuthTest.java
java -cp ".;h2.jar;tests" Phase121ApiAuthTest
```
Result: **`PHASE 1.2.1 SUMMARY: PASSED=39, FAILED=0`** (exit code `0`).

Verified assertions:
- Public routes `GET /`, `POST /api/register`, and `POST /api/login` succeed (`200`) without prior session.
- Unauthenticated `GET /api/tickets`, `POST /api/tickets`, `POST /api/tickets/claim`, `POST /api/tickets/resolve`, `GET /api/messages`, `POST /api/messages`, `GET /api/room_messages`, `POST /api/room_messages`, `GET /api/files`, `POST /api/files/upload`, `GET /api/files/download`, `GET /api/metrics`, and `GET /api/audit/report` all return HTTP `401`.
- Authenticated requests with a valid `OPSDESK_SESSION` cookie return HTTP `200` across all 11 protected endpoints.
- Anti-spoofing verified: `POST /api/tickets` with `"creator":"spoofed_admin"` stores `"user_1"` (session user), and `POST /api/messages` with `"sender":"spoofed_admin","role":"IT_Support"` stores `"user_1"` / `"Employee"`.
- Forged `OPSDESK_SESSION` cookie and `Authorization: Bearer` without cookie both return HTTP `401`.
- Revoked cookie after `POST /api/logout` returns HTTP `401` on `/api/tickets` and `/api/messages`.
- Expired cookie (real `HttpServer` with `150ms` TTL after `230ms` sleep) returns HTTP `401` on `/api/tickets`.

### Phase 1.1 Regression Suite (`tests/Phase1AuthTest.java`)
Command executed:
```powershell
java -cp ".;h2.jar;tests" Phase1AuthTest
```
Result: **`SUMMARY: PASSED=39, FAILED=0`** (exit code `0`), confirming login, logout, session validation, PBKDF2 legacy migration, token entropy/rotation, and authenticated ticket/chat/file/audit flows remain operational.

---

## 5. Remaining Security Issues (Out of Scope for Phase 1.2.1)
1. **No Role-Based Authorization (RBAC) on Server:** Any authenticated `Employee` can currently invoke `/api/tickets/claim`, `/api/tickets/resolve`, or `/api/audit/report`. Server-side RBAC is deferred to the next phase.
2. **Plaintext HTTP Transport:** Credentials and `OPSDESK_SESSION` cookies travel over unencrypted HTTP (`8080`) until TLS (`HttpsServer`) is enabled.
3. **Path Traversal in File Handlers:** `StaticFileHandler` and `FileDownloadHandler` do not yet canonicalize and constrain paths against `web/` and `server_storage/`.
4. **H2 Console Exposure:** Port `8082` still binds with `-webAllowOthers` and empty `sa` password.
