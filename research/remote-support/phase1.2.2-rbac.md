# OpsDesk — Phase 1.2.2 Report
## Server-Side RBAC & Registration Security

**Repository:** `C:\Users\hp\Desktop\Lab-Tasks and Their Answers\Helpdesk_Chat_Project`  
**Date:** 2026-12-05  
**Final Status:** `COMPLETE — RBAC VERIFIED`

---

## 1. Exact Files Inspected
- `SessionManager.java`
- `ApiAuthenticationGuard.java`
- `EnterpriseWebServer.java`
- `DatabaseManager.java`
- `web/index.html`
- `tests/Phase1AuthTest.java`
- `tests/Phase121ApiAuthTest.java`
- `research/remote-support/phase1.1-authentication.md`
- `research/remote-support/phase1.2.1-api-authentication.md`

---

## 2. Exact Files Created & Modified

### Created
1. `tests/Phase122RbacTest.java` — Automated HTTP + H2 JDBC test suite covering self-registration security, server-side RBAC enforcement, anti-role-spoofing, DB non-mutation on `403`, and employee/support workflows.
2. `research/remote-support/phase1.2.2-rbac.md` — This verification report.

### Modified
1. `ApiAuthenticationGuard.java` — Added `allowedRoles` support (`ApiAuthenticationGuard(SessionManager, Set<String>, AuthenticatedHandler)` and `protectRoles(...)`), returning `401` when unauthenticated and `403` (`{"status":"FAIL","message":"Forbidden: insufficient permissions"}`) when the server-verified `session.getRole()` is not in `allowedRoles`.
2. `EnterpriseWebServer.java` — Enforced `Set.of("IT_Support")` via `ApiAuthenticationGuard.protectRoles(...)` on `/api/tickets/claim`, `/api/tickets/resolve`, and `/api/audit/report`; hardened `RegisterHandler` (`POST /api/register`) to reject non-`Employee` role requests with HTTP `403` and always pass `"Employee"` to `DatabaseManager.registerUser(...)`.
3. `web/index.html` — Removed `<option value="IT_Support">` from the public registration `<select id="regRole">` dropdown so self-registration only presents `Employee`.
4. `tests/Phase121ApiAuthTest.java` — Updated authenticated `200` checks on `IT_Support`-restricted endpoints (`/api/tickets/claim`, `/api/tickets/resolve`, `/api/audit/report`) to use the seeded `admin` (`IT_Support`) session.
5. `tests/Phase1AuthTest.java` — Updated Regression 6 (`/api/audit/report`) to authenticate as `admin` (`IT_Support`).

*(No TLS, CSRF, H2 Console, path traversal, RemoteAgent, screen capture, mouse/keyboard control, WebSockets, new ports, password hashing, DB schema, or git commit/push changes were made.)*

---

## 3. Registration Security Behavior
- **Before Phase 1.2.2:** `RegisterHandler` accepted `"role":"IT_Support"` from any unauthenticated caller and created privileged accounts in H2.
- **After Phase 1.2.2:**
  - `POST /api/register` without `role` or with `"role":"Employee"` creates an `Employee` account (`200`).
  - `POST /api/register` with any privileged or non-`Employee` role (e.g., `"role":"IT_Support"`) is immediately rejected with HTTP `403` (`{"status":"FAIL","message":"Public registration only permits Employee accounts"}`), and `RegisterHandler` always passes `"Employee"` to `DatabaseManager.registerUser(...)`.
  - Seeded administrative accounts (`admin`, `tech_lead`) remain intact and operational (`IT_Support`).
  - No public administrator-registration endpoint was added, and existing user accounts are never silently promoted.

---

## 4. Authorization Matrix & Endpoint-by-Endpoint Enforcement

| Endpoint | Methods | Authentication | Allowed Roles | Unauthenticated | Unauthorized Role |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `/` (static assets) | `GET` | Public | Any | `200` | `200` |
| `/api/login` | `POST` | Public | Any | `200` / `401` | N/A |
| `/api/logout` | `POST` | Public (Idempotent) | Any | `200` | N/A |
| `/api/register` | `POST` | Public | Creates `Employee` only | `200` / `403` | `403` if non-`Employee` role requested |
| `/api/session` | `GET` | Required (`OPSDESK_SESSION`) | `Employee`, `IT_Support` | `401` | N/A |
| `/api/messages` | `GET`, `POST` | Required (`OPSDESK_SESSION`) | `Employee`, `IT_Support` | `401` | N/A |
| `/api/tickets` | `GET`, `POST` | Required (`OPSDESK_SESSION`) | `Employee`, `IT_Support` | `401` | N/A |
| `/api/tickets/claim` | `POST` | Required (`OPSDESK_SESSION`) | **`IT_Support`** | `401` | **`403`** |
| `/api/tickets/resolve` | `POST` | Required (`OPSDESK_SESSION`) | **`IT_Support`** | `401` | **`403`** |
| `/api/room_messages` | `GET`, `POST` | Required (`OPSDESK_SESSION`) | `Employee`, `IT_Support` | `401` | N/A |
| `/api/files` | `GET` | Required (`OPSDESK_SESSION`) | `Employee`, `IT_Support` | `401` | N/A |
| `/api/files/upload` | `POST` | Required (`OPSDESK_SESSION`) | `Employee`, `IT_Support` | `401` | N/A |
| `/api/files/download` | `GET` | Required (`OPSDESK_SESSION`) | `Employee`, `IT_Support` | `401` | N/A |
| `/api/metrics` | `GET` | Required (`OPSDESK_SESSION`) | `Employee`, `IT_Support` | `401` | N/A |
| `/api/audit/report` | `GET` | Required (`OPSDESK_SESSION`) | **`IT_Support`** | `401` | **`403`** |

---

## 5. Test Cases & Actual Results

### Exact Commands Executed
```powershell
cd "c:\Users\hp\Desktop\Lab-Tasks and Their Answers\Helpdesk_Chat_Project"
javac -cp ".;h2.jar" *.java tests\Phase1AuthTest.java tests\Phase121ApiAuthTest.java tests\Phase122RbacTest.java
java -cp ".;h2.jar;tests" Phase122RbacTest
java -cp ".;h2.jar;tests" Phase121ApiAuthTest
java -cp ".;h2.jar;tests" Phase1AuthTest
```
- **Combined Exit Code:** `0`

### Results Summary
| Suite | Passed | Failed | Exit Code |
| :--- | :---: | :---: | :---: |
| `Phase122RbacTest` (Phase 1.2.2 RBAC & Registration) | `23` | `0` | `0` |
| `Phase121ApiAuthTest` (Phase 1.2.1 Regression) | `40` | `0` | `0` |
| `Phase1AuthTest` (Phase 1.1 Regression) | `39` | `0` | `0` |

### Phase 1.2.2 Verified Cases
1. Public registration without a role returns `200` and assigns `Employee` in DB and session.
2. Public registration with `"role":"IT_Support"` is rejected with `403`, and account cannot log in.
3. `Employee` calling `POST /api/tickets/claim` receives `403`.
4. `Employee` calling `POST /api/tickets/resolve` receives `403`.
5. `Employee` calling `GET /api/audit/report` receives `403`.
6. Seeded `IT_Support` (`admin`) logs in (`200`), claims ticket (`200`), resolves ticket (`200`), and downloads `/api/audit/report` (`200`).
7. Forged `"role":"IT_Support"` and `"engineer":"admin"` fields in JSON from an `Employee` session still return `403`.
8. Existing `Employee` workflows (`GET/POST /api/tickets`, `POST /api/messages`, `POST /api/room_messages`) remain `200` functional.
9. Login/logout and post-logout token revocation (`401`) remain functional.
10. Direct H2 query confirms unauthorized `Employee` claim/resolve attempts left `assigned_to='Unassigned'` and `status='PENDING'` untouched.

---

## 6. Remaining Security Limitations (Deferred by Scope)
1. **Plaintext HTTP Transport:** Credentials and `OPSDESK_SESSION` cookies are unencrypted over HTTP (`8080`) until TLS is implemented.
2. **CSRF Protection:** State-changing endpoints do not yet require anti-CSRF tokens beyond `SameSite=Lax` cookies.
3. **Path Traversal in File Handlers:** `StaticFileHandler` and `FileDownloadHandler` still need canonical path containment checks.
4. **H2 Console Exposure:** Port `8082` remains bound with `-webAllowOthers` and empty `sa` password.
5. **Per-Ticket Resource Ownership (Future Refinement):** Any authenticated user can currently read/post `/api/room_messages?ticketId=...` or list `/api/tickets`; fine-grained per-ticket ownership checks can be added if required alongside Remote Support session binding.
