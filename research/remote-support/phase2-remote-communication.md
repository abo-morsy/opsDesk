# OpsDesk — Phase 2 Report
## Remote Communication Foundation

**Repository:** `C:\Users\hp\Desktop\Lab-Tasks and Their Answers\Helpdesk_Chat_Project`  
**Date:** 2026-12-05  
**Final Status:** `COMPLETE — REMOTE COMMUNICATION VERIFIED`

---

## 1. Architecture Decisions
1. **Zero-External-Dependency WebSocket-over-TLS (`wss://`):**
   - `com.sun.net.httpserver.HttpServer` / `HttpsServer` does not natively support RFC 6455 WebSocket upgrades.
   - Instead of adding external libraries, `RemoteRelayServer` implements a pure Java 21 SE RFC 6455 WebSocket server over `SSLServerSocket` (`TLSv1.3` / `TLSv1.2`) on port `8443` (configurable via `-Dopsdesk.remote.port` / `OPSDESK_REMOTE_PORT`), reusing the exact `SSLContext` and keystore from `EnterpriseWebServer`.
   - `RemoteAgent` connects **outbound** using Java 21's built-in `java.net.http.HttpClient` + `WebSocket` (`wss://`), validating the server certificate via `SSLContext` / `TrustManagerFactory` and requiring zero inbound ports on employee devices.
2. **Separation of Concerns & Strict Phase 2 Scope:**
   - No screen capture, JPEG streaming, mouse/keyboard injection, remote shell, or arbitrary command execution was implemented.
   - `RemoteRelayServer` and `ServerConnectionManager` strictly exchange whitelisted session-lifecycle JSON frames (`AUTH`, `HEARTBEAT`, `SESSION_REQUEST`, `SESSION_STATE`, `SESSION_DISCONNECT`, `REVOKED`).

---

## 2. Exact Files Created & Modified

### Created
1. `RemoteSupportManager.java` — Server-side enrollment token issuer, agent authenticator, device ownership/revocation enforcer, 9-state session lifecycle manager, expiration handler, and H2 audit logger.
2. `RemoteRelayServer.java` — Pure Java 21 RFC 6455 WebSocket-over-TLS (`wss://`) server managing persistent outbound agent connections.
3. `remote-agent/ConnectionState.java` — Agent connection state enum (`DISCONNECTED`, `ENROLLING`, `CONNECTING`, `CONNECTED`, `RECONNECTING`, `REVOKED`, `STOPPED`).
4. `remote-agent/RemoteAgentConfig.java` — Config loader (properties file, `-D` JVM properties, environment variables).
5. `remote-agent/DeviceIdentityManager.java` — Persistent unique `Device ID` generator (`DEV-XXX-XXX-XXX` in `device.id`), never used as an auth credential.
6. `remote-agent/AgentCredentialStore.java` — AES-256-GCM at-rest encrypted storage (`agent.cred`) with owner-only Windows ACLs; never stores user passwords or `OPSDESK_SESSION` cookies.
7. `remote-agent/ServerConnectionManager.java` — HTTPS enrollment client + outbound `wss://` WebSocket client with certificate validation, bounded exponential-backoff retry, and permanent halt on `REVOKED`.
8. `remote-agent/RemoteAgentMain.java` — Standalone `RemoteAgent` entry point with graceful shutdown hook and heartbeat loop.
9. `tests/Phase2RemoteCommunicationTest.java` — Automated end-to-end Phase 2 verification suite.
10. `research/remote-support/phase2-remote-communication.md` — This report.

### Modified
1. `DatabaseManager.java` — Added `remote_devices`, `remote_sessions`, and `remote_audit_events` tables plus CRUD/audit methods.
2. `EnterpriseWebServer.java` — Added `REMOTE_WS_PORT = 8443`, `buildSslContext(...)`, `RemoteRelayServer` startup, public `parseSimpleJson(...)`, and all `/api/remote/*` REST handlers.
3. `web/index.html` — Added the minimal `Remote Support` sidebar view showing enrollment token generation, registered devices, online/offline status, incoming sessions, `Approve`/`Reject`, `Disconnect`, and `Revoke` actions.

---

## 3. Communication Protocol & Enrollment Design
- **Enrollment Flow:**
  1. Authenticated employee clicks `+ Generate Enrollment Token` (`POST /api/remote/enroll-token`, CSRF-protected) -> receives a single-use, 5-minute TTL token bound to `session.getUsername()`.
  2. `RemoteAgent` submits `POST https://<host>:8080/api/remote/enroll` with `{enrollmentToken, deviceId, deviceName, agentVersion}`.
  3. Server consumes the token, checks for device ownership conflicts (`409` if `deviceId` belongs to another user) or revocation (`403`), generates a 256-bit `agentToken`, stores `SHA-256(agentToken)` in `remote_devices`, and returns `agentToken` once.
  4. `RemoteAgent` encrypts and persists `agentToken` in `agent.cred` (`AES/GCM/NoPadding`).
- **Agent Authentication (`wss://`):**
  1. `RemoteAgent` opens an outbound TLS WebSocket to `wss://<host>:8443/`.
  2. First frame MUST be `{"type":"AUTH","deviceId":"...","agentToken":"..."}`.
  3. Server verifies `deviceId`, `!is_revoked`, and constant-time `MessageDigest.isEqual(SHA256(agentToken), storedHash)`. Invalid credentials close with `4001`; revoked devices receive `{"type":"REVOKED"}` and close with `4003`, halting agent reconnection permanently.

---

## 4. Device & Session Lifecycles

### Device Lifecycle
- States: `OFFLINE` <-> `ONLINE`, or terminal `REVOKED` (`is_revoked = TRUE`).
- Disconnecting the WebSocket marks the device `OFFLINE` and immediately transitions any non-terminal sessions on that device to `DISCONNECTED`.

### Session Lifecycle (`RemoteSupportManager.SessionState`)
Implemented states: `REQUESTED` -> `AWAITING_CONSENT` -> `ACCEPTED` -> `CONNECTING` -> `ACTIVE` -> terminal (`REJECTED`, `DISCONNECTED`, `EXPIRED`, `REVOKED`).
- No session can reach `ACTIVE` without explicit `ACCEPT` from the owning employee.
- Unapproved or idle sessions expire to `EXPIRED` when `expiresAt` is exceeded.
- Disconnect or device revocation immediately invalidates the session and notifies the agent.

---

## 5. Authorization Matrix & Audit Events

| Endpoint | Role / Ownership Rule | Unauth / Unauthorized |
| :--- | :--- | :--- |
| `POST /api/remote/enroll-token` | Any authenticated user (bound to own username) | `401` / `403` (CSRF) |
| `POST /api/remote/enroll` | Public, gated by single-use `enrollmentToken` | `401` / `403` / `409` |
| `GET /api/remote/devices` | `Employee` sees own devices; `IT_Support` sees all | `401` |
| `POST /api/remote/devices/revoke` | Device owner OR `IT_Support` | `401` / `403` |
| `GET /api/remote/sessions` | `Employee` sees own device sessions; `IT_Support` sees all | `401` |
| `POST /api/remote/sessions/request` | **`IT_Support` ONLY** | `401` / `403` |
| `POST /api/remote/sessions/consent` | **Owning `Employee` ONLY** (cross-user & `IT_Support` blocked) | `401` / `403` |
| `POST /api/remote/sessions/disconnect` | **Owning `Employee` OR requesting `IT_Support`** | `401` / `403` |
| `GET /api/remote/audit` | **`IT_Support` ONLY** | `401` / `403` |

Audited events recorded in `remote_audit_events` (without tokens/passwords): `ENROLL_TOKEN_ISSUED`, `DEVICE_REGISTERED`, `DEVICE_ENROLL_FAILED`, `DEVICE_CONFLICT`, `DEVICE_AUTH_FAILED`, `DEVICE_CONNECTED`, `DEVICE_DISCONNECTED`, `DEVICE_REVOKED`, `DEVICE_REVOKED_REJECT`, `SESSION_REQUESTED`, `SESSION_AWAITING_CONSENT`, `SESSION_ACCEPTED`, `SESSION_CONNECTING`, `SESSION_ACTIVE`, `SESSION_REJECTED`, `SESSION_DISCONNECTED`, `SESSION_EXPIRED`, `SESSION_REVOKED`, `SESSION_CONSENT_FORBIDDEN`.

---

## 6. Test Commands & Actual Results

```powershell
cd "c:\Users\hp\Desktop\Lab-Tasks and Their Answers\Helpdesk_Chat_Project"
javac -cp ".;h2.jar;remote-agent" *.java remote-agent\*.java tests\*.java
java -cp ".;h2.jar;remote-agent;tests" Phase2RemoteCommunicationTest
java -cp ".;h2.jar;remote-agent;tests" Phase13SecurityHardeningTest
java -cp ".;h2.jar;remote-agent;tests" Phase122RbacTest
java -cp ".;h2.jar;remote-agent;tests" Phase121ApiAuthTest
java -cp ".;h2.jar;remote-agent;tests" Phase1AuthTest
```

| Suite | Passed | Failed | Exit Code |
| :--- | :---: | :---: | :---: |
| `Phase2RemoteCommunicationTest` | `39` | `0` | `0` |
| `Phase13SecurityHardeningTest` | `42` | `0` | `0` |
| `Phase122RbacTest` | `23` | `0` | `0` |
| `Phase121ApiAuthTest` | `40` | `0` | `0` |
| `Phase1AuthTest` | `39` | `0` | `0` |
| **Total** | **`183`** | **`0`** | **`0`** |

*(Note: All tests ran automated on localhost in a single-machine environment; physical two-device LAN validation was not performed in this session.)*

---

## 7. Security Limitations
1. `RemoteAgent` in-memory `AgentCredentialStore` derives its local at-rest AES-256-GCM key from deterministic machine/user/path metadata + Windows ACLs rather than Windows DPAPI (`CryptProtectData`), which would require JNI/JNA.
2. `RemoteSession` active state currently lives in `RemoteSupportManager`'s `ConcurrentHashMap` backed by H2 persistence; after a full server restart, active sessions are closed and must be re-requested cleanly.
3. Plaintext `ws://` / `http://` is permitted only when `-Dopsdesk.dev.insecureHttp=true` is explicitly enabled on both server and agent for local dev.

---

## 8. Manual Two-Device Testing Instructions
1. **On Machine A (OpsDesk Server + IT Support Browser):**
   - Generate a PKCS12 keystore including Machine A's LAN IP in `-ext SAN=dns:localhost,ip:127.0.0.1,ip:<MACHINE_A_IP>` and trust the exported `.cer` on both machines.
   - Start server:
     `java -Dopsdesk.keystore.path="C:\opsdesk-certs\opsdesk.p12" -Dopsdesk.keystore.pass="<PASS>" -Dopsdesk.h2.console=false -cp ".;h2.jar" EnterpriseWebServer`
2. **On Machine B (Employee Device):**
   - Open `https://<MACHINE_A_IP>:8080`, sign in as `user_1`, go to **Remote Support**, and click **+ Generate Enrollment Token**.
   - Compile and run `RemoteAgent`:
     `javac remote-agent\*.java`
     `java -Dopsdesk.agent.host=<MACHINE_A_IP> -Dopsdesk.agent.truststore="C:\opsdesk-certs\opsdesk-trust.p12" -Dopsdesk.agent.truststorePass="<PASS>" -cp remote-agent RemoteAgentMain --enroll <TOKEN>`
3. **On Machine A (`admin` / `IT_Support`) & Machine B (`user_1`):**
   - On Machine A, open **Remote Support**, see Machine B's device `ONLINE`, and click **Request**.
   - On Machine B's browser, see the incoming `AWAITING_CONSENT` session and click **Approve** (transitions to `ACTIVE`), then test **Disconnect** or **Revoke**.
