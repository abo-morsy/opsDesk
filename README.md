# OpsDesk — Enterprise IT Helpdesk & Remote Support Platform

OpsDesk is a pure **Java 21 SE** IT Helpdesk, Ticketing, Real-Time Chat, File Sharing, and Consent-Based Remote Support platform backed by an embedded **H2 Relational SQL Database**.

---

## Architecture Overview

- **Core Server (`EnterpriseWebServer.java`)**: Native `com.sun.net.httpserver` (`HttpsServer` / `HttpServer`) with `ThreadPoolExecutor` (16 threads), static web UI (`web/index.html`), REST APIs, and UDP latency heartbeat engine (port `8081`).
- **Authentication & Security (`SessionManager.java`, `ApiAuthenticationGuard.java`, `CryptoUtils.java`)**:
  - Salted `PBKDF2WithHmacSHA256` password hashing (`120,000` iterations).
  - `HttpOnly`, `SameSite=Lax` cookie sessions (`OPSDESK_SESSION`), per-session `X-CSRF-Token` validation, and server-side RBAC (`Employee`, `IT_Support`).
  - Canonical path-traversal protection on static and file upload/download handlers.
- **Database (`DatabaseManager.java`)**: Embedded H2 SQL (`opsdesk_db`), localhost-only H2 Console on port `8082`, and automatic startup cleanup of stale remote session/device states.
- **Remote Support Control & Relay (`RemoteSupportManager.java`, `RemoteRelayServer.java`)**:
  - Pure Java 21 RFC 6455 `wss://` WebSocket relay on port `8443` (`TLSv1.3`/`TLSv1.2`).
  - Explicit employee consent lifecycle for both screen viewing (`SESSION_REQUEST` → `AWAITING_CONSENT` → `ACTIVE`) and remote mouse/keyboard control (`CONTROL_AWAITING_CONSENT` → `CONTROL_ACTIVE`).
  - Ticket-linked remote sessions (`ticketId`), automatic session termination on ticket resolution, and full remote audit logging.
- **Standalone Remote Agent (`remote-agent/`, packaged in `deployment/OpsDesk-Agent/`)**:
  - Windows-ready Java 21 agent with Windows DPAPI credential protection (`AgentCredentialStore`), multi-monitor `Robot` JPEG streaming (`ScreenCaptureService`), and bounded `Robot` input execution (`RemoteInputController`).

---

## Technologies Used

- **Runtime:** OpenJDK 21 LTS (Zero external server/agent frameworks)
- **Database:** H2 Database Engine (`h2.jar` 2.2.224)
- **Transport Security:** TLS (`HTTPS` on `8080`, `WSS` on `8443`)
- **Frontend:** Tailwind CSS + Vanilla JavaScript (`web/index.html`)

---

## Running the Server

### Development Mode (Local HTTP)
```bat
run_project.bat
```
Or manually:
```bat
javac -cp ".;h2.jar;remote-agent" *.java remote-agent\*.java
java -Dopsdesk.dev.insecureHttp=true -cp ".;h2.jar;remote-agent" EnterpriseWebServer
```

### Production / LAN Mode (HTTPS + WSS)
See [docs/DEPLOYMENT_AND_SECURITY.md](docs/DEPLOYMENT_AND_SECURITY.md) for generating the server PKCS12 keystore (`opsdesk.p12`), exporting the public TrustStore for employee PCs, and starting with TLS enabled.

- **Web Portal:** `https://<SERVER_IP>:8080`
- **WSS Relay:** `wss://<SERVER_IP>:8443`
- **H2 Console (localhost only):** `http://localhost:8082`

---

## Standalone Remote Agent (`deployment/OpsDesk-Agent/`)

1. Export **only** the server's public X.509 certificate into `certs/opsdesk-truststore.p12` on the employee PC (never copy `opsdesk.p12`).
2. Verify `deployment/OpsDesk-Agent/config/agent.properties` (`serverHost`, `httpsPort`, `wsPort`, `devInsecure=false`).
3. Log in to the OpsDesk portal as an authenticated user and generate a **single-use 5-minute Enrollment Token** under **Remote Support**.
4. On the employee PC, run:
   ```bat
   cd deployment\OpsDesk-Agent
   start-agent.bat --enroll <ENROLLMENT_TOKEN>
   ```
   Enter the TrustStore password when prompted (or set `OPSDESK_TRUSTSTORE_PASS` locally).
5. Subsequent launches only require `start-agent.bat`.

### How Employee Consent Works
- An `IT_Support` engineer requests a remote session (optionally linked to a ticket).
- The employee must explicitly click **Approve** in the OpsDesk portal before screen streaming can start.
- Remote mouse/keyboard control requires a **second, separate** employee approval (`Approve Control`), expires automatically, and can be revoked immediately via **Stop Control Immediately** or **Disconnect**.

---

## Running Tests

Compile all sources and tests into a temporary build directory (or workspace):
```powershell
javac -cp ".;h2.jar;remote-agent" *.java remote-agent\*.java tests\*.java
```
Run each verification suite:
```powershell
java -cp ".;h2.jar;remote-agent;tests" Phase1AuthTest
java -cp ".;h2.jar;remote-agent;tests" Phase121ApiAuthTest
java -cp ".;h2.jar;remote-agent;tests" Phase122RbacTest
java -cp ".;h2.jar;remote-agent;tests" Phase13SecurityHardeningTest
java -cp ".;h2.jar;remote-agent;tests" Phase2RemoteCommunicationTest
java -cp ".;h2.jar;remote-agent;tests" Phase3ScreenStreamingTest
java -cp ".;h2.jar;remote-agent;tests" Phase4RemoteInputTest
java -cp ".;h2.jar;remote-agent;tests" Phase5IntegrationTest
java -cp ".;h2.jar;remote-agent;tests" StandaloneAgentPackageTest
```

---

## Additional Documentation

- [Deployment & Security Guide](docs/DEPLOYMENT_AND_SECURITY.md)
- [Standalone Agent README](deployment/OpsDesk-Agent/README.md)
- [Phase 0–5 Engineering Reports](research/remote-support/)
- [Project Documentation PDF](OpsDesk_Project_Documentation.pdf)
