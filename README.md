# OpsDesk — Enterprise IT Helpdesk & Consent-Based Remote Support Platform

OpsDesk is a pure **Java 21 Standard Edition** IT Helpdesk, Ticketing, Real-Time Chat, File Sharing, and Consent-Based Remote Support platform backed by an embedded **H2 Relational SQL Database**.

---

## Key Features

- **IT Helpdesk & SLA Ticketing:** Ticket creation, priority levels (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), SLA breach monitoring, engineer assignment (`Assign`), ticket resolution (`Resolve`), and private per-ticket chat rooms.
- **Real-Time Team Chat & Secure File Sharing:** Authenticated team messaging and SHA-256 checksum-verified file uploads/downloads with path-traversal protection.
- **Authentication, Sessions & RBAC:** Salted `PBKDF2WithHmacSHA256` passwords (`120,000` iterations), `HttpOnly` / `SameSite=Lax` cookie sessions (`OPSDESK_SESSION`), per-session `X-CSRF-Token` protection, and server-enforced `Employee` / `IT_Support` roles.
- **Consent-Based Remote Support:**
  - Outbound `HTTPS` (`8080`) device enrollment with single-use 5-minute tokens and Windows DPAPI credential storage.
  - Persistent `WSS` (`8443`, `TLSv1.3`/`TLSv1.2`) RFC 6455 WebSocket relay.
  - Live multi-monitor screen viewing (`1280x720` JPEG) and bounded remote mouse/keyboard control (`java.awt.Robot`).
  - Separate explicit employee consent for viewing and remote control, instant revocation, and automatic session termination when a linked ticket is resolved.
- **Standalone Windows Remote Agent:** Self-contained deployable package in [`deployment/OpsDesk-Agent/`](deployment/OpsDesk-Agent/) requiring only Java 21 LTS on employee workstations.

---

## Architecture Overview

```mermaid
flowchart LR
    Browser["Web Portal (Employee / IT_Support)"] -->|HTTPS :8080 + Cookie + CSRF| Server["EnterpriseWebServer (Java 21)"]
    Server --> Auth["SessionManager & ApiAuthenticationGuard"]
    Server --> RSM["RemoteSupportManager"]
    Server --> DB["DatabaseManager (H2 SQL)"]
    Agent["Standalone RemoteAgent (Employee PC)"] -->|HTTPS :8080 Enrollment| Server
    Agent <-->|WSS :8443 TLS| Relay["RemoteRelayServer (RFC 6455)"]
    Relay <--> RSM
```

For detailed sequence diagrams and module breakdowns, see [docs/architecture/OVERVIEW.md](docs/architecture/OVERVIEW.md).

---

## Technology Stack

- **Backend & Relay:** Java 21 SE (`com.sun.net.httpserver.HttpsServer`, `javax.net.ssl.SSLServerSocket`, `java.net.http.HttpClient`) — zero external server frameworks
- **Database:** Embedded H2 Relational SQL Database (`h2.jar` 2.2.224)
- **Remote Agent:** Java 21 SE (`java.awt.Robot` capture/input, Windows DPAPI via PowerShell `ProtectedData`)
- **Frontend:** HTML5, Tailwind CSS, Vanilla JavaScript ([web/index.html](web/index.html))

---

## Quick Start (Server)

### Prerequisites
- **OpenJDK / Java 21 LTS** (64-bit)
- Windows 10/11 (for Windows DPAPI agent credential storage)

### 1. Local Development Mode (HTTP)
```bat
run_project.bat
```
Or compile and run manually:
```bat
javac -cp ".;h2.jar;remote-agent" *.java remote-agent\*.java
java -Dopsdesk.dev.insecureHttp=true -cp ".;h2.jar;remote-agent" EnterpriseWebServer
```

### 2. Production / LAN Mode (HTTPS + WSS)
1. Generate a PKCS12 server keystore (`opsdesk.p12`) with a SAN matching your server IP (e.g. `192.168.1.3`):
   ```bat
   keytool -genkeypair -alias opsdesk -keyalg RSA -keysize 2048 ^
     -storetype PKCS12 -keystore opsdesk.p12 ^
     -dname "CN=OpsDesk-Server, OU=IT, O=OpsDesk, C=EG" ^
     -ext "SAN=dns:localhost,ip:127.0.0.1,ip:192.168.1.3" -validity 365
   ```
2. Start the server with TLS environment variables:
   ```bat
   set OPSDESK_KEYSTORE_PATH=opsdesk.p12
   set OPSDESK_KEYSTORE_PASS=<YOUR_KEYSTORE_PASSWORD>
   java -cp ".;h2.jar;remote-agent" EnterpriseWebServer
   ```

See [docs/setup/SERVER_AND_AGENT_SETUP.md](docs/setup/SERVER_AND_AGENT_SETUP.md) for firewall and TrustStore setup details.

---

## Standalone Remote Agent Deployment

The standalone agent package lives in [`deployment/OpsDesk-Agent/`](deployment/OpsDesk-Agent/) and contains **only** the agent JAR (`lib/opsdesk-agent.jar`), `config/agent.properties`, `start-agent.bat`, `certs/README.md`, `README.md`, and `VERSION`.

### Employee Enrollment & Consent Workflow
1. On the IT Support server, export **only** the public X.509 certificate into `opsdesk-truststore.p12` (never copy `opsdesk.p12`) and place it at `deployment/OpsDesk-Agent/certs/opsdesk-truststore.p12`.
2. Log in to the OpsDesk web portal (`https://<SERVER_IP>:8080`), open **Remote Support**, and generate a **single-use 5-minute Enrollment Token**.
3. On the employee PC, run:
   ```bat
   cd deployment\OpsDesk-Agent
   start-agent.bat --enroll <ENROLLMENT_TOKEN>
   ```
   Enter the TrustStore password when prompted (or set `OPSDESK_TRUSTSTORE_PASS` locally).
4. **Viewing & Control Consent:**
   - When `IT_Support` requests a session (optionally linked to a ticket), the employee must click **Approve** before screen streaming can start.
   - Remote mouse/keyboard control requires a **second** explicit approval (**Approve Control**), expires automatically, and can be halted immediately via **Stop Control Immediately** or **Disconnect**.

---

## Testing

Compile all sources and tests into a temporary build directory and run the suites:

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

See [docs/testing/TESTING_GUIDE.md](docs/testing/TESTING_GUIDE.md), [docs/security/SECURITY_MODEL.md](docs/security/SECURITY_MODEL.md), and the Arabic/English complete guide [docs/OPSDESK_COMPLETE_GUIDE.md](docs/OPSDESK_COMPLETE_GUIDE.md) for full details.

---

## Current Limitations & Roadmap

- **Current Limitations:**
  - Two-machine physical LAN validation (`192.168.1.3` ↔ `192.168.1.6`) is pending live execution; all automated tests currently validate over `127.0.0.1` loopback.
  - `AgentCredentialStore` uses Windows DPAPI and therefore targets Windows employee workstations.
- **Planned Improvements:**
  - Automated physical LAN smoke-test checklist.
  - Optional Linux/macOS keychain backend for cross-platform `AgentCredentialStore`.
  - Configurable screen-stream quality/FPS presets in the web viewer.

---

## License

Licensed under the [MIT License](LICENSE).
