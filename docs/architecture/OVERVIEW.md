# OpsDesk Architecture Overview

## System Components

```mermaid
flowchart LR
    Browser["Web Browser (Employee / IT_Support)"] -->|HTTPS :8080 + Cookie + CSRF| WebServer["EnterpriseWebServer (Java 21)"]
    WebServer --> Auth["SessionManager & ApiAuthenticationGuard"]
    WebServer --> RSM["RemoteSupportManager"]
    WebServer --> DB["DatabaseManager (H2 SQL)"]
    Agent["Standalone RemoteAgent (Employee PC)"] -->|HTTPS :8080 Enrollment| WebServer
    Agent <-->|WSS :8443 TLSv1.3/1.2| Relay["RemoteRelayServer (RFC 6455)"]
    Relay <--> RSM
```

## Remote Support Consent & Control Lifecycle

```mermaid
sequenceDiagram
    participant IT as IT_Support (Portal)
    participant S as OpsDesk Server
    participant E as Employee (Portal)
    participant A as RemoteAgent (Employee PC)

    IT->>S: POST /api/remote/sessions/request (deviceId, ticketId)
    S->>A: SESSION_REQUEST (wss://)
    E->>S: POST /api/remote/sessions/consent (ACCEPT)
    S->>A: SESSION_ACTIVE -> ScreenCaptureService starts on stream/start
    IT->>S: POST /api/remote/control/request
    E->>S: POST /api/remote/control/consent (ACCEPT)
    S->>A: CONTROL_ACTIVE -> Bounded Robot input enabled
    E->>S: POST /api/remote/control/stop (or Disconnect / Ticket Resolve)
    S->>A: CONTROL_STOP -> releaseAllPressedKeys()
```

## Core Modules

- **Server & REST APIs:** `EnterpriseWebServer.java`, `SessionManager.java`, `ApiAuthenticationGuard.java`, `CryptoUtils.java`, `TicketModel.java`, `DatabaseManager.java`
- **Remote Support Control Plane & Relay:** `RemoteSupportManager.java`, `RemoteRelayServer.java`
- **Remote Agent:** `remote-agent/RemoteAgentMain.java`, `RemoteAgentConfig.java`, `DeviceIdentityManager.java`, `AgentCredentialStore.java`, `ServerConnectionManager.java`, `ScreenCaptureService.java`, `RemoteInputController.java`, `ConnectionState.java`
- **Web Portal:** `web/index.html`
