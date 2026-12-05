# OpsDesk Remote Support — Phase 0 Audit Report
**Repository:** `c:\Users\hp\Desktop\Lab-Tasks and Their Answers\Helpdesk_Chat_Project`  
**Audit Date:** 2026-12-05  
**Phase Status:** `COMPLETE — AUDIT VERIFIED`

---

## 1. Existing Architecture Overview

OpsDesk is a single-node, zero-framework Java Standard Edition (Java SE) web-based IT Helpdesk and Operations application backed by an embedded H2 relational database and a static single-page HTML/Tailwind/JavaScript frontend.

### Runtime & Build Environment
- **Java Runtime / Compiler:** OpenJDK `21.0.11` LTS (`javac 21.0.11`).
- **Build Tooling:** None (no `pom.xml`, `build.gradle`, or module descriptor). All Java sources reside in the unnamed default package at the repository root and are compiled directly with `javac -cp ".;h2.jar" *.java`.
- **External Dependencies:** `h2.jar` (`2,614,933` bytes) plus pre-extracted `org/` and `META-INF/` H2 class/metadata directories in the repository root (gitignored) so bare `java EnterpriseWebServer` also resolves `org.h2.*` classes.
- **Process Model:** Single JVM process started from `EnterpriseWebServer.main()` (`EnterpriseWebServer.java:53-99`):
  1. Ensures `server_storage/` directory exists.
  2. Initializes H2 database schema and seeds sample data via `DatabaseManager.initDatabase()`.
  3. Starts H2 Web Console server on TCP port `8082`.
  4. Starts `com.sun.net.httpserver.HttpServer` on TCP port `8080` with `Executors.newCachedThreadPool()`.
  5. Spawns an uncapped `Thread` running a blocking `DatagramSocket` loop on UDP port `8081`.
  6. Starts a `ScheduledExecutorService` (`Executors.newSingleThreadScheduledExecutor()`) polling ticket SLA deadlines every `3` seconds.
  7. Launches the default browser at `http://localhost:8080` and blocks the main thread indefinitely via `Thread.currentThread().join()`.
- **Shutdown Procedure:** No `Runtime.getRuntime().addShutdownHook(...)` or graceful shutdown handler exists. Shutdown relies on process termination (`run_project.bat:12` forcefully terminates any process listening on `:8080` via `taskkill /f /pid`).

### Directory Structure (`Helpdesk_Chat_Project/`)
```text
Helpdesk_Chat_Project/
├── .gitignore                          (369 bytes)
├── CryptoUtils.java                    (2,871 bytes)
├── DatabaseManager.java                (13,150 bytes)
├── EnterpriseWebServer.java            (25,223 bytes)
├── TicketModel.java                    (4,405 bytes)
├── README.md                           (2,645 bytes)
├── OpsDesk_Project_Documentation.pdf   (179,390 bytes)
├── run_project.bat                     (905 bytes)
├── h2.jar                              (2,614,933 bytes)
├── opsdesk_db.mv.db                    (24,576 bytes — gitignored runtime DB)
├── *.class                             (compiled bytecode — gitignored)
├── org/                                (extracted H2 classes — gitignored)
├── META-INF/                           (extracted H2 metadata — gitignored)
├── downloads/
│   └── .gitkeep
├── server_storage/
│   └── .gitkeep
└── web/
    └── index.html                      (44,008 bytes)
```

---

## 2. Existing File & Class Inventory

| File | Classes / Inner Classes | Verified Responsibilities |
| :--- | :--- | :--- |
| `EnterpriseWebServer.java` | `EnterpriseWebServer`, `ChatMessage`, `FileMetadata`, `StaticFileHandler`, `LoginHandler`, `RegisterHandler`, `MessagesHandler`, `TicketsHandler`, `TicketClaimHandler`, `TicketResolveHandler`, `RoomMessagesHandler`, `FilesHandler`, `FileUploadHandler`, `FileDownloadHandler`, `MetricsHandler`, `AuditReportHandler` | Entry point, HTTP server (TCP `8080`), UDP ping echo loop (UDP `8081`), 3-second SLA breach scheduler, H2 console startup (TCP `8082`), REST endpoints, static file serving, naive JSON parsing/escaping. |
| `DatabaseManager.java` | `DatabaseManager` | Static H2 driver registration (`Class.forName("org.h2.Driver")`), JDBC connection factory (`jdbc:h2:./opsdesk_db;AUTO_SERVER=TRUE`), schema DDL creation, seeding (`admin`, `tech_lead`, `user_1`, tickets `101`/`102`), CRUD queries for users, tickets, messages, room messages, and files. |
| `CryptoUtils.java` | `CryptoUtils` | Hardcoded AES-128 ECB encryption/decryption (`IT_SECURE_KEY128`, `AES/ECB/PKCS5Padding`, Base64) and `computeSHA256(byte[])`. Note: `encrypt()`/`decrypt()` are not invoked anywhere in the server or DB layer. |
| `TicketModel.java` | `TicketModel` (`Serializable`) | Ticket domain model (`id`, `title`, `creator`, `assignedTo`, `priority`, `status`, `createdAt`, `slaDurationMs`, `isEscalated`, `privateChatMessages`), priority-based SLA calculation (`CRITICAL`: 2m, `HIGH`: 5m, `MEDIUM`: 10m, `LOW`: 30m), pipe-delimited `serialize()`/`deserialize()`. |
| `web/index.html` | Single-page HTML/Tailwind/JS client | Auth modal (Sign In / Register), workspace navigation (`Team Chat`, `Incidents & SLA`, `Direct Support`, `Attachments`, `System Metrics`), polling timers, DOM rendering via `fetch()`. Loads Tailwind CSS CDN and Google Fonts (`Inter`) externally. |
| `run_project.bat` | N/A | Kills existing `:8080` listener, compiles `*.java` with `h2.jar`, opens browser, starts `EnterpriseWebServer`. |
| `README.md` | N/A | Project overview and quickstart instructions (note: claims `ThreadPoolExecutor (16 Threads)` and AES-encrypted chat, whereas actual code uses `Executors.newCachedThreadPool()` and stores plaintext messages). |

### Existing HTTP Routes & APIs (`EnterpriseWebServer.java:69-81`)
| Route | Methods | Handler | Behavior |
| :--- | :--- | :--- | :--- |
| `/` (and static paths) | `GET` | `StaticFileHandler` | Serves files from `web/` (`.html`, `.css`, `.js`, `.png`). |
| `/api/login` | `POST` | `LoginHandler` | Validates username/password against `users` table; returns `{status, username, role}`. |
| `/api/register` | `POST` | `RegisterHandler` | Inserts new user into `users` table (`Employee` or `IT_Support`). |
| `/api/messages` | `GET`, `POST` | `MessagesHandler` | Reads all or inserts one row in `messages` table. |
| `/api/tickets` | `GET`, `POST` | `TicketsHandler` | Reads all or creates a new ticket in `tickets` table and posts announcement to `messages`. |
| `/api/tickets/claim` | `POST` | `TicketClaimHandler` | Assigns ticket to engineer and sets status `IN_PROGRESS`. |
| `/api/tickets/resolve` | `POST` | `TicketResolveHandler` | Sets ticket status `RESOLVED`. |
| `/api/room_messages` | `GET`, `POST` | `RoomMessagesHandler` | Reads/inserts 1-on-1 ticket chat messages filtered by `ticketId`. |
| `/api/files` | `GET` | `FilesHandler` | Lists uploaded file metadata from `files` table. |
| `/api/files/upload` | `POST` | `FileUploadHandler` | Reads raw HTTP body, writes `.dat` file in `server_storage/`, computes SHA-256, logs to `files` and `messages`. |
| `/api/files/download` | `GET` | `FileDownloadHandler` | Downloads file by `?name=...` from `server_storage/`. |
| `/api/metrics` | `GET` | `MetricsHandler` | Returns `{packets, bandwidthKb, slaBreaches, activeUsers}` (`activeUsers` hardcoded to `3`). |
| `/api/audit/report` | `GET` | `AuditReportHandler` | Generates and downloads `h2_audit_report.txt` summarizing tickets from H2. |

---

## 3. Existing Chat and Ticket Architecture

### General Team Chat Flow
1. Frontend polls `GET /api/messages` every `1200ms` (`web/index.html:558`).
2. `MessagesHandler.handle` (`EnterpriseWebServer.java:245-276`) retrieves all rows from `messages` via `DatabaseManager.getAllMessages()` and serializes the entire history as JSON on every poll when count changes (`lastMsgCount !== list.length`).
3. Submitting a message (`handleSendChat`) sends `POST /api/messages` with `{sender, role, text}`. Server stores it in `messages` as plaintext (`CryptoUtils.encrypt` is not called) and assigns server `HH:mm:ss` timestamp.

### Ticket Management & Direct Support Room Flow
1. Frontend polls `GET /api/tickets` every `1500ms` (`web/index.html:561`).
2. New tickets (`POST /api/tickets`) generate `id = (int)(System.currentTimeMillis() % 100000)`, compute SLA duration from priority, persist via `DatabaseManager.saveTicket()`, and emit a system notification into `messages`.
3. `IT_Support` users see `Assign` (`/api/tickets/claim`) and `Resolve` (`/api/tickets/resolve`) buttons; all users see `Direct` (`openPrivateTicketRoom(ticketId)`).
4. Direct room messages (`GET /api/room_messages?ticketId=<id>`) are loaded on room entry and after `POST /api/room_messages`, with **no automatic background polling timer** in `web/index.html`.
5. **Existing Implementation Defects Found During Inspection:**
   - `DatabaseManager.getAllTickets()` (`DatabaseManager.java:164-173`) constructs `new TicketModel(id, title, creator, priority)` on every read, which resets `createdAt = System.currentTimeMillis()` instead of loading the stored `created_at` and `sla_duration` columns. Consequently, SLA countdown timers reset when read from DB and SLA breach detection only works if `slaDurationMs` expires within the same `getAllTickets` call or relies on an unpersisted timestamp (actually, because `createdAt` resets on every `getAllTickets()`, `isSlaBreached()` will always evaluate `elapsed ≈ 0ms`!).
   - `parseSimpleJson()` (`EnterpriseWebServer.java:505-519`) splits on `,` and `:` and strips quotes; any chat message, ticket title, or payload containing commas, colons, braces, or nested JSON will corrupt parsing.

---

## 4. Database Assessment

- **Engine:** Embedded H2 (`jdbc:h2:./opsdesk_db;AUTO_SERVER=TRUE`), credentials `sa` / `""`.
- **Connection Handling:** `DatabaseManager.getConnection()` opens a new JDBC connection per query via `DriverManager.getConnection(...)` without connection pooling.
- **Web Console:** `org.h2.tools.Server.createWebServer("-webPort", "8082", "-webAllowOthers")` exposes the H2 web UI on port `8082` to remote network hosts.
- **Existing Tables & Relationships:**
  1. `users (id PK, username UNIQUE, password, role)`
  2. `tickets (id PK, title, creator, assigned_to, priority, status, created_at, sla_duration, is_escalated)`
  3. `messages (id PK, sender, role, text CLOB, created_time)`
  4. `files (id PK, name, size, uploader, sha256)`
  5. `room_messages (id PK, ticket_id, sender, text CLOB, created_time)`
- **Schema Assessment:**
  - All queries use `PreparedStatement` for parameterized inputs, preventing SQL injection on user-supplied values.
  - No explicit foreign keys (`FOREIGN KEY`) or indexes beyond primary keys / unique username exist (`room_messages.ticket_id` is logically linked to `tickets.id` without DB enforcement).
  - Passwords are stored in plaintext (`"123"` for seeded users).
  - For Remote Support, storing audit metadata (session ID, agent device ID, employee username, support engineer username, ticket ID, approval status, timestamps, termination reason) fits cleanly into a new `remote_sessions` table (and optionally `remote_agents` / `remote_audit_events`), while high-frequency JPEG frames and mouse/keyboard events **must never** be written to H2 (they belong strictly in memory / socket streams).

---

## 5. Network Assessment

| Component | Port | Protocol | Concurrency / Threading | Disconnection & Error Handling |
| :--- | :--- | :--- | :--- | :--- |
| `EnterpriseWebServer` (`HttpServer`) | `8080` | TCP (HTTP/1.1, plaintext) | `Executors.newCachedThreadPool()` (unbounded dynamic threads) | Per-request stateless HTTP; exceptions in handlers can drop responses or leak unhandled errors (`parseInt` etc.). |
| `startUDPEngine()` (`DatagramSocket`) | `8081` | UDP | Single thread blocking on `udp.receive(p)` | Swallows all exceptions silently (`catch (Exception ignored) {}`); not called by the browser UI (`fetchTelemetry()` measures HTTP RTT to `/api/metrics`). |
| H2 Web Console | `8082` | TCP (HTTP, `-webAllowOthers`) | Managed internally by H2 `WebServer` | Managed by H2. |

### Specific Network Findings
1. **WebSocket Support:** `com.sun.net.httpserver.HttpServer` does **not** support WebSocket (`RFC 6455`) upgrades natively. Implementing browser-to-server streaming without external libraries requires either:
   - **Option A (Zero-Dependency HTTP Streaming / Polling):** Server-Sent Events (`text/event-stream`) or `multipart/x-mixed-replace` MJPEG frame streaming or high-frequency binary `GET /api/remote/frame` polling + `POST /api/remote/input`, combined with a dedicated raw TCP `ServerSocket` (e.g., port `8083`) for the Java `RemoteAgent`.
   - **Option B (Custom Raw TCP WebSocket ServerSocket):** Handshake (`Sec-WebSocket-Accept` via SHA-1 + Base64) and binary/text framing on a dedicated `ServerSocket`.
2. **Separate Remote Communication Server Necessity:** **Yes, required.** Browsers cannot capture OS-level desktop screens continuously without manual browser `getDisplayMedia()` prompts per tab, and browsers **cannot** inject OS-level mouse movements, clicks, or keystrokes (`java.awt.Robot`). Therefore, a standalone Java `RemoteAgent` on the employee machine connecting outbound via raw TCP `Socket` (or `SSLSocket`) to a dedicated `ServerSocket` (e.g., port `8083`) on the OpsDesk server is architecturally necessary.
3. **TLS Availability:** **Not available.** `EnterpriseWebServer` uses `HttpServer` (not `HttpsServer`), `DatagramSocket` (unencrypted), and `CryptoUtils` has hardcoded ECB-mode AES (`AES/ECB/PKCS5Padding`) unused by HTTP transport.
4. **Concurrency & Disconnection Handling:**
   - `HttpServer` uses `Executors.newCachedThreadPool()` (unbounded thread creation under burst load).
   - `totalPackets`, `totalBytes`, and `slaBreachesCount` are non-atomic `static` primitives mutated across threads without synchronization.
   - No heartbeat/timeout mechanism exists for active user presence (`MetricsHandler` hardcodes `activeUsers = 3`). A Remote Support module must implement explicit socket timeouts (`setSoTimeout`), heartbeats, and `finally` cleanup to detect abrupt employee/engineer disconnects and immediately release sessions.

---

## 6. Security Assessment

### Current Security Posture (Critical Gaps)
1. **Zero Server-Side Authentication / Session State:** `/api/login` returns `{status:"OK", username, role}` (`EnterpriseWebServer.java:216`) without issuing any session token, cookie, or signed credential. Every other endpoint (`/api/messages`, `/api/tickets`, `/api/tickets/claim`, `/api/tickets/resolve`, `/api/files`, `/api/audit/report`) is completely unauthenticated and trusts client-supplied `sender` / `engineer` strings.
2. **Frontend-Only RBAC:** Restricting `IT_Support` actions occurs solely via conditional HTML rendering in `web/index.html:691`. Any HTTP client can call `/api/tickets/claim` or `/api/tickets/resolve` directly.
3. **Path Traversal Risk:** `StaticFileHandler` (`EnterpriseWebServer.java:182`) and `FileDownloadHandler` (`EnterpriseWebServer.java:443-444`) concatenate user-supplied URI paths/query names directly into `new File(...)` without canonical path containment checks.
4. **H2 Console Exposure:** `-webAllowOthers` (`EnterpriseWebServer.java:61`) exposes H2 Web Console over LAN with empty `sa` password.
5. **Unused / Weak Cryptography:** `CryptoUtils` uses hardcoded static key `"IT_SECURE_KEY128"` with deterministic `AES/ECB/PKCS5Padding` and is not applied to messages, auth, or transport.

### Mandatory Security Requirements for Remote Support Integration
Before Remote Support can be safely enabled, the architecture requires:
1. **Explicit Employee Consent:** `RemoteAgent` must display a local, un-bypassable consent prompt (or explicit user-triggered consent flow) before any screen frame capture or input injection starts. Sessions must default to **DENIED / PENDING_APPROVAL** until explicitly accepted by the employee; unattended/silent takeover must be prohibited.
2. **Support Engineer Authentication & Server-Side Session Tokens:** Introduce server-issued random session tokens (`SecureRandom` + `ConcurrentHashMap<String, AuthSession>`) validated on every HTTP API call, with server-enforced `IT_Support` role checks for requesting remote control.
3. **Session Authorization & Binding:** Bind each remote session to `(sessionId, agentId, employeeUsername, supportUsername, ticketId)` so only the authorized `IT_Support` engineer can fetch frames or send input for that active session.
4. **Secure Communication:**
   - Encrypt the `RemoteAgent <-> Server` TCP channel (`SSLSocket` / TLS if keystore is provisioned, or authenticated AES-GCM/CBC with per-session ephemeral key exchange + HMAC, replacing static ECB).
   - Require a per-agent connection secret/pairing token when `RemoteAgent` registers.
5. **Session Isolation:** Each `RemoteAgent` allows at most **one** active remote session at a time; frames and input commands are strictly scoped by `sessionId` and rejected for all other engineers/users.
6. **Input Command Validation:** Whitelist allowed command types (`MOUSE_MOVE`, `MOUSE_DOWN`, `MOUSE_UP`, `MOUSE_WHEEL`, `KEY_DOWN`, `KEY_UP`), clamp normalized coordinates `(0.0..1.0)` against actual screen bounds, validate AWT `KeyEvent` codes, and enforce rate limits + view-only mode option (and local safety lock when testing on localhost).
7. **Session Expiration:** Enforce idle timeout (e.g., 5–10 minutes without engineer activity), approval request timeout (e.g., 30–60 seconds), and maximum session duration, auto-terminating expired sessions.
8. **Emergency Disconnection (Kill Switch):** Provide an immediate local **"Disconnect / Panic Stop"** button (plus optional hotkey) on the employee's `RemoteAgent` UI and a server/browser `"End Session"` control that immediately halts `Robot` execution, stops screen capture, closes/resets the stream, and notifies both parties.
9. **Audit Logging:** Persist immutable session lifecycle records (`REQUESTED`, `APPROVED`, `REJECTED`, `STARTED`, `INPUT_TOGGLED`, `ENDED`, `TIMED_OUT`, `DISCONNECTED`) in H2 (`remote_sessions` / `remote_audit_logs`) and expose them in `/api/audit/report`.

---

## 7. Remote Support Compatibility Matrix

| # | Feature | Classification | Evidence & Technical Rationale |
| :- | :--- | :--- | :--- |
| 1 | `RemoteAgent` running on an employee device | **NOT IMPLEMENTED** | No desktop agent class exists; old Swing classes were removed. Requires a new standalone Java SE agent using `Socket` and `java.awt.Robot`. |
| 2 | Secure outbound connection to OpsDesk Server | **REQUIRES ARCHITECTURAL CHANGES** | No raw TCP agent listener exists (`8080` is HTTP-only; `8081` is UDP ping), and no TLS/per-session encryption or server-side auth tokens exist yet. |
| 3 | Remote session management | **NOT IMPLEMENTED** | Only `room_messages` (text chat per `ticketId`) exists. Needs an in-memory session broker + H2 `remote_sessions` state machine. |
| 4 | Screen capture using Java AWT Robot | **ALREADY SUPPORTED** (by runtime) / **NOT IMPLEMENTED** (in codebase) | OpenJDK 21 includes `java.awt.Robot`, `GraphicsEnvironment`, and `BufferedImage`; `EnterpriseWebServer.java:5` already imports `java.awt.Desktop` (proving non-headless AWT availability on Windows), but no capture code exists yet. |
| 5 | JPEG frame transmission | **NOT IMPLEMENTED** | `javax.imageio.ImageIO` + `ImageWriteParam` is available in Java 21 SE, and `FileUploadHandler` handles `byte[]` streams, but no live frame encoding/relay protocol exists. |
| 6 | Live screen rendering in the browser | **PARTIALLY SUPPORTED** | `web/index.html` already runs polling loops (`setInterval` + `fetch()`) and Tailwind UI views, so a new Remote Desktop view with `<canvas>`/`<img>` and event listeners can be added; however, the backend lacks WebSocket/MJPEG streaming endpoints. |
| 7 | Remote mouse and keyboard input | **REQUIRES ARCHITECTURAL CHANGES** | Requires browser pointer/keyboard capture normalized to `(0..1)` coordinates, strict server-side JSON parsing (replacing broken `parseSimpleJson`), authorization checks, and `RemoteAgent` `Robot` execution. |
| 8 | Explicit employee approval | **NOT IMPLEMENTED** | No consent UI, approval state machine, or agent-side `Accept / Reject` dialog exists. |
| 9 | Immediate session termination | **NOT IMPLEMENTED** | No active session tracking, emergency kill switch, socket close triggers, or disconnect notifications exist. |
| 10 | Remote session audit logging | **PARTIALLY SUPPORTED** | H2 JDBC (`DatabaseManager`) and text export (`AuditReportHandler`) already exist and can be extended cleanly with a `remote_sessions` table, though no remote schema or logging exists yet. |

---

## 8. Required New Components (Proposed for Future Phases)

All new backend classes should be structured cleanly (either in dedicated packages or clear modular classes compatible with the repository's `javac` build script):

1. **`RemoteAgent.java` (Employee Host Client):**
   - Generates a unique 9-digit Device ID (e.g., `XXX-XXX-XXX`) and connects outbound via TCP to the server's Remote Relay port (e.g., `8083`).
   - Maintains a framed binary/text socket protocol (length-prefixed frames to separate control messages from JPEG byte payloads).
   - Displays a minimal local AWT/Swing control window showing: Device ID, connection status, incoming **Accept / Reject** consent modal (never auto-accepting), View-Only toggle, and an always-on-top **Emergency Disconnect** button.
   - Runs a `ScreenCaptureLoop` (`Robot.createScreenCapture` + configurable JPEG quality/FPS + resolution scaling) and an `InputCommandExecutor` (`Robot` mouse/key actions, strictly gated on `sessionApproved && controlEnabled`).
2. **`RemoteRelayServer.java` & `RemoteSessionManager.java` (Server Broker & TCP Listener):**
   - Listens on a new dedicated TCP port (tentatively `8083`, verified unused by `netstat`).
   - Uses a bounded `ExecutorService` to manage connected `AgentConnection` handlers with heartbeat/read timeouts.
   - Manages the lifecycle of `RemoteSession` objects (`REQUESTED` -> `APPROVED` / `REJECTED` -> `ACTIVE` -> `ENDED`), storing the latest compressed JPEG frame in memory per active session (avoiding unbounded queues / OOM) and routing validated input events down to the agent socket.
3. **`AuthSessionManager.java` (Server-Side Auth & RBAC Guard):**
   - Issues cryptographic random session tokens on `/api/login`, maps tokens to `(username, role)`, and enforces authorization on existing privileged endpoints as well as all new `/api/remote/*` endpoints.
4. **JSON Helper Upgrade (`JsonUtils.java`):**
   - Replaces or supplements `EnterpriseWebServer.parseSimpleJson()` so nested fields, arrays, special characters (`:`, `,`), and numeric input coordinates parse reliably without corruption.

---

## 9. Required Existing File Modifications (Impact Analysis)

| Existing File | Proposed Modifications | Why Necessary | Affected Existing Functionality | Backward Compatibility | Required Tests |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `EnterpriseWebServer.java` | 1. Register `/api/remote/*` endpoints (list agents, request session, stream/poll frame, send input, stop session).<br>2. Add `AuthSessionManager` token validation.<br>3. Start `RemoteRelayServer` on port `8083` and register shutdown hook.<br>4. Fix `parseSimpleJson` and path traversal checks.<br>5. Make counters `AtomicLong`. | Expose browser UI controls for remote sessions, secure role-gated actions, and bridge HTTP clients to raw TCP `RemoteAgent` sockets. | Login/Register responses (add `token`), Ticket Claim/Resolve/Audit authorization, File Download path validation. | High if `/api/login` keeps existing JSON keys (`status`, `username`, `role`) alongside new `token`, and existing endpoints remain intact. | Unit/integration tests for login tokens, RBAC rejection (`401`/`403`), JSON edge cases, and remote API lifecycle. |
| `DatabaseManager.java` | 1. Add `remote_sessions` table (`id, session_uuid, agent_id, host_user, support_user, ticket_id, status, control_mode, started_at, ended_at, end_reason`).<br>2. Add CRUD/audit methods.<br>3. Fix `getAllTickets()` to restore `created_at` and `sla_duration`. | Persist remote session audit trails and fix existing SLA timestamp restoration bug affecting tickets. | DB initialization (`initDatabase()`), `getAllTickets()`, `AuditReportHandler`. | 100% backward compatible via `CREATE TABLE IF NOT EXISTS` on existing `opsdesk_db.mv.db`. | DB initialization check on existing DB file, session insert/update round-trip, SLA preservation check. |
| `CryptoUtils.java` | Add per-session key / IV or authenticated encryption (e.g., `AES/GCM/NoPadding`) helper for agent channel & optional chat encryption while retaining `computeSHA256`. | Eliminate deterministic ECB weakness and protect screen frames and remote keystrokes in transit. | Only `FileUploadHandler` currently calls `computeSHA256`. | Fully compatible if `computeSHA256` signature is unchanged. | Encrypt/decrypt round-trip test with random IVs and tampered-ciphertext rejection test. |
| `web/index.html` | 1. Store/send auth `Authorization` token in `fetch()` calls.<br>2. Add `Remote Desktop` sidebar tab & view (`<canvas>`/`<img>` viewer, Agent ID / ticket link selector, View-Only vs Control toggle, embedded ticket/team chat side panel, Disconnect button).<br>3. Add optional `Direct Support` polling. | Provide the support engineer and employee browser interface for viewing live frames and sending normalized mouse/keyboard events alongside chat. | Auth state (`onLoginSuccess`), navigation (`switchView`), ticket action buttons (add `"Remote"` button). | Fully compatible with existing Chat, Tickets, Rooms, Vault, and Metrics views. | Browser/E2E UI verification for login, chat, ticket creation, remote view rendering, and input event dispatch. |
| `run_project.bat` | Add port `8083` cleanup alongside `8080` on restart, and optionally document/add a `run_agent.bat` launcher for `RemoteAgent`. | Prevent `BindException` on port `8083` upon quick server restarts. | Startup script behavior. | 100% backward compatible. | Manual startup/restart verification checking clean binding on `8080`, `8081`, `8082`, `8083`. |
| `README.md` | Document `RemoteAgent`, port `8083`, approval workflow, and accurate thread-pool details. | Keep documentation accurate for project defense. | Documentation only. | N/A | Manual review against actual implementation. |

---

## 10. Identified Technical Risks

1. **Single-Machine Self-Control Loop (Localhost Demo Hazard):** Running `RemoteAgent` and the controller browser on the same Windows machine during defense will cause remote mouse movements to move the user's own cursor inside the browser canvas, creating an uncontrollable feedback loop.
   - *Mitigation:* Enforce a **View-Only default** when a session starts, and automatically pause/block `Robot` mouse injection when `agentIP == viewerIP` unless an explicit override/second monitor/secondary test mode is used.
2. **No Native WebSockets in `HttpServer`:** Frame polling over HTTP/1.1 adds latency and header overhead, while MJPEG (`multipart/x-mixed-replace`) can hold threads open in `CachedThreadPool`.
   - *Mitigation:* Bound the frame-stream/relay executor, keep only the latest compressed JPEG frame in an `AtomicReference<byte[]>` (drop stale frames rather than buffering), and choose either clean MJPEG streaming or a minimal RFC 6455 WebSocket `ServerSocket` in Phase 1/2.
3. **Browser-to-OS Keyboard & Special Key Mapping:** JavaScript `KeyboardEvent.key` / `keyCode` differs from `java.awt.event.KeyEvent` virtual key codes, and Windows UAC prompts or elevated windows block `java.awt.Robot` input injection.
   - *Mitigation:* Implement an explicit, well-tested keycode mapping table and whitelist safe keys; document UAC limitation in Phase 0/README.
4. **Java `HttpServer` Unbounded Thread Pool & Unsynchronized Metrics:** `Executors.newCachedThreadPool()` can spawn excessive threads if multiple browsers stream frames simultaneously.
   - *Mitigation:* Switch to a bounded `ThreadPoolExecutor` / virtual threads (supported natively on OpenJDK 21!) and `AtomicLong` counters.
5. **Broken `parseSimpleJson` & Missing Server Auth:** Adding remote input payloads (`{sessionId, type, x, y, button, keyCode}`) on top of the current naive parser and unauthenticated APIs would introduce immediate reliability and security vulnerabilities.
   - *Mitigation:* Fix JSON parsing and server-side session authentication *before* exposing remote control endpoints.
6. **Multi-Monitor & DPI Scaling Mismatch:** Windows display scaling (e.g., 125% / 150%) causes `Robot.createScreenCapture` coordinates and mouse coordinates to diverge unless handled consistently.
   - *Mitigation:* Use normalized `(0.0..1.0)` coordinates between browser canvas and `RemoteAgent`, scaled against the captured screen bounds (`Toolkit` / `GraphicsConfiguration`).

---

## 11. Recommended Implementation Sequence

1. **Phase 1 — Foundation Hardening (Security, JSON & Concurrency):**
   - Introduce `AuthSessionManager` (server-side tokens + enforced `IT_Support` RBAC).
   - Fix `EnterpriseWebServer.parseSimpleJson()` (proper JSON parser) and path-traversal guards.
   - Fix `DatabaseManager.getAllTickets()` SLA timestamp restoration and add `remote_sessions` DDL.
   - Upgrade `CryptoUtils` with authenticated encryption (`AES/GCM/NoPadding`) for remote channel use.
2. **Phase 2 — Server Relay & Session State Machine:**
   - Implement `RemoteSessionManager` and `RemoteRelayServer` on TCP port `8083` with explicit state machine (`REQUESTED`, `APPROVED`, `ACTIVE`, `REJECTED`, `ENDED`), timeouts, and `AtomicReference` latest-frame buffering.
   - Add `/api/remote/*` REST/streaming endpoints in `EnterpriseWebServer.java` and H2 audit persistence.
3. **Phase 3 — `RemoteAgent` (Employee Host Client):**
   - Build `RemoteAgent.java` with 9-digit Device ID, encrypted/framed TCP client to port `8083`, mandatory explicit `Accept / Reject` consent dialog, `Emergency Disconnect` button, JPEG screen capture thread, and validated `Robot` input executor.
4. **Phase 4 — Browser Viewer & Chat Integration (`web/index.html`):**
   - Add `Remote Desktop` tab with live screen viewer, normalized mouse/keyboard capture, View-Only / Full Control toggle, embedded ticket/team chat sidebar, and `"Request Remote Access"` button inside Team Chat / Incidents table.
5. **Phase 5 — Verification, Stress Testing & Documentation:**
   - End-to-end testing (two-machine LAN + single-machine localhost View-Only safety check), disconnection/timeout tests, and documentation/PDF updates.

---

## 12. Testing Strategy

1. **Unit Tests (Pure Java Test Runner / Assertions):**
   - JSON parser edge cases (commas, colons, escaped quotes, decimals).
   - Auth token issuance, expiration, and `401`/`403` RBAC enforcement (`Employee` blocked from claiming tickets or requesting unauthorized sessions).
   - `CryptoUtils` AES-GCM encryption/decryption and tamper failure.
   - Input command validator (out-of-range coordinates, invalid keycodes, blocked while `View-Only` or unapproved).
2. **Database Integration Tests:**
   - Verify `DatabaseManager.initDatabase()` upgrades existing `opsdesk_db.mv.db` non-destructively with `remote_sessions`.
   - Verify `remote_sessions` logs every state transition and appears in `/api/audit/report`.
3. **Network & Concurrency Tests:**
   - Verify clean bind and restart across ports `8080`, `8081`, `8082`, `8083`.
   - Simulate abrupt `RemoteAgent` socket disconnect mid-stream; verify session terminates within timeout, resources clean up, and engineer UI updates to disconnected state.
   - Verify session isolation: a second unauthorized user/engineer cannot read frames or inject input into another user's `sessionId`.
4. **Consent & Safety Verification:**
   - Confirm zero frames are transmitted and zero `Robot` actions execute before the employee clicks **Accept**.
   - Confirm clicking **Reject** or **Emergency Disconnect** immediately halts capture and input.
5. **End-to-End Scenarios:**
   - **Single-Host Localhost Mode:** Verify View-Only live screen streaming + side chat works without cursor feedback loops.
   - **Two-Host LAN Mode:** Verify full mouse/keyboard remote control alongside simultaneous chat and ticket resolution.
