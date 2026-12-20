# تاسك عبده — Remote Support

## الملفات المسؤولة عن الجزء ده
- `RemoteSupportManager.java` (إدارة الأجهزة، التوكن، الجلسات، الموافقة على مرحلتين)
- `RemoteRelayServer.java` (قناة `wss://` المشفرة على بورت 8443)
- `EnterpriseWebServer.java` (السطور 1170–1553: `/api/remote/*`)
- `remote-agent/RemoteAgentMain.java`
- `remote-agent/ServerConnectionManager.java`
- `remote-agent/ScreenCaptureService.java`
- `remote-agent/RemoteInputController.java`
- `DatabaseManager.java` (السطور 119–150: `remote_devices` / `remote_sessions`)
- `web/index.html` (السطور 1285–1590)

## 1. Database Schema — `DatabaseManager.java` (L119–L150)
```java
            stmt.execute("CREATE TABLE IF NOT EXISTS remote_devices (" +
                    "device_id VARCHAR(64) PRIMARY KEY, " +
                    "device_name VARCHAR(120) NOT NULL, " +
                    "owner_username VARCHAR(50) NOT NULL, " +
                    "agent_token_hash VARCHAR(64) NOT NULL, " +
                    "agent_version VARCHAR(32) NOT NULL, " +
                    "registered_at BIGINT NOT NULL, " +
                    "last_seen_at BIGINT NOT NULL, " +
                    "connection_status VARCHAR(20) NOT NULL, " +
                    "is_revoked BOOLEAN DEFAULT FALSE)");

            // 7. جدول جلسات الدعم عن بعد (Remote Support Sessions)
            stmt.execute("CREATE TABLE IF NOT EXISTS remote_sessions (" +
                    "session_id VARCHAR(64) PRIMARY KEY, " +
                    "device_id VARCHAR(64) NOT NULL, " +
                    "owner_username VARCHAR(50) NOT NULL, " +
                    "support_username VARCHAR(50) NOT NULL, " +
                    "state VARCHAR(30) NOT NULL, " +
                    "created_at BIGINT NOT NULL, " +
                    "expires_at BIGINT NOT NULL, " +
                    "updated_at BIGINT NOT NULL, " +
                    "end_reason VARCHAR(120), " +
                    "ticket_id INT DEFAULT 0)");
            stmt.execute("ALTER TABLE remote_sessions ADD COLUMN IF NOT EXISTS ticket_id INT DEFAULT 0");

            // 8. جدول سجل تدقيق الدعم عن بعد (Remote Audit Events)
            stmt.execute("CREATE TABLE IF NOT EXISTS remote_audit_events (" +
                    "id INT AUTO_INCREMENT PRIMARY KEY, " +
                    "event_type VARCHAR(40) NOT NULL, " +
                    "actor_username VARCHAR(50), " +
                    "device_id VARCHAR(64), " +
                    "session_id VARCHAR(64), " +
```

## 2. Agent Entry Point — `remote-agent/RemoteAgentMain.java`
```java
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Scanner;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Entry point for the OpsDesk RemoteAgent.
 *
 * Strictly uses HTTPS/WSS with explicit TrustStore validation and employee consent.
 * Does NOT execute arbitrary shell commands or add hidden persistence.
 */
public class RemoteAgentMain {
    public static void main(String[] args) throws Exception {
        String configArg = System.getProperty("opsdesk.agent.config");
        String enrollArg = null;
        for (int i = 0; i < args.length - 1; i++) {
            if ("--config".equals(args[i])) {
                configArg = args[i + 1];
            } else if ("--enroll".equals(args[i])) {
                enrollArg = args[i + 1];
            }
        }

        Path configPath;
        if (configArg != null && !configArg.isBlank()) {
            configPath = Paths.get(configArg.trim());
        } else if (Files.isRegularFile(Paths.get("config/agent.properties"))) {
            configPath = Paths.get("config/agent.properties");
        } else {
            configPath = Paths.get("remote-agent/agent.properties");
        }

        RemoteAgentConfig config = RemoteAgentConfig.load(configPath);
        if (config.devInsecure) {
            System.err.println("[RemoteAgent] Security Error: devInsecure=true is prohibited. HTTPS/WSS is required.");
            System.exit(1);
        }
        DeviceIdentityManager idMgr = new DeviceIdentityManager(config.dataDir);
        String deviceId = idMgr.getOrCreateDeviceId();
        AgentCredentialStore credStore = new AgentCredentialStore(config.dataDir, deviceId);

        System.out.println("[RemoteAgent] Device ID: " + deviceId + " | Name: " + config.deviceName);
        ServerConnectionManager connMgr = new ServerConnectionManager(config, deviceId, credStore);

        connMgr.setListener(new ServerConnectionManager.SessionEventListener() {
            @Override
            public void onSessionRequest(String sessionId, String supportUser) {
                System.out.println("[RemoteAgent] Incoming support request " + sessionId + " from " + supportUser
                        + " — Approve or Reject in the OpsDesk web portal.");
            }

            @Override
            public void onSessionState(String sessionId, String state) {
                System.out.println("[RemoteAgent] Session " + sessionId + " state -> " + state);
            }

            @Override
            public void onSessionDisconnect(String sessionId, String reason) {
                System.out.println("[RemoteAgent] Session " + sessionId + " ended (" + reason + ")");
            }

            @Override
            public void onRevoked() {
                System.err.println("[RemoteAgent] Device has been REVOKED by administrator/owner. Reconnection halted.");
            }
        });

        if (!credStore.hasToken()) {
            if (enrollArg == null || enrollArg.isBlank()) {
                System.out.print("Enter single-use Enrollment Token from OpsDesk Portal: ");
                try (Scanner sc = new Scanner(System.in)) {
                    enrollArg = sc.nextLine().trim();
                }
            }
            boolean enrolled = connMgr.enroll(enrollArg);
            if (!enrolled) {
                System.err.println("[RemoteAgent] Enrollment failed.");
                System.exit(1);
            }
            System.out.println("[RemoteAgent] Enrollment succeeded. Connecting securely...");
        }

        Runtime.getRuntime().addShutdownHook(new Thread(connMgr::disconnectGracefully));

        ScheduledExecutorService hb = Executors.newSingleThreadScheduledExecutor();
        hb.scheduleAtFixedRate(() -> {
            if (connMgr.getState() == ConnectionState.CONNECTED) {
                connMgr.sendHeartbeat();
            } else if (connMgr.getState() == ConnectionState.DISCONNECTED) {
                connMgr.connectWithBoundedRetry();
            }
        }, 0, 15, TimeUnit.SECONDS);

        Thread.currentThread().join();
    }
}
```

## 3. Enroll & Device Handlers — `EnterpriseWebServer.java` (L1170–L1260)
```java
    static class RemoteEnrollTokenHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        private final RemoteSupportManager manager;
        RemoteEnrollTokenHandler(RemoteSupportManager manager) { this.manager = manager; }

        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            RemoteSupportManager.EnrollmentToken et = manager.issueEnrollmentToken(session.getUsername());
            ex.getResponseHeaders().set("Cache-Control", "no-store");
            sendJson(ex, 200, String.format("{\"status\":\"OK\",\"enrollmentToken\":\"%s\",\"expiresAt\":%d}",
                    escapeJson(et.token), et.expiresAt));
        }
    }

    static class RemoteEnrollHandler implements HttpHandler {
        private final RemoteSupportManager manager;
        RemoteEnrollHandler(RemoteSupportManager manager) { this.manager = manager; }

        @Override
        public void handle(HttpExchange ex) throws IOException {
            if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            Map<String, String> json = parseSimpleJson(readBody(ex));
            RemoteSupportManager.EnrollResult res = manager.enrollAgent(
                    json.get("enrollmentToken"),
                    json.get("deviceId"),
                    json.get("deviceName"),
                    json.getOrDefault("agentVersion", "1.0.0"));
            ex.getResponseHeaders().set("Cache-Control", "no-store");
            if (res.httpCode == 200) {
                sendJson(ex, 200, String.format(
                        "{\"status\":\"OK\",\"deviceId\":\"%s\",\"ownerUsername\":\"%s\",\"agentToken\":\"%s\"}",
                        escapeJson(res.deviceId), escapeJson(res.ownerUsername), escapeJson(res.agentToken)));
            } else {
                sendJson(ex, res.httpCode, String.format("{\"status\":\"FAIL\",\"message\":\"%s\"}", escapeJson(res.message)));
            }
        }
    }

    static class RemoteDevicesHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        private final RemoteSupportManager manager;
        RemoteDevicesHandler(RemoteSupportManager manager) { this.manager = manager; }

        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if (!"GET".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            List<Map<String, Object>> devices = manager.listAuthorizedDevices(session.getUsername(), session.getRole());
            StringBuilder sb = new StringBuilder("[");
            for (int i = 0; i < devices.size(); i++) {
                Map<String, Object> d = devices.get(i);
                sb.append(String.format(
                        "{\"deviceId\":\"%s\",\"deviceName\":\"%s\",\"ownerUsername\":\"%s\",\"agentVersion\":\"%s\",\"registeredAt\":%d,\"lastSeenAt\":%d,\"connectionStatus\":\"%s\",\"isRevoked\":%b}",
                        escapeJson((String) d.get("deviceId")), escapeJson((String) d.get("deviceName")),
                        escapeJson((String) d.get("ownerUsername")), escapeJson((String) d.get("agentVersion")),
                        (Long) d.get("registeredAt"), (Long) d.get("lastSeenAt"),
                        escapeJson((String) d.get("connectionStatus")), (Boolean) d.get("isRevoked")));
                if (i < devices.size() - 1) sb.append(",");
            }
            sb.append("]");
            sendJson(ex, 200, sb.toString());
        }
    }

    static class RemoteDeviceRevokeHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        private final RemoteSupportManager manager;
        RemoteDeviceRevokeHandler(RemoteSupportManager manager) { this.manager = manager; }

        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            Map<String, String> json = parseSimpleJson(readBody(ex));
            RemoteSupportManager.ActionResult res = manager.revokeDevice(
                    session.getUsername(), session.getRole(), json.get("deviceId"));
            sendJson(ex, res.httpCode, String.format("{\"status\":\"%s\",\"message\":\"%s\"}",
                    res.httpCode == 200 ? "OK" : "FAIL", escapeJson(res.message)));
        }
    }

    static class RemoteSessionsHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        private final RemoteSupportManager manager;
```

## 4. Remote Control Handlers — `EnterpriseWebServer.java` (L1482–L1553)
```java
    static class RemoteControlRequestHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        private final RemoteSupportManager manager;
        RemoteControlRequestHandler(RemoteSupportManager manager) { this.manager = manager; }

        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            Map<String, String> json = parseSimpleJson(readBody(ex));
            RemoteSupportManager.ActionResult res = manager.requestControl(session.getUsername(), json.get("sessionId"));
            String cs = res.session != null ? res.session.controlState.name() : "CONTROL_NONE";
            sendJson(ex, res.httpCode, String.format("{\"status\":\"%s\",\"controlState\":\"%s\",\"message\":\"%s\"}",
                    res.httpCode == 200 ? "OK" : "FAIL", cs, escapeJson(res.message)));
        }
    }

    static class RemoteControlConsentHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        private final RemoteSupportManager manager;
        RemoteControlConsentHandler(RemoteSupportManager manager) { this.manager = manager; }

        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            Map<String, String> json = parseSimpleJson(readBody(ex));
            RemoteSupportManager.ActionResult res = manager.handleControlConsent(
                    session.getUsername(), json.get("sessionId"), json.get("decision"));
            String cs = res.session != null ? res.session.controlState.name() : "CONTROL_NONE";
            sendJson(ex, res.httpCode, String.format("{\"status\":\"%s\",\"controlState\":\"%s\",\"message\":\"%s\"}",
                    res.httpCode == 200 ? "OK" : "FAIL", cs, escapeJson(res.message)));
        }
    }

    static class RemoteControlStopHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        private final RemoteSupportManager manager;
        RemoteControlStopHandler(RemoteSupportManager manager) { this.manager = manager; }

        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            Map<String, String> json = parseSimpleJson(readBody(ex));
            RemoteSupportManager.ActionResult res = manager.stopControl(
                    session.getUsername(), session.getRole(), json.get("sessionId"));
            String cs = res.session != null ? res.session.controlState.name() : "CONTROL_NONE";
            sendJson(ex, res.httpCode, String.format("{\"status\":\"%s\",\"controlState\":\"%s\",\"message\":\"%s\"}",
                    res.httpCode == 200 ? "OK" : "FAIL", cs, escapeJson(res.message)));
        }
    }

    static class RemoteControlInputHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        private final RemoteSupportManager manager;
        RemoteControlInputHandler(RemoteSupportManager manager) { this.manager = manager; }

        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            Map<String, String> json = parseSimpleJson(readBody(ex));
            RemoteSupportManager.ActionResult res = manager.dispatchRemoteInput(
                    session.getUsername(), session.getRole(), json);
            sendJson(ex, res.httpCode, String.format("{\"status\":\"%s\",\"message\":\"%s\"}",
                    res.httpCode == 200 ? "OK" : "FAIL", escapeJson(res.message)));
        }
```

## 5. Frontend — `web/index.html` (L1285–L1445)
```javascript
    async function fetchRemoteDevices() {
      try {
        const res = await fetch('/api/remote/devices', { credentials: 'same-origin' });
        if (handleUnauthorizedResponse(res)) return;
        const list = await res.json();
        const tbody = document.getElementById('remoteDevicesBody');
        tbody.innerHTML = list.length ? '' : '<tr><td colspan="5" class="py-4 text-center text-slate-500">No devices enrolled.</td></tr>';
        list.forEach(d => {
          const online = d.connectionStatus === 'ONLINE' && !d.isRevoked;
          const tr = document.createElement('tr');
          tr.innerHTML = `
            <td class="py-2 px-3.5 font-mono text-slate-200">${escapeHtml(d.deviceId)}</td>
            <td class="py-2 px-3.5 text-slate-300">${escapeHtml(d.deviceName)}</td>
            <td class="py-2 px-3.5 text-slate-400">${escapeHtml(d.ownerUsername)}</td>
            <td class="py-2 px-3.5">${d.isRevoked ? '<span class="text-rose-400">REVOKED</span>' : (online ? '<span class="text-emerald-400">ONLINE</span>' : '<span class="text-slate-500">OFFLINE</span>')}</td>
            <td class="py-2 px-3.5 text-right space-x-1">
              ${isStaff() && online ? `<button onclick="requestRemoteSession('${escapeHtml(d.deviceId)}')" class="px-2 py-0.5 bg-blue-600 hover:bg-blue-500 text-white rounded text-[10px]">Request</button>` : ''}
              ${!d.isRevoked ? `<button onclick="revokeRemoteDevice('${escapeHtml(d.deviceId)}')" class="px-2 py-0.5 bg-rose-700 hover:bg-rose-600 text-white rounded text-[10px]">Revoke</button>` : ''}
            </td>`;
          tbody.appendChild(tr);
        });
      } catch (e) {}
    }

    let selectedRemoteTicketId = 0;

    function startRemoteForTicket(ticketId, creator) {
      selectedRemoteTicketId = ticketId;
      const badge = document.getElementById('activeRemoteTicketBadge');
      if (badge) {
        badge.innerHTML = `Linking next session to Ticket <strong>#${ticketId}</strong> (${escapeHtml(creator)}) <button onclick="clearRemoteTicketLink()" class="ml-2 underline text-slate-400">Clear</button>`;
        badge.classList.remove('hidden');
      }
      switchView('remote');
    }

    function clearRemoteTicketLink() {
      selectedRemoteTicketId = 0;
      const badge = document.getElementById('activeRemoteTicketBadge');
      if (badge) badge.classList.add('hidden');
    }

    function formatSessionDuration(createdAt, updatedAt, state) {
      const endMs = ['REQUESTED','AWAITING_CONSENT','ACCEPTED','CONNECTING','ACTIVE'].includes(state) ? Date.now() : (updatedAt || createdAt);
      const sec = Math.max(0, Math.floor((endMs - (createdAt || endMs)) / 1000));
      const m = Math.floor(sec / 60), s = sec % 60;
      return `${m}m ${s}s`;
    }

    async function fetchRemoteSessions() {
      try {
        const res = await fetch('/api/remote/sessions', { credentials: 'same-origin' });
        if (handleUnauthorizedResponse(res)) return;
        const list = await res.json();
        const tbody = document.getElementById('remoteSessionsBody');
        tbody.innerHTML = list.length ? '' : '<tr><td colspan="7" class="py-4 text-center text-slate-500">No remote sessions.</td></tr>';
        const banner = document.getElementById('employeeControlBanner');
        let showBanner = false;
        list.forEach(s => {
          const isOwner = s.ownerUsername === currentUser;
          const canDisconnect = ['REQUESTED','AWAITING_CONSENT','ACCEPTED','CONNECTING','ACTIVE'].includes(s.state);
          if (isOwner && s.state === 'ACTIVE' && s.controlState === 'CONTROL_AWAITING_CONSENT') {
            showBanner = true;
            document.getElementById('employeeControlBannerText').innerText =
              `Support engineer "${s.supportUsername}" is requesting mouse & keyboard control for session ${s.sessionId}.`;
            document.getElementById('employeeControlBannerActions').innerHTML = `
              <button onclick="answerControlConsent('${escapeHtml(s.sessionId)}','ACCEPT')" class="px-2.5 py-1 bg-emerald-600 hover:bg-emerald-500 text-white rounded text-[11px]">Approve Control</button>
              <button onclick="answerControlConsent('${escapeHtml(s.sessionId)}','REJECT')" class="px-2.5 py-1 bg-rose-600 hover:bg-rose-500 text-white rounded text-[11px]">Reject Control</button>`;
          } else if (isOwner && s.state === 'ACTIVE' && s.controlState === 'CONTROL_ACTIVE') {
            showBanner = true;
            document.getElementById('employeeControlBannerText').innerText =
              `REMOTE CONTROL ACTIVE: "${s.supportUsername}" currently has mouse & keyboard control on session ${s.sessionId}.`;
            document.getElementById('employeeControlBannerActions').innerHTML = `
              <button onclick="stopRemoteControl('${escapeHtml(s.sessionId)}')" class="px-2.5 py-1 bg-rose-600 hover:bg-rose-500 text-white rounded text-[11px] font-semibold">Stop Control Immediately</button>`;
          } else if (isOwner && s.state === 'ACTIVE' && !showBanner) {
            showBanner = true;
            document.getElementById('employeeControlBannerText').innerText =
              `SCREEN SHARING ACTIVE: "${s.supportUsername}" is viewing your screen on session ${s.sessionId}${s.ticketId > 0 ? ' (Ticket #' + s.ticketId + ')' : ''}.`;
            document.getElementById('employeeControlBannerActions').innerHTML = `
              <button onclick="disconnectRemoteSession('${escapeHtml(s.sessionId)}')" class="px-2.5 py-1 bg-rose-600 hover:bg-rose-500 text-white rounded text-[11px]">Disconnect</button>`;
          }
          const tr = document.createElement('tr');
          tr.innerHTML = `
            <td class="py-2 px-3.5 font-mono text-slate-200">${escapeHtml(s.sessionId)}</td>
            <td class="py-2 px-3.5 font-mono text-indigo-300">${s.ticketId > 0 ? ('#' + s.ticketId) : '-'}</td>
            <td class="py-2 px-3.5 font-mono text-slate-300">${escapeHtml(s.deviceId)}</td>
            <td class="py-2 px-3.5 text-slate-300">${escapeHtml(s.supportUsername)}</td>
            <td class="py-2 px-3.5 font-mono text-slate-400">${formatSessionDuration(s.createdAt, s.updatedAt, s.state)}</td>
            <td class="py-2 px-3.5 font-semibold text-blue-300">${escapeHtml(s.state)} <span class="text-[10px] text-slate-400">(${escapeHtml(s.controlState || 'CONTROL_NONE')})</span></td>
            <td class="py-2 px-3.5 text-right space-x-1">
              ${isOwner && s.state === 'AWAITING_CONSENT' ? `
                <button onclick="answerConsent('${escapeHtml(s.sessionId)}','ACCEPT')" class="px-2 py-0.5 bg-emerald-600 hover:bg-emerald-500 text-white rounded text-[10px]">Approve</button>
                <button onclick="answerConsent('${escapeHtml(s.sessionId)}','REJECT')" class="px-2 py-0.5 bg-rose-600 hover:bg-rose-500 text-white rounded text-[10px]">Reject</button>
              ` : ''}
              ${isStaff() && s.state === 'ACTIVE' ? `
                <button onclick="openScreenViewer('${escapeHtml(s.sessionId)}','${escapeHtml(s.deviceId)}')" class="px-2 py-0.5 bg-blue-600 hover:bg-blue-500 text-white rounded text-[10px]">View Screen</button>
              ` : ''}
              ${canDisconnect ? `<button onclick="disconnectRemoteSession('${escapeHtml(s.sessionId)}')" class="px-2 py-0.5 bg-slate-700 hover:bg-slate-600 text-white rounded text-[10px]">Disconnect</button>` : ''}
            </td>`;
          tbody.appendChild(tr);
        });
        if (showBanner) banner.classList.remove('hidden');
        else banner.classList.add('hidden');
      } catch (e) {}
    }

    async function requestRemoteSession(deviceId) {
      const payload = selectedRemoteTicketId > 0 ? { deviceId, ticketId: selectedRemoteTicketId } : { deviceId };
      const res = await fetch('/api/remote/sessions/request', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken || '' },
        body: JSON.stringify(payload)
      });
      if (!handleUnauthorizedResponse(res)) {
        clearRemoteTicketLink();
        fetchRemoteSessions();
      }
    }

    async function answerConsent(sessionId, decision) {
      const res = await fetch('/api/remote/sessions/consent', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken || '' },
        body: JSON.stringify({ sessionId, decision })
      });
      if (!handleUnauthorizedResponse(res)) fetchRemoteSessions();
    }

    async function disconnectRemoteSession(sessionId) {
      const res = await fetch('/api/remote/sessions/disconnect', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken || '' },
        body: JSON.stringify({ sessionId })
      });
      if (!handleUnauthorizedResponse(res)) fetchRemoteSessions();
    }

    async function revokeRemoteDevice(deviceId) {
      const res = await fetch('/api/remote/devices/revoke', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken || '' },
        body: JSON.stringify({ deviceId })
      });
      if (!handleUnauthorizedResponse(res)) { fetchRemoteDevices(); fetchRemoteSessions(); }
    }

    let viewerSessionId = null;
    let viewerTimer = null;
    let viewerFrameCount = 0;
    let viewerFpsStart = Date.now();
    let viewerLastSeq = -1;

    function openScreenViewer(sessionId, deviceId) {
      viewerSessionId = sessionId;
      document.getElementById('viewerSessionLabel').innerText = `${deviceId} (${sessionId})`;
      document.getElementById('remoteViewerCard').classList.remove('hidden');
      startViewingSession();
    }

    async function startViewingSession() {
      if (!viewerSessionId) return;
```

> ملاحظة: باقي كود `RemoteSupportManager.java` و `RemoteRelayServer.java` و `ServerConnectionManager.java` و `ScreenCaptureService.java` و `RemoteInputController.java` موجود بالكامل في مساراته الأساسية داخل المشروع.