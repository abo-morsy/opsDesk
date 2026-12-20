import java.awt.event.KeyEvent;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Server-side manager for RemoteAgent enrollment, authentication, device status,
 * remote support session lifecycle, consent enforcement, expiration, and audit logging.
 */
public class RemoteSupportManager {
    public enum SessionState {
        REQUESTED,
        AWAITING_CONSENT,
        ACCEPTED,
        CONNECTING,
        ACTIVE,
        REJECTED,
        DISCONNECTED,
        EXPIRED,
        REVOKED;

        public boolean isTerminal() {
            return this == REJECTED || this == DISCONNECTED || this == EXPIRED || this == REVOKED;
        }
    }

    public enum ControlState {
        CONTROL_NONE,
        CONTROL_REQUESTED,
        CONTROL_AWAITING_CONSENT,
        CONTROL_APPROVED,
        CONTROL_ACTIVE,
        CONTROL_STOPPED,
        CONTROL_REJECTED,
        CONTROL_EXPIRED,
        CONTROL_REVOKED
    }

    public static final Set<Integer> ALLOWED_KEY_CODES;
    public static final int MAX_INPUT_EVENTS_PER_SEC = 60;

    static {
        Set<Integer> keys = new HashSet<>();
        for (int k = KeyEvent.VK_A; k <= KeyEvent.VK_Z; k++) keys.add(k);
        for (int k = KeyEvent.VK_0; k <= KeyEvent.VK_9; k++) keys.add(k);
        for (int k = KeyEvent.VK_F1; k <= KeyEvent.VK_F12; k++) keys.add(k);
        Collections.addAll(keys,
                KeyEvent.VK_SPACE, KeyEvent.VK_ENTER, KeyEvent.VK_BACK_SPACE, KeyEvent.VK_TAB,
                KeyEvent.VK_ESCAPE, KeyEvent.VK_DELETE, KeyEvent.VK_HOME, KeyEvent.VK_END,
                KeyEvent.VK_PAGE_UP, KeyEvent.VK_PAGE_DOWN,
                KeyEvent.VK_UP, KeyEvent.VK_DOWN, KeyEvent.VK_LEFT, KeyEvent.VK_RIGHT,
                KeyEvent.VK_SHIFT, KeyEvent.VK_CONTROL, KeyEvent.VK_ALT,
                KeyEvent.VK_COMMA, KeyEvent.VK_PERIOD, KeyEvent.VK_SLASH, KeyEvent.VK_SEMICOLON,
                KeyEvent.VK_EQUALS, KeyEvent.VK_MINUS, KeyEvent.VK_OPEN_BRACKET, KeyEvent.VK_CLOSE_BRACKET
        );
        ALLOWED_KEY_CODES = Collections.unmodifiableSet(keys);
    }

    public static final long DEFAULT_ENROLL_TTL_MS = 5L * 60L * 1000L;
    public static final long DEFAULT_CONSENT_TTL_MS = 60L * 1000L;
    public static final long DEFAULT_ACTIVE_TTL_MS = 30L * 60L * 1000L;
    public static final int MAX_BASE64_FRAME_LEN = 1_200_000;

    public static final class ScreenFrame {
        public final String sessionId;
        public final int monitorIndex;
        public final int monitorCount;
        public final int width;
        public final int height;
        public final long seq;
        public final String base64Jpeg;
        public final long receivedAt;

        ScreenFrame(String sessionId, int monitorIndex, int monitorCount,
                    int width, int height, long seq, String base64Jpeg, long receivedAt) {
            this.sessionId = sessionId;
            this.monitorIndex = monitorIndex;
            this.monitorCount = monitorCount;
            this.width = width;
            this.height = height;
            this.seq = seq;
            this.base64Jpeg = base64Jpeg;
            this.receivedAt = receivedAt;
        }
    }

    public static final class FrameFetchResult {
        public final int httpCode;
        public final String message;
        public final ScreenFrame frame;
        public final String streamStatus;
        public final int monitorCount;
        public final String sessionState;
        public final String controlState;

        FrameFetchResult(int httpCode, String message, ScreenFrame frame,
                         String streamStatus, int monitorCount, String sessionState, String controlState) {
            this.httpCode = httpCode;
            this.message = message;
            this.frame = frame;
            this.streamStatus = streamStatus;
            this.monitorCount = monitorCount;
            this.sessionState = sessionState;
            this.controlState = controlState;
        }
    }

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    public static final class EnrollmentToken {
        public final String token;
        public final String ownerUsername;
        public final long expiresAt;

        EnrollmentToken(String token, String ownerUsername, long expiresAt) {
            this.token = token;
            this.ownerUsername = ownerUsername;
            this.expiresAt = expiresAt;
        }
    }

    public static final class RemoteSession {
        public final String sessionId;
        public final String deviceId;
        public final String ownerUsername;
        public final String supportUsername;
        public final int ticketId;
        public volatile SessionState state;
        public volatile ControlState controlState = ControlState.CONTROL_NONE;
        public final long createdAt;
        public volatile long expiresAt;
        public volatile long controlExpiresAt = 0L;
        public volatile long updatedAt;
        public volatile String endReason;
        volatile long inputWindowStartMs = 0L;
        volatile int inputEventsInWindow = 0;

        RemoteSession(String sessionId, String deviceId, String ownerUsername, String supportUsername,
                      SessionState state, long createdAt, long expiresAt) {
            this(sessionId, deviceId, ownerUsername, supportUsername, state, createdAt, expiresAt, 0);
        }

        RemoteSession(String sessionId, String deviceId, String ownerUsername, String supportUsername,
                      SessionState state, long createdAt, long expiresAt, int ticketId) {
            this.sessionId = sessionId;
            this.deviceId = deviceId;
            this.ownerUsername = ownerUsername;
            this.supportUsername = supportUsername;
            this.ticketId = ticketId;
            this.state = state;
            this.createdAt = createdAt;
            this.expiresAt = expiresAt;
            this.updatedAt = createdAt;
        }
    }

    public static final class EnrollResult {
        public final int httpCode;
        public final String status;
        public final String message;
        public final String deviceId;
        public final String ownerUsername;
        public final String agentToken;

        EnrollResult(int httpCode, String status, String message, String deviceId, String ownerUsername, String agentToken) {
            this.httpCode = httpCode;
            this.status = status;
            this.message = message;
            this.deviceId = deviceId;
            this.ownerUsername = ownerUsername;
            this.agentToken = agentToken;
        }
    }

    public static final class ActionResult {
        public final int httpCode;
        public final String message;
        public final RemoteSession session;

        ActionResult(int httpCode, String message, RemoteSession session) {
            this.httpCode = httpCode;
            this.message = message;
            this.session = session;
        }
    }

    private final ConcurrentHashMap<String, EnrollmentToken> enrollmentTokens = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, RemoteSession> sessions = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, ScreenFrame> latestFrames = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, String> streamStatuses = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Integer> sessionMonitorCounts = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, String> streamErrors = new ConcurrentHashMap<>();
    private final long consentTtlMs;
    private final long activeTtlMs;
    private volatile long controlConsentTtlMs = DEFAULT_CONSENT_TTL_MS;
    private volatile long controlActiveTtlMs = 15L * 60L * 1000L;
    private volatile RemoteRelayServer relayServer;

    public RemoteSupportManager() {
        this(DEFAULT_CONSENT_TTL_MS, DEFAULT_ACTIVE_TTL_MS);
    }

    public RemoteSupportManager(long consentTtlMs, long activeTtlMs) {
        this.consentTtlMs = consentTtlMs;
        this.activeTtlMs = activeTtlMs;
    }

    public void setControlTtlMs(long controlConsentTtlMs, long controlActiveTtlMs) {
        this.controlConsentTtlMs = controlConsentTtlMs;
        this.controlActiveTtlMs = controlActiveTtlMs;
    }

    public void setRelayServer(RemoteRelayServer relayServer) {
        this.relayServer = relayServer;
    }

    private static String randomToken(int byteLen) {
        byte[] bytes = new byte[byteLen];
        SECURE_RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String sha256Hex(String value) {
        return CryptoUtils.computeSHA256(value.getBytes(StandardCharsets.UTF_8));
    }

    public EnrollmentToken issueEnrollmentToken(String ownerUsername) {
        long now = System.currentTimeMillis();
        enrollmentTokens.entrySet().removeIf(e -> now > e.getValue().expiresAt);
        String token = randomToken(24);
        EnrollmentToken et = new EnrollmentToken(token, ownerUsername, now + DEFAULT_ENROLL_TTL_MS);
        enrollmentTokens.put(token, et);
        DatabaseManager.logRemoteAuditEvent("ENROLL_TOKEN_ISSUED", ownerUsername, null, null, "Single-use enrollment token issued");
        return et;
    }

    public EnrollResult enrollAgent(String enrollmentToken, String deviceId, String deviceName, String agentVersion) {
        if (enrollmentToken == null || enrollmentToken.isBlank()
                || deviceId == null || deviceId.isBlank()
                || deviceName == null || deviceName.isBlank()) {
            return new EnrollResult(400, "FAIL", "Missing enrollment parameters", null, null, null);
        }

        String cleanDeviceId = deviceId.trim();
        if (!cleanDeviceId.matches("[A-Za-z0-9_-]{6,64}")) {
            return new EnrollResult(400, "FAIL", "Invalid deviceId format", null, null, null);
        }

        EnrollmentToken et = enrollmentTokens.remove(enrollmentToken.trim());
        long now = System.currentTimeMillis();
        if (et == null || now > et.expiresAt) {
            DatabaseManager.logRemoteAuditEvent("DEVICE_ENROLL_FAILED", null, cleanDeviceId, null, "Invalid or expired enrollment token");
            return new EnrollResult(401, "FAIL", "Invalid or expired enrollment token", null, null, null);
        }

        Map<String, Object> existing = DatabaseManager.getRemoteDevice(cleanDeviceId);
        if (existing != null) {
            String existingOwner = (String) existing.get("ownerUsername");
            boolean isRevoked = Boolean.TRUE.equals(existing.get("isRevoked"));
            if (!et.ownerUsername.equalsIgnoreCase(existingOwner)) {
                DatabaseManager.logRemoteAuditEvent("DEVICE_CONFLICT", et.ownerUsername, cleanDeviceId, null,
                        "Attempted enrollment of device owned by another user");
                return new EnrollResult(409, "FAIL", "Device ID already registered to another user", null, null, null);
            }
            if (isRevoked) {
                DatabaseManager.logRemoteAuditEvent("DEVICE_REVOKED_REJECT", et.ownerUsername, cleanDeviceId, null,
                        "Attempted re-enrollment of revoked device");
                return new EnrollResult(403, "FAIL", "Device has been revoked", null, null, null);
            }
        }

        String agentToken = randomToken(32);
        String tokenHash = sha256Hex(agentToken);
        String safeVersion = (agentVersion == null || agentVersion.isBlank()) ? "1.0.0" : agentVersion.trim();

        DatabaseManager.upsertRemoteDevice(cleanDeviceId, deviceName.trim(), et.ownerUsername,
                tokenHash, safeVersion, now, "OFFLINE", false);
        DatabaseManager.logRemoteAuditEvent("DEVICE_REGISTERED", et.ownerUsername, cleanDeviceId, null,
                "Device enrolled (" + deviceName.trim() + ", v" + safeVersion + ")");

        return new EnrollResult(200, "OK", "Device enrolled successfully", cleanDeviceId, et.ownerUsername, agentToken);
    }

    public String authenticateAgent(String deviceId, String agentToken) {
        if (deviceId == null || agentToken == null || deviceId.isBlank() || agentToken.isBlank()) {
            DatabaseManager.logRemoteAuditEvent("DEVICE_AUTH_FAILED", null, deviceId, null, "Missing credentials");
            return "INVALID";
        }
        Map<String, Object> dev = DatabaseManager.getRemoteDevice(deviceId.trim());
        if (dev == null) {
            DatabaseManager.logRemoteAuditEvent("DEVICE_AUTH_FAILED", null, deviceId.trim(), null, "Unknown device");
            return "INVALID";
        }
        if (Boolean.TRUE.equals(dev.get("isRevoked"))) {
            DatabaseManager.logRemoteAuditEvent("DEVICE_REVOKED_REJECT", (String) dev.get("ownerUsername"), deviceId.trim(), null,
                    "Revoked device attempted connection");
            return "REVOKED";
        }
        String expectedHash = (String) dev.get("agentTokenHash");
        String actualHash = sha256Hex(agentToken.trim());
        if (expectedHash == null || !MessageDigest.isEqual(
                expectedHash.getBytes(StandardCharsets.UTF_8),
                actualHash.getBytes(StandardCharsets.UTF_8))) {
            DatabaseManager.logRemoteAuditEvent("DEVICE_AUTH_FAILED", (String) dev.get("ownerUsername"), deviceId.trim(), null,
                    "Invalid agent credential");
            return "INVALID";
        }
        DatabaseManager.updateRemoteDeviceStatus(deviceId.trim(), "ONLINE", System.currentTimeMillis());
        DatabaseManager.logRemoteAuditEvent("DEVICE_CONNECTED", (String) dev.get("ownerUsername"), deviceId.trim(), null,
                "Agent authenticated over secure channel");
        return "OK";
    }

    public void onAgentDisconnected(String deviceId) {
        if (deviceId == null) return;
        long now = System.currentTimeMillis();
        DatabaseManager.updateRemoteDeviceStatus(deviceId, "OFFLINE", now);
        Map<String, Object> dev = DatabaseManager.getRemoteDevice(deviceId);
        String owner = dev != null ? (String) dev.get("ownerUsername") : null;
        DatabaseManager.logRemoteAuditEvent("DEVICE_DISCONNECTED", owner, deviceId, null, "Agent connection closed");

        for (RemoteSession s : sessions.values()) {
            if (deviceId.equals(s.deviceId) && !s.state.isTerminal()) {
                transitionSession(s, SessionState.DISCONNECTED, "Agent disconnected", "SYSTEM");
            }
        }
    }

    public ActionResult requestSession(String supportUsername, String deviceId) {
        return requestSession(supportUsername, deviceId, 0);
    }

    public ActionResult requestSession(String supportUsername, String deviceId, int ticketId) {
        purgeExpiredSessions();
        if (deviceId == null || deviceId.isBlank()) {
            return new ActionResult(400, "deviceId is required", null);
        }
        String cleanDeviceId = deviceId.trim();
        Map<String, Object> dev = DatabaseManager.getRemoteDevice(cleanDeviceId);
        if (dev == null) {
            return new ActionResult(404, "Device not found", null);
        }
        if (Boolean.TRUE.equals(dev.get("isRevoked"))) {
            return new ActionResult(403, "Device is revoked", null);
        }
        String ownerUsername = (String) dev.get("ownerUsername");

        if (ticketId > 0) {
            TicketModel ticket = DatabaseManager.getTicketById(ticketId);
            if (ticket == null) {
                return new ActionResult(404, "Ticket #" + ticketId + " not found", null);
            }
            if ("RESOLVED".equalsIgnoreCase(ticket.getStatus())) {
                return new ActionResult(409, "Cannot start remote session for resolved ticket #" + ticketId, null);
            }
            if (ticket.getAssignedTo() != null && !ticket.getAssignedTo().isBlank()
                    && !ticket.getAssignedTo().equalsIgnoreCase(supportUsername)) {
                return new ActionResult(403, "Ticket #" + ticketId + " is assigned to another engineer", null);
            }
            if (ticket.getCreator() != null && !ticket.getCreator().equalsIgnoreCase(ownerUsername)) {
                return new ActionResult(403, "Device owner does not match ticket #" + ticketId + " creator", null);
            }
            for (RemoteSession existing : sessions.values()) {
                if (existing.ticketId == ticketId && !existing.state.isTerminal()) {
                    return new ActionResult(409, "Ticket #" + ticketId + " already has an active or pending remote session", existing);
                }
            }
        }

        if (relayServer == null || !relayServer.isAgentConnected(cleanDeviceId)) {
            return new ActionResult(409, "Target device agent is offline", null);
        }

        // Prevent concurrent active/pending sessions on same device
        for (RemoteSession existing : sessions.values()) {
            if (cleanDeviceId.equals(existing.deviceId) && !existing.state.isTerminal()) {
                return new ActionResult(409, "Device already has an active or pending remote session", existing);
            }
        }

        long now = System.currentTimeMillis();
        String sessionId = "RS-" + randomToken(12);

        RemoteSession s = new RemoteSession(sessionId, cleanDeviceId, ownerUsername, supportUsername,
                SessionState.REQUESTED, now, now + consentTtlMs, ticketId);
        sessions.put(sessionId, s);
        persistSession(s);
        String auditMsg = ticketId > 0
                ? "Support requested remote session for ticket #" + ticketId
                : "Support requested remote session";
        DatabaseManager.logRemoteAuditEvent("SESSION_REQUESTED", supportUsername, cleanDeviceId, sessionId, auditMsg);

        // Move to AWAITING_CONSENT and notify RemoteAgent
        transitionSession(s, SessionState.AWAITING_CONSENT, null, supportUsername);
        relayServer.sendControlToAgent(cleanDeviceId, String.format(
                "{\"type\":\"SESSION_REQUEST\",\"sessionId\":\"%s\",\"supportUser\":\"%s\",\"ticketId\":%d}",
                sessionId, escapeJson(supportUsername), ticketId));

        return new ActionResult(200, "Remote session requested; awaiting employee consent", s);
    }

    /** Policy: resolving a ticket automatically disconnects any active or pending linked remote sessions. */
    public void onTicketResolved(int ticketId, String resolvedBy) {
        if (ticketId <= 0) return;
        for (RemoteSession s : sessions.values()) {
            if (s.ticketId == ticketId && !s.state.isTerminal()) {
                String reason = "Ticket #" + ticketId + " resolved";
                transitionSession(s, SessionState.DISCONNECTED, reason, resolvedBy);
                if (relayServer != null) {
                    relayServer.sendControlToAgent(s.deviceId, String.format(
                            "{\"type\":\"SESSION_DISCONNECT\",\"sessionId\":\"%s\",\"reason\":\"%s\"}",
                            s.sessionId, escapeJson(reason)));
                }
                DatabaseManager.logRemoteAuditEvent("TICKET_RESOLVED_SESSION_ENDED", resolvedBy,
                        s.deviceId, s.sessionId, reason);
            }
        }
    }

    public ActionResult handleConsent(String actorUsername, String sessionId, String decision) {
        purgeExpiredSessions();
        if (sessionId == null || sessionId.isBlank()) {
            return new ActionResult(400, "sessionId is required", null);
        }
        RemoteSession s = sessions.get(sessionId.trim());
        if (s == null) {
            return new ActionResult(404, "Session not found", null);
        }
        if (!s.ownerUsername.equalsIgnoreCase(actorUsername)) {
            DatabaseManager.logRemoteAuditEvent("SESSION_CONSENT_FORBIDDEN", actorUsername, s.deviceId, s.sessionId,
                    "Non-owner attempted to answer consent");
            return new ActionResult(403, "Forbidden: only the device owner can approve or reject consent", null);
        }
        if (s.state != SessionState.AWAITING_CONSENT) {
            return new ActionResult(409, "Session is not awaiting consent (state=" + s.state + ")", s);
        }

        if ("ACCEPT".equalsIgnoreCase(decision) || "APPROVE".equalsIgnoreCase(decision)) {
            transitionSession(s, SessionState.ACCEPTED, null, actorUsername);
            transitionSession(s, SessionState.CONNECTING, null, "SYSTEM");
            s.expiresAt = System.currentTimeMillis() + activeTtlMs;

            boolean agentOnline = relayServer != null && relayServer.isAgentConnected(s.deviceId);
            if (agentOnline) {
                relayServer.sendControlToAgent(s.deviceId, String.format(
                        "{\"type\":\"SESSION_STATE\",\"sessionId\":\"%s\",\"state\":\"CONNECTING\"}",
                        s.sessionId));
                transitionSession(s, SessionState.ACTIVE, null, "SYSTEM");
                relayServer.sendControlToAgent(s.deviceId, String.format(
                        "{\"type\":\"SESSION_STATE\",\"sessionId\":\"%s\",\"state\":\"ACTIVE\"}",
                        s.sessionId));
            } else {
                transitionSession(s, SessionState.DISCONNECTED, "Agent offline during connect", "SYSTEM");
                return new ActionResult(409, "Agent went offline before session became active", s);
            }
            return new ActionResult(200, "Session approved and active", s);
        } else if ("REJECT".equalsIgnoreCase(decision) || "DENY".equalsIgnoreCase(decision)) {
            transitionSession(s, SessionState.REJECTED, "Rejected by employee", actorUsername);
            if (relayServer != null) {
                relayServer.sendControlToAgent(s.deviceId, String.format(
                        "{\"type\":\"SESSION_DISCONNECT\",\"sessionId\":\"%s\",\"reason\":\"REJECTED\"}",
                        s.sessionId));
            }
            return new ActionResult(200, "Session rejected", s);
        }
        return new ActionResult(400, "Invalid decision (use ACCEPT or REJECT)", s);
    }

    public ActionResult disconnectSession(String actorUsername, String actorRole, String sessionId) {
        purgeExpiredSessions();
        if (sessionId == null || sessionId.isBlank()) {
            return new ActionResult(400, "sessionId is required", null);
        }
        RemoteSession s = sessions.get(sessionId.trim());
        if (s == null) {
            return new ActionResult(404, "Session not found", null);
        }
        boolean isOwner = s.ownerUsername.equalsIgnoreCase(actorUsername);
        Role actorR = Role.parse(actorRole);
        boolean isSupportRequester = (actorR == Role.ADMIN)
                || (actorR == Role.IT_SUPPORT && s.supportUsername.equalsIgnoreCase(actorUsername));
        if (!isOwner && !isSupportRequester) {
            return new ActionResult(403, "Forbidden: not authorized to disconnect this session", null);
        }
        if (s.state.isTerminal()) {
            return new ActionResult(200, "Session already terminated (" + s.state + ")", s);
        }

        transitionSession(s, SessionState.DISCONNECTED, "Disconnected by " + actorUsername, actorUsername);
        if (relayServer != null) {
            relayServer.sendControlToAgent(s.deviceId, String.format(
                    "{\"type\":\"SESSION_DISCONNECT\",\"sessionId\":\"%s\",\"reason\":\"DISCONNECTED\"}",
                    s.sessionId));
        }
        return new ActionResult(200, "Session disconnected", s);
    }

    public ActionResult revokeDevice(String actorUsername, String actorRole, String deviceId) {
        if (deviceId == null || deviceId.isBlank()) {
            return new ActionResult(400, "deviceId is required", null);
        }
        String cleanDeviceId = deviceId.trim();
        Map<String, Object> dev = DatabaseManager.getRemoteDevice(cleanDeviceId);
        if (dev == null) {
            return new ActionResult(404, "Device not found", null);
        }
        String owner = (String) dev.get("ownerUsername");
        if (!owner.equalsIgnoreCase(actorUsername)
                && !AuthorizationService.hasPermission(actorRole, AuthorizationService.Permission.REMOTE_DEVICES_VIEW_ALL)) {
            return new ActionResult(403, "Forbidden: not authorized to revoke this device", null);
        }

        long now = System.currentTimeMillis();
        DatabaseManager.revokeRemoteDevice(cleanDeviceId, now);
        DatabaseManager.logRemoteAuditEvent("DEVICE_REVOKED", actorUsername, cleanDeviceId, null, "Device access revoked");

        for (RemoteSession s : sessions.values()) {
            if (cleanDeviceId.equals(s.deviceId) && !s.state.isTerminal()) {
                transitionSession(s, SessionState.REVOKED, "Device revoked by " + actorUsername, actorUsername);
            }
        }
        if (relayServer != null) {
            relayServer.revokeAndDisconnectAgent(cleanDeviceId);
        }
        return new ActionResult(200, "Device revoked and disconnected", null);
    }

    public void purgeExpiredSessions() {
        long now = System.currentTimeMillis();
        for (RemoteSession s : sessions.values()) {
            if (!s.state.isTerminal() && now > s.expiresAt) {
                transitionSession(s, SessionState.EXPIRED, "Session TTL expired", "SYSTEM");
                if (relayServer != null) {
                    relayServer.sendControlToAgent(s.deviceId, String.format(
                            "{\"type\":\"SESSION_DISCONNECT\",\"sessionId\":\"%s\",\"reason\":\"EXPIRED\"}",
                            s.sessionId));
                }
            } else if ((s.controlState == ControlState.CONTROL_AWAITING_CONSENT
                    || s.controlState == ControlState.CONTROL_ACTIVE)
                    && s.controlExpiresAt > 0 && now > s.controlExpiresAt) {
                s.controlState = ControlState.CONTROL_EXPIRED;
                DatabaseManager.logRemoteAuditEvent("CONTROL_EXPIRED", "SYSTEM", s.deviceId, s.sessionId,
                        "Remote control permission expired");
                if (relayServer != null) {
                    relayServer.sendControlToAgent(s.deviceId, String.format(
                            "{\"type\":\"CONTROL_STOP\",\"sessionId\":\"%s\"}", s.sessionId));
                }
            }
        }
    }

    public List<Map<String, Object>> listAuthorizedDevices(String username, String role) {
        String filter = AuthorizationService.hasPermission(role, AuthorizationService.Permission.REMOTE_DEVICES_VIEW_ALL) ? null : username;
        return DatabaseManager.listRemoteDevices(filter);
    }

    public List<Map<String, Object>> listAuthorizedSessions(String username, String role) {
        return listAuthorizedSessions(username, role, 0);
    }

    public List<Map<String, Object>> listAuthorizedSessions(String username, String role, int ticketIdFilter) {
        purgeExpiredSessions();
        String filter = AuthorizationService.hasPermission(role, AuthorizationService.Permission.REMOTE_SESSIONS_VIEW_ALL) ? null : username;
        List<Map<String, Object>> list = DatabaseManager.listRemoteSessions(filter, ticketIdFilter);
        for (Map<String, Object> m : list) {
            RemoteSession mem = sessions.get((String) m.get("sessionId"));
            m.put("controlState", mem != null ? mem.controlState.name() : ControlState.CONTROL_NONE.name());
            m.put("controlExpiresAt", mem != null ? mem.controlExpiresAt : 0L);
        }
        return list;
    }

    private void transitionSession(RemoteSession s, SessionState nextState, String reason, String actor) {
        s.state = nextState;
        s.updatedAt = System.currentTimeMillis();
        if (reason != null) s.endReason = reason;
        if (nextState.isTerminal()) {
            latestFrames.remove(s.sessionId);
            streamStatuses.put(s.sessionId, "STOPPED");
            if (s.controlState == ControlState.CONTROL_ACTIVE || s.controlState == ControlState.CONTROL_AWAITING_CONSENT) {
                s.controlState = (nextState == SessionState.REVOKED) ? ControlState.CONTROL_REVOKED : ControlState.CONTROL_STOPPED;
                if (relayServer != null) {
                    relayServer.sendControlToAgent(s.deviceId, String.format(
                            "{\"type\":\"CONTROL_STOP\",\"sessionId\":\"%s\"}", s.sessionId));
                }
                DatabaseManager.logRemoteAuditEvent(s.controlState.name(), actor, s.deviceId, s.sessionId,
                        "Control ended due to session " + nextState.name());
            }
        }
        persistSession(s);
        DatabaseManager.logRemoteAuditEvent("SESSION_" + nextState.name(), actor, s.deviceId, s.sessionId,
                reason != null ? reason : ("State changed to " + nextState.name()));
    }

    // ================== PHASE 4 REMOTE INPUT CONTROL & CONSENT ==================

    public ActionResult requestControl(String supportUsername, String sessionId) {
        purgeExpiredSessions();
        if (sessionId == null || sessionId.isBlank()) {
            return new ActionResult(400, "sessionId is required", null);
        }
        RemoteSession s = sessions.get(sessionId.trim());
        if (s == null) return new ActionResult(404, "Session not found", null);
        if (!s.supportUsername.equalsIgnoreCase(supportUsername)) {
            return new ActionResult(403, "Forbidden: only the assigned support engineer may request control", null);
        }
        if (s.state != SessionState.ACTIVE) {
            return new ActionResult(409, "Cannot request control: session is not ACTIVE", s);
        }
        if (s.controlState == ControlState.CONTROL_ACTIVE) {
            return new ActionResult(200, "Control is already active", s);
        }
        long now = System.currentTimeMillis();
        s.controlState = ControlState.CONTROL_REQUESTED;
        DatabaseManager.logRemoteAuditEvent("CONTROL_REQUESTED", supportUsername, s.deviceId, s.sessionId,
                "Support engineer requested remote input control");
        s.controlState = ControlState.CONTROL_AWAITING_CONSENT;
        s.controlExpiresAt = now + controlConsentTtlMs;
        DatabaseManager.logRemoteAuditEvent("CONTROL_AWAITING_CONSENT", supportUsername, s.deviceId, s.sessionId,
                "Awaiting separate employee consent for input control");
        if (relayServer != null) {
            relayServer.sendControlToAgent(s.deviceId, String.format(
                    "{\"type\":\"CONTROL_REQUEST\",\"sessionId\":\"%s\",\"supportUser\":\"%s\"}",
                    s.sessionId, escapeJson(supportUsername)));
        }
        return new ActionResult(200, "Control requested; awaiting employee approval", s);
    }

    public ActionResult handleControlConsent(String actorUsername, String sessionId, String decision) {
        purgeExpiredSessions();
        if (sessionId == null || sessionId.isBlank()) {
            return new ActionResult(400, "sessionId is required", null);
        }
        RemoteSession s = sessions.get(sessionId.trim());
        if (s == null) return new ActionResult(404, "Session not found", null);
        if (!s.ownerUsername.equalsIgnoreCase(actorUsername)) {
            DatabaseManager.logRemoteAuditEvent("CONTROL_CONSENT_FORBIDDEN", actorUsername, s.deviceId, s.sessionId,
                    "Non-owner attempted to answer control consent");
            return new ActionResult(403, "Forbidden: only the device owner may approve or reject control", null);
        }
        if (s.state != SessionState.ACTIVE || s.controlState != ControlState.CONTROL_AWAITING_CONSENT) {
            return new ActionResult(409, "Session is not awaiting control consent", s);
        }

        if ("ACCEPT".equalsIgnoreCase(decision) || "APPROVE".equalsIgnoreCase(decision)) {
            s.controlState = ControlState.CONTROL_APPROVED;
            DatabaseManager.logRemoteAuditEvent("CONTROL_APPROVED", actorUsername, s.deviceId, s.sessionId,
                    "Employee approved remote input control");
            s.controlState = ControlState.CONTROL_ACTIVE;
            s.controlExpiresAt = System.currentTimeMillis() + controlActiveTtlMs;
            DatabaseManager.logRemoteAuditEvent("CONTROL_ACTIVE", actorUsername, s.deviceId, s.sessionId,
                    "Remote input control activated");
            if (relayServer != null) {
                relayServer.sendControlToAgent(s.deviceId, String.format(
                        "{\"type\":\"CONTROL_START\",\"sessionId\":\"%s\"}", s.sessionId));
            }
            return new ActionResult(200, "Remote control approved and active", s);
        } else if ("REJECT".equalsIgnoreCase(decision) || "DENY".equalsIgnoreCase(decision)) {
            s.controlState = ControlState.CONTROL_REJECTED;
            s.controlExpiresAt = 0L;
            DatabaseManager.logRemoteAuditEvent("CONTROL_REJECTED", actorUsername, s.deviceId, s.sessionId,
                    "Employee rejected remote input control");
            if (relayServer != null) {
                relayServer.sendControlToAgent(s.deviceId, String.format(
                        "{\"type\":\"CONTROL_STOP\",\"sessionId\":\"%s\"}", s.sessionId));
            }
            return new ActionResult(200, "Remote control rejected", s);
        }
        return new ActionResult(400, "Invalid decision (use ACCEPT or REJECT)", s);
    }

    public ActionResult stopControl(String actorUsername, String actorRole, String sessionId) {
        if (sessionId == null || sessionId.isBlank()) {
            return new ActionResult(400, "sessionId is required", null);
        }
        RemoteSession s = sessions.get(sessionId.trim());
        if (s == null) return new ActionResult(404, "Session not found", null);
        boolean isOwner = s.ownerUsername.equalsIgnoreCase(actorUsername);
        Role actorR = Role.parse(actorRole);
        boolean isSupport = (actorR == Role.ADMIN)
                || (actorR == Role.IT_SUPPORT && s.supportUsername.equalsIgnoreCase(actorUsername));
        if (!isOwner && !isSupport) {
            return new ActionResult(403, "Forbidden: not authorized to stop control", null);
        }
        s.controlState = isOwner ? ControlState.CONTROL_REVOKED : ControlState.CONTROL_STOPPED;
        s.controlExpiresAt = 0L;
        if (relayServer != null) {
            relayServer.sendControlToAgent(s.deviceId, String.format(
                    "{\"type\":\"CONTROL_STOP\",\"sessionId\":\"%s\"}", s.sessionId));
        }
        DatabaseManager.logRemoteAuditEvent(s.controlState.name(), actorUsername, s.deviceId, s.sessionId,
                isOwner ? "Employee revoked remote input control" : "Support stopped remote input control");
        return new ActionResult(200, "Remote control stopped", s);
    }

    public ActionResult dispatchRemoteInput(String supportUsername, String supportRole, Map<String, String> payload) {
        purgeExpiredSessions();
        String sessionId = payload.get("sessionId");
        if (sessionId == null || sessionId.isBlank()) {
            return new ActionResult(400, "sessionId is required", null);
        }
        RemoteSession s = sessions.get(sessionId.trim());
        if (s == null) return new ActionResult(404, "Session not found", null);
        Role supR = Role.parse(supportRole);
        if (supR == null || !supR.isStaff() || (!supR.isAdmin() && !s.supportUsername.equalsIgnoreCase(supportUsername))) {
            DatabaseManager.logRemoteAuditEvent("CONTROL_INPUT_REJECTED", supportUsername, s.deviceId, s.sessionId,
                    "Unauthorized user attempted remote input");
            return new ActionResult(403, "Forbidden: not authorized for input on this session", s);
        }
        if (s.state != SessionState.ACTIVE) {
            DatabaseManager.logRemoteAuditEvent("CONTROL_INPUT_REJECTED", supportUsername, s.deviceId, s.sessionId,
                    "Input rejected: session not active");
            return new ActionResult(409, "Session is not active", s);
        }
        if (s.controlState != ControlState.CONTROL_ACTIVE) {
            DatabaseManager.logRemoteAuditEvent("CONTROL_INPUT_REJECTED", supportUsername, s.deviceId, s.sessionId,
                    "Input rejected: controlState=" + s.controlState);
            return new ActionResult(403, "Remote control is not active (state=" + s.controlState + ")", s);
        }

        long now = System.currentTimeMillis();
        synchronized (s) {
            if (now - s.inputWindowStartMs >= 1000L) {
                s.inputWindowStartMs = now;
                s.inputEventsInWindow = 0;
            }
            s.inputEventsInWindow++;
            if (s.inputEventsInWindow > MAX_INPUT_EVENTS_PER_SEC) {
                DatabaseManager.logRemoteAuditEvent("CONTROL_INPUT_REJECTED", supportUsername, s.deviceId, s.sessionId,
                        "Input rate limit exceeded");
                return new ActionResult(429, "Input rate limit exceeded", s);
            }
        }

        String type = payload.getOrDefault("type", "").trim();
        String agentFrame;
        try {
            switch (type) {
                case "MOUSE_MOVE": {
                    double x = parseNormCoord(payload.get("x"));
                    double y = parseNormCoord(payload.get("y"));
                    int mon = Math.max(0, Integer.parseInt(payload.getOrDefault("monitorIndex", "0")));
                    agentFrame = String.format(Locale.ROOT,
                            "{\"type\":\"MOUSE_MOVE\",\"sessionId\":\"%s\",\"x\":%.5f,\"y\":%.5f,\"monitorIndex\":%d}",
                            s.sessionId, x, y, mon);
                    break;
                }
                case "MOUSE_CLICK": {
                    double x = parseNormCoord(payload.get("x"));
                    double y = parseNormCoord(payload.get("y"));
                    String btn = payload.getOrDefault("button", "LEFT").toUpperCase(Locale.ROOT);
                    if (!"LEFT".equals(btn) && !"RIGHT".equals(btn) && !"DOUBLE_LEFT".equals(btn)) {
                        throw new IllegalArgumentException("Unsupported mouse button");
                    }
                    int mon = Math.max(0, Integer.parseInt(payload.getOrDefault("monitorIndex", "0")));
                    agentFrame = String.format(Locale.ROOT,
                            "{\"type\":\"MOUSE_CLICK\",\"sessionId\":\"%s\",\"x\":%.5f,\"y\":%.5f,\"button\":\"%s\",\"monitorIndex\":%d}",
                            s.sessionId, x, y, btn, mon);
                    break;
                }
                case "MOUSE_SCROLL": {
                    double x = parseNormCoord(payload.get("x"));
                    double y = parseNormCoord(payload.get("y"));
                    int wheel = Integer.parseInt(payload.getOrDefault("wheelAmount", "0"));
                    if (wheel < -20 || wheel > 20) throw new IllegalArgumentException("Scroll out of range");
                    int mon = Math.max(0, Integer.parseInt(payload.getOrDefault("monitorIndex", "0")));
                    agentFrame = String.format(Locale.ROOT,
                            "{\"type\":\"MOUSE_SCROLL\",\"sessionId\":\"%s\",\"x\":%.5f,\"y\":%.5f,\"wheelAmount\":%d,\"monitorIndex\":%d}",
                            s.sessionId, x, y, wheel, mon);
                    break;
                }
                case "KEY_DOWN":
                case "KEY_UP": {
                    int kc = Integer.parseInt(payload.getOrDefault("keyCode", "-1"));
                    if (!ALLOWED_KEY_CODES.contains(kc)) {
                        throw new IllegalArgumentException("Unsupported key code");
                    }
                    agentFrame = String.format("{\"type\":\"%s\",\"sessionId\":\"%s\",\"keyCode\":%d}",
                            type, s.sessionId, kc);
                    break;
                }
                case "TEXT_INPUT": {
                    String text = payload.getOrDefault("text", "");
                    if (text.isEmpty() || text.length() > 64) {
                        throw new IllegalArgumentException("Invalid text length");
                    }
                    for (int i = 0; i < text.length(); i++) {
                        char c = text.charAt(i);
                        if (c < 0x20 || c > 0x7E) throw new IllegalArgumentException("Unsupported character");
                    }
                    // Never log typed text to audit events
                    agentFrame = String.format("{\"type\":\"TEXT_INPUT\",\"sessionId\":\"%s\",\"text\":\"%s\"}",
                            s.sessionId, escapeJson(text));
                    break;
                }
                default:
                    throw new IllegalArgumentException("Unsupported input message type");
            }
        } catch (Exception ex) {
            DatabaseManager.logRemoteAuditEvent("CONTROL_INPUT_REJECTED", supportUsername, s.deviceId, s.sessionId,
                    "Invalid input message: " + ex.getMessage());
            return new ActionResult(400, "Invalid control input: " + ex.getMessage(), s);
        }

        if (relayServer == null || !relayServer.sendControlToAgent(s.deviceId, agentFrame)) {
            return new ActionResult(409, "Agent offline", s);
        }
        return new ActionResult(200, "OK", s);
    }

    private static double parseNormCoord(String raw) {
        if (raw == null) throw new IllegalArgumentException("Missing coordinate");
        double v = Double.parseDouble(raw);
        if (Double.isNaN(v) || Double.isInfinite(v) || v < 0.0 || v > 1.0) {
            throw new IllegalArgumentException("Coordinate out of [0,1] bounds");
        }
        return v;
    }

    // ================== PHASE 3 SCREEN STREAMING PROTOCOL ==================

    public ActionResult startStream(String supportUsername, String sessionId, int monitorIndex) {
        purgeExpiredSessions();
        if (sessionId == null || sessionId.isBlank()) {
            return new ActionResult(400, "sessionId is required", null);
        }
        RemoteSession s = sessions.get(sessionId.trim());
        if (s == null) {
            return new ActionResult(404, "Session not found", null);
        }
        if (!s.supportUsername.equalsIgnoreCase(supportUsername)) {
            return new ActionResult(403, "Forbidden: only the assigned support engineer may view this stream", null);
        }
        if (s.state != SessionState.ACTIVE) {
            return new ActionResult(409, "Cannot start stream: session is not ACTIVE (state=" + s.state + ")", s);
        }
        if (relayServer == null || !relayServer.isAgentConnected(s.deviceId)) {
            return new ActionResult(409, "Target agent is offline", s);
        }
        streamErrors.remove(s.sessionId);
        streamStatuses.put(s.sessionId, "STARTING");
        relayServer.sendControlToAgent(s.deviceId, String.format(
                "{\"type\":\"STREAM_START\",\"sessionId\":\"%s\",\"monitorIndex\":%d,\"maxFps\":8,\"quality\":55}",
                s.sessionId, Math.max(0, monitorIndex)));
        DatabaseManager.logRemoteAuditEvent("STREAM_STARTED", supportUsername, s.deviceId, s.sessionId,
                "Screen stream requested for monitor " + Math.max(0, monitorIndex));
        return new ActionResult(200, "Stream start sent to agent", s);
    }

    public ActionResult stopStream(String actorUsername, String actorRole, String sessionId) {
        if (sessionId == null || sessionId.isBlank()) {
            return new ActionResult(400, "sessionId is required", null);
        }
        RemoteSession s = sessions.get(sessionId.trim());
        if (s == null) {
            return new ActionResult(404, "Session not found", null);
        }
        boolean isOwner = s.ownerUsername.equalsIgnoreCase(actorUsername);
        Role actorR = Role.parse(actorRole);
        boolean isSupport = (actorR == Role.ADMIN)
                || (actorR == Role.IT_SUPPORT && s.supportUsername.equalsIgnoreCase(actorUsername));
        if (!isOwner && !isSupport) {
            return new ActionResult(403, "Forbidden: not authorized to stop this stream", null);
        }
        latestFrames.remove(s.sessionId);
        streamStatuses.put(s.sessionId, "STOPPED");
        if (relayServer != null) {
            relayServer.sendControlToAgent(s.deviceId, String.format(
                    "{\"type\":\"STREAM_STOP\",\"sessionId\":\"%s\"}", s.sessionId));
        }
        DatabaseManager.logRemoteAuditEvent("STREAM_STOPPED", actorUsername, s.deviceId, s.sessionId, "Screen stream stopped");
        return new ActionResult(200, "Stream stopped", s);
    }

    /**
     * Validates and stores the latest JPEG frame from an authenticated RemoteAgent.
     * Returns null on success, or an error string if rejected.
     */
    public String acceptScreenFrame(String deviceId, String sessionId, int monitorIndex, int monitorCount,
                                    int width, int height, long seq, String base64Jpeg) {
        purgeExpiredSessions();
        if (sessionId == null || sessionId.isBlank()) {
            return "Missing sessionId";
        }
        RemoteSession s = sessions.get(sessionId.trim());
        if (s == null) {
            return "Unknown sessionId";
        }
        if (!s.deviceId.equals(deviceId)) {
            return "Session does not belong to this device";
        }
        if (s.state == SessionState.EXPIRED) {
            return "Session expired";
        }
        if (s.state == SessionState.REVOKED) {
            return "Device/session revoked";
        }
        if (s.state != SessionState.ACTIVE) {
            return "Session is not active";
        }
        if (base64Jpeg == null || base64Jpeg.isEmpty() || base64Jpeg.length() > MAX_BASE64_FRAME_LEN) {
            return "Frame payload invalid or oversized";
        }
        latestFrames.put(s.sessionId, new ScreenFrame(
                s.sessionId, monitorIndex, Math.max(1, monitorCount),
                width, height, seq, base64Jpeg, System.currentTimeMillis()));
        sessionMonitorCounts.put(s.sessionId, Math.max(1, monitorCount));
        streamStatuses.put(s.sessionId, "STREAMING");
        return null;
    }

    public void updateStreamStatus(String deviceId, String sessionId, String status, int monitorCount) {
        RemoteSession s = sessionId != null ? sessions.get(sessionId.trim()) : null;
        if (s != null && s.deviceId.equals(deviceId)) {
            streamStatuses.put(s.sessionId, status);
            if (monitorCount > 0) sessionMonitorCounts.put(s.sessionId, monitorCount);
        }
    }

    public void recordStreamError(String deviceId, String sessionId, String errorMsg) {
        RemoteSession s = sessionId != null ? sessions.get(sessionId.trim()) : null;
        if (s != null && s.deviceId.equals(deviceId)) {
            streamErrors.put(s.sessionId, errorMsg);
            streamStatuses.put(s.sessionId, "ERROR");
        }
    }

    public FrameFetchResult getLatestFrame(String requesterUsername, String requesterRole, String sessionId) {
        purgeExpiredSessions();
        if (sessionId == null || sessionId.isBlank()) {
            return new FrameFetchResult(400, "sessionId is required", null, "ERROR", 0, "UNKNOWN", "CONTROL_NONE");
        }
        RemoteSession s = sessions.get(sessionId.trim());
        if (s == null) {
            return new FrameFetchResult(404, "Session not found", null, "STOPPED", 0, "UNKNOWN", "CONTROL_NONE");
        }
        Role reqR = Role.parse(requesterRole);
        if (reqR == null || !reqR.isStaff() || (!reqR.isAdmin() && !s.supportUsername.equalsIgnoreCase(requesterUsername))) {
            return new FrameFetchResult(403, "Forbidden: not authorized to view this session", null, "FORBIDDEN", 0, s.state.name(), s.controlState.name());
        }
        if (s.state != SessionState.ACTIVE) {
            return new FrameFetchResult(409, "Session is not active (" + s.state + ")", null,
                    "STOPPED", sessionMonitorCounts.getOrDefault(s.sessionId, 1), s.state.name(), s.controlState.name());
        }
        String err = streamErrors.get(s.sessionId);
        if (err != null) {
            return new FrameFetchResult(200, err, latestFrames.get(s.sessionId),
                    "ERROR", sessionMonitorCounts.getOrDefault(s.sessionId, 1), s.state.name(), s.controlState.name());
        }
        return new FrameFetchResult(200, "OK", latestFrames.get(s.sessionId),
                streamStatuses.getOrDefault(s.sessionId, "WAITING"),
                sessionMonitorCounts.getOrDefault(s.sessionId, 1), s.state.name(), s.controlState.name());
    }

    private void persistSession(RemoteSession s) {
        DatabaseManager.saveRemoteSession(s.sessionId, s.deviceId, s.ownerUsername, s.supportUsername,
                s.state.name(), s.createdAt, s.expiresAt, s.updatedAt, s.endReason, s.ticketId);
    }

    private static String escapeJson(String s) {
        return s == null ? "" : s.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}
