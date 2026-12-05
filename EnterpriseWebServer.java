import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import java.awt.Desktop;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyStore;
import java.util.*;
import java.util.List;
import java.util.concurrent.*;

public class EnterpriseWebServer {
    public static final int HTTP_PORT = 8080;
    public static final int UDP_PORT = 8081;
    public static final int H2_CONSOLE_PORT = 8082;
    public static final int REMOTE_WS_PORT = 8443;
    public static final String WEB_DIR = "web";
    public static final String STORAGE_DIR = "server_storage";

    static int ticketSequence = 100;
    static long totalPackets = 142;
    static long totalBytes = 54200;
    static int slaBreachesCount = 0;
    static final SessionManager defaultSessionManager = new SessionManager();
    static final RemoteSupportManager defaultRemoteSupportManager = new RemoteSupportManager();

    public static class ChatMessage {
        public String sender;
        public String role;
        public String text;
        public String time;

        public ChatMessage(String sender, String role, String text) {
            this.sender = sender;
            this.role = role;
            this.text = text;
            this.time = new java.text.SimpleDateFormat("HH:mm:ss").format(new Date());
        }
    }







    public static class FileMetadata {
        public String name;
        public long size;
        public String uploader;
        public String sha256;

        public FileMetadata(String name, long size, String uploader, String sha256) {
            this.name = name;
            this.size = size;
            this.uploader = uploader;
            this.sha256 = sha256;
        }
    }







    public static void main(String[] args) throws Exception {
        new File(STORAGE_DIR).mkdirs();

        // 1. تهيئة قاعدة بيانات H2
        DatabaseManager.initDatabase();

        // 2. تشغيل لوحة تحكم H2 Web Console على localhost فقط (بدون -webAllowOthers)
        startH2Console();

        // 3. إنشاء خادم HTTPS (أو HTTP الصريح للتطوير المحلي فقط)
        ServerStartResult startResult = createConfiguredServer(HTTP_PORT, defaultSessionManager, defaultRemoteSupportManager);
        HttpServer server = startResult.server;
        boolean tlsEnabled = startResult.tlsEnabled;
        String scheme = tlsEnabled ? "https" : "http";
        server.start();

        int wsPort = REMOTE_WS_PORT;
        String wsPortCfg = getConfigValue("opsdesk.remote.port", "OPSDESK_REMOTE_PORT");
        if (wsPortCfg != null) {
            try { wsPort = Integer.parseInt(wsPortCfg); } catch (NumberFormatException ignored) {}
        }
        RemoteRelayServer relay = new RemoteRelayServer(wsPort, startResult.sslContext, defaultRemoteSupportManager);
        relay.start();

        System.out.println("==================================================================");
        System.out.println("  🚀 OpsDesk Web Portal LIVE on " + scheme + "://localhost:" + HTTP_PORT);
        if (!tlsEnabled) {
            System.out.println("  ⚠️  [DEV-ONLY] Running over plaintext HTTP (explicit dev flag enabled).");
        } else {
            System.out.println("  🔒 TLS 1.2/1.3 Enabled (HTTPS)");
        }
        System.out.println("  🔗 Remote Support WebSocket Relay LIVE on " + (tlsEnabled ? "wss" : "ws") + "://localhost:" + relay.getPort());
        System.out.println("  ⚡ UDP Heartbeat & Ping Engine Active on Port " + UDP_PORT);
        System.out.println("  🗄️ H2 SQL Database Connected: " + DatabaseManager.getDbUrl());
        System.out.println("==================================================================");

        startUDPEngine();
        startSLAScheduler();

        openBrowserInWindows(scheme + "://localhost:" + HTTP_PORT);

        // إبقاء السيرفر قيد التشغيل باستمرار
        Thread.currentThread().join();
    }

    public static org.h2.tools.Server startH2Console() {
        String enabledProp = getConfigValue("opsdesk.h2.console", "OPSDESK_H2_CONSOLE");
        if ("false".equalsIgnoreCase(enabledProp)) {
            System.out.println("  [Notice] H2 Web Console disabled by configuration.");
            return null;
        }
        try {
            // Bound strictly to localhost (no -webAllowOthers, ignore persisted .h2.server.properties)
            org.h2.tools.Server h2Web = org.h2.tools.Server.createWebServer(
                    "-webPort", String.valueOf(H2_CONSOLE_PORT),
                    "-properties", "null");
            h2Web.start();
            System.out.println("  📊 H2 Database Web Console ACTIVE (localhost-only) on http://localhost:" + H2_CONSOLE_PORT);
            return h2Web;
        } catch (Exception e) {
            System.out.println("  [Notice] H2 Web Console: " + e.getMessage());
            return null;
        }
    }







    public static final class ServerStartResult {
        public final HttpServer server;
        public final boolean tlsEnabled;
        public final SSLContext sslContext;

        ServerStartResult(HttpServer server, boolean tlsEnabled, SSLContext sslContext) {
            this.server = server;
            this.tlsEnabled = tlsEnabled;
            this.sslContext = sslContext;
        }
    }







    private static String getConfigValue(String sysProp, String envVar) {
        String p = System.getProperty(sysProp);
        if (p != null && !p.isBlank()) return p.trim();
        String e = System.getenv(envVar);
        if (e != null && !e.isBlank()) return e.trim();
        return null;
    }

    public static ServerStartResult createConfiguredServer(int port, SessionManager sessionManager) throws Exception {
        return createConfiguredServer(port, sessionManager, defaultRemoteSupportManager);
    }

    public static ServerStartResult createConfiguredServer(int port, SessionManager sessionManager,
                                                           RemoteSupportManager remoteManager) throws Exception {
        String keystorePath = getConfigValue("opsdesk.keystore.path", "OPSDESK_KEYSTORE_PATH");
        String keystorePass = getConfigValue("opsdesk.keystore.pass", "OPSDESK_KEYSTORE_PASS");
        String keyPass = getConfigValue("opsdesk.key.pass", "OPSDESK_KEY_PASS");
        String devInsecure = getConfigValue("opsdesk.dev.insecureHttp", "OPSDESK_DEV_INSECURE_HTTP");

        if (keystorePath != null && keystorePass != null) {
            char[] ksChars = keystorePass.toCharArray();
            char[] keyChars = (keyPass != null) ? keyPass.toCharArray() : ksChars;
            SSLContext sslContext = buildSslContext(Paths.get(keystorePath), ksChars, keyChars);
            HttpsServer https = createHttpsServer(port, sessionManager, remoteManager, sslContext);
            return new ServerStartResult(https, true, sslContext);
        }

        if ("true".equalsIgnoreCase(devInsecure)) {
            return new ServerStartResult(createHttpServer(port, sessionManager, remoteManager), false, null);
        }

        throw new IllegalStateException(
                "TLS keystore is not configured; refusing to start plaintext HTTP. "
                + "Configure -Dopsdesk.keystore.path and -Dopsdesk.keystore.pass (or OPSDESK_KEYSTORE_PATH / OPSDESK_KEYSTORE_PASS), "
                + "or explicitly enable development-only HTTP via -Dopsdesk.dev.insecureHttp=true.");
    }

    public static HttpServer createHttpServer(int port, SessionManager sessionManager) throws IOException {
        return createHttpServer(port, sessionManager, defaultRemoteSupportManager);
    }

    public static HttpServer createHttpServer(int port, SessionManager sessionManager,
                                            RemoteSupportManager remoteManager) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress(port), 0);
        registerContexts(server, sessionManager, remoteManager, false);
        server.setExecutor(Executors.newCachedThreadPool());
        return server;
    }

    public static SSLContext buildSslContext(Path keystorePath, char[] keystorePass, char[] keyPass) throws Exception {
        if (keystorePath == null || !Files.isRegularFile(keystorePath)) {
            throw new FileNotFoundException("TLS keystore file not found");
        }
        String ksType = keystorePath.toString().toLowerCase().endsWith(".jks") ? "JKS" : "PKCS12";
        KeyStore ks = KeyStore.getInstance(ksType);
        try (InputStream is = Files.newInputStream(keystorePath)) {
            ks.load(is, keystorePass);
        }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, keyPass != null ? keyPass : keystorePass);

        SSLContext sslContext = SSLContext.getInstance("TLS");
        sslContext.init(kmf.getKeyManagers(), null, null);
        return sslContext;
    }

    public static HttpsServer createHttpsServer(int port, SessionManager sessionManager,
                                                Path keystorePath, char[] keystorePass, char[] keyPass) throws Exception {
        SSLContext sslContext = buildSslContext(keystorePath, keystorePass, keyPass);
        return createHttpsServer(port, sessionManager, defaultRemoteSupportManager, sslContext);
    }

    public static HttpsServer createHttpsServer(int port, SessionManager sessionManager,
                                                RemoteSupportManager remoteManager, SSLContext sslContext) throws Exception {
        HttpsServer server = HttpsServer.create(new InetSocketAddress(port), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(sslContext) {
            @Override
            public void configure(HttpsParameters params) {
                SSLParameters sslParams = getSSLContext().getDefaultSSLParameters();
                sslParams.setProtocols(new String[]{"TLSv1.3", "TLSv1.2"});
                params.setSSLParameters(sslParams);
            }
        });
        registerContexts(server, sessionManager, remoteManager, true);
        server.setExecutor(Executors.newCachedThreadPool());
        return server;
    }

    private static void registerContexts(HttpServer server, SessionManager sessionManager,
                                         RemoteSupportManager remoteManager, boolean isSecureTransport) {
        // Explicitly Public Endpoints
        server.createContext("/", new StaticFileHandler());
        server.createContext("/api/login", new LoginHandler(sessionManager, isSecureTransport));
        server.createContext("/api/logout", new LogoutHandler(sessionManager, isSecureTransport));
        server.createContext("/api/register", new RegisterHandler());
        server.createContext("/api/remote/enroll", new RemoteEnrollHandler(remoteManager));

        // Protected Endpoints (enforced centrally via ApiAuthenticationGuard + RBAC + CSRF)
        Set<String> itSupportOnly = Set.of("IT_Support");
        server.createContext("/api/session", ApiAuthenticationGuard.protect(sessionManager, new SessionHandler()));
        server.createContext("/api/messages", ApiAuthenticationGuard.protect(sessionManager, new MessagesHandler()));
        server.createContext("/api/tickets", ApiAuthenticationGuard.protect(sessionManager, new TicketsHandler()));
        server.createContext("/api/tickets/claim", ApiAuthenticationGuard.protectRoles(sessionManager, itSupportOnly, new TicketClaimHandler()));
        server.createContext("/api/tickets/resolve", ApiAuthenticationGuard.protectRoles(sessionManager, itSupportOnly, new TicketResolveHandler(remoteManager)));
        server.createContext("/api/room_messages", ApiAuthenticationGuard.protect(sessionManager, new RoomMessagesHandler()));
        server.createContext("/api/files", ApiAuthenticationGuard.protect(sessionManager, new FilesHandler()));
        server.createContext("/api/files/upload", ApiAuthenticationGuard.protect(sessionManager, new FileUploadHandler()));
        server.createContext("/api/files/download", ApiAuthenticationGuard.protect(sessionManager, new FileDownloadHandler()));
        server.createContext("/api/metrics", ApiAuthenticationGuard.protect(sessionManager, new MetricsHandler()));
        server.createContext("/api/audit/report", ApiAuthenticationGuard.protectRoles(sessionManager, itSupportOnly, new AuditReportHandler()));

        // Phase 2 Remote Support Control Plane Endpoints
        server.createContext("/api/remote/enroll-token", ApiAuthenticationGuard.protect(sessionManager, new RemoteEnrollTokenHandler(remoteManager)));
        server.createContext("/api/remote/devices", ApiAuthenticationGuard.protect(sessionManager, new RemoteDevicesHandler(remoteManager)));
        server.createContext("/api/remote/devices/revoke", ApiAuthenticationGuard.protect(sessionManager, new RemoteDeviceRevokeHandler(remoteManager)));
        server.createContext("/api/remote/sessions", ApiAuthenticationGuard.protect(sessionManager, new RemoteSessionsHandler(remoteManager)));
        server.createContext("/api/remote/sessions/request", ApiAuthenticationGuard.protectRoles(sessionManager, itSupportOnly, new RemoteSessionRequestHandler(remoteManager)));
        server.createContext("/api/remote/sessions/consent", ApiAuthenticationGuard.protect(sessionManager, new RemoteSessionConsentHandler(remoteManager)));
        server.createContext("/api/remote/sessions/disconnect", ApiAuthenticationGuard.protect(sessionManager, new RemoteSessionDisconnectHandler(remoteManager)));
        server.createContext("/api/remote/audit", ApiAuthenticationGuard.protectRoles(sessionManager, itSupportOnly, new RemoteAuditHandler()));

        // Phase 3 Screen Streaming Endpoints
        server.createContext("/api/remote/stream/start", ApiAuthenticationGuard.protectRoles(sessionManager, itSupportOnly, new RemoteStreamStartHandler(remoteManager)));
        server.createContext("/api/remote/stream/stop", ApiAuthenticationGuard.protect(sessionManager, new RemoteStreamStopHandler(remoteManager)));
        server.createContext("/api/remote/stream/frame", ApiAuthenticationGuard.protectRoles(sessionManager, itSupportOnly, new RemoteStreamFrameHandler(remoteManager)));

        // Phase 4 Remote Mouse & Keyboard Control Endpoints
        server.createContext("/api/remote/control/request", ApiAuthenticationGuard.protectRoles(sessionManager, itSupportOnly, new RemoteControlRequestHandler(remoteManager)));
        server.createContext("/api/remote/control/consent", ApiAuthenticationGuard.protect(sessionManager, new RemoteControlConsentHandler(remoteManager)));
        server.createContext("/api/remote/control/stop", ApiAuthenticationGuard.protect(sessionManager, new RemoteControlStopHandler(remoteManager)));
        server.createContext("/api/remote/control/input", ApiAuthenticationGuard.protectRoles(sessionManager, itSupportOnly, new RemoteControlInputHandler(remoteManager)));
    }

    private static void openBrowserInWindows(String url) {
        try {
            Runtime.getRuntime().exec(new String[]{"cmd", "/c", "start", url});
        } catch (Exception e1) {
            try {
                if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
                    Desktop.getDesktop().browse(new URI(url));
                }
            } catch (Exception ignored) {}
        }
    }







    private static Path resolveBaseDirectory(String dirName) throws IOException {
        Path p1 = Paths.get(dirName);
        if (Files.isDirectory(p1)) return p1.toRealPath();

        Path p2 = Paths.get("Helpdesk_Chat_Project", dirName);
        if (Files.isDirectory(p2)) return p2.toRealPath();

        try {
            File codeDir = new File(EnterpriseWebServer.class.getProtectionDomain().getCodeSource().getLocation().toURI());
            File parent = codeDir.isDirectory() ? codeDir : codeDir.getParentFile();
            Path p3 = parent.toPath().resolve(dirName);
            if (Files.isDirectory(p3)) return p3.toRealPath();
        } catch (Exception ignored) {}

        return p1.toAbsolutePath().normalize();
    }

    /**
     * Resolves a user-supplied relative path safely inside baseDir, rejecting
     * traversal segments, encoded bypasses, backslashes, drive prefixes, null bytes,
     * and symlinks escaping baseDir.
     */
    public static Path resolveSafeChildPath(Path baseDir, String rawRelativeInput, boolean singleFilenameOnly) {
        if (baseDir == null || rawRelativeInput == null) return null;

        String raw = rawRelativeInput;
        if (raw.contains("\0") || raw.toLowerCase().contains("%00")) return null;

        String decoded;
        try {
            decoded = URLDecoder.decode(raw, StandardCharsets.UTF_8);
        } catch (Exception e) {
            return null;
        }
        // Reject double-encoding or control characters
        if (decoded.contains("\0") || decoded.contains("%")) return null;
        if (decoded.contains("\\") || decoded.contains(":")) return null;

        String trimmed = decoded;
        while (trimmed.startsWith("/")) trimmed = trimmed.substring(1);
        if (trimmed.isEmpty()) return null;

        if (singleFilenameOnly && trimmed.contains("/")) return null;

        String[] segments = trimmed.split("/");
        for (String seg : segments) {
            if (seg.isEmpty() || ".".equals(seg) || "..".equals(seg)) {
                return null;
            }
        }

        try {
            Path canonicalBase = Files.exists(baseDir) ? baseDir.toRealPath() : baseDir.toAbsolutePath().normalize();
            Path candidate = canonicalBase.resolve(trimmed).normalize();
            if (!candidate.startsWith(canonicalBase) || candidate.equals(canonicalBase)) {
                return null;
            }
            if (Files.exists(candidate)) {
                if (Files.isSymbolicLink(candidate) || !Files.isRegularFile(candidate)) {
                    return null;
                }
                if (!candidate.toRealPath().startsWith(canonicalBase)) {
                    return null;
                }
            }
            return candidate;
        } catch (Exception e) {
            return null;
        }
    }







    private static void startUDPEngine() {
        new Thread(() -> {
            final Map<String, long[]> rateByIp = new ConcurrentHashMap<>();
            try (DatagramSocket udp = new DatagramSocket(UDP_PORT)) {
                byte[] buf = new byte[256];
                while (true) {
                    DatagramPacket p = new DatagramPacket(buf, buf.length);
                    udp.receive(p);
                    String ip = p.getAddress() != null ? p.getAddress().getHostAddress() : "unknown";
                    long now = System.currentTimeMillis();
                    if (rateByIp.size() > 1024) rateByIp.clear();
                    long[] bucket = rateByIp.computeIfAbsent(ip, k -> new long[]{now, 0L});
                    if (now - bucket[0] >= 1000L) {
                        bucket[0] = now;
                        bucket[1] = 0L;
                    }
                    if (++bucket[1] > 30L) {
                        continue; // Rate limit exceeded per source IP
                    }
                    if (p.getLength() > 64) {
                        continue; // Reject oversized telemetry payloads
                    }
                    String msg = new String(p.getData(), 0, p.getLength(), StandardCharsets.UTF_8).trim();
                    totalPackets++;
                    totalBytes += p.getLength();

                    if (msg.matches("PING:[A-Za-z0-9_.-]{1,32}")) {
                        byte[] resp = ("PONG:" + msg.substring(5)).getBytes(StandardCharsets.UTF_8);
                        udp.send(new DatagramPacket(resp, resp.length, p.getAddress(), p.getPort()));
                    }
                }
            } catch (Exception ignored) {}
        }, "OpsDesk-UDP-Engine").start();
    }

    private static void startSLAScheduler() {
        ScheduledExecutorService ses = Executors.newSingleThreadScheduledExecutor();
        ses.scheduleAtFixedRate(() -> {
            try {
                List<TicketModel> tickets = DatabaseManager.getAllTickets();
                for (TicketModel t : tickets) {
                    if (!"RESOLVED".equals(t.getStatus())) {
                        if (t.isSlaBreached() && !t.isEscalated()) {
                            t.setEscalated(true);
                            t.setStatus("BREACHED");
                            DatabaseManager.saveTicket(t);
                            slaBreachesCount++;
                            DatabaseManager.saveMessage("SLA_SYSTEM", "IT_Support",
                                    "🚨 [SLA BREACH ALERT] Ticket #" + t.getId() + " [" + t.getPriority() + "] EXCEEDED SLA deadline! Auto-escalated to Admin!",
                                    new java.text.SimpleDateFormat("HH:mm:ss").format(new Date()));
                        }
                    }
                }
            } catch (Exception ignored) {}
        }, 3, 3, TimeUnit.SECONDS);
    }

    // ==========================================
    // HTTP HANDLERS (معتمدة على قاعدة بيانات H2)
    // ==========================================

    static class StaticFileHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange ex) throws IOException {
            String rawPath = ex.getRequestURI().getRawPath();
            if (rawPath == null || rawPath.equals("/") || rawPath.isEmpty()) {
                rawPath = "/index.html";
            }

            Path webBase = resolveBaseDirectory(WEB_DIR);
            Path safePath = resolveSafeChildPath(webBase, rawPath, false);
            if (safePath == null) {
                sendResponse(ex, 403, "text/plain", "Forbidden path");
                return;
            }
            if (!Files.exists(safePath) || !Files.isRegularFile(safePath)) {
                sendResponse(ex, 404, "text/plain", "File not found");
                return;
            }

            String lower = safePath.getFileName().toString().toLowerCase();
            String mime = "text/html; charset=utf-8";
            if (lower.endsWith(".css")) mime = "text/css";
            else if (lower.endsWith(".js")) mime = "application/javascript";
            else if (lower.endsWith(".png")) mime = "image/png";

            byte[] bytes = Files.readAllBytes(safePath);
            sendResponse(ex, 200, mime, bytes);
        }
    }







    static class LoginHandler implements HttpHandler {
        private final SessionManager sessionManager;
        private final boolean isSecureTransport;

        LoginHandler(SessionManager sessionManager, boolean isSecureTransport) {
            this.sessionManager = sessionManager;
            this.isSecureTransport = isSecureTransport;
        }

        @Override
        public void handle(HttpExchange ex) throws IOException {
            if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            String body = readBody(ex);
            Map<String, String> json = parseSimpleJson(body);
            String u = json.getOrDefault("username", "").trim();
            String p = json.getOrDefault("password", "");

            totalPackets++;
            totalBytes += body.length();

            if (u.isEmpty() || p.isEmpty()) {
                sendJson(ex, 400, "{\"status\":\"FAIL\",\"message\":\"Username and password are required!\"}");
                return;
            }

            // استعلام H2 SQL للتحقق من بيانات الدخول عبر PBKDF2
            String[] auth = DatabaseManager.authenticateUser(u, p);
            if (auth != null) {
                String previousToken = SessionManager.extractToken(ex);
                SessionManager.Session session = sessionManager.createSession(auth[0], auth[1], previousToken);
                ex.getResponseHeaders().set("Set-Cookie", sessionManager.buildSetCookieHeader(session.getToken(), isSecureTransport));
                ex.getResponseHeaders().set("Cache-Control", "no-store");
                sendJson(ex, 200, String.format(
                        "{\"status\":\"OK\",\"username\":\"%s\",\"role\":\"%s\",\"csrfToken\":\"%s\",\"expiresAt\":%d}",
                        escapeJson(session.getUsername()), escapeJson(session.getRole()),
                        escapeJson(session.getCsrfToken()), session.getExpiresAt()));
            } else {
                ex.getResponseHeaders().set("Cache-Control", "no-store");
                sendJson(ex, 401, "{\"status\":\"FAIL\",\"message\":\"Invalid username or password!\"}");
            }
        }
    }







    static class LogoutHandler implements HttpHandler {
        private final SessionManager sessionManager;
        private final boolean isSecureTransport;

        LogoutHandler(SessionManager sessionManager, boolean isSecureTransport) {
            this.sessionManager = sessionManager;
            this.isSecureTransport = isSecureTransport;
        }

        @Override
        public void handle(HttpExchange ex) throws IOException {
            if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            String token = ApiAuthenticationGuard.extractSessionCookie(ex);
            SessionManager.Session activeSession = sessionManager.validateSession(token);
            if (activeSession != null) {
                if (!ApiAuthenticationGuard.isValidCsrfToken(ex, activeSession)) {
                    sendJson(ex, 403, "{\"status\":\"FAIL\",\"message\":\"Invalid or missing CSRF token\"}");
                    return;
                }
                sessionManager.invalidateSession(token);
            }
            ex.getResponseHeaders().set("Set-Cookie", sessionManager.buildClearCookieHeader(isSecureTransport));
            ex.getResponseHeaders().set("Cache-Control", "no-store");
            sendJson(ex, 200, "{\"status\":\"OK\",\"message\":\"Logged out successfully\"}");
        }
    }







    static class SessionHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if (!"GET".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            ex.getResponseHeaders().set("Cache-Control", "no-store");
            sendJson(ex, 200, String.format(
                    "{\"status\":\"OK\",\"authenticated\":true,\"username\":\"%s\",\"role\":\"%s\",\"csrfToken\":\"%s\",\"expiresAt\":%d}",
                    escapeJson(session.getUsername()), escapeJson(session.getRole()),
                    escapeJson(session.getCsrfToken()), session.getExpiresAt()));
        }
    }







    static class RegisterHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange ex) throws IOException {
            if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            String body = readBody(ex);
            Map<String, String> json = parseSimpleJson(body);
            String u = json.getOrDefault("username", "").trim();
            String p = json.getOrDefault("password", "").trim();
            String requestedRole = json.getOrDefault("role", "").trim();

            if (u.isEmpty() || p.isEmpty()) {
                sendJson(ex, 400, "{\"status\":\"FAIL\",\"message\":\"Username and password are required!\"}");
                return;
            }

            // Prevent privilege escalation: reject privileged role requests on public registration
            if (!requestedRole.isEmpty() && !"Employee".equalsIgnoreCase(requestedRole)) {
                sendJson(ex, 403, "{\"status\":\"FAIL\",\"message\":\"Public registration only permits Employee accounts\"}");
                return;
            }

            // Always assign Employee role on public self-registration
            boolean ok = DatabaseManager.registerUser(u, p, "Employee");
            if (ok) {
                sendJson(ex, 200, "{\"status\":\"OK\",\"role\":\"Employee\",\"message\":\"Registered in H2 Database!\"}");
            } else {
                sendJson(ex, 400, "{\"status\":\"FAIL\",\"message\":\"Username already exists!\"}");
            }
        }
    }







    static class MessagesHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if ("GET".equalsIgnoreCase(ex.getRequestMethod())) {
                // جلب الرسائل من H2 Database
                List<ChatMessage> list = DatabaseManager.getAllMessages();
                StringBuilder sb = new StringBuilder("[");
                for (int i = 0; i < list.size(); i++) {
                    ChatMessage m = list.get(i);
                    sb.append(String.format("{\"sender\":\"%s\",\"role\":\"%s\",\"text\":\"%s\",\"time\":\"%s\"}",
                            escapeJson(m.sender), escapeJson(m.role), escapeJson(m.text), m.time));
                    if (i < list.size() - 1) sb.append(",");
                }
                sb.append("]");
                sendJson(ex, 200, sb.toString());
            } else if ("POST".equalsIgnoreCase(ex.getRequestMethod())) {
                String body = readBody(ex);
                Map<String, String> json = parseSimpleJson(body);
                String sender = session.getUsername();
                String role = session.getRole();
                String text = json.getOrDefault("text", "");
                String time = new java.text.SimpleDateFormat("HH:mm:ss").format(new Date());

                totalPackets++;
                totalBytes += text.length();

                // حفظ الرسالة في جدول messages في H2
                DatabaseManager.saveMessage(sender, role, text, time);
                sendJson(ex, 200, "{\"status\":\"OK\"}");
            }
        }
    }







    static class TicketsHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if ("GET".equalsIgnoreCase(ex.getRequestMethod())) {
                // قراءة التذاكر من جدول tickets في H2
                List<TicketModel> list = DatabaseManager.getAllTickets();
                StringBuilder sb = new StringBuilder("[");
                for (int i = 0; i < list.size(); i++) {
                    TicketModel t = list.get(i);
                    sb.append(String.format("{\"id\":%d,\"title\":\"%s\",\"creator\":\"%s\",\"assignedTo\":\"%s\",\"priority\":\"%s\",\"status\":\"%s\",\"remainingSeconds\":%d,\"isEscalated\":%b}",
                            t.getId(), escapeJson(t.getTitle()), escapeJson(t.getCreator()), escapeJson(t.getAssignedTo()),
                            t.getPriority(), t.getStatus(), t.getRemainingSlaSeconds(), t.isEscalated()));
                    if (i < list.size() - 1) sb.append(",");
                }
                sb.append("]");
                sendJson(ex, 200, sb.toString());
            } else if ("POST".equalsIgnoreCase(ex.getRequestMethod())) {
                String body = readBody(ex);
                Map<String, String> json = parseSimpleJson(body);
                String title = json.getOrDefault("title", "New Incident");
                String priority = json.getOrDefault("priority", "MEDIUM");
                String creator = session.getUsername();

                int nextId = (int) (System.currentTimeMillis() % 100000);
                TicketModel tm = new TicketModel(nextId, title, creator, priority);

                // حفظ التذكرة في H2 Database
                DatabaseManager.saveTicket(tm);

                DatabaseManager.saveMessage("TICKET_DESK", "IT_Support",
                        "📢 [NEW TICKET #" + nextId + "] " + priority + " Priority: " + title + " (By: " + creator + ")",
                        new java.text.SimpleDateFormat("HH:mm:ss").format(new Date()));

                sendJson(ex, 200, "{\"status\":\"OK\",\"id\":" + nextId + "}");
            }
        }
    }







    static class TicketClaimHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if ("POST".equalsIgnoreCase(ex.getRequestMethod())) {
                Map<String, String> json = parseSimpleJson(readBody(ex));
                int id = Integer.parseInt(json.getOrDefault("id", "0"));
                String eng = session.getUsername();

                List<TicketModel> tickets = DatabaseManager.getAllTickets();
                for (TicketModel tm : tickets) {
                    if (tm.getId() == id) {
                        tm.setAssignedTo(eng);
                        tm.setStatus("IN_PROGRESS");
                        DatabaseManager.saveTicket(tm);
                        DatabaseManager.saveMessage("TICKET_DESK", "IT_Support",
                                "⚡ Ticket #" + id + " has been CLAIMED by engineer: " + eng,
                                new java.text.SimpleDateFormat("HH:mm:ss").format(new Date()));
                        break;
                    }
                }
                sendJson(ex, 200, "{\"status\":\"OK\"}");
            }
        }
    }







    static class TicketResolveHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        private final RemoteSupportManager remoteManager;

        TicketResolveHandler() { this(null); }
        TicketResolveHandler(RemoteSupportManager remoteManager) { this.remoteManager = remoteManager; }

        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if ("POST".equalsIgnoreCase(ex.getRequestMethod())) {
                Map<String, String> json = parseSimpleJson(readBody(ex));
                int id = Integer.parseInt(json.getOrDefault("id", "0"));
                String eng = session.getUsername();

                List<TicketModel> tickets = DatabaseManager.getAllTickets();
                for (TicketModel tm : tickets) {
                    if (tm.getId() == id) {
                        tm.setStatus("RESOLVED");
                        DatabaseManager.saveTicket(tm);
                        if (remoteManager != null) {
                            remoteManager.onTicketResolved(id, eng);
                        }
                        DatabaseManager.saveMessage("TICKET_DESK", "IT_Support",
                                "✅ Ticket #" + id + " is now RESOLVED by: " + eng,
                                new java.text.SimpleDateFormat("HH:mm:ss").format(new Date()));
                        break;
                    }
                }
                sendJson(ex, 200, "{\"status\":\"OK\"}");
            }
        }
    }







    static class RoomMessagesHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if ("GET".equalsIgnoreCase(ex.getRequestMethod())) {
                String query = ex.getRequestURI().getQuery();
                int tId = query != null && query.contains("ticketId=") ? Integer.parseInt(query.split("ticketId=")[1].split("&")[0]) : 0;
                List<ChatMessage> msgs = DatabaseManager.getRoomMessages(tId);

                StringBuilder sb = new StringBuilder("[");
                for (int i = 0; i < msgs.size(); i++) {
                    ChatMessage m = msgs.get(i);
                    sb.append(String.format("{\"sender\":\"%s\",\"text\":\"%s\",\"time\":\"%s\"}",
                            escapeJson(m.sender), escapeJson(m.text), m.time));
                    if (i < msgs.size() - 1) sb.append(",");
                }
                sb.append("]");
                sendJson(ex, 200, sb.toString());
            } else if ("POST".equalsIgnoreCase(ex.getRequestMethod())) {
                Map<String, String> json = parseSimpleJson(readBody(ex));
                int tId = Integer.parseInt(json.getOrDefault("ticketId", "0"));
                String sender = session.getUsername();
                String text = json.getOrDefault("text", "");
                String time = new java.text.SimpleDateFormat("HH:mm:ss").format(new Date());

                DatabaseManager.saveRoomMessage(tId, sender, text, time);
                sendJson(ex, 200, "{\"status\":\"OK\"}");
            }
        }
    }







    static class FilesHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            List<FileMetadata> list = DatabaseManager.getAllFiles();
            StringBuilder sb = new StringBuilder("[");
            for (int i = 0; i < list.size(); i++) {
                FileMetadata f = list.get(i);
                sb.append(String.format("{\"name\":\"%s\",\"size\":%d,\"uploader\":\"%s\",\"sha256\":\"%s\"}",
                        escapeJson(f.name), f.size, escapeJson(f.uploader), f.sha256));
                if (i < list.size() - 1) sb.append(",");
            }
            sb.append("]");
            sendJson(ex, 200, sb.toString());
        }
    }







    static class FileUploadHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if ("POST".equalsIgnoreCase(ex.getRequestMethod())) {
                InputStream is = ex.getRequestBody();
                ByteArrayOutputStream buffer = new ByteArrayOutputStream();
                byte[] temp = new byte[4096];
                int read;
                while ((read = is.read(temp)) != -1) buffer.write(temp, 0, read);
                byte[] raw = buffer.toByteArray();

                String fileName = "attachment_" + System.currentTimeMillis() + ".dat";
                Path storageBase = resolveBaseDirectory(STORAGE_DIR);
                Files.createDirectories(storageBase);
                Path safeDest = resolveSafeChildPath(storageBase, fileName, true);
                if (safeDest == null) {
                    sendJson(ex, 400, "{\"status\":\"FAIL\",\"message\":\"Invalid storage destination\"}");
                    return;
                }
                Files.write(safeDest, raw);

                String hash = CryptoUtils.computeSHA256(raw);
                DatabaseManager.saveFile(fileName, raw.length, session.getUsername(), hash);
                DatabaseManager.saveMessage("FILE_VAULT", "System",
                        "📁 New Attachment Uploaded: " + fileName + " (" + raw.length + " bytes) [SHA-256: " + hash.substring(0, 12) + "...]",
                        new java.text.SimpleDateFormat("HH:mm:ss").format(new Date()));

                sendJson(ex, 200, "{\"status\":\"OK\",\"fileName\":\"" + fileName + "\"}");
            }
        }
    }







    static class FileDownloadHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            String rawQuery = ex.getRequestURI().getRawQuery();
            String rawName = "";
            if (rawQuery != null) {
                for (String param : rawQuery.split("&")) {
                    if (param.startsWith("name=")) {
                        rawName = param.substring(5);
                        break;
                    }
                }
            }
            Path storageBase = resolveBaseDirectory(STORAGE_DIR);
            Path safeFile = resolveSafeChildPath(storageBase, rawName, true);
            if (safeFile == null) {
                sendResponse(ex, 403, "text/plain", "Forbidden path");
                return;
            }
            if (Files.exists(safeFile) && Files.isRegularFile(safeFile)) {
                String safeFilename = safeFile.getFileName().toString().replace("\"", "");
                ex.getResponseHeaders().set("Content-Disposition", "attachment; filename=\"" + safeFilename + "\"");
                byte[] data = Files.readAllBytes(safeFile);
                sendResponse(ex, 200, "application/octet-stream", data);
            } else {
                sendResponse(ex, 404, "text/plain", "File not found");
            }
        }
    }







    static class MetricsHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            totalPackets += 2;
            totalBytes += 80;
            String json = String.format("{\"packets\":%d,\"bandwidthKb\":%.2f,\"slaBreaches\":%d,\"activeUsers\":%d}",
                    totalPackets, (totalBytes / 1024.0), slaBreachesCount, 3);
            sendJson(ex, 200, json);
        }
    }







    static class AuditReportHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            StringBuilder sb = new StringBuilder();
            sb.append("========================================================================\n");
            sb.append("       OPSDESK IT OPERATIONS - H2 DATABASE AUDIT LOG                    \n");
            sb.append("========================================================================\n");
            sb.append("Generated at: ").append(new Date()).append("\n");
            sb.append("Database URL: jdbc:h2:./opsdesk_db\n");
            sb.append("H2 Console Web URL: http://localhost:8082\n\n");
            sb.append("--- TICKET DESK SUMMARY (FROM H2 RELATIONAL DATABASE) ---\n");
            List<TicketModel> tickets = DatabaseManager.getAllTickets();
            for (TicketModel t : tickets) {
                sb.append(String.format("Ticket #%d [%s] - %s | Status: %s | Creator: %s | Assigned: %s | Remaining SLA: %ds\n",
                        t.getId(), t.getPriority(), t.getTitle(), t.getStatus(), t.getCreator(), t.getAssignedTo(), t.getRemainingSlaSeconds()));
            }

            byte[] data = sb.toString().getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().set("Content-Disposition", "attachment; filename=\"h2_audit_report.txt\"");
            sendResponse(ex, 200, "text/plain; charset=utf-8", data);
        }
    }







    // ==========================================
    // HELPERS
    // ==========================================

    private static String readBody(HttpExchange ex) throws IOException {
        try (BufferedReader br = new BufferedReader(new InputStreamReader(ex.getRequestBody(), StandardCharsets.UTF_8))) {
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) sb.append(line);
            return sb.toString();
        }
    }







    public static Map<String, String> parseSimpleJson(String json) {
        Map<String, String> map = new HashMap<>();
        if (json == null) return map;
        String s = json.trim();
        if (s.startsWith("{")) s = s.substring(1);
        if (s.endsWith("}")) s = s.substring(0, s.length() - 1);

        int i = 0;
        int len = s.length();
        while (i < len) {
            while (i < len && (Character.isWhitespace(s.charAt(i)) || s.charAt(i) == ',')) i++;
            if (i >= len) break;

            String key;
            if (s.charAt(i) == '"') {
                int[] next = new int[1];
                key = readJsonString(s, i, next);
                i = next[0];
            } else {
                int start = i;
                while (i < len && s.charAt(i) != ':') i++;
                key = s.substring(start, i).trim();
            }

            while (i < len && Character.isWhitespace(s.charAt(i))) i++;
            if (i >= len || s.charAt(i) != ':') break;
            i++; // skip ':'
            while (i < len && Character.isWhitespace(s.charAt(i))) i++;
            if (i >= len) break;

            String value;
            if (s.charAt(i) == '"') {
                int[] next = new int[1];
                value = readJsonString(s, i, next);
                i = next[0];
            } else {
                int start = i;
                while (i < len && s.charAt(i) != ',') i++;
                value = s.substring(start, i).trim();
            }
            map.put(key, value);
        }
        return map;
    }

    private static String readJsonString(String s, int quoteStart, int[] nextIndex) {
        StringBuilder sb = new StringBuilder();
        int i = quoteStart + 1;
        int len = s.length();
        while (i < len) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < len) {
                char esc = s.charAt(i + 1);
                switch (esc) {
                    case '"': sb.append('"'); break;
                    case '\\': sb.append('\\'); break;
                    case 'n': sb.append('\n'); break;
                    case 'r': sb.append('\r'); break;
                    case 't': sb.append('\t'); break;
                    default: sb.append(esc); break;
                }
                i += 2;
            } else if (c == '"') {
                i++;
                break;
            } else {
                sb.append(c);
                i++;
            }
        }
        nextIndex[0] = i;
        return sb.toString();
    }

    private static void sendJson(HttpExchange ex, int code, String json) throws IOException {
        sendResponse(ex, code, "application/json; charset=utf-8", json.getBytes(StandardCharsets.UTF_8));
    }

    private static void sendResponse(HttpExchange ex, int code, String contentType, String content) throws IOException {
        sendResponse(ex, code, contentType, content.getBytes(StandardCharsets.UTF_8));
    }

    private static void sendResponse(HttpExchange ex, int code, String contentType, byte[] data) throws IOException {
        ex.getResponseHeaders().set("Content-Type", contentType);
        String allowedOrigin = System.getProperty("opsdesk.cors.origin", "").trim();
        String reqOrigin = ex.getRequestHeaders().getFirst("Origin");
        if (!allowedOrigin.isEmpty() && allowedOrigin.equals(reqOrigin)) {
            ex.getResponseHeaders().set("Access-Control-Allow-Origin", allowedOrigin);
            ex.getResponseHeaders().set("Vary", "Origin");
        }
        ex.sendResponseHeaders(code, data.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(data);
        }
    }







    private static String escapeJson(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", " ").replace("\r", "");
    }
    // ==========================================
    // PHASE 2 REMOTE SUPPORT HANDLERS
    // ==========================================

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
        RemoteSessionsHandler(RemoteSupportManager manager) { this.manager = manager; }

        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if (!"GET".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            int ticketIdFilter = parsePositiveInt(extractQueryParam(ex.getRequestURI().getRawQuery(), "ticketId"));
            List<Map<String, Object>> list = manager.listAuthorizedSessions(session.getUsername(), session.getRole(), ticketIdFilter);
            StringBuilder sb = new StringBuilder("[");
            for (int i = 0; i < list.size(); i++) {
                Map<String, Object> s = list.get(i);
                int tId = s.get("ticketId") instanceof Number ? ((Number) s.get("ticketId")).intValue() : 0;
                sb.append(String.format(
                        "{\"sessionId\":\"%s\",\"deviceId\":\"%s\",\"ownerUsername\":\"%s\",\"supportUsername\":\"%s\",\"ticketId\":%d,\"state\":\"%s\",\"controlState\":\"%s\",\"createdAt\":%d,\"expiresAt\":%d,\"updatedAt\":%d,\"endReason\":\"%s\"}",
                        escapeJson((String) s.get("sessionId")), escapeJson((String) s.get("deviceId")),
                        escapeJson((String) s.get("ownerUsername")), escapeJson((String) s.get("supportUsername")),
                        tId,
                        escapeJson((String) s.get("state")), escapeJson((String) s.get("controlState")),
                        (Long) s.get("createdAt"),
                        (Long) s.get("expiresAt"), (Long) s.get("updatedAt"),
                        escapeJson((String) s.get("endReason"))));
                if (i < list.size() - 1) sb.append(",");
            }
            sb.append("]");
            sendJson(ex, 200, sb.toString());
        }
    }

    static class RemoteSessionRequestHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        private final RemoteSupportManager manager;
        RemoteSessionRequestHandler(RemoteSupportManager manager) { this.manager = manager; }

        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            Map<String, String> json = parseSimpleJson(readBody(ex));
            int ticketId = parsePositiveInt(json.get("ticketId"));
            RemoteSupportManager.ActionResult res = manager.requestSession(session.getUsername(), json.get("deviceId"), ticketId);
            if (res.httpCode == 200 && res.session != null) {
                sendJson(ex, 200, String.format("{\"status\":\"OK\",\"sessionId\":\"%s\",\"ticketId\":%d,\"state\":\"%s\",\"message\":\"%s\"}",
                        escapeJson(res.session.sessionId), res.session.ticketId, res.session.state.name(), escapeJson(res.message)));
            } else {
                sendJson(ex, res.httpCode, String.format("{\"status\":\"FAIL\",\"message\":\"%s\"}", escapeJson(res.message)));
            }
        }
    }

    private static int parsePositiveInt(String val) {
        if (val == null || val.isBlank()) return 0;
        try {
            int n = Integer.parseInt(val.trim());
            return Math.max(0, n);
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private static String extractQueryParam(String rawQuery, String key) {
        if (rawQuery == null || rawQuery.isBlank()) return null;
        for (String pair : rawQuery.split("&")) {
            int eq = pair.indexOf('=');
            if (eq > 0 && pair.substring(0, eq).equals(key)) {
                return pair.substring(eq + 1);
            }
        }
        return null;
    }

    static class RemoteSessionConsentHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        private final RemoteSupportManager manager;
        RemoteSessionConsentHandler(RemoteSupportManager manager) { this.manager = manager; }

        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            Map<String, String> json = parseSimpleJson(readBody(ex));
            RemoteSupportManager.ActionResult res = manager.handleConsent(
                    session.getUsername(), json.get("sessionId"), json.get("decision"));
            if (res.httpCode == 200 && res.session != null) {
                sendJson(ex, 200, String.format("{\"status\":\"OK\",\"sessionId\":\"%s\",\"state\":\"%s\",\"message\":\"%s\"}",
                        escapeJson(res.session.sessionId), res.session.state.name(), escapeJson(res.message)));
            } else {
                sendJson(ex, res.httpCode, String.format("{\"status\":\"FAIL\",\"message\":\"%s\"}", escapeJson(res.message)));
            }
        }
    }

    static class RemoteSessionDisconnectHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        private final RemoteSupportManager manager;
        RemoteSessionDisconnectHandler(RemoteSupportManager manager) { this.manager = manager; }

        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            Map<String, String> json = parseSimpleJson(readBody(ex));
            RemoteSupportManager.ActionResult res = manager.disconnectSession(
                    session.getUsername(), session.getRole(), json.get("sessionId"));
            sendJson(ex, res.httpCode, String.format("{\"status\":\"%s\",\"message\":\"%s\"}",
                    res.httpCode == 200 ? "OK" : "FAIL", escapeJson(res.message)));
        }
    }

    static class RemoteAuditHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if (!"GET".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            List<Map<String, Object>> events = DatabaseManager.listRemoteAuditEvents();
            StringBuilder sb = new StringBuilder("[");
            for (int i = 0; i < events.size(); i++) {
                Map<String, Object> ev = events.get(i);
                sb.append(String.format(
                        "{\"id\":%d,\"eventType\":\"%s\",\"actorUsername\":\"%s\",\"deviceId\":\"%s\",\"sessionId\":\"%s\",\"details\":\"%s\",\"createdAt\":%d}",
                        (Integer) ev.get("id"), escapeJson((String) ev.get("eventType")),
                        escapeJson((String) ev.get("actorUsername")), escapeJson((String) ev.get("deviceId")),
                        escapeJson((String) ev.get("sessionId")), escapeJson((String) ev.get("details")),
                        (Long) ev.get("createdAt")));
                if (i < events.size() - 1) sb.append(",");
            }
            sb.append("]");
            sendJson(ex, 200, sb.toString());
        }
    }

    // ==========================================
    // PHASE 3 SCREEN STREAMING HANDLERS
    // ==========================================

    static class RemoteStreamStartHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        private final RemoteSupportManager manager;
        RemoteStreamStartHandler(RemoteSupportManager manager) { this.manager = manager; }

        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            Map<String, String> json = parseSimpleJson(readBody(ex));
            int monitorIndex = 0;
            try { monitorIndex = Integer.parseInt(json.getOrDefault("monitorIndex", "0")); } catch (Exception ignored) {}
            RemoteSupportManager.ActionResult res = manager.startStream(session.getUsername(), json.get("sessionId"), monitorIndex);
            sendJson(ex, res.httpCode, String.format("{\"status\":\"%s\",\"message\":\"%s\"}",
                    res.httpCode == 200 ? "OK" : "FAIL", escapeJson(res.message)));
        }
    }

    static class RemoteStreamStopHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        private final RemoteSupportManager manager;
        RemoteStreamStopHandler(RemoteSupportManager manager) { this.manager = manager; }

        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            Map<String, String> json = parseSimpleJson(readBody(ex));
            RemoteSupportManager.ActionResult res = manager.stopStream(session.getUsername(), session.getRole(), json.get("sessionId"));
            sendJson(ex, res.httpCode, String.format("{\"status\":\"%s\",\"message\":\"%s\"}",
                    res.httpCode == 200 ? "OK" : "FAIL", escapeJson(res.message)));
        }
    }

    static class RemoteStreamFrameHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        private final RemoteSupportManager manager;
        RemoteStreamFrameHandler(RemoteSupportManager manager) { this.manager = manager; }

        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if (!"GET".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            String query = ex.getRequestURI().getQuery();
            String sid = "";
            if (query != null) {
                for (String param : query.split("&")) {
                    if (param.startsWith("sessionId=")) {
                        sid = URLDecoder.decode(param.substring(10), StandardCharsets.UTF_8);
                        break;
                    }
                }
            }
            RemoteSupportManager.FrameFetchResult res = manager.getLatestFrame(session.getUsername(), session.getRole(), sid);
            ex.getResponseHeaders().set("Cache-Control", "no-store");
            if (res.httpCode != 200) {
                sendJson(ex, res.httpCode, String.format("{\"status\":\"FAIL\",\"sessionState\":\"%s\",\"message\":\"%s\"}",
                        escapeJson(res.sessionState), escapeJson(res.message)));
                return;
            }
            if (res.frame == null) {
                sendJson(ex, 200, String.format(
                        "{\"status\":\"OK\",\"streamStatus\":\"%s\",\"monitorCount\":%d,\"sessionState\":\"%s\",\"controlState\":\"%s\",\"message\":\"%s\",\"hasFrame\":false}",
                        escapeJson(res.streamStatus), res.monitorCount, escapeJson(res.sessionState), escapeJson(res.controlState), escapeJson(res.message)));
                return;
            }
            sendJson(ex, 200, String.format(
                    "{\"status\":\"OK\",\"streamStatus\":\"%s\",\"monitorCount\":%d,\"sessionState\":\"%s\",\"controlState\":\"%s\",\"hasFrame\":true,\"seq\":%d,\"monitorIndex\":%d,\"width\":%d,\"height\":%d,\"dataUrl\":\"data:image/jpeg;base64,%s\"}",
                    escapeJson(res.streamStatus), res.monitorCount, escapeJson(res.sessionState), escapeJson(res.controlState),
                    res.frame.seq, res.frame.monitorIndex, res.frame.width, res.frame.height, res.frame.base64Jpeg));
        }
    }

    // ==========================================
    // PHASE 4 REMOTE INPUT CONTROL HANDLERS
    // ==========================================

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
    }
}
