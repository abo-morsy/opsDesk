import com.sun.net.httpserver.HttpsServer;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Automated verification suite for OpsDesk Phase 2:
 * Remote Communication Foundation (HTTPS + WSS, Enrollment, Device Ownership,
 * Consent Lifecycle, Revocation, Bounded Reconnection, Audit, and RBAC).
 */
public class Phase2RemoteCommunicationTest {
    private static int passed = 0;
    private static int failed = 0;

    private static void assertTrue(boolean cond, String name) {
        if (cond) {
            passed++;
            System.out.println("[PASS] " + name);
        } else {
            failed++;
            System.err.println("[FAIL] " + name);
        }
    }

    private static void assertEquals(Object expected, Object actual, String name) {
        boolean eq = (expected == null && actual == null) || (expected != null && expected.equals(actual));
        if (eq) {
            passed++;
            System.out.println("[PASS] " + name);
        } else {
            failed++;
            System.err.println("[FAIL] " + name + " | expected=" + expected + ", actual=" + actual);
        }
    }

    private static String extractCookieValue(HttpResponse<?> resp) {
        List<String> cookies = resp.headers().allValues("Set-Cookie");
        for (String c : cookies) {
            for (String part : c.split(";")) {
                String trimmed = part.trim();
                if (trimmed.startsWith(SessionManager.COOKIE_NAME + "=")) {
                    return trimmed.substring((SessionManager.COOKIE_NAME + "=").length());
                }
            }
        }
        return null;
    }

    private static String extractJsonField(String json, String key) {
        if (json == null) return null;
        String marker = "\"" + key + "\":\"";
        int idx = json.indexOf(marker);
        if (idx < 0) return null;
        int start = idx + marker.length();
        int end = json.indexOf("\"", start);
        return end > start ? json.substring(start, end) : null;
    }

    public static void main(String[] args) throws Exception {
        Path tempDir = Files.createTempDirectory("opsdesk_phase2_test_");
        String tempDbBase = tempDir.resolve("test_opsdesk_db").toAbsolutePath().toString().replace("\\", "/");
        System.setProperty("opsdesk.db.url", "jdbc:h2:" + tempDbBase);

        DatabaseManager.initDatabase();
        DatabaseManager.registerUser("emp_other", "123", "Employee");

        // Generate test TLS PKCS12 keystore with SAN=dns:localhost,ip:127.0.0.1
        Path ksPath = tempDir.resolve("opsdesk-phase2.p12");
        String ksPass = "Phase2TlsPass!";
        Process kt = new ProcessBuilder(
                "keytool", "-genkeypair",
                "-alias", "opsdesk",
                "-keyalg", "RSA",
                "-keysize", "2048",
                "-storetype", "PKCS12",
                "-keystore", ksPath.toAbsolutePath().toString(),
                "-storepass", ksPass,
                "-keypass", ksPass,
                "-dname", "CN=localhost, OU=OpsDesk, O=Lab, C=EG",
                "-ext", "SAN=dns:localhost,ip:127.0.0.1",
                "-validity", "1"
        ).redirectErrorStream(true).start();
        assertEquals(0, kt.waitFor(), "Setup: keytool PKCS12 keystore generated");

        SSLContext sslCtx = EnterpriseWebServer.buildSslContext(ksPath, ksPass.toCharArray(), ksPass.toCharArray());
        SessionManager sessionMgr = new SessionManager();
        RemoteSupportManager supportMgr = new RemoteSupportManager(60_000L, 60_000L);

        HttpsServer httpsServer = EnterpriseWebServer.createHttpsServer(0, sessionMgr, supportMgr, sslCtx);
        httpsServer.start();
        int httpsPort = httpsServer.getAddress().getPort();

        RemoteRelayServer relayServer = new RemoteRelayServer(0, sslCtx, supportMgr);
        relayServer.start();
        int wsPort = relayServer.getPort();
        assertTrue(relayServer.isTlsEnabled(), "6a. RemoteRelayServer enforces TLS (wss://)");

        // Truststore-backed HttpClient for test browser users
        KeyStore ts = KeyStore.getInstance("PKCS12");
        try (InputStream is = Files.newInputStream(ksPath)) {
            ts.load(is, ksPass.toCharArray());
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ts);
        SSLContext clientSsl = SSLContext.getInstance("TLS");
        clientSsl.init(null, tmf.getTrustManagers(), null);
        HttpClient client = HttpClient.newBuilder().sslContext(clientSsl).build();
        String baseUrl = "https://127.0.0.1:" + httpsPort;

        try {
            // Log in as user_1, emp_other, and admin
            HttpResponse<String> u1Login = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"user_1\",\"password\":\"123\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            String u1Cookie = extractCookieValue(u1Login);
            String u1Csrf = extractJsonField(u1Login.body(), "csrfToken");

            HttpResponse<String> otherLogin = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"emp_other\",\"password\":\"123\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            String otherCookie = extractCookieValue(otherLogin);
            String otherCsrf = extractJsonField(otherLogin.body(), "csrfToken");

            HttpResponse<String> adminLogin = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"admin\",\"password\":\"123\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            String adminCookie = extractCookieValue(adminLogin);
            String adminCsrf = extractJsonField(adminLogin.body(), "csrfToken");

            // 1. Agent enrollment
            HttpResponse<String> etResp = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/enroll-token"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + u1Cookie)
                    .header("X-CSRF-Token", u1Csrf)
                    .POST(HttpRequest.BodyPublishers.noBody())
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, etResp.statusCode(), "1a. Employee obtains single-use enrollment token");
            String enrollToken = extractJsonField(etResp.body(), "enrollmentToken");

            Path agentDataDir = tempDir.resolve("agent1");
            RemoteAgentConfig agentCfg = new RemoteAgentConfig(
                    "127.0.0.1", httpsPort, wsPort, ksPath, ksPass.toCharArray(),
                    "User1-Win11", "1.0.0", agentDataDir, 3, 150, false);
            DeviceIdentityManager idMgr = new DeviceIdentityManager(agentDataDir);
            String deviceId = idMgr.getOrCreateDeviceId();
            AgentCredentialStore credStore = new AgentCredentialStore(agentDataDir, deviceId);

            ServerConnectionManager agentConn = new ServerConnectionManager(agentCfg, deviceId, credStore);
            assertTrue(agentConn.enroll(enrollToken), "1b. RemoteAgent enrolls over HTTPS and persists encrypted credential");
            assertTrue(credStore.hasToken(), "1c. Encrypted agent.cred stored on disk");
            assertTrue(!Files.readString(agentDataDir.resolve("agent.cred")).contains(credStore.loadToken()),
                    "1d. Stored agent credential is encrypted at rest (AES-GCM)");

            // 2. Duplicate / conflicting device registration (different user cannot steal deviceId)
            HttpResponse<String> otherEtResp = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/enroll-token"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + otherCookie)
                    .header("X-CSRF-Token", otherCsrf)
                    .POST(HttpRequest.BodyPublishers.noBody())
                    .build(), HttpResponse.BodyHandlers.ofString());
            String otherEnrollToken = extractJsonField(otherEtResp.body(), "enrollmentToken");
            HttpResponse<String> conflictEnroll = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/enroll"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"enrollmentToken\":\"" + otherEnrollToken + "\",\"deviceId\":\"" + deviceId + "\",\"deviceName\":\"Hijack\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(409, conflictEnroll.statusCode(), "2. Conflicting device registration by another user rejected (409)");

            // 4. Invalid agent credential rejection
            Path badDir = tempDir.resolve("badAgent");
            AgentCredentialStore badStore = new AgentCredentialStore(badDir, deviceId);
            badStore.saveToken("forged_invalid_agent_token_xyz");
            ServerConnectionManager badConn = new ServerConnectionManager(agentCfg, deviceId, badStore);
            assertTrue(!badConn.connectOnce(), "4. Invalid agent credential rejected over wss://");

            // 6. Secure agent connection over wss://
            CountDownLatch reqLatch = new CountDownLatch(1);
            CountDownLatch activeLatch = new CountDownLatch(1);
            CountDownLatch discLatch = new CountDownLatch(1);
            CountDownLatch revLatch = new CountDownLatch(1);
            AtomicReference<String> lastState = new AtomicReference<>("");

            agentConn.setListener(new ServerConnectionManager.SessionEventListener() {
                @Override public void onSessionRequest(String sid, String sup) { reqLatch.countDown(); }
                @Override public void onSessionState(String sid, String st) {
                    lastState.set(st);
                    if ("ACTIVE".equals(st)) activeLatch.countDown();
                }
                @Override public void onSessionDisconnect(String sid, String reason) { discLatch.countDown(); }
                @Override public void onRevoked() { revLatch.countDown(); }
            });

            assertTrue(agentConn.connectOnce(), "6b. RemoteAgent connects & authenticates over wss://");
            assertEquals(ConnectionState.CONNECTED, agentConn.getState(), "6c. Agent state is CONNECTED");
            assertTrue(relayServer.isAgentConnected(deviceId), "6d. Relay server tracks agent online");

            // 3 & 14. Device ownership enforcement & cross-user visibility
            HttpResponse<String> u1Devices = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/devices"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + u1Cookie).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertTrue(u1Devices.statusCode() == 200 && u1Devices.body().contains(deviceId),
                    "3a. Owner employee sees own registered device");

            HttpResponse<String> otherDevices = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/devices"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + otherCookie).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertTrue(otherDevices.statusCode() == 200 && !otherDevices.body().contains(deviceId),
                    "14a. Other employee cannot see user_1's device");

            // 7. Reconnection after temporary network failure
            relayServer.stop();
            Thread.sleep(120);
            RemoteRelayServer restartedRelay = new RemoteRelayServer(wsPort, sslCtx, supportMgr);
            restartedRelay.start();
            agentConn.connectWithBoundedRetry();
            assertEquals(ConnectionState.CONNECTED, agentConn.getState(),
                    "7. RemoteAgent reconnects with bounded retry after temporary server outage");

            // 8. Session request authorization (Employee blocked with 403; IT_Support succeeds)
            HttpResponse<String> empReq = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/sessions/request"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + u1Cookie)
                    .header("X-CSRF-Token", u1Csrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"deviceId\":\"" + deviceId + "\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(403, empReq.statusCode(), "8a. Employee cannot request remote session (403)");

            HttpResponse<String> supReq = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/sessions/request"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie)
                    .header("X-CSRF-Token", adminCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"deviceId\":\"" + deviceId + "\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, supReq.statusCode(), "8b. IT_Support requests remote session (200)");
            String sessionId = extractJsonField(supReq.body(), "sessionId");
            assertEquals("AWAITING_CONSENT", extractJsonField(supReq.body(), "state"),
                    "9a. Session enters AWAITING_CONSENT (never active without consent)");
            assertTrue(reqLatch.await(3, TimeUnit.SECONDS), "8c. Agent notified of incoming SESSION_REQUEST over wss://");

            // 14b. Cross-user consent prevention & IT_Support self-approval prevention
            HttpResponse<String> otherConsent = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/sessions/consent"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + otherCookie)
                    .header("X-CSRF-Token", otherCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sessionId + "\",\"decision\":\"ACCEPT\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(403, otherConsent.statusCode(), "14b. Non-owner employee cannot approve session (403)");

            HttpResponse<String> adminSelfConsent = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/sessions/consent"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie)
                    .header("X-CSRF-Token", adminCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sessionId + "\",\"decision\":\"ACCEPT\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(403, adminSelfConsent.statusCode(), "9b. IT_Support cannot self-approve employee consent (403)");

            // 9c. Employee explicit ACCEPT -> ACTIVE
            HttpResponse<String> acceptResp = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/sessions/consent"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + u1Cookie)
                    .header("X-CSRF-Token", u1Csrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sessionId + "\",\"decision\":\"ACCEPT\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, acceptResp.statusCode(), "9c. Owning employee approves session (200)");
            assertEquals("ACTIVE", extractJsonField(acceptResp.body(), "state"), "9d. Session transitions to ACTIVE after consent");
            assertTrue(activeLatch.await(3, TimeUnit.SECONDS), "9e. Agent received ACTIVE state over wss://");

            // 12. Employee disconnect
            HttpResponse<String> discResp = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/sessions/disconnect"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + u1Cookie)
                    .header("X-CSRF-Token", u1Csrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sessionId + "\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, discResp.statusCode(), "12a. Employee disconnects active session (200)");
            assertTrue(discLatch.await(3, TimeUnit.SECONDS), "12b. Agent notified of SESSION_DISCONNECT");

            // 10. Session rejection
            HttpResponse<String> supReq2 = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/sessions/request"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie)
                    .header("X-CSRF-Token", adminCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"deviceId\":\"" + deviceId + "\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            String sessionId2 = extractJsonField(supReq2.body(), "sessionId");

            HttpResponse<String> rejectResp = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/sessions/consent"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + u1Cookie)
                    .header("X-CSRF-Token", u1Csrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sessionId2 + "\",\"decision\":\"REJECT\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, rejectResp.statusCode(), "10a. Employee rejects session (200)");
            assertEquals("REJECTED", extractJsonField(rejectResp.body(), "state"), "10b. Session transitions to REJECTED");

            // 5. Revoked agent rejection & no reconnect after revocation
            HttpResponse<String> revokeResp = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/devices/revoke"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie)
                    .header("X-CSRF-Token", adminCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"deviceId\":\"" + deviceId + "\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, revokeResp.statusCode(), "5a. IT_Support revokes device (200)");
            assertTrue(revLatch.await(3, TimeUnit.SECONDS), "5b. Agent received REVOKED notification");
            assertEquals(ConnectionState.REVOKED, agentConn.getState(), "5c. Agent enters REVOKED terminal state");
            assertTrue(!agentConn.connectOnce(), "5d. Revoked agent is rejected and will not reconnect");

            // 13 & 15. Audit event generation & authorization
            HttpResponse<String> empAudit = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/audit"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + u1Cookie).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(403, empAudit.statusCode(), "13a. Employee cannot access /api/remote/audit (403)");

            HttpResponse<String> adminAudit = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/audit"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(200, adminAudit.statusCode(), "13b. IT_Support accesses /api/remote/audit (200)");
            String auditBody = adminAudit.body();
            assertTrue(auditBody.contains("DEVICE_REGISTERED")
                    && auditBody.contains("SESSION_REQUESTED")
                    && auditBody.contains("SESSION_ACTIVE")
                    && auditBody.contains("SESSION_REJECTED")
                    && auditBody.contains("SESSION_DISCONNECTED")
                    && auditBody.contains("DEVICE_REVOKED"),
                    "15a. Audit log records full device and session lifecycle");
            assertTrue(!auditBody.contains(credStore.loadToken()) && !auditBody.contains(u1Cookie),
                    "15b. Audit log never leaks agent tokens or session cookies");

            // 11. Session expiration (isolated short-TTL RemoteSupportManager)
            RemoteSupportManager shortSupportMgr = new RemoteSupportManager(120L, 120L);
            shortSupportMgr.setRelayServer(restartedRelay);
            // Re-verify expiration state transition directly on short-TTL manager
            RemoteSupportManager.EnrollmentToken shortEt = shortSupportMgr.issueEnrollmentToken("user_1");
            RemoteSupportManager.EnrollResult shortEnroll = shortSupportMgr.enrollAgent(
                    shortEt.token, "DEV-EXP-999999", "ExpiryBox", "1.0.0");
            assertEquals(200, shortEnroll.httpCode, "11a. Expiry test device enrolled");
            ServerConnectionManager expConn = new ServerConnectionManager(
                    new RemoteAgentConfig("127.0.0.1", httpsPort, wsPort, ksPath, ksPass.toCharArray(),
                            "ExpiryBox", "1.0.0", tempDir.resolve("expAgent"), 1, 100, false),
                    "DEV-EXP-999999",
                    new AgentCredentialStore(tempDir.resolve("expAgent"), "DEV-EXP-999999"));
            // Save token and connect over wss://
            AgentCredentialStore expStore = new AgentCredentialStore(tempDir.resolve("expAgent"), "DEV-EXP-999999");
            expStore.saveToken(shortEnroll.agentToken);
            assertTrue(expConn.connectOnce(), "11b. Expiry test agent connected");
            RemoteSupportManager.ActionResult expReq = shortSupportMgr.requestSession("admin", "DEV-EXP-999999");
            assertEquals(200, expReq.httpCode, "11c. Short-TTL session requested");
            Thread.sleep(200);
            shortSupportMgr.purgeExpiredSessions();
            assertEquals(RemoteSupportManager.SessionState.EXPIRED, expReq.session.state,
                    "11d. Unapproved session transitions to EXPIRED after TTL");
            expConn.disconnectGracefully();

            restartedRelay.stop();
        } finally {
            httpsServer.stop(0);
            if (httpsServer.getExecutor() instanceof ExecutorService es) {
                es.shutdownNow();
            }
            relayServer.stop();
            Files.walk(tempDir).sorted((a, b) -> b.compareTo(a)).forEach(p -> p.toFile().delete());
        }

        System.out.println("==========================================");
        System.out.println("PHASE 2 SUMMARY: PASSED=" + passed + ", FAILED=" + failed);
        System.out.println("==========================================");
        if (failed > 0) {
            System.exit(1);
        }
    }
}
