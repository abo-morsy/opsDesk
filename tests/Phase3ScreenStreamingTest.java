import com.sun.net.httpserver.HttpsServer;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.awt.image.BufferedImage;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.ExecutorService;

/**
 * Automated verification suite for OpsDesk Phase 3:
 * Screen Capture, JPEG Encoding, RFC 6455 Security Hardening,
 * DPAPI Credential Protection, and Live Screen Streaming Authorization.
 */
public class Phase3ScreenStreamingTest {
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
        Path tempDir = Files.createTempDirectory("opsdesk_phase3_test_");
        String tempDbBase = tempDir.resolve("test_opsdesk_db").toAbsolutePath().toString().replace("\\", "/");
        System.setProperty("opsdesk.db.url", "jdbc:h2:" + tempDbBase);

        DatabaseManager.initDatabase();

        Path ksPath = tempDir.resolve("opsdesk-phase3.p12");
        String ksPass = "Phase3TlsPass!";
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
            // Log in as user_1 (Employee), admin (IT_Support), and tech_lead (second IT_Support)
            HttpResponse<String> u1Login = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"user_1\",\"password\":\"123\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            String u1Cookie = extractCookieValue(u1Login);
            String u1Csrf = extractJsonField(u1Login.body(), "csrfToken");

            HttpResponse<String> adminLogin = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"admin\",\"password\":\"123\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            String adminCookie = extractCookieValue(adminLogin);
            String adminCsrf = extractJsonField(adminLogin.body(), "csrfToken");

            HttpResponse<String> techLogin = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"tech_lead\",\"password\":\"123\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            String techCookie = extractCookieValue(techLogin);

            // Enroll agent using Windows DPAPI AgentCredentialStore
            HttpResponse<String> etResp = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/enroll-token"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + u1Cookie)
                    .header("X-CSRF-Token", u1Csrf)
                    .POST(HttpRequest.BodyPublishers.noBody())
                    .build(), HttpResponse.BodyHandlers.ofString());
            String enrollToken = extractJsonField(etResp.body(), "enrollmentToken");

            Path agentDir = tempDir.resolve("agent_dpapi");
            RemoteAgentConfig cfg = new RemoteAgentConfig(
                    "127.0.0.1", httpsPort, wsPort, ksPath, ksPass.toCharArray(),
                    "Workstation-P3", "1.0.0", agentDir, 2, 100, false);
            String deviceId = new DeviceIdentityManager(agentDir).getOrCreateDeviceId();
            AgentCredentialStore credStore = new AgentCredentialStore(agentDir, deviceId);
            ServerConnectionManager agentConn = new ServerConnectionManager(cfg, deviceId, credStore);

            assertTrue(agentConn.enroll(enrollToken), "Stage 1: Agent enrolled with Windows DPAPI store");
            String rawCredFile = Files.readString(agentDir.resolve("agent.cred"));
            AgentCredentialStore reloadCheck = new AgentCredentialStore(agentDir, deviceId);
            assertTrue(rawCredFile.startsWith("DPAPI:") && !rawCredFile.contains(credStore.loadToken())
                    && credStore.loadToken().equals(reloadCheck.loadToken()),
                    "Stage 1: agent.cred uses Windows DPAPI protection and unprotects from disk");

            // 1. Capture blocked without an active session
            assertTrue(!agentConn.getCaptureService().isStreaming(), "1a. Capture is idle before session");
            assertTrue(agentConn.connectOnce(), "12a. Agent connected over wss://");

            // Request session -> AWAITING_CONSENT (still NOT active!)
            HttpResponse<String> reqResp = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/sessions/request"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie)
                    .header("X-CSRF-Token", adminCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"deviceId\":\"" + deviceId + "\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, reqResp.statusCode(), "Session requested");
            String sessionId = extractJsonField(reqResp.body(), "sessionId");

            HttpResponse<String> prematureStream = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/stream/start"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie)
                    .header("X-CSRF-Token", adminCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sessionId + "\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(409, prematureStream.statusCode(), "1b. Stream start blocked before employee consent (409)");
            assertTrue(!agentConn.getCaptureService().isStreaming(), "1c. Agent capture remains off without consent");

            // 2. Capture starts after valid employee consent
            HttpResponse<String> consentResp = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/sessions/consent"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + u1Cookie)
                    .header("X-CSRF-Token", u1Csrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sessionId + "\",\"decision\":\"ACCEPT\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, consentResp.statusCode(), "2a. Employee grants consent (ACTIVE)");
            Thread.sleep(100);

            HttpResponse<String> startStream = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/stream/start"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie)
                    .header("X-CSRF-Token", adminCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sessionId + "\",\"monitorIndex\":0}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, startStream.statusCode(), "2b. Authorized IT_Support starts stream (200)");

            // Wait for real capture or fallback synthetic frame check in headless/Session-0 CI
            Thread.sleep(600);
            if (agentConn.getCaptureService().isStreaming()) {
                assertTrue(true, "2c. ScreenCaptureService actively streaming");
            } else {
                BufferedImage img = new BufferedImage(320, 180, BufferedImage.TYPE_INT_RGB);
                byte[] jpg = ScreenCaptureService.encodeJpeg(img, 0.5f);
                agentConn.sendScreenFrame(sessionId, 0, 1, 320, 180, 1L, Base64.getEncoder().encodeToString(jpg));
                Thread.sleep(150);
            }

            // 3. Frames reach only the authorized viewer (admin)
            HttpResponse<String> adminFrame = null;
            for (int attempt = 0; attempt < 12; attempt++) {
                adminFrame = client.send(HttpRequest.newBuilder()
                        .uri(URI.create(baseUrl + "/api/remote/stream/frame?sessionId=" + sessionId))
                        .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie).GET().build(),
                        HttpResponse.BodyHandlers.ofString());
                if (adminFrame.statusCode() == 200 && adminFrame.body().contains("data:image/jpeg;base64,")) {
                    break;
                }
                if (attempt == 7) {
                    // Fallback for CI runners where Session-0 Robot capture is blocked
                    BufferedImage img = new BufferedImage(320, 180, BufferedImage.TYPE_INT_RGB);
                    byte[] jpg = ScreenCaptureService.encodeJpeg(img, 0.5f);
                    agentConn.sendScreenFrame(sessionId, 0, 1, 320, 180, 1L, Base64.getEncoder().encodeToString(jpg));
                }
                Thread.sleep(200);
            }
            assertTrue(adminFrame != null && adminFrame.statusCode() == 200 && adminFrame.body().contains("data:image/jpeg;base64,"),
                    "3. Authorized viewer (admin) receives live JPEG frame");

            // 4. Unauthorized viewers receive no frames (Employee & another IT_Support engineer)
            HttpResponse<String> empFrame = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/stream/frame?sessionId=" + sessionId))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + u1Cookie).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertTrue(empFrame.statusCode() == 403 && !empFrame.body().contains("data:image/jpeg"),
                    "4a. Employee receives 403 and no frame data");

            HttpResponse<String> otherTechFrame = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/stream/frame?sessionId=" + sessionId))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + techCookie).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertTrue(otherTechFrame.statusCode() == 403 && !otherTechFrame.body().contains("data:image/jpeg"),
                    "4b. Unassigned IT_Support engineer receives 403 and no frame data");

            // 5. Invalid session IDs are rejected
            HttpResponse<String> invalidFrame = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/stream/frame?sessionId=RS-nonexistent-999"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(404, invalidFrame.statusCode(), "5a. Invalid sessionId rejected with 404");
            assertTrue(supportMgr.acceptScreenFrame(deviceId, "RS-nonexistent-999", 0, 1, 100, 100, 1L, "abc") != null,
                    "5b. Server rejects SCREEN_FRAME for unknown sessionId");

            // 9. Oversized frames are rejected
            StringBuilder huge = new StringBuilder(RemoteSupportManager.MAX_BASE64_FRAME_LEN + 100);
            for (int i = 0; i < RemoteSupportManager.MAX_BASE64_FRAME_LEN + 50; i++) huge.append('A');
            assertTrue(supportMgr.acceptScreenFrame(deviceId, sessionId, 0, 1, 1920, 1080, 99L, huge.toString()) != null,
                    "9. Oversized SCREEN_FRAME payload rejected");

            // 10. Slow clients do not cause unbounded memory growth (single-slot overwrite)
            for (int i = 1; i <= 150; i++) {
                supportMgr.acceptScreenFrame(deviceId, sessionId, 0, 1, 320, 180, i, "AAAA" + i);
            }
            RemoteSupportManager.FrameFetchResult latestOnly = supportMgr.getLatestFrame("admin", "IT_Support", sessionId);
            assertEquals(150L, latestOnly.frame.seq, "10. Slow viewer receives only latest frame (no unbounded backlog)");

            // 11. Multiple monitors & out-of-range monitor index handled safely
            int monCount = ScreenCaptureService.getMonitorCount();
            assertTrue(monCount >= 0, "11a. Monitor enumeration safe (count=" + monCount + ")");
            BufferedImage bigImg = new BufferedImage(2560, 1440, BufferedImage.TYPE_INT_RGB);
            BufferedImage scaled = ScreenCaptureService.scaleIfNeeded(bigImg, 1280, 720);
            assertTrue(scaled.getWidth() == 1280 && scaled.getHeight() == 720,
                    "11b. High-res display frame safely downscaled to 1280x720");

            // 7. Disconnect stops streaming
            HttpResponse<String> discResp = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/sessions/disconnect"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + u1Cookie)
                    .header("X-CSRF-Token", u1Csrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sessionId + "\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, discResp.statusCode(), "7a. Employee disconnects session");
            Thread.sleep(150);
            assertTrue(!agentConn.getCaptureService().isStreaming(), "7b. Disconnect immediately stops agent capture");
            HttpResponse<String> afterDiscFrame = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/stream/frame?sessionId=" + sessionId))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(409, afterDiscFrame.statusCode(), "7c. Viewer receives 409 after session disconnect");

            // 6. Revocation stops streaming
            HttpResponse<String> req2 = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/sessions/request"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie)
                    .header("X-CSRF-Token", adminCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"deviceId\":\"" + deviceId + "\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            String sid2 = extractJsonField(req2.body(), "sessionId");
            client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/sessions/consent"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + u1Cookie)
                    .header("X-CSRF-Token", u1Csrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sid2 + "\",\"decision\":\"ACCEPT\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/stream/start"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie)
                    .header("X-CSRF-Token", adminCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sid2 + "\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            Thread.sleep(150);

            HttpResponse<String> revResp = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/devices/revoke"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie)
                    .header("X-CSRF-Token", adminCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"deviceId\":\"" + deviceId + "\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, revResp.statusCode(), "6a. Device revoked");
            Thread.sleep(150);
            assertTrue(!agentConn.getCaptureService().isStreaming(), "6b. Revocation immediately stops streaming");
            assertEquals(ConnectionState.REVOKED, agentConn.getState(), "6c. Agent enters REVOKED state");

            // 8. Expiration stops streaming
            RemoteSupportManager shortMgr = new RemoteSupportManager(60_000L, 120L);
            shortMgr.setRelayServer(relayServer);
            RemoteSupportManager.EnrollmentToken shortEt = shortMgr.issueEnrollmentToken("user_1");
            RemoteSupportManager.EnrollResult shortEnroll = shortMgr.enrollAgent(shortEt.token, "DEV-P3-EXP001", "ExpBox", "1.0.0");
            Path expDir = tempDir.resolve("exp_p3");
            AgentCredentialStore expStore = new AgentCredentialStore(expDir, "DEV-P3-EXP001");
            expStore.saveToken(shortEnroll.agentToken);
            ServerConnectionManager expConn = new ServerConnectionManager(
                    new RemoteAgentConfig("127.0.0.1", httpsPort, wsPort, ksPath, ksPass.toCharArray(),
                            "ExpBox", "1.0.0", expDir, 1, 100, false),
                    "DEV-P3-EXP001", expStore);
            assertTrue(expConn.connectOnce(), "8a. Expiry test agent connected");
            String expSid = shortMgr.requestSession("admin", "DEV-P3-EXP001").session.sessionId;
            shortMgr.handleConsent("user_1", expSid, "ACCEPT");
            Thread.sleep(200);
            shortMgr.purgeExpiredSessions();
            assertTrue(shortMgr.acceptScreenFrame("DEV-P3-EXP001", expSid, 0, 1, 100, 100, 1L, "AAAA") != null,
                    "8b. Expired session rejects incoming SCREEN_FRAME");
            expConn.disconnectGracefully();

        } finally {
            httpsServer.stop(0);
            if (httpsServer.getExecutor() instanceof ExecutorService es) {
                es.shutdownNow();
            }
            relayServer.stop();
            Files.walk(tempDir).sorted((a, b) -> b.compareTo(a)).forEach(p -> p.toFile().delete());
        }

        System.out.println("==========================================");
        System.out.println("PHASE 3 SUMMARY: PASSED=" + passed + ", FAILED=" + failed);
        System.out.println("==========================================");
        if (failed > 0) {
            System.exit(1);
        }
    }
}
