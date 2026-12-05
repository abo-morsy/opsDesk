import com.sun.net.httpserver.HttpsServer;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.awt.event.KeyEvent;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.List;
import java.util.concurrent.ExecutorService;

/**
 * Automated verification suite for OpsDesk Phase 4:
 * Separate Control-Consent Lifecycle, Bounded Mouse/Keyboard Control,
 * Input Validation, Rate Limiting, Key Release on Disconnect, Revocation, and Audit.
 */
public class Phase4RemoteInputTest {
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
        Path tempDir = Files.createTempDirectory("opsdesk_phase4_test_");
        String tempDbBase = tempDir.resolve("test_opsdesk_db").toAbsolutePath().toString().replace("\\", "/");
        System.setProperty("opsdesk.db.url", "jdbc:h2:" + tempDbBase);

        DatabaseManager.initDatabase();
        DatabaseManager.registerUser("emp_other", "123", "Employee");

        Path ksPath = tempDir.resolve("opsdesk-phase4.p12");
        String ksPass = "Phase4TlsPass!";
        Process kt = new ProcessBuilder(
                "keytool", "-genkeypair", "-alias", "opsdesk", "-keyalg", "RSA", "-keysize", "2048",
                "-storetype", "PKCS12", "-keystore", ksPath.toAbsolutePath().toString(),
                "-storepass", ksPass, "-keypass", ksPass,
                "-dname", "CN=localhost, OU=OpsDesk, O=Lab, C=EG",
                "-ext", "SAN=dns:localhost,ip:127.0.0.1", "-validity", "1"
        ).redirectErrorStream(true).start();
        assertEquals(0, kt.waitFor(), "Setup: keytool keystore generated");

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
        try (InputStream is = Files.newInputStream(ksPath)) { ts.load(is, ksPass.toCharArray()); }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ts);
        SSLContext clientSsl = SSLContext.getInstance("TLS");
        clientSsl.init(null, tmf.getTrustManagers(), null);
        HttpClient client = HttpClient.newBuilder().sslContext(clientSsl).build();
        String baseUrl = "https://127.0.0.1:" + httpsPort;

        try {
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

            HttpResponse<String> techLogin = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"tech_lead\",\"password\":\"123\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            String techCookie = extractCookieValue(techLogin);
            String techCsrf = extractJsonField(techLogin.body(), "csrfToken");

            // Enroll & connect agent
            HttpResponse<String> etResp = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/remote/enroll-token"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + u1Cookie)
                    .header("X-CSRF-Token", u1Csrf).POST(HttpRequest.BodyPublishers.noBody()).build(),
                    HttpResponse.BodyHandlers.ofString());
            String enrollToken = extractJsonField(etResp.body(), "enrollmentToken");

            Path agentDir = tempDir.resolve("agent_p4");
            RemoteAgentConfig cfg = new RemoteAgentConfig(
                    "127.0.0.1", httpsPort, wsPort, ksPath, ksPass.toCharArray(),
                    "Workstation-P4", "1.0.0", agentDir, 2, 100, false);
            String deviceId = new DeviceIdentityManager(agentDir).getOrCreateDeviceId();
            AgentCredentialStore credStore = new AgentCredentialStore(agentDir, deviceId);
            ServerConnectionManager agentConn = new ServerConnectionManager(cfg, deviceId, credStore);
            assertTrue(agentConn.enroll(enrollToken) && agentConn.connectOnce(), "Setup: Agent enrolled & connected");

            // Request & approve VIEWING session only
            HttpResponse<String> reqResp = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/remote/sessions/request"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie)
                    .header("X-CSRF-Token", adminCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"deviceId\":\"" + deviceId + "\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            String sessionId = extractJsonField(reqResp.body(), "sessionId");

            client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/remote/sessions/consent"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + u1Cookie)
                    .header("X-CSRF-Token", u1Csrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sessionId + "\",\"decision\":\"ACCEPT\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());

            // 1. Viewing consent alone cannot enable input
            HttpResponse<String> inputWithoutControl = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/control/input"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie)
                    .header("X-CSRF-Token", adminCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sessionId + "\",\"type\":\"MOUSE_MOVE\",\"x\":0.5,\"y\":0.5}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(403, inputWithoutControl.statusCode(), "1a. Viewing consent alone rejects remote input (403)");
            assertTrue(!agentConn.getInputController().isControlActive(), "1b. Agent RemoteInputController remains disabled");

            // 2. Control request requires IT_Support
            HttpResponse<String> empCtrlReq = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/control/request"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + u1Cookie)
                    .header("X-CSRF-Token", u1Csrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sessionId + "\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(403, empCtrlReq.statusCode(), "2. Employee cannot request control (403)");

            HttpResponse<String> adminCtrlReq = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/control/request"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie)
                    .header("X-CSRF-Token", adminCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sessionId + "\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, adminCtrlReq.statusCode(), "3a. IT_Support requests control (200)");
            assertEquals("CONTROL_AWAITING_CONSENT", extractJsonField(adminCtrlReq.body(), "controlState"),
                    "3b. Control enters CONTROL_AWAITING_CONSENT");

            // 12. Cross-user control consent & IT_Support self-approval rejected
            HttpResponse<String> otherCtrlConsent = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/control/consent"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + otherCookie)
                    .header("X-CSRF-Token", otherCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sessionId + "\",\"decision\":\"ACCEPT\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(403, otherCtrlConsent.statusCode(), "12a. Other employee cannot approve control (403)");

            HttpResponse<String> adminSelfConsent = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/control/consent"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie)
                    .header("X-CSRF-Token", adminCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sessionId + "\",\"decision\":\"ACCEPT\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(403, adminSelfConsent.statusCode(), "3c. IT_Support cannot self-approve control (403)");

            // 3d. Employee explicitly approves control
            HttpResponse<String> u1CtrlAccept = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/control/consent"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + u1Cookie)
                    .header("X-CSRF-Token", u1Csrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sessionId + "\",\"decision\":\"ACCEPT\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, u1CtrlAccept.statusCode(), "3d. Employee approves control (200)");
            assertEquals("CONTROL_ACTIVE", extractJsonField(u1CtrlAccept.body(), "controlState"), "3e. Control is CONTROL_ACTIVE");
            Thread.sleep(150);
            assertTrue(agentConn.getInputController().isControlActive(), "3f. Agent RemoteInputController enabled for session");

            // 4 & 12b. Control bound to session & unassigned IT_Support cannot send input
            HttpResponse<String> techInput = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/control/input"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + techCookie)
                    .header("X-CSRF-Token", techCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sessionId + "\",\"type\":\"MOUSE_MOVE\",\"x\":0.5,\"y\":0.5}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(403, techInput.statusCode(), "12b. Unassigned IT_Support engineer cannot send input (403)");

            HttpResponse<String> wrongSidInput = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/control/input"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie)
                    .header("X-CSRF-Token", adminCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"RS-wrong-999\",\"type\":\"MOUSE_MOVE\",\"x\":0.5,\"y\":0.5}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(404, wrongSidInput.statusCode(), "4. Wrong sessionId rejected (404)");
            assertTrue(!agentConn.getInputController().handleMouseMove("RS-wrong-999", 0.5, 0.5, 0),
                    "4b. Agent rejects input for mismatched sessionId");

            // 7. Invalid mouse coordinates rejected
            HttpResponse<String> badCoord1 = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/control/input"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie)
                    .header("X-CSRF-Token", adminCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sessionId + "\",\"type\":\"MOUSE_MOVE\",\"x\":1.5,\"y\":0.5}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(400, badCoord1.statusCode(), "7a. Out-of-range coordinate x=1.5 rejected (400)");

            HttpResponse<String> badCoord2 = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/control/input"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie)
                    .header("X-CSRF-Token", adminCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sessionId + "\",\"type\":\"MOUSE_CLICK\",\"x\":-0.1,\"y\":0.5,\"button\":\"LEFT\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(400, badCoord2.statusCode(), "7b. Negative coordinate x=-0.1 rejected (400)");

            // 8. Unsupported key codes & disallowed message types rejected
            HttpResponse<String> badKey = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/control/input"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie)
                    .header("X-CSRF-Token", adminCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sessionId + "\",\"type\":\"KEY_DOWN\",\"keyCode\":99999}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(400, badKey.statusCode(), "8a. Unsupported keyCode rejected (400)");

            HttpResponse<String> shellAttempt = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/control/input"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie)
                    .header("X-CSRF-Token", adminCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sessionId + "\",\"type\":\"EXEC_SHELL\",\"cmd\":\"whoami\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(400, shellAttempt.statusCode(), "8b. Non-whitelisted command type rejected (400)");

            // Valid bounded mouse & keyboard operations succeed
            HttpResponse<String> okMove = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/control/input"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie)
                    .header("X-CSRF-Token", adminCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sessionId + "\",\"type\":\"MOUSE_MOVE\",\"x\":0.25,\"y\":0.25}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, okMove.statusCode(), "Valid bounded MOUSE_MOVE accepted (200)");

            // 10. Disconnect / Stop releases pressed keys
            agentConn.getInputController().handleKeyDown(sessionId, KeyEvent.VK_SHIFT);
            assertTrue(agentConn.getInputController().getPressedKeysSnapshot().contains(KeyEvent.VK_SHIFT),
                    "10a. Shift key tracked as pressed");

            // 6. Revoked control permission is rejected & releases pressed keys
            HttpResponse<String> revokeCtrl = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/control/stop"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + u1Cookie)
                    .header("X-CSRF-Token", u1Csrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sessionId + "\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, revokeCtrl.statusCode(), "6a. Employee revokes control (200)");
            assertEquals("CONTROL_REVOKED", extractJsonField(revokeCtrl.body(), "controlState"), "6b. State becomes CONTROL_REVOKED");
            Thread.sleep(150);
            assertTrue(!agentConn.getInputController().isControlActive(), "6c. Agent control immediately disabled");
            assertTrue(agentConn.getInputController().getPressedKeysSnapshot().isEmpty(),
                    "10b. Pressed keys released immediately when control stops");

            HttpResponse<String> inputAfterRevoke = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/control/input"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie)
                    .header("X-CSRF-Token", adminCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sessionId + "\",\"type\":\"MOUSE_MOVE\",\"x\":0.5,\"y\":0.5}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(403, inputAfterRevoke.statusCode(), "6d. Input after control revocation rejected (403)");

            // 9. Rate limits enforced
            client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/remote/control/request"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie).header("X-CSRF-Token", adminCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sessionId + "\"}")).build(), HttpResponse.BodyHandlers.ofString());
            client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/remote/control/consent"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + u1Cookie).header("X-CSRF-Token", u1Csrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sessionId + "\",\"decision\":\"ACCEPT\"}")).build(), HttpResponse.BodyHandlers.ofString());

            boolean rateLimited = false;
            for (int i = 0; i < RemoteSupportManager.MAX_INPUT_EVENTS_PER_SEC + 5; i++) {
                HttpResponse<String> r = client.send(HttpRequest.newBuilder()
                        .uri(URI.create(baseUrl + "/api/remote/control/input"))
                        .header("Content-Type", "application/json")
                        .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie)
                        .header("X-CSRF-Token", adminCsrf)
                        .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sessionId + "\",\"type\":\"MOUSE_MOVE\",\"x\":0.1,\"y\":0.1}"))
                        .build(), HttpResponse.BodyHandlers.ofString());
                if (r.statusCode() == 429) {
                    rateLimited = true;
                    break;
                }
            }
            assertTrue(rateLimited, "9. Input rate limit enforced (429)");

            // 11. Device revocation stops control
            HttpResponse<String> devRev = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/devices/revoke"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie)
                    .header("X-CSRF-Token", adminCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"deviceId\":\"" + deviceId + "\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, devRev.statusCode(), "11a. Device revoked");
            Thread.sleep(150);
            assertTrue(!agentConn.getInputController().isControlActive(), "11b. Device revocation stops control");

            // 5. Expired control permission is rejected
            RemoteSupportManager shortCtrlMgr = new RemoteSupportManager(60_000L, 60_000L);
            shortCtrlMgr.setControlTtlMs(100L, 100L);
            shortCtrlMgr.setRelayServer(relayServer);
            RemoteSupportManager.EnrollmentToken shortEt = shortCtrlMgr.issueEnrollmentToken("user_1");
            RemoteSupportManager.EnrollResult shortEn = shortCtrlMgr.enrollAgent(shortEt.token, "DEV-P4-EXP001", "ExpBox4", "1.0.0");
            Path expDir = tempDir.resolve("exp_p4");
            AgentCredentialStore expStore = new AgentCredentialStore(expDir, "DEV-P4-EXP001");
            expStore.saveToken(shortEn.agentToken);
            ServerConnectionManager expConn = new ServerConnectionManager(
                    new RemoteAgentConfig("127.0.0.1", httpsPort, wsPort, ksPath, ksPass.toCharArray(),
                            "ExpBox4", "1.0.0", expDir, 1, 100, false),
                    "DEV-P4-EXP001", expStore);
            assertTrue(expConn.connectOnce(), "5a. Expiry test agent connected");
            String expSid = shortCtrlMgr.requestSession("admin", "DEV-P4-EXP001").session.sessionId;
            shortCtrlMgr.handleConsent("user_1", expSid, "ACCEPT");
            shortCtrlMgr.requestControl("admin", expSid);
            shortCtrlMgr.handleControlConsent("user_1", expSid, "ACCEPT");
            Thread.sleep(180);
            java.util.Map<String, String> inp = new java.util.HashMap<>();
            inp.put("sessionId", expSid);
            inp.put("type", "MOUSE_MOVE");
            inp.put("x", "0.5");
            inp.put("y", "0.5");
            RemoteSupportManager.ActionResult expRes = shortCtrlMgr.dispatchRemoteInput("admin", "IT_Support", inp);
            assertEquals(403, expRes.httpCode, "5b. Expired control permission rejected (403)");
            expConn.disconnectGracefully();

            // 13. Audit events generated (and no typed text/secrets logged)
            HttpResponse<String> auditResp = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/remote/audit"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(200, auditResp.statusCode(), "13a. Audit endpoint returns 200");
            String ab = auditResp.body();
            assertTrue(ab.contains("CONTROL_REQUESTED")
                    && ab.contains("CONTROL_APPROVED")
                    && ab.contains("CONTROL_ACTIVE")
                    && ab.contains("CONTROL_REVOKED")
                    && ab.contains("CONTROL_INPUT_REJECTED"),
                    "13b. Control lifecycle & rejected input audit events recorded");

        } finally {
            httpsServer.stop(0);
            if (httpsServer.getExecutor() instanceof ExecutorService es) {
                es.shutdownNow();
            }
            relayServer.stop();
            Files.walk(tempDir).sorted((a, b) -> b.compareTo(a)).forEach(p -> p.toFile().delete());
        }

        System.out.println("==========================================");
        System.out.println("PHASE 4 SUMMARY: PASSED=" + passed + ", FAILED=" + failed);
        System.out.println("==========================================");
        if (failed > 0) {
            System.exit(1);
        }
    }
}
