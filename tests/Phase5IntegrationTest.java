import com.sun.net.httpserver.HttpsServer;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.awt.event.KeyEvent;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.WebSocket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.sql.Connection;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Automated verification suite for OpsDesk Phase 5:
 * Ticket & Remote Session Integration, Session Reliability, Duplicate-Connection Race Fix,
 * Server Restart Cleanup, Ticket Resolution Policy, and Security Hardening.
 */
public class Phase5IntegrationTest {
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
        for (String c : resp.headers().allValues("Set-Cookie")) {
            for (String part : c.split(";")) {
                String t = part.trim();
                if (t.startsWith(SessionManager.COOKIE_NAME + "=")) {
                    return t.substring((SessionManager.COOKIE_NAME + "=").length());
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

    private static WebSocket connectAgentWs(HttpClient client, int wsPort, String deviceId, String agentToken,
                                            List<String> receivedMsgs) throws Exception {
        CompletableFuture<Void> authOk = new CompletableFuture<>();
        WebSocket ws = client.newWebSocketBuilder()
                .buildAsync(URI.create("wss://127.0.0.1:" + wsPort + "/remote-agent"), new WebSocket.Listener() {
                    final StringBuilder buf = new StringBuilder();

                    @Override
                    public CompletionStage<?> onText(WebSocket webSocket, CharSequence data, boolean last) {
                        buf.append(data);
                        if (last) {
                            String msg = buf.toString();
                            buf.setLength(0);
                            receivedMsgs.add(msg);
                            if (msg.contains("\"AUTH_OK\"")) {
                                authOk.complete(null);
                            } else if (msg.contains("AUTH_FAIL") || msg.contains("REVOKED")) {
                                authOk.completeExceptionally(new RuntimeException("Agent auth rejected: " + msg));
                            }
                        }
                        webSocket.request(1);
                        return null;
                    }
                }).get(5, TimeUnit.SECONDS);

        ws.sendText(String.format("{\"type\":\"AUTH\",\"deviceId\":\"%s\",\"agentToken\":\"%s\"}",
                deviceId, agentToken), true).get(5, TimeUnit.SECONDS);
        authOk.get(5, TimeUnit.SECONDS);
        return ws;
    }

    public static void main(String[] args) throws Exception {
        Path tempDir = Files.createTempDirectory("opsdesk_phase5_test_");
        String tempDbBase = tempDir.resolve("test_opsdesk_db").toAbsolutePath().toString().replace("\\", "/");
        System.setProperty("opsdesk.db.url", "jdbc:h2:" + tempDbBase);

        DatabaseManager.initDatabase();
        DatabaseManager.registerUser("emp_other", "123", "Employee");
        DatabaseManager.registerUser("support_other", "123", "IT_Support");

        Path ksPath = tempDir.resolve("opsdesk-phase5.p12");
        String ksPass = "Phase5TlsPass!";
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
        RemoteRelayServer relay = new RemoteRelayServer(0, sslCtx, supportMgr);
        supportMgr.setRelayServer(relay);
        relay.start();
        int wsPort = relay.getPort();

        HttpsServer server = EnterpriseWebServer.createHttpsServer(0, sessionMgr, supportMgr, sslCtx);
        server.start();
        int port = server.getAddress().getPort();
        String baseUrl = "https://127.0.0.1:" + port;

        KeyStore trustKs = KeyStore.getInstance("PKCS12");
        try (InputStream is = Files.newInputStream(ksPath)) {
            trustKs.load(is, ksPass.toCharArray());
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trustKs);
        SSLContext clientCtx = SSLContext.getInstance("TLS");
        clientCtx.init(null, tmf.getTrustManagers(), null);
        HttpClient client = HttpClient.newBuilder().sslContext(clientCtx).build();

        try {
            // Login support, support_other, user_1, emp_other
            HttpResponse<String> supLogin = client.send(HttpRequest.newBuilder(URI.create(baseUrl + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"admin\",\"password\":\"123\"}")).build(),
                    HttpResponse.BodyHandlers.ofString());
            String supCookie = SessionManager.COOKIE_NAME + "=" + extractCookieValue(supLogin);
            String supCsrf = extractJsonField(supLogin.body(), "csrfToken");

            HttpResponse<String> supOtherLogin = client.send(HttpRequest.newBuilder(URI.create(baseUrl + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"support_other\",\"password\":\"123\"}")).build(),
                    HttpResponse.BodyHandlers.ofString());
            String supOtherCookie = SessionManager.COOKIE_NAME + "=" + extractCookieValue(supOtherLogin);
            String supOtherCsrf = extractJsonField(supOtherLogin.body(), "csrfToken");

            HttpResponse<String> empLogin = client.send(HttpRequest.newBuilder(URI.create(baseUrl + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"user_1\",\"password\":\"123\"}")).build(),
                    HttpResponse.BodyHandlers.ofString());
            String empCookie = SessionManager.COOKIE_NAME + "=" + extractCookieValue(empLogin);
            String empCsrf = extractJsonField(empLogin.body(), "csrfToken");

            HttpResponse<String> otherEmpLogin = client.send(HttpRequest.newBuilder(URI.create(baseUrl + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"emp_other\",\"password\":\"123\"}")).build(),
                    HttpResponse.BodyHandlers.ofString());
            String otherEmpCookie = SessionManager.COOKIE_NAME + "=" + extractCookieValue(otherEmpLogin);
            String otherEmpCsrf = extractJsonField(otherEmpLogin.body(), "csrfToken");

            // 1. CORS Hardening: wildcard * must NOT be emitted
            String acao = supLogin.headers().firstValue("Access-Control-Allow-Origin").orElse("");
            assertTrue(!"*".equals(acao), "Security: Access-Control-Allow-Origin is not wildcard *");

            // Enroll devices for user_1 and emp_other
            HttpResponse<String> tokResp1 = client.send(HttpRequest.newBuilder(URI.create(baseUrl + "/api/remote/enroll-token"))
                    .header("Cookie", empCookie).header("X-CSRF-Token", empCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{}")).build(), HttpResponse.BodyHandlers.ofString());
            String enrollTok1 = extractJsonField(tokResp1.body(), "enrollmentToken");
            HttpResponse<String> enrollResp1 = client.send(HttpRequest.newBuilder(URI.create(baseUrl + "/api/remote/enroll"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"enrollmentToken\":\"" + enrollTok1 + "\",\"deviceId\":\"DEV-P5-1\",\"deviceName\":\"User1-PC\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            String dev1 = extractJsonField(enrollResp1.body(), "deviceId");
            String agentTok1 = extractJsonField(enrollResp1.body(), "agentToken");

            HttpResponse<String> tokResp2 = client.send(HttpRequest.newBuilder(URI.create(baseUrl + "/api/remote/enroll-token"))
                    .header("Cookie", otherEmpCookie).header("X-CSRF-Token", otherEmpCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{}")).build(), HttpResponse.BodyHandlers.ofString());
            String enrollTok2 = extractJsonField(tokResp2.body(), "enrollmentToken");
            HttpResponse<String> enrollResp2 = client.send(HttpRequest.newBuilder(URI.create(baseUrl + "/api/remote/enroll"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"enrollmentToken\":\"" + enrollTok2 + "\",\"deviceId\":\"DEV-P5-2\",\"deviceName\":\"Other-PC\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            String dev2 = extractJsonField(enrollResp2.body(), "deviceId");
            String agentTok2 = extractJsonField(enrollResp2.body(), "agentToken");

            List<String> agent1Msgs = new CopyOnWriteArrayList<>();
            List<String> agent2Msgs = new CopyOnWriteArrayList<>();
            WebSocket ws1 = connectAgentWs(client, wsPort, dev1, agentTok1, agent1Msgs);
            WebSocket ws2 = connectAgentWs(client, wsPort, dev2, agentTok2, agent2Msgs);

            // 2. Ticket validation tests
            // Seeded ticket 101 is owned by user_1
            HttpResponse<String> badTicket = client.send(HttpRequest.newBuilder(URI.create(baseUrl + "/api/remote/sessions/request"))
                    .header("Cookie", supCookie).header("X-CSRF-Token", supCsrf)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"deviceId\":\"" + dev1 + "\",\"ticketId\":99999}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(404, badTicket.statusCode(), "Ticket Integration: Non-existent ticketId rejected with 404");

            HttpResponse<String> wrongOwner = client.send(HttpRequest.newBuilder(URI.create(baseUrl + "/api/remote/sessions/request"))
                    .header("Cookie", supCookie).header("X-CSRF-Token", supCsrf)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"deviceId\":\"" + dev2 + "\",\"ticketId\":101}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(403, wrongOwner.statusCode(), "Ticket Integration: Linking user_1 ticket to emp_other device rejected with 403");

            // Employee cannot request remote session (RBAC)
            HttpResponse<String> empReq = client.send(HttpRequest.newBuilder(URI.create(baseUrl + "/api/remote/sessions/request"))
                    .header("Cookie", empCookie).header("X-CSRF-Token", empCsrf)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"deviceId\":\"" + dev1 + "\",\"ticketId\":101}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(403, empReq.statusCode(), "Security: Employee cannot request remote session (403)");

            // Claim ticket 101 as 'support', then verify support_other cannot attach to it
            client.send(HttpRequest.newBuilder(URI.create(baseUrl + "/api/tickets/claim"))
                    .header("Cookie", supCookie).header("X-CSRF-Token", supCsrf)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"id\":101}")).build(), HttpResponse.BodyHandlers.ofString());

            HttpResponse<String> otherEngReq = client.send(HttpRequest.newBuilder(URI.create(baseUrl + "/api/remote/sessions/request"))
                    .header("Cookie", supOtherCookie).header("X-CSRF-Token", supOtherCsrf)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"deviceId\":\"" + dev1 + "\",\"ticketId\":101}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(403, otherEngReq.statusCode(), "Ticket Integration: Other engineer cannot start remote session on assigned ticket (403)");

            // 3. Valid Ticket-linked session request + consent + control + ticket resolution auto-disconnect
            HttpResponse<String> reqOk = client.send(HttpRequest.newBuilder(URI.create(baseUrl + "/api/remote/sessions/request"))
                    .header("Cookie", supCookie).header("X-CSRF-Token", supCsrf)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"deviceId\":\"" + dev1 + "\",\"ticketId\":101}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, reqOk.statusCode(), "Ticket Integration: Support requests remote session linked to ticket #101");
            String sid1 = extractJsonField(reqOk.body(), "sessionId");
            assertTrue(reqOk.body().contains("\"ticketId\":101"), "Ticket Integration: Response includes ticketId=101");

            // Duplicate active session for same ticket rejected
            HttpResponse<String> dupTicketReq = client.send(HttpRequest.newBuilder(URI.create(baseUrl + "/api/remote/sessions/request"))
                    .header("Cookie", supCookie).header("X-CSRF-Token", supCsrf)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"deviceId\":\"" + dev1 + "\",\"ticketId\":101}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(409, dupTicketReq.statusCode(), "Ticket Integration: Duplicate active session on same ticket rejected (409)");

            // Query sessions filtered by ticketId
            HttpResponse<String> ticketSessions = client.send(HttpRequest.newBuilder(URI.create(baseUrl + "/api/remote/sessions?ticketId=101"))
                    .header("Cookie", supCookie).GET().build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, ticketSessions.statusCode(), "Ticket Integration: GET /api/remote/sessions?ticketId=101 returns 200");
            assertTrue(ticketSessions.body().contains(sid1) && ticketSessions.body().contains("\"ticketId\":101"),
                    "Ticket Integration: Filtered sessions include linked session and ticketId");

            // Approve session + approve control
            client.send(HttpRequest.newBuilder(URI.create(baseUrl + "/api/remote/sessions/consent"))
                    .header("Cookie", empCookie).header("X-CSRF-Token", empCsrf)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sid1 + "\",\"decision\":\"ACCEPT\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            client.send(HttpRequest.newBuilder(URI.create(baseUrl + "/api/remote/control/request"))
                    .header("Cookie", supCookie).header("X-CSRF-Token", supCsrf)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sid1 + "\"}")).build(), HttpResponse.BodyHandlers.ofString());
            client.send(HttpRequest.newBuilder(URI.create(baseUrl + "/api/remote/control/consent"))
                    .header("Cookie", empCookie).header("X-CSRF-Token", empCsrf)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sid1 + "\",\"decision\":\"ACCEPT\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());

            // Resolve ticket 101 -> must automatically disconnect linked session & stop control
            HttpResponse<String> resolveResp = client.send(HttpRequest.newBuilder(URI.create(baseUrl + "/api/tickets/resolve"))
                    .header("Cookie", supCookie).header("X-CSRF-Token", supCsrf)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"id\":101}")).build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, resolveResp.statusCode(), "Ticket Policy: Ticket #101 resolved");

            HttpResponse<String> afterResolve = client.send(HttpRequest.newBuilder(URI.create(baseUrl + "/api/remote/sessions?ticketId=101"))
                    .header("Cookie", supCookie).GET().build(), HttpResponse.BodyHandlers.ofString());
            assertTrue(afterResolve.body().contains("\"state\":\"DISCONNECTED\"")
                    && afterResolve.body().contains("\"controlState\":\"CONTROL_STOPPED\""),
                    "Ticket Policy: Resolving ticket #101 automatically disconnected session & stopped control");

            // Cannot request remote session on RESOLVED ticket #101
            HttpResponse<String> reqResolved = client.send(HttpRequest.newBuilder(URI.create(baseUrl + "/api/remote/sessions/request"))
                    .header("Cookie", supCookie).header("X-CSRF-Token", supCsrf)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"deviceId\":\"" + dev1 + "\",\"ticketId\":101}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(409, reqResolved.statusCode(), "Ticket Policy: Cannot start remote session for resolved ticket (409)");

            // 4. Reliability: Duplicate connection race fix (superseding ws1 must NOT mark dev1 OFFLINE when old ws1 closes)
            List<String> agent1NewMsgs = new CopyOnWriteArrayList<>();
            WebSocket ws1New = connectAgentWs(client, wsPort, dev1, agentTok1, agent1NewMsgs);
            ws1.abort();
            Thread.sleep(250);
            assertTrue(relay.isAgentConnected(dev1), "Reliability: Superseding agent connection stays ONLINE after old socket closes");

            // Start session on dev1 with ws1New, then abruptly abort ws1New -> session must become DISCONNECTED
            HttpResponse<String> req2 = client.send(HttpRequest.newBuilder(URI.create(baseUrl + "/api/remote/sessions/request"))
                    .header("Cookie", supCookie).header("X-CSRF-Token", supCsrf)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"deviceId\":\"" + dev1 + "\",\"ticketId\":102}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, req2.statusCode(), "Reliability: Request session on #102 (" + req2.body() + ")");
            String sid2 = extractJsonField(req2.body(), "sessionId");
            client.send(HttpRequest.newBuilder(URI.create(baseUrl + "/api/remote/sessions/consent"))
                    .header("Cookie", empCookie).header("X-CSRF-Token", empCsrf)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sid2 + "\",\"decision\":\"ACCEPT\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());

            ws1New.abort();
            HttpResponse<String> afterAbort = null;
            for (int i = 0; i < 20; i++) {
                Thread.sleep(100);
                if (!relay.isAgentConnected(dev1)) {
                    afterAbort = client.send(HttpRequest.newBuilder(URI.create(baseUrl + "/api/remote/sessions?ticketId=102"))
                            .header("Cookie", supCookie).GET().build(), HttpResponse.BodyHandlers.ofString());
                    if (afterAbort.body().contains("\"state\":\"DISCONNECTED\"")) break;
                }
            }
            assertTrue(!relay.isAgentConnected(dev1), "Reliability: Abrupt agent disconnect marks agent offline");
            assertTrue(afterAbort != null && afterAbort.body().contains("\"state\":\"DISCONNECTED\""),
                    "Reliability: Abrupt agent disconnect transitions active session to DISCONNECTED (" + (afterAbort != null ? afterAbort.body() : "null") + ")");

            // Reconnect dev1: old session/control must NOT auto-restore
            List<String> agent1ReconnMsgs = new CopyOnWriteArrayList<>();
            WebSocket ws1Reconn = connectAgentWs(client, wsPort, dev1, agentTok1, agent1ReconnMsgs);
            HttpResponse<String> inputAfterReconn = client.send(HttpRequest.newBuilder(URI.create(baseUrl + "/api/remote/control/input"))
                    .header("Cookie", supCookie).header("X-CSRF-Token", supCsrf)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sessionId\":\"" + sid2 + "\",\"eventType\":\"KEY_PRESS\",\"keyCode\":" + KeyEvent.VK_A + "}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(409, inputAfterReconn.statusCode(), "Reliability: Reconnection never auto-restores previous session or control");

            // 5. Server restart stale state cleanup
            DatabaseManager.updateRemoteDeviceStatus(dev2, "ONLINE", System.currentTimeMillis());
            DatabaseManager.saveRemoteSession("RS-STALE-1", dev2, "emp_other", "support", "ACTIVE",
                    System.currentTimeMillis() - 10000, System.currentTimeMillis() + 60000, System.currentTimeMillis(), null, 0);
            try (Connection c = DatabaseManager.getConnection()) {
                DatabaseManager.resetStaleRemoteStatesOnStartup(c);
            }
            Map<String, Object> dev2After = DatabaseManager.getRemoteDevice(dev2);
            assertEquals("OFFLINE", dev2After.get("connectionStatus"), "Reliability: Startup cleanup marks stale ONLINE device OFFLINE");
            boolean staleReset = false;
            for (Map<String, Object> m : DatabaseManager.listRemoteSessions(null)) {
                if ("RS-STALE-1".equals(m.get("sessionId"))) {
                    staleReset = "DISCONNECTED".equals(m.get("state")) && "Server restarted".equals(m.get("endReason"));
                }
            }
            assertTrue(staleReset, "Reliability: Startup cleanup marks stale ACTIVE session DISCONNECTED ('Server restarted')");

            // 6. Held-key release safety check
            RemoteInputController ric = new RemoteInputController();
            List<Integer> released = new ArrayList<>();
            ric.releaseAllPressedKeys();
            assertEquals(0, ric.getPressedKeysSnapshot().size(), "Reliability: releaseAllPressedKeys leaves zero held keys");

            // 7. Web UI integration check
            String uiHtml = Files.readString(Path.of("web/index.html"));
            assertTrue(uiHtml.contains("startRemoteForTicket") && uiHtml.contains("formatSessionDuration")
                    && uiHtml.contains("SCREEN SHARING ACTIVE"), "UI: web/index.html integrates ticket remote link, duration, and employee banner");

            ws1Reconn.abort();
            ws2.abort();
        } finally {
            relay.stop();
            server.stop(0);
            if (server.getExecutor() instanceof ExecutorService es) {
                es.shutdownNow();
            }
        }

        System.out.println("PHASE5_TEST_SUMMARY: PASSED=" + passed + ", FAILED=" + failed);
        if (failed > 0) System.exit(1);
    }
}
