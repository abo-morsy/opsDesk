import com.sun.net.httpserver.HttpServer;
import java.io.File;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.ExecutorService;

/**
 * Automated verification suite for OpsDesk Phase 1.2.1:
 * Central Server-Side API Authentication Enforcement across every private endpoint.
 */
public class Phase121ApiAuthTest {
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
        String marker = "\"" + key + "\":\"";
        int idx = json.indexOf(marker);
        if (idx < 0) return null;
        int start = idx + marker.length();
        int end = json.indexOf("\"", start);
        return end > start ? json.substring(start, end) : null;
    }

    public static void main(String[] args) throws Exception {
        Path tempDir = Files.createTempDirectory("opsdesk_phase121_test_");
        String tempDbBase = tempDir.resolve("test_opsdesk_db").toAbsolutePath().toString().replace("\\", "/");
        System.setProperty("opsdesk.db.url", "jdbc:h2:" + tempDbBase);

        DatabaseManager.initDatabase();

        SessionManager sessionMgr = new SessionManager();
        HttpServer server = EnterpriseWebServer.createHttpServer(0, sessionMgr);
        server.start();
        int port = server.getAddress().getPort();
        String baseUrl = "http://127.0.0.1:" + port;
        HttpClient client = HttpClient.newHttpClient();

        try {
            // Public endpoints remain accessible without cookie
            HttpResponse<String> pubHome = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/")).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(200, pubHome.statusCode(), "Public: GET / returns 200");

            HttpResponse<String> pubReg = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/register"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"auth_test_user\",\"password\":\"secret123\",\"role\":\"Employee\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, pubReg.statusCode(), "Public: POST /api/register returns 200");

            // Login as user_1 to obtain a valid session cookie
            HttpResponse<String> loginResp = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"user_1\",\"password\":\"123\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, loginResp.statusCode(), "Public: POST /api/login returns 200");
            String validCookie = extractCookieValue(loginResp);
            String validCsrf = extractJsonField(loginResp.body(), "csrfToken");
            assertTrue(validCookie != null && !validCookie.isEmpty(), "Valid OPSDESK_SESSION cookie obtained");

            // 1. Unauthenticated ticket listing returns 401
            HttpResponse<String> r1 = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/tickets")).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(401, r1.statusCode(), "1. Unauthenticated GET /api/tickets returns 401");

            // 2. Authenticated ticket listing works
            HttpResponse<String> r2 = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/tickets"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + validCookie).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(200, r2.statusCode(), "2. Authenticated GET /api/tickets returns 200");

            // 3. Unauthenticated ticket creation returns 401
            HttpResponse<String> r3 = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/tickets"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"title\":\"Spoofed\",\"priority\":\"HIGH\",\"creator\":\"admin\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(401, r3.statusCode(), "3. Unauthenticated POST /api/tickets returns 401");

            // 4. Authenticated ticket creation works and ignores spoofed creator
            HttpResponse<String> r4 = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/tickets"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + validCookie)
                    .header("X-CSRF-Token", validCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"title\":\"Auth Guard Ticket\",\"priority\":\"HIGH\",\"creator\":\"spoofed_admin\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, r4.statusCode(), "4. Authenticated POST /api/tickets returns 200");
            String idMarker = "\"id\":";
            int idIdx = r4.body().indexOf(idMarker);
            int createdTicketId = Integer.parseInt(r4.body().substring(idIdx + idMarker.length(), r4.body().indexOf("}", idIdx)).trim());

            HttpResponse<String> ticketCheck = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/tickets"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + validCookie).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertTrue(ticketCheck.body().contains("\"creator\":\"user_1\"") && !ticketCheck.body().contains("spoofed_admin"),
                    "4b. Ticket creator uses server-verified session identity, not client-supplied creator");

            // Login as admin (IT_Support) for IT_Support-restricted endpoints
            HttpResponse<String> adminLoginResp = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"admin\",\"password\":\"123\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, adminLoginResp.statusCode(), "Public: POST /api/login (admin) returns 200");
            String adminCookie = extractCookieValue(adminLoginResp);
            String adminCsrf = extractJsonField(adminLoginResp.body(), "csrfToken");

            // Additional ticket endpoints: /api/tickets/claim and /api/tickets/resolve
            HttpResponse<String> claimUnauth = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/tickets/claim"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"id\":" + createdTicketId + ",\"engineer\":\"spoofed\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(401, claimUnauth.statusCode(), "Unauthenticated POST /api/tickets/claim returns 401");

            HttpResponse<String> claimAuth = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/tickets/claim"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie)
                    .header("X-CSRF-Token", adminCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"id\":" + createdTicketId + ",\"engineer\":\"spoofed\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, claimAuth.statusCode(), "Authenticated IT_Support POST /api/tickets/claim returns 200");

            HttpResponse<String> resolveUnauth = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/tickets/resolve"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"id\":" + createdTicketId + ",\"engineer\":\"spoofed\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(401, resolveUnauth.statusCode(), "Unauthenticated POST /api/tickets/resolve returns 401");

            HttpResponse<String> resolveAuth = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/tickets/resolve"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie)
                    .header("X-CSRF-Token", adminCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"id\":" + createdTicketId + ",\"engineer\":\"spoofed\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, resolveAuth.statusCode(), "Authenticated IT_Support POST /api/tickets/resolve returns 200");

            // 5 & 6: Chat retrieval
            HttpResponse<String> r5 = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/messages")).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(401, r5.statusCode(), "5. Unauthenticated GET /api/messages returns 401");

            HttpResponse<String> r6 = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/messages"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + validCookie).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(200, r6.statusCode(), "6. Authenticated GET /api/messages returns 200");

            // 7 & 8: Chat submission (and anti-spoofing)
            HttpResponse<String> r7 = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/messages"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sender\":\"admin\",\"role\":\"IT_Support\",\"text\":\"Unauth msg\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(401, r7.statusCode(), "7. Unauthenticated POST /api/messages returns 401");

            HttpResponse<String> r8 = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/messages"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + validCookie)
                    .header("X-CSRF-Token", validCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sender\":\"spoofed_admin\",\"role\":\"IT_Support\",\"text\":\"Auth Guard Hello\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, r8.statusCode(), "8. Authenticated POST /api/messages returns 200");

            HttpResponse<String> msgCheck = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/messages"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + validCookie).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertTrue(msgCheck.body().contains("Auth Guard Hello") && !msgCheck.body().contains("spoofed_admin"),
                    "8b. Chat sender uses server-verified session identity, not client-supplied sender");

            // Room messages (/api/room_messages)
            HttpResponse<String> roomGetUnauth = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/room_messages?ticketId=" + createdTicketId)).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(401, roomGetUnauth.statusCode(), "Unauthenticated GET /api/room_messages returns 401");

            HttpResponse<String> roomPostUnauth = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/room_messages"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"ticketId\":" + createdTicketId + ",\"sender\":\"admin\",\"text\":\"unauth\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(401, roomPostUnauth.statusCode(), "Unauthenticated POST /api/room_messages returns 401");

            HttpResponse<String> roomPostAuth = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/room_messages"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + validCookie)
                    .header("X-CSRF-Token", validCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"ticketId\":" + createdTicketId + ",\"sender\":\"spoofed\",\"text\":\"Direct check\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, roomPostAuth.statusCode(), "Authenticated POST /api/room_messages returns 200");

            HttpResponse<String> roomGetAuth = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/room_messages?ticketId=" + createdTicketId))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + validCookie).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertTrue(roomGetAuth.statusCode() == 200 && roomGetAuth.body().contains("Direct check") && !roomGetAuth.body().contains("spoofed"),
                    "Authenticated GET /api/room_messages returns 200 with verified sender");

            // 9, 10, 11: File listing, upload, download
            HttpResponse<String> r9 = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/files")).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(401, r9.statusCode(), "9. Unauthenticated GET /api/files returns 401");

            HttpResponse<String> r10 = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/files/upload"))
                    .POST(HttpRequest.BodyPublishers.ofString("blocked bytes")).build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(401, r10.statusCode(), "10. Unauthenticated POST /api/files/upload returns 401");

            new File(EnterpriseWebServer.STORAGE_DIR).mkdirs();
            HttpResponse<String> uploadAuth = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/files/upload"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + validCookie)
                    .header("X-CSRF-Token", validCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("verified file payload")).build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(200, uploadAuth.statusCode(), "10b. Authenticated POST /api/files/upload returns 200");
            String marker = "\"fileName\":\"";
            int idx = uploadAuth.body().indexOf(marker);
            String fileName = uploadAuth.body().substring(idx + marker.length(), uploadAuth.body().indexOf("\"", idx + marker.length()));

            HttpResponse<String> filesAuth = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/files"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + validCookie).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertTrue(filesAuth.statusCode() == 200 && filesAuth.body().contains(fileName),
                    "9b. Authenticated GET /api/files returns 200 with uploaded file");

            HttpResponse<String> r11 = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/files/download?name=" + fileName)).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(401, r11.statusCode(), "11. Unauthenticated GET /api/files/download returns 401");

            HttpResponse<String> dlAuth = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/files/download?name=" + fileName))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + validCookie).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertTrue(dlAuth.statusCode() == 200 && dlAuth.body().equals("verified file payload"),
                    "11b. Authenticated GET /api/files/download returns 200 with exact bytes");
            new File(EnterpriseWebServer.STORAGE_DIR, fileName).delete();

            // 12: Metrics
            HttpResponse<String> r12 = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/metrics")).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(401, r12.statusCode(), "12. Unauthenticated GET /api/metrics returns 401");

            HttpResponse<String> metricsAuth = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/metrics"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(200, metricsAuth.statusCode(), "12b. Authenticated staff GET /api/metrics returns 200");

            // 13: Audit report
            HttpResponse<String> r13 = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/audit/report")).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(401, r13.statusCode(), "13. Unauthenticated GET /api/audit/report returns 401");

            HttpResponse<String> auditAuth = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/audit/report"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(200, auditAuth.statusCode(), "13b. Authenticated IT_Support GET /api/audit/report returns 200");

            // 14: Forged session token rejected across private endpoints (and Authorization Bearer alone rejected on cookie guard)
            HttpResponse<String> forgedTickets = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/tickets"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=forged_token_abc").GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(401, forgedTickets.statusCode(), "14. Forged session token rejected with 401");

            HttpResponse<String> bearerOnly = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/tickets"))
                    .header("Authorization", "Bearer " + validCookie).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(401, bearerOnly.statusCode(), "14b. Non-cookie Bearer header rejected by cookie-only ApiAuthenticationGuard");

            // 16: Revoked session rejected across private endpoints
            HttpResponse<String> logoutResp = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/logout"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + validCookie)
                    .header("X-CSRF-Token", validCsrf)
                    .POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, logoutResp.statusCode(), "Logout succeeds (200)");

            HttpResponse<String> revokedTickets = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/tickets"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + validCookie).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(401, revokedTickets.statusCode(), "16. Revoked session rejected on /api/tickets with 401");

            HttpResponse<String> revokedMessages = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/messages"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + validCookie).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(401, revokedMessages.statusCode(), "16b. Revoked session rejected on /api/messages with 401");

            // 15: Expired session rejected on protected APIs
            SessionManager shortMgr = new SessionManager(150);
            HttpServer shortServer = EnterpriseWebServer.createHttpServer(0, shortMgr);
            shortServer.start();
            try {
                String shortUrl = "http://127.0.0.1:" + shortServer.getAddress().getPort();
                HttpResponse<String> sLogin = client.send(HttpRequest.newBuilder().uri(URI.create(shortUrl + "/api/login"))
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"admin\",\"password\":\"123\"}"))
                        .build(), HttpResponse.BodyHandlers.ofString());
                String sCookie = extractCookieValue(sLogin);
                assertEquals(200, sLogin.statusCode(), "15a. Short-TTL login succeeds");
                Thread.sleep(230);
                HttpResponse<String> expiredTickets = client.send(HttpRequest.newBuilder().uri(URI.create(shortUrl + "/api/tickets"))
                        .header("Cookie", SessionManager.COOKIE_NAME + "=" + sCookie).GET().build(),
                        HttpResponse.BodyHandlers.ofString());
                assertEquals(401, expiredTickets.statusCode(), "15b. Expired session rejected on /api/tickets with 401");
            } finally {
                shortServer.stop(0);
                if (shortServer.getExecutor() instanceof ExecutorService es) {
                    es.shutdownNow();
                }
            }
        } finally {
            server.stop(0);
            if (server.getExecutor() instanceof ExecutorService es) {
                es.shutdownNow();
            }
            Files.walk(tempDir).sorted((a, b) -> b.compareTo(a)).forEach(p -> p.toFile().delete());
        }

        System.out.println("==========================================");
        System.out.println("PHASE 1.2.1 SUMMARY: PASSED=" + passed + ", FAILED=" + failed);
        System.out.println("==========================================");
        if (failed > 0) {
            System.exit(1);
        }
    }
}
