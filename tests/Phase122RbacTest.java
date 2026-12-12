import com.sun.net.httpserver.HttpServer;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.List;
import java.util.concurrent.ExecutorService;

/**
 * Automated verification suite for OpsDesk Phase 1.2.2:
 * Server-Side RBAC & Registration Security.
 */
public class Phase122RbacTest {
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
        Path tempDir = Files.createTempDirectory("opsdesk_phase122_test_");
        String tempDbBase = tempDir.resolve("test_opsdesk_db").toAbsolutePath().toString().replace("\\", "/");
        System.setProperty("opsdesk.db.url", "jdbc:h2:" + tempDbBase);

        DatabaseManager.initDatabase();

        SessionManager sessionMgr = new SessionManager();
        HttpServer server = EnterpriseWebServer.createHttpServer(0, sessionMgr);
        server.start();
        String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
        HttpClient client = HttpClient.newHttpClient();

        try {
            // 1. Public registration without a role creates Employee
            HttpResponse<String> regNoRole = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/register"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"emp_norole\",\"password\":\"pass123\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, regNoRole.statusCode(), "1a. Registration without role returns 200");
            assertTrue(regNoRole.body().contains("\"role\":\"EMPLOYEE\""), "1b. Registration without role assigns EMPLOYEE");

            HttpResponse<String> loginNoRole = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"emp_norole\",\"password\":\"pass123\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, loginNoRole.statusCode(), "1c. Newly registered Employee logs in");
            assertTrue(loginNoRole.body().contains("\"role\":\"EMPLOYEE\""), "1d. Server session confirms EMPLOYEE role");
            String empCookie = extractCookieValue(loginNoRole);
            String empCsrf = extractJsonField(loginNoRole.body(), "csrfToken");

            // 2. Registration with "role":"IT_Support" creates a PENDING request with effective role EMPLOYEE (never grants IT_SUPPORT privileges)
            HttpResponse<String> regEscalation = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/register"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"evil_admin\",\"password\":\"pass123\",\"role\":\"IT_Support\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertTrue(regEscalation.statusCode() == 200
                    && regEscalation.body().contains("\"role\":\"EMPLOYEE\"")
                    && regEscalation.body().contains("\"approvalStatus\":\"PENDING\""),
                    "2a. Registration requesting IT_Support stores effective role EMPLOYEE with PENDING status");

            HttpResponse<String> evilLogin = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"evil_admin\",\"password\":\"pass123\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertTrue(evilLogin.statusCode() == 200 && evilLogin.body().contains("\"role\":\"EMPLOYEE\""),
                    "2b. Pending IT_SUPPORT applicant logs in with effective EMPLOYEE role only");

            // Create a test ticket as Employee (8. Existing authenticated employee workflows remain functional)
            HttpResponse<String> createTkt = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/tickets"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + empCookie)
                    .header("X-CSRF-Token", empCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"title\":\"Employee Laptop Issue\",\"priority\":\"HIGH\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, createTkt.statusCode(), "8a. Employee can create ticket");
            String idMarker = "\"id\":";
            int idIdx = createTkt.body().indexOf(idMarker);
            int ticketId = Integer.parseInt(createTkt.body().substring(idIdx + idMarker.length(), createTkt.body().indexOf("}", idIdx)).trim());

            // 8b. Employee can view tickets, send/read chat, send/read direct room messages, view metrics
            assertEquals(200, client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/tickets"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + empCookie).GET().build(),
                    HttpResponse.BodyHandlers.ofString()).statusCode(), "8b. Employee can list tickets");
            assertEquals(200, client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/messages"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + empCookie)
                    .header("X-CSRF-Token", empCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"text\":\"Employee chat message\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString()).statusCode(), "8c. Employee can post chat message");
            assertEquals(200, client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/room_messages"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + empCookie)
                    .header("X-CSRF-Token", empCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"ticketId\":" + ticketId + ",\"text\":\"Employee room note\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString()).statusCode(), "8d. Employee can post to ticket room");

            // 3. Employee cannot claim tickets
            HttpResponse<String> empClaim = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/tickets/claim"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + empCookie)
                    .header("X-CSRF-Token", empCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"id\":" + ticketId + "}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(403, empClaim.statusCode(), "3. Employee cannot claim ticket (403)");

            // 4. Employee cannot resolve tickets
            HttpResponse<String> empResolve = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/tickets/resolve"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + empCookie)
                    .header("X-CSRF-Token", empCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"id\":" + ticketId + "}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(403, empResolve.statusCode(), "4. Employee cannot resolve ticket (403)");

            // 5. Employee cannot access audit reports
            HttpResponse<String> empAudit = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/audit/report"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + empCookie)
                    .GET().build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(403, empAudit.statusCode(), "5. Employee cannot access /api/audit/report (403)");

            // 7. Forged role fields in JSON do not elevate Employee permissions
            HttpResponse<String> forgedRoleClaim = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/tickets/claim"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + empCookie)
                    .header("X-CSRF-Token", empCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"id\":" + ticketId + ",\"role\":\"IT_Support\",\"engineer\":\"admin\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(403, forgedRoleClaim.statusCode(), "7. Forged role field in JSON does not grant claim permission (403)");

            // 10. Unauthorized operations did not modify database ticket record
            try (Connection conn = DatabaseManager.getConnection();
                 PreparedStatement ps = conn.prepareStatement("SELECT assigned_to, status FROM tickets WHERE id = ?")) {
                ps.setInt(1, ticketId);
                try (ResultSet rs = ps.executeQuery()) {
                    assertTrue(rs.next(), "10a. Ticket exists in DB");
                    assertEquals("Unassigned", rs.getString("assigned_to"), "10b. Unauthorized claim did not change assigned_to");
                    assertEquals("PENDING", rs.getString("status"), "10c. Unauthorized claim/resolve did not change status");
                }
            }

            // 6. Seeded IT_Support account (admin) can perform authorized support operations
            HttpResponse<String> adminLogin = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"admin\",\"password\":\"123\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, adminLogin.statusCode(), "6a. Seeded IT_Support admin login succeeds (200)");
            String adminCookie = extractCookieValue(adminLogin);
            String adminCsrf = extractJsonField(adminLogin.body(), "csrfToken");

            HttpResponse<String> adminClaim = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/tickets/claim"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie)
                    .header("X-CSRF-Token", adminCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"id\":" + ticketId + "}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, adminClaim.statusCode(), "6b. IT_Support can claim ticket (200)");

            HttpResponse<String> adminResolve = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/tickets/resolve"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie)
                    .header("X-CSRF-Token", adminCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"id\":" + ticketId + "}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, adminResolve.statusCode(), "6c. IT_Support can resolve ticket (200)");

            HttpResponse<String> adminAudit = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/audit/report"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie)
                    .GET().build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, adminAudit.statusCode(), "6d. IT_Support can access /api/audit/report (200)");

            // 9. Existing login/logout behavior remains functional
            HttpResponse<String> logoutResp = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/logout"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie)
                    .header("X-CSRF-Token", adminCsrf)
                    .POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, logoutResp.statusCode(), "9a. Logout succeeds (200)");

            HttpResponse<String> afterLogout = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/audit/report"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie)
                    .GET().build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(401, afterLogout.statusCode(), "9b. Revoked admin token returns 401 on protected endpoint");

        } finally {
            server.stop(0);
            if (server.getExecutor() instanceof ExecutorService es) {
                es.shutdownNow();
            }
            Files.walk(tempDir).sorted((a, b) -> b.compareTo(a)).forEach(p -> p.toFile().delete());
        }

        System.out.println("==========================================");
        System.out.println("PHASE 1.2.2 SUMMARY: PASSED=" + passed + ", FAILED=" + failed);
        System.out.println("==========================================");
        if (failed > 0) {
            System.exit(1);
        }
    }
}
