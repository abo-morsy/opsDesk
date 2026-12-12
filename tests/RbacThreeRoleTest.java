import com.sun.net.httpserver.HttpServer;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.ExecutorService;

/**
 * Comprehensive verification suite for 3-role RBAC (ADMIN, IT_SUPPORT, EMPLOYEE),
 * ownership isolation, horizontal/vertical privilege escalation prevention,
 * account disable/role-change session invalidation, and audit logging.
 */
public class RbacThreeRoleTest {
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

    private static String extractCookie(HttpResponse<?> resp) {
        for (String c : resp.headers().allValues("Set-Cookie")) {
            for (String p : c.split(";")) {
                String t = p.trim();
                if (t.startsWith(SessionManager.COOKIE_NAME + "=")) {
                    return SessionManager.COOKIE_NAME + "=" + t.substring((SessionManager.COOKIE_NAME + "=").length());
                }
            }
        }
        return null;
    }

    private static String jsonField(String json, String key) {
        String marker = "\"" + key + "\":\"";
        int idx = json.indexOf(marker);
        if (idx < 0) return null;
        int start = idx + marker.length();
        int end = json.indexOf("\"", start);
        return end > start ? json.substring(start, end) : null;
    }

    public static void main(String[] args) throws Exception {
        Path tempDir = Files.createTempDirectory("opsdesk_rbac3_test_");
        System.setProperty("opsdesk.db.url", "jdbc:h2:" + tempDir.resolve("test_db").toAbsolutePath().toString().replace("\\", "/"));
        DatabaseManager.initDatabase();

        SessionManager sm = new SessionManager();
        HttpServer server = EnterpriseWebServer.createHttpServer(0, sm);
        server.start();
        String base = "http://127.0.0.1:" + server.getAddress().getPort();
        HttpClient client = HttpClient.newHttpClient();

        try {
            // 1. Login seeded ADMIN, IT_SUPPORT, EMPLOYEE
            HttpResponse<String> adminLogin = client.send(HttpRequest.newBuilder(URI.create(base + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"admin\",\"password\":\"123\"}")).build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(200, adminLogin.statusCode(), "Seeded admin login 200");
            assertEquals("ADMIN", jsonField(adminLogin.body(), "role"), "Seeded admin has canonical ADMIN role");
            String adminCookie = extractCookie(adminLogin);
            String adminCsrf = jsonField(adminLogin.body(), "csrfToken");

            HttpResponse<String> techLogin = client.send(HttpRequest.newBuilder(URI.create(base + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"tech_lead\",\"password\":\"123\"}")).build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals("IT_SUPPORT", jsonField(techLogin.body(), "role"), "Seeded tech_lead has canonical IT_SUPPORT role");
            String techCookie = extractCookie(techLogin);
            String techCsrf = jsonField(techLogin.body(), "csrfToken");

            HttpResponse<String> empLogin = client.send(HttpRequest.newBuilder(URI.create(base + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"user_1\",\"password\":\"123\"}")).build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals("EMPLOYEE", jsonField(empLogin.body(), "role"), "Seeded user_1 has canonical EMPLOYEE role");
            String empCookie = extractCookie(empLogin);
            String empCsrf = jsonField(empLogin.body(), "csrfToken");

            // 2. Public registration escalation blocking
            HttpResponse<String> regAdmin = client.send(HttpRequest.newBuilder(URI.create(base + "/api/register"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"evil_adm\",\"password\":\"123\",\"role\":\"ADMIN\"}")).build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(403, regAdmin.statusCode(), "Public registration rejects ADMIN role (403)");

            HttpResponse<String> regSup = client.send(HttpRequest.newBuilder(URI.create(base + "/api/register"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"pending_sup\",\"password\":\"123\",\"role\":\"IT_SUPPORT\"}")).build(),
                    HttpResponse.BodyHandlers.ofString());
            assertTrue(regSup.statusCode() == 200
                    && regSup.body().contains("\"role\":\"EMPLOYEE\"")
                    && regSup.body().contains("\"approvalStatus\":\"PENDING\""),
                    "Public registration with IT_SUPPORT creates EMPLOYEE with PENDING approval");

            // 3. CSRF protection on admin endpoints
            HttpResponse<String> noCsrf = client.send(HttpRequest.newBuilder(URI.create(base + "/api/admin/users"))
                    .header("Cookie", adminCookie).header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"nocsrf\",\"password\":\"123\",\"role\":\"EMPLOYEE\"}")).build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(403, noCsrf.statusCode(), "Admin endpoint rejects missing CSRF token (403)");

            // 4. ADMIN creates second employee emp_two
            HttpResponse<String> createEmp2 = client.send(HttpRequest.newBuilder(URI.create(base + "/api/admin/users"))
                    .header("Cookie", adminCookie).header("X-CSRF-Token", adminCsrf)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"emp_two\",\"password\":\"Pass123!\",\"role\":\"EMPLOYEE\"}")).build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(200, createEmp2.statusCode(), "ADMIN creates emp_two as EMPLOYEE (200)");

            HttpResponse<String> listUsers = client.send(HttpRequest.newBuilder(URI.create(base + "/api/admin/users"))
                    .header("Cookie", adminCookie).GET().build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, listUsers.statusCode(), "ADMIN lists all users (200)");
            assertTrue(listUsers.body().contains("emp_two") && !listUsers.body().contains("PBKDF2"),
                    "ADMIN users list contains emp_two and never exposes password hashes");

            HttpResponse<String> emp2Login = client.send(HttpRequest.newBuilder(URI.create(base + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"emp_two\",\"password\":\"Pass123!\"}")).build(),
                    HttpResponse.BodyHandlers.ofString());
            String emp2Cookie = extractCookie(emp2Login);
            String emp2Csrf = jsonField(emp2Login.body(), "csrfToken");

            // 5. IT_SUPPORT restrictions (vertical escalation blocked)
            assertEquals(403, client.send(HttpRequest.newBuilder(URI.create(base + "/api/admin/users"))
                    .header("Cookie", techCookie).GET().build(), HttpResponse.BodyHandlers.ofString()).statusCode(),
                    "IT_SUPPORT cannot view /api/admin/users (403)");
            assertEquals(403, client.send(HttpRequest.newBuilder(URI.create(base + "/api/admin/audit-logs"))
                    .header("Cookie", techCookie).GET().build(), HttpResponse.BodyHandlers.ofString()).statusCode(),
                    "IT_SUPPORT cannot view /api/admin/audit-logs (403)");
            assertEquals(403, client.send(HttpRequest.newBuilder(URI.create(base + "/api/admin/settings"))
                    .header("Cookie", techCookie).GET().build(), HttpResponse.BodyHandlers.ofString()).statusCode(),
                    "IT_SUPPORT cannot view /api/admin/settings (403)");
            assertEquals(403, client.send(HttpRequest.newBuilder(URI.create(base + "/api/tickets/assign"))
                    .header("Cookie", techCookie).header("X-CSRF-Token", techCsrf)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"id\":101,\"assignedTo\":\"tech_lead\"}")).build(),
                    HttpResponse.BodyHandlers.ofString()).statusCode(),
                    "IT_SUPPORT cannot reassign tickets via /api/tickets/assign (403)");
            assertEquals(200, client.send(HttpRequest.newBuilder(URI.create(base + "/api/metrics"))
                    .header("Cookie", techCookie).GET().build(), HttpResponse.BodyHandlers.ofString()).statusCode(),
                    "IT_SUPPORT can view /api/metrics (200)");

            // 6. EMPLOYEE restrictions & horizontal privilege escalation prevention
            assertEquals(403, client.send(HttpRequest.newBuilder(URI.create(base + "/api/metrics"))
                    .header("Cookie", empCookie).GET().build(), HttpResponse.BodyHandlers.ofString()).statusCode(),
                    "EMPLOYEE cannot view /api/metrics (403)");
            assertEquals(403, client.send(HttpRequest.newBuilder(URI.create(base + "/api/admin/users"))
                    .header("Cookie", empCookie).GET().build(), HttpResponse.BodyHandlers.ofString()).statusCode(),
                    "EMPLOYEE cannot view /api/admin/users (403)");
            assertEquals(403, client.send(HttpRequest.newBuilder(URI.create(base + "/api/audit/report"))
                    .header("Cookie", empCookie).GET().build(), HttpResponse.BodyHandlers.ofString()).statusCode(),
                    "EMPLOYEE cannot view /api/audit/report (403)");

            // Ticket isolation: user_1 owns #101; emp_two must NOT see or access its room
            HttpResponse<String> emp2Tickets = client.send(HttpRequest.newBuilder(URI.create(base + "/api/tickets"))
                    .header("Cookie", emp2Cookie).GET().build(), HttpResponse.BodyHandlers.ofString());
            assertTrue(!emp2Tickets.body().contains("Core Router Latency Spike"),
                    "EMPLOYEE emp_two cannot see user_1 ticket #101 in listing");
            assertEquals(403, client.send(HttpRequest.newBuilder(URI.create(base + "/api/room_messages?ticketId=101"))
                    .header("Cookie", emp2Cookie).GET().build(), HttpResponse.BodyHandlers.ofString()).statusCode(),
                    "EMPLOYEE emp_two cannot read user_1 ticket room #101 (403)");
            assertEquals(403, client.send(HttpRequest.newBuilder(URI.create(base + "/api/room_messages"))
                    .header("Cookie", emp2Cookie).header("X-CSRF-Token", emp2Csrf)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"ticketId\":101,\"text\":\"hack\"}")).build(),
                    HttpResponse.BodyHandlers.ofString()).statusCode(),
                    "EMPLOYEE emp_two cannot post to user_1 ticket room #101 (403)");

            // Attachment isolation: user_1 uploads a file; emp_two cannot list or download it
            HttpResponse<String> up = client.send(HttpRequest.newBuilder(URI.create(base + "/api/files/upload"))
                    .header("Cookie", empCookie).header("X-CSRF-Token", empCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("private-data")).build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, up.statusCode(), "user_1 uploads attachment (200)");
            String fname = jsonField(up.body(), "fileName");
            HttpResponse<String> emp2Files = client.send(HttpRequest.newBuilder(URI.create(base + "/api/files"))
                    .header("Cookie", emp2Cookie).GET().build(), HttpResponse.BodyHandlers.ofString());
            assertTrue(!emp2Files.body().contains(fname), "emp_two cannot see user_1 attachment in listing");
            assertEquals(403, client.send(HttpRequest.newBuilder(URI.create(base + "/api/files/download?name=" + fname))
                    .header("Cookie", emp2Cookie).GET().build(), HttpResponse.BodyHandlers.ofString()).statusCode(),
                    "emp_two cannot download user_1 attachment (403)");
            assertEquals(200, client.send(HttpRequest.newBuilder(URI.create(base + "/api/files/download?name=" + fname))
                    .header("Cookie", techCookie).GET().build(), HttpResponse.BodyHandlers.ofString()).statusCode(),
                    "IT_SUPPORT can download support attachment (200)");

            // 7. Profile update cannot escalate role
            HttpResponse<String> profUpd = client.send(HttpRequest.newBuilder(URI.create(base + "/api/profile"))
                    .header("Cookie", emp2Cookie).header("X-CSRF-Token", emp2Csrf)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"displayName\":\"Emp Two\",\"email\":\"e2@opsdesk.local\",\"role\":\"ADMIN\"}")).build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(200, profUpd.statusCode(), "EMPLOYEE updates own profile (200)");
            HttpResponse<String> profGet = client.send(HttpRequest.newBuilder(URI.create(base + "/api/profile"))
                    .header("Cookie", emp2Cookie).GET().build(), HttpResponse.BodyHandlers.ofString());
            assertEquals("EMPLOYEE", jsonField(profGet.body(), "role"), "Profile update never changes user role");

            // 8. ADMIN assigns ticket, updates settings, changes role (session invalidation!), resets password, disables account
            assertEquals(200, client.send(HttpRequest.newBuilder(URI.create(base + "/api/tickets/assign"))
                    .header("Cookie", adminCookie).header("X-CSRF-Token", adminCsrf)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"id\":101,\"assignedTo\":\"tech_lead\"}")).build(),
                    HttpResponse.BodyHandlers.ofString()).statusCode(),
                    "ADMIN assigns ticket #101 to tech_lead (200)");

            assertEquals(200, client.send(HttpRequest.newBuilder(URI.create(base + "/api/admin/settings"))
                    .header("Cookie", adminCookie).header("X-CSRF-Token", adminCsrf)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"key\":\"sla.critical.seconds\",\"value\":\"240\"}")).build(),
                    HttpResponse.BodyHandlers.ofString()).statusCode(),
                    "ADMIN updates system setting (200)");

            // Change emp_two role -> active emp2Cookie must be invalidated immediately (401)
            assertEquals(200, client.send(HttpRequest.newBuilder(URI.create(base + "/api/admin/users/role"))
                    .header("Cookie", adminCookie).header("X-CSRF-Token", adminCsrf)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"emp_two\",\"role\":\"IT_SUPPORT\"}")).build(),
                    HttpResponse.BodyHandlers.ofString()).statusCode(),
                    "ADMIN promotes emp_two to IT_SUPPORT (200)");
            assertEquals(401, client.send(HttpRequest.newBuilder(URI.create(base + "/api/session"))
                    .header("Cookie", emp2Cookie).GET().build(), HttpResponse.BodyHandlers.ofString()).statusCode(),
                    "Role change immediately invalidates active session (401)");

            // Disable emp_two -> login denied (401)
            assertEquals(200, client.send(HttpRequest.newBuilder(URI.create(base + "/api/admin/users/status"))
                    .header("Cookie", adminCookie).header("X-CSRF-Token", adminCsrf)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"emp_two\",\"active\":\"false\"}")).build(),
                    HttpResponse.BodyHandlers.ofString()).statusCode(),
                    "ADMIN disables emp_two (200)");
            assertEquals(401, client.send(HttpRequest.newBuilder(URI.create(base + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"emp_two\",\"password\":\"Pass123!\"}")).build(),
                    HttpResponse.BodyHandlers.ofString()).statusCode(),
                    "Disabled account cannot log in (401)");

            // Enable emp_two and reset password
            client.send(HttpRequest.newBuilder(URI.create(base + "/api/admin/users/status"))
                    .header("Cookie", adminCookie).header("X-CSRF-Token", adminCsrf)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"emp_two\",\"active\":\"true\"}")).build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(200, client.send(HttpRequest.newBuilder(URI.create(base + "/api/admin/users/reset-password"))
                    .header("Cookie", adminCookie).header("X-CSRF-Token", adminCsrf)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"emp_two\",\"newPassword\":\"NewPass456!\"}")).build(),
                    HttpResponse.BodyHandlers.ofString()).statusCode(),
                    "ADMIN resets emp_two password (200)");
            assertEquals(401, client.send(HttpRequest.newBuilder(URI.create(base + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"emp_two\",\"password\":\"Pass123!\"}")).build(),
                    HttpResponse.BodyHandlers.ofString()).statusCode(),
                    "Old password rejected after reset (401)");
            assertEquals(200, client.send(HttpRequest.newBuilder(URI.create(base + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"emp_two\",\"password\":\"NewPass456!\"}")).build(),
                    HttpResponse.BodyHandlers.ofString()).statusCode(),
                    "New password accepted after reset (200)");

            // 9. Audit logs record sensitive events without leaking passwords
            HttpResponse<String> audit = client.send(HttpRequest.newBuilder(URI.create(base + "/api/admin/audit-logs"))
                    .header("Cookie", adminCookie).GET().build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, audit.statusCode(), "ADMIN reads security audit logs (200)");
            assertTrue(audit.body().contains("USER_CREATED") && audit.body().contains("ROLE_CHANGED")
                    && audit.body().contains("USER_DISABLED") && audit.body().contains("PASSWORD_RESET")
                    && audit.body().contains("ACCESS_DENIED") && !audit.body().contains("NewPass456!"),
                    "Audit logs contain all security events and zero passwords");
        } finally {
            server.stop(0);
            if (server.getExecutor() instanceof ExecutorService es) es.shutdownNow();
        }

        System.out.println("RBAC_3ROLE_TEST_SUMMARY: PASSED=" + passed + ", FAILED=" + failed);
        if (failed > 0) System.exit(1);
    }
}
