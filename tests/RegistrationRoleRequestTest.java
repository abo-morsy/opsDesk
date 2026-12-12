import com.sun.net.httpserver.HttpServer;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.ExecutorService;

/**
 * Automated verification suite for OpsDesk Registration Role Selection & Admin Approval Workflow.
 */
public class RegistrationRoleRequestTest {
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
        Path tempDir = Files.createTempDirectory("opsdesk_reg_role_test_");
        System.setProperty("opsdesk.db.url", "jdbc:h2:" + tempDir.resolve("test_db").toAbsolutePath().toString().replace("\\", "/"));
        DatabaseManager.initDatabase();

        SessionManager sm = new SessionManager();
        HttpServer server = EnterpriseWebServer.createHttpServer(0, sm);
        server.start();
        String base = "http://127.0.0.1:" + server.getAddress().getPort();
        HttpClient client = HttpClient.newHttpClient();

        try {
            // 1. UI check: ADMIN must NEVER appear in regRoleChoice selector
            String html = Files.readString(Path.of("web/index.html"));
            assertTrue(html.contains("value=\"EMPLOYEE\"") && html.contains("value=\"IT_SUPPORT\"")
                    && !html.contains("name=\"regRoleChoice\" value=\"ADMIN\""),
                    "4. Registration UI offers EMPLOYEE and IT_SUPPORT only (never ADMIN)");

            // 2. Employee registration works
            HttpResponse<String> regEmp = client.send(HttpRequest.newBuilder(URI.create(base + "/api/register"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"new_emp\",\"password\":\"Pass1!\",\"role\":\"EMPLOYEE\"}")).build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(200, regEmp.statusCode(), "1a. Employee registration returns 200");
            assertEquals("EMPLOYEE", jsonField(regEmp.body(), "role"), "1b. Employee role assigned immediately");
            assertEquals("NONE", jsonField(regEmp.body(), "approvalStatus"), "1c. Employee has approvalStatus=NONE");

            // 3. Direct API attempt to register as ADMIN is rejected (403)
            HttpResponse<String> regAdmin = client.send(HttpRequest.newBuilder(URI.create(base + "/api/register"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"bad_adm\",\"password\":\"Pass1!\",\"role\":\"ADMIN\"}")).build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(403, regAdmin.statusCode(), "5. Direct API registration as ADMIN rejected with 403");

            // 4. Invalid role rejected (400)
            HttpResponse<String> regBad = client.send(HttpRequest.newBuilder(URI.create(base + "/api/register"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"bad_role\",\"password\":\"Pass1!\",\"role\":\"SUPERUSER\"}")).build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(400, regBad.statusCode(), "Invalid registration role rejected with 400");

            // 5. IT Support registration creates a pending request (effective role EMPLOYEE)
            HttpResponse<String> regSup1 = client.send(HttpRequest.newBuilder(URI.create(base + "/api/register"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"it_applicant_1\",\"password\":\"Pass1!\",\"role\":\"IT_SUPPORT\"}")).build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(200, regSup1.statusCode(), "2a. IT Support registration returns 200");
            assertEquals("EMPLOYEE", jsonField(regSup1.body(), "role"), "2b. Effective role stays EMPLOYEE until approval");
            assertEquals("PENDING", jsonField(regSup1.body(), "approvalStatus"), "2c. approvalStatus is PENDING");
            assertTrue(regSup1.body().contains("pending Admin approval"), "2d. Response includes clear pending approval message");

            // Second applicant for rejection test
            client.send(HttpRequest.newBuilder(URI.create(base + "/api/register"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"it_applicant_2\",\"password\":\"Pass1!\",\"role\":\"IT_SUPPORT\"}")).build(),
                    HttpResponse.BodyHandlers.ofString());

            // 6. Pending IT Support user CANNOT access privileged APIs or approve own request
            HttpResponse<String> app1Login = client.send(HttpRequest.newBuilder(URI.create(base + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"it_applicant_1\",\"password\":\"Pass1!\"}")).build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals("EMPLOYEE", jsonField(app1Login.body(), "role"), "3a. Pending user logs in as EMPLOYEE");
            String app1Cookie = extractCookie(app1Login);
            String app1Csrf = jsonField(app1Login.body(), "csrfToken");

            assertEquals(403, client.send(HttpRequest.newBuilder(URI.create(base + "/api/metrics"))
                    .header("Cookie", app1Cookie).GET().build(), HttpResponse.BodyHandlers.ofString()).statusCode(),
                    "3b. Pending user cannot access /api/metrics (403)");
            assertEquals(403, client.send(HttpRequest.newBuilder(URI.create(base + "/api/audit/report"))
                    .header("Cookie", app1Cookie).GET().build(), HttpResponse.BodyHandlers.ofString()).statusCode(),
                    "3c. Pending user cannot access /api/audit/report (403)");
            assertEquals(403, client.send(HttpRequest.newBuilder(URI.create(base + "/api/admin/role-requests"))
                    .header("Cookie", app1Cookie).GET().build(), HttpResponse.BodyHandlers.ofString()).statusCode(),
                    "6a. Non-ADMIN cannot list pending role requests (403)");
            assertEquals(403, client.send(HttpRequest.newBuilder(URI.create(base + "/api/admin/role-requests/review"))
                    .header("Cookie", app1Cookie).header("X-CSRF-Token", app1Csrf)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"it_applicant_1\",\"decision\":\"APPROVE\"}")).build(),
                    HttpResponse.BodyHandlers.ofString()).statusCode(),
                    "9. Pending user cannot approve own request (403)");

            // 7. Login as seeded ADMIN and review requests
            HttpResponse<String> adminLogin = client.send(HttpRequest.newBuilder(URI.create(base + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"admin\",\"password\":\"123\"}")).build(),
                    HttpResponse.BodyHandlers.ofString());
            String adminCookie = extractCookie(adminLogin);
            String adminCsrf = jsonField(adminLogin.body(), "csrfToken");

            // Login as tech_lead (IT_SUPPORT) -> must NOT be able to approve requests
            HttpResponse<String> techLogin = client.send(HttpRequest.newBuilder(URI.create(base + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"tech_lead\",\"password\":\"123\"}")).build(),
                    HttpResponse.BodyHandlers.ofString());
            String techCookie = extractCookie(techLogin);
            String techCsrf = jsonField(techLogin.body(), "csrfToken");
            assertEquals(403, client.send(HttpRequest.newBuilder(URI.create(base + "/api/admin/role-requests/review"))
                    .header("Cookie", techCookie).header("X-CSRF-Token", techCsrf)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"it_applicant_1\",\"decision\":\"APPROVE\"}")).build(),
                    HttpResponse.BodyHandlers.ofString()).statusCode(),
                    "6b. IT_SUPPORT cannot approve role requests (403)");

            // ADMIN lists pending requests
            HttpResponse<String> pendingList = client.send(HttpRequest.newBuilder(URI.create(base + "/api/admin/role-requests"))
                    .header("Cookie", adminCookie).GET().build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, pendingList.statusCode(), "ADMIN lists pending role requests (200)");
            assertTrue(pendingList.body().contains("it_applicant_1") && pendingList.body().contains("it_applicant_2"),
                    "Pending list contains both IT Support applicants");

            // Approve it_applicant_1
            HttpResponse<String> approveResp = client.send(HttpRequest.newBuilder(URI.create(base + "/api/admin/role-requests/review"))
                    .header("Cookie", adminCookie).header("X-CSRF-Token", adminCsrf)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"it_applicant_1\",\"decision\":\"APPROVE\"}")).build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(200, approveResp.statusCode(), "7a. ADMIN approves it_applicant_1 (200)");
            assertEquals(409, client.send(HttpRequest.newBuilder(URI.create(base + "/api/admin/role-requests/review"))
                    .header("Cookie", adminCookie).header("X-CSRF-Token", adminCsrf)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"it_applicant_1\",\"decision\":\"APPROVE\"}")).build(),
                    HttpResponse.BodyHandlers.ofString()).statusCode(),
                    "Duplicate approval rejected (409)");

            // Old session invalidated; re-login grants IT_SUPPORT permissions
            assertEquals(401, client.send(HttpRequest.newBuilder(URI.create(base + "/api/session"))
                    .header("Cookie", app1Cookie).GET().build(), HttpResponse.BodyHandlers.ofString()).statusCode(),
                    "7b. Old session invalidated on approval (401)");
            HttpResponse<String> app1NewLogin = client.send(HttpRequest.newBuilder(URI.create(base + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"it_applicant_1\",\"password\":\"Pass1!\"}")).build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals("IT_SUPPORT", jsonField(app1NewLogin.body(), "role"), "7c. Approved user now has IT_SUPPORT role");
            String app1NewCookie = extractCookie(app1NewLogin);
            assertEquals(200, client.send(HttpRequest.newBuilder(URI.create(base + "/api/metrics"))
                    .header("Cookie", app1NewCookie).GET().build(), HttpResponse.BodyHandlers.ofString()).statusCode(),
                    "7d. Approved user can access IT_SUPPORT endpoint /api/metrics (200)");

            // Reject it_applicant_2 -> remains EMPLOYEE
            HttpResponse<String> rejectResp = client.send(HttpRequest.newBuilder(URI.create(base + "/api/admin/role-requests/review"))
                    .header("Cookie", adminCookie).header("X-CSRF-Token", adminCsrf)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"it_applicant_2\",\"decision\":\"REJECT\"}")).build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(200, rejectResp.statusCode(), "8a. ADMIN rejects it_applicant_2 (200)");
            HttpResponse<String> app2Login = client.send(HttpRequest.newBuilder(URI.create(base + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"it_applicant_2\",\"password\":\"Pass1!\"}")).build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals("EMPLOYEE", jsonField(app2Login.body(), "role"), "8b. Rejected user remains EMPLOYEE");

            // Audit logs contain approval & rejection events
            HttpResponse<String> audit = client.send(HttpRequest.newBuilder(URI.create(base + "/api/admin/audit-logs"))
                    .header("Cookie", adminCookie).GET().build(), HttpResponse.BodyHandlers.ofString());
            assertTrue(audit.body().contains("IT_SUPPORT_ROLE_REQUESTED")
                    && audit.body().contains("ROLE_REQUEST_APPROVED")
                    && audit.body().contains("ROLE_REQUEST_REJECTED"),
                    "Audit logs record request, approval, and rejection events");
        } finally {
            server.stop(0);
            if (server.getExecutor() instanceof ExecutorService es) es.shutdownNow();
        }

        System.out.println("REGISTRATION_ROLE_REQUEST_SUMMARY: PASSED=" + passed + ", FAILED=" + failed);
        if (failed > 0) System.exit(1);
    }
}
