import com.sun.net.httpserver.HttpServer;
import java.io.File;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Automated verification suite for OpsDesk Phase 1.1:
 * Server-Side Authentication, Salted PBKDF2 Password Hashing, Session Lifecycle & Regression.
 */
public class Phase1AuthTest {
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
        Path tempDir = Files.createTempDirectory("opsdesk_phase1_test_");
        String tempDbBase = tempDir.resolve("test_opsdesk_db").toAbsolutePath().toString().replace("\\", "/");
        System.setProperty("opsdesk.db.url", "jdbc:h2:" + tempDbBase);

        // Pre-seed a legacy plaintext user BEFORE initDatabase() to verify safe migration
        try (Connection conn = DatabaseManager.getConnection(); Statement st = conn.createStatement()) {
            st.execute("CREATE TABLE IF NOT EXISTS users (" +
                    "id INT AUTO_INCREMENT PRIMARY KEY, " +
                    "username VARCHAR(50) UNIQUE NOT NULL, " +
                    "password VARCHAR(255) NOT NULL, " +
                    "role VARCHAR(30) NOT NULL)");
            try (PreparedStatement ps = conn.prepareStatement("INSERT INTO users (username, password, role) VALUES (?, ?, ?)")) {
                ps.setString(1, "legacy_emp");
                ps.setString(2, "oldPass:with,specials");
                ps.setString(3, "Employee");
                ps.executeUpdate();
            }
        }

        // Initialize DB (runs seeding + legacy password migration)
        DatabaseManager.initDatabase();

        // Seed default accounts explicitly if users table wasn't empty during seed check
        DatabaseManager.registerUser("admin", "123", "IT_Support");
        DatabaseManager.registerUser("tech_lead", "123", "IT_Support");
        DatabaseManager.registerUser("user_1", "123", "Employee");

        // Verify no plaintext passwords remain in DB and PBKDF2 format is used
        boolean allHashed = true;
        try (Connection conn = DatabaseManager.getConnection();
             Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery("SELECT username, password FROM users")) {
            while (rs.next()) {
                String pw = rs.getString("password");
                if (!CryptoUtils.isPasswordHashed(pw)) {
                    allHashed = false;
                }
            }
        }
        assertTrue(allHashed, "11a. All user passwords in DB are salted PBKDF2 hashes (no plaintext)");
        assertTrue(!CryptoUtils.hashPassword("123").equals(CryptoUtils.hashPassword("123")),
                "11b. Salted PBKDF2 produces distinct hashes for identical passwords");

        // Start real HttpServer on ephemeral port with standard SessionManager
        SessionManager sessionMgr = new SessionManager();
        HttpServer server = EnterpriseWebServer.createHttpServer(0, sessionMgr);
        server.start();
        int port = server.getAddress().getPort();
        String baseUrl = "http://127.0.0.1:" + port;

        HttpClient client = HttpClient.newHttpClient();

        try {
            // Test 1 & 4 & 12: Successful login + Session creation + Legacy compatibility
            HttpResponse<String> loginAdmin = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"admin\",\"password\":\"123\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());

            assertEquals(200, loginAdmin.statusCode(), "1. Successful login returns HTTP 200");
            assertTrue(loginAdmin.body().contains("\"status\":\"OK\"") && loginAdmin.body().contains("\"role\":\"IT_Support\""),
                    "1b. Login response returns server-verified username and role");
            String setCookie = loginAdmin.headers().firstValue("Set-Cookie").orElse("");
            assertTrue(setCookie.contains(SessionManager.COOKIE_NAME + "=")
                    && setCookie.contains("HttpOnly")
                    && setCookie.contains("SameSite=Lax")
                    && setCookie.contains("Path=/"),
                    "4. Session cookie set with HttpOnly, SameSite=Lax, Path=/");
            String adminToken = extractCookieValue(loginAdmin);
            assertTrue(adminToken != null && !adminToken.isEmpty(), "4b. Session token extracted from Set-Cookie");

            // Test 11: Password hash not exposed
            assertTrue(!loginAdmin.body().contains("pbkdf2_sha256") && !loginAdmin.body().contains("\"password\""),
                    "11c. Login response never exposes password or password hash");

            // Test 12: Legacy user compatibility (with comma & colon in password)
            HttpResponse<String> loginLegacy = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"legacy_emp\",\"password\":\"oldPass:with,specials\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, loginLegacy.statusCode(), "12. Migrated legacy plaintext user still logs in seamlessly");

            // Test 2: Invalid password
            HttpResponse<String> badPass = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"admin\",\"password\":\"wrongpass\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(401, badPass.statusCode(), "2. Invalid password rejected with HTTP 401");
            assertTrue(badPass.headers().firstValue("Set-Cookie").isEmpty(), "2b. Invalid password does not issue session cookie");

            // Test 3: Unknown username
            HttpResponse<String> unknownUser = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"nobody_xyz\",\"password\":\"123\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(401, unknownUser.statusCode(), "3. Unknown username rejected with HTTP 401");

            // Test 5: Session validation
            HttpResponse<String> validSession = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/session"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminToken)
                    .GET()
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, validSession.statusCode(), "5. GET /api/session with valid token returns HTTP 200");
            assertTrue(validSession.body().contains("\"username\":\"admin\"")
                    && validSession.body().contains("\"role\":\"IT_Support\"")
                    && validSession.body().contains("\"authenticated\":true"),
                    "5b. Session validation returns server-verified identity and role");
            assertTrue(!validSession.body().contains("pbkdf2_sha256") && !validSession.body().contains("password"),
                    "11d. Session response never exposes password hash");

            // Test 6: Invalid session token & unauthenticated request
            HttpResponse<String> invalidSession = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/session"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=forged_predictable_token_12345")
                    .GET()
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(401, invalidSession.statusCode(), "6. Invalid session token rejected with HTTP 401");
            assertTrue(!invalidSession.body().contains("admin") && invalidSession.body().contains("\"authenticated\":false"),
                    "6b. Invalid token receives no user identity");

            HttpResponse<String> unauthSession = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/session"))
                    .GET()
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(401, unauthSession.statusCode(), "6c. Unauthenticated GET /api/session rejected with HTTP 401");

            // Session fixation protection: re-login with existing cookie rotates token and invalidates old one
            HttpResponse<String> reLogin = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/login"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminToken)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"user_1\",\"password\":\"123\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            String rotatedToken = extractCookieValue(reLogin);
            String rotatedCsrf = extractJsonField(reLogin.body(), "csrfToken");
            assertTrue(rotatedToken != null && !rotatedToken.equals(adminToken),
                    "Session fixation prevention: login issues a new token");
            assertTrue(sessionMgr.validateSession(adminToken) == null,
                    "Session fixation prevention: prior session token is immediately invalidated");

            // Test 8 & 9: Logout and reuse of revoked token
            HttpResponse<String> logoutResp = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/logout"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + rotatedToken)
                    .header("X-CSRF-Token", rotatedCsrf)
                    .POST(HttpRequest.BodyPublishers.noBody())
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, logoutResp.statusCode(), "8. POST /api/logout returns HTTP 200");
            assertTrue(logoutResp.headers().firstValue("Set-Cookie").orElse("").contains("Max-Age=0"),
                    "8b. Logout clears cookie via Max-Age=0");

            HttpResponse<String> reusedAfterLogout = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/session"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + rotatedToken)
                    .GET()
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(401, reusedAfterLogout.statusCode(), "9. Reusing revoked token after logout returns HTTP 401");

            // Test 10: Token unpredictability & entropy (1,000 tokens)
            Set<String> generatedTokens = new HashSet<>();
            int[] bitCounts = new int[256];
            for (int i = 0; i < 1000; i++) {
                SessionManager.Session s = sessionMgr.createSession("user_1", "Employee", null);
                generatedTokens.add(s.getToken());
                byte[] decoded = Base64.getUrlDecoder().decode(s.getToken());
                if (i == 0) {
                    assertEquals(32, decoded.length, "10a. Session token decodes to 32 bytes (256-bit entropy)");
                }
                for (int b = 0; b < decoded.length; b++) {
                    for (int bit = 0; bit < 8; bit++) {
                        if (((decoded[b] >> bit) & 1) == 1) {
                            bitCounts[b * 8 + bit]++;
                        }
                    }
                }
            }
            assertEquals(1000, generatedTokens.size(), "10b. 1,000 generated session tokens are 100% unique");
            boolean balancedBits = true;
            for (int c : bitCounts) {
                if (c < 400 || c > 600) {
                    balancedBits = false;
                    break;
                }
            }
            assertTrue(balancedBits, "10c. All 256 token bit positions fall near uniform 50% distribution (400..600/1000)");

            // Test 7: Expired session (both SessionManager & live HTTP behavior)
            SessionManager shortMgr = new SessionManager(150);
            HttpServer shortServer = EnterpriseWebServer.createHttpServer(0, shortMgr);
            shortServer.start();
            try {
                String shortUrl = "http://127.0.0.1:" + shortServer.getAddress().getPort();
                HttpResponse<String> shortLogin = client.send(HttpRequest.newBuilder()
                        .uri(URI.create(shortUrl + "/api/login"))
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"admin\",\"password\":\"123\"}"))
                        .build(), HttpResponse.BodyHandlers.ofString());
                String shortToken = extractCookieValue(shortLogin);
                assertEquals(200, shortLogin.statusCode(), "7a. Short-TTL login succeeds");
                Thread.sleep(230);
                HttpResponse<String> expiredSession = client.send(HttpRequest.newBuilder()
                        .uri(URI.create(shortUrl + "/api/session"))
                        .header("Cookie", SessionManager.COOKIE_NAME + "=" + shortToken)
                        .GET()
                        .build(), HttpResponse.BodyHandlers.ofString());
                assertEquals(401, expiredSession.statusCode(), "7b. Expired session rejected over HTTP with 401");
                assertEquals(0, shortMgr.getActiveSessionCount(), "7c. Expired session purged from memory");
            } finally {
                shortServer.stop(0);
                if (shortServer.getExecutor() instanceof java.util.concurrent.ExecutorService es) {
                    es.shutdownNow();
                }
            }

            // Regression Tests: Existing Static UI, Tickets, Chat, Files, Metrics, Audit
            HttpResponse<String> homeResp = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/"))
                    .GET()
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, homeResp.statusCode(), "Regression 1: GET / serves index.html (200)");
            assertTrue(homeResp.body().contains("OpsDesk"), "Regression 1b: index.html contains OpsDesk UI");

            HttpResponse<String> regResp = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/register"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"new_reg_user\",\"password\":\"pass123\",\"role\":\"Employee\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, regResp.statusCode(), "Regression 2: POST /api/register succeeds");

            HttpResponse<String> regLogin = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"new_reg_user\",\"password\":\"pass123\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, regLogin.statusCode(), "Regression 2b: Newly registered user logs in via PBKDF2");

            String regCookie = extractCookieValue(regLogin);
            String regCsrf = extractJsonField(regLogin.body(), "csrfToken");

            HttpResponse<String> msgPost = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/messages"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + regCookie)
                    .header("X-CSRF-Token", regCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"sender\":\"user_1\",\"role\":\"Employee\",\"text\":\"Phase 1.1 regression chat\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, msgPost.statusCode(), "Regression 3: POST /api/messages succeeds");

            HttpResponse<String> msgGet = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/messages"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + regCookie)
                    .GET()
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertTrue(msgGet.statusCode() == 200 && msgGet.body().contains("Phase 1.1 regression chat"),
                    "Regression 3b: GET /api/messages returns posted message");

            HttpResponse<String> tktPost = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/tickets"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + regCookie)
                    .header("X-CSRF-Token", regCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"title\":\"Printer jammed\",\"priority\":\"HIGH\",\"creator\":\"user_1\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, tktPost.statusCode(), "Regression 4: POST /api/tickets succeeds");

            HttpResponse<String> tktGet = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/tickets"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + regCookie)
                    .GET()
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertTrue(tktGet.statusCode() == 200 && tktGet.body().contains("Printer jammed"),
                    "Regression 4b: GET /api/tickets returns created ticket");

            new File(EnterpriseWebServer.STORAGE_DIR).mkdirs();
            HttpResponse<String> uploadResp = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/files/upload"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + regCookie)
                    .header("X-CSRF-Token", regCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("sample diagnostic log bytes"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, uploadResp.statusCode(), "Regression 5: POST /api/files/upload succeeds");

            // Extract uploaded filename and clean it up after verifying download
            String marker = "\"fileName\":\"";
            int idx = uploadResp.body().indexOf(marker);
            String uploadedName = uploadResp.body().substring(idx + marker.length(), uploadResp.body().indexOf("\"", idx + marker.length()));
            HttpResponse<String> dlResp = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/files/download?name=" + uploadedName))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + regCookie)
                    .GET()
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertTrue(dlResp.statusCode() == 200 && dlResp.body().equals("sample diagnostic log bytes"),
                    "Regression 5b: GET /api/files/download retrieves exact bytes");
            new File(EnterpriseWebServer.STORAGE_DIR, uploadedName).delete();

            HttpResponse<String> adminAuditLogin = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"admin\",\"password\":\"123\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            String adminAuditCookie = extractCookieValue(adminAuditLogin);

            HttpResponse<String> auditResp = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/audit/report"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminAuditCookie)
                    .GET()
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, auditResp.statusCode(), "Regression 6: GET /api/audit/report succeeds for IT_Support");

        } finally {
            server.stop(0);
            if (server.getExecutor() instanceof java.util.concurrent.ExecutorService es) {
                es.shutdownNow();
            }
            // Cleanup temp H2 files
            Files.walk(tempDir)
                    .sorted((a, b) -> b.compareTo(a))
                    .forEach(p -> p.toFile().delete());
        }

        System.out.println("==========================================");
        System.out.println("SUMMARY: PASSED=" + passed + ", FAILED=" + failed);
        System.out.println("==========================================");
        if (failed > 0) {
            System.exit(1);
        }
    }
}
