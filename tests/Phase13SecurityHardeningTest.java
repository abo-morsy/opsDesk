import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsServer;
import java.io.File;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.Enumeration;
import java.util.List;
import java.util.concurrent.ExecutorService;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

/**
 * Automated security hardening & regression suite for OpsDesk Phase 1.3:
 * - Path Traversal Protection (StaticFileHandler, FileDownloadHandler, FileUploadHandler)
 * - H2 Console Hardening (localhost-only binding, no -webAllowOthers)
 * - CSRF Protection (missing, invalid, cross-session, and valid tokens)
 * - HTTPS / TLS 1.2+ Enforcement & No Silent HTTP Fallback
 */
public class Phase13SecurityHardeningTest {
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

    private static String findNonLoopbackIpv4() {
        try {
            Enumeration<NetworkInterface> ifaces = NetworkInterface.getNetworkInterfaces();
            while (ifaces.hasMoreElements()) {
                NetworkInterface ni = ifaces.nextElement();
                if (!ni.isUp() || ni.isLoopback()) continue;
                Enumeration<InetAddress> addrs = ni.getInetAddresses();
                while (addrs.hasMoreElements()) {
                    InetAddress addr = addrs.nextElement();
                    if (!addr.isLoopbackAddress() && addr.getHostAddress().indexOf(':') < 0) {
                        return addr.getHostAddress();
                    }
                }
            }
        } catch (Exception ignored) {}
        return null;
    }

    public static void main(String[] args) throws Exception {
        Path tempDir = Files.createTempDirectory("opsdesk_phase13_test_");
        String tempDbBase = tempDir.resolve("test_opsdesk_db").toAbsolutePath().toString().replace("\\", "/");
        System.setProperty("opsdesk.db.url", "jdbc:h2:" + tempDbBase);

        DatabaseManager.initDatabase();

        SessionManager sessionMgr = new SessionManager();
        HttpServer server = EnterpriseWebServer.createHttpServer(0, sessionMgr);
        server.start();
        String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
        HttpClient client = HttpClient.newHttpClient();

        try {
            // Login as admin (IT_Support) and user_1 (Employee)
            HttpResponse<String> adminLogin = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"admin\",\"password\":\"123\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, adminLogin.statusCode(), "Setup: admin login 200");
            String adminCookie = extractCookieValue(adminLogin);
            String adminCsrf = extractJsonField(adminLogin.body(), "csrfToken");
            assertTrue(adminCsrf != null && !adminCsrf.isEmpty() && !adminCsrf.equals(adminCookie),
                    "CSRF 1: CSRF token is generated and distinct from HttpOnly session cookie");

            HttpResponse<String> empLogin = client.send(HttpRequest.newBuilder().uri(URI.create(baseUrl + "/api/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"user_1\",\"password\":\"123\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, empLogin.statusCode(), "Setup: employee login 200");
            String empCookie = extractCookieValue(empLogin);
            String empCsrf = extractJsonField(empLogin.body(), "csrfToken");

            // ================= TASK 1: PATH TRAVERSAL TESTS =================
            String[] staticTraversalPayloads = {
                "/../DatabaseManager.java",
                "/%2e%2e/DatabaseManager.java",
                "/..%5cDatabaseManager.java",
                "/%252e%252e/DatabaseManager.java",
                "/index.html%00.png",
                "/C:/Windows/win.ini"
            };
            for (String p : staticTraversalPayloads) {
                HttpResponse<String> tr = client.send(HttpRequest.newBuilder()
                        .uri(URI.create(baseUrl + p)).GET().build(), HttpResponse.BodyHandlers.ofString());
                assertEquals(403, tr.statusCode(), "PathTraversal Static rejected (403): " + p);
                assertTrue(!tr.body().contains("DatabaseManager"), "PathTraversal Static leaks no file content: " + p);
            }

            HttpResponse<String> validStatic = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/index.html")).GET().build(), HttpResponse.BodyHandlers.ofString());
            assertTrue(validStatic.statusCode() == 200 && validStatic.body().contains("OpsDesk"),
                    "PathTraversal: Legitimate static asset /index.html returns 200");

            String[] downloadTraversalPayloads = {
                "../DatabaseManager.java",
                "%2e%2e%2fDatabaseManager.java",
                "..%5cDatabaseManager.java",
                "%252e%252e%252fDatabaseManager.java",
                "C:%5CWindows%5Cwin.ini",
                "sub/nested.dat",
                "valid.dat%00.txt"
            };
            for (String name : downloadTraversalPayloads) {
                HttpResponse<String> dr = client.send(HttpRequest.newBuilder()
                        .uri(URI.create(baseUrl + "/api/files/download?name=" + name))
                        .header("Cookie", SessionManager.COOKIE_NAME + "=" + empCookie)
                        .GET().build(), HttpResponse.BodyHandlers.ofString());
                assertEquals(403, dr.statusCode(), "PathTraversal Download rejected (403): " + name);
            }

            // Legitimate upload & download with CSRF
            new File(EnterpriseWebServer.STORAGE_DIR).mkdirs();
            HttpResponse<String> uploadOk = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/files/upload"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + empCookie)
                    .header("X-CSRF-Token", empCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("phase13-safe-content"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, uploadOk.statusCode(), "FileUpload: Legitimate upload with CSRF returns 200");
            String uploadedName = extractJsonField(uploadOk.body(), "fileName");

            HttpResponse<String> downloadOk = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/files/download?name=" + uploadedName))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + empCookie)
                    .GET().build(), HttpResponse.BodyHandlers.ofString());
            assertTrue(downloadOk.statusCode() == 200 && "phase13-safe-content".equals(downloadOk.body()),
                    "FileDownload: Legitimate download returns 200 with exact bytes");
            new File(EnterpriseWebServer.STORAGE_DIR, uploadedName).delete();

            // ================= TASK 3: CSRF PROTECTION TESTS =================
            HttpResponse<String> missingCsrfTicket = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/tickets"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + empCookie)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"title\":\"No CSRF\",\"priority\":\"HIGH\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(403, missingCsrfTicket.statusCode(), "CSRF 2: Missing X-CSRF-Token on POST /api/tickets rejected (403)");

            HttpResponse<String> invalidCsrfMsg = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/messages"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + empCookie)
                    .header("X-CSRF-Token", "invalid_forged_csrf_token")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"text\":\"Forged CSRF\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(403, invalidCsrfMsg.statusCode(), "CSRF 3: Invalid X-CSRF-Token on POST /api/messages rejected (403)");

            HttpResponse<String> crossSessionCsrf = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/tickets/claim"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + adminCookie)
                    .header("X-CSRF-Token", empCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"id\":101}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(403, crossSessionCsrf.statusCode(), "CSRF 4: Cross-session CSRF token rejected (403)");

            HttpResponse<String> missingCsrfLogout = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/logout"))
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + empCookie)
                    .POST(HttpRequest.BodyPublishers.noBody())
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(403, missingCsrfLogout.statusCode(), "CSRF 5: Authenticated POST /api/logout without CSRF rejected (403)");

            HttpResponse<String> validCsrfTicket = client.send(HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/tickets"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", SessionManager.COOKIE_NAME + "=" + empCookie)
                    .header("X-CSRF-Token", empCsrf)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"title\":\"Valid CSRF Ticket\",\"priority\":\"LOW\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, validCsrfTicket.statusCode(), "CSRF 6: Valid X-CSRF-Token on POST /api/tickets succeeds (200)");

            // ================= TASK 2: H2 CONSOLE HARDENING TESTS =================
            org.h2.tools.Server h2Console = EnterpriseWebServer.startH2Console();
            assertTrue(h2Console != null && h2Console.isRunning(false), "H2 Console starts on localhost");
            try {
                org.h2.server.web.WebServer ws = (org.h2.server.web.WebServer) h2Console.getService();
                assertTrue(!ws.getAllowOthers(), "H2 Console has webAllowOthers=false (remote LAN access disabled)");

                HttpResponse<String> localH2 = client.send(HttpRequest.newBuilder()
                        .uri(URI.create("http://127.0.0.1:" + EnterpriseWebServer.H2_CONSOLE_PORT + "/")).GET().build(),
                        HttpResponse.BodyHandlers.ofString());
                assertEquals(200, localH2.statusCode(), "H2 Console reachable from localhost (127.0.0.1)");

                String nonLoopback = findNonLoopbackIpv4();
                if (nonLoopback != null) {
                    boolean rejectedRemote = false;
                    try {
                        HttpResponse<String> remoteH2 = client.send(HttpRequest.newBuilder()
                                .uri(URI.create("http://" + nonLoopback + ":" + EnterpriseWebServer.H2_CONSOLE_PORT + "/"))
                                .GET().build(), HttpResponse.BodyHandlers.ofString());
                        rejectedRemote = remoteH2.statusCode() != 200
                                || remoteH2.body().contains("webAllowOthers")
                                || remoteH2.body().contains("disabled");
                    } catch (Exception connectEx) {
                        rejectedRemote = true;
                    }
                    assertTrue(rejectedRemote, "H2 Console rejects non-loopback remote connection (" + nonLoopback + ")");
                }
            } finally {
                if (h2Console != null) h2Console.stop();
            }

            // ================= TASK 4: HTTPS / TLS 1.2+ TESTS =================
            // 4a: Verify secure startup refuses plaintext HTTP when no keystore and no dev flag are set
            System.clearProperty("opsdesk.keystore.path");
            System.clearProperty("opsdesk.keystore.pass");
            System.clearProperty("opsdesk.dev.insecureHttp");
            boolean refusedPlaintext = false;
            try {
                EnterpriseWebServer.createConfiguredServer(0, sessionMgr);
            } catch (IllegalStateException expected) {
                refusedPlaintext = true;
            }
            assertTrue(refusedPlaintext, "TLS 1: Startup refuses silent fallback to plaintext HTTP without explicit dev flag");

            // 4b: Generate temporary self-signed PKCS12 keystore via keytool
            Path ksPath = tempDir.resolve("opsdesk-test.p12");
            String ksPass = "testStorePass123!";
            Process kt = new ProcessBuilder(
                    "keytool", "-genkeypair",
                    "-alias", "opsdesk",
                    "-keyalg", "RSA",
                    "-keysize", "2048",
                    "-storetype", "PKCS12",
                    "-keystore", ksPath.toAbsolutePath().toString(),
                    "-storepass", ksPass,
                    "-keypass", ksPass,
                    "-dname", "CN=localhost, OU=OpsDesk, O=Lab, L=Cairo, C=EG",
                    "-ext", "SAN=dns:localhost,ip:127.0.0.1",
                    "-validity", "1"
            ).redirectErrorStream(true).start();
            int ktExit = kt.waitFor();
            assertEquals(0, ktExit, "TLS 2: keytool generated temporary PKCS12 test certificate");

            System.setProperty("opsdesk.keystore.path", ksPath.toAbsolutePath().toString());
            System.setProperty("opsdesk.keystore.pass", ksPass);
            EnterpriseWebServer.ServerStartResult tlsResult = EnterpriseWebServer.createConfiguredServer(0, sessionMgr);
            assertTrue(tlsResult.tlsEnabled && tlsResult.server instanceof HttpsServer,
                    "TLS 3: Configured server starts as HttpsServer");

            tlsResult.server.start();
            int tlsPort = tlsResult.server.getAddress().getPort();
            try {
                KeyStore trustStore = KeyStore.getInstance("PKCS12");
                try (var is = Files.newInputStream(ksPath)) {
                    trustStore.load(is, ksPass.toCharArray());
                }
                TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
                tmf.init(trustStore);
                SSLContext sslCtx = SSLContext.getInstance("TLS");
                sslCtx.init(null, tmf.getTrustManagers(), null);

                HttpClient httpsClient = HttpClient.newBuilder().sslContext(sslCtx).build();
                HttpResponse<String> httpsHome = httpsClient.send(HttpRequest.newBuilder()
                        .uri(URI.create("https://127.0.0.1:" + tlsPort + "/")).GET().build(),
                        HttpResponse.BodyHandlers.ofString());
                assertEquals(200, httpsHome.statusCode(), "TLS 4: HTTPS GET / succeeds (200)");
                String negotiatedProto = httpsHome.sslSession().map(s -> s.getProtocol()).orElse("");
                assertTrue("TLSv1.3".equals(negotiatedProto) || "TLSv1.2".equals(negotiatedProto),
                        "TLS 5: Negotiated protocol is TLS 1.2 or 1.3 (actual=" + negotiatedProto + ")");

                HttpResponse<String> httpsLogin = httpsClient.send(HttpRequest.newBuilder()
                        .uri(URI.create("https://127.0.0.1:" + tlsPort + "/api/login"))
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"admin\",\"password\":\"123\"}"))
                        .build(), HttpResponse.BodyHandlers.ofString());
                assertEquals(200, httpsLogin.statusCode(), "TLS 6: HTTPS POST /api/login succeeds (200)");
                String tlsSetCookie = httpsLogin.headers().firstValue("Set-Cookie").orElse("");
                assertTrue(tlsSetCookie.contains("; Secure") && tlsSetCookie.contains("HttpOnly"),
                        "TLS 7: HTTPS session cookie includes Secure and HttpOnly attributes");

                // Plaintext HTTP attempt against the HTTPS port must fail
                boolean plainHttpFailed = false;
                try {
                    client.send(HttpRequest.newBuilder()
                            .uri(URI.create("http://127.0.0.1:" + tlsPort + "/")).GET().build(),
                            HttpResponse.BodyHandlers.ofString());
                } catch (Exception expected) {
                    plainHttpFailed = true;
                }
                assertTrue(plainHttpFailed, "TLS 8: Plaintext HTTP request to HTTPS port fails");
            } finally {
                System.clearProperty("opsdesk.keystore.path");
                System.clearProperty("opsdesk.keystore.pass");
                tlsResult.server.stop(0);
                if (tlsResult.server.getExecutor() instanceof ExecutorService es) {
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
        System.out.println("PHASE 1.3 SUMMARY: PASSED=" + passed + ", FAILED=" + failed);
        System.out.println("==========================================");
        if (failed > 0) {
            System.exit(1);
        }
    }
}
