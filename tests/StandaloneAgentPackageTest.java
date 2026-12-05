import com.sun.net.httpserver.HttpsServer;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import java.io.FileNotFoundException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;
import java.util.concurrent.ExecutorService;

/**
 * Automated verification suite for the Standalone OpsDesk Remote Agent Package
 * (deployment/OpsDesk-Agent/).
 */
public class StandaloneAgentPackageTest {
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

    public static void main(String[] args) throws Exception {
        Path pkgRoot = Path.of("deployment/OpsDesk-Agent");

        // 1. Package completeness & security hygiene
        assertTrue(Files.isRegularFile(pkgRoot.resolve("lib/opsdesk-agent.jar")), "Package: lib/opsdesk-agent.jar exists");
        assertTrue(Files.isRegularFile(pkgRoot.resolve("config/agent.properties")), "Package: config/agent.properties exists");
        assertTrue(Files.isRegularFile(pkgRoot.resolve("certs/README.md")), "Package: certs/README.md exists");
        assertTrue(Files.isRegularFile(pkgRoot.resolve("start-agent.bat")), "Package: start-agent.bat exists");
        assertTrue(Files.isRegularFile(pkgRoot.resolve("README.md")), "Package: README.md exists");
        assertTrue(Files.isRegularFile(pkgRoot.resolve("VERSION")), "Package: VERSION exists");

        assertTrue(!Files.exists(pkgRoot.resolve("certs/opsdesk.p12")) && !Files.exists(pkgRoot.resolve("opsdesk.p12")),
                "Security: Server private keystore opsdesk.p12 is NOT in package");
        assertTrue(!Files.exists(pkgRoot.resolve("lib/h2.jar")), "Package: Server DB driver h2.jar is NOT in package");

        Properties props = new Properties();
        try (var is = Files.newInputStream(pkgRoot.resolve("config/agent.properties"))) {
            props.load(is);
        }
        assertEquals("192.168.1.3", props.getProperty("serverHost"), "Config: serverHost=192.168.1.3");
        assertEquals("8080", props.getProperty("httpsPort"), "Config: httpsPort=8080");
        assertEquals("8443", props.getProperty("wsPort"), "Config: wsPort=8443");
        assertEquals("false", props.getProperty("devInsecure"), "Config: devInsecure=false");
        assertTrue(props.getProperty("truststorePass") == null, "Security: No truststorePass stored in agent.properties");

        // 2. start-agent.bat rejects missing TrustStore
        ProcessBuilder pbMissingTs = new ProcessBuilder("cmd.exe", "/c", "start-agent.bat")
                .directory(pkgRoot.toFile())
                .redirectErrorStream(true);
        pbMissingTs.environment().put("OPSDESK_TRUSTSTORE_PATH", "certs/nonexistent.p12");
        Process batMissingTs = pbMissingTs.start();
        String batOut = new String(batMissingTs.getInputStream().readAllBytes());
        int batExit = batMissingTs.waitFor();
        assertTrue(batExit != 0 && batOut.contains("TrustStore file not found"),
                "Launcher: start-agent.bat rejects missing TrustStore cleanly");

        // 3. Setup isolated temp DB, server keystore, and PUBLIC-CERT-ONLY TrustStore
        Path tempDir = Files.createTempDirectory("opsdesk_standalone_agent_test_");
        System.setProperty("opsdesk.db.url", "jdbc:h2:" + tempDir.resolve("test_db").toAbsolutePath().toString().replace("\\", "/"));
        DatabaseManager.initDatabase();

        Path serverKs = tempDir.resolve("server.p12");
        Path wrongKs = tempDir.resolve("wrong.p12");
        Path serverCer = tempDir.resolve("server.cer");
        Path publicTs = tempDir.resolve("truststore.p12");
        String ksPass = "ServerTestPass1!";
        String tsPass = "PublicTsPass1!";

        new ProcessBuilder("keytool", "-genkeypair", "-alias", "opsdesk", "-keyalg", "RSA", "-keysize", "2048",
                "-storetype", "PKCS12", "-keystore", serverKs.toString(), "-storepass", ksPass, "-keypass", ksPass,
                "-dname", "CN=localhost, OU=OpsDesk, O=Lab, C=EG", "-ext", "SAN=dns:localhost,ip:127.0.0.1", "-validity", "1")
                .redirectErrorStream(true).start().waitFor();
        new ProcessBuilder("keytool", "-exportcert", "-alias", "opsdesk", "-keystore", serverKs.toString(),
                "-storepass", ksPass, "-rfc", "-file", serverCer.toString())
                .redirectErrorStream(true).start().waitFor();
        new ProcessBuilder("keytool", "-importcert", "-noprompt", "-alias", "opsdesk-server", "-file", serverCer.toString(),
                "-keystore", publicTs.toString(), "-storetype", "PKCS12", "-storepass", tsPass)
                .redirectErrorStream(true).start().waitFor();
        new ProcessBuilder("keytool", "-genkeypair", "-alias", "wrong", "-keyalg", "RSA", "-keysize", "2048",
                "-storetype", "PKCS12", "-keystore", wrongKs.toString(), "-storepass", ksPass, "-keypass", ksPass,
                "-dname", "CN=localhost, OU=Evil, O=Lab, C=EG", "-ext", "SAN=dns:localhost,ip:127.0.0.1", "-validity", "1")
                .redirectErrorStream(true).start().waitFor();

        SSLContext serverSsl = EnterpriseWebServer.buildSslContext(serverKs, ksPass.toCharArray(), ksPass.toCharArray());
        SSLContext wrongSsl = EnterpriseWebServer.buildSslContext(wrongKs, ksPass.toCharArray(), ksPass.toCharArray());
        SessionManager sessionMgr = new SessionManager();
        RemoteSupportManager supportMgr = new RemoteSupportManager(60_000L, 60_000L);
        RemoteRelayServer relay = new RemoteRelayServer(0, serverSsl, supportMgr);
        supportMgr.setRelayServer(relay);
        relay.start();
        HttpsServer httpsServer = EnterpriseWebServer.createHttpsServer(0, sessionMgr, supportMgr, serverSsl);
        httpsServer.start();
        int httpsPort = httpsServer.getAddress().getPort();
        int wsPort = relay.getPort();

        // Untrusted server for invalid-cert test
        HttpsServer untrustedServer = EnterpriseWebServer.createHttpsServer(0, sessionMgr, supportMgr, wrongSsl);
        untrustedServer.start();
        int untrustedPort = untrustedServer.getAddress().getPort();

        try {
            // 4. ServerConnectionManager rejects missing TrustStore
            boolean missingTsThrew = false;
            try {
                RemoteAgentConfig badTsCfg = new RemoteAgentConfig("127.0.0.1", httpsPort, wsPort,
                        tempDir.resolve("does_not_exist.p12"), tsPass.toCharArray(), "PC", "1.0.0",
                        tempDir.resolve("d1"), 1, 100, false);
                new ServerConnectionManager(badTsCfg, "DEV-BAD-TS", new AgentCredentialStore(tempDir.resolve("d1"), "DEV-BAD-TS"));
            } catch (FileNotFoundException e) {
                missingTsThrew = true;
            }
            assertTrue(missingTsThrew, "TLS: ServerConnectionManager rejects missing TrustStore");

            // 5. Rejects devInsecure=true via packaged JAR
            Path insecureProps = tempDir.resolve("insecure.properties");
            Files.writeString(insecureProps, "serverHost=127.0.0.1\nhttpsPort=" + httpsPort + "\nwsPort=" + wsPort + "\ndevInsecure=true\n");
            Process insecureProc = new ProcessBuilder("java", "-cp", pkgRoot.resolve("lib/opsdesk-agent.jar").toAbsolutePath().toString(),
                    "RemoteAgentMain", "--config", insecureProps.toAbsolutePath().toString())
                    .redirectErrorStream(true).start();
            String insecureOut = new String(insecureProc.getInputStream().readAllBytes());
            int insecureExit = insecureProc.waitFor();
            assertTrue(insecureExit != 0 && insecureOut.contains("devInsecure=true is prohibited"),
                    "Security: Packaged JAR rejects devInsecure=true");

            // 6. Rejects invalid/untrusted server certificate
            RemoteAgentConfig untrustedCfg = new RemoteAgentConfig("127.0.0.1", untrustedPort, wsPort,
                    publicTs, tsPass.toCharArray(), "PC", "1.0.0", tempDir.resolve("d2"), 1, 100, false);
            ServerConnectionManager untrustedMgr = new ServerConnectionManager(
                    untrustedCfg, "DEV-UNTRUSTED", new AgentCredentialStore(tempDir.resolve("d2"), "DEV-UNTRUSTED"));
            boolean certRejected = false;
            try {
                untrustedMgr.enroll("ENR-FAKE");
            } catch (SSLHandshakeException e) {
                certRejected = true;
            } catch (Exception e) {
                certRejected = e.getCause() instanceof SSLHandshakeException || String.valueOf(e.getMessage()).contains("PKIX");
            }
            assertTrue(certRejected, "TLS: Agent rejects untrusted/invalid server certificate");

            // 7. Rejects invalid enrollment token over HTTPS
            Path agentData = tempDir.resolve("d3");
            RemoteAgentConfig validCfg = new RemoteAgentConfig("127.0.0.1", httpsPort, wsPort,
                    publicTs, tsPass.toCharArray(), "Marwan-PC", "1.0.0", agentData, 2, 100, false);
            AgentCredentialStore credStore = new AgentCredentialStore(agentData, "DEV-MARWAN-1");
            ServerConnectionManager validMgr = new ServerConnectionManager(validCfg, "DEV-MARWAN-1", credStore);
            assertTrue(!validMgr.enroll("INVALID-TOKEN-123"), "Enrollment: Invalid token rejected over HTTPS");
            assertTrue(!credStore.hasToken(), "Enrollment: Failed enrollment does not store credential");

            // 8. Valid enrollment + WSS connection + consent invariant using public-cert-only TrustStore
            RemoteSupportManager.EnrollmentToken tok = supportMgr.issueEnrollmentToken("user_1");
            assertTrue(validMgr.enroll(tok.token), "Enrollment: Valid single-use token succeeds over HTTPS with public TrustStore");
            assertTrue(credStore.hasToken(), "Enrollment: Agent credential stored securely after enrollment");
            assertTrue(validMgr.connectOnce(), "WSS: Agent connects securely over wss:// using public TrustStore");
            assertTrue(!validMgr.getCaptureService().isStreaming(), "Consent: Screen capture remains idle until explicit employee consent");
            validMgr.disconnectGracefully();
        } finally {
            relay.stop();
            httpsServer.stop(0);
            if (httpsServer.getExecutor() instanceof ExecutorService es) es.shutdownNow();
            untrustedServer.stop(0);
            if (untrustedServer.getExecutor() instanceof ExecutorService es) es.shutdownNow();
        }

        System.out.println("STANDALONE_AGENT_TEST_SUMMARY: PASSED=" + passed + ", FAILED=" + failed);
        if (failed > 0) System.exit(1);
    }
}
