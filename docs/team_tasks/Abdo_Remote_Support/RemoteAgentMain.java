import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Scanner;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Entry point for the OpsDesk RemoteAgent.
 *
 * Strictly uses HTTPS/WSS with explicit TrustStore validation and employee consent.
 * Does NOT execute arbitrary shell commands or add hidden persistence.
 */
public class RemoteAgentMain {
    public static void main(String[] args) throws Exception {
        String configArg = System.getProperty("opsdesk.agent.config");
        String enrollArg = null;
        for (int i = 0; i < args.length - 1; i++) {
            if ("--config".equals(args[i])) {
                configArg = args[i + 1];
            } else if ("--enroll".equals(args[i])) {
                enrollArg = args[i + 1];
            }
        }

        Path configPath;
        if (configArg != null && !configArg.isBlank()) {
            configPath = Paths.get(configArg.trim());
        } else if (Files.isRegularFile(Paths.get("config/agent.properties"))) {
            configPath = Paths.get("config/agent.properties");
        } else {
            configPath = Paths.get("remote-agent/agent.properties");
        }

        RemoteAgentConfig config = RemoteAgentConfig.load(configPath);
        if (config.devInsecure) {
            System.err.println("[RemoteAgent] Security Error: devInsecure=true is prohibited. HTTPS/WSS is required.");
            System.exit(1);
        }
        DeviceIdentityManager idMgr = new DeviceIdentityManager(config.dataDir);
        String deviceId = idMgr.getOrCreateDeviceId();
        AgentCredentialStore credStore = new AgentCredentialStore(config.dataDir, deviceId);

        System.out.println("[RemoteAgent] Device ID: " + deviceId + " | Name: " + config.deviceName);
        ServerConnectionManager connMgr = new ServerConnectionManager(config, deviceId, credStore);

        connMgr.setListener(new ServerConnectionManager.SessionEventListener() {
            @Override
            public void onSessionRequest(String sessionId, String supportUser) {
                System.out.println("[RemoteAgent] Incoming support request " + sessionId + " from " + supportUser
                        + " — Approve or Reject in the OpsDesk web portal.");
            }

            @Override
            public void onSessionState(String sessionId, String state) {
                System.out.println("[RemoteAgent] Session " + sessionId + " state -> " + state);
            }

            @Override
            public void onSessionDisconnect(String sessionId, String reason) {
                System.out.println("[RemoteAgent] Session " + sessionId + " ended (" + reason + ")");
            }

            @Override
            public void onRevoked() {
                System.err.println("[RemoteAgent] Device has been REVOKED by administrator/owner. Reconnection halted.");
            }
        });

        if (!credStore.hasToken()) {
            if (enrollArg == null || enrollArg.isBlank()) {
                System.out.print("Enter single-use Enrollment Token from OpsDesk Portal: ");
                try (Scanner sc = new Scanner(System.in)) {
                    enrollArg = sc.nextLine().trim();
                }
            }
            boolean enrolled = connMgr.enroll(enrollArg);
            if (!enrolled) {
                System.err.println("[RemoteAgent] Enrollment failed.");
                System.exit(1);
            }
            System.out.println("[RemoteAgent] Enrollment succeeded. Connecting securely...");
        }

        Runtime.getRuntime().addShutdownHook(new Thread(connMgr::disconnectGracefully));

        ScheduledExecutorService hb = Executors.newSingleThreadScheduledExecutor();
        hb.scheduleAtFixedRate(() -> {
            if (connMgr.getState() == ConnectionState.CONNECTED) {
                connMgr.sendHeartbeat();
            } else if (connMgr.getState() == ConnectionState.DISCONNECTED) {
                connMgr.connectWithBoundedRetry();
            }
        }, 0, 15, TimeUnit.SECONDS);

        Thread.currentThread().join();
    }
}
