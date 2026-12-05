import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Properties;

/**
 * Loads RemoteAgent configuration from properties file, JVM -D properties, or environment variables.
 */
public class RemoteAgentConfig {
    public final String serverHost;
    public final int httpsPort;
    public final int wsPort;
    public final Path truststorePath;
    public final char[] truststorePass;
    public final String deviceName;
    public final String agentVersion;
    public final Path dataDir;
    public final int maxRetries;
    public final long baseBackoffMs;
    public final boolean devInsecure;

    public RemoteAgentConfig(String serverHost, int httpsPort, int wsPort,
                             Path truststorePath, char[] truststorePass,
                             String deviceName, String agentVersion,
                             Path dataDir, int maxRetries, long baseBackoffMs, boolean devInsecure) {
        this.serverHost = serverHost;
        this.httpsPort = httpsPort;
        this.wsPort = wsPort;
        this.truststorePath = truststorePath;
        this.truststorePass = truststorePass;
        this.deviceName = deviceName;
        this.agentVersion = agentVersion;
        this.dataDir = dataDir;
        this.maxRetries = maxRetries;
        this.baseBackoffMs = baseBackoffMs;
        this.devInsecure = devInsecure;
    }

    public static RemoteAgentConfig load(Path optionalPropsFile) throws IOException {
        Properties props = new Properties();
        if (optionalPropsFile != null && Files.isRegularFile(optionalPropsFile)) {
            try (InputStream is = Files.newInputStream(optionalPropsFile)) {
                props.load(is);
            }
        }

        String host = getVal(props, "serverHost", "opsdesk.agent.host", "OPSDESK_AGENT_HOST", "localhost");
        int httpsPort = Integer.parseInt(getVal(props, "httpsPort", "opsdesk.agent.httpsPort", "OPSDESK_HTTPS_PORT", "8080"));
        int wsPort = Integer.parseInt(getVal(props, "wsPort", "opsdesk.agent.wsPort", "OPSDESK_REMOTE_PORT", "8443"));
        String tsPath = getVal(props, "truststorePath", "opsdesk.agent.truststore", "OPSDESK_TRUSTSTORE_PATH", "");
        String tsPass = getVal(props, "truststorePass", "opsdesk.agent.truststorePass", "OPSDESK_TRUSTSTORE_PASS", "");
        String defaultHostName = "Windows-Workstation";
        try {
            defaultHostName = InetAddress.getLocalHost().getHostName();
        } catch (Exception ignored) {}
        String deviceName = getVal(props, "deviceName", "opsdesk.agent.deviceName", "OPSDESK_DEVICE_NAME", defaultHostName);
        String dataDirStr = getVal(props, "dataDir", "opsdesk.agent.dataDir", "OPSDESK_AGENT_DATA_DIR", "remote-agent-data");
        int maxRetries = Integer.parseInt(getVal(props, "maxRetries", "opsdesk.agent.maxRetries", "OPSDESK_AGENT_MAX_RETRIES", "5"));
        long backoff = Long.parseLong(getVal(props, "baseBackoffMs", "opsdesk.agent.backoffMs", "OPSDESK_AGENT_BACKOFF_MS", "1000"));
        boolean devInsecure = Boolean.parseBoolean(getVal(props, "devInsecure", "opsdesk.dev.insecureHttp", "OPSDESK_DEV_INSECURE_HTTP", "false"));

        return new RemoteAgentConfig(
                host, httpsPort, wsPort,
                tsPath.isBlank() ? null : Paths.get(tsPath),
                tsPass.isBlank() ? null : tsPass.toCharArray(),
                deviceName, "1.0.0", Paths.get(dataDirStr),
                maxRetries, backoff, devInsecure);
    }

    private static String getVal(Properties props, String propKey, String sysProp, String envVar, String def) {
        String s = System.getProperty(sysProp);
        if (s != null && !s.isBlank()) return s.trim();
        String e = System.getenv(envVar);
        if (e != null && !e.isBlank()) return e.trim();
        String p = props.getProperty(propKey);
        if (p != null && !p.isBlank()) return p.trim();
        return def;
    }
}
