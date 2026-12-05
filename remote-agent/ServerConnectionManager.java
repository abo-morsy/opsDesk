import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.WebSocket;
import java.nio.file.Files;
import java.security.KeyStore;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Manages outbound enrollment and persistent WebSocket-over-TLS (wss://) connection
 * from RemoteAgent to the OpsDesk Server.
 *
 * Strictly handles session lifecycle messages only; never executes arbitrary commands.
 */
public class ServerConnectionManager {
    public interface SessionEventListener {
        void onSessionRequest(String sessionId, String supportUser);
        void onSessionState(String sessionId, String state);
        void onSessionDisconnect(String sessionId, String reason);
        void onRevoked();
    }

    private final RemoteAgentConfig config;
    private final String deviceId;
    private final AgentCredentialStore credentialStore;
    private final HttpClient httpClient;
    private final AtomicReference<ConnectionState> state = new AtomicReference<>(ConnectionState.DISCONNECTED);
    private volatile WebSocket activeWebSocket;
    private volatile boolean stopRequested = false;
    private volatile SessionEventListener listener;
    private volatile CountDownLatch authLatch;
    private volatile boolean lastAuthSucceeded = false;
    private volatile String approvedActiveSessionId = null;
    private final ScreenCaptureService captureService;
    private final RemoteInputController inputController = new RemoteInputController();

    public ServerConnectionManager(RemoteAgentConfig config, String deviceId, AgentCredentialStore credentialStore) throws Exception {
        this.config = config;
        this.deviceId = deviceId;
        this.credentialStore = credentialStore;
        HttpClient.Builder builder = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10));
        if (!config.devInsecure) {
            builder.sslContext(buildSslContext(config));
        }
        this.httpClient = builder.build();
        this.captureService = new ScreenCaptureService(new ScreenCaptureService.FrameConsumer() {
            @Override
            public void onFrameReady(String sessionId, int monitorIndex, int monitorCount,
                                     int width, int height, long seq, String base64Jpeg) {
                sendScreenFrame(sessionId, monitorIndex, monitorCount, width, height, seq, base64Jpeg);
            }

            @Override
            public void onStreamStatus(String sessionId, String status, int monitorCount) {
                sendStreamStatus(sessionId, status, monitorCount);
            }

            @Override
            public void onStreamError(String sessionId, String errorMessage) {
                sendStreamError(sessionId, errorMessage);
            }
        });
    }

    public ScreenCaptureService getCaptureService() {
        return captureService;
    }

    public RemoteInputController getInputController() {
        return inputController;
    }

    public void setListener(SessionEventListener listener) {
        this.listener = listener;
    }

    public ConnectionState getState() {
        return state.get();
    }

    private static SSLContext buildSslContext(RemoteAgentConfig config) throws Exception {
        if (config.truststorePath != null) {
            if (!Files.isRegularFile(config.truststorePath)) {
                throw new java.io.FileNotFoundException("Configured TrustStore not found: " + config.truststorePath);
            }
            String type = config.truststorePath.toString().toLowerCase().endsWith(".jks") ? "JKS" : "PKCS12";
            KeyStore ts = KeyStore.getInstance(type);
            try (InputStream is = Files.newInputStream(config.truststorePath)) {
                ts.load(is, config.truststorePass);
            }
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(ts);
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, tmf.getTrustManagers(), null);
            return ctx;
        }
        return SSLContext.getDefault();
    }

    public boolean enroll(String enrollmentToken) throws Exception {
        state.set(ConnectionState.ENROLLING);
        String scheme = config.devInsecure ? "http" : "https";
        String url = scheme + "://" + config.serverHost + ":" + config.httpsPort + "/api/remote/enroll";
        String body = String.format(
                "{\"enrollmentToken\":\"%s\",\"deviceId\":\"%s\",\"deviceName\":\"%s\",\"agentVersion\":\"%s\"}",
                esc(enrollmentToken), esc(deviceId), esc(config.deviceName), esc(config.agentVersion));

        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();
        HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() == 200) {
            String agentToken = extractField(resp.body(), "agentToken");
            if (agentToken != null && !agentToken.isBlank()) {
                credentialStore.saveToken(agentToken);
                state.set(ConnectionState.DISCONNECTED);
                return true;
            }
        }
        state.set(ConnectionState.DISCONNECTED);
        return false;
    }

    public boolean connectOnce() throws Exception {
        if (state.get() == ConnectionState.REVOKED || stopRequested) {
            return false;
        }
        String agentToken = credentialStore.loadToken();
        if (agentToken == null || agentToken.isBlank()) {
            throw new IllegalStateException("No enrolled agent credential present");
        }

        state.set(ConnectionState.CONNECTING);
        authLatch = new CountDownLatch(1);
        lastAuthSucceeded = false;

        String wsScheme = config.devInsecure ? "ws" : "wss";
        URI wsUri = URI.create(wsScheme + "://" + config.serverHost + ":" + config.wsPort + "/");

        WebSocket ws = httpClient.newWebSocketBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .buildAsync(wsUri, new AgentWebSocketListener())
                .join();

        this.activeWebSocket = ws;
        ws.sendText(String.format("{\"type\":\"AUTH\",\"deviceId\":\"%s\",\"agentToken\":\"%s\"}",
                esc(deviceId), esc(agentToken)), true).join();

        authLatch.await(10, TimeUnit.SECONDS);
        return lastAuthSucceeded;
    }

    /**
     * Connects and automatically retries with bounded exponential backoff on transient failures.
     * Immediately halts without retrying if the device is REVOKED or stop is requested.
     */
    public void connectWithBoundedRetry() {
        int attempt = 0;
        while (!stopRequested && state.get() != ConnectionState.REVOKED) {
            try {
                if (connectOnce()) {
                    return;
                }
            } catch (Exception e) {
                System.err.println("[RemoteAgent] Connection attempt failed: " + e.getMessage());
            }
            if (state.get() == ConnectionState.REVOKED || stopRequested) {
                return;
            }
            attempt++;
            if (attempt > config.maxRetries) {
                state.set(ConnectionState.DISCONNECTED);
                return;
            }
            state.set(ConnectionState.RECONNECTING);
            long delayMs = config.baseBackoffMs * (1L << Math.min(attempt - 1, 5));
            try {
                Thread.sleep(delayMs);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                return;
            }
        }
    }

    public void sendHeartbeat() {
        WebSocket ws = this.activeWebSocket;
        if (ws != null && state.get() == ConnectionState.CONNECTED) {
            ws.sendText("{\"type\":\"HEARTBEAT\"}", true);
        }
    }

    public void sendSessionDisconnect(String sessionId) {
        WebSocket ws = this.activeWebSocket;
        if (ws != null && state.get() == ConnectionState.CONNECTED) {
            ws.sendText("{\"type\":\"SESSION_DISCONNECT\",\"sessionId\":\"" + esc(sessionId) + "\"}", true);
        }
    }

    public void sendScreenFrame(String sessionId, int monitorIndex, int monitorCount,
                                int width, int height, long seq, String base64Jpeg) {
        WebSocket ws = this.activeWebSocket;
        if (ws != null && state.get() == ConnectionState.CONNECTED
                && sessionId != null && sessionId.equals(approvedActiveSessionId)) {
            String payload = String.format(
                    "{\"type\":\"SCREEN_FRAME\",\"sessionId\":\"%s\",\"monitorIndex\":%d,\"monitorCount\":%d,\"width\":%d,\"height\":%d,\"seq\":%d,\"data\":\"%s\"}",
                    esc(sessionId), monitorIndex, monitorCount, width, height, seq, esc(base64Jpeg));
            ws.sendText(payload, true);
        }
    }

    public void sendStreamStatus(String sessionId, String status, int monitorCount) {
        WebSocket ws = this.activeWebSocket;
        if (ws != null && state.get() == ConnectionState.CONNECTED) {
            ws.sendText(String.format(
                    "{\"type\":\"STREAM_STATUS\",\"sessionId\":\"%s\",\"status\":\"%s\",\"monitorCount\":%d}",
                    esc(sessionId), esc(status), monitorCount), true);
        }
    }

    public void sendStreamError(String sessionId, String errorMessage) {
        WebSocket ws = this.activeWebSocket;
        if (ws != null && state.get() == ConnectionState.CONNECTED) {
            ws.sendText(String.format(
                    "{\"type\":\"STREAM_ERROR\",\"sessionId\":\"%s\",\"message\":\"%s\"}",
                    esc(sessionId), esc(errorMessage)), true);
        }
    }

    public void disconnectGracefully() {
        stopRequested = true;
        approvedActiveSessionId = null;
        captureService.stopStreaming();
        inputController.disableControlAndReleaseKeys();
        WebSocket ws = this.activeWebSocket;
        this.activeWebSocket = null;
        if (ws != null) {
            try {
                ws.sendClose(WebSocket.NORMAL_CLOSURE, "Agent shutdown").get(3, TimeUnit.SECONDS);
            } catch (Exception ignored) {
                ws.abort();
            }
        }
        if (state.get() != ConnectionState.REVOKED) {
            state.set(ConnectionState.STOPPED);
        }
    }

    private final class AgentWebSocketListener implements WebSocket.Listener {
        private final StringBuilder buffer = new StringBuilder();

        @Override
        public CompletionStage<?> onText(WebSocket webSocket, CharSequence data, boolean last) {
            buffer.append(data);
            if (last) {
                String msg = buffer.toString();
                buffer.setLength(0);
                handleServerMessage(msg);
            }
            webSocket.request(1);
            return CompletableFuture.completedFuture(null);
        }

        @Override
        public CompletionStage<?> onClose(WebSocket webSocket, int statusCode, String reason) {
            approvedActiveSessionId = null;
            captureService.stopStreaming();
            inputController.disableControlAndReleaseKeys();
            if (statusCode == 4003) {
                state.set(ConnectionState.REVOKED);
                if (listener != null) listener.onRevoked();
            } else if (state.get() != ConnectionState.REVOKED && !stopRequested) {
                state.set(ConnectionState.DISCONNECTED);
            }
            if (authLatch != null) authLatch.countDown();
            return CompletableFuture.completedFuture(null);
        }

        @Override
        public void onError(WebSocket webSocket, Throwable error) {
            approvedActiveSessionId = null;
            captureService.stopStreaming();
            inputController.disableControlAndReleaseKeys();
            if (state.get() != ConnectionState.REVOKED && !stopRequested) {
                state.set(ConnectionState.DISCONNECTED);
            }
            if (authLatch != null) authLatch.countDown();
        }
    }

    private void handleServerMessage(String msg) {
        String type = extractField(msg, "type");
        if ("AUTH_OK".equals(type)) {
            state.set(ConnectionState.CONNECTED);
            lastAuthSucceeded = true;
            if (authLatch != null) authLatch.countDown();
        } else if ("REVOKED".equals(type)) {
            approvedActiveSessionId = null;
            captureService.stopStreaming();
            inputController.disableControlAndReleaseKeys();
            state.set(ConnectionState.REVOKED);
            lastAuthSucceeded = false;
            if (authLatch != null) authLatch.countDown();
            if (listener != null) listener.onRevoked();
        } else if ("AUTH_FAIL".equals(type)) {
            state.set(ConnectionState.DISCONNECTED);
            lastAuthSucceeded = false;
            if (authLatch != null) authLatch.countDown();
        } else if ("SESSION_REQUEST".equals(type)) {
            if (listener != null) {
                listener.onSessionRequest(extractField(msg, "sessionId"), extractField(msg, "supportUser"));
            }
        } else if ("SESSION_STATE".equals(type)) {
            String sid = extractField(msg, "sessionId");
            String st = extractField(msg, "state");
            if ("ACTIVE".equals(st)) {
                approvedActiveSessionId = sid;
            } else if (!"CONNECTING".equals(st)) {
                if (sid.equals(approvedActiveSessionId)) {
                    approvedActiveSessionId = null;
                    captureService.stopStreaming();
                    inputController.disableControlAndReleaseKeys();
                }
            }
            if (listener != null) {
                listener.onSessionState(sid, st);
            }
        } else if ("SESSION_DISCONNECT".equals(type)) {
            String sid = extractField(msg, "sessionId");
            if (sid.equals(approvedActiveSessionId) || captureService.isStreaming() || inputController.isControlActive()) {
                approvedActiveSessionId = null;
                captureService.stopStreaming();
                inputController.disableControlAndReleaseKeys();
            }
            if (listener != null) {
                listener.onSessionDisconnect(sid, extractField(msg, "reason"));
            }
        } else if ("STREAM_START".equals(type)) {
            String sid = extractField(msg, "sessionId");
            if (sid != null && sid.equals(approvedActiveSessionId)) {
                int mon = parseIntField(msg, "monitorIndex", 0);
                int fps = parseIntField(msg, "maxFps", ScreenCaptureService.DEFAULT_MAX_FPS);
                int q = parseIntField(msg, "quality", 55);
                captureService.startStreaming(sid, mon, fps, q / 100.0f);
            } else {
                sendStreamError(sid, "Cannot start stream: session is not ACTIVE");
            }
        } else if ("STREAM_STOP".equals(type)) {
            captureService.stopStreaming();
        } else if ("CONTROL_REQUEST".equals(type)) {
            // Consent must be granted by employee; never auto-enable control here
        } else if ("CONTROL_START".equals(type)) {
            String sid = extractField(msg, "sessionId");
            if (sid != null && sid.equals(approvedActiveSessionId)) {
                inputController.enableControl(sid);
            }
        } else if ("CONTROL_STOP".equals(type)) {
            inputController.disableControlAndReleaseKeys();
        } else if ("MOUSE_MOVE".equals(type)) {
            inputController.handleMouseMove(extractField(msg, "sessionId"),
                    parseDoubleField(msg, "x", -1), parseDoubleField(msg, "y", -1),
                    parseIntField(msg, "monitorIndex", 0));
        } else if ("MOUSE_CLICK".equals(type)) {
            inputController.handleMouseClick(extractField(msg, "sessionId"),
                    parseDoubleField(msg, "x", -1), parseDoubleField(msg, "y", -1),
                    extractField(msg, "button"), parseIntField(msg, "monitorIndex", 0));
        } else if ("MOUSE_SCROLL".equals(type)) {
            inputController.handleMouseScroll(extractField(msg, "sessionId"),
                    parseDoubleField(msg, "x", -1), parseDoubleField(msg, "y", -1),
                    parseIntField(msg, "wheelAmount", 0), parseIntField(msg, "monitorIndex", 0));
        } else if ("KEY_DOWN".equals(type)) {
            inputController.handleKeyDown(extractField(msg, "sessionId"), parseIntField(msg, "keyCode", -1));
        } else if ("KEY_UP".equals(type)) {
            inputController.handleKeyUp(extractField(msg, "sessionId"), parseIntField(msg, "keyCode", -1));
        } else if ("TEXT_INPUT".equals(type)) {
            inputController.handleTextInput(extractField(msg, "sessionId"), extractField(msg, "text"));
        }
        // Strictly ignore any unrecognized or non-lifecycle message types
    }

    private static double parseDoubleField(String json, String key, double def) {
        if (json == null) return def;
        String marker = "\"" + key + "\":";
        int idx = json.indexOf(marker);
        if (idx < 0) return def;
        int start = idx + marker.length();
        while (start < json.length() && Character.isWhitespace(json.charAt(start))) start++;
        int end = start;
        while (end < json.length() && (Character.isDigit(json.charAt(end)) || json.charAt(end) == '.' || json.charAt(end) == '-')) end++;
        try {
            return Double.parseDouble(json.substring(start, end));
        } catch (Exception e) {
            return def;
        }
    }

    private static int parseIntField(String json, String key, int def) {
        if (json == null) return def;
        String marker = "\"" + key + "\":";
        int idx = json.indexOf(marker);
        if (idx < 0) return def;
        int start = idx + marker.length();
        while (start < json.length() && Character.isWhitespace(json.charAt(start))) start++;
        int end = start;
        while (end < json.length() && (Character.isDigit(json.charAt(end)) || json.charAt(end) == '-')) end++;
        try {
            return Integer.parseInt(json.substring(start, end));
        } catch (Exception e) {
            return def;
        }
    }

    private static String extractField(String json, String key) {
        if (json == null) return "";
        String marker = "\"" + key + "\":\"";
        int idx = json.indexOf(marker);
        if (idx < 0) return "";
        int start = idx + marker.length();
        int end = json.indexOf("\"", start);
        return end > start ? json.substring(start, end) : "";
    }

    private static String esc(String s) {
        return s == null ? "" : s.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}
