import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLServerSocketFactory;
import java.io.*;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Dedicated RFC 6455 WebSocket-over-TLS (wss://) server for RemoteAgent connections.
 *
 * Uses only Java 21 standard library primitives (SSLServerSocket + RFC 6455 handshake/framing).
 * Plaintext ServerSocket is permitted ONLY when explicitly created in dev-only insecure mode.
 */
public class RemoteRelayServer {
    private static final String WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    public static final int MAX_CONTROL_FRAME_BYTES = 64 * 1024;
    public static final int MAX_STREAM_FRAME_BYTES = 1_500_000; // 1.5 MB cap for Base64 JPEG frame JSON
    public static final int MAX_FRAMES_PER_SECOND = 30;

    private final ServerSocket serverSocket;
    private final RemoteSupportManager supportManager;
    private final ExecutorService executor = Executors.newCachedThreadPool();
    private final ConcurrentHashMap<String, AgentConnection> connectedAgents = new ConcurrentHashMap<>();
    private volatile boolean running = false;

    public RemoteRelayServer(int port, SSLContext sslContext, RemoteSupportManager supportManager) throws IOException {
        this.supportManager = supportManager;
        if (sslContext != null) {
            SSLServerSocketFactory ssf = sslContext.getServerSocketFactory();
            SSLServerSocket sslServer = (SSLServerSocket) ssf.createServerSocket();
            sslServer.setEnabledProtocols(new String[]{"TLSv1.3", "TLSv1.2"});
            sslServer.bind(new InetSocketAddress(port));
            this.serverSocket = sslServer;
        } else {
            this.serverSocket = new ServerSocket(port);
        }
        this.supportManager.setRelayServer(this);
    }

    public int getPort() {
        return serverSocket.getLocalPort();
    }

    public boolean isTlsEnabled() {
        return serverSocket instanceof SSLServerSocket;
    }

    public void start() {
        running = true;
        Thread acceptThread = new Thread(() -> {
            while (running && !serverSocket.isClosed()) {
                try {
                    Socket sock = serverSocket.accept();
                    executor.submit(() -> handleAgentSocket(sock));
                } catch (IOException e) {
                    if (running) {
                        System.err.println("[RemoteRelayServer] Accept error: " + e.getMessage());
                    }
                }
            }
        }, "RemoteRelay-Accept");
        acceptThread.setDaemon(true);
        acceptThread.start();
    }

    public void stop() {
        running = false;
        for (AgentConnection conn : connectedAgents.values()) {
            conn.closeQuietly(1001, "Server shutdown");
        }
        connectedAgents.clear();
        try {
            serverSocket.close();
        } catch (IOException ignored) {}
        executor.shutdown();
        try {
            if (!executor.awaitTermination(2, java.util.concurrent.TimeUnit.SECONDS)) {
                executor.shutdownNow();
            }
        } catch (InterruptedException ie) {
            executor.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }

    public boolean isAgentConnected(String deviceId) {
        AgentConnection conn = connectedAgents.get(deviceId);
        return conn != null && conn.isOpen();
    }

    public boolean sendControlToAgent(String deviceId, String jsonPayload) {
        AgentConnection conn = connectedAgents.get(deviceId);
        if (conn == null || !conn.isOpen()) return false;
        return conn.sendText(jsonPayload);
    }

    public void revokeAndDisconnectAgent(String deviceId) {
        AgentConnection conn = connectedAgents.remove(deviceId);
        if (conn != null) {
            conn.sendText("{\"type\":\"REVOKED\",\"message\":\"Device revoked\"}");
            conn.closeQuietly(4003, "Revoked");
        }
    }

    private void handleAgentSocket(Socket sock) {
        String authenticatedDeviceId = null;
        AgentConnection conn = null;
        try {
            sock.setSoTimeout(30_000);
            InputStream rawIn = sock.getInputStream();
            OutputStream rawOut = sock.getOutputStream();

            if (!performWebSocketHandshake(rawIn, rawOut)) {
                sock.close();
                return;
            }

            conn = new AgentConnection(sock, rawIn, rawOut);

            // First WebSocket frame MUST be AUTH
            String firstFrame = conn.readTextFrame();
            if (firstFrame == null) {
                conn.closeQuietly(4001, "Missing AUTH");
                return;
            }
            Map<String, String> authJson = EnterpriseWebServer.parseSimpleJson(firstFrame);
            if (!"AUTH".equals(authJson.get("type"))) {
                conn.closeQuietly(4001, "Expected AUTH");
                return;
            }

            String deviceId = authJson.getOrDefault("deviceId", "").trim();
            String agentToken = authJson.getOrDefault("agentToken", "").trim();
            String authResult = supportManager.authenticateAgent(deviceId, agentToken);

            if ("REVOKED".equals(authResult)) {
                conn.sendText("{\"type\":\"REVOKED\",\"message\":\"Device revoked\"}");
                conn.closeQuietly(4003, "Revoked");
                return;
            }
            if (!"OK".equals(authResult)) {
                conn.sendText("{\"type\":\"AUTH_FAIL\",\"message\":\"Invalid agent credentials\"}");
                conn.closeQuietly(4001, "Unauthorized");
                return;
            }

            authenticatedDeviceId = deviceId;
            AgentConnection previous = connectedAgents.put(deviceId, conn);
            if (previous != null && previous != conn) {
                previous.closeQuietly(1000, "Superseded");
            }

            conn.sendText("{\"type\":\"AUTH_OK\",\"deviceId\":\"" + deviceId + "\"}");
            sock.setSoTimeout(60_000);

            String frame;
            long windowStartMs = System.currentTimeMillis();
            int framesInWindow = 0;

            while (running && (frame = conn.readTextFrame()) != null) {
                long now = System.currentTimeMillis();
                if (now - windowStartMs >= 1000L) {
                    windowStartMs = now;
                    framesInWindow = 0;
                }
                framesInWindow++;
                if (framesInWindow > MAX_FRAMES_PER_SECOND) {
                    conn.sendText("{\"type\":\"STREAM_ERROR\",\"message\":\"Rate limit exceeded\"}");
                    continue;
                }

                Map<String, String> msg = EnterpriseWebServer.parseSimpleJson(frame);
                String type = msg.getOrDefault("type", "");
                if ("HEARTBEAT".equals(type)) {
                    DatabaseManager.updateRemoteDeviceStatus(authenticatedDeviceId, "ONLINE", now);
                    conn.sendText("{\"type\":\"HEARTBEAT_ACK\"}");
                } else if ("SCREEN_FRAME".equals(type)) {
                    String sid = msg.getOrDefault("sessionId", "");
                    String data = msg.getOrDefault("data", "");
                    int monitorIdx = parseIntSafe(msg.get("monitorIndex"), 0);
                    int monitorCount = parseIntSafe(msg.get("monitorCount"), 1);
                    int width = parseIntSafe(msg.get("width"), 0);
                    int height = parseIntSafe(msg.get("height"), 0);
                    long seq = parseLongSafe(msg.get("seq"), 0L);

                    String err = supportManager.acceptScreenFrame(authenticatedDeviceId, sid, monitorIdx, monitorCount, width, height, seq, data);
                    if (err != null) {
                        conn.sendText("{\"type\":\"STREAM_ERROR\",\"sessionId\":\"" + sid + "\",\"message\":\"" + err + "\"}");
                        if (err.contains("not active") || err.contains("expired") || err.contains("revoked")) {
                            conn.sendText("{\"type\":\"STREAM_STOP\",\"sessionId\":\"" + sid + "\"}");
                        }
                    }
                } else if ("STREAM_STATUS".equals(type)) {
                    String sid = msg.getOrDefault("sessionId", "");
                    String st = msg.getOrDefault("status", "");
                    int monitorCount = parseIntSafe(msg.get("monitorCount"), 1);
                    supportManager.updateStreamStatus(authenticatedDeviceId, sid, st, monitorCount);
                } else if ("STREAM_ERROR".equals(type)) {
                    String sid = msg.getOrDefault("sessionId", "");
                    String errMsg = msg.getOrDefault("message", "Stream error");
                    supportManager.recordStreamError(authenticatedDeviceId, sid, errMsg);
                } else if ("SESSION_DISCONNECT".equals(type)) {
                    String sid = msg.getOrDefault("sessionId", "");
                    Map<String, Object> dev = DatabaseManager.getRemoteDevice(authenticatedDeviceId);
                    String owner = dev != null ? (String) dev.get("ownerUsername") : "agent";
                    supportManager.disconnectSession(owner, "Employee", sid);
                } else {
                    conn.sendText("{\"type\":\"STREAM_ERROR\",\"message\":\"Unauthorized message type\"}");
                }
            }
        } catch (Exception ignored) {
        } finally {
            if (authenticatedDeviceId != null && connectedAgents.remove(authenticatedDeviceId, conn)) {
                supportManager.onAgentDisconnected(authenticatedDeviceId);
            }
            try { sock.close(); } catch (IOException ignored) {}
        }
    }

    private static int parseIntSafe(String s, int def) {
        try { return s == null ? def : Integer.parseInt(s.trim()); } catch (Exception e) { return def; }
    }

    private static long parseLongSafe(String s, long def) {
        try { return s == null ? def : Long.parseLong(s.trim()); } catch (Exception e) { return def; }
    }

    private static boolean performWebSocketHandshake(InputStream in, OutputStream out) throws IOException {
        BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.US_ASCII));
        String requestLine = reader.readLine();
        if (requestLine == null || !requestLine.startsWith("GET ")) {
            sendBadHandshake(out);
            return false;
        }

        String wsKey = null;
        String upgrade = null;
        String connection = null;
        String version = null;
        String line;
        while ((line = reader.readLine()) != null && !line.isEmpty()) {
            int colon = line.indexOf(':');
            if (colon > 0) {
                String name = line.substring(0, colon).trim();
                String val = line.substring(colon + 1).trim();
                if ("Sec-WebSocket-Key".equalsIgnoreCase(name)) wsKey = val;
                else if ("Upgrade".equalsIgnoreCase(name)) upgrade = val;
                else if ("Connection".equalsIgnoreCase(name)) connection = val;
                else if ("Sec-WebSocket-Version".equalsIgnoreCase(name)) version = val;
            }
        }
        boolean validUpgrade = "websocket".equalsIgnoreCase(upgrade);
        boolean validConnection = connection != null && connection.toLowerCase().contains("upgrade");
        boolean validVersion = "13".equals(version);
        if (!validUpgrade || !validConnection || !validVersion || wsKey == null || wsKey.isEmpty()) {
            sendBadHandshake(out);
            return false;
        }

        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            byte[] digest = sha1.digest((wsKey + WS_GUID).getBytes(StandardCharsets.US_ASCII));
            String acceptKey = Base64.getEncoder().encodeToString(digest);
            String response = "HTTP/1.1 101 Switching Protocols\r\n"
                    + "Upgrade: websocket\r\n"
                    + "Connection: Upgrade\r\n"
                    + "Sec-WebSocket-Accept: " + acceptKey + "\r\n\r\n";
            out.write(response.getBytes(StandardCharsets.US_ASCII));
            out.flush();
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    private static void sendBadHandshake(OutputStream out) throws IOException {
        out.write("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
        out.flush();
    }

    private static final class AgentConnection {
        private final Socket sock;
        private final InputStream in;
        private final OutputStream out;
        private final Object writeLock = new Object();

        AgentConnection(Socket sock, InputStream in, OutputStream out) {
            this.sock = sock;
            this.in = in;
            this.out = out;
        }

        boolean isOpen() {
            return !sock.isClosed() && sock.isConnected();
        }

        boolean sendText(String text) {
            byte[] payload = text.getBytes(StandardCharsets.UTF_8);
            return sendFrame(0x81, payload);
        }

        private boolean sendFrame(int firstByte, byte[] payload) {
            synchronized (writeLock) {
                try {
                    ByteArrayOutputStream baos = new ByteArrayOutputStream();
                    baos.write(firstByte);
                    if (payload.length <= 125) {
                        baos.write(payload.length);
                    } else if (payload.length <= 65535) {
                        baos.write(126);
                        baos.write((payload.length >> 8) & 0xFF);
                        baos.write(payload.length & 0xFF);
                    } else {
                        baos.write(127);
                        long len = payload.length;
                        for (int i = 7; i >= 0; i--) {
                            baos.write((int) ((len >> (8 * i)) & 0xFF));
                        }
                    }
                    baos.write(payload);
                    out.write(baos.toByteArray());
                    out.flush();
                    return true;
                } catch (IOException e) {
                    return false;
                }
            }
        }

        String readTextFrame() throws IOException {
            ByteArrayOutputStream fragmentBuf = null;
            while (true) {
                int b1 = in.read();
                if (b1 == -1) return null;
                int b2 = in.read();
                if (b2 == -1) return null;

                boolean fin = (b1 & 0x80) != 0;
                int opcode = b1 & 0x0F;
                boolean masked = (b2 & 0x80) != 0;
                if (!masked) {
                    // RFC 6455 Section 5.1: client-to-server frames MUST be masked
                    closeQuietly(1002, "Protocol error: unmasked client frame");
                    throw new IOException("Unmasked client frame");
                }

                long len = b2 & 0x7F;
                if (len == 126) {
                    len = ((in.read() & 0xFF) << 8) | (in.read() & 0xFF);
                } else if (len == 127) {
                    len = 0;
                    for (int i = 0; i < 8; i++) {
                        len = (len << 8) | (in.read() & 0xFF);
                    }
                }
                if (len < 0 || len > MAX_STREAM_FRAME_BYTES) {
                    closeQuietly(1009, "Message too big");
                    throw new IOException("Frame exceeds MAX_STREAM_FRAME_BYTES");
                }

                byte[] mask = new byte[4];
                readFully(in, mask);
                byte[] payload = new byte[(int) len];
                readFully(in, payload);
                for (int i = 0; i < payload.length; i++) {
                    payload[i] = (byte) (payload[i] ^ mask[i % 4]);
                }

                if (opcode == 0x8) { // Close
                    return null;
                } else if (opcode == 0x9) { // Ping -> Pong
                    sendFrame(0x8A, payload);
                } else if (opcode == 0xA) { // Pong -> ignore
                    continue;
                } else if (opcode == 0x1 || opcode == 0x0) { // Text or Continuation
                    if (opcode == 0x1 && fin && fragmentBuf == null) {
                        return new String(payload, StandardCharsets.UTF_8);
                    }
                    if (opcode == 0x1 && !fin) {
                        fragmentBuf = new ByteArrayOutputStream();
                    }
                    if (fragmentBuf == null) {
                        closeQuietly(1002, "Unexpected continuation frame");
                        throw new IOException("Unexpected continuation frame");
                    }
                    if (fragmentBuf.size() + payload.length > MAX_STREAM_FRAME_BYTES) {
                        closeQuietly(1009, "Fragmented message too big");
                        throw new IOException("Fragmented message exceeds limit");
                    }
                    fragmentBuf.write(payload);
                    if (fin) {
                        return new String(fragmentBuf.toByteArray(), StandardCharsets.UTF_8);
                    }
                } else {
                    closeQuietly(1003, "Unsupported opcode");
                    throw new IOException("Unsupported WebSocket opcode: " + opcode);
                }
            }
        }

        private static void readFully(InputStream in, byte[] buf) throws IOException {
            int off = 0;
            while (off < buf.length) {
                int r = in.read(buf, off, buf.length - off);
                if (r == -1) throw new EOFException();
                off += r;
            }
        }

        void closeQuietly(int code, String reason) {
            try {
                byte[] rBytes = reason.getBytes(StandardCharsets.UTF_8);
                byte[] closePayload = new byte[2 + rBytes.length];
                closePayload[0] = (byte) ((code >> 8) & 0xFF);
                closePayload[1] = (byte) (code & 0xFF);
                System.arraycopy(rBytes, 0, closePayload, 2, rBytes.length);
                sendFrame(0x88, closePayload);
            } catch (Exception ignored) {}
            try { sock.close(); } catch (IOException ignored) {}
        }
    }
}
