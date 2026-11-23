import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;

import java.awt.Desktop;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.List;
import java.util.concurrent.*;

public class EnterpriseWebServer {
    public static final int HTTP_PORT = 8080;
    public static final int UDP_PORT = 8081;
    public static final int H2_CONSOLE_PORT = 8082;
    public static final String WEB_DIR = "web";
    public static final String STORAGE_DIR = "server_storage";

    static int ticketSequence = 100;
    static long totalPackets = 142;
    static long totalBytes = 54200;
    static int slaBreachesCount = 0;

    public static class ChatMessage {
        public String sender;
        public String role;
        public String text;
        public String time;

        public ChatMessage(String sender, String role, String text) {
            this.sender = sender;
            this.role = role;
            this.text = text;
            this.time = new java.text.SimpleDateFormat("HH:mm:ss").format(new Date());
        }
    }

    public static class FileMetadata {
        public String name;
        public long size;
        public String uploader;
        public String sha256;

        public FileMetadata(String name, long size, String uploader, String sha256) {
            this.name = name;
            this.size = size;
            this.uploader = uploader;
            this.sha256 = sha256;
        }
    }

    public static void main(String[] args) throws Exception {
        new File(STORAGE_DIR).mkdirs();

        // 1. تهيئة قاعدة بيانات H2
        DatabaseManager.initDatabase();

        // 2. تشغيل لوحة تحكم H2 Web Console على بورت 8082
        try {
            org.h2.tools.Server.createWebServer("-webPort", String.valueOf(H2_CONSOLE_PORT), "-webAllowOthers").start();
            System.out.println("  📊 H2 Database Web Console ACTIVE on http://localhost:" + H2_CONSOLE_PORT);
        } catch (Exception e) {
            System.out.println("  [Notice] H2 Web Console: " + e.getMessage());
        }

        // 3. إنشاء خادم HTTP
        HttpServer server = HttpServer.create(new InetSocketAddress(HTTP_PORT), 0);
        server.createContext("/", new StaticFileHandler());
        server.createContext("/api/login", new LoginHandler());
        server.createContext("/api/register", new RegisterHandler());
        server.createContext("/api/messages", new MessagesHandler());
        server.createContext("/api/tickets", new TicketsHandler());
        server.createContext("/api/tickets/claim", new TicketClaimHandler());
        server.createContext("/api/tickets/resolve", new TicketResolveHandler());
        server.createContext("/api/room_messages", new RoomMessagesHandler());
        server.createContext("/api/files", new FilesHandler());
        server.createContext("/api/files/upload", new FileUploadHandler());
        server.createContext("/api/files/download", new FileDownloadHandler());
        server.createContext("/api/metrics", new MetricsHandler());
        server.createContext("/api/audit/report", new AuditReportHandler());

        server.setExecutor(Executors.newCachedThreadPool());
        server.start();

        System.out.println("==================================================================");
        System.out.println("  🚀 OpsDesk Web Portal LIVE on http://localhost:" + HTTP_PORT);
        System.out.println("  ⚡ UDP Heartbeat & Ping Engine Active on Port " + UDP_PORT);
        System.out.println("  🗄️ H2 SQL Database Connected: jdbc:h2:./opsdesk_db");
        System.out.println("==================================================================");

        startUDPEngine();
        startSLAScheduler();

        openBrowserInWindows("http://localhost:" + HTTP_PORT);

        // إبقاء السيرفر قيد التشغيل باستمرار
        Thread.currentThread().join();
    }

    private static void openBrowserInWindows(String url) {
        try {
            Runtime.getRuntime().exec(new String[]{"cmd", "/c", "start", url});
        } catch (Exception e1) {
            try {
                if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
                    Desktop.getDesktop().browse(new URI(url));
                }
            } catch (Exception ignored) {}
        }
    }

    private static File resolveFile(String relativePath) {
        File f1 = new File(WEB_DIR, relativePath);
        if (f1.exists()) return f1;

        File f2 = new File("Helpdesk_Chat_Project/" + WEB_DIR, relativePath);
        if (f2.exists()) return f2;

        try {
            File codeDir = new File(EnterpriseWebServer.class.getProtectionDomain().getCodeSource().getLocation().toURI());
            File parent = codeDir.isDirectory() ? codeDir : codeDir.getParentFile();
            File f3 = new File(parent, WEB_DIR + "/" + relativePath);
            if (f3.exists()) return f3;
        } catch (Exception ignored) {}

        return f1;
    }

    private static void startUDPEngine() {
        new Thread(() -> {
            try (DatagramSocket udp = new DatagramSocket(UDP_PORT)) {
                byte[] buf = new byte[256];
                while (true) {
                    DatagramPacket p = new DatagramPacket(buf, buf.length);
                    udp.receive(p);
                    String msg = new String(p.getData(), 0, p.getLength()).trim();
                    totalPackets++;
                    totalBytes += p.getLength();

                    if (msg.startsWith("PING:")) {
                        byte[] resp = ("PONG:" + msg.substring(5)).getBytes(StandardCharsets.UTF_8);
                        udp.send(new DatagramPacket(resp, resp.length, p.getAddress(), p.getPort()));
                    }
                }
            } catch (Exception ignored) {}
        }).start();
    }

    private static void startSLAScheduler() {
        ScheduledExecutorService ses = Executors.newSingleThreadScheduledExecutor();
        ses.scheduleAtFixedRate(() -> {
            try {
                List<TicketModel> tickets = DatabaseManager.getAllTickets();
                for (TicketModel t : tickets) {
                    if (!"RESOLVED".equals(t.getStatus())) {
                        if (t.isSlaBreached() && !t.isEscalated()) {
                            t.setEscalated(true);
                            t.setStatus("BREACHED");
                            DatabaseManager.saveTicket(t);
                            slaBreachesCount++;
                            DatabaseManager.saveMessage("SLA_SYSTEM", "IT_Support",
                                    "🚨 [SLA BREACH ALERT] Ticket #" + t.getId() + " [" + t.getPriority() + "] EXCEEDED SLA deadline! Auto-escalated to Admin!",
                                    new java.text.SimpleDateFormat("HH:mm:ss").format(new Date()));
                        }
                    }
                }
            } catch (Exception ignored) {}
        }, 3, 3, TimeUnit.SECONDS);
    }

    // ==========================================
    // HTTP HANDLERS (معتمدة على قاعدة بيانات H2)
    // ==========================================

    static class StaticFileHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange ex) throws IOException {
            String path = ex.getRequestURI().getPath();
            if (path.equals("/") || path.isEmpty()) path = "/index.html";

            File file = resolveFile(path.substring(1));
            if (!file.exists()) {
                sendResponse(ex, 404, "text/plain", "File not found: " + path);
                return;
            }

            String mime = "text/html; charset=utf-8";
            if (path.endsWith(".css")) mime = "text/css";
            else if (path.endsWith(".js")) mime = "application/javascript";
            else if (path.endsWith(".png")) mime = "image/png";

            byte[] bytes = new byte[(int) file.length()];
            try (FileInputStream fis = new FileInputStream(file)) {
                fis.read(bytes);
            }
            sendResponse(ex, 200, mime, bytes);
        }
    }

    static class LoginHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange ex) throws IOException {
            if ("POST".equalsIgnoreCase(ex.getRequestMethod())) {
                String body = readBody(ex);
                Map<String, String> json = parseSimpleJson(body);
                String u = json.getOrDefault("username", "").trim();
                String p = json.getOrDefault("password", "").trim();

                totalPackets++;
                totalBytes += body.length();

                // استعلام H2 SQL للتحقق من بيانات الدخول
                String[] auth = DatabaseManager.authenticateUser(u, p);
                if (auth != null) {
                    sendJson(ex, 200, String.format("{\"status\":\"OK\",\"username\":\"%s\",\"role\":\"%s\"}", auth[0], auth[1]));
                } else {
                    sendJson(ex, 401, "{\"status\":\"FAIL\",\"message\":\"Invalid username or password!\"}");
                }
            }
        }
    }

    static class RegisterHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange ex) throws IOException {
            if ("POST".equalsIgnoreCase(ex.getRequestMethod())) {
                String body = readBody(ex);
                Map<String, String> json = parseSimpleJson(body);
                String u = json.getOrDefault("username", "").trim();
                String p = json.getOrDefault("password", "").trim();
                String r = json.getOrDefault("role", "Employee").trim();

                // حفظ المستخدم الجديد في H2 Database
                boolean ok = DatabaseManager.registerUser(u, p, r);
                if (ok) {
                    sendJson(ex, 200, "{\"status\":\"OK\",\"message\":\"Registered in H2 Database!\"}");
                } else {
                    sendJson(ex, 400, "{\"status\":\"FAIL\",\"message\":\"Username already exists!\"}");
                }
            }
        }
    }

    static class MessagesHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange ex) throws IOException {
            if ("GET".equalsIgnoreCase(ex.getRequestMethod())) {
                // جلب الرسائل من H2 Database
                List<ChatMessage> list = DatabaseManager.getAllMessages();
                StringBuilder sb = new StringBuilder("[");
                for (int i = 0; i < list.size(); i++) {
                    ChatMessage m = list.get(i);
                    sb.append(String.format("{\"sender\":\"%s\",\"role\":\"%s\",\"text\":\"%s\",\"time\":\"%s\"}",
                            escapeJson(m.sender), escapeJson(m.role), escapeJson(m.text), m.time));
                    if (i < list.size() - 1) sb.append(",");
                }
                sb.append("]");
                sendJson(ex, 200, sb.toString());
            } else if ("POST".equalsIgnoreCase(ex.getRequestMethod())) {
                String body = readBody(ex);
                Map<String, String> json = parseSimpleJson(body);
                String sender = json.getOrDefault("sender", "Anonymous");
                String role = json.getOrDefault("role", "Employee");
                String text = json.getOrDefault("text", "");
                String time = new java.text.SimpleDateFormat("HH:mm:ss").format(new Date());

                totalPackets++;
                totalBytes += text.length();

                // حفظ الرسالة في جدول messages في H2
                DatabaseManager.saveMessage(sender, role, text, time);
                sendJson(ex, 200, "{\"status\":\"OK\"}");
            }
        }
    }

    static class TicketsHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange ex) throws IOException {
            if ("GET".equalsIgnoreCase(ex.getRequestMethod())) {
                // قراءة التذاكر من جدول tickets في H2
                List<TicketModel> list = DatabaseManager.getAllTickets();
                StringBuilder sb = new StringBuilder("[");
                for (int i = 0; i < list.size(); i++) {
                    TicketModel t = list.get(i);
                    sb.append(String.format("{\"id\":%d,\"title\":\"%s\",\"creator\":\"%s\",\"assignedTo\":\"%s\",\"priority\":\"%s\",\"status\":\"%s\",\"remainingSeconds\":%d,\"isEscalated\":%b}",
                            t.getId(), escapeJson(t.getTitle()), escapeJson(t.getCreator()), escapeJson(t.getAssignedTo()),
                            t.getPriority(), t.getStatus(), t.getRemainingSlaSeconds(), t.isEscalated()));
                    if (i < list.size() - 1) sb.append(",");
                }
                sb.append("]");
                sendJson(ex, 200, sb.toString());
            } else if ("POST".equalsIgnoreCase(ex.getRequestMethod())) {
                String body = readBody(ex);
                Map<String, String> json = parseSimpleJson(body);
                String title = json.getOrDefault("title", "New Incident");
                String priority = json.getOrDefault("priority", "MEDIUM");
                String creator = json.getOrDefault("creator", "Employee");

                int nextId = (int) (System.currentTimeMillis() % 100000);
                TicketModel tm = new TicketModel(nextId, title, creator, priority);

                // حفظ التذكرة في H2 Database
                DatabaseManager.saveTicket(tm);

                DatabaseManager.saveMessage("TICKET_DESK", "IT_Support",
                        "📢 [NEW TICKET #" + nextId + "] " + priority + " Priority: " + title + " (By: " + creator + ")",
                        new java.text.SimpleDateFormat("HH:mm:ss").format(new Date()));

                sendJson(ex, 200, "{\"status\":\"OK\",\"id\":" + nextId + "}");
            }
        }
    }

    static class TicketClaimHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange ex) throws IOException {
            if ("POST".equalsIgnoreCase(ex.getRequestMethod())) {
                Map<String, String> json = parseSimpleJson(readBody(ex));
                int id = Integer.parseInt(json.getOrDefault("id", "0"));
                String eng = json.getOrDefault("engineer", "Support");

                List<TicketModel> tickets = DatabaseManager.getAllTickets();
                for (TicketModel tm : tickets) {
                    if (tm.getId() == id) {
                        tm.setAssignedTo(eng);
                        tm.setStatus("IN_PROGRESS");
                        DatabaseManager.saveTicket(tm);
                        DatabaseManager.saveMessage("TICKET_DESK", "IT_Support",
                                "⚡ Ticket #" + id + " has been CLAIMED by engineer: " + eng,
                                new java.text.SimpleDateFormat("HH:mm:ss").format(new Date()));
                        break;
                    }
                }
                sendJson(ex, 200, "{\"status\":\"OK\"}");
            }
        }
    }

    static class TicketResolveHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange ex) throws IOException {
            if ("POST".equalsIgnoreCase(ex.getRequestMethod())) {
                Map<String, String> json = parseSimpleJson(readBody(ex));
                int id = Integer.parseInt(json.getOrDefault("id", "0"));
                String eng = json.getOrDefault("engineer", "Support");

                List<TicketModel> tickets = DatabaseManager.getAllTickets();
                for (TicketModel tm : tickets) {
                    if (tm.getId() == id) {
                        tm.setStatus("RESOLVED");
                        DatabaseManager.saveTicket(tm);
                        DatabaseManager.saveMessage("TICKET_DESK", "IT_Support",
                                "✅ Ticket #" + id + " is now RESOLVED by: " + eng,
                                new java.text.SimpleDateFormat("HH:mm:ss").format(new Date()));
                        break;
                    }
                }
                sendJson(ex, 200, "{\"status\":\"OK\"}");
            }
        }
    }

    static class RoomMessagesHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange ex) throws IOException {
            if ("GET".equalsIgnoreCase(ex.getRequestMethod())) {
                String query = ex.getRequestURI().getQuery();
                int tId = query != null && query.contains("ticketId=") ? Integer.parseInt(query.split("ticketId=")[1].split("&")[0]) : 0;
                List<ChatMessage> msgs = DatabaseManager.getRoomMessages(tId);

                StringBuilder sb = new StringBuilder("[");
                for (int i = 0; i < msgs.size(); i++) {
                    ChatMessage m = msgs.get(i);
                    sb.append(String.format("{\"sender\":\"%s\",\"text\":\"%s\",\"time\":\"%s\"}",
                            escapeJson(m.sender), escapeJson(m.text), m.time));
                    if (i < msgs.size() - 1) sb.append(",");
                }
                sb.append("]");
                sendJson(ex, 200, sb.toString());
            } else if ("POST".equalsIgnoreCase(ex.getRequestMethod())) {
                Map<String, String> json = parseSimpleJson(readBody(ex));
                int tId = Integer.parseInt(json.getOrDefault("ticketId", "0"));
                String sender = json.getOrDefault("sender", "User");
                String text = json.getOrDefault("text", "");
                String time = new java.text.SimpleDateFormat("HH:mm:ss").format(new Date());

                DatabaseManager.saveRoomMessage(tId, sender, text, time);
                sendJson(ex, 200, "{\"status\":\"OK\"}");
            }
        }
    }

    static class FilesHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange ex) throws IOException {
            List<FileMetadata> list = DatabaseManager.getAllFiles();
            StringBuilder sb = new StringBuilder("[");
            for (int i = 0; i < list.size(); i++) {
                FileMetadata f = list.get(i);
                sb.append(String.format("{\"name\":\"%s\",\"size\":%d,\"uploader\":\"%s\",\"sha256\":\"%s\"}",
                        escapeJson(f.name), f.size, escapeJson(f.uploader), f.sha256));
                if (i < list.size() - 1) sb.append(",");
            }
            sb.append("]");
            sendJson(ex, 200, sb.toString());
        }
    }

    static class FileUploadHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange ex) throws IOException {
            if ("POST".equalsIgnoreCase(ex.getRequestMethod())) {
                InputStream is = ex.getRequestBody();
                ByteArrayOutputStream buffer = new ByteArrayOutputStream();
                byte[] temp = new byte[4096];
                int read;
                while ((read = is.read(temp)) != -1) buffer.write(temp, 0, read);
                byte[] raw = buffer.toByteArray();

                String fileName = "attachment_" + System.currentTimeMillis() + ".dat";
                File dest = new File(STORAGE_DIR, fileName);
                try (FileOutputStream fos = new FileOutputStream(dest)) {
                    fos.write(raw);
                }

                String hash = CryptoUtils.computeSHA256(raw);
                DatabaseManager.saveFile(fileName, raw.length, "Uploader", hash);
                DatabaseManager.saveMessage("FILE_VAULT", "System",
                        "📁 New Attachment Uploaded: " + fileName + " (" + raw.length + " bytes) [SHA-256: " + hash.substring(0, 12) + "...]",
                        new java.text.SimpleDateFormat("HH:mm:ss").format(new Date()));

                sendJson(ex, 200, "{\"status\":\"OK\",\"fileName\":\"" + fileName + "\"}");
            }
        }
    }

    static class FileDownloadHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange ex) throws IOException {
            String query = ex.getRequestURI().getQuery();
            String fileName = query != null && query.contains("name=") ? URLDecoder.decode(query.split("name=")[1].split("&")[0], StandardCharsets.UTF_8) : "";
            File f = new File(STORAGE_DIR, fileName);
            if (f.exists()) {
                ex.getResponseHeaders().set("Content-Disposition", "attachment; filename=\"" + fileName + "\"");
                byte[] data = new byte[(int) f.length()];
                try (FileInputStream fis = new FileInputStream(f)) {
                    fis.read(data);
                }
                sendResponse(ex, 200, "application/octet-stream", data);
            } else {
                sendResponse(ex, 404, "text/plain", "File not found");
            }
        }
    }

    static class MetricsHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange ex) throws IOException {
            totalPackets += 2;
            totalBytes += 80;
            String json = String.format("{\"packets\":%d,\"bandwidthKb\":%.2f,\"slaBreaches\":%d,\"activeUsers\":%d}",
                    totalPackets, (totalBytes / 1024.0), slaBreachesCount, 3);
            sendJson(ex, 200, json);
        }
    }

    static class AuditReportHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange ex) throws IOException {
            StringBuilder sb = new StringBuilder();
            sb.append("========================================================================\n");
            sb.append("       OPSDESK IT OPERATIONS - H2 DATABASE AUDIT LOG                    \n");
            sb.append("========================================================================\n");
            sb.append("Generated at: ").append(new Date()).append("\n");
            sb.append("Database URL: jdbc:h2:./opsdesk_db\n");
            sb.append("H2 Console Web URL: http://localhost:8082\n\n");
            sb.append("--- TICKET DESK SUMMARY (FROM H2 RELATIONAL DATABASE) ---\n");
            List<TicketModel> tickets = DatabaseManager.getAllTickets();
            for (TicketModel t : tickets) {
                sb.append(String.format("Ticket #%d [%s] - %s | Status: %s | Creator: %s | Assigned: %s | Remaining SLA: %ds\n",
                        t.getId(), t.getPriority(), t.getTitle(), t.getStatus(), t.getCreator(), t.getAssignedTo(), t.getRemainingSlaSeconds()));
            }

            byte[] data = sb.toString().getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().set("Content-Disposition", "attachment; filename=\"h2_audit_report.txt\"");
            sendResponse(ex, 200, "text/plain; charset=utf-8", data);
        }
    }

    // ==========================================
    // HELPERS
    // ==========================================

    private static String readBody(HttpExchange ex) throws IOException {
        try (BufferedReader br = new BufferedReader(new InputStreamReader(ex.getRequestBody(), StandardCharsets.UTF_8))) {
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) sb.append(line);
            return sb.toString();
        }
    }

    private static Map<String, String> parseSimpleJson(String json) {
        Map<String, String> map = new HashMap<>();
        if (json == null) return map;
        String clean = json.replace("{", "").replace("}", "").trim();
        String[] pairs = clean.split(",");
        for (String pair : pairs) {
            String[] kv = pair.split(":", 2);
            if (kv.length == 2) {
                String k = kv[0].replace("\"", "").trim();
                String v = kv[1].replace("\"", "").trim();
                map.put(k, v);
            }
        }
        return map;
    }

    private static void sendJson(HttpExchange ex, int code, String json) throws IOException {
        sendResponse(ex, code, "application/json; charset=utf-8", json.getBytes(StandardCharsets.UTF_8));
    }

    private static void sendResponse(HttpExchange ex, int code, String contentType, String content) throws IOException {
        sendResponse(ex, code, contentType, content.getBytes(StandardCharsets.UTF_8));
    }

    private static void sendResponse(HttpExchange ex, int code, String contentType, byte[] data) throws IOException {
        ex.getResponseHeaders().set("Content-Type", contentType);
        ex.getResponseHeaders().set("Access-Control-Allow-Origin", "*");
        ex.sendResponseHeaders(code, data.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(data);
        }
    }

    private static String escapeJson(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", " ").replace("\r", "");
    }
}
