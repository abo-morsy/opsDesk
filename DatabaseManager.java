import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.*;
import java.util.*;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * مدير قاعدة بيانات H2 المدمجة (H2 Relational Database Manager)
 * ينشئ الجداول ويدير استعلامات SQL القياسية لجميع عناصر النظام
 */
public class DatabaseManager {
    static {
        try {
            Class.forName("org.h2.Driver");
        } catch (Exception e) {
            System.err.println("Notice: H2 Driver registration: " + e.getMessage());
        }
    }

    private static final String DEFAULT_DB_URL = "jdbc:h2:./opsdesk_db;AUTO_SERVER=TRUE";

    public static String getDbUrl() {
        return System.getProperty("opsdesk.db.url", DEFAULT_DB_URL);
    }

    private static String getDbUser() {
        String prop = System.getProperty("opsdesk.db.user");
        if (prop != null && !prop.isBlank()) return prop.trim();
        String env = System.getenv("OPSDESK_DB_USER");
        if (env != null && !env.isBlank()) return env.trim();
        return "sa";
    }

    private static String getDbPassword() {
        String prop = System.getProperty("opsdesk.db.pass");
        if (prop != null) return prop;
        String env = System.getenv("OPSDESK_DB_PASS");
        if (env != null) return env;
        return "";
    }

    public static Connection getConnection() throws SQLException {
        return DriverManager.getConnection(getDbUrl(), getDbUser(), getDbPassword());
    }

    public static void initDatabase() {
        try (Connection conn = getConnection(); Statement stmt = conn.createStatement()) {
            // 1. جدول المستخدمين (Users Table)
            stmt.execute("CREATE TABLE IF NOT EXISTS users (" +
                    "id INT AUTO_INCREMENT PRIMARY KEY, " +
                    "username VARCHAR(50) UNIQUE NOT NULL, " +
                    "password VARCHAR(255) NOT NULL, " +
                    "role VARCHAR(30) NOT NULL)");

            // 2. جدول التذاكر وإدارة الـ SLA (Tickets Table)
            stmt.execute("CREATE TABLE IF NOT EXISTS tickets (" +
                    "id INT PRIMARY KEY, " +
                    "title VARCHAR(255) NOT NULL, " +
                    "creator VARCHAR(50) NOT NULL, " +
                    "assigned_to VARCHAR(50) DEFAULT 'Unassigned', " +
                    "priority VARCHAR(20) NOT NULL, " +
                    "status VARCHAR(20) NOT NULL, " +
                    "created_at BIGINT NOT NULL, " +
                    "sla_duration BIGINT NOT NULL, " +
                    "is_escalated BOOLEAN DEFAULT FALSE)");

            // 3. جدول الشات العام (General Messages Table)
            stmt.execute("CREATE TABLE IF NOT EXISTS messages (" +
                    "id INT AUTO_INCREMENT PRIMARY KEY, " +
                    "sender VARCHAR(50) NOT NULL, " +
                    "role VARCHAR(30) NOT NULL, " +
                    "text CLOB NOT NULL, " +
                    "created_time VARCHAR(20) NOT NULL)");

            // 4. جدول مرفقات الملفات والهاش (Files Table)
            stmt.execute("CREATE TABLE IF NOT EXISTS files (" +
                    "id INT AUTO_INCREMENT PRIMARY KEY, " +
                    "name VARCHAR(255) NOT NULL, " +
                    "size BIGINT NOT NULL, " +
                    "uploader VARCHAR(50) NOT NULL, " +
                    "sha256 VARCHAR(64) NOT NULL)");

            // 5. جدول الغرف الخاصة بالتذاكر (Private Room Messages)
            stmt.execute("CREATE TABLE IF NOT EXISTS room_messages (" +
                    "id INT AUTO_INCREMENT PRIMARY KEY, " +
                    "ticket_id INT NOT NULL, " +
                    "sender VARCHAR(50) NOT NULL, " +
                    "text CLOB NOT NULL, " +
                    "created_time VARCHAR(20) NOT NULL)");

            // 6. جدول أجهزة الدعم عن بعد (Remote Devices)
            stmt.execute("CREATE TABLE IF NOT EXISTS remote_devices (" +
                    "device_id VARCHAR(64) PRIMARY KEY, " +
                    "device_name VARCHAR(120) NOT NULL, " +
                    "owner_username VARCHAR(50) NOT NULL, " +
                    "agent_token_hash VARCHAR(64) NOT NULL, " +
                    "agent_version VARCHAR(32) NOT NULL, " +
                    "registered_at BIGINT NOT NULL, " +
                    "last_seen_at BIGINT NOT NULL, " +
                    "connection_status VARCHAR(20) NOT NULL, " +
                    "is_revoked BOOLEAN DEFAULT FALSE)");

            // 7. جدول جلسات الدعم عن بعد (Remote Support Sessions)
            stmt.execute("CREATE TABLE IF NOT EXISTS remote_sessions (" +
                    "session_id VARCHAR(64) PRIMARY KEY, " +
                    "device_id VARCHAR(64) NOT NULL, " +
                    "owner_username VARCHAR(50) NOT NULL, " +
                    "support_username VARCHAR(50) NOT NULL, " +
                    "state VARCHAR(30) NOT NULL, " +
                    "created_at BIGINT NOT NULL, " +
                    "expires_at BIGINT NOT NULL, " +
                    "updated_at BIGINT NOT NULL, " +
                    "end_reason VARCHAR(120), " +
                    "ticket_id INT DEFAULT 0)");
            stmt.execute("ALTER TABLE remote_sessions ADD COLUMN IF NOT EXISTS ticket_id INT DEFAULT 0");

            // 8. جدول سجل تدقيق الدعم عن بعد (Remote Audit Events)
            stmt.execute("CREATE TABLE IF NOT EXISTS remote_audit_events (" +
                    "id INT AUTO_INCREMENT PRIMARY KEY, " +
                    "event_type VARCHAR(40) NOT NULL, " +
                    "actor_username VARCHAR(50), " +
                    "device_id VARCHAR(64), " +
                    "session_id VARCHAR(64), " +
                    "details VARCHAR(255), " +
                    "created_at BIGINT NOT NULL)");

            System.out.println("✅ H2 Relational Database initialized. Tables verified.");

            // زرع بيانات افتراضية إذا كانت الجداول فارغة
            seedDefaultData(conn);

            // ترقية كلمات المرور النصية القديمة إلى تجزئة PBKDF2-HMAC-SHA256 مع Salt
            migrateLegacyPasswords(conn);

            // Clean up any stale ONLINE/ACTIVE remote state left behind by an unexpected server shutdown
            resetStaleRemoteStatesOnStartup(conn);

        } catch (Exception e) {
            System.err.println("Database Init Error: " + e.getMessage());
        }
    }

    private static void seedDefaultData(Connection conn) throws SQLException {
        // فحص جدول المستخدمين
        try (Statement s = conn.createStatement();
             ResultSet rs = s.executeQuery("SELECT COUNT(*) FROM users")) {
            if (rs.next() && rs.getInt(1) == 0) {
                try (PreparedStatement ps = conn.prepareStatement("INSERT INTO users (username, password, role) VALUES (?, ?, ?)")) {
                    ps.setString(1, "admin"); ps.setString(2, CryptoUtils.hashPassword("123")); ps.setString(3, "IT_Support"); ps.executeUpdate();
                    ps.setString(1, "tech_lead"); ps.setString(2, CryptoUtils.hashPassword("123")); ps.setString(3, "IT_Support"); ps.executeUpdate();
                    ps.setString(1, "user_1"); ps.setString(2, CryptoUtils.hashPassword("123")); ps.setString(3, "Employee"); ps.executeUpdate();
                }
                System.out.println("🌱 Seeded initial accounts in H2 DB (PBKDF2 hashed).");
            }
        }

        // فحص جدول التذاكر
        try (Statement s = conn.createStatement();
             ResultSet rs = s.executeQuery("SELECT COUNT(*) FROM tickets")) {
            if (rs.next() && rs.getInt(1) == 0) {
                saveTicket(new TicketModel(101, "Core Router Latency Spike in Data Center", "user_1", "CRITICAL"));
                TicketModel t2 = new TicketModel(102, "ERP Billing module access permission request", "user_1", "MEDIUM");
                t2.setAssignedTo("admin");
                t2.setStatus("IN_PROGRESS");
                saveTicket(t2);
            }
        }
    }

    /**
     * Migrates any legacy plaintext user passwords in the users table to salted PBKDF2 hashes.
     */
    public static int migrateLegacyPasswords(Connection conn) throws SQLException {
        int migrated = 0;
        String selectSql = "SELECT id, password FROM users";
        String updateSql = "UPDATE users SET password = ? WHERE id = ?";
        try (Statement s = conn.createStatement();
             ResultSet rs = s.executeQuery(selectSql);
             PreparedStatement updatePs = conn.prepareStatement(updateSql)) {
            while (rs.next()) {
                int id = rs.getInt("id");
                String stored = rs.getString("password");
                if (stored != null && !stored.isEmpty() && !CryptoUtils.isPasswordHashed(stored)) {
                    updatePs.setString(1, CryptoUtils.hashPassword(stored));
                    updatePs.setInt(2, id);
                    updatePs.executeUpdate();
                    migrated++;
                }
            }
        }
        if (migrated > 0) {
            System.out.println("🔒 Migrated " + migrated + " legacy user password(s) to salted PBKDF2 hashes.");
        }
        return migrated;
    }

    // ================== عمليات المستخدمين ==================

    public static String[] authenticateUser(String username, String password) {
        if (username == null || password == null || username.trim().isEmpty() || password.isEmpty()) {
            return null;
        }
        String sql = "SELECT id, username, password, role FROM users WHERE LOWER(username) = LOWER(?)";
        try (Connection conn = getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, username.trim());
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    int id = rs.getInt("id");
                    String canonicalUser = rs.getString("username");
                    String storedPassword = rs.getString("password");
                    String canonicalRole = rs.getString("role");

                    if (CryptoUtils.isPasswordHashed(storedPassword)) {
                        if (CryptoUtils.verifyPassword(password, storedPassword)) {
                            return new String[]{canonicalUser, canonicalRole};
                        }
                    } else if (storedPassword != null && MessageDigest.isEqual(
                            password.getBytes(StandardCharsets.UTF_8),
                            storedPassword.getBytes(StandardCharsets.UTF_8))) {
                        // Fallback migration if a legacy plaintext row was inserted after startup
                        try (PreparedStatement up = conn.prepareStatement("UPDATE users SET password = ? WHERE id = ?")) {
                            up.setString(1, CryptoUtils.hashPassword(password));
                            up.setInt(2, id);
                            up.executeUpdate();
                        }
                        return new String[]{canonicalUser, canonicalRole};
                    }
                }
            }
        } catch (SQLException e) {
            System.err.println("Auth DB error: " + e.getMessage());
        }
        return null;
    }

    public static boolean registerUser(String username, String password, String role) {
        if (username == null || password == null || username.trim().isEmpty() || password.trim().isEmpty()) {
            return false;
        }
        String normalizedRole = "IT_Support".equals(role != null ? role.trim() : "") ? "IT_Support" : "Employee";
        String hashedPassword = CryptoUtils.hashPassword(password.trim());
        String sql = "INSERT INTO users (username, password, role) VALUES (?, ?, ?)";
        try (Connection conn = getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, username.trim().toLowerCase());
            ps.setString(2, hashedPassword);
            ps.setString(3, normalizedRole);
            return ps.executeUpdate() > 0;
        } catch (SQLException e) {
            return false; // اسم المستخدم مكرر
        }
    }

    // ================== عمليات التذاكر ==================

    public static void saveTicket(TicketModel t) {
        String sql = "MERGE INTO tickets (id, title, creator, assigned_to, priority, status, created_at, sla_duration, is_escalated) " +
                "KEY(id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)";
        try (Connection conn = getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, t.getId());
            ps.setString(2, t.getTitle());
            ps.setString(3, t.getCreator());
            ps.setString(4, t.getAssignedTo());
            ps.setString(5, t.getPriority());
            ps.setString(6, t.getStatus());
            ps.setLong(7, t.getCreatedAt());
            ps.setLong(8, (long) (t.getRemainingSlaSeconds() * 1000));
            ps.setBoolean(9, t.isEscalated());
            ps.executeUpdate();
        } catch (SQLException e) {
            System.err.println("Save Ticket error: " + e.getMessage());
        }
    }

    public static TicketModel getTicketById(int id) {
        String sql = "SELECT * FROM tickets WHERE id = ?";
        try (Connection conn = getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, id);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    TicketModel tm = new TicketModel(
                            rs.getInt("id"),
                            rs.getString("title"),
                            rs.getString("creator"),
                            rs.getString("priority")
                    );
                    tm.setAssignedTo(rs.getString("assigned_to"));
                    tm.setStatus(rs.getString("status"));
                    tm.setEscalated(rs.getBoolean("is_escalated"));
                    return tm;
                }
            }
        } catch (SQLException e) {
            System.err.println("Get Ticket by ID error: " + e.getMessage());
        }
        return null;
    }

    public static List<TicketModel> getAllTickets() {
        List<TicketModel> list = new ArrayList<>();
        String sql = "SELECT * FROM tickets ORDER BY id ASC";
        try (Connection conn = getConnection(); Statement s = conn.createStatement(); ResultSet rs = s.executeQuery(sql)) {
            while (rs.next()) {
                TicketModel tm = new TicketModel(
                        rs.getInt("id"),
                        rs.getString("title"),
                        rs.getString("creator"),
                        rs.getString("priority")
                );
                tm.setAssignedTo(rs.getString("assigned_to"));
                tm.setStatus(rs.getString("status"));
                tm.setEscalated(rs.getBoolean("is_escalated"));
                list.add(tm);
            }
        } catch (SQLException e) {
            System.err.println("Get Tickets error: " + e.getMessage());
        }
        return list;
    }

    // ================== عمليات الشات ==================

    public static void saveMessage(String sender, String role, String text, String time) {
        String sql = "INSERT INTO messages (sender, role, text, created_time) VALUES (?, ?, ?, ?)";
        try (Connection conn = getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, sender);
            ps.setString(2, role);
            ps.setString(3, text);
            ps.setString(4, time);
            ps.executeUpdate();
        } catch (SQLException e) {
            System.err.println("Save Message error: " + e.getMessage());
        }
    }

    public static List<EnterpriseWebServer.ChatMessage> getAllMessages() {
        List<EnterpriseWebServer.ChatMessage> list = new CopyOnWriteArrayList<>();
        String sql = "SELECT sender, role, text, created_time FROM messages ORDER BY id ASC";
        try (Connection conn = getConnection(); Statement s = conn.createStatement(); ResultSet rs = s.executeQuery(sql)) {
            while (rs.next()) {
                EnterpriseWebServer.ChatMessage cm = new EnterpriseWebServer.ChatMessage(
                        rs.getString("sender"),
                        rs.getString("role"),
                        rs.getString("text")
                );
                cm.time = rs.getString("created_time");
                list.add(cm);
            }
        } catch (SQLException e) {
            System.err.println("Get Messages error: " + e.getMessage());
        }
        return list;
    }

    // ================== عمليات الغرف الخاصة ==================

    public static void saveRoomMessage(int ticketId, String sender, String text, String time) {
        String sql = "INSERT INTO room_messages (ticket_id, sender, text, created_time) VALUES (?, ?, ?, ?)";
        try (Connection conn = getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, ticketId);
            ps.setString(2, sender);
            ps.setString(3, text);
            ps.setString(4, time);
            ps.executeUpdate();
        } catch (SQLException e) {
            System.err.println("Save Room Message error: " + e.getMessage());
        }
    }

    public static List<EnterpriseWebServer.ChatMessage> getRoomMessages(int ticketId) {
        List<EnterpriseWebServer.ChatMessage> list = new ArrayList<>();
        String sql = "SELECT sender, text, created_time FROM room_messages WHERE ticket_id = ? ORDER BY id ASC";
        try (Connection conn = getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, ticketId);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    EnterpriseWebServer.ChatMessage cm = new EnterpriseWebServer.ChatMessage(
                            rs.getString("sender"), "Direct", rs.getString("text")
                    );
                    cm.time = rs.getString("created_time");
                    list.add(cm);
                }
            }
        } catch (SQLException e) {
            System.err.println("Get Room Messages error: " + e.getMessage());
        }
        return list;
    }

    // ================== عمليات الملفات ==================

    public static void saveFile(String name, long size, String uploader, String sha256) {
        String sql = "INSERT INTO files (name, size, uploader, sha256) VALUES (?, ?, ?, ?)";
        try (Connection conn = getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, name);
            ps.setLong(2, size);
            ps.setString(3, uploader);
            ps.setString(4, sha256);
            ps.executeUpdate();
        } catch (SQLException e) {
            System.err.println("Save File error: " + e.getMessage());
        }
    }

    public static List<EnterpriseWebServer.FileMetadata> getAllFiles() {
        List<EnterpriseWebServer.FileMetadata> list = new ArrayList<>();
        String sql = "SELECT name, size, uploader, sha256 FROM files ORDER BY id DESC";
        try (Connection conn = getConnection(); Statement s = conn.createStatement(); ResultSet rs = s.executeQuery(sql)) {
            while (rs.next()) {
                list.add(new EnterpriseWebServer.FileMetadata(
                        rs.getString("name"),
                        rs.getLong("size"),
                        rs.getString("uploader"),
                        rs.getString("sha256")
                ));
            }
        } catch (SQLException e) {
            System.err.println("Get Files error: " + e.getMessage());
        }
        return list;
    }

    // ================== عمليات أجهزة وجلسات الدعم عن بعد (Phase 2) ==================

    public static void upsertRemoteDevice(String deviceId, String deviceName, String ownerUsername,
                                          String agentTokenHash, String agentVersion, long now,
                                          String connectionStatus, boolean isRevoked) {
        String sql = "MERGE INTO remote_devices (device_id, device_name, owner_username, agent_token_hash, " +
                "agent_version, registered_at, last_seen_at, connection_status, is_revoked) " +
                "KEY(device_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)";
        try (Connection conn = getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, deviceId);
            ps.setString(2, deviceName);
            ps.setString(3, ownerUsername);
            ps.setString(4, agentTokenHash);
            ps.setString(5, agentVersion);
            ps.setLong(6, now);
            ps.setLong(7, now);
            ps.setString(8, connectionStatus);
            ps.setBoolean(9, isRevoked);
            ps.executeUpdate();
        } catch (SQLException e) {
            System.err.println("Upsert Remote Device error: " + e.getMessage());
        }
    }

    public static Map<String, Object> getRemoteDevice(String deviceId) {
        String sql = "SELECT device_id, device_name, owner_username, agent_token_hash, agent_version, " +
                "registered_at, last_seen_at, connection_status, is_revoked FROM remote_devices WHERE device_id = ?";
        try (Connection conn = getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, deviceId);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    Map<String, Object> m = new HashMap<>();
                    m.put("deviceId", rs.getString("device_id"));
                    m.put("deviceName", rs.getString("device_name"));
                    m.put("ownerUsername", rs.getString("owner_username"));
                    m.put("agentTokenHash", rs.getString("agent_token_hash"));
                    m.put("agentVersion", rs.getString("agent_version"));
                    m.put("registeredAt", rs.getLong("registered_at"));
                    m.put("lastSeenAt", rs.getLong("last_seen_at"));
                    m.put("connectionStatus", rs.getString("connection_status"));
                    m.put("isRevoked", rs.getBoolean("is_revoked"));
                    return m;
                }
            }
        } catch (SQLException e) {
            System.err.println("Get Remote Device error: " + e.getMessage());
        }
        return null;
    }

    public static List<Map<String, Object>> listRemoteDevices(String ownerFilter) {
        List<Map<String, Object>> list = new ArrayList<>();
        String sql = (ownerFilter == null)
                ? "SELECT device_id, device_name, owner_username, agent_version, registered_at, last_seen_at, connection_status, is_revoked FROM remote_devices ORDER BY registered_at DESC"
                : "SELECT device_id, device_name, owner_username, agent_version, registered_at, last_seen_at, connection_status, is_revoked FROM remote_devices WHERE LOWER(owner_username) = LOWER(?) ORDER BY registered_at DESC";
        try (Connection conn = getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            if (ownerFilter != null) ps.setString(1, ownerFilter);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    Map<String, Object> m = new HashMap<>();
                    m.put("deviceId", rs.getString("device_id"));
                    m.put("deviceName", rs.getString("device_name"));
                    m.put("ownerUsername", rs.getString("owner_username"));
                    m.put("agentVersion", rs.getString("agent_version"));
                    m.put("registeredAt", rs.getLong("registered_at"));
                    m.put("lastSeenAt", rs.getLong("last_seen_at"));
                    m.put("connectionStatus", rs.getString("connection_status"));
                    m.put("isRevoked", rs.getBoolean("is_revoked"));
                    list.add(m);
                }
            }
        } catch (SQLException e) {
            System.err.println("List Remote Devices error: " + e.getMessage());
        }
        return list;
    }

    public static void updateRemoteDeviceStatus(String deviceId, String connectionStatus, long lastSeenAt) {
        String sql = "UPDATE remote_devices SET connection_status = ?, last_seen_at = ? WHERE device_id = ?";
        try (Connection conn = getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, connectionStatus);
            ps.setLong(2, lastSeenAt);
            ps.setString(3, deviceId);
            ps.executeUpdate();
        } catch (SQLException e) {
            System.err.println("Update Remote Device Status error: " + e.getMessage());
        }
    }

    public static void revokeRemoteDevice(String deviceId, long now) {
        String sql = "UPDATE remote_devices SET is_revoked = TRUE, connection_status = 'OFFLINE', last_seen_at = ? WHERE device_id = ?";
        try (Connection conn = getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setLong(1, now);
            ps.setString(2, deviceId);
            ps.executeUpdate();
        } catch (SQLException e) {
            System.err.println("Revoke Remote Device error: " + e.getMessage());
        }
    }

    /** Marks any leftover ONLINE devices or non-terminal remote sessions as OFFLINE/DISCONNECTED on server startup. */
    public static void resetStaleRemoteStatesOnStartup(Connection conn) {
        long now = System.currentTimeMillis();
        try (Statement s = conn.createStatement()) {
            s.executeUpdate("UPDATE remote_devices SET connection_status = 'OFFLINE' WHERE connection_status = 'ONLINE'");
        } catch (SQLException e) {
            System.err.println("Reset stale remote devices error: " + e.getMessage());
        }
        String sql = "UPDATE remote_sessions SET state = 'DISCONNECTED', updated_at = ?, end_reason = 'Server restarted' " +
                "WHERE state IN ('REQUESTED', 'AWAITING_CONSENT', 'APPROVED', 'ACTIVE')";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setLong(1, now);
            ps.executeUpdate();
        } catch (SQLException e) {
            System.err.println("Reset stale remote sessions error: " + e.getMessage());
        }
    }

    public static void saveRemoteSession(String sessionId, String deviceId, String ownerUsername,
                                         String supportUsername, String state, long createdAt,
                                         long expiresAt, long updatedAt, String endReason) {
        saveRemoteSession(sessionId, deviceId, ownerUsername, supportUsername, state,
                createdAt, expiresAt, updatedAt, endReason, 0);
    }

    public static void saveRemoteSession(String sessionId, String deviceId, String ownerUsername,
                                         String supportUsername, String state, long createdAt,
                                         long expiresAt, long updatedAt, String endReason, int ticketId) {
        String sql = "MERGE INTO remote_sessions (session_id, device_id, owner_username, support_username, " +
                "state, created_at, expires_at, updated_at, end_reason, ticket_id) KEY(session_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
        try (Connection conn = getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, sessionId);
            ps.setString(2, deviceId);
            ps.setString(3, ownerUsername);
            ps.setString(4, supportUsername);
            ps.setString(5, state);
            ps.setLong(6, createdAt);
            ps.setLong(7, expiresAt);
            ps.setLong(8, updatedAt);
            ps.setString(9, endReason);
            ps.setInt(10, ticketId);
            ps.executeUpdate();
        } catch (SQLException e) {
            System.err.println("Save Remote Session error: " + e.getMessage());
        }
    }

    public static List<Map<String, Object>> listRemoteSessions(String ownerFilter) {
        return listRemoteSessions(ownerFilter, 0);
    }

    public static List<Map<String, Object>> listRemoteSessions(String ownerFilter, int ticketIdFilter) {
        List<Map<String, Object>> list = new ArrayList<>();
        StringBuilder sql = new StringBuilder("SELECT * FROM remote_sessions WHERE 1=1");
        if (ownerFilter != null) sql.append(" AND LOWER(owner_username) = LOWER(?)");
        if (ticketIdFilter > 0) sql.append(" AND ticket_id = ?");
        sql.append(" ORDER BY created_at DESC");
        try (Connection conn = getConnection(); PreparedStatement ps = conn.prepareStatement(sql.toString())) {
            int idx = 1;
            if (ownerFilter != null) ps.setString(idx++, ownerFilter);
            if (ticketIdFilter > 0) ps.setInt(idx, ticketIdFilter);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    Map<String, Object> m = new HashMap<>();
                    m.put("sessionId", rs.getString("session_id"));
                    m.put("deviceId", rs.getString("device_id"));
                    m.put("ownerUsername", rs.getString("owner_username"));
                    m.put("supportUsername", rs.getString("support_username"));
                    m.put("state", rs.getString("state"));
                    m.put("createdAt", rs.getLong("created_at"));
                    m.put("expiresAt", rs.getLong("expires_at"));
                    m.put("updatedAt", rs.getLong("updated_at"));
                    m.put("endReason", rs.getString("end_reason"));
                    m.put("ticketId", rs.getInt("ticket_id"));
                    list.add(m);
                }
            }
        } catch (SQLException e) {
            System.err.println("List Remote Sessions error: " + e.getMessage());
        }
        return list;
    }

    public static void logRemoteAuditEvent(String eventType, String actorUsername, String deviceId,
                                           String sessionId, String details) {
        String sql = "INSERT INTO remote_audit_events (event_type, actor_username, device_id, session_id, details, created_at) " +
                "VALUES (?, ?, ?, ?, ?, ?)";
        try (Connection conn = getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, eventType);
            ps.setString(2, actorUsername);
            ps.setString(3, deviceId);
            ps.setString(4, sessionId);
            ps.setString(5, details);
            ps.setLong(6, System.currentTimeMillis());
            ps.executeUpdate();
        } catch (SQLException e) {
            System.err.println("Log Remote Audit Event error: " + e.getMessage());
        }
    }

    public static List<Map<String, Object>> listRemoteAuditEvents() {
        List<Map<String, Object>> list = new ArrayList<>();
        String sql = "SELECT id, event_type, actor_username, device_id, session_id, details, created_at " +
                "FROM remote_audit_events ORDER BY id DESC LIMIT 200";
        try (Connection conn = getConnection(); Statement s = conn.createStatement(); ResultSet rs = s.executeQuery(sql)) {
            while (rs.next()) {
                Map<String, Object> m = new HashMap<>();
                m.put("id", rs.getInt("id"));
                m.put("eventType", rs.getString("event_type"));
                m.put("actorUsername", rs.getString("actor_username"));
                m.put("deviceId", rs.getString("device_id"));
                m.put("sessionId", rs.getString("session_id"));
                m.put("details", rs.getString("details"));
                m.put("createdAt", rs.getLong("created_at"));
                list.add(m);
            }
        } catch (SQLException e) {
            System.err.println("List Remote Audit Events error: " + e.getMessage());
        }
        return list;
    }
}
