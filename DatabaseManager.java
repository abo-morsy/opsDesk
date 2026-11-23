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

    private static final String DB_URL = "jdbc:h2:./opsdesk_db;AUTO_SERVER=TRUE";
    private static final String DB_USER = "sa";
    private static final String DB_PASS = "";

    public static Connection getConnection() throws SQLException {
        return DriverManager.getConnection(DB_URL, DB_USER, DB_PASS);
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

            System.out.println("✅ H2 Relational Database initialized. Tables verified.");

            // زرع بيانات افتراضية إذا كانت الجداول فارغة
            seedDefaultData(conn);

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
                    ps.setString(1, "admin"); ps.setString(2, "123"); ps.setString(3, "IT_Support"); ps.executeUpdate();
                    ps.setString(1, "tech_lead"); ps.setString(2, "123"); ps.setString(3, "IT_Support"); ps.executeUpdate();
                    ps.setString(1, "user_1"); ps.setString(2, "123"); ps.setString(3, "Employee"); ps.executeUpdate();
                }
                System.out.println("🌱 Seeded initial accounts in H2 DB.");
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

    // ================== عمليات المستخدمين ==================

    public static String[] authenticateUser(String username, String password) {
        String sql = "SELECT role FROM users WHERE LOWER(username) = LOWER(?) AND password = ?";
        try (Connection conn = getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, username);
            ps.setString(2, password);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return new String[]{username, rs.getString("role")};
                }
            }
        } catch (SQLException e) {
            System.err.println("Auth DB error: " + e.getMessage());
        }
        return null;
    }

    public static boolean registerUser(String username, String password, String role) {
        String sql = "INSERT INTO users (username, password, role) VALUES (?, ?, ?)";
        try (Connection conn = getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, username.trim().toLowerCase());
            ps.setString(2, password.trim());
            ps.setString(3, role.trim());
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
}
