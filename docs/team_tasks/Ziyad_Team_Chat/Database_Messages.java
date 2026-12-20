// Table schema (DatabaseManager.java L95-L102)
            stmt.execute("CREATE TABLE IF NOT EXISTS messages (" +
                    "id INT AUTO_INCREMENT PRIMARY KEY, " +
                    "sender VARCHAR(50) NOT NULL, " +
                    "role VARCHAR(30) NOT NULL, " +
                    "text CLOB NOT NULL, " +
                    "created_time VARCHAR(20) NOT NULL)");

            // 4. جدول مرفقات الملفات والهاش (Files Table)

// Methods (DatabaseManager.java L708-L740)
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