// Table schema (DatabaseManager.java L111-L118)
            stmt.execute("CREATE TABLE IF NOT EXISTS room_messages (" +
                    "id INT AUTO_INCREMENT PRIMARY KEY, " +
                    "ticket_id INT NOT NULL, " +
                    "sender VARCHAR(50) NOT NULL, " +
                    "text CLOB NOT NULL, " +
                    "created_time VARCHAR(20) NOT NULL)");

            // 6. جدول أجهزة الدعم عن بعد (Remote Devices)

// Methods (DatabaseManager.java L742-L776)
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
