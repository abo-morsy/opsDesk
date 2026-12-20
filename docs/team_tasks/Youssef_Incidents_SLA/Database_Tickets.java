// Table schema (DatabaseManager.java L83-L94)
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

// Methods (DatabaseManager.java L641-L707)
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
