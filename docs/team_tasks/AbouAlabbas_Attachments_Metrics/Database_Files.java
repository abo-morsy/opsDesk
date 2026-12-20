// Table schema (DatabaseManager.java L103-L110)
            stmt.execute("CREATE TABLE IF NOT EXISTS files (" +
                    "id INT AUTO_INCREMENT PRIMARY KEY, " +
                    "name VARCHAR(255) NOT NULL, " +
                    "size BIGINT NOT NULL, " +
                    "uploader VARCHAR(50) NOT NULL, " +
                    "sha256 VARCHAR(64) NOT NULL)");

            // 5. جدول الغرف الخاصة بالتذاكر (Private Room Messages)

// getFileUploader (DatabaseManager.java L554-L567)
    public static String getFileUploader(String filename) {
        if (filename == null || filename.isBlank()) return null;
        String sql = "SELECT uploader FROM files WHERE name = ? ORDER BY id DESC LIMIT 1";
        try (Connection conn = getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, filename.trim());
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) return rs.getString("uploader");
            }
        } catch (SQLException e) {
            System.err.println("Get File Uploader error: " + e.getMessage());
        }
        return null;
    }


// saveFile & getAllFiles (DatabaseManager.java L777-L810)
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