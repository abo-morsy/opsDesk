# تاسك أبو العباس — Attachments & System Metrics

## الملفات المسؤولة عن الجزء ده
- `EnterpriseWebServer.java` (السطور 886–1035: `FilesHandler` / `FileUploadHandler` / `FileDownloadHandler` / `MetricsHandler` / `AuditReportHandler`)
- `DatabaseManager.java` (السطور 103–110: جدول `files`، والسطور 554–567: `getFileUploader`، والسطور 777–810: `saveFile` / `getAllFiles`)
- `web/index.html` (السطور 1182–1284)

## 1. Backend — `EnterpriseWebServer.java` (L886–L1035)
```java
    static class FilesHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            List<FileMetadata> all = DatabaseManager.getAllFiles();
            List<FileMetadata> list = new ArrayList<>();
            for (FileMetadata f : all) {
                if (AuthorizationService.canAccessAttachment(session, f.uploader)) {
                    list.add(f);
                }
            }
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







    static class FileUploadHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if ("POST".equalsIgnoreCase(ex.getRequestMethod())) {
                InputStream is = ex.getRequestBody();
                ByteArrayOutputStream buffer = new ByteArrayOutputStream();
                byte[] temp = new byte[4096];
                int read;
                while ((read = is.read(temp)) != -1) buffer.write(temp, 0, read);
                byte[] raw = buffer.toByteArray();

                String fileName = "attachment_" + System.currentTimeMillis() + ".dat";
                Path storageBase = resolveBaseDirectory(STORAGE_DIR);
                Files.createDirectories(storageBase);
                Path safeDest = resolveSafeChildPath(storageBase, fileName, true);
                if (safeDest == null) {
                    sendJson(ex, 400, "{\"status\":\"FAIL\",\"message\":\"Invalid storage destination\"}");
                    return;
                }
                Files.write(safeDest, raw);

                String hash = CryptoUtils.computeSHA256(raw);
                DatabaseManager.saveFile(fileName, raw.length, session.getUsername(), hash);
                DatabaseManager.saveMessage("FILE_VAULT", "System",
                        "📁 New Attachment Uploaded: " + fileName + " (" + raw.length + " bytes) [SHA-256: " + hash.substring(0, 12) + "...]",
                        new java.text.SimpleDateFormat("HH:mm:ss").format(new Date()));

                sendJson(ex, 200, "{\"status\":\"OK\",\"fileName\":\"" + fileName + "\"}");
            }
        }
    }







    static class FileDownloadHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            String rawQuery = ex.getRequestURI().getRawQuery();
            String rawName = "";
            if (rawQuery != null) {
                for (String param : rawQuery.split("&")) {
                    if (param.startsWith("name=")) {
                        rawName = param.substring(5);
                        break;
                    }
                }
            }
            Path storageBase = resolveBaseDirectory(STORAGE_DIR);
            Path safeFile = resolveSafeChildPath(storageBase, rawName, true);
            if (safeFile == null) {
                sendResponse(ex, 403, "text/plain", "Forbidden path");
                return;
            }
            if (Files.exists(safeFile) && Files.isRegularFile(safeFile)) {
                String safeFilename = safeFile.getFileName().toString().replace("\"", "");
                String uploader = DatabaseManager.getFileUploader(safeFilename);
                if (uploader != null && !AuthorizationService.canAccessAttachment(session, uploader)) {
                    DatabaseManager.logSecurityAudit("ACCESS_DENIED", session.getUsername(), session.getRole(),
                            "file:" + safeFilename, "DENIED", "Unauthorized attachment download attempt");
                    sendJson(ex, 403, "{\"status\":\"FAIL\",\"message\":\"Forbidden: cannot download another user's attachment\"}");
                    return;
                }
                ex.getResponseHeaders().set("Content-Disposition", "attachment; filename=\"" + safeFilename + "\"");
                byte[] data = Files.readAllBytes(safeFile);
                sendResponse(ex, 200, "application/octet-stream", data);
            } else {
                sendResponse(ex, 404, "text/plain", "File not found");
            }
        }
    }







    static class MetricsHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            totalPackets += 2;
            totalBytes += 80;
            String json = String.format("{\"packets\":%d,\"bandwidthKb\":%.2f,\"slaBreaches\":%d,\"activeUsers\":%d}",
                    totalPackets, (totalBytes / 1024.0), slaBreachesCount, 3);
            sendJson(ex, 200, json);
        }
    }







    static class AuditReportHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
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


```

## 2. Database Schema — `DatabaseManager.java` (L103–L110)
```java
            stmt.execute("CREATE TABLE IF NOT EXISTS files (" +
                    "id INT AUTO_INCREMENT PRIMARY KEY, " +
                    "name VARCHAR(255) NOT NULL, " +
                    "size BIGINT NOT NULL, " +
                    "uploader VARCHAR(50) NOT NULL, " +
                    "sha256 VARCHAR(64) NOT NULL)");

            // 5. جدول الغرف الخاصة بالتذاكر (Private Room Messages)
```

## 3. Database Methods — `DatabaseManager.java` (L554–L567, L777–L810)
```java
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
```

## 4. Frontend — `web/index.html` (L1182–L1284)
```javascript
    async function fetchTelemetry() {
      if (!isStaff() || pollingInFlight.metrics) return;
      pollingInFlight.metrics = true;
      try {
        const start = performance.now();
        const res = await fetch('/api/metrics', { credentials: 'same-origin' });
        if (handleUnauthorizedResponse(res) || !res.ok) return;
        const rtt = Math.round(performance.now() - start);
        document.getElementById('pingIndicator').innerText = `Ping: ${rtt}ms`;

        const data = await res.json();
        document.getElementById('metricPackets').innerText = data.packets || 0;
        document.getElementById('metricBandwidth').innerText = (data.bandwidthKb || 0) + ' KB';
        document.getElementById('metricEscalations').innerText = data.slaBreaches || 0;
        document.getElementById('sideUsers').innerText = data.activeUsers || 1;
      } catch (err) {
      } finally {
        pollingInFlight.metrics = false;
      }
    }

    async function fetchFiles() {
      if (pollingInFlight.files) return;
      pollingInFlight.files = true;
      try {
        const res = await fetch('/api/files', { credentials: 'same-origin' });
        if (handleUnauthorizedResponse(res) || !res.ok) return;
        const files = await res.json();
        const tbody = document.getElementById('filesTableBody');
        tbody.innerHTML = '';
        if (files.length === 0) {
          tbody.innerHTML = `<tr><td colspan="5" class="py-4 text-center text-slate-500 text-xs">No attachments logged.</td></tr>`;
          return;
        }
        files.forEach(f => {
          const tr = document.createElement('tr');
          tr.className = "hover:bg-slate-800/40 transition";
          tr.innerHTML = `
            <td class="py-2.5 px-3.5 font-medium text-slate-200">${escapeHtml(f.name)}</td>
            <td class="py-2.5 px-3.5 text-slate-400 font-mono text-[11px]">${f.size} B</td>
            <td class="py-2.5 px-3.5 text-slate-300">${escapeHtml(f.uploader)}</td>
            <td class="py-2.5 px-3.5 font-mono text-[10px] text-slate-400">${f.sha256.substring(0, 16)}...</td>
            <td class="py-2.5 px-3.5 text-right">
              <a href="/api/files/download?name=${encodeURIComponent(f.name)}" class="px-2 py-0.5 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded text-[11px] font-medium transition">
                Download
              </a>
            </td>
          `;
          tbody.appendChild(tr);
        });
      } catch (err) {
      } finally {
        pollingInFlight.files = false;
      }
    }

    async function handleFileUpload(input) {
      if (!input.files.length) return;
      const file = input.files[0];
      const formData = new FormData();
      formData.append('file', file);
      formData.append('uploader', currentUser);

      try {
        const res = await fetch('/api/files/upload', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'X-CSRF-Token': csrfToken || '' },
          body: formData
        });
        if (handleUnauthorizedResponse(res)) return;
        alert('File uploaded and hashed.');
        fetchFiles();
      } catch (err) {
        alert('Upload failed: ' + err);
      }
    }

    function downloadAuditReport() {
      window.open('/api/audit/report', '_blank');
    }

    function exportChatAudit() {
      window.open('/api/audit/report', '_blank');
    }

    function escapeHtml(str) {
      return (str || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    }

    async function generateEnrollToken() {
      const res = await fetch('/api/remote/enroll-token', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'X-CSRF-Token': csrfToken || '' }
      });
      if (handleUnauthorizedResponse(res)) return;
      const data = await res.json();
      if (data.status === 'OK') {
        document.getElementById('enrollTokenValue').innerText = data.enrollmentToken;
        document.getElementById('enrollTokenBox').classList.remove('hidden');
      }
    }

```