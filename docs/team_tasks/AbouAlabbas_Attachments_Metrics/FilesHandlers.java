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






