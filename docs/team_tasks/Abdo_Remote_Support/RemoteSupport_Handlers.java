    static class RemoteEnrollTokenHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        private final RemoteSupportManager manager;
        RemoteEnrollTokenHandler(RemoteSupportManager manager) { this.manager = manager; }

        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            RemoteSupportManager.EnrollmentToken et = manager.issueEnrollmentToken(session.getUsername());
            ex.getResponseHeaders().set("Cache-Control", "no-store");
            sendJson(ex, 200, String.format("{\"status\":\"OK\",\"enrollmentToken\":\"%s\",\"expiresAt\":%d}",
                    escapeJson(et.token), et.expiresAt));
        }
    }

    static class RemoteEnrollHandler implements HttpHandler {
        private final RemoteSupportManager manager;
        RemoteEnrollHandler(RemoteSupportManager manager) { this.manager = manager; }

        @Override
        public void handle(HttpExchange ex) throws IOException {
            if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            Map<String, String> json = parseSimpleJson(readBody(ex));
            RemoteSupportManager.EnrollResult res = manager.enrollAgent(
                    json.get("enrollmentToken"),
                    json.get("deviceId"),
                    json.get("deviceName"),
                    json.getOrDefault("agentVersion", "1.0.0"));
            ex.getResponseHeaders().set("Cache-Control", "no-store");
            if (res.httpCode == 200) {
                sendJson(ex, 200, String.format(
                        "{\"status\":\"OK\",\"deviceId\":\"%s\",\"ownerUsername\":\"%s\",\"agentToken\":\"%s\"}",
                        escapeJson(res.deviceId), escapeJson(res.ownerUsername), escapeJson(res.agentToken)));
            } else {
                sendJson(ex, res.httpCode, String.format("{\"status\":\"FAIL\",\"message\":\"%s\"}", escapeJson(res.message)));
            }
        }
    }

    static class RemoteDevicesHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        private final RemoteSupportManager manager;
        RemoteDevicesHandler(RemoteSupportManager manager) { this.manager = manager; }

        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if (!"GET".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            List<Map<String, Object>> devices = manager.listAuthorizedDevices(session.getUsername(), session.getRole());
            StringBuilder sb = new StringBuilder("[");
            for (int i = 0; i < devices.size(); i++) {
                Map<String, Object> d = devices.get(i);
                sb.append(String.format(
                        "{\"deviceId\":\"%s\",\"deviceName\":\"%s\",\"ownerUsername\":\"%s\",\"agentVersion\":\"%s\",\"registeredAt\":%d,\"lastSeenAt\":%d,\"connectionStatus\":\"%s\",\"isRevoked\":%b}",
                        escapeJson((String) d.get("deviceId")), escapeJson((String) d.get("deviceName")),
                        escapeJson((String) d.get("ownerUsername")), escapeJson((String) d.get("agentVersion")),
                        (Long) d.get("registeredAt"), (Long) d.get("lastSeenAt"),
                        escapeJson((String) d.get("connectionStatus")), (Boolean) d.get("isRevoked")));
                if (i < devices.size() - 1) sb.append(",");
            }
            sb.append("]");
            sendJson(ex, 200, sb.toString());
        }
    }

    static class RemoteDeviceRevokeHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        private final RemoteSupportManager manager;
        RemoteDeviceRevokeHandler(RemoteSupportManager manager) { this.manager = manager; }

        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            Map<String, String> json = parseSimpleJson(readBody(ex));
            RemoteSupportManager.ActionResult res = manager.revokeDevice(
                    session.getUsername(), session.getRole(), json.get("deviceId"));
            sendJson(ex, res.httpCode, String.format("{\"status\":\"%s\",\"message\":\"%s\"}",
                    res.httpCode == 200 ? "OK" : "FAIL", escapeJson(res.message)));
        }
    }

    static class RemoteSessionsHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        private final RemoteSupportManager manager;
        RemoteSessionsHandler(RemoteSupportManager manager) { this.manager = manager; }

        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if (!"GET".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            int ticketIdFilter = parsePositiveInt(extractQueryParam(ex.getRequestURI().getRawQuery(), "ticketId"));
            List<Map<String, Object>> list = manager.listAuthorizedSessions(session.getUsername(), session.getRole(), ticketIdFilter);
            StringBuilder sb = new StringBuilder("[");
            for (int i = 0; i < list.size(); i++) {
                Map<String, Object> s = list.get(i);
                int tId = s.get("ticketId") instanceof Number ? ((Number) s.get("ticketId")).intValue() : 0;
                sb.append(String.format(
                        "{\"sessionId\":\"%s\",\"deviceId\":\"%s\",\"ownerUsername\":\"%s\",\"supportUsername\":\"%s\",\"ticketId\":%d,\"state\":\"%s\",\"controlState\":\"%s\",\"createdAt\":%d,\"expiresAt\":%d,\"updatedAt\":%d,\"endReason\":\"%s\"}",
                        escapeJson((String) s.get("sessionId")), escapeJson((String) s.get("deviceId")),
                        escapeJson((String) s.get("ownerUsername")), escapeJson((String) s.get("supportUsername")),
                        tId,
                        escapeJson((String) s.get("state")), escapeJson((String) s.get("controlState")),
                        (Long) s.get("createdAt"),
                        (Long) s.get("expiresAt"), (Long) s.get("updatedAt"),
                        escapeJson((String) s.get("endReason"))));
                if (i < list.size() - 1) sb.append(",");
            }
            sb.append("]");
            sendJson(ex, 200, sb.toString());
        }
    }

    static class RemoteSessionRequestHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        private final RemoteSupportManager manager;
        RemoteSessionRequestHandler(RemoteSupportManager manager) { this.manager = manager; }

        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            Map<String, String> json = parseSimpleJson(readBody(ex));
            int ticketId = parsePositiveInt(json.get("ticketId"));
            RemoteSupportManager.ActionResult res = manager.requestSession(session.getUsername(), json.get("deviceId"), ticketId);
            if (res.httpCode == 200 && res.session != null) {
                sendJson(ex, 200, String.format("{\"status\":\"OK\",\"sessionId\":\"%s\",\"ticketId\":%d,\"state\":\"%s\",\"message\":\"%s\"}",
                        escapeJson(res.session.sessionId), res.session.ticketId, res.session.state.name(), escapeJson(res.message)));
            } else {
                sendJson(ex, res.httpCode, String.format("{\"status\":\"FAIL\",\"message\":\"%s\"}", escapeJson(res.message)));
            }
        }
    }

    private static int parsePositiveInt(String val) {
        if (val == null || val.isBlank()) return 0;
        try {
            int n = Integer.parseInt(val.trim());
            return Math.max(0, n);
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private static String extractQueryParam(String rawQuery, String key) {
        if (rawQuery == null || rawQuery.isBlank()) return null;
        for (String pair : rawQuery.split("&")) {
            int eq = pair.indexOf('=');
            if (eq > 0 && pair.substring(0, eq).equals(key)) {
                return pair.substring(eq + 1);
            }
        }
        return null;
    }

    static class RemoteSessionConsentHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        private final RemoteSupportManager manager;
        RemoteSessionConsentHandler(RemoteSupportManager manager) { this.manager = manager; }

        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            Map<String, String> json = parseSimpleJson(readBody(ex));
            RemoteSupportManager.ActionResult res = manager.handleConsent(
                    session.getUsername(), json.get("sessionId"), json.get("decision"));
            if (res.httpCode == 200 && res.session != null) {
                sendJson(ex, 200, String.format("{\"status\":\"OK\",\"sessionId\":\"%s\",\"state\":\"%s\",\"message\":\"%s\"}",
                        escapeJson(res.session.sessionId), res.session.state.name(), escapeJson(res.message)));
            } else {
                sendJson(ex, res.httpCode, String.format("{\"status\":\"FAIL\",\"message\":\"%s\"}", escapeJson(res.message)));
            }
        }
    }

    static class RemoteSessionDisconnectHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        private final RemoteSupportManager manager;
        RemoteSessionDisconnectHandler(RemoteSupportManager manager) { this.manager = manager; }

        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            Map<String, String> json = parseSimpleJson(readBody(ex));
            RemoteSupportManager.ActionResult res = manager.disconnectSession(
                    session.getUsername(), session.getRole(), json.get("sessionId"));
            sendJson(ex, res.httpCode, String.format("{\"status\":\"%s\",\"message\":\"%s\"}",
                    res.httpCode == 200 ? "OK" : "FAIL", escapeJson(res.message)));
        }
    }

    static class RemoteAuditHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if (!"GET".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            List<Map<String, Object>> events = DatabaseManager.listRemoteAuditEvents();
            StringBuilder sb = new StringBuilder("[");
            for (int i = 0; i < events.size(); i++) {
                Map<String, Object> ev = events.get(i);
                sb.append(String.format(
                        "{\"id\":%d,\"eventType\":\"%s\",\"actorUsername\":\"%s\",\"deviceId\":\"%s\",\"sessionId\":\"%s\",\"details\":\"%s\",\"createdAt\":%d}",
                        (Integer) ev.get("id"), escapeJson((String) ev.get("eventType")),
                        escapeJson((String) ev.get("actorUsername")), escapeJson((String) ev.get("deviceId")),
                        escapeJson((String) ev.get("sessionId")), escapeJson((String) ev.get("details")),
                        (Long) ev.get("createdAt")));
                if (i < events.size() - 1) sb.append(",");
            }
            sb.append("]");
            sendJson(ex, 200, sb.toString());
        }
    }

    // ==========================================
    // PHASE 3 SCREEN STREAMING HANDLERS
    // ==========================================

    static class RemoteStreamStartHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        private final RemoteSupportManager manager;
        RemoteStreamStartHandler(RemoteSupportManager manager) { this.manager = manager; }

        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            Map<String, String> json = parseSimpleJson(readBody(ex));
            int monitorIndex = 0;
            try { monitorIndex = Integer.parseInt(json.getOrDefault("monitorIndex", "0")); } catch (Exception ignored) {}
            RemoteSupportManager.ActionResult res = manager.startStream(session.getUsername(), json.get("sessionId"), monitorIndex);
            sendJson(ex, res.httpCode, String.format("{\"status\":\"%s\",\"message\":\"%s\"}",
                    res.httpCode == 200 ? "OK" : "FAIL", escapeJson(res.message)));
        }
    }

    static class RemoteStreamStopHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        private final RemoteSupportManager manager;
        RemoteStreamStopHandler(RemoteSupportManager manager) { this.manager = manager; }

        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            Map<String, String> json = parseSimpleJson(readBody(ex));
            RemoteSupportManager.ActionResult res = manager.stopStream(session.getUsername(), session.getRole(), json.get("sessionId"));
            sendJson(ex, res.httpCode, String.format("{\"status\":\"%s\",\"message\":\"%s\"}",
                    res.httpCode == 200 ? "OK" : "FAIL", escapeJson(res.message)));
        }
    }

    static class RemoteStreamFrameHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        private final RemoteSupportManager manager;
        RemoteStreamFrameHandler(RemoteSupportManager manager) { this.manager = manager; }

        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if (!"GET".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            String query = ex.getRequestURI().getQuery();
            String sid = "";
            if (query != null) {
                for (String param : query.split("&")) {
                    if (param.startsWith("sessionId=")) {
                        sid = URLDecoder.decode(param.substring(10), StandardCharsets.UTF_8);
                        break;
                    }
                }
            }
            RemoteSupportManager.FrameFetchResult res = manager.getLatestFrame(session.getUsername(), session.getRole(), sid);
            ex.getResponseHeaders().set("Cache-Control", "no-store");
            if (res.httpCode != 200) {
                sendJson(ex, res.httpCode, String.format("{\"status\":\"FAIL\",\"sessionState\":\"%s\",\"message\":\"%s\"}",
                        escapeJson(res.sessionState), escapeJson(res.message)));
                return;
            }
            if (res.frame == null) {
                sendJson(ex, 200, String.format(
                        "{\"status\":\"OK\",\"streamStatus\":\"%s\",\"monitorCount\":%d,\"sessionState\":\"%s\",\"controlState\":\"%s\",\"message\":\"%s\",\"hasFrame\":false}",
                        escapeJson(res.streamStatus), res.monitorCount, escapeJson(res.sessionState), escapeJson(res.controlState), escapeJson(res.message)));
                return;
            }
            sendJson(ex, 200, String.format(
                    "{\"status\":\"OK\",\"streamStatus\":\"%s\",\"monitorCount\":%d,\"sessionState\":\"%s\",\"controlState\":\"%s\",\"hasFrame\":true,\"seq\":%d,\"monitorIndex\":%d,\"width\":%d,\"height\":%d,\"dataUrl\":\"data:image/jpeg;base64,%s\"}",
                    escapeJson(res.streamStatus), res.monitorCount, escapeJson(res.sessionState), escapeJson(res.controlState),
                    res.frame.seq, res.frame.monitorIndex, res.frame.width, res.frame.height, res.frame.base64Jpeg));
        }
    }

    // ==========================================
    // PHASE 4 REMOTE INPUT CONTROL HANDLERS
    // ==========================================

    static class RemoteControlRequestHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        private final RemoteSupportManager manager;
        RemoteControlRequestHandler(RemoteSupportManager manager) { this.manager = manager; }

        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            Map<String, String> json = parseSimpleJson(readBody(ex));
            RemoteSupportManager.ActionResult res = manager.requestControl(session.getUsername(), json.get("sessionId"));
            String cs = res.session != null ? res.session.controlState.name() : "CONTROL_NONE";
            sendJson(ex, res.httpCode, String.format("{\"status\":\"%s\",\"controlState\":\"%s\",\"message\":\"%s\"}",
                    res.httpCode == 200 ? "OK" : "FAIL", cs, escapeJson(res.message)));
        }
    }

    static class RemoteControlConsentHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        private final RemoteSupportManager manager;
        RemoteControlConsentHandler(RemoteSupportManager manager) { this.manager = manager; }

        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            Map<String, String> json = parseSimpleJson(readBody(ex));
            RemoteSupportManager.ActionResult res = manager.handleControlConsent(
                    session.getUsername(), json.get("sessionId"), json.get("decision"));
            String cs = res.session != null ? res.session.controlState.name() : "CONTROL_NONE";
            sendJson(ex, res.httpCode, String.format("{\"status\":\"%s\",\"controlState\":\"%s\",\"message\":\"%s\"}",
                    res.httpCode == 200 ? "OK" : "FAIL", cs, escapeJson(res.message)));
        }
    }

    static class RemoteControlStopHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        private final RemoteSupportManager manager;
        RemoteControlStopHandler(RemoteSupportManager manager) { this.manager = manager; }

        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            Map<String, String> json = parseSimpleJson(readBody(ex));
            RemoteSupportManager.ActionResult res = manager.stopControl(
                    session.getUsername(), session.getRole(), json.get("sessionId"));
            String cs = res.session != null ? res.session.controlState.name() : "CONTROL_NONE";
            sendJson(ex, res.httpCode, String.format("{\"status\":\"%s\",\"controlState\":\"%s\",\"message\":\"%s\"}",
                    res.httpCode == 200 ? "OK" : "FAIL", cs, escapeJson(res.message)));
        }
    }

    static class RemoteControlInputHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        private final RemoteSupportManager manager;
        RemoteControlInputHandler(RemoteSupportManager manager) { this.manager = manager; }

        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            Map<String, String> json = parseSimpleJson(readBody(ex));
            RemoteSupportManager.ActionResult res = manager.dispatchRemoteInput(
                    session.getUsername(), session.getRole(), json);
            sendJson(ex, res.httpCode, String.format("{\"status\":\"%s\",\"message\":\"%s\"}",
                    res.httpCode == 200 ? "OK" : "FAIL", escapeJson(res.message)));
        }