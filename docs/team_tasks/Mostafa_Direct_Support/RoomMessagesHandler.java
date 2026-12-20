    static class RoomMessagesHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if ("GET".equalsIgnoreCase(ex.getRequestMethod())) {
                String query = ex.getRequestURI().getQuery();
                int tId = query != null && query.contains("ticketId=") ? parsePositiveInt(query.split("ticketId=")[1].split("&")[0]) : 0;
                if (tId > 0) {
                    TicketModel tm = DatabaseManager.getTicketById(tId);
                    if (tm != null && !AuthorizationService.canAccessTicket(session, tm)) {
                        DatabaseManager.logSecurityAudit("ACCESS_DENIED", session.getUsername(), session.getRole(),
                                "room:" + tId, "DENIED", "Unauthorized ticket room read attempt");
                        sendJson(ex, 403, "{\"status\":\"FAIL\",\"message\":\"Forbidden: cannot access another user's ticket conversation\"}");
                        return;
                    }
                }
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
                int tId = parsePositiveInt(json.getOrDefault("ticketId", "0"));
                if (tId > 0) {
                    TicketModel tm = DatabaseManager.getTicketById(tId);
                    if (tm != null && !AuthorizationService.canAccessTicket(session, tm)) {
                        DatabaseManager.logSecurityAudit("ACCESS_DENIED", session.getUsername(), session.getRole(),
                                "room:" + tId, "DENIED", "Unauthorized ticket room post attempt");
                        sendJson(ex, 403, "{\"status\":\"FAIL\",\"message\":\"Forbidden: cannot post to another user's ticket conversation\"}");
                        return;
                    }
                }
                String sender = session.getUsername();
                String text = json.getOrDefault("text", "");
                String time = new java.text.SimpleDateFormat("HH:mm:ss").format(new Date());

                DatabaseManager.saveRoomMessage(tId, sender, text, time);
                sendJson(ex, 200, "{\"status\":\"OK\"}");
            }
        }
    }






