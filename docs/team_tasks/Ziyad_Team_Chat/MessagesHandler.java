    static class MessagesHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if ("GET".equalsIgnoreCase(ex.getRequestMethod())) {
                // جلب الرسائل من H2 Database
                List<ChatMessage> list = DatabaseManager.getAllMessages();
                StringBuilder sb = new StringBuilder("[");
                for (int i = 0; i < list.size(); i++) {
                    ChatMessage m = list.get(i);
                    sb.append(String.format("{\"sender\":\"%s\",\"role\":\"%s\",\"text\":\"%s\",\"time\":\"%s\"}",
                            escapeJson(m.sender), escapeJson(m.role), escapeJson(m.text), m.time));
                    if (i < list.size() - 1) sb.append(",");
                }
                sb.append("]");
                sendJson(ex, 200, sb.toString());
            } else if ("POST".equalsIgnoreCase(ex.getRequestMethod())) {
                String body = readBody(ex);
                Map<String, String> json = parseSimpleJson(body);
                String sender = session.getUsername();
                String role = session.getRole();
                String text = json.getOrDefault("text", "");
                String time = new java.text.SimpleDateFormat("HH:mm:ss").format(new Date());

                totalPackets++;
                totalBytes += text.length();

                // حفظ الرسالة في جدول messages في H2
                DatabaseManager.saveMessage(sender, role, text, time);
                sendJson(ex, 200, "{\"status\":\"OK\"}");
            }
        }
    }






