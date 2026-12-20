// TicketsHandler, TicketClaimHandler, TicketResolveHandler (EnterpriseWebServer.java L712-L831)
    static class TicketsHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if ("GET".equalsIgnoreCase(ex.getRequestMethod())) {
                // Employees see only their own tickets; ADMIN and IT_SUPPORT see all tickets
                boolean canViewAll = AuthorizationService.hasPermission(session.getRole(), AuthorizationService.Permission.TICKETS_VIEW_ALL);
                List<TicketModel> all = DatabaseManager.getAllTickets();
                List<TicketModel> list = new ArrayList<>();
                for (TicketModel t : all) {
                    if (canViewAll || (t.getCreator() != null && t.getCreator().equalsIgnoreCase(session.getUsername()))) {
                        list.add(t);
                    }
                }
                StringBuilder sb = new StringBuilder("[");
                for (int i = 0; i < list.size(); i++) {
                    TicketModel t = list.get(i);
                    sb.append(String.format("{\"id\":%d,\"title\":\"%s\",\"creator\":\"%s\",\"assignedTo\":\"%s\",\"priority\":\"%s\",\"status\":\"%s\",\"remainingSeconds\":%d,\"isEscalated\":%b}",
                            t.getId(), escapeJson(t.getTitle()), escapeJson(t.getCreator()), escapeJson(t.getAssignedTo()),
                            t.getPriority(), t.getStatus(), t.getRemainingSlaSeconds(), t.isEscalated()));
                    if (i < list.size() - 1) sb.append(",");
                }
                sb.append("]");
                sendJson(ex, 200, sb.toString());
            } else if ("POST".equalsIgnoreCase(ex.getRequestMethod())) {
                String body = readBody(ex);
                Map<String, String> json = parseSimpleJson(body);
                String title = json.getOrDefault("title", "New Incident");
                String priority = json.getOrDefault("priority", "MEDIUM");
                String creator = session.getUsername();

                int nextId = (int) (System.currentTimeMillis() % 100000);
                TicketModel tm = new TicketModel(nextId, title, creator, priority);

                // حفظ التذكرة في H2 Database
                DatabaseManager.saveTicket(tm);

                DatabaseManager.saveMessage("TICKET_DESK", "IT_Support",
                        "📢 [NEW TICKET #" + nextId + "] " + priority + " Priority: " + title + " (By: " + creator + ")",
                        new java.text.SimpleDateFormat("HH:mm:ss").format(new Date()));

                sendJson(ex, 200, "{\"status\":\"OK\",\"id\":" + nextId + "}");
            }
        }
    }







    static class TicketClaimHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if ("POST".equalsIgnoreCase(ex.getRequestMethod())) {
                Map<String, String> json = parseSimpleJson(readBody(ex));
                int id = Integer.parseInt(json.getOrDefault("id", "0"));
                String eng = session.getUsername();

                List<TicketModel> tickets = DatabaseManager.getAllTickets();
                for (TicketModel tm : tickets) {
                    if (tm.getId() == id) {
                        tm.setAssignedTo(eng);
                        tm.setStatus("IN_PROGRESS");
                        DatabaseManager.saveTicket(tm);
                        DatabaseManager.saveMessage("TICKET_DESK", "IT_Support",
                                "⚡ Ticket #" + id + " has been CLAIMED by engineer: " + eng,
                                new java.text.SimpleDateFormat("HH:mm:ss").format(new Date()));
                        break;
                    }
                }
                sendJson(ex, 200, "{\"status\":\"OK\"}");
            }
        }
    }







    static class TicketResolveHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        private final RemoteSupportManager remoteManager;

        TicketResolveHandler() { this(null); }
        TicketResolveHandler(RemoteSupportManager remoteManager) { this.remoteManager = remoteManager; }

        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if ("POST".equalsIgnoreCase(ex.getRequestMethod())) {
                Map<String, String> json = parseSimpleJson(readBody(ex));
                int id = Integer.parseInt(json.getOrDefault("id", "0"));
                String eng = session.getUsername();

                List<TicketModel> tickets = DatabaseManager.getAllTickets();
                for (TicketModel tm : tickets) {
                    if (tm.getId() == id) {
                        tm.setStatus("RESOLVED");
                        DatabaseManager.saveTicket(tm);
                        if (remoteManager != null) {
                            remoteManager.onTicketResolved(id, eng);
                        }
                        DatabaseManager.saveMessage("TICKET_DESK", "IT_Support",
                                "✅ Ticket #" + id + " is now RESOLVED by: " + eng,
                                new java.text.SimpleDateFormat("HH:mm:ss").format(new Date()));
                        break;
                    }
                }
                sendJson(ex, 200, "{\"status\":\"OK\"}");
            }
        }
    }








// TicketAssignHandler (EnterpriseWebServer.java L1593-L1625)
    static class TicketAssignHandler implements ApiAuthenticationGuard.AuthenticatedHandler {
        @Override
        public void handle(HttpExchange ex, SessionManager.Session session) throws IOException {
            if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
                sendJson(ex, 405, "{\"status\":\"FAIL\",\"message\":\"Method not allowed\"}");
                return;
            }
            Map<String, String> json = parseSimpleJson(readBody(ex));
            int id = parsePositiveInt(json.get("id"));
            String assignee = json.getOrDefault("assignedTo", "").trim();
            if (id <= 0 || assignee.isEmpty()) {
                sendJson(ex, 400, "{\"status\":\"FAIL\",\"message\":\"Valid ticket id and assignedTo are required\"}");
                return;
            }
            Map<String, Object> targetUser = DatabaseManager.getUserProfile(assignee);
            if (targetUser == null || !Boolean.TRUE.equals(targetUser.get("isActive"))) {
                sendJson(ex, 404, "{\"status\":\"FAIL\",\"message\":\"Target engineer not found or disabled\"}");
                return;
            }
            Role targetRole = Role.parse((String) targetUser.get("role"));
            if (targetRole == null || !targetRole.isStaff()) {
                sendJson(ex, 400, "{\"status\":\"FAIL\",\"message\":\"Tickets can only be assigned to ADMIN or IT_SUPPORT\"}");
                return;
            }
            TicketModel tm = DatabaseManager.getTicketById(id);
            if (tm == null) {
                sendJson(ex, 404, "{\"status\":\"FAIL\",\"message\":\"Ticket not found\"}");
                return;
            }
            tm.setAssignedTo((String) targetUser.get("username"));
            if ("PENDING".equalsIgnoreCase(tm.getStatus())) {
                tm.setStatus("IN_PROGRESS");
            }