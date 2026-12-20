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

