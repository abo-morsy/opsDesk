# تاسك يوسف — Incidents & SLA

## الملفات المسؤولة عن الجزء ده
- `TicketModel.java` (السطور 1–90: الأولويات وحساب الـ SLA والـ Breach)
- `EnterpriseWebServer.java` (السطور 712–831: `TicketsHandler` / `TicketClaimHandler` / `TicketResolveHandler`، والسطور 1593–1625: `TicketAssignHandler`)
- `DatabaseManager.java` (السطور 83–94: جدول `tickets`، والسطور 641–707: `saveTicket` / `getTicketById` / `getAllTickets`)
- `web/index.html` (السطور 974–1100)

## 1. Model — `TicketModel.java` (L1–L90)
```java
import java.io.Serializable;
import java.util.ArrayList;
import java.util.List;

/**
 * كلاس نموذج التذكرة والمهام (Ticket & SLA Model)
 */
public class TicketModel implements Serializable {
    private static final long serialVersionUID = 1L;

    private int id;
    private String title;
    private String creator;
    private String assignedTo;
    private String priority; // LOW, MEDIUM, HIGH, CRITICAL
    private String status;   // PENDING, IN_PROGRESS, RESOLVED, BREACHED
    private long createdAt;
    private long slaDurationMs;
    private boolean isEscalated;
    private List<String> privateChatMessages = new ArrayList<>();

    public TicketModel(int id, String title, String creator, String priority) {
        this.id = id;
        this.title = title;
        this.creator = creator;
        this.priority = priority.toUpperCase();
        this.assignedTo = "Unassigned";
        this.status = "PENDING";
        this.createdAt = System.currentTimeMillis();
        this.isEscalated = false;

        // تحديد مهلة الـ SLA بحسب درجة خطورة العطل
        switch (this.priority) {
            case "CRITICAL":
                this.slaDurationMs = 2 * 60 * 1000; // دقيقتين للأعطال الحرجة
                break;
            case "HIGH":
                this.slaDurationMs = 5 * 60 * 1000; // 5 دقائق للأعطال العالية
                break;
            case "MEDIUM":
                this.slaDurationMs = 10 * 60 * 1000; // 10 دقائق للأعطال المتوسطة
                break;
            default:
                this.slaDurationMs = 30 * 60 * 1000; // 30 دقيقة للمهام العادية
                break;
        }
    }

    public int getId() { return id; }
    public String getTitle() { return title; }
    public String getCreator() { return creator; }
    public String getAssignedTo() { return assignedTo; }
    public void setAssignedTo(String assignedTo) { this.assignedTo = assignedTo; }
    public String getPriority() { return priority; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public long getCreatedAt() { return createdAt; }
    public boolean isEscalated() { return isEscalated; }
    public void setEscalated(boolean escalated) { isEscalated = escalated; }
    public List<String> getPrivateChatMessages() { return privateChatMessages; }

    public void addChatMessage(String msg) {
        privateChatMessages.add(msg);
    }

    /**
     * حساب الثواني المتبقية قبل كسر اتفاقية مستوى الخدمة (SLA Breach)
     */
    public long getRemainingSlaSeconds() {
        if ("RESOLVED".equals(status)) return 0;
        long elapsed = System.currentTimeMillis() - createdAt;
        long remaining = (slaDurationMs - elapsed) / 1000;
        return Math.max(0, remaining);
    }

    public boolean isSlaBreached() {
        if ("RESOLVED".equals(status)) return false;
        return (System.currentTimeMillis() - createdAt) > slaDurationMs;
    }

    /**
     * تحويل التذكرة لصيغة نصية لنقلها بأمان عبر السوكيت
     */
    public String serialize() {
        // id | title | creator | assignedTo | priority | status | remainingSeconds | isEscalated
        return String.format("%d|%s|%s|%s|%s|%s|%d|%b",
                id,
                title.replace("|", " "),
                creator,
                assignedTo,
```

## 2. Backend — `EnterpriseWebServer.java` (L712–L831)
```java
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







```

## 3. Admin Reassign — `EnterpriseWebServer.java` (L1593–L1625)
```java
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
```

## 4. Database Schema — `DatabaseManager.java` (L83–L94)
```java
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
```

## 5. Database Methods — `DatabaseManager.java` (L641–L707)
```java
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

```

## 6. Frontend — `web/index.html` (L974–L1100)
```javascript
    async function fetchTickets() {
      if (pollingInFlight.tickets) return;
      pollingInFlight.tickets = true;
      try {
        const res = await fetch('/api/tickets', { credentials: 'same-origin' });
        if (handleUnauthorizedResponse(res)) return;
        ticketsCache = await res.json();
        updateTicketBadges();
        populatePrivateRoomSelect();
        if (activeView === 'tickets') renderTicketsTable();
      } catch (err) {
      } finally {
        pollingInFlight.tickets = false;
      }
    }

    function updateTicketBadges() {
      document.getElementById('ticketCountBadge').innerText = ticketsCache.length;
      document.getElementById('statTotalTickets').innerText = ticketsCache.length;
      
      const inProg = ticketsCache.filter(t => t.status === 'IN_PROGRESS').length;
      const resolved = ticketsCache.filter(t => t.status === 'RESOLVED').length;
      const breached = ticketsCache.filter(t => t.status === 'BREACHED' || t.isEscalated).length;

      document.getElementById('statInProgress').innerText = inProg;
      document.getElementById('statResolved').innerText = resolved;
      document.getElementById('statBreached').innerText = breached;
      document.getElementById('sideBreaches').innerText = breached;

      const rate = ticketsCache.length ? Math.round((resolved / ticketsCache.length) * 100) : 0;
      document.getElementById('resRatePct').innerText = rate + '%';
      document.getElementById('resRateBar').style.width = rate + '%';
    }

    function renderTicketsTable() {
      const tbody = document.getElementById('ticketsTableBody');
      tbody.innerHTML = '';

      if (ticketsCache.length === 0) {
        tbody.innerHTML = `<tr><td colspan="7" class="py-6 text-center text-slate-500 text-xs">No active tickets.</td></tr>`;
        return;
      }

      ticketsCache.forEach(t => {
        const tr = document.createElement('tr');
        const isBreached = t.isEscalated || t.status === 'BREACHED';
        tr.className = `hover:bg-slate-800/40 transition ${isBreached ? 'bg-rose-950/20' : ''}`;

        let pBadge = `<span class="px-1.5 py-0.5 rounded text-[10px] font-medium bg-slate-800 text-slate-300">P4 - Low</span>`;
        if (t.priority === 'CRITICAL') pBadge = `<span class="px-1.5 py-0.5 rounded text-[10px] font-medium bg-rose-950 text-rose-300 border border-rose-800">P1 - Critical</span>`;
        else if (t.priority === 'HIGH') pBadge = `<span class="px-1.5 py-0.5 rounded text-[10px] font-medium bg-amber-950 text-amber-300 border border-amber-800">P2 - High</span>`;
        else if (t.priority === 'MEDIUM') pBadge = `<span class="px-1.5 py-0.5 rounded text-[10px] font-medium bg-slate-800 text-slate-300">P3 - Med</span>`;

        let sBadge = `<span class="px-1.5 py-0.5 rounded text-[10px] font-medium bg-slate-800 text-slate-300">Pending</span>`;
        if (t.status === 'RESOLVED') sBadge = `<span class="px-1.5 py-0.5 rounded text-[10px] font-medium bg-emerald-950 text-emerald-300 border border-emerald-800">Resolved</span>`;
        else if (t.status === 'IN_PROGRESS') sBadge = `<span class="px-1.5 py-0.5 rounded text-[10px] font-medium bg-blue-950 text-blue-300 border border-blue-800">In Progress</span>`;
        else if (t.status === 'BREACHED') sBadge = `<span class="px-1.5 py-0.5 rounded text-[10px] font-medium bg-rose-950 text-rose-300 border border-rose-800">Breached</span>`;

        tr.innerHTML = `
          <td class="py-2.5 px-3.5 font-medium text-slate-200">#${t.id} <span class="text-slate-400 font-normal ml-1">${escapeHtml(t.title)}</span></td>
          <td class="py-2.5 px-3.5">${pBadge}</td>
          <td class="py-2.5 px-3.5 text-slate-400">${escapeHtml(t.creator)}</td>
          <td class="py-2.5 px-3.5 text-slate-300">${escapeHtml(t.assignedTo)}</td>
          <td class="py-2.5 px-3.5">${sBadge}</td>
          <td class="py-2.5 px-3.5 font-mono text-[11px] ${t.remainingSeconds < 60 ? 'text-rose-400' : 'text-slate-300'}">
            ${t.status === 'RESOLVED' ? '-' : (t.remainingSeconds + 's')}
          </td>
          <td class="py-2.5 px-3.5 text-right space-x-1 whitespace-nowrap">
            ${isStaff() && t.status !== 'RESOLVED' ? `
              <button onclick="claimTicket(${t.id})" class="px-2 py-0.5 bg-blue-600 hover:bg-blue-500 text-white rounded text-[10px] font-medium transition">Assign</button>
              <button onclick="startRemoteForTicket(${t.id}, '${escapeHtml(t.creator)}')" class="px-2 py-0.5 bg-indigo-600 hover:bg-indigo-500 text-white rounded text-[10px] font-medium transition">Remote</button>
              <button onclick="resolveTicket(${t.id})" class="px-2 py-0.5 bg-emerald-600 hover:bg-emerald-500 text-white rounded text-[10px] font-medium transition">Resolve</button>
            ` : ''}
            <button onclick="openPrivateTicketRoom(${t.id})" class="px-2 py-0.5 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded text-[10px] font-medium transition">Direct</button>
          </td>
        `;
        tbody.appendChild(tr);
      });
    }

    function openCreateTicketModal() {
      document.getElementById('createTicketModal').classList.remove('hidden');
    }
    function closeCreateTicketModal() {
      document.getElementById('createTicketModal').classList.add('hidden');
    }

    async function submitNewTicket() {
      const title = document.getElementById('ticketTitleInput').value.trim();
      const priority = document.getElementById('ticketPriorityInput').value;
      if (!title) return alert('Please enter summary.');

      try {
        const res = await fetch('/api/tickets', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken || '' },
          body: JSON.stringify({ title, priority, creator: currentUser })
        });
        if (handleUnauthorizedResponse(res)) return;
        closeCreateTicketModal();
        document.getElementById('ticketTitleInput').value = '';
        fetchTickets();
        switchView('tickets');
      } catch (err) {}
    }

    async function claimTicket(id) {
      const res = await fetch('/api/tickets/claim', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken || '' },
        body: JSON.stringify({ id, engineer: currentUser })
      });
      if (!handleUnauthorizedResponse(res)) fetchTickets();
    }

    async function resolveTicket(id) {
      const res = await fetch('/api/tickets/resolve', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken || '' },
        body: JSON.stringify({ id, engineer: currentUser })
      });
      if (!handleUnauthorizedResponse(res)) fetchTickets();
    }

```