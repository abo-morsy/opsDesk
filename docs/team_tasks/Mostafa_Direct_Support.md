# تاسك مصطفى — Direct Support

## الملفات المسؤولة عن الجزء ده
- `EnterpriseWebServer.java` (السطور 832–885: `RoomMessagesHandler`)
- `AuthorizationService.java` (السطور 128–145: `canAccessTicket`)
- `DatabaseManager.java` (السطور 111–118: جدول `room_messages`، والسطور 742–776: `saveRoomMessage` / `getRoomMessages`)
- `web/index.html` (السطور 1101–1181)

## 1. Backend — `EnterpriseWebServer.java` (L832–L885)
```java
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







```

## 2. Authorization (RBAC) — `AuthorizationService.java` (L128–L145)
```java
    public static boolean canAccessTicket(SessionManager.Session session, TicketModel ticket) {
        if (session == null || ticket == null) return false;
        Role role = Role.parse(session.getRole());
        if (role == null) return false;
        if (role == Role.ADMIN) return true;
        String user = session.getUsername();
        if (user == null) return false;
        boolean isCreator = ticket.getCreator() != null && ticket.getCreator().equalsIgnoreCase(user);
        if (role == Role.EMPLOYEE) {
            return isCreator;
        }
        // IT_SUPPORT
        String assigned = ticket.getAssignedTo();
        boolean isUnassigned = assigned == null || assigned.isBlank() || "Unassigned".equalsIgnoreCase(assigned);
        boolean isAssignedToMe = assigned != null && assigned.equalsIgnoreCase(user);
        return isCreator || isUnassigned || isAssignedToMe;
    }

```

## 3. Database Schema — `DatabaseManager.java` (L111–L118)
```java
            stmt.execute("CREATE TABLE IF NOT EXISTS room_messages (" +
                    "id INT AUTO_INCREMENT PRIMARY KEY, " +
                    "ticket_id INT NOT NULL, " +
                    "sender VARCHAR(50) NOT NULL, " +
                    "text CLOB NOT NULL, " +
                    "created_time VARCHAR(20) NOT NULL)");

            // 6. جدول أجهزة الدعم عن بعد (Remote Devices)
```

## 4. Database Methods — `DatabaseManager.java` (L742–L776)
```java
    public static void saveRoomMessage(int ticketId, String sender, String text, String time) {
        String sql = "INSERT INTO room_messages (ticket_id, sender, text, created_time) VALUES (?, ?, ?, ?)";
        try (Connection conn = getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, ticketId);
            ps.setString(2, sender);
            ps.setString(3, text);
            ps.setString(4, time);
            ps.executeUpdate();
        } catch (SQLException e) {
            System.err.println("Save Room Message error: " + e.getMessage());
        }
    }

    public static List<EnterpriseWebServer.ChatMessage> getRoomMessages(int ticketId) {
        List<EnterpriseWebServer.ChatMessage> list = new ArrayList<>();
        String sql = "SELECT sender, text, created_time FROM room_messages WHERE ticket_id = ? ORDER BY id ASC";
        try (Connection conn = getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, ticketId);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    EnterpriseWebServer.ChatMessage cm = new EnterpriseWebServer.ChatMessage(
                            rs.getString("sender"), "Direct", rs.getString("text")
                    );
                    cm.time = rs.getString("created_time");
                    list.add(cm);
                }
            }
        } catch (SQLException e) {
            System.err.println("Get Room Messages error: " + e.getMessage());
        }
        return list;
    }

    // ================== عمليات الملفات ==================

```

## 5. Frontend — `web/index.html` (L1101–L1181)
```javascript
    function populatePrivateRoomSelect() {
      const sel = document.getElementById('privateRoomSelect');
      if (!sel) return;
      const prev = currentPrivateTicketId ? String(currentPrivateTicketId) : sel.value;
      sel.innerHTML = '<option value="">Select Ticket Room...</option>';
      ticketsCache.forEach(t => {
        const opt = document.createElement('option');
        opt.value = String(t.id);
        opt.textContent = `#${t.id} - ${t.title} (${t.status})`;
        sel.appendChild(opt);
      });
      if (prev) sel.value = prev;
    }

    function switchPrivateRoom(val) {
      const id = parseInt(val, 10);
      if (!id) {
        currentPrivateTicketId = null;
        document.getElementById('privateRoomHeader').innerText = 'No Ticket Selected';
        document.getElementById('privateChatStream').innerHTML = `
          <div class="border border-slate-800 bg-surface-900/60 rounded-lg p-3 text-center text-xs text-slate-400">
            Select an active incident from the table or dropdown above to begin a dedicated 1-on-1 support session.
          </div>`;
        return;
      }
      currentPrivateTicketId = id;
      document.getElementById('privateRoomHeader').innerText = `Incident #${id}`;
      fetchPrivateMessages();
    }

    function openPrivateTicketRoom(ticketId) {
      currentPrivateTicketId = ticketId;
      document.getElementById('privateRoomHeader').innerText = `Incident #${ticketId}`;
      populatePrivateRoomSelect();
      switchView('private');
      fetchPrivateMessages();
    }

    async function fetchPrivateMessages() {
      if (!currentPrivateTicketId || pollingInFlight.priv) return;
      pollingInFlight.priv = true;
      try {
        const res = await fetch('/api/room_messages?ticketId=' + currentPrivateTicketId, { credentials: 'same-origin' });
        if (handleUnauthorizedResponse(res)) return;
        const container = document.getElementById('privateChatStream');
        if (res.status === 403) {
          container.innerHTML = '<div class="border border-rose-800/70 bg-rose-950/40 rounded-lg p-3 text-center text-xs text-rose-300">Access denied: this ticket conversation is assigned to another engineer.</div>';
          return;
        }
        if (!res.ok) return;
        const list = await res.json();
        container.innerHTML = list.length ? '' : '<div class="text-xs text-slate-500 text-center py-4">No direct messages for this ticket yet.</div>';
        list.forEach(m => {
          const div = document.createElement('div');
          div.className = "bg-surface-900 border border-slate-800 p-2.5 rounded text-xs";
          div.innerHTML = `<span class="font-semibold text-slate-300">${escapeHtml(m.sender)}:</span> <span class="text-slate-200">${escapeHtml(m.text)}</span>`;
          container.appendChild(div);
        });
        container.scrollTop = container.scrollHeight;
      } catch (err) {
      } finally {
        pollingInFlight.priv = false;
      }
    }

    async function handleSendPrivateChat(e) {
      e.preventDefault();
      const input = document.getElementById('privateChatInput');
      const text = input.value.trim();
      if (!text || !currentPrivateTicketId) return;
      input.value = '';

      const res = await fetch('/api/room_messages', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken || '' },
        body: JSON.stringify({ ticketId: currentPrivateTicketId, sender: currentUser, text })
      });
      if (!handleUnauthorizedResponse(res)) fetchPrivateMessages();
    }

```