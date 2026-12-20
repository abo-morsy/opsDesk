# تاسك زياد — Team Chat

## الملفات المسؤولة عن الجزء ده
- `EnterpriseWebServer.java` (السطور 673–711: `MessagesHandler`)
- `DatabaseManager.java` (السطور 95–102: جدول `messages`، والسطور 708–740: `saveMessage` / `getAllMessages`)
- `web/index.html` (السطور 909–973: `fetchMessages` / `renderChat` / `handleSendChat`)

## 1. Backend — `EnterpriseWebServer.java` (L673–L711)
```java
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







```

## 2. Database Schema — `DatabaseManager.java` (L95–L102)
```java
            stmt.execute("CREATE TABLE IF NOT EXISTS messages (" +
                    "id INT AUTO_INCREMENT PRIMARY KEY, " +
                    "sender VARCHAR(50) NOT NULL, " +
                    "role VARCHAR(30) NOT NULL, " +
                    "text CLOB NOT NULL, " +
                    "created_time VARCHAR(20) NOT NULL)");

            // 4. جدول مرفقات الملفات والهاش (Files Table)
```

## 3. Database Methods — `DatabaseManager.java` (L708–L740)
```java
    public static void saveMessage(String sender, String role, String text, String time) {
        String sql = "INSERT INTO messages (sender, role, text, created_time) VALUES (?, ?, ?, ?)";
        try (Connection conn = getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, sender);
            ps.setString(2, role);
            ps.setString(3, text);
            ps.setString(4, time);
            ps.executeUpdate();
        } catch (SQLException e) {
            System.err.println("Save Message error: " + e.getMessage());
        }
    }

    public static List<EnterpriseWebServer.ChatMessage> getAllMessages() {
        List<EnterpriseWebServer.ChatMessage> list = new CopyOnWriteArrayList<>();
        String sql = "SELECT sender, role, text, created_time FROM messages ORDER BY id ASC";
        try (Connection conn = getConnection(); Statement s = conn.createStatement(); ResultSet rs = s.executeQuery(sql)) {
            while (rs.next()) {
                EnterpriseWebServer.ChatMessage cm = new EnterpriseWebServer.ChatMessage(
                        rs.getString("sender"),
                        rs.getString("role"),
                        rs.getString("text")
                );
                cm.time = rs.getString("created_time");
                list.add(cm);
            }
        } catch (SQLException e) {
            System.err.println("Get Messages error: " + e.getMessage());
        }
        return list;
    }

    // ================== عمليات الغرف الخاصة ==================
```

## 4. Frontend — `web/index.html` (L909–L973)
```javascript
    async function fetchMessages() {
      if (pollingInFlight.messages) return;
      pollingInFlight.messages = true;
      try {
        const res = await fetch('/api/messages', { credentials: 'same-origin' });
        if (handleUnauthorizedResponse(res)) return;
        const list = await res.json();
        if (list.length !== lastMsgCount) {
          lastMsgCount = list.length;
          renderChat(list);
        }
      } catch (err) {
      } finally {
        pollingInFlight.messages = false;
      }
    }

    function renderChat(messages) {
      const container = document.getElementById('chatMessagesStream');
      container.innerHTML = `
        <div class="border border-slate-800 bg-surface-900/60 rounded-lg p-3 text-center text-xs text-slate-400">
          Channel history is encrypted using AES-128 and authenticated via TCP Port 8080.
        </div>
      `;

      messages.forEach(m => {
        const isMe = m.sender === currentUser;
        const msgDiv = document.createElement('div');
        msgDiv.className = `flex ${isMe ? 'justify-end' : 'justify-start'}`;

        const isAlert = m.text.includes('ALERT') || m.text.includes('BREACH');

        msgDiv.innerHTML = `
          <div class="max-w-[70%] ${isMe ? 'bg-blue-600 text-white rounded-lg' : isAlert ? 'bg-rose-950/40 border border-rose-800/60 text-rose-200 rounded-lg' : 'bg-surface-900 border border-slate-800 text-slate-200 rounded-lg'} px-3 py-2 text-xs">
            <div class="flex items-center gap-2 mb-0.5 text-[10px]">
              <span class="font-semibold ${isMe ? 'text-blue-100' : 'text-slate-300'}">${m.sender}</span>
              <span class="uppercase tracking-wider ${m.role === 'IT_Support' ? 'text-purple-300' : 'text-blue-300'}">${m.role}</span>
              <span class="text-slate-400 ml-auto">${m.time || ''}</span>
            </div>
            <p class="leading-relaxed">${escapeHtml(m.text)}</p>
          </div>
        `;
        container.appendChild(msgDiv);
      });
      container.scrollTop = container.scrollHeight;
    }

    async function handleSendChat(e) {
      e.preventDefault();
      const input = document.getElementById('chatInput');
      const text = input.value.trim();
      if (!text) return;
      input.value = '';

      try {
        const res = await fetch('/api/messages', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken || '' },
          body: JSON.stringify({ sender: currentUser, role: currentRole, text: text })
        });
        if (!handleUnauthorizedResponse(res)) fetchMessages();
      } catch (err) {}
    }

```