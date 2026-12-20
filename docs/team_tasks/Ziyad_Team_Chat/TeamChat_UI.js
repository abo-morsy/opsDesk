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
