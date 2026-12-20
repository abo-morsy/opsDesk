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
