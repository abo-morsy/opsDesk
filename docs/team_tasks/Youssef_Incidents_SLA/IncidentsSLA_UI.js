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
