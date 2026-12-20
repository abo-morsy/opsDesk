    async function fetchRemoteDevices() {
      try {
        const res = await fetch('/api/remote/devices', { credentials: 'same-origin' });
        if (handleUnauthorizedResponse(res)) return;
        const list = await res.json();
        const tbody = document.getElementById('remoteDevicesBody');
        tbody.innerHTML = list.length ? '' : '<tr><td colspan="5" class="py-4 text-center text-slate-500">No devices enrolled.</td></tr>';
        list.forEach(d => {
          const online = d.connectionStatus === 'ONLINE' && !d.isRevoked;
          const tr = document.createElement('tr');
          tr.innerHTML = `
            <td class="py-2 px-3.5 font-mono text-slate-200">${escapeHtml(d.deviceId)}</td>
            <td class="py-2 px-3.5 text-slate-300">${escapeHtml(d.deviceName)}</td>
            <td class="py-2 px-3.5 text-slate-400">${escapeHtml(d.ownerUsername)}</td>
            <td class="py-2 px-3.5">${d.isRevoked ? '<span class="text-rose-400">REVOKED</span>' : (online ? '<span class="text-emerald-400">ONLINE</span>' : '<span class="text-slate-500">OFFLINE</span>')}</td>
            <td class="py-2 px-3.5 text-right space-x-1">
              ${isStaff() && online ? `<button onclick="requestRemoteSession('${escapeHtml(d.deviceId)}')" class="px-2 py-0.5 bg-blue-600 hover:bg-blue-500 text-white rounded text-[10px]">Request</button>` : ''}
              ${!d.isRevoked ? `<button onclick="revokeRemoteDevice('${escapeHtml(d.deviceId)}')" class="px-2 py-0.5 bg-rose-700 hover:bg-rose-600 text-white rounded text-[10px]">Revoke</button>` : ''}
            </td>`;
          tbody.appendChild(tr);
        });
      } catch (e) {}
    }

    let selectedRemoteTicketId = 0;

    function startRemoteForTicket(ticketId, creator) {
      selectedRemoteTicketId = ticketId;
      const badge = document.getElementById('activeRemoteTicketBadge');
      if (badge) {
        badge.innerHTML = `Linking next session to Ticket <strong>#${ticketId}</strong> (${escapeHtml(creator)}) <button onclick="clearRemoteTicketLink()" class="ml-2 underline text-slate-400">Clear</button>`;
        badge.classList.remove('hidden');
      }
      switchView('remote');
    }

    function clearRemoteTicketLink() {
      selectedRemoteTicketId = 0;
      const badge = document.getElementById('activeRemoteTicketBadge');
      if (badge) badge.classList.add('hidden');
    }

    function formatSessionDuration(createdAt, updatedAt, state) {
      const endMs = ['REQUESTED','AWAITING_CONSENT','ACCEPTED','CONNECTING','ACTIVE'].includes(state) ? Date.now() : (updatedAt || createdAt);
      const sec = Math.max(0, Math.floor((endMs - (createdAt || endMs)) / 1000));
      const m = Math.floor(sec / 60), s = sec % 60;
      return `${m}m ${s}s`;
    }

    async function fetchRemoteSessions() {
      try {
        const res = await fetch('/api/remote/sessions', { credentials: 'same-origin' });
        if (handleUnauthorizedResponse(res)) return;
        const list = await res.json();
        const tbody = document.getElementById('remoteSessionsBody');
        tbody.innerHTML = list.length ? '' : '<tr><td colspan="7" class="py-4 text-center text-slate-500">No remote sessions.</td></tr>';
        const banner = document.getElementById('employeeControlBanner');
        let showBanner = false;
        list.forEach(s => {
          const isOwner = s.ownerUsername === currentUser;
          const canDisconnect = ['REQUESTED','AWAITING_CONSENT','ACCEPTED','CONNECTING','ACTIVE'].includes(s.state);
          if (isOwner && s.state === 'ACTIVE' && s.controlState === 'CONTROL_AWAITING_CONSENT') {
            showBanner = true;
            document.getElementById('employeeControlBannerText').innerText =
              `Support engineer "${s.supportUsername}" is requesting mouse & keyboard control for session ${s.sessionId}.`;
            document.getElementById('employeeControlBannerActions').innerHTML = `
              <button onclick="answerControlConsent('${escapeHtml(s.sessionId)}','ACCEPT')" class="px-2.5 py-1 bg-emerald-600 hover:bg-emerald-500 text-white rounded text-[11px]">Approve Control</button>
              <button onclick="answerControlConsent('${escapeHtml(s.sessionId)}','REJECT')" class="px-2.5 py-1 bg-rose-600 hover:bg-rose-500 text-white rounded text-[11px]">Reject Control</button>`;
          } else if (isOwner && s.state === 'ACTIVE' && s.controlState === 'CONTROL_ACTIVE') {
            showBanner = true;
            document.getElementById('employeeControlBannerText').innerText =
              `REMOTE CONTROL ACTIVE: "${s.supportUsername}" currently has mouse & keyboard control on session ${s.sessionId}.`;
            document.getElementById('employeeControlBannerActions').innerHTML = `
              <button onclick="stopRemoteControl('${escapeHtml(s.sessionId)}')" class="px-2.5 py-1 bg-rose-600 hover:bg-rose-500 text-white rounded text-[11px] font-semibold">Stop Control Immediately</button>`;
          } else if (isOwner && s.state === 'ACTIVE' && !showBanner) {
            showBanner = true;
            document.getElementById('employeeControlBannerText').innerText =
              `SCREEN SHARING ACTIVE: "${s.supportUsername}" is viewing your screen on session ${s.sessionId}${s.ticketId > 0 ? ' (Ticket #' + s.ticketId + ')' : ''}.`;
            document.getElementById('employeeControlBannerActions').innerHTML = `
              <button onclick="disconnectRemoteSession('${escapeHtml(s.sessionId)}')" class="px-2.5 py-1 bg-rose-600 hover:bg-rose-500 text-white rounded text-[11px]">Disconnect</button>`;
          }
          const tr = document.createElement('tr');
          tr.innerHTML = `
            <td class="py-2 px-3.5 font-mono text-slate-200">${escapeHtml(s.sessionId)}</td>
            <td class="py-2 px-3.5 font-mono text-indigo-300">${s.ticketId > 0 ? ('#' + s.ticketId) : '-'}</td>
            <td class="py-2 px-3.5 font-mono text-slate-300">${escapeHtml(s.deviceId)}</td>
            <td class="py-2 px-3.5 text-slate-300">${escapeHtml(s.supportUsername)}</td>
            <td class="py-2 px-3.5 font-mono text-slate-400">${formatSessionDuration(s.createdAt, s.updatedAt, s.state)}</td>
            <td class="py-2 px-3.5 font-semibold text-blue-300">${escapeHtml(s.state)} <span class="text-[10px] text-slate-400">(${escapeHtml(s.controlState || 'CONTROL_NONE')})</span></td>
            <td class="py-2 px-3.5 text-right space-x-1">
              ${isOwner && s.state === 'AWAITING_CONSENT' ? `
                <button onclick="answerConsent('${escapeHtml(s.sessionId)}','ACCEPT')" class="px-2 py-0.5 bg-emerald-600 hover:bg-emerald-500 text-white rounded text-[10px]">Approve</button>
                <button onclick="answerConsent('${escapeHtml(s.sessionId)}','REJECT')" class="px-2 py-0.5 bg-rose-600 hover:bg-rose-500 text-white rounded text-[10px]">Reject</button>
              ` : ''}
              ${isStaff() && s.state === 'ACTIVE' ? `
                <button onclick="openScreenViewer('${escapeHtml(s.sessionId)}','${escapeHtml(s.deviceId)}')" class="px-2 py-0.5 bg-blue-600 hover:bg-blue-500 text-white rounded text-[10px]">View Screen</button>
              ` : ''}
              ${canDisconnect ? `<button onclick="disconnectRemoteSession('${escapeHtml(s.sessionId)}')" class="px-2 py-0.5 bg-slate-700 hover:bg-slate-600 text-white rounded text-[10px]">Disconnect</button>` : ''}
            </td>`;
          tbody.appendChild(tr);
        });
        if (showBanner) banner.classList.remove('hidden');
        else banner.classList.add('hidden');
      } catch (e) {}
    }

    async function requestRemoteSession(deviceId) {
      const payload = selectedRemoteTicketId > 0 ? { deviceId, ticketId: selectedRemoteTicketId } : { deviceId };
      const res = await fetch('/api/remote/sessions/request', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken || '' },
        body: JSON.stringify(payload)
      });
      if (!handleUnauthorizedResponse(res)) {
        clearRemoteTicketLink();
        fetchRemoteSessions();
      }
    }

    async function answerConsent(sessionId, decision) {
      const res = await fetch('/api/remote/sessions/consent', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken || '' },
        body: JSON.stringify({ sessionId, decision })
      });
      if (!handleUnauthorizedResponse(res)) fetchRemoteSessions();
    }

    async function disconnectRemoteSession(sessionId) {
      const res = await fetch('/api/remote/sessions/disconnect', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken || '' },
        body: JSON.stringify({ sessionId })
      });
      if (!handleUnauthorizedResponse(res)) fetchRemoteSessions();
    }

    async function revokeRemoteDevice(deviceId) {
      const res = await fetch('/api/remote/devices/revoke', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken || '' },
        body: JSON.stringify({ deviceId })
      });
      if (!handleUnauthorizedResponse(res)) { fetchRemoteDevices(); fetchRemoteSessions(); }
    }

    let viewerSessionId = null;
    let viewerTimer = null;
    let viewerFrameCount = 0;
    let viewerFpsStart = Date.now();
    let viewerLastSeq = -1;

    function openScreenViewer(sessionId, deviceId) {
      viewerSessionId = sessionId;
      document.getElementById('viewerSessionLabel').innerText = `${deviceId} (${sessionId})`;
      document.getElementById('remoteViewerCard').classList.remove('hidden');
      startViewingSession();
    }

    async function startViewingSession() {
      if (!viewerSessionId) return;
      const mon = parseInt(document.getElementById('viewerMonitorSelect').value || '0', 10);
      const res = await fetch('/api/remote/stream/start', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken || '' },
        body: JSON.stringify({ sessionId: viewerSessionId, monitorIndex: mon })
      });
      if (handleUnauthorizedResponse(res)) return;
      if (viewerTimer) clearTimeout(viewerTimer);
      viewerFrameCount = 0;
      viewerFpsStart = Date.now();
      viewerPollingActive = true;
      pollScreenFrame();
    }

    function changeViewerMonitor() {
      if (viewerPollingActive) startViewingSession();
    }

    async function stopViewingSession() {
      viewerPollingActive = false;
      if (viewerTimer) { clearTimeout(viewerTimer); viewerTimer = null; }
      document.getElementById('viewerStatusBadge').innerText = 'STOPPED';
      if (!viewerSessionId) return;
      await fetch('/api/remote/stream/stop', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken || '' },
        body: JSON.stringify({ sessionId: viewerSessionId })
      });
    }

    let viewerPollingActive = false;

    async function pollScreenFrame() {
      if (!viewerSessionId || !viewerPollingActive) return;
      try {
        const res = await fetch('/api/remote/stream/frame?sessionId=' + encodeURIComponent(viewerSessionId), { credentials: 'same-origin' });
        if (handleUnauthorizedResponse(res)) { viewerPollingActive = false; return; }
        const data = await res.json();
        const badge = document.getElementById('viewerStatusBadge');
        const img = document.getElementById('remoteScreenImg');
        const ph = document.getElementById('viewerPlaceholder');

        if (!res.ok || data.status !== 'OK') {
          badge.innerText = data.sessionState || 'DISCONNECTED';
          ph.innerText = data.message || 'Session disconnected';
          ph.classList.remove('hidden');
          img.classList.add('hidden');
          viewerPollingActive = false;
          return;
        }

        badge.innerText = data.streamStatus || 'STREAMING';
        updateControlBadge(data.controlState || 'CONTROL_NONE');
        const sel = document.getElementById('viewerMonitorSelect');
        if (data.monitorCount && sel.options.length !== data.monitorCount) {
          const cur = sel.value;
          sel.innerHTML = '';
          for (let i = 0; i < data.monitorCount; i++) {
            const opt = document.createElement('option');
            opt.value = String(i);
            opt.text = 'Monitor ' + i;
            sel.appendChild(opt);
          }
          sel.value = parseInt(cur, 10) < data.monitorCount ? cur : '0';
        }

        if (data.hasFrame && data.dataUrl) {
          if (data.seq !== viewerLastSeq) {
            img.src = data.dataUrl;
            img.classList.remove('hidden');
            ph.classList.add('hidden');
            viewerLastSeq = data.seq;
            viewerFrameCount++;
          }
          const elapsedSec = (Date.now() - viewerFpsStart) / 1000;
          if (elapsedSec >= 1) {
            const fps = (viewerFrameCount / elapsedSec).toFixed(1);
            document.getElementById('viewerQualityFps').innerText = `${fps} FPS | ${data.width}x${data.height}`;
            viewerFrameCount = 0;
            viewerFpsStart = Date.now();
          }
        }
      } catch (e) {
      } finally {
        if (viewerPollingActive && viewerSessionId) {
          viewerTimer = setTimeout(pollScreenFrame, 30);
        }
      }
    }

    let activeControlState = 'CONTROL_NONE';
    let lastMouseMoveSent = 0;

    function updateControlBadge(cs) {
      activeControlState = cs;
      const badge = document.getElementById('viewerControlBadge');
      const reqBtn = document.getElementById('btnRequestControl');
      const stopBtn = document.getElementById('btnStopControl');
      if (cs === 'CONTROL_ACTIVE') {
        badge.innerText = 'CONTROL ACTIVE';
        badge.className = 'px-1.5 py-0.5 rounded text-[10px] font-semibold bg-emerald-900 text-emerald-300 border border-emerald-700';
        reqBtn.classList.add('hidden');
        stopBtn.classList.remove('hidden');
      } else if (cs === 'CONTROL_AWAITING_CONSENT') {
        badge.innerText = 'WAITING APPROVAL';
        badge.className = 'px-1.5 py-0.5 rounded text-[10px] font-medium bg-amber-900 text-amber-300 border border-amber-700';
        reqBtn.classList.add('hidden');
        stopBtn.classList.remove('hidden');
      } else {
        badge.innerText = 'VIEW ONLY';
        badge.className = 'px-1.5 py-0.5 rounded text-[10px] font-medium bg-slate-800 text-slate-400';
        reqBtn.classList.remove('hidden');
        stopBtn.classList.add('hidden');
      }
    }

    async function requestRemoteControl() {
      if (!viewerSessionId) return;
      const res = await fetch('/api/remote/control/request', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken || '' },
        body: JSON.stringify({ sessionId: viewerSessionId })
      });
      if (!handleUnauthorizedResponse(res)) {
        const d = await res.json();
        if (d.controlState) updateControlBadge(d.controlState);
      }
    }

    async function answerControlConsent(sessionId, decision) {
      const res = await fetch('/api/remote/control/consent', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken || '' },
        body: JSON.stringify({ sessionId, decision })
      });
      if (!handleUnauthorizedResponse(res)) fetchRemoteSessions();
    }

    async function stopRemoteControl(sid) {
      const targetSid = sid || viewerSessionId;
      if (!targetSid) return;
      const res = await fetch('/api/remote/control/stop', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken || '' },
        body: JSON.stringify({ sessionId: targetSid })