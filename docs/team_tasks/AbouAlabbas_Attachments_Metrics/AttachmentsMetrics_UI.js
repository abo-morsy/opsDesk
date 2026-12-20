    async function fetchTelemetry() {
      if (!isStaff() || pollingInFlight.metrics) return;
      pollingInFlight.metrics = true;
      try {
        const start = performance.now();
        const res = await fetch('/api/metrics', { credentials: 'same-origin' });
        if (handleUnauthorizedResponse(res) || !res.ok) return;
        const rtt = Math.round(performance.now() - start);
        document.getElementById('pingIndicator').innerText = `Ping: ${rtt}ms`;

        const data = await res.json();
        document.getElementById('metricPackets').innerText = data.packets || 0;
        document.getElementById('metricBandwidth').innerText = (data.bandwidthKb || 0) + ' KB';
        document.getElementById('metricEscalations').innerText = data.slaBreaches || 0;
        document.getElementById('sideUsers').innerText = data.activeUsers || 1;
      } catch (err) {
      } finally {
        pollingInFlight.metrics = false;
      }
    }

    async function fetchFiles() {
      if (pollingInFlight.files) return;
      pollingInFlight.files = true;
      try {
        const res = await fetch('/api/files', { credentials: 'same-origin' });
        if (handleUnauthorizedResponse(res) || !res.ok) return;
        const files = await res.json();
        const tbody = document.getElementById('filesTableBody');
        tbody.innerHTML = '';
        if (files.length === 0) {
          tbody.innerHTML = `<tr><td colspan="5" class="py-4 text-center text-slate-500 text-xs">No attachments logged.</td></tr>`;
          return;
        }
        files.forEach(f => {
          const tr = document.createElement('tr');
          tr.className = "hover:bg-slate-800/40 transition";
          tr.innerHTML = `
            <td class="py-2.5 px-3.5 font-medium text-slate-200">${escapeHtml(f.name)}</td>
            <td class="py-2.5 px-3.5 text-slate-400 font-mono text-[11px]">${f.size} B</td>
            <td class="py-2.5 px-3.5 text-slate-300">${escapeHtml(f.uploader)}</td>
            <td class="py-2.5 px-3.5 font-mono text-[10px] text-slate-400">${f.sha256.substring(0, 16)}...</td>
            <td class="py-2.5 px-3.5 text-right">
              <a href="/api/files/download?name=${encodeURIComponent(f.name)}" class="px-2 py-0.5 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded text-[11px] font-medium transition">
                Download
              </a>
            </td>
          `;
          tbody.appendChild(tr);
        });
      } catch (err) {
      } finally {
        pollingInFlight.files = false;
      }
    }

    async function handleFileUpload(input) {
      if (!input.files.length) return;
      const file = input.files[0];
      const formData = new FormData();
      formData.append('file', file);
      formData.append('uploader', currentUser);

      try {
        const res = await fetch('/api/files/upload', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'X-CSRF-Token': csrfToken || '' },
          body: formData
        });
        if (handleUnauthorizedResponse(res)) return;
        alert('File uploaded and hashed.');
        fetchFiles();
      } catch (err) {
        alert('Upload failed: ' + err);
      }
    }

    function downloadAuditReport() {
      window.open('/api/audit/report', '_blank');
    }

    function exportChatAudit() {
      window.open('/api/audit/report', '_blank');
    }

    function escapeHtml(str) {
      return (str || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    }

    async function generateEnrollToken() {
      const res = await fetch('/api/remote/enroll-token', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'X-CSRF-Token': csrfToken || '' }
      });
      if (handleUnauthorizedResponse(res)) return;
      const data = await res.json();
      if (data.status === 'OK') {
        document.getElementById('enrollTokenValue').innerText = data.enrollmentToken;
        document.getElementById('enrollTokenBox').classList.remove('hidden');
      }
    }
