document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("[data-sim]").forEach((btn) => {
    btn.addEventListener("click", () => sim(btn.dataset.sim));
  });

  document.querySelectorAll("[data-tab]").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  const exportBtn = document.querySelector("[data-download-url]");
  exportBtn?.addEventListener("click", () => {
    downloadFile(exportBtn.dataset.downloadUrl, exportBtn.dataset.downloadName);
  });

  document.getElementById("filter-type")?.addEventListener("change", refresh);
  document.getElementById("search-q")?.addEventListener("input", refresh);
  document.getElementById("allow-ip-btn")?.addEventListener("click", allowIpPrompt);
  document.getElementById("clear-logs-btn")?.addEventListener("click", clearLogs);
});

function handleDashboardClick(event) {
  const target = event.target.closest("[data-action]");
  if (!target || !document.contains(target)) {
    return;
  }

  const action = target.dataset.action;
  switch (action) {
    case "sim":
      if (target.dataset.sim && typeof sim === "function") {
        sim(target.dataset.sim);
      }
      break;
    case "download":
      if (target.dataset.url && target.dataset.filename && typeof downloadFile === "function") {
        downloadFile(target.dataset.url, target.dataset.filename);
      }
      break;
    case "tab":
      if (target.dataset.tab && typeof switchTab === "function") {
        switchTab(target.dataset.tab);
      }
      break;
    case "allow-ip":
      if (typeof allowIpPrompt === "function") {
        allowIpPrompt();
      }
      break;
    case "clear-logs":
      if (typeof clearLogs === "function") {
        clearLogs();
      }
      break;
    default:
      break;
  }
}

function handleDashboardChange(event) {
  const target = event.target.closest("[data-action='filter-refresh']");
  if (target && typeof refresh === "function") {
    refresh();
  }
}

function handleDashboardInput(event) {
  const target = event.target.closest("[data-action='search-refresh']");
  if (target && typeof refresh === "function") {
    refresh();
  }
}

document.addEventListener("DOMContentLoaded", () => {
  document.addEventListener("click", handleDashboardClick);
  document.addEventListener("change", handleDashboardChange);
  document.addEventListener("input", handleDashboardInput);
});

// Migrated from src/dashboard.html
const TOKEN = document.querySelector('meta[name="sentinel-token"]')?.content || '';

    function authHeaders(extra = {}) {
      return Object.assign({ 'X-Sentinel-Token': TOKEN }, extra);
    }

    function el(tag, text, className) {
      const node = document.createElement(tag);
      if (className) node.className = className;
      if (text !== undefined && text !== null) node.textContent = String(text);
      return node;
    }

    async function downloadFile(url, fallbackName) {
      const res = await fetch(url, { headers: authHeaders() });
      if (!res.ok) {
        alert('Download failed (HTTP ' + res.status + ')');
        return;
      }
      const blob = await res.blob();
      const objUrl = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = objUrl;
      link.download = fallbackName;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(objUrl);
    }

    function switchTab(name) {
      ['alerts', 'arp', 'pcaps', 'defense'].forEach(t => {
        document.getElementById('view-' + t).classList.toggle('hidden', t !== name);
        document.getElementById('tab-btn-' + t).classList.toggle('active', t === name);
      });
    }

    async function sim(type) {
      await fetch('/api/simulate/' + encodeURIComponent(type), { method: 'POST', headers: authHeaders() });
      refresh();
    }

    async function blockIpAction(ip) {
      const res = await fetch('/api/block', {
        method: 'POST',
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ ip })
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        alert('Block skipped: ' + (err.detail || res.status));
      }
      refresh();
    }

    async function unblockIpAction(ip) {
      await fetch('/api/unblock', {
        method: 'POST',
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ ip })
      });
      refresh();
    }

    async function allowIpPrompt() {
      const ip = prompt('Enter IP address to add to trusted allowlist:');
      if (!ip) return;
      await fetch('/api/allowlist', {
        method: 'POST',
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ ip })
      });
      refresh();
    }

    async function clearLogs() {
      await fetch('/api/alerts/clear', { method: 'POST', headers: authHeaders() });
      refresh();
    }

    function renderAlerts(alerts, blockedSet) {
      const tbody = document.getElementById('rows');
      const rows = alerts.map(a => {
        const tr = document.createElement('tr');
        const ts = (a.timestamp || '').slice(0, 19).replace('T', ' ');
        tr.appendChild(el('td', ts));

        const tdType = document.createElement('td');
        tdType.appendChild(el('span', a.type || 'UNKNOWN', 'badge'));
        if (a.simulated) {
          tdType.appendChild(el('span', 'SIMULATED', 'badge sim'));
        }
        tr.appendChild(tdType);

        tr.appendChild(el('td', a.service || '-'));

        const tdIp = document.createElement('td');
        tdIp.appendChild(el('code', a.source_ip || 'unknown'));
        tr.appendChild(tdIp);

        const tdDetail = document.createElement('td');
        const detail = a.summary || a.payload || a.query || (a.sample_ports ? 'Ports: ' + a.sample_ports.slice(0, 6).join(', ') : (a.spoofed_mac || ''));
        tdDetail.appendChild(document.createTextNode(String(detail)));

        if (a.pcap_evidence) {
          const fname = String(a.pcap_evidence).split('/').pop();
          const btn = el('button', 'Download PCAP', 'sm');
          btn.type = 'button';
          btn.addEventListener('click', () => downloadFile('/api/pcap/' + encodeURIComponent(fname), fname));
          tdDetail.appendChild(btn);
        }

        if (a.source_ip && a.type !== 'ARP_SPOOF' && a.auto_block !== false) {
          const isBlocked = blockedSet.has(a.source_ip);
          const blkBtn = el('button', isBlocked ? 'Unblock IP' : 'Block IP', isBlocked ? 'sm' : 'sm danger');
          blkBtn.type = 'button';
          blkBtn.addEventListener('click', () => isBlocked ? unblockIpAction(a.source_ip) : blockIpAction(a.source_ip));
          tdDetail.appendChild(blkBtn);
        }
        tr.appendChild(tdDetail);
        return tr;
      });
      tbody.replaceChildren(...rows);
    }

    function renderArp(arpTable) {
      const tbody = document.getElementById('arp-rows');
      if (!arpTable.length) {
        const tr = document.createElement('tr');
        const td = el('td', 'No ARP traffic observed yet (run with --iface wlan0 for LAN discovery)');
        td.colSpan = 3;
        tr.appendChild(td);
        tbody.replaceChildren(tr);
        return;
      }
      const rows = arpTable.map(r => {
        const tr = document.createElement('tr');
        const tdIp = document.createElement('td');
        tdIp.appendChild(el('code', r.ip));
        const tdMac = document.createElement('td');
        tdMac.appendChild(el('code', r.mac));
        const label = r.status === 'TRUSTED' ? 'Trusted Static Baseline' : (r.status === 'SPOOF_SUSPECT' ? 'Spoof Suspect (Pinned)' : 'Observed Baseline');
        tr.append(tdIp, tdMac, el('td', label));
        return tr;
      });
      tbody.replaceChildren(...rows);
    }

    function renderPcaps(pcaps) {
      const tbody = document.getElementById('pcap-rows');
      if (!pcaps.length) {
        const tr = document.createElement('tr');
        const td = el('td', 'No PCAP captures saved yet');
        td.colSpan = 4;
        tr.appendChild(td);
        tbody.replaceChildren(tr);
        return;
      }
      const rows = pcaps.map(p => {
        const tr = document.createElement('tr');
        const tdName = document.createElement('td');
        tdName.appendChild(el('code', p.filename));
        const tdAct = document.createElement('td');
        const btn = el('button', 'Download .pcap', 'sm');
        btn.type = 'button';
        btn.addEventListener('click', () => downloadFile('/api/pcap/' + encodeURIComponent(p.filename), p.filename));
        tdAct.appendChild(btn);
        tr.append(tdName, el('td', p.modified), el('td', p.size_kb + ' KB'), tdAct);
        return tr;
      });
      tbody.replaceChildren(...rows);
    }

    function renderActiveBlocks(blocks) {
      const box = document.getElementById('active-blocks-box');
      if (!blocks.length) {
        box.textContent = 'None active';
        return;
      }
      const items = blocks.map(b => {
        const div = document.createElement('div');
        div.style.marginBottom = '6px';
        div.appendChild(el('code', b.ip));
        const ttlText = b.remaining_seconds !== null ? ' (' + b.remaining_seconds + 's left)' : ' (permanent)';
        div.appendChild(document.createTextNode(ttlText));
        const btn = el('button', 'Unblock', 'sm');
        btn.type = 'button';
        btn.addEventListener('click', () => unblockIpAction(b.ip));
        div.appendChild(btn);
        return div;
      });
      box.replaceChildren(...items);
    }

    function renderTopAttackers(topAttackers) {
      const box = document.getElementById('top-attackers-box');
      if (!topAttackers.length) {
        box.textContent = 'None';
        return;
      }
      const items = topAttackers.map(pair => {
        const div = document.createElement('div');
        div.appendChild(el('code', pair.at(0)));
        div.appendChild(document.createTextNode(' — ' + pair.at(1) + ' events'));
        return div;
      });
      box.replaceChildren(...items);
    }

    async function refresh() {
      const t = document.getElementById('filter-type').value;
      const q = document.getElementById('search-q').value;
      const res = await fetch('/api/alerts?threat_type=' + encodeURIComponent(t) + '&q=' + encodeURIComponent(q), {
        headers: authHeaders()
      });
      if (!res.ok) return;
      const data = await res.json();
      document.getElementById('c-total').textContent = data.total;
      document.getElementById('c-sim').textContent = data.simulated_total || 0;
      document.getElementById('c-hp').textContent = data.by_type.HONEYPOT_HIT || 0;
      document.getElementById('c-scan').textContent = data.by_type.PORT_SCAN || 0;
      document.getElementById('c-adv').textContent = (data.by_type.ARP_SPOOF || 0) + (data.by_type.DNS_TUNNEL || 0);
      document.getElementById('c-pcap').textContent = data.pcaps.length;

      const banner = document.getElementById('integrity-banner');
      if (data.corrupted_lines > 0) {
        banner.textContent = 'Log Integrity Warning: ' + data.corrupted_lines + ' malformed JSONL record(s) skipped in alerts.jsonl.';
        banner.classList.remove('hidden');
      } else {
        banner.classList.add('hidden');
      }

      const blocks = data.active_blocks || [];
      const blockedSet = new Set(blocks.map(b => b.ip));
      renderAlerts(data.alerts || [], blockedSet);
      renderArp(data.arp_table || []);
      renderPcaps(data.pcaps || []);
      renderActiveBlocks(blocks);
      document.getElementById('allow-list-box').textContent = data.allowlist.length
        ? data.allowlist.join(', ')
        : '127.0.0.1 (System Default)';
      renderTopAttackers(data.top_attackers || []);
    }

    refresh();
    setInterval(refresh, 2500);
