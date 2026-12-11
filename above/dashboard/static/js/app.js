/* ABOVE 3.0 dashboard JS (vanilla, no external CDN). */

function _getCanvas(id) {
  const el = document.getElementById(id);
  if (!el || !el.getContext) return null;
  return el;
}

function renderProtocolChart(canvasId, protocols) {
  const canvas = _getCanvas(canvasId);
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const entries = Object.entries(protocols || {}).sort((a,b) => b[1]-a[1]).slice(0, 10);
  drawBarChart(ctx, canvas, entries, {
    title: '',
    colorA: '#4ea1ff',
    colorB: '#39d98a',
    emptyText: 'No protocol data'
  });
}

function renderSeverityChart(canvasId, findings) {
  const canvas = _getCanvas(canvasId);
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const counts = {critical:0, high:0, medium:0, low:0};
  (findings || []).forEach(f => {
    const s = String(f.severity || 'low').toLowerCase();
    if (counts[s] === undefined) counts[s] = 0;
    counts[s] += 1;
  });
  const entries = Object.entries(counts);
  drawBarChart(ctx, canvas, entries, {
    title: '',
    colors: {
      critical: '#ff5f7a',
      high: '#ff9a57',
      medium: '#ffd166',
      low: '#62d6a2'
    },
    emptyText: 'No findings'
  });
}

function drawBarChart(ctx, canvas, entries, opts) {
  const dpr = window.devicePixelRatio || 1;
  const width = canvas.clientWidth || canvas.width || 600;
  const height = canvas.clientHeight || canvas.height || 220;
  canvas.width = width * dpr;
  canvas.height = height * dpr;
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, width, height);

  // Background
  ctx.fillStyle = '#0a1322';
  ctx.fillRect(0, 0, width, height);

  const pad = {l: 42, r: 16, t: 16, b: 40};
  const innerW = width - pad.l - pad.r;
  const innerH = height - pad.t - pad.b;

  if (!entries.length) {
    ctx.fillStyle = '#96a7c4';
    ctx.font = '14px sans-serif';
    ctx.fillText(opts.emptyText || 'No data', pad.l, pad.t + 20);
    return;
  }

  const max = Math.max(...entries.map(e => Number(e[1]) || 0), 1);
  const barGap = 10;
  const barW = Math.max(20, (innerW - barGap * (entries.length + 1)) / entries.length);

  // Grid lines
  ctx.strokeStyle = '#1d2b42';
  ctx.lineWidth = 1;
  for (let i = 0; i <= 4; i++) {
    const y = pad.t + innerH - (innerH * i / 4);
    ctx.beginPath();
    ctx.moveTo(pad.l, y);
    ctx.lineTo(width - pad.r, y);
    ctx.stroke();
    ctx.fillStyle = '#7f90ab';
    ctx.font = '11px sans-serif';
    ctx.fillText(String(Math.round(max * i / 4)), 6, y + 4);
  }

  entries.forEach((entry, i) => {
    const label = String(entry[0]);
    const value = Number(entry[1]) || 0;
    const x = pad.l + barGap + i * (barW + barGap);
    const h = (value / max) * innerH;
    const y = pad.t + innerH - h;

    // Bar
    let color = (opts.colors && opts.colors[label]) || null;
    if (!color) {
      // gradient-like alternating
      color = i % 2 === 0 ? (opts.colorA || '#4ea1ff') : (opts.colorB || '#39d98a');
    }
    ctx.fillStyle = color;
    roundRect(ctx, x, y, barW, Math.max(2, h), 4);
    ctx.fill();

    // Value
    ctx.fillStyle = '#dbe7fb';
    ctx.font = '11px sans-serif';
    ctx.textAlign = 'center';
    ctx.fillText(String(value), x + barW/2, y - 5);

    // Label
    ctx.fillStyle = '#96a7c4';
    ctx.font = '11px sans-serif';
    const short = label.length > 8 ? label.slice(0,7) + '…' : label;
    ctx.fillText(short, x + barW/2, height - 10);
    ctx.textAlign = 'start';
  });
}

function roundRect(ctx, x, y, w, h, r) {
  r = Math.min(r, w/2, h/2);
  ctx.beginPath();
  ctx.moveTo(x+r, y);
  ctx.arcTo(x+w, y, x+w, y+h, r);
  ctx.arcTo(x+w, y+h, x, y+h, r);
  ctx.arcTo(x, y+h, x, y, r);
  ctx.arcTo(x, y, x+w, y, r);
  ctx.closePath();
}

function startLiveMonitor() {
  const statusEl = document.getElementById('wsStatus');
  let ws;
  function connect() {
    const proto = location.protocol === 'https:' ? 'wss' : 'ws';
    ws = new WebSocket(proto + '://' + location.host + '/ws/monitor');
    ws.onopen = () => { if (statusEl) statusEl.textContent = 'Connected'; };
    ws.onclose = () => { if (statusEl) statusEl.textContent = 'Disconnected (retrying...)'; setTimeout(connect, 3000); };
    ws.onerror = () => { if (statusEl) statusEl.textContent = 'WebSocket error'; };
    ws.onmessage = (ev) => {
      try {
        const data = JSON.parse(ev.data);
        updateLiveSummary(data.summary || {});
        if (data.protocols) renderProtocolChart('liveChart', data.protocols);
      } catch (e) {}
    };
  }
  connect();
}

function updateLiveSummary(s) {
  const set = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = String(val); };
  set('liveStatus', s.status || '');
  set('livePackets', s.packets ?? 0);
  set('liveDevices', s.devices ?? 0);
  set('liveFindings', s.findings ?? 0);
  set('liveBytes', s.bytes ?? 0);
  set('liveProtocols', s.protocols ?? 0);
}

function filterTable(inputId, tableId) {
  const q = (document.getElementById(inputId).value || '').toLowerCase();
  document.querySelectorAll('#' + tableId + ' tbody tr').forEach(tr => {
    const text = tr.innerText.toLowerCase();
    tr.style.display = (!q || text.includes(q)) ? '' : 'none';
  });
}

function renderTopology(containerId, relationships) {
  const container = document.getElementById(containerId);
  if (!container) return;
  const width = container.clientWidth || 900;
  const height = 420;

  // Build nodes/edges
  const nodeMap = new Map();
  function addNode(id, type) {
    if (!nodeMap.has(id)) nodeMap.set(id, {id, type: type || 'node'});
    return nodeMap.get(id);
  }
  const edges = [];
  (relationships || []).forEach(r => {
    const s = String(r.source || '');
    const t = String(r.target || '');
    if (!s || !t) return;
    addNode(s, r.type === 'segment' ? 'segment' : (r.type === 'infrastructure' ? 'infra' : 'node'));
    addNode(t, r.type === 'segment' ? 'segment' : 'node');
    edges.push({source: s, target: t, type: r.type || '', confidence: r.confidence || ''});
  });

  // Ensure at least something is visible
  if (nodeMap.size === 0) {
    container.innerHTML = '<div style="padding:20px;color:#96a7c4">No topology data available.</div>';
    return;
  }

  const nodes = Array.from(nodeMap.values()).slice(0, 80);
  // Simple circular layout
  const cx = width / 2, cy = height / 2;
  const radius = Math.min(width, height) * 0.35;
  nodes.forEach((n, i) => {
    const angle = (2 * Math.PI * i) / Math.max(nodes.length, 1);
    n.x = cx + radius * Math.cos(angle);
    n.y = cy + radius * Math.sin(angle);
  });
  const pos = new Map(nodes.map(n => [n.id, n]));

  let svg = `<svg viewBox="0 0 ${width} ${height}" xmlns="http://www.w3.org/2000/svg">`;
  svg += `<defs><filter id="glow"><feGaussianBlur stdDeviation="2" result="coloredBlur"/><feMerge><feMergeNode in="coloredBlur"/><feMergeNode in="SourceGraphic"/></feMerge></filter></defs>`;
  // Edges
  edges.slice(0, 200).forEach(e => {
    const a = pos.get(e.source), b = pos.get(e.target);
    if (!a || !b) return;
    const color = e.type === 'segment' ? '#2f6ea5' : (e.type === 'infrastructure' ? '#39d98a' : '#4a6282');
    svg += `<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="${color}" stroke-width="1.2" stroke-opacity="0.7" />`;
  });
  // Nodes
  nodes.forEach(n => {
    const isSeg = n.id.startsWith('vlan:') || n.id === 'network';
    const isInfra = n.type === 'infra';
    const r = isSeg ? 18 : (isInfra ? 12 : 9);
    const fill = isSeg ? '#183a5a' : (isInfra ? '#164238' : '#1a2942');
    const stroke = isSeg ? '#4ea1ff' : (isInfra ? '#39d98a' : '#7aa2d6');
    const label = n.id.length > 18 ? n.id.slice(0, 16) + '…' : n.id;
    svg += `<circle cx="${n.x}" cy="${n.y}" r="${r}" fill="${fill}" stroke="${stroke}" stroke-width="1.5" />`;
    svg += `<text x="${n.x}" y="${n.y + r + 14}" fill="#b9c9e3" font-size="10" text-anchor="middle">${escapeHtml(label)}</text>`;
  });
  svg += '</svg>';
  container.innerHTML = svg;
}

function escapeHtml(s) {
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

window.renderProtocolChart = renderProtocolChart;
window.renderSeverityChart = renderSeverityChart;
window.startLiveMonitor = startLiveMonitor;
window.filterTable = filterTable;
window.renderTopology = renderTopology;
