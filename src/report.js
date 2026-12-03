import { probeInTempTab, putCached } from './probe.js';

const LABEL = { pq: 'PQ', classic: 'Classical', notls: 'No TLS', intercepted: 'Antivirus', error: 'Error', pending: '…' };
const ORDER = { notls: 0, classic: 1, intercepted: 2, error: 3, pq: 4, pending: 5 };
const $ = (id) => document.getElementById(id);

let data = [];
let sortKey = 'verdict', sortDir = 1;

function isPrivate(host) {
  const h = host.replace(/:\d+$/, '').replace(/^\[|\]$/g, '');
  if (h === 'localhost' || h.endsWith('.local') || h.endsWith('.lan') || h.endsWith('.home') || h.endsWith('.internal')) return true;
  if (h.includes(':')) return true; // IPv6 literal
  if (!h.includes('.')) return true; // single-label name, for example a NAS on the LAN
  const m = h.match(/^(\d+)\.(\d+)\.\d+\.\d+$/);
  if (!m) return false;
  const [a, b] = [+m[1], +m[2]];
  return a === 10 || a === 127 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31) ||
         (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254);
}

async function collectHosts(days, max, skipPrivate) {
  const items = await chrome.history.search({ text: '', startTime: Date.now() - days * 864e5, maxResults: 1e6 });
  const hosts = new Map(); // host -> { visits, https }
  for (const it of items) {
    let u;
    try { u = new URL(it.url); } catch { continue; }
    if (u.protocol !== 'https:' && u.protocol !== 'http:') continue;
    if (skipPrivate && isPrivate(u.host)) continue;
    const e = hosts.get(u.host) || { visits: 0, https: false };
    e.visits += it.visitCount || 1;
    e.https ||= u.protocol === 'https:';
    hosts.set(u.host, e);
  }
  return [...hosts].sort((a, b) => b[1].visits - a[1].visits).slice(0, max);
}

// Rows that match the site filter (case-insensitive substring of the host name).
function visibleRows() {
  const q = $('filter').value.trim().toLowerCase();
  return q ? data.filter((r) => r.host.toLowerCase().includes(q)) : data;
}

function render() {
  const rows = visibleRows();
  $('shown').textContent = rows.length === data.length ? '' : `${rows.length} of ${data.length} shown`;
  const sorted = [...rows].sort((a, b) => {
    const va = sortKey === 'verdict' ? ORDER[a.verdict] : a[sortKey] ?? '';
    const vb = sortKey === 'verdict' ? ORDER[b.verdict] : b[sortKey] ?? '';
    return (va > vb ? 1 : va < vb ? -1 : b.visits - a.visits) * sortDir;
  });
  const tbody = $('rows');
  tbody.innerHTML = '';
  for (const r of sorted) {
    const tr = tbody.insertRow();
    const c = tr.insertCell();
    c.className = 'c-verdict';
    c.innerHTML = `<span class="dot ${r.verdict}"></span>`;
    c.append(LABEL[r.verdict]);
    for (const k of ['host', 'visits', 'group', 'protocol', 'issuer', 'error']) {
      const td = tr.insertCell();
      td.className = 'c-' + k;
      const text = String(r[k] ?? '');
      if (k === 'issuer' || k === 'error') {
        const div = document.createElement('div');
        div.className = 'clip';
        div.textContent = text;
        div.title = text; // full text on hover
        td.append(div);
      } else {
        td.textContent = text;
      }
    }
  }
  const counts = {};
  for (const r of rows) counts[r.verdict] = (counts[r.verdict] || 0) + 1;
  $('summary').innerHTML = '';
  for (const v of ['pq', 'classic', 'notls', 'intercepted', 'error']) {
    if (!counts[v]) continue;
    const s = document.createElement('span');
    s.className = 'chip ' + v;
    s.textContent = `${LABEL[v]}: ${counts[v]}`;
    $('summary').append(s);
  }
}

document.querySelectorAll('th').forEach((th) => th.onclick = () => {
  sortDir = sortKey === th.dataset.k ? -sortDir : 1;
  sortKey = th.dataset.k;
  render();
});

// Errors that a second try cannot fix.
const FINAL_ERRORS = /ERR_NAME_NOT_RESOLVED|ERR_BLOCKED_BY_CLIENT|ERR_CERT_|ERR_SSL_PROTOCOL_ERROR/;
const RETRY_DELAY_MS = 5000;

$('start').onclick = async () => {
  $('start').disabled = true;
  $('csv').disabled = true;
  const hosts = await collectHosts(+$('days').value, +$('max').value, $('noPrivate').checked);
  // Hosts visited only over HTTP are not probed: that connection had no encryption.
  data = hosts.map(([host, e]) => e.https
    ? { host, visits: e.visits, verdict: 'pending' }
    : { host, visits: e.visits, verdict: 'notls', noTls: true, error: 'visited over HTTP only' });
  const byHost = new Map(data.map((r) => [r.host, r]));
  const toProbe = data.filter((r) => r.verdict === 'pending').map((r) => r.host);
  let done = 0;
  let total = toProbe.length;
  let pending = false;
  let phase = 'Checking';
  let finished = false;
  const onResult = (host, res) => {
    if (finished) return; // ignore late results after the end of the scan
    const row = byHost.get(host);
    for (const k of Object.keys(row)) if (k !== 'host' && k !== 'visits') delete row[k];
    Object.assign(row, res);
    if (!res.error) putCached(host, res);
    $('progress').textContent = `${phase}: ${++done} / ${total}`;
    if (!pending) { pending = true; requestAnimationFrame(() => { pending = false; render(); }); }
  };
  render();
  $('progress').textContent = `${phase}: 0 / ${total}`;
  try {
    await probeInTempTab(toProbe, { concurrency: 6, timeout: 10000, onResult });
    // Retry failed hosts one time after 5 seconds, with less parallel load.
    const retry = data.filter((r) => r.verdict === 'error' && !FINAL_ERRORS.test(r.error || '')).map((r) => r.host);
    if (retry.length) {
      $('progress').textContent = `Retrying ${retry.length} sites in 5 s…`;
      await new Promise((r) => setTimeout(r, RETRY_DELAY_MS));
      done = 0;
      total = retry.length;
      phase = 'Retrying failed sites';
      await probeInTempTab(retry, { concurrency: 3, timeout: 15000, onResult });
    }
    finished = true;
    const errors = data.filter((r) => r.verdict === 'error').length;
    $('progress').textContent = `Done: ${data.length} sites, ${retry.length} retried, ${errors} still with errors.`;
  } catch (e) {
    finished = true;
    $('progress').textContent = 'Scan failed: ' + (e.message || e);
  }
  render();
  $('start').disabled = false;
  $('csv').disabled = false;
};

$('csv').onclick = () => {
  const cols = ['host', 'visits', 'verdict', 'group', 'protocol', 'cipher', 'issuer', 'subject', 'error'];
  const esc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const csv = [cols.join(','), ...visibleRows().map((r) => cols.map((c) => esc(r[c])).join(','))].join('\r\n');
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }));
  a.download = `pqc-scan-${new Date().toISOString().slice(0, 10)}.csv`;
  a.click();
};

$('filter').addEventListener('input', render);
