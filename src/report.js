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
  const m = h.match(/^(\d+)\.(\d+)\.\d+\.\d+$/);
  if (!m) return false;
  const [a, b] = [+m[1], +m[2]];
  return a === 10 || a === 127 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31) ||
         (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254);
}

async function collectHosts(days, max, skipPrivate) {
  const items = await chrome.history.search({ text: '', startTime: Date.now() - days * 864e5, maxResults: 1e6 });
  const visits = new Map();
  for (const it of items) {
    let u;
    try { u = new URL(it.url); } catch { continue; }
    if (u.protocol !== 'https:' && u.protocol !== 'http:') continue;
    if (skipPrivate && isPrivate(u.host)) continue;
    visits.set(u.host, (visits.get(u.host) || 0) + (it.visitCount || 1));
  }
  return [...visits].sort((a, b) => b[1] - a[1]).slice(0, max);
}

function render() {
  const sorted = [...data].sort((a, b) => {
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
  for (const r of data) counts[r.verdict] = (counts[r.verdict] || 0) + 1;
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

$('start').onclick = async () => {
  $('start').disabled = true;
  $('csv').disabled = true;
  const hosts = await collectHosts(+$('days').value, +$('max').value, $('noPrivate').checked);
  data = hosts.map(([host, visits]) => ({ host, visits, verdict: 'pending' }));
  const byHost = new Map(data.map((r) => [r.host, r]));
  let done = 0;
  render();
  $('progress').textContent = `0 / ${data.length}`;
  let pending = false;
  await probeInTempTab(hosts.map(([h]) => h), {
    concurrency: 6,
    timeout: 10000,
    onResult: (host, res) => {
      Object.assign(byHost.get(host), res);
      if (!res.error) putCached(host, res);
      $('progress').textContent = `${++done} / ${data.length}`;
      if (!pending) { pending = true; requestAnimationFrame(() => { pending = false; render(); }); }
    },
  }).catch((e) => { $('progress').textContent = 'Scan failed: ' + (e.message || e); });
  render();
  $('start').disabled = false;
  $('csv').disabled = false;
};

$('csv').onclick = () => {
  const cols = ['host', 'visits', 'verdict', 'group', 'protocol', 'cipher', 'issuer', 'subject', 'error'];
  const esc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const csv = [cols.join(','), ...data.map((r) => cols.map((c) => esc(r[c])).join(','))].join('\r\n');
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }));
  a.download = `pqc-scan-${new Date().toISOString().slice(0, 10)}.csv`;
  a.click();
};
