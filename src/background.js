import { probeHosts, probeInTempTab, readTabSecurity, getCached, putCached, isProbeTab } from './probe.js';

const COLORS = {
  pq: '#2da44e',
  classic: '#e5484d',
  notls: '#e5484d',
  intercepted: '#f0b72f',
  error: '#8c959f',
  idle: '#9aa1a9',
};

// Draws a light bulb. Lit bulbs get a glow; the idle bulb is a flat grey outline.
function drawBulb(size, color, lit) {
  const c = new OffscreenCanvas(size, size);
  const g = c.getContext('2d');
  const s = size / 32;
  g.scale(s, s);
  const cx = 16, cy = 12.5, r = 9;

  if (lit) {
    const halo = g.createRadialGradient(cx, cy, r * 0.6, cx, cy, r + 5);
    halo.addColorStop(0, color + 'aa');
    halo.addColorStop(1, color + '00');
    g.fillStyle = halo;
    g.beginPath(); g.arc(cx, cy, r + 5, 0, Math.PI * 2); g.fill();
  }

  // Glass
  g.beginPath();
  g.arc(cx, cy, r, Math.PI * 0.8, Math.PI * 0.2);
  g.lineTo(cx + 4, 23);
  g.lineTo(cx - 4, 23);
  g.closePath();
  if (lit) {
    const fill = g.createRadialGradient(cx - 3, cy - 3, 1, cx, cy, r);
    fill.addColorStop(0, '#ffffff');
    fill.addColorStop(0.35, color);
    fill.addColorStop(1, color);
    g.fillStyle = fill;
    g.fill();
  } else {
    g.lineWidth = 2.2;
    g.strokeStyle = color;
    g.stroke();
  }

  // Screw base
  g.fillStyle = lit ? '#57606a' : color;
  g.beginPath(); g.roundRect(cx - 4.5, 24.5, 9, 2.4, 1.2); g.fill();
  g.beginPath(); g.roundRect(cx - 3.5, 28, 7, 2.4, 1.2); g.fill();

  return g.getImageData(0, 0, size, size);
}

function iconFor(verdict) {
  const lit = verdict && verdict !== 'error';
  const color = COLORS[verdict] || COLORS.idle;
  return { 16: drawBulb(16, color, lit), 32: drawBulb(32, color, lit) };
}

function setBadge(tabId, verdict) {
  // The tab can be closed in the meantime.
  chrome.action.setIcon({ tabId, imageData: iconFor(verdict) }).catch(() => {});
}

// Default icon for all tabs (grey bulb).
chrome.action.setIcon({ imageData: iconFor(null) });


const inflight = new Map(); // host -> Promise of result

// tabState: the host is the top page of the tab, so Chrome's own TLS state can be read.
async function probeOnce(tabId, host, { allowTempTab = false, tabState = true } = {}) {
  let r = { error: 'not read' };
  if (tabState) {
    try {
      r = await readTabSecurity(tabId);
    } catch (e) {
      r = { error: String(e.message || e) };
    }
  }
  // Fallback: send a test request from the page.
  if (r.error && !/debugger|attach/i.test(r.error)) {
    try {
      r = (await probeHosts(tabId, [host], { concurrency: 1, timeout: 6000 })).get(host);
    } catch (e) {
      r = { error: String(e.message || e) };
    }
  }
  // The page CSP or open DevTools can block the probe. Then use a clean background tab.
  if (allowTempTab && (!r || r.error)) {
    r = (await probeInTempTab([host], { concurrency: 1, timeout: 8000 })).get(host);
  }
  r = r || { error: 'no result' };
  if (r.error) r.verdict = 'error';
  return r;
}

const RETRY_DELAY_MS = 5000;

// Probes a host. If the probe fails, waits 5 s and tries one more time.
async function probeHost(tabId, host, opts) {
  let r = await probeOnce(tabId, host, opts);
  if (r.error) {
    await new Promise((res) => setTimeout(res, RETRY_DELAY_MS));
    const still = await chrome.tabs.get(tabId).catch(() => null);
    if (still) r = await probeOnce(tabId, host, opts);
  }
  // Errors are cached too (for 2 minutes), so that a failing site does not trigger a probe on every page load.
  // Do not cache a busy debugger (DevTools open, or a probe already running in this tab).
  if (!/debugger|attach/i.test(r.error || '')) await putCached(host, r);
  return r;
}

// Returns the result for the tab's host: from the cache, or from a new probe.
async function checkTab(tabId, { force = false, auto = false } = {}) {
  const tab = await chrome.tabs.get(tabId);
  let u;
  try { u = new URL(tab.url || tab.pendingUrl); } catch { return { verdict: 'none' }; }
  if (u.protocol === 'http:') {
    setBadge(tabId, 'notls');
    return { host: u.host, noTls: true, verdict: 'notls' };
  }
  if (u.protocol !== 'https:') {
    // Browser pages (new tab, settings, extensions, files) have no network connection.
    return auto ? null : { host: u.protocol === 'file:' ? 'Local file' : u.href.replace(/\/$/, ''), verdict: 'none' };
  }

  const host = u.host;
  let r = force ? null : await getCached(host);
  if (r) {
    r = { ...r, cached: true };
  } else {
    if (!inflight.has(host)) {
      inflight.set(host, probeHost(tabId, host, { allowTempTab: !auto }).finally(() => inflight.delete(host)));
    }
    r = await inflight.get(host);
  }
  // Only update the icon if the tab still shows the same host.
  const now = await chrome.tabs.get(tabId).catch(() => null);
  if (now && safeHost(now.url) === host) setBadge(tabId, r.verdict);
  return { host, ...r };
}

function safeHost(u) {
  try { return new URL(u).host; } catch { return ''; }
}

chrome.tabs.onUpdated.addListener(async (tabId, info, tab) => {
  if (info.status !== 'loading' && info.status !== 'complete') return;
  if (await isProbeTab(tabId)) return; // hidden test tab of a scan
  if (info.status === 'loading') {
    // Show the cached result at once, or the grey bulb.
    const host = tab.url?.startsWith('https:') ? safeHost(tab.url) : '';
    const r = host && await getCached(host);
    setBadge(tabId, r ? r.verdict : (tab.url?.startsWith('http:') ? 'notls' : null));
  } else if (info.status === 'complete') {
    checkTab(tabId, { auto: true }).catch(() => {});
  }
});

// Result for a host that is not the top page of the tab (an iframe or a form target).
async function checkOtherHost(tabId, host) {
  const c = await getCached(host);
  if (c) return { host, ...c, cached: true };
  if (!inflight.has(host)) {
    inflight.set(host, probeHost(tabId, host, { allowTempTab: true, tabState: false })
      .finally(() => inflight.delete(host)));
  }
  return { host, ...(await inflight.get(host)) };
}

async function checkUrl(tabId, tabHost, url) {
  if (url.protocol === 'http:') return { host: url.host, noTls: true, verdict: 'notls' };
  if (url.protocol !== 'https:') return null;
  return url.host === tabHost ? checkTab(tabId) : checkOtherHost(tabId, url.host);
}

// Called by the content script when a password field is used.
async function loginCheck(sender, action) {
  const tabId = sender.tab.id;
  const tabHost = safeHost(sender.tab.url);
  const pageUrl = new URL(sender.url);
  const page = await checkUrl(tabId, tabHost, pageUrl);
  let target = null;
  if (action) {
    let a;
    try { a = new URL(action, sender.url); } catch { a = null; }
    if (a && (a.host !== pageUrl.host || a.protocol !== pageUrl.protocol)) {
      target = await checkUrl(tabId, tabHost, a);
    }
  }
  return { page, target };
}

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (msg.type === 'loginCheck') {
    loginCheck(sender, msg.action)
      .then(reply, (e) => reply({ page: { error: String(e.message || e), verdict: 'error' } }));
    return true;
  }
  if (msg.type === 'checkTab') {
    checkTab(msg.tabId, { force: !!msg.force })
      .then(reply, (e) => reply({ error: String(e.message || e), verdict: 'error' }));
    return true;
  }
});
