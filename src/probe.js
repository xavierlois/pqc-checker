// Shared probe logic. Uses the Chrome DevTools Protocol through chrome.debugger,
// because it is the only extension API that exposes the TLS key exchange group.

const INTERCEPTORS = /avast|avg|kaspersky|eset|bitdefender|norton|mcafee|fortinet|zscaler|sophos|trend micro/i;

export function verdictOf(r) {
  if (!r) return 'unknown';
  if (r.error) return 'error';
  if (r.noTls) return 'notls';
  if (r.intercepted) return 'intercepted';
  return /mlkem|kyber/i.test(r.group || '') ? 'pq' : 'classic';
}

function safeHost(u) {
  try { return new URL(u).host; } catch { return ''; }
}

function fromResponse(resp) {
  if (!resp.url.startsWith('https:')) return { noTls: true, status: resp.status };
  const sd = resp.securityDetails;
  if (!sd) return { error: 'no security details' };
  return {
    status: resp.status,
    protocol: sd.protocol,
    group: sd.keyExchangeGroup || sd.keyExchange || '',
    cipher: sd.cipher,
    issuer: sd.issuer,
    subject: sd.subjectName,
    intercepted: INTERCEPTORS.test(sd.issuer || ''),
  };
}

// Sends one credential-less GET per host from inside the given tab and records
// the security details of the first response (or redirect) for that host.
export async function probeHosts(tabId, hosts, { concurrency = 6, timeout = 10000, onResult } = {}) {
  const target = { tabId };
  const wanted = new Set(hosts);
  const results = new Map();
  const reqHost = new Map();
  const waiters = new Map();

  const finish = (host, r) => {
    if (!results.has(host)) {
      r.verdict = verdictOf(r);
      results.set(host, r);
      onResult?.(host, r);
    }
    waiters.get(host)?.();
  };

  // A response without security details is a blocked response (for example by CORP).
  // Check such hosts later by navigation.
  const record = (host, resp) => {
    const r = fromResponse(resp);
    if (r.error === 'no security details') {
      blocked.add(host);
      waiters.get(host)?.();
    } else {
      finish(host, r);
    }
  };

  const listener = (src, method, p) => {
    if (src.tabId !== tabId) return;
    if (method === 'Network.requestWillBeSent') {
      if (p.redirectResponse) {
        const rh = safeHost(p.redirectResponse.url);
        if (wanted.has(rh)) record(rh, p.redirectResponse);
      }
      const h = safeHost(p.request.url);
      if (wanted.has(h)) reqHost.set(p.requestId, h);
    } else if (method === 'Network.responseReceived') {
      const h = safeHost(p.response.url);
      if (wanted.has(h)) record(h, p.response);
    } else if (method === 'Network.loadingFailed') {
      const h = reqHost.get(p.requestId);
      if (!h) return;
      reqHost.delete(p.requestId);
      // A Cross-Origin-Resource-Policy header blocks the probe before Chrome reports the
      // response (for example claude.ai, x.com). Check these hosts later by navigation.
      if (/BLOCKED_BY_RESPONSE/.test(p.errorText)) {
        blocked.add(h);
        waiters.get(h)?.();
        return;
      }
      finish(h, { error: p.errorText });
    }
  };

  const blocked = new Set();

  await chrome.debugger.attach(target, '1.3');
  chrome.debugger.onEvent.addListener(listener);
  try {
    await chrome.debugger.sendCommand(target, 'Network.enable');
    await chrome.debugger.sendCommand(target, 'Network.setCacheDisabled', { cacheDisabled: true });
    await chrome.debugger.sendCommand(target, 'Network.setBypassServiceWorker', { bypass: true }).catch(() => {});

    const one = (host) => new Promise((resolve) => {
      waiters.set(host, resolve);
      // On timeout, do not give up: check the host later by navigation.
      setTimeout(() => {
        if (results.has(host) || blocked.has(host)) return;
        blocked.add(host);
        resolve();
      }, timeout);
      const url = `https://${host}/`;
      const expr = `fetch(${JSON.stringify(url)},{mode:'no-cors',credentials:'omit',cache:'no-store'}).catch(()=>0),0`;
      chrome.debugger.sendCommand(target, 'Runtime.evaluate', { expression: expr })
        .catch((e) => finish(host, { error: String(e.message || e) }));
    });

    const queue = [...hosts];
    await Promise.all(Array.from({ length: Math.min(concurrency, queue.length) }, async () => {
      while (queue.length) await one(queue.shift());
    }));
  } finally {
    chrome.debugger.onEvent.removeListener(listener);
    await chrome.debugger.detach(target).catch(() => {});
  }

  const rest = [...blocked].filter((h) => !results.has(h));
  if (rest.length) {
    try {
      await probeByNavigation(rest, finish, timeout);
    } catch (e) {
      for (const h of rest) finish(h, { error: String(e.message || e) });
    }
  }
  return results;
}

// Fallback for hosts that block fetch probes: opens each host in a hidden tab with
// JavaScript disabled and reads the security details of the document response.
// Note: a navigation sends the cookies that Chrome has for the host.
async function probeByNavigation(hosts, finish, timeout) {
  const tab = await chrome.tabs.create({ url: 'about:blank', active: false });
  await markProbeTab(tab.id, true);
  await new Promise((r) => setTimeout(r, 300));
  const target = { tabId: tab.id };
  let current = null;
  let done = null;
  const listener = (src, method, p) => {
    if (src.tabId !== tab.id || !current) return;
    let resp = null;
    if (method === 'Network.requestWillBeSent' && p.redirectResponse && safeHost(p.redirectResponse.url) === current) {
      resp = p.redirectResponse;
    } else if (method === 'Network.responseReceived' && p.type === 'Document' && safeHost(p.response.url) === current) {
      resp = p.response;
    }
    if (!resp) return;
    // Chrome can send an internal redirect without security details first. Wait for the real response.
    const r = fromResponse(resp);
    if (r.error) return;
    finish(current, r);
    done?.();
  };
  chrome.debugger.onEvent.addListener(listener);
  try {
    await chrome.debugger.attach(target, '1.3');
    await chrome.debugger.sendCommand(target, 'Network.enable');
    await chrome.debugger.sendCommand(target, 'Network.setCacheDisabled', { cacheDisabled: true });
    await chrome.debugger.sendCommand(target, 'Page.enable');
    await chrome.debugger.sendCommand(target, 'Emulation.setScriptExecutionDisabled', { value: true });
    for (const host of hosts) {
      current = host;
      await new Promise((resolve) => {
        done = resolve;
        const fail = (error) => { finish(host, { error }); resolve(); };
        setTimeout(() => fail('timeout'), timeout);
        chrome.debugger.sendCommand(target, 'Page.navigate', { url: `https://${host}/` })
          .then((r) => { if (r?.errorText) fail(r.errorText); }, (e) => fail(String(e.message || e)));
      });
      current = null;
      await chrome.debugger.sendCommand(target, 'Page.stopLoading').catch(() => {});
    }
  } finally {
    chrome.debugger.onEvent.removeListener(listener);
    await chrome.debugger.detach(target).catch(() => {});
    await chrome.tabs.remove(tab.id).catch(() => {});
    await markProbeTab(tab.id, false);
  }
}

// Reads the TLS state that Chrome already has for the page in the tab (the
// same data as the DevTools "Privacy and security" panel). Sends no request.
export async function readTabSecurity(tabId, timeout = 3000) {
  const target = { tabId };
  let listener;
  const got = new Promise((resolve) => {
    listener = (src, method, p) => {
      if (src.tabId !== tabId || method !== 'Security.visibleSecurityStateChanged') return;
      const cs = p.visibleSecurityState?.certificateSecurityState;
      if (cs) resolve(cs);
    };
    chrome.debugger.onEvent.addListener(listener);
    setTimeout(() => resolve(null), timeout);
  });
  await chrome.debugger.attach(target, '1.3');
  try {
    await chrome.debugger.sendCommand(target, 'Security.enable');
    const cs = await got;
    if (!cs) return { error: 'no security state' };
    const r = {
      protocol: cs.protocol,
      group: cs.keyExchangeGroup || cs.keyExchange || '',
      cipher: cs.cipher,
      issuer: cs.issuer,
      subject: cs.subjectName,
      intercepted: INTERCEPTORS.test(cs.issuer || ''),
    };
    r.verdict = verdictOf(r);
    return r;
  } finally {
    chrome.debugger.onEvent.removeListener(listener);
    await chrome.debugger.detach(target).catch(() => {});
  }
}

// Same as probeHosts, but in a new background tab with an empty page.
export async function probeInTempTab(hosts, opts) {
  const tab = await chrome.tabs.create({ url: 'about:blank', active: false });
  await markProbeTab(tab.id, true);
  await new Promise((r) => setTimeout(r, 300));
  try {
    return await probeHosts(tab.id, hosts, opts);
  } finally {
    await chrome.tabs.remove(tab.id).catch(() => {});
    await markProbeTab(tab.id, false);
  }
}

// Result cache per host, kept for 30 minutes in session storage (cleared when Chrome closes).
const TTL_MS = 30 * 60 * 1000;
const ERROR_TTL_MS = 2 * 60 * 1000;

export async function getCached(host) {
  const key = 'pqc:' + host;
  const { [key]: e } = await chrome.storage.session.get(key);
  if (!e) return null;
  // Failed checks are kept only 2 minutes, so that a short-term error clears itself.
  const ttl = e.result?.verdict === 'error' ? ERROR_TTL_MS : TTL_MS;
  if (Date.now() - e.time > ttl) {
    chrome.storage.session.remove(key);
    return null;
  }
  return e.result;
}

export async function putCached(host, result) {
  await chrome.storage.session.set({ ['pqc:' + host]: { time: Date.now(), result } });
}

// Hidden test tabs are listed in session storage, so that the background script
// does not run its automatic check or set an icon on them.
export async function markProbeTab(tabId, on) {
  const key = 'probeTab:' + tabId;
  if (on) await chrome.storage.session.set({ [key]: true });
  else await chrome.storage.session.remove(key);
}

export async function isProbeTab(tabId) {
  const key = 'probeTab:' + tabId;
  return !!(await chrome.storage.session.get(key))[key];
}
