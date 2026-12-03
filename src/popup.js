const TITLES = {
  pq: 'Post-quantum: YES',
  classic: 'Post-quantum: NO',
  notls: 'No encryption (HTTP)',
  intercepted: 'Intercepted by antivirus',
  error: 'Check failed',
  none: 'Not a website',
};

const $ = (id) => document.getElementById(id);

async function run(force = false) {
  $('bulb').className = 'bulb checking';
  $('title').textContent = 'Checking…';
  $('details').innerHTML = '';
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const r = await chrome.runtime.sendMessage({ type: 'checkTab', tabId: tab.id, force });
  $('bulb').className = 'bulb ' + r.verdict;
  $('title').textContent = TITLES[r.verdict] || 'Unknown';
  $('host').textContent = r.host || '';
  const rows = [
    ['Key exchange', r.group], ['TLS', r.protocol], ['Cipher', r.cipher],
    ['Certificate', r.subject], ['Issuer', r.issuer], ['Error', r.error],
    ['Source', r.cached ? 'Cache (max. 30 min old)' : 'New check'],
  ].filter(([, v]) => v);
  if (r.verdict === 'none') rows.length = 0;
  if (r.verdict === 'none') $('recheck').hidden = true;
  for (const [k, v] of rows) {
    const tr = $('details').insertRow();
    tr.insertCell().textContent = k;
    tr.insertCell().textContent = v;
  }
}

$('recheck').onclick = () => run(true);
$('scan').onclick = () => chrome.tabs.create({ url: 'report.html' });
run();
