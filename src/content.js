// Warns before a password is typed, filled or sent over a connection that is not post-quantum.
(() => {
  const approved = new Set();   // form targets that the user approved on this page load
  const pending = new Map();    // form target -> Promise of check result
  let modalOpen = false;

  const isPassword = (el) => el instanceof HTMLInputElement && el.type === 'password';
  const keyOf = (form) => (form ? form.action : '') || '';

  function check(form) {
    const key = keyOf(form);
    if (!pending.has(key)) {
      pending.set(key, chrome.runtime.sendMessage({ type: 'loginCheck', action: form ? form.action : null })
        .catch(() => null)
        .then((res) => {
          // Retry on the next use if the check failed (for example, the debugger was busy).
          if (!res || [res.page, res.target].some((r) => r && r.verdict === 'error')) pending.delete(key);
          return res;
        }));
    }
    return pending.get(key);
  }

  function issuesOf(res) {
    if (!res) return [{ host: location.host, verdict: 'error', error: 'extension not reachable' }];
    return [res.page, res.target].filter((r) => r && r.verdict !== 'pq');
  }

  function reason(r) {
    switch (r.verdict) {
      case 'classic': return `Classical key exchange only (${r.group || 'unknown'}).`;
      case 'notls': return 'No encryption (HTTP).';
      case 'intercepted': return `Intercepted by antivirus (${r.issuer || 'unknown'}).`;
      default: return `Could not verify the connection${r.error ? ` (${r.error})` : ''}.`;
    }
  }

  function leavePage() {
    document.querySelectorAll('input[type=password]').forEach((i) => { i.value = ''; });
    if (history.length > 1) history.back();
    else location.href = 'about:blank';
  }

  function showModal(issues, onContinue) {
    if (modalOpen) return;
    modalOpen = true;
    const host = document.createElement('div');
    host.style.cssText = 'all:initial;position:fixed;inset:0;z-index:2147483647;';
    const root = host.attachShadow({ mode: 'closed' });
    root.innerHTML = `
      <style>
        .back { position: fixed; inset: 0; background: rgba(0,0,0,.45); display: flex; align-items: center; justify-content: center;
                font: 14px/1.45 system-ui, sans-serif; color: #1f2328; }
        .box { background: #fff; border-radius: 10px; max-width: 460px; width: calc(100% - 32px); padding: 20px 22px;
               box-shadow: 0 12px 40px rgba(0,0,0,.35); border-top: 6px solid #e5484d; }
        h2 { margin: 0 0 8px; font-size: 17px; }
        ul { margin: 8px 0 12px; padding-left: 18px; }
        li { margin: 4px 0; } b { word-break: break-all; }
        p { margin: 6px 0; color: #59636e; }
        .btns { display: flex; gap: 10px; justify-content: flex-end; margin-top: 16px; }
        button { font: inherit; padding: 7px 14px; border-radius: 6px; cursor: pointer; border: 1px solid #d0d7de; background: #f6f8fa; }
        button.primary { background: #1f883d; border-color: #1f883d; color: #fff; }
      </style>
      <div class="back"><div class="box" role="alertdialog" aria-modal="true">
        <h2>Password on a connection that is not post-quantum</h2>
        <ul></ul>
        <p>An attacker who records this traffic can possibly decrypt your password later.</p>
        <div class="btns">
          <button class="cont">Continue on this page</button>
          <button class="primary leave">Leave page</button>
        </div>
      </div></div>`;
    const ul = root.querySelector('ul');
    for (const r of issues) {
      const li = document.createElement('li');
      const b = document.createElement('b');
      b.textContent = r.host || location.host;
      li.append(b, ': ' + reason(r));
      ul.append(li);
    }
    const close = () => { host.remove(); modalOpen = false; };
    root.querySelector('.leave').onclick = () => { close(); leavePage(); };
    root.querySelector('.cont').onclick = () => { close(); onContinue(); };
    document.documentElement.append(host);
    root.querySelector('.leave').focus();
  }

  async function guard(field, afterOk) {
    const key = keyOf(field.form);
    if (approved.has(key)) { afterOk?.(); return; }
    const issues = issuesOf(await check(field.form));
    if (!issues.length || approved.has(key)) {
      approved.add(key);
      afterOk?.();
      return;
    }
    field.blur();
    showModal(issues, () => {
      approved.add(key);
      field.focus();
      afterOk?.();
    });
  }

  // Click or tab into a password field.
  document.addEventListener('focusin', (e) => {
    if (isPassword(e.target)) guard(e.target);
  }, true);

  // Password manager autofill fires input events without focus.
  document.addEventListener('input', (e) => {
    if (isPassword(e.target) && !approved.has(keyOf(e.target.form))) guard(e.target);
  }, true);

  // Last guard: a form with a password is sent before the user approved.
  document.addEventListener('submit', (e) => {
    const form = e.target;
    const field = form.querySelector?.('input[type=password]');
    if (!field || approved.has(keyOf(form))) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    const submitter = e.submitter;
    guard(field, () => form.requestSubmit(submitter && submitter.form === form ? submitter : undefined));
  }, true);
})();
