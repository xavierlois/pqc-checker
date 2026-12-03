# PQC Checker

A Chrome extension that shows if your connection to a website uses **post-quantum key exchange** (ML-KEM, for example `X25519MLKEM768`).

![icon](src/icons/icon128.png)

## Features

- **Light bulb in the toolbar.** Each HTTPS page is checked when it finishes loading.
  - Green: post-quantum key exchange (ML-KEM / Kyber hybrid)
  - Red: classical key exchange only, or no HTTPS
  - Yellow: the connection is intercepted by an antivirus or a TLS inspection proxy
  - Grey: not checked, or the check failed
- **30-minute cache per host.** A host is checked one time. Then the result comes from the cache.
- **Password warning.** Before you type, autofill or send a password on a connection that is not post-quantum, a warning shows. The form target host is also checked.
- **History scan.** Checks all hosts in your browser history and shows a sortable table. You can export the table as CSV.

## How it works

Chrome does not give the TLS key exchange group to normal extension APIs. The extension uses the `chrome.debugger` API (Chrome DevTools Protocol):

1. For the current page, it reads the security state that Chrome already has (`Security.visibleSecurityStateChanged`). This sends no request.
2. If this fails, or for other hosts, it sends one request **without cookies** and reads `securityDetails.keyExchangeGroup` from the response (`Network.responseReceived`).
3. Some sites block this request with a `Cross-Origin-Resource-Policy` header (for example `claude.ai`, `x.com`). These sites are opened in a hidden tab with JavaScript disabled, and the security details of the page response are read.

While the debugger is attached, Chrome shows the bar *"PQC Checker started debugging this browser"*. This is expected. Because of the cache, it shows only one time for each host every 30 minutes.

## Install (developer mode)

1. Clone this repository.
2. Open `chrome://extensions`.
3. Turn on **Developer mode**.
4. Click **Load unpacked** and select the `src` folder.

## Permissions

| Permission | Why |
|---|---|
| `debugger` | Read the TLS key exchange group of a connection. |
| `tabs` | Read the URL of the current tab and set the icon per tab. |
| `history` | Get the host list for the history scan. Used only when you start a scan. |
| `storage` | Keep the 30-minute result cache (session storage, cleared when Chrome closes). |
| Host access (`http://*/*`, `https://*/*`) | Run the password warning script on login pages. |

## Privacy

- The extension sends no data to any server of its own. It has no analytics.
- The history scan sends one request without cookies to each host that you select. For sites that block this request, the hidden-tab check opens the page normally, so Chrome sends its cookies for that site (JavaScript stays disabled).
- Results are kept only in session storage and are deleted when Chrome closes.

## Limits

- Only the **key exchange** is checked. Certificate signatures (ECDSA, RSA) are not post-quantum on the public web yet.
- Post-quantum key exchange protects against attackers who record traffic. It does not protect against an active attacker with a forged certificate.
- Logins that send the password with JavaScript to a different API host are checked only for the page host.
- The check does not work on a tab while DevTools is open on that tab (only one debugger can attach).
- Chromium-based browsers only.

## Project structure

```
src/                 Extension (load this folder in Chrome)
  manifest.json
  background.js      Service worker: auto-check, cache, icon
  probe.js           DevTools Protocol probes and cache helpers
  content.js         Password warning
  popup.html/.js     Toolbar popup
  report.html/.js    History scan page
  icons/
```

## Package for the Chrome Web Store

```sh
mkdir -p dist && git archive --format=zip -o dist/pqc-checker.zip HEAD:src
```

## License

[MIT](LICENSE)
