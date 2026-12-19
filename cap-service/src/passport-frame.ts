// The vendor widget's nonce, WASM and dynamic DOM stay on the Cap origin.
// The Passport parent only relays the two site-scoped public Cap requests.
const SCRIPT = String.raw`
(() => {
  const script = document.currentScript;
  const parentOrigin = script.dataset.parent;
  if (window.parent === window) return;
  const widget = document.querySelector('cap-widget');
  const pending = new Map();
  let sequence = 0;
  window.CAP_SCRIPT_NONCE = script.nonce;
  window.CAP_CSS_NONCE = script.nonce;
  window.CAP_ISOLATE = true;
  window.CAP_CUSTOM_WASM_URL = '/assets/cap_wasm_bg.wasm';
  window.CAP_CUSTOM_HASHWX_URL = '/assets/hashwx.wasm';
  window.CAP_CUSTOM_FETCH = (path, options) => {
    if (!['/challenge', '/challenge?wasm=0', '/redeem'].includes(path) || options?.method !== 'POST') {
      return Promise.reject(new Error('Invalid Cap request'));
    }
    return new Promise((resolve, reject) => {
      const signal = options.signal;
      if (signal?.aborted) { reject(signal.reason); return; }
      const id = ++sequence;
      const close = () => {
        pending.delete(id);
        clearTimeout(timer);
        signal?.removeEventListener('abort', abort);
      };
      const abort = () => { close(); reject(signal.reason); };
      const timer = setTimeout(() => { close(); reject(new Error('Cap verification timed out')); }, 16000);
      signal?.addEventListener('abort', abort, { once: true });
      pending.set(id, ({ status, body }) => {
        close();
        resolve(new Response(body, { status, headers: { 'Content-Type': 'application/json' } }));
      });
      window.parent.postMessage({ type: 'lwcc-cap-request', id, path, body: options.body }, parentOrigin);
    });
  };
  const setToken = (token) => window.parent.postMessage({ type: 'lwcc-cap-token', token }, parentOrigin);
  widget.addEventListener('solve', (event) => { widget.dataset.capState = 'solved'; setToken(event.detail?.token); });
  widget.addEventListener('error', () => { widget.dataset.capState = 'error'; setToken(''); });
  widget.addEventListener('reset', () => { delete widget.dataset.capState; setToken(''); });
  window.addEventListener('message', (event) => {
    if (event.source !== window.parent || event.origin !== parentOrigin || !event.data) return;
    if (event.data.type === 'lwcc-cap-reset') widget.reset();
    if (event.data.type === 'lwcc-cap-response') {
      const { id, status, body } = event.data;
      if (Number.isInteger(status) && status >= 200 && status <= 599 && typeof body === 'string') {
        pending.get(id)?.({ status, body });
      }
    }
  });
})();`;

const CSS = `
:root {
  color-scheme: light dark;
  --cap-ink: light-dark(#0a2544, #e2ecf2);
  --cap-paper: light-dark(#f4f8fc, #132b46);
  --cap-line: light-dark(#687a8e, #6d8594);
  --cap-accent: light-dark(#145799, #a4c9ff);
}
html, body { margin: 0; height: 100%; overflow: hidden; }
body { padding: 4px; box-sizing: border-box; }
cap-widget {
  display: block; box-sizing: border-box;
  --cap-widget-width: 100%; --cap-widget-height: 58px; --cap-widget-padding: 12px;
  --cap-font: system-ui, sans-serif; --cap-gap: 10px;
  --cap-background: var(--cap-paper); --cap-color: var(--cap-ink);
  --cap-border-color: var(--cap-line); --cap-border-radius: 8px;
  --cap-checkbox-size: 24px; --cap-checkbox-margin: 0; --cap-checkbox-border-radius: 6px;
  --cap-checkbox-background: var(--cap-paper); --cap-checkbox-border: 1px solid var(--cap-line);
  --cap-spinner-color: var(--cap-accent); --cap-focus-ring: var(--cap-accent);
  --cap-checkmark: none; --cap-error-cross: none;
}
cap-widget[data-cap-state='solved']::part(checkbox) { color: var(--cap-accent); }
cap-widget[data-cap-state='error']::part(checkbox) { color: light-dark(#9d252b, #ffb4ab); }
cap-widget:is([data-cap-state='solved'], [data-cap-state='error'])::part(checkbox)::after {
  display: grid; place-items: center; height: 100%; font: 700 1rem/1 system-ui, sans-serif;
}
cap-widget[data-cap-state='solved']::part(checkbox)::after { content: '\\2713' / ''; }
cap-widget[data-cap-state='error']::part(checkbox)::after { content: '!' / ''; }
`;

export function passportFrameAsset(path: string): Response | null {
  const asset = path === '/assets/passport-frame.js' ? [SCRIPT, 'text/javascript']
    : path === '/assets/passport-frame.css' ? [CSS, 'text/css'] : null;
  return asset && new Response(asset[0], { headers: {
    'Content-Type': `${asset[1]}; charset=utf-8`, 'Cache-Control': 'no-cache', 'X-Content-Type-Options': 'nosniff',
  } });
}

export function passportFrame(parentOrigin: string): Response {
  const nonce = crypto.randomUUID().replaceAll('-', '');
  // parentOrigin is the exact, site-authorized serialized HTTP(S) origin.
  const html = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>人机验证</title>
<link rel="stylesheet" href="/assets/passport-frame.css">
<script nonce="${nonce}" src="/assets/passport-frame.js" data-parent="${parentOrigin}" defer></script>
<script src="/assets/widget.js" defer></script></head><body><cap-widget></cap-widget></body></html>`;
  return new Response(html, { headers: {
    'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy': `default-src 'none'; script-src 'self' 'nonce-${nonce}' 'wasm-unsafe-eval'; `
      + `style-src 'self' 'nonce-${nonce}'; connect-src 'self'; worker-src blob:; frame-src 'self' about:; `
      + `frame-ancestors ${parentOrigin}; form-action 'none'; base-uri 'none'`,
  } });
}
