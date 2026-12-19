import widgetSource from './assets/widget.asset';
import floatingSource from './assets/floating.asset';
import browserHashwx from './assets/browser-hashwx.wasm';
import browserCapWasm from './assets/cap_wasm_bg.wasm';

const IMMUTABLE_HEADERS = {
  'Cache-Control': 'public, max-age=31536000, immutable',
  'Cross-Origin-Resource-Policy': 'cross-origin',
  'Access-Control-Allow-Origin': '*',
  'X-Content-Type-Options': 'nosniff',
};

export function assetResponse(path: string): Response | null {
  if (path === '/assets/widget.js') {
    return new Response(widgetSource, {
      headers: {
        ...IMMUTABLE_HEADERS,
        'Content-Type': 'text/javascript; charset=utf-8',
        ETag: '"cap-widget-0.1.65"',
      },
    });
  }
  if (path === '/assets/floating.js') {
    return new Response(floatingSource, {
      headers: {
        ...IMMUTABLE_HEADERS,
        'Content-Type': 'text/javascript; charset=utf-8',
        ETag: '"cap-widget-floating-0.1.65"',
      },
    });
  }
  if (path === '/assets/cap_wasm_bg.wasm') {
    return new Response(browserCapWasm as ArrayBuffer, {
      headers: {
        ...IMMUTABLE_HEADERS,
        'Content-Type': 'application/wasm',
        ETag: '"cap-wasm-browser-0.0.8"',
      },
    });
  }
  if (path === '/assets/hashwx.wasm') {
    return new Response(browserHashwx as ArrayBuffer, {
      headers: {
        ...IMMUTABLE_HEADERS,
        'Content-Type': 'application/wasm',
        ETag: '"cap-wasm-hashwx-browser-0.0.8"',
      },
    });
  }
  return null;
}
