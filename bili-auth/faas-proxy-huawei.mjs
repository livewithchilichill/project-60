// Zero-dependency Bilibili relay. Set BILI_PROXY_SECRET on the relay and Dashboard.
// FunctionGraph / veFaaS / FC event handler: faas-proxy-huawei.handler
// SCF API Gateway event handler: faas-proxy-huawei.main_handler
// FC HTTP and Node HTTP: handler(req, resp[, context]); Web: fetch(request[, env])
// Node HTTP bootstrap: node faas-proxy-huawei.mjs (PORT defaults to 8000).

const origins = new Map([
  ['api.bilibili.com', 'https://www.bilibili.com'],
  ['api.live.bilibili.com', 'https://live.bilibili.com'],
  ['api.vc.bilibili.com', 'https://message.bilibili.com'],
]);
const limit = 32 * 1024;
const jsonHeaders = { 'content-type': 'application/json', 'cache-control': 'no-store' };
const encoder = new TextEncoder();
const secretHeader = 'X-Bili-Proxy-Secret';
const reply = (statusCode, value) => ({ statusCode, isBase64Encoded: false, headers: jsonHeaders, body: JSON.stringify(value) });

function requestHeader(headers, name) {
  if (typeof headers?.get === 'function') return headers.get(name);
  const lower = name.toLowerCase();
  const matches = Object.entries(headers ?? {}).filter(([key]) => key.toLowerCase() === lower);
  if (matches.length !== 1) return null;
  const value = matches[0][1];
  return Array.isArray(value) ? (value.length === 1 ? value[0] : null) : value;
}

const validSecret = value => typeof value === 'string' && value.length > 0 && value.length <= 512 && !/[^\x21-\x7e]/.test(value);

async function authorized(supplied, env) {
  try {
    const secret = env?.BILI_PROXY_SECRET ?? globalThis.Deno?.env.get('BILI_PROXY_SECRET') ?? globalThis.process?.env.BILI_PROXY_SECRET;
    if (!validSecret(secret) || !validSecret(supplied)) return false;
    const subtle = globalThis.crypto?.subtle ?? (await import('node:crypto')).webcrypto.subtle;
    const expected = encoder.encode(secret);
    const key = await subtle.importKey('raw', expected, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
    const signature = await subtle.sign('HMAC', key, expected);
    return await subtle.verify('HMAC', key, signature, encoder.encode(supplied));
  } catch {
    return false;
  }
}

async function forward(method, headers, readBody, env) {
  if (!await authorized(requestHeader(headers, secretHeader), env)) return reply(403, { error: 'forbidden' });
  if (method !== 'POST') return reply(405, { error: 'method_not_allowed' });

  let input;
  let url;
  try {
    const body = await readBody();
    if (typeof body !== 'string' || body.length > limit || encoder.encode(body).byteLength > limit) throw new Error();
    input = JSON.parse(body);
    if (typeof input?.url !== 'string' || !/^https:\/\/[^/@?#\\]+(?:[/?]|$)/i.test(input.url)
      || /[\x00-\x20\x7f\\#]/.test(input.url)) throw new Error();
    url = new URL(input.url);
    if (url.protocol !== 'https:' || url.port || url.username || url.password || url.hash
      || !origins.has(url.hostname) || input.origin !== origins.get(url.hostname)) throw new Error();
    if (input.cookie !== undefined && (typeof input.cookie !== 'string' || /[^\x20-\x7e]/.test(input.cookie))) throw new Error();
  } catch {
    return reply(400, { error: 'invalid_request' });
  }

  try {
    const upstream = await globalThis.fetch(url, {
      method: 'GET', redirect: 'manual', signal: AbortSignal.timeout(10_000),
      headers: {
        accept: 'application/json', origin: input.origin, referer: input.origin + '/',
        'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
        ...(input.cookie ? { cookie: input.cookie } : {}),
      },
    });
    if (!upstream.ok) {
      void upstream.body?.cancel().catch(() => {});
      return reply(200, { status: upstream.status, body: {} });
    }
    const body = await upstream.json();
    if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Error();
    return reply(200, { status: upstream.status, body });
  } catch {
    return reply(502, { error: 'upstream_unavailable' });
  }
}

async function readStream(stream) {
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let body = '';
  let size = 0;
  for await (const part of stream ?? []) {
    const chunk = typeof part === 'string' ? encoder.encode(part) : part;
    size += chunk.byteLength;
    if (size > limit) throw new Error();
    body += decoder.decode(chunk, { stream: true });
  }
  return body + decoder.decode();
}

function readEventBody(body, base64 = false) {
  if (base64) {
    if (typeof body !== 'string' || body.length > Math.ceil(limit / 3) * 4) throw new Error();
    const bytes = Uint8Array.from(atob(body), char => char.charCodeAt(0));
    if (bytes.byteLength > limit) throw new Error();
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  }
  if (body instanceof Uint8Array) {
    if (body.byteLength > limit) throw new Error();
    return new TextDecoder('utf-8', { fatal: true }).decode(body);
  }
  return typeof body === 'string' ? body : JSON.stringify(body);
}

export async function fetch(request, env) {
  const result = await forward(request.method, request.headers, () => readStream(request.body), env);
  return new Response(result.body, { status: result.statusCode, headers: result.headers });
}

async function respondHttp(request, response, isFc) {
  const result = await forward(request.method, request.headers, () => request.body === undefined
    ? readStream(request.iterator?.({ destroyOnReturn: false }) ?? request) : readEventBody(request.body));
  request.resume?.();
  if (isFc) {
    response.setStatusCode(result.statusCode);
    for (const [name, value] of Object.entries(result.headers)) response.setHeader(name, value);
    response.send(result.body);
  } else {
    response.writeHead(result.statusCode, result.headers);
    response.end(result.body);
  }
}

export async function handler(event, responseOrContext, _context) {
  if (event instanceof Request) return fetch(event, responseOrContext);
  if (typeof responseOrContext?.send === 'function' && typeof responseOrContext.setStatusCode === 'function') {
    return respondHttp(event, responseOrContext, true);
  }
  if (typeof responseOrContext?.writeHead === 'function' && typeof responseOrContext.end === 'function') {
    return respondHttp(event, responseOrContext, false);
  }
  if (typeof event === 'string' || event instanceof Uint8Array) {
    try { event = JSON.parse(readEventBody(event)); }
    catch { return reply(400, { error: 'invalid_request' }); }
  }
  const method = event?.httpMethod ?? event?.requestContext?.http?.method ?? event?.requestContext?.httpMethod ?? event?.method;
  return forward(method, event?.headers, () => readEventBody(event.body, event.isBase64Encoded === true));
}

export const main_handler = handler;
export const nodeHandler = handler;
export default { fetch };

const main = globalThis.process?.argv?.[1];
if (main && globalThis.process?.release?.name === 'node' && !globalThis.Bun && !globalThis.Deno
  && import.meta.url === (await import('node:url')).pathToFileURL(main).href) {
  const { createServer } = await import('node:http');
  createServer(nodeHandler).listen(Number(process.env.PORT || 8000), '0.0.0.0');
}
