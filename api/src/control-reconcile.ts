import { COMMUNITY_IDENTIFIER_PATTERN } from '@lwcc/contracts/v2';
import { canonicalIamControlDispatch, parseIamControlApplyRequest } from '@lwcc/contracts/iam-control-v1';
import type { AppDependencies } from './ports.ts';
import type { ControlLease } from './control-ports.ts';
import { exactObject } from './step-up-wire.ts';
import { ApiFailure } from '@lwcc/edge-core/errors';
import { createHash, createHmac } from 'node:crypto';

// BA-4: the internal reconcile path is guarded by the reconcile secret-MAC + nonce
// + lease, not by host. The host-router admits it on every host face.
export const RECONCILE_PATH = '/internal/admin/user-controls/reconcile';
const domain = 'lwcc.admin.control.reconcile.v1';
const encoder = new TextEncoder();
const maximumBytes = 16384;
const jsonString = '"(?:[^"\\\\\\x00-\\x1f]|\\\\(?:["\\\\/bfnrt]|u[0-9a-fA-F]{4}))*"';
const singleStringField = new RegExp(`^[ \\t\\r\\n]*\\{[ \\t\\r\\n]*${jsonString}[ \\t\\r\\n]*:[ \\t\\r\\n]*${jsonString}[ \\t\\r\\n]*\\}[ \\t\\r\\n]*$`);

class ReconcileFailure extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string) { super(code); this.status = status; this.code = code; }
}

function reject(status: number, code: string): never { throw new ReconcileFailure(status, code); }
function active(signal: AbortSignal): void { if (signal.aborted) reject(503, 'service_unavailable'); }
function clock(deps: AppDependencies): number {
  const value = (deps.now ?? Date.now)();
  if (!Number.isSafeInteger(value) || value < 0) reject(503, 'service_unavailable');
  return value;
}
function hex(bytes: Uint8Array): string { return [...bytes].map(byte => byte.toString(16).padStart(2, '0')).join(''); }
async function digest(bytes: Uint8Array): Promise<string> {
  return hex(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)));
}
function response(status: number, value: unknown): Response {
  return Response.json(value, { status, headers: { 'Cache-Control': 'no-store' } });
}

async function bounded<T>(milliseconds: number, request: Request, operation: (signal: AbortSignal) => Promise<T>): Promise<T> {
  const signal = AbortSignal.any([AbortSignal.timeout(milliseconds), request.signal]);
  let abort = () => {};
  const expired = new Promise<never>((_, fail) => {
    abort = () => fail(new ReconcileFailure(503, 'service_unavailable'));
    signal.addEventListener('abort', abort, { once: true });
  });
  try {
    active(signal);
    const result = await Promise.race([operation(signal), expired]);
    active(signal);
    return result;
  } finally { signal.removeEventListener('abort', abort); }
}

async function readBody(request: Request, signal: AbortSignal): Promise<Uint8Array> {
  const length = request.headers.get('Content-Length');
  if (!/^application\/json(?:[ \t]*;[ \t]*charset[ \t]*=[ \t]*(?:utf-8|"utf-8"))?[ \t]*$/i.test(request.headers.get('Content-Type') ?? '')
    || request.headers.has('Content-Encoding') || !request.body
    || (length !== null && (!/^(?:0|[1-9][0-9]*)$/.test(length)
      || !Number.isSafeInteger(Number(length)) || Number(length) > maximumBytes))) reject(400, 'validation_failed');
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  const cancel = () => { void reader.cancel().catch(() => {}); };
  signal.addEventListener('abort', cancel, { once: true });
  try {
    while (true) {
      active(signal);
      const chunk = await reader.read();
      active(signal);
      if (chunk.done) break;
      size += chunk.value.byteLength;
      if (size > maximumBytes) reject(400, 'validation_failed');
      chunks.push(chunk.value);
    }
    if (length !== null && Number(length) !== size) reject(400, 'validation_failed');
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
    return bytes;
  } catch (error) { cancel(); throw error; }
  finally { signal.removeEventListener('abort', cancel); reader.releaseLock(); }
}

// This endpoint has only a service credential; browser identity and step-up are never consulted.
export async function reconcileControl(deps: AppDependencies, request: Request): Promise<Response> {
  try {
    const url = new URL(request.url);
    if (request.method !== 'POST' || url.pathname !== RECONCILE_PATH || request.url.includes('?') || url.hash) reject(400, 'validation_failed');
    const services = deps.adminControlReconcile;
    if (!services || typeof services.secret !== 'string' || encoder.encode(services.secret).byteLength < 32) reject(503, 'service_unavailable');
    const authenticated = await bounded(5000, request, async signal => {
      const timestamp = request.headers.get('X-LWCC-Reconcile-Timestamp') ?? '';
      const nonce = request.headers.get('X-LWCC-Reconcile-Nonce') ?? '';
      const signature = request.headers.get('X-LWCC-Reconcile-Signature') ?? '';
      if (!/^(?:0|[1-9][0-9]*)$/.test(timestamp) || !Number.isSafeInteger(Number(timestamp))
        || Math.abs(Number(timestamp) - clock(deps)) > 30000
        || !/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(nonce)
        || !/^[a-f0-9]{64}$/.test(signature)) reject(401, 'service_auth_invalid');
      const bytes = await readBody(request, signal);
      const hash = await digest(bytes);
      active(signal);
      const key = await crypto.subtle.importKey('raw', encoder.encode(services.secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
      active(signal);
      const canonical = `${domain}\nPOST\n${RECONCILE_PATH}\n${timestamp}\n${nonce}\n${hash}`;
      const mac = Uint8Array.from(signature.match(/../g)!, pair => Number.parseInt(pair, 16));
      const verified = await crypto.subtle.verify('HMAC', key, mac, encoder.encode(canonical));
      active(signal);
      if (!verified || Math.abs(Number(timestamp) - clock(deps)) > 30000) reject(401, 'service_auth_invalid');
      let body: unknown;
      try {
        const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
        if (!singleStringField.test(text)) reject(400, 'validation_failed');
        body = JSON.parse(text);
      } catch { reject(400, 'validation_failed'); }
      if (!exactObject(body, ['operationId']) || typeof body.operationId !== 'string'
        || !COMMUNITY_IDENTIFIER_PATTERN.test(body.operationId)) reject(400, 'validation_failed');
      return { nonce, operationId: body.operationId };
    });
    return await bounded(30000, request, async signal => {
      const permission = await services.repository.consumeNonce(authenticated.nonce, clock(deps));
      active(signal);
      if (permission === 'replay') reject(401, 'service_auth_invalid');
      if (permission !== 'accepted') reject(503, 'service_unavailable');
      let lease: ControlLease | null = null;
      let settled = false;
      const live = () => {
        active(signal);
        if (lease && clock(deps) >= lease.expiresAt) reject(503, 'service_unavailable');
      };
      try {
        lease = await services.repository.claim(authenticated.operationId, clock(deps));
        live();
        if (!lease) return response(200, { status: 'no_work' });
        const apply = parseIamControlApplyRequest(lease.apply);
        const canonical = apply && canonicalIamControlDispatch(apply);
        if (!canonical || !apply || lease.operationId !== authenticated.operationId
          || apply.command.commandId !== lease.operationId || typeof lease.token !== 'string' || !lease.token
          || !Number.isSafeInteger(lease.expiresAt) || lease.expiresAt > clock(deps) + 30000
          || await digest(encoder.encode(canonical)) !== lease.dispatchDigest) reject(503, 'service_unavailable');
        live();
        // A lost apply response is ambiguous. Only the separate fresh current confirmation may settle it.
        try { await services.iam.apply(apply); } catch { /* Continue with one fresh current attempt. */ }
        live();
        const confirmation = await services.iam.current(apply);
        live();
        settled = await services.repository.settle(lease, confirmation, clock(deps));
        live();
        if (!settled) reject(503, 'service_unavailable');
        await deps.reconcileSubjectProjection?.(apply.command.userId);
        return response(200, { status: 'settled' });
      } finally {
        if (lease && !settled) await services.repository.release(lease, clock(deps));
      }
    });
  } catch (error) {
    const failure = error instanceof ReconcileFailure ? error
      : error instanceof ApiFailure && error.code === 'not_found' ? new ReconcileFailure(404, 'not_found')
      : new ReconcileFailure(503, 'service_unavailable');
    return response(failure.status, { error: { code: failure.code } });
  }
}

// BA-4 E-2 (freeze §9): the Worker drives its own reconcile endpoint with a
// service-signed Request — the same nonce/lease/MAC path an external driver uses,
// zero changes to reconcileControl. Used by the cron sweep and the post-accept
// immediate trigger. The body is exactly the single-string-field shape the
// endpoint's strict JSON gate accepts.
//
// BA-4 host-agnostic reconcile: when an entry fetcher is supplied the self-signed
// request rides the real worker entry (host-router → createApp), so the internal
// path is admitted on whichever host face the triggering request used. The origin
// defaults to the triggering request origin (dashboard/passport/api alike); the
// host-router admits RECONCILE_PATH on every face. Without an entry fetcher the
// request is handled directly (fixed internal origin), preserving the legacy path.
export async function dispatchControlReconcile(
  deps: AppDependencies, secret: string, operationId: string, now: () => number = Date.now,
  entryFetch?: (request: Request) => Promise<Response>, origin = 'http://lwcc.internal',
): Promise<Response> {
  const body = JSON.stringify({ operationId });
  const timestamp = String(now());
  const nonce = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url');
  const hash = createHash('sha256').update(body).digest('hex');
  const signature = createHmac('sha256', secret)
    .update(`${domain}\nPOST\n${RECONCILE_PATH}\n${timestamp}\n${nonce}\n${hash}`).digest('hex');
  const request = new Request(`${origin}${RECONCILE_PATH}`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-LWCC-Reconcile-Timestamp': timestamp,
      'X-LWCC-Reconcile-Nonce': nonce,
      'X-LWCC-Reconcile-Signature': signature,
    },
    body,
  });
  return entryFetch ? entryFetch(request) : reconcileControl(deps, request);
}

/**
 * Builds the post-accept immediate self-reconcile trigger for the engine-only
 * control plane. The returned function never rejects (dispatch failures stay
 * on the durable sync_pending outbox for the cron sweep): with an
 * ExecutionContext it hands the work to waitUntil and returns, without one it
 * returns the promise so the caller awaits the reconcile inline.
 */
export function createControlReconcileTrigger(
  deps: AppDependencies,
  secret: string,
  entryFetch: (request: Request) => Promise<Response>,
  origin = 'http://lwcc.internal',
  ctx?: Pick<ExecutionContext, 'waitUntil'>,
): (operationId: string) => Promise<void> | void {
  return (operationId: string) => {
    const promise = dispatchControlReconcile(deps, secret, operationId, Date.now, entryFetch, origin)
      .then(() => {})
      .catch((error) => {
        console.error({
          event: 'control_reconcile_inline_dispatch_failed',
          operationId,
          message: error instanceof Error ? error.message : String(error),
        });
      });
    if (ctx) { ctx.waitUntil(promise); return; }
    return promise;
  };
}
