import { fail, unavailable } from '@lwcc/edge-core/errors';
import type { IAMAdapter, Principal } from './ports.ts';
import { parseIamSessionResolution } from '@lwcc/contracts/v2';
import type { IamSessionResolution } from '@lwcc/contracts/v2';
import { parseStepUpChallengeResponse } from '@lwcc/contracts/admin-step-up-v2';
import { exactObject, STEP_UP_INTERNAL_PATHS, type StepUpBinding } from './step-up-wire.ts';

const encoder = new TextEncoder();

function base64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

function hex(bytes: Uint8Array): string {
  return [...bytes].map((value) => value.toString(16).padStart(2, '0')).join('');
}

function validBridgeUrl(value: string): URL {
  const url = new URL(value);
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.hash
      || url.pathname !== '/internal/community/resolve-session' || url.search) throw new Error('Invalid IAM bridge URL');
  return url;
}

async function boundedJson(response: Response, deadline: AbortSignal): Promise<unknown> {
  if (!/^application\/json(?:\s*;|$)/i.test(response.headers.get('Content-Type') ?? '') || !response.body) throw new Error('Invalid IAM bridge payload');
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  let abort: () => void = () => {};
  const aborted = new Promise<never>((_, reject) => {
    abort = () => reject(new Error('IAM bridge deadline exceeded'));
    deadline.addEventListener('abort', abort, { once: true });
  });
  try {
    if (deadline.aborted) throw new Error('IAM bridge deadline exceeded');
    while (true) {
      const part = await Promise.race([reader.read(), aborted]);
      if (part.done) break;
      size += part.value.byteLength;
      if (size > 16_384) throw new Error('IAM bridge payload is too large');
      chunks.push(part.value);
    }
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
    return JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(bytes));
  } catch (error) {
    void reader.cancel().catch(() => {});
    throw error;
  } finally {
    deadline.removeEventListener('abort', abort);
    reader.releaseLock();
  }
}

function parseResponse(value: unknown, allowProof = false): IamSessionResolution {
  // BA-4 §8: the frozen proof parser now covers identity:system:update, so
  // parseIamSessionResolution validates the whole resolution (proof included)
  // directly; the local-pin fallback is deleted.
  const resolution = parseIamSessionResolution(value);
  if (!resolution || (!allowProof && resolution.stepUp !== null) || /[\p{Cc}\p{Cf}]/u.test(resolution.displayName)) {
    throw new Error('Invalid IAM bridge response');
  }
  return resolution;
}

export function createIamAdapter(
  fetcher: typeof fetch,
  endpoint: string,
  secret: string,
  now: () => number = Date.now,
): IAMAdapter {
  const url = validBridgeUrl(endpoint);
  if (encoder.encode(secret).byteLength < 32) throw new Error('IAM bridge secret is invalid');
  const keyPromise = crypto.subtle.importKey('raw', encoder.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const csrfProofs = new WeakMap<Principal, { token: string | null; valid: boolean }>();

  async function call(path: string, payload: unknown): Promise<unknown> {
    const target = new URL(path, url.origin);
    const body = JSON.stringify(payload);
    const bodyHash = hex(new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(body))));
    const timestamp = String(now());
    const nonce = base64url(crypto.getRandomValues(new Uint8Array(32)));
    const canonical = `POST\n${target.pathname}\n${timestamp}\n${nonce}\n${bodyHash}`;
    const signature = hex(new Uint8Array(await crypto.subtle.sign('HMAC', await keyPromise, encoder.encode(canonical))));
    const deadline = AbortSignal.timeout(5000);
    let response: Response;
    try {
      response = await fetcher(target, {
        // workerd supports manual rather than error; non-2xx replies are rejected without following Location.
        method: 'POST', redirect: 'manual', headers: {
          'Content-Type': 'application/json', 'X-IAM-Timestamp': timestamp,
          'X-IAM-Nonce': nonce, 'X-IAM-Signature': signature,
        }, body, signal: deadline,
      });
    } catch { return unavailable('identity_bridge_not_ready'); }
    let value: unknown;
    try { value = await boundedJson(response, deadline); }
    catch { return unavailable('identity_bridge_not_ready'); }
    if (!response.ok) {
      const code = (value as { error?: { code?: unknown } } | null)?.error?.code;
      if (response.status === 401 && code === 'unauthenticated') return null;
      if (response.status === 403 && code === 'account_unavailable') return fail('forbidden');
      if (path !== url.pathname) {
        const mapped = { validation_failed: 400, identity_changed: 401, forbidden: 403, step_up_required: 403,
          conflict: 409, quota_exceeded: 429, not_found: 404 } as const;
        if (typeof code === 'string' && Object.hasOwn(mapped, code) && mapped[code as keyof typeof mapped] === response.status) {
          return fail(code as keyof typeof mapped);
        }
      }
      return unavailable('identity_bridge_not_ready');
    }
    return value;
  }

  function principal(result: IamSessionResolution, csrfToken: string | null): Principal {
    const value: Principal = { bridgeVersion: result.bridgeVersion, role: result.role, userId: result.userId,
      displayName: result.displayName, sessionPublicId: result.sessionPublicId, active: result.active,
      sessionExpiresAt: result.sessionExpiresAt, iamRevision: result.iamRevision,
      permissions: [...result.permissions], stepUp: result.stepUp };
    csrfProofs.set(value, { token: csrfToken, valid: result.csrfValid });
    return value;
  }
  function payload(request: Request) { return { cookie: request.headers.get('Cookie') ?? '', csrfToken: request.headers.get('X-CSRF-Token') }; }
  async function command(path: string, request: Request, binding: StepUpBinding, password?: string) {
    const result = await call(path, { ...payload(request), binding, ...(password === undefined ? {} : { password }) });
    if (!result) fail('unauthenticated');
    try {
      if (!exactObject(result, ['resolution', 'challenge'])) throw new Error('Invalid response');
      const challenge = parseStepUpChallengeResponse(result.challenge);
      if (!challenge) throw new Error('Invalid challenge');
      return { principal: principal(parseResponse(result.resolution), payload(request).csrfToken), challenge };
    } catch { return unavailable('identity_bridge_not_ready'); }
  }

  return {
    async authenticate(request: Request): Promise<Principal | null> {
      const csrfToken = request.headers.get('X-CSRF-Token');
      const result = await call(url.pathname, payload(request));
      if (result === null) return null;
      try { return principal(parseResponse(result), csrfToken); }
      catch { return unavailable('identity_bridge_not_ready'); }
    },
    async verifyCsrf(principal: Principal, token: string): Promise<boolean> {
      const proof = csrfProofs.get(principal);
      return Boolean(proof && proof.token === token && proof.valid);
    },
    async adminContext(request) {
      const result = await call(STEP_UP_INTERNAL_PATHS.context, payload(request));
      if (!result) fail('unauthenticated');
      try {
        if (!exactObject(result, ['resolution', 'csrfToken', 'passwordAvailable', 'stepUpReady'])
          || typeof result.csrfToken !== 'string' || typeof result.passwordAvailable !== 'boolean' || typeof result.stepUpReady !== 'boolean') throw new Error('Invalid context');
        return { principal: principal(parseResponse(result.resolution), payload(request).csrfToken),
          csrfToken: result.csrfToken, passwordAvailable: result.passwordAvailable, stepUpReady: result.stepUpReady };
      } catch { return unavailable('identity_bridge_not_ready'); }
    },
    createStepUp: (request, binding) => command(STEP_UP_INTERNAL_PATHS.create, request, binding),
    verifyStepUp: (request, binding, password) => command(STEP_UP_INTERNAL_PATHS.verify, request, binding, password),
    async resolveStepUp(request, binding) {
      const result = await call(STEP_UP_INTERNAL_PATHS.resolve, { ...payload(request), binding });
      if (!result) fail('unauthenticated');
      try { return principal(parseResponse(result, true), payload(request).csrfToken); }
      catch { return unavailable('identity_bridge_not_ready'); }
    },
  };
}

export function configuredIamUrl(value: string | undefined, request: Request, localOnly: boolean): string | undefined {
  if (!value) return undefined;
  try {
    const url = validBridgeUrl(value);
    const loopback = (hostname: string) => ['127.0.0.1', 'localhost', '[::1]'].includes(hostname);
    if (url.protocol === 'https:') return value;
    if (localOnly && loopback(url.hostname) && loopback(new URL(request.url).hostname)) return value;
  } catch { /* Invalid endpoint configuration leaves IAM unavailable. */ }
  return undefined;
}
