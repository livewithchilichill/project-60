import { COMMUNITY_CONTRACT_HEADER, COMMUNITY_CONTRACT_VERSION, COMMUNITY_IDENTIFIER_PATTERN } from '@lwcc/contracts/v2';
import { COMMUNITY_CONTINUITY_HEADERS } from '@lwcc/contracts/community-session-v2';
import { ADMIN_STEP_UP_ENDPOINTS, parseAdminCsrfResponse } from '@lwcc/contracts/admin-step-up-v2';

export interface AdminContinuityContext {
  readonly epoch: number;
  readonly userId: string;
  readonly sessionPublicId: string;
  readonly role: 'volunteer' | 'admin';
  readonly iamRevision: number;
  readonly authzRevision: number;
  readonly signal: AbortSignal;
  assertCurrent(): void;
}
export interface AdminRequestAuthorization {
  readonly headers: Readonly<Record<string, string>>;
  readonly signal: AbortSignal;
  assertCurrent(): void;
}
export interface AdminCsrfProvider {
  withToken<T>(context: AdminContinuityContext, send: (authorization: AdminRequestAuthorization) => Promise<T>): Promise<T>;
  clear(): void;
}
export interface AdminCsrfProviderOptions {
  request(path: string, init: RequestInit): Promise<unknown>;
  now?: () => number;
}
const messages = {
  invalid_context: 'Invalid operator context.', session_changed: 'Operator context changed.',
  identity_changed: 'Operator identity changed.', invalid_response: 'Invalid CSRF response.',
  csrf_expired: 'CSRF authorization expired.', cancelled: 'Operation cancelled.',
  unauthenticated: 'Authentication required.', forbidden: 'Operation forbidden.',
  step_up_required: 'Recent verification required.', conflict: 'Resource changed.',
  quota_exceeded: 'Request quota exceeded.', service_unavailable: 'Service unavailable.',
  contract_mismatch: 'Contract version mismatch.', validation_failed: 'Invalid command.', not_found: 'Resource not found.',
};
export type AdminCsrfErrorCode = keyof typeof messages;
export class AdminCsrfError extends Error {
  readonly code: AdminCsrfErrorCode;
  readonly statusCode: number;
  readonly requestId: string | null;
  readonly writeMayHaveStarted: boolean;
  constructor(code: AdminCsrfErrorCode, statusCode: number, writeMayHaveStarted = false, requestId: string | null = null) {
    super(messages[code]); this.name = 'AdminCsrfError'; this.code = code; this.statusCode = statusCode;
    this.writeMayHaveStarted = writeMayHaveStarted; this.requestId = requestId;
  }
}
function projected(error: unknown, started: boolean): AdminCsrfError {
  const source = error !== null && typeof error === 'object' ? error as Record<string, unknown> : {};
  const code = typeof source.code === 'string' && Object.hasOwn(messages, source.code)
    ? source.code as AdminCsrfErrorCode : 'service_unavailable';
  const status = Number.isSafeInteger(source.statusCode) && Number(source.statusCode) >= 0 && Number(source.statusCode) <= 599
    ? Number(source.statusCode) : 503;
  const requestId = typeof source.requestId === 'string' && /^[A-Za-z0-9][A-Za-z0-9_:-]{0,127}$/.test(source.requestId)
    ? source.requestId : null;
  return new AdminCsrfError(code, status, started, requestId);
}
function cancelled(): never { throw new AdminCsrfError('cancelled', 0); }
function cancellable<T>(operation: () => Promise<T>, signal: AbortSignal): Promise<T> {
  return new Promise((resolve, reject) => {
    const finish = () => signal.removeEventListener('abort', abort);
    const abort = () => { finish(); reject(new AdminCsrfError('cancelled', 0)); };
    if (signal.aborted) { abort(); return; }
    signal.addEventListener('abort', abort, { once: true });
    try {
      operation().then(value => { finish(); resolve(value); }, error => { finish(); reject(error); });
    } catch (error) { finish(); reject(error); }
  });
}

export function createAdminCsrfProvider(options: AdminCsrfProviderOptions): AdminCsrfProvider {
  if (typeof options?.request !== 'function' || options.now !== undefined && typeof options.now !== 'function') {
    throw new AdminCsrfError('invalid_context', 400);
  }
  const request = options.request;
  const now = options.now ?? Date.now;
  let lifetime = new AbortController();
  return {
    clear() {
      // Switch first: synchronous abort listeners may begin a new valid operation.
      const previous = lifetime; lifetime = new AbortController(); previous.abort();
    },
    async withToken<T>(context: AdminContinuityContext, send: (authorization: AdminRequestAuthorization) => Promise<T>): Promise<T> {
      const generation = lifetime;
      let started = false;
      try {
        if (!context || !Number.isSafeInteger(context.epoch) || context.epoch < 0
          || typeof context.userId !== 'string' || !COMMUNITY_IDENTIFIER_PATTERN.test(context.userId)
          || typeof context.sessionPublicId !== 'string' || !COMMUNITY_IDENTIFIER_PATTERN.test(context.sessionPublicId)
          || !['volunteer', 'admin'].includes(context.role)
          || !Number.isSafeInteger(context.iamRevision) || context.iamRevision < 1
          || !Number.isSafeInteger(context.authzRevision) || context.authzRevision < 1
          || !(context.signal instanceof AbortSignal) || typeof context.assertCurrent !== 'function' || typeof send !== 'function') {
          throw new AdminCsrfError('invalid_context', 400);
        }
        const captured = { epoch: context.epoch, userId: context.userId, sessionPublicId: context.sessionPublicId,
          role: context.role, iamRevision: context.iamRevision, authzRevision: context.authzRevision };
        const originalSignal = context.signal;
        const assertCurrent = context.assertCurrent;
        const signal = AbortSignal.any([originalSignal, generation.signal]);
        let expiresAt: number | null = null;
        function current() {
          if (signal.aborted) cancelled();
          if (generation !== lifetime || originalSignal !== context.signal || assertCurrent !== context.assertCurrent
            || (Object.keys(captured) as (keyof typeof captured)[]).some(key => captured[key] !== context[key])) {
            throw new AdminCsrfError('session_changed', 409);
          }
        }
        function check() {
          current();
          try { assertCurrent.call(context); } catch { throw new AdminCsrfError('session_changed', 409); }
          current();
          if (expiresAt !== null) {
            const time = now();
            current();
            if (!Number.isSafeInteger(time) || time < 0) throw new AdminCsrfError('invalid_context', 400);
            if (expiresAt <= time) throw new AdminCsrfError('csrf_expired', 403);
          }
        }
        const headers = Object.freeze({ Accept: 'application/json', [COMMUNITY_CONTRACT_HEADER]: COMMUNITY_CONTRACT_VERSION,
          [COMMUNITY_CONTINUITY_HEADERS.user]: captured.userId, [COMMUNITY_CONTINUITY_HEADERS.session]: captured.sessionPublicId,
          [COMMUNITY_CONTINUITY_HEADERS.iamRevision]: String(captured.iamRevision),
          [COMMUNITY_CONTINUITY_HEADERS.authzRevision]: String(captured.authzRevision) });
        check();
        const value = await cancellable(() => request(ADMIN_STEP_UP_ENDPOINTS.csrf,
          { method: 'GET', headers, signal, credentials: 'same-origin', cache: 'no-store', redirect: 'error' }), signal);
        check();
        const csrf = parseAdminCsrfResponse(value);
        if (!csrf) throw new AdminCsrfError('invalid_response', 502);
        if (csrf.identity.user.id !== captured.userId || csrf.identity.sessionPublicId !== captured.sessionPublicId
          || csrf.identity.role !== captured.role || csrf.identity.iamRevision !== captured.iamRevision
          || csrf.authzRevision !== captured.authzRevision) throw new AdminCsrfError('identity_changed', 401);
        expiresAt = csrf.expiresAt;
        check();
        const authorization = Object.freeze({ headers: Object.freeze({ ...headers, 'X-CSRF-Token': csrf.csrfToken }), signal, assertCurrent: check });
        check();
        started = true;
        const result = await cancellable(() => { check(); return send(authorization); }, signal);
        check();
        return result;
      } catch (error) {
        throw projected(error, started);
      }
    },
  };
}
