import { COMMUNITY_CONTRACT_HEADER, COMMUNITY_CONTRACT_VERSION } from '@lwcc/contracts/v2';
import type { AdminIdentity } from '@lwcc/contracts/v2';
import { ADMIN_STEP_UP_ENDPOINTS, ADMIN_STEP_UP_REFERENCE_HEADER, ADMIN_STEP_UP_MAX_AGE_MS,
  canonicalStepUpCommand, parseStepUpChallengeInput, parseStepUpChallengeResponse,
  parseStepUpReadinessResponse, parseStepUpVerifyPasswordInput } from '@lwcc/contracts/admin-step-up-v2';
import type { StepUpChallengeInput, StepUpChallengeResponse } from '@lwcc/contracts/admin-step-up-v2';
import { createAdminCsrfProvider } from './admin-csrf-v2.ts';
import { abortable } from './abortable.ts';
import { consoleHost } from './host.ts';
import type { ConsoleAdminClient, ConsoleAdminSession, ConsoleApiError, ConsoleCommandContext } from './host.ts';

const messages = {
  validation_failed: 'Invalid review command.', unauthenticated: 'Authentication required.', identity_changed: 'Operator identity changed.',
  forbidden: 'Review permission denied.', step_up_required: 'Recent password verification required.', conflict: 'The target changed.',
  contract_mismatch: 'Contract version mismatch.', quota_exceeded: 'Request quota exceeded.', service_unavailable: 'Review service unavailable.',
  not_found: 'Review target not found.', invalid_response: 'Invalid review response.', invalid_context: 'Invalid operator context.',
  session_changed: 'Operator context changed.', cancelled: 'Review operation cancelled.', csrf_expired: 'CSRF authorization expired.',
  binding_expired: 'The original verification binding expired.', final_already_dispatched: 'Confirm the original review command.',
  // EMAIL_VERIFICATION_FREEZE §6: preserve the identity CAS conflict code through
  // the shared projection (the provider channel already preserves it via its
  // custom transport; the policy channel rides this generic one).
  identity_revision_conflict: 'The identity configuration revision changed (CAS conflict).',
};

function apiError(statusCode: number, code: string, message: string, requestId?: string | null): ConsoleApiError {
  return new (consoleHost().AdminApiError)(statusCode, code, message, requestId);
}

export function safeCommandError(error: unknown, epoch?: number): ConsoleApiError & { writeMayHaveStarted?: boolean } {
  const source = error !== null && typeof error === 'object' ? error as Record<string, unknown> : {};
  const code = typeof source.code === 'string' && Object.hasOwn(messages, source.code) ? source.code as keyof typeof messages : 'service_unavailable';
  const status = Number.isSafeInteger(source.statusCode) && Number(source.statusCode) >= 0 && Number(source.statusCode) <= 599 ? Number(source.statusCode) : 503;
  const result: ConsoleApiError & { writeMayHaveStarted?: boolean } = apiError(status, code, messages[code], typeof source.requestId === 'string' ? source.requestId : null);
  if (Number.isSafeInteger(epoch) && Number(epoch) >= 0) result.privateEpoch = epoch;
  if (typeof source.writeMayHaveStarted === 'boolean') result.writeMayHaveStarted = source.writeMayHaveStarted;
  return result;
}
function fail(code: keyof typeof messages, status = 409): never { throw apiError(status, code, messages[code]); }
export function freezeCommand<T>(value: T): T {
  if (value && typeof value === 'object') { for (const child of Object.values(value)) freezeCommand(child); Object.freeze(value); }
  return value;
}
export function privateHeaders(context: ConsoleCommandContext) {
  return { Accept: 'application/json', [COMMUNITY_CONTRACT_HEADER]: COMMUNITY_CONTRACT_VERSION, ...consoleHost().continuityHeaders(context) };
}
type Handle = { readonly handle: string; readonly key: string };
type CommandIntent = Pick<StepUpChallengeInput, 'action' | 'resource' | 'contractVersion'> & { command: unknown };
export interface CommandStrategy<Input, Prepared extends Handle, Receipt> {
  prepare(input: Input, context: ConsoleCommandContext, signal: AbortSignal): Promise<{ data: Omit<Prepared, 'handle' | 'key'>; intent: CommandIntent }>;
  encodeIntent?(value: CommandIntent): { intent: CommandIntent; canonical: string } | null;
  bindDigest?(intent: StepUpChallengeInput, data: Omit<Prepared, 'handle' | 'key'>, digest: string):
    { intent: StepUpChallengeInput; data: Omit<Prepared, 'handle' | 'key'> };
  authorize(identity: AdminIdentity, prepared: Prepared): boolean;
  endpoint(prepared: Prepared): { path: string; method: 'POST' | 'PUT' };
  receipt(value: unknown, prepared: Prepared): Receipt;
  finalResponse?(status: number, value: unknown, prepared: Prepared): Receipt;
  finalHeaders?(prepared: Prepared): Readonly<Record<string, string>>;
  readonly requireLiveBindingOnReplay?: boolean;
}

// Shared A2/A3 private lifecycle. Strategies supply only fixed domain mappings, never caller transport overrides.
export function createPrivateCommandTransport<Input, Prepared extends Handle, Receipt>(client: ConsoleAdminClient, session: ConsoleAdminSession,
  strategy: CommandStrategy<Input, Prepared, Receipt>, options: { now?: () => number; key?: () => string } = {}) {
  const now = options.now ?? Date.now, key = options.key ?? (() => crypto.randomUUID());
  let lifetime = new AbortController();
  interface Entry { prepared: Prepared; context: ConsoleCommandContext; generation: AbortController; intent: CommandIntent;
    digest: string; binding: StepUpChallengeResponse | null; finalStarted: boolean }
  const entries = new Map<string, Entry>();
  const csrf = createAdminCsrfProvider({ request: (path, init) => client.request(path, init), now });
  const AdminApiError = consoleHost().AdminApiError;
  function time() { const value = now(); if (!Number.isSafeInteger(value) || value < 0) fail('invalid_context', 400); return value; }
  function current(entry: Entry) {
    if (entry.generation !== lifetime || entry.generation.signal.aborted || entries.get(entry.prepared.handle) !== entry) fail('cancelled', 0);
    entry.context.assertCurrent();
  }
  function get(prepared: Prepared) {
    const entry = entries.get(prepared?.handle);
    try { if (!entry || entry.prepared !== prepared) fail('session_changed'); current(entry); return entry; }
    catch (error) { throw safeCommandError(error, entry?.context.epoch); }
  }
  async function guard<T>(entry: Entry, action: () => Promise<T>): Promise<T> {
    try { current(entry); const result = await action(); current(entry); return result; }
    catch (error) {
      const projected = safeCommandError(error, entry.context.epoch);
      try { current(entry); } catch (stale) { throw safeCommandError(stale, entry.context.epoch); }
      if (projected.statusCode === 401 || projected.code === 'forbidden') session.invalidate(projected);
      throw projected;
    }
  }
  async function verifyContext(entry: Entry) {
    current(entry);
    const signal = AbortSignal.any([entry.context.signal, entry.generation.signal]);
    const fresh = await abortable(() => session.verifyForCommand(signal), signal);
    current(entry); fresh.assertCurrent();
    if (fresh.epoch !== entry.context.epoch) fail('session_changed');
    if (!strategy.authorize(fresh.identity, entry.prepared)) fail('forbidden', 403);
  }
  function csrfContext(entry: Entry) {
    const identity = entry.context.identity;
    if (identity.role !== 'admin' && identity.role !== 'volunteer') fail('forbidden', 403);
    return { epoch: entry.context.epoch, userId: identity.user.id, sessionPublicId: identity.sessionPublicId,
      role: identity.role, iamRevision: identity.iamRevision, authzRevision: identity.authzRevision,
      signal: AbortSignal.any([entry.context.signal, entry.generation.signal]), assertCurrent: () => current(entry) };
  }
  function binding(entry: Entry) {
    current(entry); if (!entry.binding) fail('step_up_required', 403);
    const captured = entry.binding; if (captured.expiresAt <= time()) fail('binding_expired'); current(entry); return captured;
  }
  function fixedFinalHeaders(entry: Entry) {
    if (!strategy.finalHeaders) return {};
    const value = strategy.finalHeaders(entry.prepared);
    if (value === null || typeof value !== 'object' || Array.isArray(value)) fail('invalid_context', 400);
    const headers: Record<string, string> = {};
    for (const [name, headerValue] of Object.entries(value)) {
      const lower = name.toLowerCase();
      if (!/^x-lwcc-[a-z0-9-]+$/.test(lower)
        || lower === 'x-lwcc-contract-version'
        || lower === 'x-lwcc-step-up-reference'
        || typeof headerValue !== 'string'
        || !/^[\x20-\x7e]{1,256}$/.test(headerValue)) fail('invalid_context', 400);
      headers[name] = headerValue;
    }
    return headers;
  }
  async function send(entry: Entry, path: string, body: unknown, method: 'POST' | 'PUT' = 'POST', dispatch?: () => void,
    withStatus = false) {
    current(entry); let preflightError: ConsoleApiError | undefined;
    // EMAIL_VERIFICATION_FREEZE §6: preserve the concrete server error (e.g. the
    // identity CAS conflict code) ahead of the shared CSRF projection, which
    // flattens unknown codes to service_unavailable (provider transport idiom).
    let requestError: ConsoleApiError | undefined;
    try { return await csrf.withToken(csrfContext(entry), async authorization => {
      current(entry); authorization.assertCurrent();
      const outgoing: Record<string, string> = {
        ...(dispatch ? fixedFinalHeaders(entry) : {}),
        ...authorization.headers,
        'Content-Type': 'application/json',
        'Idempotency-Key': entry.prepared.key,
      };
      const serialized = JSON.stringify(body);
      try {
        current(entry); authorization.assertCurrent();
        if (path === ADMIN_STEP_UP_ENDPOINTS.verifyPassword) binding(entry);
        if (dispatch) {
          if (!entry.finalStarted || strategy.requireLiveBindingOnReplay === true) {
            const captured = binding(entry); if (captured.status !== 'verified') fail('step_up_required', 403);
            outgoing[ADMIN_STEP_UP_REFERENCE_HEADER] = captured.reference;
          } else {
            const captured = entry.binding, timestamp = time(); current(entry);
            if (captured?.status === 'verified' && captured.expiresAt > timestamp) outgoing[ADMIN_STEP_UP_REFERENCE_HEADER] = captured.reference;
          }
        }
      } catch (error) { preflightError = safeCommandError(error, entry.context.epoch); throw preflightError; }
      const sending = (withStatus
        ? client.requestWithStatus(path, { method, headers: outgoing, signal: authorization.signal, body: serialized })
        : client.request(path, { method, headers: outgoing, signal: authorization.signal, body: serialized })
      ).catch(error => { if (error instanceof AdminApiError) requestError = error; throw error; });
      if (dispatch) { entry.finalStarted = true; try { dispatch(); } catch (error) { void sending.catch(() => {}); throw error; } }
      return sending;
    }); } catch (error) {
      if (preflightError) throw safeCommandError({ ...preflightError, writeMayHaveStarted: safeCommandError(error).writeMayHaveStarted }, entry.context.epoch);
      if (requestError !== undefined) throw requestError;
      throw error;
    }
  }
  function response(entry: Entry, value: unknown, verified: boolean) {
    current(entry); const parsed = parseStepUpChallengeResponse(value), timestamp = time();
    const expected = entry.intent.resource;
    if (!parsed || parsed.action !== entry.intent.action || parsed.resource.kind !== expected.kind
      || ('id' in expected && (!('id' in parsed.resource) || parsed.resource.id !== expected.id))
      || parsed.commandDigest !== entry.digest || parsed.expiresAt <= timestamp || parsed.expiresAt > timestamp + ADMIN_STEP_UP_MAX_AGE_MS
      || (parsed.verifiedAt !== null && parsed.verifiedAt > timestamp) || (verified && parsed.status !== 'verified')
      || (entry.binding && (parsed.reference !== entry.binding.reference || parsed.expiresAt !== entry.binding.expiresAt))) fail('invalid_response', 502);
    current(entry); entry.binding = parsed; return { expiresAt: parsed.expiresAt, verified: parsed.status === 'verified' };
  }
  return {
    async prepare(input: Input): Promise<Prepared> {
      const generation = lifetime;
      // Capture before the first await, including nested caller-owned command fields.
      const captured = freezeCommand(structuredClone(input));
      let context: ConsoleCommandContext | undefined;
      try {
        context = await abortable(() => session.verifyForCommand(generation.signal), generation.signal); context.assertCurrent();
        if (generation !== lifetime || generation.signal.aborted) fail('cancelled', 0);
        const signal = AbortSignal.any([context.signal, generation.signal]);
        const built = await abortable(() => strategy.prepare(captured, context!, signal), signal);
        context.assertCurrent(); if (generation !== lifetime) fail('cancelled', 0);
        const frozenIntent = parseStepUpChallengeInput(built.intent);
        const encoded = strategy.encodeIntent ? strategy.encodeIntent(built.intent)
          : { intent: frozenIntent, canonical: canonicalStepUpCommand(frozenIntent) };
        if (!encoded?.intent || encoded.canonical === null) fail('validation_failed', 400);
        let { intent } = encoded;
        const { canonical } = encoded;
        const digestBytes = await abortable(() => crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical)), signal);
        context.assertCurrent(); if (generation !== lifetime) fail('cancelled', 0);
        const digest = Array.from(new Uint8Array(digestBytes), byte => byte.toString(16).padStart(2, '0')).join('');
        let data = built.data;
        if (strategy.bindDigest) {
          if (!frozenIntent || strategy.encodeIntent) fail('invalid_response', 502);
          const bound = strategy.bindDigest(frozenIntent, data, digest);
          const parsed = parseStepUpChallengeInput(bound.intent);
          data = bound.data;
          if (!parsed || canonicalStepUpCommand(parsed) !== canonical) fail('invalid_response', 502);
          intent = parsed;
        }
        const operationKey = key(); context.assertCurrent(); if (generation !== lifetime) fail('cancelled', 0);
        if (typeof operationKey !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/.test(operationKey)) fail('invalid_context', 400);
        const prepared = freezeCommand({ ...data, handle: crypto.randomUUID(), key: operationKey }) as Prepared;
        if (!strategy.authorize(context.identity, prepared)) fail('forbidden', 403);
        const entry: Entry = { prepared, context, generation, intent: freezeCommand(intent), digest, binding: null, finalStarted: false };
        entries.set(prepared.handle, entry);
        context.signal.addEventListener('abort', () => { entry.binding = null; entries.delete(prepared.handle); }, { once: true });
        current(entry); return prepared;
      } catch (error) {
        if (context) { try { context.assertCurrent(); } catch (stale) { throw safeCommandError(stale, context.epoch); } }
        if (generation !== lifetime || generation.signal.aborted) throw safeCommandError({ code: 'cancelled', statusCode: 0 }, context?.epoch);
        const projected = safeCommandError(error, context?.epoch);
        if (context && (projected.statusCode === 401 || projected.code === 'forbidden')) session.invalidate(projected);
        throw projected;
      }
    },
    async readiness(prepared: Prepared) {
      const entry = get(prepared); return guard(entry, async () => {
        await verifyContext(entry);
        const value = await abortable(() => client.request(ADMIN_STEP_UP_ENDPOINTS.readiness, { headers: privateHeaders(entry.context), signal: AbortSignal.any([entry.context.signal, entry.generation.signal]) }), AbortSignal.any([entry.context.signal, entry.generation.signal]));
        current(entry); const parsed = parseStepUpReadinessResponse(value); if (!parsed) fail('invalid_response', 502); return parsed;
      });
    },
    async challenge(prepared: Prepared) {
      const entry = get(prepared); return guard(entry, async () => {
        await verifyContext(entry); if (entry.finalStarted) fail('final_already_dispatched');
        if (entry.binding) { const captured = binding(entry); return { expiresAt: captured.expiresAt, verified: captured.status === 'verified' }; }
        const value = await send(entry, ADMIN_STEP_UP_ENDPOINTS.challenges, entry.intent); current(entry); return response(entry, value, false);
      });
    },
    async verify(prepared: Prepared, password: string): Promise<{ expiresAt: number; verified: true }> {
      const entry = get(prepared);
      try { return await guard(entry, async () => {
        await verifyContext(entry); if (entry.finalStarted) fail('final_already_dispatched');
        const captured = binding(entry), body = parseStepUpVerifyPasswordInput({ contractVersion: COMMUNITY_CONTRACT_VERSION, reference: captured.reference, password });
        if (!body) fail('validation_failed', 400);
        const value = await send(entry, ADMIN_STEP_UP_ENDPOINTS.verifyPassword, body); current(entry);
        return { expiresAt: response(entry, value, true).expiresAt, verified: true };
      }); } finally { password = ''; }
    },
    async final(prepared: Prepared, onDispatch: () => void): Promise<Receipt> {
      const entry = get(prepared); return guard(entry, async () => {
        await verifyContext(entry); if (!entry.finalStarted && binding(entry).status !== 'verified') fail('step_up_required', 403);
        if (typeof onDispatch !== 'function') fail('invalid_context', 400);
        const endpoint = strategy.endpoint(prepared);
        const value = await send(entry, endpoint.path, entry.intent.command, endpoint.method, onDispatch,
          typeof strategy.finalResponse === 'function');
        current(entry);
        let receipt: Receipt;
        if (strategy.finalResponse) {
          const response = value !== null && typeof value === 'object'
            ? value as { status?: unknown; body?: unknown } : null;
          if (!response || !Number.isInteger(response.status) || Number(response.status) < 200 || Number(response.status) > 299) {
            fail('invalid_response', 502);
          }
          receipt = strategy.finalResponse(Number(response.status), response.body, prepared);
        } else receipt = strategy.receipt(value, prepared);
        current(entry); return freezeCommand(receipt);
      });
    },
    clear() {
      const previous = lifetime; lifetime = new AbortController();
      for (const entry of entries.values()) entry.binding = null;
      entries.clear(); previous.abort(apiError(0, 'cancelled', messages.cancelled)); csrf.clear();
    },
  };
}
