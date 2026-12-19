import { COMMUNITY_CONTRACT_VERSION } from '@lwcc/contracts/v2';
import {
  IDENTITY_ENDPOINTS,
  IDENTITY_PROVIDER_IDS,
  IDENTITY_SCHEMA_VERSION,
  IDENTITY_VERSION_HEADER,
  parseAdminIdentityProviderSecretCommand,
  parseAdminIdentityProviderUpdateCommand,
  parseAdminIdentitySystemConfig,
  parseAdminIdentitySystemReceipt,
} from '@lwcc/contracts/identity-v2';
import type {
  AdminIdentityProviderSecretCommand,
  AdminIdentityProviderUpdateCommand,
  AdminIdentitySystemConfig,
  AdminIdentitySystemReceipt,
  IdentityProviderId,
} from '@lwcc/contracts/identity-v2';
import {
  ADMIN_STEP_UP_ENDPOINTS,
  ADMIN_STEP_UP_MAX_AGE_MS,
  ADMIN_STEP_UP_REFERENCE_HEADER,
  canonicalStepUpCommand,
  parseStepUpChallengeInput,
  parseStepUpChallengeResponse,
  parseStepUpReadinessResponse,
} from '@lwcc/contracts/admin-step-up-v2';
import type { StepUpChallengeInput, StepUpChallengeResponse, StepUpReadinessResponse } from '@lwcc/contracts/admin-step-up-v2';
import { createAdminCsrfProvider } from '@lwcc/console-sdk/admin-csrf-v2';
import { AdminApiError, abortable } from './api.ts';
import type { AdminClient } from './api.ts';
import { canAccess } from './authorization.ts';
import { privateHeaders } from '@lwcc/console-sdk';
import type { AdminSession, CommandSessionContext } from './session.ts';

// S6-SYSTEM-01 capability declared locally (contract §4.5): the frozen AdminCapability
// union in @lwcc/contracts cannot be extended from this card, so the string is pinned
// here and consumed only inside apps/admin. The server enforces its own authorization.
// BA-4 (freeze §8): the step-up action/resource are no longer local pins — the frozen
// admin-step-up-v2 intent union owns 'identity:system:update' / 'identity_provider'.
export const IDENTITY_SYSTEM_CAPABILITY = 'identity:system:update' as const;

export interface IdentityUpdatePatch {
  enabled?: boolean;
  clientId?: string;
  callbackUrl?: string | null;
  scopes?: string | null;
}

export type IdentitySystemCommandInput =
  | { channel: 'update'; provider: IdentityProviderId; expectedRevision: number; patch: IdentityUpdatePatch }
  // The secret channel carries clientSecret only through the in-flight command input;
  // the controller snapshot receives a redacted copy (clientSecret: null) via the
  // controller's redactInput option, and no transport state outlives the flow.
  | { channel: 'secret'; provider: IdentityProviderId; expectedRevision: number; clientSecret: string | null };

export interface PreparedIdentitySystemCommand {
  readonly handle: string;
  readonly key: string;
  readonly channel: 'update' | 'secret';
  readonly provider: IdentityProviderId;
  readonly expectedRevision: number;
  // Non-sensitive projection for UI display. Secret-channel commands are redacted here
  // and held only inside the transport entry until dispatch/clear.
  readonly command: AdminIdentityProviderUpdateCommand | null;
}

interface IdentityCommandEntry {
  prepared: PreparedIdentitySystemCommand;
  context: CommandSessionContext;
  generation: AbortController;
  intent: StepUpChallengeInput;
  digest: string;
  command: AdminIdentityProviderUpdateCommand | AdminIdentityProviderSecretCommand;
  binding: StepUpChallengeResponse | null;
  finalStarted: boolean;
  secretErased: boolean;
}

function fail(code: 'validation_failed' | 'forbidden' | 'invalid_response' | 'step_up_required' | 'binding_expired'
  | 'session_changed' | 'cancelled' | 'invalid_context', statusCode = 409): never {
  throw new AdminApiError(statusCode, code, 'Identity system command rejected.');
}

function invalidRead(message = 'Invalid identity system response.'): never {
  throw new AdminApiError(502, 'invalid_response', message);
}

export function identityProviderUpdatePath(provider: IdentityProviderId): string {
  if (typeof provider !== 'string' || !IDENTITY_PROVIDER_IDS.includes(provider)) {
    throw new AdminApiError(400, 'validation_failed', '未知的身份 provider。');
  }
  return IDENTITY_ENDPOINTS.adminProviderUpdate.replace(':provider', provider);
}

export function identityProviderSecretPath(provider: IdentityProviderId): string {
  if (typeof provider !== 'string' || !IDENTITY_PROVIDER_IDS.includes(provider)) {
    throw new AdminApiError(400, 'validation_failed', '未知的身份 provider。');
  }
  return IDENTITY_ENDPOINTS.adminProviderSecret.replace(':provider', provider);
}

// BA-4 (freeze §8): the canonical text comes from the frozen contracts digest
// (canonicalStepUpCommand over parseStepUpChallengeInput); the golden vectors in
// packages/contracts/test/admin-step-up-v2.test.mjs pin byte-continuity with the
// deleted local pin. Only the SHA-256 hex projection stays local.
async function sha256Hex(text: string): Promise<string> {
  const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(bytes), byte => byte.toString(16).padStart(2, '0')).join('');
}

function identityHeaders(context: CommandSessionContext): Record<string, string> {
  return { ...privateHeaders(context), [IDENTITY_VERSION_HEADER]: IDENTITY_SCHEMA_VERSION };
}

// Receipts must never carry a secret back (contract §4.5); reject such bodies outright.
function receiptWithoutSecret(value: AdminIdentitySystemReceipt): AdminIdentitySystemReceipt {
  if (Object.hasOwn(value as unknown as Record<string, unknown>, 'clientSecret')) {
    throw new AdminApiError(502, 'invalid_response', '回执不得携带 secret。');
  }
  return value;
}

// The parser returns mutable data copies, so overwrite every transport-owned copy of
// the secret. The command itself must stay intact until JSON.stringify has completed;
// an unresolved network write may need the exact command for an idempotent retry.
function eraseIntentSecret(intent: StepUpChallengeInput) {
  const command = intent.command;
  if ('clientSecret' in command) command.clientSecret = '';
}
function eraseEntrySecret(entry: IdentityCommandEntry) {
  if (entry.prepared.channel !== 'secret' || entry.secretErased) return;
  const command = entry.command;
  if ('clientSecret' in command) command.clientSecret = '';
  eraseIntentSecret(entry.intent);
  entry.secretErased = true;
}
function isUnknownNetworkResult(error: unknown): boolean {
  return !(error instanceof AdminApiError)
    || (error.statusCode === 503 && error.code === 'service_unavailable');
}

export function createIdentitySystemTransport(
  client: AdminClient,
  session: AdminSession,
  options: { now?: () => number; key?: () => string } = {},
) {
  const now = options.now ?? Date.now;
  const key = options.key ?? (() => crypto.randomUUID());
  let lifetime = new AbortController();
  const entries = new Map<string, IdentityCommandEntry>();
  const csrf = createAdminCsrfProvider({ request: (path, init) => client.request(path, init), now });

  function time(): number {
    const value = now();
    if (!Number.isSafeInteger(value) || value < 0) fail('invalid_context', 400);
    return value;
  }
  function current(entry: IdentityCommandEntry) {
    if (entry.generation !== lifetime || entry.generation.signal.aborted
      || entries.get(entry.prepared.handle) !== entry) fail('cancelled', 0);
    entry.context.assertCurrent();
  }
  function get(prepared: PreparedIdentitySystemCommand): IdentityCommandEntry {
    const entry = entries.get(prepared?.handle);
    if (!entry || entry.prepared !== prepared) fail('session_changed');
    return entry;
  }
  function retire(entry: IdentityCommandEntry) {
    entries.delete(entry.prepared.handle);
  }
  async function guard<T>(entry: IdentityCommandEntry, action: () => Promise<T>): Promise<T> {
    try {
      current(entry);
      const result = await action();
      current(entry);
      return result;
    } catch (error) {
      try { current(entry); } catch (stale) { throw stale; }
      // A concrete response or local terminal failure closes the secret lifetime. A
      // transport-level service_unavailable (or an unknown thrown network error) may
      // mean the write was never observed, so retain the exact command for retry.
      if (!isUnknownNetworkResult(error)) {
        eraseEntrySecret(entry);
        // Once the server returned a concrete result (or local validation reached
        // a terminal failure), the handle must not remain reachable with an erased
        // command. Unknown network outcomes deliberately stay in the map so the
        // same idempotency key and exact secret can be retried.
        retire(entry);
      }
      if (error instanceof AdminApiError && (error.statusCode === 401 || error.code === 'forbidden')) {
        session.invalidate(error);
      }
      throw error;
    }
  }
  async function verifyContext(entry: IdentityCommandEntry) {
    current(entry);
    const signal = AbortSignal.any([entry.context.signal, entry.generation.signal]);
    const fresh = await abortable(() => session.verifyForCommand(signal), signal);
    current(entry);
    fresh.assertCurrent();
    if (fresh.epoch !== entry.context.epoch) fail('session_changed');
    if (!canAccess(fresh.identity, 'identity-system', IDENTITY_SYSTEM_CAPABILITY)) fail('forbidden', 403);
  }
  function csrfContext(entry: IdentityCommandEntry) {
    const identity = entry.context.identity;
    if (identity.role !== 'admin' && identity.role !== 'volunteer') fail('forbidden', 403);
    return {
      epoch: entry.context.epoch, userId: identity.user.id, sessionPublicId: identity.sessionPublicId,
      role: identity.role, iamRevision: identity.iamRevision, authzRevision: identity.authzRevision,
      signal: AbortSignal.any([entry.context.signal, entry.generation.signal]),
      assertCurrent: () => current(entry),
    };
  }
  function binding(entry: IdentityCommandEntry): StepUpChallengeResponse {
    current(entry);
    if (!entry.binding) fail('step_up_required', 403);
    const captured = entry.binding;
    if (captured.expiresAt <= time()) fail('binding_expired');
    current(entry);
    return captured;
  }
  async function send(entry: IdentityCommandEntry, path: string, body: unknown, dispatch?: () => void) {
    current(entry);
    let reference: string | null = null;
    if (dispatch) {
      const captured = binding(entry);
      if (captured.status !== 'verified') fail('step_up_required', 403);
      reference = captured.reference;
    }
    let requestError: AdminApiError | undefined;
    try {
      return await csrf.withToken(csrfContext(entry), async authorization => {
        current(entry);
        authorization.assertCurrent();
        const outgoing: Record<string, string> = {
          ...authorization.headers,
          'Content-Type': 'application/json',
          'Idempotency-Key': entry.prepared.key,
          [IDENTITY_VERSION_HEADER]: IDENTITY_SCHEMA_VERSION,
        };
        if (reference !== null) outgoing[ADMIN_STEP_UP_REFERENCE_HEADER] = reference;
        const serialized = JSON.stringify(body);
        current(entry);
        authorization.assertCurrent();
        const sending = client.requestWithStatus(path, {
          method: 'POST', headers: outgoing, signal: authorization.signal, body: serialized,
        }).catch(error => {
          if (error instanceof AdminApiError) requestError = error;
          throw error;
        });
        if (dispatch) {
          entry.finalStarted = true;
          try { dispatch(); } catch (error) { void sending.catch(() => {}); throw error; }
        }
        return sending;
      });
    } catch (error) {
      // Preserve the server error envelope: the shared CSRF projection flattens unknown
      // codes (e.g. identity_revision_conflict) to service_unavailable.
      if (requestError !== undefined) throw requestError;
      throw error;
    }
  }
  function absorbResponse(entry: IdentityCommandEntry, value: unknown) {
    current(entry);
    const timestamp = time();
    // Frozen shape validation first; the intent binding (action/resource/digest) and the
    // issuance window stay transport-level checks, unchanged from the deleted local pin.
    const parsed = parseStepUpChallengeResponse(value);
    const expected = entry.intent.resource;
    if (!parsed || parsed.action !== entry.intent.action || parsed.resource.kind !== expected.kind
      || ('id' in expected && (!('id' in parsed.resource) || parsed.resource.id !== expected.id))
      || parsed.commandDigest !== entry.digest
      || parsed.expiresAt <= timestamp || parsed.expiresAt > timestamp + ADMIN_STEP_UP_MAX_AGE_MS) {
      fail('invalid_response', 502);
    }
    current(entry);
    if (entry.binding && (parsed.reference !== entry.binding.reference || parsed.expiresAt !== entry.binding.expiresAt)) {
      fail('invalid_response', 502);
    }
    entry.binding = parsed;
    return { expiresAt: parsed.expiresAt, verified: parsed.status === 'verified' };
  }

  return {
    async readConfig(context: CommandSessionContext): Promise<AdminIdentitySystemConfig> {
      if (!canAccess(context.identity, 'identity-system', 'list')) {
        throw new AdminApiError(403, 'forbidden', '身份系统配置读取被拒绝。');
      }
      const response = await abortable(
        () => client.requestWithStatus(IDENTITY_ENDPOINTS.adminSystem, {
          headers: identityHeaders(context), signal: context.signal,
        }),
        context.signal,
      );
      context.assertCurrent();
      if (response.status !== 200) invalidRead('身份系统配置响应状态异常。');
      const parsed = parseAdminIdentitySystemConfig(response.body);
      if (!parsed) invalidRead('身份系统配置响应未通过契约校验。');
      const ids = new Set(parsed.providers.map(provider => provider.id));
      if (parsed.providers.length !== IDENTITY_PROVIDER_IDS.length || ids.size !== IDENTITY_PROVIDER_IDS.length) {
        invalidRead('身份系统配置 provider 集合不完整。');
      }
      return parsed;
    },
    async prepare(input: IdentitySystemCommandInput): Promise<PreparedIdentitySystemCommand> {
      const generation = lifetime;
      const captured = structuredClone(input);
      let context: CommandSessionContext | undefined;
      try {
        context = await abortable(() => session.verifyForCommand(generation.signal), generation.signal);
        context.assertCurrent();
        if (generation !== lifetime || generation.signal.aborted) fail('cancelled', 0);
        const signal = AbortSignal.any([context.signal, generation.signal]);
        if (!canAccess(context.identity, 'identity-system', IDENTITY_SYSTEM_CAPABILITY)) fail('forbidden', 403);
        let command: AdminIdentityProviderUpdateCommand | AdminIdentityProviderSecretCommand;
        let projection: AdminIdentityProviderUpdateCommand | null = null;
        if (captured.channel === 'update') {
          const parsed = parseAdminIdentityProviderUpdateCommand({
            contractVersion: COMMUNITY_CONTRACT_VERSION,
            schemaVersion: IDENTITY_SCHEMA_VERSION,
            provider: captured.provider,
            expectedRevision: captured.expectedRevision,
            patch: captured.patch,
          });
          if (!parsed) fail('validation_failed', 400);
          command = parsed;
          projection = parsed;
        } else {
          if (typeof captured.clientSecret !== 'string' || captured.clientSecret.length < 8
            || captured.clientSecret.length > 512) {
            fail('validation_failed', 400);
          }
          const parsed = parseAdminIdentityProviderSecretCommand({
            contractVersion: COMMUNITY_CONTRACT_VERSION,
            schemaVersion: IDENTITY_SCHEMA_VERSION,
            provider: captured.provider,
            expectedRevision: captured.expectedRevision,
            clientSecret: captured.clientSecret,
          });
          if (!parsed) fail('validation_failed', 400);
          command = parsed;
        }
        // BA-4 (freeze §8): the frozen union parser owns the identity action/resource and
        // strengthens the binding (resource.id must be a frozen platform id and equal the
        // command's provider). The canonical digest bytes are unchanged (golden vectors).
        const intent = parseStepUpChallengeInput({
          contractVersion: COMMUNITY_CONTRACT_VERSION,
          action: 'identity:system:update',
          resource: { kind: 'identity_provider', id: captured.provider },
          command,
        });
        if (!intent) fail('validation_failed', 400);
        const canonical = canonicalStepUpCommand(intent);
        if (canonical === null) fail('validation_failed', 400);
        const digest = await abortable(() => sha256Hex(canonical), signal);
        context.assertCurrent();
        if (generation !== lifetime) fail('cancelled', 0);
        const operationKey = key();
        if (typeof operationKey !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/.test(operationKey)) {
          fail('invalid_context', 400);
        }
        const prepared: PreparedIdentitySystemCommand = Object.freeze({
          handle: crypto.randomUUID(),
          key: operationKey,
          channel: captured.channel,
          provider: captured.provider,
          expectedRevision: captured.expectedRevision,
          command: projection,
        });
        const entry: IdentityCommandEntry = {
          prepared, context, generation, intent, digest, command, binding: null, finalStarted: false, secretErased: false,
        };
        entries.set(prepared.handle, entry);
        context.signal.addEventListener('abort', () => {
          entry.binding = null;
          eraseEntrySecret(entry);
          entries.delete(prepared.handle);
        }, { once: true });
        current(entry);
        return prepared;
      } catch (error) {
        if (context) {
          try { context.assertCurrent(); } catch (stale) { throw stale; }
        }
        if (generation !== lifetime || generation.signal.aborted) fail('cancelled', 0);
        throw error;
      } finally {
        // The captured caller input is only a preparation scratch copy; release its
        // secret after the parser has produced the command/intent copies.
        if (captured.channel === 'secret') captured.clientSecret = '';
      }
    },
    async readiness(prepared: PreparedIdentitySystemCommand): Promise<StepUpReadinessResponse> {
      const entry = get(prepared);
      return guard(entry, async () => {
        await verifyContext(entry);
        const signal = AbortSignal.any([entry.context.signal, entry.generation.signal]);
        const value = await abortable(
          () => client.request(ADMIN_STEP_UP_ENDPOINTS.readiness, {
            headers: identityHeaders(entry.context), signal,
          }),
          signal,
        );
        current(entry);
        const parsed = parseStepUpReadinessResponse(value);
        if (!parsed) fail('invalid_response', 502);
        return parsed;
      });
    },
    async challenge(prepared: PreparedIdentitySystemCommand): Promise<{ expiresAt: number; verified: boolean }> {
      const entry = get(prepared);
      return guard(entry, async () => {
        await verifyContext(entry);
        if (entry.finalStarted) fail('session_changed');
        if (entry.binding) {
          const captured = binding(entry);
          return { expiresAt: captured.expiresAt, verified: captured.status === 'verified' };
        }
        const signal = AbortSignal.any([entry.context.signal, entry.generation.signal]);
        const response = await abortable(
          () => csrf.withToken(csrfContext(entry), async authorization => {
            current(entry);
            authorization.assertCurrent();
            return client.request(ADMIN_STEP_UP_ENDPOINTS.challenges, {
              method: 'POST',
              headers: { ...authorization.headers, 'Content-Type': 'application/json', 'Idempotency-Key': entry.prepared.key },
              signal: authorization.signal,
              body: JSON.stringify(entry.intent),
            });
          }),
          signal,
        );
        current(entry);
        const result = absorbResponse(entry, response);
        eraseIntentSecret(entry.intent);
        return result;
      });
    },
    async verify(prepared: PreparedIdentitySystemCommand, password: string): Promise<{ expiresAt: number; verified: true }> {
      const entry = get(prepared);
      try {
        return await guard(entry, async () => {
          await verifyContext(entry);
          if (entry.finalStarted) fail('session_changed');
          const captured = binding(entry);
          const signal = AbortSignal.any([entry.context.signal, entry.generation.signal]);
          const body = { contractVersion: COMMUNITY_CONTRACT_VERSION, reference: captured.reference, password };
          const response = await abortable(
            () => csrf.withToken(csrfContext(entry), async authorization => {
              current(entry);
              authorization.assertCurrent();
              return client.request(ADMIN_STEP_UP_ENDPOINTS.verifyPassword, {
                method: 'POST',
                headers: { ...authorization.headers, 'Content-Type': 'application/json', 'Idempotency-Key': entry.prepared.key },
                signal: authorization.signal,
                body: JSON.stringify(body),
              });
            }),
            signal,
          );
          current(entry);
          const result = absorbResponse(entry, response);
          if (result.verified !== true) fail('invalid_response', 502);
          return { expiresAt: result.expiresAt, verified: true };
        });
      } finally { password = ''; }
    },
    async final(prepared: PreparedIdentitySystemCommand, onDispatch: () => void): Promise<AdminIdentitySystemReceipt> {
      const entry = get(prepared);
      const receipt = await guard(entry, async () => {
        await verifyContext(entry);
        if (entry.prepared.channel === 'secret' && entry.secretErased) fail('session_changed');
        if (!entry.finalStarted && binding(entry).status !== 'verified') fail('step_up_required', 403);
        if (typeof onDispatch !== 'function') fail('invalid_context', 400);
        const path = entry.prepared.channel === 'update'
          ? identityProviderUpdatePath(entry.prepared.provider)
          : identityProviderSecretPath(entry.prepared.provider);
        const response = await send(entry, path, entry.command, onDispatch);
        current(entry);
        if (response.status !== 200) fail('invalid_response', 502);
        const parsed = parseAdminIdentitySystemReceipt(response.body);
        if (!parsed || parsed.provider !== entry.prepared.provider) fail('invalid_response', 502);
        current(entry);
        const receipt = receiptWithoutSecret(parsed);
        eraseEntrySecret(entry);
        return receipt;
      });
      // Retire only after guard's post-action current() check has completed;
      // removing the entry inside the action would make a successful response
      // look like a cancellation to the controller.
      retire(entry);
      return receipt;
    },
    clear() {
      const previous = lifetime;
      lifetime = new AbortController();
      for (const entry of entries.values()) {
        entry.binding = null;
        eraseEntrySecret(entry);
      }
      entries.clear();
      csrf.clear();
      previous.abort(new AdminApiError(0, 'cancelled', '本地请求已取消。'));
    },
  };
}

export type IdentitySystemTransport = ReturnType<typeof createIdentitySystemTransport>;
