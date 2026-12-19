import { createAdminCsrfProvider } from '@lwcc/console-sdk/admin-csrf-v2';
import { AdminApiError } from './api.ts';
import { canAccess, IDENTITY_SYSTEM_ACTION } from './authorization.ts';
import type { DashboardModuleContext } from './dashboard-module.ts';
import { continuityHeaders } from './session.ts';

export function createPassportAdminTransport({ client, session }: DashboardModuleContext) {
  const csrf = createAdminCsrfProvider({ request: client.request });
  let lifetime = new AbortController();
  let writes = 0;
  async function context(write: boolean, signal: AbortSignal) {
    const current = write ? await session.verifyForCommand(signal) : await session.readContext();
    current.assertCurrent();
    signal.throwIfAborted();
    if (current.identity.role !== 'admin' || !canAccess(current.identity, 'identity-system', IDENTITY_SYSTEM_ACTION)) {
      throw new AdminApiError(403, 'forbidden', 'Passport management permission required.');
    }
    return current;
  }
  return {
    async read<T>(path: string, parse: (value: unknown) => T, requestSignal?: AbortSignal) {
      const signal = requestSignal ? AbortSignal.any([requestSignal, lifetime.signal]) : lifetime.signal;
      const current = await context(false, signal);
      const value = await client.request(path, { headers: continuityHeaders(current), signal: AbortSignal.any([signal, current.signal]) });
      current.assertCurrent();
      signal.throwIfAborted();
      return parse(value);
    },
    async write<T>(path: string, method: 'POST' | 'PUT' | 'PATCH' | 'DELETE', body: FormData | object | undefined,
      parse: (value: unknown, status: number) => T) {
      const generation = lifetime;
      let serverError: AdminApiError | undefined;
      ++writes;
      try {
        const current = await context(true, generation.signal);
        const { identity } = current;
        const json = body !== undefined && !(body instanceof FormData);
        const value = await csrf.withToken({ epoch: current.epoch, userId: identity.user.id, sessionPublicId: identity.sessionPublicId,
          role: 'admin', iamRevision: identity.iamRevision, authzRevision: identity.authzRevision,
          signal: AbortSignal.any([generation.signal, current.signal]), assertCurrent: current.assertCurrent }, async authorization => {
          authorization.assertCurrent();
          return client.requestWithStatus(path, { method, signal: authorization.signal, headers: {
            ...authorization.headers, ...(json ? { 'Content-Type': 'application/json' } : {}),
          }, body: json ? JSON.stringify(body) : body as FormData | undefined }).catch((error: unknown) => {
            if (error instanceof AdminApiError) serverError = error;
            throw error;
          });
        });
        return parse(value.body, value.status);
      } catch (error) {
        generation.signal.throwIfAborted();
        // The shared CSRF port projects errors onto its frozen code set. Keep
        // Passport's concrete provider decisions for the configuration UI.
        if (serverError && ['provider_mode_conflict', 'bili_provider_not_ready', 'bili_collector_unavailable',
          'bili_credentials_unavailable', 'bili_bot_probe_failed', 'bili_room_resolve_failed', 'bili_challenge_unavailable'].includes(serverError.code)) throw serverError;
        const failure = error as { writeMayHaveStarted?: boolean; statusCode?: number } | null;
        if (failure?.writeMayHaveStarted && (failure.statusCode ?? 503) >= 500) throw { code: 'outcome_unknown' };
        throw error;
      } finally { if (generation === lifetime) --writes; }
    },
    hasPending: () => writes > 0,
    clear() { const previous = lifetime; lifetime = new AbortController(); writes = 0; previous.abort(); csrf.clear(); },
  };
}
export type PassportAdminTransport = ReturnType<typeof createPassportAdminTransport>;
