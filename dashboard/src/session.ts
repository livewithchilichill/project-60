import type { AdminIdentity } from '@lwcc/contracts/v2';
import { AdminApiError, abortable, parseIdentity, UNAUTHENTICATED_MESSAGE } from './api.ts';
import type { AdminClient } from './api.ts';
import { COMMUNITY_CONTINUITY_HEADERS } from '@lwcc/contracts/community-session-v2';

export type SessionState =
  | { status: 'loading'; identity: null; error: null; epoch: number }
  | { status: 'ready'; identity: AdminIdentity; error: null; epoch: number }
  | { status: 'login' | 'forbidden' | 'unavailable'; identity: null; error: AdminApiError; epoch: number };

export interface CommandSessionContext {
  epoch: number;
  identity: AdminIdentity;
  signal: AbortSignal;
  assertCurrent(): AdminIdentity;
}
export function continuityHeaders(context: CommandSessionContext): Record<string, string> {
  const identity = context.assertCurrent();
  return {
    [COMMUNITY_CONTINUITY_HEADERS.user]: identity.user.id,
    [COMMUNITY_CONTINUITY_HEADERS.session]: identity.sessionPublicId,
    [COMMUNITY_CONTINUITY_HEADERS.iamRevision]: String(identity.iamRevision),
    [COMMUNITY_CONTINUITY_HEADERS.authzRevision]: String(identity.authzRevision),
  };
}
function freeze<T>(value: T): T {
  if (value && typeof value === 'object') {
    for (const child of Object.values(value)) freeze(child);
    Object.freeze(value);
  }
  return value;
}
function authorizationKey(identity: AdminIdentity): string {
  return JSON.stringify([identity.user.id, identity.sessionPublicId, identity.role, identity.iamRevision, identity.authzRevision,
    [...identity.capabilities].sort(), identity.grants.map((grant) => [grant.capability,
      grant.performanceIds === null ? null : [...grant.performanceIds].sort()]).sort((left, right) => String(left[0]).localeCompare(String(right[0])))]);
}
function cancellation(signal: AbortSignal): AdminApiError {
  if (signal.reason instanceof AdminApiError && signal.reason.code === 'cancelled') return signal.reason;
  return new AdminApiError(0, 'cancelled', '身份复核已取消。');
}

export function createAdminSession(client: AdminClient) {
  let generation = 0;
  let state: SessionState = Object.freeze({ status: 'loading', identity: null, error: null, epoch: generation });
  let pending: Promise<AdminIdentity> | null = null;
  let lifetime = new AbortController();
  const listeners = new Set<() => void>();
  function publish(next: SessionState) {
    state = Object.freeze(next);
    for (const listener of listeners) listener();
  }
  function changed(): AdminApiError {
    return new AdminApiError(409, 'session_changed', '操作者会话或授权已改变，请重新读取并确认操作。');
  }
  function rotate() {
    generation += 1;
    lifetime.abort(changed());
    lifetime = new AbortController();
    client.cancelPrivateRequests();
  }
  function context(): CommandSessionContext {
    if (state.status !== 'ready') throw changed();
    const identity = state.identity;
    const current = generation;
    const signal = lifetime.signal;
    return {
      epoch: current, identity, signal,
      assertCurrent() {
        if (signal.aborted || current !== generation || state.status !== 'ready'
          || authorizationKey(identity) !== authorizationKey(state.identity)) throw changed();
        return state.identity;
      },
    };
  }
  const session = {
    getSnapshot: () => state,
    subscribe(listener: () => void) { listeners.add(listener); return () => { listeners.delete(listener); }; },
    invalidate(error = new AdminApiError(401, 'unauthenticated', UNAUTHENTICATED_MESSAGE)) {
      rotate();
      pending = null;
      publish({ status: error.statusCode === 401 ? 'login' : error.statusCode === 403 ? 'forbidden' : 'unavailable',
        identity: null, error, epoch: generation });
    },
    check(): Promise<AdminIdentity> {
      if (pending) return pending;
      rotate();
      const current = generation;
      const signal = lifetime.signal;
      publish({ status: 'loading', identity: null, error: null, epoch: generation });
      const request = (async () => {
        try {
          const identity = freeze(parseIdentity(await client.request('/api/admin/me', { signal })));
          if (current !== generation) throw changed();
          publish({ status: 'ready', identity, error: null, epoch: generation });
          if (current !== generation || state.status !== 'ready') throw changed();
          return identity;
        } catch (error) {
          if (current !== generation) {
            if (state.status === 'login') throw state.error;
            throw changed();
          }
          const apiError = error instanceof AdminApiError ? error : new AdminApiError(503, 'service_unavailable', '身份服务暂未就绪。');
          publish({ status: apiError.statusCode === 401 ? 'login' : apiError.statusCode === 403 ? 'forbidden' : 'unavailable',
            identity: null, error: apiError, epoch: generation });
          throw apiError;
        } finally { if (current === generation) pending = null; }
      })();
      pending = request;
      return request;
    },
    async identity() {
      return state.status === 'ready' ? state.identity : session.check();
    },
    async readContext(): Promise<CommandSessionContext> {
      if (state.status === 'ready') return context();
      const identity = await session.check();
      const current = context();
      if (current.identity !== identity) throw changed();
      return current;
    },
    async verifyForCommand(signal?: AbortSignal): Promise<CommandSessionContext> {
      const ensureCurrent = () => {
        if (signal?.aborted) throw cancellation(signal);
      };
      ensureCurrent();
      let previous: CommandSessionContext;
      try {
        previous = signal
          ? await abortable(() => session.readContext(), signal)
          : await session.readContext();
      } catch (error) {
        ensureCurrent();
        throw error;
      }
      ensureCurrent();
      const requestSignal = signal ? AbortSignal.any([previous.signal, signal]) : previous.signal;
      let identity: AdminIdentity;
      try {
        ensureCurrent();
        const value = signal
          ? await abortable(
            () => client.request('/api/admin/me', { signal: requestSignal, headers: continuityHeaders(previous) }),
            requestSignal,
          )
          : await client.request('/api/admin/me', { signal: requestSignal, headers: continuityHeaders(previous) });
        ensureCurrent();
        const parsed = parseIdentity(value);
        ensureCurrent();
        identity = freeze(parsed);
        ensureCurrent();
        previous.assertCurrent();
        ensureCurrent();
      } catch (error) {
        ensureCurrent();
        previous.assertCurrent();
        const apiError = error instanceof AdminApiError ? error : new AdminApiError(503, 'service_unavailable', '身份服务暂未就绪。');
        // Transient reads must retain the original key of an unresolved final.
        const transient = (apiError.statusCode >= 500 && ['service_unavailable', 'request_failed'].includes(apiError.code))
          || apiError.statusCode === 429;
        if (!transient) {
          ensureCurrent();
          session.invalidate(apiError);
        }
        throw apiError;
      }
      ensureCurrent();
      const different = authorizationKey(previous.identity) !== authorizationKey(identity);
      if (different) {
        ensureCurrent();
        rotate();
      }
      ensureCurrent();
      publish({ status: 'ready', identity, error: null, epoch: generation });
      if (different) throw changed();
      ensureCurrent();
      return context();
    },
  };
  return session;
}

export type AdminSession = ReturnType<typeof createAdminSession>;
