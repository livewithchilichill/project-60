// S6-ID-W2-EDGE revision: one identity engine instance per isolate. The engine
// lazily initializes its adapter context against the isolate's D1 binding; a
// per-request construction would restart that initialization on every request and
// leave floating init promises behind. Cache keyed by the D1 binding object with
// the secret bound alongside so a rotated secret rebuilds the engine.
// P4 integration: the provider-assembly fingerprint joins the key so an Admin
// enablement / credential change rebuilds the engine on the next request instead
// of waiting for an isolate refresh. The Bilibili mode, origin and readiness
// also participate, so the assembled OAuth provider set tracks the current gate.
import type { IdentityRuntime } from './identity-runtime.ts';

const cache = new WeakMap<object, { secret: string; fingerprint: string; runtime: IdentityRuntime }>();

export function cachedIdentityRuntime(db: D1Database, secret: string, build: () => IdentityRuntime, fingerprint = ''): IdentityRuntime {
  const cached = cache.get(db);
  if (cached && cached.secret === secret && cached.fingerprint === fingerprint) return cached.runtime;
  const runtime = build();
  cache.set(db, { secret, fingerprint, runtime });
  return runtime;
}
