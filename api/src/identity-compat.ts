// BA-4 E-4 (freeze §11): the legacy compatibility face, mounted only when the
// identity runtime is present and registered BEFORE the engine wildcard so the
// Community client's historical /api/auth/session, /api/auth/providers,
// /api/account and /api/account/profile shapes keep answering after cutover.
//
// - GET /api/auth/session: logged-in user{id,username,displayName,role,status,
//   createdAt,updatedAt} + csrfToken (§5 formula) + expiresAt + permissions +
//   registrationEnabled; guest user:null + csrfToken:'' (freeze §5).
// - GET /api/auth/providers: legacy {providers:[{id,name,enabled,reason}]}.
// - GET /api/account: {user, identities, permissions}.
// - PATCH /api/account/profile: displayName validation → authentication port
//   (single writer — never a raw D1 user write).
import type { Hono } from 'hono';
import { IDENTITY_PROVIDER_IDS } from '@lwcc/contracts/identity-v2';
import type { IdentityProviderId } from '@lwcc/contracts/identity-v2';
import { engineCsrfToken } from './identity-iam-adapter.ts';
import { passportProviderFaces, PROVIDER_DEFINITIONS, validRegistrationDisplayName } from './identity-runtime.ts';
import type { IdentityRuntime } from './identity-runtime.ts';
import { ApiFailure, errorResponse, fail } from '@lwcc/edge-core/errors';
import { requireContentSafetyAllowed } from '@lwcc/edge-core/content-safety';
import { communityBrowserOrigins, requireOrigin } from './authz.ts';
import { gateAccountOperation, emailGateFailureResponse } from './identity-email.ts';
import type { AppDependencies } from './ports.ts';

interface CompatUserRow {
  id: string; username: string | null; name: string; role: string; status: string; createdAt: string; updatedAt: string;
  image: string | null;
}

function compatUser(row: CompatUserRow) {
  return {
    id: row.id, username: row.username, displayName: row.name, role: row.role, status: row.status,
    createdAt: Date.parse(row.createdAt), updatedAt: Date.parse(row.updatedAt),
    // P2 (addendum R2 additive): avatar URL projection; null = unset.
    image: row.image ?? null,
  };
}

export function mountIdentityCompat<E extends { Variables: { requestId: string } }>(app: Hono<E>, deps: AppDependencies): void {
  const runtime: IdentityRuntime | undefined = deps.identityRuntime;
  if (!runtime) return;
  const { db, secret, biliAuthOrigin, registrationEnabled } = runtime.internal;
  // BA-4 §11 loginMode amendment: the worker assembly fact (bridge deps.iam →
  // 'legacy', engine sole IAM → 'engine'), surfaced in both session forms so the
  // coexistence UI selects its auth routes before login. Never cookie-inferred.
  const loginMode = deps.loginMode ?? 'engine';

  async function userRow(userId: string): Promise<CompatUserRow | null> {
    return db.prepare('SELECT id, username, name, role, status, createdAt, updatedAt, image FROM user WHERE id = ?')
      .bind(userId).first<CompatUserRow>();
  }
  const failResponse = (c: { get: (key: 'requestId') => string; json: (body: unknown, status?: number) => Response }, error: unknown) => {
    const gate = emailGateFailureResponse(c, error);
    if (gate) return gate;
    return errorResponse(error instanceof ApiFailure ? error : new ApiFailure('service_unavailable'), c.get('requestId'));
  };

  app.get('/api/auth/session', async (c) => {
    try {
      const result = await runtime.resolve(c.req.raw.headers.get('Cookie'));
      if (result.session === null) {
        // Guest (and suspended accounts, whose sessions the resolver purges): the
        // frozen guest form carries an empty CSRF token (freeze §5) plus loginMode.
        return c.json({ user: null, csrfToken: '', expiresAt: 0, permissions: [], registrationEnabled, loginMode });
      }
      const row = await userRow(result.resolution.userId);
      if (!row) fail('service_unavailable');
      return c.json({
        user: compatUser(row),
        csrfToken: engineCsrfToken(secret, result.session.token),
        expiresAt: result.resolution.sessionExpiresAt,
        permissions: [...result.resolution.permissions],
        registrationEnabled,
        loginMode,
      });
    } catch (error) { return failResponse(c, error); }
  });

  app.get('/api/auth/providers', async (c) => {
    try {
      const faces = await passportProviderFaces(db, secret, biliAuthOrigin);
      const providers = faces.map(({ id, enabled, reason, mode }) => ({
        id, name: PROVIDER_DEFINITIONS[id].name, enabled, reason: enabled ? null : reason, ...(mode ? { mode } : {}),
      }));
      return c.json({ providers });
    } catch (error) { return failResponse(c, error); }
  });

  app.get('/api/account', async (c) => {
    try {
      const result = await runtime.resolve(c.req.raw.headers.get('Cookie'));
      if (result.session === null) fail('unauthenticated');
      const row = await userRow(result.resolution.userId);
      if (!row) fail('service_unavailable');
      const accounts = (await db.prepare('SELECT providerId, createdAt FROM account WHERE userId = ? ORDER BY createdAt, providerId')
        .bind(result.resolution.userId).all<{ providerId: string; createdAt: string }>()).results ?? [];
      const identities = accounts
        .filter(account => (IDENTITY_PROVIDER_IDS as readonly string[]).includes(account.providerId))
        .map(account => ({ provider: account.providerId as IdentityProviderId, linkedAt: Date.parse(account.createdAt) }));
      return c.json({ user: compatUser(row), identities, permissions: [...result.resolution.permissions] });
    } catch (error) { return failResponse(c, error); }
  });

  const accountWriteOrigins = [...new Set([
    deps.passportOrigin,
    deps.adminOrigin,
    ...(communityBrowserOrigins(deps) ?? []),
  ].filter((origin): origin is string => Boolean(origin)))];

  app.patch('/api/account/profile', async (c) => {
    try {
      const result = await runtime.resolve(c.req.raw.headers.get('Cookie'));
      if (result.session === null) fail('unauthenticated');
      requireOrigin(accountWriteOrigins.length ? accountWriteOrigins : undefined, c.req.header('Origin') ?? null);
      const body = await c.req.json().catch(() => null) as { displayName?: unknown } | null;
      const displayName = typeof body?.displayName === 'string' ? body.displayName.trim().normalize('NFC') : null;
      if (!validRegistrationDisplayName(body?.displayName) || displayName === null) fail('validation_failed');
      // EMAIL_VERIFICATION_FREEZE §4.3: the displayName policy gate. Consumption
      // commits before the engine write (change-password idiom — a failed engine
      // update leaves the proof consumed, fail-closed).
      const consumptions = await gateAccountOperation(db, secret, result.resolution, 'profile.displayName', c.req.raw, (deps.now ?? Date.now)());
      requireContentSafetyAllowed(await deps.contentSafety?.screenText({
        scene: 'profile', targetKind: 'user', targetId: result.resolution.userId, text: displayName,
      }));
      if (consumptions.length) await db.batch(consumptions);
      // Single writer: the profile change rides the engine updateUser endpoint with
      // the caller's session headers, never a raw D1 user write (freeze §11).
      await runtime.authentication.updateDisplayName(c.req.raw, displayName);
      const row = await userRow(result.resolution.userId);
      if (!row) fail('service_unavailable');
      return c.json({ user: compatUser(row) });
    } catch (error) { return failResponse(c, error); }
  });
}
