// S6-ID-W2-EDGE: identity-v2 endpoint mount (feature-flag gated Better Auth path).
//
// All six frozen endpoints (packages/contracts/src/identity-v2.ts
// IDENTITY_ENDPOINTS) answer from the identity runtime and every success DTO is
// re-validated through its identity-v2 parse function at this outlet before
// serialization. Identity-vertical rejections use the frozen IDENTITY_ERROR_CODES
// via parseIdentityError; infrastructure failures keep the shared house error
// contract (deny-first 503s are not identity decisions).
//
// Feature flag semantics (contract §2.2, no dual-write): the routes exist only
// when deps.identityRuntime is present, which happens only when
// env.IDENTITY_ENGINE === 'better_auth'. Default deployments leave the flag off
// and keep the existing Node IAM as the sole identity writer.
//
// Revision (W2 independent review convergence):
// - Admin endpoints (system/provider update/secret) ride the unified Admin command
//   pattern (apps/api/src/media.ts media:retry template): the ADMIN card's locally
//   pinned intent { action: 'identity:system:update', resource: { kind:
//   'identity_provider', id: provider } } is resolved through the shared five-stage
//   engine (resolveStepUpAuthorization) and consumed in the same D1 batch as the
//   configuration write and the audit row (stepUpConsumptionStatement). The Admin
//   client sends X-LWCC-Step-Up-Reference from /api/admin/step-up/*.
// - Community endpoints keep the Edge-minted X-LWCC-Identity-StepUp proof (header
//   and endpoint consumed from the frozen identity-v2 transport face), now bound to
//   the exact command intent (kind + provider): the mint request carries the intent
//   (parseIdentityStepUpRequest), the proof payload carries its digest, and every
//   consumption re-derives the digest from the actual command and requires equality
//   (replay-bound proof, admin commandDigest pattern on the identity face).

import type { Context } from 'hono';
import { COMMUNITY_CONTRACT_VERSION } from '@lwcc/contracts/v2';
import { COMMUNITY_CONTINUITY_HEADERS } from '@lwcc/contracts/community-session-v2';
import {
  IDENTITY_ENDPOINTS,
  IDENTITY_PROVIDER_IDS,
  IDENTITY_SCHEMA_VERSION,
  IDENTITY_STEPUP_HEADER,
  parseAdminIdentityProviderSecretCommand,
  parseAdminIdentityProviderUpdateCommand,
  parseAdminIdentitySystemReceipt,
  parseIdentityError,
  parseIdentityLinkStartRequest,
  parseIdentityLinkStartReceipt,
  parseIdentityLoginStartRequest,
  parseIdentityLinkStatus,
  parseIdentityStepUpReceipt,
  parseIdentityStepUpRequest,
  parseIdentityUnlinkCommand,
  parseIdentityUnlinkReceipt,
} from '@lwcc/contracts/identity-v2';
import type {
  AdminIdentitySystemReceipt,
  IdentityProviderId,
  IdentityErrorCode,
  IdentityLinkStatus,
  IdentityUnlinkReceipt,
} from '@lwcc/contracts/identity-v2';
import { adminAuthorization, authenticate, authenticateWrite, authorization, communityBrowserOrigins, requireAdmin, requireOrigin, requireRole } from './authz.ts';
import { resolveStepUpAuthorization, stepUpConsumptionStatement } from './step-up.ts';
import { readJson as readBoundedJson, validateIdempotencyKey, validateJsonHeaders } from '@lwcc/edge-core/validation';
import { requireContentSafetyAllowed } from '@lwcc/edge-core/content-safety';
import { ApiFailure, fail } from '@lwcc/edge-core/errors';
import { adminPasskeyReset } from './identity-control-adapter.ts';
import { parseAdminPasskeyResetCommand, parseAdminPasskeyResetReceipt } from '@lwcc/contracts/admin-step-up-v2';
import type { AdminPasskeyResetReceipt } from '@lwcc/contracts/admin-step-up-v2';
import {
  IdentityFailure,
  IamUnavailableError,
  adminProviderSecret,
  adminProviderUpdate,
  adminSystemConfig,
  passportProviderFaces,
  PROVIDER_DEFINITIONS,
  identityLinkStatus,
  mintIdentityStepUp,
  requireContinuity,
  requireEnabledProvider,
  unlinkAccount,
  verifyIdentityStepUp,
  verifyLegacyPassword,
} from './identity-runtime.ts';
import { mountIdentityCompat } from './identity-compat.ts';
import { mountPassportBiliAuthRoutes } from './passport-bili-auth.ts';
import { mountIdentityAccount } from './identity-account.ts';
import { mountIdentityAppearance } from './identity-appearance.ts';
// EMAIL_VERIFICATION_FREEZE §3/§4/§6: account security face, policy gate, admin
// email-policy managed channel.
import { mountIdentityEmail, gateAccountOperation, gatePassportStepUp, adminEmailPolicyUpdate, readEmailPolicy, readPolicyRequirement, emailGateFailureResponse, normalizePasskeyName, passportSecurityError, requirePassportOrigin, verifyAccountStepUpProof } from './identity-email.ts';
import { mountTotpRoutes } from './passport-totp.ts';
import { isCapConfigured, verifyCapToken } from './cap-client.ts';
import {
  parseAdminEmailPolicyUpdateCommand, parseAdminEmailPolicyReceipt, parseAdminEmailPolicyState,
  ACCOUNT_STEP_UP_HEADER, EMAIL_POLICY_RESOURCE_ID, EMAIL_SCHEMA_VERSION, parseAccountStepUpHeader,
} from '@lwcc/contracts/identity-email-v2';
import { createHash } from 'node:crypto';
import { enforceRateLimit, rateLimitClientIp } from './identity-rate-limit.ts';
import type { IdentityFailure as IdentityFailureType } from './identity-runtime.ts';
import type { IdentityRuntime, IdentityResolution } from './identity-runtime.ts';
import type { AppDependencies } from './ports.ts';

const CAP_AUTH_PATHS = new Set([
  '/api/auth/sign-in/username', '/api/auth/sign-in/email',
  '/api/auth/sign-up/email', '/api/auth/request-password-reset',
]);

const STATUS_BY_CODE = {
  account_not_linked: 409,
  provider_already_linked: 409,
  last_login_method_protected: 409,
  provider_disabled: 409,
  provider_unknown: 404,
  synthetic_email_not_linkable: 400,
  identity_revision_conflict: 409,
  precondition_failed: 400,
  not_authorized: 401,
  // BA-4 §7: the production registration gate answers 403 with the frozen code.
  registration_closed: 403,
} as const satisfies Record<IdentityErrorCode, number>;

type IdentityContext = Context<{ Variables: { requestId: string } }>;

const STAGING_SIGNUP_ORIGIN = 'https://api-staging.livewith.cc';

function identityError(c: IdentityContext, failure: IdentityFailureType): Response {
  const body = {
    ok: false as const,
    error: {
      code: failure.code,
      message: failure.detailCode,
      requestId: c.get('requestId'),
      detailCode: failure.detailCode,
    },
  };
  const validated = parseIdentityError(body);
  if (!validated) throw new IamUnavailableError('identity error body failed DTO validation');
  return c.json(validated, STATUS_BY_CODE[failure.code] ?? 409);
}

function identityUnavailable(c: IdentityContext): Response {
  return c.json({ error: { code: 'service_unavailable', message: '身份服务暂不可用。', requestId: c.get('requestId') } }, 503);
}

function handleError(c: IdentityContext, error: unknown): Response {
  // EMAIL_VERIFICATION_FREEZE: email-gate detail codes carry their own status
  // map (403 factor/proof rejections) ahead of the frozen code-level mapping.
  const gate = emailGateFailureResponse(c, error);
  if (gate) return gate;
  if (error instanceof IdentityFailure) return identityError(c, error);
  if (error instanceof IamUnavailableError) return identityUnavailable(c);
  // Admin-stack rejections (ApiFailure) propagate to the shared app.onError
  // envelope, exactly like every other admin surface.
  throw error;
}

// Coexistence fact resolution (review PD-2 ruling), deny-first: the IAM bridge
// session is the browser's fact set — /api/community/me reports exactly these
// continuity heads — so it is resolved FIRST and the resolution's session head is
// same-source with /me by construction. The engine session is the second source
// (post-cutover engine-cookie sessions). Neither resolves → null. A bridge
// FAILURE propagates as a 503 — it never downgrades to the engine session. The
// supplied continuity headers are never trusted here: the facts come from the
// bridge resolution itself (no session-head self-certification loop).
async function resolveCoexistenceActor(deps: AppDependencies, runtime: IdentityRuntime, request: Request):
Promise<IdentityResolution | null> {
  if (deps.iam) {
    const principal = await deps.iam.authenticate(request);
    if (principal) {
      if (principal.active === false) return null;
      if (principal.role !== 'admin' && principal.role !== 'volunteer' && principal.role !== 'user') {
        throw new IamUnavailableError('bridge role fact invalid');
      }
      // authorization() (without the continuity rider) validates the snapshot
      // shape deny-first; the endpoints run requireContinuity themselves against
      // this resolution so mismatches surface as the frozen 409 codes.
      const snapshot = await authorization(deps, principal);
      return {
        userId: principal.userId,
        displayName: principal.displayName,
        sessionPublicId: principal.sessionPublicId,
        role: principal.role,
        active: true,
        sessionExpiresAt: principal.sessionExpiresAt,
        iamRevision: principal.iamRevision,
        authzRevision: snapshot.authzRevision,
        permissions: principal.permissions,
      };
    }
  }
  const result = await runtime.resolve(request.headers.get('Cookie'));
  if (result.session !== null) return result.resolution;
  if (result.suspended) throw new IdentityFailure('not_authorized', 'account_unavailable');
  return null;
}

function requireActor(deps: AppDependencies, runtime: IdentityRuntime, c: IdentityContext): Promise<IdentityResolution> {
  return resolveCoexistenceActor(deps, runtime, c.req.raw).then((actor) => {
    if (!actor) throw new IdentityFailure('not_authorized', 'unauthenticated');
    return actor;
  });
}

async function readJson(c: IdentityContext): Promise<unknown> {
  try { return await c.req.raw.json(); } catch { throw new IdentityFailure('precondition_failed', 'invalid_json'); }
}

export function mountIdentityRoutes(app: import('hono').Hono<{ Variables: { requestId: string } }>, deps: AppDependencies): void {
  const runtime = deps.identityRuntime;
  if (!runtime) return;
  const { db, secret, now } = runtime.internal;

  // BA-4 §11: the legacy compat face (session/providers/account/profile) registers
  // BEFORE the engine wildcard so the historical shapes keep answering post-cutover.
  mountIdentityCompat(app, deps);
  // P2 (addendum R1/R2): the C-end avatar face rides /api/account/* alongside compat.
  mountIdentityAccount(app, deps);
  // Appearance preference (GET/PUT /api/auth/appearance) before the engine wildcard.
  mountIdentityAppearance(app, deps);
  // EMAIL_VERIFICATION_FREEZE §3/§4: account security step-up + email bind/change.
  mountIdentityEmail(app, deps);

  mountTotpRoutes(app, deps);
  mountPassportBiliAuthRoutes(app, deps, async (c, actor, fields) => {
    await requirePassportOAuthStepUp(c, actor, 'link', 'bilibili', fields);
  });

  // BA4-P2/主张2: the /api/auth/callback/:provider interception left with the
  // hand-rolled OAuth engine. No engine-owned OAuth route exists until the
  // official genericOAuth assembly lands (passport-plugins registry); until then
  // the engine wildcard answers unknown engine paths honestly below.

  // Better Auth engine protocol surface (sign-in/username, sign-out, get-session,
  // list-sessions, change-password, forgot/reset password, verify-password,
  // update-session). Only mounted on the flagged Better Auth path.
  app.all('/api/auth/*', async (c) => {
    try {
      let request = c.req.raw;
      const pathname = new URL(request.url).pathname.replace(/\/+$/, '');
      if (request.method === 'POST' && (pathname === '/api/auth/link-social' || pathname === '/api/auth/unlink-account')) {
        return passportSecurityError(c, 'direct_oauth_management_disabled', 403);
      }
      if (request.method === 'POST' && CAP_AUTH_PATHS.has(pathname) && isCapConfigured(deps)) {
        let token = request.headers.get('X-LWCC-Cap-Token');
        if (token === null) {
          const body = await readBoundedJson(request).catch(() => null);
          if (body && typeof body === 'object' && !Array.isArray(body)) {
            const { capToken, 'cap-token': legacyToken, ...credentials } = body as Record<string, unknown>;
            const candidate = capToken ?? legacyToken;
            if (typeof candidate === 'string') {
              token = candidate;
              const headers = new Headers(request.headers);
              headers.delete('Content-Length');
              request = new Request(request.url, { method: request.method, headers, body: JSON.stringify(credentials) });
            }
          }
        }
        if (!token || !await verifyCapToken(deps, token)) {
          return passportSecurityError(c, 'captcha_failed', 403);
        }
      }
      const verifyRegistration = request.method === 'POST' && pathname === '/api/auth/passkey/verify-registration';
      if (verifyRegistration || (request.method === 'GET' && pathname === '/api/auth/passkey/generate-register-options')) {
        const resolved = await runtime.resolve(request.headers.get('Cookie'));
        if (resolved.session === null) fail('unauthenticated');
        const userId = resolved.resolution.userId;
        if (verifyRegistration) requirePassportOrigin(deps, request);
        const gate = async () => {
          const existing = await db.prepare('SELECT 1 FROM passkey WHERE userId = ? LIMIT 1').bind(userId).first();
          await gatePassportStepUp(db, secret, resolved.resolution, 'passkey.register', existing ? 'passkey' : 'email', request, now(), verifyRegistration);
          return runtime.handleAuthRequest(request);
        };
        if (!verifyRegistration) return await gate();

        // Serialize registration writes while the engine verifies the attestation.
        const leaseId = `passkey-registration-lease-${userId}`;
        const lease = crypto.randomUUID();
        const at = new Date(now()).toISOString();
        const held = await db.prepare(`INSERT INTO verification(id, identifier, value, expiresAt, createdAt, updatedAt)
          VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET value = excluded.value,
          expiresAt = excluded.expiresAt, updatedAt = excluded.updatedAt WHERE expiresAt <= excluded.updatedAt`)
          .bind(leaseId, leaseId, lease, new Date(now() + 300_000).toISOString(), at, at).run();
        if (held.meta.changes !== 1) return passportSecurityError(c, 'passkey_registration_in_progress', 409);
        try { return await gate(); }
        finally { await db.prepare('DELETE FROM verification WHERE id = ? AND value = ?').bind(leaseId, lease).run(); }
      }
      if (request.method === 'POST' && pathname === '/api/auth/passkey/delete-passkey') {
        requirePassportOrigin(deps, request);
        const resolved = await runtime.resolve(request.headers.get('Cookie'));
        if (resolved.session === null) fail('unauthenticated');
        const userId = resolved.resolution.userId;
        const body = await readJson(c) as { id?: unknown } | null;
        if (typeof body?.id !== 'string' || !body.id) fail('validation_failed');
        const blocksDeletion = `EXISTS (SELECT 1 FROM user_security_preferences WHERE user_id = ? AND passkey_single_factor = 1)
          AND (SELECT count(DISTINCT credentialID) FROM passkey WHERE userId = ? AND id <> ?) < 2`;
        const result = await db.prepare(`DELETE FROM passkey WHERE id = ? AND userId = ? AND NOT (${blocksDeletion})`)
          .bind(body.id, userId, userId, userId, body.id).run();
        if (result.meta.changes === 1) return c.json({ status: true });
        const blocked = await db.prepare(`SELECT 1 WHERE ${blocksDeletion}`).bind(userId, userId, body.id).first();
        return blocked ? passportSecurityError(c, 'passkey_single_factor_min_keys', 409) : passportSecurityError(c, 'passkey_not_found', 404);
      }
      if (request.method === 'POST' && pathname === '/api/auth/passkey/update-passkey') {
        requirePassportOrigin(deps, request);
        const resolved = await runtime.resolve(request.headers.get('Cookie'));
        if (resolved.session === null) fail('unauthenticated');
        const body = await readJson(c) as { id?: unknown; name?: unknown } | null;
        if (typeof body?.id !== 'string' || !body.id) fail('validation_failed');
        const name = normalizePasskeyName(body.name);
        if (!name) return passportSecurityError(c, 'invalid_passkey_name', 400);
        const owned = await db.prepare('SELECT 1 FROM passkey WHERE id = ? AND userId = ?')
          .bind(body.id, resolved.resolution.userId).first();
        if (!owned) return passportSecurityError(c, 'passkey_not_found', 404);
        requireContentSafetyAllowed(await deps.contentSafety?.screenText({
          scene: 'profile', targetKind: 'passkey', targetId: body.id, text: name,
        }));
        const passkey = await db.prepare('UPDATE passkey SET name = ? WHERE id = ? AND userId = ? RETURNING *')
          .bind(name, body.id, resolved.resolution.userId).first();
        if (!passkey) return passportSecurityError(c, 'passkey_not_found', 404);
        return c.json({ passkey: { ...passkey, backedUp: passkey.backedUp === 1 } });
      }
      // P3 (review finding P3-2c): the engine wildcard /api/auth/update-user must
      // not accept an arbitrary unsanitized image URL over HTTP. The avatar's only
      // write path is the sanitized /api/account/avatar face; the internal port
      // api.updateUser({image}) call (updateImage) never rides this HTTP boundary
      // and is unaffected. A body carrying `image` is rejected with the house 400.
      if (request.method === 'POST' && pathname === '/api/auth/update-user') {
        const body = await readBoundedJson(request);
        if (body && typeof body === 'object') {
          if (Object.hasOwn(body, 'image')) fail('validation_failed');
          if (Object.hasOwn(body, 'username') || Object.hasOwn(body, 'displayUsername')) {
            const resolved = await runtime.resolve(request.headers.get('Cookie'));
            if (resolved.session === null) fail('unauthenticated');
            const existing = await db.prepare('SELECT username FROM user WHERE id = ?')
              .bind(resolved.resolution.userId)
              .first<{ username: string | null }>();
            if (existing?.username) fail('forbidden', '用户名一旦设置不得修改。');
            const rawNew = typeof (body as Record<string, unknown>).username === 'string'
              ? (body as Record<string, unknown>).username as string
              : '';
            const normalized = rawNew.trim().toLowerCase();
            const reserved = new Set([
              'edit', 'api', 'assets', 'fonts', 'admin', 'login', 'logout', 'signup', 'signin',
              'domains', 'domain', 'card', 'cards', 'vcard', 'favicon.ico', 'robots.txt',
              'manifest.webmanifest', 'icon.svg',
            ]);
            if (!normalized || normalized.includes('..') || normalized.endsWith('.') || reserved.has(normalized)) {
              fail('validation_failed');
            }
          }
        }
        const headers = new Headers(request.headers);
        headers.delete('Content-Length');
        request = new Request(request.url, { method: request.method, headers, body: JSON.stringify(body) });
      }
      // EMAIL_VERIFICATION_FREEZE §4.3: the change-password policy gate rides the
      // HTTP boundary (update-user image interception idiom). The engine keeps
      // its currentPassword check and IP ledger; the gate adds the policy proof
      // requirement and burns the single-use consumption BEFORE the engine call
      // (a failed engine change leaves the proof consumed — fail-closed ruling).
      if (request.method === 'POST' && new URL(request.url).pathname === '/api/auth/change-password') {
        const resolved = await runtime.resolve(request.headers.get('Cookie'));
        if (resolved.session !== null) {
          const consumptions = await gateAccountOperation(db, secret, resolved.resolution, 'password.change', request, now());
          if (consumptions.length) await db.batch(consumptions);
        }
      }
      if (deps.identityHostMode === 'single_host'
        && request.method === 'POST'
        && deps.publicOrigin === STAGING_SIGNUP_ORIGIN
        && deps.adminOrigin === STAGING_SIGNUP_ORIGIN
        && deps.mediaBaseUrl === STAGING_SIGNUP_ORIGIN) {
        const url = new URL(request.url);
        if (url.origin === STAGING_SIGNUP_ORIGIN && url.pathname === '/api/auth/sign-up/email') {
          const requestId = c.get('requestId');
          return await runtime.handleAuthRequest(request, (diagnostic) => {
            console.warn({
              event: 'identity_registration_diagnostic',
              requestId,
              phase: diagnostic.phase,
              category: diagnostic.category,
              ...(diagnostic.phase === 'engine_5xx' ? { status: diagnostic.status } : {}),
            });
          });
        }
      }
      // BA4-P2-A2: the token strip rides the authentication port itself
      // (createBetterAuthAdapter.handle), so this wildcard stays a plain pass-through.
      return await runtime.handleAuthRequest(request);
    } catch (error) {
      return handleError(c, error);
    }
  });

  // BA4-P2/主张2: the /identity-mock/* provider fixture left the HTTP face with
  // the hand-rolled OAuth engine; the fake provider endpoints live only in the
  // test fixture module (apps/api/test/identity-oauth-fixture.mjs).

  // Community identity step-up (frozen transport face): password re-verification
  // mints a 5-minute proof bound to the session AND to the command intent carried
  // in the request, so a proof can only be replayed against exactly that command.
  app.post(IDENTITY_ENDPOINTS.stepUp, async (c) => {
    try {
      requireOrigin(communityBrowserOrigins(deps), c.req.raw.headers.get('Origin'));
      const actor = await requireActor(deps, runtime, c);
      const request = parseIdentityStepUpRequest(await readJson(c));
      if (!request) throw new IdentityFailure('precondition_failed', 'invalid_request');
      await enforceRateLimit(db, { kind: 'step-up-ip', subject: rateLimitClientIp(c.req.raw), limit: 20, now: now() });
      await enforceRateLimit(db, { kind: 'step-up-user', subject: actor.userId, limit: 10, now: now() });
      await enforceRateLimit(db, { kind: 'step-up-session', subject: `${actor.userId}:${actor.sessionPublicId}`, limit: 10, now: now() });
      const preference = await db.prepare('SELECT passkey_single_factor FROM user_security_preferences WHERE user_id = ?')
        .bind(actor.userId).first<{ passkey_single_factor: number }>();
      if (preference?.passkey_single_factor === 1) throw new IdentityFailure('precondition_failed', 'password_mismatch');
      const account = await db.prepare("SELECT password FROM account WHERE userId = ? AND providerId = 'credential' AND password IS NOT NULL")
        .bind(actor.userId).first<{ password: string }>();
      let valid = false;
      if (account) {
        const lease = crypto.randomUUID();
        const leaseTime = now();
        await db.batch([
          db.prepare('DELETE FROM identity_step_up_password_leases WHERE expires_at <= ?').bind(leaseTime),
          db.prepare(`INSERT INTO identity_step_up_password_leases(id, expires_at)
            SELECT ?, ? WHERE (SELECT count(*) FROM identity_step_up_password_leases) < ?`)
            .bind(lease, leaseTime + 15_000, 4),
        ]);
        if (!await db.prepare('SELECT 1 AS held FROM identity_step_up_password_leases WHERE id = ?').bind(lease).first()) {
          throw new ApiFailure('quota_exceeded', undefined, { 'Retry-After': '900' });
        }
        try {
          valid = await verifyLegacyPassword({ hash: account.password, password: request.password });
        } finally {
          await db.prepare('DELETE FROM identity_step_up_password_leases WHERE id = ?').bind(lease).run();
        }
      }
      if (!valid) throw new IdentityFailure('precondition_failed', 'password_mismatch');
      const receipt = {
        contractVersion: COMMUNITY_CONTRACT_VERSION,
        schemaVersion: IDENTITY_SCHEMA_VERSION,
        ok: true as const,
        proof: mintIdentityStepUp(secret, {
          userId: actor.userId, sessionPublicId: actor.sessionPublicId, role: actor.role,
          iamRevision: actor.iamRevision, authzRevision: actor.authzRevision,
        } as Parameters<typeof mintIdentityStepUp>[1], request.intent, now()),
      };
      const validated = parseIdentityStepUpReceipt(receipt);
      if (!validated) throw new IamUnavailableError('step-up receipt failed outlet DTO validation');
      return c.json(validated);
    } catch (error) { return handleError(c, error); }
  });

  app.get(IDENTITY_ENDPOINTS.links, async (c) => {
    try {
      // PD-1: a same-origin GET sends no Origin header — requiring one here 403s
      // the real browser and the session port logs the operator out. Reads ride
      // the authenticate-style fact resolution (no Origin/CSRF), matching every
      // other GET surface. Writes keep requireOrigin below.
      const actor = await requireActor(deps, runtime, c);
      const status: IdentityLinkStatus = await identityLinkStatus(db, actor, secret, runtime.internal.biliAuthOrigin);
      const validated = parseIdentityLinkStatus(status);
      if (!validated) throw new IamUnavailableError('link status failed outlet DTO validation');
      return c.json(validated);
    } catch (error) { return handleError(c, error); }
  });

  // P4 (addendum R3): ride the official engine social surface through the real
  // authentication port. The producer addresses the engine at its own baseURL
  // (passport origin), forwards the caller Origin and IP headers and, for link
  // mode, the actor session cookie so the callback links to the signed-in user. The
  // engine state cookie(s) are forwarded verbatim so the browser carries them to
  // the passport callback. No hand-rolled OAuth state enters the engine table.
  async function startOfficialSocialFlow(
    rt: IdentityRuntime,
    provider: string,
    caller: Request,
    opts: { mode: 'login' | 'link'; publicOrigin?: string; callbackURL?: string; passportReceipt?: true },
  ): Promise<Response> {
    const callbackURL = opts.callbackURL ?? (opts.publicOrigin ? `${opts.publicOrigin}/` : undefined);
    const headers = new Headers({ 'Content-Type': 'application/json', Accept: 'application/json' });
    for (const name of ['Origin', 'CF-Connecting-IP', 'X-Forwarded-For']) {
      const value = caller.headers.get(name);
      if (value !== null) headers.set(name, value);
    }
    if (opts.mode === 'link') {
      const cookie = caller.headers.get('Cookie');
      if (cookie) headers.set('Cookie', cookie);
    }
    // Review #4: link mode MUST ride /api/auth/link-social — only that endpoint
    // binds the signed-in user into the OAuth state; sign-in/social would create
    // a fresh account on callback under the frozen explicit-linking policy.
    const enginePath = opts.mode === 'link' ? '/api/auth/link-social' : '/api/auth/sign-in/social';
    const startRequest = new Request(new URL(enginePath, rt.internal.baseURL), {
      method: 'POST',
      headers,
      body: JSON.stringify({ provider, ...(callbackURL ? { callbackURL } : {}), disableRedirect: true }),
    });
    const engineResponse = await rt.authentication.handle(startRequest);
    const text = await engineResponse.text();
    let parsed: { url?: unknown } = {};
    try { parsed = JSON.parse(text) as { url?: unknown }; } catch { /* fall through */ }
    if (engineResponse.status !== 200 || typeof parsed.url !== 'string' || !parsed.url) {
      // The engine refused the start (provider not assembled / bridge down at the
      // engine surface). Answer the honest provider_disabled gate, never a fake URL.
      throw new IdentityFailure('provider_disabled', 'official_provider_start_refused');
    }
    const receipt = {
      contractVersion: COMMUNITY_CONTRACT_VERSION,
      schemaVersion: IDENTITY_SCHEMA_VERSION,
      authorizeUrl: parsed.url,
    };
    const validated = parseIdentityLinkStartReceipt(receipt);
    if (!validated) throw new IamUnavailableError('login start receipt failed outlet DTO validation');
    const responseHeaders = new Headers({ 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    // Forward the engine state cookie(s) so the callback state check can bind.
    for (const setCookie of engineResponse.headers.getSetCookie()) responseHeaders.append('Set-Cookie', setCookie);
    return new Response(JSON.stringify(opts.passportReceipt ? { authorizeUrl: validated.authorizeUrl } : validated), { status: 200, headers: responseHeaders });
  }

  function requirePassportOAuth(c: IdentityContext, read = false) {
    const origin = deps.passportOrigin ?? new URL(runtime!.internal.baseURL).origin;
    if (new URL(c.req.url).origin !== origin) fail('forbidden');
    requirePassportOrigin(deps, c.req.raw, read ? { sameOriginGet: true } : undefined);
    c.header('Cache-Control', 'no-store');
    return origin;
  }

  async function passportOAuthActor(c: IdentityContext) {
    const resolved = await runtime!.resolve(c.req.raw.headers.get('Cookie'));
    if (resolved.session === null) throw new IdentityFailure('not_authorized', 'unauthenticated');
    return resolved.resolution;
  }

  async function passportOAuthMethods(userId: string) {
    const [accounts, security] = await Promise.all([
      db.prepare(`SELECT providerId, createdAt, (password IS NOT NULL AND password <> '') AS hasPassword FROM account WHERE userId = ?`)
        .bind(userId).all<{ providerId: string; createdAt: string; hasPassword: number }>(),
      db.prepare(`SELECT (SELECT count(DISTINCT credentialID) FROM passkey WHERE userId = ?) AS passkeyCount,
        (SELECT passkey_single_factor FROM user_security_preferences WHERE user_id = ?) AS singleFactor`)
        .bind(userId, userId).first<{ passkeyCount: number; singleFactor: number | null }>(),
    ]);
    return { accounts: accounts.results, hasPassword: accounts.results.some((row) => row.providerId === 'credential' && row.hasPassword === 1),
      passkeyCount: security?.passkeyCount ?? 0, passkeySingleFactor: security?.singleFactor === 1 };
  }

  async function requirePassportOAuthStepUp(c: IdentityContext, actor: IdentityResolution, kind: 'link' | 'unlink',
    provider: IdentityProviderId, body: { password?: unknown; passkeyProof?: unknown }) {
    const { hasPassword, passkeyCount, passkeySingleFactor } = await passportOAuthMethods(actor.userId);
    const requirement = await readPolicyRequirement(db, 'identity.unlink');
    const strict = requirement === 'email' || requirement === 'passkey' || requirement === 'email_and_passkey';
    const header = c.req.raw.headers.get(ACCOUNT_STEP_UP_HEADER);
    const accountProof = header ?? body.passkeyProof;
    if (typeof accountProof === 'string' && accountProof) {
      let proofs: string[] | null = [accountProof];
      if (accountProof.startsWith('{')) {
        try { proofs = parseAccountStepUpHeader(JSON.parse(accountProof)); } catch { proofs = null; }
      }
      if (!proofs?.length) throw new IdentityFailure('precondition_failed', 'account_step_up_invalid');
      if (strict) {
        const headers = new Headers(c.req.raw.headers);
        headers.set(ACCOUNT_STEP_UP_HEADER, JSON.stringify({ proofs }));
        const statements = await gateAccountOperation(db, secret, actor, 'identity.unlink', new Request(c.req.url, { headers }), now());
        await db.batch(statements);
      } else {
        if (proofs.length !== 1) throw new IdentityFailure('precondition_failed', 'account_step_up_invalid');
        const proof = verifyAccountStepUpProof(secret, proofs[0], actor, 'identity.unlink', now());
        if (!proof.factors.some((factor) => factor === 'email' || factor === 'passkey')) {
          throw new IdentityFailure('precondition_failed', 'account_step_up_invalid');
        }
        const consumed = await db.prepare(`INSERT INTO identity_account_step_up_consumptions
          (proof_digest, action, user_id, consumed_at_ms) VALUES (?, 'identity.unlink', ?, ?) ON CONFLICT(proof_digest) DO NOTHING`)
          .bind(createHash('sha256').update(proofs[0]).digest('hex'), actor.userId, now()).run();
        if (consumed.meta.changes !== 1) throw new IdentityFailure('precondition_failed', 'account_step_up_invalid');
      }
      return;
    }
    if (!strict && !hasPassword && !passkeyCount && !passkeySingleFactor) return;
    if (!strict && !passkeySingleFactor && hasPassword) {
      const legacyProof = c.req.raw.headers.get(IDENTITY_STEPUP_HEADER);
      if (!passkeyCount && legacyProof) {
        verifyIdentityStepUp(secret, legacyProof, actor, now(), { kind, provider });
        return;
      }
      if (typeof body.password === 'string') {
        await enforceRateLimit(db, { kind: 'step-up-ip', subject: rateLimitClientIp(c.req.raw), limit: 20, now: now() });
        await enforceRateLimit(db, { kind: 'step-up-user', subject: actor.userId, limit: 10, now: now() });
        const account = await db.prepare(`SELECT password FROM account WHERE userId = ? AND providerId = 'credential'`)
          .bind(actor.userId).first<{ password: string | null }>();
        if (await verifyLegacyPassword({ hash: account?.password, password: body.password })) return;
        throw new IdentityFailure('precondition_failed', 'password_mismatch');
      }
    }
    throw new IdentityFailure('precondition_failed', 'account_step_up_required');
  }

  app.get('/api/account/oauth/links', async (c) => {
    try {
      requirePassportOAuth(c, true);
      const actor = await passportOAuthActor(c);
      const [{ accounts, ...methods }, faces] = await Promise.all([
        passportOAuthMethods(actor.userId), passportProviderFaces(db, secret, runtime.internal.biliAuthOrigin),
      ]);
      const linked = accounts.filter(({ providerId }) => (IDENTITY_PROVIDER_IDS as readonly string[]).includes(providerId))
        .map(({ providerId, createdAt }) => ({ provider: providerId, linkedAt: createdAt }));
      const linkedProviders = new Set(linked.map((item) => item.provider));
      return c.json({ ...methods, linked, providers: faces.map(({ id, enabled, mode }) => ({
        id, name: PROVIDER_DEFINITIONS[id].name, enabled, linked: linkedProviders.has(id),
        ...(mode === undefined ? {} : { mode }),
        canUnlink: linkedProviders.has(id) && accounts.length > 1,
      })) });
    } catch (error) { return handleError(c, error); }
  });

  for (const kind of ['link', 'unlink'] as const) {
    app.post(kind === 'link' ? '/api/account/oauth/link/start' : '/api/account/oauth/unlink', async (c) => {
      try {
        const origin = requirePassportOAuth(c);
        const actor = await passportOAuthActor(c);
        const body = await readJson(c) as { provider?: unknown; password?: unknown; passkeyProof?: unknown } | null;
        if (!body || !(IDENTITY_PROVIDER_IDS as readonly unknown[]).includes(body.provider)) {
          throw new IdentityFailure('provider_unknown', 'provider_unknown');
        }
        const provider = body.provider as IdentityProviderId;
        await requirePassportOAuthStepUp(c, actor, kind, provider, body);
        if (kind === 'link') {
          await requireEnabledProvider(db, provider, runtime.internal.biliAuthOrigin);
          return await startOfficialSocialFlow(runtime, provider, c.req.raw, {
            mode: 'link', publicOrigin: origin, callbackURL: `${origin}/?linked=${provider}`, passportReceipt: true,
          });
        }
        const result = await unlinkAccount(db, actor.userId, provider);
        if (!result.ok) throw new IdentityFailure(result.code, result.detailCode);
        return c.json({ ok: true, provider, removedAt: result.removedAt });
      } catch (error) { return handleError(c, error); }
    });
  }

  // BA4-P2/主张2 + P4 (addendum R3): the OAuth start endpoints keep the frozen
  // transport shape; enabled + credentials-ready providers ride the real official
  // flow, the rest stay honestly provider_disabled. The frozen step-up gate
  // precedes the provider state (mint journey semantics unchanged); no OAuth
  // state row enters the engine verification table (official auth-state: namespace).
  app.post(IDENTITY_ENDPOINTS.linkStart, async (c) => {
    try {
      requireOrigin(communityBrowserOrigins(deps), c.req.raw.headers.get('Origin'));
      const actor = await requireActor(deps, runtime, c);
      const command = parseIdentityLinkStartRequest(await readJson(c));
      if (!command) throw new IdentityFailure('precondition_failed', 'invalid_request');
      verifyIdentityStepUp(secret, c.req.raw.headers.get(IDENTITY_STEPUP_HEADER), actor, now(),
        { kind: 'link', provider: command.provider });
      await requireEnabledProvider(db, command.provider, runtime.internal.biliAuthOrigin);
      // P4: enabled + credentials ready → real official link flow (engine social
      // surface, actor cookie forwarded). The frozen step-up gate still precedes.
      return await startOfficialSocialFlow(runtime, command.provider, c.req.raw, { mode: 'link', publicOrigin: deps.publicOrigin });
    } catch (error) { return handleError(c, error); }
  });

  // BA-4 §12: anonymous OAuth login producer — same honest gate (Origin check +
  // signup-ip attempt ledger stay; the seven platforms stay disabled until the
  // official provider assembly lands).
  app.post(IDENTITY_ENDPOINTS.loginStart, async (c) => {
    try {
      requireOrigin(communityBrowserOrigins(deps), c.req.raw.headers.get('Origin'));
      await enforceRateLimit(db, { kind: 'signup-ip', subject: rateLimitClientIp(c.req.raw), limit: 12, now: now() });
      const command = parseIdentityLoginStartRequest(await readJson(c));
      if (!command) throw new IdentityFailure('precondition_failed', 'invalid_request');
      // loginStart is anonymous (no actor/step-up by frozen §12): the provider
      // gate alone answers; unknown providers were rejected by the DTO parse above.
      await requireEnabledProvider(db, command.provider, runtime.internal.biliAuthOrigin);
      // P4: enabled + credentials ready → real official login flow (engine social
      // surface). Origin check + signup-ip ledger above stay unchanged.
      return await startOfficialSocialFlow(runtime, command.provider, c.req.raw, { mode: 'login', publicOrigin: deps.publicOrigin });
    } catch (error) { return handleError(c, error); }
  });

  app.post(IDENTITY_ENDPOINTS.unlink, async (c) => {
    try {
      requireOrigin(communityBrowserOrigins(deps), c.req.raw.headers.get('Origin'));
      const actor = await requireActor(deps, runtime, c);
      // Unlink is a write: all four continuity heads are mandatory (app.mjs
      // mandatoryContinuity pattern), stale heads reject as identity_revision_conflict.
      for (const header of Object.values(COMMUNITY_CONTINUITY_HEADERS)) {
        if (c.req.raw.headers.get(header) === null) throw new IdentityFailure('precondition_failed', 'continuity_required');
      }
      requireContinuity(actor, c.req.raw);
      const command = parseIdentityUnlinkCommand(await readJson(c));
      if (!command) throw new IdentityFailure('precondition_failed', 'invalid_request');
      if (command.provider !== c.req.param('provider')) throw new IdentityFailure('precondition_failed', 'provider_mismatch');
      if (command.expectedIamRevision !== actor.iamRevision) {
        throw new IdentityFailure('identity_revision_conflict', `expected ${command.expectedIamRevision} observed ${actor.iamRevision}`);
      }
      // Replay-bound proof: the proof must have been minted for exactly this
      // unlink command (kind + provider digest re-derived from the command).
      // EMAIL_VERIFICATION_FREEZE §4.3 (additive dual-proof gate): when policy is
      // 'none' or 'email_or_passkey', the legacy password proof remains accepted;
      // when escalated to 'email', 'passkey', or 'email_and_passkey', password
      // step-up alone cannot bypass the configured account factor policy.
      const legacyStepUpHeader = c.req.raw.headers.get(IDENTITY_STEPUP_HEADER);
      const unlinkRequirement = await readPolicyRequirement(db, 'identity.unlink');
      const legacyAllowed = unlinkRequirement === 'none' || unlinkRequirement === 'email_or_passkey';
      if (legacyStepUpHeader !== null && legacyAllowed) {
        verifyIdentityStepUp(secret, legacyStepUpHeader, actor, now(),
          { kind: 'unlink', provider: command.provider });
      } else {
        if (legacyStepUpHeader !== null) {
          verifyIdentityStepUp(secret, legacyStepUpHeader, actor, now(),
            { kind: 'unlink', provider: command.provider });
        }
        const consumptions = await gateAccountOperation(db, secret, actor, 'identity.unlink', c.req.raw, now());
        if (!consumptions.length) throw new IdentityFailure('precondition_failed', 'account_step_up_required');
        await db.batch(consumptions);
      }
      const result = await unlinkAccount(db, actor.userId, command.provider);
      if (!result.ok) throw new IdentityFailure(result.code, result.detailCode);
      const receipt: IdentityUnlinkReceipt = {
        contractVersion: COMMUNITY_CONTRACT_VERSION,
        schemaVersion: IDENTITY_SCHEMA_VERSION,
        ok: true,
        provider: command.provider,
        iamRevision: actor.iamRevision,
        removedAt: result.removedAt,
      };
      const validated = parseIdentityUnlinkReceipt(receipt);
      if (!validated) throw new IamUnavailableError('unlink failed outlet DTO validation');
      return c.json(validated);
    } catch (error) { return handleError(c, error); }
  });

  app.get(IDENTITY_ENDPOINTS.adminSystem, async (c) => {
    try {
      // Admin READ: `authenticate` + `privateAuthorization`, matching every other
      // admin GET surface. The frozen ADMIN card readConfig
      // (apps/admin/src/identity-system-transport.ts) sends privateHeaders +
      // identity version only — no Origin/CSRF — so requiring the write handshake
      // here would log the operator out (providers.ts invalidates on 403).
      // Admin WRITES (update/secret) keep authenticateWrite + step-up below.
      const principal = await authenticate(deps, c.req.raw);
      const snapshot = await adminAuthorization(deps, c.req.raw, principal);
      requireRole(principal, ['admin']);
      requireAdmin(snapshot);
      return c.json(await adminSystemConfig(db));
    } catch (error) { return handleError(c, error); }
  });

  // Admin mutations: unified Admin command pattern (media:retry template).
  // resolveStepUpAuthorization validates the locally pinned identity intent through
  // the shared five-stage engine; stepUpConsumptionStatement is consumed in the
  // same D1 batch as the configuration write and the audit row.
  const adminCommand = async (c: IdentityContext, action: 'update' | 'secret'): Promise<Response> => {
    validateJsonHeaders(c.req.raw);
    const principal = await authenticateWrite(deps, c.req.raw, 'admin');
    const snapshot = await adminAuthorization(deps, c.req.raw, principal);
    requireRole(principal, ['admin']);
    requireAdmin(snapshot);
    const provider = c.req.param('provider');
    const command = action === 'update'
      ? parseAdminIdentityProviderUpdateCommand(await readJson(c))
      : parseAdminIdentityProviderSecretCommand(await readJson(c));
    if (!command) throw new IdentityFailure('precondition_failed', 'invalid_request');
    if (command.provider !== provider) throw new IdentityFailure('precondition_failed', 'provider_mismatch');
    const key = validateIdempotencyKey(c.req.header('Idempotency-Key') ?? null);
    const intentValue = {
      contractVersion: COMMUNITY_CONTRACT_VERSION,
      action: 'identity:system:update',
      resource: { kind: 'identity_provider', id: command.provider },
      command,
    };
    const authorization = await resolveStepUpAuthorization(deps, c.req.raw, intentValue, key);
    const checkedAt = now();
    const operationId = `iop-${crypto.randomUUID().replace(/-/g, '')}`;
    const consumption = stepUpConsumptionStatement(db, authorization, operationId, checkedAt, undefined,
      { combinedDatabase: deps.combinedDatabase === true, batchKeyGuardsSql: deps.batchKeyGuardsSql });
    const result = action === 'update'
      ? await adminProviderUpdate(db, principal.userId, command as Parameters<typeof adminProviderUpdate>[2], now, consumption)
      : await adminProviderSecret(db, principal.userId, command as Parameters<typeof adminProviderSecret>[2], now, consumption);
    if (!result.ok) throw new IdentityFailure(result.code, result.detailCode);
    const receipt: AdminIdentitySystemReceipt = {
      contractVersion: COMMUNITY_CONTRACT_VERSION,
      schemaVersion: IDENTITY_SCHEMA_VERSION,
      ok: true,
      provider: result.provider,
      revision: result.revision,
      updatedAt: result.updatedAt,
      secretUpdated: action === 'secret',
    };
    const validated = parseAdminIdentitySystemReceipt(receipt);
    if (!validated) throw new IamUnavailableError('admin receipt failed outlet DTO validation');
    return c.json(validated);
  };

  app.post(IDENTITY_ENDPOINTS.adminProviderUpdate, async (c) => {
    try { return await adminCommand(c, 'update'); } catch (error) { return handleError(c, error); }
  });

  app.post(IDENTITY_ENDPOINTS.adminProviderSecret, async (c) => {
    try { return await adminCommand(c, 'secret'); }
    catch (error) { return handleError(c, error); }
  });

  // P3 (addendum R7): passkey recovery rides the EXISTING identity:system:update
  // step-up action (admin-only capability gate, password proof, five-stage engine).
  // The additive command branch clears the target user's passkey rows through the
  // L1 §2.2 sanctioned carve-out; the intent resource kind stays identity_provider
  // and its id binds to the target userId (replay-bound proof). No role/status
  // change, no outbox; the audit row records identity:system:update with passkeyReset
  // metadata. The route is additive — the provider update/secret routes are unchanged.
  app.post('/api/admin/identity/system/passkey-reset', async (c) => {
    try {
      validateJsonHeaders(c.req.raw);
      const principal = await authenticateWrite(deps, c.req.raw, 'admin');
      const snapshot = await adminAuthorization(deps, c.req.raw, principal);
      requireRole(principal, ['admin']);
      requireAdmin(snapshot);
      const command = parseAdminPasskeyResetCommand(await readJson(c));
      if (!command) throw new IdentityFailure('precondition_failed', 'invalid_request');
      const key = validateIdempotencyKey(c.req.header('Idempotency-Key') ?? null);
      const intentValue = {
        contractVersion: COMMUNITY_CONTRACT_VERSION,
        action: 'identity:system:update',
        resource: { kind: 'identity_provider', id: command.userId },
        command,
      };
      const authorization = await resolveStepUpAuthorization(deps, c.req.raw, intentValue, key);
      const checkedAt = now();
      const operationId = `iop-${crypto.randomUUID().replace(/-/g, '')}`;
      const consumption = stepUpConsumptionStatement(db, authorization, operationId, checkedAt, undefined,
        { combinedDatabase: deps.combinedDatabase === true, batchKeyGuardsSql: deps.batchKeyGuardsSql });
      const result = await adminPasskeyReset(db, principal.userId, command, now, consumption);
      const receipt: AdminPasskeyResetReceipt = {
        contractVersion: COMMUNITY_CONTRACT_VERSION,
        schemaVersion: IDENTITY_SCHEMA_VERSION,
        ok: true,
        userId: result.userId,
        deletedCount: result.deletedCount,
        updatedAt: result.updatedAt,
      };
      const validated = parseAdminPasskeyResetReceipt(receipt);
      if (!validated) throw new IamUnavailableError('passkey reset receipt failed outlet DTO validation');
      return c.json(validated);
    } catch (error) { return handleError(c, error); }
  });

  // EMAIL_VERIFICATION_FREEZE §6: the five-tier policy read/write pair. Additive
  // routes — the frozen AdminIdentitySystemConfig receipt keeps its bytes; the
  // policy rides its own GET (admin read handshake) and POST (identity:system:update
  // five-stage step-up + revision CAS + audit, adminProviderUpdate idiom).
  app.get('/api/admin/identity/system/email-policy', async (c) => {
    try {
      const principal = await authenticate(deps, c.req.raw);
      const snapshot = await adminAuthorization(deps, c.req.raw, principal);
      requireRole(principal, ['admin']);
      requireAdmin(snapshot);
      const stateRow = await db.prepare('SELECT revision FROM identity_system_state WHERE singleton = 1').first<{ revision: number }>();
      if (!stateRow) throw new IamUnavailableError('identity system state unreadable');
      const state = {
        contractVersion: COMMUNITY_CONTRACT_VERSION,
        schemaVersion: EMAIL_SCHEMA_VERSION,
        revision: stateRow.revision,
        policy: await readEmailPolicy(db),
      };
      const validated = parseAdminEmailPolicyState(state);
      if (!validated) throw new IamUnavailableError('email policy state failed outlet DTO validation');
      return c.json(validated);
    } catch (error) { return handleError(c, error); }
  });

  app.post('/api/admin/identity/system/email-policy', async (c) => {
    try {
      validateJsonHeaders(c.req.raw);
      const principal = await authenticateWrite(deps, c.req.raw, 'admin');
      const snapshot = await adminAuthorization(deps, c.req.raw, principal);
      requireRole(principal, ['admin']);
      requireAdmin(snapshot);
      const command = parseAdminEmailPolicyUpdateCommand(await readJson(c));
      if (!command) throw new IdentityFailure('precondition_failed', 'invalid_request');
      const key = validateIdempotencyKey(c.req.header('Idempotency-Key') ?? null);
      const intentValue = {
        contractVersion: COMMUNITY_CONTRACT_VERSION,
        action: 'identity:system:update',
        resource: { kind: 'identity_provider', id: EMAIL_POLICY_RESOURCE_ID },
        command,
      };
      const authorization = await resolveStepUpAuthorization(deps, c.req.raw, intentValue, key);
      const checkedAt = now();
      const operationId = `iop-${crypto.randomUUID().replace(/-/g, '')}`;
      const consumption = stepUpConsumptionStatement(db, authorization, operationId, checkedAt, undefined,
        { combinedDatabase: deps.combinedDatabase === true, batchKeyGuardsSql: deps.batchKeyGuardsSql });
      const result = await adminEmailPolicyUpdate(db, principal.userId, command, now, consumption);
      if (!result.ok) throw new IdentityFailure(result.code, result.detailCode);
      const receipt = {
        contractVersion: COMMUNITY_CONTRACT_VERSION,
        schemaVersion: EMAIL_SCHEMA_VERSION,
        ok: true as const,
        revision: result.revision,
        updatedAt: result.updatedAt,
      };
      const validated = parseAdminEmailPolicyReceipt(receipt);
      if (!validated) throw new IamUnavailableError('email policy receipt failed outlet DTO validation');
      return c.json(validated);
    } catch (error) { return handleError(c, error); }
  });
}
