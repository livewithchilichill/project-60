import type { BetterAuthPlugin, GenericEndpointContext } from 'better-auth';
import { APIError, createAuthEndpoint, createAuthMiddleware, getOAuthState } from 'better-auth/api';
import { expireCookie, setSessionCookie } from 'better-auth/cookies';
import type { GenericOAuthConfig } from 'better-auth/plugins/generic-oauth';
import type { ContentSafetyPort } from '@lwcc/edge-core/core-ports';
import { profileSafetyRejection } from './identity-content-safety.ts';
import { isPlaceholderInvalidEmail, syntheticEmailFor, validRegistrationDisplayName, verifyLegacyPassword } from './identity-better-auth.ts';
import { readSignedCookieValue } from './identity-email.ts';
import { consumeRateLimit, rateLimitClientIp } from './identity-rate-limit.ts';
import { validateNext } from './passport-page.ts';
import { assertNotLocked, availableMethods, cancelOAuthSecondFactor, createPasskeyLoginEndpoints, issueSecondFactor, type PasskeyPluginOptions } from './passport-passkey.ts';
import { USERNAME_PLUGIN_CONFIG } from './passport-plugins.ts';
import { passportTosAcceptance, readActivePassportTos, recordUserTosConsentStatement, TOS_CONSENT_REQUIRED } from './passport-tos.ts';
import {
  biliNumericId, isCurrentBiliLogin, readBiliEnterpriseBinding, readPassportBiliConfig,
  type BiliChallengeRow, type BiliFlowBinding, type BiliLoginBinding, type BiliLoginProof,
} from './passport-bili-config.ts';
import { BILI_AUTH_EMAIL_NAMESPACE } from './provider-assembly.ts';

export const OAUTH_PENDING_COOKIE_NAME = 'oauth_pending';
const PREFIX = 'oauth-pending-';
const TTL_SECONDS = 600;
type Ctx = GenericEndpointContext;

interface PendingOAuth {
  providerId: string;
  accountId: string;
  name: string;
  email: string;
  emailVerified: boolean;
  image?: string;
  accessToken?: string;
  refreshToken?: string;
  idToken?: string;
  accessTokenExpiresAt?: string;
  refreshTokenExpiresAt?: string;
  scope?: string;
  next: string;
  bili?: BiliFlowBinding;
}

// Better Auth parses and consumes OAuth state before resolving the account key.
// getOAuthState() returns that same request-local object to the callback hook.
const verifiedProfiles = new WeakMap<object, PendingOAuth>();

export function captureOAuthSubject(providerId: string, resolveSubject?: GenericOAuthConfig['accountSubject']): NonNullable<GenericOAuthConfig['accountSubject']> {
  return async (input) => {
    const rawId = input.profile.id;
    const subject = resolveSubject ? await resolveSubject(input) : typeof rawId === 'number' || typeof rawId === 'string' ? rawId : '';
    const state = await getOAuthState();
    const { profile, tokens } = input;
    if (state && !state.link && typeof profile.email === 'string' && profile.email) {
      verifiedProfiles.set(state, {
        providerId, accountId: String(subject), email: profile.email.toLowerCase(),
        name: typeof profile.name === 'string' ? profile.name : '',
        emailVerified: profile.emailVerified === true,
        image: typeof profile.image === 'string' ? profile.image : undefined,
        accessToken: tokens.accessToken, refreshToken: tokens.refreshToken, idToken: tokens.idToken,
        accessTokenExpiresAt: tokens.accessTokenExpiresAt?.toISOString(),
        refreshTokenExpiresAt: tokens.refreshTokenExpiresAt?.toISOString(), scope: tokens.scopes?.join(','),
        next: '/',
        bili: providerId === 'bilibili' ? readBiliEnterpriseBinding(state.serverContext?.bili) ?? undefined : undefined,
      });
    }
    return subject;
  };
}

export async function readPendingOAuthIdentifier(cookieHeader: string | null, secret: string): Promise<string | null> {
  const identifier = readSignedCookieValue(cookieHeader, OAUTH_PENDING_COOKIE_NAME, secret);
  return identifier?.startsWith(PREFIX) ? identifier : null;
}

function oauthCookie(ctx: Ctx) {
  const { name, attributes: { domain: _domain, ...attributes } } = ctx.context.createAuthCookie(OAUTH_PENDING_COOKIE_NAME, { maxAge: TTL_SECONDS });
  return { name, attributes };
}

const invalidPending = () => new APIError('UNAUTHORIZED', { code: 'INVALID_OAUTH_PENDING' });
const invalidPassword = () => new APIError('UNAUTHORIZED', { code: 'INVALID_USERNAME_OR_PASSWORD' });

async function signedPending(ctx: Ctx): Promise<string | null> {
  const id = await ctx.getSignedCookie(oauthCookie(ctx).name, ctx.context.secret);
  return id && id.startsWith(PREFIX) ? id : null;
}

async function readPending(db: D1Database, identifier: string, biliEnterpriseOrigin: string | null): Promise<PendingOAuth | null> {
  const row = await db.prepare('SELECT value FROM verification WHERE id = ? AND identifier = ? AND expiresAt > ?')
    .bind(identifier, identifier, new Date().toISOString()).first<{ value: string }>();
  if (!row) return null;
  const pending = JSON.parse(row.value) as PendingOAuth;
  if (pending.providerId === 'bilibili') {
    const config = await readPassportBiliConfig(db);
    if (!pending.bili || pending.bili.mode !== config?.active_mode || pending.bili.revision !== config.revision
      || (pending.bili.mode === 'enterprise_api' && pending.bili.origin !== biliEnterpriseOrigin)) return null;
  }
  return pending;
}

async function requirePending(ctx: Ctx, db: D1Database, biliEnterpriseOrigin: string | null, expectedId?: string) {
  const identifier = await signedPending(ctx);
  if (!identifier || (expectedId !== undefined && expectedId !== identifier)) throw invalidPending();
  const pending = await readPending(db, identifier, biliEnterpriseOrigin);
  if (!pending) throw invalidPending();
  return { identifier, pending };
}

async function issuePending(ctx: Ctx, db: D1Database, pending: PendingOAuth): Promise<void> {
  const identifier = `${PREFIX}${crypto.randomUUID()}`;
  const at = new Date();
  const expiresAt = new Date(at.getTime() + TTL_SECONDS * 1000);
  const oldId = await signedPending(ctx);
  const guard = pending.providerId === 'bilibili'
    ? 'WHERE EXISTS (SELECT 1 FROM passport_bili_auth_config WHERE singleton = 1 AND active_mode = ? AND revision = ?)'
    : '';
  const [, issued] = await db.batch([
    db.prepare('DELETE FROM verification WHERE identifier LIKE ? AND (id = ? OR expiresAt <= ?)')
      .bind(`${PREFIX}%`, oldId, at.toISOString()),
    db.prepare(`INSERT INTO verification (id, identifier, value, expiresAt, createdAt, updatedAt)
      SELECT ?, ?, ?, ?, ?, ? ${guard}`)
      .bind(identifier, identifier, JSON.stringify(pending), expiresAt.toISOString(), at.toISOString(), at.toISOString(),
        ...(pending.providerId === 'bilibili' ? [pending.bili?.mode ?? null, pending.bili?.revision ?? null] : [])),
  ]);
  if (issued.meta.changes !== 1) throw invalidPending();
  const cookie = oauthCookie(ctx);
  await ctx.setSignedCookie(cookie.name, identifier, ctx.context.secret, cookie.attributes);
  ctx.setHeader('Cache-Control', 'no-store');
}

function accountInsert(pending: PendingOAuth, userId: string, at: string, source: D1PreparedStatement, conditions: Array<string | number> = []) {
  // The caller supplies the same fixed account columns via a SELECT whose
  // predicates are evaluated within the write transaction.
  return source.bind(crypto.randomUUID(), pending.accountId, pending.providerId, userId,
    pending.accessToken ?? null, pending.refreshToken ?? null, pending.idToken ?? null,
    pending.accessTokenExpiresAt ?? null, pending.refreshTokenExpiresAt ?? null, pending.scope ?? null, at, at, ...conditions);
}

const INSERT_ACCOUNT = `INSERT INTO account (id, accountId, providerId, userId, accessToken, refreshToken, idToken,
  accessTokenExpiresAt, refreshTokenExpiresAt, scope, createdAt, updatedAt) SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?`;

function consumeAfterInsert(db: D1Database, identifier: string) {
  return db.prepare('DELETE FROM verification WHERE id = ? AND changes() = 1').bind(identifier);
}

async function assertAccountConflict(db: D1Database, pending: PendingOAuth, userId: string) {
  const subject = await db.prepare('SELECT userId FROM account WHERE providerId = ? AND accountId = ?')
    .bind(pending.providerId, pending.accountId).first<{ userId: string }>();
  if (subject && subject.userId !== userId) {
    throw new APIError('CONFLICT', { code: 'account_already_linked_to_different_user' });
  }
  const provider = await db.prepare('SELECT id FROM account WHERE providerId = ? AND userId = ?')
    .bind(pending.providerId, userId).first();
  if (provider) throw new APIError('CONFLICT', { code: 'provider_already_linked' });
}

export async function establishOAuthSession(ctx: Ctx, userId: string, redirectTo?: string, bili?: { db: D1Database; binding: BiliLoginBinding }) {
  const user = await ctx.context.internalAdapter.findUserById(userId);
  if (!user) throw invalidPending();
  if (bili && !await isCurrentBiliLogin(bili.db, userId, bili.binding)) throw invalidPending();
  const session = await ctx.context.internalAdapter.createSession(userId);
  if (!session) throw new APIError('INTERNAL_SERVER_ERROR', { code: 'SESSION_FAILED' });
  if (bili && !await isCurrentBiliLogin(bili.db, userId, bili.binding)) {
    await ctx.context.internalAdapter.deleteSession(session.token);
    throw invalidPending();
  }
  await setSessionCookie(ctx, { session, user });
  expireCookie(ctx, oauthCookie(ctx));
  return ctx.json({ user, ...(redirectTo !== undefined ? { redirectTo } : {}) });
}

// No HTTP endpoint accepts a profile/UID as proof of authentication. Only the
// trusted collector route calls this server-side endpoint, which atomically
// spends the browser-bound challenge before the Better Auth cookie machinery.
async function completeBiliLogin(ctx: Ctx, db: D1Database, proof: BiliLoginProof,
  passkeyOptions?: PasskeyPluginOptions) {
  const { challengeId, tokenHash, revision, uid, name, face, checkedAt } = proof;
  if (!biliNumericId(uid) || !name) throw invalidPending();
  ctx.setHeader('Cache-Control', 'no-store');
  const row = await db.prepare(`UPDATE passport_bili_auth_challenges SET status = 'verified', bili_uid = ?, bili_name = ?,
    bili_face = ?, verified_at_ms = ? WHERE id = ? AND token_hash = ? AND status = 'pending' AND intent = 'login'
    AND expires_at_ms > ? AND EXISTS (SELECT 1 FROM passport_bili_auth_config WHERE singleton = 1
      AND active_mode = 'bili_auth' AND revision = ?) RETURNING *`)
    .bind(uid, name, face, checkedAt, challengeId, tokenHash, checkedAt, revision).first<BiliChallengeRow>();
  if (!row) throw new APIError('CONFLICT', { code: 'bili_challenge_unavailable' });
  const account = await db.prepare("SELECT userId FROM account WHERE providerId = 'bilibili' AND accountId = ?")
    .bind(uid).first<{ userId: string }>();
  if (!await consumeRateLimit(db, { kind: 'bili-login-uid', subject: uid, limit: 10, now: checkedAt })) {
    throw new APIError('TOO_MANY_REQUESTS', { code: 'quota_exceeded' });
  }
  if (!account) {
    await issuePending(ctx, db, { providerId: 'bilibili', accountId: uid, name,
      email: syntheticEmailFor(uid, BILI_AUTH_EMAIL_NAMESPACE), emailVerified: false, image: face || undefined,
      next: row.next_url, bili: { mode: 'bili_auth', revision } });
    return ctx.json({ redirectTo: `/?oauth_choice=1${row.next_url === '/' ? '' : `&next=${encodeURIComponent(row.next_url)}`}` });
  }
  const user = await db.prepare('SELECT status FROM user WHERE id = ?').bind(account.userId).first<{ status: string }>();
  if (user?.status !== 'active') throw new APIError('FORBIDDEN', { code: 'account_unavailable' });
  await assertNotLocked(ctx, account.userId);
  const factors = await availableMethods(db, account.userId);
  const binding: BiliLoginBinding = { mode: 'bili_auth', revision, uid };
  if (factors.methods.length) {
    if (!await isCurrentBiliLogin(db, account.userId, binding)) throw invalidPending();
    if (!passkeyOptions?.origins.length) throw new APIError('SERVICE_UNAVAILABLE', { code: 'SECOND_FACTOR_UNAVAILABLE' });
    await issueSecondFactor(ctx, account.userId, factors, undefined, binding);
    return ctx.json({ twoFactorRedirect: true, methods: factors.methods });
  }
  return establishOAuthSession(ctx, account.userId, row.next_url, { db, binding });
}

export async function linkPendingOAuth(ctx: Ctx, db: D1Database, userId: string, biliEnterpriseOrigin: string | null, expectedId?: string,
  proof?: { passwordHash: string } | { passkey: true }): Promise<void> {
  const { identifier, pending } = await requirePending(ctx, db, biliEnterpriseOrigin, expectedId);
  const at = new Date().toISOString();
  const guards = proof && 'passwordHash' in proof ? `
    AND EXISTS (SELECT 1 FROM account WHERE userId = ? AND providerId = 'credential' AND password = ?)
    AND NOT EXISTS (SELECT 1 FROM user_security_preferences WHERE user_id = ? AND (passkey_single_factor = 1 OR totp_enabled = 1))
    AND NOT EXISTS (SELECT 1 FROM passkey WHERE userId = ?)` : proof?.passkey ? `
    AND EXISTS (SELECT 1 FROM user_security_preferences WHERE user_id = ? AND passkey_single_factor = 1)
    AND (SELECT count(DISTINCT credentialID) FROM passkey WHERE userId = ?) >= 2` : '';
  const insert = accountInsert(pending, userId, at, db.prepare(`${INSERT_ACCOUNT}
    WHERE EXISTS (SELECT 1 FROM verification WHERE id = ? AND expiresAt > ?)
      AND EXISTS (SELECT 1 FROM user WHERE id = ? AND status = 'active')${guards}
    ON CONFLICT DO NOTHING`), [identifier, at, userId,
    ...(proof && 'passwordHash' in proof ? [userId, proof.passwordHash, userId, userId] : proof?.passkey ? [userId, userId] : [])]);
  const [, consumed] = await db.batch([insert, consumeAfterInsert(db, identifier)]);
  if (consumed.meta.changes === 1) return;
  await assertAccountConflict(db, pending, userId);
  throw invalidPending();
}

function requireOrigin(ctx: Ctx, origin: string) {
  ctx.setHeader('Cache-Control', 'no-store');
  if (ctx.request?.headers.get('Origin') !== origin || new URL(ctx.request.url).origin !== origin) {
    throw new APIError('FORBIDDEN', { code: 'INVALID_ORIGIN' });
  }
}

export function createPassportOAuthChoicePlugin(options: {
  origin: string; db: D1Database; registrationEnabled: boolean; passkeyOptions?: PasskeyPluginOptions; biliEnterpriseOrigin?: string | null;
  contentSafety?: ContentSafetyPort;
}): BetterAuthPlugin {
  const { db, origin, registrationEnabled, biliEnterpriseOrigin = null } = options;
  const bindingPasskeys = options.passkeyOptions?.origins.length
    ? createPasskeyLoginEndpoints(options.passkeyOptions, db, {
      path: '/oauth-pending/bind-passkey',
      origin,
      resolve: async (ctx) => (await requirePending(ctx, db, biliEnterpriseOrigin)).identifier,
      complete: async (ctx, userId, identifier) => {
        await linkPendingOAuth(ctx, db, userId, biliEnterpriseOrigin, identifier, { passkey: true });
        return establishOAuthSession(ctx, userId);
      },
    }) : undefined;
  return {
    id: 'passport-oauth-choice',
    hooks: { after: [{
      matcher: (ctx) => (ctx.path ?? '').startsWith('/callback/'),
      handler: createAuthMiddleware(async (ctx) => {
        const { returned, newSession } = ctx.context;
        if (newSession !== null) return;
        const redirectLike = returned && typeof returned === 'object'
          ? returned as { status?: unknown; statusCode?: unknown; headers?: Headers }
          : null;
        const status = returned instanceof Response
          ? returned.status
          : typeof redirectLike?.statusCode === 'number'
            ? redirectLike.statusCode
            : typeof redirectLike?.status === 'number'
              ? redirectLike.status
              : null;
        if (status !== 302) return;
        const location = (returned instanceof Response
          ? returned.headers.get('Location')
          : redirectLike?.headers?.get?.('Location'))
          ?? ctx.context.responseHeaders?.get('Location');
        if (!location) return;
        const error = new URL(location, origin).searchParams.get('error');
        if (error !== 'signup_disabled' && error !== 'account_not_linked') return;
        const state = await getOAuthState();
        if (!state || state.link) return;
        const pending = verifiedProfiles.get(state);
        if (!pending || pending.providerId !== ctx.params?.id) return;
        verifiedProfiles.delete(state);
        const allowed = await ctx.context.options.trustedOrigins;
        const next = validateNext(state.callbackURL, [origin, ...(Array.isArray(allowed) ? allowed : [])]);
        if (pending.providerId === 'bilibili' && (pending.bili?.mode !== 'enterprise_api' || pending.bili.origin !== biliEnterpriseOrigin)) return;
        await issuePending(ctx, db, { ...pending, next });
        return ctx.redirect(`${origin}/?oauth_choice=1${next === '/' ? '' : `&next=${encodeURIComponent(next)}`}`);
      }),
    }] },
    endpoints: {
      completeBiliLogin: createAuthEndpoint.serverOnly({ method: 'POST' }, async (ctx) => {
        requireOrigin(ctx, origin);
        return completeBiliLogin(ctx, db, ctx.body as BiliLoginProof, options.passkeyOptions);
      }),
      oauthPendingStatus: createAuthEndpoint('/oauth-pending/status', { method: 'GET' }, async (ctx) => {
        ctx.setHeader('Cache-Control', 'no-store');
        const id = await signedPending(ctx);
        const pending = id ? await readPending(db, id, biliEnterpriseOrigin) : null;
        if (!pending) return ctx.json({ pending: false, provider: null, name: null, emailMasked: null, emailExists: false, registrationEnabled, next: '/' });
        const realEmail = !isPlaceholderInvalidEmail(pending.email);
        const user = realEmail ? await db.prepare('SELECT id FROM user WHERE email = ? COLLATE NOCASE').bind(pending.email).first() : null;
        const [local, domain] = pending.email.split('@');
        return ctx.json({ pending: true, provider: pending.providerId, name: pending.name,
          emailMasked: realEmail ? `${local.slice(0, 1)}***@${domain}` : null,
          emailExists: Boolean(user), registrationEnabled, next: pending.next });
      }),
      oauthPendingCreate: createAuthEndpoint('/oauth-pending/create', { method: 'POST' }, async (ctx) => {
        requireOrigin(ctx, origin);
        if (!registrationEnabled) throw new APIError('FORBIDDEN', { code: 'registration_closed' });
        const body = (ctx.body ?? {}) as { username?: unknown; name?: unknown; tosAccepted?: unknown };
        const username = USERNAME_PLUGIN_CONFIG.usernameNormalization(typeof body.username === 'string' ? body.username : '');
        if (!USERNAME_PLUGIN_CONFIG.usernameValidator(username)) throw new APIError('BAD_REQUEST', { code: 'INVALID_USERNAME' });
        if (typeof body.name !== 'string' || !validRegistrationDisplayName(body.name)) throw new APIError('BAD_REQUEST', { code: 'INVALID_DISPLAY_NAME' });
        const { identifier, pending } = await requirePending(ctx, db, biliEnterpriseOrigin);
        const tos = await readActivePassportTos(db);
        if (tos && body.tosAccepted !== true) throw new APIError('BAD_REQUEST', TOS_CONSENT_REQUIRED);
        const userId = crypto.randomUUID();
        const name = body.name.trim().normalize('NFC');
        const rejection = await profileSafetyRejection(options.contentSafety, 'user', userId, name);
        if (rejection) return rejection;
        const now = Date.now();
        const at = new Date(now).toISOString();
        const fallbackEmail = syntheticEmailFor(userId, 'lwcc-oauth-choice');
        // Resolve email collisions while holding the D1 write transaction.
        const useFallback = 'EXISTS (SELECT 1 FROM user WHERE email = ? COLLATE NOCASE)';
        try {
          const [, , consumed] = await db.batch([
            db.prepare(`INSERT INTO user (id, username, displayUsername, name, email, emailVerified, image, createdAt, updatedAt)
              SELECT ?, ?, ?, ?, CASE WHEN ${useFallback} THEN ? ELSE ? END,
              CASE WHEN ${useFallback} THEN 0 ELSE ? END, ?, ?, ?
              FROM verification WHERE id = ? AND expiresAt > ?`)
              .bind(userId, username, String(body.username).trim(), name, pending.email, fallbackEmail,
                pending.email, pending.email, Number(pending.emailVerified && !isPlaceholderInvalidEmail(pending.email)), pending.image ?? null, at, at, identifier, at),
            accountInsert(pending, userId, at, db.prepare(`${INSERT_ACCOUNT} WHERE changes() = 1`)),
            consumeAfterInsert(db, identifier),
            ...(tos ? [recordUserTosConsentStatement(db, {
              ...passportTosAcceptance(tos, ctx.request, ctx.context.secret, now), userId,
              channel: pending.providerId === 'bilibili' ? 'bili_auth_create' : 'oauth_create',
            })] : []),
          ]);
          if (consumed.meta.changes !== 1) throw invalidPending();
        } catch (error) {
          if (error instanceof APIError) throw error;
          await assertAccountConflict(db, pending, userId);
          if (await db.prepare('SELECT id FROM user WHERE username = ?').bind(username).first()) {
            throw new APIError('CONFLICT', { code: 'USERNAME_IS_ALREADY_TAKEN' });
          }
          throw error;
        }
        return establishOAuthSession(ctx, userId);
      }),
      oauthPendingBind: createAuthEndpoint('/oauth-pending/bind', { method: 'POST' }, async (ctx) => {
        requireOrigin(ctx, origin);
        const { identifier } = await requirePending(ctx, db, biliEnterpriseOrigin);
        const body = (ctx.body ?? {}) as { username?: unknown; password?: unknown };
        const username = typeof body.username === 'string' ? body.username.trim().toLowerCase() : '';
        if (!username || username.length > 254 || typeof body.password !== 'string' || isPlaceholderInvalidEmail(username)) throw invalidPassword();
        if (!await consumeRateLimit(db, { kind: 'password-ip', subject: rateLimitClientIp(ctx.request!), limit: 12, now: Date.now() })
          || !await consumeRateLimit(db, { kind: 'password-name', subject: username, limit: 10, now: Date.now() })) {
          throw new APIError('TOO_MANY_REQUESTS', { code: 'quota_exceeded' });
        }
        const user = await db.prepare(`SELECT u.id, a.password, s.passkey_single_factor FROM user u
          JOIN account a ON a.userId = u.id AND a.providerId = 'credential'
          LEFT JOIN user_security_preferences s ON s.user_id = u.id WHERE u.status = 'active' AND ${username.includes('@') ? 'u.email' : 'u.username'} = ?`)
          .bind(username).first<{ id: string; password: string | null; passkey_single_factor: number | null }>();
        if (!user?.password || user.passkey_single_factor === 1 || !await verifyLegacyPassword({ hash: user.password, password: body.password })) {
          throw invalidPassword();
        }
        const factors = await availableMethods(db, user.id);
        if (factors.requireUserVerification) throw invalidPassword();
        if (factors.methods.length) {
          if (!options.passkeyOptions?.origins.length) throw new APIError('SERVICE_UNAVAILABLE', { code: 'SECOND_FACTOR_UNAVAILABLE' });
          await issueSecondFactor(ctx, user.id, factors, identifier);
          return ctx.json({ twoFactorRedirect: true, methods: factors.methods });
        }
        await linkPendingOAuth(ctx, db, user.id, biliEnterpriseOrigin, identifier, { passwordHash: user.password });
        return establishOAuthSession(ctx, user.id);
      }),
      ...(bindingPasskeys ? {
        oauthPendingBindPasskeyOptions: bindingPasskeys.passkeyLoginOptions,
        oauthPendingBindPasskeyVerify: bindingPasskeys.passkeyLoginVerify,
      } : {}),
      oauthPendingCancel: createAuthEndpoint('/oauth-pending/cancel', { method: 'POST' }, async (ctx) => {
        requireOrigin(ctx, origin);
        const identifier = await signedPending(ctx);
        if (identifier) {
          await db.prepare('DELETE FROM verification WHERE id = ?').bind(identifier).run();
          await cancelOAuthSecondFactor(ctx, identifier);
        }
        expireCookie(ctx, oauthCookie(ctx));
        return ctx.json({ cancelled: true });
      }),
    },
    rateLimit: [{ pathMatcher: (path) => path.startsWith('/oauth-pending/bind-passkey/'), window: 10, max: 3 }],
  };
}
