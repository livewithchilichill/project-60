// The official plugin handles registration. Passport owns single-factor
// sign-in and the shared Passkey/TOTP second-factor challenge.
import { createHmac } from 'node:crypto';
import { passkey as officialPasskey } from '@better-auth/passkey';
import { defineErrorCodes } from 'better-auth';
import { createAuthEndpoint, createAuthMiddleware, getOAuthState, APIError } from 'better-auth/api';
import { deleteSessionCookie, expireCookie, setSessionCookie } from 'better-auth/cookies';
import { generateRandomString } from 'better-auth/crypto';
import { base64 } from '@better-auth/utils/base64';
import { generateAuthenticationOptions, verifyAuthenticationResponse } from '@simplewebauthn/server';
import type { AuthenticationResponseJSON, AuthenticatorTransport } from '@simplewebauthn/server';
import type { BetterAuthPlugin, GenericEndpointContext } from 'better-auth';
import { decryptTotpSecret, matchTotp } from './passport-totp.ts';
import { validateNext } from './passport-page.ts';
import { establishOAuthSession, linkPendingOAuth } from './passport-oauth-choice.ts';
import { biliNumericId, isCurrentBiliLogin, readBiliEnterpriseBinding, type BiliLoginBinding } from './passport-bili-config.ts';

// rpID is the registrable parent (cross-subdomain production) or 'localhost'
// (local loopback faces); origins is the exact three-slot trusted-origin list.
export interface PasskeyPluginOptions {
  rpID: string;
  origins: string[];
  // Review #5: browser-top-level callback interception redirects here (the
  // passport challenge view) instead of answering raw JSON to a navigation.
  challengeOrigin?: string;
  biliEnterpriseOrigin?: string | null;
}

export const PASSKEY_2FA_COOKIE_NAME = 'passkey_2fa';

// Review #5b: the pending cookie is a better-call SIGNED cookie
// (`<identifier>.<44-char base64 HMAC>`; URL-encoded on the wire). Reading the
// raw value as the identifier never matches the verification row. Verify the
// HMAC (SHA-256, raw secret key — better-call getCryptoKey parity) and return
// the signed identifier only when the signature checks out.
export async function readPendingIdentifier(cookieHeader: string | null, secret: string): Promise<string | null> {
  if (!cookieHeader) return null;
  const pair = cookieHeader.split(';').map((part) => part.trim())
    .find((part) => [`better-auth.${PASSKEY_2FA_COOKIE_NAME}`, `__Secure-better-auth.${PASSKEY_2FA_COOKIE_NAME}`]
      .includes(part.slice(0, part.indexOf('='))));
  if (!pair) return null;
  let value: string;
  try { value = decodeURIComponent(pair.slice(pair.indexOf('=') + 1)); } catch { return null; }
  const signatureStart = value.lastIndexOf('.');
  if (signatureStart < 1) return null;
  const signedValue = value.slice(0, signatureStart);
  const signature = value.slice(signatureStart + 1);
  if (signature.length !== 44 || !signature.endsWith('=')) return null;
  const expected = createHmac('sha256', secret).update(signedValue).digest('base64');
  if (expected.length !== signature.length) return null;
  let diff = 0;
  for (let i = 0; i < expected.length; i++) diff |= expected.charCodeAt(i) ^ signature.charCodeAt(i);
  return diff === 0 ? signedValue : null;
}
export const PASSKEY_2FA_VERIFICATION_PREFIX = 'passkey-2fa-';
export const PASSKEY_2FA_PENDING_TTL_SECONDS = 600;
export const PASSKEY_2FA_MAX_ATTEMPTS = 5;
export const PASSKEY_2FA_LOCKOUT_THRESHOLD = 10;
export const PASSKEY_2FA_LOCKOUT_SECONDS = 900;
// The official passwordless authentication pair (1.7.15 endpoint shapes). The
// doc-era spelling generate-authentication-options is blocked defensively too.
const PASSWORDLESS_BLOCKED_PATHS = new Set([
  '/passkey/generate-authenticate-options',
  '/passkey/generate-authentication-options',
  '/passkey/verify-authentication',
]);
export const PASSKEY_PASSWORDLESS_DISABLED = 'passkey_passwordless_disabled';
export const PASSKEY_LOGIN_COOKIE_NAME = 'passkey_login';
export const PASSKEY_LOGIN_PREFIX = 'passkey-login-';

export const PASSKEY_2FA_ERROR_CODES = defineErrorCodes({
  INVALID_COOKIE: 'Invalid or expired passkey challenge cookie',
  INVALID_CHALLENGE: 'Invalid or expired passkey challenge',
  INVALID_USER: 'Passkey challenge user is unavailable',
  ACCOUNT_LOCKED: 'Account temporarily locked after too many failed verifications',
  TOO_MANY_ATTEMPTS: 'Too many failed attempts; request a new challenge',
  OPTIONS_FAILED: 'Failed to generate passkey authentication options',
  VERIFICATION_FAILED: 'Passkey verification failed',
  SESSION_FAILED: 'Failed to create the session after verification',
  TOTP_INVALID_CODE: 'Invalid or already used TOTP code',
});

// House governance envelope (byte-identical to identity-better-auth.ts): a
// short-circuit Response preserves the frozen error shape with a requestId.
function governanceJson(status: number, error: Record<string, unknown>): Response {
  return new Response(JSON.stringify({ error: { ...error, requestId: crypto.randomUUID() } }), {
    status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
  });
}

// Official passkey assembly: registration + management only. origin is the exact
// trusted-origin array so verifyRegistrationResponse accepts any of the three
// slots; rpID is explicit (the plugin default would pin the full baseURL hostname
// and break cross-subdomain registration). supportedAlgorithmIDs is not exposed
// by the 1.7.15 plugin — @simplewebauthn/server defaults to [-8, -7, -257]
// (EdDSA/ES256/RS256), recorded as the R8 algorithm surface.
export function createPasskeyPlugin(options: PasskeyPluginOptions): BetterAuthPlugin {
  return officialPasskey({
    rpID: options.rpID,
    rpName: 'Live with ChiliChill',
    origin: options.origins,
  }) as unknown as BetterAuthPlugin;
}

interface PasskeyRow {
  id: string;
  userId: string;
  credentialID: string;
  publicKey: string;
  counter: number;
  transports?: string | null;
}

type Ctx = GenericEndpointContext;

const attemptsIdentifier = (identifier: string) => `passkey-2fa-attempts-${identifier}`;
const lockIdentifier = (userId: string) => `passkey-2fa-lock-${userId}`;
const failureIdentifier = (userId: string) => `passkey-2fa-failures-${userId}`;

export async function assertNotLocked(ctx: Ctx, userId: string): Promise<void> {
  const lock = await ctx.context.internalAdapter.findVerificationValue(lockIdentifier(userId));
  if (lock && Number(lock.value) > Date.now()) {
    throw APIError.from('TOO_MANY_REQUESTS', PASSKEY_2FA_ERROR_CODES.ACCOUNT_LOCKED);
  }
}

// Count one failed verification toward the account budget (across challenges),
// locking the account once the budget is spent. The failure row keeps its
// original expiry so the window does not slide on every failure.
async function recordFailure(db: D1Database, userId: string, expiresAt: Date): Promise<void> {
  const identifier = failureIdentifier(userId);
  const now = Date.now();
  const at = new Date(now).toISOString();
  const lock = lockIdentifier(userId);
  const lockUntil = now + PASSKEY_2FA_LOCKOUT_SECONDS * 1000;
  await db.batch([
    db.prepare(`INSERT INTO verification(id, identifier, value, expiresAt, createdAt, updatedAt)
      VALUES (?, ?, '1', ?, ?, ?) ON CONFLICT(id) DO UPDATE SET
        value = CASE WHEN expiresAt > excluded.updatedAt THEN CAST(value AS INTEGER) + 1 ELSE '1' END,
        expiresAt = CASE WHEN expiresAt > excluded.updatedAt THEN expiresAt ELSE excluded.expiresAt END,
        updatedAt = excluded.updatedAt`).bind(identifier, identifier, expiresAt.toISOString(), at, at),
    db.prepare(`INSERT INTO verification(id, identifier, value, expiresAt, createdAt, updatedAt)
      SELECT ?, ?, ?, ?, ?, ? FROM verification WHERE id = ? AND CAST(value AS INTEGER) >= ?
      ON CONFLICT(id) DO UPDATE SET value = excluded.value, expiresAt = excluded.expiresAt, updatedAt = excluded.updatedAt
      WHERE expiresAt <= excluded.updatedAt`).bind(lock, lock, String(lockUntil), new Date(lockUntil).toISOString(), at, at, identifier, PASSKEY_2FA_LOCKOUT_THRESHOLD),
  ]);
}

async function clearFailures(ctx: Ctx, userId: string): Promise<void> {
  await ctx.context.internalAdapter.deleteVerificationByIdentifier(failureIdentifier(userId)).catch(() => {});
}

type SecondFactor = 'passkey' | 'totp';
interface PendingChallenge { userId: string; expectedChallenge?: string; methods: SecondFactor[]; requireUserVerification: boolean; pendingOAuthId?: string; bili?: BiliLoginBinding }

export async function availableMethods(db: D1Database, userId: string): Promise<{ methods: SecondFactor[]; requireUserVerification: boolean }> {
  const row = await db.prepare(`SELECT EXISTS(SELECT 1 FROM passkey WHERE userId = ?) AS has_passkey,
    (SELECT totp_enabled FROM user_security_preferences WHERE user_id = ?) AS totp_enabled,
    (SELECT passkey_single_factor FROM user_security_preferences WHERE user_id = ?) AS passkey_single_factor`)
    .bind(userId, userId, userId).first<{ has_passkey: number; totp_enabled: number | null; passkey_single_factor: number | null }>();
  if (row?.has_passkey === 1 && row.passkey_single_factor === 1) return { methods: ['passkey'], requireUserVerification: true };
  const methods: SecondFactor[] = [];
  if (row?.has_passkey === 1) methods.push('passkey');
  if (row?.totp_enabled === 1) methods.push('totp');
  return { methods, requireUserVerification: false };
}

export async function issueSecondFactor(ctx: Ctx, userId: string, factors: Pick<PendingChallenge, 'methods' | 'requireUserVerification'>, pendingOAuthId?: string, bili?: BiliLoginBinding) {
  const cookie = ctx.context.createAuthCookie(PASSKEY_2FA_COOKIE_NAME, { maxAge: PASSKEY_2FA_PENDING_TTL_SECONDS });
  const identifier = `${PASSKEY_2FA_VERIFICATION_PREFIX}${generateRandomString(20)}`;
  const expiresAt = new Date(Date.now() + PASSKEY_2FA_PENDING_TTL_SECONDS * 1000);
  await ctx.context.internalAdapter.createVerificationValue({ value: JSON.stringify({ userId, ...factors, pendingOAuthId, bili }), identifier, expiresAt });
  await ctx.context.internalAdapter.createVerificationValue({ value: '0', identifier: attemptsIdentifier(identifier), expiresAt });
  await ctx.setSignedCookie(cookie.name, identifier, ctx.context.secret, cookie.attributes);
}

export async function cancelOAuthSecondFactor(ctx: Ctx, pendingOAuthId: string): Promise<void> {
  const cookie = ctx.context.createAuthCookie(PASSKEY_2FA_COOKIE_NAME);
  const identifier = await ctx.getSignedCookie(cookie.name, ctx.context.secret);
  if (!identifier || !identifier.startsWith(PASSKEY_2FA_VERIFICATION_PREFIX)) return;
  const record = await ctx.context.internalAdapter.findVerificationValue(identifier);
  if (!record || parsePending(record.value).pendingOAuthId !== pendingOAuthId) return;
  await ctx.context.internalAdapter.deleteVerificationByIdentifier(identifier);
  await ctx.context.internalAdapter.deleteVerificationByIdentifier(attemptsIdentifier(identifier));
  expireCookie(ctx, cookie);
}

function parsePending(value: string): PendingChallenge {
  if (!value.startsWith('{')) return { userId: value, methods: ['passkey'], requireUserVerification: false };
  const pending = JSON.parse(value) as Omit<PendingChallenge, 'methods' | 'requireUserVerification'> & { methods?: SecondFactor[]; requireUserVerification?: boolean };
  return { ...pending, methods: pending.methods ?? ['passkey'], requireUserVerification: Boolean(pending.requireUserVerification) };
}

async function requireBiliSecondFactor(db: D1Database, userId: string, bili: BiliLoginBinding | undefined, enterpriseOrigin: string | null) {
  if (!bili) return;
  if ((bili.mode === 'enterprise_api' && bili.origin !== enterpriseOrigin) || !await isCurrentBiliLogin(db, userId, bili)) {
    throw APIError.from('UNAUTHORIZED', PASSKEY_2FA_ERROR_CODES.INVALID_CHALLENGE);
  }
}

// Resolve the pending challenge from the signed cookie. Returns the identifier,
// the owning user id and the challenge expiry, or throws the frozen 401 envelope.
async function resolvePending(ctx: Ctx, db: D1Database, enterpriseOrigin: string | null): Promise<PendingChallenge & { id: string; identifier: string; expiresAt: Date }> {
  const cookie = ctx.context.createAuthCookie(PASSKEY_2FA_COOKIE_NAME);
  const identifier = await ctx.getSignedCookie(cookie.name, ctx.context.secret);
  if (!identifier || !identifier.startsWith(PASSKEY_2FA_VERIFICATION_PREFIX)) {
    throw APIError.from('UNAUTHORIZED', PASSKEY_2FA_ERROR_CODES.INVALID_COOKIE);
  }
  const record = await ctx.context.internalAdapter.findVerificationValue(identifier);
  if (!record || record.expiresAt.getTime() <= Date.now()) throw APIError.from('UNAUTHORIZED', PASSKEY_2FA_ERROR_CODES.INVALID_COOKIE);
  const pending = parsePending(record.value);
  const user = await db.prepare('SELECT status FROM user WHERE id = ?').bind(pending.userId).first<{ status: string }>();
  if (user?.status !== 'active') throw APIError.from('UNAUTHORIZED', PASSKEY_2FA_ERROR_CODES.INVALID_USER);
  await requireBiliSecondFactor(db, pending.userId, pending.bili, enterpriseOrigin);
  const current = await availableMethods(db, pending.userId);
  return { ...pending, methods: pending.methods.filter((method) => current.methods.includes(method)),
    requireUserVerification: pending.requireUserVerification || current.requireUserVerification,
    id: record.id, identifier, expiresAt: record.expiresAt };
}

async function completeSecondFactor(ctx: Ctx, db: D1Database, userId: string, identifier: string,
  enterpriseOrigin: string | null, pendingOAuthId?: string, bili?: BiliLoginBinding) {
  await ctx.context.internalAdapter.deleteVerificationByIdentifier(attemptsIdentifier(identifier));
  await clearFailures(ctx, userId);
  if (pendingOAuthId) {
    expireCookie(ctx, ctx.context.createAuthCookie(PASSKEY_2FA_COOKIE_NAME));
    await linkPendingOAuth(ctx, db, userId, enterpriseOrigin, pendingOAuthId);
    return establishOAuthSession(ctx, userId);
  }
  if (bili) {
    await requireBiliSecondFactor(db, userId, bili, enterpriseOrigin);
    expireCookie(ctx, ctx.context.createAuthCookie(PASSKEY_2FA_COOKIE_NAME));
    return establishOAuthSession(ctx, userId, undefined, { db, binding: bili });
  }
  const user = await ctx.context.internalAdapter.findUserById(userId);
  if (!user) throw APIError.from('UNAUTHORIZED', PASSKEY_2FA_ERROR_CODES.INVALID_USER);
  const dontRememberMe = await ctx.getSignedCookie(ctx.context.authCookies.dontRememberToken.name, ctx.context.secret);
  const session = await ctx.context.internalAdapter.createSession(userId, Boolean(dontRememberMe));
  if (!session) throw APIError.from('INTERNAL_SERVER_ERROR', PASSKEY_2FA_ERROR_CODES.SESSION_FAILED);
  await setSessionCookie(ctx, { session, user });
  expireCookie(ctx, ctx.context.createAuthCookie(PASSKEY_2FA_COOKIE_NAME));
  return ctx.json({ user }, { status: 200 });
}

// Consume the per-challenge attempt budget (official beginAttempt idiom): a
// missing row means the challenge is already spent; an exhausted budget
// invalidates the challenge and asks for a new one.
async function beginAttempt(ctx: Ctx, identifier: string, expiresAt: Date): Promise<{ recordFailure: () => Promise<void>; restore: () => Promise<void> }> {
  const cookie = ctx.context.createAuthCookie(PASSKEY_2FA_COOKIE_NAME);
  const attemptId = attemptsIdentifier(identifier);
  const consumed = await ctx.context.internalAdapter.consumeVerificationValue(attemptId).catch(() => null);
  if (!consumed) throw APIError.from('UNAUTHORIZED', PASSKEY_2FA_ERROR_CODES.INVALID_COOKIE);
  const parsed = Number(consumed.value);
  const attempts = Number.isInteger(parsed) && parsed >= 0 ? parsed : PASSKEY_2FA_MAX_ATTEMPTS;
  if (attempts >= PASSKEY_2FA_MAX_ATTEMPTS) {
    await ctx.context.internalAdapter.consumeVerificationValue(identifier).catch(() => {});
    expireCookie(ctx, cookie);
    throw APIError.from('BAD_REQUEST', PASSKEY_2FA_ERROR_CODES.TOO_MANY_ATTEMPTS);
  }
  const rearm = async (count: number): Promise<void> => {
    await ctx.context.internalAdapter
      .createVerificationValue({ value: `${count}`, identifier: attemptId, expiresAt }).catch(() => {});
  };
  return { recordFailure: () => rearm(attempts + 1), restore: () => rearm(attempts) };
}

function isAuthenticationResponse(value: unknown): value is AuthenticationResponseJSON {
  if (!value || typeof value !== 'object') return false;
  const response = (value as { response?: unknown }).response;
  const id = (value as { id?: unknown }).id;
  if (typeof id !== 'string' || !response || typeof response !== 'object') return false;
  const inner = response as Record<string, unknown>;
  return typeof inner.clientDataJSON === 'string' && typeof inner.authenticatorData === 'string' && typeof inner.signature === 'string';
}

export function createPasskeyLoginEndpoints(options: PasskeyPluginOptions, securityDb: D1Database, binding?: {
  path: string;
  origin: string;
  resolve: (ctx: Ctx) => Promise<string>;
  complete: (ctx: Ctx, userId: string, identifier: string) => ReturnType<typeof establishOAuthSession>;
}) {
  const rpID = options.rpID;
  const origins = binding ? [binding.origin] : options.origins;
  const path = binding?.path ?? '/passkey-login';
  const prefix = binding ? 'oauth-bind-passkey-' : PASSKEY_LOGIN_PREFIX;
  const cookieName = binding ? 'oauth_bind_passkey' : PASSKEY_LOGIN_COOKIE_NAME;
  const resolveBinding = async (ctx: Ctx) => {
    if (!binding) return undefined;
    ctx.setHeader('Cache-Control', 'no-store');
    if (ctx.request?.headers.get('Origin') !== binding.origin || new URL(ctx.request.url).origin !== binding.origin) {
      throw new APIError('FORBIDDEN', { code: 'INVALID_ORIGIN' });
    }
    return binding.resolve(ctx);
  };
  return {
      passkeyLoginOptions: createAuthEndpoint(`${path}/options`, {
        method: 'POST',
      }, async (rawCtx) => {
        const ctx = rawCtx as unknown as Ctx;
        const pendingOAuthId = await resolveBinding(ctx);
        const body = (ctx.body ?? {}) as { username?: unknown };
        let rows: Pick<PasskeyRow, 'credentialID' | 'transports'>[] = [];
        let userId: string | null = null;
        if (typeof body.username === 'string') {
          const user = await securityDb.prepare(`SELECT u.id FROM user u JOIN user_security_preferences s ON s.user_id = u.id
            WHERE u.username = ? AND u.status = 'active' AND s.passkey_single_factor = 1`)
            .bind(body.username.trim().toLowerCase()).first<{ id: string }>();
          if (user) {
            userId = user.id;
            const result = await securityDb.prepare('SELECT credentialID, transports FROM passkey WHERE userId = ?')
              .bind(userId).all<Pick<PasskeyRow, 'credentialID' | 'transports'>>();
            rows = result.results;
          }
        }
        const authenticationOptions = await generateAuthenticationOptions({
          rpID, userVerification: 'required',
          ...(rows.length ? { allowCredentials: rows.map((row) => ({ id: row.credentialID, transports: (row.transports?.split(',').filter(Boolean) ?? []) as AuthenticatorTransport[] })) } : {}),
        });
        const identifier = `${prefix}${generateRandomString(20)}`;
        const expiresAt = new Date(Date.now() + 300_000);
        await ctx.context.internalAdapter.createVerificationValue({ identifier, value: JSON.stringify({
          expectedChallenge: authenticationOptions.challenge, userId, named: typeof body.username === 'string', pendingOAuthId,
        }), expiresAt });
        const cookie = ctx.context.createAuthCookie(cookieName, { maxAge: 300 });
        await ctx.setSignedCookie(cookie.name, identifier, ctx.context.secret, cookie.attributes);
        return ctx.json(authenticationOptions);
      }),
      passkeyLoginVerify: createAuthEndpoint(`${path}/verify`, {
        method: 'POST',
      }, async (rawCtx) => {
        const ctx = rawCtx as unknown as Ctx;
        const pendingOAuthId = await resolveBinding(ctx);
        const response = (ctx.body as { response?: unknown } | undefined)?.response;
        if (!isAuthenticationResponse(response)) throw APIError.from('UNAUTHORIZED', PASSKEY_2FA_ERROR_CODES.VERIFICATION_FAILED);
        const cookie = ctx.context.createAuthCookie(cookieName);
        const identifier = await ctx.getSignedCookie(cookie.name, ctx.context.secret);
        if (!identifier || !identifier.startsWith(prefix)) throw APIError.from('UNAUTHORIZED', PASSKEY_2FA_ERROR_CODES.INVALID_COOKIE);
        const pending = await ctx.context.internalAdapter.consumeVerificationValue(identifier);
        if (!pending) throw APIError.from('UNAUTHORIZED', PASSKEY_2FA_ERROR_CODES.INVALID_CHALLENGE);
        const challenge = JSON.parse(pending.value) as { expectedChallenge: string; userId: string | null; named: boolean; pendingOAuthId?: string };
        if (challenge.pendingOAuthId !== pendingOAuthId) throw APIError.from('UNAUTHORIZED', PASSKEY_2FA_ERROR_CODES.INVALID_CHALLENGE);
        const passkey = await securityDb.prepare(`SELECT p.id, p.userId, p.credentialID, p.publicKey, p.counter, p.transports, u.status
          FROM passkey p JOIN user u ON u.id = p.userId JOIN user_security_preferences s ON s.user_id = p.userId
          WHERE p.credentialID = ? AND s.passkey_single_factor = 1`).bind(response.id)
          .first<PasskeyRow & { status: string }>();
        if (!passkey || passkey.status !== 'active' || (challenge.named && challenge.userId !== passkey.userId)) {
          throw APIError.from('UNAUTHORIZED', PASSKEY_2FA_ERROR_CODES.VERIFICATION_FAILED);
        }
        const count = await securityDb.prepare('SELECT count(DISTINCT credentialID) AS n FROM passkey WHERE userId = ?').bind(passkey.userId).first<{ n: number }>();
        if (Number(count?.n ?? 0) < 2) throw APIError.from('UNAUTHORIZED', PASSKEY_2FA_ERROR_CODES.VERIFICATION_FAILED);
        const result = await verifyAuthenticationResponse({
          response, expectedChallenge: challenge.expectedChallenge, expectedOrigin: origins, expectedRPID: rpID,
          credential: { id: passkey.credentialID, publicKey: base64.decode(passkey.publicKey), counter: passkey.counter, transports: (passkey.transports?.split(',').filter(Boolean) ?? []) as AuthenticatorTransport[] },
          requireUserVerification: true,
        }).catch(() => null);
        if (!result?.verified) throw APIError.from('UNAUTHORIZED', PASSKEY_2FA_ERROR_CODES.VERIFICATION_FAILED);
        const updated = await securityDb.prepare(`UPDATE passkey SET counter = ? WHERE id = ? AND counter = ?
          AND EXISTS (SELECT 1 FROM user u JOIN user_security_preferences s ON s.user_id = u.id
            WHERE u.id = ? AND u.status = 'active' AND s.passkey_single_factor = 1)
          AND (SELECT count(DISTINCT credentialID) FROM passkey WHERE userId = ?) >= 2`)
          .bind(result.authenticationInfo.newCounter, passkey.id, passkey.counter, passkey.userId, passkey.userId).run();
        if (updated.meta.changes !== 1) throw APIError.from('UNAUTHORIZED', PASSKEY_2FA_ERROR_CODES.VERIFICATION_FAILED);
        if (binding && pendingOAuthId) {
          expireCookie(ctx, cookie);
          return binding.complete(ctx, passkey.userId, pendingOAuthId);
        }
        const user = await ctx.context.internalAdapter.findUserById(passkey.userId);
        if (!user) throw APIError.from('UNAUTHORIZED', PASSKEY_2FA_ERROR_CODES.INVALID_USER);
        const dontRememberMe = await ctx.getSignedCookie(ctx.context.authCookies.dontRememberToken.name, ctx.context.secret);
        const session = await ctx.context.internalAdapter.createSession(passkey.userId, Boolean(dontRememberMe));
        if (!session) throw APIError.from('INTERNAL_SERVER_ERROR', PASSKEY_2FA_ERROR_CODES.SESSION_FAILED);
        await setSessionCookie(ctx, { session, user });
        expireCookie(ctx, cookie);
        return ctx.json({ user });
      }),
  };
}

export function createPasskey2faPlugin(options: PasskeyPluginOptions, securityDb: D1Database): BetterAuthPlugin {
  const { rpID, origins, biliEnterpriseOrigin = null } = options;
  return {
    id: 'passkey-2fa',
    endpoints: {
      ...createPasskeyLoginEndpoints(options, securityDb),
      secondFactorStatus: createAuthEndpoint('/2fa/status', { method: 'GET' }, async (ctx) => {
        const pending = await resolvePending(ctx, securityDb, biliEnterpriseOrigin).catch((error: unknown) => {
          if (error instanceof APIError && error.status === 'UNAUTHORIZED') return null;
          throw error;
        });
        if (!pending) return ctx.json({ pending: false, methods: [] });
        return ctx.json({ pending: true, methods: pending.methods });
      }),
      totp2faVerify: createAuthEndpoint('/totp-2fa/verify', { method: 'POST' }, async (rawCtx) => {
        const ctx = rawCtx as unknown as Ctx;
        const code = (ctx.body as { code?: unknown } | undefined)?.code;
        const pending = await resolvePending(ctx, securityDb, biliEnterpriseOrigin);
        const { identifier, userId, expiresAt, pendingOAuthId, bili } = pending;
        await assertNotLocked(ctx, userId);
        if (!pending.methods.includes('totp')) throw APIError.from('UNAUTHORIZED', PASSKEY_2FA_ERROR_CODES.INVALID_CHALLENGE);
        const preference = await securityDb.prepare(`SELECT totp_secret_enc FROM user_security_preferences
          WHERE user_id = ? AND totp_enabled = 1`).bind(userId).first<{ totp_secret_enc: string | null }>();
        if (!preference?.totp_secret_enc) throw APIError.from('UNAUTHORIZED', PASSKEY_2FA_ERROR_CODES.INVALID_CHALLENGE);
        const attempt = await beginAttempt(ctx, identifier, expiresAt);
        const plaintext = await decryptTotpSecret(ctx.context.secret, userId, preference.totp_secret_enc);
        const matchedStep = await matchTotp(plaintext, code);
        if (matchedStep !== null) {
          const at = new Date().toISOString();
          const [advanced, consumed] = await securityDb.batch([
            securityDb.prepare(`UPDATE user_security_preferences SET totp_last_step = ?
              WHERE user_id = ? AND totp_enabled = 1 AND totp_secret_enc = ? AND COALESCE(totp_last_step, -1) < ?
                AND EXISTS (SELECT 1 FROM user WHERE id = ? AND status = 'active')
                AND EXISTS (SELECT 1 FROM verification WHERE id = ? AND expiresAt > ?)`)
              .bind(matchedStep, userId, preference.totp_secret_enc, matchedStep, userId, pending.id, at),
            securityDb.prepare('DELETE FROM verification WHERE id = ? AND changes() = 1').bind(pending.id),
          ]);
          if (advanced.meta.changes === 1 && consumed.meta.changes === 1) {
            return completeSecondFactor(ctx, securityDb, userId, identifier, biliEnterpriseOrigin, pendingOAuthId, bili);
          }
        }
        await recordFailure(securityDb, userId, expiresAt);
        await attempt.recordFailure();
        throw APIError.from('UNAUTHORIZED', PASSKEY_2FA_ERROR_CODES.TOTP_INVALID_CODE);
      }),
      // Final-step option generation for the pending challenge. The allow-list
      // is the user's registered passkeys (no username enumeration: the challenge
      // cookie already binds the user after a successful credential step). The
      // challenge is bound onto the SAME pending identifier (single-use, TTL
      // preserved); the attempts row created at the credential step is kept.
      passkey2faGenerateOptions: createAuthEndpoint('/passkey-2fa/generate-options', {
        method: 'GET',
        metadata: { openapi: { summary: 'Generate passkey 2FA authentication options for the pending challenge' } },
      }, async (rawCtx) => {
        const ctx = rawCtx as unknown as Ctx;
        const { id, identifier, userId, methods, requireUserVerification, pendingOAuthId, bili } = await resolvePending(ctx, securityDb, biliEnterpriseOrigin);
        await assertNotLocked(ctx, userId);
        if (!methods.includes('passkey')) throw APIError.from('UNAUTHORIZED', PASSKEY_2FA_ERROR_CODES.INVALID_CHALLENGE);
        const rows = await ctx.context.adapter.findMany({ model: 'passkey', where: [{ field: 'userId', value: userId }] }) as unknown as PasskeyRow[];
        if (!rows.length) throw APIError.from('UNAUTHORIZED', PASSKEY_2FA_ERROR_CODES.INVALID_CHALLENGE);
        let authenticationOptions;
        try {
          authenticationOptions = await generateAuthenticationOptions({
            rpID,
            userVerification: requireUserVerification ? 'required' : 'preferred',
            allowCredentials: rows.map((row) => ({
              id: row.credentialID,
              transports: (row.transports?.split(',').filter(Boolean) ?? []) as AuthenticatorTransport[],
            })),
          });
        } catch {
          throw APIError.from('INTERNAL_SERVER_ERROR', PASSKEY_2FA_ERROR_CODES.OPTIONS_FAILED);
        }
        // Replace the bare-id pending value with the challenge binding on the
        // same identifier/TTL; the signed cookie keeps pointing at it.
        const updated = await securityDb.prepare('UPDATE verification SET value = ?, updatedAt = ? WHERE id = ? AND identifier = ? AND expiresAt > ?')
          .bind(JSON.stringify({ userId, methods, requireUserVerification, pendingOAuthId, bili, expectedChallenge: authenticationOptions.challenge }), new Date().toISOString(), id, identifier, new Date().toISOString()).run();
        if (updated.meta.changes !== 1) throw APIError.from('UNAUTHORIZED', PASSKEY_2FA_ERROR_CODES.INVALID_CHALLENGE);
        return ctx.json(authenticationOptions, { status: 200 });
      }),
      // Final-step verification: consumeVerificationValue non-null gate →
      // single-writer counter update → official createSession + setSessionCookie.
      passkey2faVerify: createAuthEndpoint('/passkey-2fa/verify', {
        method: 'POST',
        metadata: { openapi: { summary: 'Verify the passkey 2FA assertion and establish the session' } },
      }, async (rawCtx) => {
        const ctx = rawCtx as unknown as Ctx;
        const response = (ctx.body as { response?: unknown } | undefined)?.response;
        if (!isAuthenticationResponse(response)) {
          throw APIError.from('BAD_REQUEST', PASSKEY_2FA_ERROR_CODES.VERIFICATION_FAILED);
        }
        const { identifier, userId, expiresAt, methods, requireUserVerification, pendingOAuthId, bili } = await resolvePending(ctx, securityDb, biliEnterpriseOrigin);
        await assertNotLocked(ctx, userId);
        if (!methods.includes('passkey')) throw APIError.from('UNAUTHORIZED', PASSKEY_2FA_ERROR_CODES.INVALID_CHALLENGE);
        const attempt = await beginAttempt(ctx, identifier, expiresAt);
        const challengeRecord = await ctx.context.internalAdapter.findVerificationValue(identifier);
        let expectedChallenge: string;
        try {
          if (!challengeRecord) throw new Error('missing challenge');
          const parsed = JSON.parse(challengeRecord.value) as { userId?: unknown; expectedChallenge?: unknown };
          if (parsed.userId !== userId || typeof parsed.expectedChallenge !== 'string') throw new Error('challenge binding mismatch');
          expectedChallenge = parsed.expectedChallenge;
        } catch {
          await attempt.restore();
          throw APIError.from('UNAUTHORIZED', PASSKEY_2FA_ERROR_CODES.INVALID_CHALLENGE);
        }
        const passkey = await ctx.context.adapter.findOne({ model: 'passkey', where: [{ field: 'credentialID', value: response.id }] }) as unknown as PasskeyRow | null;
        if (!passkey || passkey.userId !== userId) {
          await recordFailure(securityDb, userId, expiresAt);
          await attempt.recordFailure();
          throw APIError.from('UNAUTHORIZED', PASSKEY_2FA_ERROR_CODES.VERIFICATION_FAILED);
        }
        let newCounter: number;
        try {
          const result = await verifyAuthenticationResponse({
            response,
            expectedChallenge,
            expectedOrigin: origins,
            expectedRPID: rpID,
            credential: {
              id: passkey.credentialID,
              publicKey: base64.decode(passkey.publicKey),
              counter: passkey.counter,
              transports: (passkey.transports?.split(',').filter(Boolean) ?? []) as AuthenticatorTransport[],
            },
            requireUserVerification: Boolean(requireUserVerification),
          });
          if (!result.verified) throw new Error('not verified');
          newCounter = result.authenticationInfo.newCounter;
        } catch {
          await recordFailure(securityDb, userId, expiresAt);
          await attempt.recordFailure();
          throw APIError.from('UNAUTHORIZED', PASSKEY_2FA_ERROR_CODES.VERIFICATION_FAILED);
        }
        // Single-use gate: only the consumer that wins the verification row may
        // create the session. A replayed assertion finds no row and is rejected.
        const consumed = await ctx.context.internalAdapter.consumeVerificationValue(identifier);
        if (!consumed) {
          expireCookie(ctx, ctx.context.createAuthCookie(PASSKEY_2FA_COOKIE_NAME));
          throw APIError.from('UNAUTHORIZED', PASSKEY_2FA_ERROR_CODES.INVALID_CHALLENGE);
        }
        const updated = await securityDb.prepare(`UPDATE passkey SET counter = ? WHERE id = ? AND counter = ?
          AND EXISTS (SELECT 1 FROM user WHERE id = ? AND status = 'active')`).bind(newCounter, passkey.id, passkey.counter, userId).run();
        if (updated.meta.changes !== 1) throw APIError.from('UNAUTHORIZED', PASSKEY_2FA_ERROR_CODES.VERIFICATION_FAILED);
        return completeSecondFactor(ctx, securityDb, userId, identifier, biliEnterpriseOrigin, pendingOAuthId, bili);
      }),
      passkey2faCancel: createAuthEndpoint('/passkey-2fa/cancel', {
        method: 'POST',
        metadata: { openapi: { summary: 'Cancel a pending passkey second-factor challenge' } },
      }, async (rawCtx) => {
        const ctx = rawCtx as unknown as Ctx;
        const cookie = ctx.context.createAuthCookie(PASSKEY_2FA_COOKIE_NAME);
        const identifier = await ctx.getSignedCookie(cookie.name, ctx.context.secret).catch(() => null);
        if (identifier && identifier.startsWith(PASSKEY_2FA_VERIFICATION_PREFIX)) {
          await ctx.context.internalAdapter.deleteVerificationByIdentifier(identifier);
          await ctx.context.internalAdapter.deleteVerificationByIdentifier(attemptsIdentifier(identifier));
        }
        expireCookie(ctx, cookie);
        return ctx.json({ cancelled: true }, { status: 200 });
      }),
    },
    hooks: {
      before: [{
        matcher: (context) => PASSWORDLESS_BLOCKED_PATHS.has(context.path ?? ''),
        handler: createAuthMiddleware(async () => governanceJson(403, {
          code: PASSKEY_PASSWORDLESS_DISABLED,
          message: 'This Passkey sign-in endpoint is disabled.',
          detailCode: PASSKEY_PASSWORDLESS_DISABLED,
        })),
      }],
      after: [{
        // Credential AND social/callback sign-in paths (the official two-factor
        // plugin covers only username/email/phone; R8 extends to social/callback).
        matcher: (context) => {
          const path = context.path ?? '';
          return path === '/sign-in/username' || path === '/sign-in/email' || path === '/sign-in/social' || path.startsWith('/callback/');
        },
        handler: createAuthMiddleware(async (rawCtx) => {
          const ctx = rawCtx as unknown as Ctx;
          const data = ctx.context.newSession;
          if (!data) return;
          const revoke = async () => {
            deleteSessionCookie(ctx, true);
            await ctx.context.internalAdapter.deleteSession(data.session.token);
            ctx.context.setNewSession(null);
          };
          const isCallback = (ctx.path ?? '').startsWith('/callback/');
          const challengeOrigin = options.challengeOrigin ?? new URL(ctx.context.baseURL).origin;
          const user = await securityDb.prepare('SELECT status FROM user WHERE id = ?').bind(data.user.id).first<{ status: string }>().catch(async (error: unknown) => {
            await revoke();
            throw error;
          });
          if (user?.status !== 'active') {
            await revoke();
            if (isCallback) return ctx.redirect(`${challengeOrigin}/login`);
            return governanceJson(403, { code: 'account_unavailable', message: 'Account is not active.', detailCode: 'account_unavailable' });
          }
          let bili: BiliLoginBinding | undefined;
          if (isCallback && ctx.params?.id === 'bilibili') {
            try {
              const binding = readBiliEnterpriseBinding((await getOAuthState())?.serverContext?.bili);
              const account = await securityDb.prepare("SELECT accountId FROM account WHERE providerId = 'bilibili' AND userId = ?")
                .bind(data.user.id).first<{ accountId: string }>();
              const uid = biliNumericId(account?.accountId);
              if (!binding || !uid) throw APIError.from('UNAUTHORIZED', PASSKEY_2FA_ERROR_CODES.INVALID_CHALLENGE);
              bili = { ...binding, uid };
              await requireBiliSecondFactor(securityDb, data.user.id, bili, biliEnterpriseOrigin);
              await assertNotLocked(ctx, data.user.id);
            } catch {
              await revoke();
              return ctx.redirect(`${challengeOrigin}/login?error=provider_mode_conflict`);
            }
          }
          const { methods, requireUserVerification } = await availableMethods(securityDb, data.user.id).catch(async (error: unknown) => {
            await revoke();
            throw error;
          });
          if (!methods.length) return;
          await revoke();
          await issueSecondFactor(ctx, data.user.id, { methods, requireUserVerification }, undefined, bili);
          // Review #5: /callback/:id is a browser top-level navigation — answer a
          // 302 to the passport challenge view (the pending cookie rides the
          // response headers merged by better-call toResponse; the page detects
          // the pending row server-side and opens the passkey view). Fetch-driven
          // credential sign-in keeps the 200 pending JSON contract.
          if (isCallback) {
            // Better Auth can return a redirect as an APIError with accumulated headers.
            const returned = rawCtx.context.returned;
            const rawLocation = returned instanceof Response ? returned.headers.get('Location') : rawCtx.context.responseHeaders?.get('Location') ?? null;
            const validatedNext = validateNext(rawLocation, options.origins);
            return ctx.redirect(validatedNext === '/' ? `${challengeOrigin}/` : `${challengeOrigin}/?next=${encodeURIComponent(validatedNext)}`);
          }
          return ctx.json({ twoFactorRedirect: true, passkeyRequired: methods.includes('passkey'), methods }, { status: 200 });
        }),
      }],
    },
    // Official plugin rate-limit idiom (two-factor parity): 3 requests / 10s on
    // the final-step surface. Active whenever the engine limiter is enabled
    // (production governance assembly); the controlled D1 ledger remains the
    // frozen-envelope authority for the credential paths.
    rateLimit: [{ pathMatcher: (path) => path.startsWith('/passkey-2fa/') || path.startsWith('/totp-2fa/') || path.startsWith('/passkey-login/'), window: 10, max: 3 }],
    $ERROR_CODES: PASSKEY_2FA_ERROR_CODES,
  };
}
