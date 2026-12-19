// EMAIL_VERIFICATION_FREEZE §2: registration becomes verify-then-create. The
// engine before-hook (identity-better-auth.ts) short-circuits /sign-up/email
// AFTER every frozen governance check (registration_closed / synthetic guard /
// display name / signup-ip ledger) and calls interceptSignUpEmailVerification:
// a pending registration row + a 6-digit code emailed to the address, ZERO
// account/session rows until /email-register/verify consumes the code. The
// password is never persisted in the pending state — the client resubmits it at
// verify time. Pending/attempts/lock rows ride the core verification table
// (passkey-2fa idiom); the signed email_register cookie carries the identifier.
import { createHmac, timingSafeEqual } from 'node:crypto';
import { defineErrorCodes } from 'better-auth';
import { createAuthEndpoint, APIError } from 'better-auth/api';
import { generateRandomString } from 'better-auth/crypto';
import { expireCookie, setSessionCookie } from 'better-auth/cookies';
import type { BetterAuthPlugin, GenericEndpointContext } from 'better-auth';
import { isRealEmailAddress } from '@lwcc/contracts/identity-email-v2';
import { ApiFailure } from '@lwcc/edge-core/errors';
import type { ContentSafetyPort } from '@lwcc/edge-core/core-ports';
import { profileSafetyRejection } from './identity-content-safety.ts';
import { enforceRateLimit, consumeRateLimit, rateLimitClientIp } from './identity-rate-limit.ts';
import { isPlaceholderInvalidEmail } from './identity-better-auth.ts';
import { USERNAME_PLUGIN_CONFIG } from './passport-plugins.ts';
import type { EmailDeliveryPort } from './email-delivery.ts';
import { verificationCodeEmail } from './email-delivery.ts';
import { passportTosAcceptance, readActivePassportTos, recordUserTosConsentStatement, TOS_CONSENT_REQUIRED,
  type PassportTosAcceptance } from './passport-tos.ts';

export const EMAIL_REGISTER_COOKIE_NAME = 'email_register';
export const EMAIL_REGISTER_VERIFICATION_PREFIX = 'email-register-';
export const EMAIL_CODE_TTL_SECONDS = 600;
export const EMAIL_REGISTER_MAX_ATTEMPTS = 5;
export const EMAIL_REGISTER_LOCKOUT_THRESHOLD = 10;
export const EMAIL_REGISTER_LOCKOUT_SECONDS = 900;
export const EMAIL_RESEND_INTERVAL_SECONDS = 60;

export const EMAIL_FLOW_ERRORS = defineErrorCodes({
  INVALID_COOKIE: 'Invalid or expired registration challenge cookie',
  REGISTRATION_PENDING_EXPIRED: 'Registration challenge expired; start again',
  INVALID_CODE: 'Invalid verification code',
  TOO_MANY_ATTEMPTS: 'Too many failed attempts; request a new code',
  ACCOUNT_LOCKED: 'Temporarily locked after too many failed verifications',
  INVALID_PASSWORD: 'Password must be 12-128 characters',
  USERNAME_IS_ALREADY_TAKEN: 'Username is already taken',
  USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL: 'User already exists. Use another email.',
  FAILED_TO_CREATE_USER: 'Failed to create the account',
  FAILED_TO_CREATE_SESSION: 'Failed to create the session',
});

export interface EmailVerificationOptions {
  delivery: EmailDeliveryPort;
  db: D1Database;
  secret: string;
  contentSafety?: ContentSafetyPort;
  now?: () => number;
  rateLimitsEnabled?: boolean;
  registrationEnabled?: boolean;
  // The engine cookie scheme fact (worker governance): the pending cookie name
  // must match createAuthCookie's prefix choice, which follows the configured
  // secureCookies, not the arriving request's URL scheme.
  secureCookies?: boolean;
}

type Ctx = GenericEndpointContext;

function governanceJson(status: number, error: Record<string, unknown>, headers?: Record<string, string>): Response {
  return new Response(JSON.stringify({ error: { ...error, requestId: crypto.randomUUID() } }), {
    status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers },
  });
}

function codeHash(secret: string, code: string): string {
  return createHmac('sha256', secret).update(code).digest('hex');
}

function generateCode(): string {
  // Six uniform digits from crypto randomness (rejection-free modulo bias is
  // irrelevant at 10^6 vs 2^32; still use rejection sampling for honesty).
  const bytes = new Uint32Array(1);
  let value: number;
  do { crypto.getRandomValues(bytes); value = bytes[0]; } while (value >= 4_294_000_000);
  return String(value % 1_000_000).padStart(6, '0');
}

function safeEqualHex(left: string, right: string): boolean {
  const a = Buffer.from(left, 'utf8'), b = Buffer.from(right, 'utf8');
  return a.length === b.length && timingSafeEqual(a, b);
}

const attemptsIdentifier = (identifier: string) => `${EMAIL_REGISTER_VERIFICATION_PREFIX}attempts-${identifier}`;
const lockIdentifier = (email: string) => `${EMAIL_REGISTER_VERIFICATION_PREFIX}lock-${email}`;
const failureIdentifier = (email: string) => `${EMAIL_REGISTER_VERIFICATION_PREFIX}failures-${email}`;

interface PendingRegistration {
  username: string;
  displayUsername: string;
  name: string;
  email: string;
  codeHash: string;
  tosAcceptance?: PassportTosAcceptance;
}

function normalizeUsername(value: string): string {
  return USERNAME_PLUGIN_CONFIG.usernameNormalization(value);
}

function validUsername(value: string): boolean {
  const normalized = normalizeUsername(value);
  return normalized.length >= USERNAME_PLUGIN_CONFIG.minUsernameLength
    && normalized.length <= USERNAME_PLUGIN_CONFIG.maxUsernameLength
    && USERNAME_PLUGIN_CONFIG.usernameValidator(normalized);
}

// ---- interception (called from the engine before-hook after frozen governance) -------------

export async function interceptSignUpEmailVerification(
  shaped: { body?: Record<string, unknown>; request: Request },
  options: EmailVerificationOptions,
): Promise<Response> {
  const now = (options.now ?? Date.now)();
  const body = shaped.body ?? {};
  const tos = await readActivePassportTos(options.db);
  if (tos && body.tosAccepted !== true) return governanceJson(400, TOS_CONSENT_REQUIRED);
  const username = typeof body.username === 'string' ? body.username : '';
  const name = typeof body.name === 'string' ? body.name : '';
  const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
  const password = typeof body.password === 'string' ? body.password : '';
  if (!validUsername(username)) {
    return governanceJson(400, { code: 'INVALID_USERNAME', message: 'Username is invalid.', detailCode: 'INVALID_USERNAME' });
  }
  if (!isRealEmailAddress(email) || isPlaceholderInvalidEmail(email)) {
    return governanceJson(400, { code: 'INVALID_EMAIL', message: 'Email is invalid.', detailCode: 'INVALID_EMAIL' });
  }
  if (password.length < 12 || password.length > 128) {
    return governanceJson(400, { code: 'INVALID_PASSWORD', message: 'Password must be 12-128 characters.', detailCode: 'INVALID_PASSWORD' });
  }
  if (!options.delivery.ready) {
    return governanceJson(503, { code: 'service_unavailable', message: 'Email delivery is not ready.', detailCode: 'email_delivery_not_ready' });
  }
  // Occupancy checks (race re-checked at verify). Synthetic placeholder emails
  // never collide with real addresses (the shape guard above rejects the domain).
  const takenUsername = await options.db.prepare('SELECT id FROM user WHERE username = ?').bind(normalizeUsername(username)).first();
  if (takenUsername) {
    return governanceJson(422, { code: 'USERNAME_IS_ALREADY_TAKEN', message: 'Username is already taken.', detailCode: 'USERNAME_IS_ALREADY_TAKEN' });
  }
  const takenEmail = await options.db.prepare('SELECT id FROM user WHERE email = ?').bind(email).first();
  if (takenEmail) {
    return governanceJson(422, { code: 'USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL', message: 'User already exists. Use another email.', detailCode: 'USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL' });
  }
  if (options.rateLimitsEnabled) {
    const ip = rateLimitClientIp(shaped.request);
    try {
      await enforceRateLimit(options.db, { kind: 'email-send-ip', subject: ip, limit: 12, now });
      await enforceRateLimit(options.db, { kind: 'email-send-target', subject: email, limit: 3, now });
    } catch (error) {
      if (error instanceof ApiFailure && error.code === 'quota_exceeded') {
        return governanceJson(429, { code: 'quota_exceeded', message: 'The current quota is exhausted.' }, { 'Retry-After': '900' });
      }
      throw error;
    }
  }
  const lock = await options.db.prepare('SELECT value FROM verification WHERE identifier = ?').bind(lockIdentifier(email)).first<{ value: string }>();
  if (lock && Number(lock.value) > now) {
    return governanceJson(429, { code: 'ACCOUNT_LOCKED', message: 'Too many failed attempts; try again later.', detailCode: 'ACCOUNT_LOCKED' });
  }
  const identifier = `${EMAIL_REGISTER_VERIFICATION_PREFIX}${generateRandomString(20)}`;
  const expiresAt = new Date(now + EMAIL_CODE_TTL_SECONDS * 1000);
  const code = generateCode();
  const pending: PendingRegistration = {
    username: normalizeUsername(username),
    displayUsername: username.trim(),
    name: name.trim().normalize('NFC'),
    email,
    codeHash: codeHash(options.secret, code),
    ...(tos ? { tosAcceptance: passportTosAcceptance(tos, shaped.request, options.secret, now) } : {}),
  };
  const rejection = await profileSafetyRejection(options.contentSafety, 'email_registration', identifier, pending.name);
  if (rejection) return rejection;
  const createdAt = new Date(now).toISOString();
  await options.db.batch([
    options.db.prepare('INSERT INTO verification (id, identifier, value, expiresAt, createdAt, updatedAt) VALUES (?, ?, ?, ?, ?, ?)')
      .bind(crypto.randomUUID(), identifier, JSON.stringify(pending), expiresAt.toISOString(), createdAt, createdAt),
    options.db.prepare('INSERT INTO verification (id, identifier, value, expiresAt, createdAt, updatedAt) VALUES (?, ?, ?, ?, ?, ?)')
      .bind(crypto.randomUUID(), attemptsIdentifier(identifier), '0', expiresAt.toISOString(), createdAt, createdAt),
  ]);
  const message = verificationCodeEmail({ purpose: 'register', code, minutes: EMAIL_CODE_TTL_SECONDS / 60 });
  const outcome = await options.delivery.send({ ...message, to: email });
  if (!outcome.ok) {
    // Roll the pending rows back so a failed send never leaves a live challenge.
    await options.db.batch([
      options.db.prepare('DELETE FROM verification WHERE identifier = ?').bind(identifier),
      options.db.prepare('DELETE FROM verification WHERE identifier = ?').bind(attemptsIdentifier(identifier)),
    ]);
    const status = outcome.code === 'quota_exceeded' ? 429 : 503;
    return governanceJson(status, { code: outcome.code === 'quota_exceeded' ? 'quota_exceeded' : 'service_unavailable', message: 'Email delivery failed.', detailCode: outcome.code },
      outcome.code === 'quota_exceeded' ? { 'Retry-After': '900' } : undefined);
  }
  const response = new Response(JSON.stringify({ emailVerificationPending: true, expiresAt: expiresAt.getTime() }), {
    status: 200, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
  });
  // Signed cookie (better-call HMAC parity with passkey-2fa readPendingIdentifier).
  const signature = createHmac('sha256', options.secret).update(identifier).digest('base64');
  const secure = options.secureCookies ?? new URL(shaped.request.url).protocol === 'https:';
  const cookieName = `${secure ? '__Secure-' : ''}better-auth.${EMAIL_REGISTER_COOKIE_NAME}`;
  response.headers.append('Set-Cookie', `${cookieName}=${encodeURIComponent(`${identifier}.${signature}`)}; Path=/; Max-Age=${EMAIL_CODE_TTL_SECONDS}; HttpOnly; SameSite=Lax${secure ? '; Secure' : ''}`);
  return response;
}

// ---- pending resolution shared by verify/resend --------------------------------------------

async function readSignedIdentifier(ctx: Ctx, cookieName: string, secret: string): Promise<string | null> {
  const cookie = ctx.context.createAuthCookie(cookieName);
  const value = await ctx.getSignedCookie(cookie.name, secret);
  return typeof value === 'string' ? value : null;
}

interface ResolvedPending {
  identifier: string;
  pending: PendingRegistration;
  expiresAt: Date;
}

async function resolvePending(ctx: Ctx, options: EmailVerificationOptions): Promise<ResolvedPending> {
  const identifier = await readSignedIdentifier(ctx, EMAIL_REGISTER_COOKIE_NAME, options.secret);
  if (!identifier || !identifier.startsWith(EMAIL_REGISTER_VERIFICATION_PREFIX)) {
    throw APIError.from('UNAUTHORIZED', EMAIL_FLOW_ERRORS.INVALID_COOKIE);
  }
  const record = await ctx.context.internalAdapter.findVerificationValue(identifier);
  if (!record) throw APIError.from('UNAUTHORIZED', EMAIL_FLOW_ERRORS.REGISTRATION_PENDING_EXPIRED);
  let pending: PendingRegistration;
  try { pending = JSON.parse(record.value) as PendingRegistration; } catch {
    throw APIError.from('UNAUTHORIZED', EMAIL_FLOW_ERRORS.INVALID_COOKIE);
  }
  if (typeof pending.email !== 'string' || typeof pending.codeHash !== 'string' || typeof pending.username !== 'string') {
    throw APIError.from('UNAUTHORIZED', EMAIL_FLOW_ERRORS.INVALID_COOKIE);
  }
  return { identifier, pending, expiresAt: record.expiresAt };
}

async function assertNotLocked(ctx: Ctx, email: string): Promise<void> {
  const lock = await ctx.context.internalAdapter.findVerificationValue(lockIdentifier(email));
  if (lock && Number(lock.value) > Date.now()) {
    throw APIError.from('TOO_MANY_REQUESTS', EMAIL_FLOW_ERRORS.ACCOUNT_LOCKED);
  }
}

async function recordFailure(ctx: Ctx, email: string, expiresAt: Date): Promise<void> {
  const identifier = failureIdentifier(email);
  const prior = await ctx.context.internalAdapter.consumeVerificationValue(identifier).catch(() => null);
  const parsed = prior ? Number(prior.value) : 0;
  const count = (Number.isInteger(parsed) && parsed >= 0 ? parsed : 0) + 1;
  const windowEnd = prior?.expiresAt ?? expiresAt;
  await ctx.context.internalAdapter.createVerificationValue({ value: `${count}`, identifier, expiresAt: windowEnd }).catch(() => {});
  if (count >= EMAIL_REGISTER_LOCKOUT_THRESHOLD) {
    await ctx.context.internalAdapter.createVerificationValue({
      value: `${Date.now() + EMAIL_REGISTER_LOCKOUT_SECONDS * 1000}`,
      identifier: lockIdentifier(email),
      expiresAt: new Date(Date.now() + EMAIL_REGISTER_LOCKOUT_SECONDS * 1000),
    }).catch(() => {});
  }
}

async function beginAttempt(ctx: Ctx, identifier: string, expiresAt: Date): Promise<{ recordFailure: () => Promise<void>; restore: () => Promise<void> }> {
  const attemptId = attemptsIdentifier(identifier);
  const consumed = await ctx.context.internalAdapter.consumeVerificationValue(attemptId).catch(() => null);
  if (!consumed) throw APIError.from('UNAUTHORIZED', EMAIL_FLOW_ERRORS.INVALID_COOKIE);
  const parsed = Number(consumed.value);
  const attempts = Number.isInteger(parsed) && parsed >= 0 ? parsed : EMAIL_REGISTER_MAX_ATTEMPTS;
  if (attempts >= EMAIL_REGISTER_MAX_ATTEMPTS) {
    await ctx.context.internalAdapter.consumeVerificationValue(identifier).catch(() => {});
    throw APIError.from('BAD_REQUEST', EMAIL_FLOW_ERRORS.TOO_MANY_ATTEMPTS);
  }
  const rearm = async (count: number): Promise<void> => {
    await ctx.context.internalAdapter.createVerificationValue({ value: `${count}`, identifier: attemptId, expiresAt }).catch(() => {});
  };
  return { recordFailure: () => rearm(attempts + 1), restore: () => rearm(attempts) };
}

// ---- plugin: verify + resend ---------------------------------------------------------------

export function createPassportEmailPlugin(options: EmailVerificationOptions): BetterAuthPlugin {
  const now = () => (options.now ?? Date.now)();
  return {
    id: 'email-verification',
    endpoints: {
      emailRegisterVerify: createAuthEndpoint('/email-register/verify', {
        method: 'POST',
        metadata: { openapi: { summary: 'Verify the registration email code and create the account' } },
      }, async (rawCtx) => {
        const ctx = rawCtx as unknown as Ctx;
        if (options.registrationEnabled === false) {
          return governanceJson(403, { code: 'registration_closed', message: 'Registration is closed.', detailCode: 'registration_closed' });
        }
        const body = (ctx.body ?? {}) as { code?: unknown; password?: unknown };
        const code = typeof body.code === 'string' ? body.code : '';
        const password = typeof body.password === 'string' ? body.password : '';
        if (!/^[0-9]{6}$/.test(code)) throw APIError.from('BAD_REQUEST', EMAIL_FLOW_ERRORS.INVALID_CODE);
        if (password.length < 12 || password.length > 128) throw APIError.from('BAD_REQUEST', EMAIL_FLOW_ERRORS.INVALID_PASSWORD);
        const { identifier, pending, expiresAt } = await resolvePending(ctx, options);
        // A challenge issued before ToS was enabled cannot establish consent.
        if (!pending.tosAcceptance && await readActivePassportTos(options.db)) return governanceJson(400, TOS_CONSENT_REQUIRED);
        await assertNotLocked(ctx, pending.email);
        const attempt = await beginAttempt(ctx, identifier, expiresAt);
        if (!safeEqualHex(codeHash(options.secret, code), pending.codeHash)) {
          await attempt.recordFailure();
          await recordFailure(ctx, pending.email, expiresAt);
          throw APIError.from('BAD_REQUEST', EMAIL_FLOW_ERRORS.INVALID_CODE);
        }
        const rejection = await profileSafetyRejection(options.contentSafety, 'email_registration', identifier, pending.name);
        if (rejection) {
          await attempt.restore();
          return rejection;
        }
        // Race re-check: occupancy may have changed since the code was sent.
        const takenUsername = await ctx.context.adapter.findOne({ model: 'user', where: [{ field: 'username', value: pending.username }] });
        if (takenUsername) {
          await ctx.context.internalAdapter.consumeVerificationValue(identifier).catch(() => {});
          throw APIError.from('UNPROCESSABLE_ENTITY', EMAIL_FLOW_ERRORS.USERNAME_IS_ALREADY_TAKEN);
        }
        const takenEmail = await ctx.context.internalAdapter.findUserByEmail(pending.email);
        if (takenEmail) {
          await ctx.context.internalAdapter.consumeVerificationValue(identifier).catch(() => {});
          throw APIError.from('UNPROCESSABLE_ENTITY', EMAIL_FLOW_ERRORS.USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL);
        }
        // Single-use gate: only the consumer that wins the pending row creates
        // the account (passkey-2fa verify idiom).
        const consumed = await ctx.context.internalAdapter.consumeVerificationValue(identifier);
        if (!consumed) throw APIError.from('UNAUTHORIZED', EMAIL_FLOW_ERRORS.REGISTRATION_PENDING_EXPIRED);
        const hash = await ctx.context.password.hash(password);
        const createdUser = await ctx.context.internalAdapter.createUser({
          email: pending.email,
          name: pending.name,
          username: pending.username,
          displayUsername: pending.displayUsername,
          emailVerified: true,
        } as Parameters<typeof ctx.context.internalAdapter.createUser>[0], { method: 'email-password' });
        if (!createdUser) throw APIError.from('BAD_REQUEST', EMAIL_FLOW_ERRORS.FAILED_TO_CREATE_USER);
        if (pending.tosAcceptance) {
          await recordUserTosConsentStatement(options.db, { ...pending.tosAcceptance, userId: createdUser.id, channel: 'email_register' }).run();
        }
        await ctx.context.internalAdapter.linkAccount({
          userId: createdUser.id, providerId: 'credential', accountId: createdUser.id, password: hash,
        });
        const session = await ctx.context.internalAdapter.createSession(createdUser.id, false);
        if (!session) throw APIError.from('BAD_REQUEST', EMAIL_FLOW_ERRORS.FAILED_TO_CREATE_SESSION);
        await setSessionCookie(ctx, { session, user: createdUser });
        await ctx.context.internalAdapter.deleteVerificationByIdentifier(attemptsIdentifier(identifier)).catch(() => {});
        await ctx.context.internalAdapter.deleteVerificationByIdentifier(failureIdentifier(pending.email)).catch(() => {});
        const cookie = ctx.context.createAuthCookie(EMAIL_REGISTER_COOKIE_NAME);
        expireCookie(ctx, cookie);
        // The authentication port strips the token field from engine JSON; the
        // signed session cookie is the only token carrier (BA4-P2-A2).
        return ctx.json({ token: session.token, user: createdUser }, { status: 200 });
      }),
      emailRegisterResend: createAuthEndpoint('/email-register/resend', {
        method: 'POST',
        metadata: { openapi: { summary: 'Resend the registration email code' } },
      }, async (rawCtx) => {
        const ctx = rawCtx as unknown as Ctx;
        if (options.registrationEnabled === false) {
          return governanceJson(403, { code: 'registration_closed', message: 'Registration is closed.', detailCode: 'registration_closed' });
        }
        if (!options.delivery.ready) {
          return governanceJson(503, { code: 'service_unavailable', message: 'Email delivery is not ready.', detailCode: 'email_delivery_not_ready' });
        }
        const { identifier, pending, expiresAt } = await resolvePending(ctx, options);
        await assertNotLocked(ctx, pending.email);
        if (expiresAt.getTime() <= now()) throw APIError.from('UNAUTHORIZED', EMAIL_FLOW_ERRORS.REGISTRATION_PENDING_EXPIRED);
        if (options.rateLimitsEnabled) {
          const admitted = await consumeRateLimit(options.db, {
            kind: 'email-register-resend', subject: identifier, limit: 1, now: now(), windowMs: EMAIL_RESEND_INTERVAL_SECONDS * 1000,
          });
          if (!admitted) {
            return governanceJson(429, { code: 'quota_exceeded', message: 'The current quota is exhausted.' }, { 'Retry-After': String(EMAIL_RESEND_INTERVAL_SECONDS) });
          }
        }
        const code = generateCode();
        const message = verificationCodeEmail({ purpose: 'register', code, minutes: Math.max(1, Math.ceil((expiresAt.getTime() - now()) / 60000)) });
        // F8: deliver the new code BEFORE swapping the pending codeHash, so a
        // failed send leaves the previous code usable (no stuck challenge).
        const outcome = await options.delivery.send({ ...message, to: pending.email });
        if (!outcome.ok) {
          const status = outcome.code === 'quota_exceeded' ? 429 : 503;
          return governanceJson(status, { code: outcome.code === 'quota_exceeded' ? 'quota_exceeded' : 'service_unavailable', message: 'Email delivery failed.', detailCode: outcome.code },
            outcome.code === 'quota_exceeded' ? { 'Retry-After': '900' } : undefined);
        }
        const nextPending: PendingRegistration = { ...pending, codeHash: codeHash(options.secret, code) };
        await ctx.context.internalAdapter.consumeVerificationValue(identifier);
        await ctx.context.internalAdapter.createVerificationValue({ value: JSON.stringify(nextPending), identifier, expiresAt });
        return ctx.json({ ok: true, expiresAt: expiresAt.getTime() }, { status: 200 });
      }),
    },
    // Official plugin rate-limit idiom (passkey-2fa parity): the final-step
    // surface keeps a tight engine backstop; the D1 ledger governs the send.
    rateLimit: [{ pathMatcher: (path) => path.startsWith('/email-register/'), window: 10, max: 3 }],
  };
}
