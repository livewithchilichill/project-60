// BA4-P2: Better Auth configuration and the official structured storage layer stay
// behind the Worker authentication port. The session-token digest invariant is
// carried by the official kysely adapter's model/field transform hooks
// (customTransformInput/Output on the adapter config) — no Better Auth SQL text is
// scanned or rewritten. Storage contract (BA4_PASSPORT_STORAGE_CARD.md P2-A1):
// D1 session.token holds only the digest of the issued token; the raw token flows
// only in-process and through the signed cookie channel.
import { createHash, randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { betterAuth } from 'better-auth';
import { createKyselyAdapter, kyselyAdapter } from '@better-auth/kysely-adapter';
import { addOAuthServerContext, createAuthMiddleware, getOAuthState, getSessionFromCtx, APIError } from 'better-auth/api';
import { createPlaceholderEmail } from '@better-auth/core/utils/email';
import { defineRequestState } from '@better-auth/core/context';
import { ApiFailure } from '@lwcc/edge-core/errors';
import type { ContentSafetyPort } from '@lwcc/edge-core/core-ports';
import { profileSafetyRejection } from './identity-content-safety.ts';
import { enforceRateLimit, rateLimitClientIp } from './identity-rate-limit.ts';
import { activePassportPlugins, buildPassportPluginContext, USERNAME_PLUGIN_CONFIG, type PassportPluginContext } from './passport-plugins.ts';
import { interceptSignUpEmailVerification } from './passport-email.ts';
import { passportTosAcceptance, readActivePassportTos, recordUserTosConsentStatement, TOS_CONSENT_REQUIRED,
  type PassportTosAcceptance } from './passport-tos.ts';
import { passwordResetEmail } from './email-delivery.ts';
import type { IdentityAuthentication, IdentityRuntimeOptions, VerifiedSessionFacts } from './identity-runtime.ts';
import { biliAuthBridgeReady } from './identity-runtime.ts';
import { readBiliEnterpriseBinding, readPassportBiliConfig, type BiliLoginProof } from './passport-bili-config.ts';

export const SESSION_COOKIE_NAME = 'better-auth.session_token';
export const SECURE_SESSION_COOKIE_NAME = `__Secure-${SESSION_COOKIE_NAME}`;
// The engine and the local OAuth fixture must use the same lifetime.
export const SESSION_EXPIRES_IN_SECONDS = 7 * 24 * 60 * 60;
export const MIGRATION_NAMESPACE = 'lwcc-s6-migration';

// Keep byte continuity with server/security.mjs.
const SCRYPT_COST = 32768;
const SCRYPT_OPTIONS = { N: SCRYPT_COST, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

function bytesToHex(bytes: Uint8Array): string {
  let hex = '';
  for (const byte of bytes) hex += byte.toString(16).padStart(2, '0');
  return hex;
}

function hexToBytes(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let index = 0; index < bytes.length; index++) bytes[index] = Number.parseInt(hex.slice(index * 2, index * 2 + 2), 16);
  return bytes;
}

function scryptAsync(password: string, salt: string): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    scrypt(password, salt, 64, SCRYPT_OPTIONS, (error, derived) => {
      if (error) reject(error); else resolve(derived);
    });
  });
}

export async function verifyLegacyPassword({ hash, password }: { hash: unknown; password: unknown }): Promise<boolean> {
  if (typeof password !== 'string' || password.length > 128 || typeof hash !== 'string') return false;
  const [algorithm, cost, r, p, salt, digest, extra] = hash.split('$');
  if (algorithm !== 'scrypt' || cost !== String(SCRYPT_COST) || r !== '8' || p !== '1'
    || !/^[a-f0-9]{32}$/.test(salt ?? '') || !/^[a-f0-9]{128}$/.test(digest ?? '') || extra !== undefined) return false;
  const actual = await scryptAsync(password, salt);
  const expected = hexToBytes(digest);
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

export async function hashLegacyPassword(password: string): Promise<string> {
  const salt = bytesToHex(randomBytes(16));
  const digest = await scryptAsync(password, salt);
  return `scrypt$${SCRYPT_COST}$8$1$${salt}$${bytesToHex(digest)}`;
}

export function syntheticEmailFor(userId: string, namespace = MIGRATION_NAMESPACE): string {
  return createPlaceholderEmail({ identifier: userId, namespace });
}

export function isPlaceholderInvalidEmail(email: unknown): boolean {
  if (typeof email !== 'string') return false;
  const domain = email.toLowerCase().split('@')[1];
  return domain === 'placeholder.invalid' || (domain ?? '').endsWith('.placeholder.invalid');
}

const SYNTHETIC_GUARD_PATHS = new Set(['/sign-in/email', '/request-password-reset', '/sign-up/email']);
export const SYNTHETIC_EMAIL_REJECTION = 'SYNTHETIC_EMAIL_NOT_USABLE';

export function digestSessionToken(value: string): string {
  return createHash('sha256').update(value).digest('hex');
}

export function isSessionTokenDigest(value: unknown): value is string {
  return typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
}

// A short-circuit Response preserves the frozen governance error envelopes.
function governanceJson(status: number, error: Record<string, unknown>, headers?: Record<string, string>): Response {
  return new Response(JSON.stringify({ error: { ...error, requestId: crypto.randomUUID() } }), {
    status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers },
  });
}

// server/security.mjs display-name parity: trim + NFC, length 2-48, no Cc/Cf.
export function validRegistrationDisplayName(value: unknown): boolean {
  if (typeof value !== 'string') return false;
  const normalized = value.trim().normalize('NFC');
  return normalized.length >= 2 && normalized.length <= 48 && !/[\p{Cc}\p{Cf}\uD800-\uDFFF]/u.test(value);
}

const IP_GOVERNED_PATHS = new Set(['/sign-up/email', '/sign-in/email', '/sign-in/username', '/change-password']);
const INVALID_PASSWORD_SIGN_IN = { code: 'INVALID_USERNAME_OR_PASSWORD', message: 'Invalid username or password' };

// ---- official structured digest storage (BA4-P2-A1) ---------------------------------------

interface SessionTokenTransformProps {
  data: unknown;
  field: string;
  model: string;
  action: string;
}

// In-flight raw tokens of freshly created sessions. The official factory applies
// transformOutput to the created row, so restoring the raw token on the create
// result keeps the cookie payload (raw) separate from the stored digest — the R2
// defect (signed cookie payload === stored digest) is fixed at the structured
// layer, not by touching any SQL. Entries are consumed by the FIRST output read
// (normally the create's own returned row). A concurrent session read in the
// same instant could consume the entry first; the worst case degrades THAT
// create's cookie payload to the digest form (a still-valid session — the
// documented 1.7.x renewal shape), never an authentication bypass. Do NOT
// convert to a TTL window: a surviving entry would feed the raw token to later
// reads, where resolveVerified's digest guard would reject every session created
// in the window (observed as 401 after sign-in).
const SESSION_CREATE_RESTORE_CAP = 64;

export function createSessionTokenTransforms() {
  const pendingCreates = new Map<string, string>();
  const transformInput = ({ data, field, model, action }: SessionTokenTransformProps): unknown => {
    if (model !== 'session' || field !== 'token') return data;
    if (typeof data !== 'string' || data.length === 0) {
      throw new Error(`session.token must be a non-empty string (fail-closed): ${typeof data}`);
    }
    if (action === 'create') {
      const digest = digestSessionToken(data);
      pendingCreates.set(digest, data);
      // Oldest-entry eviction: a full clear under >64 concurrent in-flight creates
      // would drop LIVE entries and degrade their cookie payloads to digests.
      while (pendingCreates.size > SESSION_CREATE_RESTORE_CAP) {
        const oldest = pendingCreates.keys().next().value;
        if (oldest === undefined) break;
        pendingCreates.delete(oldest);
      }
      return digest;
    }
    // Idempotent double-digest guard: update/where values may already be the
    // stored digest (session objects read from D1 flow back into lookups).
    return isSessionTokenDigest(data) ? data : digestSessionToken(data);
  };
  const transformOutput = ({ data, field, model }: SessionTokenTransformProps): unknown => {
    if (model !== 'session' || field !== 'token' || typeof data !== 'string') return data;
    const raw = pendingCreates.get(data);
    if (raw === undefined) return data;
    pendingCreates.delete(data);
    return raw;
  };
  return { transformInput, transformOutput };
}

// Builds the official kysely adapter over the D1 binding and registers the
// structured session-token transforms on the adapter config the official factory
// reads (customTransformInput covers create/update data AND where-clause values;
// customTransformOutput covers read results). Anything unexpected is fail-closed.
export async function createOfficialDigestDatabase(db: D1Database):
Promise<(options: Parameters<typeof betterAuth>[0]) => unknown> {
  const built = await createKyselyAdapter({ database: db } as Parameters<typeof createKyselyAdapter>[0]);
  if (!built.kysely) throw new Error('official kysely adapter could not build a D1 instance (fail-closed)');
  const nativeFactory = kyselyAdapter(built.kysely, { type: built.databaseType === 'sqlite' ? 'sqlite' : (built.databaseType ?? 'sqlite'), transaction: false });
  const { transformInput, transformOutput } = createSessionTokenTransforms();
  return (options: Parameters<typeof betterAuth>[0]) => {
    const instance = nativeFactory(options) as { options?: { adapterConfig?: Record<string, unknown> } };
    const config = instance.options?.adapterConfig;
    if (!config || typeof config !== 'object') {
      throw new Error('official adapter transform config unavailable (fail-closed)');
    }
    config.customTransformInput = transformInput;
    config.customTransformOutput = transformOutput;
    return instance;
  };
}

export interface ProductionAuthOptions extends Omit<IdentityRuntimeOptions, 'fetcher' | 'authorizeOrigin'> {
  contentSafety?: ContentSafetyPort;
  // BA4-P2-O: the declarative plugin registry context overrides (test assemblies
  // enable customSession/genericOAuth; production leaves the defaults).
  pluginContext?: Partial<PassportPluginContext>;
}

export async function buildProductionAuthOptions(options: ProductionAuthOptions) {
  const pluginContext = buildPassportPluginContext(options);
  pluginContext.contentSafety = options.contentSafety;
  const biliMode = (await readPassportBiliConfig(options.db))?.active_mode ?? 'disabled';
  if (biliMode === 'bili_auth') pluginContext.passportBiliOrigin = new URL(options.baseURL).origin;
  const enterpriseProvider = biliMode === 'enterprise_api'
    ? pluginContext.officialProviders?.find(provider => provider.providerId === 'bilibili') : undefined;
  const enterpriseOrigin = enterpriseProvider ? new URL(enterpriseProvider.authorizationUrl).origin : null;
  const enterpriseReady = () => enterpriseOrigin !== null && (options.biliAuthOrigin === undefined
    || (options.biliAuthOrigin === enterpriseOrigin && biliAuthBridgeReady(enterpriseOrigin)));
  async function assertBiliOAuthCurrent() {
    const binding = readBiliEnterpriseBinding((await getOAuthState())?.serverContext?.bili);
    const config = await readPassportBiliConfig(options.db);
    if (!binding || !enterpriseReady() || binding.origin !== enterpriseOrigin
      || config?.active_mode !== binding.mode || config.revision !== binding.revision) {
      throw new APIError('CONFLICT', { code: 'provider_mode_conflict' });
    }
  }
  pluginContext.officialProviders = pluginContext.officialProviders?.flatMap(provider => {
    if (provider.providerId !== 'bilibili') return [provider];
    const { getToken, getUserInfo, accountSubject } = provider;
    if (!enterpriseReady() || !getToken || !getUserInfo || !accountSubject) return [];
    return [{ ...provider,
      getToken: async (input) => { await assertBiliOAuthCurrent(); return getToken(input); },
      getUserInfo: async (tokens) => { await assertBiliOAuthCurrent(); return getUserInfo(tokens); },
      accountSubject: async (input) => { await assertBiliOAuthCurrent(); return accountSubject(input); },
    }];
  });
  pluginContext.biliEnterpriseOrigin = enterpriseOrigin;
  if (pluginContext.passkeyOptions) {
    pluginContext.passkeyOptions = { ...pluginContext.passkeyOptions, biliEnterpriseOrigin: enterpriseOrigin };
  }
  const directEmailAcceptance = defineRequestState<PassportTosAcceptance | null>(() => null);
  pluginContext.securityDb = options.db;
  // EMAIL_VERIFICATION_FREEZE §2: the registration verify/resend endpoints ride
  // the plugin registry; the interception itself lives in the before-hook below.
  if (options.emailDelivery) {
    pluginContext.emailVerification = {
      delivery: options.emailDelivery,
      db: options.db,
      secret: options.secret,
      now: options.now,
      rateLimitsEnabled: options.rateLimitsEnabled,
      registrationEnabled: options.registrationEnabled,
      secureCookies: options.secureCookies,
      contentSafety: options.contentSafety,
    };
  }
  return {
    database: await createOfficialDigestDatabase(options.db),
    baseURL: options.baseURL,
    secret: options.secret,
    ...(options.trustedOrigins?.length ? { trustedOrigins: options.trustedOrigins } : {}),
    advanced: {
      ...(options.cookieDomain ? { crossSubDomainCookies: { enabled: true, domain: options.cookieDomain } } : {}),
      ...(options.secureCookies !== undefined ? { useSecureCookies: options.secureCookies } : {}),
      // The production IP trust source (freeze §6): CF-Connecting-IP feeds both
      // the official limiter's per-IP keys and the session ipAddress fact.
      ...(options.rateLimitsEnabled ? { ipAddress: { ipAddressHeaders: ['CF-Connecting-IP'] } } : {}),
    },
    emailAndPassword: {
      enabled: true,
      // BA4-P2-O: the official switch refuses sign-up at the engine level; the
      // frozen 403 envelope mapping stays in the before-hook below.
      disableSignUp: options.registrationEnabled === false,
      minPasswordLength: 12,
      maxPasswordLength: 128,
      // Consume the reset token and revoke sessions before updating the password.
      revokeSessionsOnPasswordReset: true,
      // EMAIL_VERIFICATION_FREEZE §7: real delivery through the single egress
      // port when ready; the reset URL (token carrier) goes ONLY into the email.
      // Best-effort: the engine's generic anti-enumeration response stays even
      // when delivery fails (the failure code is logged, never the URL/token).
      sendResetPassword: async ({ user, url }: { user: { email: unknown }; url: string }) => {
        if (options.emailDelivery?.ready) {
          const outcome = await options.emailDelivery.send({ ...passwordResetEmail({ url }), to: String(user.email) });
          if (!outcome.ok) console.error('password reset delivery failed', outcome.code);
        } else {
          options.resetDeliverySink?.(String(user.email));
        }
      },
      password: { hash: hashLegacyPassword, verify: verifyLegacyPassword },
    },
    // BA4-P2-O: the official IP/path limiter rides the database storage (atomic
    // via primary key) as the broad /api/auth backstop; the frozen-envelope
    // governed paths keep the controlled D1 ledger in the before-hook (the
    // ledger's lower limits trip first, so the frozen 429 body always wins).
    ...(options.rateLimitsEnabled ? {
      rateLimit: {
        enabled: true,
        storage: 'database' as const,
        window: 60,
        max: 120,
        // P2-O PoC ruling: the official default special rules (credential paths
        // max 3/10s) preempt the controlled D1 ledger and break the frozen 429
        // envelope, so the four IP-governed paths are exempted here and stay
        // ledger-authoritative; the official limiter is the broad backstop for
        // every other /api/auth surface (window 60s / max 120).
        customRules: {
          '/sign-up/email': false,
          '/sign-in/email': false,
          '/sign-in/username': false,
          '/change-password': false,
        },
      },
    } : {}),
    plugins: activePassportPlugins(pluginContext),
    onAPIError: { errorURL: `${new URL(options.baseURL).origin}/login` },
    account: { accountLinking: {
      disableImplicitLinking: true,
      allowDifferentEmails: true,
      trustedProviders: ['google', 'microsoft', 'github', 'bilibili'],
    } },
    session: {
      cookieCache: { enabled: false },
      expiresIn: SESSION_EXPIRES_IN_SECONDS,
      updateAge: 24 * 60 * 60,
    },
    databaseHooks: {
      user: { create: {
        before: async (user: { name?: unknown; id?: string }, ctx: { path?: string } | null) => {
          // A single-host assembly can use the standard OAuth callback, which
          // has no consent form. Gate actual inserts while retaining sign-in/linking.
          if (ctx?.path === '/oauth2/callback/:providerId' || ctx?.path === '/callback/:id') {
            if (await readActivePassportTos(options.db)) throw new APIError('BAD_REQUEST', TOS_CONSENT_REQUIRED);
            if (typeof user.name === 'string') {
              const rejection = await profileSafetyRejection(options.contentSafety, 'oauth_registration', user.id ?? crypto.randomUUID(), user.name);
              if (rejection) {
                const { error } = await rejection.json() as { error: { code: string; message: string } };
                throw new APIError(rejection.status === 422 ? 'UNPROCESSABLE_ENTITY' : 'SERVICE_UNAVAILABLE', error);
              }
            }
          }
        },
        after: async (user: { id: string }, ctx: { path?: string } | null) => {
          if (ctx?.path !== '/sign-up/email' || options.emailDelivery) return;
          const acceptance = await directEmailAcceptance.get();
          if (acceptance) await recordUserTosConsentStatement(options.db, { ...acceptance, userId: user.id, channel: 'email_register' }).run();
        },
      } },
    },
    hooks: {
      before: createAuthMiddleware(async (ctx) => {
        const shaped = ctx as unknown as { path: string; body?: Record<string, unknown>; query?: { token?: unknown }; request: Request };
        const path = shaped.path;
        const body = shaped.body ?? {};
        // The compatibility PATCH already screens before delegating to the engine.
        // This hook covers the native POST with Better Auth's verified session.
        if (options.contentSafety && path === '/update-user' && shaped.request?.method === 'POST' && Object.hasOwn(body, 'name')) {
          const session = await getSessionFromCtx(ctx, { disableCookieCache: true, disableRefresh: true });
          if (!session) return;
          if (typeof body.name !== 'string' || !validRegistrationDisplayName(body.name)) {
            return governanceJson(400, { code: 'validation_failed', message: 'Invalid display name.' });
          }
          const rejection = await profileSafetyRejection(options.contentSafety, 'user', session.user.id, body.name);
          if (rejection) return rejection;
        }
        const biliStart = (path === '/sign-in/social' || path === '/link-social' || path === '/sign-in/oauth2' || path === '/oauth2/link')
          && (body.provider === 'bilibili' || body.providerId === 'bilibili');
        const biliCallback = (path === '/callback/:id' || path === '/oauth2/callback/:providerId')
          && (ctx.params?.id === 'bilibili' || ctx.params?.providerId === 'bilibili');
        if (biliStart || biliCallback) {
          const config = await readPassportBiliConfig(options.db);
          if (config?.active_mode !== 'enterprise_api') {
            const conflict = config?.active_mode === 'bili_auth';
            const code = conflict ? 'provider_mode_conflict' : 'provider_disabled';
            return governanceJson(conflict ? 409 : 403, { code, message: code, detailCode: code });
          }
          if (options.biliAuthOrigin !== undefined && !enterpriseReady()) {
            return governanceJson(403, { code: 'provider_disabled', message: 'provider_disabled' });
          }
          if (biliStart && enterpriseOrigin !== null) {
            await addOAuthServerContext({ bili: { mode: config.active_mode, revision: config.revision, origin: enterpriseOrigin } });
          }
        }
        if (path === '/sign-up/email' && options.registrationEnabled === false) {
          return governanceJson(403, { code: 'registration_closed', message: 'Registration is closed.', detailCode: 'registration_closed' });
        }
        if (SYNTHETIC_GUARD_PATHS.has(path) && isPlaceholderInvalidEmail(body.email)) {
          throw new APIError('BAD_REQUEST', { message: SYNTHETIC_EMAIL_REJECTION });
        }
        if (path === '/sign-up/email' && !validRegistrationDisplayName(body.name)) {
          throw new APIError('BAD_REQUEST', { message: 'INVALID_DISPLAY_NAME' });
        }
        // Only these HTTP routes need a trusted IP. Public server-side guest
        // readiness has no Request and never touches the attempt ledger.
        if (options.rateLimitsEnabled && IP_GOVERNED_PATHS.has(path)) {
          const ip = rateLimitClientIp(shaped.request);
          const clock = options.now ?? Date.now;
          const throttle = async (kind: string, subject: string, limit: number) => {
            try {
              await enforceRateLimit(options.db, { kind, subject, limit, now: clock() });
            } catch (error) {
              if (error instanceof ApiFailure && error.code === 'quota_exceeded') {
                return governanceJson(429, { code: 'quota_exceeded', message: 'The current quota is exhausted.' }, { 'Retry-After': '900' });
              }
              throw error;
            }
            return null;
          };
          if (path === '/sign-up/email') {
            const limited = await throttle('signup-ip', ip, 12);
            if (limited) return limited;
          } else {
            const limited = await throttle('password-ip', ip, 12);
            if (limited) return limited;
            const name = typeof body.username === 'string' ? body.username.trim().toLowerCase()
              : typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
            if (name) {
              const named = await throttle('password-name', name, 10);
              if (named) return named;
            }
          }
        }
        if (path === '/sign-in/username' || path === '/sign-in/email' || path === '/request-password-reset' || path === '/reset-password') {
          let singleFactor: { enabled: number } | null = null;
          const preference = 'SELECT p.passkey_single_factor AS enabled FROM user u JOIN user_security_preferences p ON p.user_id = u.id';
          if (path === '/reset-password') {
            const token = body.token || shaped.query?.token;
            if (typeof token === 'string' && token) {
              const verification = await ctx.context.internalAdapter.findVerificationValue(`reset-password:${token}`);
              if (verification && verification.expiresAt.getTime() > Date.now()) {
                singleFactor = await options.db.prepare(`${preference} WHERE u.id = ?`).bind(verification.value).first();
              }
            }
          } else if (path === '/sign-in/username') {
            if (typeof body.username === 'string') {
              singleFactor = await options.db.prepare(`${preference} WHERE u.username = ?`)
                .bind(USERNAME_PLUGIN_CONFIG.usernameNormalization(body.username)).first();
            }
          } else if (typeof body.email === 'string') {
            singleFactor = await options.db.prepare(`${preference} WHERE u.email = ?`).bind(body.email.trim().toLowerCase()).first();
          }
          if (singleFactor?.enabled === 1) {
            if (path === '/sign-in/email' || path === '/sign-in/username') {
              throw APIError.from('UNAUTHORIZED', INVALID_PASSWORD_SIGN_IN);
            }
            return governanceJson(403, {
              code: 'passkey_single_factor_reset_disabled', message: 'Password reset is disabled for this account.',
              detailCode: 'passkey_single_factor_reset_disabled',
            });
          }
        }
        if (options.resetNotReady && (path === '/request-password-reset' || path === '/reset-password')) {
          return governanceJson(503, { code: 'service_unavailable', message: 'Password reset delivery is not ready.', detailCode: 'reset_delivery_not_ready' });
        }
        // EMAIL_VERIFICATION_FREEZE §2: after every frozen governance check above,
        // registration short-circuits to verify-then-create when the egress port
        // is assembled (production governance). The engine never creates the user
        // on this path; /email-register/verify does after the code is consumed.
        if (path === '/sign-up/email' && options.emailDelivery) {
          return await interceptSignUpEmailVerification(shaped, {
            delivery: options.emailDelivery,
            db: options.db,
            secret: options.secret,
            now: options.now,
            rateLimitsEnabled: options.rateLimitsEnabled,
            registrationEnabled: options.registrationEnabled,
            secureCookies: options.secureCookies,
            contentSafety: options.contentSafety,
          });
        }
        if (path === '/sign-up/email') {
          const tos = await readActivePassportTos(options.db);
          if (tos && body.tosAccepted !== true) return governanceJson(400, TOS_CONSENT_REQUIRED);
          const rejection = await profileSafetyRejection(options.contentSafety, 'email_registration', crypto.randomUUID(), body.name as string);
          if (rejection) return rejection;
          if (tos) await directEmailAcceptance.set(passportTosAcceptance(tos, shaped.request, options.secret, (options.now ?? Date.now)()));
        }
      }),
      after: createAuthMiddleware(async (ctx) => {
        const result = ctx.context.returned;
        if (ctx.path === '/sign-in/email' && result instanceof APIError
          && result.body?.code === 'INVALID_EMAIL_OR_PASSWORD') {
          throw APIError.from('UNAUTHORIZED', INVALID_PASSWORD_SIGN_IN);
        }
      }),
    },
  };
}

export const SESSION_RESPONSE_STRIP_PATHS: ReadonlySet<string> = new Set([
  '/sign-in/email', '/sign-in/username', '/sign-up/email', '/get-session', '/list-sessions',
  // change-password can reissue a session; only Set-Cookie carries its payload.
  '/change-password',
  // EMAIL_VERIFICATION_FREEZE §2: registration verify establishes the session.
  '/email-register/verify',
]);

// HTTP-boundary token strip (BA4-P2-A2): engine JSON responses never carry the
// raw token or its digest; the signed cookie channel stays the only token carrier.
// Non-JSON responses (redirects, empty bodies) pass through untouched.
export async function stripSessionTokenJson(response: Response): Promise<Response> {
  const contentType = response.headers.get('Content-Type') ?? '';
  if (!contentType.toLowerCase().includes('application/json')) return response;
  const text = await response.text();
  const passthrough = () => new Response(text, { status: response.status, headers: response.headers });
  let body: unknown;
  try { body = JSON.parse(text); } catch { return passthrough(); }
  const result = stripSessionTokenFields(body);
  if (!result.changed) return passthrough();
  return new Response(JSON.stringify(result.body), { status: response.status, headers: response.headers });
}

export function stripSessionTokenFields(body: unknown): { body: unknown; changed: boolean } {
  if (Array.isArray(body)) {
    let changed = false;
    const items = body.map((item) => {
      const result = stripSessionTokenFields(item);
      changed = changed || result.changed;
      return result.body;
    });
    return changed ? { body: items, changed } : { body, changed: false };
  }
  if (!body || typeof body !== 'object') return { body, changed: false };
  let changed = false;
  const clone: Record<string, unknown> = { ...(body as Record<string, unknown>) };
  if (typeof clone.token === 'string') { delete clone.token; changed = true; }
  for (const [key, value] of Object.entries(clone)) {
    if (value && typeof value === 'object') {
      const result = stripSessionTokenFields(value);
      if (result.changed) { clone[key] = result.body; changed = true; }
    }
  }
  return changed ? { body: clone, changed } : { body, changed: false };
}

// The existing Node facade re-exports this helper. Worker consumers get only
// the operations below, never the engine object or its return types.
export async function createProductionAuth(options: ProductionAuthOptions) {
  return betterAuth(await buildProductionAuthOptions(options) as Parameters<typeof betterAuth>[0]);
}

export function createBetterAuthAdapter(options: ProductionAuthOptions): IdentityAuthentication {
  let enginePromise: Promise<Awaited<ReturnType<typeof createProductionAuth>>> | undefined;
  const engine = () => (enginePromise ??= createProductionAuth(options));
  return {
    // BA4-P2-A2: the token strip lives on the authentication PORT itself — every
    // consumer of `handle` (the identity-http wildcard, the host-router
    // pass-through, direct handleAuthRequest callers) gets token-free JSON,
    // while engine-internal reads (resolveVerified's api.getSession) stay intact.
    handle: async (request) => stripSessionTokenJson(await (await engine()).handler(request)),
    async completeBiliLogin(request, proof) {
      // serverOnly endpoints are accessible via auth.api, never via handler().
      const api = (await engine()).api as unknown as {
        completeBiliLogin?: (input: { body: BiliLoginProof; headers: Headers; request: Request; asResponse: true }) => Promise<Response>;
      };
      if (!api.completeBiliLogin) return governanceJson(503, { code: 'service_unavailable' });
      return stripSessionTokenJson(await api.completeBiliLogin({ body: proof, headers: request.headers, request, asResponse: true }));
    },
    async ready() {
      // The public API awaits schema startup (official checkSchema rides the
      // adapter registration). A guest probe cannot renew or clean a user's
      // session; it is for staged diagnostics and readiness gating.
      await (await engine()).api.getSession({ headers: new Headers(), query: { disableCookieCache: true, disableRefresh: true } });
    },
    // BA4-P2-A2: the official verified session read. The cookie is verified and
    // resolved by the engine itself (official cleanup of expired sessions is the
    // accepted harmless behavior); the returned facts feed the business fact
    // reads. No unverified cookie unpacking exists on this path.
    async resolveVerified(cookieHeader: string | null): Promise<VerifiedSessionFacts | null> {
      if (!cookieHeader) return null;
      const instance = await engine();
      const result = await instance.api.getSession({
        headers: new Headers({ Cookie: cookieHeader }),
        query: { disableRefresh: true },
      });
      const session = result?.session as { token?: unknown; expiresAt?: unknown } | undefined;
      const user = result?.user as { id?: unknown } | undefined;
      if (!session || typeof session.token !== 'string' || !isSessionTokenDigest(session.token)
        || !user || typeof user.id !== 'string' || typeof session.expiresAt === 'undefined') return null;
      return {
        sessionTokenDigest: session.token,
        userId: user.id,
        sessionExpiresAt: Date.parse(String(session.expiresAt)),
      };
    },
    async updateDisplayName(request, displayName) {
      await (await engine()).api.updateUser({ body: { name: displayName }, headers: request.headers, request });
    },
    async updateImage(request, image) {
      await (await engine()).api.updateUser({ body: { image }, headers: request.headers, request });
    },
  };
}
