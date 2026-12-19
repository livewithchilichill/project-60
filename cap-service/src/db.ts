import {
  clientIpHash,
  clientIpPrefix,
  ConfigurationError,
  decryptSiteSecret,
  encryptSiteSecret,
  InputError,
  normalizeOrigin,
  parseOriginList,
  randomBase64Url,
  sha256Hex,
} from './security.ts';
import type { ChallengeConfig, ChallengeProtocol, Env, PublicSite, SiteRecord } from './types.ts';

export const CAP_TABLES = [
  'cap_site_keys',
  'cap_nonces',
  'cap_tokens',
  'cap_events',
  'cap_rate_limits',
] as const;

const SITE_KEY_PATTERN = /^[a-z0-9][a-z0-9._-]{1,63}$/;
const DEFAULT_BOOTSTRAP_SITE_KEY = 'passport';
const DEFAULT_BOOTSTRAP_ORIGINS = 'https://passport.livewith.cc,https://api.livewith.cc';
const DEFAULT_HASHWX_DIFFICULTY = 1_000_000;

export class SiteRejected extends Error {}
export class SiteNotFound extends SiteRejected {}
export class RateLimitExceeded extends Error {
  readonly retryAfterSeconds: number;

  constructor(retryAfterSeconds: number) {
    super('Rate limit exceeded');
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

export function assertSiteKey(value: unknown): string {
  if (typeof value !== 'string' || !SITE_KEY_PATTERN.test(value)) {
    throw new InputError('siteKey must match /^[a-z0-9][a-z0-9._-]{1,63}$/');
  }
  return value;
}

export function normalizeProtocol(value: unknown): ChallengeProtocol {
  if (value === undefined || value === 'hashwx') return 'hashwx';
  if (value === 'sha256-pow' || value === 'sha256') return 'sha256-pow';
  throw new InputError('protocol must be hashwx or sha256-pow');
}

export function normalizeDifficulty(protocol: ChallengeProtocol, value: unknown): number {
  if (value === undefined) return protocol === 'hashwx' ? DEFAULT_HASHWX_DIFFICULTY : 4;
  const parsed = typeof value === 'number'
    ? value
    : typeof value === 'string'
      ? Number(value)
      : Number.NaN;
  const maximum = protocol === 'hashwx' ? 1_000_000_000 : 16;
  if (!Number.isInteger(parsed) || parsed < 1 || parsed > maximum) {
    throw new InputError(`difficulty must be an integer in [1, ${maximum}] for ${protocol}`);
  }
  return parsed;
}

function normalizeChallenge(input: {
  protocol?: unknown;
  difficulty?: unknown;
  sha256Fallback?: unknown;
  instrumentation?: unknown;
  blockAutomatedBrowsers?: unknown;
}, fallback?: ChallengeConfig): ChallengeConfig {
  const protocol = input.protocol === undefined ? fallback?.protocol ?? 'hashwx' : normalizeProtocol(input.protocol);
  const difficulty = normalizeDifficulty(
    protocol,
    input.difficulty ?? (input.protocol === undefined ? fallback?.difficulty : undefined),
  );
  const sha256Fallback = input.sha256Fallback === undefined
    ? fallback?.sha256Fallback ?? true
    : typeof input.sha256Fallback === 'boolean'
      ? input.sha256Fallback
      : (() => { throw new InputError('sha256Fallback must be a boolean'); })();
  const instrumentation = input.instrumentation === undefined
    ? fallback?.instrumentation ?? true
    : typeof input.instrumentation === 'boolean'
      ? input.instrumentation
      : (() => { throw new InputError('instrumentation must be a boolean'); })();
  const blockAutomatedBrowsers = input.blockAutomatedBrowsers === undefined
    ? fallback?.blockAutomatedBrowsers ?? false
    : typeof input.blockAutomatedBrowsers === 'boolean'
      ? input.blockAutomatedBrowsers
      : (() => { throw new InputError('blockAutomatedBrowsers must be a boolean'); })();
  return { protocol, difficulty, sha256Fallback, instrumentation, blockAutomatedBrowsers };
}

function parseStoredOrigins(value: string): string[] {
  try {
    const parsed: unknown = JSON.parse(value);
    return parseOriginList(parsed);
  } catch {
    throw new ConfigurationError('Stored origin allowlist is invalid');
  }
}

async function toPublicSite(env: Env, record: SiteRecord): Promise<PublicSite> {
  const masterSecret = env.CAP_SECRET;
  if (!masterSecret || !record.secret_enc) throw new ConfigurationError('Site credentials are not configured');
  return {
    siteKey: record.site_key,
    name: record.name,
    secret: await decryptSiteSecret(masterSecret, record.site_key, record.secret_enc),
    secretHash: record.secret_hash,
    allowedOrigins: parseStoredOrigins(record.allowed_origins_json),
    challenge: {
      protocol: normalizeProtocol(record.protocol),
      difficulty: record.hashwx_difficulty,
      sha256Fallback: record.sha256_fallback === 1,
      instrumentation: record.instrumentation === 1,
      blockAutomatedBrowsers: record.block_automated_browsers === 1,
    },
    enabled: record.enabled === 1,
  };
}

export async function ensureBootstrapSite(env: Env, requestedKey: string, now: number): Promise<void> {
  const siteKey = assertSiteKey(env.CAP_BOOTSTRAP_SITE_KEY || DEFAULT_BOOTSTRAP_SITE_KEY);
  if (requestedKey !== siteKey || !env.CAP_BOOTSTRAP_SECRET) return;
  const existing = await env.CAP_DB.prepare('SELECT site_key FROM cap_site_keys WHERE site_key = ?')
    .bind(siteKey).first();
  if (existing) return;
  const masterSecret = env.CAP_SECRET;
  const siteSecret = env.CAP_BOOTSTRAP_SECRET;
  if (!masterSecret) throw new ConfigurationError('CAP_SECRET is not configured');
  if (!siteSecret || siteSecret.length < 16) {
    throw new ConfigurationError('CAP_BOOTSTRAP_SECRET is not provisioned');
  }
  const origins = parseOriginList(env.CAP_BOOTSTRAP_ALLOWED_ORIGINS || DEFAULT_BOOTSTRAP_ORIGINS);
  const ciphertext = await encryptSiteSecret(masterSecret, siteKey, siteSecret);
  // INSERT OR IGNORE is intentional: an existing managed site may have been
  // disabled or rotated and must never be overwritten by bootstrap env.
  await env.CAP_DB.prepare(`INSERT OR IGNORE INTO cap_site_keys
    (site_key, name, secret_hash, secret_enc, allowed_origins_json, protocol, hashwx_difficulty,
      sha256_fallback, instrumentation, block_automated_browsers, enabled,
      created_at, updated_at)
    VALUES (?, 'Passport', ?, ?, ?, 'hashwx', ?, 1, 1, 0, 1, ?, ?)`)
    .bind(
      siteKey,
      await sha256Hex(siteSecret),
      ciphertext,
      JSON.stringify(origins),
      DEFAULT_HASHWX_DIFFICULTY,
      new Date(now).toISOString(),
      new Date(now).toISOString(),
    )
    .run();
}

export async function siteForOrigin(
  env: Env,
  origin: string,
  requestedSiteKey: string,
): Promise<PublicSite> {
  let normalizedOrigin: string;
  try {
    normalizedOrigin = normalizeOrigin(origin);
  } catch {
    throw new SiteRejected('Origin is not allowed');
  }

  const site = await siteByKey(env, requestedSiteKey);
  if (!site.enabled || !site.allowedOrigins.includes(normalizedOrigin)) {
    throw new SiteRejected('Origin is not allowed for this site');
  }
  return site;
}

export async function siteByKey(env: Env, siteKey: string): Promise<PublicSite> {
  const record = await env.CAP_DB.prepare(`SELECT site_key, name, secret_hash, secret_enc,
      allowed_origins_json, protocol, hashwx_difficulty, sha256_fallback,
      instrumentation, block_automated_browsers, enabled, created_at, updated_at
    FROM cap_site_keys
    WHERE site_key = ?`)
    .bind(assertSiteKey(siteKey))
    .first<SiteRecord>();
  if (!record) throw new SiteNotFound('Unknown site');
  return toPublicSite(env, record);
}

export async function consumeNonce(
  db: D1Database,
  signature: string,
  ttlMs: number,
  now: number,
): Promise<boolean> {
  const result = await db.prepare(`INSERT OR IGNORE INTO cap_nonces
    (sig, expires_at_ms)
    VALUES (?, ?)`)
    .bind(signature, now + Math.max(1, ttlMs))
    .run();
  return result.meta.changes === 1;
}

export async function storeVerificationToken(
  db: D1Database,
  siteKey: string,
  tokenKey: string,
  scope: string,
  expiresAt: number,
  riskFlags: string[],
  now: number,
): Promise<void> {
  const result = await db.prepare(`INSERT INTO cap_tokens
    (token_key, site_key, scope, expires_at_ms, risk_flags_json, created_at_ms)
    VALUES (?, ?, ?, ?, ?, ?)`)
    .bind(tokenKey, siteKey, scope, expiresAt, JSON.stringify(riskFlags), now)
    .run();
  if (result.meta.changes !== 1) throw new ConfigurationError('Verification token was not stored');
}

export async function consumeVerificationToken(
  db: D1Database,
  siteKey: string,
  token: string,
): Promise<{ expires_at_ms: number; risk_flags_json: string | null } | null> {
  const separator = token.indexOf(':');
  if (separator <= 0 || separator === token.length - 1) return null;
  const id = token.slice(0, separator);
  const secret = token.slice(separator + 1);
  if (!/^[0-9a-f]{16}$/.test(id) || !/^[0-9a-f]{30}$/.test(secret)) return null;
  const tokenKey = `${id}:${await sha256Hex(secret)}`;
  return db.prepare(`DELETE FROM cap_tokens
    WHERE token_key = ? AND site_key = ?
    RETURNING expires_at_ms, risk_flags_json`)
    .bind(tokenKey, siteKey)
    .first<{ expires_at_ms: number; risk_flags_json: string | null }>();
}

export async function consumeRateLimit(
  db: D1Database,
  input: {
    siteKey: string;
    kind: string;
    ipHash: string;
    limit: number;
    windowMs: number;
    now: number;
  },
): Promise<boolean> {
  const bucketKey = await sha256Hex(`cap-rate:${input.kind}:${input.siteKey}:${input.ipHash}`);
  const resetAt = input.now + input.windowMs;
  const row = await db.prepare(`INSERT INTO cap_rate_limits
      (bucket_key, count, reset_at_ms)
    VALUES (?, 1, ?)
    ON CONFLICT(bucket_key) DO UPDATE SET
      count = CASE WHEN cap_rate_limits.reset_at_ms > ? THEN cap_rate_limits.count + 1 ELSE 1 END,
      reset_at_ms = CASE WHEN cap_rate_limits.reset_at_ms > ? THEN cap_rate_limits.reset_at_ms ELSE ? END
    WHERE cap_rate_limits.reset_at_ms <= ? OR cap_rate_limits.count < ?
    RETURNING count`)
    .bind(
      bucketKey,
      resetAt,
      input.now,
      input.now,
      resetAt,
      input.now,
      input.limit,
    )
    .first<{ count: number }>();
  return row !== null;
}

export async function enforceRateLimit(
  env: Env,
  siteKey: string,
  kind: string,
  request: Request,
  now: number,
): Promise<void> {
  const defaultLimit = kind === 'challenge' ? 120 : kind === 'redeem' ? 60 : 300;
  const configured = kind === 'challenge'
    ? env.CAP_CHALLENGE_RATE_LIMIT
    : kind === 'redeem'
      ? env.CAP_REDEEM_RATE_LIMIT
      : env.CAP_SITEVERIFY_RATE_LIMIT;
  const limit = Number.parseInt(configured ?? '', 10) || defaultLimit;
  const ipHash = await clientIpHash(request);
  const admitted = await consumeRateLimit(env.CAP_DB, {
    siteKey,
    kind,
    ipHash,
    limit,
    windowMs: 60_000,
    now,
  });
  if (!admitted) throw new RateLimitExceeded(60);
}

export async function logEvent(
  env: Env,
  input: {
    siteKey: string;
    eventType: string;
    request?: Request;
    reason?: string | null;
    now: number;
  },
): Promise<void> {
  try {
    const ipPrefix = input.request ? clientIpPrefix(input.request) : null;
    const id = `${input.now.toString(36).padStart(10, '0')}-${randomBase64Url(12)}`;
    await env.CAP_DB.prepare(`INSERT INTO cap_events
      (id, site_key, event_type, reason, ip_prefix, created_at_ms)
      VALUES (?, ?, ?, ?, ?, ?)`)
      .bind(
        id,
        input.siteKey,
        input.eventType,
        input.reason ?? null,
        ipPrefix,
        input.now,
      )
      .run();
  } catch {
    // Event telemetry must never turn an already-committed redemption into a
    // retry that can no longer retrieve its token.
  }
}

export async function createSite(
  env: Env,
  input: {
    name: string;
    allowedOrigins: string[];
    enabled?: boolean;
    protocol?: ChallengeProtocol;
    difficulty?: number;
    sha256Fallback?: boolean;
    instrumentation?: boolean;
    blockAutomatedBrowsers?: boolean;
  },
  now: number,
): Promise<{ site: PublicSite; secret: string }> {
  const siteKey = Array.from(crypto.getRandomValues(new Uint8Array(5)), byte => byte.toString(16).padStart(2, '0')).join('');
  const challenge = normalizeChallenge(input);
  const secret = `sk-${randomBase64Url(32)}`;
  const masterSecret = env.CAP_SECRET;
  if (!masterSecret) throw new ConfigurationError('CAP_SECRET is not configured');
  const secretCiphertext = await encryptSiteSecret(masterSecret, siteKey, secret);
  const secretHash = await sha256Hex(secret);
  const result = await env.CAP_DB.prepare(`INSERT OR IGNORE INTO cap_site_keys
    (site_key, name, secret_hash, secret_enc, allowed_origins_json, protocol, hashwx_difficulty,
      sha256_fallback, instrumentation, block_automated_browsers, enabled,
      created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
    .bind(
      siteKey,
      input.name,
      secretHash,
      secretCiphertext,
      JSON.stringify(input.allowedOrigins),
      challenge.protocol,
      challenge.difficulty,
      challenge.sha256Fallback ? 1 : 0,
      challenge.instrumentation ? 1 : 0,
      challenge.blockAutomatedBrowsers ? 1 : 0,
      input.enabled === false ? 0 : 1,
      new Date(now).toISOString(),
      new Date(now).toISOString(),
    )
    .run();
  if (result.meta.changes !== 1) throw new InputError('Site key already exists');
  return { site: await siteByKey(env, siteKey), secret };
}

export async function updateSite(
  env: Env,
  siteKey: string,
  input: {
    name?: string;
    allowedOrigins?: string[];
    enabled?: boolean;
    protocol?: ChallengeProtocol;
    difficulty?: number;
    sha256Fallback?: boolean;
    instrumentation?: boolean;
    blockAutomatedBrowsers?: boolean;
  },
  now: number,
): Promise<PublicSite> {
  const current = await siteByKey(env, siteKey);
  const origins = input.allowedOrigins ?? current.allowedOrigins;
  const enabled = input.enabled ?? current.enabled;
  const challenge = normalizeChallenge(input, current.challenge);
  const result = await env.CAP_DB.prepare(`UPDATE cap_site_keys
    SET name = ?, allowed_origins_json = ?, protocol = ?, hashwx_difficulty = ?,
      sha256_fallback = ?, instrumentation = ?, block_automated_browsers = ?,
      enabled = ?, updated_at = ?
    WHERE site_key = ?`)
    .bind(
      input.name ?? current.name,
      JSON.stringify(origins),
      challenge.protocol,
      challenge.difficulty,
      challenge.sha256Fallback ? 1 : 0,
      challenge.instrumentation ? 1 : 0,
      challenge.blockAutomatedBrowsers ? 1 : 0,
      enabled ? 1 : 0,
      new Date(now).toISOString(),
      siteKey,
    )
    .run();
  if (result.meta.changes !== 1) throw new SiteRejected('Unknown site');
  return siteByKey(env, siteKey);
}

export async function rotateSiteSecret(env: Env, siteKey: string, now: number): Promise<string> {
  const normalizedSiteKey = assertSiteKey(siteKey);
  const masterSecret = env.CAP_SECRET;
  if (!masterSecret) throw new ConfigurationError('CAP_SECRET is not configured');
  const secret = `sk-${randomBase64Url(32)}`;
  const secretCiphertext = await encryptSiteSecret(masterSecret, normalizedSiteKey, secret);
  const secretHash = await sha256Hex(secret);
  const result = await env.CAP_DB.prepare(`UPDATE cap_site_keys
    SET secret_hash = ?, secret_enc = ?, updated_at = ?
    WHERE site_key = ?`)
    .bind(secretHash, secretCiphertext, new Date(now).toISOString(), normalizedSiteKey)
    .run();
  if (result.meta.changes !== 1) throw new SiteRejected('Unknown site');
  return secret;
}

export async function deleteSite(env: Env, siteKey: string): Promise<void> {
  const key = assertSiteKey(siteKey);
  // Keep a disabled bootstrap row so an environment seed cannot re-create a deleted key.
  const bootstrap = key === (env.CAP_BOOTSTRAP_SITE_KEY || DEFAULT_BOOTSTRAP_SITE_KEY) && env.CAP_BOOTSTRAP_SECRET;
  const statement = bootstrap
    ? env.CAP_DB.prepare('UPDATE cap_site_keys SET enabled = 0, updated_at = ? WHERE site_key = ?').bind(new Date().toISOString(), key)
    : env.CAP_DB.prepare('DELETE FROM cap_site_keys WHERE site_key = ?').bind(key);
  const [result] = await env.CAP_DB.batch([
    statement,
    env.CAP_DB.prepare('DELETE FROM cap_tokens WHERE site_key = ?').bind(key),
  ]);
  if (result?.meta.changes !== 1) throw new SiteNotFound('Unknown site');
}
