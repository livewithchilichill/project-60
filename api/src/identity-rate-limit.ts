// BA-4 §6: D1 attempt-ledger rate limiting (interim until Turnstile, Phase 2).
//
// Fixed-window semantics are verbatim-equivalent to server/store.mjs:221-230:
// - live window (expires_at_ms > now): count >= limit rejects WITHOUT incrementing;
//   otherwise count increments by one and the window is kept;
// - absent/expired window: reset to count=1 with a fresh now+windowMs expiry.
// The Node anchor wraps read+write in a SQLite transaction; D1 has no interactive
// transactions, so the whole decision is one atomic UPSERT whose DO UPDATE WHERE
// clause reproduces the reject-without-increment branch. RETURNING yields a row
// exactly when the attempt was admitted (insert, reset or increment); the rejected
// branch updates nothing and returns no row. Concurrent writers serialize inside
// SQLite, so the ledger can never exceed the limit (deny-first, ADR §5).
//
// key_hash = sha256(kind + ':' + subject) — identical to the Node anchor's
// digest(`step-up-user:${userId}`) / digest(`password-ip:${ip}`) key shapes.
// Over-limit rejections carry the house 429 quota_exceeded code plus Retry-After:
// 900 (server/app.mjs:334 parity; comments-write.ts house header pattern).

import { createHash } from 'node:crypto';
import { ApiFailure } from '@lwcc/edge-core/errors';

export const RATE_LIMIT_WINDOW_MS = 15 * 60 * 1000;
export const RATE_LIMIT_RETRY_AFTER_SECONDS = 900;

export function rateLimitKeyHash(kind: string, subject: string): string {
  return createHash('sha256').update(`${kind}:${subject}`).digest('hex');
}

export interface RateLimitInput {
  kind: string;
  subject: string;
  limit: number;
  now: number;
  windowMs?: number;
}

// Returns true when the attempt is admitted, false when the live window is exhausted.
export async function consumeRateLimit(db: D1Database, input: RateLimitInput): Promise<boolean> {
  const keyHash = rateLimitKeyHash(input.kind, input.subject);
  const windowMs = input.windowMs ?? RATE_LIMIT_WINDOW_MS;
  const expiresAt = input.now + windowMs;
  const row = await db.prepare(`INSERT INTO identity_rate_limits(key_hash, count, expires_at_ms) VALUES (?, 1, ?)
    ON CONFLICT(key_hash) DO UPDATE SET
      count = CASE WHEN identity_rate_limits.expires_at_ms > ? THEN identity_rate_limits.count + 1 ELSE 1 END,
      expires_at_ms = CASE WHEN identity_rate_limits.expires_at_ms > ? THEN identity_rate_limits.expires_at_ms ELSE ? END
    WHERE identity_rate_limits.expires_at_ms <= ? OR identity_rate_limits.count < ?
    RETURNING count`)
    .bind(keyHash, expiresAt, input.now, input.now, expiresAt, input.now, input.limit)
    .first<{ count: number }>();
  return row !== null;
}

export async function enforceRateLimit(db: D1Database, input: RateLimitInput): Promise<void> {
  if (!await consumeRateLimit(db, input)) {
    throw new ApiFailure('quota_exceeded', undefined, { 'Retry-After': String(RATE_LIMIT_RETRY_AFTER_SECONDS) });
  }
}

export async function enforceRateLimitNotExceeded(db: D1Database, input: RateLimitInput): Promise<void> {
  const exhausted = await db.prepare('SELECT 1 FROM identity_rate_limits WHERE key_hash = ? AND expires_at_ms > ? AND count >= ?')
    .bind(rateLimitKeyHash(input.kind, input.subject), input.now, input.limit).first();
  if (exhausted) {
    throw new ApiFailure('quota_exceeded', undefined, { 'Retry-After': String(RATE_LIMIT_RETRY_AFTER_SECONDS) });
  }
}

// Freeze §6: the attempt subject IP is the Cloudflare edge header (proxied routes
// cannot forge it); absent header (local/tests) collapses to one shared subject.
export function rateLimitClientIp(request: Request): string {
  return request.headers.get('CF-Connecting-IP') ?? '';
}
