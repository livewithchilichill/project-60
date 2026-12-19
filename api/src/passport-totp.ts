import type { Hono } from 'hono';
import { IdentityFailure } from './identity-runtime.ts';
import { emailError, gatePassportStepUp, passportSecurityError, requirePassportOrigin } from './identity-email.ts';
import { enforceRateLimit } from './identity-rate-limit.ts';
import { ACCOUNT_STEP_UP_HEADER } from '@lwcc/contracts/identity-email-v2';
import type { AppDependencies } from './ports.ts';

const TOTP_SETUP_PREFIX = 'totp-setup-';
const TOTP_SETUP_TTL = 600;
const TOTP_DIGITS = 6;
const TOTP_PERIOD = 30;
const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const ISSUER = 'Live with ChiliChill';

function base32Encode(input: Uint8Array): string {
  let value = 0;
  let bits = 0;
  let output = '';
  for (const byte of input) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) { output += BASE32[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) output += BASE32[(value << (5 - bits)) & 31];
  return output;
}

function base32Decode(value: string): Uint8Array {
  let bits = 0;
  let buffer = 0;
  const bytes: number[] = [];
  for (const char of value.replace(/=+$/g, '').toUpperCase()) {
    const index = BASE32.indexOf(char);
    if (index < 0) throw new Error('invalid base32');
    buffer = (buffer << 5) | index;
    bits += 5;
    if (bits >= 8) { bytes.push((buffer >>> (bits - 8)) & 255); bits -= 8; }
  }
  return new Uint8Array(bytes);
}

async function hmacSha1(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const cryptoKey = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', cryptoKey, data));
}

export async function totpCode(secret: string, step: number): Promise<string> {
  const counter = new Uint8Array(8);
  new DataView(counter.buffer).setBigUint64(0, BigInt(step));
  const digest = await hmacSha1(base32Decode(secret), counter);
  const offset = digest[digest.length - 1] & 15;
  const value = ((digest[offset] & 127) << 24) | (digest[offset + 1] << 16) | (digest[offset + 2] << 8) | digest[offset + 3];
  return String(value % 1_000_000).padStart(TOTP_DIGITS, '0');
}

export async function matchTotp(secret: string, code: unknown, now = Date.now()): Promise<number | null> {
  if (typeof code !== 'string' || !/^\d{6}$/.test(code)) return null;
  const current = Math.floor(now / 1000 / TOTP_PERIOD);
  const steps = [current - 1, current, current + 1].filter((step) => step >= 0);
  const codes = await Promise.all(steps.map((step) => totpCode(secret, step)));
  return steps[codes.lastIndexOf(code)] ?? null;
}

async function derivedKey(secret: string): Promise<CryptoKey> {
  const material = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new TextEncoder().encode('lwcc-totp'), info: new TextEncoder().encode('secret-v1') }, material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

async function encryptTotpSecret(secret: string, userId: string, plaintext: string): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const additionalData = new TextEncoder().encode(userId);
  const encrypted = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData }, await derivedKey(secret), new TextEncoder().encode(plaintext));
  return Buffer.concat([iv, new Uint8Array(encrypted)]).toString('base64url');
}

export async function decryptTotpSecret(secret: string, userId: string, value: string): Promise<string> {
  const bytes = new Uint8Array(Buffer.from(value, 'base64url'));
  if (bytes.length < 28) throw new Error('Invalid TOTP secret');
  const additionalData = new TextEncoder().encode(userId);
  const plaintext = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.slice(0, 12), additionalData }, await derivedKey(secret), bytes.slice(12));
  return new TextDecoder().decode(plaintext);
}

async function readCode(request: Request): Promise<unknown> {
  if (!request.body) return undefined;
  try {
    return ((await request.json()) as { code?: unknown } | null)?.code;
  } catch {
    throw new IdentityFailure('precondition_failed', 'invalid_json');
  }
}

export function mountTotpRoutes<E extends { Variables: { requestId: string } }>(app: Hono<E>, deps: AppDependencies): void {
  const runtime = deps.identityRuntime;
  if (!runtime) return;
  const db = runtime.internal.db;
  const { secret, now } = runtime.internal;
  const actor = async (request: Request) => {
    requirePassportOrigin(deps, request);
    const result = await runtime.resolve(request.headers.get('Cookie'));
    if (result.session === null) throw new IdentityFailure('not_authorized', 'unauthenticated');
    return result.resolution;
  };
  app.post('/api/account/security/totp/setup', async (c) => {
    try {
      const user = await actor(c.req.raw);
      const account = await db.prepare(`SELECT u.username, u.email, p.totp_enabled FROM user u
        LEFT JOIN user_security_preferences p ON p.user_id = u.id WHERE u.id = ?`).bind(user.userId)
        .first<{ username: string | null; email: string; totp_enabled: number | null }>();
      if (account?.totp_enabled === 1) return passportSecurityError(c, 'totp_already_enabled', 409);
      await enforceRateLimit(db, { kind: 'totp-setup-user', subject: user.userId, limit: 10, now: now() });
      const secretValue = base32Encode(crypto.getRandomValues(new Uint8Array(20)));
      const identifier = `${TOTP_SETUP_PREFIX}${user.userId}`;
      const at = now();
      const expiresAt = new Date(at + TOTP_SETUP_TTL * 1000).toISOString();
      const encrypted = await encryptTotpSecret(secret, user.userId, secretValue);
      await db.batch([
        db.prepare('DELETE FROM verification WHERE identifier = ?').bind(identifier),
        db.prepare('INSERT INTO verification(id, identifier, value, expiresAt, createdAt, updatedAt) VALUES (?, ?, ?, ?, ?, ?)')
          .bind(crypto.randomUUID(), identifier, JSON.stringify({ sessionPublicId: user.sessionPublicId, encrypted }), expiresAt, new Date(at).toISOString(), new Date(at).toISOString()),
      ]);
      const accountName = account?.username ?? account?.email ?? user.userId;
      const issuer = encodeURIComponent(ISSUER);
      const otpauthUri = `otpauth://totp/${issuer}:${encodeURIComponent(accountName)}?secret=${secretValue}&issuer=${issuer}&algorithm=SHA1&digits=6&period=30`;
      return c.json({ secret: secretValue, otpauthUri, issuer: ISSUER, accountName });
    } catch (error) { return emailError(c, error); }
  });
  app.post('/api/account/security/totp/enable', async (c) => {
    try {
      const user = await actor(c.req.raw);
      const code = await readCode(c.req.raw);
      await enforceRateLimit(db, { kind: 'totp-enable-user', subject: user.userId, limit: 10, now: now() });
      const row = await db.prepare('SELECT id, value FROM verification WHERE identifier = ? AND expiresAt > ?')
        .bind(`${TOTP_SETUP_PREFIX}${user.userId}`, new Date(now()).toISOString()).first<{ id: string; value: string }>();
      if (!row) return passportSecurityError(c, 'totp_setup_expired', 400);
      const setup = JSON.parse(row.value) as { sessionPublicId: string; encrypted: string };
      if (setup.sessionPublicId !== user.sessionPublicId) return passportSecurityError(c, 'totp_setup_expired', 400);
      const plaintext = await decryptTotpSecret(secret, user.userId, setup.encrypted);
      const matched = await matchTotp(plaintext, code, now());
      if (matched === null) return passportSecurityError(c, 'totp_invalid_code', 400);
      const at = new Date(now()).toISOString();
      const [enabled] = await db.batch([
        db.prepare(`INSERT INTO user_security_preferences(user_id, totp_enabled, totp_secret_enc, totp_enrolled_at, totp_last_step, updated_at)
          SELECT ?, 1, ?, ?, ?, ? FROM verification WHERE id = ? AND expiresAt > ?
          ON CONFLICT(user_id) DO UPDATE SET totp_enabled = 1, totp_secret_enc = excluded.totp_secret_enc,
            totp_enrolled_at = excluded.totp_enrolled_at, totp_last_step = excluded.totp_last_step, updated_at = excluded.updated_at
          WHERE totp_enabled = 0`).bind(user.userId, setup.encrypted, at, matched, at, row.id, at),
        db.prepare('DELETE FROM verification WHERE id = ? AND changes() = 1').bind(row.id),
      ]);
      if (enabled.meta.changes !== 1) return passportSecurityError(c, 'totp_setup_expired', 400);
      return c.json({ enabled: true });
    } catch (error) { return emailError(c, error); }
  });
  app.post('/api/account/security/totp/disable', async (c) => {
    try {
      const user = await actor(c.req.raw);
      const pref = await db.prepare('SELECT totp_secret_enc FROM user_security_preferences WHERE user_id = ? AND totp_enabled = 1')
        .bind(user.userId).first<{ totp_secret_enc: string | null }>();
      if (!pref?.totp_secret_enc) return passportSecurityError(c, 'totp_not_enabled', 409);
      if (c.req.raw.headers.has(ACCOUNT_STEP_UP_HEADER)) {
        await gatePassportStepUp(db, secret, user, 'totp.manage', 'passkey', c.req.raw, now(), true);
      } else {
        const code = await readCode(c.req.raw);
        if (code === undefined) return passportSecurityError(c, 'account_step_up_required', 403);
        await enforceRateLimit(db, { kind: 'totp-disable-user', subject: user.userId, limit: 10, now: now() });
        const plaintext = await decryptTotpSecret(secret, user.userId, pref.totp_secret_enc);
        if (await matchTotp(plaintext, code, now()) === null) return passportSecurityError(c, 'totp_invalid_code', 400);
      }
      const [disabled] = await db.batch([
        db.prepare(`UPDATE user_security_preferences
          SET totp_enabled = 0, totp_secret_enc = NULL, totp_enrolled_at = NULL, totp_last_step = NULL, updated_at = ?
          WHERE user_id = ? AND totp_enabled = 1 AND totp_secret_enc = ?`)
          .bind(new Date(now()).toISOString(), user.userId, pref.totp_secret_enc),
        db.prepare('DELETE FROM verification WHERE identifier = ? AND changes() = 1').bind(`${TOTP_SETUP_PREFIX}${user.userId}`),
      ]);
      if (disabled.meta.changes !== 1) return passportSecurityError(c, 'totp_not_enabled', 409);
      return c.json({ enabled: false });
    } catch (error) { return emailError(c, error); }
  });
}
