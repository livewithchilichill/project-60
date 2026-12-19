// EMAIL_VERIFICATION_FREEZE §3/§4/§5/§6: the five-tier sensitive-operation
// policy engine, the account security step-up face, and the email bind/change
// flow. Additive surface — the frozen identity-v2 community face keeps its
// bytes; the new proof (mintAccountStepUp) coexists with mintIdentityStepUp
// (action='identity:command') and is never interchangeable with it.
//
// Proof shape: base64url(JSON payload).base64url(HMAC-SHA256(secret, body)).
// Payload binds userId/sessionPublicId/role/iamRevision/authzRevision/action/
// factors; TTL 300s. Sensitive account writes consume proofs in their D1 batch.
// Passkey registration consumes its proof before handing off to Better Auth.
import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import type { Hono } from 'hono';
import {
  COMMUNITY_CONTRACT_VERSION,
} from '@lwcc/contracts/v2';
import {
  EMAIL_SCHEMA_VERSION, EMAIL_VERIFICATION_ACTIONS, EMAIL_REQUIREMENTS,
  ACCOUNT_STEP_UP_HEADER, ACCOUNT_STEP_UP_TTL_MS, EMAIL_CODE_TTL_SECONDS,
  DEFAULT_EMAIL_POLICY, isRealEmailAddress,
  parseAccountSecurityState, parseAccountEmailSendReceipt, parseAccountStepUpRequest,
  parseAccountStepUpReceipt, parseAccountEmailChangeStartRequest, parseAccountEmailChangeStartReceipt,
  parseAccountEmailChangeVerifyRequest, parseAccountEmailChangeReceipt, parseAccountStepUpHeader,
} from '@lwcc/contracts/identity-email-v2';
import type {
  EmailVerificationAction, EmailRequirement, EmailPolicy,
  AdminEmailPolicyUpdateCommand,
} from '@lwcc/contracts/identity-email-v2';
import { generateRandomString } from 'better-auth/crypto';
import { generateAuthenticationOptions, verifyAuthenticationResponse } from '@simplewebauthn/server';
import type { AuthenticationResponseJSON, AuthenticatorTransport } from '@simplewebauthn/server';
import { base64 } from '@better-auth/utils/base64';
import { ApiFailure, fail } from '@lwcc/edge-core/errors';
import { profileSafetyRejection } from './identity-content-safety.ts';
import { requireOrigin } from './authz.ts';
import { enforceRateLimit, rateLimitClientIp } from './identity-rate-limit.ts';
import { isPlaceholderInvalidEmail, verifyLegacyPassword } from './identity-better-auth.ts';
import { IdentityFailure, IamUnavailableError, type IdentityResolution } from './identity-runtime.ts';
import type { AppDependencies } from './ports.ts';
import type { EmailDeliveryPort } from './email-delivery.ts';
import { verificationCodeEmail, emailChangedNotificationEmail } from './email-delivery.ts';

export const EMAIL_STEP_UP_COOKIE_NAME = 'email_stepup';
export const PASSKEY_STEP_UP_COOKIE_NAME = 'passkey_stepup';
export const EMAIL_CHANGE_COOKIE_NAME = 'email_change';
const EMAIL_STEP_UP_PREFIX = 'email-stepup-';
const PASSKEY_STEP_UP_PREFIX = 'passkey-stepup-';
const EMAIL_CHANGE_PREFIX = 'email-change-';
const MAX_ATTEMPTS = 5;
const LOCKOUT_THRESHOLD = 10;
const LOCKOUT_SECONDS = 900;

const utf8Encoder = new TextEncoder();
function bytesToBase64url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url');
}
function base64urlToBytes(value: string): Uint8Array {
  return new Uint8Array(Buffer.from(value, 'base64url'));
}

// ---- policy reads --------------------------------------------------------------------------

export async function readEmailPolicy(db: D1Database): Promise<EmailPolicy> {
  const rows = await db.prepare('SELECT action, requirement FROM identity_email_policy').all<{ action: string; requirement: string }>();
  const policy = { ...DEFAULT_EMAIL_POLICY };
  for (const row of rows.results ?? []) {
    if ((EMAIL_VERIFICATION_ACTIONS as readonly string[]).includes(row.action)
      && (EMAIL_REQUIREMENTS as readonly string[]).includes(row.requirement)) {
      policy[row.action as EmailVerificationAction] = row.requirement as EmailRequirement;
    }
  }
  return policy;
}

export async function readPolicyRequirement(db: D1Database, action: EmailVerificationAction): Promise<EmailRequirement> {
  const row = await db.prepare('SELECT requirement FROM identity_email_policy WHERE action = ?').bind(action).first<{ requirement: string }>();
  if (!row || !(EMAIL_REQUIREMENTS as readonly string[]).includes(row.requirement)) {
    throw new IamUnavailableError(`email policy row missing for ${action}`);
  }
  return row.requirement as EmailRequirement;
}

export interface AccountFactors {
  address: string | null;
  verified: boolean;
  email: boolean;
  passkey: boolean;
}

export async function readAccountFactors(db: D1Database, userId: string): Promise<AccountFactors> {
  const user = await db.prepare('SELECT email, emailVerified FROM user WHERE id = ?').bind(userId).first<{ email: string; emailVerified: number }>();
  if (!user) throw new IamUnavailableError('account factors user row missing');
  const realEmail = !isPlaceholderInvalidEmail(user.email) && isRealEmailAddress(user.email);
  const passkey = await db.prepare('SELECT count(*) AS n FROM passkey WHERE userId = ?').bind(userId).first<{ n: number }>();
  return {
    address: realEmail ? user.email : null,
    verified: realEmail && user.emailVerified === 1,
    email: realEmail && user.emailVerified === 1,
    passkey: Number(passkey?.n ?? 0) > 0,
  };
}

// ---- account step-up proof -----------------------------------------------------------------

export type AccountFactor = 'password' | 'email' | 'passkey';
const PASSPORT_STEP_UP_ACTIONS = ['passkey.register', 'passkey.single_factor', 'totp.manage'] as const;
export type PassportStepUpAction = (typeof PASSPORT_STEP_UP_ACTIONS)[number];
type AccountStepUpAction = EmailVerificationAction | PassportStepUpAction;

interface AccountStepUpPayload {
  userId: string;
  sessionPublicId: string;
  role: string;
  iamRevision: number;
  authzRevision: number;
  action: AccountStepUpAction;
  nonce?: string;
  factors: AccountFactor[];
  verifiedAt: number;
  expiresAt: number;
}

export function mintAccountStepUp(
  secret: string,
  actor: Pick<IdentityResolution, 'userId' | 'sessionPublicId' | 'role' | 'iamRevision' | 'authzRevision'>,
  action: AccountStepUpAction,
  factors: AccountFactor[],
  now: number,
): string {
  const payload: AccountStepUpPayload = {
    userId: actor.userId, sessionPublicId: actor.sessionPublicId, role: actor.role,
    iamRevision: actor.iamRevision, authzRevision: actor.authzRevision,
    action, factors, verifiedAt: now, expiresAt: now + ACCOUNT_STEP_UP_TTL_MS,
    ...((PASSPORT_STEP_UP_ACTIONS as readonly string[]).includes(action) ? { nonce: crypto.randomUUID() } : {}),
  };
  const body = bytesToBase64url(utf8Encoder.encode(JSON.stringify(payload)));
  const signature = createHmac('sha256', secret).update(body).digest('base64url');
  return `${body}.${signature}`;
}

export function verifyAccountStepUpProof(
  secret: string, token: unknown, resolution: IdentityResolution, action: AccountStepUpAction, now: number,
): AccountStepUpPayload {
  if (typeof token !== 'string' || !token.includes('.')) throw new IdentityFailure('precondition_failed', 'account_step_up_missing');
  const [body, signature, extra] = token.split('.');
  if (extra !== undefined || !/^[A-Za-z0-9_-]+$/.test(body)) {
    throw new IdentityFailure('precondition_failed', 'account_step_up_invalid');
  }
  const expected = createHmac('sha256', secret).update(body).digest('base64url');
  const left = utf8Encoder.encode(signature ?? '');
  const right = utf8Encoder.encode(expected);
  if (left.length !== right.length || !timingSafeEqual(left, right)) {
    throw new IdentityFailure('precondition_failed', 'account_step_up_invalid');
  }
  let payload: AccountStepUpPayload;
  try { payload = JSON.parse(new TextDecoder().decode(base64urlToBytes(body))) as AccountStepUpPayload; } catch {
    throw new IdentityFailure('precondition_failed', 'account_step_up_invalid');
  }
  if (payload.action !== action
    || payload.userId !== resolution.userId
    || payload.sessionPublicId !== resolution.sessionPublicId
    || payload.role !== resolution.role
    || payload.iamRevision !== resolution.iamRevision
    || payload.authzRevision !== resolution.authzRevision
    || !Array.isArray(payload.factors) || payload.factors.length < 1
    || !Number.isFinite(payload.verifiedAt) || payload.verifiedAt > now || payload.verifiedAt < now - ACCOUNT_STEP_UP_TTL_MS
    || !Number.isFinite(payload.expiresAt) || payload.expiresAt <= now || payload.expiresAt > payload.verifiedAt + ACCOUNT_STEP_UP_TTL_MS) {
    throw new IdentityFailure('precondition_failed', 'account_step_up_stale');
  }
  return payload;
}

export async function gatePassportStepUp(
  db: D1Database, secret: string, actor: IdentityResolution, action: PassportStepUpAction,
  factor: 'email' | 'passkey', request: Request, now: number, consume: boolean,
): Promise<void> {
  const header = request.headers.get(ACCOUNT_STEP_UP_HEADER);
  if (!header) throw new IdentityFailure('precondition_failed', 'account_step_up_required');
  let proof = header;
  if (header.startsWith('{')) {
    try {
      const proofs = parseAccountStepUpHeader(JSON.parse(header));
      if (proofs?.length === 1) proof = proofs[0];
    } catch { /* handled by proof validation */ }
  }
  const payload = verifyAccountStepUpProof(secret, proof, actor, action, now);
  if (payload.factors.length !== 1 || payload.factors[0] !== factor) {
    throw new IdentityFailure('precondition_failed', 'account_step_up_invalid');
  }
  if (consume) {
    const result = await db.prepare(`INSERT INTO identity_account_step_up_consumptions
      (proof_digest, action, user_id, consumed_at_ms) VALUES (?, ?, ?, ?)
      ON CONFLICT(proof_digest) DO NOTHING`)
      .bind(createHash('sha256').update(proof).digest('hex'), action, actor.userId, now).run();
    if (result.meta.changes !== 1) throw new IdentityFailure('precondition_failed', 'account_step_up_invalid');
  } else {
    await assertProofsUnconsumed(db, [proof]);
  }
}

export function requirementSatisfied(requirement: EmailRequirement, factors: AccountFactor[]): boolean {
  switch (requirement) {
    case 'none': return true;
    case 'email': return factors.includes('email');
    case 'passkey': return factors.includes('passkey');
    case 'email_and_passkey': return factors.includes('email') && factors.includes('passkey');
    case 'email_or_passkey': return factors.includes('email') || factors.includes('passkey');
  }
}

// Fail-closed factor availability (freeze ruling 7): a required factor the user
// has not registered rejects with guidance, never a silent downgrade.
export function assertFactorsAvailable(requirement: EmailRequirement, available: AccountFactors): void {
  const needEmail = requirement === 'email' || requirement === 'email_and_passkey';
  const needPasskey = requirement === 'passkey' || requirement === 'email_and_passkey';
  const either = requirement === 'email_or_passkey';
  if (needEmail && !available.email) throw new IdentityFailure('precondition_failed', 'email_not_bound');
  if (needPasskey && !available.passkey) throw new IdentityFailure('precondition_failed', 'passkey_not_registered');
  if (either && !available.email && !available.passkey) throw new IdentityFailure('precondition_failed', 'email_not_bound');
}

// Single-use pre-check: a consumed proof rejects cleanly (403) instead of letting
// the consumption INSERT hit the primary-key constraint as a raw 503. The batch
// INSERT still guards the concurrent race.
export async function assertProofsUnconsumed(db: D1Database, proofs: string[]): Promise<void> {
  for (const proof of proofs) {
    const digest = createHash('sha256').update(proof).digest('hex');
    const used = await db.prepare('SELECT proof_digest FROM identity_account_step_up_consumptions WHERE proof_digest = ?').bind(digest).first();
    if (used) throw new IdentityFailure('precondition_failed', 'account_step_up_invalid');
  }
}

// The operation gate: reads the policy, validates the carried proofs against the
// actor binding and the requirement, and returns the single-use consumption
// statements the caller commits in the SAME batch as the operation write.
export async function gateAccountOperation(
  db: D1Database, secret: string, resolution: IdentityResolution, action: EmailVerificationAction,
  request: Request, now: number,
): Promise<D1PreparedStatement[]> {
  const requirement = await readPolicyRequirement(db, action);
  if (requirement === 'none') return [];
  const available = await readAccountFactors(db, resolution.userId);
  assertFactorsAvailable(requirement, available);
  const header = request.headers.get(ACCOUNT_STEP_UP_HEADER);
  if (!header) throw new IdentityFailure('precondition_failed', 'account_step_up_required');
  let proofs: string[] | null = null;
  try { proofs = parseAccountStepUpHeader(JSON.parse(header)); } catch { proofs = null; }
  if (!proofs) throw new IdentityFailure('precondition_failed', 'account_step_up_required');
  // F17: dedupe intra-request duplicates so two identical proofs cannot collide
  // on the consumption primary key as a raw 503.
  proofs = [...new Set(proofs)];
  const payloads = proofs.map((proof) => verifyAccountStepUpProof(secret, proof, resolution, action, now));
  const factors = [...new Set(payloads.flatMap((payload) => payload.factors))];
  if (!requirementSatisfied(requirement, factors)) throw new IdentityFailure('precondition_failed', 'account_step_up_invalid');
  await assertProofsUnconsumed(db, proofs);
  return proofs.map((proof) => db.prepare(
    'INSERT INTO identity_account_step_up_consumptions (proof_digest, action, user_id, consumed_at_ms) VALUES (?, ?, ?, ?)',
  ).bind(createHash('sha256').update(proof).digest('hex'), action, resolution.userId, now));
}

// ---- signed cookie helpers (better-call HMAC parity, passkey-2fa idiom) ---------------------

export function signCookieValue(secret: string, identifier: string): string {
  const signature = createHmac('sha256', secret).update(identifier).digest('base64');
  return `${identifier}.${signature}`;
}

export function readSignedCookieValue(cookieHeader: string | null, cookieName: string, secret: string): string | null {
  if (!cookieHeader) return null;
  // F14: exact wire-name match (bare or __Secure- prefix), never a suffix scan.
  const wireNames = [`better-auth.${cookieName}`, `__Secure-better-auth.${cookieName}`];
  const pair = cookieHeader.split(';').map((part) => part.trim())
    .find((part) => wireNames.includes(part.slice(0, part.indexOf('='))));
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

function setSignedCookieHeader(response: Response, cookieName: string, identifier: string, secret: string, maxAgeSeconds: number, secure: boolean): void {
  const wireName = `${secure ? '__Secure-' : ''}better-auth.${cookieName}`;
  response.headers.append('Set-Cookie', `${wireName}=${encodeURIComponent(signCookieValue(secret, identifier))}; Path=/; Max-Age=${maxAgeSeconds}; HttpOnly; SameSite=Lax${secure ? '; Secure' : ''}`);
}

function expireCookieHeader(response: Response, cookieName: string, secure: boolean): void {
  const wireName = `${secure ? '__Secure-' : ''}better-auth.${cookieName}`;
  response.headers.append('Set-Cookie', `${wireName}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax${secure ? '; Secure' : ''}`);
}

// ---- verification-row helpers (raw D1, same table the engine plugins use) -------------------

function codeHash(secret: string, code: string): string {
  return createHmac('sha256', secret).update(code).digest('hex');
}

function generateCode(): string {
  const bytes = new Uint32Array(1);
  let value: number;
  do { crypto.getRandomValues(bytes); value = bytes[0]; } while (value >= 4_294_000_000);
  return String(value % 1_000_000).padStart(6, '0');
}

function safeEqualHex(left: string, right: string): boolean {
  const a = Buffer.from(left, 'utf8'), b = Buffer.from(right, 'utf8');
  return a.length === b.length && timingSafeEqual(a, b);
}

async function insertVerification(db: D1Database, identifier: string, value: string, expiresAt: Date, now: number): Promise<void> {
  const createdAt = new Date(now).toISOString();
  await db.prepare('INSERT INTO verification (id, identifier, value, expiresAt, createdAt, updatedAt) VALUES (?, ?, ?, ?, ?, ?)')
    .bind(crypto.randomUUID(), identifier, value, expiresAt.toISOString(), createdAt, createdAt).run();
}

// EMAIL_VERIFICATION_FREEZE remediation F1/F2: every account-side challenge read
// is expiry-gated (the raw D1 face does not ride the engine adapter's global
// sweep), and counters consume atomically via DELETE…RETURNING so concurrent
// wrong-code requests cannot undercount the budget (passkey-2fa consume idiom).
async function findVerification(db: D1Database, identifier: string, now: number): Promise<{ value: string; expiresAt: string } | null> {
  return db.prepare('SELECT value, expiresAt FROM verification WHERE identifier = ? AND expiresAt > ?')
    .bind(identifier, new Date(now).toISOString()).first<{ value: string; expiresAt: string }>();
}

async function consumeVerification(db: D1Database, identifier: string, now: number): Promise<{ value: string; expiresAt: string } | null> {
  return db.prepare('DELETE FROM verification WHERE identifier = ? AND expiresAt > ? RETURNING value, expiresAt')
    .bind(identifier, new Date(now).toISOString()).first<{ value: string; expiresAt: string }>();
}

async function deleteVerification(db: D1Database, identifier: string): Promise<void> {
  await db.prepare('DELETE FROM verification WHERE identifier = ?').bind(identifier).run();
}

async function assertNotLocked(db: D1Database, lockId: string, now: number): Promise<void> {
  const lock = await findVerification(db, lockId, now);
  if (lock && Number(lock.value) > now) throw new IdentityFailure('precondition_failed', 'email_code_locked');
}

async function recordFailure(db: D1Database, failureId: string, lockId: string, windowEnd: Date, now: number): Promise<void> {
  // Atomic consume: only the winner of the DELETE increments; an expired failure
  // row reads as absent so the count resets after the window (no permanent re-lock).
  const prior = await consumeVerification(db, failureId, now);
  const parsed = prior ? Number(prior.value) : 0;
  const count = (Number.isInteger(parsed) && parsed >= 0 ? parsed : 0) + 1;
  const expiresAt = prior ? new Date(prior.expiresAt) : windowEnd;
  await insertVerification(db, failureId, `${count}`, expiresAt, now);
  if (count >= LOCKOUT_THRESHOLD) {
    await deleteVerification(db, lockId);
    await insertVerification(db, lockId, `${now + LOCKOUT_SECONDS * 1000}`, new Date(now + LOCKOUT_SECONDS * 1000), now);
  }
}

interface AttemptBudget { recordFailure: () => Promise<void>; restore: () => Promise<void> }

async function beginAttempt(db: D1Database, attemptsId: string, expiresAt: Date, now: number): Promise<AttemptBudget> {
  const row = await consumeVerification(db, attemptsId, now);
  if (!row) throw new IdentityFailure('precondition_failed', 'account_step_up_missing');
  const parsed = Number(row.value);
  const attempts = Number.isInteger(parsed) && parsed >= 0 ? parsed : MAX_ATTEMPTS;
  if (attempts >= MAX_ATTEMPTS) {
    throw new IdentityFailure('precondition_failed', 'email_code_locked');
  }
  const rearm = async (count: number): Promise<void> => {
    await deleteVerification(db, attemptsId);
    await insertVerification(db, attemptsId, `${count}`, expiresAt, now);
  };
  return { recordFailure: () => rearm(attempts + 1), restore: () => rearm(attempts) };
}

// ---- admin policy update (freeze §6: rides identity:system:update CAS + audit) ---------------

const AUDIT_INSERT = `INSERT INTO identity_admin_audit
  (audit_id, actor_id, actor_role, action, target_kind, target_id, reason, metadata_json, created_at)
  VALUES (?, ?, 'admin', 'identity:system:update', ?, ?, ?, ?, ?)`;
const CAS_GUARD = "SELECT json(CASE WHEN changes() = 1 THEN 'true' ELSE 'identity revision conflict' END) AS complete";

export async function adminEmailPolicyUpdate(
  db: D1Database,
  actorId: string,
  command: AdminEmailPolicyUpdateCommand,
  now: () => number = Date.now,
  consumption?: D1PreparedStatement,
): Promise<{ ok: true; revision: number; updatedAt: string } | { ok: false; code: 'identity_revision_conflict' | 'precondition_failed'; detailCode: string }> {
  const state = await db.prepare('SELECT revision FROM identity_system_state WHERE singleton = 1').first<{ revision: number }>();
  if (!state) throw new IamUnavailableError('identity system state unreadable');
  if (command.expectedRevision !== state.revision) {
    return { ok: false, code: 'identity_revision_conflict', detailCode: `expected ${command.expectedRevision} observed ${state.revision}` };
  }
  const at = now();
  const auditId = `iau-${at}-email-policy-${actorId.slice(0, 8)}`;
  const patches = Object.entries(command.patch) as [EmailVerificationAction, EmailRequirement][];
  try {
    await db.batch([
      db.prepare('UPDATE identity_system_state SET revision = revision + 1 WHERE singleton = 1 AND revision = ?').bind(state.revision),
      db.prepare(CAS_GUARD),
      ...patches.map(([action, requirement]) => db.prepare(
        'UPDATE identity_email_policy SET requirement = ?, updated_at_ms = ? WHERE action = ?',
      ).bind(requirement, at, action)),
      db.prepare(CAS_GUARD),
      ...(consumption ? [consumption] : []),
      db.prepare(AUDIT_INSERT).bind(auditId, actorId, 'identity_system', 'email-policy', command.reason,
        JSON.stringify({ patch: command.patch, expectedRevision: command.expectedRevision }), at),
    ]);
  } catch (error) {
    const message = String(error);
    if (/identity revision conflict|malformed JSON/i.test(message)) {
      return { ok: false, code: 'identity_revision_conflict', detailCode: `expected ${command.expectedRevision} observed changed` };
    }
    if (/CHECK constraint|UNIQUE constraint failed: identity_admin_audit/i.test(message)) {
      return { ok: false, code: 'precondition_failed', detailCode: message.slice(0, 80) };
    }
    throw error;
  }
  return { ok: true, revision: state.revision + 1, updatedAt: new Date(at).toISOString() };
}

// ---- mount: account security face + email change face ----------------------------------------

interface EmailContext {
  req: { raw: Request; url: string; header: (name: string) => string | undefined; param: (key: string) => string };
  get: (key: 'requestId') => string;
  json: (body: unknown, status?: number) => Response;
}

export function emailError(c: EmailContext, error: unknown): Response {
  const gate = emailGateFailureResponse(c, error);
  if (gate) return gate;
  if (error instanceof IdentityFailure) {
    const status = error.code === 'not_authorized' ? 401 : error.code === 'identity_revision_conflict' ? 409 : 400;
    return c.json({ ok: false, error: { code: error.code, message: error.detailCode, requestId: c.get('requestId'), detailCode: error.detailCode } }, status);
  }
  if (error instanceof ApiFailure) {
    return c.json({ error: { code: error.code, message: error.message, requestId: c.get('requestId'), detailCode: error.detailCode } }, error.status);
  }
  throw error;
}

// Shared gate-failure renderer for the host handlers that embed the policy gate
// (compat profile / avatar / change-password / unlink). Returns null when the
// error is not an email-gate failure so the host keeps its own frozen envelope.
const EMAIL_GATE_DETAIL_CODES = new Set([
  'email_code_locked', 'email_not_bound', 'passkey_not_registered',
  'account_step_up_required', 'account_step_up_invalid', 'account_step_up_stale', 'account_step_up_missing',
  'email_in_use', 'email_delivery_not_ready', 'email_send_failed',
  'invalid_code', 'invalid_email', 'email_change_conflict',
  'policy_email_not_required', 'policy_passkey_not_required',
]);

export function emailGateFailureResponse(
  c: { get: (key: 'requestId') => string; json: (body: unknown, status?: number) => Response },
  error: unknown,
): Response | null {
  if (error instanceof IdentityFailure && EMAIL_GATE_DETAIL_CODES.has(error.detailCode)) {
    const status = error.detailCode === 'email_code_locked' ? 429
      : error.detailCode === 'email_not_bound' || error.detailCode === 'passkey_not_registered'
        || error.detailCode === 'account_step_up_required' || error.detailCode === 'account_step_up_invalid'
        || error.detailCode === 'account_step_up_stale' || error.detailCode === 'account_step_up_missing' ? 403
        : error.detailCode === 'email_in_use' || error.detailCode === 'email_change_conflict' ? 409
          : error.detailCode === 'email_delivery_not_ready' || error.detailCode === 'email_send_failed' ? 503
            : 400;
    return c.json({ ok: false, error: { code: error.code, message: error.detailCode, requestId: c.get('requestId'), detailCode: error.detailCode } }, status);
  }
  if (error instanceof IamUnavailableError) {
    return c.json({ error: { code: 'service_unavailable', message: '身份服务暂不可用。', requestId: c.get('requestId') } }, 503);
  }
  return null;
}

export function passportSecurityError(c: { get: (key: 'requestId') => string; json: (body: unknown, status?: number) => Response },
  code: string, status: 400 | 403 | 404 | 409 | 429): Response {
  return c.json({ ok: false, error: { code, detailCode: code, message: code, requestId: c.get('requestId') } }, status);
}

export function requirePassportOrigin(deps: AppDependencies, request: Request, options?: { sameOriginGet: true }): void {
  const origin = deps.passportOrigin ?? (deps.identityRuntime ? new URL(deps.identityRuntime.internal.baseURL).origin : undefined);
  const site = request.headers.get('Sec-Fetch-Site');
  const getOrigin = options?.sameOriginGet && request.method === 'GET' && (site === 'same-origin' || site === null)
    ? new URL(request.url).origin : null;
  requireOrigin(origin ? [origin] : undefined, request.headers.get('Origin') ?? getOrigin);
}

export function normalizePasskeyName(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const name = value.replace(/[\p{Cc}\p{Cf}\uD800-\uDFFF]/gu, '').trim();
  return name && [...name].length <= 64 ? name : null;
}

async function readJson(c: EmailContext): Promise<unknown> {
  try { return await c.req.raw.json(); } catch { throw new IdentityFailure('precondition_failed', 'invalid_json'); }
}

export function mountIdentityEmail<E extends { Variables: { requestId: string } }>(app: Hono<E>, deps: AppDependencies): void {
  const runtime = deps.identityRuntime;
  if (!runtime) return;
  const db = runtime.internal.db;
  const secret = runtime.internal.secret;
  const now = () => (deps.now ?? Date.now)();
  const delivery = (): EmailDeliveryPort => runtime.internal.emailDelivery ?? { ready: false, send: async () => ({ ok: false, code: 'email_delivery_not_ready' }) };
  const secure = Boolean(runtime.internal.secureCookies);
  const actor = async (c: EmailContext): Promise<IdentityResolution> => {
    const result = await runtime.resolve(c.req.header('Cookie') ?? null);
    if (result.session === null) throw new IdentityFailure('not_authorized', 'unauthenticated');
    return result.resolution;
  };
  // F4: account security writes carry an Origin gate under the governance
  // assembly (freeze §3.1). SameSite=Lax + the JSON CORS preflight remain the
  // baseline; the exact-Origin check closes the same-site subdomain foothold.
  const requireWriteOrigin = (c: EmailContext): void => {
    if (deps.passportOrigin) requireOrigin([deps.passportOrigin], c.req.header('Origin') ?? null);
  };
  // F2: house IP backstop on the code-consuming faces (the atomic counters above
  // prevent undercounting; this throttles parallel brute-force attempts).
  const throttleWrite = async (c: EmailContext, kind: string): Promise<void> => {
    try {
      await enforceRateLimit(db, { kind, subject: rateLimitClientIp(c.req.raw), limit: 20, now: now() });
    } catch (error) {
      if (error instanceof ApiFailure && error.code === 'quota_exceeded') {
        throw new IdentityFailure('precondition_failed', 'email_code_locked');
      }
      throw error;
    }
  };

  // §4.2 read face: email state + factor availability + current policy.
  app.get('/api/account/security', async (c) => {
    try {
      const resolved = await actor(c as unknown as EmailContext);
      const factors = await readAccountFactors(db, resolved.userId);
      const policy = await readEmailPolicy(db);
      const state = {
        contractVersion: COMMUNITY_CONTRACT_VERSION, schemaVersion: EMAIL_SCHEMA_VERSION,
        email: { address: factors.address, verified: factors.verified },
        factors: { email: factors.email, passkey: factors.passkey },
        policy,
      };
      const validated = parseAccountSecurityState(state);
      if (!validated) throw new IamUnavailableError('account security state failed outlet DTO validation');
      return c.json(validated);
    } catch (error) { return emailError(c as unknown as EmailContext, error); }
  });

  app.get('/api/account/security/methods', async (c) => {
    try {
      const resolved = await actor(c as unknown as EmailContext);
      const methods = await db.prepare(`SELECT
        (SELECT count(DISTINCT credentialID) FROM passkey WHERE userId = u.id) AS passkey_count,
        p.passkey_single_factor, p.totp_enabled
        FROM user u LEFT JOIN user_security_preferences p ON p.user_id = u.id WHERE u.id = ?`)
        .bind(resolved.userId).first<{ passkey_count: number; passkey_single_factor: number | null; totp_enabled: number | null }>();
      if (!methods) throw new IamUnavailableError('account security preferences user row missing');
      return c.json({
        passkeyCount: methods.passkey_count,
        passkeySingleFactor: methods.passkey_single_factor === 1,
        totpEnabled: methods.totp_enabled === 1,
        totpExperimental: true,
      });
    } catch (error) { return emailError(c as unknown as EmailContext, error); }
  });

  app.patch('/api/account/passkeys/:id', async (c) => {
    const ec = c as unknown as EmailContext;
    try {
      requirePassportOrigin(deps, c.req.raw);
      const resolved = await actor(ec);
      const body = await passportBody(ec);
      const name = normalizePasskeyName(body.name);
      if (!name) return passportSecurityError(ec, 'invalid_passkey_name', 400);
      const id = c.req.param('id');
      const owned = await db.prepare('SELECT 1 FROM passkey WHERE id = ? AND userId = ?').bind(id, resolved.userId).first();
      if (!owned) return passportSecurityError(ec, 'passkey_not_found', 404);
      const rejection = await profileSafetyRejection(deps.contentSafety, 'passkey', id, name);
      if (rejection) return rejection;
      const result = await db.prepare('UPDATE passkey SET name = ? WHERE id = ? AND userId = ?').bind(name, id, resolved.userId).run();
      if (result.meta.changes !== 1) return passportSecurityError(ec, 'passkey_not_found', 404);
      return c.json({ ok: true, id, name });
    } catch (error) { return emailError(ec, error); }
  });

  app.post('/api/account/security/passkey-single-factor', async (c) => {
    const ec = c as unknown as EmailContext;
    try {
      requirePassportOrigin(deps, c.req.raw);
      const resolved = await actor(ec);
      const body = await passportBody(ec);
      if (typeof body.enabled !== 'boolean') return passportSecurityError(ec, 'invalid_request', 400);
      await gatePassportStepUp(db, secret, resolved, 'passkey.single_factor', 'passkey', c.req.raw, now(), true);
      const at = new Date(now()).toISOString();
      const enabled = body.enabled ? 1 : 0;
      const updated = await db.prepare(`INSERT INTO user_security_preferences(user_id, passkey_single_factor, updated_at)
        SELECT ?, ?, ? WHERE ? = 0 OR (SELECT count(DISTINCT credentialID) FROM passkey WHERE userId = ?) >= 2
        ON CONFLICT(user_id) DO UPDATE SET passkey_single_factor = excluded.passkey_single_factor, updated_at = excluded.updated_at`)
        .bind(resolved.userId, enabled, at, enabled, resolved.userId).run();
      if (updated.meta.changes !== 1) return passportSecurityError(ec, 'passkey_min_two_required', 400);
      return c.json({ enabled: body.enabled });
    } catch (error) { return emailError(ec, error); }
  });

  const passportEmailCookie = 'passkey_register_email';
  const passportPasskeyCookie = 'passport_stepup';
  const passportEmailPrefix = 'passkey-register-email-';
  const passportPasskeyPrefix = 'passport-stepup-';
  const passportTtl = ACCOUNT_STEP_UP_TTL_MS / 1000;
  const passportAction = (action: unknown): PassportStepUpAction => {
    if (action === undefined) return 'passkey.register';
    if (action === 'passkey.register' || action === 'passkey.single_factor' || action === 'totp.manage') return action;
    throw new IdentityFailure('precondition_failed', 'invalid_request');
  };
  const passportBody = async (c: EmailContext): Promise<Record<string, unknown>> => {
    if (!c.req.raw.body) return {};
    const body = await readJson(c);
    if (!body || typeof body !== 'object' || Array.isArray(body)) throw new IdentityFailure('precondition_failed', 'invalid_request');
    return body as Record<string, unknown>;
  };

  app.post('/api/account/passkeys/register/email/send', async (c) => {
    const ec = c as unknown as EmailContext;
    try {
      requirePassportOrigin(deps, c.req.raw);
      const resolved = await actor(ec);
      const factors = await readAccountFactors(db, resolved.userId);
      if (factors.passkey) return passportSecurityError(ec, 'passkey_stepup_required', 400);
      if (!factors.email || !factors.address) return passportSecurityError(ec, 'email_not_bound', 403);
      if (!delivery().ready) throw new IdentityFailure('precondition_failed', 'email_delivery_not_ready');
      await enforceRateLimit(db, { kind: 'email-send-user', subject: resolved.userId, limit: 3, now: now() });
      await assertNotLocked(db, `${EMAIL_STEP_UP_PREFIX}lock-${resolved.userId}`, now());
      const identifier = `${passportEmailPrefix}${generateRandomString(20)}`;
      const expiresAt = new Date(now() + EMAIL_CODE_TTL_SECONDS * 1000);
      const code = generateCode();
      await insertVerification(db, identifier, JSON.stringify({
        userId: resolved.userId, sessionPublicId: resolved.sessionPublicId, action: 'passkey.register',
        address: factors.address, codeHash: codeHash(secret, `${identifier}:${code}`),
      }), expiresAt, now());
      const outcome = await delivery().send({ ...verificationCodeEmail({ purpose: 'step-up', code, minutes: EMAIL_CODE_TTL_SECONDS / 60 }), to: factors.address });
      if (!outcome.ok) {
        await deleteVerification(db, identifier);
        throw new IdentityFailure('precondition_failed', outcome.code);
      }
      const response = c.json({ ok: true, action: 'passkey.register', expiresAt: expiresAt.getTime() });
      setSignedCookieHeader(response, passportEmailCookie, identifier, secret, EMAIL_CODE_TTL_SECONDS, secure);
      return response;
    } catch (error) { return emailError(ec, error); }
  });

  app.post('/api/account/passkeys/register/passkey/options', async (c) => {
    const ec = c as unknown as EmailContext;
    try {
      requirePassportOrigin(deps, c.req.raw);
      const resolved = await actor(ec);
      const action = passportAction((await passportBody(ec)).action);
      const rows = await db.prepare('SELECT credentialID, transports FROM passkey WHERE userId = ?').bind(resolved.userId)
        .all<{ credentialID: string; transports: string | null }>();
      if (!rows.results.length) throw new IdentityFailure('precondition_failed', 'passkey_not_registered');
      await throttleWrite(ec, 'passport-passkey-options-ip');
      const options = await generateAuthenticationOptions({
        rpID: deps.passkeyRpId ?? 'livewith.cc', userVerification: 'required',
        allowCredentials: rows.results.map((row) => ({
          id: row.credentialID, transports: (row.transports?.split(',').filter(Boolean) ?? []) as AuthenticatorTransport[],
        })),
      });
      const identifier = `${passportPasskeyPrefix}${generateRandomString(20)}`;
      await insertVerification(db, identifier, JSON.stringify({
        userId: resolved.userId, sessionPublicId: resolved.sessionPublicId, action, expectedChallenge: options.challenge,
      }), new Date(now() + ACCOUNT_STEP_UP_TTL_MS), now());
      const response = c.json(options);
      setSignedCookieHeader(response, passportPasskeyCookie, identifier, secret, passportTtl, secure);
      return response;
    } catch (error) { return emailError(ec, error); }
  });

  app.post('/api/account/passkeys/register/step-up', async (c) => {
    const ec = c as unknown as EmailContext;
    try {
      requirePassportOrigin(deps, c.req.raw);
      const resolved = await actor(ec);
      await throttleWrite(ec, 'passport-stepup-ip');
      const body = await passportBody(ec);
      const action = passportAction(body.action);
      const factors = await readAccountFactors(db, resolved.userId);
      const method = body.method;
      if (method !== 'email' && method !== 'passkey') fail('validation_failed');
      if (method === 'email' && (factors.passkey || action !== 'passkey.register')) {
        return passportSecurityError(ec, 'passkey_stepup_required', 400);
      }
      if (method === 'passkey' && !factors.passkey) throw new IdentityFailure('precondition_failed', 'passkey_not_registered');
      const cookie = method === 'email' ? passportEmailCookie : passportPasskeyCookie;
      const prefix = method === 'email' ? passportEmailPrefix : passportPasskeyPrefix;
      const identifier = readSignedCookieValue(ec.req.header('Cookie') ?? null, cookie, secret);
      if (!identifier?.startsWith(prefix)) throw new IdentityFailure('precondition_failed', 'account_step_up_missing');
      const record = await findVerification(db, identifier, now());
      if (!record) throw new IdentityFailure('precondition_failed', 'account_step_up_missing');
      const pending = JSON.parse(record.value) as {
        userId: string; sessionPublicId: string; action: string; address?: string; codeHash?: string; expectedChallenge?: string;
      };
      if (pending.userId !== resolved.userId || pending.sessionPublicId !== resolved.sessionPublicId || pending.action !== action) {
        throw new IdentityFailure('precondition_failed', 'account_step_up_invalid');
      }
      if (method === 'email') {
        if (!factors.email || !factors.address) return passportSecurityError(ec, 'email_not_bound', 403);
        if (pending.address !== factors.address || !pending.codeHash) throw new IdentityFailure('precondition_failed', 'account_step_up_invalid');
        if (typeof body.code !== 'string' || !/^\d{6}$/.test(body.code)) throw new IdentityFailure('precondition_failed', 'invalid_code');
        const lockId = `${EMAIL_STEP_UP_PREFIX}lock-${resolved.userId}`;
        await assertNotLocked(db, lockId, now());
        await enforceRateLimit(db, { kind: 'passkey-register-email-challenge', subject: identifier, limit: MAX_ATTEMPTS, now: now() });
        await enforceRateLimit(db, { kind: 'passkey-register-email-user', subject: resolved.userId, limit: LOCKOUT_THRESHOLD, now: now() });
        if (!safeEqualHex(codeHash(secret, `${identifier}:${body.code}`), pending.codeHash)) {
          throw new IdentityFailure('precondition_failed', 'invalid_code');
        }
        if (!await consumeVerification(db, identifier, now())) throw new IdentityFailure('precondition_failed', 'account_step_up_missing');
      } else {
        const response = body.response as AuthenticationResponseJSON | undefined;
        if (typeof response?.id !== 'string' || !pending.expectedChallenge) throw new IdentityFailure('precondition_failed', 'account_step_up_invalid');
        const credential = await db.prepare('SELECT credentialID, publicKey, counter FROM passkey WHERE credentialID = ? AND userId = ?')
          .bind(response.id, resolved.userId).first<{ credentialID: string; publicKey: string; counter: number }>();
        if (!credential) throw new IdentityFailure('precondition_failed', 'account_step_up_invalid');
        if (!await consumeVerification(db, identifier, now())) throw new IdentityFailure('precondition_failed', 'account_step_up_missing');
        const result = await verifyAuthenticationResponse({
          response, expectedChallenge: pending.expectedChallenge, expectedOrigin: deps.passkeyOrigins ?? [],
          expectedRPID: deps.passkeyRpId ?? 'livewith.cc', requireUserVerification: true,
          credential: { id: credential.credentialID, publicKey: base64.decode(credential.publicKey), counter: credential.counter },
        }).catch(() => null);
        if (!result?.verified) throw new IdentityFailure('precondition_failed', 'account_step_up_invalid');
      }
      const response = c.json({ ok: true, proof: mintAccountStepUp(secret, resolved, action, [method], now()) });
      expireCookieHeader(response, cookie, secure);
      return response;
    } catch (error) { return emailError(ec, error); }
  });

  // §4.2 email factor challenge: code to the CURRENT bound email.
  app.post('/api/account/security/email/send', async (c) => {
    try {
      const ec = c as unknown as EmailContext;
      const resolved = await actor(ec);
      requireWriteOrigin(ec);
      const body = await readJson(ec) as { action?: unknown };
      const action = body?.action;
      if (typeof action !== 'string' || !(EMAIL_VERIFICATION_ACTIONS as readonly string[]).includes(action)) {
        throw new IdentityFailure('precondition_failed', 'invalid_request');
      }
      const requirement = await readPolicyRequirement(db, action as EmailVerificationAction);
      if (requirement !== 'email' && requirement !== 'email_and_passkey' && requirement !== 'email_or_passkey') {
        throw new IdentityFailure('precondition_failed', 'policy_email_not_required');
      }
      const factors = await readAccountFactors(db, resolved.userId);
      if (!factors.email || !factors.address) throw new IdentityFailure('precondition_failed', 'email_not_bound');
      if (!delivery().ready) throw new IdentityFailure('precondition_failed', 'email_delivery_not_ready');
      try {
        await enforceRateLimit(db, { kind: 'email-send-user', subject: resolved.userId, limit: 3, now: now() });
      } catch (error) {
        if (error instanceof ApiFailure && error.code === 'quota_exceeded') {
          return c.json({ error: { code: 'quota_exceeded', message: 'The current quota is exhausted.', requestId: c.get('requestId') } }, 429);
        }
        throw error;
      }
      await assertNotLocked(db, `${EMAIL_STEP_UP_PREFIX}lock-${resolved.userId}`, now());
      const identifier = `${EMAIL_STEP_UP_PREFIX}${generateRandomString(20)}`;
      const expiresAt = new Date(now() + EMAIL_CODE_TTL_SECONDS * 1000);
      const code = generateCode();
      await insertVerification(db, identifier, JSON.stringify({
        userId: resolved.userId, sessionPublicId: resolved.sessionPublicId, action, codeHash: codeHash(secret, code),
      }), expiresAt, now());
      await insertVerification(db, `${EMAIL_STEP_UP_PREFIX}attempts-${identifier}`, '0', expiresAt, now());
      const outcome = await delivery().send({ ...verificationCodeEmail({ purpose: 'step-up', code, minutes: EMAIL_CODE_TTL_SECONDS / 60 }), to: factors.address });
      if (!outcome.ok) {
        await deleteVerification(db, identifier);
        await deleteVerification(db, `${EMAIL_STEP_UP_PREFIX}attempts-${identifier}`);
        throw new IdentityFailure('precondition_failed', outcome.code);
      }
      const receipt = { contractVersion: COMMUNITY_CONTRACT_VERSION, schemaVersion: EMAIL_SCHEMA_VERSION, ok: true as const, action, expiresAt: expiresAt.getTime() };
      const validated = parseAccountEmailSendReceipt(receipt);
      if (!validated) throw new IamUnavailableError('email send receipt failed outlet DTO validation');
      const response = c.json(validated);
      setSignedCookieHeader(response, EMAIL_STEP_UP_COOKIE_NAME, identifier, secret, EMAIL_CODE_TTL_SECONDS, secure);
      return response;
    } catch (error) { return emailError(c as unknown as EmailContext, error); }
  });

  // §4.2 passkey factor challenge: authentication options for the signed-in user.
  app.post('/api/account/security/passkey/options', async (c) => {
    try {
      const ec = c as unknown as EmailContext;
      const resolved = await actor(ec);
      requireWriteOrigin(ec);
      const body = await readJson(ec) as { action?: unknown };
      const action = body?.action;
      if (typeof action !== 'string' || !(EMAIL_VERIFICATION_ACTIONS as readonly string[]).includes(action)) {
        throw new IdentityFailure('precondition_failed', 'invalid_request');
      }
      const requirement = await readPolicyRequirement(db, action as EmailVerificationAction);
      if (requirement !== 'passkey' && requirement !== 'email_and_passkey' && requirement !== 'email_or_passkey') {
        throw new IdentityFailure('precondition_failed', 'policy_passkey_not_required');
      }
      const rows = await db.prepare('SELECT credentialID, transports FROM passkey WHERE userId = ?').bind(resolved.userId).all<{ credentialID: string; transports: string | null }>();
      if (!rows.results?.length) throw new IdentityFailure('precondition_failed', 'passkey_not_registered');
      const rpID = deps.passkeyRpId ?? 'livewith.cc';
      const options = await generateAuthenticationOptions({
        rpID,
        userVerification: 'preferred',
        allowCredentials: rows.results.map((row) => ({
          id: row.credentialID,
          transports: (row.transports?.split(',').filter(Boolean) ?? []) as AuthenticatorTransport[],
        })),
      });
      const identifier = `${PASSKEY_STEP_UP_PREFIX}${generateRandomString(20)}`;
      const expiresAt = new Date(now() + EMAIL_CODE_TTL_SECONDS * 1000);
      await insertVerification(db, identifier, JSON.stringify({
        userId: resolved.userId, sessionPublicId: resolved.sessionPublicId, action, expectedChallenge: options.challenge,
      }), expiresAt, now());
      const response = c.json(options);
      setSignedCookieHeader(response, PASSKEY_STEP_UP_COOKIE_NAME, identifier, secret, EMAIL_CODE_TTL_SECONDS, secure);
      return response;
    } catch (error) { return emailError(c as unknown as EmailContext, error); }
  });

  // §4.2 proof mint: password / email code / passkey assertion.
  app.post('/api/account/security/step-up', async (c) => {
    try {
      const ec = c as unknown as EmailContext;
      const resolved = await actor(ec);
      requireWriteOrigin(ec);
      await throttleWrite(ec, 'account-stepup-ip');
      const request = parseAccountStepUpRequest(await readJson(ec));
      if (!request) throw new IdentityFailure('precondition_failed', 'invalid_request');
      const action = request.action;
      const requirement = await readPolicyRequirement(db, action);
      let factor: AccountFactor;
      if (request.method === 'password') {
        const preference = await db.prepare('SELECT passkey_single_factor FROM user_security_preferences WHERE user_id = ?')
          .bind(resolved.userId).first<{ passkey_single_factor: number }>();
        if (preference?.passkey_single_factor === 1) throw new IdentityFailure('precondition_failed', 'password_mismatch');
        const account = await db.prepare("SELECT password FROM account WHERE userId = ? AND providerId = 'credential' AND password IS NOT NULL")
          .bind(resolved.userId).first<{ password: string }>();
        const valid = account ? await verifyLegacyPassword({ hash: account.password, password: request.password! }) : false;
        if (!valid) throw new IdentityFailure('precondition_failed', 'password_mismatch');
        factor = 'password';
      } else if (request.method === 'email') {
        const identifier = readSignedCookieValue(ec.req.header('Cookie') ?? null, EMAIL_STEP_UP_COOKIE_NAME, secret);
        if (!identifier || !identifier.startsWith(EMAIL_STEP_UP_PREFIX)) throw new IdentityFailure('precondition_failed', 'account_step_up_missing');
        const record = await findVerification(db, identifier, now());
        if (!record) throw new IdentityFailure('precondition_failed', 'account_step_up_missing');
        const pending = JSON.parse(record.value) as { userId: string; sessionPublicId: string; action: string; codeHash: string };
        if (pending.userId !== resolved.userId || pending.sessionPublicId !== resolved.sessionPublicId || pending.action !== action) {
          throw new IdentityFailure('precondition_failed', 'account_step_up_invalid');
        }
        const expiresAt = new Date(record.expiresAt);
        await assertNotLocked(db, `${EMAIL_STEP_UP_PREFIX}lock-${resolved.userId}`, now());
        const attempt = await beginAttempt(db, `${EMAIL_STEP_UP_PREFIX}attempts-${identifier}`, expiresAt, now());
        if (!safeEqualHex(codeHash(secret, request.code!), pending.codeHash)) {
          await attempt.recordFailure();
          await recordFailure(db, `${EMAIL_STEP_UP_PREFIX}failures-${resolved.userId}`, `${EMAIL_STEP_UP_PREFIX}lock-${resolved.userId}`, expiresAt, now());
          throw new IdentityFailure('precondition_failed', 'invalid_code');
        }
        await deleteVerification(db, identifier);
        await deleteVerification(db, `${EMAIL_STEP_UP_PREFIX}attempts-${identifier}`);
        await deleteVerification(db, `${EMAIL_STEP_UP_PREFIX}failures-${resolved.userId}`);
        factor = 'email';
      } else {
        const identifier = readSignedCookieValue(ec.req.header('Cookie') ?? null, PASSKEY_STEP_UP_COOKIE_NAME, secret);
        if (!identifier || !identifier.startsWith(PASSKEY_STEP_UP_PREFIX)) throw new IdentityFailure('precondition_failed', 'account_step_up_missing');
        const record = await findVerification(db, identifier, now());
        if (!record) throw new IdentityFailure('precondition_failed', 'account_step_up_missing');
        const pending = JSON.parse(record.value) as { userId: string; sessionPublicId: string; action: string; expectedChallenge: string };
        if (pending.userId !== resolved.userId || pending.sessionPublicId !== resolved.sessionPublicId || pending.action !== action) {
          throw new IdentityFailure('precondition_failed', 'account_step_up_invalid');
        }
        const response = request.response as AuthenticationResponseJSON;
        const passkey = await db.prepare('SELECT id, credentialID, publicKey, counter, transports FROM passkey WHERE credentialID = ? AND userId = ?')
          .bind(response?.id, resolved.userId).first<{ id: string; credentialID: string; publicKey: string; counter: number; transports: string | null }>();
        if (!passkey) throw new IdentityFailure('precondition_failed', 'account_step_up_invalid');
        const origins = deps.passkeyOrigins ?? [];
        let result: Awaited<ReturnType<typeof verifyAuthenticationResponse>>;
        try {
          result = await verifyAuthenticationResponse({
            response,
            expectedChallenge: pending.expectedChallenge,
            expectedOrigin: origins,
            expectedRPID: deps.passkeyRpId ?? 'livewith.cc',
            credential: {
              id: passkey.credentialID,
              publicKey: base64.decode(passkey.publicKey),
              counter: passkey.counter,
              transports: (passkey.transports?.split(',').filter(Boolean) ?? []) as AuthenticatorTransport[],
            },
            requireUserVerification: false,
          });
        } catch {
          throw new IdentityFailure('precondition_failed', 'account_step_up_invalid');
        }
        if (!result.verified) throw new IdentityFailure('precondition_failed', 'account_step_up_invalid');
        // Step-up never advances passkey.counter (freeze §4.2: the login 2FA
        // verify step stays the single counter writer).
        await deleteVerification(db, identifier);
        factor = 'passkey';
      }
      // A password proof satisfies any requirement that admits password as the
      // legacy floor only for identity.unlink; for the new managed operations
      // the requirement must admit the minted factor.
      if (factor === 'password' && action !== 'identity.unlink' && requirement !== 'none') {
        throw new IdentityFailure('precondition_failed', 'account_step_up_invalid');
      }
      const proof = mintAccountStepUp(secret, resolved, action, [factor], now());
      const receipt = { contractVersion: COMMUNITY_CONTRACT_VERSION, schemaVersion: EMAIL_SCHEMA_VERSION, ok: true as const, proof };
      const validated = parseAccountStepUpReceipt(receipt);
      if (!validated) throw new IamUnavailableError('account step-up receipt failed outlet DTO validation');
      return c.json(validated);
    } catch (error) { return emailError(c as unknown as EmailContext, error); }
  });

  // §3 email bind/change start: code to the NEW address (+ old-address confirm
  // code when the policy's email factor applies and a real old email exists).
  app.post('/api/account/email/change/start', async (c) => {
    try {
      const ec = c as unknown as EmailContext;
      const resolved = await actor(ec);
      requireWriteOrigin(ec);
      const request = parseAccountEmailChangeStartRequest(await readJson(ec));
      if (!request) throw new IdentityFailure('precondition_failed', 'invalid_request');
      const newEmail = request.newEmail.trim().toLowerCase();
      if (isPlaceholderInvalidEmail(newEmail)) throw new IdentityFailure('precondition_failed', 'invalid_email');
      const factors = await readAccountFactors(db, resolved.userId);
      if (factors.address === newEmail) throw new IdentityFailure('precondition_failed', 'invalid_email');
      const taken = await db.prepare('SELECT id FROM user WHERE email = ?').bind(newEmail).first();
      if (taken) throw new IdentityFailure('precondition_failed', 'email_in_use');
      const requirement = await readPolicyRequirement(db, 'email.change');
      assertFactorsAvailable(requirement, factors);
      // The new-email code is hardcoded mandatory; old-email confirmation rides
      // oldCode at /verify when a real old email is bound under email-including
      // tiers, while passkey-required tiers (and email_or_passkey without an
      // already-bound email) verify a passkey step-up proof here at /start.
      const passkeyProofRequired = requirement === 'passkey'
        || requirement === 'email_and_passkey'
        || (requirement === 'email_or_passkey' && !factors.email);
      const header = ec.req.header(ACCOUNT_STEP_UP_HEADER);
      let passkeyProofVerified = false;
      let consumptions: D1PreparedStatement[] = [];
      if (passkeyProofRequired || (requirement === 'email_or_passkey' && header !== undefined)) {
        let proofs: string[] | null = null;
        try { proofs = header ? parseAccountStepUpHeader(JSON.parse(header)) : null; } catch { proofs = null; }
        if (!proofs) throw new IdentityFailure('precondition_failed', 'account_step_up_required');
        proofs = [...new Set(proofs)];
        const payloads = proofs.map((proof) => verifyAccountStepUpProof(secret, proof, resolved, 'email.change', now()));
        const carried = [...new Set(payloads.flatMap((payload) => payload.factors))];
        if (passkeyProofRequired && !carried.includes('passkey')) {
          throw new IdentityFailure('precondition_failed', 'account_step_up_invalid');
        }
        if (requirement === 'email_or_passkey' && !carried.includes('passkey') && !carried.includes('email')) {
          throw new IdentityFailure('precondition_failed', 'account_step_up_invalid');
        }
        passkeyProofVerified = carried.includes('passkey');
        await assertProofsUnconsumed(db, proofs);
        consumptions = proofs.map((proof) => db.prepare(
          'INSERT INTO identity_account_step_up_consumptions (proof_digest, action, user_id, consumed_at_ms) VALUES (?, ?, ?, ?)',
        ).bind(createHash('sha256').update(proof).digest('hex'), 'email.change', resolved.userId, now()));
      }
      const oldEmailConfirmationRequired = (requirement === 'email'
        || requirement === 'email_and_passkey'
        || (requirement === 'email_or_passkey' && !passkeyProofVerified))
        && factors.email && factors.address !== null;
      if (!delivery().ready) throw new IdentityFailure('precondition_failed', 'email_delivery_not_ready');
      try {
        await enforceRateLimit(db, { kind: 'email-send-ip', subject: rateLimitClientIp(ec.req.raw), limit: 12, now: now() });
        await enforceRateLimit(db, { kind: 'email-send-user', subject: resolved.userId, limit: 3, now: now() });
      } catch (error) {
        if (error instanceof ApiFailure && error.code === 'quota_exceeded') {
          return c.json({ error: { code: 'quota_exceeded', message: 'The current quota is exhausted.', requestId: c.get('requestId') } }, 429);
        }
        throw error;
      }
      await assertNotLocked(db, `${EMAIL_CHANGE_PREFIX}lock-${resolved.userId}`, now());
      if (consumptions.length) await db.batch(consumptions);
      const identifier = `${EMAIL_CHANGE_PREFIX}${generateRandomString(20)}`;
      const expiresAt = new Date(now() + EMAIL_CODE_TTL_SECONDS * 1000);
      const code = generateCode();
      const oldCode = oldEmailConfirmationRequired ? generateCode() : null;
      // F3: bind the CAS to the START-time raw email (incl. placeholder), not a
      // fresh read at verify — a concurrent change then conflicts cleanly and the
      // notice recipient stays the actual old address.
      const currentRow = await db.prepare('SELECT email FROM user WHERE id = ?').bind(resolved.userId).first<{ email: string }>();
      await insertVerification(db, identifier, JSON.stringify({
        userId: resolved.userId, sessionPublicId: resolved.sessionPublicId, newEmail,
        currentEmail: currentRow?.email ?? '',
        // The old address always rides the pending row for the change notice
        // (ruling 5); the old-address CONFIRMATION code is policy-gated separately.
        oldEmail: factors.address,
        codeHash: codeHash(secret, code),
        oldCodeHash: oldCode ? codeHash(secret, oldCode) : null,
      }), expiresAt, now());
      await insertVerification(db, `${EMAIL_CHANGE_PREFIX}attempts-${identifier}`, '0', expiresAt, now());
      const outcome = await delivery().send({ ...verificationCodeEmail({ purpose: factors.address ? 'change' : 'bind', code, minutes: EMAIL_CODE_TTL_SECONDS / 60 }), to: newEmail });
      if (!outcome.ok) {
        await deleteVerification(db, identifier);
        await deleteVerification(db, `${EMAIL_CHANGE_PREFIX}attempts-${identifier}`);
        throw new IdentityFailure('precondition_failed', outcome.code);
      }
      if (oldCode && factors.address) {
        // Best-effort old-address confirmation code (the email factor). A failed
        // send here is honest: the verify step will reject without the old code.
        const oldOutcome = await delivery().send({ ...verificationCodeEmail({ purpose: 'old-confirm', code: oldCode, minutes: EMAIL_CODE_TTL_SECONDS / 60 }), to: factors.address });
        if (!oldOutcome.ok) {
          await deleteVerification(db, identifier);
          await deleteVerification(db, `${EMAIL_CHANGE_PREFIX}attempts-${identifier}`);
          throw new IdentityFailure('precondition_failed', oldOutcome.code);
        }
      }
      const receipt = {
        contractVersion: COMMUNITY_CONTRACT_VERSION, schemaVersion: EMAIL_SCHEMA_VERSION,
        ok: true as const, expiresAt: expiresAt.getTime(), oldEmailConfirmationRequired,
      };
      const validated = parseAccountEmailChangeStartReceipt(receipt);
      if (!validated) throw new IamUnavailableError('email change start receipt failed outlet DTO validation');
      const response = c.json(validated);
      setSignedCookieHeader(response, EMAIL_CHANGE_COOKIE_NAME, identifier, secret, EMAIL_CODE_TTL_SECONDS, secure);
      return response;
    } catch (error) { return emailError(c as unknown as EmailContext, error); }
  });

  // §3 verify: consume the new-code (+ old-code when required), CAS the email.
  app.post('/api/account/email/change/verify', async (c) => {
    try {
      const ec = c as unknown as EmailContext;
      const resolved = await actor(ec);
      requireWriteOrigin(ec);
      await throttleWrite(ec, 'email-change-verify-ip');
      const request = parseAccountEmailChangeVerifyRequest(await readJson(ec));
      if (!request) throw new IdentityFailure('precondition_failed', 'invalid_request');
      const identifier = readSignedCookieValue(ec.req.header('Cookie') ?? null, EMAIL_CHANGE_COOKIE_NAME, secret);
      if (!identifier || !identifier.startsWith(EMAIL_CHANGE_PREFIX)) throw new IdentityFailure('precondition_failed', 'account_step_up_missing');
      const record = await findVerification(db, identifier, now());
      if (!record) throw new IdentityFailure('precondition_failed', 'account_step_up_missing');
      const pending = JSON.parse(record.value) as {
        userId: string; sessionPublicId: string; newEmail: string; currentEmail: string; oldEmail: string | null;
        codeHash: string; oldCodeHash: string | null;
      };
      if (pending.userId !== resolved.userId || pending.sessionPublicId !== resolved.sessionPublicId) {
        throw new IdentityFailure('precondition_failed', 'account_step_up_invalid');
      }
      const expiresAt = new Date(record.expiresAt);
      await assertNotLocked(db, `${EMAIL_CHANGE_PREFIX}lock-${resolved.userId}`, now());
      const attempt = await beginAttempt(db, `${EMAIL_CHANGE_PREFIX}attempts-${identifier}`, expiresAt, now());
      if (!safeEqualHex(codeHash(secret, request.code), pending.codeHash)) {
        await attempt.recordFailure();
        await recordFailure(db, `${EMAIL_CHANGE_PREFIX}failures-${resolved.userId}`, `${EMAIL_CHANGE_PREFIX}lock-${resolved.userId}`, expiresAt, now());
        throw new IdentityFailure('precondition_failed', 'invalid_code');
      }
      if (pending.oldCodeHash) {
        if (!request.oldCode || !safeEqualHex(codeHash(secret, request.oldCode), pending.oldCodeHash)) {
          await attempt.recordFailure();
          await recordFailure(db, `${EMAIL_CHANGE_PREFIX}failures-${resolved.userId}`, `${EMAIL_CHANGE_PREFIX}lock-${resolved.userId}`, expiresAt, now());
          throw new IdentityFailure('precondition_failed', 'invalid_code');
        }
      }
      const taken = await db.prepare('SELECT id FROM user WHERE email = ?').bind(pending.newEmail).first();
      if (taken) throw new IdentityFailure('precondition_failed', 'email_in_use');
      const verifiedAt = new Date(now()).toISOString();
      // F3: atomic single-use consume (expiry-gated DELETE…RETURNING), then the
      // start-time CAS UPDATE + cleanup in one batch. The CAS guard aborts the
      // batch on a concurrent change (WHERE email = start-time value); a consumed
      // challenge whose CAS fails burns the proof but never overwrites the winner.
      const consumed = await consumeVerification(db, identifier, now());
      if (!consumed) throw new IdentityFailure('precondition_failed', 'account_step_up_missing');
      const EMAIL_CAS_GUARD = "SELECT json(CASE WHEN changes() = 1 THEN 'true' ELSE 'email change conflict' END) AS complete";
      try {
        await db.batch([
          db.prepare('UPDATE user SET email = ?, emailVerified = 1, updatedAt = ? WHERE id = ? AND email = ?')
            .bind(pending.newEmail, verifiedAt, resolved.userId, pending.currentEmail),
          db.prepare(EMAIL_CAS_GUARD),
          // Security fine-tune (user 2026-11-26): a password reset link issued
          // BEFORE the rebind is bound to the old address binding and must die
          // with it — drop every outstanding reset token for this user in the
          // same CAS batch (a failed CAS rolls this statement back too).
          db.prepare("DELETE FROM verification WHERE identifier LIKE 'reset-password:%' AND value = ?").bind(resolved.userId),
          db.prepare('DELETE FROM verification WHERE identifier = ?').bind(`${EMAIL_CHANGE_PREFIX}attempts-${identifier}`),
          db.prepare('DELETE FROM verification WHERE identifier = ?').bind(`${EMAIL_CHANGE_PREFIX}failures-${resolved.userId}`),
        ]);
      } catch (error) {
        if (/malformed JSON|email change conflict/i.test(String(error))) {
          throw new IdentityFailure('precondition_failed', 'email_change_conflict');
        }
        throw error;
      }
      // F7: best-effort notification to the old address (ruling 5: notice, no
      // blocking, no revocation link), off the response path; failure is logged,
      // never rolls back the change.
      if (pending.oldEmail && delivery().ready) {
        const notice = emailChangedNotificationEmail({ newEmail: pending.newEmail, at: verifiedAt });
        const sendNotice = delivery().send({ ...notice, to: pending.oldEmail })
          .then((outcome) => { if (!outcome.ok) console.error('email change notice delivery failed', outcome.code); })
          .catch((error) => console.error('email change notice delivery error', String(error)));
        if (deps.mediaExecutionCtx?.waitUntil) deps.mediaExecutionCtx.waitUntil(sendNotice);
        else await sendNotice;
      }
      const receipt = {
        contractVersion: COMMUNITY_CONTRACT_VERSION, schemaVersion: EMAIL_SCHEMA_VERSION,
        ok: true as const, email: pending.newEmail, verifiedAt,
      };
      const validated = parseAccountEmailChangeReceipt(receipt);
      if (!validated) throw new IamUnavailableError('email change receipt failed outlet DTO validation');
      const response = c.json(validated);
      expireCookieHeader(response, EMAIL_CHANGE_COOKIE_NAME, secure);
      return response;
    } catch (error) { return emailError(c as unknown as EmailContext, error); }
  });
}
