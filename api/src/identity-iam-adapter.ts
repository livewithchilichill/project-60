// BA-4 E-1: engine-only IAM adapter (docs/development/s6/BA4_CUTOVER_CONTRACT_FREEZE.md
// §4/§5/§6/§14). Implements the existing IAMAdapter port over the Better Auth D1
// facts so the Worker can run without the Node IAM bridge (production retires the
// bridge; server/** stays local for continuity tests).
//
// - authenticate: engine cookie resolution reuses identity-runtime's
//   resolveIdentitySession (official verified facts via resolveVerified /
//   sessionPublicIdFor / digest lookup / user facts / authz epoch, deny-first).
//   suspended → forbidden.
// - CSRF (freeze §5): stateless session-bound HMAC,
//   base64url_unpadded(HMAC-SHA256(secret, 'lwcc.csrf.v1:' + sessionTokenDigest)),
//   32 bytes / 43 chars. The session digest rides a WeakMap on the Principal
//   (iam-bridge.ts csrfProofs pattern); verification recomputes and timing-safe
//   compares, so a rotated secret or session invalidates every outstanding token.
// - step-up: identity_step_up_challenges (0026) mirrors server/step-up.mjs:6-28
//   immutable/CAS semantics; verify uses verifyLegacyPassword (scrypt byte
//   continuity), the step-up-user/step-up-session 10/15min attempt ledger (§6)
//   and the 4-slot scrypt lease gate with 15s expiry reclamation.
// - resolveStepUp mints the TrustedStepUpProof in-process from the verified
//   challenge row; fields satisfy parseTrustedStepUpProof (action/resource from
//   the binding, commandDigest, authzRevision from the authorization epoch bound
//   at challenge time, iamRevision = user.auth_revision, 5-minute window).
//
// authz.ts / step-up.ts are unchanged consumers: the adapter speaks their exact
// Principal / StepUpChallengeResponse / failure-code surface.

import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { IAM_BRIDGE_VERSION, parseTrustedStepUpProof } from '@lwcc/contracts/v2';
import type { StepUpChallengeResponse } from '@lwcc/contracts/admin-step-up-v2';
import { ApiFailure, fail } from '@lwcc/edge-core/errors';
import type { IAMAdapter, Principal } from './ports.ts';
import { verifyLegacyPassword } from './identity-runtime.ts';
import type { IdentityResolution, IdentityRuntime } from './identity-runtime.ts';
import { stepUpDigest, stepUpEmbeddedDigest } from './step-up-wire.ts';
import type { StepUpBinding } from './step-up-wire.ts';
import type { SiteActionPolicy } from '@lwcc/identity-protocol/site-action-policy';
import { consumeRateLimit, enforceRateLimitNotExceeded, RATE_LIMIT_RETRY_AFTER_SECONDS } from './identity-rate-limit.ts';

const encoder = new TextEncoder();
const STEP_UP_WINDOW_MS = 5 * 60 * 1000;
const STEP_UP_ATTEMPT_LIMIT = 10;
const SCRYPT_LEASE_SLOTS = 4;
const SCRYPT_LEASE_TTL_MS = 15000;

export const ENGINE_STEP_UP_GUARDS = [
  'identity_step_up_no_delete', 'identity_step_up_immutable', 'identity_step_up_verify_cas',
] as const;

function sha256Hex(value: string): string {
  return createHash('sha256').update(value).digest('hex');
}

// Freeze §5 formula: 32-byte HMAC, unpadded base64url (43 characters, satisfies
// ADMIN_STEP_UP_REFERENCE_PATTERN).
export function engineCsrfToken(secret: string, sessionTokenDigest: string): string {
  return createHmac('sha256', secret).update(`lwcc.csrf.v1:${sessionTokenDigest}`).digest('base64url');
}

interface ChallengeRow {
  reference_hash: string;
  user_id: string;
  session_public_id: string;
  original_key: string;
  binding_json: string;
  credential_digest: string | null;
  issued_at: number;
  expires_at: number;
  verified_at: number | null;
}

interface CredentialRow { password: string | null }

const CHALLENGE_COLUMNS = 'reference_hash,user_id,session_public_id,original_key,binding_json,credential_digest,issued_at,expires_at,verified_at';
const ENGINE_STEP_UP_READY_SQL = `(SELECT count(*) FROM sqlite_master WHERE type='trigger' AND name IN
    (${ENGINE_STEP_UP_GUARDS.map(() => '?').join(',')}))=${ENGINE_STEP_UP_GUARDS.length}
  AND (SELECT count(*) FROM (SELECT ${CHALLENGE_COLUMNS} FROM identity_step_up_challenges LIMIT 0))=0
  AND (SELECT count(*) FROM (SELECT id,expires_at FROM identity_step_up_password_leases LIMIT 0))=0`;

export function createEngineIamAdapter(
  runtime: IdentityRuntime,
  db: D1Database,
  secret: string,
  now: () => number = Date.now,
  siteActionPolicy?: SiteActionPolicy,
): IAMAdapter {
  if (encoder.encode(secret).byteLength < 32) throw new Error('IDENTITY_ENGINE secret must be at least 32 bytes');
  // iam-bridge.ts:85 pattern: the CSRF fact rides the Principal instance, never DTO.
  const sessionDigests = new WeakMap<Principal, string>();

  function principal(resolution: IdentityResolution, sessionTokenDigest: string): Principal {
    const value: Principal = {
      bridgeVersion: IAM_BRIDGE_VERSION,
      userId: resolution.userId,
      displayName: resolution.displayName,
      sessionPublicId: resolution.sessionPublicId,
      role: resolution.role,
      active: resolution.active,
      sessionExpiresAt: resolution.sessionExpiresAt,
      iamRevision: resolution.iamRevision,
      permissions: [...resolution.permissions],
      stepUp: null,
    };
    sessionDigests.set(value, sessionTokenDigest);
    return value;
  }

  async function resolve(request: Request) {
    // Same resolution chain identity-http coexistence uses (runtime.resolve binds
    // resolveIdentitySession to the runtime db/now). Read failures throw
    // IamUnavailableError → house deny-first 503, never a degraded session.
    return runtime.resolve(request.headers.get('Cookie'));
  }

  async function session(request: Request) {
    const result = await resolve(request);
    if (result.session === null) {
      if (result.suspended) fail('forbidden');
      fail('unauthenticated');
    }
    return result;
  }

  async function stepUpReady(): Promise<boolean> {
    try {
      const row = await db.prepare(`SELECT (${ENGINE_STEP_UP_READY_SQL}) AS ready`)
        .bind(...ENGINE_STEP_UP_GUARDS).first<{ ready: number }>();
      return row?.ready === 1;
    } catch { return false; }
  }

  async function credential(userId: string): Promise<CredentialRow | null> {
    return db.prepare("SELECT password FROM account WHERE userId = ? AND providerId = 'credential'")
      .bind(userId).first<CredentialRow>();
  }

  // server/step-up.mjs current(): role gate + binding identity match.
  async function current(request: Request, binding?: StepUpBinding) {
    const state = await session(request);
    if (!['volunteer', 'admin'].includes(state.resolution.role)) fail('forbidden');
    if (binding && (state.resolution.userId !== binding.userId
      || state.resolution.sessionPublicId !== binding.sessionPublicId
      || state.resolution.role !== binding.role
      || state.resolution.iamRevision !== binding.iamRevision
      || state.resolution.authzRevision !== binding.authzRevision)) fail('identity_changed');
    return state;
  }

  // server/step-up.mjs checked(): current + schema readiness + binding window.
  async function checked(request: Request, binding: StepUpBinding) {
    const state = await current(request, binding);
    if (!await stepUpReady()) fail('service_unavailable');
    if (binding.expiresAt <= now() || binding.issuedAt > now()) fail('step_up_required');
    return state;
  }

  function storedBinding(binding: StepUpBinding): string {
    const stored = { ...binding } as Partial<StepUpBinding>;
    delete stored.reference;
    return JSON.stringify(stored);
  }

  // server/step-up.mjs record(): the stored row must still bind this exact
  // command, session and live window; any drift is step_up_required.
  async function record(binding: StepUpBinding, state: Awaited<ReturnType<typeof session>>) {
    const row = await db.prepare(`SELECT ${CHALLENGE_COLUMNS} FROM identity_step_up_challenges WHERE reference_hash = ?`)
      .bind(sha256Hex(binding.reference)).first<ChallengeRow>();
    if (!row || row.user_id !== binding.userId || row.session_public_id !== state.resolution.sessionPublicId
      || row.original_key !== binding.idempotencyKey || row.binding_json !== storedBinding(binding)
      || row.expires_at <= now() || row.expires_at > state.resolution.sessionExpiresAt) fail('step_up_required');
    return row;
  }

  function challenge(binding: StepUpBinding, row: ChallengeRow): StepUpChallengeResponse {
    return {
      contractVersion: binding.intent.contractVersion,
      reference: binding.reference,
      action: binding.intent.action,
      resource: binding.intent.resource,
      commandDigest: binding.commandDigest,
      status: row.verified_at === null ? 'issued' : 'verified',
      verifiedAt: row.verified_at,
      expiresAt: row.expires_at,
    } as StepUpChallengeResponse;
  }

  async function digestChecked(binding: StepUpBinding): Promise<void> {
    const embedded = stepUpEmbeddedDigest(binding.intent, siteActionPolicy);
    if (await stepUpDigest(binding.intent) !== binding.commandDigest
      || (embedded !== null && embedded !== binding.commandDigest)) {
      fail('validation_failed');
    }
  }

  return {
    async authenticate(request: Request): Promise<Principal | null> {
      const result = await resolve(request);
      if (result.session === null) {
        if (result.suspended) fail('forbidden');
        return null;
      }
      return principal(result.resolution, result.session.token);
    },

    async verifyCsrf(value: Principal, token: string): Promise<boolean> {
      const digest = sessionDigests.get(value);
      if (!digest || typeof token !== 'string') return false;
      const expected = encoder.encode(engineCsrfToken(secret, digest));
      const supplied = encoder.encode(token);
      return supplied.length === expected.length && timingSafeEqual(supplied, expected);
    },

    async adminContext(request: Request) {
      const state = await session(request);
      const account = await credential(state.resolution.userId);
      return {
        principal: principal(state.resolution, state.session.token),
        csrfToken: engineCsrfToken(secret, state.session.token),
        passwordAvailable: Boolean(account?.password),
        stepUpReady: await stepUpReady(),
      };
    },

    async createStepUp(request: Request, binding: StepUpBinding) {
      const state = await checked(request, binding);
      await digestChecked(binding);
      if (binding.intent.resource.kind === 'user') {
        const target = await db.prepare('SELECT id FROM user WHERE id = ?').bind(binding.intent.resource.id).first();
        if (!target) fail('not_found');
      }
      const prior = await db.prepare(`SELECT ${CHALLENGE_COLUMNS} FROM identity_step_up_challenges WHERE user_id = ? AND original_key = ?`)
        .bind(binding.userId, binding.idempotencyKey).first<ChallengeRow>();
      if (prior && (prior.reference_hash !== sha256Hex(binding.reference) || prior.binding_json !== storedBinding(binding))) {
        fail('conflict');
      }
      if (!prior) {
        const account = await credential(binding.userId);
        try {
          // Schema-guarded insert (house pattern): a lost guard rejects the write.
          await db.prepare(`INSERT INTO identity_step_up_challenges(${CHALLENGE_COLUMNS}) VALUES(
            CASE WHEN ${ENGINE_STEP_UP_READY_SQL} THEN ? ELSE NULL END,?,?,?,?,?,?,?,NULL)`)
            .bind(...ENGINE_STEP_UP_GUARDS, sha256Hex(binding.reference), binding.userId, state.resolution.sessionPublicId,
              binding.idempotencyKey, storedBinding(binding), account?.password ? sha256Hex(account.password) : null,
              binding.issuedAt, Math.min(binding.expiresAt, now() + STEP_UP_WINDOW_MS, state.resolution.sessionExpiresAt))
            .run();
        } catch (error) {
          // Concurrent same-key create: the winner's row is returned only when it
          // binds the identical command (Node prior-check parity).
          const raced = await db.prepare(`SELECT ${CHALLENGE_COLUMNS} FROM identity_step_up_challenges WHERE user_id = ? AND original_key = ?`)
            .bind(binding.userId, binding.idempotencyKey).first<ChallengeRow>();
          if (raced && raced.reference_hash === sha256Hex(binding.reference) && raced.binding_json === storedBinding(binding)) {
            return { principal: principal(state.resolution, state.session.token), challenge: challenge(binding, raced) };
          }
          if (/UNIQUE constraint failed/i.test(String(error))) fail('conflict');
          throw error;
        }
      }
      const row = await record(binding, state);
      return { principal: principal(state.resolution, state.session.token), challenge: challenge(binding, row) };
    },

    async verifyStepUp(request: Request, binding: StepUpBinding, password: string) {
      const initial = await checked(request, binding);
      const row = await record(binding, initial);
      if (typeof password !== 'string' || password.length < 12 || password.length > 128) fail('validation_failed');
      const account = await credential(binding.userId);
      if (!account?.password) fail('service_unavailable');
      if (sha256Hex(account.password) !== row.credential_digest) fail('step_up_required');
      const rateLimits = [
        { kind: 'step-up-user', subject: binding.userId, limit: STEP_UP_ATTEMPT_LIMIT, now: now() },
        { kind: 'step-up-session', subject: `${binding.userId}:${initial.session.token}`, limit: STEP_UP_ATTEMPT_LIMIT, now: now() },
      ];
      for (const limit of rateLimits) await enforceRateLimitNotExceeded(db, limit);
      // scrypt concurrency gate: expired leases are reclaimed (a dead isolate's
      // slot frees after 15s), a live full gate rejects with the house 429.
      const lease = crypto.randomUUID();
      const leaseTime = now();
      await db.batch([
        db.prepare('DELETE FROM identity_step_up_password_leases WHERE expires_at <= ?').bind(leaseTime),
        db.prepare(`INSERT INTO identity_step_up_password_leases(id, expires_at)
          SELECT ?, ? WHERE (SELECT count(*) FROM identity_step_up_password_leases) < ?`)
          .bind(lease, leaseTime + SCRYPT_LEASE_TTL_MS, SCRYPT_LEASE_SLOTS),
      ]);
      if (!await db.prepare('SELECT 1 AS held FROM identity_step_up_password_leases WHERE id = ?').bind(lease).first()) {
        throw new ApiFailure('quota_exceeded', undefined, { 'Retry-After': '900' });
      }
      let valid = false;
      try {
        valid = await verifyLegacyPassword({ hash: account.password, password });
        if (!valid) {
          for (const limit of rateLimits) {
            if (!await consumeRateLimit(db, { ...limit, now: now() })) {
              throw new ApiFailure('quota_exceeded', undefined, { 'Retry-After': String(RATE_LIMIT_RETRY_AFTER_SECONDS) });
            }
          }
          fail('step_up_required');
        }
      } finally {
        await db.prepare('DELETE FROM identity_step_up_password_leases WHERE id = ?').bind(lease).run();
      }
      // Re-read identity/credential facts after the async scrypt job (Node parity):
      // a revocation or password change during verification wins over the proof.
      const state = await checked(request, binding);
      const latest = await record(binding, state);
      const latestAccount = await credential(binding.userId);
      if (sha256Hex(latestAccount?.password ?? '') !== row.credential_digest) fail('step_up_required');
      if (latest.verified_at === null) {
        const result = await db.prepare('UPDATE identity_step_up_challenges SET verified_at = ? WHERE reference_hash = ? AND verified_at IS NULL')
          .bind(now(), sha256Hex(binding.reference)).run();
        if (result.meta.changes !== 1) fail('conflict');
      }
      const finalRow = await record(binding, state);
      return { principal: principal(state.resolution, state.session.token), challenge: challenge(binding, finalRow) };
    },

    async resolveStepUp(request: Request, binding: StepUpBinding): Promise<Principal> {
      const state = await checked(request, binding);
      const latest = await record(binding, state);
      if (latest.verified_at === null) fail('step_up_required');
      const account = await credential(binding.userId);
      if (sha256Hex(account?.password ?? '') !== latest.credential_digest) fail('step_up_required');
      const proofValue = {
        userId: binding.userId,
        sessionPublicId: binding.sessionPublicId,
        role: binding.role,
        iamRevision: binding.iamRevision,
        authzRevision: binding.authzRevision,
        action: binding.intent.action,
        resource: binding.intent.resource,
        commandDigest: binding.commandDigest,
        verifiedAt: latest.verified_at,
        expiresAt: latest.expires_at,
      };
      const proof = parseTrustedStepUpProof(proofValue);
      if (!proof) fail('service_unavailable');
      return { ...principal(state.resolution, state.session.token), stepUp: proof };
    },
  };
}
