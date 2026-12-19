import { COMMUNITY_CONTRACT_VERSION, parseTrustedStepUpProof } from '@lwcc/contracts/v2';
import type { TrustedStepUpProof } from '@lwcc/contracts/v2';
import { COMMUNITY_CONTINUITY_HEADERS } from '@lwcc/contracts/community-session-v2';
import { ADMIN_STEP_UP_REFERENCE_HEADER, canonicalStepUpCommand, isStepUpReference,
  parseAdminCsrfResponse, parseStepUpChallengeInput, parseStepUpVerifyPasswordInput } from '@lwcc/contracts/admin-step-up-v2';
import type { StepUpChallengeInput, StepUpChallengeResponse } from '@lwcc/contracts/admin-step-up-v2';
import { adminAuthorization, authenticate, requireAdmin, requireCapability, requireIdentitySystemAuthority, requireOrigin, requireRole } from './authz.ts';
import { ApiFailure, fail } from './errors.ts';
import type { AuthorizationSnapshot, CoreDependencies, Principal } from './core-ports.ts';
import type { SiteAwareStepUpRepository } from './step-up-ports.ts';
// BA-4 §8: identity:system:update is part of the frozen admin-step-up-v2 union;
// the five-stage engine validates it through the same frozen parsers as every
// other action (the S6-SYSTEM-01 local pin was absorbed, golden digests unchanged).
import { canonicalAdminStepUpIntent, parseAdminStepUpIntent, parseStepUpBinding, stepUpDigest, stepUpEmbeddedDigest, type StepUpBinding } from './step-up-wire.ts';
import { parseRevokeSessionsIntent } from './session-revocation-intent.ts';
import { validateIdempotencyKey, validateJsonHeaders } from './validation.ts';
import { StepUpAssertionError } from './step-up-assertion.ts';
import { issueStepUpAssertion, stepUpAssertionJti, stepUpResourceId, stepUpSiteKey } from './step-up-assertion-issuer.ts';
import { composeSiteActionPolicy } from './site-action-policy.ts';
import type { SiteActionPolicy } from './site-action-policy.ts';
import {
  StepUpExecutionError, readStepUpExecution, readStepUpExecutionRecord, readStepUpExecutionState,
  registerStepUpExecution, stepUpExecutionBatchOrdinal,
} from './step-up-execution.ts';
import type {
  StepUpExecutionAuthorization, StepUpExecutionMaterial, StepUpExecutionRecord, StepUpExecutionRegistration,
} from './step-up-execution.ts';

export {
  readStepUpExecution, registerStepUpExecution, readStepUpExecutionRecord, readStepUpExecutionState,
  stepUpExecutionBatchOrdinal, StepUpExecutionError,
};
export type { StepUpExecutionAuthorization, StepUpExecutionMaterial, StepUpExecutionRecord, StepUpExecutionRegistration };

type AppDependencies = CoreDependencies & {
  stepUpRepository?: SiteAwareStepUpRepository;
  stepUpAssertionSecret?: Uint8Array;
  siteActionPolicy?: SiteActionPolicy;
};
interface Context { principal: Principal; snapshot: AuthorizationSnapshot }
interface BatchChildBoundary {
  ordinal: number;
  reference: string;
  actor: Pick<TrustedStepUpProof, 'userId' | 'sessionPublicId' | 'role' | 'iamRevision' | 'authzRevision'>;
}
const clock = (deps: AppDependencies) => deps.now?.() ?? Date.now();
// Site action capabilities, volunteer allowlists and admin-only lists are
// declared by the owning site and injected through dependencies. Identity keeps
// only its own account-control and system actions built in.
function actionPolicy(deps: AppDependencies): SiteActionPolicy {
  return composeSiteActionPolicy(deps.siteActionPolicy);
}
function sameIdentity(a: Principal, b: Principal) {
  if (a.userId !== b.userId || a.sessionPublicId !== b.sessionPublicId || a.role !== b.role || a.iamRevision !== b.iamRevision) fail('identity_changed');
}
async function context(deps: AppDependencies, request: Request, write: boolean): Promise<Context> {
  const principal = await authenticate(deps, request);
  const snapshot = await adminAuthorization(deps, request, principal);
  requireRole(principal, ['volunteer', 'admin']);
  requireAdmin(snapshot);
  if (write && Object.values(COMMUNITY_CONTINUITY_HEADERS).some(header => request.headers.get(header) === null)) fail('validation_failed');
  if (request.headers.get('Sec-Fetch-Site') === 'cross-site') fail('forbidden');
  if (write || request.headers.has('Origin')) requireOrigin(deps.adminOrigin ? [deps.adminOrigin] : undefined, request.headers.get('Origin'));
  if (write) {
    const csrf = request.headers.get('X-CSRF-Token');
    if (!csrf || csrf.length > 512 || !await deps.iam!.verifyCsrf(principal, csrf)) fail('forbidden');
  }
  return { principal, snapshot };
}
async function after(deps: AppDependencies, request: Request, before: Context, result: Principal, intent?: StepUpChallengeInput) {
  sameIdentity(before.principal, result);
  let current = await context(deps, request, request.method !== 'GET');
  sameIdentity(before.principal, current.principal);
  if (current.snapshot.authzRevision !== before.snapshot.authzRevision) fail('identity_changed');
  if (intent) await authorizeIntent(deps, current, intent);
  if (intent) await ready(deps);
  // Target/content reads cannot turn a later authorization query into a replica read.
  const finalPrincipal = await authenticate(deps, request);
  sameIdentity(before.principal, finalPrincipal);
  // The second-phase re-read rides the admin authorization path as well: a site
  // revocation landing mid-step-up denies the same way the first phase did.
  const latest = await adminAuthorization(deps, request, finalPrincipal);
  if (latest.authzRevision !== before.snapshot.authzRevision) fail('identity_changed');
  current = { principal: finalPrincipal, snapshot: latest };
  return current;
}
async function serviceCall<T>(deps: AppDependencies, request: Request, state: Context, intent: StepUpChallengeInput, work: () => Promise<T>): Promise<T> {
  try { return await work(); }
  catch (error) {
    // A dependency error cannot hide a revocation or scope/identity transition during the call.
    await after(deps, request, state, state.principal, intent);
    throw error;
  }
}
async function authorizeTarget(deps: AppDependencies, state: Context, action: string, resource: { kind: string; id?: string }) {
  const policy = actionPolicy(deps);
  if (policy.adminOnly(action)) requireRole(state.principal, ['admin']);
  const cap = policy.capability(action);
  if (cap === null) fail('forbidden');
  // Site entity existence, target scope and self-review run at consume time.
  // The only grant catalog capability scoped by the action's own target id is
  // the site management capability; content capabilities are checked against
  // the resolved target scope by the site at consume time.
  const scopeId = cap === 'performance:manage' ? resource.id : undefined;
  requireCapability(state.snapshot, cap, scopeId);
  if (policy.requiresExistingTarget?.(action)) {
    if (!deps.stepUpRepository) fail('service_unavailable');
    const targetId = resource.id;
    if (typeof targetId !== 'string') fail('validation_failed');
    if (deps.stepUpRepository.mediaTaskExists) {
      if (!await deps.stepUpRepository.mediaTaskExists(targetId)) fail('not_found');
    } else if (deps.stepUpRepository.mediaTaskTarget) {
      if (!await deps.stepUpRepository.mediaTaskTarget(targetId)) fail('not_found');
    } else {
      fail('service_unavailable');
    }
  }
}
async function authorizeIntent(deps: AppDependencies, state: Context, intent: StepUpChallengeInput) {
  if (intent.action === 'identity:system:update') {
    if (parseRevokeSessionsIntent(intent) && (requireCapability(state.snapshot, 'grants:manage') !== null
      || requireCapability(state.snapshot, 'moderation:configure') !== null)) fail('forbidden');
    // S6-SYSTEM-01 / BA-4 §8: identity system configuration is admin-only (contract
    // §4.5; audit rows pin actor_role='admin'). The action joined the frozen union
    // without a new AdminCapability (0011 grants CHECK chain untouched), so the
    // gate stays role + requireAdmin and never consults the capability map.
    return requireIdentitySystemAuthority(state.principal, state.snapshot);
  }
  const batch = actionPolicy(deps).batch;
  if (batch?.isBatch(intent.action)) {
    for (const item of batch.items(intent)) await authorizeTarget(deps, state, item.action, item.resource);
  } else await authorizeTarget(deps, state, intent.action, intent.resource);
}
async function json(request: Request) {
  validateJsonHeaders(request, 262144);
  if (!request.body) fail('validation_failed');
  const reader = request.body.getReader();
  const parts: Uint8Array[] = []; let size = 0;
  try {
    for (;;) {
      const chunk = await reader.read(); if (chunk.done) break;
      size += chunk.value.byteLength;
      if (size > 262144) { void reader.cancel(); fail('validation_failed'); }
      parts.push(chunk.value);
    }
    const bytes = new Uint8Array(size); let offset = 0;
    for (const part of parts) { bytes.set(part, offset); offset += part.byteLength; }
    return JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(bytes)) as unknown;
  } catch { return fail('validation_failed'); }
  finally { reader.releaseLock(); }
}
async function ready(deps: AppDependencies) {
  if (!deps.stepUpRepository || !(await deps.stepUpRepository.readiness()).ready) fail('service_unavailable');
}
function bound(state: Context, binding: StepUpBinding, key: string, now: number) {
  const p = state.principal;
  if (binding.userId !== p.userId || binding.sessionPublicId !== p.sessionPublicId) fail('step_up_required');
  if (binding.role !== p.role || binding.iamRevision !== p.iamRevision || binding.authzRevision !== state.snapshot.authzRevision) fail('identity_changed');
  if (binding.idempotencyKey !== key || binding.issuedAt > now || binding.expiresAt <= now || binding.expiresAt > p.sessionExpiresAt) fail('step_up_required');
}
function matches(binding: StepUpBinding, intent: StepUpChallengeInput, digest: string) {
  const left = canonicalAdminStepUpIntent(binding.intent);
  const right = canonicalAdminStepUpIntent(intent);
  if (binding.commandDigest !== digest || left === null || right === null || left !== right) fail('conflict');
}
function sameResource(a: TrustedStepUpProof['resource'], b: TrustedStepUpProof['resource']) {
  return a.kind === b.kind && (a.kind === 'system' || (b.kind !== 'system' && a.id === b.id));
}
function validateChallenge(binding: StepUpBinding, result: StepUpChallengeResponse, now: number, verified = false) {
  if (result.reference !== binding.reference || result.action !== binding.intent.action
    || !sameResource(result.resource, binding.intent.resource) || result.commandDigest !== binding.commandDigest
    || result.expiresAt > binding.expiresAt || result.expiresAt <= now
    || (verified && result.status !== 'verified') || (result.verifiedAt !== null && (result.verifiedAt < binding.issuedAt || result.verifiedAt > now))) fail('step_up_required');
}
export async function adminCsrf(deps: AppDependencies, request: Request) {
  const state = await context(deps, request, false);
  if (!deps.iam?.adminContext) fail('service_unavailable');
  const result = await deps.iam.adminContext(request);
  const current = await after(deps, request, state, result.principal);
  const p = current.principal;
  const dto = parseAdminCsrfResponse({ contractVersion: COMMUNITY_CONTRACT_VERSION,
    identity: { user: { id: p.userId, displayName: p.displayName }, role: p.role, sessionPublicId: p.sessionPublicId, iamRevision: p.iamRevision },
    authzRevision: current.snapshot.authzRevision, expiresAt: p.sessionExpiresAt, csrfToken: result.csrfToken });
  if (!dto) fail('service_unavailable');
  return dto;
}
export async function adminStepUpReadiness(deps: AppDependencies, request: Request) {
  const state = await context(deps, request, false);
  let reason: 'service_not_ready' | 'password_credentials_unavailable' | null = 'service_not_ready';
  if (deps.iam?.adminContext) {
    try {
      const result = await deps.iam.adminContext(request);
      await after(deps, request, state, result.principal);
      if (result.stepUpReady && deps.stepUpRepository && (await deps.stepUpRepository.readiness()).ready) {
        reason = result.passwordAvailable ? null : 'password_credentials_unavailable';
      }
    } catch (error) { if (!(error instanceof ApiFailure) || error.code !== 'service_unavailable') throw error; }
  }
  await after(deps, request, state, state.principal);
  return reason === null ? { contractVersion: COMMUNITY_CONTRACT_VERSION, method: 'password' as const, available: true as const, reason }
    : { contractVersion: COMMUNITY_CONTRACT_VERSION, method: 'password' as const, available: false as const, reason };
}
export async function createAdminStepUp(deps: AppDependencies, request: Request) {
  const state = await context(deps, request, true);
  const rawIntent = await json(request);
  const intent = parseAdminStepUpIntent(rawIntent);
  if (!intent) fail('validation_failed');
  const key = validateIdempotencyKey(request.headers.get('Idempotency-Key'));
  await authorizeIntent(deps, state, intent);
  const digest = await stepUpDigest(intent);
  const embedded = stepUpEmbeddedDigest(intent, deps.siteActionPolicy);
  if (embedded !== null && embedded !== digest) fail('validation_failed');
  await ready(deps);
  if (!deps.iam?.createStepUp) fail('service_unavailable');
  let binding = await deps.stepUpRepository!.getByKey(state.principal.userId, key);
  if (!binding) {
    const issuedAt = clock(deps);
    const reference = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
    binding = await deps.stepUpRepository!.create({ reference, userId: state.principal.userId, sessionPublicId: state.principal.sessionPublicId,
      role: state.principal.role, iamRevision: state.principal.iamRevision, authzRevision: state.snapshot.authzRevision,
      idempotencyKey: key, intent, commandDigest: digest, issuedAt, expiresAt: Math.min(issuedAt + 300000, state.principal.sessionExpiresAt) });
  }
  matches(binding, intent, digest);
  bound(state, binding, key, clock(deps));
  await after(deps, request, state, state.principal, intent);
  const result = await serviceCall(deps, request, state, intent, () => deps.iam!.createStepUp!(request, binding!));
  await after(deps, request, state, result.principal, intent);
  validateChallenge(binding, result.challenge, clock(deps));
  return result.challenge;
}
export async function verifyAdminStepUp(deps: AppDependencies, request: Request) {
  const state = await context(deps, request, true);
  const input = parseStepUpVerifyPasswordInput(await json(request));
  if (!input) fail('validation_failed');
  const key = validateIdempotencyKey(request.headers.get('Idempotency-Key'));
  await ready(deps);
  if (!deps.iam?.verifyStepUp) fail('service_unavailable');
  const binding = await deps.stepUpRepository!.getByReference(state.principal.userId, input.reference);
  if (!binding) fail('step_up_required');
  await authorizeIntent(deps, state, binding.intent);
  bound(state, binding, key, clock(deps));
  await after(deps, request, state, state.principal, binding.intent);
  const result = await serviceCall(deps, request, state, binding.intent, () => deps.iam!.verifyStepUp!(request, binding, input.password));
  await after(deps, request, state, result.principal, binding.intent);
  validateChallenge(binding, result.challenge, clock(deps), true);
  return result.challenge;
}

// Internal batch services reuse the same request and whole-manifest authorization boundary.
export async function authorizeBatchRequest(deps: AppDependencies, request: Request, intent: StepUpChallengeInput): Promise<Context> {
  if (!actionPolicy(deps).batch?.isBatch(intent.action)) fail('validation_failed');
  if (request.method !== 'POST') fail('validation_failed');
  const state = await context(deps, request, true);
  if (request.headers.get('X-LWCC-Contract-Version') !== COMMUNITY_CONTRACT_VERSION) fail('contract_mismatch');
  await authorizeIntent(deps, state, intent);
  return after(deps, request, state, state.principal, intent);
}
export function assertBatchStepUpAuthorization(handle: StepUpExecutionAuthorization, parent: {
  actor: { userId: string; sessionPublicId: string; role: string; iamRevision: number; authzRevision: number };
  key: string; manifest: string; command: { commandDigest: string };
  proof: { reference: string; verifiedAt: number; expiresAt: number };
}, checkedAt: number, ordinal?: number): void {
  let state;
  try { state = readStepUpExecutionState(handle); }
  catch (error) { if (error instanceof StepUpExecutionError) fail('step_up_required'); throw error; }
  if (state.batchOrdinal !== undefined && state.batchOrdinal !== ordinal) fail('service_unavailable');
  const { binding, proof } = state, actor = parent.actor;
  if (binding.userId !== actor.userId || binding.sessionPublicId !== actor.sessionPublicId || binding.role !== actor.role
    || binding.iamRevision !== actor.iamRevision || binding.authzRevision !== actor.authzRevision) fail('identity_changed');
  const saved = parseStepUpChallengeInput(JSON.parse(parent.manifest));
  if (!saved || binding.reference !== parent.proof.reference || binding.idempotencyKey !== parent.key
    || binding.commandDigest !== parent.command.commandDigest || canonicalStepUpCommand(binding.intent) !== canonicalStepUpCommand(saved)
    || proof.verifiedAt !== parent.proof.verifiedAt || proof.expiresAt !== parent.proof.expiresAt) fail('service_unavailable');
  if (!Number.isSafeInteger(checkedAt) || checkedAt < proof.verifiedAt) fail('service_unavailable');
  if (checkedAt >= proof.expiresAt) fail('step_up_required');
}
export async function resolveStepUpAuthorization(deps: AppDependencies, request: Request, intentValue: unknown, key: string): Promise<StepUpExecutionAuthorization> {
  return resolveExecutionAuthorization(deps, request, intentValue, key, false);
}
export async function resolveBatchStepUpAuthorization(deps: AppDependencies, request: Request, intentValue: unknown, key: string,
  child?: BatchChildBoundary): Promise<StepUpExecutionAuthorization> {
  const boundary = child && { ordinal: child.ordinal, reference: child.reference, actor: { ...child.actor } };
  return resolveExecutionAuthorization(deps, request, intentValue, key, true, boundary);
}
async function resolveExecutionAuthorization(deps: AppDependencies, request: Request, intentValue: unknown, key: string, strictBatch: boolean,
  child?: BatchChildBoundary): Promise<StepUpExecutionAuthorization> {
  const state = await context(deps, request, true);
  const intent = parseAdminStepUpIntent(intentValue);
  if (!intent) fail('validation_failed');
  let authorizationIntent = intent;
  if (child) {
    const batch = actionPolicy(deps).batch;
    if (!strictBatch || !batch?.isBatch(intent.action) || !Number.isSafeInteger(child.ordinal) || child.ordinal < 0) fail('validation_failed');
    const items = batch.items(intent);
    if (child.ordinal >= items.length) fail('validation_failed');
    const p = state.principal, actor = child.actor;
    if (p.userId !== actor.userId || p.sessionPublicId !== actor.sessionPublicId || p.role !== actor.role
      || p.iamRevision !== actor.iamRevision || state.snapshot.authzRevision !== actor.authzRevision) fail('identity_changed');
    const member = items[child.ordinal];
    if (!member?.intent || member.action !== member.intent.action) fail('validation_failed');
    authorizationIntent = member.intent;
  }
  validateIdempotencyKey(key);
  await authorizeIntent(deps, state, authorizationIntent);
  const digest = await stepUpDigest(intent);
  const embedded = stepUpEmbeddedDigest(intent, deps.siteActionPolicy);
  if (embedded !== null && embedded !== digest) fail('validation_failed');
  const reference = request.headers.get(ADMIN_STEP_UP_REFERENCE_HEADER);
  if (child && reference !== child.reference) fail('step_up_required');
  if (reference === null) fail('step_up_required');
  if (!isStepUpReference(reference)) fail('validation_failed');
  await ready(deps);
  if (!deps.iam?.resolveStepUp) fail('service_unavailable');
  const binding = await deps.stepUpRepository!.getByReference(state.principal.userId, reference);
  if (!binding) fail('step_up_required');
  matches(binding, intent, digest);
  bound(state, binding, key, clock(deps));
  // Batch resolution has fresh context/target checks before and after the read-only IAM call.
  // The original E3 path retains its additional pre-call boundary unchanged.
  if (!strictBatch) await after(deps, request, state, state.principal, intent);
  const result = await serviceCall(deps, request, state, authorizationIntent, () => deps.iam!.resolveStepUp!(request, binding));
  await after(deps, request, state, result, authorizationIntent);
  const proof = parseTrustedStepUpProof(result.stepUp);
  if (!proof || proof.userId !== binding.userId || proof.sessionPublicId !== binding.sessionPublicId
    || proof.role !== binding.role || proof.iamRevision !== binding.iamRevision || proof.authzRevision !== binding.authzRevision
    || proof.action !== intent.action || !sameResource(proof.resource, intent.resource)
    || proof.commandDigest !== digest || proof.verifiedAt < binding.issuedAt || proof.verifiedAt > clock(deps)
    || proof.expiresAt > binding.expiresAt) fail(strictBatch ? 'service_unavailable' : 'step_up_required');
  if (proof.expiresAt <= clock(deps)) fail('step_up_required');
  const saved = parseStepUpBinding(binding, deps.siteActionPolicy);
  if (!saved) fail('service_unavailable');
  let assertion: string | undefined;
  const secret = deps.stepUpAssertionSecret;
  if (secret && secret.byteLength >= 32) {
    try {
      assertion = await issueStepUpAssertion(secret, {
        siteKey: stepUpSiteKey(proof.action),
        action: proof.action,
        resourceId: stepUpResourceId(proof.resource),
        commandDigest: proof.commandDigest,
        authzRevision: proof.authzRevision,
        jti: stepUpAssertionJti(saved.reference),
        subjectId: proof.userId,
        issuedAt: proof.verifiedAt,
        expiresAt: proof.expiresAt,
      });
    } catch (error) {
      if (error instanceof StepUpAssertionError) fail('service_unavailable');
      throw error;
    }
  }
  return registerStepUpExecution({
    binding: saved,
    proof,
    ...(assertion && secret ? { assertion, secret } : {}),
    ...(child ? { batchOrdinal: child.ordinal } : {}),
  });
}
