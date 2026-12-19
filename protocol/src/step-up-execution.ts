import type { Role, TrustedStepUpProof } from '@lwcc/contracts/v2';
import type { StepUpBinding } from './principal.ts';

export type StepUpExecutionErrorCode = 'invalid_handle' | 'invalid_execution' | 'step_up_required';

export class StepUpExecutionError extends Error {
  readonly code: StepUpExecutionErrorCode;

  constructor(code: StepUpExecutionErrorCode, message?: string) {
    super(message ?? code);
    this.code = code;
  }
}

declare const executionAuthorized: unique symbol;

/** Opaque capability issued only by the identity step-up engine after a verified proof. */
export interface StepUpExecutionAuthorization {
  readonly [executionAuthorized]: true;
}

/** Raw facts supplied by the issuer when it mints an execution authorization. */
export interface StepUpExecutionRegistration {
  binding: StepUpBinding;
  proof: TrustedStepUpProof;
  /** Signed Step-Up assertion token, present when the issuer has a signing secret. */
  assertion?: string;
  /** Shared HMAC secret the site consumer uses to verify `assertion`. */
  secret?: Uint8Array;
  /** Set when the handle authorizes one member of a batch intent. */
  batchOrdinal?: number;
}

/**
 * Canonical flat facts for building a site-local step-up consumption row. All
 * material fields come from the verified, registered execution handle; the
 * site supplies only the operation id and consumption timestamp.
 */
export interface StepUpExecutionRecord {
  reference: string;
  actorId: string;
  sessionPublicId: string;
  actorRole: Role;
  iamRevision: number;
  authzRevision: number;
  idempotencyKey: string;
  commandDigest: string;
  manifestJson: string;
  verifiedAtMs: number;
  proofExpiresAtMs: number;
  bindingExpiresAtMs: number;
  action: string;
  resourceId: string;
  batchOrdinal?: number;
}

/** Signed material a site consumer verifies before consuming the handle locally. */
export interface StepUpExecutionMaterial {
  assertion: string;
  secret: Uint8Array;
  proof: TrustedStepUpProof;
  binding: StepUpBinding;
  execution: StepUpExecutionRecord;
}

const executions = new WeakMap<StepUpExecutionAuthorization, Readonly<StepUpExecutionRegistration>>();

function resourceIdOf(resource: TrustedStepUpProof['resource']): string {
  return resource.kind === 'system' ? 'system' : resource.id;
}

function recordOf(registration: Readonly<StepUpExecutionRegistration>): StepUpExecutionRecord {
  const { binding, proof } = registration;
  const record: StepUpExecutionRecord = {
    reference: binding.reference,
    actorId: proof.userId,
    sessionPublicId: proof.sessionPublicId,
    actorRole: proof.role,
    iamRevision: proof.iamRevision,
    authzRevision: proof.authzRevision,
    idempotencyKey: binding.idempotencyKey,
    commandDigest: proof.commandDigest,
    manifestJson: JSON.stringify(binding.intent),
    verifiedAtMs: proof.verifiedAt,
    proofExpiresAtMs: proof.expiresAt,
    bindingExpiresAtMs: binding.expiresAt,
    action: proof.action,
    resourceId: resourceIdOf(proof.resource),
  };
  if (registration.batchOrdinal !== undefined) record.batchOrdinal = registration.batchOrdinal;
  return record;
}

/**
 * Mint an opaque execution handle bound to a verified step-up proof. Only the
 * identity issuer calls this; site consumers can read through the accessors.
 */
export function registerStepUpExecution(registration: StepUpExecutionRegistration): StepUpExecutionAuthorization {
  if (!registration || typeof registration !== 'object'
    || !registration.binding || typeof registration.binding !== 'object'
    || !registration.proof || typeof registration.proof !== 'object'
    || typeof registration.binding.reference !== 'string' || typeof registration.binding.idempotencyKey !== 'string'
    || !registration.binding.intent || typeof registration.binding.intent !== 'object'
    || typeof registration.proof.userId !== 'string' || typeof registration.proof.action !== 'string'
    || !Number.isSafeInteger(registration.proof.verifiedAt) || !Number.isSafeInteger(registration.proof.expiresAt)
    || !Number.isSafeInteger(registration.binding.expiresAt)
    || (registration.assertion !== undefined && typeof registration.assertion !== 'string')
    || (registration.secret !== undefined && !(registration.secret instanceof Uint8Array))
    || (registration.batchOrdinal !== undefined
      && (!Number.isSafeInteger(registration.batchOrdinal) || registration.batchOrdinal < 0))) {
    throw new StepUpExecutionError('invalid_execution');
  }
  const state: Readonly<StepUpExecutionRegistration> = Object.freeze({
    binding: structuredClone(registration.binding),
    proof: structuredClone(registration.proof),
    ...(registration.assertion !== undefined ? { assertion: registration.assertion } : {}),
    ...(registration.secret !== undefined ? { secret: registration.secret.slice() } : {}),
    ...(registration.batchOrdinal !== undefined ? { batchOrdinal: registration.batchOrdinal } : {}),
  });
  const handle = Object.freeze({}) as StepUpExecutionAuthorization;
  executions.set(handle, state);
  return handle;
}

/** Raw registered state for the issuer's own engine checks (batch ordinal, timings). */
export function readStepUpExecutionState(handle: StepUpExecutionAuthorization): Readonly<StepUpExecutionRegistration> {
  const state = executions.get(handle);
  if (!state) throw new StepUpExecutionError('invalid_handle');
  return state;
}

/** Canonical flat facts for local consumption, available even without a signing secret. */
export function readStepUpExecutionRecord(handle: StepUpExecutionAuthorization): StepUpExecutionRecord {
  return recordOf(readStepUpExecutionState(handle));
}

/**
 * Signed execution material for a site consumer. Requires both the signed
 * assertion token and the shared verification secret to have been registered.
 */
export function readStepUpExecution(handle: StepUpExecutionAuthorization): StepUpExecutionMaterial {
  const state = readStepUpExecutionState(handle);
  if (!state.assertion || !state.secret) {
    throw new StepUpExecutionError('step_up_required', 'signed_execution_unavailable');
  }
  return {
    assertion: state.assertion,
    secret: state.secret,
    proof: state.proof,
    binding: state.binding,
    execution: recordOf(state),
  };
}

/** Batch ordinal carried by the handle, or undefined for a whole-intent authorization. */
export function stepUpExecutionBatchOrdinal(handle: StepUpExecutionAuthorization): number | undefined {
  return readStepUpExecutionState(handle).batchOrdinal;
}
