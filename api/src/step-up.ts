// Shared Step-Up middleware/authorization handle resolution lives in the
// identity protocol. Identity-owned local consumption stays here because it
// writes the project-60 D1 step-up ledger and schema guards.
export * from '@lwcc/identity-protocol/step-up';

import { fail } from '@lwcc/edge-core/errors';
import { readStepUpExecutionState, StepUpExecutionError } from '@lwcc/identity-protocol/step-up-execution';
import type { StepUpExecutionAuthorization } from '@lwcc/identity-protocol/step-up-execution';
import { stepUpWriterReadySql } from './db/step-up.ts';
import type { DatabaseDomainOptions } from './db/authorization-guards.ts';

// Future executors must include this statement in their business/CAS/audit/outbox D1 batch.
// Resolving a proof does not consume it or activate an existing placeholder route.
export function stepUpConsumptionStatement(db: D1Database, handle: StepUpExecutionAuthorization, operationId: string, now: number,
  expected?: { reference: string; checkedAt: number; afterIdentityAudit?: true },
  options: DatabaseDomainOptions = {}): D1PreparedStatement {
  let value;
  try { value = readStepUpExecutionState(handle); }
  catch (error) { if (error instanceof StepUpExecutionError) fail('step_up_required'); throw error; }
  if (value.batchOrdinal !== undefined || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(operationId) || !Number.isSafeInteger(now)
    || now < value.proof.verifiedAt || now >= value.proof.expiresAt
    || (expected && (expected.reference !== value.binding.reference || !Number.isSafeInteger(expected.checkedAt)
      || expected.checkedAt < now || expected.checkedAt >= value.proof.expiresAt))) fail('step_up_required');
  const afterAudit = expected?.afterIdentityAudit === true;
  return db.prepare(`INSERT INTO community_step_up_consumptions(reference,operation_id,verified_at_ms,proof_expires_at_ms,consumed_at_ms) SELECT
    CASE WHEN ${stepUpWriterReadySql(options)}
    THEN ? ELSE NULL END,?,?,?,?${afterAudit ? ' WHERE EXISTS (SELECT 1 FROM identity_admin_audit WHERE audit_id = ?)' : ''}`)
    .bind(value.binding.reference, operationId, value.proof.verifiedAt, value.proof.expiresAt, now, ...(afterAudit ? [operationId] : []));
}
