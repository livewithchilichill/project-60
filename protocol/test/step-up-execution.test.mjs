import test from 'node:test';
import assert from 'node:assert/strict';
import {
  StepUpExecutionError,
  readStepUpExecution,
  readStepUpExecutionRecord,
  readStepUpExecutionState,
  registerStepUpExecution,
  stepUpExecutionBatchOrdinal,
} from '../src/step-up-execution.ts';

const NOW = 1_700_000_000_000;
const digest = 'ab'.repeat(32);

function binding(overrides = {}) {
  return {
    reference: 'ref-0001',
    userId: 'admin-1',
    sessionPublicId: 'session-1',
    role: 'admin',
    iamRevision: 2,
    authzRevision: 5,
    idempotencyKey: 'key-12345678',
    intent: { contractVersion: 'lwcc.community.v2', action: 'users:ban', resource: { kind: 'user', id: 'target-1' }, command: { reason: 'abuse' } },
    commandDigest: digest,
    issuedAt: NOW,
    expiresAt: NOW + 300_000,
    ...overrides,
  };
}

function proof(overrides = {}) {
  return {
    userId: 'admin-1',
    sessionPublicId: 'session-1',
    role: 'admin',
    iamRevision: 2,
    authzRevision: 5,
    action: 'users:ban',
    resource: { kind: 'user', id: 'target-1' },
    commandDigest: digest,
    verifiedAt: NOW + 1_000,
    expiresAt: NOW + 61_000,
    ...overrides,
  };
}

function errorCode(code) {
  return (error) => error instanceof StepUpExecutionError && error.code === code;
}

test('registered execution exposes canonical flat facts for local consumption', () => {
  const handle = registerStepUpExecution({ binding: binding(), proof: proof() });
  assert.equal(Object.isFrozen(handle), true);
  const record = readStepUpExecutionRecord(handle);
  assert.deepEqual(record, {
    reference: 'ref-0001', actorId: 'admin-1', sessionPublicId: 'session-1', actorRole: 'admin',
    iamRevision: 2, authzRevision: 5, idempotencyKey: 'key-12345678', commandDigest: digest,
    manifestJson: JSON.stringify(binding().intent), verifiedAtMs: NOW + 1_000, proofExpiresAtMs: NOW + 61_000,
    bindingExpiresAtMs: NOW + 300_000, action: 'users:ban', resourceId: 'target-1',
  });
  assert.equal(stepUpExecutionBatchOrdinal(handle), undefined);
});

test('system resources use the stable system resource id', () => {
  const handle = registerStepUpExecution({
    binding: binding(), proof: proof({ resource: { kind: 'system' } }),
  });
  assert.equal(readStepUpExecutionRecord(handle).resourceId, 'system');
});

test('signed material is available when assertion and secret are registered, and secret is copied', async () => {
  const secret = new Uint8Array(32).fill(7);
  const input = { binding: binding(), proof: proof(), assertion: 'payload.signature', secret, batchOrdinal: 2 };
  const handle = registerStepUpExecution(input);
  secret.fill(9);
  input.binding.userId = 'mutated';
  input.binding.intent.command.reason = 'mutated';
  const material = readStepUpExecution(handle);
  assert.equal(material.assertion, 'payload.signature');
  assert.equal(material.secret[0], 7);
  assert.equal(material.proof.userId, 'admin-1');
  assert.equal(material.binding.userId, 'admin-1');
  assert.equal(material.binding.intent.command.reason, 'abuse');
  assert.equal(material.execution.batchOrdinal, 2);
  assert.equal(stepUpExecutionBatchOrdinal(handle), 2);
});

test('signed material requires both assertion and secret; records stay readable without them', () => {
  for (const partial of [{ binding: binding(), proof: proof() },
    { binding: binding(), proof: proof(), assertion: 'payload.signature' },
    { binding: binding(), proof: proof(), secret: new Uint8Array(32) }]) {
    const handle = registerStepUpExecution(partial);
    assert.throws(() => readStepUpExecution(handle), errorCode('step_up_required'));
    assert.equal(readStepUpExecutionRecord(handle).actorId, 'admin-1');
  }
});

test('unknown handles and invalid registrations are rejected', () => {
  for (const reader of [readStepUpExecutionState, readStepUpExecutionRecord, readStepUpExecution]) {
    assert.throws(() => reader({}), errorCode('invalid_handle'));
    assert.throws(() => reader(null), errorCode('invalid_handle'));
  }
  const bad = [
    null,
    {},
    { binding: binding() },
    { binding: binding(), proof: proof(), assertion: 7 },
    { binding: binding(), proof: proof(), secret: 'not-bytes' },
    { binding: binding(), proof: proof(), batchOrdinal: -1 },
    { binding: binding({ intent: null }), proof: proof() },
  ];
  for (const registration of bad) {
    assert.throws(() => registerStepUpExecution(registration), errorCode('invalid_execution'));
  }
});
