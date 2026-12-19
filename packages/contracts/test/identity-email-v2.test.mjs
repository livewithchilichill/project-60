import test from 'node:test';
import assert from 'node:assert/strict';
import {
  COMMUNITY_CONTRACT_VERSION,
} from '../src/v2.ts';
import {
  EMAIL_SCHEMA_VERSION, EMAIL_VERIFICATION_ACTIONS, EMAIL_REQUIREMENTS,
  ACCOUNT_STEP_UP_HEADER, EMAIL_POLICY_RESOURCE_ID, DEFAULT_EMAIL_POLICY,
  isRealEmailAddress,
  parseAccountSecurityState, parseAccountEmailSendReceipt, parseAccountStepUpRequest,
  parseAccountStepUpReceipt, parseAccountEmailChangeStartRequest, parseAccountEmailChangeStartReceipt,
  parseAccountEmailChangeVerifyRequest, parseAccountEmailChangeReceipt,
  parseAdminEmailPolicyUpdateCommand, parseAdminEmailPolicyReceipt, parseAccountStepUpHeader,
} from '../src/identity-email-v2.ts';
import { parseStepUpChallengeInput, canonicalStepUpCommand } from '../src/admin-step-up-v2.ts';
import { IDENTITY_SCHEMA_VERSION } from '../src/identity-v2.ts';

const V = COMMUNITY_CONTRACT_VERSION;
const S = EMAIL_SCHEMA_VERSION;
const policy = () => ({ ...DEFAULT_EMAIL_POLICY });

test('frozen sets and defaults', () => {
  assert.deepEqual([...EMAIL_VERIFICATION_ACTIONS], ['password.change', 'email.change', 'profile.displayName', 'profile.avatar', 'identity.unlink']);
  assert.deepEqual([...EMAIL_REQUIREMENTS], ['none', 'email', 'passkey', 'email_and_passkey', 'email_or_passkey']);
  assert.equal(ACCOUNT_STEP_UP_HEADER, 'X-LWCC-Account-StepUp');
  assert.equal(EMAIL_POLICY_RESOURCE_ID, 'email-policy');
  assert.equal(DEFAULT_EMAIL_POLICY['password.change'], 'email_or_passkey');
  assert.equal(DEFAULT_EMAIL_POLICY['email.change'], 'none');
  assert.ok(Object.isFrozen(DEFAULT_EMAIL_POLICY));
});

test('email address shape', () => {
  assert.ok(isRealEmailAddress('user@example.com'));
  assert.ok(isRealEmailAddress('a.b+tag@sub.example.co.uk'));
  // placeholder.invalid is shape-valid; the synthetic guard (server) rejects it.
  assert.ok(isRealEmailAddress('user@placeholder.invalid'));
  assert.ok(!isRealEmailAddress('user@localhost'));
  assert.ok(!isRealEmailAddress('no-at-sign'));
  assert.ok(!isRealEmailAddress('a@b.c d'));
  assert.ok(!isRealEmailAddress(''));
  assert.ok(!isRealEmailAddress(`${'x'.repeat(65)}@example.com`));
});

test('account security state parser', () => {
  const state = { contractVersion: V, schemaVersion: S, email: { address: 'u@example.com', verified: true }, factors: { email: true, passkey: false }, policy: policy() };
  assert.deepEqual(parseAccountSecurityState(state), state);
  const synthetic = { ...state, email: { address: null, verified: false }, factors: { email: false, passkey: false } };
  assert.deepEqual(parseAccountSecurityState(synthetic), synthetic);
  assert.equal(parseAccountSecurityState({ ...state, email: { address: 'not-an-email', verified: false } }), null);
  assert.equal(parseAccountSecurityState({ ...state, extra: 1 }), null);
  assert.equal(parseAccountSecurityState({ ...state, policy: { ...policy(), 'password.change': 'both' } }), null);
  const partial = { ...state, policy: { 'password.change': 'email' } };
  assert.equal(parseAccountSecurityState(partial), null);
});

test('step-up request parser per method', () => {
  const base = { contractVersion: V, schemaVersion: S, action: 'password.change' };
  assert.ok(parseAccountStepUpRequest({ ...base, method: 'password', password: 'x'.repeat(12) }));
  assert.ok(parseAccountStepUpRequest({ ...base, method: 'email', code: '123456' }));
  assert.ok(parseAccountStepUpRequest({ ...base, method: 'passkey', response: { id: 'a', response: {} } }));
  assert.equal(parseAccountStepUpRequest({ ...base, method: 'password' }), null);
  assert.equal(parseAccountStepUpRequest({ ...base, method: 'email', code: '12345' }), null);
  assert.equal(parseAccountStepUpRequest({ ...base, method: 'email', code: '123456', password: 'x' }), null);
  assert.equal(parseAccountStepUpRequest({ ...base, method: 'passkey' }), null);
  assert.equal(parseAccountStepUpRequest({ ...base, action: 'unknown', method: 'email', code: '123456' }), null);
});

test('step-up receipt and header parsers', () => {
  const proof = `${'a'.repeat(40)}.${'b'.repeat(43)}`;
  assert.deepEqual(parseAccountStepUpReceipt({ contractVersion: V, schemaVersion: S, ok: true, proof }), { contractVersion: V, schemaVersion: S, ok: true, proof });
  assert.equal(parseAccountStepUpReceipt({ contractVersion: V, schemaVersion: S, ok: true, proof: 'short.b' }), null);
  assert.deepEqual(parseAccountStepUpHeader({ proofs: [proof] }), [proof]);
  assert.deepEqual(parseAccountStepUpHeader({ proofs: [proof, proof] }), [proof, proof]);
  assert.equal(parseAccountStepUpHeader({ proofs: [] }), null);
  assert.equal(parseAccountStepUpHeader({ proofs: [proof, proof, proof] }), null);
  assert.equal(parseAccountStepUpHeader({ proofs: ['bad'] }), null);
});

test('email change DTO parsers', () => {
  const start = { contractVersion: V, schemaVersion: S, newEmail: 'new@example.com' };
  assert.deepEqual(parseAccountEmailChangeStartRequest(start), start);
  assert.equal(parseAccountEmailChangeStartRequest({ ...start, newEmail: 'bad' }), null);
  const startReceipt = { contractVersion: V, schemaVersion: S, ok: true, expiresAt: 1_700_000_000_000, oldEmailConfirmationRequired: true };
  assert.deepEqual(parseAccountEmailChangeStartReceipt(startReceipt), startReceipt);
  const verify = { contractVersion: V, schemaVersion: S, code: '654321', oldCode: '111222' };
  assert.deepEqual(parseAccountEmailChangeVerifyRequest(verify), verify);
  assert.ok(parseAccountEmailChangeVerifyRequest({ contractVersion: V, schemaVersion: S, code: '654321' }));
  assert.equal(parseAccountEmailChangeVerifyRequest({ ...verify, oldCode: 'abc' }), null);
  const receipt = { contractVersion: V, schemaVersion: S, ok: true, email: 'new@example.com', verifiedAt: '2026-11-25T00:00:00.000Z' };
  assert.deepEqual(parseAccountEmailChangeReceipt(receipt), receipt);
  assert.equal(parseAccountEmailChangeReceipt({ ...receipt, verifiedAt: '2026-11-25' }), null);
  const sendReceipt = { contractVersion: V, schemaVersion: S, ok: true, action: 'password.change', expiresAt: 1_700_000_000_000 };
  assert.deepEqual(parseAccountEmailSendReceipt(sendReceipt), sendReceipt);
});

test('admin email policy command parser', () => {
  const command = { expectedRevision: 3, patch: { 'password.change': 'email_and_passkey' }, reason: '收紧改密验证' };
  assert.deepEqual(parseAdminEmailPolicyUpdateCommand(command), command);
  assert.ok(parseAdminEmailPolicyUpdateCommand({ expectedRevision: 1, patch: policy(), reason: 'full' }));
  assert.equal(parseAdminEmailPolicyUpdateCommand({ ...command, patch: {} }), null);
  assert.equal(parseAdminEmailPolicyUpdateCommand({ ...command, patch: { 'password.change': 'maybe' } }), null);
  assert.equal(parseAdminEmailPolicyUpdateCommand({ ...command, expectedRevision: 0 }), null);
  assert.equal(parseAdminEmailPolicyUpdateCommand({ ...command, reason: '' }), null);
  assert.equal(parseAdminEmailPolicyUpdateCommand({ ...command, provider: 'google' }), null);
  const receipt = { contractVersion: V, schemaVersion: S, ok: true, revision: 4, updatedAt: '2026-11-25T00:00:00.000Z' };
  assert.deepEqual(parseAdminEmailPolicyReceipt(receipt), receipt);
});

test('admin step-up union: email-policy branch binds resource id', () => {
  const command = { expectedRevision: 3, patch: { 'profile.avatar': 'passkey' }, reason: '头像需 passkey' };
  const intent = { contractVersion: V, action: 'identity:system:update', resource: { kind: 'identity_provider', id: 'email-policy' }, command };
  const parsed = parseStepUpChallengeInput(intent);
  assert.ok(parsed);
  assert.deepEqual(parsed.command, command);
  assert.ok(canonicalStepUpCommand(intent));
  assert.equal(parseStepUpChallengeInput({ ...intent, resource: { kind: 'identity_provider', id: 'google' } }), null);
  assert.equal(parseStepUpChallengeInput({ ...intent, resource: { kind: 'identity_provider', id: 'other-policy' } }), null);
  // Frozen provider branch still binds platform id to command.provider.
  const providerIntent = { contractVersion: V, action: 'identity:system:update', resource: { kind: 'identity_provider', id: 'google' }, command: { contractVersion: V, schemaVersion: IDENTITY_SCHEMA_VERSION, provider: 'google', expectedRevision: 1, patch: { enabled: true } } };
  assert.ok(parseStepUpChallengeInput(providerIntent));
  // passkey-reset branch unaffected.
  const resetIntent = { contractVersion: V, action: 'identity:system:update', resource: { kind: 'identity_provider', id: 'user-1' }, command: { userId: 'user-1', reason: 'lost device' } };
  assert.ok(parseStepUpChallengeInput(resetIntent));
});

test('getter-hostile payloads rejected', () => {
  const hostile = { contractVersion: V, schemaVersion: S, ok: true, get proof() { throw new Error('boom'); } };
  assert.equal(parseAccountStepUpReceipt(hostile), null);
});