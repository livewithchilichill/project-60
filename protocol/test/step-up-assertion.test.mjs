import test from 'node:test';
import assert from 'node:assert/strict';
import {
  StepUpAssertionError,
  signStepUpAssertion,
  verifyStepUpAssertion,
} from '../src/step-up-assertion.ts';

const secret = new TextEncoder().encode('c1-step-up-assertion-test-secret-key!!');
const digest = 'ab'.repeat(32);
const baseClaims = {
  siteKey: 'hengshan-park',
  action: 'posts:approve',
  resourceId: 'post-1',
  commandDigest: digest,
  authzRevision: 3,
  jti: 'jti-ref-0001',
  subjectId: 'admin-1',
  issuedAt: 1_700_000_000_000,
  expiresAt: 1_700_000_060_000,
};

test('signed assertion verifies for matching expectations', async () => {
  const token = await signStepUpAssertion(secret, baseClaims);
  const claims = await verifyStepUpAssertion(secret, token, {
    siteKey: 'hengshan-park',
    action: 'posts:approve',
    resourceId: 'post-1',
    subjectId: 'admin-1',
  }, baseClaims.issuedAt + 1_000);
  assert.deepEqual(claims, baseClaims);
});

test('expired assertion is rejected', async () => {
  const token = await signStepUpAssertion(secret, baseClaims);
  await assert.rejects(
    () => verifyStepUpAssertion(secret, token, {}, baseClaims.expiresAt + 1),
    (error) => error instanceof StepUpAssertionError && error.code === 'expired',
  );
});

test('tampered signature is rejected', async () => {
  const token = await signStepUpAssertion(secret, baseClaims);
  const [payload, signature] = token.split('.');
  const mutated = `${payload}.${signature.slice(0, -2)}aa`;
  await assert.rejects(
    () => verifyStepUpAssertion(secret, mutated, {}, baseClaims.issuedAt + 1),
    (error) => error instanceof StepUpAssertionError && error.code === 'tampered',
  );
});

test('wrong action and target are rejected', async () => {
  const token = await signStepUpAssertion(secret, baseClaims);
  await assert.rejects(
    () => verifyStepUpAssertion(secret, token, { action: 'posts:hide' }, baseClaims.issuedAt + 1),
    (error) => error instanceof StepUpAssertionError && error.code === 'action_mismatch',
  );
  await assert.rejects(
    () => verifyStepUpAssertion(secret, token, { resourceId: 'post-2' }, baseClaims.issuedAt + 1),
    (error) => error instanceof StepUpAssertionError && error.code === 'target_mismatch',
  );
});
