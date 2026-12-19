import test from 'node:test';
import assert from 'node:assert/strict';
import { verifyStepUpAssertion } from '@lwcc/identity-protocol/step-up-assertion';
import {
  issueStepUpAssertion,
  stepUpAssertionJti,
  stepUpResourceId,
  stepUpSiteKey,
} from '../src/step-up-assertion-issuer.ts';

const secret = new TextEncoder().encode('c3-step-up-assertion-shared-secret!!');

test('issuer signs hengshan claims the consumer can verify', async () => {
  const claims = {
    siteKey: stepUpSiteKey('posts:approve'),
    action: 'posts:approve',
    resourceId: stepUpResourceId({ kind: 'post', id: 'post-1' }),
    commandDigest: 'ab'.repeat(32),
    authzRevision: 4,
    jti: 'jti-ref-0001',
    subjectId: 'admin-1',
    issuedAt: 1_700_000_000_000,
    expiresAt: 1_700_000_060_000,
  };
  assert.equal(claims.siteKey, 'hengshan-park');
  const token = await issueStepUpAssertion(secret, claims);
  assert.deepEqual(await verifyStepUpAssertion(secret, token, {
    siteKey: 'hengshan-park',
    action: 'posts:approve',
    resourceId: 'post-1',
  }, claims.issuedAt + 1), claims);
});

test('assertion jti accepts step-up references that start with a dash or underscore', async () => {
  const reference = `-${'A'.repeat(41)}0`;
  const claims = {
    siteKey: 'hengshan-park',
    action: 'posts:approve',
    resourceId: 'post-1',
    commandDigest: 'ab'.repeat(32),
    authzRevision: 1,
    jti: stepUpAssertionJti(reference),
    subjectId: 'admin-1',
    issuedAt: 1_700_000_000_000,
    expiresAt: 1_700_000_060_000,
  };
  const token = await issueStepUpAssertion(secret, claims);
  assert.equal((await verifyStepUpAssertion(secret, token, {}, claims.issuedAt + 1)).jti, `s.${reference}`);
});

test('issuer places identity actions on the passport site and system resources on a stable id', () => {
  assert.equal(stepUpSiteKey('users:ban'), 'passport');
  assert.equal(stepUpSiteKey('identity:system:update'), 'passport');
  assert.equal(stepUpSiteKey('performance:manage'), 'hengshan-park');
  assert.equal(stepUpResourceId({ kind: 'system' }), 'system');
  assert.equal(stepUpResourceId({ kind: 'performance', id: 'show-1' }), 'show-1');
});
