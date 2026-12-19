import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { COMMUNITY_CONTRACT_VERSION } from '@lwcc/contracts/v2';
import { parseStepUpChallengeInput } from '@lwcc/contracts/admin-step-up-v2';
import { stepUpDigest as protocolStepUpDigest } from '@lwcc/identity-protocol/step-up-command';
import {
  canonicalAdminStepUpIntent, parseStepUpBinding, stepUpDigest, stepUpEmbeddedDigest,
} from '../src/step-up-wire.ts';
import { canonicalRevokeSessionsIntent, revokeSessionsIntent } from '../src/session-revocation-intent.ts';
import { grantDiffStatements, roleGrantCeilingStatements } from '../src/db/grant-diff.ts';

const v = COMMUNITY_CONTRACT_VERSION;
const digest = 'ab'.repeat(32);
const post = { targetContentRevision: 2, expectedStateRevision: 3, reason: 'reviewed source' };
const approve = { ...post, expectedPolicyRevision: 4, expectedGlobalModerationRevision: 5 };
const approveIntent = { contractVersion: v, action: 'posts:approve', resource: { kind: 'post', id: 'target-1' }, command: approve };
const banIntent = { contractVersion: v, action: 'users:ban', resource: { kind: 'user', id: 'target-1' },
  command: { expectedUserControlRevision: 0, reason: 'reviewed source' } };
const batchCommand = { batchId: 'target-1', commandDigest: digest, items: [
  { itemId: 'item-1', postId: 'post-1', action: 'posts:approve', input: approve },
  { itemId: 'item-2', postId: 'post-2', action: 'posts:flag', input: { ...post, reasonCode: 'harmful' } },
] };
const batchIntent = { contractVersion: v, action: 'moderation:batch', resource: { kind: 'batch', id: 'target-1' }, command: batchCommand };

function binding(overrides = {}) {
  return {
    reference: 'a'.repeat(42) + 'A', userId: 'operator-1', sessionPublicId: 'session-1', role: 'admin',
    iamRevision: 2, authzRevision: 5, idempotencyKey: 'key-12345678', intent: approveIntent,
    commandDigest: digest, issuedAt: 1_700_000_000_000, expiresAt: 1_700_000_300_000, ...overrides,
  };
}

const sitePolicy = {
  capability: (action) => ({
    'posts:approve': 'content:review', 'posts:flag': 'content:flag', 'moderation:batch': null,
  })[action] ?? null,
  volunteerAllowed: (action) => ['posts:approve', 'posts:flag', 'moderation:batch'].includes(action),
  adminOnly: () => false,
  batch: {
    isBatch: (action) => action === 'moderation:batch',
    items: (intent) => intent.command.items.map((item) => {
      const selected = parseStepUpChallengeInput({ contractVersion: v, action: item.action,
        resource: { kind: 'post', id: item.postId }, command: item.input });
      assert.ok(selected, 'test fixture policy builds canonical member intents');
      return { action: item.action, resource: { kind: 'post', id: item.postId }, intent: selected };
    }),
    embeddedDigest: (intent) => intent.action === 'moderation:batch' ? intent.command.commandDigest : null,
  },
};

test('identity stepUpDigest wrapper keeps canonical command and revoke-sessions digests compatible', async () => {
  const identityIntent = {
    contractVersion: v, action: 'identity:system:update', resource: { kind: 'identity_provider', id: 'google' },
    command: { contractVersion: v, schemaVersion: 'lwcc.identity.v1', provider: 'google', expectedRevision: 1, patch: { enabled: true } },
  };
  assert.equal(await stepUpDigest(identityIntent), await protocolStepUpDigest(identityIntent));
  assert.equal(await stepUpDigest(identityIntent), 'ed7406e1eb247d22ef0f80dc0579d2ae209c9e96c60f7a0f7b479e4db5bda3d6');
  assert.equal(await stepUpDigest(approveIntent), await protocolStepUpDigest(approveIntent));

  const revoke = revokeSessionsIntent({ operation: 'revoke-sessions', userId: 'operator-1', reason: 'security review', expectedIamRevision: 2 });
  assert.equal(canonicalAdminStepUpIntent(revoke), canonicalRevokeSessionsIntent(revoke));
  const expected = createHash('sha256').update(canonicalRevokeSessionsIntent(revoke)).digest('hex');
  assert.equal(await stepUpDigest(revoke), expected);
  await assert.rejects(protocolStepUpDigest(revoke), /Invalid step-up command/,
    'the protocol module covers the frozen union only; identity keeps the revoke wrapper');
  await assert.rejects(stepUpDigest({ action: 'unknown' }), /Invalid step-up command/);
});

test('parseStepUpBinding applies structural checks plus the injected volunteer policy', () => {
  assert.ok(parseStepUpBinding(binding()));
  assert.equal(parseStepUpBinding(binding({ role: 'user' })), null);
  assert.equal(parseStepUpBinding(binding({ expiresAt: binding().issuedAt + 300_001 })), null);
  assert.equal(parseStepUpBinding(binding({ intent: { ...approveIntent, command: { ...approve, reason: '' } } })), null);

  // Admin bindings for site actions stay structurally valid without a policy…
  assert.ok(parseStepUpBinding(binding()));
  // …while volunteer site bindings require the injected policy to allow the action.
  assert.equal(parseStepUpBinding(binding({ role: 'volunteer' })), null);
  assert.ok(parseStepUpBinding(binding({ role: 'volunteer' }), sitePolicy));
  assert.equal(parseStepUpBinding(binding({ role: 'volunteer', intent: banIntent }), sitePolicy), null,
    'identity actions can never be volunteer-allowed by a site policy');
  const permissive = { ...sitePolicy, volunteerAllowed: () => true };
  assert.equal(parseStepUpBinding(binding({ role: 'volunteer', intent: banIntent }), permissive), null);
  assert.equal(parseStepUpBinding(binding({ role: 'volunteer', intent: batchIntent }), sitePolicy)?.intent.action, 'moderation:batch');
});

test('site batch declaration expands member intents and exposes the embedded digest', async () => {
  assert.equal(stepUpEmbeddedDigest(batchIntent, sitePolicy), digest);
  assert.equal(stepUpEmbeddedDigest(batchIntent), null);
  assert.equal(stepUpEmbeddedDigest(approveIntent, sitePolicy), null);
  assert.equal(await stepUpDigest(batchIntent), await protocolStepUpDigest(batchIntent),
    'the batch self-digest is excluded from the canonical manifest digest');
  const items = sitePolicy.batch.items(batchIntent);
  assert.deepEqual(items.map((item) => [item.action, item.resource.id]), [['posts:approve', 'post-1'], ['posts:flag', 'post-2']]);
  assert.equal(items[0].intent.action, 'posts:approve');
  assert.equal(items[0].intent.resource.kind, 'post');
});

test('grantDiffStatements writes site_grant_scopes with the site key and validates ids in JS', () => {
  const statements = [];
  const db = { prepare(sql) { return { sql, bind(...args) { statements.push({ sql, args }); return this; } }; } };
  const current = [
    { capability: 'content:review', performanceIds: ['show-1', 'show-2'] },
    { capability: 'users:suspend', performanceIds: null },
  ];
  const desired = [
    { capability: 'content:review', performanceIds: ['show-2', 'show-3'] },
    { capability: 'users:suspend', performanceIds: null },
  ];
  const built = grantDiffStatements(db, 'user-1', current, desired, 'admin');
  assert.equal(built.length, 2);
  assert.deepEqual(statements.map((entry) => entry.sql.split(' WHERE')[0].split(' VALUES')[0]), [
    'DELETE FROM site_grant_scopes', 'INSERT INTO site_grant_scopes(site_key,user_id,capability,resource_id)',
  ]);
  assert.deepEqual(statements[0].args, ['hengshan-park', 'user-1', 'content:review', 'show-1']);
  assert.deepEqual(statements[1].args, ['hengshan-park', 'user-1', 'content:review', 'show-3']);
  assert.ok(statements.every((entry) => !/performances\b/i.test(entry.sql)));

  const noops = [];
  const noopDb = { prepare(sql) { return { sql, bind(...args) { noops.push({ sql, args }); return this; } }; } };
  assert.equal(grantDiffStatements(noopDb, 'user-1', desired, desired, 'admin').length, 0);
  // Syntax validation happens before any statement is built for both current and desired grants.
  assert.throws(() => grantDiffStatements(noopDb, 'user-1', current, [{ capability: 'content:review', performanceIds: ['bad id'] }], 'admin'),
    (error) => error.code === 'validation_failed');
  assert.throws(() => grantDiffStatements(noopDb, 'user-1', [{ capability: 'content:review', performanceIds: ['bad id'] }], desired, 'admin'),
    (error) => error.code === 'validation_failed');
  assert.throws(() => grantDiffStatements(noopDb, 'user-1', current, [{ capability: 'content:review', performanceIds: ['show-2'] }], 'user'),
    (error) => error.code === 'validation_failed');
  // Downgrading removes grants outside the target role's ceiling instead of failing.
  const downgraded = roleGrantCeilingStatements(noopDb, 'user-1', [{ capability: 'performance:manage', performanceIds: ['show-1'] }], 'volunteer');
  assert.equal(downgraded.length, 1);
  // Removing a capability deletes its global grant; scope cleanup is covered by the FK cascade path.
  const removals = [];
  const removeDb = { prepare(sql) { return { sql, bind(...args) { removals.push({ sql, args }); return this; } }; } };
  grantDiffStatements(removeDb, 'user-1', current, [], 'admin');
  assert.equal(removals.length, 2);
  assert.ok(removals.every((entry) => entry.sql === 'DELETE FROM community_capability_grants WHERE user_id=? AND capability=?'));
});
