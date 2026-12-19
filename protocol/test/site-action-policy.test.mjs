import test from 'node:test';
import assert from 'node:assert/strict';
import { IDENTITY_ACTION_POLICY, composeSiteActionPolicy } from '../src/site-action-policy.ts';

test('built-in identity policy owns only identity actions', () => {
  assert.equal(IDENTITY_ACTION_POLICY.capability('users:ban'), 'users:suspend');
  assert.equal(IDENTITY_ACTION_POLICY.capability('users:unban'), 'users:suspend');
  assert.equal(IDENTITY_ACTION_POLICY.capability('grants:manage'), 'grants:manage');
  assert.equal(IDENTITY_ACTION_POLICY.capability('grants:replace'), 'grants:manage');
  assert.equal(IDENTITY_ACTION_POLICY.capability('identity:system:update'), null);
  for (const action of ['posts:approve', 'comments:flag', 'reports:triage', 'appeals:resolve', 'media:retry',
    'motion:policy:update', 'performance:manage', 'moderation:configure', 'moderation:batch']) {
    assert.equal(IDENTITY_ACTION_POLICY.capability(action), null, `${action} is site-declared`);
    assert.equal(IDENTITY_ACTION_POLICY.volunteerAllowed(action), false);
    assert.equal(IDENTITY_ACTION_POLICY.adminOnly(action), false);
  }
  assert.equal(IDENTITY_ACTION_POLICY.adminOnly('users:ban'), true);
  assert.equal(IDENTITY_ACTION_POLICY.adminOnly('identity:system:update'), true);
  assert.equal(IDENTITY_ACTION_POLICY.volunteerAllowed('users:ban'), false);
});

test('without an injected site policy only identity actions are known (fail closed)', () => {
  const policy = composeSiteActionPolicy(undefined);
  assert.equal(policy.capability('posts:approve'), null);
  assert.equal(policy.volunteerAllowed('posts:approve'), false);
  assert.equal(policy.adminOnly('posts:approve'), false);
  assert.equal(policy.requiresExistingTarget, undefined);
  assert.equal(policy.batch, undefined);
  assert.equal(policy.capability('users:ban'), 'users:suspend');
});

test('site policy adds site actions while identity actions and floors stay built in', () => {
  const batch = {
    isBatch: (action) => action === 'moderation:batch',
    items: () => [],
    embeddedDigest: (intent) => intent.command.commandDigest,
  };
  const site = {
    capability: (action) => ({
      'posts:approve': 'content:review', 'posts:flag': 'content:flag', 'moderation:configure': 'moderation:configure',
      'users:ban': 'audit:read', 'identity:system:update': 'audit:read',
    })[action] ?? null,
    volunteerAllowed: (action) => ['posts:approve', 'users:ban', 'identity:system:update'].includes(action),
    adminOnly: (action) => action === 'posts:restore',
    requiresExistingTarget: (action) => action === 'media:retry',
    batch,
  };
  const policy = composeSiteActionPolicy(site);
  assert.equal(policy.capability('posts:approve'), 'content:review');
  assert.equal(policy.capability('moderation:configure'), 'moderation:configure');
  assert.equal(policy.capability('posts:restore'), null);
  assert.equal(policy.volunteerAllowed('posts:approve'), true);
  assert.equal(policy.adminOnly('posts:restore'), true);
  assert.equal(policy.adminOnly('posts:approve'), false);
  assert.equal(policy.requiresExistingTarget('media:retry'), true);
  assert.equal(policy.requiresExistingTarget('posts:approve'), false);
  assert.equal(policy.batch, batch);
  // A site policy cannot weaken identity-owned actions.
  assert.equal(policy.capability('users:ban'), 'users:suspend');
  assert.equal(policy.capability('identity:system:update'), null);
  assert.equal(policy.volunteerAllowed('users:ban'), false);
  assert.equal(policy.volunteerAllowed('identity:system:update'), false);
  assert.equal(policy.adminOnly('users:ban'), true);
  assert.equal(policy.adminOnly('identity:system:update'), true);
});
