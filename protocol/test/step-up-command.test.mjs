import test from 'node:test';
import assert from 'node:assert/strict';
import { COMMUNITY_CONTRACT_VERSION } from '@lwcc/contracts/v2';
import { parseStepUpChallengeInput } from '@lwcc/contracts/admin-step-up-v2';
import { stepUpDigest, stepUpEmbeddedDigest } from '../src/step-up-command.ts';

const identityIntent = {
  contractVersion: COMMUNITY_CONTRACT_VERSION,
  action: 'identity:system:update',
  resource: { kind: 'identity_provider', id: 'google' },
  command: {
    contractVersion: COMMUNITY_CONTRACT_VERSION, schemaVersion: 'lwcc.identity.v1', provider: 'google',
    expectedRevision: 1, patch: { enabled: true },
  },
};

test('stepUpDigest matches the frozen golden digest for identity:system:update', async () => {
  assert.deepEqual(parseStepUpChallengeInput(identityIntent), identityIntent);
  assert.equal(await stepUpDigest(identityIntent), 'ed7406e1eb247d22ef0f80dc0579d2ae209c9e96c60f7a0f7b479e4db5bda3d6');
});

test('stepUpDigest rejects invalid intents', async () => {
  await assert.rejects(stepUpDigest({ action: 'identity:system:update' }), /Invalid step-up command/);
});

test('stepUpEmbeddedDigest only reads self-digests declared by a batch policy', () => {
  assert.equal(stepUpEmbeddedDigest(identityIntent), null);
  const batchIntent = { action: 'moderation:batch', command: { commandDigest: 'cd'.repeat(32) } };
  assert.equal(stepUpEmbeddedDigest(batchIntent), null, 'no injected policy means no batch declaration');
  const policy = {
    capability: () => null,
    volunteerAllowed: () => true,
    adminOnly: () => false,
    batch: {
      isBatch: (action) => action === 'moderation:batch',
      items: () => [],
      embeddedDigest: (intent) => intent.command.commandDigest,
    },
  };
  assert.equal(stepUpEmbeddedDigest(batchIntent, policy), 'cd'.repeat(32));
  assert.equal(stepUpEmbeddedDigest(identityIntent, policy), null);
});
