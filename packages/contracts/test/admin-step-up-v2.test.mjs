import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { COMMUNITY_CONTRACT_VERSION } from '../src/v2.ts';
import {
  ADMIN_STEP_UP_ENDPOINTS, ADMIN_STEP_UP_REFERENCE_HEADER, canonicalStepUpCommand,
  isStepUpReference, parseStepUpChallengeInput, parseStepUpChallengeResponse,
  parseStepUpVerifyPasswordInput, parseStepUpReadinessResponse, parseAdminCsrfResponse,
} from '../src/admin-step-up-v2.ts';

const v = COMMUNITY_CONTRACT_VERSION;
const reference = 'a'.repeat(42) + 'A';
const post = { targetContentRevision: 2, expectedStateRevision: 3, reason: 'reviewed source' };
const approve = { ...post, expectedPolicyRevision: 4, expectedGlobalModerationRevision: 5 };
const samples = [
  ['posts:approve', 'post', approve],
  ['posts:reject', 'post', { ...post, authorFeedback: 'Add source' }],
  ['posts:flag', 'post', { ...post, reasonCode: 'harmful' }], ['posts:hide', 'post', post],
  ['users:ban', 'user', { expectedUserControlRevision: 0, reason: 'reviewed source' }],
  ['users:unban', 'user', { expectedUserControlRevision: 1, reason: 'reviewed source' }],
  ['grants:manage', 'user', { expectedIamRevision: 2, expectedUserControlRevision: 0, expectedAuthzRevision: 3, role: 'volunteer', reason: 'reviewed source' }],
  ['grants:replace', 'user', { expectedIamRevision: 2, expectedUserControlRevision: 0, expectedAuthzRevision: 3, grants: [{ capability: 'content:review', performanceIds: ['live-1'] }], reason: 'reviewed source' }],
  ['performance:manage', 'performance', { expectedPolicyRevision: 2, expectedGlobalModerationRevision: 3, moderationMode: null, reason: 'reviewed source' }],
  ['moderation:configure', 'system', { expectedRevision: 2, moderationMode: 'pre_moderation', reason: 'reviewed source' }],
  ['reports:triage', 'report', { action: 'resolve', expectedContentRevision: 1, expectedStateRevision: 1, note: 'reviewed source' }],
  ['moderation:batch', 'batch', { batchId: 'target-1', commandDigest: 'a'.repeat(64), items: [
    { itemId: 'item-1', postId: 'post-1', action: 'posts:approve', input: approve },
    { itemId: 'item-2', postId: 'post-2', action: 'posts:flag', input: { ...post, reasonCode: 'spam' } },
  ] }],
];
const challenge = { contractVersion: v, action: 'posts:approve', resource: { kind: 'post', id: 'target-1' }, command: approve };
const response = { contractVersion: v, reference, action: 'posts:approve', resource: challenge.resource,
  commandDigest: 'a'.repeat(64), status: 'issued', verifiedAt: null, expiresAt: 300_001 };
const csrf = { contractVersion: v, identity: { user: { id: 'operator-1', displayName: 'Operator' }, role: 'admin',
  sessionPublicId: 'session-1', iamRevision: 2 }, authzRevision: 3, expiresAt: 600_001, csrfToken: reference };
const digest = input => createHash('sha256').update(canonicalStepUpCommand(input)).digest('hex');

test('E3 transport is a separate entry with explicit private endpoints and reference header', () => {
  assert.equal(ADMIN_STEP_UP_REFERENCE_HEADER, 'X-LWCC-Step-Up-Reference');
  assert.equal(ADMIN_STEP_UP_ENDPOINTS.csrf, '/api/admin/csrf');
  assert.equal(ADMIN_STEP_UP_ENDPOINTS.verifyPassword, '/api/admin/step-up/verify-password');
});
for (const [action, kind, command] of samples) {
  test('E3 validates C1 command and action/resource association: ' + action, () => {
    const input = { contractVersion: v, action, resource: kind === 'system' ? { kind } : { kind, id: 'target-1' }, command };
    assert.deepEqual(parseStepUpChallengeInput(input), input);
    assert.equal(parseStepUpChallengeInput({ ...input, resource: { kind: 'system' === kind ? 'post' : 'system', id: 'other' } }), null);
    assert.ok(canonicalStepUpCommand(input));
  });
}
for (const extra of ['role', 'userId', 'sessionPublicId', 'authzRevision', 'csrfToken', 'password', 'proof', 'idempotencyKey']) {
  test('E3 challenge rejects client authority/secret/body key: ' + extra, () => {
    assert.equal(parseStepUpChallengeInput({ ...challenge, [extra]: 'injected' }), null);
    assert.equal(parseStepUpChallengeResponse({ ...response, [extra]: 'injected' }), null);
  });
}
test('E3 challenge rejects unknown action, legacy version, wrong command and noncanonical Unicode', () => {
  for (const input of [{ ...challenge, action: 'constructor' }, { ...challenge, contractVersion: 'lwcc.community.v1' },
    { ...challenge, command: post }, { ...challenge, command: { ...approve, reason: 'e\u0301' } },
    { ...challenge, command: { ...approve, role: 'admin' } }]) assert.equal(parseStepUpChallengeInput(input), null);
});
test('E3 canonical digest ignores object insertion order but binds action, resource, reason and revisions', () => {
  assert.equal(digest(challenge), digest({ command: { ...Object.fromEntries(Object.entries(approve).reverse()) }, resource: { id: 'target-1', kind: 'post' }, action: 'posts:approve', contractVersion: v }));
  for (const input of [{ ...challenge, resource: { kind: 'post', id: 'other' } },
    { ...challenge, command: { ...approve, reason: 'changed' } }, { ...challenge, command: { ...approve, expectedStateRevision: 4 } },
    { ...challenge, command: { ...approve, expectedPolicyRevision: 5 } }, { ...challenge, command: { ...approve, expectedGlobalModerationRevision: 6 } }]) assert.notEqual(digest(challenge), digest(input));
});
test('E3 batch digest excludes supplied digest, binds batch target and retains manifest order', () => {
  const command = samples.at(-1)[2];
  const input = { contractVersion: v, action: 'moderation:batch', resource: { kind: 'batch', id: 'target-1' }, command };
  assert.equal(digest(input), digest({ ...input, command: { ...command, commandDigest: 'b'.repeat(64) } }));
  assert.notEqual(digest(input), digest({ ...input, command: { ...command, items: [...command.items].reverse() } }));
  assert.equal(parseStepUpChallengeInput({ ...input, resource: { kind: 'batch', id: 'other' } }), null);
  assert.equal(parseStepUpChallengeInput({ ...input, command: { ...command, items: Array(21).fill(command.items[0]) } }), null);
});
test('E3 opaque references enforce canonical 32-byte base64url and cannot encode URLs', () => {
  assert.equal(isStepUpReference(reference), true);
  for (const bad of ['a'.repeat(43), reference + '=', reference + ', ' + reference, 'https://example.test', '', 'a'.repeat(41) + 'A']) assert.equal(isStepUpReference(bad), false);
});
test('E3 password request preserves existing credential string and rejects extra authority', () => {
  const password = ' e\u0301-password-raw ';
  const input = { contractVersion: v, reference, password };
  assert.deepEqual(parseStepUpVerifyPasswordInput(input), input);
  for (const bad of [{ ...input, password: 'x'.repeat(11) }, { ...input, password: 'x'.repeat(129) },
    { ...input, username: 'other' }, { ...input, reference: 'a'.repeat(43) }, { ...input, contractVersion: 'v1' }]) assert.equal(parseStepUpVerifyPasswordInput(bad), null);
});
test('E3 issued/verified metadata preserves the fixed window and contains no trusted proof', () => {
  assert.deepEqual(parseStepUpChallengeResponse(response), response);
  const verified = { ...response, status: 'verified', verifiedAt: 1 };
  assert.deepEqual(parseStepUpChallengeResponse(verified), verified);
  for (const bad of [{ ...response, verifiedAt: 1 }, { ...verified, verifiedAt: null }, { ...verified, expiresAt: 300_002 },
    { ...verified, expiresAt: 1 }, { ...verified, role: 'admin' }, { ...response, action: 'toString' },
    { ...response, resource: { kind: 'system' } }, { ...response, commandDigest: 'A'.repeat(64) }]) assert.equal(parseStepUpChallengeResponse(bad), null);
});
test('E3 readiness explicitly models OAuth-only and dependency absence', () => {
  for (const value of [{ contractVersion: v, method: 'password', available: true, reason: null },
    { contractVersion: v, method: 'password', available: false, reason: 'password_credentials_unavailable' },
    { contractVersion: v, method: 'password', available: false, reason: 'service_not_ready' }]) assert.deepEqual(parseStepUpReadinessResponse(value), value);
  assert.equal(parseStepUpReadinessResponse({ contractVersion: v, method: 'oauth', available: true, reason: null }), null);
  assert.equal(parseStepUpReadinessResponse({ contractVersion: v, method: 'password', available: true, reason: 'service_not_ready' }), null);
});
test('E3 CSRF private transport is session-bound and rejects ordinary users and proof leakage', () => {
  assert.deepEqual(parseAdminCsrfResponse(csrf), csrf);
  assert.ok(parseAdminCsrfResponse({ ...csrf, identity: { ...csrf.identity, role: 'volunteer' } }));
  for (const bad of [{ ...csrf, identity: { ...csrf.identity, role: 'user' } }, { ...csrf, authzRevision: 0 },
    { ...csrf, csrfToken: 'bad' }, { ...csrf, proof: {} }, { ...csrf, identity: { ...csrf.identity, csrfToken: reference } }]) assert.equal(parseAdminCsrfResponse(bad), null);
});
test('E3 decoded commands and metadata are detached from subsequent mutation', () => {
  const input = structuredClone(challenge), metadata = structuredClone(response);
  const parsed = parseStepUpChallengeInput(input), parsedResponse = parseStepUpChallengeResponse(metadata);
  input.command.reason = 'changed'; input.resource.id = 'changed'; metadata.resource.id = 'changed';
  assert.deepEqual(parsed, challenge); assert.deepEqual(parsedResponse, response);
});

// BA-4 cutover: the deleted local pin (apps/api/src/identity-stepup.ts and the
// ADMIN transport mirror) hashed exactly these canonical texts. The golden
// digests below were computed from that pin before absorption; any change to
// the union parser's canonical shape breaks byte-continuity and must fail here.
const IDENTITY_SCHEMA_VERSION_BA4 = 'lwcc.identity.v1';
const ba4UpdateIntent = {
  contractVersion: v, action: 'identity:system:update',
  resource: { kind: 'identity_provider', id: 'google' },
  command: { contractVersion: v, schemaVersion: IDENTITY_SCHEMA_VERSION_BA4, provider: 'google', expectedRevision: 1, patch: { enabled: true } },
};
const ba4SecretIntent = {
  contractVersion: v, action: 'identity:system:update',
  resource: { kind: 'identity_provider', id: 'google' },
  command: { contractVersion: v, schemaVersion: IDENTITY_SCHEMA_VERSION_BA4, provider: 'google', expectedRevision: 1, clientSecret: 'test-secret-value-123' },
};
test('BA-4 identity:system:update union absorbs the local pin with byte-identical digests', () => {
  assert.deepEqual(parseStepUpChallengeInput(ba4UpdateIntent), ba4UpdateIntent);
  assert.deepEqual(parseStepUpChallengeInput(ba4SecretIntent), ba4SecretIntent);
  assert.equal(createHash('sha256').update(canonicalStepUpCommand(ba4UpdateIntent)).digest('hex'),
    'ed7406e1eb247d22ef0f80dc0579d2ae209c9e96c60f7a0f7b479e4db5bda3d6');
  assert.equal(createHash('sha256').update(canonicalStepUpCommand(ba4SecretIntent)).digest('hex'),
    '9474e088b19d32eb300704e6bb06cccaacdcecdaa4c1fcc941aee7069a9a3378');
});
test('BA-4 identity intent binds resource id to the command provider and frozen platform ids', () => {
  for (const bad of [
    { ...ba4UpdateIntent, resource: { kind: 'identity_provider', id: 'github' } },
    { ...ba4UpdateIntent, resource: { kind: 'identity_provider', id: 'tiktok' } },
    { ...ba4UpdateIntent, resource: { kind: 'system' } },
    { ...ba4UpdateIntent, resource: { kind: 'user', id: 'google' } },
    { ...ba4UpdateIntent, command: { ...ba4UpdateIntent.command, provider: 'github' } },
    { ...ba4UpdateIntent, action: 'identity:system:delete' },
    { ...ba4UpdateIntent, command: { contractVersion: v, schemaVersion: IDENTITY_SCHEMA_VERSION_BA4, provider: 'google', expectedRevision: 1 } },
  ]) assert.equal(parseStepUpChallengeInput(bad), null);
  const issued = {
    contractVersion: v, reference, action: 'identity:system:update',
    resource: { kind: 'identity_provider', id: 'google' },
    commandDigest: createHash('sha256').update(canonicalStepUpCommand(ba4UpdateIntent)).digest('hex'),
    status: 'issued', verifiedAt: null, expiresAt: 300_000,
  };
  assert.deepEqual(parseStepUpChallengeResponse(issued), issued);
  // The response parser validates kind/shape only; provider binding is enforced
  // at challenge input and at Edge consumption against the stored challenge row.
  assert.equal(parseStepUpChallengeResponse({ ...issued, resource: { kind: 'post', id: 'google' } }), null);
  assert.equal(parseStepUpChallengeResponse({ ...issued, resource: { kind: 'identity_provider', id: 'bad id!' } }), null);
});
