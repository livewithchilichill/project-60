import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import * as c from '../src/comments-moderation-v2.ts';
import * as v2 from '../src/v2.ts';
import {
  canonicalStepUpCommand, parseStepUpChallengeInput, parseStepUpChallengeResponse,
} from '../src/admin-step-up-v2.ts';

const version = 'lwcc.community.v2';
const schema = 'lwcc.comments.moderation.v1';
const appliedAt = '2026-11-13T00:00:00.000Z';
const updatedAt = '2026-11-13T00:00:01.000Z';
const digest = 'a'.repeat(64);
const reference = 'a'.repeat(42) + 'A';
const clone = value => structuredClone(value);

const approveCommand = () => ({ expectedContentRevision: 2, expectedStateRevision: 2 });
const rejectCommand = () => ({ ...approveCommand(), feedback: '请补充来源' });
const flagCommand = () => ({ ...approveCommand(), reason: '待复核' });
const hideCommand = () => ({ ...approveCommand(), reason: '违规隐藏', dispositionRef: 'report-1' });
const restoreCommand = () => ({ ...approveCommand(), reason: '复核恢复', dispositionRef: 'report-1' });
const commandFor = {
  'comments:approve': approveCommand, 'comments:reject': rejectCommand, 'comments:flag': flagCommand,
  'comments:hide': hideCommand, 'comments:restore': restoreCommand,
};
const parsers = {
  'comments:approve': c.parseApproveCommentCommand, 'comments:reject': c.parseRejectCommentCommand,
  'comments:flag': c.parseFlagCommentCommand, 'comments:hide': c.parseHideCommentCommand,
  'comments:restore': c.parseRestoreCommentCommand,
};

// A consistent applied receipt per action: contentRevision stays 2, stateRevision = expectedStateRevision + 1 = 3.
function receipt(action, patch = {}) {
  const base = {
    contractVersion: version, schemaVersion: schema, operationId: 'op-1', action,
    actorId: 'staff-1', postId: 'post-1', commentId: 'comment-1', threadRootId: null,
    status: 'published', reviewState: 'approved', contentRevision: 2, stateRevision: 3,
    publicRevision: 2, publicationBasis: 'human_approved', appliedAt, replayed: false,
  };
  if (action === 'comments:reject') Object.assign(base, { status: 'unpublished', reviewState: 'rejected', publicRevision: null, publicationBasis: null });
  if (action === 'comments:hide') Object.assign(base, { status: 'hidden', publicRevision: null, publicationBasis: null });
  return { ...base, ...patch };
}
const status = (action, patch = {}) => ({ operationId: 'op-1', action, state: 'applied', receipt: receipt(action), updatedAt, ...patch });
const expectation = (action, patch = {}) => ({ action, targetId: 'comment-1', command: commandFor[action](), ...patch });

test('comments-moderation-v2 constants are frozen and versioned', () => {
  assert.equal(c.COMMENTS_MODERATION_SCHEMA_VERSION, schema);
  assert.equal(c.COMMUNITY_CONTRACT_VERSION, version);
  assert.equal(c.COMMUNITY_CONTRACT_HEADER, 'X-LWCC-Contract-Version');
  assert.deepEqual([...c.COMMENT_MODERATION_ACTIONS], ['comments:approve', 'comments:reject', 'comments:flag', 'comments:hide', 'comments:restore']);
  assert.equal(c.COMMENT_MODERATION_LIMITS.reasonCodePoints, 500);
  assert.equal(c.COMMENT_MODERATION_LIMITS.feedbackCodePoints, 500);
  assert.equal(c.COMMENT_MODERATION_PAGE_LIMITS.default, 20);
  assert.equal(c.COMMENT_MODERATION_PAGE_LIMITS.max, 50);
  assert.equal(c.COMMENT_MODERATION_ENDPOINTS.approve, '/api/admin/comments/:commentId/approve');
  assert.equal(c.COMMENT_MODERATION_ENDPOINTS.reject, '/api/admin/comments/:commentId/reject');
  assert.equal(c.COMMENT_MODERATION_ENDPOINTS.flag, '/api/admin/comments/:commentId/flag');
  assert.equal(c.COMMENT_MODERATION_ENDPOINTS.hide, '/api/admin/comments/:commentId/hide');
  assert.equal(c.COMMENT_MODERATION_ENDPOINTS.restore, '/api/admin/comments/:commentId/restore');
  assert.equal(c.COMMENT_MODERATION_ENDPOINTS.operationByKey, '/api/admin/comments/moderation/operations/by-key');
  assert.equal(c.COMMENT_MODERATION_ENDPOINTS.queue, '/api/admin/comments/moderation/queue');
  assert.equal(c.COMMENT_MODERATION_ENDPOINTS.detail, '/api/admin/comments/:commentId/moderation-detail');
  assert.ok(Object.isFrozen(c.COMMENT_MODERATION_ENDPOINTS));
  assert.ok(Object.isFrozen(c.COMMENT_MODERATION_ACTIONS));
  assert.throws(() => { c.COMMENT_MODERATION_ACTIONS.push('x'); });
});

test('dedicated package entry preserves exports and does not leak into other entries', async () => {
  const entry = await import('@lwcc/contracts/comments-moderation-v2');
  assert.equal(entry.parseApproveCommentCommand, c.parseApproveCommentCommand);
  assert.equal(entry.parseCommentModerationOperationStatus, c.parseCommentModerationOperationStatus);
  for (const name of ['@lwcc/contracts', '@lwcc/contracts/v2', '@lwcc/contracts/reports-v2', '@lwcc/contracts/comments-write-v2']) {
    assert.equal('parseApproveCommentCommand' in await import(name), false);
  }
});

for (const action of c.COMMENT_MODERATION_ACTIONS) {
  test(`command positive: ${action}`, () => {
    const command = commandFor[action]();
    assert.deepEqual(parsers[action](command), command);
  });
}

test('approve command accepts dual CAS boundary state == content and large safe revisions', () => {
  assert.deepEqual(c.parseApproveCommentCommand({ expectedContentRevision: 1, expectedStateRevision: 1 }), { expectedContentRevision: 1, expectedStateRevision: 1 });
  const max = Number.MAX_SAFE_INTEGER - 1;
  assert.ok(c.parseApproveCommentCommand({ expectedContentRevision: max, expectedStateRevision: max }));
});

test('flag reason and hide/restore dispositionRef are optional', () => {
  assert.deepEqual(c.parseFlagCommentCommand(approveCommand()), approveCommand());
  assert.deepEqual(c.parseHideCommentCommand({ ...approveCommand(), reason: '违规' }), { ...approveCommand(), reason: '违规' });
  assert.deepEqual(c.parseRestoreCommentCommand({ ...approveCommand(), reason: '恢复' }), { ...approveCommand(), reason: '恢复' });
  assert.ok(c.parseHideCommentCommand(hideCommand()));
  assert.ok(c.parseRestoreCommentCommand(restoreCommand()));
});

// Mutation discipline: a complete valid positive first, then one field at a time.
const requiredKeys = {
  'comments:approve': ['expectedContentRevision', 'expectedStateRevision'],
  'comments:reject': ['expectedContentRevision', 'expectedStateRevision', 'feedback'],
  'comments:flag': ['expectedContentRevision', 'expectedStateRevision'],
  'comments:hide': ['expectedContentRevision', 'expectedStateRevision', 'reason'],
  'comments:restore': ['expectedContentRevision', 'expectedStateRevision', 'reason'],
};
for (const action of c.COMMENT_MODERATION_ACTIONS) {
  test(`command rejects extra/missing/wrong-type/coercion: ${action}`, () => {
    const parse = parsers[action];
    const command = commandFor[action]();
    assert.ok(parse(command));
    assert.equal(parse({ ...command, extra: 1 }), null);
    assert.equal(parse({ ...command, actorId: 'staff-1' }), null);
    assert.equal(parse({ ...command, idempotencyKey: 'k' }), null);
    for (const key of requiredKeys[action]) {
      const missing = clone(command); delete missing[key];
      assert.equal(parse(missing), null, `missing ${key}`);
    }
    assert.equal(parse({ ...command, expectedContentRevision: '2' }), null);
    assert.equal(parse({ ...command, expectedStateRevision: '2' }), null);
    assert.equal(parse({ ...command, expectedContentRevision: 2.5 }), null);
    assert.equal(parse({ ...command, expectedContentRevision: null }), null);
    assert.equal(parse(null), null);
    assert.equal(parse([]), null);
    assert.equal(parse('command'), null);
    assert.equal(parse(Object.assign(Object.create({ inherited: 1 }), command)), null);
  });
}

for (const action of c.COMMENT_MODERATION_ACTIONS) {
  test(`command dual CAS boundaries: ${action}`, () => {
    const parse = parsers[action];
    const command = commandFor[action]();
    assert.ok(parse(command));
    assert.equal(parse({ ...command, expectedContentRevision: 0 }), null);
    assert.equal(parse({ ...command, expectedContentRevision: -1 }), null);
    assert.equal(parse({ ...command, expectedStateRevision: 0 }), null);
    assert.equal(parse({ ...command, expectedStateRevision: -1 }), null);
    assert.equal(parse({ ...command, expectedContentRevision: NaN }), null);
    assert.equal(parse({ ...command, expectedStateRevision: Infinity }), null);
    assert.equal(parse({ ...command, expectedContentRevision: Number.MAX_SAFE_INTEGER + 1 }), null);
    assert.equal(parse({ ...command, expectedStateRevision: Number.MAX_SAFE_INTEGER }), null);
    // state must be >= content
    assert.equal(parse({ ...command, expectedContentRevision: 3, expectedStateRevision: 2 }), null);
    assert.ok(parse({ ...command, expectedContentRevision: 2, expectedStateRevision: 5 }));
  });
}

for (const [action, field] of [['comments:reject', 'feedback'], ['comments:hide', 'reason'], ['comments:restore', 'reason'], ['comments:flag', 'reason']]) {
  test(`text predicate aligns note CHECK (1..500 NFC, no NUL): ${action}.${field}`, () => {
    const parse = parsers[action];
    const command = commandFor[action]();
    assert.ok(parse(command));
    assert.ok(parse({ ...command, [field]: 'a'.repeat(500) }));
    assert.ok(parse({ ...command, [field]: '\u{1F31B}'.repeat(500) }));
    assert.ok(parse({ ...command, [field]: '\u00e9' }));
    assert.equal(parse({ ...command, [field]: '' }), null);
    assert.equal(parse({ ...command, [field]: 'a\u0000b' }), null);
    assert.equal(parse({ ...command, [field]: '\u0000' }), null);
    assert.equal(parse({ ...command, [field]: 'e\u0301' }), null);
    assert.equal(parse({ ...command, [field]: 'a'.repeat(501) }), null);
    assert.equal(parse({ ...command, [field]: '\u{1F31B}'.repeat(501) }), null);
    assert.equal(parse({ ...command, [field]: 123 }), null);
    assert.equal(parse({ ...command, [field]: null }), null);
  });
}

test('reject feedback and hide/restore reason are required', () => {
  assert.equal(c.parseRejectCommentCommand(approveCommand()), null);
  assert.equal(c.parseHideCommentCommand(approveCommand()), null);
  assert.equal(c.parseRestoreCommentCommand(approveCommand()), null);
});

for (const action of ['comments:hide', 'comments:restore']) {
  test(`dispositionRef must be a valid reportId: ${action}`, () => {
    const parse = parsers[action];
    const command = commandFor[action]();
    assert.ok(parse(command));
    assert.ok(parse({ ...command, dispositionRef: 'report-9' }));
    assert.equal(parse({ ...command, dispositionRef: 'bad id!' }), null);
    assert.equal(parse({ ...command, dispositionRef: '' }), null);
    assert.equal(parse({ ...command, dispositionRef: 123 }), null);
    assert.equal(parse({ ...command, dispositionRef: null }), null);
  });
}

test('receipt accepts a consistent applied projection per action', () => {
  for (const action of c.COMMENT_MODERATION_ACTIONS) {
    assert.deepEqual(c.parseCommentModerationReceipt(receipt(action)), receipt(action), action);
  }
  assert.ok(c.parseCommentModerationReceipt(receipt('comments:approve', { threadRootId: 'root-1', replayed: true })));
});

test('receipt exact guard rejects extra/missing/version/id/state/time/replayed mutations', () => {
  const base = receipt('comments:approve');
  assert.ok(c.parseCommentModerationReceipt(base));
  assert.equal(c.parseCommentModerationReceipt({ ...base, extra: 1 }), null);
  assert.equal(c.parseCommentModerationReceipt({ ...base, authorFeedback: 'x' }), null);
  for (const key of Object.keys(base)) {
    const missing = clone(base); delete missing[key];
    assert.equal(c.parseCommentModerationReceipt(missing), null, `missing ${key}`);
  }
  for (const patch of [
    { contractVersion: 'lwcc.community.v1' }, { schemaVersion: 'lwcc.comments.write.v1' },
    { operationId: 'bad id!' }, { action: 'posts:approve' }, { action: 'comments:unknown' },
    { actorId: '' }, { postId: 'bad id!' }, { commentId: 'bad id!' },
    { threadRootId: 'comment-1' }, { threadRootId: 'bad id!' },
    { status: 'pending_review' }, { reviewState: 'not_submitted' },
    { contentRevision: 0 }, { stateRevision: 1 }, { contentRevision: '2' },
    { publicRevision: 3 }, { publicRevision: '2' }, { publicationBasis: 'auto' },
    { appliedAt: '2026-02-30T00:00:00.000Z' }, { appliedAt: appliedAt.replace('.000', '') },
    { replayed: 'false' },
  ]) {
    assert.equal(c.parseCommentModerationReceipt({ ...base, ...patch }), null, JSON.stringify(patch));
  }
  // non-published must carry null publicRevision/publicationBasis
  assert.equal(c.parseCommentModerationReceipt(receipt('comments:hide', { publicRevision: 2 })), null);
  assert.equal(c.parseCommentModerationReceipt(receipt('comments:reject', { publicationBasis: 'human_approved' })), null);
  assert.equal(c.parseCommentModerationReceipt(null), null);
  assert.equal(c.parseCommentModerationReceipt([]), null);
});

test('operation lookup accepts only the five actions and a valid targetId', () => {
  for (const action of c.COMMENT_MODERATION_ACTIONS) {
    assert.deepEqual(c.parseCommentModerationOperationLookup({ action, targetId: 'comment-1' }), { action, targetId: 'comment-1' });
  }
  assert.equal(c.parseCommentModerationOperationLookup({ action: 'posts:approve', targetId: 'comment-1' }), null);
  assert.equal(c.parseCommentModerationOperationLookup({ action: 'reports:triage', targetId: 'comment-1' }), null);
  assert.equal(c.parseCommentModerationOperationLookup({ action: 'comments:approve', targetId: 'bad id!' }), null);
  assert.equal(c.parseCommentModerationOperationLookup({ action: 'comments:approve', targetId: 'comment-1', extra: 1 }), null);
  assert.equal(c.parseCommentModerationOperationLookup(null), null);
});

for (const action of c.COMMENT_MODERATION_ACTIONS) {
  test(`lookup decode accepts action/targetId: ${action}`, () => {
    assert.deepEqual(c.decodeCommentModerationOperationLookupParameters(new URLSearchParams({ action, targetId: 'comment-1' })), { action, targetId: 'comment-1' });
  });
}
for (const query of ['', 'action=comments:approve', 'action=comments:approve&targetId=', 'action=posts:approve&targetId=x',
  'action=comments:approve&targetId=x&key=secret', 'action=comments:approve&targetId=x&targetId=x',
  'action=comments:approve&action=comments:approve&targetId=x', 'action=comments:approve&targetId=../comment',
  'action=comments:approve&targetId=x&__proto__=x']) {
  test(`lookup decode rejects ${query || 'missing values'}`, () => {
    assert.equal(c.decodeCommentModerationOperationLookupParameters(new URLSearchParams(query)), null);
  });
}

test('operation status binds action, target, operationId and both revisions', () => {
  for (const action of c.COMMENT_MODERATION_ACTIONS) {
    assert.ok(c.parseCommentModerationOperationStatus(status(action), expectation(action)), action);
    assert.ok(c.parseCommentModerationOperationStatus(status(action), expectation(action, { operationId: 'op-1' })), action);
  }
  const action = 'comments:approve';
  for (const patch of [{ action: 'comments:reject' }, { targetId: 'comment-2' }, { operationId: 'op-2' },
    { operationId: undefined }, { command: { ...approveCommand(), expectedContentRevision: 1 } },
    { command: { ...approveCommand(), expectedStateRevision: 1 } }, { cookie: 'secret' }]) {
    assert.equal(c.parseCommentModerationOperationStatus(status(action), expectation(action, patch)), null, JSON.stringify(patch));
  }
  for (const patch of [{ operationId: 'other' }, { state: 'completed' }, { action: 'comments:reject' },
    { updatedAt: '2026-11-12T00:00:00.000Z' }, { updatedAt: '2026-02-30T00:00:00.000Z' }, { token: 'secret' },
    { receipt: receipt(action, { commentId: 'comment-2' }) }, { receipt: receipt(action, { operationId: 'other' }) },
    { receipt: receipt(action, { contentRevision: 1 }) }, { receipt: receipt(action, { stateRevision: 4 }) },
    { receipt: receipt(action, { appliedAt: '2026-11-14T00:00:00.000Z' }) }]) {
    assert.equal(c.parseCommentModerationOperationStatus(status(action, patch), expectation(action)), null, JSON.stringify(patch));
  }
});

test('operation status rejects a receipt whose action disagrees with the envelope', () => {
  assert.equal(c.parseCommentModerationOperationStatus(status('comments:approve', { receipt: receipt('comments:hide') }), expectation('comments:approve')), null);
});

// ---- step-up runtime validator (type green != runtime green) ----
const proof = (action, role = 'admin', resource = { kind: 'comment', id: 'comment-1' }) => ({
  userId: 'u1', sessionPublicId: 's1', role, iamRevision: 1, authzRevision: 1,
  action, resource, commandDigest: digest, verifiedAt: 1000, expiresAt: 301000,
});

test('step-up proof accepts all five comment actions for admin with comment resource', () => {
  for (const action of c.COMMENT_MODERATION_ACTIONS) {
    assert.deepEqual(v2.parseTrustedStepUpProof(proof(action)), proof(action), action);
  }
});

test('step-up volunteer whitelist: approve/reject/flag only; hide/restore are admin', () => {
  for (const action of ['comments:approve', 'comments:reject', 'comments:flag']) {
    assert.ok(v2.parseTrustedStepUpProof(proof(action, 'volunteer')), action);
  }
  for (const action of ['comments:hide', 'comments:restore']) {
    assert.equal(v2.parseTrustedStepUpProof(proof(action, 'volunteer')), null, action);
    assert.ok(v2.parseTrustedStepUpProof(proof(action, 'admin')), action);
  }
  assert.equal(v2.parseTrustedStepUpProof(proof('comments:approve', 'user')), null);
});

test('step-up proof binds comment resource kind and rejects mismatch/unknown action', () => {
  assert.equal(v2.parseTrustedStepUpProof(proof('comments:approve', 'admin', { kind: 'post', id: 'comment-1' })), null);
  assert.equal(v2.parseTrustedStepUpProof(proof('comments:approve', 'admin', { kind: 'system' })), null);
  assert.equal(v2.parseTrustedStepUpProof(proof('comments:approve', 'admin', { kind: 'comment', id: 'bad id!' })), null);
  assert.equal(v2.parseTrustedStepUpProof(proof('comments:unknown')), null);
  assert.equal(v2.parseTrustedStepUpProof({ ...proof('comments:approve'), commandDigest: digest.toUpperCase() }), null);
  assert.equal(v2.parseTrustedStepUpProof({ ...proof('comments:approve'), expiresAt: 301001 }), null);
  assert.equal(v2.parseTrustedStepUpProof({ ...proof('comments:approve'), extra: 1 }), null);
});

test('IAM bridge accepts an embedded comment step-up proof and rejects role escalation', () => {
  const iam = { bridgeVersion: 'lwcc.iam.v2', userId: 'u1', displayName: 'user', sessionPublicId: 's1', role: 'admin',
    active: true, sessionExpiresAt: 400000, iamRevision: 1, permissions: ['ugc:read', 'ugc:moderate'], csrfValid: true, stepUp: proof('comments:hide') };
  assert.deepEqual(v2.parseIamSessionResolution(iam), iam);
  assert.equal(v2.parseIamSessionResolution({ ...iam, stepUp: proof('comments:hide', 'volunteer') }), null);
  assert.ok(v2.parseIamSessionResolution({ ...iam, role: 'volunteer', stepUp: proof('comments:flag', 'volunteer') }));
});

// ---- admin-step-up-v2 challenge transport ----
const challenge = (action, command = commandFor[action]()) => ({
  contractVersion: version, action, resource: { kind: 'comment', id: 'comment-1' }, command,
});
const sha = input => createHash('sha256').update(canonicalStepUpCommand(input)).digest('hex');

for (const action of c.COMMENT_MODERATION_ACTIONS) {
  test(`step-up challenge validates comment command and resource: ${action}`, () => {
    const input = challenge(action);
    assert.deepEqual(parseStepUpChallengeInput(input), input);
    assert.equal(parseStepUpChallengeInput({ ...input, resource: { kind: 'post', id: 'comment-1' } }), null);
    assert.equal(parseStepUpChallengeInput({ ...input, resource: { kind: 'system' } }), null);
    assert.ok(canonicalStepUpCommand(input));
  });
}

test('step-up challenge rejects wrong command shape and noncanonical Unicode for comment actions', () => {
  assert.equal(parseStepUpChallengeInput(challenge('comments:approve', rejectCommand())), null);
  assert.equal(parseStepUpChallengeInput(challenge('comments:reject', approveCommand())), null);
  assert.equal(parseStepUpChallengeInput(challenge('comments:hide', { ...approveCommand(), reason: 'e\u0301' })), null);
  assert.equal(parseStepUpChallengeInput({ ...challenge('comments:approve'), contractVersion: 'lwcc.community.v1' }), null);
  assert.equal(parseStepUpChallengeInput({ ...challenge('comments:approve'), role: 'admin' }), null);
});

test('step-up canonical digest binds comment action, resource and revisions', () => {
  const input = challenge('comments:hide');
  assert.equal(sha(input), sha({ command: { ...Object.fromEntries(Object.entries(hideCommand()).reverse()) }, resource: { id: 'comment-1', kind: 'comment' }, action: 'comments:hide', contractVersion: version }));
  assert.notEqual(sha(input), sha({ ...input, resource: { kind: 'comment', id: 'other' } }));
  assert.notEqual(sha(input), sha({ ...input, command: { ...hideCommand(), reason: 'changed' } }));
  assert.notEqual(sha(input), sha({ ...input, command: { ...hideCommand(), expectedStateRevision: 3 } }));
  assert.notEqual(sha(input), sha({ ...input, action: 'comments:restore' }));
});

test('step-up challenge response maps comment actions to the comment resource kind', () => {
  for (const action of c.COMMENT_MODERATION_ACTIONS) {
    const response = { contractVersion: version, reference, action, resource: { kind: 'comment', id: 'comment-1' },
      commandDigest: digest, status: 'issued', verifiedAt: null, expiresAt: 300001 };
    assert.deepEqual(parseStepUpChallengeResponse(response), response, action);
    assert.equal(parseStepUpChallengeResponse({ ...response, resource: { kind: 'post', id: 'comment-1' } }), null, action);
  }
});

test('decoders return detached data and accept null-prototype JSON records', () => {
  const source = status('comments:hide');
  const decoded = c.parseCommentModerationOperationStatus(source, expectation('comments:hide'));
  decoded.receipt.commentId = 'changed';
  assert.equal(source.receipt.commentId, 'comment-1');
  const commandSource = hideCommand();
  const parsedCommand = c.parseHideCommentCommand(commandSource);
  parsedCommand.reason = 'changed';
  assert.equal(commandSource.reason, '违规隐藏');
  assert.ok(c.parseCommentModerationOperationStatus(Object.assign(Object.create(null), source), Object.assign(Object.create(null), expectation('comments:hide'))));
  assert.ok(c.parseApproveCommentCommand(Object.assign(Object.create(null), approveCommand())));
  assert.ok(c.parseCommentModerationReceipt(Object.assign(Object.create(null), receipt('comments:approve'))));
});

test('rejects getters, symbols, hidden fields, cycles and non-JSON prototypes without invoking accessors', () => {
  const poison = [
    value => Object.assign(Object.create({ secret: 1 }), value),
    value => { Object.defineProperty(value, 'secret', { value: 1 }); return value; },
    value => { value[Symbol('secret')] = 1; return value; },
    value => { Object.defineProperty(value, Object.keys(value)[0], { enumerable: true, get() { throw new Error('getter invoked'); } }); return value; },
  ];
  for (const change of poison) {
    assert.equal(c.parseApproveCommentCommand(change(approveCommand())), null);
    assert.equal(c.parseHideCommentCommand(change(hideCommand())), null);
    assert.equal(c.parseCommentModerationReceipt(change(receipt('comments:approve'))), null);
    assert.equal(c.parseCommentModerationOperationLookup(change({ action: 'comments:approve', targetId: 'comment-1' })), null);
    assert.equal(c.parseCommentModerationOperationStatus(status('comments:approve'), change(expectation('comments:approve'))), null);
    assert.equal(c.parseCommentModerationOperationStatus(change(status('comments:approve')), expectation('comments:approve')), null);
  }
  const cyclic = hideCommand(); cyclic.reason = cyclic;
  assert.equal(c.parseCommentModerationOperationStatus(status('comments:hide'), { ...expectation('comments:hide'), command: cyclic }), null);
});