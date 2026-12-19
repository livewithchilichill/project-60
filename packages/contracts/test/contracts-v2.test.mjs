import assert from 'node:assert/strict';
import { test } from 'node:test';
import * as v1 from '@lwcc/contracts';
import * as v2 from '@lwcc/contracts/v2';

const at = '2026-10-13T01:00:00.000Z';
const later = '2026-10-13T02:00:00.000Z';
const digest = 'a'.repeat(64);
const copy = (value) => structuredClone(value);
const pre = { mode: 'pre_moderation', source: 'global', performancePolicyRevision: 1, globalModerationRevision: 1 };
const post = { ...pre, mode: 'post_moderation' };
const draft = { status: 'draft', reviewState: 'not_submitted', stateRevision: 1, publicRevision: null, publicationBasis: null, publishedAt: null, submittedPolicy: null };
const pending = { ...draft, status: 'pending_review', reviewState: 'pending_review', submittedPolicy: pre };
const publicPending = { ...pending, status: 'published', publicRevision: 1, publicationBasis: 'post_moderation_policy', publishedAt: at, submittedPolicy: post };
const approved = { ...publicPending, reviewState: 'approved', stateRevision: 2 };
const rejected = { ...pending, status: 'rejected', reviewState: 'rejected', stateRevision: 2 };
const hidden = { ...approved, status: 'hidden', stateRevision: 3, publicRevision: null, publicationBasis: null };
const command = { targetContentRevision: 1, expectedStateRevision: 1, reason: 'reviewed' };
const approve = { ...command, expectedPolicyRevision: 1, expectedGlobalModerationRevision: 1 };
const reject = { ...command, authorFeedback: 'Please revise' };
const flag = { ...command, reasonCode: 'spam' };
const session = { user: { id: 'u1', displayName: 'user' }, sessionPublicId: 's1', role: 'user', iamRevision: 1 };
const admin = { ...session, role: 'admin', capabilities: ['content:review'], grants: [{ capability: 'content:review', performanceIds: ['p1'] }], authzRevision: 1, stepUpExpiresAt: null };
const proof = { userId: 'u1', sessionPublicId: 's1', role: 'admin', iamRevision: 1, authzRevision: 1, action: 'posts:approve', resource: { kind: 'post', id: 'post1' }, commandDigest: digest, verifiedAt: 1000, expiresAt: 301000 };
const iam = { bridgeVersion: 'lwcc.iam.v2', userId: 'u1', displayName: 'user', sessionPublicId: 's1', role: 'admin', active: true, sessionExpiresAt: 400000, iamRevision: 1, permissions: ['ugc:read', 'ugc:moderate'], csrfValid: true, stepUp: proof };
const receiptBase = { contractVersion: 'lwcc.community.v2', operationId: 'op1', outcome: 'applied', appliedAt: later, replayed: false };
const approvalReceipt = { ...receiptBase, ...approved, action: 'posts:approve', postId: 'post1', contentRevision: 1 };
const write = { ...publicPending, contractVersion: 'lwcc.community.v2', operationId: 'op1', postId: 'post1', revision: 1, updatedAt: later, replayed: false };
const batch = { batchId: 'batch1', commandDigest: digest, items: [{ itemId: 'i1', postId: 'post1', action: 'posts:approve', input: approve }] };
const batchReceipt = { contractVersion: 'lwcc.community.v2', operationId: 'batchop1', batchId: 'batch1', commandDigest: digest, results: [{ itemId: 'i1', postId: 'post1', outcome: 'applied', receipt: approvalReceipt }] };
const policy = { performanceId: 'p1', eligibility: 'held_confirmed', newPostsMode: 'open', commentsMode: 'open', allowedAttachmentKinds: ['image'], textPostsEnabled: true, moderationMode: 'pre_moderation', moderationModeSource: 'global', globalModerationRevision: 1, revision: 1, publicNote: '' };
const own = { ...rejected, id: 'post1', performanceId: 'p1', revision: 1, body: 'body', cover: null, createdAt: at, updatedAt: later, submittedAt: at, reviewedAt: later, authorFeedback: 'Please revise' };

test('v1 remains the default and v2 subpath initializes all parsers', () => {
  assert.equal(v1.COMMUNITY_CONTRACT_VERSION, 'lwcc.community.v1');
  assert.equal(v2.COMMUNITY_CONTRACT_VERSION, 'lwcc.community.v2');
  assert.equal(v2.IAM_BRIDGE_VERSION, 'lwcc.iam.v2');
  assert.deepEqual(v2.parseApprovePostCommand(approve), approve);
});

test('roles and moderation modes are exact, immutable enumerations', () => {
  for (const role of ['user', 'volunteer', 'admin']) assert.equal(v2.parseRole(role), role);
  for (const role of [undefined, null, 'moderator', 'member', 'Admin', 1]) assert.equal(v2.parseRole(role), null);
  for (const mode of ['pre_moderation', 'post_moderation']) assert.equal(v2.parseModerationMode(mode), mode);
  for (const mode of [null, 'pre', 'post', true]) assert.equal(v2.parseModerationMode(mode), null);
  assert.equal(Object.isFrozen(v2.ROLE_CAPABILITY_CEILINGS.volunteer), true);
});

test('volunteers never inherit admin-only capabilities', () => {
  for (const capability of v2.ROLE_CAPABILITY_CEILINGS.admin) {
    assert.equal(v2.roleAllowsCapability('user', capability), false);
    assert.equal(v2.roleAllowsCapability('volunteer', capability), ['content:review', 'content:flag'].includes(capability));
    assert.equal(v2.roleAllowsCapability('admin', capability), true);
  }
});

test('commands reject unknown authority fields, missing fields and non-plain objects', () => {
  for (const field of ['actor', 'role', 'capability', 'postId', 'status', 'idempotencyKey']) {
    assert.equal(v2.parseApprovePostCommand({ ...approve, [field]: 'admin' }), null);
  }
  for (const field of Object.keys(approve)) {
    const value = copy(approve); delete value[field];
    assert.equal(v2.parseApprovePostCommand(value), null);
  }
  assert.equal(v2.parseApprovePostCommand(Object.assign(Object.create({}), approve)), null);
  assert.equal(v2.parseApprovePostCommand({ ...approve, [Symbol('hidden')]: 1 }), null);
});

test('CAS revisions must be safe positive integers; only initial control allows zero', () => {
  for (const value of [0, -1, NaN, Infinity, 1.5, Number.MAX_SAFE_INTEGER + 1, '1', null]) {
    assert.equal(v2.parseApprovePostCommand({ ...approve, expectedStateRevision: value }), null);
  }
  assert.deepEqual(v2.parseBanUserCommand({ expectedUserControlRevision: 0, reason: 'ban' }), { expectedUserControlRevision: 0, reason: 'ban' });
  assert.equal(v2.parseUnbanUserCommand({ expectedUserControlRevision: 0, reason: 'unban' }), null);
});

test('reasons enforce NFC, Unicode codepoints, well-formed text and visible content', () => {
  assert.ok(v2.parseHidePostCommand({ ...command, reason: '\u{1F31B}'.repeat(1000) }));
  for (const reason of ['', ' \n\t', 'e\u0301', '\ud800', '\udfff', 'x\u0000', 'x\u007f', '\u{1F31B}'.repeat(1001)]) {
    assert.equal(v2.parseHidePostCommand({ ...command, reason }), null);
  }
  assert.ok(v2.parseHidePostCommand({ ...command, reason: '\u00e9' }));
  assert.equal(v2.parseRejectPostCommand({ ...reject, authorFeedback: '' }), null);
  assert.equal(v2.parseFlagPostCommand({ ...flag, reasonCode: 'custom' }), null);
});

test('command decoding isolates nested data from callers', () => {
  const input = { expectedIamRevision: 1, expectedAuthzRevision: 1, expectedUserControlRevision: 0, grants: admin.grants, reason: 'grant' };
  const result = v2.parseReplaceUserGrantsCommand(input, 'admin');
  result.grants[0].performanceIds.push('p2');
  assert.deepEqual(input.grants[0].performanceIds, ['p1']);
});

test('grant commands enforce role ceilings, unique capabilities and scope IDs', () => {
  const input = { expectedIamRevision: 1, expectedAuthzRevision: 1, expectedUserControlRevision: 0, grants: admin.grants, reason: 'grant' };
  assert.ok(v2.parseReplaceUserGrantsCommand(input, 'volunteer'));
  for (const grants of [[...admin.grants, ...admin.grants], [{ capability: 'content:hide', performanceIds: null }], [{ capability: 'content:review', performanceIds: ['p1', 'p1'] }], [{ capability: 'content:review', performanceIds: ['bad.id'] }]]) {
    assert.equal(v2.parseReplaceUserGrantsCommand({ ...input, grants }, 'volunteer'), null);
  }
  assert.ok(v2.parseReplaceUserGrantsCommand({ ...input, grants: [] }, 'user'));
  assert.equal(v2.parseReplaceUserGrantsCommand(input, 'user'), null);
});

test('session identities require explicit canonical role and IAM revision', () => {
  assert.deepEqual(v2.parseSessionIdentity(session), session);
  for (const patch of [{ role: 'moderator' }, { role: undefined }, { iamRevision: 0 }, { user: { ...session.user, secret: 'private' } }, { extra: 1 }]) {
    assert.equal(v2.parseSessionIdentity({ ...session, ...patch }), null);
  }
});

test('admin capabilities exactly project nonempty scoped grants within role ceiling', () => {
  assert.deepEqual(v2.parseAdminIdentity(admin), admin);
  assert.ok(v2.parseAdminIdentity({ ...admin, role: 'volunteer' }));
  for (const patch of [{ role: 'user' }, { capabilities: ['content:hide'] }, { capabilities: [] }, { capabilities: ['content:review', 'content:review'] }, { grants: [{ capability: 'content:review', performanceIds: [] }] }, { grants: [{ capability: 'content:review', performanceIds: ['p1', 'p1'] }] }, { stepUpExpiresAt: '2026-02-30T00:00:00.000Z' }]) {
    assert.equal(v2.parseAdminIdentity({ ...admin, ...patch }), null);
  }
  assert.equal(v2.parseAdminIdentity({ ...admin, role: 'volunteer', capabilities: ['content:hide'], grants: [{ capability: 'content:hide', performanceIds: null }] }), null);
  assert.ok(v2.parseAdminIdentity({ ...admin, grants: [{ capability: 'content:review', performanceIds: null }] }));
});

test('step-up proof binds action, resource kind, role, revisions and bounded duration', () => {
  assert.deepEqual(v2.parseTrustedStepUpProof(proof), proof);
  for (const patch of [{ role: 'user' }, { resource: { kind: 'user', id: 'post1' } }, { commandDigest: digest.toUpperCase() }, { iamRevision: 0 }, { authzRevision: 0 }, { expiresAt: 301001 }, { expiresAt: 1000 }, { verifiedAt: -1 }, { action: 'unknown' }]) {
    assert.equal(v2.parseTrustedStepUpProof({ ...proof, ...patch }), null);
  }
  assert.equal(v2.parseTrustedStepUpProof({ ...proof, role: 'volunteer', action: 'posts:hide' }), null);
  assert.ok(v2.parseTrustedStepUpProof({ ...proof, role: 'volunteer', action: 'posts:flag' }));
  assert.ok(v2.parseTrustedStepUpProof({ ...proof, action: 'moderation:configure', resource: { kind: 'system' } }));
  assert.ok(v2.parseTrustedStepUpProof({ ...proof, action: 'reports:triage', resource: { kind: 'report', id: 'report1' } }));
  assert.ok(v2.parseTrustedStepUpProof({ ...proof, role: 'volunteer', action: 'reports:triage', resource: { kind: 'report', id: 'report1' } }));
  assert.equal(v2.parseTrustedStepUpProof({ ...proof, action: 'reports:triage', resource: { kind: 'post', id: 'post1' } }), null);
  assert.equal(v2.parseTrustedStepUpProof({ ...proof, action: 'reports:triage', resource: { kind: 'system' } }), null);
});

test('BA-4 trusted proof accepts identity:system:update with identity_provider resource (admin only)', () => {
  const identityProof = { ...proof, action: 'identity:system:update', resource: { kind: 'identity_provider', id: 'google' } };
  assert.deepEqual(v2.parseTrustedStepUpProof(identityProof), identityProof);
  assert.equal(v2.parseTrustedStepUpProof({ ...identityProof, resource: { kind: 'system' } }), null);
  assert.equal(v2.parseTrustedStepUpProof({ ...identityProof, resource: { kind: 'identity_provider', id: 'bad id!' } }), null);
  assert.equal(v2.parseTrustedStepUpProof({ ...identityProof, resource: { kind: 'user', id: 'google' } }), null);
  assert.equal(v2.parseTrustedStepUpProof({ ...identityProof, role: 'volunteer' }), null);
});

test('IAM bridge rejects v1, role escalation and mismatched embedded proof', () => {
  assert.deepEqual(v2.parseIamSessionResolution(iam), iam);
  for (const patch of [{ bridgeVersion: 'lwcc.iam.v1' }, { role: undefined }, { role: 'user' }, { permissions: ['ugc:read', 'ugc:read'] }, { permissions: ['admin:*'] }, { sessionExpiresAt: 300999 }, { stepUp: { ...proof, userId: 'u2' } }, { stepUp: { ...proof, sessionPublicId: 's2' } }, { stepUp: { ...proof, iamRevision: 2 } }, { stepUp: { ...proof, role: 'volunteer' } }]) {
    assert.equal(v2.parseIamSessionResolution({ ...iam, ...patch }), null);
  }
  assert.ok(v2.parseIamSessionResolution({ ...iam, role: 'user', stepUp: null, permissions: ['ugc:read'] }));
});

test('effective policy requires mode source, versions and unique allowed media', () => {
  assert.deepEqual(v2.parsePerformancePolicy(policy), policy);
  for (const patch of [{ moderationMode: undefined }, { moderationModeSource: 'unknown' }, { globalModerationRevision: 0 }, { allowedAttachmentKinds: ['image', 'image'] }, { allowedAttachmentKinds: ['native_video'] }, { cityId: 'c1' }]) {
    assert.equal(v2.parsePerformancePolicy({ ...policy, ...patch }), null);
  }
});

test('policy and role mutations enforce exact CAS shapes', () => {
  assert.ok(v2.parseSetGlobalModerationCommand({ expectedRevision: 1, moderationMode: 'pre_moderation', reason: 'default' }));
  assert.ok(v2.parseSetPerformanceModerationCommand({ expectedPolicyRevision: 1, expectedGlobalModerationRevision: 1, moderationMode: null, reason: 'inherit' }));
  assert.equal(v2.parseSetPerformanceModerationCommand({ expectedPolicyRevision: 1, expectedGlobalModerationRevision: 0, moderationMode: null, reason: 'inherit' }), null);
  const role = { expectedIamRevision: 1, expectedUserControlRevision: 0, expectedAuthzRevision: 1, role: 'admin', reason: 'promotion' };
  assert.ok(v2.parseSetUserRoleCommand(role));
  assert.equal(v2.parseSetUserRoleCommand({ ...role, role: 'moderator' }), null);
});

test('legal pre/post state combinations preserve historical publication evidence', () => {
  for (const state of [draft, pending, publicPending, approved, rejected, hidden, { ...rejected, publishedAt: at }, { ...draft, publishedAt: at }, { ...pending, publishedAt: at }, { ...approved, submittedPolicy: pre, publicationBasis: 'human_approved' }]) {
    assert.deepEqual(v2.parsePostModerationState(state, 1), state);
  }
  for (const state of [{ ...publicPending, submittedPolicy: pre }, { ...publicPending, publicationBasis: 'human_approved' }, { ...approved, publicRevision: 2 }, { ...hidden, publishedAt: null }, { ...hidden, reviewState: 'rejected' }, { ...pending, publicRevision: 1 }, { ...draft, reviewState: 'approved' }, { ...publicPending, publishedAt: '2026-02-30T00:00:00.000Z' }]) {
    assert.equal(v2.parsePostModerationState(state, 1), null);
  }
});

test('post write receipts accept only save/pre-submit/post-submit results', () => {
  for (const state of [draft, pending, publicPending]) assert.ok(v2.parsePostWriteReceipt({ ...write, ...state }));
  for (const state of [approved, rejected, hidden]) assert.equal(v2.parsePostWriteReceipt({ ...write, ...state }), null);
  assert.equal(v2.parsePostWriteReceipt({ ...write, updatedAt: '2026-10-13T00:00:00.000Z' }), null);
  assert.equal(v2.parsePostWriteReceipt({ ...write, contractVersion: 'lwcc.community.v1' }), null);
});

test('legacy ledger response requires explicit compatibility opt-in and replayed=true', () => {
  const legacy = { operationId: 'op1', postId: 'post1', status: 'pending_review', revision: 1, updatedAt: at, replayed: true };
  assert.equal(v2.parsePostWriteResponse(legacy), null);
  assert.deepEqual(v2.parsePostWriteResponse(legacy, { allowLegacyReplay: true }), legacy);
  assert.equal(v2.parsePostWriteResponse({ ...legacy, replayed: false }, { allowLegacyReplay: true }), null);
  assert.equal(v2.parsePostWriteResponse({ ...legacy, stateRevision: 1 }, { allowLegacyReplay: true }), null);
  assert.equal(v2.parsePostWriteResponse({ ...legacy, contractVersion: 'lwcc.community.v1' }, { allowLegacyReplay: true }), null);
  assert.deepEqual(v2.parsePostWriteResponse(write), write);
});

test('moderation responses enforce action outcomes, publication basis and time order', () => {
  assert.ok(v2.parsePostModerationReceipt(approvalReceipt));
  assert.ok(v2.parsePostModerationReceipt({ ...receiptBase, ...rejected, action: 'posts:reject', postId: 'post1', contentRevision: 1 }));
  assert.ok(v2.parsePostModerationReceipt({ ...receiptBase, ...hidden, action: 'posts:hide', postId: 'post1', contentRevision: 1 }));
  for (const patch of [{ action: 'posts:reject' }, { reviewState: 'pending_review' }, { publicRevision: 2 }, { appliedAt: '2026-10-13T00:00:00.000Z' }, { submittedPolicy: pre }]) {
    assert.equal(v2.parsePostModerationReceipt({ ...approvalReceipt, ...patch }), null);
  }
});

test('ban and unban receipts never show active access before IAM confirmation', () => {
  const control = { ...receiptBase, action: 'users:ban', userId: 'u1', userControlRevision: 1, authzRevision: 2, effectiveAccess: 'denied', iamSync: 'pending' };
  assert.ok(v2.parseUserControlReceipt(control));
  assert.equal(v2.parseUserControlReceipt({ ...control, effectiveAccess: 'active' }), null);
  assert.equal(v2.parseUserControlReceipt({ ...control, action: 'users:unban', effectiveAccess: 'active' }), null);
  assert.ok(v2.parseUserControlReceipt({ ...control, action: 'users:unban', effectiveAccess: 'active', iamSync: 'confirmed' }));
  assert.ok(v2.parseUserControlReceipt({ ...control, action: 'users:unban' }));
});

test('grant replacement receipts reject duplicate grants and injected authority', () => {
  const receipt = { ...receiptBase, action: 'grants:replace', userId: 'u1', iamRevision: 2, userControlRevision: 1, authzRevision: 2, grants: admin.grants };
  assert.ok(v2.parseGrantControlReceipt(receipt));
  assert.equal(v2.parseGrantControlReceipt({ ...receipt, role: 'admin' }), null);
  assert.equal(v2.parseGrantControlReceipt({ ...receipt, grants: [...admin.grants, ...admin.grants] }), null);
});

test('batch requests enforce nonempty 20-item limit, order and unique IDs/targets', () => {
  assert.deepEqual(v2.parseBatchModerationCommand(batch), batch);
  const items = Array.from({ length: 20 }, (_, i) => ({ ...batch.items[0], itemId: `i${i}`, postId: `post${i}` }));
  assert.ok(v2.parseBatchModerationCommand({ ...batch, items }));
  for (const value of [{ ...batch, items: [] }, { ...batch, items: [...items, { ...items[0], itemId: 'i20', postId: 'post20' }] }, { ...batch, items: [...batch.items, ...batch.items] }, { ...batch, items: [batch.items[0], { ...batch.items[0], itemId: 'i2' }] }, { ...batch, items: [{ ...batch.items[0], action: 'posts:hide' }] }, { ...batch, commandDigest: 'A'.repeat(64) }]) {
    assert.equal(v2.parseBatchModerationCommand(value), null);
  }
});

test('batch responses bind manifest digest, item order, action, target and both revisions', () => {
  assert.deepEqual(v2.parseBatchModerationReceipt(batchReceipt, batch), batchReceipt);
  for (const patch of [{ batchId: 'batch2' }, { commandDigest: 'b'.repeat(64) }, { results: [] }, { results: [...batchReceipt.results, ...batchReceipt.results] }]) {
    assert.equal(v2.parseBatchModerationReceipt({ ...batchReceipt, ...patch }, batch), null);
  }
  for (const patch of [{ postId: 'other' }, { contentRevision: 2 }, { stateRevision: 3 }, { action: 'posts:hide' }]) {
    const value = copy(batchReceipt); Object.assign(value.results[0].receipt, patch);
    assert.equal(v2.parseBatchModerationReceipt(value, batch), null);
  }
  const value = copy(batchReceipt); value.results[0].itemId = 'other';
  assert.equal(v2.parseBatchModerationReceipt(value, batch), null);
});

test('flag advances state CAS once while replay keeps the original receipt', () => {
  const receipt = { ...receiptBase, action: 'posts:flag', postId: 'post1', flagId: 'flag1', contentRevision: 1, stateRevision: 2, status: 'published' };
  const manifest = { ...batch, items: [{ ...batch.items[0], action: 'posts:flag', input: flag }] };
  const value = { ...batchReceipt, results: [{ itemId: 'i1', postId: 'post1', outcome: 'applied', receipt }] };
  assert.ok(v2.parseBatchModerationReceipt(value, manifest));
  assert.ok(v2.parseFlagPostReceipt({ ...receipt, replayed: true }));
  assert.equal(v2.parseBatchModerationReceipt({ ...value, results: [{ ...value.results[0], receipt: { ...receipt, stateRevision: 1 } }] }, manifest), null);
});

test('batch allows per-item conflicts but rejects continued successes after authorization stop', () => {
  const manifest = { ...batch, items: [batch.items[0], { ...batch.items[0], itemId: 'i2', postId: 'post2' }] };
  const error = { code: 'conflict', message: 'Changed', requestId: 'req1' };
  const failed = { itemId: 'i1', postId: 'post1', outcome: 'failed', error };
  const applied = { itemId: 'i2', postId: 'post2', outcome: 'applied', receipt: { ...approvalReceipt, postId: 'post2' } };
  assert.ok(v2.parseBatchModerationReceipt({ ...batchReceipt, results: [failed, applied] }, manifest));
  assert.equal(v2.parseBatchModerationReceipt({ ...batchReceipt, results: [{ ...failed, error: { ...error, code: 'forbidden' } }, applied] }, manifest), null);
  assert.equal(v2.parseBatchModerationReceipt({ ...batchReceipt, results: [{ ...failed, outcome: 'not_attempted' }, applied] }, manifest), null);
});

test('own posts expose rejected feedback, current review fields and chronological timestamps', () => {
  assert.deepEqual(v2.parseOwnPost(own), own);
  assert.ok(v2.parseOwnPost({ ...own, ...draft, publishedAt: at, submittedAt: null, reviewedAt: null, authorFeedback: null }));
  assert.ok(v2.parseOwnPost({ ...own, ...publicPending, reviewedAt: null, authorFeedback: null }));
  for (const patch of [{ authorFeedback: null }, { reviewedAt: null }, { reviewedAt: '2026-10-13T00:00:00.000Z' }, { submittedAt: null }, { createdAt: '2026-02-30T00:00:00.000Z' }, { body: 'e\u0301' }, { body: '\ud800' }, { role: 'admin' }]) {
    assert.equal(v2.parseOwnPost({ ...own, ...patch }), null);
  }
});

test('own-post pages validate snapshot, unique IDs, update-time order and size', () => {
  const page = { contractVersion: 'lwcc.community.v2', items: [own, { ...own, id: 'post0' }], nextCursor: null, snapshotAt: later };
  assert.deepEqual(v2.parseOwnPostPage(page), page);
  for (const patch of [{ items: [own, own] }, { items: [{ ...own, id: 'post0' }, own] }, { snapshotAt: at }, { nextCursor: '' }, { contractVersion: 'lwcc.community.v1' }]) {
    assert.equal(v2.parseOwnPostPage({ ...page, ...patch }), null);
  }
  assert.equal(v2.parseOwnPostPage(page, 1), null);
});
