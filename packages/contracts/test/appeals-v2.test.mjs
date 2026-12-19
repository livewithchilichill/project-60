import test from 'node:test';
import assert from 'node:assert/strict';
import * as a from '../src/appeals-v2.ts';
import * as v2 from '../src/v2.ts';
import * as v1 from '../src/index.ts';
import {
  canonicalStepUpCommand,
  parseStepUpChallengeInput,
  parseStepUpChallengeResponse,
} from '../src/admin-step-up-v2.ts';
import {
  SINGLE_MODERATION_ACTIONS,
  parseModerationOperationLookup,
  parseSingleModerationOperationStatus,
} from '../src/moderation-operation-v2.ts';
import {
  POST_EDIT_SCHEMA_VERSION,
  parsePostEditModerationOperationStatus,
  parsePostEditModerationReceipt,
} from '../src/posts-edit-v2.ts';

const version = 'lwcc.community.v2';
const schema = 'lwcc.appeals.v1';
const createdAt = '2026-11-14T00:00:00.000Z';
const updatedAt = '2026-11-14T00:05:00.000Z';
const decidedAt = '2026-11-14T00:04:00.000Z';
const deadlineAt = '2026-11-28T00:00:00.000Z';
const digest = 'a'.repeat(64);
const reference = 'a'.repeat(42) + 'A';
const clone = (value) => structuredClone(value);

const validPostTarget = () => ({ kind: 'post', postId: 'post-1' });
const validCommentTarget = () => ({ kind: 'comment', commentId: 'comment-1' });
const validSubmitCommand = () => ({
  reason: 'misapplied_policy',
  explanation: '该帖仅记录演出感受，未包含任何违禁内容。',
  expectedRatePolicyRevision: 1,
});
const validTriageCommand = () => ({
  expectedContentRevision: 1,
  expectedStateRevision: 1,
  note: '已受理并分配复核',
});
const validReviewDismissCommand = () => ({
  decision: 'dismiss',
  expectedContentRevision: 1,
  expectedStateRevision: 2,
  reason: '复核维持原驳回决定',
});
const validReviewUpholdCommand = () => ({
  decision: 'uphold',
  expectedContentRevision: 1,
  expectedStateRevision: 2,
  targetExpectedContentRevision: 3,
  targetExpectedStateRevision: 4,
  expectedPolicyRevision: 2,
  expectedGlobalModerationRevision: 5,
  reason: '申诉成立，重批准发布',
});
const validResolveDismissCommand = () => ({
  decision: 'dismiss',
  expectedContentRevision: 1,
  expectedStateRevision: 2,
  reason: '隐藏决定维持不变',
});
const validResolveUpholdCommand = () => ({
  decision: 'uphold',
  expectedContentRevision: 1,
  expectedStateRevision: 2,
  targetExpectedContentRevision: 3,
  targetExpectedStateRevision: 5,
  reason: '申诉成立，解除隐藏恢复公开',
});

const validAppealReceipt = (patch = {}) => ({
  contractVersion: version,
  schemaVersion: schema,
  operationId: 'op-appeal-1',
  appealId: 'appeal-1',
  appellantId: 'user-1',
  target: validPostTarget(),
  decisionKind: 'rejected',
  decisionContentRevision: 1,
  decisionStateRevision: 2,
  reason: 'misapplied_policy',
  state: 'submitted',
  createdAt,
  deadlineAt,
  ratePolicyRevision: 1,
  replayed: false,
  ...patch,
});

const validOwnAppealSummary = (patch = {}) => ({
  contractVersion: version,
  schemaVersion: schema,
  appealId: 'appeal-1',
  target: validPostTarget(),
  postId: 'post-1',
  performanceId: 'perf-1',
  decisionKind: 'rejected',
  decisionContentRevision: 1,
  decisionStateRevision: 2,
  reason: 'misapplied_policy',
  explanation: '请重新审核该帖内容',
  state: 'submitted',
  contentRevision: 1,
  stateRevision: 1,
  resolutionNote: null,
  createdAt,
  updatedAt,
  decidedAt: null,
  deadlineAt,
  ...patch,
});

const validAdminAppealDetail = (patch = {}) => ({
  contractVersion: version,
  schemaVersion: schema,
  appealId: 'appeal-1',
  target: validPostTarget(),
  postId: 'post-1',
  performanceId: 'perf-1',
  authorId: 'user-1',
  decisionKind: 'rejected',
  decisionContentRevision: 1,
  decisionStateRevision: 2,
  reason: 'misapplied_policy',
  explanation: '请重新审核该帖内容',
  state: 'submitted',
  contentRevision: 1,
  stateRevision: 1,
  targetCurrentStatus: 'rejected',
  targetCurrentReviewState: 'rejected',
  targetContentRevision: 1,
  targetStateRevision: 2,
  currentPerformancePolicyRevision: 3,
  currentGlobalModerationRevision: 4,
  targetBodySnapshot: '演出记录正文',
  targetAuthorFeedback: '原驳回意见',
  resolutionNote: null,
  dispositionRef: null,
  createdAt,
  updatedAt,
  decidedAt: null,
  deadlineAt,
  ...patch,
});

const validActionReceipt = (patch = {}) => ({
  contractVersion: version,
  schemaVersion: schema,
  operationId: 'op-admin-appeal-1',
  action: 'appeals:triage',
  appealId: 'appeal-1',
  actorId: 'mod-1',
  target: validPostTarget(),
  decisionKind: 'rejected',
  decision: 'start_review',
  state: 'under_review',
  contentRevision: 1,
  stateRevision: 2,
  targetStatus: 'rejected',
  targetReviewState: 'rejected',
  targetContentRevision: 1,
  targetStateRevision: 2,
  targetPublicRevision: null,
  targetPublicationBasis: null,
  appliedAt: updatedAt,
  replayed: false,
  ...patch,
});

test('appeals-v2 constants and package export separation are frozen and intact', async () => {
  const pkgMod = await import('@lwcc/contracts/appeals-v2');
  assert.equal(pkgMod.APPEALS_SCHEMA_VERSION, schema);
  assert.equal(a.COMMUNITY_CONTRACT_VERSION, version);
  assert.equal(Object.isFrozen(a.APPEAL_REASONS), true);
  assert.equal(Object.isFrozen(a.APPEAL_CASE_STATES), true);
  assert.equal(Object.isFrozen(a.APPEAL_DECISION_KINDS), true);
  assert.equal(Object.isFrozen(a.APPEAL_ADMIN_ACTIONS), true);
  assert.equal(Object.isFrozen(a.APPEAL_LIMITS), true);
  assert.equal(Object.isFrozen(a.APPEAL_PAGE_LIMITS), true);
  assert.equal(Object.isFrozen(a.INITIAL_APPEAL_RATE_POLICY), true);
  assert.equal(a.APPEAL_LIMITS.deadlineMs, 1_209_600_000);
  assert.equal(a.APPEAL_LIMITS.explanationCodePoints, 500);
  assert.equal(a.APPEAL_PAGE_LIMITS.default, 20);
  assert.equal(a.APPEAL_PAGE_LIMITS.max, 50);
  assert.equal(a.APPEAL_PAGE_LIMITS.cursorCharacters, 512);
  assert.equal(Object.hasOwn(v1, 'parseSubmitAppealCommand'), false);
});

test('parseAppealTarget accepts post and comment targets and rejects extra/malformed fields', () => {
  assert.deepEqual(a.parseAppealTarget(validPostTarget()), validPostTarget());
  assert.deepEqual(a.parseAppealTarget(validCommentTarget()), validCommentTarget());
  assert.equal(a.parseAppealTarget({ kind: 'comment', commentId: 'c-1', postId: 'p-1' }), null);
  assert.equal(a.parseAppealTarget({ kind: 'post', postId: '../bad' }), null);
  assert.equal(a.parseAppealTarget({ kind: 'user', userId: 'u-1' }), null);
});

test('parseSubmitAppealCommand enforces 1..500 NFC code points, no NUL/surrogates/control, no attachments/URLs, no coercion', () => {
  const ok = validSubmitCommand();
  assert.deepEqual(a.parseSubmitAppealCommand(ok), ok);

  // Exact 500 multi-byte code points (emoji surrogate pairs) must pass; 501 must fail
  assert.ok(a.parseSubmitAppealCommand({ ...ok, explanation: '😀'.repeat(500) }));
  assert.equal(a.parseSubmitAppealCommand({ ...ok, explanation: '😀'.repeat(501) }), null);

  // Single-field mutations
  assert.equal(a.parseSubmitAppealCommand({ ...ok, reason: 'invalid_reason' }), null);
  assert.equal(a.parseSubmitAppealCommand({ ...ok, explanation: '' }), null);
  assert.equal(a.parseSubmitAppealCommand({ ...ok, explanation: '   \n\t ' }), null);
  assert.equal(a.parseSubmitAppealCommand({ ...ok, explanation: 'Cafe\u0301' }), null); // non-NFC
  assert.equal(a.parseSubmitAppealCommand({ ...ok, explanation: 'bad\u0000text' }), null); // NUL
  assert.equal(a.parseSubmitAppealCommand({ ...ok, explanation: 'bad\uD800text' }), null); // unpaired surrogate
  assert.equal(a.parseSubmitAppealCommand({ ...ok, explanation: 'bad\u0007text' }), null); // control char
  assert.equal(a.parseSubmitAppealCommand({ ...ok, expectedRatePolicyRevision: '1' }), null); // coercion
  assert.equal(a.parseSubmitAppealCommand({ ...ok, expectedRatePolicyRevision: 0 }), null);
  assert.equal(a.parseSubmitAppealCommand({ ...ok, attachmentIds: [] }), null); // extra field
  assert.equal(a.parseSubmitAppealCommand({ ...ok, url: 'https://example.com' }), null); // extra field
});

test('parseSubmitAppealCommand rejects non-plain prototypes, getters, symbols, and cycles', () => {
  const withProto = Object.assign(Object.create({ extra: 1 }), validSubmitCommand());
  assert.equal(a.parseSubmitAppealCommand(withProto), null);

  const nullProto = Object.assign(Object.create(null), validSubmitCommand());
  assert.deepEqual(a.parseSubmitAppealCommand(nullProto), validSubmitCommand());

  let accessed = false;
  const withGetter = {
    reason: 'other',
    expectedRatePolicyRevision: 1,
    get explanation() {
      accessed = true;
      return 'should not be read';
    },
  };
  assert.equal(a.parseSubmitAppealCommand(withGetter), null);
  assert.equal(accessed, false);

  const sym = Symbol('x');
  assert.equal(a.parseSubmitAppealCommand({ ...validSubmitCommand(), [sym]: 1 }), null);
});

test('author-side DTO parsers validate AppealCapabilities, AppealReceipt, OwnAppealDetail/Page, duplicate_open, and by-key', () => {
  const caps = {
    contractVersion: version,
    schemaVersion: schema,
    actorId: 'user-1',
    authzRevision: 1,
    expiresAt: 1700000000000,
    ratePolicy: { revision: 1, windowSeconds: 60, limits: { submit: 5 } },
  };
  assert.deepEqual(a.parseAppealCapabilities(caps), caps);
  assert.equal(a.parseAppealCapabilities({ ...caps, ratePolicy: { revision: 1, windowSeconds: 30, limits: { submit: 5 } } }), null);

  const receipt = validAppealReceipt();
  assert.deepEqual(a.parseAppealReceipt(receipt), receipt);
  assert.equal(a.parseAppealReceipt(validAppealReceipt({ state: 'under_review' })), null);

  const summary = validOwnAppealSummary();
  assert.deepEqual(a.parseOwnAppealSummary(summary), summary);
  assert.deepEqual(a.parseOwnAppealDetail(summary), summary);
  // Staff-only fields must be rejected on author projection
  assert.equal(a.parseOwnAppealDetail({ ...summary, authorId: 'user-1' }), null);
  assert.equal(a.parseOwnAppealDetail({ ...summary, actorId: 'mod-1' }), null);

  const decided = validOwnAppealSummary({ state: 'dismissed', decidedAt, resolutionNote: '维持原决定' });
  assert.deepEqual(a.parseOwnAppealDetail(decided), decided);
  assert.equal(a.parseOwnAppealDetail(validOwnAppealSummary({ state: 'dismissed', decidedAt: null })), null);
  assert.equal(a.parseOwnAppealDetail(validOwnAppealSummary({ state: 'submitted', decidedAt })), null);

  const ownQuery = { state: 'submitted', cursor: 'cur_1.sig', limit: 20 };
  assert.deepEqual(a.parseOwnAppealQueueQuery(ownQuery), ownQuery);
  assert.equal(a.parseOwnAppealQueueQuery({ ...ownQuery, limit: 51 }), null);
  assert.equal(a.parseOwnAppealQueueQuery({ ...ownQuery, cursor: 'c'.repeat(513) }), null);

  const ownPage = { contractVersion: version, schemaVersion: schema, snapshotAt: updatedAt, items: [summary], nextCursor: null, total: 1 };
  assert.deepEqual(a.parseOwnAppealPage(ownPage), ownPage);
  assert.equal(a.parseOwnAppealPage({ ...ownPage, total: 0 }), null);
  assert.equal(a.parseOwnAppealPage({ ...ownPage, items: [summary, summary] }), null);

  const dupErr = { code: 'duplicate_open', appealId: 'appeal-1', state: 'under_review', requestId: 'req-1' };
  assert.deepEqual(a.parseAppealDuplicateOpenError(dupErr), dupErr);
  assert.equal(a.parseAppealDuplicateOpenError({ ...dupErr, state: 'dismissed' }), null);

  const lookup = a.decodeAppealSubmissionOperationLookupParameters([['targetKind', 'comment'], ['targetId', 'comment-1']]);
  assert.deepEqual(lookup, { targetKind: 'comment', targetId: 'comment-1' });
  assert.equal(a.decodeAppealSubmissionOperationLookupParameters([['targetKind', 'comment'], ['targetKind', 'post'], ['targetId', 'c-1']]), null);

  const opStatus = {
    contractVersion: version,
    schemaVersion: schema,
    operationId: 'op-appeal-1',
    state: 'applied',
    receipt,
    updatedAt,
  };
  assert.deepEqual(a.parseAppealSubmissionOperationStatus(opStatus, { target: validPostTarget(), operationId: 'op-appeal-1' }), opStatus);
  assert.equal(a.parseAppealSubmissionOperationStatus(opStatus, { target: validCommentTarget() }), null);
});

test('admin-side DTO parsers validate capabilities, detail, queue, triage/review/resolve commands, receipt, and by-key', () => {
  const adminCaps = {
    contractVersion: version,
    schemaVersion: schema,
    actorId: 'admin-1',
    authzRevision: 3,
    expiresAt: 1700000000000,
    capabilities: {
      triageAppeals: true,
      reviewRejectedAppeals: true,
      resolveHiddenAppeals: true,
      restorePosts: true,
      restoreComments: true,
    },
  };
  assert.deepEqual(a.parseAdminAppealCapabilities(adminCaps), adminCaps);

  const detail = validAdminAppealDetail();
  assert.deepEqual(a.parseAdminAppealDetail(detail), detail);
  assert.equal(a.parseAdminAppealDetail({ ...detail, passwordHash: 'secret' }), null);

  const adminQuery = { state: null, decisionKind: 'hidden', targetKind: 'comment', cursor: null, limit: 50 };
  assert.deepEqual(a.parseAdminAppealQueueQuery(adminQuery), adminQuery);
  assert.equal(a.parseAdminAppealQueueQuery({ ...adminQuery, limit: 51 }), null);

  const adminPage = { contractVersion: version, schemaVersion: schema, snapshotAt: updatedAt, items: [detail], nextCursor: 'next-1', total: 1 };
  assert.deepEqual(a.parseAdminAppealPage(adminPage), adminPage);
  assert.equal(a.parseAdminAppealPage({ ...adminPage, total: 0 }), null);

  assert.deepEqual(a.parseTriageAppealCommand(validTriageCommand()), validTriageCommand());
  assert.deepEqual(a.parseTriageAppealCommand({ expectedContentRevision: 1, expectedStateRevision: 1 }), { expectedContentRevision: 1, expectedStateRevision: 1 });
  assert.equal(a.parseTriageAppealCommand({ expectedContentRevision: 2, expectedStateRevision: 1 }), null);

  assert.deepEqual(a.parseReviewAppealCommand(validReviewDismissCommand()), validReviewDismissCommand());
  assert.deepEqual(a.parseReviewAppealCommand(validReviewUpholdCommand()), validReviewUpholdCommand());
  assert.equal(a.parseReviewAppealCommand({ decision: 'uphold', expectedContentRevision: 1, expectedStateRevision: 2, reason: 'missing target cas' }), null);

  assert.deepEqual(a.parseResolveHiddenAppealCommand(validResolveDismissCommand()), validResolveDismissCommand());
  assert.deepEqual(a.parseResolveHiddenAppealCommand(validResolveUpholdCommand()), validResolveUpholdCommand());
  assert.equal(a.parseResolveHiddenAppealCommand({ ...validResolveUpholdCommand(), expectedPolicyRevision: 1 }), null);

  const reviewUpholdReceipt = validActionReceipt({
    action: 'appeals:review',
    decisionKind: 'rejected',
    decision: 'uphold',
    state: 'upheld',
    contentRevision: 1,
    stateRevision: 3,
    targetStatus: 'published',
    targetReviewState: 'approved',
    targetContentRevision: 3,
    targetStateRevision: 5,
    targetPublicRevision: 3,
    targetPublicationBasis: 'human_approved',
  });
  assert.deepEqual(a.parseAppealActionReceipt(reviewUpholdReceipt), reviewUpholdReceipt);
  assert.equal(a.parseAppealActionReceipt({ ...reviewUpholdReceipt, decisionKind: 'hidden' }), null);
  assert.equal(a.parseAppealActionReceipt({ ...reviewUpholdReceipt, targetPublicRevision: null }), null);
  assert.equal(a.parseAppealActionReceipt({ ...reviewUpholdReceipt, targetStatus: 'rejected', targetPublicRevision: null, targetPublicationBasis: null }), null);
  assert.equal(a.parseAppealActionReceipt({ ...reviewUpholdReceipt, targetReviewState: 'rejected' }), null);
  assert.equal(a.parseAppealActionReceipt({
    ...reviewUpholdReceipt,
    action: 'appeals:resolve',
    decisionKind: 'hidden',
    targetStatus: 'hidden',
    targetPublicRevision: null,
    targetPublicationBasis: null,
  }), null);

  const opLookup = a.decodeAppealAdminOperationLookupParameters([['action', 'appeals:review'], ['targetId', 'appeal-1']]);
  assert.deepEqual(opLookup, { action: 'appeals:review', targetId: 'appeal-1' });
  assert.equal(a.decodeAppealAdminOperationLookupParameters([['action', 'posts:restore'], ['targetId', 'post-1']]), null);

  const adminOpStatus = {
    contractVersion: version,
    schemaVersion: schema,
    operationId: 'op-admin-appeal-1',
    action: 'appeals:review',
    state: 'applied',
    receipt: reviewUpholdReceipt,
    updatedAt,
  };
  assert.deepEqual(
    a.parseAppealAdminOperationStatus(adminOpStatus, {
      action: 'appeals:review',
      targetId: 'appeal-1',
      command: validReviewUpholdCommand(),
      operationId: 'op-admin-appeal-1',
    }),
    adminOpStatus,
  );
  assert.equal(
    a.parseAppealAdminOperationStatus(adminOpStatus, {
      action: 'appeals:review',
      targetId: 'appeal-1',
      command: validReviewDismissCommand(),
    }),
    null,
  );
});

test('v2, v2-validation, and admin-step-up-v2 sync posts:restore and appeals:* with strict volunteer privilege boundary', () => {
  const restoreCmd = { targetContentRevision: 2, expectedStateRevision: 3, reason: '复核恢复公开', dispositionRef: 'appeal-1' };
  assert.deepEqual(v2.parseRestorePostCommand(restoreCmd), restoreCmd);
  assert.deepEqual(v2.parseRestorePostCommand({ targetContentRevision: 2, expectedStateRevision: 3, reason: '复核恢复公开' }), {
    targetContentRevision: 2, expectedStateRevision: 3, reason: '复核恢复公开',
  });
  assert.equal(v2.parseRestorePostCommand({ ...restoreCmd, dispositionRef: '../bad' }), null);
  assert.equal(v2.parseRestorePostCommand({ ...restoreCmd, extra: true }), null);

  const restoreReceipt = {
    contractVersion: version,
    operationId: 'op-restore-1',
    outcome: 'applied',
    appliedAt: updatedAt,
    replayed: false,
    action: 'posts:restore',
    postId: 'post-1',
    contentRevision: 2,
    status: 'published',
    reviewState: 'pending_review',
    stateRevision: 4,
    publicRevision: 2,
    publicationBasis: 'post_moderation_policy',
    publishedAt: createdAt,
    submittedPolicy: { mode: 'post_moderation', source: 'global', performancePolicyRevision: 1, globalModerationRevision: 1 },
  };
  assert.deepEqual(v2.parsePostModerationReceipt(restoreReceipt), restoreReceipt);
  assert.equal(v2.parsePostModerationReceipt({ ...restoreReceipt, status: 'hidden', publicRevision: null, publicationBasis: null }), null);

  const baseProof = {
    userId: 'staff-1',
    sessionPublicId: 'sess-1',
    role: 'admin',
    iamRevision: 1,
    authzRevision: 1,
    commandDigest: digest,
    verifiedAt: 1000,
    expiresAt: 60000,
  };

  // Admin allowed for all four new actions with matching resource kind
  assert.ok(v2.parseTrustedStepUpProof({ ...baseProof, action: 'posts:restore', resource: { kind: 'post', id: 'post-1' } }));
  assert.ok(v2.parseTrustedStepUpProof({ ...baseProof, action: 'appeals:triage', resource: { kind: 'appeal', id: 'appeal-1' } }));
  assert.ok(v2.parseTrustedStepUpProof({ ...baseProof, action: 'appeals:review', resource: { kind: 'appeal', id: 'appeal-1' } }));
  assert.ok(v2.parseTrustedStepUpProof({ ...baseProof, action: 'appeals:resolve', resource: { kind: 'appeal', id: 'appeal-1' } }));

  // Wrong resource kind rejected
  assert.equal(v2.parseTrustedStepUpProof({ ...baseProof, action: 'appeals:triage', resource: { kind: 'post', id: 'post-1' } }), null);
  assert.equal(v2.parseTrustedStepUpProof({ ...baseProof, action: 'posts:restore', resource: { kind: 'appeal', id: 'appeal-1' } }), null);

  // Volunteer allowed ONLY for appeals:triage and appeals:review, NEVER posts:restore or appeals:resolve
  assert.ok(v2.parseTrustedStepUpProof({ ...baseProof, role: 'volunteer', action: 'appeals:triage', resource: { kind: 'appeal', id: 'appeal-1' } }));
  assert.ok(v2.parseTrustedStepUpProof({ ...baseProof, role: 'volunteer', action: 'appeals:review', resource: { kind: 'appeal', id: 'appeal-1' } }));
  assert.equal(v2.parseTrustedStepUpProof({ ...baseProof, role: 'volunteer', action: 'posts:restore', resource: { kind: 'post', id: 'post-1' } }), null);
  assert.equal(v2.parseTrustedStepUpProof({ ...baseProof, role: 'volunteer', action: 'appeals:resolve', resource: { kind: 'appeal', id: 'appeal-1' } }), null);

  // admin-step-up-v2 challenge input, canonical digest, and response
  const challengeCases = [
    { action: 'posts:restore', resource: { kind: 'post', id: 'post-1' }, command: restoreCmd },
    { action: 'appeals:triage', resource: { kind: 'appeal', id: 'appeal-1' }, command: validTriageCommand() },
    { action: 'appeals:review', resource: { kind: 'appeal', id: 'appeal-1' }, command: validReviewUpholdCommand() },
    { action: 'appeals:resolve', resource: { kind: 'appeal', id: 'appeal-1' }, command: validResolveUpholdCommand() },
  ];
  for (const item of challengeCases) {
    const input = { contractVersion: version, ...item };
    assert.deepEqual(parseStepUpChallengeInput(input), input);
    assert.ok(canonicalStepUpCommand(input));
    const resp = {
      contractVersion: version,
      reference,
      action: item.action,
      resource: item.resource,
      commandDigest: digest,
      status: 'verified',
      verifiedAt: 1000,
      expiresAt: 60000,
    };
    assert.deepEqual(parseStepUpChallengeResponse(resp), resp);
  }
  assert.equal(parseStepUpChallengeInput({ contractVersion: version, action: 'appeals:resolve', resource: { kind: 'post', id: 'post-1' }, command: validResolveUpholdCommand() }), null);
});

test('moderation-operation-v2 and posts-edit-v2 sync posts:restore', () => {
  assert.equal(SINGLE_MODERATION_ACTIONS.includes('posts:restore'), true);
  assert.deepEqual(parseModerationOperationLookup({ action: 'posts:restore', targetId: 'post-1' }), { action: 'posts:restore', targetId: 'post-1' });

  const restoreCmd = { targetContentRevision: 2, expectedStateRevision: 3, reason: '恢复公开', dispositionRef: 'appeal-1' };
  const restoreReceipt = {
    contractVersion: version,
    operationId: 'op-restore-1',
    outcome: 'applied',
    appliedAt: updatedAt,
    replayed: false,
    action: 'posts:restore',
    postId: 'post-1',
    contentRevision: 2,
    status: 'published',
    reviewState: 'approved',
    stateRevision: 4,
    publicRevision: 2,
    publicationBasis: 'human_approved',
    publishedAt: createdAt,
    submittedPolicy: { mode: 'pre_moderation', source: 'global', performancePolicyRevision: 1, globalModerationRevision: 1 },
  };
  const singleStatus = { operationId: 'op-restore-1', action: 'posts:restore', state: 'applied', receipt: restoreReceipt, updatedAt };
  assert.deepEqual(parseSingleModerationOperationStatus(singleStatus, { action: 'posts:restore', targetId: 'post-1', command: restoreCmd }), singleStatus);

  // posts-edit-v2 E5 stale-published hidden -> restored to published (public stays at held rev 2 while current is rejected rev 3)
  const submittedPolicy = { mode: 'pre_moderation', source: 'global', performancePolicyRevision: 1, globalModerationRevision: 1 };
  const prevHidden = {
    contractVersion: version,
    schemaVersion: POST_EDIT_SCHEMA_VERSION,
    postId: 'post-1',
    performanceId: 'perf-1',
    authorId: 'user-1',
    status: 'hidden',
    stateRevision: 4,
    publicationRule: 'reviewed_replacement',
    firstPublishedAt: createdAt,
    createdAt,
    updatedAt: createdAt,
    current: {
      revision: 3,
      body: '新草稿被驳回',
      cover: null,
      attachmentIds: [],
      reviewState: 'rejected',
      submittedAt: createdAt,
      reviewedAt: createdAt,
      authorFeedback: '需修改',
      submittedPolicy,
    },
    public: null,
    kind: 'post',
  };
  const afterRestored = {
    ...clone(prevHidden),
    status: 'published',
    stateRevision: 5,
    updatedAt,
    public: {
      revision: 2,
      body: '旧已批准公开版本',
      cover: null,
      attachmentIds: [],
      publicationRule: 'reviewed_replacement',
      publicationBasis: 'human_approved',
      submittedPolicy,
    },
  };
  const editCmd = { targetContentRevision: 3, expectedStateRevision: 4, reason: '解除隐藏恢复旧公开版', dispositionRef: 'appeal-1' };
  const editReceipt = {
    contractVersion: version,
    schemaVersion: POST_EDIT_SCHEMA_VERSION,
    operationId: 'op-edit-restore-1',
    action: 'posts:restore',
    outcome: 'applied',
    appliedAt: updatedAt,
    replayed: false,
    flagId: null,
    policyCas: null,
    post: afterRestored,
  };
  assert.deepEqual(
    parsePostEditModerationReceipt(editReceipt, { action: 'posts:restore', command: editCmd, previous: prevHidden }),
    editReceipt,
  );
  // Reject posts:restore if previous.status is published
  assert.equal(
    parsePostEditModerationReceipt(editReceipt, {
      action: 'posts:restore',
      command: editCmd,
      previous: { ...prevHidden, status: 'published', public: afterRestored.public },
    }),
    null,
  );
  const editOpStatus = {
    contractVersion: version,
    schemaVersion: POST_EDIT_SCHEMA_VERSION,
    operationId: 'op-edit-restore-1',
    action: 'posts:restore',
    state: 'applied',
    receipt: editReceipt,
    updatedAt,
  };
  assert.deepEqual(
    parsePostEditModerationOperationStatus(editOpStatus, { action: 'posts:restore', command: editCmd, previous: prevHidden }),
    editOpStatus,
  );
});
