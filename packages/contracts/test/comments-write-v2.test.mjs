import test from 'node:test';
import assert from 'node:assert/strict';
import * as legacy from '../src/index.ts';
import * as v2 from '../src/v2.ts';
import {
  COMMENTS_SCHEMA_VERSION as COMMENTS_READ_SCHEMA_VERSION,
  parseCommentCounts,
  parseCommentPageQuery,
} from '@lwcc/contracts/comments-v2';
import {
  COMMUNITY_SESSION_ENDPOINT,
  parseCommunitySessionResponse,
} from '@lwcc/contracts/community-session-v2';
import {
  COMMENT_PAGE_LIMITS,
  COMMENT_TEXT_LIMITS,
  COMMENT_WRITE_ACTIONS,
  COMMENT_WRITE_ENDPOINTS,
  COMMENTS_WRITE_SCHEMA_VERSION,
  COMMUNITY_CONTRACT_HEADER,
  COMMUNITY_CONTRACT_VERSION,
  INITIAL_COMMENT_RATE_POLICY,
  acceptsCommentsWriteContract,
  decodeOwnCommentParameters,
  parseCommentRatePolicy,
  parseCommentRetryAfter,
  parseCommentWriteCapabilities,
  parseCommentWriteReceipt,
  parseCreateRootCommentCommand,
  parseDeleteCommentCommand,
  parseEditCommentCommand,
  parseOwnComment,
  parseOwnCommentPage,
  parseOwnCommentQuery,
  parseReplyCommentCommand,
} from '@lwcc/contracts/comments-write-v2';

const actorId = 'actor-1';
const postId = 'post-1';
const rootId = 'root-1';
const replyId = 'reply-2';
const createdAt = '2026-11-02T00:00:00.000Z';
const firstPublishedAt = '2026-11-02T00:01:00.000Z';
const updatedAt = '2026-11-02T00:02:00.000Z';
const deletedAt = '2026-11-02T00:03:00.000Z';
const snapshotAt = '2026-11-04T00:00:00.000Z';
const million = 'a'.repeat(1_000_000);
const clone = value => structuredClone(value);

const postPolicy = {
  mode: 'post_moderation',
  source: 'performance',
  performancePolicyRevision: 7,
  globalModerationRevision: 9,
};
const prePolicy = {
  mode: 'pre_moderation',
  source: 'global',
  performancePolicyRevision: 7,
  globalModerationRevision: 9,
};
const version = {
  contractVersion: COMMUNITY_CONTRACT_VERSION,
  schemaVersion: COMMENTS_WRITE_SCHEMA_VERSION,
};

function createCommand(patch = {}) {
  return {
    body: 'A useful live report',
    expectedPolicyRevision: 7,
    expectedGlobalModerationRevision: 9,
    expectedRatePolicyRevision: 1,
    ...patch,
  };
}
function replyCommand(patch = {}) {
  return { ...createCommand(), replyTargetId: null, ...patch };
}
function editCommand(patch = {}) {
  return {
    ...createCommand(),
    expectedContentRevision: 2,
    expectedStateRevision: 3,
    ...patch,
  };
}
function deleteCommand(patch = {}) {
  return { expectedContentRevision: 2, expectedStateRevision: 3, ...patch };
}
function capabilities(patch = {}) {
  return {
    ...version,
    actorId,
    authzRevision: 5,
    expiresAt: 1_800_000_000_000,
    capabilities: {
      readOwnComments: true,
      createRootComments: true,
      replyToComments: true,
      updateOwnComments: false,
      deleteOwnComments: false,
    },
    ratePolicy: clone(INITIAL_COMMENT_RATE_POLICY),
    ...patch,
  };
}
const capabilitiesExpected = {
  actorId,
  authzRevision: 5,
  sessionExpiresAt: 1_800_000_000_000,
};
function ownComment(patch = {}) {
  return {
    status: 'published',
    reviewState: 'approved',
    contentRevision: 1,
    stateRevision: 1,
    publicRevision: 1,
    publicationBasis: 'human_approved',
    firstPublishedAt,
    deletedAt: null,
    submittedPolicy: clone(postPolicy),
    id: rootId,
    postId,
    threadRootId: null,
    replyTargetId: null,
    body: 'A visible comment',
    createdAt,
    updatedAt,
    submittedAt: createdAt,
    reviewedAt: updatedAt,
    authorFeedback: null,
    ...patch,
  };
}
const ownExpected = { postId };
function createRootReceipt(patch = {}) {
  return {
    ...version,
    status: 'published',
    reviewState: 'pending_review',
    contentRevision: 1,
    stateRevision: 1,
    publicRevision: 1,
    publicationBasis: 'post_moderation_policy',
    firstPublishedAt: createdAt,
    deletedAt: null,
    submittedPolicy: clone(postPolicy),
    operationId: 'operation-create-1',
    action: 'create_root',
    actorId,
    postId,
    commentId: rootId,
    threadRootId: null,
    replyTargetId: null,
    createdAt,
    updatedAt: createdAt,
    ratePolicyRevision: 1,
    replayed: false,
    ...patch,
  };
}
const createRootExpected = {
  actorId,
  postId,
  operationId: 'operation-create-1',
  action: 'create_root',
  command: createCommand(),
};
function replyReceipt(patch = {}) {
  return {
    ...createRootReceipt(),
    operationId: 'operation-reply-1',
    action: 'reply',
    commentId: 'reply-1',
    threadRootId: rootId,
    replyTargetId: replyId,
    ...patch,
  };
}
const replyExpected = {
  actorId,
  postId,
  operationId: 'operation-reply-1',
  action: 'reply',
  rootId,
  command: replyCommand({ replyTargetId: replyId }),
};
function editReceipt(patch = {}) {
  return {
    ...createRootReceipt(),
    status: 'published',
    reviewState: 'pending_review',
    contentRevision: 3,
    stateRevision: 4,
    publicRevision: 3,
    publicationBasis: 'post_moderation_policy',
    firstPublishedAt,
    submittedPolicy: clone(postPolicy),
    operationId: 'operation-edit-1',
    action: 'edit',
    commentId: replyId,
    threadRootId: rootId,
    replyTargetId: null,
    updatedAt,
    ratePolicyRevision: 1,
    replayed: true,
    ...patch,
  };
}
const editExpected = {
  actorId,
  postId,
  operationId: 'operation-edit-1',
  action: 'edit',
  commentId: replyId,
  command: editCommand(),
};
function deleteReceipt(patch = {}) {
  return {
    ...createRootReceipt(),
    status: 'deleted',
    reviewState: 'approved',
    contentRevision: 2,
    stateRevision: 4,
    publicRevision: null,
    publicationBasis: null,
    firstPublishedAt,
    deletedAt,
    submittedPolicy: clone(prePolicy),
    operationId: 'operation-delete-1',
    action: 'delete',
    commentId: replyId,
    threadRootId: rootId,
    replyTargetId: null,
    updatedAt: deletedAt,
    ratePolicyRevision: null,
    replayed: true,
    ...patch,
  };
}
const deleteExpected = {
  actorId,
  postId,
  operationId: 'operation-delete-1',
  action: 'delete',
  commentId: replyId,
  command: deleteCommand(),
};
function ownPage(items = [ownComment()], patch = {}) {
  return {
    ...version,
    actorId,
    postId,
    snapshotAt,
    items,
    nextCursor: null,
    ...patch,
  };
}
const pageExpected = { actorId, postId, limit: 50, snapshotAt };

test('S3 comments write entry freezes the v2 wire header, write schema, routes and fixed rate buckets', () => {
  assert.equal(COMMUNITY_CONTRACT_HEADER, 'X-LWCC-Contract-Version');
  assert.equal(COMMUNITY_CONTRACT_VERSION, 'lwcc.community.v2');
  assert.equal(COMMENTS_WRITE_SCHEMA_VERSION, 'lwcc.comments.write.v1');
  assert.deepEqual(COMMENT_WRITE_ACTIONS, ['create_root', 'reply', 'edit', 'delete']);
  assert.deepEqual(COMMENT_WRITE_ENDPOINTS, {
    capabilities: '/api/community/comments/capabilities',
    own: '/api/community/comments/mine',
    createRoot: '/api/community/posts/:postId/comments',
    reply: '/api/community/comments/:rootId/replies',
    edit: '/api/community/comments/:commentId',
    delete: '/api/community/comments/:commentId',
  });
  assert.deepEqual(INITIAL_COMMENT_RATE_POLICY, {
    revision: 1,
    windowSeconds: 60,
    limits: { createRoot: 6, reply: 12, edit: 6 },
  });
  for (const value of [COMMENT_WRITE_ACTIONS, COMMENT_WRITE_ENDPOINTS, INITIAL_COMMENT_RATE_POLICY,
    INITIAL_COMMENT_RATE_POLICY.limits]) assert.equal(Object.isFrozen(value), true);
  assert.equal('draft' in COMMENT_WRITE_ENDPOINTS, false);
});

for (const header of [null, undefined, '', 'lwcc.community.v1', 'lwcc.community.v3', COMMENTS_WRITE_SCHEMA_VERSION,
  ' lwcc.community.v2', 'lwcc.community.v2, lwcc.community.v2']) {
  test('S3 comments write rejects unsupported header ' + String(header), () => {
    assert.equal(acceptsCommentsWriteContract(header), false);
  });
}
test('S3 comments write accepts only the explicit v2 wire header', () => {
  assert.equal(acceptsCommentsWriteContract(COMMUNITY_CONTRACT_VERSION), true);
});

const commandCases = [
  ['create_root', parseCreateRootCommentCommand, createCommand()],
  ['reply', parseReplyCommentCommand, replyCommand()],
  ['edit', parseEditCommentCommand, editCommand()],
  ['delete', parseDeleteCommentCommand, deleteCommand()],
];
for (const [name, parser, input] of commandCases) {
  test('S3 comments write decodes exact ' + name + ' command shape', () => {
    const parsed = parser(input);
    assert.deepEqual(parsed, input);
    assert.notEqual(parsed, input);
    for (const key of Object.keys(input)) {
      const missing = clone(input);
      delete missing[key];
      assert.equal(parser(missing), null, 'missing ' + key);
    }
    for (const extra of ['action', 'command', 'draft', 'draftId', 'id', 'intent', 'status', 'unknown']) {
      assert.equal(parser({ ...input, [extra]: 'private' }), null, 'extra ' + extra);
    }
  });
}
test('S3 comments write has no server-draft command and forbids one-revision aliases', () => {
  assert.equal(parseCreateRootCommentCommand(createCommand({ draft: true })), null);
  assert.equal(parseEditCommentCommand({
    ...createCommand(),
    expectedRevision: 2,
  }), null);
  assert.equal(parseDeleteCommentCommand({ expectedRevision: 2 }), null);
});

for (const body of ['x'.repeat(2000), '\u{1F600}'.repeat(2000), '\u00e9', 'line one\nline two\r\n\tend',
  '  surrounding whitespace is retained  ']) {
  test('S3 comments write accepts up to 2000 Unicode code points ' + JSON.stringify(body.slice(0, 16)), () => {
    const parsed = parseCreateRootCommentCommand(createCommand({ body }));
    assert.equal(parsed.body, body);
  });
}
for (const body of ['', ' \t\r\n ', 'x'.repeat(2001), '\u{1F600}'.repeat(2001), 'e\u0301',
  'A\u030A', 'x\ud800y', 'x\udfffy', '\ud800', '\udfff']) {
  test('S3 comments write rejects non-NFC, surrogate, empty or overlong body ' + JSON.stringify(body.slice(0, 16)), () => {
    assert.equal(parseCreateRootCommentCommand(createCommand({ body })), null);
  });
}
test('S3 comments write rejects every forbidden C0 control and DEL while retaining tab, LF and CR', () => {
  for (const code of [...Array.from({ length: 32 }, (_, index) => index), 127]) {
    const body = 'before' + String.fromCharCode(code) + 'after';
    assert.equal(parseCreateRootCommentCommand(createCommand({ body })) !== null,
      [9, 10, 13].includes(code), 'code ' + code);
  }
});

for (const field of ['expectedPolicyRevision', 'expectedGlobalModerationRevision', 'expectedRatePolicyRevision']) {
  for (const value of [0, -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, '1', null]) {
    test('S3 comments write rejects invalid ' + field + ' ' + String(value), () => {
      assert.equal(parseCreateRootCommentCommand(createCommand({ [field]: value })), null);
    });
  }
}
test('S3 comments write enforces safe integer upper bounds on both edit CAS revisions', () => {
  const maximumAccepted = {
    ...createCommand(),
    expectedContentRevision: Number.MAX_SAFE_INTEGER - 1,
    expectedStateRevision: Number.MAX_SAFE_INTEGER - 1,
  };
  assert.ok(parseEditCommentCommand(maximumAccepted));
  assert.ok(parseDeleteCommentCommand({
    expectedContentRevision: Number.MAX_SAFE_INTEGER - 1,
    expectedStateRevision: Number.MAX_SAFE_INTEGER - 1,
  }));
  for (const value of [0, -1, 1.5, Infinity, Number.MAX_SAFE_INTEGER, Number.MAX_SAFE_INTEGER + 1]) {
    assert.equal(parseEditCommentCommand(editCommand({ expectedContentRevision: value })), null,
      'edit expectedContentRevision ' + value);
    assert.equal(parseDeleteCommentCommand(deleteCommand({ expectedStateRevision: value })), null,
      'delete expectedStateRevision ' + value);
  }
  for (const value of [0, -1, 1.5, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
    assert.equal(parseDeleteCommentCommand(deleteCommand({ expectedContentRevision: value })), null,
      'delete expectedContentRevision ' + value);
  }
  assert.equal(parseDeleteCommentCommand(deleteCommand({
    expectedContentRevision: Number.MAX_SAFE_INTEGER,
    expectedStateRevision: Number.MAX_SAFE_INTEGER - 1,
  })), null);
  for (const value of [0, -1, 1.5, Infinity, Number.MAX_SAFE_INTEGER, Number.MAX_SAFE_INTEGER + 1]) {
    assert.equal(parseEditCommentCommand(editCommand({ expectedStateRevision: value })), null,
      'edit expectedStateRevision ' + value);
  }
});
test('S3 comments write edit and delete commands require state revision at least content revision', () => {
  assert.ok(parseEditCommentCommand(editCommand({
    expectedContentRevision: 3,
    expectedStateRevision: 3,
  })));
  assert.ok(parseDeleteCommentCommand(deleteCommand({
    expectedContentRevision: 3,
    expectedStateRevision: 3,
  })));
  assert.equal(parseEditCommentCommand(editCommand({
    expectedContentRevision: 3,
    expectedStateRevision: 2,
  })), null);
  assert.equal(parseDeleteCommentCommand(deleteCommand({
    expectedContentRevision: 3,
    expectedStateRevision: 2,
  })), null);
});
test('S3 comments write binds reply targets to null or a canonical identifier', () => {
  assert.equal(parseReplyCommentCommand(replyCommand({ replyTargetId: null })).replyTargetId, null);
  assert.equal(parseReplyCommentCommand(replyCommand({ replyTargetId: replyId })).replyTargetId, replyId);
  for (const value of ['', 'bad.id', 'bad/id', 'bad' + '\n', 'x'.repeat(129), 1]) {
    assert.equal(parseReplyCommentCommand(replyCommand({ replyTargetId: value })), null);
  }
});

test('S3 comments write capabilities bind actor, authz revision and session expiry', () => {
  const input = capabilities();
  const parsed = parseCommentWriteCapabilities(input, capabilitiesExpected);
  assert.deepEqual(parsed, input);
  assert.notEqual(parsed.capabilities, input.capabilities);
  assert.notEqual(parsed.ratePolicy, input.ratePolicy);
  assert.ok(parseCommentWriteCapabilities(capabilities({ expiresAt: capabilitiesExpected.sessionExpiresAt }),
    capabilitiesExpected));
  for (const patch of [
    { actorId: 'actor-2' },
    { authzRevision: 4 },
    { authzRevision: 0 },
    { expiresAt: capabilitiesExpected.sessionExpiresAt + 1 },
    { expiresAt: 0 },
    { expiresAt: 1.5 },
    { contractVersion: 'lwcc.community.v1' },
    { schemaVersion: 'lwcc.comments.write.v2' },
  ]) {
    assert.equal(parseCommentWriteCapabilities(capabilities(patch), capabilitiesExpected), null);
  }
  assert.equal(parseCommentWriteCapabilities(input, { ...capabilitiesExpected, role: 'admin' }), null);
  assert.equal(parseCommentWriteCapabilities(input, { ...capabilitiesExpected, actorId: 'actor-2' }), null);
  assert.equal(parseCommentWriteCapabilities(input, { ...capabilitiesExpected, authzRevision: 4 }), null);
});
test('S3 comments write capabilities require the exact boolean projection and rate policy shape', () => {
  for (const patch of [
    { capabilities: { ...capabilities().capabilities, deleteOwnComments: 'false' } },
    { capabilities: { ...capabilities().capabilities, admin: true } },
    { capabilities: { readOwnComments: true, createRootComments: true } },
    { capabilities: { ...capabilities().capabilities, [Symbol('secret')]: true } },
    { ratePolicy: { ...INITIAL_COMMENT_RATE_POLICY, windowSeconds: 30 } },
    { ratePolicy: { ...INITIAL_COMMENT_RATE_POLICY, limits: { createRoot: 6, reply: 12 } } },
  ]) {
    assert.equal(parseCommentWriteCapabilities(capabilities(patch), capabilitiesExpected), null);
  }
  const missing = capabilities();
  delete missing.expiresAt;
  assert.equal(parseCommentWriteCapabilities(missing, capabilitiesExpected), null);
  assert.equal(parseCommentWriteCapabilities({ ...capabilities(), admin: true }, capabilitiesExpected), null);
});

test('S3 comments write exposes the immutable account-wide initial minute policy', () => {
  assert.equal(Object.isFrozen(INITIAL_COMMENT_RATE_POLICY), true);
  assert.equal(Object.isFrozen(INITIAL_COMMENT_RATE_POLICY.limits), true);
  assert.deepEqual(parseCommentRatePolicy(clone(INITIAL_COMMENT_RATE_POLICY)), INITIAL_COMMENT_RATE_POLICY);
  assert.ok(parseCommentRatePolicy({ revision: Number.MAX_SAFE_INTEGER, windowSeconds: 60,
    limits: { createRoot: 1, reply: 1000, edit: 999 } }));
  for (const patch of [
    { revision: 0 },
    { revision: 1.5 },
    { revision: Number.MAX_SAFE_INTEGER + 1 },
    { windowSeconds: 59 },
    { windowSeconds: 60.5 },
    { limits: { createRoot: 0, reply: 12, edit: 6 } },
    { limits: { createRoot: 6, reply: 1001, edit: 6 } },
    { limits: { createRoot: 6, reply: 12 } },
  ]) {
    assert.equal(parseCommentRatePolicy({ ...INITIAL_COMMENT_RATE_POLICY, ...patch }), null);
  }
  assert.equal(parseCommentRatePolicy({ ...INITIAL_COMMENT_RATE_POLICY, admin: true }), null);
});

const receiptCases = [
  ['create_root', createRootReceipt(), createRootExpected],
  ['reply', replyReceipt(), replyExpected],
  ['edit', editReceipt(), editExpected],
  ['delete', deleteReceipt(), deleteExpected],
];
for (const [name, input, expected] of receiptCases) {
  test('S3 comments write decodes and copies the ' + name + ' receipt', () => {
    const parsed = parseCommentWriteReceipt(input, expected);
    assert.deepEqual(parsed, input);
    assert.notEqual(parsed, input);
    assert.notEqual(parsed.submittedPolicy, input.submittedPolicy);
    assert.equal(parseCommentWriteReceipt({ ...input, replayed: false }, expected).replayed, false);
    assert.equal(parseCommentWriteReceipt({ ...input, replayed: true }, expected).replayed, true);
    for (const key of Object.keys(input)) {
      const missing = clone(input);
      delete missing[key];
      assert.equal(parseCommentWriteReceipt(missing, expected), null, 'missing ' + key);
    }
    for (const extra of ['body', 'policy', 'role', 'csrfToken', 'draft', 'unknown']) {
      assert.equal(parseCommentWriteReceipt({ ...input, [extra]: 'private' }, expected), null, 'extra ' + extra);
    }
  });
}

test('S3 comments write receipt binds operation, actor, route and action', () => {
  const withoutOperation = { ...createRootExpected };
  delete withoutOperation.operationId;
  assert.ok(parseCommentWriteReceipt(createRootReceipt(), withoutOperation));
  assert.equal(parseCommentWriteReceipt(createRootReceipt(), {
    ...createRootExpected,
    operationId: 'operation-other',
  }), null);
  assert.equal(parseCommentWriteReceipt(createRootReceipt(), {
    ...createRootExpected,
    actorId: 'actor-2',
  }), null);
  assert.equal(parseCommentWriteReceipt(createRootReceipt(), {
    ...createRootExpected,
    postId: 'post-2',
  }), null);
  assert.equal(parseCommentWriteReceipt(createRootReceipt(), {
    ...createRootExpected,
    action: 'reply',
  }), null);
  assert.equal(parseCommentWriteReceipt(replyReceipt(), {
    ...replyExpected,
    rootId: 'root-2',
  }), null);
  assert.equal(parseCommentWriteReceipt(editReceipt(), {
    ...editExpected,
    commentId: 'reply-3',
  }), null);
  assert.equal(parseCommentWriteReceipt(deleteReceipt(), {
    ...deleteExpected,
    operationId: 'operation-other',
  }), null);
  assert.equal(parseCommentWriteReceipt(createRootReceipt(), {
    ...createRootExpected,
    operationId: 'bad.id',
  }), null);
  assert.equal(parseCommentWriteReceipt(createRootReceipt(), {
    ...createRootExpected,
    role: 'admin',
  }), null);
});
test('S3 comments write receipt enforces root and same-thread reply pointers', () => {
  assert.equal(parseCommentWriteReceipt(createRootReceipt({ threadRootId: rootId, replyTargetId: rootId }), {
    ...createRootExpected,
  }), null);
  assert.equal(parseCommentWriteReceipt(replyReceipt({ replyTargetId: null }), {
    ...replyExpected,
    command: replyCommand({ replyTargetId: null }),
  }).replyTargetId, null);
  assert.equal(parseCommentWriteReceipt(replyReceipt({ replyTargetId: rootId }), {
    ...replyExpected,
    command: replyCommand({ replyTargetId: rootId }),
  }), null);
  assert.equal(parseCommentWriteReceipt(replyReceipt({ commentId: rootId }), replyExpected), null);
  assert.equal(parseCommentWriteReceipt(replyReceipt({ commentId: replyId }), replyExpected), null);
});

test('S3 comments write receipt binds submitted policy revisions and the operation rate revision', () => {
  const performance = createRootReceipt();
  performance.submittedPolicy.performancePolicyRevision = 8;
  assert.equal(parseCommentWriteReceipt(performance, createRootExpected), null);
  const global = createRootReceipt();
  global.submittedPolicy.globalModerationRevision = 10;
  assert.equal(parseCommentWriteReceipt(global, createRootExpected), null);
  assert.equal(parseCommentWriteReceipt(createRootReceipt({ ratePolicyRevision: 2 }), createRootExpected), null);
  const editPerformance = editReceipt();
  editPerformance.submittedPolicy.performancePolicyRevision = 8;
  assert.equal(parseCommentWriteReceipt(editPerformance, editExpected), null);
  assert.equal(parseCommentWriteReceipt(editReceipt({ ratePolicyRevision: 2 }), editExpected), null);
  assert.equal(parseCommentWriteReceipt(deleteReceipt({ ratePolicyRevision: 1 }), deleteExpected), null);
  assert.equal(parseCommentWriteReceipt(deleteReceipt({ ratePolicyRevision: null }), deleteExpected).ratePolicyRevision, null);
});

test('S3 comments write receipt enforces both expected CAS revisions without speculative increments', () => {
  for (const receipt of [
    editReceipt({ stateRevision: editExpected.command.expectedStateRevision }),
    editReceipt({ stateRevision: editExpected.command.expectedStateRevision + 2 }),
    editReceipt({ contentRevision: editExpected.command.expectedContentRevision }),
    editReceipt({ contentRevision: editExpected.command.expectedContentRevision + 2 }),
  ]) assert.equal(parseCommentWriteReceipt(receipt, editExpected), null);
  for (const receipt of [
    deleteReceipt({ stateRevision: deleteExpected.command.expectedStateRevision }),
    deleteReceipt({ stateRevision: deleteExpected.command.expectedStateRevision + 2 }),
    deleteReceipt({ contentRevision: deleteExpected.command.expectedContentRevision - 1 }),
    deleteReceipt({ contentRevision: deleteExpected.command.expectedContentRevision + 1 }),
  ]) assert.equal(parseCommentWriteReceipt(receipt, deleteExpected), null);
});
test('S3 comments write receipt accepts safe maximum CAS outcomes without overflow', () => {
  const maximumEditExpected = {
    ...editExpected,
    command: editCommand({
      expectedContentRevision: Number.MAX_SAFE_INTEGER - 1,
      expectedStateRevision: Number.MAX_SAFE_INTEGER - 1,
    }),
  };
  const maximumDeleteExpected = {
    ...deleteExpected,
    command: deleteCommand({
      expectedContentRevision: Number.MAX_SAFE_INTEGER - 1,
      expectedStateRevision: Number.MAX_SAFE_INTEGER - 1,
    }),
  };
  assert.ok(parseCommentWriteReceipt(editReceipt({
    contentRevision: Number.MAX_SAFE_INTEGER,
    stateRevision: Number.MAX_SAFE_INTEGER,
    publicRevision: Number.MAX_SAFE_INTEGER,
  }), maximumEditExpected));
  assert.ok(parseCommentWriteReceipt(deleteReceipt({
    contentRevision: Number.MAX_SAFE_INTEGER - 1,
    stateRevision: Number.MAX_SAFE_INTEGER,
  }), maximumDeleteExpected));
});
test('S3 comments write delete receipts require stateRevision greater than contentRevision', () => {
  const equalExpected = {
    ...deleteExpected,
    command: deleteCommand({
      expectedContentRevision: 3,
      expectedStateRevision: 2,
    }),
  };
  assert.equal(parseCommentWriteReceipt(deleteReceipt({
    contentRevision: 3,
    stateRevision: 3,
  }), equalExpected), null);
  assert.ok(parseCommentWriteReceipt(deleteReceipt({
    contentRevision: 2,
    stateRevision: 3,
  }), {
    ...deleteExpected,
    command: deleteCommand({
      expectedContentRevision: 2,
      expectedStateRevision: 2,
    }),
  }));
});
test('S3 comments write delete receipts retain genuinely never-published pre-moderation states only', () => {
  for (const reviewState of ['pending_review', 'rejected']) {
    const priorState = reviewState === 'pending_review' ? 1 : 2;
    const expected = { ...deleteExpected, command: deleteCommand({
      expectedContentRevision: 1, expectedStateRevision: priorState,
    }) };
    const receipt = deleteReceipt({ contentRevision: 1, stateRevision: priorState + 1,
      firstPublishedAt: null, reviewState, submittedPolicy: clone(prePolicy) });
    assert.deepEqual(parseCommentWriteReceipt(receipt, expected), receipt, reviewState);
    assert.equal(parseCommentWriteReceipt({ ...receipt, submittedPolicy: clone(postPolicy) }, expected), null, reviewState);
  }
  const approvedExpected = { ...deleteExpected, command: deleteCommand({
    expectedContentRevision: 1, expectedStateRevision: 2,
  }) };
  for (const submittedPolicy of [prePolicy, postPolicy]) {
    const receipt = deleteReceipt({ contentRevision: 1, stateRevision: 3, firstPublishedAt: null,
      reviewState: 'approved', submittedPolicy: clone(submittedPolicy) });
    assert.equal(parseCommentWriteReceipt(receipt, approvedExpected), null, submittedPolicy.mode);
    assert.ok(parseCommentWriteReceipt({ ...receipt, firstPublishedAt }, approvedExpected));
  }
});

test('S3 comments write distinguishes pre-edit old public and post-edit pending public state', () => {
  const preEdit = editReceipt({
    contentRevision: 3,
    publicRevision: 1,
    publicationBasis: 'post_moderation_policy',
    submittedPolicy: clone(prePolicy),
    reviewState: 'pending_review',
  });
  assert.ok(parseCommentWriteReceipt(preEdit, editExpected));
  assert.equal(parseCommentWriteReceipt(editReceipt({
    publicRevision: 1,
    publicationBasis: 'post_moderation_policy',
    submittedPolicy: clone(postPolicy),
  }), editExpected), null);
  assert.ok(parseCommentWriteReceipt(editReceipt(), editExpected));
});

test('S3 comments write initial submission receipts are pending and pair status with policy', () => {
  const unpublished = createRootReceipt({
    status: 'unpublished',
    reviewState: 'pending_review',
    publicRevision: null,
    publicationBasis: null,
    firstPublishedAt: null,
    submittedPolicy: clone(prePolicy),
  });
  assert.ok(parseCommentWriteReceipt(unpublished, createRootExpected));
  assert.equal(parseCommentWriteReceipt(createRootReceipt({ reviewState: 'approved' }), createRootExpected), null);
  assert.equal(parseCommentWriteReceipt(createRootReceipt({ publicRevision: 2 }), createRootExpected), null);
  assert.equal(parseCommentWriteReceipt(createRootReceipt({ createdAt: updatedAt }), createRootExpected), null);
  assert.equal(parseCommentWriteReceipt(createRootReceipt({ status: 'hidden', publicRevision: null,
    publicationBasis: null }), createRootExpected), null);
});

const ownApproved = ownComment();
const ownPendingPost = ownComment({
  reviewState: 'pending_review',
  contentRevision: 2,
  stateRevision: 3,
  publicRevision: 2,
  publicationBasis: 'post_moderation_policy',
  submittedPolicy: clone(postPolicy),
  reviewedAt: null,
});
const ownPendingPreEdit = ownComment({
  reviewState: 'pending_review',
  contentRevision: 2,
  stateRevision: 3,
  publicRevision: 1,
  publicationBasis: 'post_moderation_policy',
  submittedPolicy: clone(prePolicy),
  reviewedAt: null,
});
const ownRejectedPreEdit = ownComment({
  reviewState: 'rejected',
  contentRevision: 2,
  stateRevision: 4,
  publicRevision: 1,
  publicationBasis: 'post_moderation_policy',
  submittedPolicy: clone(prePolicy),
  reviewedAt: updatedAt,
  authorFeedback: 'The edit was rejected; the prior public revision remains.',
});
const ownHiddenPostReject = ownComment({
  status: 'hidden',
  reviewState: 'rejected',
  contentRevision: 2,
  stateRevision: 4,
  publicRevision: null,
  publicationBasis: null,
  submittedPolicy: clone(postPolicy),
  reviewedAt: updatedAt,
  authorFeedback: 'This edit was hidden after review.',
});
const ownHiddenPrePending = ownComment({
  status: 'hidden',
  reviewState: 'pending_review',
  contentRevision: 1,
  stateRevision: 1,
  publicRevision: null,
  publicationBasis: null,
  firstPublishedAt: null,
  submittedPolicy: clone(prePolicy),
  reviewedAt: null,
});
const ownHiddenPreRejected = ownComment({
  status: 'hidden',
  reviewState: 'rejected',
  contentRevision: 1,
  stateRevision: 2,
  publicRevision: null,
  publicationBasis: null,
  firstPublishedAt: null,
  submittedPolicy: clone(prePolicy),
  reviewedAt: updatedAt,
  authorFeedback: 'Hidden before it was ever public.',
});
const ownUnpublished = ownComment({
  status: 'unpublished',
  reviewState: 'pending_review',
  contentRevision: 1,
  stateRevision: 1,
  publicRevision: null,
  publicationBasis: null,
  firstPublishedAt: null,
  submittedPolicy: clone(prePolicy),
  reviewedAt: null,
});
const ownDeleted = ownComment({
  status: 'deleted',
  reviewState: 'approved',
  contentRevision: 2,
  stateRevision: 5,
  publicRevision: null,
  publicationBasis: null,
  submittedPolicy: clone(postPolicy),
  deletedAt,
  body: null,
  authorFeedback: null,
  updatedAt: deletedAt,
});
const ownDeletedPrePending = ownComment({
  status: 'deleted',
  reviewState: 'pending_review',
  contentRevision: 1,
  stateRevision: 2,
  publicRevision: null,
  publicationBasis: null,
  firstPublishedAt: null,
  submittedPolicy: clone(prePolicy),
  reviewedAt: null,
  deletedAt,
  body: null,
  authorFeedback: null,
  updatedAt: deletedAt,
});

test('S3 comments write Own decoder covers approved, pending, rejected, unpublished and tombstone states', () => {
  for (const value of [ownApproved, ownPendingPost, ownPendingPreEdit, ownRejectedPreEdit, ownHiddenPostReject,
    ownHiddenPrePending, ownHiddenPreRejected, ownUnpublished, ownDeleted, ownDeletedPrePending]) {
    const parsed = parseOwnComment(value, ownExpected);
    assert.deepEqual(parsed, value);
    assert.notEqual(parsed, value);
    assert.notEqual(parsed.submittedPolicy, value.submittedPolicy);
  }
});
test('S3 comments write hidden/deleted first publication time requires pre-moderation and non-approved review', () => {
  assert.ok(parseOwnComment(ownHiddenPrePending, ownExpected));
  assert.ok(parseOwnComment(ownHiddenPreRejected, ownExpected));
  const deleted = parseOwnComment(ownDeletedPrePending, ownExpected);
  assert.equal(deleted.stateRevision, 2);
  assert.equal(deleted.contentRevision, 1);
  assert.equal(deleted.body, null);
  assert.equal(deleted.authorFeedback, null);
  for (const value of [
    { ...ownHiddenPrePending, submittedPolicy: clone(postPolicy) },
    { ...ownHiddenPrePending, reviewState: 'approved', reviewedAt: updatedAt },
    { ...ownDeletedPrePending, submittedPolicy: clone(postPolicy) },
    { ...ownDeletedPrePending, reviewState: 'approved', reviewedAt: updatedAt },
    { ...ownDeleted, firstPublishedAt: null },
  ]) assert.equal(parseOwnComment(value, ownExpected), null);
});
test('S3 comments write keeps a prior public revision only for pending/rejected pre-moderation edits', () => {
  assert.ok(parseOwnComment(ownPendingPreEdit, ownExpected));
  assert.ok(parseOwnComment(ownRejectedPreEdit, ownExpected));
  assert.ok(parseOwnComment(ownPendingPost, ownExpected));
  assert.equal(parseOwnComment(ownPendingPost, { postId: 'post-2' }), null);
  assert.equal(parseOwnComment({ ...ownPendingPost,
    publicRevision: 1, submittedPolicy: clone(postPolicy) }, ownExpected), null);
});
test('S3 comments write applies post-rejection hidden state without restoring an older public revision', () => {
  assert.ok(parseOwnComment(ownHiddenPostReject, ownExpected));
  assert.equal(ownHiddenPostReject.publicRevision, null);
  assert.equal(ownHiddenPostReject.publicationBasis, null);
  assert.equal(parseOwnComment({ ...ownHiddenPostReject,
    publicRevision: 1, publicationBasis: 'post_moderation_policy' }, ownExpected), null);
  assert.equal(parseOwnComment({ ...ownHiddenPostReject,
    deletedAt }, ownExpected), null);
});
test('S3 comments write hides public basis for deleted entries and removes body and feedback only', () => {
  const parsed = parseOwnComment(ownDeleted, ownExpected);
  assert.equal(parsed.body, null);
  assert.equal(parsed.authorFeedback, null);
  assert.equal(parsed.publicRevision, null);
  assert.equal(parsed.publicationBasis, null);
  assert.equal(parsed.contentRevision, ownDeleted.contentRevision);
  assert.equal(parsed.stateRevision, ownDeleted.stateRevision);
  assert.equal(parsed.firstPublishedAt, ownDeleted.firstPublishedAt);
  assert.equal(parsed.deletedAt, ownDeleted.deletedAt);
  assert.deepEqual(parsed.submittedPolicy, ownDeleted.submittedPolicy);
  for (const patch of [
    { body: 'leaked body' },
    { authorFeedback: 'leaked feedback' },
    { publicRevision: 1 },
    { publicationBasis: 'human_approved' },
  ]) assert.equal(parseOwnComment({ ...ownDeleted, ...patch }, ownExpected), null);
});

test('S3 comments write enforces Own review timestamps and feedback projection', () => {
  assert.equal(parseOwnComment({ ...ownApproved, reviewedAt: null }, ownExpected), null);
  assert.equal(parseOwnComment({ ...ownPendingPost, reviewedAt: updatedAt }, ownExpected), null);
  assert.equal(parseOwnComment({ ...ownApproved, authorFeedback: 'not applicable' }, ownExpected), null);
  assert.equal(parseOwnComment({ ...ownRejectedPreEdit, authorFeedback: null }, ownExpected).authorFeedback, null);
  assert.equal(parseOwnComment({ ...ownRejectedPreEdit, authorFeedback: 'x'.repeat(1001) }, ownExpected), null);
  assert.equal(parseOwnComment({ ...ownApproved,
    reviewedAt: '2026-11-01T23:59:59.999Z' }, ownExpected), null);
  assert.equal(parseOwnComment({ ...ownApproved,
    reviewedAt: deletedAt }, ownExpected), null);
  assert.equal(parseOwnComment({ ...ownApproved,
    submittedAt: '2026-11-01T23:59:59.999Z' }, ownExpected), null);
  assert.equal(parseOwnComment({ ...ownApproved,
    submittedAt: deletedAt }, ownExpected), null);
});
test('S3 comments write deleted Own timestamps cannot exceed deletion time', () => {
  assert.ok(parseOwnComment({
    ...ownDeletedPrePending,
    submittedAt: deletedAt,
  }, ownExpected));
  assert.ok(parseOwnComment({
    ...ownDeleted,
    reviewedAt: deletedAt,
  }, ownExpected));
  assert.equal(parseOwnComment({
    ...ownDeletedPrePending,
    submittedAt: '2026-11-02T00:04:00.000Z',
    updatedAt: '2026-11-02T00:04:00.000Z',
  }, ownExpected), null);
  assert.equal(parseOwnComment({
    ...ownDeleted,
    deletedAt: firstPublishedAt,
  }, ownExpected), null);
});
test('S3 comments write enforces Own revision, relation and absolute time bounds', () => {
  assert.equal(parseOwnComment({ ...ownApproved, contentRevision: 0 }, ownExpected), null);
  assert.equal(parseOwnComment({ ...ownApproved, stateRevision: 0 }, ownExpected), null);
  assert.equal(parseOwnComment({ ...ownApproved, contentRevision: 2,
    stateRevision: 1 }, ownExpected), null);
  assert.ok(parseOwnComment({ ...ownPendingPreEdit,
    contentRevision: Number.MAX_SAFE_INTEGER, stateRevision: Number.MAX_SAFE_INTEGER }, ownExpected));
  assert.equal(parseOwnComment({ ...ownPendingPreEdit,
    contentRevision: Number.MAX_SAFE_INTEGER + 1, stateRevision: Number.MAX_SAFE_INTEGER }, ownExpected), null);
  assert.equal(parseOwnComment({ ...ownPendingPreEdit,
    contentRevision: Number.MAX_SAFE_INTEGER, stateRevision: Number.MAX_SAFE_INTEGER + 1 }, ownExpected), null);
  assert.equal(parseOwnComment({ ...ownApproved, id: replyId, threadRootId: rootId,
    replyTargetId: rootId }, ownExpected), null);
  assert.equal(parseOwnComment({ ...ownApproved, id: replyId, threadRootId: rootId,
    replyTargetId: replyId }, ownExpected), null);
  assert.ok(parseOwnComment({ ...ownApproved, id: replyId, threadRootId: rootId,
    replyTargetId: null }, ownExpected));
  assert.equal(parseOwnComment({ ...ownApproved, createdAt: updatedAt,
    firstPublishedAt: createdAt }, ownExpected), null);
  assert.equal(parseOwnComment({ ...ownDeleted, deletedAt: createdAt }, ownExpected), null);
  assert.equal(parseOwnComment({ ...ownDeleted,
    contentRevision: 3, stateRevision: 3 }, ownExpected), null);
});

test('S3 comments write can page a deleted root and a still-public reply without inventing a basis', () => {
  const root = ownComment({
    id: 'root-z',
    status: 'deleted',
    contentRevision: 2,
    stateRevision: 3,
    publicRevision: null,
    publicationBasis: null,
    body: null,
    deletedAt,
    updatedAt: deletedAt,
  });
  const reply = ownComment({
    id: 'reply-a',
    threadRootId: root.id,
    replyTargetId: null,
    createdAt,
    updatedAt,
    firstPublishedAt,
    reviewedAt: updatedAt,
  });
  const page = ownPage([root, reply]);
  assert.ok(parseOwnCommentPage(page, pageExpected));
  assert.equal(page.items[0].publicationBasis, null);
  assert.equal(page.items[1].status, 'published');
});

test('S3 comments write Own pages enforce DESC timestamp/ID order, unique IDs and snapshot upper bounds', () => {
  const later = { ...ownApproved, id: 'comment-z', createdAt: '2026-11-03T00:00:00.000Z',
    submittedAt: '2026-11-03T00:00:00.000Z', firstPublishedAt: '2026-11-03T00:01:00.000Z',
    updatedAt: '2026-11-03T00:02:00.000Z', reviewedAt: '2026-11-03T00:02:00.000Z' };
  const sameTimeA = { ...ownApproved, id: 'comment-A' };
  const sameTimeZ = { ...ownApproved, id: 'comment-Z' };
  assert.ok(parseOwnCommentPage(ownPage([later, sameTimeZ, sameTimeA]), pageExpected));
  assert.equal(parseOwnCommentPage(ownPage([sameTimeA, sameTimeZ]), pageExpected), null);
  assert.equal(parseOwnCommentPage(ownPage([later, sameTimeZ, sameTimeA, sameTimeZ]), pageExpected), null);
  const tooLate = { ...later, createdAt: '2026-11-05T00:00:00.000Z',
    submittedAt: '2026-11-05T00:00:00.000Z', firstPublishedAt: '2026-11-05T00:01:00.000Z',
    updatedAt: '2026-11-05T00:02:00.000Z', reviewedAt: '2026-11-05T00:02:00.000Z' };
  assert.equal(parseOwnCommentPage(ownPage([tooLate]), pageExpected), null);
  assert.equal(parseOwnCommentPage(ownPage(), { ...pageExpected, snapshotAt: updatedAt }), null);
  assert.ok(parseOwnCommentPage(ownPage(), { actorId, postId, limit: 50 }));
});

test('S3 comments write Own pages cap rows at 50 and enforce the requested page bound', () => {
  const items = Array.from({ length: 50 }, (_, index) => ownComment({
    id: 'comment-' + String(99 - index),
  }));
  const page = ownPage(items, { nextCursor: 'opaque_cursor-1' });
  const parsed = parseOwnCommentPage(page, pageExpected);
  assert.ok(parsed);
  assert.equal(parsed.items.length, 50);
  assert.notEqual(parsed.items, page.items);
  assert.notEqual(parsed.items[0].submittedPolicy, page.items[0].submittedPolicy);
  assert.equal(parseOwnCommentPage(ownPage(items.slice(0, 2)), { ...pageExpected, limit: 1 }), null);
  assert.equal(parseOwnCommentPage(page, { ...pageExpected, limit: 51 }), null);
  assert.equal(parseOwnCommentPage(ownPage(Array.from({ length: 51 }, (_, index) => ownComment({
    id: 'comment-' + String(99 - index),
  }))), pageExpected), null);
});
test('S3 comments write Own pages bind actor, post, version, snapshot and cursor invariants', () => {
  const page = ownPage();
  assert.equal(parseOwnCommentPage(page, { ...pageExpected, actorId: 'actor-2' }), null);
  assert.equal(parseOwnCommentPage(page, { ...pageExpected, postId: 'post-2' }), null);
  assert.equal(parseOwnCommentPage({ ...page, actorId: 'actor-2' }, pageExpected), null);
  assert.equal(parseOwnCommentPage({ ...page, postId: 'post-2' }, pageExpected), null);
  assert.equal(parseOwnCommentPage({ ...page, contractVersion: 'lwcc.community.v1' }, pageExpected), null);
  assert.equal(parseOwnCommentPage({ ...page, schemaVersion: 'lwcc.comments.read.v1' }, pageExpected), null);
  assert.equal(parseOwnCommentPage(ownPage([], { nextCursor: 'cursor' }), pageExpected), null);
  assert.equal(parseOwnCommentPage(ownPage(undefined, { nextCursor: '' }), pageExpected), null);
  assert.equal(parseOwnCommentPage(ownPage(undefined, { nextCursor: 'a'.repeat(513) }), pageExpected), null);
  assert.ok(parseOwnCommentPage(ownPage(undefined, { nextCursor: 'a'.repeat(512) }), pageExpected));
  assert.equal(parseOwnCommentPage(ownPage(undefined, { nextCursor: million }), pageExpected), null);
  assert.equal(parseOwnCommentPage({ ...page, admin: true }, pageExpected), null);
  for (const key of Object.keys(page)) {
    const missing = clone(page);
    delete missing[key];
    assert.equal(parseOwnCommentPage(missing, pageExpected), null, 'missing ' + key);
  }
});

test('S3 comments write parses exact Own queries with a 50-row maximum and opaque bounded cursor', () => {
  assert.deepEqual(parseOwnCommentQuery({ postId, cursor: null, limit: 50 }), { postId, cursor: null, limit: 50 });
  assert.deepEqual(parseOwnCommentQuery({ postId, cursor: 'a'.repeat(512), limit: 1 }),
    { postId, cursor: 'a'.repeat(512), limit: 1 });
  for (const value of [
    { postId, cursor: null, limit: 0 },
    { postId, cursor: null, limit: 51 },
    { postId, cursor: null, limit: 1.5 },
    { postId, cursor: '', limit: 20 },
    { postId, cursor: 'a'.repeat(513), limit: 20 },
    { postId, cursor: million, limit: 20 },
    { postId: million, cursor: null, limit: 20 },
    { postId, cursor: 'bad.cursor', limit: 20 },
    { postId, cursor: null, limit: 20, q: 'search' },
    { postId, limit: 20 },
  ]) assert.equal(parseOwnCommentQuery(value), null);
});
test('S3 comments write query decoder defaults limit and rejects duplicate, unknown and inherited keys', () => {
  assert.deepEqual(decodeOwnCommentParameters([['postId', postId]]), { postId, cursor: null, limit: 20 });
  assert.deepEqual(decodeOwnCommentParameters([
    ['limit', '50'],
    ['cursor', 'opaque_cursor-1'],
    ['postId', postId],
  ]), { postId, cursor: 'opaque_cursor-1', limit: 50 });
  assert.deepEqual(decodeOwnCommentParameters(new Map([['postId', postId], ['limit', '1']])),
    { postId, cursor: null, limit: 1 });
  for (const pairs of [
    [],
    [['postId', postId], ['postId', 'post-2']],
    [['postId', postId], ['limit', '1'], ['limit', '2']],
    [['postId', postId], ['cursor', 'one'], ['cursor', 'two']],
    [['postId', postId], ['q', 'search']],
    [['postId', postId], ['scope', 'all']],
    [['postId', postId], ['constructor', 'x']],
    [['postId', postId], ['limit', '0']],
    [['postId', postId], ['limit', '51']],
    [['postId', postId], ['limit', '01']],
    [['postId', postId], ['limit', '1.0']],
    [['postId', postId], ['cursor', '']],
    [['postId', postId], ['cursor', million]],
    [['postId', million], ['limit', '20']],
  ]) assert.equal(decodeOwnCommentParameters(pairs), null);
});

for (const value of ['1', '2', '30', '59', '60']) {
  test('S3 comments write accepts Retry-After seconds ' + value, () => {
    assert.equal(parseCommentRetryAfter(value), Number(value));
  });
}
for (const value of ['0', '00', '01', '61', ' 1', '1 ', '1.0', '1e0', '1\n', 1, 60, null, undefined]) {
  test('S3 comments write rejects malformed Retry-After ' + JSON.stringify(value), () => {
    assert.equal(parseCommentRetryAfter(value), null);
  });
}

test('S3 comments write parsers reject accessors without invoking them', () => {
  let calls = 0;
  const accessor = (value, key) => Object.defineProperty(clone(value), key, {
    get() {
      calls++;
      throw new Error('accessor must not execute');
    },
    enumerable: true,
  });
  assert.equal(parseCreateRootCommentCommand(accessor(createCommand(), 'body')), null);
  assert.equal(parseCommentWriteCapabilities(accessor(capabilities(), 'capabilities'), capabilitiesExpected), null);
  assert.equal(parseCommentWriteCapabilities(capabilities(), accessor(capabilitiesExpected, 'actorId')), null);
  assert.equal(parseCommentWriteReceipt(accessor(createRootReceipt(), 'submittedPolicy'), createRootExpected), null);
  assert.equal(parseCommentWriteReceipt(createRootReceipt(), accessor(createRootExpected, 'command')), null);
  assert.equal(parseOwnComment(accessor(ownApproved, 'body'), ownExpected), null);
  assert.equal(parseOwnCommentPage({ ...ownPage(), items: [accessor(ownApproved, 'body')] }, pageExpected), null);
  assert.equal(parseOwnCommentPage(ownPage(), accessor(pageExpected, 'snapshotAt')), null);
  assert.equal(calls, 0);
});
test('S3 comments write parsers reject non-plain/custom prototype objects and symbols', () => {
  class Command {
    constructor() {
      Object.assign(this, createCommand());
    }
  }
  assert.equal(parseCreateRootCommentCommand(new Command()), null);
  assert.equal(parseCreateRootCommentCommand(Object.assign(Object.create({ inherited: true }), createCommand())), null);
  const nullPrototype = Object.assign(Object.create(null), createCommand());
  const parsed = parseCreateRootCommentCommand(nullPrototype);
  assert.equal(parsed.body, createCommand().body);
  assert.equal(Object.getPrototypeOf(parsed), Object.prototype);
  assert.equal(parseCreateRootCommentCommand({ ...createCommand(), [Symbol('secret')]: true }), null);
  assert.equal(parseCommentWriteCapabilities({
    ...capabilities(),
    capabilities: Object.assign(Object.create({ inherited: true }), capabilities().capabilities),
  }, capabilitiesExpected), null);
  assert.equal(parseOwnCommentPage({
    ...ownPage(),
    items: [Object.assign(Object.create({ inherited: true }), ownApproved)],
  }, pageExpected), null);
});
test('S3 comments write parsers reject sparse, extended, inherited and symbol arrays', () => {
  const sparse = new Array(1);
  assert.equal(parseOwnCommentPage(ownPage(sparse), pageExpected), null);
  const extended = [ownApproved];
  extended.extra = true;
  assert.equal(parseOwnCommentPage(ownPage(extended), pageExpected), null);
  const symbolic = [ownApproved];
  symbolic[Symbol('secret')] = true;
  assert.equal(parseOwnCommentPage(ownPage(symbolic), pageExpected), null);
  const inherited = [ownApproved];
  Object.setPrototypeOf(inherited, null);
  assert.equal(parseOwnCommentPage(ownPage(inherited), pageExpected), null);
});
test('S3 comments write parsers reject non-enumerable fields, prototype pollution keys, cycles and hostile proxies', () => {
  const nonEnumerable = clone(createRootReceipt());
  Object.defineProperty(nonEnumerable, 'submittedPolicy', {
    value: createRootReceipt().submittedPolicy,
    enumerable: false,
  });
  assert.equal(parseCommentWriteReceipt(nonEnumerable, createRootExpected), null);
  for (const key of ['__proto__', 'prototype', 'constructor']) {
    const command = clone(createCommand());
    Object.defineProperty(command, key, { value: 'private', enumerable: true });
    assert.equal(parseCreateRootCommentCommand(command), null, key);
  }
  const cyclic = clone(createRootReceipt());
  cyclic.submittedPolicy = cyclic;
  assert.equal(parseCommentWriteReceipt(cyclic, createRootExpected), null);
  assert.equal(parseCreateRootCommentCommand(new Proxy(createCommand(), {
    getPrototypeOf() {
      throw new Error('hostile proxy');
    },
  })), null);
});
test('S3 comments write rejects own or inherited toJSON hooks without invoking them', () => {
  let calls = 0;
  const ownHook = clone(createCommand());
  ownHook.toJSON = () => {
    calls++;
    return createCommand();
  };
  assert.equal(parseCreateRootCommentCommand(ownHook), null);
  for (const prototype of [Object.prototype, Array.prototype]) {
    const previous = Object.getOwnPropertyDescriptor(prototype, 'toJSON');
    try {
      Object.defineProperty(prototype, 'toJSON', {
        get() {
          calls++;
          return () => ({ unsafe: true });
        },
        configurable: true,
      });
      assert.equal(parseCreateRootCommentCommand(createCommand()), null, prototype === Object.prototype
        ? 'object' : 'array');
      assert.equal(parseOwnCommentPage(ownPage(), pageExpected), null, prototype === Array.prototype
        ? 'array page' : 'object page');
    } finally {
      if (previous) Object.defineProperty(prototype, 'toJSON', previous);
      else Reflect.deleteProperty(prototype, 'toJSON');
    }
  }
  assert.equal(calls, 0);
});
test('S3 comments write detaches every nested response from later mutation', () => {
  const capabilityInput = capabilities();
  const capabilityResult = parseCommentWriteCapabilities(capabilityInput, capabilitiesExpected);
  capabilityInput.capabilities.readOwnComments = false;
  capabilityInput.ratePolicy.limits.createRoot = 99;
  assert.equal(capabilityResult.capabilities.readOwnComments, true);
  assert.equal(capabilityResult.ratePolicy.limits.createRoot, 6);
  const pageInput = ownPage();
  const pageResult = parseOwnCommentPage(pageInput, pageExpected);
  pageInput.actorId = 'actor-2';
  pageInput.items[0].submittedPolicy.mode = 'pre_moderation';
  pageInput.items[0].body = 'changed';
  assert.equal(pageResult.actorId, actorId);
  assert.equal(pageResult.items[0].submittedPolicy.mode, 'post_moderation');
  assert.equal(pageResult.items[0].body, ownApproved.body);
});

test('S3 comments write rejects malformed or hostile expected contexts without reading getters', () => {
  assert.equal(parseCommentWriteCapabilities(capabilities(), null), null);
  const cyclic = { actorId };
  cyclic.self = cyclic;
  assert.equal(parseCommentWriteCapabilities(capabilities(), cyclic), null);
  assert.equal(parseCommentWriteReceipt(createRootReceipt(), Object.assign(Object.create({ admin: true }), createRootExpected)), null);
  const expectedWithHook = clone(createRootExpected);
  expectedWithHook.toJSON = () => ({ actorId: 'attacker' });
  assert.equal(parseCommentWriteReceipt(createRootReceipt(), expectedWithHook), null);
  assert.equal(parseOwnCommentPage(ownPage(), { ...pageExpected, [Symbol('secret')]: true }), null);
  const accessorExpected = Object.defineProperty({}, 'postId', {
    get() {
      throw new Error('context accessor must not execute');
    },
    enumerable: true,
  });
  assert.equal(parseOwnComment(ownApproved, accessorExpected), null);
});

test('S3 comments write does not change v1, v2 session or comment-read entrypoints', () => {
  assert.equal(legacy.COMMUNITY_CONTRACT_VERSION, 'lwcc.community.v1');
  assert.equal(v2.COMMUNITY_CONTRACT_VERSION, 'lwcc.community.v2');
  assert.equal(COMMUNITY_CONTRACT_VERSION, v2.COMMUNITY_CONTRACT_VERSION);
  assert.equal(COMMENTS_READ_SCHEMA_VERSION, 'lwcc.comments.read.v1');
  assert.equal(COMMUNITY_SESSION_ENDPOINT, '/api/community/me');
  const identity = {
    user: { id: actorId, displayName: 'Listener' },
    role: 'user',
    sessionPublicId: 'session-1',
    iamRevision: 2,
  };
  assert.deepEqual(v2.parseSessionIdentity(identity), identity);
  const session = {
    contractVersion: 'lwcc.community.v2',
    identity,
    authzRevision: 3,
    expiresAt: 1_800_000_000_000,
    capabilities: { readOwnPosts: false, createPosts: false, updateOwnPosts: false },
  };
  assert.deepEqual(parseCommunitySessionResponse(session), session);
  assert.deepEqual(parseCommentCounts({ visibleCommentCount: 0, threadCount: 0 }),
    { visibleCommentCount: 0, threadCount: 0 });
  assert.deepEqual(parseCommentPageQuery({ cursor: null, limit: 20 }), { cursor: null, limit: 20 });
  for (const module of [legacy, v2]) {
    assert.equal('parseCreateRootCommentCommand' in module, false);
    assert.equal('parseCommentWriteReceipt' in module, false);
  }
});
