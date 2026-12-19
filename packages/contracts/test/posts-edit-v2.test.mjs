import assert from 'node:assert/strict';
import { test } from 'node:test';
import * as v1 from '@lwcc/contracts';
import * as v2 from '@lwcc/contracts/v2';
import * as edit from '../src/posts-edit-v2.ts';

const V2 = 'lwcc.community.v2';
const SCHEMA = 'lwcc.posts.edit.v1';
const T0 = '2026-10-01T00:00:00.000Z';
const T1 = '2026-10-01T00:00:01.000Z';
const T2 = '2026-10-02T00:00:00.000Z';
const T3 = '2026-10-03T00:00:00.000Z';
const T4 = '2026-10-04T00:00:00.000Z';
const T5 = '2026-10-05T00:00:00.000Z';
const T6 = '2026-10-06T00:00:00.000Z';
const digest = 'a'.repeat(64);
const copy = (value) => structuredClone(value);
const pre = {
  mode: 'pre_moderation',
  source: 'global',
  performancePolicyRevision: 2,
  globalModerationRevision: 3,
};
const post = {
  mode: 'post_moderation',
  source: 'performance',
  performancePolicyRevision: 5,
  globalModerationRevision: 6,
};

const cover = (title = 'Cover') => ({
  schemaVersion: 1,
  template: 'moon-note',
  templateVersion: 1,
  fontVersion: 1,
  palette: 'cream-moss',
  title,
  subtitle: null,
  align: 'start',
  aspect: '1:1',
  seed: 'cover-seed-1',
});

const content = (revision, body, title) => ({
  revision,
  body,
  cover: cover(title),
  attachmentIds: [],
});

function initialView({ postId = 'post-initial', authorId = 'u1', policy = pre, basis = 'human_approved' } = {}) {
  const firstPublishedAt = basis === 'human_approved' ? T1 : T0;
  const current = {
    ...content(1, 'initial body', 'Initial cover'),
    reviewState: 'approved',
    submittedAt: T0,
    reviewedAt: T1,
    authorFeedback: null,
    submittedPolicy: copy(policy),
  };
  return {
    contractVersion: V2,
    schemaVersion: SCHEMA,
    postId,
    performanceId: 'p1',
    authorId,
    status: 'published',
    stateRevision: 2,
    publicationRule: null,
    firstPublishedAt,
    createdAt: T0,
    updatedAt: T2,
    current,
    public: {
      ...content(1, 'initial body', 'Initial cover'),
      publicationRule: null,
      publicationBasis: basis,
      submittedPolicy: copy(policy),
    },
    capabilities: { editPublishedRevisions: true },
  };
}

function replacementView({
  postId = 'post-replacement',
  authorId = 'u1',
  state = 'pending_review',
  policy = pre,
} = {}) {
  const oldPublic = {
    ...content(1, 'old public body', 'Old public cover'),
    publicationRule: null,
    publicationBasis: 'human_approved',
    submittedPolicy: copy(pre),
  };
  const current = {
    ...content(2, 'working body', 'Working cover'),
    reviewState: state,
    submittedAt: state === 'not_submitted' ? null : T3,
    reviewedAt: ['approved', 'rejected'].includes(state) ? T4 : null,
    authorFeedback: state === 'rejected' ? 'Please revise' : null,
    submittedPolicy: state === 'not_submitted' ? null : copy(policy),
  };
  const view = {
    contractVersion: V2,
    schemaVersion: SCHEMA,
    postId,
    performanceId: 'p1',
    authorId,
    status: 'published',
    stateRevision: 3,
    publicationRule: 'reviewed_replacement',
    firstPublishedAt: T1,
    createdAt: T0,
    updatedAt: ['approved', 'rejected'].includes(state) ? T4 : T3,
    current,
    public: copy(oldPublic),
    capabilities: {
      editPublishedRevisions: !['pending_review', 'hidden'].includes(state),
    },
  };
  if (state === 'approved') {
    view.public = {
      ...content(2, current.body, current.cover.title),
      publicationRule: 'reviewed_replacement',
      publicationBasis: 'human_approved',
      submittedPolicy: copy(policy),
    };
  }
  if (state === 'hidden') {
    view.status = 'hidden';
    view.stateRevision = 4;
    view.updatedAt = T5;
    view.current = {
      ...content(2, current.body, current.cover.title),
      reviewState: 'approved',
      submittedAt: T3,
      reviewedAt: T4,
      authorFeedback: null,
      submittedPolicy: copy(policy),
    };
    view.public = null;
    view.capabilities.editPublishedRevisions = false;
  }
  return view;
}

function toAdmin(view) {
  const { capabilities, ...admin } = view;
  if (admin.current.reviewState === 'not_submitted') {
    admin.current = { revision: admin.current.revision, reviewState: 'not_submitted' };
  }
  return { ...admin, kind: 'post' };
}

function ownInitial({ id = 'post-initial', updatedAt = T2 } = {}) {
  return {
    id,
    performanceId: 'p1',
    revision: 1,
    body: 'initial body',
    cover: cover('Initial cover'),
    createdAt: T0,
    updatedAt,
    submittedAt: T0,
    reviewedAt: T1,
    authorFeedback: null,
    status: 'published',
    reviewState: 'approved',
    stateRevision: 2,
    publicRevision: 1,
    publicationBasis: 'human_approved',
    publishedAt: T1,
    submittedPolicy: copy(pre),
  };
}

function adminInitial({ id = 'post-initial', submittedAt = T0 } = {}) {
  return {
    id,
    kind: 'post',
    performanceId: 'p1',
    authorId: 'u1',
    body: 'initial body',
    revision: 1,
    submittedAt,
    status: 'published',
    reviewState: 'approved',
    stateRevision: 2,
    publicRevision: 1,
    publicationBasis: 'human_approved',
    publishedAt: T1,
    submittedPolicy: copy(pre),
  };
}

const saveCommand = (overrides = {}) => ({
  body: 'working body',
  cover: cover('Working cover'),
  attachmentIds: [],
  intent: 'save_draft',
  expectedRevision: 1,
  expectedStateRevision: 2,
  expectedPolicyRevision: 2,
  expectedGlobalModerationRevision: 3,
  ...overrides,
});

function authorAfter(previous, command) {
  const after = replacementView({
    postId: previous.postId,
    authorId: previous.authorId,
    state: command.intent === 'save_draft' ? 'not_submitted' : 'pending_review',
    policy: pre,
  });
  after.firstPublishedAt = previous.firstPublishedAt;
  after.createdAt = previous.createdAt;
  after.updatedAt = T3;
  after.stateRevision = previous.stateRevision + 1;
  after.public = copy(previous.public);
  after.current.revision = previous.current.revision + 1;
  after.current.body = command.body;
  after.current.cover = copy(command.cover);
  after.current.attachmentIds = [];
  if (command.intent === 'submit_for_review') {
    after.current.submittedAt = after.updatedAt;
    after.current.submittedPolicy = {
      ...copy(pre),
      performancePolicyRevision: command.expectedPolicyRevision,
      globalModerationRevision: command.expectedGlobalModerationRevision,
    };
  }
  return after;
}

function authorReceipt(previous, command, { operationId = 'op-revise', replayed = false } = {}) {
  return {
    contractVersion: V2,
    schemaVersion: SCHEMA,
    operationId,
    action: 'posts:revise',
    replayed,
    post: authorAfter(previous, command),
  };
}

function moderationCommand(action, overrides = {}) {
  const command = {
    targetContentRevision: 2,
    expectedStateRevision: 3,
    reason: 'Reviewed by moderator',
    ...overrides,
  };
  if (action === 'posts:approve') {
    return {
      ...command,
      expectedPolicyRevision: 9,
      expectedGlobalModerationRevision: 10,
      ...overrides,
    };
  }
  if (action === 'posts:reject') return { ...command, authorFeedback: 'Please revise', ...overrides };
  if (action === 'posts:flag') return { ...command, reasonCode: 'other', ...overrides };
  return command;
}

function moderationAfter(previous, action, command, { replayed = false } = {}) {
  const after = copy(previous);
  after.stateRevision = previous.stateRevision + 1;
  after.updatedAt = T5;
  if (action === 'posts:approve') {
    after.current.reviewState = 'approved';
    after.current.reviewedAt = T5;
    after.current.authorFeedback = null;
    after.public = {
      ...copy(after.current),
      publicationRule: 'reviewed_replacement',
      publicationBasis: 'human_approved',
    };
    delete after.public.reviewState;
    delete after.public.submittedAt;
    delete after.public.reviewedAt;
    delete after.public.authorFeedback;
  } else if (action === 'posts:reject') {
    after.current.reviewState = 'rejected';
    after.current.reviewedAt = T5;
    after.current.authorFeedback = command.authorFeedback;
  } else if (action === 'posts:hide') {
    after.status = 'hidden';
    after.public = null;
  }
  return {
    contractVersion: V2,
    schemaVersion: SCHEMA,
    operationId: 'op-moderation',
    action,
    outcome: 'applied',
    appliedAt: T5,
    replayed,
    flagId: action === 'posts:flag' ? 'flag-1' : null,
    policyCas: action === 'posts:approve' ? {
      performancePolicyRevision: command.expectedPolicyRevision,
      globalModerationRevision: command.expectedGlobalModerationRevision,
    } : null,
    post: after,
  };
}

function moderationExpectation(previous, action, command) {
  return { previous, action, command, operationId: 'op-moderation' };
}

const moderationQuery = (overrides = {}) => ({
  page: 1,
  pageSize: 2,
  kind: null,
  status: null,
  reviewState: null,
  sort: 'id',
  order: 'asc',
  ...overrides,
});

test('posts edit entry is additive and requires both exact contract headers', async () => {
  assert.equal(v1.COMMUNITY_CONTRACT_VERSION, 'lwcc.community.v1');
  assert.equal(v2.COMMUNITY_CONTRACT_VERSION, V2);
  assert.equal(v1.POST_EDIT_SCHEMA_VERSION, undefined);
  assert.equal(v2.POST_EDIT_SCHEMA_VERSION, undefined);
  assert.equal(v1.parseSavePostRevisionCommand, undefined);
  assert.equal(v2.parseSavePostRevisionCommand, undefined);

  const entry = await import('@lwcc/contracts/posts-edit-v2');
  assert.equal(entry.parseSavePostRevisionCommand, edit.parseSavePostRevisionCommand);
  assert.equal(edit.COMMUNITY_CONTRACT_HEADER, 'X-LWCC-Contract-Version');
  assert.equal(edit.POST_EDIT_HEADER, 'X-LWCC-Post-Edit-Version');
  assert.equal(edit.POST_EDIT_SCHEMA_VERSION, SCHEMA);
  assert.deepEqual(edit.POST_EDIT_PAGE_LIMITS, {
    default: 20,
    maximum: 50,
    cursorCharacters: 512,
  });
  assert.equal(Object.isFrozen(edit.POST_EDIT_PAGE_LIMITS), true);
  assert.equal(edit.acceptsPostEditContract(V2, SCHEMA), true);
  for (const [base, schema] of [['lwcc.community.v1', SCHEMA], [V2, 'lwcc.posts.edit.v2'],
    [V2, null], [null, SCHEMA]]) {
    assert.equal(edit.acceptsPostEditContract(base, schema), false);
  }
  assert.equal(Object.isFrozen(edit.POST_EDIT_ENDPOINTS), true);
  assert.deepEqual(Object.keys(edit.POST_EDIT_ENDPOINTS), [
    'revisions', 'own', 'moderation', 'moderationItem', 'operationByKey',
  ]);
  assert.equal('parseBatchModerationCommand' in entry, false);
  assert.equal('parseBatchModerationReceipt' in entry, false);
  const batch = {
    batchId: 'batch-1',
    commandDigest: digest,
    items: [{
      itemId: 'item-1',
      postId: 'post-1',
      action: 'posts:approve',
      input: moderationCommand('posts:approve'),
    }],
  };
  assert.deepEqual(v2.parseBatchModerationCommand(batch), batch);
});

test('save command requires exact text, full cover and an empty attachment manifest', () => {
  const command = saveCommand();
  assert.deepEqual(edit.parseSavePostRevisionCommand(command), command);
  assert.ok(edit.parseSavePostRevisionCommand({ ...command, cover: null }));
  assert.ok(edit.parseSavePostRevisionCommand({ ...command, body: '\u{1F31B}'.repeat(5000) }));
  assert.ok(edit.parseSavePostRevisionCommand({ ...command, body: '\u00e9' }));
  for (const body of ['', ' \n\t', 'e\u0301', '\ud800', '\udfff', 'x\u0000', 'x\u007f',
    '\u{1F31B}'.repeat(5001)]) {
    assert.equal(edit.parseSavePostRevisionCommand({ ...command, body }), null);
  }
  assert.equal(edit.parseSavePostRevisionCommand({ ...command, attachmentIds: ['media-1'] }), null);
  assert.equal(edit.parseSavePostRevisionCommand({ ...command, attachmentIds: {} }), null);

  for (const field of Object.keys(command.cover)) {
    const missing = copy(command);
    delete missing.cover[field];
    assert.equal(edit.parseSavePostRevisionCommand(missing), null, `missing cover.${field}`);
  }
  for (const patch of [
    { schemaVersion: 2 }, { template: 'other' }, { templateVersion: 2 }, { fontVersion: 2 },
    { palette: 'other' }, { title: '' }, { subtitle: 1 }, { align: 'end' },
    { aspect: '16:9' }, { seed: 'bad seed' }, { extra: true },
  ]) {
    assert.equal(edit.parseSavePostRevisionCommand({
      ...command,
      cover: { ...command.cover, ...patch },
    }), null);
  }
  assert.ok(edit.parseSavePostRevisionCommand({
    ...command,
    cover: { ...command.cover, subtitle: '' },
  }));
});

test('save command enforces four expected revisions, safe increment bounds and exact keys', () => {
  const command = saveCommand();
  assert.ok(edit.parseSavePostRevisionCommand({ ...command, expectedRevision: 2, expectedStateRevision: 2 }));
  for (const field of ['expectedRevision', 'expectedStateRevision',
    'expectedPolicyRevision', 'expectedGlobalModerationRevision']) {
    for (const value of [0, -1, 1.5, '1', NaN, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
      assert.equal(edit.parseSavePostRevisionCommand({ ...command, [field]: value }), null, `${field}=${value}`);
    }
    const missing = copy(command);
    delete missing[field];
    assert.equal(edit.parseSavePostRevisionCommand(missing), null);
  }
  assert.equal(edit.parseSavePostRevisionCommand({
    ...command,
    expectedRevision: Number.MAX_SAFE_INTEGER,
    expectedStateRevision: Number.MAX_SAFE_INTEGER,
  }), null);
  assert.ok(edit.parseSavePostRevisionCommand({
    ...command,
    expectedRevision: Number.MAX_SAFE_INTEGER - 1,
    expectedStateRevision: Number.MAX_SAFE_INTEGER - 1,
  }));
  assert.equal(edit.parseSavePostRevisionCommand({
    ...command,
    expectedRevision: 3,
    expectedStateRevision: 2,
  }), null);
  for (const key of ['postId', 'authorId', 'role', 'publicRevision', 'publicationRule', 'status']) {
    assert.equal(edit.parseSavePostRevisionCommand({ ...command, [key]: 'forbidden' }), null);
  }
  assert.equal(edit.parseSavePostRevisionCommand({
    ...command,
    [Symbol('hidden')]: true,
  }), null);
});

test('initial and replacement views enforce the approved/current/public lifecycle matrix', () => {
  const initialPre = initialView();
  const initialPost = initialView({ policy: post, basis: 'post_moderation_policy' });
  for (const view of [initialPre, initialPost,
    replacementView({ state: 'not_submitted' }),
    replacementView({ state: 'pending_review' }),
    replacementView({ state: 'rejected' }),
    replacementView({ state: 'approved' }),
    replacementView({ state: 'approved', policy: post }),
    replacementView({ state: 'hidden' })]) {
    assert.deepEqual(
      edit.parseOwnPostRevisionView(view, { authorId: view.authorId, postId: view.postId }),
      view,
    );
  }

  const initialPending = copy(initialPre);
  initialPending.current.reviewState = 'pending_review';
  assert.equal(edit.parseOwnPostRevisionView(initialPending, {
    authorId: initialPending.authorId,
    postId: initialPending.postId,
  }), null);
  assert.equal(edit.parseOwnPostRevisionView(initialView({
    policy: post,
    basis: 'human_approved',
  }), { authorId: 'u1', postId: 'post-initial' }), null);

  const approved = replacementView({ state: 'approved' });
  for (const mutate of [
    (value) => { value.public.body = 'mixed body'; },
    (value) => { value.public.cover.title = 'Mixed cover'; },
    (value) => { value.public.submittedPolicy.performancePolicyRevision += 1; },
    (value) => { value.public.publicationBasis = 'post_moderation_policy'; },
  ]) {
    const mixed = copy(approved);
    mutate(mixed);
    assert.equal(edit.parseOwnPostRevisionView(mixed, {
      authorId: mixed.authorId,
      postId: mixed.postId,
    }), null);
  }
  const pending = replacementView({ state: 'pending_review' });
  pending.public.revision = 2;
  assert.equal(edit.parseOwnPostRevisionView(pending, {
    authorId: pending.authorId,
    postId: pending.postId,
  }), null);
  const hidden = replacementView({ state: 'hidden' });
  hidden.public = copy(replacementView({ state: 'approved' }).public);
  assert.equal(edit.parseOwnPostRevisionView(hidden, {
    authorId: hidden.authorId,
    postId: hidden.postId,
  }), null);
});

test('publication rules and first-publication timestamps preserve initial versus replacement evidence', () => {
  const initialPreRev5 = initialView();
  initialPreRev5.current.revision = 5;
  initialPreRev5.public.revision = 5;
  initialPreRev5.stateRevision = 6;
  assert.ok(edit.parseOwnPostRevisionView(initialPreRev5, {
    authorId: 'u1',
    postId: 'post-initial',
  }));

  const initialPostRev5 = initialView({ policy: post, basis: 'post_moderation_policy' });
  initialPostRev5.current.revision = 5;
  initialPostRev5.public.revision = 5;
  initialPostRev5.stateRevision = 6;
  assert.ok(edit.parseOwnPostRevisionView(initialPostRev5, {
    authorId: 'u1',
    postId: 'post-initial',
  }));

  const oldPublicRev5 = replacementView({ state: 'pending_review' });
  oldPublicRev5.current.revision = 6;
  oldPublicRev5.public.revision = 5;
  oldPublicRev5.stateRevision = 7;
  assert.ok(edit.parseOwnPostRevisionView(oldPublicRev5, {
    authorId: 'u1',
    postId: 'post-replacement',
  }));

  const replacementWithPostPolicyPublic = copy(oldPublicRev5);
  replacementWithPostPolicyPublic.public.publicationRule = 'reviewed_replacement';
  replacementWithPostPolicyPublic.public.publicationBasis = 'post_moderation_policy';
  replacementWithPostPolicyPublic.public.submittedPolicy = copy(post);
  assert.equal(edit.parseOwnPostRevisionView(replacementWithPostPolicyPublic, {
    authorId: 'u1',
    postId: 'post-replacement',
  }), null);
  const replacementPublicRev1 = copy(oldPublicRev5);
  replacementPublicRev1.public.publicationRule = 'reviewed_replacement';
  replacementPublicRev1.public.publicationBasis = 'human_approved';
  replacementPublicRev1.public.revision = 1;
  assert.equal(edit.parseOwnPostRevisionView(replacementPublicRev1, {
    authorId: 'u1',
    postId: 'post-replacement',
  }), null);

  const missingPublicRule = copy(initialPreRev5);
  delete missingPublicRule.public.publicationRule;
  assert.equal(edit.parseOwnPostRevisionView(missingPublicRule, {
    authorId: 'u1',
    postId: 'post-initial',
  }), null);

  const humanTimeDrift = copy(initialPreRev5);
  humanTimeDrift.firstPublishedAt = T0;
  assert.equal(edit.parseOwnPostRevisionView(humanTimeDrift, {
    authorId: 'u1',
    postId: 'post-initial',
  }), null);
  const postTimeDrift = copy(initialPostRev5);
  postTimeDrift.firstPublishedAt = T1;
  assert.equal(edit.parseOwnPostRevisionView(postTimeDrift, {
    authorId: 'u1',
    postId: 'post-initial',
  }), null);
  const submittedAfterFirst = copy(initialPreRev5);
  submittedAfterFirst.current.submittedAt = T2;
  submittedAfterFirst.current.reviewedAt = T2;
  assert.equal(edit.parseOwnPostRevisionView(submittedAfterFirst, {
    authorId: 'u1',
    postId: 'post-initial',
  }), null);
});

test('author views bind the expected target and disable editing while pending or hidden', () => {
  const draft = replacementView({ state: 'not_submitted' });
  assert.ok(edit.parseOwnPostRevisionView(draft, { authorId: 'u1', postId: 'post-replacement' }));
  assert.equal(edit.parseOwnPostRevisionView(draft, { authorId: 'u2', postId: 'post-replacement' }), null);
  assert.equal(edit.parseOwnPostRevisionView(draft, { authorId: 'u1', postId: 'post-other' }), null);
  assert.equal(edit.parseOwnPostRevisionView(draft, { authorId: 'u1', postId: 'post-replacement', role: 'admin' }), null);

  for (const state of ['pending_review', 'hidden']) {
    const view = replacementView({ state });
    assert.equal(view.capabilities.editPublishedRevisions, false);
    assert.ok(edit.parseOwnPostRevisionView(view, { authorId: 'u1', postId: 'post-replacement' }));
    const enabled = copy(view);
    enabled.capabilities.editPublishedRevisions = true;
    assert.equal(edit.parseOwnPostRevisionView(enabled, {
      authorId: 'u1',
      postId: 'post-replacement',
    }), null);
  }
});

test('editing capability rejects MAX CAS while a read-only MAX view remains valid', () => {
  const approved = replacementView({ state: 'approved' });
  const maxReadOnly = copy(approved);
  maxReadOnly.current.revision = Number.MAX_SAFE_INTEGER;
  maxReadOnly.public.revision = Number.MAX_SAFE_INTEGER;
  maxReadOnly.stateRevision = Number.MAX_SAFE_INTEGER;
  maxReadOnly.capabilities.editPublishedRevisions = false;
  assert.ok(edit.parseOwnPostRevisionView(maxReadOnly, {
    authorId: 'u1',
    postId: 'post-replacement',
  }));

  const maxEditable = copy(maxReadOnly);
  maxEditable.capabilities.editPublishedRevisions = true;
  assert.equal(edit.parseOwnPostRevisionView(maxEditable, {
    authorId: 'u1',
    postId: 'post-replacement',
  }), null);

  const stateAtMax = copy(approved);
  stateAtMax.current.revision = Number.MAX_SAFE_INTEGER - 1;
  stateAtMax.public.revision = Number.MAX_SAFE_INTEGER - 1;
  stateAtMax.stateRevision = Number.MAX_SAFE_INTEGER;
  assert.equal(edit.parseOwnPostRevisionView(stateAtMax, {
    authorId: 'u1',
    postId: 'post-replacement',
  }), null);
});

test('author receipt binds previous, command, dual CAS, immutable public content and replay history', () => {
  const previous = initialView();
  for (const intent of ['save_draft', 'submit_for_review']) {
    const command = saveCommand({
      intent,
      body: `${intent} body`,
      cover: cover(`${intent} cover`),
    });
    const receipt = authorReceipt(previous, command);
    const expected = { previous, command, operationId: 'op-revise' };
    assert.deepEqual(edit.parsePostRevisionWriteReceipt(receipt, expected), receipt);
    assert.deepEqual(edit.parsePostRevisionWriteReceipt({ ...receipt, replayed: true }, expected), {
      ...receipt,
      replayed: true,
    });
  }

  const command = saveCommand({ intent: 'submit_for_review' });
  const receipt = authorReceipt(previous, command);
  const expected = { previous, command, operationId: 'op-revise' };
  const invalid = [
    { ...receipt, operationId: 'op-other' },
    { ...receipt, action: 'posts:approve' },
    { ...receipt, schemaVersion: 'lwcc.posts.edit.v2' },
    { ...receipt, extra: true },
  ];
  for (const value of invalid) {
    assert.equal(edit.parsePostRevisionWriteReceipt(value, expected), null);
  }
  for (const mutate of [
    (value) => { value.post.authorId = 'u2'; },
    (value) => { value.post.performanceId = 'p2'; },
    (value) => { value.post.firstPublishedAt = T2; },
    (value) => { value.post.createdAt = T1; },
    (value) => { value.post.stateRevision += 1; },
    (value) => { value.post.current.revision += 1; },
    (value) => { value.post.current.body = 'different body'; },
    (value) => { value.post.current.cover.title = 'Different cover'; },
    (value) => { value.post.current.submittedAt = T4; },
    (value) => { value.post.current.submittedPolicy.performancePolicyRevision += 1; },
    (value) => { value.post.public.body = 'different public body'; },
    (value) => { value.post.public.cover.title = 'Different public cover'; },
    (value) => { value.post.public.submittedPolicy.globalModerationRevision += 1; },
  ]) {
    const value = copy(receipt);
    mutate(value);
    assert.equal(edit.parsePostRevisionWriteReceipt(value, expected), null);
  }
  for (const mutate of [
    (value) => { value.command.expectedRevision += 1; },
    (value) => { value.command.expectedStateRevision += 1; },
    (value) => { value.command.body = 'other command body'; },
    (value) => { value.previous.capabilities.editPublishedRevisions = false; },
    (value) => { value.previous.current.reviewState = 'pending_review'; },
  ]) {
    const value = copy(expected);
    mutate(value);
    assert.equal(edit.parsePostRevisionWriteReceipt(receipt, value), null);
  }
  const withoutOperationId = { previous, command };
  assert.ok(edit.parsePostRevisionWriteReceipt(receipt, withoutOperationId));
});

test('moderation receipts bind approve, reject, flag and hide to the original replacement', () => {
  for (const policy of [pre, post]) {
    const previous = toAdmin(replacementView({ state: 'pending_review', policy }));
    const approve = moderationCommand('posts:approve');
    const receipt = moderationAfter(previous, 'posts:approve', approve);
    const expected = moderationExpectation(previous, 'posts:approve', approve);
    assert.deepEqual(edit.parsePostEditModerationReceipt(receipt, expected), receipt);
    assert.equal(receipt.post.current.submittedPolicy.performancePolicyRevision,
      previous.current.submittedPolicy.performancePolicyRevision);
    assert.equal(receipt.post.public.submittedPolicy.globalModerationRevision,
      previous.current.submittedPolicy.globalModerationRevision);
    assert.equal(receipt.post.public.publicationBasis, 'human_approved');
  }

  const previous = toAdmin(replacementView({ state: 'pending_review' }));
  for (const action of ['posts:reject', 'posts:flag', 'posts:hide']) {
    const command = moderationCommand(action);
    const receipt = moderationAfter(previous, action, command);
    const expected = moderationExpectation(previous, action, command);
    assert.deepEqual(edit.parsePostEditModerationReceipt(receipt, expected), receipt);
    assert.equal(receipt.flagId, action === 'posts:flag' ? 'flag-1' : null);
  }
});

test('moderation policyCas is approval-only and exactly binds the approve command', () => {
  const previous = toAdmin(replacementView({ state: 'pending_review' }));
  const approve = moderationCommand('posts:approve');
  const approvedReceipt = moderationAfter(previous, 'posts:approve', approve);
  const approveExpected = moderationExpectation(previous, 'posts:approve', approve);
  assert.deepEqual(approvedReceipt.policyCas, {
    performancePolicyRevision: approve.expectedPolicyRevision,
    globalModerationRevision: approve.expectedGlobalModerationRevision,
  });
  assert.ok(edit.parsePostEditModerationReceipt(approvedReceipt, approveExpected));
  for (const patch of [
    { policyCas: null },
    { policyCas: { ...approvedReceipt.policyCas, extra: true } },
    { policyCas: { ...approvedReceipt.policyCas, performancePolicyRevision: 1 } },
    { policyCas: { ...approvedReceipt.policyCas, globalModerationRevision: 1 } },
  ]) {
    assert.equal(edit.parsePostEditModerationReceipt({
      ...approvedReceipt,
      ...patch,
    }, approveExpected), null);
  }
  const missing = copy(approvedReceipt);
  delete missing.policyCas;
  assert.equal(edit.parsePostEditModerationReceipt(missing, approveExpected), null);

  for (const action of ['posts:reject', 'posts:flag', 'posts:hide']) {
    const command = moderationCommand(action);
    const receipt = moderationAfter(previous, action, command);
    const expected = moderationExpectation(previous, action, command);
    assert.equal(receipt.policyCas, null);
    assert.ok(edit.parsePostEditModerationReceipt(receipt, expected));
    assert.equal(edit.parsePostEditModerationReceipt({
      ...receipt,
      policyCas: { performancePolicyRevision: 1, globalModerationRevision: 1 },
    }, expected), null);
  }
});

test('moderation receipt and operation status reject action, target, CAS, content and time drift', () => {
  const previous = toAdmin(replacementView({ state: 'pending_review' }));
  const command = moderationCommand('posts:reject');
  const receipt = moderationAfter(previous, 'posts:reject', command);
  const expected = moderationExpectation(previous, 'posts:reject', command);
  const receiptMutations = [
    (value) => { value.operationId = 'other-operation'; },
    (value) => { value.action = 'posts:flag'; },
    (value) => { value.outcome = 'failed'; },
    (value) => { value.appliedAt = T6; },
    (value) => { value.flagId = 'flag-1'; },
    (value) => { value.post.authorId = 'u2'; },
    (value) => { value.post.performanceId = 'p2'; },
    (value) => { value.post.firstPublishedAt = T2; },
    (value) => { value.post.stateRevision += 1; },
    (value) => { value.post.current.revision += 1; },
    (value) => { value.post.current.body = 'drifted body'; },
    (value) => { value.post.current.authorFeedback = 'different feedback'; },
    (value) => { value.post.public.body = 'drifted public body'; },
  ];
  for (const mutate of receiptMutations) {
    const value = copy(receipt);
    mutate(value);
    assert.equal(edit.parsePostEditModerationReceipt(value, expected), null);
  }
  for (const mutate of [
    (value) => { value.command.targetContentRevision += 1; },
    (value) => { value.command.expectedStateRevision += 1; },
    (value) => { value.command.authorFeedback = 'different command feedback'; },
    (value) => { value.previous.current.body = 'different previous body'; },
  ]) {
    const value = copy(expected);
    mutate(value);
    assert.equal(edit.parsePostEditModerationReceipt(receipt, value), null);
  }

  const status = {
    contractVersion: V2,
    schemaVersion: SCHEMA,
    operationId: 'op-moderation',
    action: 'posts:reject',
    state: 'applied',
    receipt,
    updatedAt: T6,
  };
  assert.deepEqual(edit.parsePostEditModerationOperationStatus(status, expected), status);
  for (const patch of [
    { operationId: 'other-operation' },
    { action: 'posts:flag' },
    { state: 'completed' },
    { updatedAt: T4 },
    { updatedAt: '2026-10-05T00:00:00Z' },
    { receipt: { ...receipt, operationId: 'other-operation' } },
    { receipt: { ...receipt, post: { ...receipt.post, postId: 'other-post' } } },
    { extra: true },
  ]) {
    assert.equal(edit.parsePostEditModerationOperationStatus({ ...status, ...patch }, expected), null);
  }
});

test('admin draft projection is redacted and hide keeps the skeleton private', () => {
  const authorDraft = replacementView({ state: 'not_submitted' });
  const adminDraft = toAdmin(authorDraft);
  assert.deepEqual(adminDraft.current, { revision: 2, reviewState: 'not_submitted' });
  assert.deepEqual(
    edit.parsePostEditModerationItem(adminDraft, { postId: adminDraft.postId }),
    adminDraft,
  );

  const leaked = copy(adminDraft);
  leaked.current = copy(authorDraft.current);
  assert.equal(edit.parsePostEditModerationItem(leaked, { postId: leaked.postId }), null);
  const extra = copy(adminDraft);
  extra.current.body = 'leaked body';
  assert.equal(edit.parsePostEditModerationItem(extra, { postId: extra.postId }), null);

  const command = moderationCommand('posts:hide');
  const receipt = moderationAfter(adminDraft, 'posts:hide', command);
  assert.deepEqual(receipt.post.current, adminDraft.current);
  assert.deepEqual(
    edit.parsePostEditModerationReceipt(
      receipt,
      moderationExpectation(adminDraft, 'posts:hide', command),
    ),
    receipt,
  );
});

test('mixed own pages sort by update time and bind kind, target, snapshot and uniqueness', () => {
  const initial = ownInitial();
  const revision = replacementView({ state: 'not_submitted' });
  const page = {
    contractVersion: V2,
    schemaVersion: SCHEMA,
    authorId: 'u1',
    items: [
      { kind: 'revision', post: revision },
      { kind: 'initial', post: initial },
    ],
    nextCursor: null,
    snapshotAt: T4,
  };
  assert.deepEqual(
    edit.parsePostEditOwnPage(page, { authorId: 'u1', limit: 2, snapshotAt: T4 }),
    page,
  );

  const reversed = copy(page);
  reversed.items.reverse();
  assert.equal(edit.parsePostEditOwnPage(reversed, { authorId: 'u1', limit: 2 }), null);
  const wrongTarget = copy(page);
  wrongTarget.items[0].post.authorId = 'u2';
  assert.equal(edit.parsePostEditOwnPage(wrongTarget, { authorId: 'u1', limit: 2 }), null);
  const duplicate = copy(page);
  duplicate.items[0].post.postId = duplicate.items[1].post.id;
  assert.equal(edit.parsePostEditOwnPage(duplicate, { authorId: 'u1', limit: 2 }), null);
  const late = copy(page);
  late.snapshotAt = T2;
  assert.equal(edit.parsePostEditOwnPage(late, { authorId: 'u1', limit: 2 }), null);
  const mislabeled = copy(page);
  mislabeled.items[0].post = initialView({ postId: 'post-mislabeled' });
  assert.equal(edit.parsePostEditOwnPage(mislabeled, { authorId: 'u1', limit: 2 }), null);
  assert.equal(edit.parsePostEditOwnPage(page, { authorId: 'u2', limit: 2 }), null);
  assert.equal(edit.parsePostEditOwnPage(page, { authorId: 'u1', limit: 1 }), null);
});

test('mixed admin pages keep legacy initial and replacement targets unique with bounded total', () => {
  const initial = adminInitial();
  const revision = toAdmin(replacementView({ state: 'pending_review' }));
  const query = moderationQuery();
  const page = {
    contractVersion: V2,
    schemaVersion: SCHEMA,
    data: [
      { kind: 'initial', post: initial },
      { kind: 'revision', post: revision },
    ],
    total: 2,
  };
  assert.deepEqual(edit.parsePostEditModerationPage(page, query), page);

  const duplicate = copy(page);
  duplicate.data[1].post.postId = duplicate.data[0].post.id;
  assert.equal(edit.parsePostEditModerationPage(duplicate, query), null);
  assert.equal(edit.parsePostEditModerationPage({ ...page, total: 1 }, query), null);
  assert.equal(edit.parsePostEditModerationPage({ ...page, total: -1 }, query), null);
  assert.equal(edit.parsePostEditModerationPage(page, moderationQuery({ pageSize: 1 })), null);
  const mislabeled = copy(page);
  mislabeled.data[1].post = toAdmin(initialView({ postId: 'post-mislabeled' }));
  assert.equal(edit.parsePostEditModerationPage(mislabeled, query), null);
  assert.equal(edit.parsePostEditModerationPage({
    ...page,
    extra: true,
  }, query), null);
});

test('admin pages bind filters, ordering, fallback time, exact page count and out-of-range pages', () => {
  const initial = adminInitial();
  const pending = toAdmin(replacementView({ state: 'pending_review' }));
  const mixed = {
    contractVersion: V2,
    schemaVersion: SCHEMA,
    data: [
      { kind: 'initial', post: initial },
      { kind: 'revision', post: pending },
    ],
    total: 2,
  };
  assert.ok(edit.parsePostEditModerationPage(mixed, moderationQuery()));
  assert.ok(edit.parsePostEditModerationPage({
    ...mixed,
    data: copy(mixed.data).reverse(),
  }, moderationQuery({ order: 'desc' })));
  assert.equal(edit.parsePostEditModerationPage({
    ...mixed,
    data: copy(mixed.data).reverse(),
  }, moderationQuery()), null);

  assert.ok(edit.parsePostEditModerationPage({
    ...mixed,
    data: copy(mixed.data).reverse(),
  }, moderationQuery({
    sort: 'submittedAt',
    order: 'desc',
  })));
  assert.equal(edit.parsePostEditModerationPage(
    mixed,
    moderationQuery({ sort: 'submittedAt', order: 'desc' }),
  ), null);

  const tiedInitial = adminInitial({ submittedAt: T3 });
  assert.ok(edit.parsePostEditModerationPage({
    contractVersion: V2,
    schemaVersion: SCHEMA,
    data: [
      { kind: 'revision', post: pending },
      { kind: 'initial', post: tiedInitial },
    ],
    total: 2,
  }, moderationQuery({ sort: 'submittedAt', order: 'desc' })));
  assert.equal(edit.parsePostEditModerationPage({
    contractVersion: V2,
    schemaVersion: SCHEMA,
    data: [
      { kind: 'initial', post: tiedInitial },
      { kind: 'revision', post: pending },
    ],
    total: 2,
  }, moderationQuery({ sort: 'submittedAt', order: 'desc' })), null);

  const pendingOnly = {
    contractVersion: V2,
    schemaVersion: SCHEMA,
    data: [{ kind: 'revision', post: pending }],
    total: 1,
  };
  assert.ok(edit.parsePostEditModerationPage(pendingOnly, moderationQuery({
    kind: 'post',
    status: 'published',
    reviewState: 'pending_review',
  })));
  assert.equal(edit.parsePostEditModerationPage(pendingOnly, moderationQuery({
    status: 'pending_review',
  })), null);
  assert.equal(edit.parsePostEditModerationPage(pendingOnly, moderationQuery({
    reviewState: 'approved',
  })), null);
  const initialOnly = {
    contractVersion: V2,
    schemaVersion: SCHEMA,
    data: [{ kind: 'initial', post: initial }],
    total: 1,
  };
  assert.ok(edit.parsePostEditModerationPage(initialOnly, moderationQuery({
    kind: 'post',
    status: 'published',
    reviewState: 'approved',
  })));
  assert.equal(edit.parsePostEditModerationPage(initialOnly, moderationQuery({
    kind: 'comment',
  })), null);

  const draft = toAdmin(replacementView({ state: 'not_submitted' }));
  assert.ok(edit.parsePostEditModerationPage({
    contractVersion: V2,
    schemaVersion: SCHEMA,
    data: [
      { kind: 'revision', post: draft },
      { kind: 'initial', post: initial },
    ],
    total: 2,
  }, moderationQuery({ sort: 'submittedAt', order: 'desc' })));

  assert.ok(edit.parsePostEditModerationPage({
    ...pendingOnly,
    total: 3,
  }, moderationQuery({ page: 2 })));
  assert.ok(edit.parsePostEditModerationPage({
    contractVersion: V2,
    schemaVersion: SCHEMA,
    data: [],
    total: 3,
  }, moderationQuery({ page: 3 })));
  assert.ok(edit.parsePostEditModerationPage({
    contractVersion: V2,
    schemaVersion: SCHEMA,
    data: [],
    total: 3,
  }, moderationQuery({ page: 10000 })));
  assert.equal(edit.parsePostEditModerationPage({
    ...pendingOnly,
    total: 3,
  }, moderationQuery()), null);

  const missingField = moderationQuery();
  delete missingField.kind;
  assert.equal(edit.parsePostEditModerationPage(mixed, missingField), null);
  assert.equal(edit.parsePostEditModerationPage(mixed, {
    ...moderationQuery(),
    extra: true,
  }), null);
});

test('post edit page limits enforce page size and the 512-character cursor boundary', () => {
  const ownPage = {
    contractVersion: V2,
    schemaVersion: SCHEMA,
    authorId: 'u1',
    items: [{ kind: 'initial', post: ownInitial() }],
    nextCursor: 'a'.repeat(edit.POST_EDIT_PAGE_LIMITS.cursorCharacters),
    snapshotAt: T4,
  };
  assert.ok(edit.parsePostEditOwnPage(ownPage, { authorId: 'u1', limit: 50 }));
  assert.equal(edit.parsePostEditOwnPage(ownPage, { authorId: 'u1', limit: 51 }), null);
  assert.equal(edit.parsePostEditOwnPage({
    ...ownPage,
    nextCursor: 'a'.repeat(edit.POST_EDIT_PAGE_LIMITS.cursorCharacters + 1),
  }, { authorId: 'u1', limit: 50 }), null);
  assert.equal(edit.parsePostEditOwnPage({
    ...ownPage,
    items: [],
    nextCursor: 'a',
  }, { authorId: 'u1', limit: 50 }), null);
  assert.ok(edit.parsePostEditOwnPage({
    ...ownPage,
    items: [],
    nextCursor: null,
  }, { authorId: 'u1', limit: 50 }));

  const adminPage = {
    contractVersion: V2,
    schemaVersion: SCHEMA,
    data: [],
    total: 0,
  };
  assert.ok(edit.parsePostEditModerationPage(adminPage, moderationQuery({ pageSize: 50 })));
  assert.equal(edit.parsePostEditModerationPage(adminPage, moderationQuery({ pageSize: 51 })), null);
});

test('decoders reject accessors, serialization hooks, symbols, prototypes, cycles and sparse input', () => {
  const command = saveCommand();
  let getterCalls = 0;
  const accessor = copy(command);
  Object.defineProperty(accessor, 'body', {
    enumerable: true,
    get() {
      getterCalls += 1;
      throw new Error('getter must not run');
    },
  });
  assert.equal(edit.parseSavePostRevisionCommand(accessor), null);

  const nestedAccessor = copy(command);
  Object.defineProperty(nestedAccessor.cover, 'title', {
    enumerable: true,
    get() {
      getterCalls += 1;
      throw new Error('nested getter must not run');
    },
  });
  assert.equal(edit.parseSavePostRevisionCommand(nestedAccessor), null);

  const contextAccessor = { authorId: 'u1', postId: 'post-replacement' };
  Object.defineProperty(contextAccessor, 'authorId', {
    enumerable: true,
    get() {
      getterCalls += 1;
      return 'u1';
    },
  });
  assert.equal(edit.parseOwnPostRevisionView(
    replacementView({ state: 'not_submitted' }),
    contextAccessor,
  ), null);
  assert.equal(getterCalls, 0);

  let ownHookCalls = 0;
  const ownHook = { ...command, toJSON() { ownHookCalls += 1; return command; } };
  assert.equal(edit.parseSavePostRevisionCommand(ownHook), null);
  assert.equal(ownHookCalls, 0);

  const originalObjectHook = Object.getOwnPropertyDescriptor(Object.prototype, 'toJSON');
  const originalArrayHook = Object.getOwnPropertyDescriptor(Array.prototype, 'toJSON');
  let prototypeHookCalls = 0;
  try {
    Object.defineProperty(Object.prototype, 'toJSON', {
      configurable: true,
      value() { prototypeHookCalls += 1; return command; },
    });
    Object.defineProperty(Array.prototype, 'toJSON', {
      configurable: true,
      value() { prototypeHookCalls += 1; return []; },
    });
    assert.equal(edit.parseSavePostRevisionCommand(command), null);
    assert.equal(edit.parseOwnPostRevisionView(
      replacementView({ state: 'not_submitted' }),
      { authorId: 'u1', postId: 'post-replacement' },
    ), null);
  } finally {
    if (originalObjectHook) Object.defineProperty(Object.prototype, 'toJSON', originalObjectHook);
    else delete Object.prototype.toJSON;
    if (originalArrayHook) Object.defineProperty(Array.prototype, 'toJSON', originalArrayHook);
    else delete Array.prototype.toJSON;
  }
  assert.equal(prototypeHookCalls, 0);

  const symbol = copy(command);
  symbol[Symbol('secret')] = true;
  assert.equal(edit.parseSavePostRevisionCommand(symbol), null);
  assert.equal(edit.parseSavePostRevisionCommand(Object.assign(Object.create({ secret: true }), command)), null);
  const cycle = copy(command);
  cycle.cover.cycle = cycle;
  assert.equal(edit.parseSavePostRevisionCommand(cycle), null);

  const sparse = {
    contractVersion: V2,
    schemaVersion: SCHEMA,
    authorId: 'u1',
    items: new Array(2),
    nextCursor: null,
    snapshotAt: T4,
  };
  sparse.items[1] = { kind: 'initial', post: ownInitial() };
  assert.equal(edit.parsePostEditOwnPage(sparse, { authorId: 'u1', limit: 2 }), null);
  assert.equal(edit.parseSavePostRevisionCommand({ ...command, body: undefined }), null);
  assert.equal(edit.parseOwnPostRevisionView(
    replacementView({ state: 'not_submitted' }),
    { authorId: undefined, postId: 'post-replacement' },
  ), null);
});

test('successful decodes are detached and accept only plain null-prototype JSON records', () => {
  const command = saveCommand();
  const decodedCommand = edit.parseSavePostRevisionCommand(command);
  decodedCommand.cover.title = 'Changed';
  assert.equal(command.cover.title, 'Working cover');

  const view = replacementView({ state: 'not_submitted' });
  const decodedView = edit.parseOwnPostRevisionView(
    view,
    { authorId: 'u1', postId: 'post-replacement' },
  );
  decodedView.current.cover.title = 'Changed';
  decodedView.public.submittedPolicy.performancePolicyRevision = 99;
  assert.equal(view.current.cover.title, 'Working cover');
  assert.equal(view.public.submittedPolicy.performancePolicyRevision, 2);

  const receipt = authorReceipt(initialView(), saveCommand({ intent: 'submit_for_review' }));
  const decodedReceipt = edit.parsePostRevisionWriteReceipt(
    receipt,
    { previous: initialView(), command: saveCommand({ intent: 'submit_for_review' }), operationId: 'op-revise' },
  );
  decodedReceipt.post.public.cover.title = 'Changed';
  assert.equal(receipt.post.public.cover.title, 'Initial cover');

  const nullPrototypeCommand = Object.assign(Object.create(null), saveCommand());
  assert.deepEqual(edit.parseSavePostRevisionCommand(nullPrototypeCommand), saveCommand());
  const nullPrototypeView = Object.assign(
    Object.create(null),
    replacementView({ state: 'not_submitted' }),
  );
  assert.ok(edit.parseOwnPostRevisionView(
    nullPrototypeView,
    { authorId: 'u1', postId: 'post-replacement' },
  ));
});
