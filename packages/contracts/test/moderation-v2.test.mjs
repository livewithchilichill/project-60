import assert from 'node:assert/strict';
import { test } from 'node:test';
import * as v1 from '@lwcc/contracts';
import { COMMUNITY_ENDPOINTS, parseModerationItem, parseModerationList } from '@lwcc/contracts/v2';

const at = '2026-10-13T01:00:00.000Z';
const later = '2026-10-13T02:00:00.000Z';
const pre = { mode: 'pre_moderation', source: 'global', performancePolicyRevision: 1, globalModerationRevision: 1 };
const pending = {
  id: 'post1', kind: 'post', performanceId: 'p1', authorId: 'u1', body: 'body', revision: 1,
  submittedAt: at, status: 'pending_review', reviewState: 'pending_review', stateRevision: 1,
  publicRevision: null, publicationBasis: null, publishedAt: null, submittedPolicy: pre,
};
const publicPending = {
  ...pending, status: 'published', publicRevision: 1, publicationBasis: 'post_moderation_policy',
  publishedAt: at, submittedPolicy: { ...pre, mode: 'post_moderation' },
};
const approved = { ...publicPending, reviewState: 'approved', stateRevision: 2 };
const rejected = { ...pending, status: 'rejected', reviewState: 'rejected', stateRevision: 2 };
const hidden = { ...approved, status: 'hidden', publicRevision: null, publicationBasis: null, stateRevision: 3 };
const query = { page: 1, pageSize: 20, kind: null, status: null, reviewState: null, sort: 'submittedAt', order: 'desc' };
const page = { data: [pending], total: 1 };

test('moderation parsers are additive v2 exports and leave default v1 unchanged', () => {
  assert.equal(v1.COMMUNITY_CONTRACT_VERSION, 'lwcc.community.v1');
  assert.equal(v1.parseModerationItem, undefined);
  assert.equal(v1.parseModerationList, undefined);
  assert.equal(COMMUNITY_ENDPOINTS.adminModerationItem, '/api/admin/posts/:postId/moderation');
});

test('moderation items accept complete pre/post pending, approved, rejected and hidden states', () => {
  for (const item of [pending, publicPending, approved, rejected, hidden,
    { ...approved, publicationBasis: 'human_approved', submittedPolicy: pre },
    { ...pending, publishedAt: at, submittedAt: later }]) {
    assert.deepEqual(parseModerationItem(item), item);
  }
});

test('moderation items reject drafts, deleted content and inconsistent publication state', () => {
  for (const patch of [
    { status: 'draft', reviewState: 'not_submitted', submittedPolicy: null },
    { status: 'deleted' }, { reviewState: 'not_submitted' }, { publicRevision: 1 },
    { status: 'published' }, { submittedPolicy: { ...pre, mode: 'post_moderation' } },
  ]) assert.equal(parseModerationItem({ ...pending, ...patch }), null);
  assert.equal(parseModerationItem({ ...publicPending, publicRevision: 2 }), null);
  assert.equal(parseModerationItem({ ...hidden, publishedAt: null }), null);
});

test('moderation items reject missing historical metadata without fabricating it', () => {
  for (const patch of [{ submittedPolicy: null }, { submittedAt: null }, { submittedAt: undefined }]) {
    assert.equal(parseModerationItem({ ...pending, ...patch }), null);
  }
  for (const field of Object.keys(pending)) {
    const value = structuredClone(pending); delete value[field];
    assert.equal(parseModerationItem(value), null);
  }
});

test('moderation items reject unknown, symbol and non-plain fields', () => {
  for (const value of [null, [], { ...pending, cover: null }, { ...pending, role: 'admin' },
    { ...pending, [Symbol('private')]: 1 }, Object.assign(Object.create({}), pending)]) {
    assert.equal(parseModerationItem(value), null);
  }
  assert.ok(parseModerationItem(Object.assign(Object.create(null), pending)));
});

test('moderation identifiers, kind and revisions are strict', () => {
  for (const field of ['id', 'performanceId', 'authorId']) {
    for (const value of ['', 'bad.id', 'a'.repeat(129), 1]) {
      assert.equal(parseModerationItem({ ...pending, [field]: value }), null);
    }
  }
  assert.equal(parseModerationItem({ ...pending, kind: 'comment' }), null);
  for (const field of ['revision', 'stateRevision']) {
    for (const value of [0, -1, 1.5, '1', NaN, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
      assert.equal(parseModerationItem({ ...pending, [field]: value }), null);
    }
  }
});

test('moderation text enforces NFC, codepoint limits and well-formed Unicode', () => {
  for (const body of ['', '\u{1F31B}'.repeat(5000), '\u00e9']) assert.ok(parseModerationItem({ ...pending, body }));
  for (const body of ['e\u0301', '\ud800', '\udfff', 'x\u0000', 'x\u007f', '\u{1F31B}'.repeat(5001)]) {
    assert.equal(parseModerationItem({ ...pending, body }), null);
  }
});

test('moderation timestamps require exact real UTC dates', () => {
  for (const submittedAt of ['2026-02-30T00:00:00.000Z', '2026-10-13T01:00:00Z',
    '2026-10-13T09:00:00.000+08:00', '', 1]) assert.equal(parseModerationItem({ ...pending, submittedAt }), null);
});

test('moderation decoding deeply isolates item and list state', () => {
  const item = parseModerationItem(pending); item.submittedPolicy.mode = 'post_moderation';
  assert.equal(pending.submittedPolicy.mode, 'pre_moderation');
  const list = parseModerationList(page, query); list.data[0].submittedPolicy.performancePolicyRevision = 99;
  assert.equal(pending.submittedPolicy.performancePolicyRevision, 1);
  assert.deepEqual(parseModerationList(page, query), page);
});

test('moderation list rejects unknown wrappers and malformed totals', () => {
  for (const value of [null, [], { ...page, contractVersion: 'lwcc.community.v2' },
    { ...page, [Symbol('private')]: 1 }, { data: page.data }, { total: 1 },
    Object.assign(Object.create({}), page), { ...page, data: null }]) {
    assert.equal(parseModerationList(value, query), null);
  }
  for (const total of [-1, 1.5, '1', Infinity, NaN, Number.MAX_SAFE_INTEGER + 1]) {
    assert.equal(parseModerationList({ ...page, total }, query), null);
  }
});

test('moderation list validates the exact correlated query and its bounds', () => {
  for (const patch of [
    { page: 0 }, { page: 10001 }, { page: '1' }, { pageSize: 0 }, { pageSize: 51 },
    { kind: 'comment' }, { status: 'draft' }, { reviewState: 'not_submitted' },
    { sort: 'publishedAt' }, { order: 'DESC' }, { extra: 1 },
  ]) assert.equal(parseModerationList(page, { ...query, ...patch }), null);
  for (const field of Object.keys(query)) {
    const value = structuredClone(query); delete value[field];
    assert.equal(parseModerationList(page, value), null);
  }
  assert.equal(parseModerationList(page, undefined), null);
  assert.equal(parseModerationList(page, null), null);
});

test('moderation pages enforce exact page length including empty and out-of-range pages', () => {
  assert.deepEqual(parseModerationList({ data: [], total: 0 }, query), { data: [], total: 0 });
  assert.ok(parseModerationList(page, { ...query, pageSize: 1 }));
  assert.ok(parseModerationList({ data: [pending], total: 3 }, { ...query, page: 2, pageSize: 2 }));
  assert.ok(parseModerationList({ data: [], total: 3 }, { ...query, page: 3, pageSize: 2 }));
  assert.ok(parseModerationList({ data: [], total: 1 }, { ...query, page: 10000, pageSize: 50 }));
  for (const value of [{ ...page, total: 0 }, { ...page, total: 2 }, { data: [], total: 1 }]) {
    assert.equal(parseModerationList(value, query), null);
  }
  assert.equal(parseModerationList(page, { ...query, page: 2 }), null);
});

test('moderation list binds status and review filters without inferring scope', () => {
  assert.ok(parseModerationList(page, { ...query, kind: 'post', status: 'pending_review', reviewState: 'pending_review' }));
  assert.equal(parseModerationList(page, { ...query, status: 'published' }), null);
  assert.equal(parseModerationList(page, { ...query, reviewState: 'approved' }), null);
  assert.ok(parseModerationList({ data: [publicPending], total: 1 }, { ...query, status: 'published', reviewState: 'pending_review' }));
  assert.ok(parseModerationList({ data: [hidden], total: 1 }, { ...query, status: 'hidden', reviewState: 'approved' }));
  assert.equal(parseModerationList({ data: [{ ...pending, submittedPolicy: null }], total: 1 }, query), null);
});

test('moderation submittedAt ordering uses stable ID ties in both directions', () => {
  const high = { ...pending, id: 'post2' };
  const newest = { ...pending, id: 'post3', submittedAt: later };
  assert.ok(parseModerationList({ data: [newest, high, pending], total: 3 }, query));
  assert.ok(parseModerationList({ data: [pending, high, newest], total: 3 }, { ...query, order: 'asc' }));
  for (const data of [[pending, high], [high, newest], [pending, pending]]) {
    assert.equal(parseModerationList({ data, total: 2 }, query), null);
  }
});

test('moderation ID sort follows the query regardless of submission time', () => {
  const high = { ...pending, id: 'post2', submittedAt: later };
  assert.ok(parseModerationList({ data: [high, pending], total: 2 }, { ...query, sort: 'id' }));
  assert.ok(parseModerationList({ data: [pending, high], total: 2 }, { ...query, sort: 'id', order: 'asc' }));
  assert.equal(parseModerationList({ data: [pending, high], total: 2 }, { ...query, sort: 'id' }), null);
});
