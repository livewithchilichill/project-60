import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from '../src/moderation-operation-v2.ts';
import { parseE6OperationStatus } from '../src/admin-control-v2.ts';

const version = 'lwcc.community.v2';
const stamp = '2026-10-23T00:00:00.000Z';
const command = () => ({ batchId: 'batch-1', commandDigest: 'a'.repeat(64), items: [
  { itemId: 'item-1', postId: 'post-1', action: 'posts:flag', input: {
    targetContentRevision: 2, expectedStateRevision: 3, reason: 'Review', reasonCode: 'other',
  } },
  { itemId: 'item-2', postId: 'post-2', action: 'posts:reject', input: {
    targetContentRevision: 4, expectedStateRevision: 8, reason: 'Review', authorFeedback: 'Please revise',
  } },
] });
const flag = () => ({ contractVersion: version, operationId: 'child-1', outcome: 'applied', appliedAt: stamp,
  replayed: false, action: 'posts:flag', postId: 'post-1', flagId: 'flag-1', contentRevision: 2,
  stateRevision: 4, status: 'pending_review' });
const error = code => ({ code, message: 'Controlled error', requestId: 'request-1' });
const receipt = () => ({ contractVersion: version, operationId: 'parent-1', batchId: 'batch-1', commandDigest: 'a'.repeat(64), results: [
  { itemId: 'item-1', postId: 'post-1', outcome: 'applied', receipt: flag() },
  { itemId: 'item-2', postId: 'post-2', outcome: 'failed', error: error('conflict') },
] });
const running = () => ({ contractVersion: version, operationId: 'parent-1', action: 'moderation:batch',
  batchId: 'batch-1', commandDigest: 'a'.repeat(64), state: 'running', receipt: null, updatedAt: stamp });
const completed = () => ({ ...running(), state: 'completed', receipt: receipt() });
const single = () => ({ operationId: 'child-1', action: 'posts:flag', state: 'applied', receipt: flag(), updatedAt: stamp });
const expected = () => ({ action: 'posts:flag', targetId: 'post-1', command: command().items[0].input });

test('dedicated package entry preserves C1 and E6 exports and semantics', async () => {
  assert.equal((await import('@lwcc/contracts/moderation-operation-v2')).parseBatchOperationStatus, c.parseBatchOperationStatus);
  for (const entry of ['@lwcc/contracts', '@lwcc/contracts/v2', '@lwcc/contracts/admin-control-v2']) {
    assert.equal('parseBatchOperationStatus' in await import(entry), false);
  }
  assert.equal(parseE6OperationStatus(single(), { action: 'posts:flag', targetId: 'post-1' }), null);
  assert.ok(Object.isFrozen(c.MODERATION_OPERATION_ENDPOINTS));
});
for (const action of [...c.SINGLE_MODERATION_ACTIONS, 'moderation:batch']) {
  test(`lookup accepts only action and nonempty target: ${action}`, () => {
    assert.deepEqual(c.decodeModerationOperationLookupParameters(new URLSearchParams({ action, targetId: 'target-1' })), { action, targetId: 'target-1' });
  });
}
for (const query of ['', 'action=posts:flag', 'action=posts:flag&targetId=', 'action=users:ban&targetId=x',
  'action=moderation:batch&batchId=x', 'action=posts:flag&targetId=x&key=secret',
  'action=posts:flag&targetId=x&targetId=x', 'action=posts:flag&action=posts:flag&targetId=x',
  'action=posts:flag&targetId=../post', 'action=posts:flag&targetId=x&__proto__=x']) {
  test(`lookup rejects ${query || 'missing values'}`, () => assert.equal(c.decodeModerationOperationLookupParameters(new URLSearchParams(query)), null));
}
test('single operation binds action, target, operation and both revisions', () => {
  assert.ok(c.parseSingleModerationOperationStatus(single(), expected()));
  assert.ok(c.parseSingleModerationOperationStatus(single(), { ...expected(), operationId: 'child-1' }));
  for (const patch of [{ action: 'posts:approve' }, { targetId: 'post-2' }, { operationId: 'child-2' },
    { operationId: undefined }, { command: { ...expected().command, targetContentRevision: 1 } },
    { command: { ...expected().command, expectedStateRevision: 1 } }, { cookie: 'secret' }]) {
    assert.equal(c.parseSingleModerationOperationStatus(single(), { ...expected(), ...patch }), null);
  }
  for (const patch of [{ operationId: 'other' }, { state: 'completed' }, { action: 'posts:reject' },
    { updatedAt: '2026-10-22T00:00:00.000Z' }, { updatedAt: '2026-02-30T00:00:00.000Z' }, { token: 'secret' }]) {
    assert.equal(c.parseSingleModerationOperationStatus({ ...single(), ...patch }, expected()), null);
  }
});
test('single operation accepts approve/reject/hide receipts through existing C1 validation', () => {
  const base = { targetContentRevision: 2, expectedStateRevision: 3, reason: 'Review' };
  const policy = { mode: 'pre_moderation', source: 'global', performancePolicyRevision: 1, globalModerationRevision: 1 };
  const state = { contentRevision: 2, stateRevision: 4, publicRevision: null, publicationBasis: null,
    publishedAt: null, submittedPolicy: policy, reviewState: 'rejected', status: 'rejected' };
  for (const action of ['posts:approve', 'posts:reject', 'posts:hide']) {
    const r = { ...flag(), ...state, action }; delete r.flagId;
    const input = { ...base };
    if (action === 'posts:approve') {
      Object.assign(input, { expectedPolicyRevision: 1, expectedGlobalModerationRevision: 1 });
      Object.assign(r, { status: 'published', reviewState: 'approved', publicRevision: 2, publicationBasis: 'human_approved', publishedAt: stamp });
    } else if (action === 'posts:reject') input.authorFeedback = 'Please revise';
    else Object.assign(r, { status: 'hidden', reviewState: 'approved', publishedAt: stamp });
    assert.ok(c.parseSingleModerationOperationStatus({ ...single(), action, receipt: r }, { action, targetId: 'post-1', command: input }), action);
  }
});
test('running is receipt-free; completed retains full mixed outcome receipt', () => {
  assert.deepEqual(c.parseBatchOperationStatus(running(), command()), running());
  assert.deepEqual(c.parseBatchOperationStatus(completed(), command(), 'parent-1'), completed());
  assert.equal(c.parseBatchOperationStatus({ ...running(), receipt: receipt() }, command()), null);
  assert.equal(c.parseBatchOperationStatus({ ...completed(), receipt: null }, command()), null);
  assert.equal(c.parseBatchOperationStatus({ ...running(), results: [] }, command()), null);
});
for (const patch of [{ batchId: 'other' }, { commandDigest: 'b'.repeat(64) }, { action: 'posts:flag' },
  { contractVersion: 'lwcc.community.v1' }, { state: 'sync_pending' }, { operationId: '' },
  { updatedAt: '2026-02-30T00:00:00.000Z' }, { updatedAt: stamp.replace('.000', '') }, { csrfToken: 'secret' }]) {
  test(`batch status rejects envelope mismatch ${JSON.stringify(patch)}`, () => assert.equal(c.parseBatchOperationStatus({ ...running(), ...patch }, command()), null));
}
test('batch receipt binds manifest order, target, action and revisions', () => {
  const changes = [r => r.results.reverse(), r => r.results.pop(), r => r.results.push(r.results[0]),
    r => { r.results[0].postId = 'other'; }, r => { r.results[0].itemId = 'other'; },
    r => { r.results[0].receipt.contentRevision++; }, r => { r.results[0].receipt.stateRevision++; },
    r => { r.operationId = 'other'; }, r => { r.results[0].receipt.operationId = 'parent-1'; },
    r => { r.results[0].receipt.appliedAt = '2026-10-24T00:00:00.000Z'; }];
  for (const change of changes) {
    const r = receipt(); change(r);
    assert.equal(c.parseBatchOperationStatus({ ...completed(), receipt: r }, command()), null);
  }
  assert.equal(c.parseBatchOperationStatus(running(), command(), 'other'), null);
  assert.equal(c.parseBatchOperationStatus(running(), command(), ''), null);
  assert.equal(c.parseBatchOperationStatus(completed(), { ...command(), items: [...command().items].reverse() }), null);
});
test('terminal suffix cannot invent attempted work after interruption', () => {
  for (const code of ['forbidden', 'identity_changed', 'step_up_required', 'unauthenticated']) {
    const r = receipt(); r.results[0] = { itemId: 'item-1', postId: 'post-1', outcome: 'failed', error: error(code) };
    assert.equal(c.parseBatchOperationStatus({ ...completed(), receipt: r }, command()), null);
    r.results[1].outcome = 'not_attempted';
    assert.ok(c.parseBatchOperationStatus({ ...completed(), receipt: r }, command()));
    r.results[0].outcome = 'not_attempted';
    assert.ok(c.parseBatchOperationStatus({ ...completed(), receipt: r }, command()));
  }
});
test('batch accepts maximum 20, rejects 21, duplicate target/item and hide', () => {
  const many = count => ({ ...command(), items: Array.from({ length: count }, (_, i) => ({ ...command().items[0], itemId: `item-${i}`, postId: `post-${i}` })) });
  assert.ok(c.parseBatchOperationStatus(running(), many(20)));
  for (const invalid of [many(0), many(21), { ...command(), items: [command().items[0], command().items[0]] },
    { ...command(), items: [{ ...command().items[0], action: 'posts:hide' }] }, { ...command(), commandDigest: 'A'.repeat(64) }]) {
    assert.equal(c.parseBatchOperationStatus(running(), invalid), null);
  }
});
test('HTTP decoder binds 200 to final C1 receipt and 202 to running only', () => {
  assert.deepEqual(c.parseBatchModerationPostResponse(200, receipt(), command()), { status: 200, body: receipt() });
  assert.deepEqual(c.parseBatchModerationPostResponse(202, running(), command()), { status: 202, body: running() });
  for (const [status, body] of [[201, receipt()], [200, completed()], [200, running()], [202, completed()], [202, receipt()], [503, receipt()]]) {
    assert.equal(c.parseBatchModerationPostResponse(status, body, command()), null);
  }
  assert.equal(c.parseBatchModerationPostResponse(200, receipt(), command(), 'other'), null);
});
test('decoders return detached data and accept null-prototype JSON records', () => {
  const source = completed(); const decoded = c.parseBatchOperationStatus(source, command());
  decoded.receipt.results[0].receipt.flagId = 'new-flag';
  assert.equal(source.receipt.results[0].receipt.flagId, 'flag-1');
  assert.ok(c.parseBatchOperationStatus(Object.assign(Object.create(null), running()), command()));
  assert.ok(c.parseSingleModerationOperationStatus(single(), Object.assign(Object.create(null), expected())));
});
test('rejects getters, symbols, hidden fields, cycles and non-JSON prototypes without invoking accessors', () => {
  const poison = [value => Object.assign(Object.create({ secret: 1 }), value),
    value => { Object.defineProperty(value, 'secret', { value: 1 }); return value; },
    value => { value[Symbol('secret')] = 1; return value; },
    value => { Object.defineProperty(value, Object.keys(value)[0], { enumerable: true, get() { throw new Error('getter invoked'); } }); return value; }];
  for (const change of poison) {
    assert.equal(c.parseModerationOperationLookup(change({ action: 'posts:flag', targetId: 'post-1' })), null);
    assert.equal(c.parseBatchOperationStatus(change(running()), command()), null);
    assert.equal(c.parseBatchOperationStatus(running(), change(command())), null);
    assert.equal(c.parseSingleModerationOperationStatus(single(), change(expected())), null);
    const r = receipt(); r.results[0].receipt = change(r.results[0].receipt);
    assert.equal(c.parseBatchModerationPostResponse(200, r, command()), null);
  }
  const cyclic = command(); cyclic.items[0].input.reason = cyclic;
  assert.equal(c.parseBatchOperationStatus(running(), cyclic), null);
  const sparse = command(); delete sparse.items[0];
  assert.equal(c.parseBatchOperationStatus(running(), sparse), null);
  const arrayAccessor = command();
  Object.defineProperty(arrayAccessor.items, '0', { enumerable: true, get() { throw new Error('array getter invoked'); } });
  assert.equal(c.parseBatchOperationStatus(running(), arrayAccessor), null);
});
