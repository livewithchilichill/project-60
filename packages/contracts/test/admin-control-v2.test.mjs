import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from '../src/admin-control-v2.ts';

test('additive package entries preserve public v1/v2 separation', async () => {
  const admin = await import('@lwcc/contracts/admin-control-v2');
  const iam = await import('@lwcc/contracts/iam-control-v1');
  const v1 = await import('@lwcc/contracts');
  const v2 = await import('@lwcc/contracts/v2');
  assert.equal(admin.parseAdminUserList, c.parseAdminUserList);
  assert.equal(iam.IAM_CONTROL_WIRE_VERSION, 'lwcc.iam.control.v1');
  for (const publicEntry of [v1, v2]) {
    assert.equal('parseIamControlApplyRequest' in publicEntry, false);
    assert.equal('IAM_CONTROL_ENDPOINTS' in publicEntry, false);
    assert.equal('parseAdminUserList' in publicEntry, false);
  }
});
const version = 'lwcc.community.v2';
const stamp = '2026-10-15T12:00:00.000Z';
const readAt = { iam: stamp, authorization: stamp };
const userQuery = () => c.decodeAdminUserQueryParameters(new URLSearchParams());
const auditQuery = () => c.decodeAdminAuditQueryParameters(new URLSearchParams());
const control = () => ({ userControlRevision: 0, effectiveAccess: 'active', syncState: 'none', operationId: null, requestedRole: null });
const user = (id = 'user-1') => ({ id, displayName: 'Test User', role: 'user', status: 'active',
  iamRevision: 1, createdAt: stamp, updatedAt: stamp, control: control() });
const list = (data = [user()]) => ({ contractVersion: version, readAt, data, total: data.length });
const detail = () => ({ ...user(), contractVersion: version, readAt, authzRevision: 2, grants: [], effectiveCapabilities: [] });
const receiptBase = () => ({ contractVersion: version, operationId: 'op-1', outcome: 'applied', appliedAt: stamp, replayed: false });
const roleReceipt = () => ({ ...receiptBase(), action: 'grants:manage', userId: 'user-1', requestedRole: 'volunteer',
  userControlRevision: 1, authzRevision: 2, iamSync: 'pending' });
const policy = () => ({ performanceId: 'event-1', eligibility: 'held_confirmed', newPostsMode: 'open', commentsMode: 'open',
  allowedAttachmentKinds: [], textPostsEnabled: true, moderationMode: 'pre_moderation', moderationModeSource: 'global',
  globalModerationRevision: 1, revision: 1, publicNote: '' });

test('user queries default, normalize only search, and keep canonical strict input', () => {
  assert.deepEqual(userQuery(), { page: 1, pageSize: 20, q: null, role: null, status: null, sort: 'createdAt', order: 'desc' });
  assert.equal(c.decodeAdminUserQueryParameters(new URLSearchParams({ q: ' e\u0301 ' })).q, '\u00e9');
  assert.equal(c.decodeAdminUserQueryParameters(new URLSearchParams({ q: '   ' })).q, null);
  assert.equal(c.parseAdminUserQuery({ ...userQuery(), q: ' e ' }), null);
  assert.equal(c.parseAdminUserQuery({ ...userQuery(), q: 'e\u0301' }), null);
});
for (const query of ['page=01', 'page=0', 'page=10001', 'pageSize=51', 'pageSize=1e1', 'page=1&page=2',
  'role=owner', 'role=', 'status=deleted', 'sort=displayName', 'order=DESC', 'token=secret']) {
  test(`user query rejects ${query}`, () => assert.equal(c.decodeAdminUserQueryParameters(new URLSearchParams(query)), null));
}
test('queries reject oversized Unicode searches and hidden properties', () => {
  assert.equal(c.parseAdminUserQuery({ ...userQuery(), q: 'x'.repeat(101) }), null);
  assert.ok(c.parseAdminUserQuery({ ...userQuery(), q: '\u{1F319}'.repeat(100) }));
  const query = userQuery(); query[Symbol('secret')] = 1;
  assert.equal(c.parseAdminUserQuery(query), null);
  assert.equal(c.parseAdminUserQuery(Object.assign(Object.create({ cookie: 'x' }), userQuery())), null);
  const accessor = userQuery();
  Object.defineProperty(accessor, 'page', { enumerable: true, get() { throw new Error('must not invoke'); } });
  assert.equal(c.parseAdminUserQuery(accessor), null);
});
test('user lists bind page totals, ordering, search, role and snapshot', () => {
  assert.ok(c.parseAdminUserList(list([user('user-2'), user('user-1')]), userQuery()));
  assert.equal(c.parseAdminUserList(list([user('user-1'), user('user-2')]), userQuery()), null);
  assert.equal(c.parseAdminUserList(list([user(), user()]), userQuery()), null);
  assert.equal(c.parseAdminUserList({ ...list(), total: 2 }, userQuery()), null);
  assert.equal(c.parseAdminUserList(list(), { ...userQuery(), role: 'admin' }), null);
  assert.equal(c.parseAdminUserList(list(), { ...userQuery(), q: 'missing' }), null);
  const future = user(); future.updatedAt = '2026-10-16T12:00:00.000Z';
  assert.equal(c.parseAdminUserList(list([future]), userQuery()), null);
  assert.ok(c.parseAdminUserList({ ...list([]), total: 1 }, { ...userQuery(), page: 2 }));
});
test('user control exposes actual legacy bootstrap without inventing an operation', () => {
  const legacy = user(); legacy.control = { ...control(), userControlRevision: 1, effectiveAccess: 'denied',
    syncState: 'sync_pending', requestedRole: 'admin' };
  assert.ok(c.parseAdminUserItem(legacy));
  legacy.control.requestedRole = null;
  assert.equal(c.parseAdminUserItem(legacy), null);
  assert.ok(c.parseAdminUserItem({ ...user(), control: { ...control(), userControlRevision: 8 } }));
});
for (const patch of [
  { syncState: 'sync_pending', userControlRevision: 1, operationId: 'op-1' },
  { syncState: 'sync_failed', userControlRevision: 1, operationId: 'op-1' },
  { syncState: 'none', requestedRole: 'admin' },
  { userControlRevision: -1 }, { userControlRevision: Number.MAX_SAFE_INTEGER + 1 },
]) {
  test(`user control rejects contradictory state ${JSON.stringify(patch)}`, () => {
    assert.equal(c.parseAdminUserItem({ ...user(), control: { ...control(), ...patch } }), null);
  });
}
test('user projections reject secrets, bad timestamps, and suspended active access', () => {
  for (const key of ['cookie', 'passwordHash', 'oauthToken', 'csrfToken', 'email', 'username']) {
    assert.equal(c.parseAdminUserItem({ ...user(), [key]: 'private' }), null);
  }
  assert.equal(c.parseAdminUserItem({ ...user(), status: 'suspended' }), null);
  assert.equal(c.parseAdminUserItem({ ...user(), createdAt: '2026-02-30T00:00:00.000Z' }), null);
  assert.equal(c.parseAdminUserItem({ ...user(), displayName: 'x'.repeat(65) }), null);
});
test('detail binds target, stored grants, effective capability set and role ceiling', () => {
  assert.ok(c.parseAdminUserDetail(detail(), 'user-1'));
  assert.equal(c.parseAdminUserDetail(detail(), 'user-2'), null);
  const valid = { ...detail(), role: 'volunteer', grants: [{ capability: 'content:review', performanceIds: ['event-1'] }],
    effectiveCapabilities: ['content:review'] };
  assert.ok(c.parseAdminUserDetail(valid, 'user-1'));
  assert.equal(c.parseAdminUserDetail({ ...valid, effectiveCapabilities: [] }, 'user-1'), null);
  assert.equal(c.parseAdminUserDetail({ ...valid, role: 'user' }, 'user-1'), null);
  assert.equal(c.parseAdminUserDetail({ ...valid, grants: [{ capability: 'users:suspend', performanceIds: null }] }, 'user-1'), null);
  assert.equal(c.parseAdminUserDetail({ ...valid, grants: [...valid.grants, ...valid.grants] }, 'user-1'), null);
  const denied = { ...valid, control: { ...control(), effectiveAccess: 'denied' }, effectiveCapabilities: [] };
  assert.ok(c.parseAdminUserDetail(denied, 'user-1'));
  assert.equal(c.parseAdminUserDetail({ ...denied, effectiveCapabilities: ['content:review'] }, 'user-1'), null);
});
test('decoders return detached projections', () => {
  const source = list(); const parsed = c.parseAdminUserList(source, userQuery());
  parsed.data[0].control.effectiveAccess = 'denied';
  assert.equal(source.data[0].control.effectiveAccess, 'active');
});
test('global and per-performance policies retain source and override truth', () => {
  assert.ok(c.parseAdminGlobalModerationPolicy({ contractVersion: version, moderationMode: 'pre_moderation', revision: 1 }));
  assert.equal(c.parseAdminGlobalModerationPolicy({ contractVersion: version, moderationMode: null, revision: 1 }), null);
  const input = { contractVersion: version, policy: policy(), moderationModeOverride: null };
  assert.ok(c.parseAdminPerformanceModerationPolicy(input, 'event-1'));
  assert.equal(c.parseAdminPerformanceModerationPolicy(input, 'event-2'), null);
  assert.equal(c.parseAdminPerformanceModerationPolicy({ ...input, moderationModeOverride: 'pre_moderation' }, 'event-1'), null);
  const override = { ...input, policy: { ...policy(), moderationModeSource: 'performance' }, moderationModeOverride: 'pre_moderation' };
  assert.ok(c.parseAdminPerformanceModerationPolicy(override, 'event-1'));
  assert.equal(c.parseAdminPerformanceModerationPolicy({ ...override, moderationModeOverride: 'post_moderation' }, 'event-1'), null);
});
test('audit queries and items bind action to target kind, stable order and snapshot', () => {
  assert.ok(auditQuery());
  for (const q of ['page=1&page=2', 'cookie=x', 'targetId=event-1', 'targetKind=system&targetId=x',
    'action=users:ban&targetKind=post', 'action=moderation:batch']) {
    assert.equal(c.decodeAdminAuditQueryParameters(new URLSearchParams(q)), null, q);
  }
  const item = { operationId: 'op-1', actorId: 'admin-1', action: 'users:ban', target: { kind: 'user', id: 'user-1' },
    reason: '  Original reason  ', appliedAt: stamp };
  const input = { contractVersion: version, data: [item], total: 1, snapshotAt: stamp };
  assert.ok(c.parseAdminAuditList(input, auditQuery()));
  assert.equal(c.parseAdminAuditList({ ...input, data: [{ ...item, target: { kind: 'post', id: 'user-1' } }] }, auditQuery()), null);
  assert.equal(c.parseAdminAuditList(input, { ...auditQuery(), actorId: 'other' }), null);
  assert.equal(c.parseAdminAuditList({ ...input, data: [item, item], total: 2 }, auditQuery()), null);
  assert.equal(c.parseAdminAuditList({ ...input, snapshotAt: '2026-10-14T12:00:00.000Z' }, auditQuery()), null);
});
test('role and policy receipts reject unexpected authority and wrong target', () => {
  assert.ok(c.parseUserRoleReceipt(roleReceipt()));
  assert.equal(c.parseUserRoleReceipt({ ...roleReceipt(), cookie: 'private' }), null);
  assert.equal(c.parseUserRoleReceipt({ ...roleReceipt(), requestedRole: 'owner' }), null);
  const policyReceipt = { ...receiptBase(), action: 'moderation:configure', target: { kind: 'global' }, revision: 1 };
  assert.ok(c.parseModerationPolicyReceipt(policyReceipt));
  assert.equal(c.parseModerationPolicyReceipt({ ...policyReceipt, target: { kind: 'performance', id: 'event-1' } }), null);
  assert.equal(c.parseModerationPolicyReceipt({ ...policyReceipt, target: { kind: 'system' } }), null);
  const performance = { ...policyReceipt, action: 'performance:manage', target: { kind: 'performance', performanceId: 'event-1' } };
  assert.ok(c.parseModerationPolicyReceipt(performance));
  assert.equal(c.parseModerationPolicyReceipt({ ...performance, target: { kind: 'performance', id: 'event-1' } }), null);
});
test('operation lookup keeps keys in headers and validates global target omission', () => {
  assert.deepEqual(c.decodeAdminOperationLookupParameters(new URLSearchParams('action=moderation:configure')), { action: 'moderation:configure', targetId: null });
  for (const query of ['action=users:ban', 'action=moderation:configure&targetId=x',
    'action=users:ban&targetId=x&key=secret', 'action=users:ban&action=users:ban&targetId=x']) {
    assert.equal(c.decodeAdminOperationLookupParameters(new URLSearchParams(query)), null);
  }
});
test('operation progress can complete while original accepted receipt stays pending', () => {
  const expected = { action: 'grants:manage', targetId: 'user-1', operationId: 'op-1' };
  const status = { operationId: 'op-1', action: expected.action, state: 'completed', receipt: roleReceipt(), updatedAt: stamp };
  assert.ok(c.parseE6OperationStatus(status, expected));
  for (const state of ['sync_pending', 'sync_failed']) assert.ok(c.parseE6OperationStatus({ ...status, state }, expected));
  assert.equal(c.parseE6OperationStatus({ ...status, state: 'applied' }, expected), null);
  assert.equal(c.parseE6OperationStatus(status, { ...expected, operationId: 'op-2' }), null);
  assert.equal(c.parseE6OperationStatus(status, { ...expected, targetId: 'other' }), null);
  assert.equal(c.parseE6OperationStatus({ ...status, receipt: { ...roleReceipt(), operationId: 'op-2' } }, expected), null);
  assert.equal(c.parseE6OperationStatus({ ...status, state: 'sync_pending', receipt: { ...roleReceipt(), iamSync: 'confirmed' } }, expected), null);
});
test('operation decoder accepts synchronous policy and grants, rejects invented sync', () => {
  const r = { ...receiptBase(), action: 'moderation:configure', target: { kind: 'global' }, revision: 1 };
  const status = { operationId: r.operationId, action: r.action, state: 'applied', receipt: r, updatedAt: stamp };
  assert.ok(c.parseE6OperationStatus(status, { action: r.action, targetId: null }));
  assert.equal(c.parseE6OperationStatus({ ...status, state: 'completed' }, { action: r.action, targetId: null }), null);
  assert.equal(c.parseE6OperationStatus({ ...status, updatedAt: '2026-10-14T12:00:00.000Z' }, { action: r.action, targetId: null }), null);
});

test('policy operation binds the C1 performanceId and rejects invalid expected context', () => {
  const receipt = { ...receiptBase(), action: 'performance:manage', target: { kind: 'performance', performanceId: 'event-1' }, revision: 1 };
  const status = { operationId: receipt.operationId, action: receipt.action, state: 'applied', receipt, updatedAt: stamp };
  assert.ok(c.parseE6OperationStatus(status, { action: receipt.action, targetId: 'event-1' }));
  assert.equal(c.parseE6OperationStatus(status, { action: receipt.action, targetId: 'event-2' }), null);
  assert.equal(c.parseE6OperationStatus(status, null), null);
  assert.equal(c.parseE6OperationStatus(status, undefined), null);
});
