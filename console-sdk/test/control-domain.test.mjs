import test from 'node:test';
import assert from 'node:assert/strict';
import { COMMUNITY_CONTRACT_VERSION as version, ROLE_CAPABILITY_CEILINGS } from '@lwcc/contracts/v2';
import { consoleHost } from '../src/host.ts';
import { canControl, parseControlInput, controlEndpoint, controlResource,
  confirmControlReceipt, confirmControlOperation } from '../src/control-domain.ts';

const AdminApiError = consoleHost().AdminApiError;

const stamp = '2026-10-23T00:00:00.000Z';
const identity = {
  user: { id: 'admin-1', displayName: 'Admin' }, sessionPublicId: 'session-1', role: 'admin', iamRevision: 2,
  capabilities: [...ROLE_CAPABILITY_CEILINGS.admin],
  grants: ROLE_CAPABILITY_CEILINGS.admin.map(capability => ({ capability, performanceIds: null })),
  authzRevision: 3, stepUpExpiresAt: null,
};
const grants = [{ capability: 'content:review', performanceIds: ['show-1', 'show-2'] },
  { capability: 'content:flag', performanceIds: null }];
const commands = {
  'users:ban': { expectedUserControlRevision: 4, reason: 'Evidence checked' },
  'users:unban': { expectedUserControlRevision: 4, reason: 'Evidence checked' },
  'grants:manage': { expectedIamRevision: 2, expectedUserControlRevision: 4, expectedAuthzRevision: 3,
    role: 'volunteer', reason: 'Evidence checked' },
  'grants:replace': { expectedIamRevision: 2, expectedUserControlRevision: 4, expectedAuthzRevision: 3,
    grants, reason: 'Evidence checked' },
};
const input = action => ({ action, targetId: 'user-1', command: structuredClone(commands[action]) });
function receipt(action) {
  const base = { contractVersion: version, operationId: 'operation-1', outcome: 'applied', appliedAt: stamp,
    replayed: false, action };
  if (action === 'performance:manage' || action === 'moderation:configure') return { ...base,
    target: action === 'performance:manage' ? { kind: 'performance', performanceId: 'show-1' } : { kind: 'global' }, revision: 5 };
  const user = { ...base, userId: 'user-1', userControlRevision: 5, authzRevision: 91 };
  if (action === 'grants:manage') return { ...user, requestedRole: 'volunteer', iamSync: 'pending' };
  if (action === 'grants:replace') return { ...user, iamRevision: 2, grants: structuredClone(grants) };
  return { ...user, effectiveAccess: 'denied', iamSync: 'pending' };
}
const error = (code, status) => value => {
  assert.ok(value instanceof AdminApiError);
  assert.equal(value.code, code); assert.equal(value.statusCode, status);
  assert.equal(value.requestId, null); assert.equal(value.diagnosticMessage, null);
  assert.doesNotMatch(value.message, /SECRET/);
  return true;
};
const invalidInput = error('validation_failed', 400);
const invalidResponse = error('invalid_response', 502);

for (const action of Object.keys(commands)) {
  test(`${action}: parses the shared command and binds valid original receipt`, () => {
    const source = input(action);
    const parsed = parseControlInput(source, identity);
    assert.deepEqual(parsed, source);
    assert.notEqual(parsed.command, source.command);
    assert.equal(canControl(identity, action, source.targetId), true);
    assert.deepEqual(confirmControlReceipt(receipt(action), source), receipt(action));
    const operation = { operationId: 'operation-1', action, state: 'iamSync' in receipt(action) ? 'completed' : 'applied',
      receipt: receipt(action), updatedAt: stamp };
    assert.deepEqual(confirmControlOperation(operation, source, 'operation-1'), operation);
  });
  test(`${action}: rejects malformed commands and cross-action or cross-target receipts`, () => {
    const source = input(action);
    assert.throws(() => parseControlInput({ ...source, command: { ...source.command, reference: 'SECRET' } }, identity), invalidInput);
    assert.throws(() => parseControlInput({ ...source, command: { ...source.command, reason: '' } }, identity), invalidInput);
    assert.throws(() => confirmControlReceipt({ ...receipt(action), action: 'posts:approve' }, source), invalidResponse);
    assert.throws(() => confirmControlReceipt({ ...receipt(action), password: 'SECRET' }, source), invalidResponse);
    const other = action === 'moderation:configure' ? { ...source, targetId: 'show-1' }
      : { ...source, targetId: 'other-1' };
    assert.throws(() => confirmControlReceipt(receipt(action), other), invalidResponse);
    const revision = 'userControlRevision' in receipt(action) ? 'userControlRevision' : 'revision';
    assert.throws(() => confirmControlReceipt({ ...receipt(action), [revision]: revision === 'revision' ? 3 : 4 }, source), invalidResponse);
    assert.throws(() => confirmControlReceipt({ ...receipt(action), [revision]: 6 }, source), invalidResponse);
  });
}

test('endpoint and E3 resource mapping is fixed for every action', () => {
  const expected = {
    'users:ban': ['/api/admin/users/user-1/ban', 'POST', { kind: 'user', id: 'user-1' }],
    'users:unban': ['/api/admin/users/user-1/unban', 'POST', { kind: 'user', id: 'user-1' }],
    'grants:manage': ['/api/admin/users/user-1/role', 'PUT', { kind: 'user', id: 'user-1' }],
    'grants:replace': ['/api/admin/users/user-1/grants', 'PUT', { kind: 'user', id: 'user-1' }],
  };
  for (const [action, [path, method, resource]] of Object.entries(expected)) {
    assert.deepEqual(controlEndpoint(action, input(action).targetId), { path, method });
    assert.deepEqual(controlResource(action, input(action).targetId), resource);
  }
});

for (const targetId of [null, '', '../user', 'user/ban', 'user%2fban', 'user?x=1', 'user#x', ' user', 'https://x']) {
  test(`rejects endpoint and resource target ${JSON.stringify(targetId)}`, () => {
    assert.throws(() => controlEndpoint('users:ban', targetId), invalidInput);
    assert.throws(() => controlResource('users:ban', targetId), invalidInput);
    assert.equal(canControl(identity, 'users:ban', targetId), false);
  });
}

test('unknown actions and global target substitution fail closed', () => {
  for (const action of ['posts:hide', 'users:delete', '__proto__', null]) {
    assert.throws(() => controlEndpoint(action, 'user-1'), invalidInput);
    assert.throws(() => controlResource(action, 'user-1'), invalidInput);
    assert.equal(canControl(identity, action, 'user-1'), false);
  }
  assert.throws(() => controlEndpoint('moderation:configure', null), invalidInput);
  assert.throws(() => controlEndpoint('performance:manage', 'show-1'), invalidInput);
  assert.equal(canControl(identity, 'moderation:configure', null), false);
  assert.equal(canControl(identity, 'performance:manage', 'show-1'), false);
});

test('only the required capability and exact global grant authorize user/global commands', () => {
  for (const action of Object.keys(commands).filter(value => value !== 'performance:manage')) {
    const capability = action.startsWith('users:') ? 'users:suspend'
      : action.startsWith('grants:') ? 'grants:manage' : 'moderation:configure';
    const scoped = { ...identity, capabilities: [capability], grants: [{ capability, performanceIds: ['user-1', 'show-1'] }] };
    assert.equal(canControl(scoped, action, input(action).targetId), false);
    assert.throws(() => parseControlInput(input(action), scoped), error('forbidden', 403));
    const other = { ...identity, capabilities: ['audit:read'], grants: [{ capability: 'audit:read', performanceIds: null }] };
    assert.equal(canControl(other, action, input(action).targetId), false);
  }
});

test('identity validation rejects volunteer, user, malformed and inconsistent capabilities', () => {
  const volunteer = { ...identity, role: 'volunteer', capabilities: ['content:review'],
    grants: [{ capability: 'content:review', performanceIds: null }] };
  for (const value of [null, {}, volunteer, { ...identity, role: 'user' }, { ...identity, capabilities: [] },
    { ...identity, iamRevision: 0 }, { ...identity, authzRevision: 0 }, { ...identity, csrfToken: 'SECRET' },
    { ...identity, grants: [...identity.grants, identity.grants[0]] }]) {
    for (const action of Object.keys(commands)) assert.equal(canControl(value, action, input(action).targetId), false);
  }
});

test('trusted targetRole constrains replacement grants without inventing target role', () => {
  assert.ok(parseControlInput(input('grants:replace'), identity, 'volunteer'));
  assert.throws(() => parseControlInput(input('grants:replace'), identity, 'user'), invalidInput);
  assert.throws(() => parseControlInput(input('grants:replace'), identity, 'owner'), invalidInput);
  const source = input('grants:replace');
  source.command.grants = [{ capability: 'users:suspend', performanceIds: null }];
  assert.throws(() => parseControlInput(source, identity, 'volunteer'), invalidInput);
  assert.ok(parseControlInput(source, identity, 'admin'));
});

test('replacement grants preserve null versus empty and reject duplicates and role ceiling violations', () => {
  for (const value of [[grants[0], grants[0]], [{ capability: 'content:review', performanceIds: ['show-1', 'show-1'] }],
    [{ capability: 'content:review', performanceIds: ['show/1'] }], [{ capability: 'unknown', performanceIds: null }]]) {
    const source = input('grants:replace'); source.command.grants = value;
    assert.throws(() => parseControlInput(source, identity), invalidInput);
  }
  for (const scope of [null, []]) {
    const source = input('grants:replace'); source.command.grants = [{ capability: 'content:review', performanceIds: scope }];
    assert.deepEqual(parseControlInput(source, identity).command.grants[0].performanceIds, scope);
  }
});

test('receipts bind requested role and grants as sets, including original IAM revision', () => {
  assert.throws(() => confirmControlReceipt({ ...receipt('grants:manage'), requestedRole: 'admin' }, input('grants:manage')), invalidResponse);
  const original = receipt('grants:replace');
  const reordered = { ...original, grants: [...original.grants].reverse().map(grant => ({ ...grant,
    performanceIds: grant.performanceIds && [...grant.performanceIds].reverse() })) };
  assert.ok(confirmControlReceipt(reordered, input('grants:replace')));
  for (const patch of [{ iamRevision: 3 }, { grants: [] }, { grants: [{ ...grants[0], performanceIds: null }, grants[1]] },
    { grants: [{ ...grants[0], performanceIds: [] }, grants[1]] }]) {
    assert.throws(() => confirmControlReceipt({ ...original, ...patch }, input('grants:replace')), invalidResponse);
  }
});

test('operation status binds operation id, immutable receipt, progress and original command', () => {
  const source = input('grants:manage');
  const original = { operationId: 'operation-1', action: source.action, state: 'sync_pending',
    receipt: receipt(source.action), updatedAt: stamp };
  for (const state of ['sync_pending', 'sync_failed', 'completed']) {
    const result = confirmControlOperation({ ...original, state }, source);
    assert.equal(result.receipt.iamSync, 'pending');
  }
  for (const patch of [{ operationId: 'operation-2' }, { action: 'users:ban' }, { state: 'applied' },
    { receipt: { ...original.receipt, requestedRole: 'admin' } },
    { receipt: { ...original.receipt, userControlRevision: 6 } },
    { updatedAt: '2026-10-22T00:00:00.000Z' }, { secret: 'SECRET' }]) {
    assert.throws(() => confirmControlOperation({ ...original, ...patch }, source, 'operation-1'), invalidResponse);
  }
  assert.throws(() => confirmControlOperation(original, source, 'operation-2'), invalidResponse);
  assert.throws(() => confirmControlOperation(original, source, 'bad/id'), invalidResponse);
});

test('parser exceptions are reduced to fixed errors without raw secret diagnostics', () => {
  const hostile = new Proxy({}, { get() { throw Error('SECRET'); }, getPrototypeOf() { throw Error('SECRET'); } });
  assert.equal(canControl(hostile, 'users:ban', 'user-1'), false);
  assert.throws(() => parseControlInput(hostile, identity), invalidInput);
  assert.throws(() => parseControlInput({ ...input('users:ban'), command: hostile }, identity), invalidInput);
  assert.throws(() => confirmControlReceipt(hostile, input('users:ban')), invalidResponse);
  assert.throws(() => confirmControlOperation(hostile, input('users:ban')), invalidResponse);
});

test('command revisions retain zero-based user control and reject unsafe or negative CAS values', () => {
  const source = input('users:ban'); source.command.expectedUserControlRevision = 0;
  assert.equal(parseControlInput(source, identity).command.expectedUserControlRevision, 0);
  assert.equal(confirmControlReceipt({ ...receipt('users:ban'), userControlRevision: 1 }, source).userControlRevision, 1);
  for (const value of [-1, 1.5, Number.MAX_SAFE_INTEGER + 1, '4', null]) {
    assert.throws(() => parseControlInput({ ...source, command: { ...source.command, expectedUserControlRevision: value } }, identity), invalidInput);
  }
  const overflow = { ...source, command: { ...source.command, expectedUserControlRevision: Number.MAX_SAFE_INTEGER } };
  assert.throws(() => confirmControlReceipt({ ...receipt('users:ban'), userControlRevision: Number.MAX_SAFE_INTEGER + 1 }, overflow), invalidResponse);
});

test('parsed command and receipt snapshots are independent of later caller mutation', () => {
  const source = input('grants:replace');
  const prepared = parseControlInput(source, identity);
  source.command.grants[0].performanceIds.push('show-3');
  source.command.reason = 'changed';
  assert.deepEqual(prepared.command, commands['grants:replace']);
  const value = receipt('grants:replace');
  const confirmed = confirmControlReceipt(value, prepared);
  value.grants[0].performanceIds.push('show-3');
  assert.deepEqual(confirmed.grants, grants);
});

test('replayed receipts preserve original revisions and do not assume global authz increments', () => {
  for (const action of ['users:ban', 'users:unban', 'grants:manage', 'grants:replace']) {
    assert.ok(confirmControlReceipt({ ...receipt(action), replayed: true, authzRevision: 900 }, input(action)));
    assert.throws(() => confirmControlReceipt({ ...receipt(action), authzRevision: 0 }, input(action)), invalidResponse);
  }
});

for (const action of ['grants:manage', 'grants:replace']) {
  for (const authzRevision of [1, 10]) {
    for (const entry of ['receipt', 'operation']) {
      test(`A3-R1 U1 ${action} ${entry} rejects authz ${authzRevision} at original CAS 10`, () => {
        const source = input(action); source.command.expectedAuthzRevision = 10;
        const value = { ...receipt(action), authzRevision };
        assert.throws(() => entry === 'receipt' ? confirmControlReceipt(value, source)
          : confirmControlOperation({ operationId: 'operation-1', action,
            state: action === 'grants:manage' ? 'sync_pending' : 'applied', receipt: value, updatedAt: stamp }, source), invalidResponse);
      });
    }
  }
  test(`A3-R1 U1 ${action} accepts multiple authz increments and original-key replay`, () => {
    const source = input(action); source.command.expectedAuthzRevision = 10;
    for (const authzRevision of [11, 15, 900]) {
      for (const replayed of [false, true]) {
        const value = { ...receipt(action), authzRevision, replayed };
        assert.equal(confirmControlReceipt(value, source).authzRevision, authzRevision);
        assert.equal(confirmControlOperation({ operationId: 'operation-1', action,
          state: action === 'grants:manage' ? 'completed' : 'applied', receipt: value, updatedAt: stamp }, source).receipt.authzRevision, authzRevision);
      }
    }
  });
}

test('operation status rejects changed grant scope under a valid shared envelope', () => {
  for (const action of ['grants:replace']) {
    const original = receipt(action);
    const changed = action === 'grants:replace' ? { ...original, grants: [] } : { ...original, revision: 6 };
    const operation = { operationId: 'operation-1', action, state: 'applied', receipt: changed, updatedAt: stamp };
    assert.throws(() => confirmControlOperation(operation, input(action)), invalidResponse);
  }
});

