import test from 'node:test';
import assert from 'node:assert/strict';
import { decodeAdminUserQueryParameters, decodeAdminAuditQueryParameters, E6_ACTIONS } from '@lwcc/contracts/admin-control-v2';
import { usersQuery, auditQuery, validateControlEndpoint } from '../src/control-queries.ts';

const eq = (field, value) => ({ field, operator: 'eq', value });
const invalid = (run) => assert.throws(run, error => error.statusCode === 400 && error.code === 'validation_failed');

test('users default query is canonical server pagination and newest stable sort', () => {
  const result = usersQuery();
  assert.deepEqual(result.query, { page: 1, pageSize: 20, q: null, role: null, status: null, sort: 'createdAt', order: 'desc' });
  assert.deepEqual(decodeAdminUserQueryParameters(new URLSearchParams(result.path.split('?')[1])), result.query);
  assert.equal(validateControlEndpoint(result.path, 'GET'), true);
  assert.equal(validateControlEndpoint('/api/admin/users?', 'GET'), true);
});

test('users trims and NFC normalizes search while preserving Unicode spaces and literal percent', () => {
  const result = usersQuery({ currentPage: 2, pageSize: 50, mode: 'server' },
    [eq('q', '  e\u0301 \u4e2d\u6587 100% + &?  '), eq('role', 'volunteer'), eq('status', 'active')], [{ field: 'id', order: 'asc' }]);
  assert.equal(result.query.q, '\u00e9 \u4e2d\u6587 100% + &?');
  assert.equal(result.query.page, 2);
  assert.equal(result.query.pageSize, 50);
  assert.equal(result.query.role, 'volunteer');
  assert.equal(result.query.status, 'active');
  assert.equal(result.query.sort, 'id');
  assert.equal(result.query.order, 'asc');
  assert.deepEqual(decodeAdminUserQueryParameters(new URLSearchParams(result.path.split('?')[1])), result.query);
  assert.equal(validateControlEndpoint(result.path, 'GET'), true);
  assert.equal(usersQuery(undefined, [eq('q', '  ')]).query.q, null);
});

test('audit defaults and filters bind to the shared canonical query', () => {
  assert.deepEqual(auditQuery().query, { page: 1, pageSize: 20, actorId: null, action: null, targetKind: null, targetId: null, sort: 'appliedAt', order: 'desc' });
  const result = auditQuery({ currentPage: 3, pageSize: 10 },
    [eq('actorId', 'admin:1'), eq('action', 'users:ban'), eq('targetKind', 'user'), eq('targetId', 'user-2')], [{ field: 'id', order: 'asc' }]);
  assert.deepEqual(result.query, { page: 3, pageSize: 10, actorId: 'admin:1', action: 'users:ban', targetKind: 'user', targetId: 'user-2', sort: 'id', order: 'asc' });
  assert.deepEqual(decodeAdminAuditQueryParameters(new URLSearchParams(result.path.split('?')[1])), result.query);
  assert.equal(validateControlEndpoint(result.path, 'GET'), true);
});

for (const pagination of [{ currentPage: 0 }, { currentPage: 10001 }, { currentPage: 1.5 }, { currentPage: '1' },
  { pageSize: 0 }, { pageSize: 51 }, { pageSize: Infinity }, { mode: 'off' }, { mode: 'client' }, { mode: '' }]) {
  test(`both builders reject invalid pagination ${JSON.stringify(pagination)}`, () => {
    invalid(() => usersQuery(pagination));
    invalid(() => auditQuery(pagination));
  });
}

test('builders reject unsupported logical duplicate and non-string filters', () => {
  for (const build of [usersQuery, auditQuery]) {
    for (const filters of [[{ operator: 'or', value: [] }], [{ field: 'id', operator: 'eq', value: 'x' }],
      [eq('page', '1')], [eq('q', 1)], [{ field: 'q', operator: 'contains', value: 'x' }]]) {
      invalid(() => build(undefined, filters));
    }
  }
  invalid(() => usersQuery(undefined, [eq('role', 'user'), eq('role', 'admin')]));
  invalid(() => auditQuery(undefined, [eq('actorId', 'a'), eq('actorId', 'b')]));
});

test('builders reject invalid filter values and incompatible audit targets', () => {
  for (const filters of [[eq('role', 'owner')], [eq('status', 'banned')], [eq('q', 'x'.repeat(101))], [eq('q', 'x\u0000')]]) {
    invalid(() => usersQuery(undefined, filters));
  }
  for (const filters of [[eq('actorId', 'a/b')], [eq('action', 'moderation:batch')], [eq('targetKind', 'global')],
    [eq('targetId', 'u-1')], [eq('targetKind', 'system'), eq('targetId', 'u-1')],
    [eq('action', 'users:ban'), eq('targetKind', 'post')]]) invalid(() => auditQuery(undefined, filters));
});

test('builders reject unsupported or ambiguous sorters', () => {
  for (const build of [usersQuery, auditQuery]) {
    for (const sorters of [[{ field: 'other', order: 'asc' }], [{ field: 'id', order: 'ASC' }],
      [{ field: 'id', order: 'asc' }, { field: 'id', order: 'desc' }]]) invalid(() => build(undefined, [], sorters));
  }
  invalid(() => usersQuery(undefined, [], [{ field: 'appliedAt', order: 'desc' }]));
  invalid(() => auditQuery(undefined, [], [{ field: 'createdAt', order: 'desc' }]));
});

const endpoints = [
  ['/api/admin/users', 'GET'], ['/api/admin/users/user:1', 'GET'], ['/api/admin/audit', 'GET'],
  ['/api/admin/users/user-1/ban', 'POST'], ['/api/admin/users/user-1/unban', 'POST'],
  ['/api/admin/users/user-1/role', 'PUT'], ['/api/admin/users/user-1/grants', 'PUT'],
];
for (const [path, method] of endpoints) {
  test(`endpoint permits exact ${method} ${path}`, () => {
    assert.equal(validateControlEndpoint(path, method), true);
    for (const other of ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'get']) {
      if (!endpoints.some(([candidate, allowed]) => candidate === path && allowed === other)) {
        assert.equal(validateControlEndpoint(path, other), false, other);
      }
    }
  });
}

for (const action of E6_ACTIONS) {
  test(`operation lookups strictly bind ${action} and omit global target`, () => {
    const query = new URLSearchParams({ action, ...(action === 'moderation:configure' ? {} : { targetId: 'target-1' }) });
    for (const id of ['op:1', 'by-key']) {
      const path = `/api/admin/operations/${id}?${query}`;
      assert.equal(validateControlEndpoint(path, 'GET'), true);
      assert.equal(validateControlEndpoint(path, 'POST'), false);
      assert.equal(validateControlEndpoint(`${path}&key=secret`, 'GET'), false);
      assert.equal(validateControlEndpoint(`${path}&action=${encodeURIComponent(action)}`, 'GET'), false);
    }
  });
}

test('endpoint supports correctly encoded Unicode search and literal percent signs', () => {
  for (const q of ['\u4e2d\u6587 \u67e5\u8be2', '100%', '%2F %25', 'a+b&c?d=e', '\u{1F319}']) {
    assert.equal(validateControlEndpoint(`/api/admin/users?${new URLSearchParams({ q })}`, 'GET'), true, q);
  }
});

const rejected = [
  'https://example.test/api/admin/users', '//example.test/api/admin/users', '/api/admin/users#fragment',
  '/api/admin/users/user-1?', '/api/admin/policies/moderation?',
  '/api/admin/users/user-1/extra', '/api/admin/users/user-1/', '/api/admin/users//',
  '/api/admin/users/../users', '/api/admin/users/%75ser-1', '/api/admin/users/%2e%2e',
  '/api/admin/users/user%2f1', '/api/admin/users/user%252f1', '/api/admin/users\\user-1',
  '/api/admin/users/\u4e2d\u6587', '/api/admin/users/_user', `/api/admin/users/${'a'.repeat(129)}`,
  '/api/admin/users?q=x&q=y', '/api/admin/users?q=x&%71=y', '/api/admin/users?unknown=x',
  '/api/admin/users?q=%', '/api/admin/users?q=%ZZ', '/api/admin/users?q=%FF',
  '/api/admin/users?q=x\n', '/api/admin/users?page=01', '/api/admin/users?pageSize=51',
  '/api/admin/users?role=owner', '/api/admin/users?status=banned', '/api/admin/users?sort=appliedAt',
  '/api/admin/audit?q=x', '/api/admin/audit?actorId=a&actorId=b', '/api/admin/audit?action=users:ban&targetKind=post',
  '/api/admin/operations/op-1', '/api/admin/operations/by-key', '/api/admin/operations?&action=users:ban&targetId=u-1',
  '/api/admin/operations/op-1?action=users:ban', '/api/admin/operations/op-1?action=moderation:configure&targetId=u-1',
  '/api/admin/operations/op-1?action=moderation:configure&targetId=', '/api/admin/operations/op-1?action=posts:approve&targetId=p-1',
  '/api/admin/operations/op-1?action=users:ban&targetId=u-1&Idempotency-Key=key',
  '/api/admin/operations/op-1/extra?action=users:ban&targetId=u-1',
  '/api/admin/users/user-1?q=x', '/api/admin/policies/moderation?page=1', '/api/admin/performances/show-1/policy?page=1',
  '/api/admin/me', '/api/admin/moderation', '/api/admin/step-up/challenges',
];
for (const path of rejected) {
  test(`endpoint rejects ${JSON.stringify(path)}`, () => {
    for (const method of ['GET', 'POST', 'PUT']) assert.equal(validateControlEndpoint(path, method), false, method);
  });
}

test('all writes reject queries and identifier aliases', () => {
  for (const [path, method] of endpoints.filter(([, method]) => method !== 'GET')) {
    for (const suffix of ['?', '?q=x', '#x', '/extra']) assert.equal(validateControlEndpoint(path + suffix, method), false);
  }
  for (const identifier of ['%73how-1', 'show%2f1', 'show.1', '_show', 'a'.repeat(129)]) {
    assert.equal(validateControlEndpoint(`/api/admin/performances/${identifier}/policy`, 'PUT'), false);
  }
});
