// 通用站点范围目录（site-scopes）测试：志愿者范围选择器读取不透明 { resourceId, label }
// 目录；活动站点可声明自己的 resourceCatalogEndpoint，缺省回退 /api/admin/site-scopes。
import test from 'node:test';
import assert from 'node:assert/strict';
import { ROLE_CAPABILITY_CEILINGS } from '@lwcc/contracts/v2';
import { AdminApiError, createAdminClient } from '../src/api.ts';
import { createAdminSession } from '../src/session.ts';
import { createDataProvider } from '../src/providers.ts';
import { createDashboardRegistry } from '../src/dashboard-module.ts';
import { SITE_SCOPES_PATH } from '../src/passport-users.ts';
import { usersModule } from '../src/modules/users/module.ts';

const admin = { user: { id: 'operator-1', displayName: 'Operator' }, sessionPublicId: 'session-1', role: 'admin',
  iamRevision: 1, authzRevision: 1, stepUpExpiresAt: null, capabilities: [...ROLE_CAPABILITY_CEILINGS.admin],
  grants: ROLE_CAPABILITY_CEILINGS.admin.map(capability => ({ capability, performanceIds: null })) };
const json = (value, status = 200) => new Response(JSON.stringify(value), { status, headers: { 'Content-Type': 'application/json' } });

function setup(responder, site = { siteKey: 'lwcc', label: 'Lw/CC', platformView: true }, identity = admin) {
  const calls = [];
  const client = createAdminClient({ fetch: async (path, init) => {
    calls.push({ path, method: (init?.method ?? 'GET').toUpperCase() });
    return path === '/api/admin/me' ? json(identity) : responder(path, init);
  } });
  const session = createAdminSession(client);
  const registry = createDashboardRegistry({ client, session, siteKey: 'lwcc', sites: [site], modules: [usersModule] });
  return { calls, client, session, registry, provider: createDataProvider(client, session, registry) };
}

test('site-scopes falls back to the generic catalog endpoint and parses opaque scope items', async () => {
  assert.equal(SITE_SCOPES_PATH, '/api/admin/site-scopes');
  assert.deepEqual(usersModule.dataResources, ['site-scopes']);
  assert.equal(usersModule.endpoints.some(endpoint => endpoint.method === 'GET' && endpoint.pattern === SITE_SCOPES_PATH), true);
  const env = setup(() => json({ items: [
    { resourceId: 'scope-1', label: '演出 A' }, { resourceId: 'scope-2', label: '演出 B' },
  ] }));
  const result = await env.provider.getList({ resource: 'site-scopes' });
  assert.deepEqual(result.data, [
    { resourceId: 'scope-1', label: '演出 A' }, { resourceId: 'scope-2', label: '演出 B' },
  ]);
  assert.equal(result.total, 2);
  const paths = env.calls.map(call => call.path);
  assert.ok(paths.includes('/api/admin/site-scopes'));
  // 通用目录是唯一生产来源：不再请求 Passport 公演列表遗留路径。
  assert.equal(paths.some(path => path.includes('/passport/performances')), false);
});

test('active site descriptor resourceCatalogEndpoint overrides the generic scope catalog route', async () => {
  const env = setup(path => path === '/api/admin/custom-scopes'
    ? json({ items: [{ resourceId: 'scope-x', label: 'Site Scope X' }] })
    : json({ error: { code: 'not_found', message: 'not found' } }, 404),
  { siteKey: 'lwcc', label: 'Lw/CC', platformView: true, resourceCatalogEndpoint: '/api/admin/custom-scopes' });
  const result = await env.provider.getList({ resource: 'site-scopes' });
  assert.deepEqual(result.data, [{ resourceId: 'scope-x', label: 'Site Scope X' }]);
  assert.equal(result.total, 1);
  const paths = env.calls.map(call => call.path);
  assert.ok(paths.includes('/api/admin/custom-scopes'));
  assert.equal(paths.includes('/api/admin/site-scopes'), false);
});

test('invalid scope catalog endpoints and legacy-shaped responses are rejected', async () => {
  const badEndpoint = setup(() => json({ items: [] }),
    { siteKey: 'lwcc', label: 'Lw/CC', platformView: true, resourceCatalogEndpoint: 'https://evil.example/scopes' });
  await assert.rejects(badEndpoint.provider.getList({ resource: 'site-scopes' }),
    error => error instanceof AdminApiError && error.statusCode === 400 && error.code === 'validation_failed');
  assert.equal(badEndpoint.calls.some(call => call.path.startsWith('https://')), false);

  const legacyShape = setup(() => json({ items: [{ id: 'legacy-id', title: 'Legacy shape', startsOn: null }] }));
  await assert.rejects(legacyShape.provider.getList({ resource: 'site-scopes' }),
    error => error instanceof AdminApiError && error.statusCode === 502 && error.code === 'invalid_response');

  const denied = setup(() => json({ items: [] }), undefined, {
    ...admin, role: 'volunteer', capabilities: ['content:review'],
    grants: [{ capability: 'content:review', performanceIds: ['scope-1'] }],
  });
  await assert.rejects(denied.provider.getList({ resource: 'site-scopes' }),
    error => error instanceof AdminApiError && error.statusCode === 403 && error.code === 'forbidden');
  assert.equal(denied.calls.some(call => call.path === '/api/admin/site-scopes'), false);
});
