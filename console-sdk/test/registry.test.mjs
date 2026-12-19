import assert from 'node:assert/strict';
import test from 'node:test';
import {
  createDashboardRegistry,
  enabledModuleIds,
  moduleMeta,
  validEndpointDeclaration,
  workspaceBoundaryClears,
} from '../src/dashboard-module.ts';
import { createConsoleRegistry } from '../src/console-assembly.ts';

function runtime() {
  return {
    controller: null,
    dataHandler: {},
    hasPending: () => false,
    clear() {},
    clearOnSessionRotation() {},
  };
}

function stubModule(overrides = {}) {
  return {
    id: 'notes',
    scope: 'platform',
    group: '测试',
    number: '01',
    label: '笔记',
    english: 'NOTES',
    description: '测试模块',
    capabilities: ['audit:read'],
    createRuntime: () => runtime(),
    loadComponent: async () => ({ default() { return null; } }),
    ...overrides,
  };
}

function fakeClient() {
  const patterns = [];
  return {
    patterns,
    request() { return Promise.reject(new Error('request is not used')); },
    requestWithStatus() { return Promise.reject(new Error('requestWithStatus is not used')); },
    registerEndpointPatterns(next) { patterns.push(...next); },
  };
}

test('workspaceBoundaryClears only between two distinct workspaces', () => {
  assert.equal(workspaceBoundaryClears(null, 'users'), false);
  assert.equal(workspaceBoundaryClears('users', null), false);
  assert.equal(workspaceBoundaryClears('users', 'users'), false);
  assert.equal(workspaceBoundaryClears('users', 'audit'), true);
});

test('validEndpointDeclaration accepts bounded /api patterns and rejects malformed ones', () => {
  assert.equal(validEndpointDeclaration({ method: 'GET', pattern: '/api/admin/users/:userId' }), true);
  assert.equal(validEndpointDeclaration({ method: 'POST', pattern: '/api/admin/users/:userId/ban' }), true);
  assert.equal(validEndpointDeclaration({ method: 'PUT', pattern: '/api/admin/users/:userId/role' }), true);
  assert.equal(validEndpointDeclaration({ method: 'GET', pattern: '/api/admin/users/:userId', extra: true }), false);
  assert.equal(validEndpointDeclaration({ method: 'OPTIONS', pattern: '/api/admin/users' }), false);
  assert.equal(validEndpointDeclaration({ method: 'GET', pattern: '/api//admin/users' }), false);
  assert.equal(validEndpointDeclaration({ method: 'GET', pattern: '/api/admin/users/:1bad' }), false);
  assert.equal(validEndpointDeclaration({ method: 'GET', pattern: 'https://evil.example/api' }), false);
  assert.equal(validEndpointDeclaration(null), false);
});

test('moduleMeta projects declaration defaults', () => {
  const meta = moduleMeta(stubModule({
    commands: ['notes-command'],
    endpoints: [{ method: 'GET', pattern: '/api/admin/notes' }],
    settings: { id: 'notes', revision: 2 },
  }));
  assert.equal(meta.id, 'notes');
  assert.equal(meta.scope, 'platform');
  assert.equal(meta.disabled, false);
  assert.deepEqual(meta.dataResources, []);
  assert.deepEqual(meta.commands, ['notes-command']);
  assert.deepEqual(meta.endpoints, [{ method: 'GET', pattern: '/api/admin/notes' }]);
  assert.deepEqual(meta.settings, { id: 'notes', revision: 2 });
  assert.deepEqual(meta.auditActions, []);
  assert.equal(meta.postEditSchemaVersion, null);
  assert.equal(moduleMeta(stubModule({ disabled: true })).disabled, true);
});

test('auditActions and postEditSchemaVersion metadata propagate through single and composite registries', () => {
  const meta = moduleMeta(stubModule({ auditActions: ['posts:approve', 'posts:flag'], postEditSchemaVersion: 'schema-v3' }));
  assert.deepEqual(meta.auditActions, ['posts:approve', 'posts:flag']);
  assert.equal(meta.postEditSchemaVersion, 'schema-v3');

  const registry = createDashboardRegistry({
    client: fakeClient(), session: {}, siteKey: 'lwcc',
    modules: [
      stubModule({ id: 'left', auditActions: ['posts:approve', 'appeals:triage'] }),
      stubModule({ id: 'right', auditActions: ['appeals:triage', 'appeals:resolve'] }),
      stubModule({ id: 'legacy' }),
    ],
  });
  // 合并按注册顺序去重；未声明的模块得到空动作与 null schema 版本（legacy）。
  assert.deepEqual(registry.auditActions, ['posts:approve', 'appeals:triage', 'appeals:resolve']);
  assert.deepEqual(registry.meta.find(entry => entry.id === 'left').auditActions, ['posts:approve', 'appeals:triage']);
  assert.deepEqual(registry.meta.find(entry => entry.id === 'legacy').auditActions, []);
  assert.equal(registry.meta.find(entry => entry.id === 'legacy').postEditSchemaVersion, null);

  const composite = createConsoleRegistry({
    client: fakeClient(), session: {},
    platformModules: [stubModule({ id: 'platform-shell', auditActions: ['users:ban'] })],
    passportModules: [stubModule({ id: 'passport-shell', auditActions: ['identity:system:update'] })],
    siteModules: [
      stubModule({ id: 'site-content', scope: 'site', auditActions: ['posts:approve', 'posts:reject'], postEditSchemaVersion: 'schema-v2' }),
      stubModule({ id: 'site-more', scope: 'site', auditActions: ['posts:reject', 'appeals:triage'] }),
    ],
    initialSiteKey: 'lwcc',
  });
  assert.deepEqual(composite.platformRegistry.auditActions, ['users:ban']);
  assert.deepEqual(composite.passportRegistry.auditActions, ['identity:system:update']);
  assert.deepEqual(composite.siteRegistry.auditActions, ['posts:approve', 'posts:reject', 'appeals:triage']);
  assert.deepEqual(composite.auditActions,
    ['users:ban', 'identity:system:update', 'posts:approve', 'posts:reject', 'appeals:triage']);
  assert.equal(composite.meta.find(entry => entry.id === 'site-content').postEditSchemaVersion, 'schema-v2');

  assert.throws(() => createDashboardRegistry({
    client: fakeClient(), session: {}, siteKey: 'lwcc', modules: [stubModule({ auditActions: [''] })],
  }), /declares invalid auditActions/);
  assert.throws(() => createDashboardRegistry({
    client: fakeClient(), session: {}, siteKey: 'lwcc', modules: [stubModule({ auditActions: 'posts:approve' })],
  }), /declares invalid auditActions/);
  assert.throws(() => createDashboardRegistry({
    client: fakeClient(), session: {}, siteKey: 'lwcc', modules: [stubModule({ postEditSchemaVersion: '' })],
  }), /declares an invalid postEditSchemaVersion/);
  assert.throws(() => createDashboardRegistry({
    client: fakeClient(), session: {}, siteKey: 'lwcc', modules: [stubModule({ postEditSchemaVersion: 2 })],
  }), /declares an invalid postEditSchemaVersion/);
});

test('enabledModuleIds skips disabled modules and follows host canAccess', () => {
  const modules = [stubModule(), stubModule({ id: 'hidden', disabled: true })];
  assert.deepEqual(enabledModuleIds(modules, { capabilities: ['audit:read'] }), ['notes']);
  assert.deepEqual(enabledModuleIds(modules, { capabilities: [] }), []);
  assert.deepEqual(enabledModuleIds(modules, null), []);
});

test('createDashboardRegistry installs one module and rejects duplicate ids and capability drift', () => {
  const client = fakeClient();
  const session = {};
  const registry = createDashboardRegistry({
    client,
    session,
    siteKey: 'lwcc',
    modules: [
      stubModule({
        id: 'users',
        capabilities: ['grants:manage', 'users:suspend'],
        commands: ['users-control-command'],
        endpoints: [{ method: 'GET', pattern: '/api/admin/users/:userId' }],
      }),
      stubModule({
        id: 'hidden',
        disabled: true,
        commands: ['hidden-command'],
        endpoints: [{ method: 'GET', pattern: '/api/admin/hidden' }],
      }),
    ],
  });
  assert.equal(registry.siteKey, 'lwcc');
  assert.equal(registry.modules.length, 2);
  assert.equal(registry.runtime('users') !== null, true);
  assert.equal(registry.dataModule('users')?.id, 'users');
  assert.equal(registry.dataModule('hidden'), null);
  assert.equal(registry.commandTarget('users-control-command') !== null, true);
  assert.equal(registry.commandTarget('hidden-command'), null);
  assert.deepEqual(registry.commandUrls(), ['users-control-command']);
  assert.deepEqual(registry.endpointPatterns(), [{ method: 'GET', pattern: '/api/admin/users/:userId' }]);
  assert.deepEqual(client.patterns, [{ method: 'GET', pattern: '/api/admin/users/:userId' }]);
  assert.equal(registry.isModuleEnabled({ capabilities: ['users:suspend', 'grants:manage'] }, 'users'), true);
  assert.equal(registry.isModuleEnabled({ capabilities: [] }, 'users'), false);
  assert.equal(registry.siteDirectory.isAuthorized('lwcc'), true);
  assert.throws(
    () => createDashboardRegistry({ client: fakeClient(), session, siteKey: 'lwcc', modules: [stubModule(), stubModule()] }),
    /Duplicate dashboard module id: notes/,
  );
  assert.throws(
    () => createDashboardRegistry({
      client: fakeClient(),
      session,
      siteKey: 'lwcc',
      modules: [stubModule({ id: 'audit', capabilities: ['users:suspend'] })],
    }),
    /Dashboard module audit capabilities must match authorization readCapabilities/,
  );
  assert.throws(
    () => createDashboardRegistry({
      client: fakeClient(),
      session,
      siteKey: 'lwcc',
      modules: [stubModule({ endpoints: [{ method: 'GET', pattern: 'https://evil.example' }] })],
    }),
    /declares an invalid endpoint pattern/,
  );
});

test('duplicate command urls are rejected unless runtimes share one control controller', () => {
  const shared = { id: 'shared-control' };
  const sharing = () => ({
    ...runtime(),
    control: { controller: shared },
  });
  const session = {};
  const registry = createDashboardRegistry({
    client: fakeClient(),
    session,
    siteKey: 'lwcc',
    modules: [
      stubModule({ id: 'performance-policies', commands: ['site-policy-command'], createRuntime: sharing }),
      stubModule({ id: 'moderation-policies', commands: ['site-policy-command'], createRuntime: sharing }),
    ],
  });
  assert.deepEqual(registry.commandUrls(), ['site-policy-command']);
  assert.equal(registry.commandTarget('site-policy-command'), registry.runtime('performance-policies'));
  assert.throws(
    () => createDashboardRegistry({
      client: fakeClient(),
      session,
      siteKey: 'lwcc',
      modules: [
        stubModule({ id: 'left', commands: ['owned-command'] }),
        stubModule({ id: 'right', commands: ['owned-command'] }),
      ],
    }),
    /Dashboard command url is already owned by left: owned-command/,
  );
});
