import assert from 'node:assert/strict';
import test from 'node:test';
import { Hono } from 'hono';
import { COMMUNITY_CONTRACT_VERSION } from '@lwcc/contracts/v2';
import { errorResponse } from '@lwcc/edge-core/errors';
import { mountAdminCapRoutes } from '../src/admin-cap.ts';

const ADMIN_ORIGIN = 'https://dashboard.livewith.cc';
const CAP_ORIGIN = 'https://cap.livewith.cc';
const ADMIN_TOKEN = 'super-secret-cap-admin-token';
const NOW = 1_800_000_000_000;
const CONTRACT = { 'X-LWCC-Contract-Version': COMMUNITY_CONTRACT_VERSION };

function principal(role = 'admin') {
  return {
    bridgeVersion: 'lwcc.iam.v2',
    role,
    userId: `${role}-id`,
    displayName: role === 'admin' ? 'Cap Operator' : 'Cap Viewer',
    sessionPublicId: `session-${role}`,
    active: true,
    sessionExpiresAt: NOW + 60_000,
    iamRevision: 1,
    permissions: [],
    stepUp: null,
  };
}

function setup(t, options = {}) {
  const upstream = [];
  const capService = options.noRuntime
    ? undefined
    : {
        async fetch(input, init) {
          const headers = new Headers(init?.headers);
          const body = init?.body === undefined ? undefined : JSON.parse(String(init.body));
          upstream.push({
            input: String(input),
            method: init?.method,
            redirect: init?.redirect,
            headers: Object.fromEntries(headers.entries()),
            body,
          });
          if (options.handler) return options.handler({ input: String(input), headers, body, init });
          if (init?.method === 'DELETE') return new Response(null, { status: 204 });
          return Response.json(
            { ok: true, path: new URL(String(input)).pathname },
            { status: 200, headers: { ETag: '"v2"' } },
          );
        },
      };

  const admins = new Map([
    ['adm', principal('admin')],
    ['vol', principal('volunteer')],
    ['mem', principal('user')],
  ]);
  const deps = {
    now: () => NOW,
    adminOrigin: ADMIN_ORIGIN,
    capOrigin: options.noRuntime ? undefined : CAP_ORIGIN,
    capAdminToken: options.noRuntime ? undefined : ADMIN_TOKEN,
    capService,
    iam: {
      authenticate: async (request) => admins.get(/user=([^;]+)/.exec(request.headers.get('Cookie') ?? '')?.[1]) ?? null,
      verifyCsrf: async (_principal, token) => token === 'valid-csrf',
    },
    repository: {
      getAuthorization: async (userId, sessionPublicId) => {
        const selected = [...admins.values()].find((item) => item.userId === userId);
        if (!selected) return null;
        return {
          userId,
          sessionPublicId,
          denied: false,
          canCreatePosts: false,
          authzRevision: 1,
          grants: [{ capability: 'audit:read', performanceIds: null }],
        };
      },
    },
  };

  const app = new Hono();
  mountAdminCapRoutes(app, deps);
  app.onError((error, context) => errorResponse(error, context.get('requestId') ?? 'test-request'));
  return { app, deps, upstream };
}

const readHeaders = (user = 'adm') => ({ Cookie: `user=${user}`, ...CONTRACT });

function writeHeaders(overrides = {}) {
  return {
    Cookie: 'user=adm',
    Origin: ADMIN_ORIGIN,
    'X-CSRF-Token': 'valid-csrf',
    ...CONTRACT,
    ...overrides,
  };
}

test('admin-cap explicitly maps every Cap admin surface to the v1 upstream', async (t) => {
  const { app, upstream } = setup(t);

  const overview = await app.request(`${ADMIN_ORIGIN}/api/admin/cap/overview`, { headers: readHeaders() });
  assert.equal(overview.status, 200);
  assert.equal(upstream.at(-1).input, `${CAP_ORIGIN}/api/v1/admin/overview`);
  assert.equal(upstream.at(-1).headers.authorization, `Bearer ${ADMIN_TOKEN}`);
  assert.equal(overview.headers.get('ETag'), '"v2"');

  const keys = await app.request(`${ADMIN_ORIGIN}/api/admin/cap/keys?limit=20&status=active`, { headers: readHeaders() });
  assert.equal(keys.status, 200);
  assert.equal(upstream.at(-1).input, `${CAP_ORIGIN}/api/v1/admin/keys?limit=20&status=active`);

  const create = await app.request(`${ADMIN_ORIGIN}/api/admin/cap/keys`, {
    method: 'POST',
    headers: writeHeaders({
      'Content-Type': 'application/json',
      'Idempotency-Key': 'cap-create-0001',
      'X-Admin-Reason': encodeURIComponent('接入新站'),
    }),
    body: JSON.stringify({ siteKey: 'community', label: '社区' }),
  });
  assert.equal(create.status, 200);
  assert.equal(upstream.at(-1).input, `${CAP_ORIGIN}/api/v1/admin/keys`);
  assert.deepEqual(upstream.at(-1).body, { siteKey: 'community', label: '社区' });

  const patch = await app.request(`${ADMIN_ORIGIN}/api/admin/cap/keys/community`, {
    method: 'PATCH',
    headers: writeHeaders({
      'Content-Type': 'application/json',
      'If-Match': '"v1"',
      'Idempotency-Key': 'cap-patch-0001',
    }),
    body: JSON.stringify({ label: '社区新版' }),
  });
  assert.equal(patch.status, 200);
  assert.equal(upstream.at(-1).input, `${CAP_ORIGIN}/api/v1/admin/keys/community`);
  assert.equal(upstream.at(-1).headers['if-match'], '"v1"');

  const rotated = await app.request(`${ADMIN_ORIGIN}/api/admin/cap/keys/community/rotate-secret`, {
    method: 'POST',
    headers: writeHeaders({ 'Idempotency-Key': 'cap-rotate-0001' }),
  });
  assert.equal(rotated.status, 200);
  assert.equal(upstream.at(-1).input, `${CAP_ORIGIN}/api/v1/admin/keys/community/rotate-secret`);
  assert.equal(upstream.at(-1).body, undefined);

  const removed = await app.request(`${ADMIN_ORIGIN}/api/admin/cap/keys/community`, {
    method: 'DELETE',
    headers: writeHeaders({ 'If-Match': '"v2"', 'Idempotency-Key': 'cap-delete-0001' }),
  });
  assert.equal(removed.status, 204);
  assert.equal(upstream.at(-1).input, `${CAP_ORIGIN}/api/v1/admin/keys/community`);

  const events = await app.request(`${ADMIN_ORIGIN}/api/admin/cap/events?limit=50`, { headers: readHeaders() });
  assert.equal(events.status, 200);
  assert.equal(upstream.at(-1).input, `${CAP_ORIGIN}/api/v1/admin/events?limit=50`);
});

test('admin-cap forwards only allow-listed identity evidence and never browser credentials', async (t) => {
  const { app, upstream } = setup(t);
  const response = await app.request(`${ADMIN_ORIGIN}/api/admin/cap/keys`, {
    method: 'POST',
    headers: writeHeaders({
      'Content-Type': 'application/json',
      'Idempotency-Key': 'cap-safe-0001',
      'X-Admin-Reason': encodeURIComponent('核实站点'),
      'X-Evil-Header': 'must-not-pass',
    }),
    body: JSON.stringify({ siteKey: 'community' }),
  });
  assert.equal(response.status, 200);
  const forwarded = upstream.at(-1).headers;
  assert.equal(forwarded.authorization, `Bearer ${ADMIN_TOKEN}`);
  assert.equal(forwarded['x-admin-actor-sub'], 'admin-id');
  assert.equal(decodeURIComponent(forwarded['x-admin-actor-name']), 'Cap Operator');
  assert.equal(decodeURIComponent(forwarded['x-admin-reason']), '核实站点');
  assert.equal(forwarded['idempotency-key'], 'cap-safe-0001');
  assert.equal(forwarded.cookie, undefined);
  assert.equal(forwarded['x-csrf-token'], undefined);
  assert.equal(forwarded['x-lwcc-contract-version'], undefined);
  assert.equal(forwarded['x-evil-header'], undefined);
  assert.equal(upstream.at(-1).redirect, 'manual');
});

test('admin-cap enforces origin, CSRF, role, contract version, and body validation', async (t) => {
  const { app } = setup(t);

  assert.equal((await app.request(`${ADMIN_ORIGIN}/api/admin/cap/overview`)).status, 401);
  assert.equal((await app.request(`${ADMIN_ORIGIN}/api/admin/cap/overview`, { headers: readHeaders('vol') })).status, 403);
  assert.equal((await app.request(`${ADMIN_ORIGIN}/api/admin/cap/overview`, { headers: readHeaders('mem') })).status, 403);
  assert.equal(
    (await app.request(`${ADMIN_ORIGIN}/api/admin/cap/overview`, {
      headers: { ...readHeaders(), Origin: 'https://evil.invalid' },
    })).status,
    403,
  );
  assert.equal(
    (await app.request(`${ADMIN_ORIGIN}/api/admin/cap/overview`, {
      headers: { Cookie: 'user=adm' },
    })).status,
    503,
  );

  assert.equal(
    (await app.request(`${ADMIN_ORIGIN}/api/admin/cap/keys`, {
      method: 'POST',
      headers: { Cookie: 'user=adm', 'Content-Type': 'application/json', ...CONTRACT },
      body: '{}',
    })).status,
    403,
  );
  assert.equal(
    (await app.request(`${ADMIN_ORIGIN}/api/admin/cap/keys`, {
      method: 'POST',
      headers: writeHeaders({ 'Content-Type': 'text/plain' }),
      body: '{}',
    })).status,
    400,
  );
  assert.equal(
    (await app.request(`${ADMIN_ORIGIN}/api/admin/cap/keys/bad..site`, {
      method: 'DELETE',
      headers: writeHeaders(),
    })).status,
    400,
  );
  assert.equal(
    (await app.request(`${ADMIN_ORIGIN}/api/admin/cap/keys/community`, {
      method: 'PATCH',
      headers: writeHeaders({ 'Content-Type': 'application/json', 'If-Match': 'v1' }),
      body: '{}',
    })).status,
    400,
  );
});

test('admin-cap reports unavailable transport and normalizes upstream failures without leaking the bearer', async (t) => {
  const unavailable = setup(t, { noRuntime: true });
  assert.equal(
    (await unavailable.app.request(`${ADMIN_ORIGIN}/api/admin/cap/overview`, { headers: readHeaders() })).status,
    503,
  );

  const failed = setup(t, {
    handler() {
      return Response.json({ error: { message: `leaked ${ADMIN_TOKEN}` } }, { status: 500 });
    },
  });
  const response = await failed.app.request(`${ADMIN_ORIGIN}/api/admin/cap/overview`, { headers: readHeaders() });
  assert.equal(response.status, 503);
  assert.doesNotMatch(await response.text(), new RegExp(ADMIN_TOKEN));
});
