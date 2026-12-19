import test from 'node:test';
import assert from 'node:assert/strict';
import { ApiFailure } from '@lwcc/edge-core/errors';
import { HENGSHAN_PARK_SITE_KEY } from '@lwcc/identity-protocol/site-key';
import { signSubjectSnapshot } from '@lwcc/identity-protocol/subject-snapshot';
import {
  INTERNAL_SERVICE_VERSION, INTERNAL_SERVICES,
  createSignedInternalResponse, encodeInternalJson, parseInternalJson,
  verifyInternalServiceRequest,
} from '@lwcc/identity-protocol/internal-service';
import { createHengshanServiceClient } from '../src/hengshan-service.ts';

const NOW = 1_800_000_000_000;
const SECRET = 'TEST ONLY hengshan client transport secret 0123456789';
const SNAPSHOT_SECRET = new TextEncoder().encode('TEST ONLY hengshan client snapshot secret 0123456');

function claims(overrides = {}) {
  return {
    siteKey: HENGSHAN_PARK_SITE_KEY,
    subjectId: 'user-1',
    sessionPublicId: 'projection',
    role: 'user',
    iamRevision: 1,
    authzRevision: 7,
    denied: true,
    canCreatePosts: false,
    sessionExpiresAt: NOW + 30_000,
    grants: [],
    issuedAt: NOW,
    expiresAt: NOW + 30_000,
    ...overrides,
  };
}

function mockService(state) {
  return {
    async fetch(input, init = {}) {
      const request = input instanceof Request ? input : new Request(input, init);
      if (state.redirect) return new Response(null, { status: 302, headers: { Location: 'https://evil.example/' } });
      const verified = await verifyInternalServiceRequest(request, {
        service: INTERNAL_SERVICES.hengshan, secret: SECRET, now: () => NOW,
      });
      state.seen.push({
        operation: verified.operation, path: verified.publicPath, method: verified.method,
        headers: new Headers(verified.headers), body: verified.body,
      });
      const reply = (status, value, headers = {}) => createSignedInternalResponse({
        request: verified, secret: SECRET, status, now: () => NOW,
        headers: { 'Content-Type': 'application/json', ...headers }, body: encodeInternalJson(value),
      });
      if (verified.operation === 'projection_push') {
        if (state.error) return reply(401, { error: { code: 'identity_changed', message: 'changed' } });
        const body = parseInternalJson(verified.body);
        return reply(200, {
          contractVersion: INTERNAL_SERVICE_VERSION, accepted: true,
          subjectId: body.snapshot.claims.subjectId, authzRevision: body.snapshot.claims.authzRevision,
        });
      }
      if (verified.operation === 'proxy') {
        if (state.error) return reply(503, { error: { code: 'service_unavailable', message: 'down' } });
        return reply(200, { ok: true, path: verified.publicPath, method: verified.method },
          { 'Set-Cookie': 'lwc_session=new; Path=/', Location: '/should-not-pass', 'X-Evil': 'drop', 'Cache-Control': 'no-store' });
      }
      return reply(404, { error: { code: 'not_found', message: 'missing' } });
    },
  };
}

test('HENGSHAN_SERVICE client pushes signed projections and maps upstream failures fail-closed', async () => {
  const state = { seen: [], error: false, redirect: false };
  const client = createHengshanServiceClient({ secret: SECRET, service: mockService(state), now: () => NOW });
  assert.equal(client.available, true);
  const signed = await signSubjectSnapshot(SNAPSHOT_SECRET, claims());
  assert.deepEqual(await client.pushProjection(signed), { subjectId: 'user-1', authzRevision: 7 });
  assert.equal(state.seen[0].operation, 'projection_push');
  assert.equal(state.seen[0].headers.get('content-type'), 'application/json');

  await assert.rejects(client.pushProjection({ claims: { ...signed.claims, expiresAt: NOW - 1 }, signature: signed.signature }),
    error => error instanceof ApiFailure && error.code === 'service_unavailable');
  const missing = createHengshanServiceClient({});
  assert.equal(missing.available, false);
  await assert.rejects(missing.pushProjection(signed), error => error instanceof ApiFailure && error.code === 'service_unavailable');
  await assert.rejects(missing.proxy(new Request('https://dashboard.livewith.cc/api/admin/moderation')),
    error => error instanceof ApiFailure && error.code === 'service_unavailable');

  state.error = true;
  await assert.rejects(client.pushProjection(signed), error => error instanceof ApiFailure && error.code === 'identity_changed');
  state.error = false;
});

test('HENGSHAN_SERVICE client proxy allowlists headers, preserves bounded responses and rejects redirects/tampering', async () => {
  const state = { seen: [], error: false, redirect: false };
  const service = mockService(state);
  const client = createHengshanServiceClient({ secret: SECRET, service, now: () => NOW });
  const response = await client.proxy(new Request('https://dashboard.livewith.cc/api/admin/moderation?page=1', {
    headers: {
      Cookie: 'lwc_session=valid', Origin: 'https://dashboard.livewith.cc',
      'X-CSRF-Token': 'csrf', 'X-Expected-UserId': 'admin-1', 'X-Expected-Session-Id': 'session-1',
      'X-Expected-IAM-Revision': '2', 'X-Expected-Authz-Revision': '5',
      'X-LWCC-Step-Up-Reference': 'a'.repeat(43), 'X-LWCC-Step-Up-Proof': 'proof',
      Authorization: 'Bearer browser-bearer', 'X-Evil': 'drop', 'X-Forwarded-Host': 'evil.example',
      'X-LWCC-Internal-Signature': 'never-forward',
    },
  }));
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { ok: true, path: '/api/admin/moderation', method: 'GET' });
  assert.equal(response.headers.get('set-cookie'), null);
  assert.equal(response.headers.get('location'), null);
  assert.equal(response.headers.get('x-evil'), null);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  assert.equal(state.seen.length, 1);
  const forwarded = state.seen[0].headers;
  assert.equal(forwarded.get('cookie'), 'lwc_session=valid');
  assert.equal(forwarded.get('origin'), 'https://dashboard.livewith.cc');
  assert.equal(forwarded.get('x-csrf-token'), 'csrf');
  assert.equal(forwarded.get('x-expected-userid'), 'admin-1');
  assert.equal(forwarded.get('x-lwcc-step-up-reference'), 'a'.repeat(43));
  assert.equal(forwarded.get('authorization'), null);
  assert.equal(forwarded.get('x-evil'), null);
  assert.equal(forwarded.get('x-forwarded-host'), null);

  for (const path of ['/api/admin/users', '/api/community/posts', '/api/auth/session', '/api/admin/posts/../users']) {
    await assert.rejects(client.proxy(new Request(`https://dashboard.livewith.cc${path}`)),
      error => error instanceof ApiFailure && error.code === 'not_found', path);
  }
  state.redirect = true;
  await assert.rejects(client.proxy(new Request('https://dashboard.livewith.cc/api/admin/moderation')),
    error => error instanceof ApiFailure && error.code === 'service_unavailable');
  state.redirect = false;
  state.error = true;
  const failed = await client.proxy(new Request('https://dashboard.livewith.cc/api/admin/moderation'));
  assert.equal(failed.status, 503);
  assert.equal((await failed.json()).error.code, 'service_unavailable');

  const tampered = createHengshanServiceClient({
    secret: SECRET, now: () => NOW,
    service: {
      async fetch(input, init = {}) {
        const response = await service.fetch(input, init);
        if (response.status >= 300 && response.status < 400) return response;
        const bytes = new Uint8Array(await response.arrayBuffer());
        bytes[bytes.length - 2] ^= 1;
        return new Response(bytes, { status: response.status, headers: response.headers });
      },
    },
  });
  await assert.rejects(tampered.proxy(new Request('https://dashboard.livewith.cc/api/admin/moderation')),
    error => error instanceof ApiFailure && error.code === 'service_unavailable');
  const timeout = createHengshanServiceClient({
    secret: SECRET, now: () => NOW, timeoutMs: 10,
    service: { fetch: () => new Promise(() => {}) },
  });
  await assert.rejects(timeout.proxy(new Request('https://dashboard.livewith.cc/api/admin/moderation')),
    error => error instanceof ApiFailure && error.code === 'service_unavailable');
});
