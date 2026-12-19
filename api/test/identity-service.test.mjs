import test from 'node:test';
import assert from 'node:assert/strict';
import { IAM_BRIDGE_VERSION } from '@lwcc/contracts/v2';
import { ApiFailure } from '@lwcc/edge-core/errors';
import { signSubjectSnapshot } from '@lwcc/identity-protocol/subject-snapshot';
import { verifyStepUpAssertion } from '@lwcc/identity-protocol/step-up-assertion';
import { stepUpDigest } from '@lwcc/identity-protocol/step-up-wire';
import { stepUpSiteKey, stepUpResourceId, stepUpAssertionJti } from '@lwcc/identity-protocol/step-up-assertion-issuer';
import { HENGSHAN_PARK_SITE_KEY } from '@lwcc/identity-protocol/site-key';
import {
  INTERNAL_IDENTITY_SERVICE_PATHS, INTERNAL_SERVICE_HEADERS, INTERNAL_SERVICE_VERSION,
  INTERNAL_SERVICES, createSignedInternalRequest, encodeInternalJson,
} from '@lwcc/identity-protocol/internal-service';
import {
  createIdentityServiceClient, createIdentityServiceHandler,
} from '../src/identity-service.ts';

const NOW = 1_800_000_000_000;
const INTERNAL_SECRET = 'TEST ONLY identity service transport secret 0123456789';
const SNAPSHOT_SECRET = new TextEncoder().encode('TEST ONLY identity snapshot secret 0123456789!!!!');
const OTHER_SECRET = new TextEncoder().encode('TEST ONLY wrong snapshot secret 0000000000000000000000');
const COOKIE = 'lwc_session=valid-session';
const CSRF = 'csrf-token-valid';
const REFERENCE = 'a'.repeat(42) + 'A';
const IDEMPOTENCY_KEY = 'identity-service-key-0001';
const REASON = 'TEST ONLY identity service';

function principal(overrides = {}) {
  return {
    bridgeVersion: IAM_BRIDGE_VERSION,
    userId: 'admin-1',
    displayName: 'Admin One',
    sessionPublicId: 'session-1',
    role: 'admin',
    active: true,
    sessionExpiresAt: NOW + 3_600_000,
    iamRevision: 2,
    permissions: ['ugc:read', 'ugc:create', 'ugc:manage-own'],
    stepUp: null,
    ...overrides,
  };
}

function banIntent() {
  return {
    contractVersion: 'lwcc.community.v2',
    action: 'users:ban',
    resource: { kind: 'user', id: 'target-1' },
    command: { expectedUserControlRevision: 0, reason: REASON },
  };
}

async function bindingFor(intent, overrides = {}) {
  return {
    reference: REFERENCE,
    userId: 'admin-1',
    sessionPublicId: 'session-1',
    role: 'admin',
    iamRevision: 2,
    authzRevision: 5,
    idempotencyKey: IDEMPOTENCY_KEY,
    intent,
    commandDigest: await stepUpDigest(intent),
    issuedAt: NOW - 10_000,
    expiresAt: NOW + 240_000,
    ...overrides,
  };
}

function runtime(intent, binding) {
  const current = principal();
  const signedClaims = {
    siteKey: HENGSHAN_PARK_SITE_KEY,
    subjectId: current.userId,
    sessionPublicId: current.sessionPublicId,
    role: current.role,
    iamRevision: current.iamRevision,
    authzRevision: 5,
    denied: false,
    canCreatePosts: true,
    sessionExpiresAt: current.sessionExpiresAt,
    grants: [{ capability: 'users:suspend', performanceIds: null }],
    issuedAt: NOW,
    expiresAt: NOW + 30_000,
  };
  const calls = { authenticate: 0, csrf: 0, resolveStepUp: 0, snapshot: 0 };
  const iam = {
    async authenticate(request) {
      calls.authenticate++;
      if (request.headers.get('Cookie') !== COOKIE) return null;
      return { ...current, permissions: [...current.permissions] };
    },
    async verifyCsrf(value, token) {
      calls.csrf++;
      return value.userId === current.userId && token === CSRF;
    },
    async resolveStepUp(request, value) {
      calls.resolveStepUp++;
      if (request.headers.get('Cookie') !== COOKIE) {
        throw new ApiFailure('unauthenticated');
      }
      const proof = {
        userId: value.userId, sessionPublicId: value.sessionPublicId, role: value.role,
        iamRevision: value.iamRevision, authzRevision: value.authzRevision,
        action: value.intent.action, resource: value.intent.resource,
        commandDigest: value.commandDigest,
        verifiedAt: NOW - 5_000, expiresAt: NOW + 120_000,
      };
      return { ...current, permissions: [...current.permissions], stepUp: proof };
    },
  };
  const deps = {
    now: () => NOW,
    adminOrigin: 'https://dashboard.livewith.cc',
    iam,
    identityAuthorization: {
      async resolve(value) {
        calls.snapshot++;
        assert.equal(value.userId, current.userId);
        return signSubjectSnapshot(SNAPSHOT_SECRET, signedClaims);
      },
    },
    stepUpAssertionSecret: SNAPSHOT_SECRET,
    stepUpRepository: {
      readiness: async () => ({ ready: true, reasons: [] }),
      getByKey: async (userId, key) => (userId === 'admin-1' && key === IDEMPOTENCY_KEY ? binding : null),
      getByReference: async (userId, reference) => (userId === 'admin-1' && reference === REFERENCE ? binding : null),
      create: async () => { throw new Error('not used'); },
    },
  };
  return { deps, calls, current };
}

function fetcherFor(handler) {
  return {
    async fetch(input, init = {}) {
      const request = input instanceof Request ? input : new Request(input, init);
      return handler(request);
    },
  };
}

function stepUpHeaders() {
  return {
    Cookie: COOKIE,
    Origin: 'https://dashboard.livewith.cc',
    'X-CSRF-Token': CSRF,
    'X-Expected-UserId': 'admin-1',
    'X-Expected-Session-Id': 'session-1',
    'X-Expected-IAM-Revision': '2',
    'X-Expected-Authz-Revision': '5',
    'X-LWCC-Step-Up-Reference': REFERENCE,
    'Idempotency-Key': IDEMPOTENCY_KEY,
  };
}

test('IDENTITY_SERVICE session endpoint returns live principal plus verified signed snapshot', async () => {
  const intent = banIntent();
  const binding = await bindingFor(intent);
  const { deps, calls } = runtime(intent, binding);
  const handler = createIdentityServiceHandler({ deps, secret: INTERNAL_SECRET, now: () => NOW });
  const client = createIdentityServiceClient({ secret: INTERNAL_SECRET, fetcher: fetcherFor(handler), now: () => NOW });
  const value = await client.authorizeSession({ Cookie: COOKIE, 'X-Evil': 'drop' });
  assert.equal(value.contractVersion, INTERNAL_SERVICE_VERSION);
  assert.equal(value.principal.userId, 'admin-1');
  assert.equal(value.principal.stepUp, null);
  assert.equal(value.snapshot.claims.siteKey, HENGSHAN_PARK_SITE_KEY);
  assert.equal(value.snapshot.claims.authzRevision, 5);
  assert.equal(calls.authenticate >= 1, true);
  assert.equal(calls.snapshot >= 1, true);
  // The snapshot signature is valid under the configured verification secret.
  const { verifySubjectSnapshot } = await import('@lwcc/identity-protocol/subject-snapshot');
  const verified = await verifySubjectSnapshot(SNAPSHOT_SECRET, value.snapshot, {
    siteKey: HENGSHAN_PARK_SITE_KEY, subjectId: 'admin-1', sessionPublicId: 'session-1',
  }, NOW);
  assert.equal(verified.authzRevision, 5);
  await assert.rejects(client.authorizeSession({ Cookie: 'invalid' }), error => error instanceof ApiFailure && error.code === 'unauthenticated');
});

test('IDENTITY_SERVICE rejects forged, missing, wrong-service and replayed internal authentication', async () => {
  const intent = banIntent();
  const binding = await bindingFor(intent);
  const { deps } = runtime(intent, binding);
  const handler = createIdentityServiceHandler({ deps, secret: INTERNAL_SECRET, now: () => NOW });
  const good = await createSignedInternalRequest({
    service: INTERNAL_SERVICES.identity, secret: INTERNAL_SECRET, method: 'POST',
    path: INTERNAL_IDENTITY_SERVICE_PATHS.sessionAuthorize,
    headers: { 'Content-Type': 'application/json', Cookie: COOKIE },
    body: encodeInternalJson({ contractVersion: INTERNAL_SERVICE_VERSION }), now: () => NOW,
  });
  const ok = await handler(good);
  assert.equal(ok.status, 200);
  const replay = await handler(good);
  assert.equal(replay.status, 401);
  const noHeaders = new Request('https://identity-service.internal' + INTERNAL_IDENTITY_SERVICE_PATHS.sessionAuthorize, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: encodeInternalJson({ contractVersion: INTERNAL_SERVICE_VERSION }),
  });
  assert.equal((await handler(noHeaders)).status, 401);
  for (const patch of [
    { [INTERNAL_SERVICE_HEADERS.signature]: '00'.repeat(32) },
    { [INTERNAL_SERVICE_HEADERS.service]: INTERNAL_SERVICES.hengshan },
    { [INTERNAL_SERVICE_HEADERS.version]: 'lwcc.internal-service.v0' },
    { [INTERNAL_SERVICE_HEADERS.timestamp]: String(NOW - 60_000) },
  ]) {
    const headers = new Headers(good.headers);
    for (const [name, value] of Object.entries(patch)) headers.set(name, value);
    const response = await handler(new Request(good.url, { method: 'POST', headers, body: encodeInternalJson({ contractVersion: INTERNAL_SERVICE_VERSION }) }));
    assert.equal(response.status, 401, JSON.stringify(patch));
  }
  const wrongPath = await handler(new Request('https://identity-service.internal/internal/identity-service/nope', {
    method: 'POST', headers: good.headers, body: encodeInternalJson({ contractVersion: INTERNAL_SERVICE_VERSION }),
  }));
  assert.equal(wrongPath.status, 404);
  const wrongSecret = await createSignedInternalRequest({
    service: INTERNAL_SERVICES.identity, secret: 'TEST ONLY another secret value 1234567890', method: 'POST',
    path: INTERNAL_IDENTITY_SERVICE_PATHS.sessionAuthorize,
    headers: { 'Content-Type': 'application/json', Cookie: COOKIE },
    body: encodeInternalJson({ contractVersion: INTERNAL_SERVICE_VERSION }), now: () => NOW,
  });
  assert.equal((await handler(wrongSecret)).status, 401);
});

test('IDENTITY_SERVICE CSRF verification is live and fail-closed', async () => {
  const intent = banIntent();
  const binding = await bindingFor(intent);
  const { deps, calls } = runtime(intent, binding);
  const handler = createIdentityServiceHandler({ deps, secret: INTERNAL_SECRET, now: () => NOW });
  const client = createIdentityServiceClient({ secret: INTERNAL_SECRET, fetcher: fetcherFor(handler), now: () => NOW });
  assert.deepEqual(await client.verifyCsrf({ Cookie: COOKIE, Origin: 'https://dashboard.livewith.cc' }, CSRF),
    { contractVersion: INTERNAL_SERVICE_VERSION, valid: true });
  assert.deepEqual(await client.verifyCsrf({ Cookie: COOKIE }, 'wrong'), { contractVersion: INTERNAL_SERVICE_VERSION, valid: false });
  assert.ok(calls.csrf >= 2);
  await assert.rejects(client.verifyCsrf({ Cookie: 'bad' }, CSRF), error => error instanceof ApiFailure && error.code === 'unauthenticated');
});

test('IDENTITY_SERVICE resolves Step-Up assertion material and rejects header/key/command mismatches', async () => {
  const intent = banIntent();
  const binding = await bindingFor(intent);
  const { deps, calls } = runtime(intent, binding);
  const handler = createIdentityServiceHandler({ deps, secret: INTERNAL_SECRET, now: () => NOW });
  const client = createIdentityServiceClient({ secret: INTERNAL_SECRET, fetcher: fetcherFor(handler), now: () => NOW });
  const result = await client.resolveStepUp(stepUpHeaders(), intent, IDEMPOTENCY_KEY, REFERENCE);
  assert.equal(result.contractVersion, INTERNAL_SERVICE_VERSION);
  assert.equal(result.proof.userId, 'admin-1');
  assert.equal(result.proof.action, 'users:ban');
  assert.equal(result.principal.stepUp.action, 'users:ban');
  assert.equal(result.execution.reference, REFERENCE);
  assert.equal(result.execution.commandDigest, await stepUpDigest(intent));
  assert.equal(result.execution.idempotencyKey, IDEMPOTENCY_KEY);
  assert.ok(calls.resolveStepUp >= 1);
  const claims = await verifyStepUpAssertion(SNAPSHOT_SECRET, result.assertion, {
    siteKey: stepUpSiteKey('users:ban'), action: 'users:ban', resourceId: stepUpResourceId(intent.resource),
    subjectId: 'admin-1', commandDigest: await stepUpDigest(intent), authzRevision: 5,
  }, NOW);
  assert.equal(claims.jti, stepUpAssertionJti(REFERENCE));
  assert.equal(claims.siteKey, 'passport');

  // Forged / missing reference, key or digest headers all fail before material is returned.
  const changed = structuredClone(intent);
  changed.command.reason = 'Different reason';
  await assert.rejects(client.resolveStepUp(stepUpHeaders(), changed, IDEMPOTENCY_KEY, REFERENCE),
    error => error instanceof ApiFailure && error.code === 'conflict');
  await assert.rejects(client.resolveStepUp({ ...stepUpHeaders(), 'X-CSRF-Token': 'wrong' }, intent, IDEMPOTENCY_KEY, REFERENCE),
    error => error instanceof ApiFailure && error.code === 'forbidden');
  // Directly omit / mismatch the evidence headers on an otherwise signed request.
  for (const [label, patch, expectedStatus, expectedCode] of [
    ['missing-reference', { 'X-LWCC-Step-Up-Reference': undefined }, 403, 'step_up_required'],
    ['missing-key', { 'Idempotency-Key': undefined }, 400, 'validation_failed'],
    ['key-mismatch', { 'Idempotency-Key': 'key-other-0000' }, 400, 'validation_failed'],
  ]) {
    const headers = stepUpHeaders();
    for (const [name, value] of Object.entries(patch)) {
      if (value === undefined) delete headers[name]; else headers[name] = value;
    }
    const internal = await createSignedInternalRequest({
      service: INTERNAL_SERVICES.identity, secret: INTERNAL_SECRET, method: 'POST',
      path: INTERNAL_IDENTITY_SERVICE_PATHS.stepUpResolve,
      headers: { 'Content-Type': 'application/json', ...headers },
      body: encodeInternalJson({ contractVersion: INTERNAL_SERVICE_VERSION, intent, key: IDEMPOTENCY_KEY }),
      now: () => NOW,
    });
    const response = await handler(new Request(internal));
    assert.equal(response.status, expectedStatus, label);
    assert.equal((await response.json()).error.code, expectedCode, label);
  }
});

test('IDENTITY_SERVICE binds Step-Up, snapshot and readiness reads; tampered signatures fail closed', async () => {
  const intent = banIntent();
  const binding = await bindingFor(intent);
  const { deps } = runtime(intent, binding);
  const handler = createIdentityServiceHandler({ deps, secret: INTERNAL_SECRET, now: () => NOW });
  const client = createIdentityServiceClient({ secret: INTERNAL_SECRET, fetcher: fetcherFor(handler), now: () => NOW });
  assert.deepEqual(await client.readStepUpBinding('admin-1', { reference: REFERENCE }),
    { contractVersion: INTERNAL_SERVICE_VERSION, binding });
  assert.deepEqual(await client.readStepUpBinding('admin-1', { key: IDEMPOTENCY_KEY }),
    { contractVersion: INTERNAL_SERVICE_VERSION, binding });
  assert.equal((await client.readStepUpBinding('admin-1', { reference: 'b'.repeat(42) + 'A' })).binding, null);
  assert.deepEqual(await client.readStepUpReadiness(), { contractVersion: INTERNAL_SERVICE_VERSION, ready: true, reasons: [] });

  // The client verifies the response HMAC; mutating a signed response body is rejected.
  const tampered = createIdentityServiceClient({
    secret: INTERNAL_SECRET, now: () => NOW,
    fetcher: fetcherFor(async request => {
      const response = await handler(request);
      const bytes = new Uint8Array(await response.arrayBuffer());
      if (response.status === 200) bytes[bytes.length - 2] ^= 1;
      return new Response(bytes, { status: response.status, headers: response.headers });
    }),
  });
  await assert.rejects(tampered.readStepUpReadiness(), error => error instanceof ApiFailure && error.code === 'service_unavailable');
});

test('IDENTITY_SERVICE proxy forwards only allowlisted headers and refuses arbitrary paths/redirects', async () => {
  const intent = banIntent();
  const binding = await bindingFor(intent);
  const { deps } = runtime(intent, binding);
  const seen = [];
  const handler = createIdentityServiceHandler({
    deps, secret: INTERNAL_SECRET, now: () => NOW,
    forward: async request => {
      seen.push(request);
      if (new URL(request.url).pathname === '/api/auth/redirect') {
        return new Response(null, { status: 302, headers: { Location: 'https://evil.example/' } });
      }
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: {
          'Content-Type': 'application/json', 'Set-Cookie': 'lwc_session=new; Path=/',
          'X-Evil': 'drop', 'X-LWCC-Internal-Signature': 'never-forward', Location: '/should-not-pass',
        },
      });
    },
  });
  const client = createIdentityServiceClient({ secret: INTERNAL_SECRET, fetcher: fetcherFor(handler), now: () => NOW });
  const response = await client.proxy(new Request('https://api.livewith.cc/api/auth/session?x=1', {
    headers: {
      Cookie: 'lwc_session=old', Origin: 'https://we.livewith.cc', 'X-Evil': 'drop',
      'X-LWCC-Internal-Signature': 'never-forward', 'X-Forwarded-Host': 'evil.example',
    },
  }));
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('set-cookie'), 'lwc_session=new; Path=/');
  assert.equal(response.headers.get('x-evil'), null);
  assert.equal(response.headers.get('location'), null);
  assert.equal(response.headers.get('x-lwcc-internal-signature'), null);
  assert.equal(seen.length, 1);
  assert.equal(seen[0].url, 'https://api.livewith.cc/api/auth/session?x=1');
  assert.equal(seen[0].headers.get('cookie'), 'lwc_session=old');
  assert.equal(seen[0].headers.get('origin'), 'https://we.livewith.cc');
  assert.equal(seen[0].headers.get('x-evil'), null);
  assert.equal(seen[0].headers.get('x-forwarded-host'), null);
  assert.ok([...seen[0].headers.keys()].every(name => !name.startsWith('x-lwcc-internal-')));

  await assert.rejects(client.proxy(new Request('https://api.livewith.cc/api/admin/users')), error => error instanceof ApiFailure && error.code === 'not_found');
  await assert.rejects(client.proxy(new Request('https://api.livewith.cc/api/auth/redirect')), error => error instanceof ApiFailure && error.code === 'service_unavailable');
});

test('IDENTITY_SERVICE maps upstream 5xx and timeouts to fail-closed service_unavailable', async () => {
  const intent = banIntent();
  const binding = await bindingFor(intent);
  const { deps } = runtime(intent, binding);
  const handler = createIdentityServiceHandler({ deps, secret: INTERNAL_SECRET, now: () => NOW });
  const timeoutClient = createIdentityServiceClient({
    secret: INTERNAL_SECRET, now: () => NOW, timeoutMs: 10,
    fetcher: { fetch: () => new Promise(() => {}) },
  });
  await assert.rejects(timeoutClient.readStepUpReadiness(), error => error instanceof ApiFailure && error.code === 'service_unavailable');
  const serverErrorClient = createIdentityServiceClient({
    secret: INTERNAL_SECRET, now: () => NOW,
    fetcher: fetcherFor(async () => new Response(JSON.stringify({ error: { code: 'service_unavailable', message: 'down' } }), {
      status: 503, headers: { 'Content-Type': 'application/json' },
    })),
  });
  await assert.rejects(serverErrorClient.readStepUpReadiness(), error => error instanceof ApiFailure && error.code === 'service_unavailable');

  // A snapshot signed with a different key is rejected by the verification path.
  const badSigner = runtime(intent, binding);
  badSigner.deps.identityAuthorization = {
    async resolve(value) {
      return signSubjectSnapshot(OTHER_SECRET, {
        siteKey: HENGSHAN_PARK_SITE_KEY, subjectId: value.userId, sessionPublicId: value.sessionPublicId,
        role: value.role, iamRevision: value.iamRevision, authzRevision: 5, denied: false, canCreatePosts: true,
        sessionExpiresAt: value.sessionExpiresAt, grants: [{ capability: 'users:suspend', performanceIds: null }],
        issuedAt: NOW, expiresAt: NOW + 30_000,
      });
    },
  };
  const badHandler = createIdentityServiceHandler({ deps: badSigner.deps, secret: INTERNAL_SECRET, now: () => NOW });
  const client = createIdentityServiceClient({ secret: INTERNAL_SECRET, fetcher: fetcherFor(badHandler), now: () => NOW });
  await assert.rejects(client.authorizeSession({ Cookie: COOKIE }), error => error instanceof ApiFailure && error.code === 'service_unavailable');
  void handler;
});

test('IDENTITY_SERVICE verifies a freshly signed snapshot with the clock read after signing', async () => {
  // Regression (dual-Worker D-3): the canonical resolver signs issuedAt with the
  // live clock after its D1 round trip. Sampling the handler clock at entry made
  // every freshly minted snapshot fail `not_yet_valid` once a millisecond passed.
  const intent = banIntent();
  const binding = await bindingFor(intent);
  const { deps } = runtime(intent, binding);
  let clock = NOW;
  const baseResolve = deps.identityAuthorization.resolve.bind(deps.identityAuthorization);
  deps.identityAuthorization = {
    async resolve(value) {
      const signed = await baseResolve(value);
      clock = NOW + 25;
      return signSubjectSnapshot(SNAPSHOT_SECRET, { ...signed.claims, issuedAt: clock, expiresAt: clock + 30_000 });
    },
  };
  // The handler clock advances only after the resolver signed; the verification
  // clock must therefore be read after signing (pre-fix this returned 503).
  const handler = createIdentityServiceHandler({ deps, secret: INTERNAL_SECRET, now: () => clock });
  const client = createIdentityServiceClient({ secret: INTERNAL_SECRET, fetcher: fetcherFor(handler), now: () => NOW });
  const value = await client.authorizeSession({ Cookie: COOKIE });
  assert.equal(value.contractVersion, INTERNAL_SERVICE_VERSION);
  assert.equal(value.principal.userId, 'admin-1');
  assert.equal(value.snapshot.claims.issuedAt, NOW + 25);
  assert.equal(value.snapshot.claims.authzRevision, 5);
});
