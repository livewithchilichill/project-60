import test from 'node:test';
import assert from 'node:assert/strict';
import {
  HENGSHAN_PROXY_REQUEST_HEADERS, HENGSHAN_PROXY_RESPONSE_HEADERS,
  IDENTITY_PROXY_REQUEST_HEADERS, IDENTITY_PROXY_RESPONSE_HEADERS,
  INTERNAL_HENGSHAN_SERVICE_PATHS, INTERNAL_IDENTITY_SERVICE_PATHS,
  INTERNAL_SERVICE_HEADERS, INTERNAL_SERVICE_LIMITS, INTERNAL_SERVICE_VERSION, INTERNAL_SERVICES,
  InternalServiceError, callInternalService, createInternalReplayCache, createSignedInternalRequest,
  createSignedInternalResponse, encodeInternalJson, isAllowedHengshanAdminPath, isAllowedIdentityProxyPath,
  matchHengshanServiceRoute, matchIdentityServiceRoute, parseInternalJson, pickAllowlistedHeaders,
  verifyInternalServiceRequest,
} from '@lwcc/identity-protocol/internal-service';

const secret = 'TEST ONLY internal-service shared secret 0123456789';
const otherSecret = 'TEST ONLY different internal secret 9876543210';
const now = 1_800_000_000_000;

function fetcherFor(handler) {
  return {
    async fetch(input, init = {}) {
      const request = new Request(input, init);
      return handler(request);
    },
  };
}

test('identity proxy path whitelist admits only auth/account/step-up and rejects admin/user paths', () => {
  for (const [method, path] of [
    ['GET', '/api/auth/session'],
    ['POST', '/api/auth/sign-in/username'],
    ['GET', '/api/auth/callback/google'],
    ['GET', '/api/account'],
    ['PATCH', '/api/account/profile'],
    ['POST', '/api/account/avatar'],
    ['GET', '/api/account/avatar/user-1'],
    ['GET', '/api/admin/step-up/readiness'],
    ['POST', '/api/admin/step-up/challenges'],
    ['POST', '/api/admin/step-up/verify-password'],
  ]) assert.equal(isAllowedIdentityProxyPath(method, path), true, `${method} ${path}`);
  for (const [method, path] of [
    ['GET', '/api/admin/users'],
    ['GET', '/api/admin/me'],
    ['POST', '/api/admin/step-up/other'],
    ['GET', '/api/admin/step-up/challenges'],
    ['POST', '/api/admin/step-up/readiness'],
    ['GET', '/api/community/feed'],
    ['GET', '/api/auth/../admin/users'],
    ['GET', '/api/auth/%2e%2e/admin/users'],
    ['GET', '/api/auth//session'],
    ['GET', '/api/auth/session/'],
    ['OPTIONS', '/api/auth/session'],
  ]) assert.equal(isAllowedIdentityProxyPath(method, path), false, `${method} ${path}`);
  assert.equal(matchIdentityServiceRoute('POST', INTERNAL_IDENTITY_SERVICE_PATHS.sessionAuthorize)?.operation, 'session_authorize');
  assert.equal(matchIdentityServiceRoute('GET', INTERNAL_IDENTITY_SERVICE_PATHS.sessionAuthorize), null);
  assert.equal(matchIdentityServiceRoute('GET', `${INTERNAL_IDENTITY_SERVICE_PATHS.proxyPrefix}/api/admin/users`), null);
  assert.equal(matchIdentityServiceRoute('POST', `${INTERNAL_IDENTITY_SERVICE_PATHS.proxyPrefix}/api/admin/step-up/challenges`)?.publicPath,
    '/api/admin/step-up/challenges');
});

test('hengshan proxy path whitelist admits first-station admin APIs and rejects identity/community/unknown paths', () => {
  for (const [method, path] of [
    ['GET', '/api/admin/moderation'],
    ['POST', '/api/admin/moderation/batch'],
    ['GET', '/api/admin/moderation/operations/by-key'],
    ['GET', '/api/admin/posts/post-1/moderation'],
    ['POST', '/api/admin/posts/post-1/approve'],
    ['POST', '/api/admin/posts/post-1/restore'],
    ['GET', '/api/admin/comments/moderation/queue'],
    ['POST', '/api/admin/comments/comment-1/approve'],
    ['GET', '/api/admin/comments/comment-1/moderation-detail'],
    ['GET', '/api/admin/reports'],
    ['POST', '/api/admin/reports/report-1/triage'],
    ['GET', '/api/admin/appeals'],
    ['POST', '/api/admin/appeals/appeal-1/review'],
    ['GET', '/api/admin/media/tasks'],
    ['POST', '/api/admin/media/tasks/task-1/retry'],
    ['POST', '/api/admin/media/reconcile'],
    ['GET', '/api/admin/posts/post-1/media'],
    ['GET', '/api/admin/media/motion/policy'],
    ['PUT', '/api/admin/media/motion/policy'],
    ['GET', '/api/admin/media/motion/credits'],
    ['POST', '/api/admin/media/motion/credits'],
    ['GET', '/api/admin/policies/moderation'],
    ['PUT', '/api/admin/policies/moderation'],
    ['GET', '/api/admin/performances/show-1/policy'],
    ['PUT', '/api/admin/performances/show-1/policy'],
    ['GET', '/api/admin/content-safety/status'],
    ['PUT', '/api/admin/content-safety/policies/post'],
    ['POST', '/api/admin/content-safety/rules'],
    ['DELETE', '/api/admin/content-safety/rules/rule-1'],
    ['GET', '/api/admin/content-safety/assessments'],
    ['GET', '/api/admin/site-scopes'],
    ['GET', '/api/admin/passport/performances'],
    ['GET', '/api/admin/audit'],
  ]) assert.equal(isAllowedHengshanAdminPath(method, path), true, `${method} ${path}`);
  for (const [method, path] of [
    ['GET', '/api/admin/users'],
    ['POST', '/api/admin/users/user-1/ban'],
    ['GET', '/api/admin/cards'],
    ['GET', '/api/admin/me'],
    ['GET', '/api/community/feed'],
    ['GET', '/api/auth/session'],
    ['POST', '/api/admin/posts/post-1/approve/extra'],
    ['GET', '/api/admin/posts/../users'],
    ['GET', '/api/admin/posts/%2e%2e/users'],
    ['GET', '/api/admin/media/tasks/task-1/retry'],
  ]) assert.equal(isAllowedHengshanAdminPath(method, path), false, `${method} ${path}`);
  assert.equal(matchHengshanServiceRoute('POST', INTERNAL_HENGSHAN_SERVICE_PATHS.projectionPush)?.operation, 'projection_push');
  assert.equal(matchHengshanServiceRoute('GET', `${INTERNAL_HENGSHAN_SERVICE_PATHS.proxyPrefix}/api/admin/users`), null);
});

test('signed internal request verifies and rejects missing, forged, tampered and replayed envelopes', async () => {
  const cache = createInternalReplayCache();
  const path = INTERNAL_IDENTITY_SERVICE_PATHS.sessionAuthorize;
  const request = await createSignedInternalRequest({
    service: INTERNAL_SERVICES.identity, secret, method: 'POST', path,
    headers: { 'Content-Type': 'application/json', Cookie: 'lwc_session=token' },
    body: encodeInternalJson({ contractVersion: INTERNAL_SERVICE_VERSION }),
    now: () => now,
  });
  const verified = await verifyInternalServiceRequest(request.clone(), {
    service: INTERNAL_SERVICES.identity, secret, now: () => now, replayCache: cache,
  });
  assert.equal(verified.operation, 'session_authorize');
  assert.deepEqual(parseInternalJson(verified.body), { contractVersion: INTERNAL_SERVICE_VERSION });
  await assert.rejects(
    verifyInternalServiceRequest(request.clone(), { service: INTERNAL_SERVICES.identity, secret, now: () => now, replayCache: cache }),
    error => error instanceof InternalServiceError && error.code === 'unauthorized' && error.status === 401,
  );

  for (const name of Object.values(INTERNAL_SERVICE_HEADERS).slice(0, 5)) {
    const headers = new Headers(request.headers);
    headers.delete(name);
    await assert.rejects(
      verifyInternalServiceRequest(new Request(request.url, { method: 'POST', headers, body: encodeInternalJson({ contractVersion: INTERNAL_SERVICE_VERSION }) }),
        { service: INTERNAL_SERVICES.identity, secret, now: () => now }),
      error => error instanceof InternalServiceError && error.code === 'unauthorized',
      `missing ${name}`,
    );
  }
  const tampered = new Headers(request.headers);
  const validBody = encodeInternalJson({ contractVersion: INTERNAL_SERVICE_VERSION });
  await assert.rejects(
    verifyInternalServiceRequest(new Request(request.url, { method: 'POST', headers: tampered,
      body: encodeInternalJson({ contractVersion: INTERNAL_SERVICE_VERSION, extra: true }) }),
    { service: INTERNAL_SERVICES.identity, secret, now: () => now }),
    error => error instanceof InternalServiceError && error.code === 'unauthorized',
  );
  for (const patch of [
    { [INTERNAL_SERVICE_HEADERS.signature]: '00'.repeat(32) },
    { [INTERNAL_SERVICE_HEADERS.service]: 'hengshan-service' },
    { [INTERNAL_SERVICE_HEADERS.version]: 'lwcc.internal-service.v0' },
    { [INTERNAL_SERVICE_HEADERS.nonce]: 'not-a-valid-nonce' },
    { [INTERNAL_SERVICE_HEADERS.timestamp]: String(now - INTERNAL_SERVICE_LIMITS.clockSkewMs - 1) },
  ]) {
    const headers = new Headers(request.headers);
    for (const [key, value] of Object.entries(patch)) headers.set(key, value);
    await assert.rejects(
      verifyInternalServiceRequest(new Request(request.url, { method: 'POST', headers, body: validBody }),
        { service: INTERNAL_SERVICES.identity, secret, now: () => now }),
      error => error instanceof InternalServiceError && error.code === 'unauthorized',
      JSON.stringify(patch),
    );
  }
  await assert.rejects(
    verifyInternalServiceRequest(request.clone(), { service: INTERNAL_SERVICES.identity, secret: otherSecret, now: () => now }),
    error => error instanceof InternalServiceError && error.code === 'unauthorized',
  );
});

test('unsigned paths, methods and non-JSON internal requests fail closed before work', async () => {
  await assert.rejects(
    createSignedInternalRequest({
      service: INTERNAL_SERVICES.identity, secret, method: 'GET', path: '/internal/identity-service/unknown', now: () => now,
    }),
    error => error instanceof InternalServiceError && error.code === 'not_found',
  );
  await assert.rejects(
    createSignedInternalRequest({
      service: INTERNAL_SERVICES.identity, secret, method: 'POST',
      path: `${INTERNAL_IDENTITY_SERVICE_PATHS.proxyPrefix}/api/admin/users`,
      headers: { 'Content-Type': 'application/json' }, body: '{}', now: () => now,
    }),
    error => error instanceof InternalServiceError && error.code === 'not_found',
  );
  const noJson = await createSignedInternalRequest({
    service: INTERNAL_SERVICES.identity, secret, method: 'POST', path: INTERNAL_IDENTITY_SERVICE_PATHS.sessionAuthorize,
    headers: { 'Content-Type': 'text/plain' }, body: 'plain', now: () => now,
  });
  await assert.rejects(
    verifyInternalServiceRequest(noJson, { service: INTERNAL_SERVICES.identity, secret, now: () => now }),
    error => error instanceof InternalServiceError && error.code === 'invalid_request',
  );
  await assert.rejects(
    createSignedInternalRequest({
      service: INTERNAL_SERVICES.hengshan, secret, method: 'POST', path: INTERNAL_IDENTITY_SERVICE_PATHS.sessionAuthorize,
      headers: { 'Content-Type': 'application/json' }, body: encodeInternalJson({ contractVersion: INTERNAL_SERVICE_VERSION }),
      now: () => now,
    }),
    error => error instanceof InternalServiceError && error.code === 'not_found',
  );
});

test('signed responses round-trip and tampered, redirected, failed or timed-out upstreams fail closed', async () => {
  const path = INTERNAL_IDENTITY_SERVICE_PATHS.sessionAuthorize;
  const server = async request => {
    const verified = await verifyInternalServiceRequest(request, { service: INTERNAL_SERVICES.identity, secret, now: () => now });
    return createSignedInternalResponse({
      request: verified, secret, status: 200, now: () => now,
      headers: { 'Content-Type': 'application/json', 'Set-Cookie': 'a=b', 'X-Not-Allowed': 'leak' },
      body: encodeInternalJson({ ok: true, cookieHeader: verified.headers.get('Cookie') }),
    });
  };
  const client = {
    service: INTERNAL_SERVICES.identity, secret, fetcher: fetcherFor(server), now: () => now,
  };
  const result = await callInternalService(client, {
    method: 'POST', path, headers: { 'Content-Type': 'application/json', Cookie: 'lwc_session=token' },
    body: encodeInternalJson({ contractVersion: INTERNAL_SERVICE_VERSION }),
  });
  assert.equal(result.status, 200);
  assert.deepEqual(parseInternalJson(result.body), { ok: true, cookieHeader: 'lwc_session=token' });
  assert.equal(result.headers.get('set-cookie'), 'a=b');

  const tamperedBody = callInternalService({
    ...client,
    fetcher: fetcherFor(async request => {
      const response = await server(request);
      const body = Uint8Array.from(new Uint8Array(await response.arrayBuffer()));
      body[body.length - 1] ^= 1;
      return new Response(body, { status: response.status, headers: response.headers });
    }),
  }, {
    method: 'POST', path, headers: { 'Content-Type': 'application/json' }, body: encodeInternalJson({ contractVersion: INTERNAL_SERVICE_VERSION }),
  });
  await assert.rejects(tamperedBody, error => error instanceof InternalServiceError && error.code === 'invalid_response');

  await assert.rejects(
    callInternalService({
      ...client,
      fetcher: fetcherFor(async () => new Response(null, { status: 302, headers: { Location: 'https://evil.example/' } })),
    }, { method: 'POST', path, headers: { 'Content-Type': 'application/json' }, body: encodeInternalJson({ contractVersion: INTERNAL_SERVICE_VERSION }) }),
    error => error instanceof InternalServiceError && error.code === 'redirect_refused',
  );

  await assert.rejects(
    callInternalService({
      ...client, timeoutMs: 10,
      fetcher: { fetch: () => new Promise(() => {}) },
    }, { method: 'POST', path, headers: { 'Content-Type': 'application/json' }, body: encodeInternalJson({ contractVersion: INTERNAL_SERVICE_VERSION }) }),
    error => error instanceof InternalServiceError && error.code === 'timeout',
  );
});

test('proxy header allowlists strip internal auth, arbitrary and hop-by-hop headers', () => {
  const source = new Headers({
    Cookie: 'lwc_session=token', Origin: 'https://we.livewith.cc', Accept: 'application/json',
    'X-CSRF-Token': 'csrf', 'X-Forwarded-Host': 'evil.example', 'X-Evil': '1',
    'X-LWCC-Internal-Signature': 'secret', 'X-LWCC-Step-Up-Reference': 'ref',
    Authorization: 'Bearer auth-token',
  });
  const identity = pickAllowlistedHeaders(source, IDENTITY_PROXY_REQUEST_HEADERS);
  assert.equal(identity.get('cookie'), 'lwc_session=token');
  assert.equal(identity.get('origin'), 'https://we.livewith.cc');
  assert.equal(identity.get('x-csrf-token'), 'csrf');
  assert.equal(identity.get('x-lwcc-step-up-reference'), 'ref');
  assert.equal(identity.get('authorization'), 'Bearer auth-token');
  assert.equal(identity.get('x-forwarded-host'), null);
  assert.equal(identity.get('x-evil'), null);
  assert.equal(identity.get('x-lwcc-internal-signature'), null);

  const hengshan = pickAllowlistedHeaders(source, HENGSHAN_PROXY_REQUEST_HEADERS);
  assert.equal(hengshan.get('cookie'), 'lwc_session=token');
  assert.equal(hengshan.get('x-csrf-token'), 'csrf');
  assert.equal(hengshan.get('authorization'), null, 'admin proxy never forwards bearer credentials');
  assert.equal(hengshan.get('x-forwarded-host'), null);
  assert.equal(hengshan.get('x-evil'), null);
  assert.equal(hengshan.get('x-lwcc-internal-signature'), null);

  const response = new Response(null, {
    status: 302,
    headers: { Location: 'https://evil.example', 'Set-Cookie': 'a=b', 'Content-Type': 'text/plain', 'X-Internal': 'x' },
  });
  const identityResponse = pickAllowlistedHeaders(response.headers, IDENTITY_PROXY_RESPONSE_HEADERS);
  assert.equal(identityResponse.get('set-cookie'), 'a=b');
  assert.equal(identityResponse.get('location'), null);
  assert.equal(identityResponse.get('x-internal'), null);
  const hengshanResponse = pickAllowlistedHeaders(response.headers, HENGSHAN_PROXY_RESPONSE_HEADERS);
  assert.equal(hengshanResponse.get('set-cookie'), null);
  assert.equal(hengshanResponse.get('location'), null);
  assert.equal(hengshanResponse.get('content-type'), 'text/plain');
});

test('Step-Up intent envelopes can carry the bounded 256 KiB command size; GET bodies are refused', async () => {
  const path = INTERNAL_IDENTITY_SERVICE_PATHS.stepUpResolve;
  const large = encodeInternalJson({
    contractVersion: INTERNAL_SERVICE_VERSION,
    intent: { contractVersion: 'lwcc.community.v2', action: 'users:ban', resource: { kind: 'user', id: 'u1' }, command: { reason: 'x'.repeat(70_000) } },
    key: 'large-command-key-0001',
  });
  assert.ok(large.byteLength > INTERNAL_SERVICE_LIMITS.jsonBytes);
  const request = await createSignedInternalRequest({
    service: INTERNAL_SERVICES.identity, secret, method: 'POST', path,
    headers: { 'Content-Type': 'application/json' }, body: large, now: () => now,
  });
  const verified = await verifyInternalServiceRequest(request, {
    service: INTERNAL_SERVICES.identity, secret, now: () => now,
  });
  assert.equal(verified.body.byteLength, large.byteLength);
  assert.equal(verified.operation, 'step_up_resolve');
  await assert.rejects(
    createSignedInternalRequest({
      service: INTERNAL_SERVICES.identity, secret, method: 'GET',
      path: `${INTERNAL_IDENTITY_SERVICE_PATHS.proxyPrefix}/api/auth/session`,
      headers: { 'Content-Type': 'application/json' }, body: '{}', now: () => now,
    }),
    error => error instanceof InternalServiceError && error.code === 'invalid_request',
  );
});
