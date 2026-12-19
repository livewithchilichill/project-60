import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createConfiguredSiteActionPolicy, parseConfiguredSiteActionPolicy, parseSiteActionPolicyDescriptor,
} from '../src/site-action-policy-config.ts';
import { createControlReconcileTrigger, RECONCILE_PATH } from '../src/control-reconcile.ts';
import { configuredRuntimeOrigins } from '../src/worker.ts';

const APPROVE = { capability: 'content:review', volunteerAllowed: true };
const HIDE = { capability: 'content:hide', adminOnly: true };
const BATCH = {
  action: 'moderation:batch', resourceKind: 'post', itemActionField: 'action',
  itemIdField: 'postId', itemInputField: 'input', embeddedDigestField: 'commandDigest',
};

test('site action policy descriptor validates untrusted deployment config and stays fail-closed', () => {
  const descriptor = parseSiteActionPolicyDescriptor({
    actions: { 'posts:approve': APPROVE, 'posts:hide': HIDE, 'moderation:batch': { capability: null, volunteerAllowed: true } },
    batch: BATCH,
  });
  assert.ok(descriptor);
  const policy = createConfiguredSiteActionPolicy(descriptor);
  assert.equal(policy.capability('posts:approve'), 'content:review');
  assert.equal(policy.capability('posts:hide'), 'content:hide');
  assert.equal(policy.capability('moderation:batch'), null);
  assert.equal(policy.capability('unknown:action'), null);
  assert.equal(policy.volunteerAllowed('posts:approve'), true);
  assert.equal(policy.volunteerAllowed('posts:hide'), false);
  assert.equal(policy.adminOnly('posts:hide'), true);
  assert.equal(policy.adminOnly('posts:approve'), false);
  assert.equal(policy.requiresExistingTarget('media:retry'), false);
  assert.equal(policy.batch?.isBatch('moderation:batch'), true);
  assert.equal(policy.batch?.isBatch('posts:approve'), false);
  assert.equal(policy.batch?.embeddedDigest({
    contractVersion: 'lwcc.community.v2', action: 'moderation:batch', resource: { kind: 'batch', id: 'b' },
    command: { commandDigest: 'a'.repeat(64), items: [] },
  }), 'a'.repeat(64));
  // The JSON environment value round-trips; missing or malformed values disable site actions.
  assert.ok(parseConfiguredSiteActionPolicy(JSON.stringify(descriptor)));
  assert.equal(parseConfiguredSiteActionPolicy(undefined), undefined);
  assert.equal(parseConfiguredSiteActionPolicy(''), undefined);
  assert.equal(parseConfiguredSiteActionPolicy('{not json'), undefined);
  assert.equal(parseConfiguredSiteActionPolicy(JSON.stringify({ actions: {} })), undefined);
  // Invalid capability, unknown action, extra keys and batch targets are all rejected.
  assert.equal(parseSiteActionPolicyDescriptor({ actions: { 'posts:approve': { capability: 'root' } } }), null);
  assert.equal(parseSiteActionPolicyDescriptor({ actions: { 'posts:approve': { capability: 'content:review', extra: true } } }), null);
  assert.equal(parseSiteActionPolicyDescriptor({ actions: { BadAction: { capability: 'content:review' } } }), null);
  assert.equal(parseSiteActionPolicyDescriptor({ actions: { 'posts:approve': { capability: 'content:review' } }, extra: 1 }), null);
  assert.equal(parseSiteActionPolicyDescriptor({ actions: { 'posts:approve': { capability: 'content:review' } }, batch: { ...BATCH, action: 'moderation:other' } }), null);
  assert.equal(parseSiteActionPolicyDescriptor({ actions: { 'posts:approve': { capability: 'content:review' } }, batch: { ...BATCH, action: 'moderation:batch' } }), null);
  assert.equal(parseSiteActionPolicyDescriptor({ actions: { 'posts:approve': { capability: 'content:review', volunteerAllowed: 'yes' } } }), null);
});

test('control reconcile trigger signs a self-dispatch, awaits inline without ctx and rides waitUntil with ctx', async () => {
  const secret = 'TEST ONLY reconcile trigger secret ' + 'r'.repeat(32);
  const deps = { adminControlReconcile: { secret, repository: {}, iam: {} } };
  const seen = [];
  const entryFetch = async (request) => {
    seen.push(request);
    return Response.json({ status: 'settled' });
  };
  const inline = createControlReconcileTrigger(deps, secret, entryFetch, 'https://dashboard.livewith.cc');
  const pending = inline('op-inline-0001');
  assert.ok(pending instanceof Promise, 'without an ExecutionContext the trigger returns the reconcile promise');
  await pending;
  assert.equal(seen.length, 1);
  const request = seen[0];
  assert.equal(request.method, 'POST');
  assert.equal(request.url, `https://dashboard.livewith.cc${RECONCILE_PATH}`);
  assert.equal(request.headers.get('Content-Type'), 'application/json');
  assert.match(request.headers.get('X-LWCC-Reconcile-Signature') ?? '', /^[a-f0-9]{64}$/);
  assert.match(request.headers.get('X-LWCC-Reconcile-Nonce') ?? '', /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/);
  assert.equal(await request.text(), JSON.stringify({ operationId: 'op-inline-0001' }));
  // With an ExecutionContext the work is handed to waitUntil and the trigger returns undefined.
  let waited = null;
  const deferred = createControlReconcileTrigger(deps, secret, entryFetch, 'https://dashboard.livewith.cc', {
    waitUntil(promise) { waited = promise; },
  });
  const result = deferred('op-deferred-0002');
  assert.equal(result, undefined);
  assert.ok(waited instanceof Promise);
  await waited;
  assert.equal(seen.length, 2);
  assert.equal(await seen[1].text(), JSON.stringify({ operationId: 'op-deferred-0002' }));
  // A failing dispatch is swallowed onto the durable outbox path (never rejects the trigger).
  const failing = createControlReconcileTrigger(deps, secret, async () => { throw new Error('dispatch down'); });
  await assert.doesNotReject(async () => { await failing('op-failing-0003'); });
});

test('configured runtime origins resolve from env values independent of the request host', () => {
  const loopback = {
    LOCAL_ONLY: 'true',
    PASSPORT_ORIGIN: 'http://127.0.0.1:8789', ADMIN_ORIGIN: 'http://127.0.0.1:8788',
    PUBLIC_ORIGIN: 'http://127.0.0.1:5174', MAP_ORIGIN: 'http://127.0.0.1:5173',
    API_ORIGIN: 'http://127.0.0.1:8787', MEDIA_PUBLIC_BASE_URL: 'http://127.0.0.1:8790',
    CARDS_ORIGIN: 'http://127.0.0.1:8791',
  };
  const origins = configuredRuntimeOrigins(loopback, true);
  assert.equal(origins.passportOrigin, 'http://127.0.0.1:8789');
  assert.equal(origins.adminOrigin, 'http://127.0.0.1:8788');
  assert.equal(origins.publicOrigin, 'http://127.0.0.1:5174');
  assert.equal(origins.apiOrigin, 'http://127.0.0.1:8787');
  // Production https origins resolve without a loopback probe.
  const prod = configuredRuntimeOrigins({
    PASSPORT_ORIGIN: 'https://passport.livewith.cc', ADMIN_ORIGIN: 'https://dashboard.livewith.cc',
    PUBLIC_ORIGIN: 'https://we.livewith.cc', MAP_ORIGIN: 'https://livewith.cc', API_ORIGIN: 'https://api.livewith.cc',
    MEDIA_PUBLIC_BASE_URL: 'https://media.livewith.cc', CARDS_ORIGIN: 'https://i.livewith.cc',
  }, false);
  assert.equal(prod.passportOrigin, 'https://passport.livewith.cc');
  assert.equal(prod.adminOrigin, 'https://dashboard.livewith.cc');
  assert.equal(prod.publicOrigin, 'https://we.livewith.cc');
  // Non-loopback http origins stay rejected in LOCAL_ONLY and a missing config stays empty.
  const rejected = configuredRuntimeOrigins({ LOCAL_ONLY: 'true', PASSPORT_ORIGIN: 'http://passport.livewith.cc' }, true);
  assert.equal(rejected.passportOrigin, undefined);
  assert.deepEqual(configuredRuntimeOrigins({}, true), {});
});
