import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { registerHooks } from 'node:module';
import test from 'node:test';
import { transformSync } from 'esbuild';
import { BILI_AUTH_PATH, createAdminClient } from '../src/api.ts';
import { parseBiliAdminConfig, saveBiliProxy } from '../src/bili-auth-admin.ts';
import { createProductionDashboardRegistry } from '../src/dashboard-registry.ts';
import { createAdminSession } from '../src/session.ts';

const hooks = registerHooks({
  load(url, context, next) {
    if (url.endsWith('/passport-admin.css')) return { format: 'module', source: '', shortCircuit: true };
    if (url.endsWith('/AdminConfirmDialog.tsx?bili-proxy-test')) {
      const source = transformSync(readFileSync(new URL(url), 'utf8'), { loader: 'tsx', jsx: 'automatic', format: 'esm' }).code;
      return { format: 'module', source, shortCircuit: true };
    }
    return next(url, context);
  },
});
let adminActionError;
try { ({ adminActionError } = await import('../src/AdminConfirmDialog.tsx?bili-proxy-test')); }
finally { hooks.deregister(); }

const relay = 'https://bili-relay.example.test/forward';
const direct = {
  mode: 'disabled', enabled: false, ready: false, enterpriseReady: false, methods: [],
  dmEnabled: true, danmakuEnabled: true, defaultMethod: 'danmaku',
  bot: { uid: '', name: '', face: '' }, room: { realRoomId: '', title: '', anchorName: '' }, roomInput: '',
  codePrefix: 'LWCC', codeTtlSeconds: 300, ttlSeconds: 300, guidanceDm: '', guidanceDanmaku: '',
  cookieConfigured: false, cookieMasked: '', refreshTokenConfigured: false,
  proxyUrl: '', proxySecretConfigured: false, proxySecretMasked: '',
  lastProbe: { at: '', ok: false, message: '' }, revision: 1, identityRevision: 2, updatedAt: '', updatedBy: null,
};

test('Bili proxy parsing preserves the configured state and rejects a malformed mask or field', () => {
  const raw = { ...direct, proxyUrl: relay, proxySecretConfigured: true, proxySecretMasked: '********' };
  assert.deepEqual(parseBiliAdminConfig(raw), raw);
  assert.deepEqual(parseBiliAdminConfig(direct), direct);
  for (const patch of [{ proxyUrl: null }, { proxySecretConfigured: 'true' }, { proxySecretMasked: 'not-a-mask' }]) {
    assert.throws(() => parseBiliAdminConfig({ ...raw, ...patch }), { code: 'invalid_response' });
  }
});

test('proxy writes omit a retained secret, explicitly clear both fields, and verify receipts', async () => {
  const writes = [];
  let response = { ...direct, proxyUrl: relay, proxySecretConfigured: true, proxySecretMasked: '********', revision: 2 };
  const transport = { async write(path, method, patch, parse) {
    writes.push({ path, method, patch });
    return parse(response, 200);
  } };
  const input = 'https://BILI-RELAY.example.test:443/v1/../forward';
  const saved = await saveBiliProxy(transport, direct, { proxyUrl: input, proxySecret: 'fixture-test-key' });
  assert.deepEqual(writes[0], { path: BILI_AUTH_PATH, method: 'PUT', patch: { proxyUrl: input, proxySecret: 'fixture-test-key', expectedRevision: 1 } });
  response = { ...saved, revision: 3 };
  const retained = await saveBiliProxy(transport, saved, { proxyUrl: relay });
  assert.deepEqual(writes[1].patch, { proxyUrl: relay, expectedRevision: 2 });
  assert.equal(retained.proxySecretConfigured, true);
  response = { ...direct, revision: 4 };
  const cleared = { proxyUrl: '', proxySecret: '' };
  assert.deepEqual(await saveBiliProxy(transport, retained, cleared), response);
  assert.deepEqual(writes[2].patch, { ...cleared, expectedRevision: 3 });
  response = { ...response, proxyUrl: relay };
  await assert.rejects(saveBiliProxy(transport, retained, cleared), { code: 'invalid_response' });
});

test('the real Dashboard API client and confirmation formatter preserve only safe proxy diagnostics', async () => {
  let detailCode = 'proxy_http_403';
  let requests = 0;
  const client = createAdminClient({ fetch: async (path, init) => {
    ++requests;
    assert.equal(path, BILI_AUTH_PATH);
    assert.equal(init.method, 'PUT');
    return Response.json({ error: { code: 'bili_room_resolve_failed', detailCode,
      message: 'unsanitized response content', requestId: 'bili-proxy-test' } }, { status: 503 });
  } });
  createProductionDashboardRegistry(client, createAdminSession(client));
  const update = () => client.request(BILI_AUTH_PATH, { method: 'PUT',
    headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ expectedRevision: 1, roomInput: '78' }) });
  await assert.rejects(update(), failure => {
    assert.equal(failure.error.detailCode, detailCode);
    assert.match(failure.message, /FaaS.*proxy_http_403/u);
    assert.equal(adminActionError(failure), failure.message);
    return true;
  });
  detailCode = 'proxy_http_403 with unsafe appended text';
  await assert.rejects(update(), failure => {
    assert.equal(failure.error, undefined);
    assert.doesNotMatch(adminActionError(failure), /unsafe appended text|unsanitized response content/);
    return true;
  });
  assert.equal(requests, 2);
});
