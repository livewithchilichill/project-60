import test from 'node:test';
import assert from 'node:assert/strict';
import {
  INTERNAL_SERVICE_VERSION, INTERNAL_SERVICES,
  createSignedInternalResponse, encodeInternalJson, verifyInternalServiceRequest,
} from '@lwcc/identity-protocol/internal-service';
import worker, { createPassportMediaStorage } from '../src/worker.ts';
import { createProject60WorkerApp } from '../src/worker-app.ts';

const ORIGINS = {
  LOCAL_ONLY: 'true',
  PUBLIC_ORIGIN: 'http://we.localhost:8787',
  MAP_ORIGIN: 'http://map.localhost:8787',
  API_ORIGIN: 'http://api.localhost:8787',
  ADMIN_ORIGIN: 'http://dashboard.localhost:8787',
  PASSPORT_ORIGIN: 'http://passport.localhost:8787',
  MEDIA_PUBLIC_BASE_URL: 'http://media.localhost:8787',
};

function assets() {
  return {
    async fetch(request) {
      const pathname = new URL(request.url).pathname;
      if (pathname === '/admin/index.html') {
        return new Response('<html><body>dashboard-shell</body></html>', {
          status: 200, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'public, max-age=60' },
        });
      }
      return new Response('missing', { status: 404, headers: { 'Content-Type': 'text/plain' } });
    },
  };
}

function r2Bucket(entries = {}) {
  return {
    entries,
    async get(key) {
      const value = entries[key];
      if (!value) return null;
      return { httpMetadata: { contentType: value.contentType }, async arrayBuffer() { return Uint8Array.from(value.bytes).buffer; } };
    },
    async head(key) {
      const value = entries[key];
      return value ? { size: value.bytes.length, httpMetadata: { contentType: value.contentType } } : null;
    },
    async put(key, body, options) {
      entries[key] = { bytes: new Uint8Array(body), contentType: options.httpMetadata.contentType };
    },
    async delete(key) { delete entries[key]; },
  };
}

test('project-60 standalone host faces serve passport/dashboard and deny unknown hosts', async () => {
  const env = { ...ORIGINS, ASSETS: assets() };
  const passportHealth = await worker.fetch(new Request('http://passport.localhost:8787/api/passport/health'), env);
  assert.equal(passportHealth.status, 200);
  const health = await passportHealth.json();
  assert.equal(health.engine, 'not_ready');
  assert.equal(health.registration, true);
  assert.equal(health.resetDelivery, 'not_ready');
  const page = await worker.fetch(new Request('http://passport.localhost:8787/login'), env);
  assert.equal(page.status, 200);
  assert.match(page.headers.get('Content-Type'), /text\/html/);
  assert.match(page.headers.get('Content-Security-Policy'), /frame-ancestors 'none'/);
  await assert.doesNotReject(page.text());

  const dashboardRoot = await worker.fetch(new Request('http://dashboard.localhost:8787/'), env);
  assert.equal(dashboardRoot.status, 302);
  assert.equal(dashboardRoot.headers.get('Location'), '/admin/');
  const asset = await worker.fetch(new Request('http://dashboard.localhost:8787/admin/index.html'), env);
  assert.equal(asset.status, 200);
  assert.equal(await asset.text(), '<html><body>dashboard-shell</body></html>');
  assert.match(asset.headers.get('Content-Security-Policy'), /img-src[^;]*http:\/\/api\.localhost:8787/);
  const adminHealth = await (await worker.fetch(new Request('http://dashboard.localhost:8787/api/admin/health'), env)).json();
  assert.deepEqual(adminHealth, { control: false, batch: false, stepUp: false, identity: 'unavailable' });
  assert.equal((await worker.fetch(new Request('http://unknown.localhost:8787/api/admin/health'), env)).status, 404);
  assert.equal((await worker.fetch(new Request('http://passport.localhost:8787/api/community/health'), env)).status, 404);
  assert.equal((await worker.fetch(new Request('https://passport.localhost/api/passport/health'), env)).status, 404,
    'non-local http origin must be rejected unless LOCAL_ONLY allows loopback http');
});

test('project-60 standalone app mounts an explicit external admin proxy plugin without hardcoded site business', async () => {
  const plain = createProject60WorkerApp();
  const builtIn = await plain.request('https://dashboard.livewith.cc/api/admin/ilwcc/overview');
  assert.equal(builtIn.status, 404, 'standalone core must not embed iLwCC admin routes');

  let receivedDependencies = null;
  const extended = createProject60WorkerApp({
    adminProxyPlugins: [
      (app, dependencies) => {
        receivedDependencies = dependencies;
        app.get('/api/admin/external-site/overview', c => c.json({ mounted: true }));
      },
    ],
  });
  const response = await extended.request('https://dashboard.livewith.cc/api/admin/external-site/overview');
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { mounted: true });
  assert.ok(receivedDependencies);
});

test('project-60 internal IDENTITY_SERVICE route rejects unsigned/wrong paths before host work', async () => {
  const env = { ...ORIGINS, ASSETS: assets() };
  const noAuth = await worker.fetch(new Request('http://dashboard.localhost:8787/internal/identity-service/session/authorize', {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ contractVersion: INTERNAL_SERVICE_VERSION }),
  }), env);
  assert.equal(noAuth.status, 401);
  const wrongPath = await worker.fetch(new Request('http://dashboard.localhost:8787/internal/identity-service/unknown', {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}',
  }), env);
  assert.equal(wrongPath.status, 404);
  const proxyNoAuth = await worker.fetch(new Request('http://dashboard.localhost:8787/internal/identity-service/proxy/api/admin/users'), env);
  assert.equal(proxyNoAuth.status, 404);
});

test('project-60 dashboard proxies whitelisted first-station admin APIs over HENGSHAN_SERVICE only', async () => {
  const internalSecret = 'TEST ONLY standalone p60 hengshan proxy secret 0123456789';
  const seen = [];
  const hengshan = {
    async fetch(input, init = {}) {
      const request = input instanceof Request ? input : new Request(input, init);
      const verified = await verifyInternalServiceRequest(request, {
        service: INTERNAL_SERVICES.hengshan, secret: internalSecret, now: Date.now,
      });
      seen.push({
        operation: verified.operation,
        path: verified.publicPath,
        headers: new Headers(verified.headers),
      });
      return createSignedInternalResponse({
        request: verified, secret: internalSecret, status: 200, now: Date.now,
        headers: { 'Content-Type': 'application/json' },
        body: encodeInternalJson({ ok: true, path: verified.publicPath }),
      });
    },
  };
  const env = { ...ORIGINS, ASSETS: assets(), HENGSHAN_SERVICE: hengshan, INTERNAL_SERVICE_SECRET: internalSecret };
  const response = await worker.fetch(new Request('http://dashboard.localhost:8787/api/admin/moderation?page=1', {
    headers: {
      Cookie: 'lwc_session=test', Origin: 'http://dashboard.localhost:8787',
      'X-CSRF-Token': 'csrf', 'X-Expected-UserId': 'admin-1', 'X-Expected-Session-Id': 'session-1',
      'X-Expected-IAM-Revision': '2', 'X-Expected-Authz-Revision': '5',
      'X-LWCC-Step-Up-Reference': 'a'.repeat(43), 'X-Evil': 'drop', Authorization: 'Bearer browser',
    },
  }), env);
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { ok: true, path: '/api/admin/moderation' });
  assert.equal(seen.length, 1);
  assert.equal(seen[0].operation, 'proxy');
  assert.equal(seen[0].headers.get('cookie'), 'lwc_session=test');
  assert.equal(seen[0].headers.get('x-expected-userid'), 'admin-1');
  assert.equal(seen[0].headers.get('x-evil'), null);
  assert.equal(seen[0].headers.get('authorization'), null);
  assert.equal(seen[0].headers.get('x-lwcc-internal-signature')?.length, 64);

  const audit = await worker.fetch(new Request('http://dashboard.localhost:8787/api/admin/audit?action=posts%3Aapprove', {
    headers: { Cookie: 'lwc_session=test', Origin: 'http://dashboard.localhost:8787' },
  }), env);
  assert.equal(audit.status, 200);
  assert.equal(seen.length, 2);
  assert.equal(seen[1].path, '/api/admin/audit');

  // `/api/admin/me` stays on project-60 and is never sent to the site service.
  const me = await worker.fetch(new Request('http://dashboard.localhost:8787/api/admin/me'), env);
  assert.equal(me.status, 503);
  assert.equal(seen.length, 2);
  // Non-whitelisted admin path stays local as well.
  const users = await worker.fetch(new Request('http://dashboard.localhost:8787/api/admin/users'), env);
  assert.notEqual(users.status, 200);
  assert.equal(seen.length, 2);
});

test('passport media storage supports config-driven primary-then-legacy dual read', async () => {
  const primaryEntries = {};
  const legacyEntries = {
    'legacy/avatars/user-1': { bytes: [1, 2, 3], contentType: 'image/png' },
    'legacy/passport-gallery/g1': { bytes: [4, 5], contentType: 'image/jpeg' },
  };
  const primary = r2Bucket(primaryEntries);
  const legacy = r2Bucket(legacyEntries);
  const storage = createPassportMediaStorage(primary, {
    legacyBucket: legacy, legacyPrefix: 'legacy/', legacyRead: true,
  });
  const readLegacy = await storage.getObject('avatars/user-1');
  assert.deepEqual([...readLegacy.body], [1, 2, 3]);
  assert.equal(readLegacy.contentType, 'image/png');
  assert.deepEqual(await storage.headObject('avatars/user-1'), { bytes: 3, contentType: 'image/png' });

  await storage.putObject('avatars/user-1', new Uint8Array([9]), 'image/webp');
  const primaryRead = await storage.getObject('avatars/user-1');
  assert.deepEqual([...primaryRead.body], [9], 'primary wins after migration write');
  assert.equal(primaryRead.contentType, 'image/webp');
  assert.equal(legacyEntries['avatars/user-1'], undefined, 'writes never go to legacy bucket');
  await storage.deleteObject('avatars/user-1');
  assert.equal(await storage.getObject('avatars/user-1'), null);
  assert.equal(await storage.headObject('avatars/user-1'), null);
  assert.equal(legacyEntries['legacy/avatars/user-1'], undefined,
    'deleting during the dual-read window also removes the legacy copy, so it cannot resurrect');

  const readDisabled = createPassportMediaStorage(primary, {
    legacyBucket: legacy, legacyPrefix: 'legacy/', legacyRead: false,
  });
  assert.equal(await readDisabled.getObject('passport-gallery/g1'), null);
  const noPrefix = createPassportMediaStorage(primary, { legacyBucket: legacy, legacyPrefix: 'legacy/' });
  assert.equal(await noPrefix.getObject('missing'), null);
});

test('passport media fallback is opt-in and limited to avatars/ and passport-gallery/ keys', async () => {
  const primaryEntries = {};
  const legacyEntries = {};
  const primary = r2Bucket(primaryEntries);
  const legacy = r2Bucket(legacyEntries);
  legacyEntries['legacy/avatars/user-1'] = { bytes: [1], contentType: 'image/png' };
  legacyEntries['legacy/passport-gallery/g1'] = { bytes: [2], contentType: 'image/jpeg' };
  legacyEntries['legacy/media/community-photo.jpg'] = { bytes: [3], contentType: 'image/jpeg' };
  legacyEntries['legacy/live-photos/community-motion.mp4'] = { bytes: [4], contentType: 'video/mp4' };
  legacyEntries['legacy/avatars-evil/escape'] = { bytes: [5], contentType: 'image/png' };
  legacyEntries['legacy/avatars/../escape'] = { bytes: [6], contentType: 'image/png' };

  const defaultOff = createPassportMediaStorage(primary, { legacyBucket: legacy, legacyPrefix: 'legacy/' });
  assert.equal(await defaultOff.getObject('avatars/user-1'), null, 'fallback defaults to off');
  assert.equal(await defaultOff.headObject('passport-gallery/g1'), null);
  const explicitFalse = createPassportMediaStorage(primary, {
    legacyBucket: legacy, legacyPrefix: 'legacy/', legacyRead: false,
  });
  assert.equal(await explicitFalse.getObject('avatars/user-1'), null);

  const dualRead = createPassportMediaStorage(primary, {
    legacyBucket: legacy, legacyPrefix: 'legacy/', legacyRead: true,
  });
  assert.deepEqual([...(await dualRead.getObject('avatars/user-1')).body], [1]);
  assert.deepEqual([...(await dualRead.getObject('passport-gallery/g1')).body], [2]);
  assert.deepEqual(await dualRead.headObject('passport-gallery/g1'), { bytes: 1, contentType: 'image/jpeg' });
  for (const foreignKey of ['media/community-photo.jpg', 'live-photos/community-motion.mp4',
    'avatars-evil/escape', 'avatars/../escape', 'avatars/', 'passport-gallery/']) {
    assert.equal(await dualRead.getObject(foreignKey), null, `${foreignKey} must not fall back to legacy`);
    assert.equal(await dualRead.headObject(foreignKey), null, `${foreignKey} must not head legacy`);
  }
  assert.ok(legacyEntries['legacy/media/community-photo.jpg'], 'community media object remains untouched');
  assert.ok(legacyEntries['legacy/live-photos/community-motion.mp4'], 'community motion object remains untouched');
});

test('passport media delete removes the legacy copy first and has no resurrection path', async () => {
  const primaryEntries = {
    'avatars/user-1': { bytes: [9], contentType: 'image/png' },
  };
  const legacyEntries = {
    'legacy/avatars/user-1': { bytes: [1], contentType: 'image/png' },
    'legacy/passport-gallery/g1': { bytes: [2], contentType: 'image/jpeg' },
    'legacy/media/community-photo.jpg': { bytes: [3], contentType: 'image/jpeg' },
  };
  const primary = r2Bucket(primaryEntries);
  const legacy = r2Bucket(legacyEntries);
  const storage = createPassportMediaStorage(primary, {
    legacyBucket: legacy, legacyPrefix: 'legacy/', legacyRead: true,
  });

  await storage.deleteObject('avatars/user-1');
  assert.equal(primaryEntries['avatars/user-1'], undefined);
  assert.equal(legacyEntries['legacy/avatars/user-1'], undefined);
  assert.equal(await storage.getObject('avatars/user-1'), null, 'deleted avatar cannot resurrect from legacy');
  assert.equal(await storage.headObject('avatars/user-1'), null);

  // A primary-missing legacy-only object must also be tombstoned by delete.
  await storage.deleteObject('passport-gallery/g1');
  assert.equal(legacyEntries['legacy/passport-gallery/g1'], undefined);
  assert.equal(await storage.getObject('passport-gallery/g1'), null);
  assert.ok(legacyEntries['legacy/media/community-photo.jpg'], 'non-whitelisted community object is never deleted');

  // Legacy cleanup happens before primary deletion: if cleanup fails, the
  // primary object stays present and visible; retry completes the deletion.
  primaryEntries['avatars/user-2'] = { bytes: [8], contentType: 'image/png' };
  legacyEntries['legacy/avatars/user-2'] = { bytes: [7], contentType: 'image/png' };
  const originalDelete = legacy.delete;
  let failLegacyDelete = true;
  legacy.delete = async (key) => {
    if (failLegacyDelete) throw new Error('legacy delete unavailable');
    return originalDelete(key);
  };
  await assert.rejects(storage.deleteObject('avatars/user-2'), /legacy delete unavailable/);
  assert.ok(primaryEntries['avatars/user-2'], 'primary object survives a failed legacy cleanup');
  assert.ok(legacyEntries['legacy/avatars/user-2']);
  assert.deepEqual([...(await storage.getObject('avatars/user-2')).body], [8]);
  failLegacyDelete = false;
  await storage.deleteObject('avatars/user-2');
  assert.equal(primaryEntries['avatars/user-2'], undefined);
  assert.equal(legacyEntries['legacy/avatars/user-2'], undefined);
  assert.equal(await storage.getObject('avatars/user-2'), null);
});

test('passport media delete still tombstones legacy copies after fallback is disabled', async () => {
  const primaryEntries = {};
  const legacyEntries = { 'legacy/avatars/user-3': { bytes: [3], contentType: 'image/png' } };
  const primary = r2Bucket(primaryEntries);
  const legacy = r2Bucket(legacyEntries);
  const storage = createPassportMediaStorage(primary, {
    legacyBucket: legacy, legacyPrefix: 'legacy/', legacyRead: false,
  });
  assert.equal(await storage.getObject('avatars/user-3'), null, 'fallback must stay off in steady state');
  await storage.deleteObject('avatars/user-3');
  assert.equal(legacyEntries['legacy/avatars/user-3'], undefined,
    'delete tombstones the legacy copy so a later rollback/re-enable cannot resurrect it');
  assert.equal(await storage.getObject('avatars/user-3'), null);
});
