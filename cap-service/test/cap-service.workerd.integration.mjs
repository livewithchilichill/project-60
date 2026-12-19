import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';
import { unstable_splitSqlQuery } from 'wrangler';
import {
  hashwxHash,
  hashwxReady,
  hashwxSeed,
  hashwxTarget,
} from 'capjs-core';

const capRoot = fileURLToPath(new URL('..', import.meta.url));
const workerBundle = path.join(capRoot, 'dist', 'index.js');
const migrationPath = path.join(capRoot, 'migrations', '0001_cap_init.sql');
const localAssets = path.join(capRoot, 'src', 'assets');
const require = createRequire(import.meta.url);

const databaseId = '00000000-0000-0000-0000-000000000002';
const adminToken = `admin-${'a'.repeat(48)}`;
const masterSecret = `master-${'m'.repeat(48)}`;
const bootstrapSecret = `bootstrap-${'b'.repeat(40)}`;
const allowedOrigin = 'https://passport.test.livewith.cc';
const alternateOrigin = 'https://api.test.livewith.cc';
const deniedOrigin = 'https://denied.test.livewith.cc';
const baseUrl = 'http://cap.test';

function jsonInit(body, headers = {}) {
  return {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...headers,
    },
    body: JSON.stringify(body),
  };
}

async function readJson(response, expectedStatus) {
  const text = await response.text();
  assert.equal(
    response.status,
    expectedStatus,
    `unexpected status ${response.status}: ${text}`,
  );
  assert.match(
    response.headers.get('Content-Type') ?? '',
    /^application\/json\b/,
  );
  return JSON.parse(text);
}

function assetExpectation(name, contentType, etag) {
  return { name, contentType, etag };
}

test('bundled CAP Worker uses real workerd, D1, wasm assets, admin APIs, and atomic verification', {
  timeout: 180_000,
}, async t => {
  const [bundle, migrationSql] = await Promise.all([
    readFile(workerBundle, 'utf8'),
    readFile(migrationPath, 'utf8'),
  ]);
  const modules = [{ type: 'ESModule', path: workerBundle, contents: bundle }];
  for (const [file, type] of [
    ['widget.asset', 'Text'],
    ['floating.asset', 'Text'],
    ['browser-hashwx.wasm', 'Data'],
    ['cap_wasm_bg.wasm', 'Data'],
    ['hashwx.wasm', 'CompiledWasm'],
  ]) {
    const fileName = [...bundle.matchAll(/from "\.\/([a-f0-9]{40}-[^"/]+)"/g)]
      .map(match => match[1]).find(name => name.slice(41) === file);
    assert.ok(fileName, `missing bundled module ${file}`);
    modules.push({ type, path: path.join(path.dirname(workerBundle), fileName) });
  }
  let mf;
  t.after(async () => {
    await mf?.dispose();
  });

  mf = new Miniflare(convertV4MiniflareOptions({
    modules,
    modulesRoot: path.dirname(workerBundle),
    compatibilityDate: '2026-10-06',
    compatibilityFlags: ['nodejs_compat'],
    d1Databases: { CAP_DB: databaseId },
    bindings: {
      CAP_SECRET: masterSecret,
      CAP_ADMIN_TOKEN: adminToken,
      CAP_BOOTSTRAP_SITE_KEY: 'passport',
      CAP_BOOTSTRAP_SECRET: bootstrapSecret,
      CAP_BOOTSTRAP_ALLOWED_ORIGINS: allowedOrigin,
      CAP_CHALLENGE_RATE_LIMIT: '1000',
      CAP_REDEEM_RATE_LIMIT: '1000',
      CAP_SITEVERIFY_RATE_LIMIT: '1000',
    },
  }));

  const db = await mf.getD1Database('CAP_DB');
  let siteKey;

  async function request(pathname, init) {
    return mf.dispatchFetch(`${baseUrl}${pathname}`, init);
  }

  async function requestJson(pathname, init, expectedStatus = 200) {
    return readJson(await request(pathname, init), expectedStatus);
  }

  function adminInit(init = {}) {
    const headers = new Headers(init.headers);
    headers.set('Authorization', `Bearer ${adminToken}`);
    return { ...init, headers };
  }

  function adminJson(pathname, init, expectedStatus = 200) {
    return requestJson(pathname, adminInit(init), expectedStatus);
  }

  async function challenge(origin = allowedOrigin) {
    const response = await request(`/${siteKey}/challenge`, {
      method: 'POST',
      headers: { Origin: origin },
    });
    return { response, body: await readJson(response, 200) };
  }

  async function solveHashwx(payload) {
    const challengeBytes = Uint8Array.from(Buffer.from(payload.c, 'hex'));
    const state = await hashwxReady();
    const target = hashwxTarget(payload.d);
    const noncesPerHash = BigInt(payload.n);

    for (let nonce = 0n; nonce < 1_000_000n; nonce += 1n) {
      const seed = hashwxSeed(challengeBytes, nonce / noncesPerHash);
      if (hashwxHash(state, seed, nonce) <= target) return { nonce: String(nonce) };
    }
    throw new Error('HashWX test solver exhausted its nonce budget');
  }

  async function acquireSolvedChallenge() {
    const { body } = await challenge();
    assert.equal(body.format, 2);
    assert.ok(body.challenges.length > 0);
    const solutions = [];
    for (const entry of body.challenges) {
      assert.equal(entry.protocol, 'hashwx');
      solutions.push(await solveHashwx(entry.payload));
    }
    return { token: body.token, solutions };
  }

  async function redeemResponse(token, solutions) {
    return request(
      `/${siteKey}/redeem`,
      jsonInit({ token, solutions }, { Origin: allowedOrigin }),
    );
  }

  async function siteverify(secret, token, origin) {
    return request(
      `/${siteKey}/siteverify`,
      jsonInit(
        { secret, response: token },
        origin ? { Origin: origin } : {},
      ),
    );
  }

  async function acquireVerificationToken() {
    const solved = await acquireSolvedChallenge();
    const response = await redeemResponse(solved.token, solved.solutions);
    const body = await readJson(response, 200);
    assert.equal(body.success, true);
    assert.equal(typeof body.token, 'string');
    return body.token;
  }

  let siteSecret;
  let rotatedSecret;
  let firstRaceToken;

  await t.test('health is 503 on an empty D1 and 200 after migration 0001', async () => {
    const live = await requestJson('/health/live');
    assert.equal(live.status, 'ok');
    assert.equal(live.service, 'lwcc-cap');

    const emptyReady = await requestJson('/health/ready', undefined, 503);
    assert.equal(emptyReady.status, 'not_ready');
    assert.equal(emptyReady.dependencies.schema, 'missing');
    assert.deepEqual(
      emptyReady.dependencies.missingTables,
      [
        'cap_site_keys',
        'cap_nonces',
        'cap_tokens',
        'cap_events',
        'cap_rate_limits',
      ],
    );

    const emptyHealth = await requestJson('/health', undefined, 503);
    assert.equal(emptyHealth.status, 'not_ready');

    await db.batch(unstable_splitSqlQuery(migrationSql).map(statement => db.prepare(statement)));

    const ready = await requestJson('/health/ready');
    assert.equal(ready.status, 'ready');
    assert.equal(ready.dependencies.schema, 'ready');
    assert.deepEqual(ready.dependencies.missingTables, []);
    assert.equal(ready.dependencies.adminCredentials, 'configured');

    const health = await requestJson('/health');
    assert.equal(health.status, 'ready');
  });

  await t.test('bootstrap provisions a default site with instrumentation', async () => {
    const response = await request('/passport/challenge', {
      method: 'POST',
      headers: { Origin: allowedOrigin },
    });
    const body = await readJson(response, 200);
    assert.ok(body.challenges.some(entry => entry.protocol === 'instrumentation'));
    const list = await adminJson('/api/v1/admin/keys');
    assert.ok(list.keys.some(entry => entry.siteKey === 'passport' && entry.enabled));
  });

  await t.test('serves exact pinned widget, floating, HashWX, and SHA wasm bytes with immutable headers', async () => {
    const cases = [
      {
        ...assetExpectation(
          '/assets/widget.js',
          'text/javascript; charset=utf-8',
          '"cap-widget-0.1.65"',
        ),
        expectedPath: require.resolve('cap-widget/cap.min.js'),
      },
      {
        ...assetExpectation(
          '/assets/floating.js',
          'text/javascript; charset=utf-8',
          '"cap-widget-floating-0.1.65"',
        ),
        expectedPath: require.resolve('cap-widget/cap-floating.min.js'),
      },
      {
        ...assetExpectation(
          '/assets/cap_wasm_bg.wasm',
          'application/wasm',
          '"cap-wasm-browser-0.0.8"',
        ),
        expectedPath: require.resolve('@cap.js/wasm/browser/cap_wasm_bg.wasm'),
        localPath: path.join(localAssets, 'cap_wasm_bg.wasm'),
      },
      {
        ...assetExpectation(
          '/assets/hashwx.wasm',
          'application/wasm',
          '"cap-wasm-hashwx-browser-0.0.8"',
        ),
        expectedPath: require.resolve('@cap.js/wasm/browser/hashwx.wasm'),
        localPath: path.join(localAssets, 'browser-hashwx.wasm'),
      },
    ];

    for (const expected of cases) {
      const response = await request(expected.name);
      assert.equal(response.status, 200, expected.name);
      assert.equal(response.headers.get('Content-Type'), expected.contentType);
      assert.equal(
        response.headers.get('Cache-Control'),
        'public, max-age=31536000, immutable',
      );
      assert.equal(response.headers.get('Cross-Origin-Resource-Policy'), 'cross-origin');
      assert.equal(response.headers.get('Access-Control-Allow-Origin'), '*');
      assert.equal(response.headers.get('X-Content-Type-Options'), 'nosniff');
      assert.equal(response.headers.get('ETag'), expected.etag);

      const served = Buffer.from(await response.arrayBuffer());
      const pinned = await readFile(expected.expectedPath);
      assert.equal(served.length, pinned.length, `${expected.name} byte length`);
      assert.equal(served.equals(pinned), true, `${expected.name} bytes differ from package`);

      if (expected.localPath) {
        const local = await readFile(expected.localPath);
        assert.equal(local.equals(pinned), true, `${expected.localPath} is stale`);
      }
      if (expected.name.endsWith('.wasm')) {
        assert.deepEqual([...served.subarray(0, 4)], [0x00, 0x61, 0x73, 0x6d]);
      }
    }

    const missing = await request('/assets/not-present.wasm');
    assert.equal(missing.status, 404);
  });

  await t.test('admin bearer auth denies upstream access and CRUD never lists secrets', async () => {
    const missingAuth = await request('/api/v1/admin/overview');
    const missingBody = await readJson(missingAuth, 401);
    assert.deepEqual(missingBody, { success: false, error: 'Unauthorized' });
    assert.equal(
      missingAuth.headers.get('WWW-Authenticate'),
      'Bearer realm="lwcc-cap-admin"',
    );

    const wrongAuth = await request('/api/v1/admin/overview', {
      headers: { Authorization: `Bearer ${'z'.repeat(64)}` },
    });
    assert.equal(wrongAuth.status, 401);
    assert.deepEqual(await readJson(wrongAuth, 401), {
      success: false,
      error: 'Unauthorized',
    });

    const created = await adminJson('/api/v1/admin/keys', jsonInit({
      name: 'Integration test',
      allowedOrigins: [allowedOrigin],
      protocol: 'hashwx',
      difficulty: 7,
      sha256Fallback: false,
      instrumentation: false,
      blockAutomatedBrowsers: false,
      enabled: true,
    }), 201);
    assert.match(created.key.siteKey, /^[0-9a-f]{10}$/);
    siteKey = created.key.siteKey;
    assert.equal(created.key.name, 'Integration test');
    assert.deepEqual(created.key.allowedOrigins, [allowedOrigin]);
    assert.equal(created.key.protocol, 'hashwx');
    assert.equal(created.key.difficulty, 7);
    assert.equal(created.key.sha256Fallback, false);
    assert.equal(created.key.instrumentation, false);
    assert.equal(created.key.blockAutomatedBrowsers, false);
    assert.equal(created.key.enabled, true);
    assert.match(created.secret, /^sk-[A-Za-z0-9_-]{43}$/);
    siteSecret = created.secret;

    const list = await adminJson('/api/v1/admin/keys');
    const listed = list.keys.find(entry => entry.siteKey === siteKey);
    assert.ok(listed);
    assert.equal(listed.protocol, 'hashwx');
    assert.equal(listed.difficulty, 7);
    assert.equal(listed.sha256Fallback, false);
    assert.equal(listed.instrumentation, false);
    assert.equal(JSON.stringify(list).includes(siteSecret), false);
    assert.equal(Object.hasOwn(listed, 'secret'), false);

    const patched = await adminJson(
      `/api/v1/admin/keys/${siteKey}`,
      {
        ...jsonInit({
          allowedOrigins: [allowedOrigin, alternateOrigin],
          difficulty: 8,
          sha256Fallback: false,
          instrumentation: false,
          enabled: true,
        }),
        method: 'PATCH',
      },
    );
    assert.deepEqual(patched.key.allowedOrigins, [allowedOrigin, alternateOrigin]);
    assert.equal(patched.key.protocol, 'hashwx');
    assert.equal(patched.key.difficulty, 8);
    assert.equal(patched.key.sha256Fallback, false);
    assert.equal(patched.key.instrumentation, false);

    const beforeEvents = await adminJson('/api/v1/admin/overview');
    assert.ok(beforeEvents.siteCounts.total >= 2);
    assert.ok(beforeEvents.siteCounts.enabled >= 2);
    assert.equal(typeof beforeEvents.generatedAt, 'number');
  });

  await t.test('public CORS allows configured origins and rejects missing or foreign origins', async () => {
    const { response } = await challenge();
    assert.equal(response.headers.get('Access-Control-Allow-Origin'), allowedOrigin);
    assert.equal(response.headers.get('Access-Control-Allow-Methods'), 'POST, OPTIONS');
    assert.equal(response.headers.get('Access-Control-Allow-Headers'), 'Content-Type');
    assert.match(response.headers.get('Vary') ?? '', /(^|,\s*)Origin(?:,|$)/);

    const preflight = await request(`/${siteKey}/challenge`, {
      method: 'OPTIONS',
      headers: { Origin: allowedOrigin },
    });
    assert.equal(preflight.status, 204);
    assert.equal(preflight.headers.get('Access-Control-Allow-Origin'), allowedOrigin);
    assert.equal(await preflight.text(), '');

    const denied = await request(`/${siteKey}/challenge`, {
      method: 'POST',
      headers: { Origin: deniedOrigin },
    });
    assert.equal(denied.status, 403);
    assert.equal(denied.headers.get('Access-Control-Allow-Origin'), null);
    assert.deepEqual(await readJson(denied, 403), {
      success: false,
      error: 'Origin is not allowed',
    });

    const missingOrigin = await request(`/${siteKey}/challenge`, { method: 'POST' });
    assert.equal(missingOrigin.status, 403);
    assert.deepEqual(await readJson(missingOrigin, 403), {
      success: false,
      error: 'Origin is required',
    });
  });

  await t.test('real capjs-core HashWX proof solves once and redeem is atomic under races', async () => {
    const solved = await acquireSolvedChallenge();
    const responses = await Promise.all([
      redeemResponse(solved.token, solved.solutions),
      redeemResponse(solved.token, solved.solutions),
    ]);
    const statuses = responses.map(response => response.status).sort();
    assert.deepEqual(statuses, [200, 400]);

    const bodies = await Promise.all(responses.map(response => response.json()));
    const success = bodies.find(body => body.success === true);
    const rejected = bodies.find(body => body.success === false);
    assert.ok(success);
    assert.equal(typeof success.token, 'string');
    assert.equal(typeof success.expires, 'number');
    assert.deepEqual(rejected, {
      success: false,
      error: 'Invalid solution',
      reason: 'already_redeemed',
    });
    firstRaceToken = success.token;
  });

  await t.test('siteverify validates secret rotation and consumes a token exactly once under races', async () => {
    const rotated = await adminJson(
      `/api/v1/admin/keys/${siteKey}/rotate-secret`,
      { method: 'POST' },
    );
    assert.equal(rotated.success, true);
    assert.equal(rotated.siteKey, siteKey);
    assert.equal(typeof rotated.secret, 'string');
    assert.notEqual(rotated.secret, siteSecret);
    rotatedSecret = rotated.secret;

    const oldSecret = await siteverify(siteSecret, firstRaceToken);
    assert.equal(oldSecret.status, 403);
    assert.deepEqual(await readJson(oldSecret, 403), {
      success: false,
      error: 'Invalid site secret',
    });

    const responses = await Promise.all([
      request(`/${siteKey}/siteverify`, {
        method: 'POST',
        body: new URLSearchParams({ secret: rotatedSecret, response: firstRaceToken }),
      }),
      siteverify(rotatedSecret, firstRaceToken),
    ]);
    assert.deepEqual(
      responses.map(response => response.status).sort(),
      [200, 404],
    );
    const bodies = await Promise.all(responses.map(response => response.json()));
    assert.deepEqual(bodies.find(body => body.success === true), { success: true, siteKey, riskFlags: [] });
    assert.ok(bodies.some(body => (
      body.success === false && body.error === 'Token not found'
    )));

    const replay = await siteverify(rotatedSecret, firstRaceToken);
    assert.equal(replay.status, 404);
    assert.deepEqual(await readJson(replay, 404), {
      success: false,
      error: 'Token not found',
    });
  });

  await t.test('siteverify rejects malformed, missing, expired, and disabled-site tokens', async () => {
    const forged = await siteverify(rotatedSecret, `${'0'.repeat(16)}:${'0'.repeat(30)}`);
    assert.deepEqual(await readJson(forged, 404), { success: false, error: 'Token not found' });
    const malformed = await siteverify(rotatedSecret, 'not-a-token');
    assert.equal(malformed.status, 404);
    assert.deepEqual(await readJson(malformed, 404), {
      success: false,
      error: 'Token not found',
    });

    const missingToken = await request(
      `/${siteKey}/siteverify`,
      jsonInit({ secret: rotatedSecret }),
    );
    assert.equal(missingToken.status, 400);
    assert.deepEqual(await readJson(missingToken, 400), {
      success: false,
      error: 'token is required',
    });

    const expiringToken = await acquireVerificationToken();
    await db.prepare(`UPDATE cap_tokens
      SET expires_at_ms = ?
      WHERE site_key = ?`)
      .bind(Date.now() - 1, siteKey)
      .run();
    const expired = await siteverify(rotatedSecret, expiringToken);
    assert.equal(expired.status, 404);
    assert.deepEqual(await readJson(expired, 404), {
      success: false,
      error: 'Token not found',
    });

    const disabledToken = await acquireVerificationToken();
    await adminJson(
      `/api/v1/admin/keys/${siteKey}`,
      {
        ...jsonInit({ enabled: false }),
        method: 'PATCH',
      },
    );
    const disabledChallenge = await request(`/${siteKey}/challenge`, {
      method: 'POST',
      headers: { Origin: allowedOrigin },
    });
    assert.equal(disabledChallenge.status, 403);
    const disabledVerify = await siteverify(rotatedSecret, disabledToken);
    assert.equal(disabledVerify.status, 403);

    await adminJson(
      `/api/v1/admin/keys/${siteKey}`,
      {
        ...jsonInit({ enabled: true }),
        method: 'PATCH',
      },
    );
    const reenabledVerify = await siteverify(rotatedSecret, disabledToken);
    assert.equal(reenabledVerify.status, 200);
    assert.deepEqual(await readJson(reenabledVerify, 200), {
      success: true,
      siteKey,
      riskFlags: [],
    });
  });

  await t.test('admin events cursor and overview reflect real outcomes without raw IPs', async () => {
    const firstPage = await adminJson(
      `/api/v1/admin/events?siteKey=${siteKey}&limit=2`,
    );
    assert.equal(firstPage.events.length, 2);
    assert.equal(firstPage.hasMore, true);
    assert.ok(firstPage.nextCursor);
    for (const event of firstPage.events) {
      assert.equal(event.siteKey, siteKey);
      assert.match(event.ipPrefix, /^(unknown|[0-9a-f:.]+(?:\/24|\/64)?)$/);
      assert.equal(typeof event.eventType, 'string');
      assert.equal(typeof event.id, 'string');
    }

    const secondPage = await adminJson(
      `/api/v1/admin/events?siteKey=${siteKey}&limit=2&cursor=${firstPage.nextCursor}`,
    );
    assert.equal(secondPage.events.length, 2);
    assert.equal(
      secondPage.events.some(event => (
        firstPage.events.some(first => first.id === event.id)
      )),
      false,
    );
    assert.ok(
      secondPage.events.every(event => event.id < firstPage.nextCursor),
    );

    const verified = await adminJson(
      `/api/v1/admin/events?siteKey=${siteKey}&eventType=verify_ok`,
    );
    assert.ok(verified.events.length >= 2);
    assert.ok(verified.events.every(event => event.eventType === 'verify_ok'));

    const overview = await adminJson('/api/v1/admin/overview');
    assert.ok(overview.stats.last24h.events >= 6);
    assert.ok(overview.stats.last24h.challenge.issued >= 3);
    assert.ok(overview.stats.last24h.redeem.ok >= 3);
    assert.ok(overview.stats.last24h.verify.ok >= 2);
    assert.ok(overview.stats.last24h.verify.fail >= 1);
    assert.deepEqual(overview.stats.last7d, overview.stats.last24h);
    assert.ok(overview.rates.activeBuckets >= 1);
    assert.ok(overview.rates.requests >= 6);
  });

  await t.test('admin delete removes the site and denies subsequent public requests', async () => {
    const deleted = await adminJson(
      `/api/v1/admin/keys/${siteKey}`,
      { method: 'DELETE' },
    );
    assert.deepEqual(deleted, { success: true, siteKey });

    const list = await adminJson('/api/v1/admin/keys');
    assert.equal(list.keys.some(entry => entry.siteKey === siteKey), false);

    const denied = await request(`/${siteKey}/challenge`, {
      method: 'POST',
      headers: { Origin: allowedOrigin },
    });
    assert.equal(denied.status, 403);
    assert.deepEqual(await readJson(denied, 403), {
      success: false,
      error: 'Origin is not allowed',
    });
  });
});
