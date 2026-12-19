import assert from 'node:assert/strict';
import test from 'node:test';
import { COMMUNITY_CONTRACT_HEADER, COMMUNITY_CONTRACT_VERSION } from '@lwcc/contracts/v2';
import { COMMUNITY_CONTINUITY_HEADERS as headers } from '@lwcc/contracts/community-session-v2';
import { AdminCsrfError, createAdminCsrfProvider } from '../src/admin-csrf-v2.ts';

const time = 1_800_000_000_000;
const token = 'A'.repeat(43);

function context(overrides = {}) {
  return {
    epoch: 3,
    userId: 'operator',
    sessionPublicId: 'operator-session',
    role: 'admin',
    iamRevision: 4,
    authzRevision: 6,
    signal: new AbortController().signal,
    assertCurrent() {},
    ...overrides,
  };
}

function response(overrides = {}) {
  return {
    contractVersion: COMMUNITY_CONTRACT_VERSION,
    identity: {
      user: { id: 'operator', displayName: 'Operator' },
      sessionPublicId: 'operator-session',
      role: 'admin',
      iamRevision: 4,
    },
    authzRevision: 6,
    expiresAt: time + 1000,
    csrfToken: token,
    ...overrides,
  };
}

test('createAdminCsrfProvider attaches the token on send and omits it from the CSRF GET', async () => {
  let reads = 0;
  const provider = createAdminCsrfProvider({
    now: () => time,
    async request(path, init) {
      reads += 1;
      assert.equal(path, '/api/admin/csrf');
      assert.equal(init.method, 'GET');
      assert.equal(init.credentials, 'same-origin');
      assert.equal(init.cache, 'no-store');
      assert.equal(init.redirect, 'error');
      assert.equal(init.headers['X-CSRF-Token'], undefined);
      assert.equal(init.headers.Accept, 'application/json');
      assert.equal(init.headers[COMMUNITY_CONTRACT_HEADER], COMMUNITY_CONTRACT_VERSION);
      assert.equal(init.headers[headers.user], 'operator');
      assert.equal(init.headers[headers.session], 'operator-session');
      assert.equal(init.headers[headers.iamRevision], '4');
      assert.equal(init.headers[headers.authzRevision], '6');
      return response();
    },
  });
  const result = await provider.withToken(context(), async authorization => {
    assert.equal(Object.isFrozen(authorization), true);
    assert.equal(Object.isFrozen(authorization.headers), true);
    assert.equal(authorization.headers['X-CSRF-Token'], token);
    authorization.assertCurrent();
    return { persisted: true };
  });
  assert.deepEqual(result, { persisted: true });
  assert.equal(reads, 1);
});

test('expired CSRF is rejected before send', async () => {
  let sent = false;
  const provider = createAdminCsrfProvider({
    now: () => time,
    async request() { return response({ expiresAt: time }); },
  });
  await assert.rejects(
    provider.withToken(context(), async () => { sent = true; return 'late'; }),
    (error) => error instanceof AdminCsrfError
      && error.code === 'csrf_expired'
      && error.statusCode === 403
      && error.writeMayHaveStarted === false,
  );
  assert.equal(sent, false);
});

test('clear cancels an in-flight CSRF read and a later context can still send', async () => {
  let release = () => {};
  const gate = new Promise(resolve => { release = resolve; });
  let reads = 0;
  const provider = createAdminCsrfProvider({
    now: () => time,
    request() {
      reads += 1;
      return reads === 1 ? gate : Promise.resolve(response());
    },
  });
  const first = provider.withToken(context(), async () => 'should-not-send');
  provider.clear();
  await assert.rejects(
    first,
    (error) => error instanceof AdminCsrfError && error.code === 'cancelled' && error.writeMayHaveStarted === false,
  );
  assert.equal(await provider.withToken(context({ epoch: 4 }), async () => 'fresh'), 'fresh');
  assert.equal(reads, 2);
  release(response());
  await Promise.resolve();
});
