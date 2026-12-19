import test from 'node:test';
import assert from 'node:assert/strict';
import { AdminApiError, createAdminClient } from '../src/api.ts';
import { createAdminSession } from '../src/session.ts';

const identity = {
  user: { id: 'reviewer-1', displayName: 'Reviewer' },
  sessionPublicId: 'session-1',
  role: 'admin',
  iamRevision: 1,
  capabilities: ['content:review'],
  grants: [{ capability: 'content:review', performanceIds: null }],
  authzRevision: 1,
  stepUpExpiresAt: null,
};

const otherIdentity = {
  ...identity,
  user: { id: 'reviewer-2', displayName: 'Other Reviewer' },
  sessionPublicId: 'session-2',
};

const json = (value, status = 200) => new Response(JSON.stringify(value), {
  status,
  headers: { 'Content-Type': 'application/json' },
});

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((done, fail) => {
    resolve = done;
    reject = fail;
  });
  return { promise, resolve, reject };
}

function assertError(expectedStatus, expectedCode) {
  return (error) => {
    assert.ok(error instanceof AdminApiError);
    assert.equal(error.statusCode, expectedStatus);
    if (expectedCode) assert.equal(error.code, expectedCode);
    return true;
  };
}

function realSession(fetchImpl) {
  const callbacks = [];
  let session;
  const client = createAdminClient({
    fetch: fetchImpl,
    onUnauthenticated: (error) => {
      callbacks.push(error);
      session?.invalidate(error);
    },
  });
  session = createAdminSession(client);
  return { client, session, callbacks };
}

function ignoredSignalClient(result) {
  let calls = 0;
  const entered = deferred();
  const release = deferred();
  const client = {
    async request() {
      calls += 1;
      if (calls === 1) return identity;
      entered.resolve();
      await release.promise;
      if (result instanceof Error) throw result;
      return result;
    },
    async requestWithStatus() {
      throw new Error('requestWithStatus is not used by this test');
    },
    cancelPrivateRequests() {},
  };
  return { client, entered, release };
}

test('cancel during a pending verify body prevents a late 401 callback from invalidating the session', async () => {
  const started = deferred();
  const body = deferred();
  let calls = 0;
  const s = realSession(async (path) => {
    assert.equal(path, '/api/admin/me');
    calls += 1;
    if (calls === 1) return json(identity);
    started.resolve();
    return {
      status: 401,
      ok: false,
      headers: new Headers(),
      json: () => body.promise,
    };
  });
  await s.session.check();
  const snapshotBefore = s.session.getSnapshot();
  const controller = new AbortController();
  const pending = s.session.verifyForCommand(controller.signal);
  await started.promise;
  controller.abort();
  body.resolve({ error: { code: 'unauthenticated', message: 'old', requestId: 'old-401' } });
  await assert.rejects(pending, assertError(0, 'cancelled'));
  assert.equal(s.callbacks.length, 0);
  assert.equal(s.session.getSnapshot(), snapshotBefore);
});

test('an already-cancelled command verification does not read or verify the session', async () => {
  let calls = 0;
  const s = realSession(async (path) => {
    assert.equal(path, '/api/admin/me');
    calls += 1;
    return json(identity);
  });
  await s.session.check();
  const snapshotBefore = s.session.getSnapshot();
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(s.session.verifyForCommand(controller.signal), assertError(0, 'cancelled'));
  assert.equal(calls, 1);
  assert.equal(s.session.getSnapshot(), snapshotBefore);
});

test('cancel while the underlying verify fetch is pending rejects without a late identity callback', async () => {
  const fetchStarted = deferred();
  const fetchResult = deferred();
  let calls = 0;
  const s = realSession(async (path) => {
    assert.equal(path, '/api/admin/me');
    calls += 1;
    if (calls === 1) return json(identity);
    fetchStarted.resolve();
    return fetchResult.promise;
  });
  await s.session.check();
  const snapshotBefore = s.session.getSnapshot();
  const controller = new AbortController();
  const pending = s.session.verifyForCommand(controller.signal);
  await fetchStarted.promise;
  controller.abort();
  await assert.rejects(pending, assertError(0, 'cancelled'));
  fetchResult.resolve(json({ ...identity, user: { id: 'late-reviewer', displayName: 'Late Reviewer' } }));
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(calls, 2);
  assert.equal(s.callbacks.length, 0);
  assert.equal(s.session.getSnapshot(), snapshotBefore);
});

test('cancelling a shared check waiter does not cancel the check or start a fresh verify', async () => {
  const checkResponse = deferred();
  let calls = 0;
  const s = realSession(async (path) => {
    assert.equal(path, '/api/admin/me');
    calls += 1;
    if (calls === 1) return checkResponse.promise;
    return json(identity);
  });
  const checking = s.session.check();
  const controller = new AbortController();
  const pending = s.session.verifyForCommand(controller.signal);
  controller.abort();
  checkResponse.resolve(json(identity));
  await checking;
  const snapshotAfterCheck = s.session.getSnapshot();
  await assert.rejects(pending, assertError(0, 'cancelled'));
  assert.equal(calls, 1);
  assert.equal(s.session.getSnapshot(), snapshotAfterCheck);
});

test('cancelling one command verification does not cancel a parallel verification', async () => {
  const entered = [deferred(), deferred()];
  const release = [deferred(), deferred()];
  let calls = 0;
  const client = {
    async request() {
      calls += 1;
      if (calls === 1) return identity;
      const index = calls - 2;
      entered[index].resolve();
      await release[index].promise;
      return identity;
    },
    async requestWithStatus() {
      throw new Error('requestWithStatus is not used by this test');
    },
    cancelPrivateRequests() {},
  };
  const session = createAdminSession(client);
  await session.check();
  const epoch = session.getSnapshot().epoch;
  const firstController = new AbortController();
  const first = session.verifyForCommand(firstController.signal);
  const second = session.verifyForCommand();
  await Promise.all(entered.map((gate) => gate.promise));
  firstController.abort();
  release[0].resolve();
  release[1].resolve();
  await assert.rejects(first, assertError(0, 'cancelled'));
  const verified = await second;
  assert.equal(verified.epoch, epoch);
  assert.equal(calls, 3);
  assert.equal(session.getSnapshot().status, 'ready');
  assert.deepEqual(session.getSnapshot().identity, identity);
});

for (const [name, result] of [
  ['same identity', identity],
  ['changed identity', otherIdentity],
  ['401', new AdminApiError(401, 'unauthenticated', 'old')],
  ['403', new AdminApiError(403, 'forbidden', 'old')],
  ['invalid identity', { user: { id: 'broken' } }],
]) {
  test(`ignored-signal client cannot publish a late ${name} after cancellation`, async () => {
    const fake = ignoredSignalClient(result);
    const session = createAdminSession(fake.client);
    await session.check();
    const snapshotBefore = session.getSnapshot();
    const epoch = snapshotBefore.epoch;
    const controller = new AbortController();
    const pending = session.verifyForCommand(controller.signal);
    await fake.entered.promise;
    controller.abort();
    fake.release.resolve();
    await assert.rejects(pending, assertError(0, 'cancelled'));
    assert.equal(session.getSnapshot(), snapshotBefore);
    assert.equal(session.getSnapshot().epoch, epoch);
  });
}

test('uncancelled 401, 403 and transient verify results retain their original session semantics', async () => {
  for (const [expectedStatus, expectedCode, result] of [
    [401, 'unauthenticated', new AdminApiError(401, 'unauthenticated', 'old')],
    [403, 'forbidden', new AdminApiError(403, 'forbidden', 'old')],
    [503, 'service_unavailable', new AdminApiError(503, 'service_unavailable', 'retry')],
  ]) {
    const fake = ignoredSignalClient(result);
    const session = createAdminSession(fake.client);
    await session.check();
    const pending = session.verifyForCommand();
    await fake.entered.promise;
    fake.release.resolve();
    await assert.rejects(pending, assertError(expectedStatus, expectedCode));
    assert.equal(session.getSnapshot().status, expectedStatus === 401 ? 'login'
      : expectedStatus === 403 ? 'forbidden' : 'ready');
  }
});
