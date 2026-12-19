import assert from 'node:assert/strict';
import test from 'node:test';
import { createAdminCsrfProvider, AdminCsrfError } from '../src/admin-csrf-v2.ts';
import { COMMUNITY_CONTRACT_HEADER, COMMUNITY_CONTRACT_VERSION } from '@lwcc/contracts/v2';
import { COMMUNITY_CONTINUITY_HEADERS as H } from '@lwcc/contracts/community-session-v2';

const time = 1_800_000_000_000;
const token = 'A'.repeat(43);
const deferred = () => { let resolve, reject; const promise = new Promise((a, b) => { resolve = a; reject = b; }); return { promise, resolve, reject }; };
function context(overrides = {}) {
  return { epoch: 3, userId: 'operator', sessionPublicId: 'operator-session', role: 'volunteer',
    iamRevision: 4, authzRevision: 6, signal: new AbortController().signal, assertCurrent() {}, ...overrides };
}
function response(overrides = {}) {
  return { contractVersion: COMMUNITY_CONTRACT_VERSION,
    identity: { user: { id: 'operator', displayName: 'Operator' }, sessionPublicId: 'operator-session', role: 'volunteer', iamRevision: 4 },
    authzRevision: 6, expiresAt: time + 1000, csrfToken: token, ...overrides };
}
function provider(request = async () => response(), options = {}) {
  return createAdminCsrfProvider({ request, now: () => time, ...options });
}
function failure(code, started = false, status) {
  return error => error instanceof AdminCsrfError && error.code === code && error.writeMayHaveStarted === started
    && (status === undefined || error.statusCode === status);
}

test('valid CSRF binds exact four Expected fields and never sends a token on the GET', async () => {
  let reads = 0;
  const port = provider(async (path, init) => {
    reads++;
    assert.equal(path, '/api/admin/csrf'); assert.equal(init.method, 'GET');
    assert.equal(init.credentials, 'same-origin'); assert.equal(init.cache, 'no-store'); assert.equal(init.redirect, 'error');
    assert.deepEqual(init.headers, { Accept: 'application/json', [COMMUNITY_CONTRACT_HEADER]: COMMUNITY_CONTRACT_VERSION,
      [H.user]: 'operator', [H.session]: 'operator-session', [H.iamRevision]: '4', [H.authzRevision]: '6' });
    assert.ok(init.signal instanceof AbortSignal);
    return response();
  });
  const send = async authorization => {
    assert.ok(Object.isFrozen(authorization)); assert.ok(Object.isFrozen(authorization.headers));
    assert.equal(authorization.headers['X-CSRF-Token'], token); authorization.assertCurrent();
    return { persisted: true };
  };
  assert.deepEqual(await port.withToken(context(), send), { persisted: true });
  await port.withToken(context(), send); assert.equal(reads, 2);
});

for (const field of ['userId', 'sessionPublicId', 'role', 'iamRevision', 'authzRevision']) {
  test(`reject mismatched response ${field} before send`, async () => {
    const dto = response();
    if (field === 'userId') dto.identity.user.id = 'another';
    else if (field === 'authzRevision') dto.authzRevision++;
    else dto.identity[field] = field === 'role' ? 'admin' : field === 'iamRevision' ? 5 : 'another-session';
    await assert.rejects(provider(async () => dto).withToken(context(), async () => assert.fail('send called')), failure('identity_changed', false, 401));
  });
}
for (const [label, patch] of [
  ['unknown fields', { extra: true }], ['invalid token', { csrfToken: 'sensitive-not-a-token' }],
  ['wrong contract', { contractVersion: 'lwcc.community.v1' }], ['invalid expiry', { expiresAt: NaN }],
]) {
  test(`strict shared parser rejects ${label}`, async () => {
    await assert.rejects(provider(async () => response(patch)).withToken(context(), async () => assert.fail()), failure('invalid_response', false, 502));
  });
}
for (const expiresAt of [time, time - 1]) {
  test(`expiry ${expiresAt} rejects before sending`, async () => {
    await assert.rejects(provider(async () => response({ expiresAt })).withToken(context(), async () => assert.fail()), failure('csrf_expired', false, 403));
  });
}
for (const [field, value] of [['epoch', -1], ['userId', ''], ['sessionPublicId', 'bad/id'], ['role', 'user'],
  ['iamRevision', 0], ['authzRevision', 0], ['signal', null], ['assertCurrent', null]]) {
  test(`invalid context ${field} fails before reading`, async () => {
    await assert.rejects(provider(async () => assert.fail()).withToken(context({ [field]: value }), async () => assert.fail()), failure('invalid_context', false, 400));
  });
}

test('abort before reading never invokes request', async () => {
  const control = new AbortController(); control.abort('sensitive-reason');
  await assert.rejects(provider(async () => assert.fail()).withToken(context({ signal: control.signal }), async () => assert.fail()), failure('cancelled'));
});
test('non-cooperative CSRF request is cancelled promptly and late response cannot send', { timeout: 2000 }, async () => {
  const task = deferred(); const control = new AbortController(); let sent = false;
  const result = provider(() => task.promise).withToken(context({ signal: control.signal }), async () => { sent = true; });
  control.abort('sensitive-reason'); await assert.rejects(result, failure('cancelled'));
  task.resolve(response()); await Promise.resolve(); assert.equal(sent, false);
});
test('clear cancels pending reads and a later context remains usable', { timeout: 2000 }, async () => {
  const task = deferred(); let reads = 0;
  const port = provider(() => ++reads === 1 ? task.promise : Promise.resolve(response()));
  const first = port.withToken(context(), async () => assert.fail()); port.clear();
  await assert.rejects(first, failure('cancelled'));
  assert.equal(await port.withToken(context({ epoch: 4 }), async () => 'fresh'), 'fresh');
  task.reject(new Error('late-sensitive-payload')); await Promise.resolve();
});
test('clear during synchronous assertCurrent cannot create an unregistered operation', async () => {
  let port;
  port = provider(async () => assert.fail());
  await assert.rejects(port.withToken(context({ assertCurrent() { port.clear(); } }), async () => assert.fail()), failure('cancelled'));
});
test('abort listeners can start new calls after clear swaps generation', async () => {
  const first = deferred(); let reads = 0; let next;
  const port = provider((path, init) => {
    if (++reads === 1) {
      init.signal.addEventListener('abort', () => { next = port.withToken(context({ epoch: 4 }), async () => 'new'); });
      return first.promise;
    }
    return Promise.resolve(response());
  });
  const old = port.withToken(context(), async () => assert.fail()); port.clear();
  await assert.rejects(old, failure('cancelled')); assert.equal(await next, 'new'); first.resolve(response());
});
test('external context assertion failures are fixed and sanitized', async () => {
  await assert.rejects(provider().withToken(context({ assertCurrent() { throw new Error(token); } }), async () => assert.fail()), error =>
    failure('session_changed', false, 409)(error) && !JSON.stringify(error).includes(token) && !error.message.includes(token));
});
for (const field of ['epoch', 'userId', 'sessionPublicId', 'role', 'iamRevision', 'authzRevision']) {
  test(`in-place context mutation ${field} is rejected`, async () => {
    const current = context();
    const port = provider(async () => { current[field] = typeof current[field] === 'number' ? 99 : 'changed'; return response(); });
    await assert.rejects(port.withToken(current, async () => assert.fail()), failure('session_changed'));
  });
}
test('assertion reentry after request cannot bypass current lifetime', async () => {
  let count = 0;
  const port = provider();
  await assert.rejects(port.withToken(context({ assertCurrent() { if (++count === 2) port.clear(); } }), async () => assert.fail()), failure('cancelled'));
});
test('non-cooperative send abort marks result unknown and late success is discarded', { timeout: 2000 }, async () => {
  const started = deferred(), task = deferred(); const control = new AbortController();
  const result = provider().withToken(context({ signal: control.signal }), async auth => { started.resolve(auth); return task.promise; });
  const auth = await started.promise; control.abort();
  await assert.rejects(result, failure('cancelled', true)); assert.ok(auth.signal.aborted); task.resolve('late');
});
test('clear during send marks possible write and cancels merged transport signal', async () => {
  const started = deferred(), task = deferred(); const port = provider();
  const result = port.withToken(context(), async auth => { started.resolve(auth); return task.promise; });
  const auth = await started.promise; port.clear();
  await assert.rejects(result, failure('cancelled', true)); assert.ok(auth.signal.aborted); task.resolve('late');
});
test('expiry after send does not publish the late success', async () => {
  let clock = time;
  const port = provider(undefined, { now: () => clock });
  await assert.rejects(port.withToken(context(), async () => { clock += 1000; return 'late'; }), failure('csrf_expired', true, 403));
});
test('authorization assertions recheck expiry before a transport may use its headers', async () => {
  let clock = time;
  await assert.rejects(provider(undefined, { now: () => clock }).withToken(context(), async auth => {
    clock += 1000; auth.assertCurrent(); assert.fail();
  }), failure('csrf_expired', true));
});
for (const [code, statusCode] of [['unauthenticated', 401], ['forbidden', 403], ['step_up_required', 403],
  ['conflict', 409], ['quota_exceeded', 429], ['service_unavailable', 503]]) {
  test(`request ${code} preserves only safe classification`, async () => {
    const unsafe = Object.assign(new Error(token), { code, statusCode, requestId: 'request-safe',
      diagnosticMessage: token, headers: { token }, cause: token });
    await assert.rejects(provider(async () => { throw unsafe; }).withToken(context(), async () => assert.fail()), error => {
      assert.equal(error.code, code); assert.equal(error.statusCode, statusCode); assert.equal(error.requestId, 'request-safe');
      assert.equal(error.writeMayHaveStarted, false); assert.equal(error.cause, undefined);
      assert.equal(error.diagnosticMessage, undefined); assert.ok(!JSON.stringify(error).includes(token)); return true;
    });
  });
}
test('send errors are sanitized and retain possible write classification', async () => {
  await assert.rejects(provider().withToken(context(), async () => { throw Object.assign(new Error(token), {
    code: 'conflict', statusCode: 409, requestId: token + '/unsafe' });
  }), error => failure('conflict', true, 409)(error) && error.requestId === null && !error.message.includes(token));
});
test('untyped transport error and invalid injected clock fail closed without raw diagnostics', async () => {
  await assert.rejects(provider(async () => { throw new Error(token); }).withToken(context(), async () => assert.fail()), failure('service_unavailable', false, 503));
  await assert.rejects(provider(undefined, { now: () => NaN }).withToken(context(), async () => assert.fail()), failure('invalid_context', false, 400));
});
test('factory validates injected ports without falling back to global fetch', () => {
  assert.throws(() => createAdminCsrfProvider({}), failure('invalid_context', false, 400));
  assert.throws(() => createAdminCsrfProvider({ request() {}, now: 'invalid' }), failure('invalid_context', false, 400));
});
