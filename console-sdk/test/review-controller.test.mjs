import test from 'node:test';
import assert from 'node:assert/strict';
import { createReviewController } from '../src/review-controller.ts';

const input = {
  item: { id: 'post-1', kind: 'post', performanceId: 'show-1', authorId: 'author-1', body: 'Text', revision: 4,
    stateRevision: 7, status: 'pending_review', reviewState: 'pending_review', publicRevision: null,
    publicationBasis: null, publishedAt: null, submittedAt: '2026-10-15T00:00:00.000Z',
    submittedPolicy: { mode: 'pre_moderation', source: 'global', performancePolicyRevision: 2, globalModerationRevision: 3 } },
  action: 'reject', reason: 'Reviewed evidence', authorFeedback: 'Please revise this paragraph',
};
const receipt = Object.freeze({ operationId: 'operation-1', postId: 'post-1', action: 'posts:reject', replayed: false });
const apiError = (statusCode, code, extra = {}) => Object.assign(new Error('secret reference / raw server detail'),
  { statusCode, code, requestId: 'request-1', diagnosticMessage: 'secret diagnostics', ...extra });
function deferred() {
  let resolve; let reject;
  const promise = new Promise((done, fail) => { resolve = done; reject = fail; });
  return { promise, resolve, reject };
}
function setup(overrides = {}) {
  let time = 1_000;
  let sequence = 0;
  const calls = [];
  const transport = {
    async prepare(value) {
      calls.push(['prepare', value]);
      return Object.freeze({ handle: `handle-${++sequence}`, item: value.item, action: value.action,
        command: Object.freeze({ targetContentRevision: value.item.revision, expectedStateRevision: value.item.stateRevision,
          reason: value.reason, authorFeedback: value.authorFeedback }), key: `key-${sequence}` });
    },
    async readiness(operation) { calls.push(['readiness', operation]); return { available: true, reason: null }; },
    async challenge(operation) { calls.push(['challenge', operation]); return { expiresAt: 2_000, verified: false }; },
    async verify(operation, password) { calls.push(['verify', operation, password]); return { expiresAt: 2_000, verified: true }; },
    async final(operation, dispatch) { calls.push(['final', operation]); dispatch(); return receipt; },
    clear() { calls.push(['clear']); },
    ...overrides,
  };
  const controller = createReviewController(transport, { now: () => time });
  return { controller, calls, transport, setTime(value) { time = value; },
    count(name) { return calls.filter(call => call[0] === name).length; },
    async verified() { await controller.begin(input); await controller.verifyPassword('  password-1234雪  '); },
  };
}

test('stable external-store snapshots change only on publication and unsubscribe works', async () => {
  const s = setup();
  const before = s.controller.getSnapshot();
  assert.equal(before, s.controller.getSnapshot());
  let updates = 0;
  const unsubscribe = s.controller.subscribe(() => { ++updates; });
  await s.controller.begin(input);
  assert.ok(updates > 0);
  const after = s.controller.getSnapshot();
  assert.equal(after, s.controller.getSnapshot());
  assert.ok(Object.isFrozen(after));
  const count = updates;
  unsubscribe(); s.controller.clear();
  assert.equal(updates, count);
});

test('valid binding verifies same operation/key, preserves password exactly and fixed expiry', async () => {
  const s = setup(); await s.controller.begin(input);
  const operation = s.controller.getSnapshot().operation;
  const password = '  password-1234雪  ';
  s.setTime(1_999); await s.controller.verifyPassword(password);
  assert.equal(s.controller.getSnapshot().stage, 'verified');
  assert.equal(s.controller.getSnapshot().expiresAt, 2_000);
  assert.equal(s.calls.find(call => call[0] === 'verify')[1], operation);
  assert.equal(s.calls.find(call => call[0] === 'verify')[2], password);
  assert.equal(s.count('prepare'), 1); assert.equal(s.count('challenge'), 1); assert.equal(s.count('final'), 0);
  assert.equal(JSON.stringify(s.controller.getSnapshot()).includes(password), false);
  s.controller.clear();
});

test('binding expired before final preserves input and requires explicit fresh begin with new key and unchanged CAS', async () => {
  const s = setup(); await s.verified();
  const original = s.controller.getSnapshot().operation;
  s.setTime(2_000);
  await assert.rejects(s.controller.execute(original.handle), { code: 'expired' });
  assert.equal(s.controller.getSnapshot().stage, 'expired');
  assert.equal(s.controller.getSnapshot().operation, original);
  assert.equal(s.controller.getSnapshot().input.authorFeedback, input.authorFeedback);
  assert.equal(s.count('final'), 0); assert.equal(s.count('prepare'), 1);
  s.setTime(1_500); await s.controller.begin(input);
  const replacement = s.controller.getSnapshot().operation;
  assert.notEqual(replacement.key, original.key);
  assert.equal(replacement.command.expectedStateRevision, original.command.expectedStateRevision);
  assert.equal(s.count('prepare'), 2); assert.equal(s.count('final'), 0);
  s.controller.clear();
});

test('expired unverified binding never sends password or final', async () => {
  const s = setup(); await s.controller.begin(input); s.setTime(2_000);
  await s.controller.verifyPassword('password-1234');
  assert.equal(s.controller.getSnapshot().stage, 'expired');
  assert.equal(s.count('verify'), 0); assert.equal(s.count('final'), 0);
  s.controller.clear();
});

test('unknown final survives expiry and confirms original handle/key without new verification', async () => {
  const s = setup(); await s.verified();
  const original = s.controller.getSnapshot().operation;
  let attempts = 0;
  s.transport.final = async (operation, dispatch) => {
    s.calls.push(['final', operation]); dispatch();
    if (++attempts <= 2) throw apiError(attempts === 1 ? 503 : 403, attempts === 1 ? 'service_unavailable' : 'step_up_required');
    return { ...receipt, replayed: true };
  };
  await assert.rejects(s.controller.execute(original.handle), { code: 'service_unavailable' });
  assert.equal(s.controller.getSnapshot().stage, 'unknown');
  s.setTime(9_000);
  await s.controller.begin({ ...input, reason: 'Changed reason' });
  await s.controller.verifyPassword('password-5678');
  await assert.rejects(s.controller.execute(original.handle), { code: 'step_up_required' });
  assert.equal(s.controller.getSnapshot().stage, 'unknown');
  assert.equal(s.controller.getSnapshot().operation, original);
  assert.equal(s.controller.getSnapshot().finalDispatched, true);
  const result = await s.controller.execute(original.handle);
  assert.equal(result.replayed, true); assert.equal(s.controller.getSnapshot().stage, 'success');
  assert.equal(s.count('prepare'), 1); assert.equal(s.count('challenge'), 1); assert.equal(s.count('verify'), 1);
  assert.ok(s.calls.filter(call => call[0] === 'final').every(call => call[1] === original));
  s.controller.clear();
});

test('successful final replays original command after proof expiry without new proof', async () => {
  const s = setup(); await s.verified();
  const original = s.controller.getSnapshot().operation;
  await s.controller.execute(original.handle);
  assert.equal(s.controller.hasPending(), false);
  s.setTime(100_000); await s.controller.execute(original.handle);
  assert.equal(s.count('final'), 2); assert.equal(s.count('challenge'), 1); assert.equal(s.count('verify'), 1);
  assert.equal(s.controller.getSnapshot().operation, original);
  s.controller.clear();
});

test('challenge/verify send failures never become final unknown and verification can retry original binding', async () => {
  const s = setup({ challenge: async () => { throw apiError(503, 'service_unavailable', { writeMayHaveStarted: true }); } });
  await s.controller.begin(input);
  assert.equal(s.controller.getSnapshot().stage, 'error'); assert.equal(s.controller.getSnapshot().finalDispatched, false);
  s.transport.challenge = async () => ({ expiresAt: 2_000, verified: false });
  await s.controller.begin(input);
  const original = s.controller.getSnapshot().operation;
  s.transport.verify = async () => { throw apiError(503, 'service_unavailable', { writeMayHaveStarted: true }); };
  await s.controller.verifyPassword('password-1234');
  assert.equal(s.controller.getSnapshot().stage, 'password'); assert.equal(s.controller.getSnapshot().finalDispatched, false);
  assert.equal(s.controller.getSnapshot().operation, original);
  assert.equal(s.count('final'), 0); s.controller.clear();
});

test('verification cannot extend the first fixed expiry', async () => {
  const s = setup({ verify: async () => ({ expiresAt: 3_000, verified: true }) });
  await s.verified();
  assert.equal(s.controller.getSnapshot().stage, 'password');
  assert.equal(s.controller.getSnapshot().error.code, 'invalid_response');
  assert.equal(s.controller.getSnapshot().expiresAt, 2_000);
  assert.equal(s.count('final'), 0); s.controller.clear();
});

test('readiness gives concrete unavailable reason and never challenges', async () => {
  for (const reason of ['password_credentials_unavailable', 'service_not_ready']) {
    const s = setup({ readiness: async () => ({ available: false, reason }) });
    await s.controller.begin(input);
    assert.equal(s.controller.getSnapshot().stage, 'unavailable');
    assert.equal(s.controller.getSnapshot().readinessReason, reason);
    assert.equal(s.count('challenge'), 0); s.controller.clear();
  }
});

test('duplicate begin/verify/final clicks dispatch at most once', async () => {
  const challenge = deferred(); const verify = deferred(); const final = deferred();
  const s = setup({
    challenge: async () => { s.calls.push(['challenge']); return challenge.promise; },
    verify: async () => { s.calls.push(['verify']); return verify.promise; },
    final: async (operation, dispatch) => { s.calls.push(['final', operation]); dispatch(); return final.promise; },
  });
  const first = s.controller.begin(input); await s.controller.begin(input);
  challenge.resolve({ expiresAt: 2_000, verified: false }); await first;
  const password = s.controller.verifyPassword('password-1234'); await s.controller.verifyPassword('password-1234');
  verify.resolve({ expiresAt: 2_000, verified: true }); await password;
  const handle = s.controller.getSnapshot().operation.handle;
  const result = s.controller.execute(handle);
  await assert.rejects(s.controller.execute(handle), { code: 'conflict' });
  final.resolve(receipt); await result;
  assert.equal(s.count('prepare'), 1); assert.equal(s.count('challenge'), 1);
  assert.equal(s.count('verify'), 1); assert.equal(s.count('final'), 1); s.controller.clear();
});

test('409 preserves original reason/feedback and CAS with no automatic replacement', async () => {
  const s = setup({ final: async (_operation, dispatch) => { dispatch(); throw apiError(409, 'conflict'); } });
  await s.verified(); const original = s.controller.getSnapshot().operation;
  await assert.rejects(s.controller.execute(original.handle), { code: 'conflict' });
  const state = s.controller.getSnapshot();
  assert.equal(state.stage, 'conflict'); assert.equal(state.operation, original);
  assert.equal(state.input.reason, input.reason); assert.equal(state.input.authorFeedback, input.authorFeedback);
  assert.equal(state.operation.command.expectedStateRevision, 7); assert.equal(s.count('prepare'), 1);
  assert.equal(s.controller.hasPending(), true); s.controller.clear();
});

test('missing step-up before final dispatch returns to password while binding valid, then expires', async () => {
  const s = setup({ final: async () => { throw apiError(403, 'step_up_required'); } });
  await s.verified(); const handle = s.controller.getSnapshot().operation.handle;
  await assert.rejects(s.controller.execute(handle), { code: 'step_up_required' });
  assert.equal(s.controller.getSnapshot().stage, 'password'); assert.equal(s.controller.getSnapshot().finalDispatched, false);
  await s.controller.verifyPassword('password-1234');
  s.transport.final = async () => { s.setTime(3_000); throw apiError(403, 'step_up_required'); };
  await assert.rejects(s.controller.execute(handle), { code: 'step_up_required' });
  assert.equal(s.controller.getSnapshot().stage, 'expired'); s.controller.clear();
});

test('timeout, bad receipt and service errors after true final dispatch are unknown with sanitized errors', async () => {
  for (const [statusCode, code] of [[0, 'timeout'], [502, 'invalid_response'], [503, 'service_unavailable']]) {
    const s = setup({ final: async (_operation, dispatch) => { dispatch(); throw apiError(statusCode, code,
      { requestId: 'reference:bad secret', privateEpoch: 7 }); } });
    await s.verified(); const handle = s.controller.getSnapshot().operation.handle;
    await assert.rejects(s.controller.execute(handle), error => {
      assert.equal(error.code, code); assert.equal(error.privateEpoch, 7);
      assert.equal(error.message.includes('secret'), false); assert.equal(error.diagnosticMessage, undefined);
      return true;
    });
    assert.equal(s.controller.getSnapshot().stage, 'unknown');
    assert.equal(s.controller.getSnapshot().error.requestId, null);
    assert.equal(JSON.stringify(s.controller.getSnapshot()).includes('secret'), false); s.controller.clear();
  }
});

test('definite 401 or forbidden clears private command even after final dispatch', async () => {
  for (const [statusCode, code] of [[401, 'unauthenticated'], [403, 'forbidden']]) {
    const s = setup({ final: async (_operation, dispatch) => { dispatch(); throw apiError(statusCode, code); } });
    await s.verified(); const handle = s.controller.getSnapshot().operation.handle;
    await assert.rejects(s.controller.execute(handle), { code });
    assert.equal(s.controller.getSnapshot().stage, 'error');
    assert.equal(s.controller.getSnapshot().operation, null); assert.equal(s.controller.getSnapshot().input, null);
    assert.equal(s.controller.hasPending(), false); s.controller.clear();
  }
});

test('input is copied and frozen before awaits and stale handles cannot dispatch', async () => {
  const s = setup(); const local = structuredClone(input);
  const begin = s.controller.begin(local); local.reason = 'Changed'; local.item.stateRevision = 88; await begin;
  assert.equal(s.controller.getSnapshot().input.reason, input.reason);
  assert.equal(s.controller.getSnapshot().input.item.stateRevision, 7);
  assert.ok(Object.isFrozen(s.controller.getSnapshot().input.item));
  await assert.rejects(s.controller.execute('not-current-handle'), { code: 'conflict' });
  assert.equal(s.count('final'), 0); s.controller.clear();
});

test('clear cancels transport and suppresses late prepare/challenge/verify results', async () => {
  for (const phase of ['prepare', 'challenge', 'verify']) {
    const late = deferred(); const s = setup();
    const original = s.transport[phase];
    s.transport[phase] = async (...args) => { const result = await original(...args); await late.promise; return result; };
    let pending;
    if (phase === 'verify') { await s.controller.begin(input); pending = s.controller.verifyPassword('password-1234'); }
    else pending = s.controller.begin(input);
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(s.controller.hasPending(), true);
    s.controller.clear(); const cleared = s.controller.getSnapshot();
    late.resolve(); await pending;
    assert.equal(s.controller.getSnapshot(), cleared); assert.equal(cleared.stage, 'idle');
    assert.equal(s.controller.hasPending(), false);
  }
});

test('late final success or error after explicit clear never replaces new operation', async () => {
  for (const fail of [false, true]) {
    const late = deferred(); const s = setup(); await s.verified();
    const handle = s.controller.getSnapshot().operation.handle;
    s.transport.final = async (_operation, dispatch) => { dispatch(); return late.promise; };
    const pending = s.controller.execute(handle);
    const rejected = assert.rejects(pending, error => ['cancelled', 'forbidden'].includes(error.code));
    s.controller.clear(); await s.controller.begin({ ...input, reason: 'New actor reason' });
    const newer = s.controller.getSnapshot();
    if (fail) late.reject(apiError(403, 'forbidden', { privateEpoch: 1 })); else late.resolve(receipt);
    await rejected;
    assert.equal(s.controller.getSnapshot(), newer);
    assert.equal(newer.input.reason, 'New actor reason'); s.controller.clear();
  }
});

test('transport binding_expired maps to expiry and preserves original fields without a replacement command', async () => {
  const s = setup({ verify: async () => { throw apiError(409, 'binding_expired'); } });
  await s.verified(); const state = s.controller.getSnapshot();
  assert.equal(state.stage, 'expired'); assert.equal(state.error.code, 'binding_expired');
  assert.equal(state.input.authorFeedback, input.authorFeedback); assert.equal(s.count('prepare'), 1);
  assert.equal(s.count('final'), 0); s.controller.clear();
});

test('cancelled final after dispatch stays unknown, while session_changed clears private state', async () => {
  for (const code of ['cancelled', 'session_changed']) {
    const s = setup({ final: async (_operation, dispatch) => { dispatch(); throw apiError(409, code); } });
    await s.verified(); const operation = s.controller.getSnapshot().operation;
    await assert.rejects(s.controller.execute(operation.handle), { code });
    assert.equal(s.controller.getSnapshot().stage, code === 'cancelled' ? 'unknown' : 'error');
    assert.equal(s.controller.getSnapshot().operation, code === 'cancelled' ? operation : null);
    s.controller.clear();
  }
});

test('expiry reached during password response never publishes verified or sends final', async () => {
  const s = setup({ verify: async () => { s.setTime(2_000); return { expiresAt: 2_000, verified: true }; } });
  await s.verified();
  assert.equal(s.controller.getSnapshot().stage, 'expired'); assert.equal(s.count('final'), 0);
  s.controller.clear();
});

test('happy path moves idle to preparing, password, verified, then success', async () => {
  const s = setup();
  assert.equal(s.controller.getSnapshot().stage, 'idle');
  assert.equal(s.controller.getSnapshot().operation, null);
  const pending = s.controller.begin(input);
  assert.equal(s.controller.getSnapshot().stage, 'preparing');
  await pending;
  assert.equal(s.controller.getSnapshot().stage, 'password');
  assert.equal(s.controller.getSnapshot().finalDispatched, false);
  await s.controller.verifyPassword('password-1234');
  assert.equal(s.controller.getSnapshot().stage, 'verified');
  const handle = s.controller.getSnapshot().operation.handle;
  const result = await s.controller.execute(handle);
  assert.equal(result, receipt);
  assert.equal(s.controller.getSnapshot().stage, 'success');
  assert.equal(s.controller.getSnapshot().receipt, receipt);
  assert.equal(s.controller.getSnapshot().error, null);
  assert.equal(s.count('prepare'), 1);
  assert.equal(s.count('challenge'), 1);
  assert.equal(s.count('verify'), 1);
  assert.equal(s.count('final'), 1);
  s.controller.clear();
});
