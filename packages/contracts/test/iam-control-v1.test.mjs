import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import * as publicV1 from '../src/index.ts';
import * as publicV2 from '../src/v2.ts';
import {
  IAM_CONTROL_WIRE_VERSION, IAM_CONTROL_METHOD, IAM_CONTROL_ENDPOINTS, IAM_CONTROL_LIMITS,
  IAM_CONTROL_DISPATCH_DOMAIN, canonicalIamControlDispatch, isIamControlChallenge,
  parseIamControlApplyRequest, parseIamControlReceiptRequest, parseIamControlCurrentRequest,
  parseIamControlReceipt, parseIamControlCurrentResponse, matchIamControlCurrentResponse,
  parseIamUserListRequest, parseIamUserDetailRequest, parseIamDirectoryUser,
  parseIamDirectoryList, parseIamDirectoryDetail,
} from '../src/iam-control-v1.ts';

const v = IAM_CONTROL_WIRE_VERSION;
const challenge = 'a'.repeat(42) + 'A';
const dispatchDigest = 'b'.repeat(64);
const acceptedAt = '2026-10-15T00:00:00.000Z';
const terminalAt = '2026-10-15T00:00:01.000Z';
const observedAt = '2026-10-15T00:00:02.000Z';
const requestedAtMs = Date.parse(observedAt);
const nowMs = requestedAtMs + 1000;
const apply = {
  wireVersion: v,
  command: { commandId: 'command-1', userId: 'user-1', generation: 3, kind: 'role', expectedIamRevision: 10,
    desired: { role: 'volunteer', status: 'active' }, reason: '  reviewed source\t\n' },
  authorization: { source: 'd1_control_outbox', operationId: 'command-1', actorUserId: 'actor-1',
    actorSessionPublicId: 'session-1', actorIamRevision: 5, actorAuthzRevision: 6, userControlRevision: 7,
    acceptedAt, adminCommandDigest: 'a'.repeat(64) },
};
const receiptRequest = { wireVersion: v, commandId: apply.command.commandId, userId: apply.command.userId };
const currentRequest = { ...receiptRequest, generation: 3, dispatchDigest, challenge };
const receipt = { ...receiptRequest, generation: 3, dispatchDigest, outcome: 'applied',
  requested: { ...apply.command.desired }, observed: { ...apply.command.desired, iamRevision: 11 },
  revocationGeneration: 3, appliedAt: terminalAt, rejectedAt: null, rejectionCode: null };
const current = { generation: 3, commandId: apply.command.commandId, dispatchDigest,
  ...receipt.observed, revocationGeneration: 3, outcome: 'applied' };
const response = { wireVersion: v, challenge, observedAt, receipt, current };
const rejectedReceipt = { ...receipt, outcome: 'rejected', observed: { role: 'user', status: 'active', iamRevision: 12 },
  revocationGeneration: 2, appliedAt: null, rejectedAt: terminalAt, rejectionCode: 'iam_revision_conflict' };
const rejectedResponse = { ...response, receipt: rejectedReceipt,
  current: { ...current, ...rejectedReceipt.observed, revocationGeneration: 2, outcome: 'rejected' } };
const userQuery = { page: 1, pageSize: 2, q: null, role: null, status: null, sort: 'createdAt', order: 'desc' };
const user = { id: 'user-2', displayName: 'Alice [x] % _', role: 'volunteer', status: 'active',
  iamRevision: 10, createdAt: acceptedAt, updatedAt: terminalAt };
const otherUser = { ...user, id: 'user-1', displayName: 'Bob', role: 'user', status: 'suspended' };
const directoryList = { wireVersion: v, data: [user, otherUser], total: 2, snapshotAt: observedAt };
const directoryDetail = { wireVersion: v, user, snapshotAt: observedAt };
const listRequest = { wireVersion: v, query: userQuery };
const detailRequest = { wireVersion: v, userId: user.id };
const hash = value => createHash('sha256').update(canonicalIamControlDispatch(value)).digest('hex');
const match = (value, command = apply, expectedDigest = dispatchDigest, expectedChallenge = challenge,
  started = requestedAtMs, now = nowMs) => matchIamControlCurrentResponse(command, expectedDigest, expectedChallenge, value, started, now);
const reverse = value => value !== null && typeof value === 'object'
  ? Object.fromEntries(Object.entries(value).reverse().map(([key, child]) => [key, reverse(child)])) : value;
const nullPrototype = value => Array.isArray(value) ? value.map(nullPrototype)
  : value !== null && typeof value === 'object'
    ? Object.assign(Object.create(null), Object.fromEntries(Object.entries(value).map(([key, child]) => [key, nullPrototype(child)]))) : value;

test('E6 private wire freezes exactly five POST paths, domains and transport limits', () => {
  assert.equal(v, 'lwcc.iam.control.v1');
  assert.equal(IAM_CONTROL_METHOD, 'POST');
  assert.deepEqual(IAM_CONTROL_ENDPOINTS, {
    usersList: '/internal/community/users/list', usersDetail: '/internal/community/users/detail',
    apply: '/internal/community/user-control/apply', receipt: '/internal/community/user-control/receipt',
    current: '/internal/community/user-control/current',
  });
  assert.deepEqual(IAM_CONTROL_LIMITS, { requestBytes: 16384, listResponseBytes: 131072,
    otherResponseBytes: 16384, deadlineMs: 5000, clockSkewMs: 30000, nonceTtlMs: 60001 });
  assert.equal(IAM_CONTROL_DISPATCH_DOMAIN, 'lwcc.iam.control.dispatch.v1');
  assert.ok(Object.isFrozen(IAM_CONTROL_ENDPOINTS));
  assert.ok(Object.isFrozen(IAM_CONTROL_LIMITS));
  for (const exports of [publicV1, publicV2]) {
    assert.equal('IAM_CONTROL_WIRE_VERSION' in exports, false);
    assert.equal('parseIamControlApplyRequest' in exports, false);
  }
});

test('E6 request decoders preserve the complete trusted command and monotonic revision axes', () => {
  assert.deepEqual(parseIamControlApplyRequest(apply), apply);
  assert.deepEqual(parseIamControlReceiptRequest(receiptRequest), receiptRequest);
  assert.deepEqual(parseIamControlCurrentRequest(currentRequest), currentRequest);
  for (const [generation, userControlRevision] of [[1, 1], [1, 20], [20, 20], [20, 21], [Number.MAX_SAFE_INTEGER, Number.MAX_SAFE_INTEGER]]) {
    const input = { ...apply, command: { ...apply.command, generation },
      authorization: { ...apply.authorization, userControlRevision } };
    assert.deepEqual(parseIamControlApplyRequest(input), input);
  }
});

test('E6 control revision cannot trail generation in apply, canonical dispatch or current matching', () => {
  for (const [generation, userControlRevision] of [[2, 1], [20, 1], [20, 19], [Number.MAX_SAFE_INTEGER, Number.MAX_SAFE_INTEGER - 1]]) {
    const input = { ...apply, command: { ...apply.command, generation },
      authorization: { ...apply.authorization, userControlRevision } };
    const currentResponse = { ...response,
      receipt: { ...receipt, generation, revocationGeneration: generation },
      current: { ...current, generation, revocationGeneration: generation } };
    assert.ok(parseIamControlCurrentResponse(currentResponse));
    assert.equal(parseIamControlApplyRequest(input), null);
    assert.equal(canonicalIamControlDispatch(input), null);
    assert.equal(match(currentResponse, input), null);
  }
});

test('E6 ban, unban and role enforce their desired status while accepting same-value controls', () => {
  for (const role of ['user', 'volunteer', 'admin']) {
    for (const [kind, status] of [['ban', 'suspended'], ['unban', 'active'], ['role', 'active'], ['role', 'suspended']]) {
      const input = { ...apply, command: { ...apply.command, kind, desired: { role, status } } };
      assert.deepEqual(parseIamControlApplyRequest(input), input);
    }
  }
  for (const [kind, status] of [['ban', 'active'], ['unban', 'suspended']]) {
    assert.equal(parseIamControlApplyRequest({ ...apply, command: { ...apply.command, kind, desired: { role: 'user', status } } }), null);
  }
  const sameValue = { ...response, receipt: { ...receipt, requested: { role: 'user', status: 'active' },
    observed: { role: 'user', status: 'active', iamRevision: 11 } }, current: { ...current, role: 'user', status: 'active' } };
  assert.equal(match(sameValue, { ...apply, command: { ...apply.command, desired: { role: 'user', status: 'active' } } })?.outcome, 'confirmed');
});

test('E6 reason matches C1 Unicode, whitespace and code-point boundaries without trimming', () => {
  const reasons = ['  reviewed source\t\n', '\u00e9', '\u4e2d\u6587', '\u{1F600}'.repeat(1000), 'x'.repeat(1000),
    ' ', '', 'x'.repeat(1001), '\u{1F600}'.repeat(1001), 'e\u0301', '\uD800', '\uDC00', 'a\u0000b', 'a\u007fb'];
  for (const reason of reasons) {
    const expected = publicV2.parseBanUserCommand({ expectedUserControlRevision: 0, reason });
    const decoded = parseIamControlApplyRequest({ ...apply, command: { ...apply.command, reason } });
    assert.equal(decoded !== null, expected !== null, JSON.stringify(reason));
    if (decoded) assert.equal(decoded.command.reason, reason);
  }
});

test('E6 apply binds operation to command, fixed authorization source and safe incrementable IAM revision', () => {
  const max = Number.MAX_SAFE_INTEGER;
  assert.ok(parseIamControlApplyRequest({ ...apply, command: { ...apply.command, expectedIamRevision: max - 1 } }));
  for (const input of [
    { ...apply, wireVersion: 'lwcc.community.v2' },
    { ...apply, authorization: { ...apply.authorization, operationId: 'other' } },
    { ...apply, authorization: { ...apply.authorization, source: 'browser' } },
    { ...apply, command: { ...apply.command, kind: 'grants' } },
    { ...apply, command: { ...apply.command, expectedIamRevision: max } },
    { ...apply, command: { ...apply.command, desired: { role: 'moderator', status: 'active' } } },
    { ...apply, command: { ...apply.command, desired: { role: 'user', status: 'banned' } } },
  ]) assert.equal(parseIamControlApplyRequest(input), null);
});

for (const field of ['generation', 'expectedIamRevision']) {
  test('E6 rejects unsafe command revision: ' + field, () => {
    for (const value of [0, -1, 1.5, Infinity, NaN, Number.MAX_SAFE_INTEGER + 1, '1', null]) {
      assert.equal(parseIamControlApplyRequest({ ...apply, command: { ...apply.command, [field]: value } }), null);
    }
  });
}
for (const field of ['actorIamRevision', 'actorAuthzRevision', 'userControlRevision']) {
  test('E6 rejects unsafe authorization revision: ' + field, () => {
    for (const value of [0, -1, 1.5, Infinity, NaN, Number.MAX_SAFE_INTEGER + 1, '1', null]) {
      assert.equal(parseIamControlApplyRequest({ ...apply, authorization: { ...apply.authorization, [field]: value } }), null);
    }
  });
}

test('E6 C1 identifier and digest boundaries apply to every private wire target', () => {
  for (const value of ['', '_user', 'x'.repeat(129), 'a/b', 'a?b', '\u7528\u6237', ' a', 'a\n']) {
    assert.equal(parseIamControlApplyRequest({ ...apply, command: { ...apply.command, userId: value } }), null);
    assert.equal(parseIamControlReceiptRequest({ ...receiptRequest, commandId: value }), null);
    assert.equal(parseIamControlApplyRequest({ ...apply, authorization: { ...apply.authorization, actorUserId: value } }), null);
    assert.equal(parseIamControlApplyRequest({ ...apply, authorization: { ...apply.authorization, actorSessionPublicId: value } }), null);
  }
  const validId = 'a' + '_:-Z09'.repeat(21) + 'a';
  assert.equal(validId.length, 128);
  assert.ok(parseIamControlReceiptRequest({ ...receiptRequest, userId: validId }));
  for (const value of ['', 'A'.repeat(64), 'a'.repeat(63), 'g'.repeat(64), 'a'.repeat(65), 'a'.repeat(64) + '\n']) {
    assert.equal(parseIamControlApplyRequest({ ...apply, authorization: { ...apply.authorization, adminCommandDigest: value } }), null);
    assert.equal(parseIamControlCurrentRequest({ ...currentRequest, dispatchDigest: value }), null);
    assert.equal(parseIamControlReceipt({ ...receipt, dispatchDigest: value }), null);
  }
});

test('E6 timestamps require canonical valid UTC milliseconds and reject normalized impossible dates', () => {
  for (const value of ['2026-02-30T00:00:00.000Z', '2026-13-01T00:00:00.000Z', '2026-10-15T24:00:00.000Z',
    '2026-10-15T00:00:00Z', '2026-10-15T00:00:00.000+00:00', '2026-10-15', '', null]) {
    assert.equal(parseIamControlApplyRequest({ ...apply, authorization: { ...apply.authorization, acceptedAt: value } }), null);
    assert.equal(parseIamControlReceipt({ ...receipt, appliedAt: value }), null);
    assert.equal(parseIamControlReceipt({ ...rejectedReceipt, rejectedAt: value }), null);
    assert.equal(parseIamControlCurrentResponse({ ...response, observedAt: value }), null);
  }
  assert.ok(parseIamControlApplyRequest({ ...apply, authorization: { ...apply.authorization, acceptedAt: '2024-02-29T23:59:59.999Z' } }));
});

test('E6 current challenge accepts exactly canonical unpadded base64url for 32 bytes', () => {
  for (const ending of 'AEIMQUYcgkosw048') assert.equal(isIamControlChallenge('a'.repeat(42) + ending), true);
  for (const value of ['', 'a'.repeat(43), challenge + '=', challenge.slice(1), challenge + 'A',
    'https://example.test', challenge + '\n', null, 123]) {
    assert.equal(isIamControlChallenge(value), false);
    assert.equal(parseIamControlCurrentRequest({ ...currentRequest, challenge: value }), null);
    assert.equal(parseIamControlCurrentResponse({ ...response, challenge: value }), null);
  }
});

const parsersAndSamples = [
  [parseIamControlApplyRequest, apply], [parseIamControlReceiptRequest, receiptRequest],
  [parseIamControlCurrentRequest, currentRequest], [parseIamControlReceipt, receipt],
  [parseIamControlCurrentResponse, response],
  [parseIamUserListRequest, listRequest], [parseIamUserDetailRequest, detailRequest],
  [value => parseIamDirectoryList(value, userQuery), directoryList],
  [value => parseIamDirectoryDetail(value, user.id), directoryDetail],
];
for (const field of ['cookie', 'sessionToken', 'password', 'csrfToken', 'proof', 'reference', 'signature', 'secret', 'unknown']) {
  test('E6 exact wire rejects sensitive and unknown own fields: ' + field, () => {
    for (const [parser, sample] of parsersAndSamples) assert.equal(parser({ ...sample, [field]: 'injected' }), null);
    for (const target of ['command', 'authorization']) {
      assert.equal(parseIamControlApplyRequest({ ...apply, [target]: { ...apply[target], [field]: 'injected' } }), null);
    }
    assert.equal(parseIamControlApplyRequest({ ...apply, command: { ...apply.command, desired: { ...apply.command.desired, [field]: 'injected' } } }), null);
    for (const target of ['requested', 'observed']) {
      assert.equal(parseIamControlReceipt({ ...receipt, [target]: { ...receipt[target], [field]: 'injected' } }), null);
    }
    assert.equal(parseIamControlCurrentResponse({ ...response, current: { ...current, [field]: 'injected' } }), null);
  });
}

test('E6 decoders require every own key and reject exotic prototypes, symbols, accessors and hidden fields', () => {
  for (const [parser, sample] of parsersAndSamples) {
    for (const key of Object.keys(sample)) {
      const missing = { ...sample }; delete missing[key];
      assert.equal(parser(missing), null, key);
    }
    assert.deepEqual(parser(nullPrototype(sample)), sample);
    for (const value of [null, [], 'wire', new Date(), Object.assign(Object.create({ inherited: true }), sample),
      { ...sample, [Symbol('extra')]: true }, Object.defineProperty({ ...sample }, 'hidden', { value: true })]) {
      assert.equal(parser(value), null);
    }
    const key = Object.keys(sample)[0];
    let reads = 0;
    const accessor = Object.defineProperty({ ...sample }, key, { enumerable: true, get() { reads += 1; return sample[key]; } });
    assert.equal(parser(accessor), null);
    assert.equal(reads, 0);
    assert.equal(parser(Object.defineProperty({ ...sample }, key, { enumerable: false, value: sample[key] })), null);
  }
});

test('E6 canonical sequence is fixed, domain separated and insensitive to object insertion order', () => {
  const canonical = canonicalIamControlDispatch(apply);
  assert.equal(canonical, JSON.stringify({ domain: IAM_CONTROL_DISPATCH_DOMAIN, ...apply }));
  assert.equal(canonicalIamControlDispatch(reverse(apply)), canonical);
  assert.equal(hash(reverse(apply)), hash(apply));
  assert.equal(canonicalIamControlDispatch({ ...apply, secret: 'hidden' }), null);
  assert.notEqual(canonical, JSON.stringify(apply));
  assert.equal(JSON.parse(canonical).command.reason, apply.command.reason);
});

test('E6 canonical sequence binds every variable command and authorization field', () => {
  const variants = [
    { ...apply, command: { ...apply.command, commandId: 'other' }, authorization: { ...apply.authorization, operationId: 'other' } },
    ...Object.entries({ userId: 'other', generation: 4, kind: 'ban', expectedIamRevision: 11, reason: 'changed' })
      .map(([key, value]) => ({ ...apply, command: { ...apply.command, [key]: value,
        ...(key === 'kind' ? { desired: { ...apply.command.desired, status: 'suspended' } } : {}) } })),
    { ...apply, command: { ...apply.command, desired: { ...apply.command.desired, role: 'admin' } } },
    { ...apply, command: { ...apply.command, desired: { ...apply.command.desired, status: 'suspended' } } },
    ...Object.entries({ actorUserId: 'other', actorSessionPublicId: 'other', actorIamRevision: 6, actorAuthzRevision: 7,
      userControlRevision: 8, acceptedAt: terminalAt, adminCommandDigest: 'c'.repeat(64) })
      .map(([key, value]) => ({ ...apply, authorization: { ...apply.authorization, [key]: value } })),
  ];
  for (const input of variants) {
    assert.ok(parseIamControlApplyRequest(input));
    assert.notEqual(hash(input), hash(apply));
  }
  const roleToUnban = { ...apply, command: { ...apply.command, kind: 'unban' } };
  assert.notEqual(hash(roleToUnban), hash(apply));
});

test('E6 applied receipt confirms requested state and exact revocation fence', () => {
  assert.deepEqual(parseIamControlReceipt(receipt), receipt);
  assert.deepEqual(parseIamControlCurrentResponse(response), response);
  assert.deepEqual(match(response), { outcome: 'confirmed', response });
  for (const input of [
    { ...receipt, observed: { ...receipt.observed, role: 'user' } },
    { ...receipt, observed: { ...receipt.observed, status: 'suspended' } },
    { ...receipt, revocationGeneration: 2 }, { ...receipt, revocationGeneration: 4 },
    { ...receipt, appliedAt: null }, { ...receipt, rejectedAt: terminalAt },
    { ...receipt, rejectionCode: 'precondition_failed' },
  ]) assert.equal(parseIamControlReceipt(input), null);
});

test('E6 rejected receipt uses a consumed generation and an earlier fence for every rejection code', () => {
  for (const rejectionCode of ['iam_revision_conflict', 'last_active_admin', 'precondition_failed']) {
    const input = { ...rejectedReceipt, rejectionCode };
    assert.deepEqual(parseIamControlReceipt(input), input);
    const confirmation = match({ ...rejectedResponse, receipt: input });
    assert.equal(confirmation?.outcome, 'terminal-rejected');
    assert.equal('effectiveAccess' in confirmation, false);
  }
  assert.ok(parseIamControlReceipt({ ...rejectedReceipt, generation: 1, revocationGeneration: 0 }));
  for (const input of [{ ...rejectedReceipt, appliedAt: terminalAt }, { ...rejectedReceipt, rejectedAt: null },
    { ...rejectedReceipt, rejectionCode: null }, { ...rejectedReceipt, rejectionCode: 'unknown' },
    { ...rejectedReceipt, revocationGeneration: 3 }, { ...rejectedReceipt, revocationGeneration: 4 }]) {
    assert.equal(parseIamControlReceipt(input), null);
  }
});

test('E6 receipts and current snapshots reject unsafe revisions, fences and unknown roles', () => {
  for (const invalid of [-1, 1.5, Number.MAX_SAFE_INTEGER + 1, NaN, Infinity, '1', null]) {
    assert.equal(parseIamControlReceipt({ ...receipt, generation: invalid }), null);
    assert.equal(parseIamControlReceipt({ ...receipt, revocationGeneration: invalid }), null);
    assert.equal(parseIamControlReceipt({ ...receipt, observed: { ...receipt.observed, iamRevision: invalid } }), null);
    for (const field of ['generation', 'iamRevision', 'revocationGeneration']) {
      assert.equal(parseIamControlCurrentResponse({ ...response, current: { ...current, [field]: invalid } }), null);
    }
    assert.equal(parseIamControlCurrentRequest({ ...currentRequest, generation: invalid }), null);
  }
  for (const field of ['generation', 'iamRevision']) {
    assert.equal(parseIamControlCurrentResponse({ ...response, current: { ...current, [field]: 0 } }), null);
  }
  assert.equal(parseIamControlReceipt({ ...receipt, observed: { ...receipt.observed, iamRevision: 0 } }), null);
  for (const role of ['member', 'moderator', 'constructor', 'superadmin', null]) {
    assert.equal(parseIamControlReceipt({ ...receipt, requested: { ...receipt.requested, role } }), null);
    assert.equal(parseIamControlReceipt({ ...receipt, observed: { ...receipt.observed, role } }), null);
    assert.equal(parseIamControlCurrentResponse({ ...response, current: { ...current, role } }), null);
  }
  assert.equal(parseIamControlCurrentResponse({ ...response, current: { ...current, revocationGeneration: 2 } }), null);
  assert.equal(parseIamControlCurrentResponse({ ...rejectedResponse, current: { ...rejectedResponse.current, revocationGeneration: 3 } }), null);
});

test('E6 structural current decoder preserves historical receipts but matcher requires the exact current command', () => {
  const historical = { ...response, current: { ...current, generation: 4, commandId: 'newer-command',
    dispatchDigest: 'c'.repeat(64), revocationGeneration: 4, iamRevision: 12 } };
  assert.deepEqual(parseIamControlCurrentResponse(historical), historical);
  assert.equal(match(historical), null);
  const externalUpdate = { ...rejectedResponse, current: { ...rejectedResponse.current, role: 'admin', iamRevision: 13 } };
  assert.deepEqual(parseIamControlCurrentResponse(externalUpdate), externalUpdate);
  assert.equal(match(externalUpdate), null);
});

test('E6 matcher binds both receipt and current identities, generation, digest, requested and observed state', () => {
  for (const [field, value] of Object.entries({ commandId: 'other', userId: 'other', generation: 4, dispatchDigest: 'c'.repeat(64) })) {
    const changed = { ...receipt, [field]: value, ...(field === 'generation' ? { revocationGeneration: 4 } : {}) };
    assert.ok(parseIamControlReceipt(changed));
    assert.equal(match({ ...response, receipt: changed }), null);
  }
  for (const [field, value] of Object.entries({ commandId: 'other', generation: 4, dispatchDigest: 'c'.repeat(64),
    role: 'admin', status: 'suspended', iamRevision: 12 })) {
    const changed = { ...current, [field]: value, ...(field === 'generation' ? { revocationGeneration: 4 } : {}) };
    assert.ok(parseIamControlCurrentResponse({ ...response, current: changed }));
    assert.equal(match({ ...response, current: changed }), null);
  }
  const changedTarget = { ...response, receipt: { ...receipt, requested: { role: 'user', status: 'active' },
    observed: { ...receipt.observed, role: 'user' } }, current: { ...current, role: 'user' } };
  assert.ok(parseIamControlCurrentResponse(changedTarget));
  assert.equal(match(changedTarget), null);
  assert.equal(match(response, apply, 'c'.repeat(64)), null);
  assert.equal(match(response, apply, dispatchDigest, 'b'.repeat(42) + 'A'), null);
  assert.equal(match(response, { ...apply, secret: 'hidden' }), null);
});

test('E6 matcher applied IAM revision advances exactly once even when target values were already equal', () => {
  for (const iamRevision of [10, 12, Number.MAX_SAFE_INTEGER]) {
    const changed = { ...response, receipt: { ...receipt, observed: { ...receipt.observed, iamRevision } },
      current: { ...current, iamRevision } };
    assert.ok(parseIamControlCurrentResponse(changed));
    assert.equal(match(changed), null);
  }
  const max = Number.MAX_SAFE_INTEGER;
  const changedApply = { ...apply, command: { ...apply.command, expectedIamRevision: max - 1 } };
  const changedResponse = { ...response, receipt: { ...receipt, observed: { ...receipt.observed, iamRevision: max } },
    current: { ...current, iamRevision: max } };
  assert.equal(match(changedResponse, changedApply)?.outcome, 'confirmed');
});

test('E6 matcher rejected state requires precise current observed revision, outcome and fence', () => {
  assert.equal(match(rejectedResponse)?.outcome, 'terminal-rejected');
  for (const changed of [
    { ...rejectedResponse.current, iamRevision: 13 }, { ...rejectedResponse.current, status: 'suspended' },
    { ...rejectedResponse.current, revocationGeneration: 1 },
    { ...rejectedResponse.current, outcome: 'applied', revocationGeneration: 3 },
  ]) {
    assert.ok(parseIamControlCurrentResponse({ ...rejectedResponse, current: changed }));
    assert.equal(match({ ...rejectedResponse, current: changed }), null);
  }
});

test('E6 matcher requires explicit challenge, a nonnegative ordered local interval and deadline', () => {
  assert.equal(match(response, apply, dispatchDigest, challenge, requestedAtMs, requestedAtMs + 5000)?.outcome, 'confirmed');
  for (const [started, now] of [[requestedAtMs, requestedAtMs + 5001], [nowMs, requestedAtMs],
    [-1, nowMs], [requestedAtMs, Infinity], [requestedAtMs, NaN], [requestedAtMs + 0.5, nowMs],
    [requestedAtMs, Number.MAX_SAFE_INTEGER + 1]]) assert.equal(match(response, apply, dispatchDigest, challenge, started, now), null);
  assert.equal(matchIamControlCurrentResponse(apply, dispatchDigest, undefined, response, requestedAtMs, nowMs), null);
  assert.equal(matchIamControlCurrentResponse(apply, dispatchDigest, challenge, response), null);
  assert.equal(match(response, apply, 'A'.repeat(64)), null);
});

test('E6 matcher checks observedAt skew boundaries and never confirms a receipt from the future', () => {
  const earlier = new Date(requestedAtMs - 30000).toISOString();
  const oldReceipt = { ...receipt, appliedAt: earlier };
  assert.equal(match({ ...response, observedAt: earlier, receipt: oldReceipt })?.outcome, 'confirmed');
  assert.equal(match({ ...response, observedAt: new Date(nowMs + 30000).toISOString() })?.outcome, 'confirmed');
  for (const observed of [requestedAtMs - 30001, nowMs + 30001]) {
    assert.equal(match({ ...response, observedAt: new Date(observed).toISOString(), receipt: oldReceipt }), null);
  }
  assert.equal(match({ ...response, receipt: { ...receipt, appliedAt: new Date(requestedAtMs + 1).toISOString() } }), null);
  assert.equal(match({ ...rejectedResponse, receipt: { ...rejectedReceipt, rejectedAt: new Date(requestedAtMs + 1).toISOString() } }), null);
});

test('E6 every decoded request, receipt, current snapshot and confirmation detaches nested data', () => {
  for (const [parser, sample] of parsersAndSamples) {
    const input = structuredClone(sample);
    const decoded = parser(input);
    assert.deepEqual(decoded, sample);
    assert.notEqual(decoded, input);
    if (input.command) { input.command.reason = 'mutated'; input.authorization.actorUserId = 'mutated'; }
    if (input.requested) { input.requested.role = 'admin'; input.observed.role = 'admin'; }
    if (input.receipt) { input.receipt.requested.role = 'admin'; input.current.role = 'admin'; }
    input.wireVersion = 'changed';
    assert.deepEqual(decoded, sample);
  }
  const input = structuredClone(response);
  const confirmation = match(input);
  input.receipt.observed.role = 'admin'; input.current.role = 'admin';
  assert.deepEqual(confirmation, { outcome: 'confirmed', response });
});

test('E6 private directory requests reuse the strict shared query with an explicit wire version', () => {
  assert.deepEqual(parseIamUserListRequest(listRequest), listRequest);
  assert.deepEqual(parseIamUserDetailRequest(detailRequest), detailRequest);
  for (const query of [{ ...userQuery, page: 0 }, { ...userQuery, pageSize: 51 }, { ...userQuery, q: ' untrimmed ' },
    { ...userQuery, role: 'moderator' }, { ...userQuery, status: 'banned' }, { ...userQuery, sort: 'displayName' },
    { ...userQuery, order: 'random' }, { ...userQuery, q: 'x'.repeat(101) }, { ...userQuery, email: 'injected' }]) {
    assert.equal(parseIamUserListRequest({ ...listRequest, query }), null);
    assert.equal(parseIamDirectoryList(directoryList, query), null);
  }
  assert.equal(parseIamUserListRequest({ ...listRequest, wireVersion: 'v1' }), null);
  assert.equal(parseIamUserDetailRequest({ ...detailRequest, userId: 'a/b' }), null);
  const accessorQuery = Object.defineProperty({ ...userQuery }, 'page', { enumerable: true, get() { throw Error('query getter'); } });
  assert.equal(parseIamUserListRequest({ ...listRequest, query: accessorQuery }), null);
});

test('E6 Node directory user contains IAM facts with C1 display-name and date boundaries', () => {
  assert.deepEqual(parseIamDirectoryUser(user), user);
  assert.ok(parseIamDirectoryUser({ ...user, displayName: '\u{1F600}'.repeat(64) }));
  assert.ok(parseIamDirectoryUser({ ...user, displayName: ' Alice\t' }));
  for (const candidate of [
    { ...user, displayName: '' }, { ...user, displayName: ' ' }, { ...user, displayName: 'x'.repeat(65) },
    { ...user, displayName: '\u{1F600}'.repeat(65) }, { ...user, displayName: 'e\u0301' },
    { ...user, displayName: '\uD800' }, { ...user, displayName: 'a\u0000b' },
    { ...user, role: 'member' }, { ...user, status: 'banned' }, { ...user, iamRevision: 0 },
    { ...user, iamRevision: Number.MAX_SAFE_INTEGER + 1 }, { ...user, createdAt: observedAt },
    { ...user, updatedAt: '2026-02-30T00:00:00.000Z' },
  ]) assert.equal(parseIamDirectoryUser(candidate), null);
  for (const field of ['control', 'email', 'username', 'password', 'cookie', 'authzRevision', 'grants', 'effectiveAccess']) {
    const candidate = { ...user, [field]: 'injected' };
    assert.equal(parseIamDirectoryUser(candidate), null);
    assert.equal(parseIamDirectoryList({ ...directoryList, data: [candidate, otherUser] }, userQuery), null);
    assert.equal(parseIamDirectoryDetail({ ...directoryDetail, user: candidate }, user.id), null);
  }
});

test('E6 Node directory binds list role/status and case-sensitive literal q filters to ID or display name', () => {
  const value = { ...directoryList, data: [user], total: 1 };
  for (const q of ['Alice', '[x]', '%', '_', 'user-2']) {
    assert.deepEqual(parseIamDirectoryList(value, { ...userQuery, q, role: 'volunteer', status: 'active' }), value);
  }
  for (const q of ['alice', '.*', 'Bob', 'user-1']) assert.equal(parseIamDirectoryList(value, { ...userQuery, q }), null);
  assert.equal(parseIamDirectoryList(value, { ...userQuery, role: 'admin' }), null);
  assert.equal(parseIamDirectoryList(value, { ...userQuery, status: 'suspended' }), null);
  assert.ok(parseIamDirectoryList(directoryList, { ...userQuery, q: 'user-' }));
});

test('E6 Node directory page count determines exact full, partial, empty and beyond-end page sizes', () => {
  assert.deepEqual(parseIamDirectoryList(directoryList, userQuery), directoryList);
  assert.ok(parseIamDirectoryList({ ...directoryList, total: 4 }, { ...userQuery, page: 2 }));
  assert.ok(parseIamDirectoryList({ ...directoryList, data: [user], total: 3 }, { ...userQuery, page: 2 }));
  assert.ok(parseIamDirectoryList({ ...directoryList, data: [], total: 3 }, { ...userQuery, page: 3 }));
  assert.ok(parseIamDirectoryList({ ...directoryList, data: [], total: 0 }, userQuery));
  for (const candidate of [{ ...directoryList, data: [user] }, { ...directoryList, total: 1 },
    { ...directoryList, total: -1 }, { ...directoryList, total: 1.5 },
    { ...directoryList, total: Number.MAX_SAFE_INTEGER + 1 }, { ...directoryList, data: [user, user] },
    { ...directoryList, data: [user, otherUser, user] }]) assert.equal(parseIamDirectoryList(candidate, userQuery), null);
});

test('E6 Node directory orders createdAt/id in the same stable direction and rejects duplicate IDs', () => {
  assert.ok(parseIamDirectoryList(directoryList, userQuery));
  assert.equal(parseIamDirectoryList({ ...directoryList, data: [...directoryList.data].reverse() }, userQuery), null);
  assert.ok(parseIamDirectoryList({ ...directoryList, data: [...directoryList.data].reverse() }, { ...userQuery, order: 'asc' }));
  const older = { ...otherUser, id: 'user-z', createdAt: '2026-10-14T00:00:00.000Z' };
  const mixed = { ...directoryList, data: [user, older] };
  assert.ok(parseIamDirectoryList(mixed, userQuery));
  assert.equal(parseIamDirectoryList(mixed, { ...userQuery, sort: 'id' }), null);
  assert.ok(parseIamDirectoryList({ ...mixed, data: [older, user] }, { ...userQuery, sort: 'id' }));
  assert.ok(parseIamDirectoryList({ ...mixed, data: [older, user] }, { ...userQuery, order: 'asc' }));
  assert.equal(parseIamDirectoryList({ ...directoryList, data: [user, user] }, userQuery), null);
});

test('E6 Node directory detail and snapshot bind exact user/date and reject future user updates', () => {
  assert.deepEqual(parseIamDirectoryDetail(directoryDetail, user.id), directoryDetail);
  assert.equal(parseIamDirectoryDetail(directoryDetail, otherUser.id), null);
  assert.equal(parseIamDirectoryDetail(directoryDetail, 'a/b'), null);
  for (const snapshotAt of [acceptedAt, '2026-02-30T00:00:00.000Z', 'not-a-date']) {
    assert.equal(parseIamDirectoryDetail({ ...directoryDetail, snapshotAt }, user.id), null);
    assert.equal(parseIamDirectoryList({ ...directoryList, snapshotAt }, userQuery), null);
  }
  assert.ok(parseIamDirectoryDetail({ ...directoryDetail, snapshotAt: terminalAt }, user.id));
  assert.equal(parseIamDirectoryDetail({ ...directoryDetail, wireVersion: 'v1' }, user.id), null);
  assert.equal(parseIamDirectoryList({ ...directoryList, wireVersion: 'v1' }, userQuery), null);
});

test('E6 Node directory decoders detach list query, rows and detail user from subsequent input mutation', () => {
  const request = structuredClone(listRequest);
  const list = structuredClone(directoryList);
  const detail = structuredClone(directoryDetail);
  const decodedRequest = parseIamUserListRequest(request);
  const decodedList = parseIamDirectoryList(list, userQuery);
  const decodedDetail = parseIamDirectoryDetail(detail, user.id);
  request.query.q = 'mutated'; list.data[0].displayName = 'mutated'; detail.user.displayName = 'mutated';
  assert.deepEqual(decodedRequest, listRequest);
  assert.deepEqual(decodedList, directoryList);
  assert.deepEqual(decodedDetail, directoryDetail);
});
