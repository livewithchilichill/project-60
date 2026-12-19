import test from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import {
  SubjectSnapshotError,
  canonicalSubjectSnapshotClaims,
  signSubjectSnapshot,
  validateSubjectSnapshotClaims,
  verifySubjectSnapshot,
} from '../src/subject-snapshot.ts';

const secret = new TextEncoder().encode('c4-subject-snapshot-test-secret-key-0123456789');
const NOW = 1_700_000_000_000;

function claims(overrides = {}) {
  return {
    siteKey: 'hengshan-park',
    subjectId: 'admin-1',
    sessionPublicId: 'session-1',
    role: 'admin',
    iamRevision: 2,
    authzRevision: 5,
    denied: false,
    canCreatePosts: true,
    sessionExpiresAt: NOW + 3_600_000,
    grants: [
      { capability: 'content:review', performanceIds: ['show-1'] },
      { capability: 'users:suspend', performanceIds: null },
    ],
    issuedAt: NOW,
    expiresAt: NOW + 30_000,
    ...overrides,
  };
}

function sortJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(sortJson).join(',')}]`;
  return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${sortJson(value[key])}`).join(',')}}`;
}

async function rejectsCode(promise, code) {
  await assert.rejects(promise, (error) => error instanceof SubjectSnapshotError && error.code === code);
}

test('signed subject snapshot round-trips with bound expectations', async () => {
  const signed = await signSubjectSnapshot(secret, claims());
  assert.equal(signed.signature.length, 43);
  const verified = await verifySubjectSnapshot(secret, signed, {
    siteKey: 'hengshan-park', subjectId: 'admin-1', sessionPublicId: 'session-1', role: 'admin',
    iamRevision: 2, authzRevision: 5, denied: false, canCreatePosts: true, sessionExpiresAt: NOW + 3_600_000,
  }, NOW + 1_000);
  assert.deepEqual(verified, claims());
});

test('canonical serialization is key-sorted and signatures are detached from input mutation', async () => {
  const original = claims();
  const reordered = {
    expiresAt: original.expiresAt, issuedAt: original.issuedAt,
    grants: [
      { performanceIds: ['show-1'], capability: 'content:review' },
      { performanceIds: null, capability: 'users:suspend' },
    ],
    sessionExpiresAt: original.sessionExpiresAt, canCreatePosts: original.canCreatePosts,
    denied: original.denied, authzRevision: original.authzRevision, iamRevision: original.iamRevision,
    role: original.role, sessionPublicId: original.sessionPublicId, subjectId: original.subjectId,
    siteKey: original.siteKey,
  };
  assert.equal(canonicalSubjectSnapshotClaims(original), canonicalSubjectSnapshotClaims(reordered));
  const [left, right] = await Promise.all([signSubjectSnapshot(secret, original), signSubjectSnapshot(secret, reordered)]);
  assert.equal(left.signature, right.signature);
  assert.notEqual(left.signature, createHmac('sha256', secret).update(canonicalSubjectSnapshotClaims(original)).digest('base64url'),
    'snapshot MAC is domain separated from a bare claims MAC');
  original.subjectId = 'attacker';
  assert.equal(left.claims.subjectId, 'admin-1');
  assert.equal((await verifySubjectSnapshot(secret, left, {}, NOW + 1)).subjectId, 'admin-1');
});

test('snapshot MAC uses the domain-separated canonical payload', async () => {
  const value = claims();
  const canonical = sortJson(value);
  const domainSignature = createHmac('sha256', secret).update(`lwcc.subject-snapshot.v1:${canonical}`).digest('base64url');
  const signed = await signSubjectSnapshot(secret, value);
  assert.equal(signed.signature, domainSignature);
  const bare = createHmac('sha256', secret).update(canonical).digest('base64url');
  await rejectsCode(verifySubjectSnapshot(secret, { claims: value, signature: bare }, {}, NOW + 1), 'tampered');
});

test('tampered claims, tampered signatures and malformed envelopes are rejected precisely', async () => {
  const signed = await signSubjectSnapshot(secret, claims());
  await rejectsCode(verifySubjectSnapshot(secret, { ...signed, claims: { ...signed.claims, authzRevision: 6 } }, {}, NOW + 1), 'tampered');
  await rejectsCode(verifySubjectSnapshot(secret, { ...signed, signature: `${signed.signature.slice(0, -2)}aa` }, {}, NOW + 1), 'tampered');
  await rejectsCode(verifySubjectSnapshot(secret, { claims: signed.claims, signature: 'short' }, {}, NOW + 1), 'invalid_token');
  await rejectsCode(verifySubjectSnapshot(secret, { ...signed, extra: true }, {}, NOW + 1), 'invalid_token');
  await rejectsCode(verifySubjectSnapshot(secret, null, {}, NOW + 1), 'invalid_token');
  await rejectsCode(verifySubjectSnapshot(secret, { claims: signed.claims, signature: '!'.repeat(43) }, {}, NOW + 1), 'invalid_token');
});

test('expiry, session expiry and not-yet-valid windows are rejected precisely', async () => {
  const signed = await signSubjectSnapshot(secret, claims());
  await rejectsCode(verifySubjectSnapshot(secret, signed, {}, NOW + 30_000), 'expired');
  await rejectsCode(verifySubjectSnapshot(secret, signed, {}, NOW - 1), 'not_yet_valid');
  const shortSession = await signSubjectSnapshot(secret, claims({ sessionExpiresAt: NOW + 10_000, expiresAt: NOW + 10_000 }));
  await rejectsCode(verifySubjectSnapshot(secret, shortSession, {}, NOW + 10_000), 'session_expired');
});

test('expectation mismatches carry a distinct error code per bound fact', async () => {
  const signed = await signSubjectSnapshot(secret, claims());
  const cases = [
    [{ siteKey: 'passport' }, 'site_mismatch'],
    [{ subjectId: 'other' }, 'subject_mismatch'],
    [{ sessionPublicId: 'other-session' }, 'session_mismatch'],
    [{ role: 'volunteer' }, 'role_mismatch'],
    [{ iamRevision: 3 }, 'iam_revision_mismatch'],
    [{ authzRevision: 4 }, 'authz_revision_mismatch'],
    [{ denied: true }, 'denied_mismatch'],
    [{ canCreatePosts: false }, 'can_create_posts_mismatch'],
    [{ sessionExpiresAt: NOW + 1 }, 'session_expiry_mismatch'],
  ];
  for (const [expectations, code] of cases) {
    await rejectsCode(verifySubjectSnapshot(secret, signed, expectations, NOW + 1), code);
  }
});

test('invalid claims and short secrets are rejected on sign and verify', async () => {
  const short = new TextEncoder().encode('too-short');
  await rejectsCode(signSubjectSnapshot(short, claims()), 'invalid_secret');
  const signed = await signSubjectSnapshot(secret, claims());
  await rejectsCode(verifySubjectSnapshot(short, signed, {}, NOW + 1), 'invalid_secret');
  const badClaims = [
    claims({ authzRevision: 0 }),
    claims({ iamRevision: 0 }),
    claims({ role: 'root' }),
    claims({ siteKey: 'Bad Site' }),
    claims({ subjectId: 'has space' }),
    claims({ expiresAt: NOW + 30_000, sessionExpiresAt: NOW + 20_000 }),
    claims({ expiresAt: NOW }),
    claims({ grants: [{ capability: 'users:suspend', performanceIds: ['show-1'] }] }),
    claims({ grants: [{ capability: 'content:review', performanceIds: ['show-1', 'show-1'] }] }),
    claims({ grants: [{ capability: 'content:review', performanceIds: null }, { capability: 'content:review', performanceIds: null }] }),
    claims({ grants: [{ capability: 'not:a-capability', performanceIds: null }] }),
    { ...claims(), extra: true },
  ];
  for (const bad of badClaims) await rejectsCode(signSubjectSnapshot(secret, bad), 'invalid_claims');
});

test('valid MAC over shape-invalid claims is reported as invalid_claims', async () => {
  const tampered = { ...claims(), authzRevision: 0 };
  const signature = createHmac('sha256', secret).update(`lwcc.subject-snapshot.v1:${sortJson(tampered)}`).digest('base64url');
  await rejectsCode(verifySubjectSnapshot(secret, { claims: tampered, signature }, {}, NOW + 1), 'invalid_claims');
});

test('validateSubjectSnapshotClaims checks structure, expiry and binding without the HMAC secret', async () => {
  const signed = await signSubjectSnapshot(secret, claims());
  assert.deepEqual(validateSubjectSnapshotClaims(signed, { subjectId: 'admin-1' }, NOW + 1), claims());
  assert.throws(() => validateSubjectSnapshotClaims(signed, { subjectId: 'admin-2' }, NOW + 1),
    (error) => error instanceof SubjectSnapshotError && error.code === 'subject_mismatch');
  assert.throws(() => validateSubjectSnapshotClaims(signed, {}, NOW + 30_000),
    (error) => error instanceof SubjectSnapshotError && error.code === 'expired');
  assert.throws(() => canonicalSubjectSnapshotClaims(claims({ authzRevision: 0 })),
    (error) => error instanceof SubjectSnapshotError && error.code === 'invalid_claims');
});

test('grant scope rules mirror the authorization snapshot contract', async () => {
  const signed = await signSubjectSnapshot(secret, claims({
    grants: [
      { capability: 'content:hide', performanceIds: [] },
      { capability: 'content:flag', performanceIds: null },
      { capability: 'grants:manage', performanceIds: [] },
      { capability: 'performance:manage', performanceIds: ['show-2'] },
    ],
  }));
  const verified = await verifySubjectSnapshot(secret, signed, {}, NOW + 1);
  assert.equal(verified.grants.length, 4);
});
