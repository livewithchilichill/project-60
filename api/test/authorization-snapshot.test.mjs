import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { ApiFailure } from '@lwcc/edge-core/errors';
import { verifySubjectSnapshot, signSubjectSnapshot } from '@lwcc/identity-protocol/subject-snapshot';
import { AUTHORIZATION_GUARDS } from '../src/db/authorization-guards.ts';
import { authorizationReadiness, readAuthorization } from '../src/db/authorization.ts';
import { createCanonicalSubjectSnapshotResolver } from '../src/subject-snapshot-resolver.ts';
import { authorization, requireCapability, requireStepUp } from '../src/authz.ts';

const NOW = 1_700_000_000_000;
const SECRET = new Uint8Array(32).fill(23);
const SITE = 'hengshan-park';
const PRINCIPAL_PERMISSIONS = ['ugc:read', 'ugc:create', 'ugc:manage-own', 'ugc:moderate'];

function makeBinding(sqlite) {
  function statement(sql, parameters = []) {
    const prepared = sqlite.prepare(sql);
    return {
      bind(...values) { return statement(sql, values); },
      async first(column) {
        const row = prepared.get(...parameters);
        return column ? row?.[column] ?? null : row ?? null;
      },
      async all() { return { success: true, results: prepared.all(...parameters), meta: { changes: 0 } }; },
      async run() { prepared.run(...parameters); return { success: true, results: [], meta: { changes: 0 } }; },
    };
  }
  const db = {
    prepare: (sql) => statement(sql),
    withSession(constraint) {
      if (constraint !== 'first-primary') throw new Error('primary session required');
      return db;
    },
  };
  return db;
}

function canonicalDatabase() {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec(`
    CREATE TABLE community_authz_schema(version INTEGER, name TEXT);
    CREATE TABLE community_authz_epoch(singleton INTEGER PRIMARY KEY, revision INTEGER);
    CREATE TABLE community_user_controls(user_id TEXT PRIMARY KEY, generation INTEGER, denied INTEGER, sync_state TEXT);
    CREATE TABLE community_capability_grants(user_id TEXT, capability TEXT, global_scope INTEGER);
    CREATE TABLE site_grant_scopes(site_key TEXT, user_id TEXT, capability TEXT, resource_id TEXT);
    CREATE TABLE community_control_outbox(user_id TEXT, command_id TEXT, command_digest TEXT, kind TEXT,
      expected_iam_revision INTEGER, reason TEXT, created_at_ms INTEGER);
    CREATE TABLE community_control_ack(command_id TEXT, iam_revision INTEGER, completed_at_ms INTEGER);
    CREATE TABLE community_bootstrap_lock(command_id TEXT, singleton INTEGER);
    CREATE TABLE community_admin_anchors(command_id TEXT);
    INSERT INTO community_authz_schema(version, name) VALUES(2, 'lwcc.community.authorization.v2');
    INSERT INTO community_authz_epoch(singleton, revision) VALUES(1, 5);
    INSERT INTO community_capability_grants(user_id, capability, global_scope) VALUES
      ('admin-1', 'content:review', 0), ('admin-1', 'users:suspend', 1), ('admin-1', 'content:hide', 0),
      ('banned-1', 'content:review', 0), ('volunteer-1', 'content:flag', 0);
    INSERT INTO site_grant_scopes(site_key, user_id, capability, resource_id) VALUES
      ('${SITE}', 'admin-1', 'content:review', 'show-1'), ('${SITE}', 'admin-1', 'content:hide', 'show-2'),
      ('${SITE}', 'volunteer-1', 'content:flag', 'show-3');
    INSERT INTO community_user_controls(user_id, generation, denied, sync_state) VALUES
      ('banned-1', 1, 1, 'completed');
  `);
  for (const name of new Set(AUTHORIZATION_GUARDS)) {
    sqlite.exec(`CREATE TRIGGER "${name}" AFTER INSERT ON community_authz_epoch BEGIN SELECT 1; END;`);
  }
  return sqlite;
}

function principal(overrides = {}) {
  return {
    bridgeVersion: 'lwcc.iam.v2',
    userId: 'admin-1',
    displayName: 'Admin',
    sessionPublicId: 'session-1',
    role: 'admin',
    active: true,
    sessionExpiresAt: NOW + 3_600_000,
    iamRevision: 2,
    permissions: [...PRINCIPAL_PERMISSIONS],
    stepUp: null,
    ...overrides,
  };
}

function errorCode(code) {
  return (error) => error instanceof ApiFailure && error.code === code;
}

test('readAuthorization reads grant scopes from site_grant_scopes and validates resource ids in JS', async () => {
  const sqlite = canonicalDatabase();
  const db = makeBinding(sqlite);
  assert.deepEqual(await authorizationReadiness(db.withSession('first-primary')), { ready: true, reasons: [] });
  const snapshot = await readAuthorization(db, 'admin-1', 'session-1');
  assert.equal(snapshot.userId, 'admin-1');
  assert.equal(snapshot.sessionPublicId, 'session-1');
  assert.equal(snapshot.denied, false);
  assert.equal(snapshot.canCreatePosts, true);
  assert.equal(snapshot.authzRevision, 5);
  assert.deepEqual(snapshot.grants, [
    { capability: 'content:hide', performanceIds: ['show-2'] },
    { capability: 'content:review', performanceIds: ['show-1'] },
    { capability: 'users:suspend', performanceIds: null },
  ]);
  const banned = await readAuthorization(db, 'banned-1', 'session-b');
  assert.equal(banned.denied, true);
  assert.equal(banned.canCreatePosts, false);
  // A syntactically invalid opaque resource id fails closed without any site table lookup.
  sqlite.exec(`INSERT INTO site_grant_scopes(site_key, user_id, capability, resource_id) VALUES('${SITE}', 'admin-1', 'content:hide', 'bad id')`);
  await assert.rejects(readAuthorization(db, 'admin-1', 'session-1'), errorCode('service_unavailable'));
  sqlite.close();
});

test('readAuthorization rejects missing guards and foundation state', async () => {
  const sqlite = canonicalDatabase();
  sqlite.exec('DROP TRIGGER "' + AUTHORIZATION_GUARDS[0] + '"');
  const db = makeBinding(sqlite);
  assert.deepEqual(await authorizationReadiness(db.withSession('first-primary')),
    { ready: false, reasons: ['schema_missing_or_incompatible'] });
  await assert.rejects(readAuthorization(db, 'admin-1', 'session-1'), errorCode('service_unavailable'));
  sqlite.close();
});

test('canonical resolver signs fresh primary facts bound to the live principal', async () => {
  const sqlite = canonicalDatabase();
  const db = makeBinding(sqlite);
  const resolver = createCanonicalSubjectSnapshotResolver({ database: db, secret: SECRET, now: () => NOW, ttlMs: 30_000 });
  const signed = await resolver.resolve(principal());
  const claims = await verifySubjectSnapshot(SECRET, signed, {
    siteKey: SITE, subjectId: 'admin-1', sessionPublicId: 'session-1', role: 'admin',
    iamRevision: 2, authzRevision: 5, sessionExpiresAt: NOW + 3_600_000,
  }, NOW);
  assert.equal(claims.denied, false);
  assert.equal(claims.canCreatePosts, true);
  assert.equal(claims.issuedAt, NOW);
  assert.equal(claims.expiresAt, NOW + 30_000);
  assert.deepEqual(claims.grants, [
    { capability: 'content:hide', performanceIds: ['show-2'] },
    { capability: 'content:review', performanceIds: ['show-1'] },
    { capability: 'users:suspend', performanceIds: null },
  ]);
  const volunteer = await resolver.resolve(principal({ userId: 'volunteer-1', role: 'volunteer', sessionPublicId: 'session-v' }));
  assert.equal((await verifySubjectSnapshot(SECRET, volunteer, { role: 'volunteer' }, NOW)).subjectId, 'volunteer-1');
  sqlite.close();
});

test('canonical resolver signs denied facts so the projection can reconcile them first', async () => {
  const sqlite = canonicalDatabase();
  const db = makeBinding(sqlite);
  const resolver = createCanonicalSubjectSnapshotResolver({ database: db, secret: SECRET, now: () => NOW });
  const signed = await resolver.resolve(principal({ userId: 'banned-1', sessionPublicId: 'session-b' }));
  assert.equal(signed.claims.denied, true);
  assert.equal(signed.claims.canCreatePosts, false);
  assert.equal((await verifySubjectSnapshot(SECRET, signed, { denied: true }, NOW)).authzRevision, 5);
  sqlite.close();
});

test('canonical resolver projects another subject with fresh canonical deny state and a short-lived signed snapshot', async () => {
  const sqlite = canonicalDatabase();
  const db = makeBinding(sqlite);
  const resolver = createCanonicalSubjectSnapshotResolver({ database: db, secret: SECRET, now: () => NOW, ttlMs: 30_000 });
  const signed = await resolver.resolveProjection('banned-1');
  const claims = await verifySubjectSnapshot(SECRET, signed, {
    siteKey: SITE, subjectId: 'banned-1', sessionPublicId: 'projection', role: 'user', denied: true,
  }, NOW);
  assert.equal(claims.authzRevision, 5);
  assert.equal(claims.canCreatePosts, false);
  assert.equal(claims.expiresAt, NOW + 30_000);
  assert.deepEqual(claims.grants, [{ capability: 'content:review', performanceIds: [] }]);
  await assert.rejects(resolver.resolveProjection('bad id'), errorCode('validation_failed'));
  sqlite.close();
});

test('canonical resolver fails closed with service_unavailable on missing schema, guards or corrupt ids', async () => {
  const empty = makeBinding(new DatabaseSync(':memory:'));
  const emptyResolver = createCanonicalSubjectSnapshotResolver({ database: empty, secret: SECRET, now: () => NOW });
  await assert.rejects(emptyResolver.resolve(principal()), errorCode('service_unavailable'));

  const sqlite = canonicalDatabase();
  const db = makeBinding(sqlite);
  sqlite.exec('DROP TRIGGER "' + AUTHORIZATION_GUARDS[1] + '"');
  const droppedResolver = createCanonicalSubjectSnapshotResolver({ database: db, secret: SECRET, now: () => NOW });
  await assert.rejects(droppedResolver.resolve(principal()), errorCode('service_unavailable'));

  const corrupt = canonicalDatabase();
  corrupt.exec(`INSERT INTO site_grant_scopes(site_key, user_id, capability, resource_id) VALUES('${SITE}', 'admin-1', 'content:review', 'bad id')`);
  const corruptResolver = createCanonicalSubjectSnapshotResolver({ database: makeBinding(corrupt), secret: SECRET, now: () => NOW });
  await assert.rejects(corruptResolver.resolve(principal()), errorCode('service_unavailable'));
  sqlite.close();
  corrupt.close();
});

test('canonical resolver rejects expired sessions and invalid configuration', async () => {
  const sqlite = canonicalDatabase();
  const db = makeBinding(sqlite);
  const resolver = createCanonicalSubjectSnapshotResolver({ database: db, secret: SECRET, now: () => NOW });
  await assert.rejects(resolver.resolve(principal({ sessionExpiresAt: NOW })), errorCode('unauthenticated'));
  await assert.rejects(resolver.resolve(principal({ active: false })), errorCode('forbidden'));
  assert.throws(() => createCanonicalSubjectSnapshotResolver({ database: db, secret: new Uint8Array(8) }), /configuration is invalid/);
  assert.throws(() => createCanonicalSubjectSnapshotResolver({ database: db, secret: SECRET, ttlMs: 60_001 }), /configuration is invalid/);
  assert.throws(() => createCanonicalSubjectSnapshotResolver({ database: db, secret: SECRET, siteKey: 'Bad Site' }), /configuration is invalid/);
  sqlite.close();
});

test('authorization uses the injected resolver, reconciles the projection, then enforces ceiling and deny', async () => {
  const sqlite = canonicalDatabase();
  const db = makeBinding(sqlite);
  const resolver = createCanonicalSubjectSnapshotResolver({ database: db, secret: SECRET, now: () => NOW });
  const accepted = [];
  const deps = { identityAuthorization: resolver, siteProjection: { async accept(signed) { accepted.push(signed); } }, now: () => NOW };
  const volunteer = principal({ userId: 'volunteer-1', role: 'volunteer', sessionPublicId: 'session-v' });
  const snapshot = await authorization(deps, volunteer);
  assert.equal(accepted.length, 1);
  assert.deepEqual(accepted[0].claims.grants.map((grant) => grant.capability), ['content:flag']);
  assert.equal(accepted[0].claims.role, 'volunteer');
  assert.equal(snapshot.userId, 'volunteer-1');
  assert.equal(snapshot.denied, false);
  assert.equal(snapshot.authzRevision, 5);
  // 5-minute requireStepUp on the effective snapshot with an explicit expected action.
  const proof = {
    userId: 'admin-1', sessionPublicId: 'session-1', role: 'admin', iamRevision: 2, authzRevision: 5,
    action: 'users:ban', resource: { kind: 'user', id: 'target-1' }, commandDigest: 'ab'.repeat(32),
    verifiedAt: NOW - 1_000, expiresAt: NOW + 1_000,
  };
  const adminSnapshot = await authorization(deps, principal());
  assert.deepEqual(adminSnapshot.grants.map((grant) => grant.capability), ['content:hide', 'content:review', 'users:suspend']);
  assert.equal(requireCapability(adminSnapshot, 'content:review', 'show-1').length, 1);
  assert.throws(() => requireCapability(adminSnapshot, 'content:review', 'show-9'), errorCode('forbidden'));
  const admin = principal({ stepUp: proof });
  requireStepUp(admin, adminSnapshot, NOW, 'users:ban');
  assert.throws(() => requireStepUp(admin, adminSnapshot, NOW, 'grants:manage'), errorCode('step_up_required'));
  assert.throws(() => requireStepUp(principal(), adminSnapshot, NOW, 'users:ban'), errorCode('step_up_required'));
  assert.throws(() => requireStepUp(admin, adminSnapshot, NOW, 'NOT AN ACTION'), errorCode('service_unavailable'));

  // Denied facts still reach the projection before the request is rejected.
  const banned = principal({ userId: 'banned-1', sessionPublicId: 'session-b' });
  const before = accepted.length;
  await assert.rejects(authorization(deps, banned), errorCode('forbidden'));
  assert.equal(accepted.length, before + 1);
  assert.equal(accepted[before].claims.denied, true);

  // A projection failure fails the authorization closed.
  const failing = { ...deps, siteProjection: { async accept() { throw new Error('projection write failed'); } } };
  await assert.rejects(authorization(failing, principal()), errorCode('service_unavailable'));
  sqlite.close();
});

test('authorization rejects snapshots that are unbound, expired, malformed or denied by projection', async () => {
  const sqlite = canonicalDatabase();
  const db = makeBinding(sqlite);
  const resolver = createCanonicalSubjectSnapshotResolver({ database: db, secret: SECRET, now: () => NOW });
  const real = await resolver.resolve(principal());
  const depsWith = (signed, extra = {}) => ({
    identityAuthorization: { async resolve() { return signed; } },
    siteProjection: { async accept() { throw new ApiFailure('forbidden'); } },
    now: () => NOW, ...extra,
  });
  // Binding mismatch between the live principal and signed snapshot claims.
  await assert.rejects(authorization(depsWith(real), principal({ sessionPublicId: 'other-session' })), errorCode('service_unavailable'));
  await assert.rejects(authorization(depsWith(real), principal({ role: 'volunteer' })), errorCode('service_unavailable'));
  await assert.rejects(authorization(depsWith({ ...real, claims: { ...real.claims, expiresAt: NOW } }), principal(),), errorCode('service_unavailable'));
  await assert.rejects(authorization(depsWith({ ...real, signature: 'bad' }), principal()), errorCode('service_unavailable'));
  // ApiFailure from a projection is preserved (fail closed, not masked).
  await assert.rejects(authorization(depsWith(real), principal()), errorCode('forbidden'));
  // Resolver failure is preserved.
  await assert.rejects(authorization({ identityAuthorization: { async resolve() { throw new ApiFailure('service_unavailable'); } } }, principal()),
    errorCode('service_unavailable'));
  await assert.rejects(authorization({}, principal()), errorCode('service_unavailable'));
  sqlite.close();
});

test('authorization keeps the legacy repository fallback for isolated fixtures without injected ports', async () => {
  const calls = [];
  const legacy = {
    repository: {
      async getAuthorization(userId, sessionPublicId) {
        calls.push([userId, sessionPublicId]);
        return {
          userId, sessionPublicId, denied: false, canCreatePosts: true, authzRevision: 4,
          grants: [{ capability: 'content:review', performanceIds: ['show-1'] }, { capability: 'audit:read', performanceIds: null }],
        };
      },
    },
  };
  const snapshot = await authorization(legacy, principal({ role: 'volunteer', sessionPublicId: 'session-1' }));
  assert.deepEqual(calls, [['admin-1', 'session-1']]);
  assert.deepEqual(snapshot.grants, [{ capability: 'content:review', performanceIds: ['show-1'] }]);
  assert.equal(snapshot.canCreatePosts, true);
  assert.deepEqual(await authorization(legacy, principal({ permissions: ['ugc:read'] })).then((value) => value.canCreatePosts), false);
  const denied = { repository: { async getAuthorization(userId, sessionPublicId) {
    return { userId, sessionPublicId, denied: true, canCreatePosts: false, authzRevision: 1, grants: [] };
  } } };
  await assert.rejects(authorization(denied, principal()), errorCode('forbidden'));
  const malformed = { repository: { async getAuthorization(userId, sessionPublicId) {
    return { userId, sessionPublicId, denied: false, canCreatePosts: true, authzRevision: 2,
      grants: [{ capability: 'content:review', performanceIds: ['bad id'] }] };
  } } };
  await assert.rejects(authorization(malformed, principal()), errorCode('service_unavailable'));
});
