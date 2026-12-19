import type { Principal } from '@lwcc/edge-core/core-ports';
import { ApiFailure, fail, unavailable } from '@lwcc/edge-core/errors';
import { isSiteKey, HENGSHAN_PARK_SITE_KEY } from '@lwcc/identity-protocol/site-key';
import { signSubjectSnapshot, SubjectSnapshotError } from '@lwcc/identity-protocol/subject-snapshot';
import type {
  SignedSubjectSnapshot, SubjectSnapshotClaims, SubjectSnapshotResolver,
} from '@lwcc/identity-protocol/subject-snapshot';
import { readAuthorization } from './db/authorization.ts';
import type { DatabaseDomainOptions } from './db/authorization-guards.ts';

export const CANONICAL_SNAPSHOT_DEFAULT_TTL_MS = 30_000;
export const CANONICAL_SNAPSHOT_MAX_TTL_MS = 60_000;

export interface CanonicalSubjectSnapshotResolverOptions {
  /** Canonical identity database binding (fresh primary reads through `withSession('first-primary')`). */
  database: D1Database;
  /** Shared HMAC secret used to sign snapshots; must be at least 32 bytes. */
  secret: Uint8Array;
  /** Site namespace carried in the claims; defaults to the first station. */
  siteKey?: string;
  /** Short snapshot lifetime in milliseconds; defaults to 30s, capped at 60s. */
  ttlMs?: number;
  now?: () => number;
  /** True only for the legacy single-Worker combined database. */
  combinedDatabase?: boolean;
  /** Community-owned guard SQL fragment supplied by the combined assembly. */
  batchKeyGuardsSql?: string;
}

/**
 * Extended resolver used only by trusted control operations to reconcile the
 * subject projection of another account (for example a ban target). The
 * synthetic snapshot is still signed with the shared site secret and bound to
 * the canonical subject/authz revision, but it is never accepted as a live
 * principal by authorization() (the resolver's `resolve()` path is separate).
 */
export interface ProjectionSubjectSnapshotResolver extends SubjectSnapshotResolver {
  resolveProjection(userId: string): Promise<SignedSubjectSnapshot>;
}

function invalidConfig(): never {
  throw new Error('canonical subject snapshot resolver configuration is invalid');
}

/**
 * Canonical resolver for signed subject snapshots. It reads fresh primary
 * identity/authorization facts through `readAuthorization` (which validates the
 * canonical schema marker, authorization guards, foundation guards and column
 * shape in the first statement of the session) and signs a short-lived snapshot
 * bound to the live principal. Any unreachable or corrupt canonical state fails
 * closed with `service_unavailable`.
 */
export function createCanonicalSubjectSnapshotResolver(
  options: CanonicalSubjectSnapshotResolverOptions,
): ProjectionSubjectSnapshotResolver {
  if (!options || typeof options !== 'object') invalidConfig();
  const { database, secret } = options;
  if (!database || typeof database.withSession !== 'function') invalidConfig();
  if (!(secret instanceof Uint8Array) || secret.byteLength < 32) invalidConfig();
  const siteKey = options.siteKey ?? HENGSHAN_PARK_SITE_KEY;
  if (!isSiteKey(siteKey)) invalidConfig();
  const ttlMs = options.ttlMs ?? CANONICAL_SNAPSHOT_DEFAULT_TTL_MS;
  if (!Number.isSafeInteger(ttlMs) || ttlMs < 1 || ttlMs > CANONICAL_SNAPSHOT_MAX_TTL_MS) invalidConfig();
  const clock = options.now ?? Date.now;
  const domain: DatabaseDomainOptions = { combinedDatabase: options.combinedDatabase === true, batchKeyGuardsSql: options.batchKeyGuardsSql };

  async function signForProjection(
    userId: string,
    snapshot: Awaited<ReturnType<typeof readAuthorization>>,
    role: SubjectSnapshotClaims['role'],
    now: number,
  ): Promise<SignedSubjectSnapshot> {
    const claims: SubjectSnapshotClaims = {
      siteKey,
      subjectId: userId,
      sessionPublicId: 'projection',
      role,
      iamRevision: 1,
      authzRevision: snapshot.authzRevision,
      denied: snapshot.denied,
      canCreatePosts: snapshot.canCreatePosts,
      sessionExpiresAt: now + ttlMs,
      grants: snapshot.grants.map((grant) => ({
        capability: grant.capability,
        performanceIds: grant.performanceIds === null ? null : [...grant.performanceIds],
      })),
      issuedAt: now,
      expiresAt: now + ttlMs,
    };
    try {
      return await signSubjectSnapshot(secret, claims);
    } catch (error) {
      if (error instanceof SubjectSnapshotError) unavailable('schema_missing_or_incompatible');
      throw error;
    }
  }

  return {
    async resolve(principal: Principal): Promise<SignedSubjectSnapshot> {
      const now = clock();
      if (!Number.isSafeInteger(now) || now < 1) unavailable('database_unavailable');
      if (principal.active !== true) fail('forbidden');
      if (!Number.isSafeInteger(principal.sessionExpiresAt) || principal.sessionExpiresAt <= now) fail('unauthenticated');
      let snapshot;
      try {
        // Fresh primary read; readAuthorization performs the canonical schema
        // and guard validation as part of that same first statement.
        snapshot = await readAuthorization(database, principal.userId, principal.sessionPublicId, domain);
      } catch (error) {
        if (error instanceof ApiFailure) throw error;
        unavailable(/no such (table|column)|schema|malformed/i.test(String(error))
          ? 'schema_missing_or_incompatible' : 'database_unavailable');
      }
      if (snapshot.userId !== principal.userId || snapshot.sessionPublicId !== principal.sessionPublicId) {
        unavailable('schema_missing_or_incompatible');
      }
      const claims: SubjectSnapshotClaims = {
        siteKey,
        subjectId: principal.userId,
        sessionPublicId: principal.sessionPublicId,
        role: principal.role,
        iamRevision: principal.iamRevision,
        authzRevision: snapshot.authzRevision,
        denied: snapshot.denied,
        canCreatePosts: snapshot.canCreatePosts,
        sessionExpiresAt: principal.sessionExpiresAt,
        grants: snapshot.grants.map((grant) => ({
          capability: grant.capability,
          performanceIds: grant.performanceIds === null ? null : [...grant.performanceIds],
        })),
        issuedAt: now,
        expiresAt: Math.min(now + ttlMs, principal.sessionExpiresAt),
      };
      try {
        return await signSubjectSnapshot(secret, claims);
      } catch (error) {
        if (error instanceof SubjectSnapshotError) unavailable('schema_missing_or_incompatible');
        throw error;
      }
    },

    async resolveProjection(userId: string): Promise<SignedSubjectSnapshot> {
      if (typeof userId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(userId)) {
        fail('validation_failed');
      }
      const now = clock();
      if (!Number.isSafeInteger(now) || now < 1) unavailable('database_unavailable');
      let snapshot;
      try {
        snapshot = await readAuthorization(database, userId, 'projection', domain);
      } catch (error) {
        if (error instanceof ApiFailure) throw error;
        unavailable(/no such (table|column)|schema|malformed/i.test(String(error))
          ? 'schema_missing_or_incompatible' : 'database_unavailable');
      }
      if (snapshot.userId !== userId) unavailable('schema_missing_or_incompatible');
      let role: SubjectSnapshotClaims['role'] = 'user';
      try {
        const row = await database.withSession('first-primary').prepare('SELECT role FROM user WHERE id=?')
          .bind(userId).first<{ role: unknown }>();
        if (row?.role === 'admin' || row?.role === 'volunteer' || row?.role === 'user') role = row.role;
      } catch {
        // Canonical authorization facts are already validated above; the role
        // projection defaults to the least-privileged role when the optional
        // identity-profile row is absent.
      }
      return signForProjection(userId, snapshot, role, now);
    },
  };
}
