import { COMMUNITY_CONTRACT_VERSION, COMMUNITY_IDENTIFIER_PATTERN, ROLE_CAPABILITY_CEILINGS } from '@lwcc/contracts/v2';
import type { AdminCapability, AdminOperationStatus } from '@lwcc/contracts/v2';
import {
  parseAdminUserQuery, parseAdminUserList, parseAdminUserDetail, parseAdminAuditQuery, parseAdminAuditList,
  parseAdminOperationLookup, parseE6OperationStatus,
} from '@lwcc/contracts/admin-control-v2';
import type { AdminUserControl, AdminUserItem, E6Action } from '@lwcc/contracts/admin-control-v2';
import { parseIamDirectoryList, parseIamDirectoryDetail } from '@lwcc/contracts/iam-control-v1';
import type { IamDirectoryUser } from '@lwcc/contracts/iam-control-v1';
import type { ControlActor, ControlReads } from '../control-ports.ts';
import type { AuthorizationSnapshot } from '../ports.ts';
import type { IamControlAdapter } from '../iam-control-bridge.ts';
import { ApiFailure, fail, unavailable } from '@lwcc/edge-core/errors';
import { readAuthorization } from './authorization.ts';
import type { DatabaseDomainOptions } from './authorization-guards.ts';
import { controlFoundationReadiness, foundationReadySql } from './control-foundation.ts';

type ReadAction = E6Action | 'users:read' | 'audit:read';
export function controlCapability(action: E6Action | 'audit:read'): AdminCapability {
  return action === 'users:ban' || action === 'users:unban' ? 'users:suspend'
    : action === 'grants:replace' ? 'grants:manage' : action;
}

export async function requireControlActor(
  db: D1Database, actor: ControlActor, action: ReadAction, targetId?: string | null, options: DatabaseDomainOptions = {},
): Promise<AuthorizationSnapshot> {
  const snapshot = await readAuthorization(db, actor.userId, actor.sessionPublicId, options);
  if (actor.role !== 'admin' || snapshot.denied || snapshot.authzRevision !== actor.authzRevision) fail('forbidden');
  const permits = (capability: AdminCapability) => ROLE_CAPABILITY_CEILINGS[actor.role].includes(capability)
    && snapshot.grants.some(grant => grant.capability === capability && (grant.performanceIds === null
      || (capability === 'performance:manage' && typeof targetId === 'string' && grant.performanceIds.includes(targetId))));
  if (!(action === 'users:read' ? permits('users:suspend') || permits('grants:manage') : permits(controlCapability(action)))) fail('forbidden');
  return snapshot;
}

interface Enrichment {
  id: string; revision: number; generation: number; control_generation: number | null;
  denied: number | null; control_state: string | null; operation_id: string | null;
  requested_role: string | null; progress_state: string | null; legacy_id: string | null;
  grants_json: string;
}

function decoded<T>(value: T | null): T { return value ?? unavailable('schema_missing_or_incompatible'); }
function time(value: number): string {
  if (!Number.isSafeInteger(value) || value < 0) return unavailable('schema_missing_or_incompatible');
  try { return new Date(value).toISOString(); } catch { return unavailable('schema_missing_or_incompatible'); }
}
function identifier(value: string): void { if (typeof value !== 'string' || !COMMUNITY_IDENTIFIER_PATTERN.test(value)) fail('validation_failed'); }

function enriched(user: IamDirectoryUser, row: Enrichment): AdminUserItem {
  if (row.id !== user.id || !Number.isSafeInteger(row.revision) || !Number.isSafeInteger(row.generation)
    || row.revision < row.generation || row.generation < 0
    || (row.control_generation === null ? row.generation !== 0 : row.control_generation !== row.generation)
    || (row.control_generation !== null && (![0, 1].includes(row.denied!) || !['pending', 'completed'].includes(row.control_state!)))
    || (row.control_state === 'pending' && row.denied !== 1)) unavailable('schema_missing_or_incompatible');
  let syncState: AdminUserControl['syncState'] = 'none';
  let requestedRole: AdminUserControl['requestedRole'] = null;
  if (row.control_generation !== null) {
    if (row.operation_id !== null) {
      if (!['sync_pending', 'sync_failed', 'completed'].includes(row.progress_state!)
        || (row.progress_state !== 'completed' && row.denied !== 1)
        || (row.progress_state === 'sync_pending' ? row.control_state !== 'pending' : row.control_state !== 'completed')) unavailable('schema_missing_or_incompatible');
      syncState = row.progress_state as AdminUserControl['syncState'];
      requestedRole = row.requested_role as AdminUserControl['requestedRole'];
    } else {
      if (row.legacy_id === null) unavailable('schema_missing_or_incompatible');
      syncState = row.control_state === 'pending' ? 'sync_pending' : 'completed';
      requestedRole = 'admin';
    }
  }
  return { id: user.id, displayName: user.displayName, role: user.role, status: user.status,
    iamRevision: user.iamRevision, createdAt: user.createdAt, updatedAt: user.updatedAt,
    control: { userControlRevision: row.revision, effectiveAccess: row.denied === 1 || user.status === 'suspended' ? 'denied' : 'active',
      syncState, operationId: row.operation_id, requestedRole } };
}

function moderationUnion(select: string): string {
  if (select === '') return '';
  if (!select.startsWith('SELECT a.operation_id,') || /[;]|--|\b(?:drop|insert|update|delete|attach)\b/i.test(select)) {
    unavailable('schema_missing_or_incompatible');
  }
  return ` UNION ALL ${select}`;
}

export function createControlReads(
  binding: D1Database, directory: IamControlAdapter, now: () => number, moderationAuditSelect = '',
  options: DatabaseDomainOptions = {},
): ControlReads {
  async function guarded<T>(actor: ControlActor, action: ReadAction, targetId: string | null, read: () => Promise<T>): Promise<T> {
    await requireControlActor(binding, actor, action, targetId, options);
    const readiness = await controlFoundationReadiness(binding.withSession('first-primary'), options);
    if (!readiness.ready) unavailable(readiness.reasons[0]!);
    try {
      try { return await read(); }
      finally { await requireControlActor(binding, actor, action, targetId, options); }
    } catch (error) {
      if (error instanceof ApiFailure) throw error;
      return unavailable(/no such (table|column)|schema|malformed|JSON/i.test(String(error)) ? 'schema_missing_or_incompatible' : 'database_unavailable');
    }
  }
  async function enrichment(users: readonly IamDirectoryUser[]) {
    const db = binding.withSession('first-primary');
    // Metadata, controls and grants share one D1 batch snapshot; Node totals remain untouched.
    const result = await db.batch([
      db.prepare(`SELECT (${foundationReadySql(options)}) AS ready,revision FROM community_authz_epoch WHERE singleton=1`),
      db.prepare(`SELECT u.value AS id,coalesce(r.revision,0) AS revision,coalesce(r.generation,0) AS generation,
        c.generation AS control_generation,c.denied,c.sync_state AS control_state,o.operation_id,o.requested_role,p.sync_state AS progress_state,
        l.command_id AS legacy_id,
        (SELECT json_group_array(json_object('capability',g.capability,'performanceIds',CASE WHEN g.global_scope=1 THEN NULL ELSE
          json((SELECT json_group_array(resource_id) FROM (SELECT resource_id FROM site_grant_scopes s
            WHERE s.site_key='hengshan-park' AND s.user_id=g.user_id AND s.capability=g.capability ORDER BY resource_id))) END))
          FROM community_capability_grants g WHERE g.user_id=u.value) AS grants_json
        FROM json_each(?) u LEFT JOIN community_user_control_revisions r ON r.user_id=u.value
        LEFT JOIN community_user_controls c ON c.user_id=u.value
        LEFT JOIN community_e6_control_outbox o ON o.user_id=u.value AND o.generation=c.generation
        LEFT JOIN community_e6_control_progress p ON p.operation_id=o.operation_id
        LEFT JOIN community_control_outbox l ON l.user_id=u.value AND l.generation=c.generation`)
        .bind(JSON.stringify(users.map(user => user.id))),
    ]);
    if (result.some(part => !part.success)) unavailable('database_unavailable');
    const metadata = result[0]!.results[0] as { ready: number; revision: number } | undefined;
    if (!metadata || metadata.ready !== 1 || !Number.isSafeInteger(metadata.revision) || metadata.revision < 1) unavailable('schema_missing_or_incompatible');
    const rows = result[1]!.results as unknown as Enrichment[];
    if (rows.length !== users.length || new Set(rows.map(row => row.id)).size !== rows.length) unavailable('schema_missing_or_incompatible');
    return { rows: new Map(rows.map(row => [row.id, row])), revision: metadata.revision, readAt: time(now()) };
  }
  return {
    async users(actor, input) {
      return guarded(actor, 'users:read', null, async () => {
        const query = parseAdminUserQuery(input); if (!query) fail('validation_failed');
        const source = decoded(parseIamDirectoryList(await directory.list(query), query));
        const snapshot = await enrichment(source.data);
        return decoded(parseAdminUserList({ contractVersion: COMMUNITY_CONTRACT_VERSION,
          readAt: { iam: source.snapshotAt, authorization: snapshot.readAt }, total: source.total,
          data: source.data.map(user => enriched(user, snapshot.rows.get(user.id)!)) }, query));
      });
    },
    async detail(actor, userId) {
      return guarded(actor, 'users:read', null, async () => {
        identifier(userId);
        const raw = await directory.detail(userId); if (raw === null) fail('not_found');
        const source = decoded(parseIamDirectoryDetail(raw, userId));
        const snapshot = await enrichment([source.user]), row = snapshot.rows.get(userId)!;
        const user = enriched(source.user, row);
        const grants = JSON.parse(row.grants_json) as AuthorizationSnapshot['grants'];
        if (!Array.isArray(grants)) unavailable('schema_missing_or_incompatible');
        return decoded(parseAdminUserDetail({ ...user, contractVersion: COMMUNITY_CONTRACT_VERSION,
          readAt: { iam: source.snapshotAt, authorization: snapshot.readAt }, authzRevision: snapshot.revision, grants,
          effectiveCapabilities: user.control.effectiveAccess === 'active'
            ? grants.filter(grant => grant.performanceIds === null || (Array.isArray(grant.performanceIds) && grant.performanceIds.length > 0)).map(grant => grant.capability) : [],
        }, userId));
      });
    },
    async audit(actor, input) {
      return guarded(actor, 'audit:read', null, async () => {
        const query = parseAdminAuditQuery(input); if (!query) fail('validation_failed');
        const conditions: string[] = [], values: (string | number)[] = [];
        for (const [key, column] of [['actorId', 'actor_id'], ['action', 'action'], ['targetKind', 'target_kind'], ['targetId', 'target_id']] as const) {
          if (query[key] !== null) { conditions.push(`${column}=?`); values.push(query[key]!); }
        }
        const where = conditions.length ? `WHERE ${conditions.join(' AND ')}` : '';
        const source = `WITH audit AS (SELECT operation_id,actor_id,action,target_kind,target_id,reason,applied_at_ms FROM community_admin_audit${moderationUnion(moderationAuditSelect)})
          SELECT * FROM audit ${where}`;
        const db = binding.withSession('first-primary');
        const results = await db.batch([
          db.prepare(`SELECT count(*) AS total FROM (${source})`).bind(...values),
          db.prepare(`${source} ORDER BY ${query.sort === 'id' ? 'operation_id' : 'applied_at_ms'} COLLATE BINARY ${query.order},operation_id COLLATE BINARY ${query.order} LIMIT ? OFFSET ?`)
            .bind(...values, query.pageSize, (query.page - 1) * query.pageSize),
        ]);
        if (results.some(part => !part.success)) unavailable('database_unavailable');
        const rows = results[1]!.results as { operation_id: string; actor_id: string; action: string; target_kind: string; target_id: string; reason: string; applied_at_ms: number }[];
        return decoded(parseAdminAuditList({ contractVersion: COMMUNITY_CONTRACT_VERSION, snapshotAt: time(now()),
          total: (results[0]!.results[0] as { total: number } | undefined)?.total,
          data: rows.map(row => ({ operationId: row.operation_id, actorId: row.actor_id, action: row.action,
            target: row.target_kind === 'system' ? { kind: 'system' } : { kind: row.target_kind, id: row.target_id },
            reason: row.reason, appliedAt: time(row.applied_at_ms) })) }, query));
      });
    },
    async operation(actor, input, locator) {
      // Validate the action only after a current general Admin check; never probe historical records first.
      const lookup = parseAdminOperationLookup(input);
      if (!lookup) { await requireControlActor(binding, actor, 'users:read', undefined, options); fail('validation_failed'); }
      return guarded(actor, lookup.action, lookup.targetId, async (): Promise<AdminOperationStatus> => {
        const keys = Reflect.ownKeys(locator);
        if (keys.length !== 1 || (!Object.hasOwn(locator, 'operationId') && !Object.hasOwn(locator, 'key'))) fail('validation_failed');
        if ('operationId' in locator) identifier(locator.operationId);
        else if (typeof locator.key !== 'string' || locator.key.length < 8 || locator.key.length > 128) fail('validation_failed');
        const row = await binding.withSession('first-primary').prepare(`SELECT o.operation_id,o.action,o.target_id,o.receipt_json,o.accepted_at_ms,
          p.sync_state,p.updated_at_ms FROM community_admin_operations o LEFT JOIN community_e6_control_progress p ON p.operation_id=o.operation_id
          WHERE o.actor_id=? AND o.${'operationId' in locator ? 'operation_id' : 'idempotency_key'}=? AND o.action=?
            AND ((? IS NULL AND o.target_kind='system') OR (? IS NOT NULL AND o.target_id=?))`)
          .bind(actor.userId, 'operationId' in locator ? locator.operationId : locator.key, lookup.action, lookup.targetId, lookup.targetId, lookup.targetId)
          .first<{ operation_id: string; action: string; receipt_json: string; accepted_at_ms: number; sync_state: string | null; updated_at_ms: number | null }>();
        if (!row) fail('not_found');
        return decoded(parseE6OperationStatus({ operationId: row.operation_id, action: row.action,
          state: row.sync_state ?? 'applied', receipt: JSON.parse(row.receipt_json), updatedAt: time(row.updated_at_ms ?? row.accepted_at_ms) },
        { ...lookup, ...('operationId' in locator ? { operationId: locator.operationId } : {}) }));
      });
    },
  };
}
