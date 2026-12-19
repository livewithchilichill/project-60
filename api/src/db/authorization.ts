import type { AuthorizationSnapshot } from '@lwcc/edge-core/core-ports';
import type { PublicReadReadiness } from '@lwcc/edge-core/readiness';
import { ApiFailure, fail, unavailable } from '@lwcc/edge-core/errors';
import { isIdentifier } from '@lwcc/edge-core/validation';
import { foundationGuardsSql } from './control-foundation.ts';
import { authorizationGuardSql } from './authorization-guards.ts';
import type { DatabaseDomainOptions } from './authorization-guards.ts';

export { AUTHORIZATION_GUARDS } from './authorization-guards.ts';

type Database = D1Database | D1DatabaseSession;

// Legacy-only databases retain their existing authorization port; once any
// foundation object is present, every additive guard must be available.
const foundationGuardsPresenceSql = (options: DatabaseDomainOptions) =>
  `(NOT EXISTS(SELECT 1 FROM sqlite_master WHERE name IN ('community_control_foundation_schema','community_user_control_revisions')) OR (${foundationGuardsSql(options)}))`;
// LIMIT 0 validates all control columns without reading unrelated users or outbox rows.
const columnProbeSql = `SELECT c.user_id,c.generation,c.denied,c.sync_state,g.capability,g.global_scope,s.site_key,s.resource_id,
  o.command_id,o.command_digest,o.kind,o.expected_iam_revision,o.reason,o.created_at_ms,a.iam_revision,a.completed_at_ms,b.singleton
  FROM community_user_controls c LEFT JOIN community_capability_grants g ON g.user_id=c.user_id
  LEFT JOIN site_grant_scopes s ON s.site_key='hengshan-park' AND s.user_id=g.user_id AND s.capability=g.capability
  LEFT JOIN community_control_outbox o ON o.user_id=c.user_id LEFT JOIN community_control_ack a ON a.command_id=o.command_id
  LEFT JOIN community_bootstrap_lock b ON b.command_id=o.command_id
  LEFT JOIN community_admin_anchors anchor ON anchor.command_id=a.command_id WHERE c.user_id=? LIMIT 0`;

export async function authorizationReadiness(db: Database, options: DatabaseDomainOptions = {}): Promise<PublicReadReadiness> {
  try {
    const schema = await db.prepare("SELECT version FROM community_authz_schema WHERE version=2 AND name='lwcc.community.authorization.v2'").first();
    const guards = await db.prepare(`SELECT (${authorizationGuardSql(options.combinedDatabase === true)}) AS ready`).first<{ ready: number }>();
    const epoch = await db.prepare('SELECT revision FROM community_authz_epoch WHERE singleton=1').first<{ revision: number }>();
    if (!schema || guards?.ready !== 1 || !Number.isSafeInteger(epoch?.revision) || epoch!.revision < 1) {
      return { ready: false, reasons: ['schema_missing_or_incompatible'] };
    }
    await db.prepare(columnProbeSql).bind('').all();
    const foundation=await db.prepare(`SELECT (${foundationGuardsPresenceSql(options)}) AS ready`).first<{ready:number}>();
    if(foundation?.ready!==1)return {ready:false,reasons:['schema_missing_or_incompatible']};
    return { ready: true, reasons: [] };
  } catch (error) {
    return { ready: false, reasons: [/no such (table|column)|schema|malformed/i.test(String(error)) ? 'schema_missing_or_incompatible' : 'database_unavailable'] };
  }
}

export async function readAuthorization(
  binding: D1Database, userId: string, sessionPublicId: string, options: DatabaseDomainOptions = {},
): Promise<AuthorizationSnapshot> {
  try {
    if (typeof binding.withSession !== 'function') unavailable('database_unavailable');
    const db = binding.withSession('first-primary');
    // Facts AND schema/guards are the first statement of a fresh primary session.
    // Never consume that guarantee with readiness or reuse a session for a later deny check.
    const row = await db.prepare(`SELECT e.revision,
      (SELECT count(*) FROM community_authz_schema WHERE version=2 AND name='lwcc.community.authorization.v2') AS schema_present,
      (${authorizationGuardSql(options.combinedDatabase === true)}) AS guards_ready,
      (${foundationGuardsPresenceSql(options)}) AS foundation_ready,
      (SELECT count(*) FROM (${columnProbeSql})) AS columns_probe,
      (SELECT generation FROM community_user_controls WHERE user_id=? ) AS control_generation,
      (SELECT denied FROM community_user_controls WHERE user_id=? ) AS control_denied,
      (SELECT sync_state FROM community_user_controls WHERE user_id=? ) AS control_state,
      coalesce((SELECT denied=1 OR sync_state<>'completed' FROM community_user_controls WHERE user_id=?),0) AS denied,
      (SELECT json_group_array(json_object('capability',g.capability,'global',g.global_scope,'ids',
        json((SELECT json_group_array(resource_id) FROM (SELECT s.resource_id FROM site_grant_scopes s
          WHERE s.site_key='hengshan-park' AND s.user_id=g.user_id AND s.capability=g.capability ORDER BY s.resource_id)))))
        FROM community_capability_grants g WHERE g.user_id=?) AS grants_json
      FROM community_authz_epoch e WHERE singleton=1`).bind(userId, userId, userId, userId, userId, userId).first<{
        revision: number; denied: number; grants_json: string;
        schema_present: number; guards_ready: number; columns_probe: number; foundation_ready:number;
        control_generation: number | null; control_denied: number | null; control_state: string | null;
      }>();
    if (!row || row.schema_present !== 1 || row.guards_ready !== 1 || row.columns_probe !== 0 || row.foundation_ready!==1
      || !Number.isSafeInteger(row.revision) || row.revision < 1 || ![0, 1].includes(row.denied)) unavailable('schema_missing_or_incompatible');
    if (row.control_generation !== null && (!Number.isSafeInteger(row.control_generation) || row.control_generation < 1
      || ![0, 1].includes(row.control_denied!) || !['pending', 'completed'].includes(row.control_state!)
      || (row.control_state === 'pending' && row.control_denied !== 1))) unavailable('schema_missing_or_incompatible');
    const stored = JSON.parse(row.grants_json) as { capability: AuthorizationSnapshot['grants'][number]['capability']; global: number; ids: unknown[] }[];
    if (!Array.isArray(stored) || stored.some((grant) => ![0, 1].includes(grant.global)
      || !Array.isArray(grant.ids) || (grant.global === 1 && grant.ids.length > 0)
      || grant.ids.some((id) => typeof id !== 'string' || !isIdentifier(id))
      || new Set(grant.ids).size !== grant.ids.length)) unavailable('schema_missing_or_incompatible');
    const grants = stored.map((grant) => ({ capability: grant.capability, performanceIds: grant.global === 1 ? null : (grant.ids as string[]) }))
      .sort((a, b) => a.capability < b.capability ? -1 : a.capability > b.capability ? 1 : 0);
    return { userId, sessionPublicId, denied: row.denied === 1, canCreatePosts: row.denied === 0, authzRevision: row.revision, grants };
  } catch (error) {
    if (error instanceof ApiFailure) throw error;
    return unavailable(/no such (table|column)|schema|malformed/i.test(String(error)) ? 'schema_missing_or_incompatible' : 'database_unavailable');
  }
}

export async function requirePrivateActor(binding: D1Database, userId: string, options: DatabaseDomainOptions = {}): Promise<void> {
  if ((await readAuthorization(binding, userId, 'repository-check', options)).denied) fail('forbidden');
}
