import type { PublicReadReadiness } from '@lwcc/edge-core/readiness';
import { ApiFailure, fail, unavailable } from '@lwcc/edge-core/errors';
import type { ServiceNotReadyReason } from '@lwcc/edge-core/errors';
import { matchIamControlCurrentResponse } from '@lwcc/contracts/iam-control-v1';
import type { IamControlApplyRequest } from '@lwcc/contracts/iam-control-v1';
import { authorizationGuardSql, IDENTITY_AUTHORIZATION_GUARDS } from './authorization-guards.ts';
import type { DatabaseDomainOptions } from './authorization-guards.ts';

export const FOUNDATION_GUARDS = [
  'community_control_revision_insert_guard','community_control_revision_update_guard','community_control_revision_no_delete',
  'community_control_revision_epoch','community_control_revision_insert_epoch',
  'community_control_revision_control_insert','community_control_revision_control_update','community_control_insert_guard','community_grant_insert_identity_guard',
  'community_authz_epoch_insert_guard','community_bootstrap_insert_guard','community_outbox_insert_guard','community_ack_insert_guard',
  'community_admin_key_insert_guard','community_admin_key_no_update','community_admin_key_no_delete',
  'community_moderation_key_guard','community_moderation_register',
  'community_admin_operation_key_guard','community_admin_operation_register','community_admin_operation_no_update','community_admin_operation_no_delete',
  'community_admin_audit_insert_guard','community_admin_audit_no_update','community_admin_audit_no_delete',
  'community_e6_outbox_insert_guard','community_e6_outbox_no_update','community_e6_outbox_no_delete',
  'community_e6_ack_insert_guard','community_e6_ack_no_update','community_e6_ack_no_delete',
  'community_e6_progress_insert_guard','community_e6_progress_update_guard','community_e6_progress_no_delete',
  'community_control_generation_guard','community_last_admin_deny','community_last_admin_grant_delete','community_last_admin_grant_update',
  'community_admin_anchor_insert_guard','community_admin_anchor_last_delete',
] as const;
// Phase D-2: these two guards live on the first-station moderation-operation
// table and are only meaningful where that table exists (combined legacy DB
// or COMMUNITY_DB). The identity-only baseline must not require them.
const SITE_LOCAL_FOUNDATION_GUARDS = ['community_moderation_key_guard', 'community_moderation_register'] as const;
const IDENTITY_FOUNDATION_GUARDS = FOUNDATION_GUARDS.filter(
  name => !SITE_LOCAL_FOUNDATION_GUARDS.includes(name as (typeof SITE_LOCAL_FOUNDATION_GUARDS)[number]),
);
const present = (type: string, names: readonly string[]) => `(SELECT count(*) FROM sqlite_master WHERE type='${type}' AND name IN (${names.map(n=>`'${n}'`).join(',')}))=${names.length}`;
// The community batch key guards only exist in the legacy combined database.
// Split IDENTITY_DB has no community reservation tables, so the combined
// assembly supplies the guard fragment only when it explicitly declares
// combinedDatabase: true; a missing fragment fails closed.
export function batchKeyGuardsSql(options: DatabaseDomainOptions = {}): string {
  if (options.combinedDatabase !== true) return '1';
  const supplied = typeof options.batchKeyGuardsSql === 'string' ? options.batchKeyGuardsSql.trim() : '';
  return supplied.length > 0 ? supplied : '0';
}
const SITE_LOCAL_FOUNDATION_GUARDS_SQL = (combinedDatabase: boolean) =>
  combinedDatabase ? present('trigger', SITE_LOCAL_FOUNDATION_GUARDS) : '1';
export function foundationGuardsSql(options: DatabaseDomainOptions = {}): string {
  const combinedDatabase = options.combinedDatabase === true;
  return `${present('trigger', [...new Set([...IDENTITY_AUTHORIZATION_GUARDS, ...IDENTITY_FOUNDATION_GUARDS])])} AND ${authorizationGuardSql(combinedDatabase)} AND ${SITE_LOCAL_FOUNDATION_GUARDS_SQL(combinedDatabase)} AND ${batchKeyGuardsSql(options)}`;
}
export function foundationReadySql(options: DatabaseDomainOptions = {}): string {
  return `(SELECT count(*) FROM community_control_foundation_schema WHERE version=1 AND name='lwcc.admin.control.foundation.v1')=1
  AND ${foundationGuardsSql(options)}
  AND ${present('view',['community_control_versions','community_effective_admins'])}
  AND ${present('index',['community_admin_operations_target','community_admin_operations_actor','community_e6_control_pending',
    'community_admin_audit_applied','community_admin_audit_actor','community_admin_audit_target'])}`;
}

export async function controlFoundationReadiness(
  db: D1Database | D1DatabaseSession,
  options: DatabaseDomainOptions = {},
): Promise<PublicReadReadiness> {
  try {
    const row=await db.prepare(`SELECT (${foundationReadySql(options)}) AS ready,
      (SELECT count(*) FROM (SELECT r.user_id,r.revision,r.generation,c.denied,c.sync_state,o.dispatch_digest,o.dispatch_json,
        a.current_json,a.receipt_json,a.iam_revision,a.revocation_fence,p.updated_at_ms
        FROM community_user_control_revisions r LEFT JOIN community_user_controls c ON c.user_id=r.user_id
        LEFT JOIN community_e6_control_outbox o ON o.user_id=r.user_id
        LEFT JOIN community_e6_control_ack a ON a.operation_id=o.operation_id
        LEFT JOIN community_e6_control_progress p ON p.operation_id=o.operation_id LIMIT 0)) AS probe,
      (SELECT count(*) FROM (SELECT actor_id,idempotency_key,operation_id,family,action,target_id,command_digest,manifest_json,accepted_at_ms
        FROM community_admin_key_registry LIMIT 0)) AS registry_probe,
      (SELECT count(*) FROM (SELECT operation_id,actor_id,action,target_kind,target_id,manifest_json,receipt_json,accepted_at_ms
        FROM community_admin_operations LIMIT 0)) AS operation_probe,
      (SELECT count(*) FROM (SELECT operation_id,actor_id,action,target_kind,target_id,reason,authz_revision,applied_at_ms
        FROM community_admin_audit LIMIT 0)) AS audit_probe,
      (SELECT count(*) FROM (SELECT * FROM community_effective_admins LIMIT 0)) AS anchor_probe`).first<{ready:number}>();
    return row?.ready===1?{ready:true,reasons:[]}:{ready:false,reasons:['schema_missing_or_incompatible']};
  } catch { return {ready:false,reasons:['schema_missing_or_incompatible']}; }
}

// No management writer/Node wire is assembled by the foundation card.
export async function adminControlReadiness(): Promise<{ready:false;reasons:readonly ServiceNotReadyReason[]}> {
  return {ready:false,reasons:['identity_bridge_not_ready']};
}

export async function readControlVersion(
  binding: D1Database,
  userId: string,
  options: DatabaseDomainOptions = {},
): Promise<{userControlRevision:number;generation:number}> {
  try {
    if(typeof binding.withSession!=='function')unavailable('database_unavailable');
    const db=binding.withSession('first-primary');
    const row=await db.prepare(`SELECT (${foundationReadySql(options)}) AS ready,
      coalesce(r.revision,0) AS revision,coalesce(r.generation,0) AS generation,coalesce(c.generation,0) AS control_generation
      FROM (SELECT ? AS id) u LEFT JOIN community_user_control_revisions r ON r.user_id=u.id
      LEFT JOIN community_user_controls c ON c.user_id=u.id`).bind(userId)
      .first<{ready:number;revision:number;generation:number;control_generation:number}>();
    if(!row||row.ready!==1||!Number.isSafeInteger(row.revision)||!Number.isSafeInteger(row.generation)
      ||row.revision<row.generation||row.generation!==row.control_generation)unavailable('schema_missing_or_incompatible');
    return {userControlRevision:row.revision,generation:row.generation};
  } catch(error) {
    if(error instanceof ApiFailure)throw error;
    return unavailable(/no such (table|column)|schema|malformed/i.test(String(error))?'schema_missing_or_incompatible':'database_unavailable');
  }
}

// A statement builder only. A later trusted bridge supplies the authenticated
// response; the caller must include this in its settle/CAS transaction.
export function controlAcknowledgementStatement(
  db:D1Database | D1DatabaseSession, apply:IamControlApplyRequest, dispatchDigest:string,
  challenge:string, response:unknown, requestedAtMs:number, nowMs:number,
):D1PreparedStatement {
  const match=matchIamControlCurrentResponse(apply,dispatchDigest,challenge,response,requestedAtMs,nowMs);
  if(!match)fail('service_unavailable');
  const {receipt,current}=match.response;
  return db.prepare(`INSERT INTO community_e6_control_ack(operation_id,generation,outcome,observed_role,observed_status,
    iam_revision,revocation_fence,rejection_code,receipt_json,current_json,confirmed_at_ms)
    VALUES(CASE WHEN EXISTS(SELECT 1 FROM community_e6_control_outbox WHERE operation_id=? AND dispatch_digest=?
      AND user_id=? AND user_control_revision=? AND generation=? AND kind=? AND expected_iam_revision=?
      AND requested_role=? AND requested_status=?) THEN ? ELSE NULL END,?,?,?,?,?,?,?,?,?,?)`)
    .bind(apply.command.commandId,dispatchDigest,apply.command.userId,apply.authorization.userControlRevision,
      apply.command.generation,apply.command.kind,apply.command.expectedIamRevision,apply.command.desired.role,apply.command.desired.status,
      apply.command.commandId,current.generation,receipt.outcome,current.role,current.status,current.iamRevision,
      current.revocationGeneration,receipt.rejectionCode,JSON.stringify(receipt),JSON.stringify(match.response),nowMs);
}
