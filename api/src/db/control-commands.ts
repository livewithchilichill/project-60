import { COMMUNITY_CONTRACT_VERSION, ROLE_CAPABILITY_CEILINGS, parseGrantControlReceipt, parseUserControlReceipt } from '@lwcc/contracts/v2';
import type { CapabilityGrant } from '../ports.ts';
import { parseUserRoleReceipt, parseModerationPolicyReceipt } from '@lwcc/contracts/admin-control-v2';
import { canonicalStepUpCommand, parseStepUpChallengeInput } from '@lwcc/contracts/admin-step-up-v2';
import { canonicalIamControlDispatch, parseIamControlApplyRequest, parseIamControlCurrentResponse, IAM_CONTROL_WIRE_VERSION } from '@lwcc/contracts/iam-control-v1';
import type { IamControlApplyRequest } from '@lwcc/contracts/iam-control-v1';
import type { ControlActor, ControlIntent, ControlReceipt, ControlRepository, ControlLease, ControlReconcileRepository } from '../control-ports.ts';
import type { IamControlAdapter } from '../iam-control-bridge.ts';
import { ApiFailure, fail, unavailable } from '@lwcc/edge-core/errors';
import { stepUpDigest } from '../step-up-wire.ts';
import { stepUpConsumptionStatement } from '../step-up.ts';
import { foundationReadySql } from './control-foundation.ts';
import { stepUpWriterReadySql } from './step-up.ts';
import type { DatabaseDomainOptions } from './authorization-guards.ts';
import { grantDiffStatements, roleGrantCeilingStatements } from './grant-diff.ts';
import { createControlReads, requireControlActor } from './control-reads.ts';

const iso = (value: number) => new Date(value).toISOString();
const encoder = new TextEncoder();
async function digest(value: string): Promise<string> {
  return [...new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(value)))].map(x => x.toString(16).padStart(2, '0')).join('');
}
function dispatch(value: IamControlApplyRequest): string {
  const result = canonicalIamControlDispatch(value);
  if (result === null) unavailable('database_unavailable');
  return result;
}
const commandsReadySql = (options: DatabaseDomainOptions) => `${foundationReadySql(options)} AND ${stepUpWriterReadySql(options)}
  AND (SELECT count(*) FROM community_control_commands_schema WHERE version=1 AND name='lwcc.admin.control.commands.v1')=1
  AND (SELECT count(*) FROM sqlite_master WHERE type='trigger' AND name IN ('community_e6_nonce_no_update','community_e6_nonce_no_replace',
    'community_e6_lease_insert_guard','community_e6_lease_update_guard'))=4
  AND (SELECT count(*) FROM sqlite_master WHERE type='index' AND name IN ('community_e6_reconcile_nonce_expiry','community_e6_reconcile_lease_expiry'))=2`;
type DB = D1Database | D1DatabaseSession;
const check = (db: DB, condition: string, args: unknown[] = [], message = 'control transaction incomplete') =>
  db.prepare(`SELECT json(CASE WHEN (${condition}) THEN 'true' ELSE '${message}' END) AS complete`).bind(...args);
function decodeReceipt(json: string, replayed: boolean): ControlReceipt {
  const raw = { ...JSON.parse(json), replayed };
  const result = raw.action === 'users:ban' || raw.action === 'users:unban' ? parseUserControlReceipt(raw)
    : raw.action === 'grants:manage' ? parseUserRoleReceipt(raw)
    : raw.action === 'grants:replace' ? parseGrantControlReceipt(raw) : parseModerationPolicyReceipt(raw);
  if (!result) unavailable('database_unavailable');
  return result;
}
function error(error: unknown): never {
  if (error instanceof ApiFailure) throw error;
  const message = String(error);
  if (/revision conflict|last effective admin|admin key conflict|control pending|control CAS/.test(message)) fail('conflict');
  if (/proof context|community_step_up_consumptions|control proof/.test(message)) fail('step_up_required');
  if (/control authority/.test(message)) fail('identity_changed');
  unavailable(/no such|schema|guard/i.test(message) ? 'schema_missing_or_incompatible' : 'database_unavailable');
}
function target(intent: ControlIntent): string {
  return intent.resource.kind === 'system' ? 'system' : intent.resource.id;
}
function capability(intent: ControlIntent): string {
  return intent.action === 'users:ban' || intent.action === 'users:unban' ? 'users:suspend'
    : intent.action === 'grants:replace' ? 'grants:manage' : intent.action;
}
function authorityStatement(db: DB, actor: ControlActor, intent: ControlIntent) {
  const scope = capability(intent) === 'performance:manage' ? target(intent) : null;
  return check(db, `?='admin'
    AND EXISTS(SELECT 1 FROM community_authz_epoch WHERE singleton=1 AND revision=?)
    AND NOT EXISTS(SELECT 1 FROM community_user_controls WHERE user_id=? AND (denied=1 OR sync_state<>'completed'))
    AND EXISTS(SELECT 1 FROM community_capability_grants g WHERE g.user_id=? AND g.capability=?
      AND (g.global_scope=1 OR (? IS NOT NULL AND EXISTS(SELECT 1 FROM site_grant_scopes s
        WHERE s.site_key='hengshan-park' AND s.user_id=g.user_id AND s.capability=g.capability AND s.resource_id=?))))`,
  [actor.role, actor.authzRevision, actor.userId, actor.userId, capability(intent), scope, scope], 'control authority');
}
async function grants(db: DB, userId: string): Promise<CapabilityGrant[]> {
  const { results } = await db.prepare(`SELECT g.capability,g.global_scope,s.resource_id FROM community_capability_grants g
    LEFT JOIN site_grant_scopes s ON s.site_key='hengshan-park' AND s.user_id=g.user_id AND s.capability=g.capability
    WHERE g.user_id=? ORDER BY g.capability,s.resource_id COLLATE BINARY`).bind(userId).all<{capability: CapabilityGrant['capability']; global_scope: number; resource_id: string | null}>();
  const output = new Map<string, CapabilityGrant>();
  for (const row of results) {
    if (!output.has(row.capability)) output.set(row.capability, { capability: row.capability, performanceIds: row.global_scope ? null : [] });
    if (row.resource_id !== null && !row.global_scope) (output.get(row.capability)!.performanceIds as string[]).push(row.resource_id);
  }
  return [...output.values()];
}
function grantsCheck(db: DB, userId: string, wanted: readonly CapabilityGrant[]) {
  const conditions = ['(SELECT count(*) FROM community_capability_grants WHERE user_id=?)=?'];
  const args: unknown[] = [userId, wanted.length];
  for (const grant of wanted) {
    conditions.push('EXISTS(SELECT 1 FROM community_capability_grants WHERE user_id=? AND capability=? AND global_scope=?)');
    args.push(userId, grant.capability, grant.performanceIds === null ? 1 : 0);
    conditions.push("(SELECT count(*) FROM site_grant_scopes WHERE site_key='hengshan-park' AND user_id=? AND capability=?)=?");
    args.push(userId, grant.capability, grant.performanceIds?.length ?? 0);
    for (const id of grant.performanceIds ?? []) {
      conditions.push("EXISTS(SELECT 1 FROM site_grant_scopes WHERE site_key='hengshan-park' AND user_id=? AND capability=? AND resource_id=?)");
      args.push(userId, grant.capability, id);
    }
  }
  return check(db, conditions.join(' AND '), args);
}

export function createControlRepository(
  binding: D1Database, iam: IamControlAdapter, now: () => number = Date.now, moderationAuditSelect = '',
  options: DatabaseDomainOptions = {},
): ControlRepository {
  const primary = () => binding.withSession('first-primary');
  const readySql = commandsReadySql(options);
  async function readiness(_write: boolean) {
    try {
      const row = await primary().prepare(`SELECT (${readySql}) AS ready`).first<{ready:number}>();
      return row?.ready === 1 ? { ready: true, reasons: [] as const } : { ready: false, reasons: ['schema_missing_or_incompatible'] as const };
    } catch { return { ready: false, reasons: ['schema_missing_or_incompatible'] as const }; }
  }
  async function replay(actor: ControlActor, intent: ControlIntent, key: string): Promise<ControlReceipt | null> {
    await requireControlActor(binding, actor, intent.action, target(intent), options);
    const row = await primary().prepare(`SELECT k.*,o.receipt_json FROM community_admin_key_registry k
      LEFT JOIN community_admin_operations o ON o.operation_id=k.operation_id WHERE k.actor_id=? AND k.idempotency_key=?`)
      .bind(actor.userId, key).first<Record<string, unknown>>();
    const matches = !row || (row.family === 'control' && row.action === intent.action && row.target_id === target(intent)
      && row.command_digest === await stepUpDigest(intent) && typeof row.manifest_json === 'string'
      && canonicalStepUpCommand(JSON.parse(row.manifest_json)) === canonicalStepUpCommand(intent));
    const result = row && matches && typeof row.receipt_json === 'string' ? decodeReceipt(row.receipt_json, true) : null;
    await requireControlActor(binding, actor, intent.action, target(intent), options);
    if (!row) return null;
    if (!matches) fail('conflict');
    if (!result) unavailable('database_unavailable');
    return result;
  }
  return {
    ...createControlReads(binding, iam, now, moderationAuditSelect, options), readiness, replay,
    async execute(actor, intent, key, proof) {
      const decoded = parseStepUpChallengeInput(intent);
      if (!decoded || canonicalStepUpCommand(decoded) !== canonicalStepUpCommand(intent)) fail('validation_failed');
      const prior = await replay(actor, intent, key);
      if (prior) return prior;
      if (!(await readiness(true)).ready) unavailable('schema_missing_or_incompatible');
      const id = target(intent), operationId = crypto.randomUUID();
      let time = now();
      const commandDigest = await stepUpDigest(intent);
      const db = primary(), statements: D1PreparedStatement[] = [check(db, readySql, [], 'control schema'), authorityStatement(db, actor, intent)];
      const bindingRow = await db.prepare(`SELECT * FROM community_step_up_bindings WHERE actor_id=? AND idempotency_key=?`)
        .bind(actor.userId, key).first<Record<string, unknown>>();
      if (!bindingRow || typeof bindingRow.manifest_json !== 'string'
        || canonicalStepUpCommand(JSON.parse(bindingRow.manifest_json)) !== canonicalStepUpCommand(intent) || bindingRow.command_digest !== commandDigest
        || bindingRow.session_public_id !== actor.sessionPublicId || bindingRow.actor_role !== actor.role
        || bindingRow.iam_revision !== actor.iamRevision || bindingRow.authz_revision !== actor.authzRevision) fail('step_up_required');
      const manifest = bindingRow.manifest_json;
      let receiptFields: Record<string, unknown> = {}, apply: IamControlApplyRequest | null = null;
      let revision = 0, generation = 0, wantedGrants: readonly CapabilityGrant[] | null = null;
      if (intent.resource.kind === 'user') {
        const detail = await iam.detail(id);
        if (!detail) fail('not_found');
        const user = detail.user;
        if (user.id !== id) unavailable('identity_bridge_not_ready');
        const version = await db.prepare(`SELECT coalesce(r.revision,0) AS revision,coalesce(r.generation,0) AS generation,
          c.denied,c.sync_state FROM (SELECT ? AS id) u LEFT JOIN community_user_control_revisions r ON r.user_id=u.id
          LEFT JOIN community_user_controls c ON c.user_id=u.id`).bind(id).first<{revision:number;generation:number;denied:number|null;sync_state:string|null}>();
        if (!version || version.sync_state === 'pending' || ('expectedUserControlRevision' in intent.command && intent.command.expectedUserControlRevision !== version.revision)) fail('conflict');
        if ('expectedIamRevision' in intent.command && intent.command.expectedIamRevision !== user.iamRevision) fail('conflict');
        if ('expectedAuthzRevision' in intent.command && intent.command.expectedAuthzRevision !== actor.authzRevision) fail('conflict');
        revision = version.revision + 1;
        generation = version.generation + (intent.action === 'grants:replace' ? 0 : 1);
        if (!Number.isSafeInteger(revision) || !Number.isSafeInteger(generation)) fail('conflict');
        statements.push(check(db, `coalesce((SELECT revision FROM community_user_control_revisions WHERE user_id=?),0)=?
          AND coalesce((SELECT generation FROM community_user_control_revisions WHERE user_id=?),0)=?
          AND NOT EXISTS(SELECT 1 FROM community_user_controls WHERE user_id=? AND sync_state='pending')`,
        [id, version.revision, id, version.generation, id], 'control CAS'));
        const currentGrants = await grants(db, id);
        if (intent.action === 'grants:replace') {
          if (version.denied === 1 || user.status !== 'active') fail('conflict');
          const latest = await db.prepare(`SELECT o.dispatch_json,a.iam_revision,p.sync_state FROM community_e6_control_outbox o
            LEFT JOIN community_e6_control_ack a ON a.operation_id=o.operation_id LEFT JOIN community_e6_control_progress p ON p.operation_id=o.operation_id
            WHERE o.user_id=? ORDER BY o.generation DESC LIMIT 1`).bind(id).first<{dispatch_json:string;iam_revision:number;sync_state:string}>();
          if (latest) {
            if (latest.sync_state !== 'completed' || latest.iam_revision !== user.iamRevision) fail('conflict');
            const original = parseIamControlApplyRequest(JSON.parse(latest.dispatch_json));
            if (!original) unavailable('database_unavailable');
            const confirmation = await iam.current(original);
            if (confirmation.outcome !== 'confirmed' || confirmation.response.current.iamRevision !== user.iamRevision
              || confirmation.response.current.role !== user.role || confirmation.response.current.status !== 'active') fail('conflict');
          } else {
            const anchor = await db.prepare(`SELECT a.iam_revision FROM community_admin_anchors n JOIN community_control_ack a ON a.command_id=n.command_id
              WHERE n.user_id=?`).bind(id).first<{iam_revision:number}>();
            if (anchor && (user.role !== 'admin' || user.iamRevision !== anchor.iam_revision)) fail('conflict');
          }
          time = now();
          wantedGrants = intent.command.grants;
          statements.push(check(db, `NOT EXISTS(SELECT 1 FROM community_user_controls WHERE user_id=? AND (denied=1 OR sync_state<>'completed'))`, [id], 'control CAS'));
          if (version.revision === 0) statements.push(db.prepare('INSERT INTO community_user_control_revisions VALUES(?,1,0)').bind(id));
          else statements.push(db.prepare('UPDATE community_user_control_revisions SET revision=revision+1 WHERE user_id=? AND revision=? AND generation=?').bind(id,version.revision,version.generation));
          statements.push(...grantDiffStatements(db,id,currentGrants,wantedGrants,user.role));
          receiptFields = { action: intent.action, userId:id, iamRevision:user.iamRevision, userControlRevision:revision, grants:wantedGrants };
        } else {
          time = now();
          if (version.generation === 0) statements.push(db.prepare("INSERT INTO community_user_controls VALUES(?,1,1,'pending')").bind(id));
          else statements.push(db.prepare("UPDATE community_user_controls SET generation=generation+1,denied=1,sync_state='pending' WHERE user_id=? AND generation=? AND sync_state='completed'").bind(id,version.generation));
          if (intent.action === 'grants:manage') {
            statements.push(...roleGrantCeilingStatements(db,id,currentGrants,intent.command.role));
            wantedGrants = currentGrants.filter(g => ROLE_CAPABILITY_CEILINGS[intent.command.role].includes(g.capability));
          } else wantedGrants = currentGrants;
          const kind = intent.action === 'users:ban' ? 'ban' : intent.action === 'users:unban' ? 'unban' : 'role';
          apply = parseIamControlApplyRequest({ wireVersion:IAM_CONTROL_WIRE_VERSION, command:{commandId:operationId,userId:id,generation,kind,
            expectedIamRevision:user.iamRevision,desired:{role:intent.action === 'grants:manage'?intent.command.role:user.role,
              status:intent.action === 'users:ban'?'suspended':intent.action === 'users:unban'?'active':user.status},reason:intent.command.reason},
          authorization:{source:'d1_control_outbox',operationId,actorUserId:actor.userId,actorSessionPublicId:actor.sessionPublicId,
            actorIamRevision:actor.iamRevision,actorAuthzRevision:actor.authzRevision,userControlRevision:revision,acceptedAt:iso(time),adminCommandDigest:commandDigest} });
          if (!apply) unavailable('database_unavailable');
          receiptFields = intent.action === 'grants:manage'
            ? {action:intent.action,userId:id,requestedRole:intent.command.role,userControlRevision:revision,iamSync:'pending'}
            : {action:intent.action,userId:id,userControlRevision:revision,effectiveAccess:'denied',iamSync:'pending'};
        }
      } else fail('validation_failed');
      const base = {contractVersion:COMMUNITY_CONTRACT_VERSION,operationId,outcome:'applied',appliedAt:iso(time),replayed:false,...receiptFields};
      const isUser = intent.resource.kind === 'user';
      const receiptSql = isUser ? `json_set(?,'$.authzRevision',(SELECT revision FROM community_authz_epoch WHERE singleton=1))` : '?';
      statements.push(db.prepare(`INSERT INTO community_admin_operations(operation_id,actor_id,idempotency_key,action,target_kind,target_id,
        command_digest,manifest_json,receipt_json,accepted_at_ms) SELECT ?,?,?,?,?,?,?,?,${receiptSql},?`)
        .bind(operationId,actor.userId,key,intent.action,intent.resource.kind,id,commandDigest,manifest,JSON.stringify(base),time));
      statements.push(db.prepare(`INSERT INTO community_admin_audit SELECT ?,?,?,?,?,?,revision,? FROM community_authz_epoch WHERE singleton=1`)
        .bind(operationId,actor.userId,intent.action,intent.resource.kind,id,intent.command.reason,time));
      let dispatchDigest: string | null = null;
      if (apply) {
        dispatchDigest = await digest(dispatch(apply));
        statements.push(db.prepare(`INSERT INTO community_e6_control_outbox VALUES(?,?,?,?,?,?,?,?,?,?)`).bind(operationId,id,revision,generation,
          apply.command.kind,apply.command.desired.role,apply.command.desired.status,apply.command.expectedIamRevision,JSON.stringify(apply),dispatchDigest));
        statements.push(db.prepare("INSERT INTO community_e6_control_progress VALUES(?,'sync_pending',?)").bind(operationId,time));
      }
      if (wantedGrants) statements.push(grantsCheck(db,id,wantedGrants));
      if (isUser) statements.push(check(db, 'EXISTS(SELECT 1 FROM community_user_control_revisions WHERE user_id=? AND revision=? AND generation=?)', [id,revision,generation]));
      if (apply) statements.push(check(db,`EXISTS(SELECT 1 FROM community_user_controls c JOIN community_e6_control_outbox o ON o.user_id=c.user_id
        JOIN community_e6_control_progress p ON p.operation_id=o.operation_id WHERE o.operation_id=? AND o.dispatch_json=? AND o.dispatch_digest=?
        AND o.user_control_revision=? AND o.generation=? AND c.generation=? AND c.denied=1 AND c.sync_state='pending' AND p.sync_state='sync_pending' AND p.updated_at_ms=?)`,
      [operationId,JSON.stringify(apply),dispatchDigest,revision,generation,generation,time]));
      statements.push(check(db,`EXISTS(SELECT 1 FROM community_admin_operations o JOIN community_admin_key_registry k ON k.operation_id=o.operation_id
        JOIN community_admin_audit a ON a.operation_id=o.operation_id JOIN community_authz_epoch e ON e.singleton=1
        JOIN community_step_up_consumptions c ON c.operation_id=o.operation_id
        WHERE o.operation_id=? AND o.actor_id=? AND o.idempotency_key=? AND o.action=? AND o.target_kind=? AND o.target_id=?
        AND o.command_digest=? AND o.manifest_json=? AND o.accepted_at_ms=? AND o.receipt_json=${receiptSql}
        AND k.family='control' AND k.actor_id=o.actor_id AND k.idempotency_key=o.idempotency_key AND k.action=o.action
        AND k.target_id=o.target_id AND k.command_digest=o.command_digest AND k.manifest_json=o.manifest_json AND k.accepted_at_ms=o.accepted_at_ms
        AND a.actor_id=o.actor_id AND a.action=o.action AND a.target_kind=o.target_kind AND a.target_id=o.target_id AND a.reason=?
        AND a.authz_revision=e.revision AND a.applied_at_ms=o.accepted_at_ms AND c.reference=? AND c.consumed_at_ms=o.accepted_at_ms)`,
      [operationId,actor.userId,key,intent.action,intent.resource.kind,id,commandDigest,manifest,time,JSON.stringify(base),intent.command.reason,bindingRow.reference]));
      statements.splice(2, 0, stepUpConsumptionStatement(binding, proof, operationId, time,
        { reference: String(bindingRow.reference), checkedAt: now() }, options),
      check(db, `EXISTS(SELECT 1 FROM community_step_up_consumptions c JOIN community_step_up_bindings b ON b.reference=c.reference
        WHERE c.operation_id=? AND b.reference=? AND b.actor_id=? AND b.idempotency_key=? AND b.command_digest=?
        AND b.manifest_json=? AND b.session_public_id=? AND b.actor_role=? AND b.iam_revision=? AND b.authz_revision=?
        AND c.consumed_at_ms=? AND c.verified_at_ms<=? AND c.proof_expires_at_ms>?
        AND c.proof_expires_at_ms>CAST((julianday('now')-2440587.5)*86400000 AS INTEGER))`,
      [operationId, bindingRow.reference, actor.userId, key, commandDigest, manifest, actor.sessionPublicId, actor.role, actor.iamRevision,
        actor.authzRevision, time, time, time], 'control proof'));
      try { await binding.batch(statements); }
      catch (caught) {
        // A concurrent identical success wins; returning it is still a pure ledger read.
        const won = await replay(actor,intent,key);
        if (won) return won;
        error(caught);
      }
      const saved = await primary().prepare('SELECT receipt_json FROM community_admin_operations WHERE operation_id=?').bind(operationId).first<{receipt_json:string}>();
      if (!saved) unavailable('database_unavailable');
      return decodeReceipt(saved.receipt_json,false);
    },
  };
}

export function createControlReconcileRepository(binding: D1Database, options: DatabaseDomainOptions = {}): ControlReconcileRepository {
  const primary = () => binding.withSession('first-primary');
  const readySql = commandsReadySql(options);
  async function live(lease: ControlLease, time: number) {
    return primary().prepare(`SELECT 1 AS live FROM community_e6_reconcile_leases l JOIN community_e6_control_progress p ON p.operation_id=l.operation_id
      WHERE l.operation_id=? AND l.token=? AND l.expires_at_ms=? AND l.expires_at_ms>?
      AND l.expires_at_ms>CAST((julianday('now')-2440587.5)*86400000 AS INTEGER) AND p.sync_state='sync_pending'`)
      .bind(lease.operationId,lease.token,lease.expiresAt,time).first();
  }
  return {
    async consumeNonce(nonce,time) {
      if (!/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(nonce) || !Number.isSafeInteger(time) || time<0) fail('validation_failed');
      const db=primary();
      if (await db.prepare('SELECT 1 FROM community_e6_reconcile_nonces WHERE nonce=? AND expires_at_ms>?').bind(nonce,time).first()) return 'replay';
      const count=await db.prepare('SELECT count(*) AS n FROM community_e6_reconcile_nonces WHERE expires_at_ms>?').bind(time).first<{n:number}>();
      if (!count || count.n>=10000) return 'busy';
      try {
        await binding.batch([check(db,readySql),
          db.prepare('DELETE FROM community_e6_reconcile_nonces WHERE expires_at_ms<=?').bind(time),
          check(db,'(SELECT count(*) FROM community_e6_reconcile_nonces)<10000',[],'nonce capacity'),
          db.prepare('INSERT INTO community_e6_reconcile_nonces VALUES(?,?)').bind(nonce,time+60001),
          check(db,'EXISTS(SELECT 1 FROM community_e6_reconcile_nonces WHERE nonce=? AND expires_at_ms=?)',[nonce,time+60001])]);
        return 'accepted';
      } catch (caught) {
        if (/reconcile nonce replay|UNIQUE constraint failed: community_e6_reconcile_nonces/.test(String(caught))) return 'replay';
        const full=await primary().prepare('SELECT count(*) AS n FROM community_e6_reconcile_nonces WHERE expires_at_ms>?').bind(time).first<{n:number}>();
        if (full && full.n>=10000) return 'busy';
        error(caught);
      }
    },
    async claim(operationId,time) {
      const db=primary();
      const row=await db.prepare(`SELECT o.dispatch_json,o.dispatch_digest,p.sync_state FROM community_e6_control_outbox o
        JOIN community_e6_control_progress p ON p.operation_id=o.operation_id WHERE o.operation_id=?`).bind(operationId)
        .first<{dispatch_json:string;dispatch_digest:string;sync_state:string}>();
      if (!row) fail('not_found');
      if (row.sync_state !== 'sync_pending') return null;
      const apply=parseIamControlApplyRequest(JSON.parse(row.dispatch_json));
      if (!apply || apply.command.commandId!==operationId || await digest(dispatch(apply))!==row.dispatch_digest) unavailable('database_unavailable');
      const token=crypto.randomUUID(),expiresAt=time+30000;
      try {
        await binding.batch([check(db,readySql), db.prepare(`INSERT INTO community_e6_reconcile_leases VALUES(?,?,?,?)
          ON CONFLICT(operation_id) DO UPDATE SET token=excluded.token,expires_at_ms=excluded.expires_at_ms,updated_at_ms=excluded.updated_at_ms
          WHERE community_e6_reconcile_leases.expires_at_ms<=excluded.updated_at_ms`).bind(operationId,token,expiresAt,time)]);
      } catch(caught) { if (/lease unavailable/.test(String(caught))) return null; error(caught); }
      const lease={operationId,token,expiresAt,apply,dispatchDigest:row.dispatch_digest};
      return await live(lease,time)?lease:null;
    },
    async settle(lease,confirmation,time) {
      if (!await live(lease,time)) return false;
      const response=parseIamControlCurrentResponse(confirmation.response),apply=parseIamControlApplyRequest(lease.apply);
      if (!response || !apply || await digest(dispatch(apply))!==lease.dispatchDigest) unavailable('identity_bridge_not_ready');
      const {receipt,current}=response,command=apply.command;
      // The adapter verified fresh challenge/time/MAC. Recheck all durable bindings before D1 consumes that fact.
      if (receipt.commandId!==lease.operationId || current.commandId!==lease.operationId || receipt.userId!==command.userId
        || receipt.generation!==command.generation || current.generation!==command.generation || receipt.dispatchDigest!==lease.dispatchDigest
        || current.dispatchDigest!==lease.dispatchDigest || receipt.requested.role!==command.desired.role || receipt.requested.status!==command.desired.status
        || current.role!==receipt.observed.role || current.status!==receipt.observed.status || current.iamRevision!==receipt.observed.iamRevision
        || current.outcome!==receipt.outcome || current.revocationGeneration!==receipt.revocationGeneration
        || confirmation.outcome!==(receipt.outcome==='applied'?'confirmed':'terminal-rejected')
        || (receipt.outcome==='applied' && (current.role!==command.desired.role || current.status!==command.desired.status
          || current.iamRevision!==command.expectedIamRevision+1 || current.revocationGeneration!==command.generation))) unavailable('identity_bridge_not_ready');
      const db=primary(),state=receipt.outcome==='applied'?'completed':'sync_failed',denied=receipt.outcome==='applied'&&current.status==='active'?0:1;
      try {
        await binding.batch([check(db,`${readySql} AND EXISTS(SELECT 1 FROM community_e6_reconcile_leases l
          JOIN community_e6_control_progress p ON p.operation_id=l.operation_id WHERE l.operation_id=? AND l.token=? AND l.expires_at_ms=?
          AND l.expires_at_ms>? AND l.expires_at_ms>CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)
          AND p.sync_state='sync_pending')`,[lease.operationId,lease.token,lease.expiresAt,time],'stale lease'),
          check(db,'EXISTS(SELECT 1 FROM community_e6_control_outbox WHERE operation_id=? AND dispatch_json=? AND dispatch_digest=?)',
            [lease.operationId,JSON.stringify(apply),lease.dispatchDigest]),
          db.prepare('INSERT INTO community_e6_control_ack VALUES(?,?,?,?,?,?,?,?,?,?,?)').bind(lease.operationId,command.generation,receipt.outcome,
            current.role,current.status,current.iamRevision,current.revocationGeneration,receipt.rejectionCode,JSON.stringify(receipt),JSON.stringify(response),time),
          db.prepare('UPDATE community_e6_control_progress SET sync_state=?,updated_at_ms=? WHERE operation_id=? AND sync_state=\'sync_pending\'').bind(state,time,lease.operationId),
          db.prepare("UPDATE community_user_controls SET sync_state='completed',denied=? WHERE user_id=? AND generation=? AND sync_state='pending'").bind(denied,command.userId,command.generation),
          check(db,`EXISTS(SELECT 1 FROM community_e6_control_ack a JOIN community_e6_control_progress p ON p.operation_id=a.operation_id
            JOIN community_user_controls c ON c.user_id=? WHERE a.operation_id=? AND a.receipt_json=? AND a.current_json=? AND a.confirmed_at_ms=?
            AND p.sync_state=? AND p.updated_at_ms=? AND c.generation=? AND c.sync_state='completed' AND c.denied=?)`,
            [command.userId,lease.operationId,JSON.stringify(receipt),JSON.stringify(response),time,state,time,command.generation,denied]),
          db.prepare('DELETE FROM community_e6_reconcile_leases WHERE operation_id=? AND token=?').bind(lease.operationId,lease.token),
          check(db,'NOT EXISTS(SELECT 1 FROM community_e6_reconcile_leases WHERE operation_id=?)',[lease.operationId])]);
        return true;
      } catch(caught) { if (!await live(lease,time)) return false; error(caught); }
    },
    async release(lease,time) {
      await primary().prepare(`DELETE FROM community_e6_reconcile_leases WHERE operation_id=? AND token=? AND expires_at_ms>?
        AND expires_at_ms>CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)`)
        .bind(lease.operationId,lease.token,time).run();
    },
  };
}
