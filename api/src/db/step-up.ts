import { parseStepUpBinding, type StepUpBinding } from '../step-up-wire.ts';
import { ApiFailure, fail, unavailable } from '@lwcc/edge-core/errors';
import type { StepUpRepository } from '@lwcc/edge-core/core-ports';
import type { PublicReadReadiness } from '@lwcc/edge-core/readiness';
import type { SiteActionPolicy } from '@lwcc/identity-protocol/site-action-policy';

export type SiteAwareStepUpRepository = StepUpRepository & {
  postTarget?(id: string): Promise<{ id: string; authorId: string; performanceId: string } | null>;
  performanceExists?(id: string): Promise<boolean>;
  reportTarget?(id: string): Promise<{ reportId: string; performanceId: string } | null>;
  appealTarget?(id: string): Promise<{
    appealId: string;
    performanceId: string;
    authorId: string;
    appellantId: string;
    decisionKind: 'rejected' | 'hidden';
  } | null>;
  mediaTaskTarget?(id: string): Promise<{ taskId: string; assetId: string } | null>;
  mediaTaskExists?(id: string): Promise<boolean>;
};
export interface StepUpRepositoryOptions {
  /** Injected site action policy used to validate volunteer bindings on read/create. */
  siteActionPolicy?: SiteActionPolicy;
  combinedDatabase?: boolean;
  batchKeyGuardsSql?: string;
}
import { authorizationGuardSql } from './authorization-guards.ts';
import type { DatabaseDomainOptions } from './authorization-guards.ts';
import { batchKeyGuardsSql } from './control-foundation.ts';

export const STEP_UP_GUARDS = [
  'community_step_up_binding_current_guard', 'community_step_up_binding_no_update', 'community_step_up_binding_no_delete',
  'community_step_up_consumption_current_guard', 'community_step_up_consumption_no_update', 'community_step_up_consumption_no_delete',
] as const;
const guardsSql = STEP_UP_GUARDS.map(name => `'${name}'`).join(',');
export function stepUpWriterReadySql(options: DatabaseDomainOptions = {}): string {
  return `(SELECT count(*) FROM sqlite_master WHERE type='trigger' AND name IN (${guardsSql}))=${STEP_UP_GUARDS.length}
  AND (SELECT count(*) FROM community_step_up_schema WHERE version=3 AND name='lwcc.admin.step-up.v2')=1
  AND ${authorizationGuardSql(options.combinedDatabase === true)}
  AND (SELECT count(*) FROM community_authz_schema WHERE version=2 AND name='lwcc.community.authorization.v2')=1
  AND ${batchKeyGuardsSql(options)}`;
}
const columns = 'reference,actor_id,session_public_id,actor_role,iam_revision,authz_revision,idempotency_key,manifest_json,command_digest,issued_at_ms,expires_at_ms';
function decode(row: Record<string, unknown>, policy?: SiteActionPolicy): StepUpBinding {
  const value = parseStepUpBinding({ reference: row.reference, userId: row.actor_id, sessionPublicId: row.session_public_id,
    role: row.actor_role, iamRevision: row.iam_revision, authzRevision: row.authz_revision, idempotencyKey: row.idempotency_key,
    intent: JSON.parse(String(row.manifest_json)), commandDigest: row.command_digest, issuedAt: row.issued_at_ms, expiresAt: row.expires_at_ms }, policy);
  if (!value) unavailable('schema_missing_or_incompatible');
  return value;
}
export async function stepUpReadiness(binding: D1Database, options: DatabaseDomainOptions = {}): Promise<PublicReadReadiness> {
  try {
    const row = await binding.withSession('first-primary').prepare(`SELECT
      (SELECT count(*) FROM community_step_up_schema WHERE version=3 AND name='lwcc.admin.step-up.v2') AS marker,
      (SELECT count(*) FROM sqlite_master WHERE type='trigger' AND name IN (${guardsSql})) AS guards,
      (${batchKeyGuardsSql(options)}) AS batch_keys,
      (SELECT count(*) FROM (SELECT ${columns} FROM community_step_up_bindings LIMIT 0)) AS binding_columns,
      (SELECT count(*) FROM (SELECT reference,operation_id,verified_at_ms,proof_expires_at_ms,consumed_at_ms FROM community_step_up_consumptions LIMIT 0)) AS consumption_columns`).first<{ marker: number; guards: number; batch_keys: number }>();
    return row?.marker === 1 && row.guards === STEP_UP_GUARDS.length && row.batch_keys === 1 ? { ready: true, reasons: [] }
      : { ready: false, reasons: ['schema_missing_or_incompatible'] };
  } catch { return { ready: false, reasons: ['schema_missing_or_incompatible'] }; }
}
export function createStepUpRepository(binding: D1Database, options: StepUpRepositoryOptions = {}): SiteAwareStepUpRepository {
  const policy = options.siteActionPolicy;
  const writerReadySql = stepUpWriterReadySql(options);
  async function read(where: string, params: string[]): Promise<StepUpBinding | null> {
    try {
      // Metadata and the immutable binding are one fresh-primary statement.
      const row = await binding.withSession('first-primary').prepare(`SELECT b.*,
        (SELECT count(*) FROM community_step_up_schema WHERE version=3 AND name='lwcc.admin.step-up.v2') AS marker,
        (SELECT count(*) FROM sqlite_master WHERE type='trigger' AND name IN (${guardsSql})) AS guards,
        (${batchKeyGuardsSql(options)}) AS batch_keys,
        (SELECT count(*) FROM (SELECT reference,operation_id,verified_at_ms,proof_expires_at_ms,consumed_at_ms FROM community_step_up_consumptions LIMIT 0)) AS probe
        FROM community_authz_epoch e LEFT JOIN community_step_up_bindings b ON ${where} WHERE e.singleton=1`).bind(...params)
        .first<Record<string, unknown>>();
      if (!row || row.marker !== 1 || row.guards !== STEP_UP_GUARDS.length || row.batch_keys !== 1) unavailable('schema_missing_or_incompatible');
      return row.reference === null ? null : decode(row, policy);
    } catch (error) { if (error instanceof ApiFailure) throw error; return unavailable('schema_missing_or_incompatible'); }
  }
  return {
    readiness: () => stepUpReadiness(binding, options),
    getByKey: (userId, key) => read('b.actor_id=? AND b.idempotency_key=?', [userId, key]),
    getByReference: (userId, reference) => read('b.actor_id=? AND b.reference=?', [userId, reference]),
    async create(value) {
      if (!parseStepUpBinding(value, policy)) fail('validation_failed');
      const prior = await read('b.actor_id=? AND b.idempotency_key=?', [value.userId, value.idempotencyKey]);
      if (prior) return prior;
      try {
        await binding.withSession('first-primary').prepare(`INSERT INTO community_step_up_bindings(${columns}) VALUES(
          CASE WHEN ${writerReadySql}
          THEN ? ELSE NULL END,?,?,?,?,?,?,?,?,?,?)`)
          .bind(value.reference, value.userId, value.sessionPublicId, value.role, value.iamRevision, value.authzRevision,
            value.idempotencyKey, JSON.stringify(value.intent), value.commandDigest, value.issuedAt, value.expiresAt).run();
      } catch (error) {
        const message = String(error);
        if (/step-up actor denied/.test(message)) fail('forbidden');
        if (/step-up authorization changed/.test(message)) fail('identity_changed');
        if (/admin key conflict/.test(message)) fail('conflict');
        const raced = await read('b.actor_id=? AND b.idempotency_key=?', [value.userId, value.idempotencyKey]);
        if (raced) return raced;
        return unavailable('database_unavailable');
      }
      return (await read('b.actor_id=? AND b.idempotency_key=?', [value.userId, value.idempotencyKey])) ?? unavailable('database_unavailable');
    },
  };
}
