import { createIamControlAdapter } from './iam-control-bridge.ts';
import { createEngineControlAdapter } from './identity-control-adapter.ts';
import type { IamControlAdapter } from './iam-control-bridge.ts';
import { createControlRepository, createControlReconcileRepository } from './db/control-commands.ts';
import { controlFoundationReadiness } from './db/control-foundation.ts';
import { stepUpReadiness } from './db/step-up.ts';
import { ApiFailure, unavailable } from '@lwcc/edge-core/errors';
import type { ServiceNotReadyReason } from '@lwcc/edge-core/errors';
import type { AdminControlServices, AdminControlReconcileServices, ControlRepository } from './control-ports.ts';

export interface ControlRuntimeConfiguration {
  database?: D1Database;
  iamUrl?: string;
  iamSecret?: string;
  adminOrigin?: string;
  reconcileSecret?: string;
  // BA-4 E-2 (freeze §9): engine-only control plane. Present exactly when the
  // engine IAM adapter is deps.iam (flag on, dedicated secret, no bridge); the
  // reconcile secret must then differ from the ENGINE secret, not the bridge one.
  engine?: { secret: string };
  moderationAuditSelect?: string;
  /** True only for the legacy single-Worker combined database. */
  combinedDatabase?: boolean;
  /** Community-owned guard SQL fragment supplied by the combined assembly. */
  batchKeyGuardsSql?: string;
}

export function controlConfigurationReason(config: ControlRuntimeConfiguration): ServiceNotReadyReason | undefined {
  if (!config.database) return 'database_binding_missing';
  const encoder = new TextEncoder();
  const iamSecret = encoder.encode(config.engine ? config.engine.secret : (config.iamSecret ?? ''));
  if (config.engine ? iamSecret.byteLength < 32 : (!config.iamUrl || iamSecret.byteLength < 32)) return 'identity_bridge_not_ready';
  if (!config.adminOrigin) return 'admin_origin_missing_or_invalid';
  const reconcileSecret = encoder.encode(config.reconcileSecret ?? '');
  if (reconcileSecret.byteLength < 32 || (reconcileSecret.byteLength === iamSecret.byteLength
    && reconcileSecret.every((byte, index) => byte === iamSecret[index]))) return 'control_reconcile_secret_missing_or_invalid';
  return undefined;
}

// Read-only local admission. Remote wire is verified only by each handler's existing calls.
export function createControlRuntime(config: ControlRuntimeConfiguration): {
  adminControl: AdminControlServices;
  adminControlReconcile: AdminControlReconcileServices;
  configurationReason?: ServiceNotReadyReason;
} {
  let configurationReason = controlConfigurationReason(config);
  let iam: IamControlAdapter | undefined;
  let commands: ControlRepository | undefined;
  let reconcile: ReturnType<typeof createControlReconcileRepository> | undefined;
  const domain = { combinedDatabase: config.combinedDatabase === true, batchKeyGuardsSql: config.batchKeyGuardsSql };
  if (!configurationReason) {
    try {
      iam = config.engine
        ? createEngineControlAdapter(config.database!)
        : createIamControlAdapter(fetch, config.iamUrl!, config.iamSecret!);
      commands = createControlRepository(config.database!, iam, Date.now, config.moderationAuditSelect ?? '', domain);
      reconcile = createControlReconcileRepository(config.database!, domain);
    } catch { configurationReason = 'control_runtime_ports_not_ready'; }
  }
  async function admit(): Promise<void> {
    if (configurationReason) unavailable(configurationReason);
    if (!commands || !reconcile || !iam
      || ['users','detail','audit','operation','replay','execute','readiness']
        .some(method => typeof Reflect.get(commands!, method) !== 'function')
      || ['consumeNonce','claim','settle','release'].some(method => typeof Reflect.get(reconcile!, method) !== 'function')) unavailable('control_runtime_ports_not_ready');
    try {
      const db = config.database!.withSession('first-primary');
      for (const state of [await controlFoundationReadiness(db, domain), await stepUpReadiness(config.database!, domain), await commands.readiness(true)]) {
        if (!state.ready) unavailable(state.reasons[0] ?? 'schema_missing_or_incompatible');
      }
      const state = await db.prepare(`SELECT
        (SELECT count(*) FROM sqlite_master WHERE type='trigger' AND name IN
          ('community_e6_nonce_no_update','community_e6_nonce_no_replace','community_e6_lease_insert_guard','community_e6_lease_update_guard')) AS guards,
        (SELECT count(*) FROM sqlite_master WHERE type='index' AND name IN
          ('community_e6_reconcile_nonce_expiry','community_e6_reconcile_lease_expiry','community_admin_audit_action')) AS identity_indexes,
        ${domain.combinedDatabase ? `(SELECT count(*) FROM sqlite_master WHERE type='index' AND name IN
            ('community_moderation_audit_applied','community_moderation_audit_actor',
             'community_moderation_audit_target','community_moderation_audit_action'))=4` : '1'} AS moderation_indexes_ready,
        (SELECT count(*) FROM (SELECT nonce,expires_at_ms FROM community_e6_reconcile_nonces LIMIT 0)) AS nonces,
        (SELECT count(*) FROM (SELECT operation_id,token,expires_at_ms,updated_at_ms FROM community_e6_reconcile_leases LIMIT 0)) AS leases`).first<{guards:number;identity_indexes:number;moderation_indexes_ready:number}>();
      if (state?.guards !== 4 || state.identity_indexes !== 3 || state.moderation_indexes_ready !== 1) unavailable('schema_missing_or_incompatible');
    } catch (error) {
      if (error instanceof ApiFailure) throw error;
      unavailable(/no such|schema|malformed/i.test(String(error)) ? 'schema_missing_or_incompatible' : 'database_unavailable');
    }
  }
  const repository: ControlRepository = {
    async readiness() { await admit(); return { ready: true, reasons: [] }; },
    async users(...args) { await admit(); return commands!.users(...args); },
    async detail(...args) { await admit(); return commands!.detail(...args); },
    async audit(...args) { await admit(); return commands!.audit(...args); },
    async operation(...args) { await admit(); return commands!.operation(...args); },
    async replay(...args) { await admit(); return commands!.replay(...args); },
    async execute(...args) { await admit(); return commands!.execute(...args); },
  };
  return {
    configurationReason,
    adminControl: { repository },
    adminControlReconcile: {
      secret: configurationReason ? '' : config.reconcileSecret!,
      repository: {
        async consumeNonce(...args) { await admit(); return reconcile!.consumeNonce(...args); },
        async claim(...args) { await admit(); return reconcile!.claim(...args); },
        async settle(...args) { await admit(); return reconcile!.settle(...args); },
        async release(...args) { return reconcile!.release(...args); },
      },
      iam: {
        async list(...args) { await admit(); return iam!.list(...args); },
        async detail(...args) { await admit(); return iam!.detail(...args); },
        async apply(...args) { await admit(); return iam!.apply(...args); },
        async receipt(...args) { await admit(); return iam!.receipt(...args); },
        async current(...args) { await admit(); return iam!.current(...args); },
      },
    },
  };
}
