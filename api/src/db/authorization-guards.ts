// Shared legacy dependencies for authorization and the additive foundation.
export const AUTHORIZATION_GUARDS = [
  'community_authz_epoch_guard', 'community_authz_epoch_no_delete',
  'community_control_generation_guard', 'community_control_no_delete', 'community_control_insert_epoch', 'community_control_update_epoch',
  'community_grant_insert_epoch', 'community_grant_update_epoch', 'community_grant_delete_epoch', 'community_grant_identity_guard',
  'community_scope_insert_guard', 'community_scope_no_update', 'community_scope_insert_epoch', 'community_scope_delete_epoch',
  'community_outbox_insert_guard', 'community_outbox_no_update', 'community_outbox_no_delete',
  'community_ack_insert_guard', 'community_ack_no_update', 'community_ack_no_delete',
  'community_bootstrap_no_update', 'community_bootstrap_no_delete', 'community_post_operation_deny_guard',
  'community_admin_anchor_insert_guard', 'community_admin_anchor_no_update', 'community_admin_anchor_last_delete',
  'community_last_admin_deny', 'community_last_admin_grant_delete', 'community_last_admin_grant_update',
] as const;

// Phase D-2.1: the legacy single-Worker combined database also carries the
// first-station post-operation table and its local deny guard; split
// IDENTITY_DB cannot hold that table. Callers state the database shape
// explicitly instead of probing table-name prefixes.
export interface DatabaseDomainOptions {
  /** True only for the legacy single-Worker combined database. */
  combinedDatabase?: boolean;
  /** Community-owned guard SQL fragment supplied by the combined assembly. */
  batchKeyGuardsSql?: string;
}

export const SITE_LOCAL_AUTHORIZATION_GUARDS = ['community_post_operation_deny_guard'] as const;
export const IDENTITY_AUTHORIZATION_GUARDS = AUTHORIZATION_GUARDS.filter(
  name => !SITE_LOCAL_AUTHORIZATION_GUARDS.includes(name as (typeof SITE_LOCAL_AUTHORIZATION_GUARDS)[number]),
);
export function authorizationGuardSql(combinedDatabase: boolean): string {
  const identity = `(SELECT count(*) FROM sqlite_master WHERE type='trigger' AND name IN (${IDENTITY_AUTHORIZATION_GUARDS.map(name => `'${name}'`).join(',')}))=${IDENTITY_AUTHORIZATION_GUARDS.length}`;
  if (!combinedDatabase) return identity;
  return `${identity}
    AND EXISTS(SELECT 1 FROM sqlite_master WHERE type='trigger' AND name='community_post_operation_deny_guard')`;
}
