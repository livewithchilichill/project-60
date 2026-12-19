// Standalone project-60 migration baseline precheck.
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const dir = join(root, 'api', 'migrations');
const BASELINE = '0001_identity_baseline.sql';
const files = readdirSync(dir).filter(name => /^\d{4}_.*\.sql$/.test(name)).sort();
assert.deepEqual(files, [BASELINE], 'project-60 must ship exactly the clean identity baseline');
const db = new DatabaseSync(':memory:');
try {
  db.exec(readFileSync(join(dir, BASELINE), 'utf8'));
  const tables = new Set(db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map(row => row.name));
  const triggers = new Set(db.prepare("SELECT name FROM sqlite_master WHERE type='trigger'").all().map(row => row.name));
  for (const table of [
    'user', 'session', 'account', 'verification', 'passkey', 'sites', 'site_membership', 'site_settings',
    'site_grant_scopes', 'identity_schema', 'identity_admin_audit', 'identity_step_up_challenges',
    'passport_gallery_items', 'passport_bili_auth_config', 'passport_tos_policy', 'content_safety_policies',
    'content_safety_rules', 'content_safety_assessments', 'content_safety_jobs', 'content_safety_review_holds',
    'community_authz_epoch', 'community_user_controls', 'community_capability_grants',
    'community_step_up_bindings', 'community_step_up_consumptions', 'community_admin_audit',
  ]) assert.ok(tables.has(table), `missing identity baseline table ${table}`);
  for (const trigger of [
    'community_authz_epoch_guard', 'community_control_generation_guard', 'community_grant_identity_guard',
    'community_scope_insert_guard', 'community_ack_no_delete', 'community_bootstrap_no_delete',
    'community_admin_anchor_last_delete', 'community_last_admin_deny',
  ]) assert.ok(triggers.has(trigger), `missing identity baseline trigger ${trigger}`);
  assert.deepEqual({ ...db.prepare('SELECT version, name FROM identity_schema').get() },
    { version: 1, name: 'lwcc.identity.v1' });
  assert.deepEqual({ ...db.prepare('SELECT version, name FROM community_authz_schema').get() },
    { version: 2, name: 'lwcc.community.authorization.v2' });
  console.log(JSON.stringify({
    precheck: 'PASS', repo: 'project-60', migrations: files.length, baseline: BASELINE,
    tables: tables.size, triggers: triggers.size,
  }));
} finally {
  db.close();
}
