-- Phase D-2 clean identity baseline migration for D1.
-- Source of truth: others/edge-gateway/migrations/0001..0039 final state.
-- Ownership manifest: others/docs/publication/d1-domain-split-manifest.json.
-- Target database: IDENTITY_DB (project-60).
-- Clean baseline only: no superseded historical objects, no cross-domain tables/FKs/triggers/views.

-- Tables
CREATE TABLE account (
  id TEXT PRIMARY KEY,
  accountId TEXT NOT NULL,
  providerId TEXT NOT NULL,
  userId TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
  accessToken TEXT,
  refreshToken TEXT,
  idToken TEXT,
  accessTokenExpiresAt TEXT,
  refreshTokenExpiresAt TEXT,
  scope TEXT,
  password TEXT,
  createdAt TEXT NOT NULL,
  updatedAt TEXT NOT NULL
);
CREATE TABLE community_admin_anchors (
  user_id TEXT PRIMARY KEY,
  command_id TEXT NOT NULL UNIQUE REFERENCES community_control_ack(command_id)
);
CREATE TABLE community_admin_audit (
  operation_id TEXT PRIMARY KEY NOT NULL REFERENCES community_admin_operations(operation_id),
  actor_id TEXT NOT NULL, action TEXT NOT NULL, target_kind TEXT NOT NULL, target_id TEXT NOT NULL,
  reason TEXT NOT NULL CHECK(length(reason)>0),
  authz_revision INTEGER NOT NULL CHECK(typeof(authz_revision)='integer' AND authz_revision BETWEEN 1 AND 9007199254740991),
  applied_at_ms INTEGER NOT NULL CHECK(typeof(applied_at_ms)='integer' AND applied_at_ms>=0)
);
CREATE TABLE community_admin_key_registry (
  actor_id TEXT NOT NULL, idempotency_key TEXT NOT NULL CHECK(length(idempotency_key) BETWEEN 8 AND 128),
  operation_id TEXT NOT NULL UNIQUE, family TEXT NOT NULL CHECK(family IN ('moderation','control')),
  action TEXT NOT NULL, target_id TEXT NOT NULL,
  command_digest TEXT NOT NULL CHECK(length(command_digest)=64 AND command_digest NOT GLOB '*[^0-9a-f]*'),
  manifest_json TEXT NOT NULL CHECK(json_valid(manifest_json)), accepted_at_ms INTEGER NOT NULL,
  PRIMARY KEY(actor_id,idempotency_key)
);
CREATE TABLE community_admin_operations (
  operation_id TEXT PRIMARY KEY NOT NULL,
  actor_id TEXT NOT NULL, idempotency_key TEXT NOT NULL CHECK(length(idempotency_key) BETWEEN 8 AND 128),
  action TEXT NOT NULL CHECK(action IN ('users:ban','users:unban','grants:manage','grants:replace','performance:manage','moderation:configure')),
  target_kind TEXT NOT NULL CHECK(target_kind IN ('user','performance','system')), target_id TEXT NOT NULL,
  command_digest TEXT NOT NULL CHECK(length(command_digest)=64 AND command_digest NOT GLOB '*[^0-9a-f]*'),
  manifest_json TEXT NOT NULL CHECK(json_valid(manifest_json)),
  receipt_json TEXT NOT NULL CHECK(json_valid(receipt_json)),
  accepted_at_ms INTEGER NOT NULL CHECK(typeof(accepted_at_ms)='integer' AND accepted_at_ms>=0),
  UNIQUE(actor_id,idempotency_key),
  CHECK((action IN ('users:ban','users:unban','grants:manage','grants:replace') AND target_kind='user')
    OR (action='performance:manage' AND target_kind='performance') OR (action='moderation:configure' AND target_kind='system'))
);
CREATE TABLE community_authz_epoch (
  singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
  revision INTEGER NOT NULL CHECK(revision >= 1 AND revision <= 9007199254740991)
);
CREATE TABLE community_authz_schema (
  version INTEGER PRIMARY KEY CHECK(version = 2),
  name TEXT NOT NULL CHECK(name = 'lwcc.community.authorization.v2')
);
CREATE TABLE community_bootstrap_lock (
  singleton INTEGER PRIMARY KEY CHECK(singleton=1),
  command_id TEXT NOT NULL UNIQUE REFERENCES community_control_outbox(command_id)
);
CREATE TABLE community_capability_grants (
  user_id TEXT NOT NULL CHECK(length(user_id) BETWEEN 1 AND 128 AND user_id NOT GLOB '*[^A-Za-z0-9_:-]*' AND substr(user_id,1,1) GLOB '[A-Za-z0-9]'),
  capability TEXT NOT NULL CHECK(capability IN ('content:review','content:flag','content:hide','performance:manage','moderation:configure','users:suspend','grants:manage','audit:read')),
  global_scope INTEGER NOT NULL CHECK(global_scope IN (0,1)),
  PRIMARY KEY(user_id, capability)
);
CREATE TABLE community_control_ack (
  command_id TEXT PRIMARY KEY REFERENCES community_control_outbox(command_id),
  generation INTEGER NOT NULL CHECK(generation >= 1),
  iam_revision INTEGER NOT NULL CHECK(iam_revision >= 1),
  completed_at_ms INTEGER NOT NULL
);
CREATE TABLE community_control_commands_schema (
  version INTEGER PRIMARY KEY CHECK(version=1),
  name TEXT NOT NULL CHECK(name='lwcc.admin.control.commands.v1')
);
CREATE TABLE community_control_foundation_schema (
  version INTEGER PRIMARY KEY CHECK(version=1),
  name TEXT NOT NULL CHECK(name='lwcc.admin.control.foundation.v1')
);
CREATE TABLE community_control_outbox (
  command_id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  generation INTEGER NOT NULL CHECK(generation >= 1),
  command_digest TEXT NOT NULL CHECK(length(command_digest)=64 AND command_digest NOT GLOB '*[^0-9a-f]*'),
  kind TEXT NOT NULL CHECK(kind='bootstrap_admin'),
  expected_iam_revision INTEGER NOT NULL CHECK(expected_iam_revision >= 1),
  reason TEXT NOT NULL CHECK(length(reason) BETWEEN 1 AND 1000),
  created_at_ms INTEGER NOT NULL,
  UNIQUE(user_id,generation),
  FOREIGN KEY(user_id) REFERENCES community_user_controls(user_id)
);
CREATE TABLE community_e6_control_ack (
  operation_id TEXT PRIMARY KEY NOT NULL REFERENCES community_e6_control_outbox(operation_id),
  generation INTEGER NOT NULL CHECK(typeof(generation)='integer' AND generation>=1),
  outcome TEXT NOT NULL CHECK(outcome IN ('applied','rejected')),
  observed_role TEXT NOT NULL CHECK(observed_role IN ('user','volunteer','admin')),
  observed_status TEXT NOT NULL CHECK(observed_status IN ('active','suspended')),
  iam_revision INTEGER NOT NULL CHECK(typeof(iam_revision)='integer' AND iam_revision BETWEEN 1 AND 9007199254740991),
  revocation_fence INTEGER NOT NULL CHECK(typeof(revocation_fence)='integer' AND revocation_fence BETWEEN 0 AND generation),
  rejection_code TEXT CHECK(rejection_code IN ('iam_revision_conflict','last_active_admin','precondition_failed')),
  receipt_json TEXT NOT NULL CHECK(json_valid(receipt_json)), current_json TEXT NOT NULL CHECK(json_valid(current_json)),
  confirmed_at_ms INTEGER NOT NULL CHECK(typeof(confirmed_at_ms)='integer' AND confirmed_at_ms>=0),
  CHECK((outcome='applied' AND rejection_code IS NULL AND revocation_fence=generation)
    OR (outcome='rejected' AND rejection_code IS NOT NULL AND revocation_fence<generation))
);
CREATE TABLE community_e6_control_outbox (
  operation_id TEXT PRIMARY KEY NOT NULL REFERENCES community_admin_operations(operation_id),
  user_id TEXT NOT NULL REFERENCES community_user_controls(user_id),
  user_control_revision INTEGER NOT NULL CHECK(typeof(user_control_revision)='integer' AND user_control_revision BETWEEN 1 AND 9007199254740991),
  generation INTEGER NOT NULL CHECK(typeof(generation)='integer' AND generation BETWEEN 1 AND user_control_revision),
  kind TEXT NOT NULL CHECK(kind IN ('ban','unban','role')),
  requested_role TEXT NOT NULL CHECK(requested_role IN ('user','volunteer','admin')),
  requested_status TEXT NOT NULL CHECK(requested_status IN ('active','suspended')),
  expected_iam_revision INTEGER NOT NULL CHECK(typeof(expected_iam_revision)='integer' AND expected_iam_revision BETWEEN 1 AND 9007199254740990),
  dispatch_json TEXT NOT NULL CHECK(json_valid(dispatch_json)),
  dispatch_digest TEXT NOT NULL CHECK(length(dispatch_digest)=64 AND dispatch_digest NOT GLOB '*[^0-9a-f]*'),
  UNIQUE(user_id,generation), UNIQUE(user_id,user_control_revision),
  CHECK((kind='ban' AND requested_status='suspended') OR (kind='unban' AND requested_status='active') OR kind='role')
);
CREATE TABLE community_e6_control_progress (
  operation_id TEXT PRIMARY KEY NOT NULL REFERENCES community_e6_control_outbox(operation_id),
  sync_state TEXT NOT NULL DEFAULT 'sync_pending' CHECK(sync_state IN ('sync_pending','sync_failed','completed')),
  updated_at_ms INTEGER NOT NULL CHECK(typeof(updated_at_ms)='integer' AND updated_at_ms>=0)
);
CREATE TABLE community_e6_reconcile_leases (
  operation_id TEXT PRIMARY KEY NOT NULL REFERENCES community_e6_control_outbox(operation_id),
  token TEXT NOT NULL CHECK(length(token)=36),
  expires_at_ms INTEGER NOT NULL CHECK(typeof(expires_at_ms)='integer' AND expires_at_ms>=30000),
  updated_at_ms INTEGER NOT NULL CHECK(typeof(updated_at_ms)='integer' AND updated_at_ms>=0),
  CHECK(expires_at_ms=updated_at_ms+30000)
);
CREATE TABLE community_e6_reconcile_nonces (
  nonce TEXT PRIMARY KEY NOT NULL CHECK(length(nonce)=43 AND nonce NOT GLOB '*[^A-Za-z0-9_-]*'),
  expires_at_ms INTEGER NOT NULL CHECK(typeof(expires_at_ms)='integer' AND expires_at_ms>=60001)
);
CREATE TABLE community_grant_scopes (
  user_id TEXT NOT NULL, capability TEXT NOT NULL,
  performance_id TEXT NOT NULL,
  PRIMARY KEY(user_id,capability,performance_id),
  FOREIGN KEY(user_id,capability) REFERENCES community_capability_grants(user_id,capability) ON DELETE CASCADE
);
CREATE TABLE community_step_up_bindings (
  reference TEXT PRIMARY KEY NOT NULL CHECK(length(reference)=43 AND reference NOT GLOB '*[^A-Za-z0-9_-]*'
    AND substr(reference,43,1) GLOB '[AEIMQUYcgkosw048]'),
  actor_id TEXT NOT NULL, session_public_id TEXT NOT NULL,
  actor_role TEXT NOT NULL CHECK(actor_role IN ('volunteer','admin')),
  iam_revision INTEGER NOT NULL CHECK(iam_revision>=1), authz_revision INTEGER NOT NULL CHECK(authz_revision>=1),
  idempotency_key TEXT NOT NULL CHECK(length(idempotency_key) BETWEEN 8 AND 128),
  manifest_json TEXT NOT NULL CHECK(json_valid(manifest_json)),
  command_digest TEXT NOT NULL CHECK(length(command_digest)=64 AND command_digest NOT GLOB '*[^0-9a-f]*'),
  issued_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL,
  CHECK(expires_at_ms>issued_at_ms AND expires_at_ms-issued_at_ms<=300000),
  UNIQUE(actor_id,idempotency_key)
);
CREATE TABLE community_step_up_consumptions (
  reference TEXT PRIMARY KEY NOT NULL REFERENCES community_step_up_bindings(reference),
  operation_id TEXT NOT NULL UNIQUE,
  verified_at_ms INTEGER NOT NULL, proof_expires_at_ms INTEGER NOT NULL, consumed_at_ms INTEGER NOT NULL,
  CHECK(verified_at_ms<=consumed_at_ms AND consumed_at_ms<proof_expires_at_ms AND proof_expires_at_ms-verified_at_ms<=300000)
);
CREATE TABLE community_step_up_schema (
  version INTEGER PRIMARY KEY CHECK(version=3), name TEXT NOT NULL CHECK(name='lwcc.admin.step-up.v2')
);
CREATE TABLE community_user_control_revisions (
  user_id TEXT PRIMARY KEY NOT NULL CHECK(length(user_id) BETWEEN 1 AND 128 AND user_id NOT GLOB '*[^A-Za-z0-9_:-]*' AND substr(user_id,1,1) GLOB '[A-Za-z0-9]'),
  revision INTEGER NOT NULL CHECK(typeof(revision)='integer' AND revision BETWEEN 1 AND 9007199254740991),
  generation INTEGER NOT NULL CHECK(typeof(generation)='integer' AND generation BETWEEN 0 AND revision)
);
CREATE TABLE community_user_controls (
  user_id TEXT PRIMARY KEY CHECK(length(user_id) BETWEEN 1 AND 128 AND user_id NOT GLOB '*[^A-Za-z0-9_:-]*' AND substr(user_id,1,1) GLOB '[A-Za-z0-9]'),
  generation INTEGER NOT NULL CHECK(generation >= 1 AND generation <= 9007199254740991),
  denied INTEGER NOT NULL CHECK(denied IN (0,1)),
  sync_state TEXT NOT NULL CHECK(sync_state IN ('pending','completed')),
  CHECK(sync_state = 'completed' OR denied = 1)
);
CREATE TABLE content_safety_assessments (
  id TEXT PRIMARY KEY NOT NULL,
  scene TEXT NOT NULL,
  target_kind TEXT NOT NULL,
  target_id TEXT NOT NULL,
  target_revision INTEGER,
  content_sha256 TEXT NOT NULL,
  decision TEXT NOT NULL CHECK (decision IN ('allow', 'review', 'block')),
  risk_score INTEGER NOT NULL DEFAULT 0,
  labels_json TEXT NOT NULL DEFAULT '[]',
  provider TEXT NOT NULL,
  policy_version TEXT NOT NULL DEFAULT 'v1',
  created_at TEXT NOT NULL
);
CREATE TABLE content_safety_jobs (
  id TEXT PRIMARY KEY NOT NULL,
  scene TEXT NOT NULL,
  target_kind TEXT NOT NULL,
  target_id TEXT NOT NULL,
  target_revision INTEGER,
  payload_json TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL CHECK (status IN ('queued', 'processing', 'completed', 'failed')),
  attempts INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE content_safety_policies (
  scene TEXT PRIMARY KEY NOT NULL CHECK (scene IN ('post', 'post_edit', 'comment', 'media', 'profile', 'avatar', 'report_appeal')),
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  block_threshold INTEGER NOT NULL DEFAULT 90 CHECK (block_threshold BETWEEN 1 AND 100),
  review_threshold INTEGER NOT NULL DEFAULT 50 CHECK (review_threshold BETWEEN 1 AND 100),
  fallback_mode TEXT NOT NULL DEFAULT 'force_review' CHECK (fallback_mode IN ('force_review', 'fail_closed', 'fail_open')),
  provider_mode TEXT NOT NULL DEFAULT 'local_baseline' CHECK (provider_mode IN ('local_baseline', 'external_unconfigured')),
  updated_at TEXT NOT NULL DEFAULT '',
  updated_by TEXT
);
CREATE TABLE content_safety_review_holds (
  target_kind TEXT NOT NULL CHECK (target_kind IN ('media', 'post_operation', 'post_edit_operation', 'comment_operation')),
  target_id TEXT NOT NULL,
  PRIMARY KEY (target_kind, target_id)
);
CREATE TABLE content_safety_rules (
  id TEXT PRIMARY KEY NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('keyword', 'regex', 'media_sha256')),
  pattern TEXT NOT NULL,
  action TEXT NOT NULL CHECK (action IN ('block', 'review')),
  scene_scope TEXT NOT NULL DEFAULT '*',
  label TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE identity_account_step_up_consumptions (
  proof_digest TEXT PRIMARY KEY NOT NULL CHECK(length(proof_digest) = 64),
  action TEXT NOT NULL CHECK(action IN (
    'password.change', 'email.change', 'profile.displayName', 'profile.avatar', 'identity.unlink',
    'passkey.register', 'passkey.single_factor', 'totp.manage'
  )),
  user_id TEXT NOT NULL CHECK(length(user_id) <= 128),
  consumed_at_ms INTEGER NOT NULL CHECK(consumed_at_ms >= 0)
);
CREATE TABLE "identity_admin_audit" (
  audit_id TEXT PRIMARY KEY NOT NULL
    CHECK(length(audit_id) BETWEEN 1 AND 128
      AND substr(audit_id,1,1) GLOB '[A-Za-z0-9]'
      AND audit_id NOT GLOB '*[^A-Za-z0-9:_-]*'),
  actor_id TEXT NOT NULL,
  actor_role TEXT NOT NULL CHECK(actor_role IN ('admin')),
  action TEXT NOT NULL CHECK(action IN ('identity:system:update','identity:bootstrap')),
  target_kind TEXT NOT NULL CHECK(target_kind IN ('identity_provider','identity_system')),
  target_id TEXT NOT NULL,
  reason TEXT NOT NULL,
  metadata_json TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(metadata_json)),
  created_at INTEGER NOT NULL CHECK(typeof(created_at)='integer' AND created_at>=0)
);
CREATE TABLE identity_control_receipts (
  command_id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL,
  generation INTEGER NOT NULL CHECK(typeof(generation)='integer' AND generation>=1),
  dispatch_digest TEXT NOT NULL CHECK(length(dispatch_digest)=64 AND dispatch_digest NOT GLOB '*[^a-f0-9]*'),
  receipt_json TEXT NOT NULL CHECK(json_valid(receipt_json)),
  current_json TEXT NOT NULL CHECK(json_valid(current_json)),
  revocation_generation INTEGER NOT NULL CHECK(typeof(revocation_generation)='integer' AND revocation_generation>=0),
  terminal_at_ms INTEGER NOT NULL CHECK(typeof(terminal_at_ms)='integer' AND terminal_at_ms>=0),
  UNIQUE(user_id, generation),
  CHECK((json_extract(receipt_json,'$.outcome')='applied' AND revocation_generation=generation)
    OR (json_extract(receipt_json,'$.outcome')='rejected' AND revocation_generation<generation))
);
CREATE TABLE identity_email_policy (
  action TEXT PRIMARY KEY
    CHECK(action IN ('password.change','email.change','profile.displayName','profile.avatar','identity.unlink')),
  requirement TEXT NOT NULL DEFAULT 'none'
    CHECK(requirement IN ('none','email','passkey','email_and_passkey','email_or_passkey')),
  updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0)
);
CREATE TABLE identity_provider_config (
  provider TEXT PRIMARY KEY CHECK(provider IN
    ('google','microsoft','bilibili','qq','wechat','xiaohongshu','github')),
  name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 64),
  adapter TEXT NOT NULL CHECK(adapter IN ('official','generic','custom')),
  enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0,1)),
  reason TEXT CHECK(reason IS NULL OR (length(reason) BETWEEN 1 AND 200 AND reason = trim(reason))),
  client_id TEXT CHECK(client_id IS NULL OR (length(client_id) BETWEEN 1 AND 120 AND client_id NOT GLOB '*[^A-Za-z0-9._-]*')),
  client_secret TEXT CHECK(client_secret IS NULL OR length(client_secret) BETWEEN 8 AND 512),
  callback_url TEXT CHECK(callback_url IS NULL OR (length(callback_url) BETWEEN 8 AND 512 AND substr(callback_url,1,8)='https://')),
  scopes TEXT CHECK(scopes IS NULL OR length(scopes) <= 200),
  updated_at_ms INTEGER NOT NULL CHECK(typeof(updated_at_ms)='integer' AND updated_at_ms>=0)
);
CREATE TABLE identity_rate_limits (
  key_hash TEXT PRIMARY KEY NOT NULL,
  count INTEGER NOT NULL CHECK(typeof(count)='integer' AND count>=1),
  expires_at_ms INTEGER NOT NULL CHECK(typeof(expires_at_ms)='integer' AND expires_at_ms>=0)
);
CREATE TABLE identity_schema (
  version INTEGER PRIMARY KEY CHECK(version=1),
  name TEXT NOT NULL CHECK(name='lwcc.identity.v1')
);
CREATE TABLE identity_step_up_challenges (
  reference_hash TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL,
  session_public_id TEXT NOT NULL,
  original_key TEXT NOT NULL,
  binding_json TEXT NOT NULL,
  credential_digest TEXT,
  issued_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  verified_at INTEGER,
  UNIQUE(user_id, original_key),
  CHECK(expires_at > issued_at AND expires_at <= issued_at + 300000),
  CHECK(verified_at IS NULL OR (verified_at >= issued_at AND verified_at < expires_at))
);
CREATE TABLE identity_step_up_password_leases (
  id TEXT PRIMARY KEY NOT NULL,
  expires_at INTEGER NOT NULL CHECK(typeof(expires_at)='integer' AND expires_at>=0)
);
CREATE TABLE identity_system_state (
  singleton INTEGER PRIMARY KEY CHECK(singleton=1),
  revision INTEGER NOT NULL CHECK(revision >= 1)
);
CREATE TABLE passkey (
  id TEXT PRIMARY KEY NOT NULL,
  name TEXT,
  publicKey TEXT NOT NULL,
  userId TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
  credentialID TEXT NOT NULL,
  counter INTEGER NOT NULL CHECK(typeof(counter) = 'integer' AND counter >= 0),
  deviceType TEXT NOT NULL,
  backedUp INTEGER NOT NULL CHECK(backedUp IN (0, 1)),
  transports TEXT,
  createdAt TEXT,
  aaguid TEXT
);
CREATE TABLE passport_bili_auth_challenges (
  id TEXT PRIMARY KEY NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  code TEXT NOT NULL,
  method TEXT NOT NULL CHECK (method IN ('dm', 'danmaku')),
  intent TEXT NOT NULL CHECK (intent IN ('login', 'link')),
  user_id TEXT,
  next_url TEXT NOT NULL DEFAULT '/',
  status TEXT NOT NULL CHECK (status IN ('pending', 'verified', 'expired', 'revoked', 'failed')),
  bili_uid TEXT NOT NULL DEFAULT '',
  bili_name TEXT NOT NULL DEFAULT '',
  bili_face TEXT NOT NULL DEFAULT '',
  ip_hash TEXT NOT NULL DEFAULT '',
  created_at_ms INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  verified_at_ms INTEGER
);
CREATE TABLE passport_bili_auth_config (
  singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
  active_mode TEXT NOT NULL DEFAULT 'disabled' CHECK (active_mode IN ('disabled', 'bili_auth', 'enterprise_api')),
  dm_enabled INTEGER NOT NULL DEFAULT 1 CHECK (dm_enabled IN (0, 1)),
  danmaku_enabled INTEGER NOT NULL DEFAULT 1 CHECK (danmaku_enabled IN (0, 1)),
  default_method TEXT NOT NULL DEFAULT 'danmaku' CHECK (default_method IN ('dm', 'danmaku')),
  bot_cookie_enc TEXT NOT NULL DEFAULT '',
  bot_refresh_token_enc TEXT NOT NULL DEFAULT '',
  bot_uid TEXT NOT NULL DEFAULT '',
  bot_name TEXT NOT NULL DEFAULT '',
  bot_face TEXT NOT NULL DEFAULT '',
  room_input TEXT NOT NULL DEFAULT '',
  real_room_id TEXT NOT NULL DEFAULT '',
  room_title TEXT NOT NULL DEFAULT '',
  room_anchor_name TEXT NOT NULL DEFAULT '',
  code_prefix TEXT NOT NULL DEFAULT 'LWCC',
  code_ttl_seconds INTEGER NOT NULL DEFAULT 300 CHECK (code_ttl_seconds BETWEEN 60 AND 900),
  guidance_dm TEXT NOT NULL DEFAULT '',
  guidance_danmaku TEXT NOT NULL DEFAULT '',
  last_probe_at TEXT NOT NULL DEFAULT '',
  last_probe_ok INTEGER NOT NULL DEFAULT 0 CHECK (last_probe_ok IN (0, 1)),
  last_probe_message TEXT NOT NULL DEFAULT '',
  revision INTEGER NOT NULL DEFAULT 1 CHECK (revision >= 1),
  updated_at TEXT NOT NULL DEFAULT '',
  updated_by TEXT
, proxy_url TEXT NOT NULL DEFAULT '', proxy_secret_enc TEXT NOT NULL DEFAULT '');
CREATE TABLE passport_gallery_items (
  id TEXT PRIMARY KEY NOT NULL,
  image_key TEXT NOT NULL,
  mime_type TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  width INTEGER,
  height INTEGER,
  caption TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  sort_order INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
, attribution TEXT NOT NULL DEFAULT '', license TEXT NOT NULL DEFAULT '');
CREATE TABLE passport_tos_policy (
  singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
  enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
  title TEXT NOT NULL DEFAULT '',
  url TEXT NOT NULL DEFAULT '',
  version TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '',
  updated_by TEXT
);
CREATE TABLE "rateLimit" (
  "id" TEXT PRIMARY KEY,
  "key" TEXT NOT NULL UNIQUE,
  "count" INTEGER NOT NULL,
  "lastRequest" INTEGER NOT NULL
);
CREATE TABLE session (
  id TEXT PRIMARY KEY,
  expiresAt TEXT NOT NULL,
  token TEXT NOT NULL UNIQUE,
  createdAt TEXT NOT NULL,
  updatedAt TEXT NOT NULL,
  ipAddress TEXT,
  userAgent TEXT,
  userId TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE
);
CREATE TABLE site_grant_scopes (
  site_key TEXT NOT NULL CHECK(length(site_key) BETWEEN 1 AND 64),
  user_id TEXT NOT NULL,
  capability TEXT NOT NULL CHECK(capability IN ('content:review','content:flag','content:hide','performance:manage')),
  resource_id TEXT NOT NULL CHECK(length(resource_id) BETWEEN 1 AND 128),
  PRIMARY KEY (site_key, user_id, capability, resource_id),
  FOREIGN KEY(user_id, capability) REFERENCES community_capability_grants(user_id, capability) ON DELETE CASCADE
);
CREATE TABLE site_membership (
  site_key TEXT NOT NULL REFERENCES sites(site_key) ON DELETE RESTRICT,
  user_id TEXT NOT NULL CHECK(length(user_id) <= 128),
  authority TEXT NOT NULL DEFAULT 'member' CHECK(authority IN ('member','admin')),
  PRIMARY KEY(site_key, user_id)
);
CREATE TABLE site_settings (
  site_key TEXT NOT NULL REFERENCES sites(site_key) ON DELETE RESTRICT,
  key TEXT NOT NULL CHECK(length(key) <= 128),
  value_json TEXT NOT NULL DEFAULT '{}',
  revision INTEGER NOT NULL DEFAULT 1 CHECK(revision >= 1),
  PRIMARY KEY(site_key, key)
);
CREATE TABLE sites (
  site_key TEXT PRIMARY KEY
    CHECK(site_key GLOB '[a-z0-9]*' AND site_key NOT GLOB '*[^a-z0-9-]*' AND length(site_key) <= 64),
  label TEXT NOT NULL CHECK(length(label) <= 128),
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('active','pending','revoked')),
  manifest_json TEXT NOT NULL DEFAULT '{}',
  created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0),
  updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0)
);
CREATE TABLE user (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  emailVerified INTEGER NOT NULL,
  image TEXT,
  createdAt TEXT NOT NULL,
  updatedAt TEXT NOT NULL,
  username TEXT UNIQUE,
  displayUsername TEXT,
  role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user','volunteer','admin')),
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','suspended')),
  auth_revision INTEGER NOT NULL DEFAULT 1 CHECK(auth_revision >= 1)
);
CREATE TABLE user_appearance_preference (
  user_id TEXT PRIMARY KEY NOT NULL CHECK(length(user_id) <= 128),
  mode TEXT NOT NULL CHECK(mode IN ('auto','day','night')),
  light_palette TEXT NOT NULL CHECK(light_palette IN ('bad-aqua','bon-voyage')),
  updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0)
);
CREATE TABLE user_security_preferences (
  user_id TEXT PRIMARY KEY NOT NULL REFERENCES user(id) ON DELETE CASCADE,
  passkey_single_factor INTEGER NOT NULL DEFAULT 0 CHECK (passkey_single_factor IN (0, 1)),
  totp_enabled INTEGER NOT NULL DEFAULT 0 CHECK (totp_enabled IN (0, 1)),
  totp_secret_enc TEXT,
  totp_enrolled_at TEXT,
  totp_last_step INTEGER,
  updated_at TEXT NOT NULL
);
CREATE TABLE user_tos_consents (
  id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL,
  tos_title TEXT NOT NULL,
  tos_url TEXT NOT NULL,
  tos_version TEXT NOT NULL,
  channel TEXT NOT NULL CHECK (channel IN ('email_register', 'oauth_create', 'bili_auth_create')),
  accepted_at TEXT NOT NULL,
  ip_hash TEXT NOT NULL DEFAULT ''
);
CREATE TABLE verification (
  id TEXT PRIMARY KEY,
  identifier TEXT NOT NULL,
  value TEXT NOT NULL,
  expiresAt TEXT NOT NULL,
  createdAt TEXT NOT NULL,
  updatedAt TEXT NOT NULL
);

-- Seed, marker and default policy rows
INSERT INTO "community_authz_epoch" ("singleton", "revision") VALUES (1, 1);
INSERT INTO "community_authz_schema" ("version", "name") VALUES (2, 'lwcc.community.authorization.v2');
INSERT INTO "community_control_commands_schema" ("version", "name") VALUES (1, 'lwcc.admin.control.commands.v1');
INSERT INTO "community_control_foundation_schema" ("version", "name") VALUES (1, 'lwcc.admin.control.foundation.v1');
INSERT INTO "community_step_up_schema" ("version", "name") VALUES (3, 'lwcc.admin.step-up.v2');
INSERT INTO "content_safety_policies" ("scene", "enabled", "block_threshold", "review_threshold", "fallback_mode", "provider_mode", "updated_at", "updated_by") VALUES ('profile', 1, 90, 50, 'force_review', 'local_baseline', '', NULL);
INSERT INTO "content_safety_policies" ("scene", "enabled", "block_threshold", "review_threshold", "fallback_mode", "provider_mode", "updated_at", "updated_by") VALUES ('avatar', 1, 90, 50, 'force_review', 'local_baseline', '', NULL);
INSERT INTO "identity_email_policy" ("action", "requirement", "updated_at_ms") VALUES ('password.change', 'email_or_passkey', 0);
INSERT INTO "identity_email_policy" ("action", "requirement", "updated_at_ms") VALUES ('email.change', 'none', 0);
INSERT INTO "identity_email_policy" ("action", "requirement", "updated_at_ms") VALUES ('profile.displayName', 'none', 0);
INSERT INTO "identity_email_policy" ("action", "requirement", "updated_at_ms") VALUES ('profile.avatar', 'none', 0);
INSERT INTO "identity_email_policy" ("action", "requirement", "updated_at_ms") VALUES ('identity.unlink', 'email_or_passkey', 0);
INSERT INTO "identity_provider_config" ("provider", "name", "adapter", "enabled", "reason", "client_id", "client_secret", "callback_url", "scopes", "updated_at_ms") VALUES ('google', 'Google', 'official', 0, '等待配置平台应用凭据', NULL, NULL, NULL, NULL, 0);
INSERT INTO "identity_provider_config" ("provider", "name", "adapter", "enabled", "reason", "client_id", "client_secret", "callback_url", "scopes", "updated_at_ms") VALUES ('microsoft', 'Microsoft', 'official', 0, '等待配置平台应用凭据', NULL, NULL, NULL, NULL, 0);
INSERT INTO "identity_provider_config" ("provider", "name", "adapter", "enabled", "reason", "client_id", "client_secret", "callback_url", "scopes", "updated_at_ms") VALUES ('bilibili', '哔哩哔哩', 'generic', 0, '自托管 bili-auth OAuth 桥待部署/凭据', NULL, NULL, NULL, NULL, 1763800000000);
INSERT INTO "identity_provider_config" ("provider", "name", "adapter", "enabled", "reason", "client_id", "client_secret", "callback_url", "scopes", "updated_at_ms") VALUES ('qq', 'QQ', 'generic', 0, '等待配置平台应用凭据', NULL, NULL, NULL, NULL, 0);
INSERT INTO "identity_provider_config" ("provider", "name", "adapter", "enabled", "reason", "client_id", "client_secret", "callback_url", "scopes", "updated_at_ms") VALUES ('wechat', '微信', 'official', 0, '等待配置平台应用凭据', NULL, NULL, NULL, NULL, 0);
INSERT INTO "identity_provider_config" ("provider", "name", "adapter", "enabled", "reason", "client_id", "client_secret", "callback_url", "scopes", "updated_at_ms") VALUES ('xiaohongshu', '小红书', 'custom', 0, '平台无第三方登录产品', NULL, NULL, NULL, NULL, 1763800000000);
INSERT INTO "identity_provider_config" ("provider", "name", "adapter", "enabled", "reason", "client_id", "client_secret", "callback_url", "scopes", "updated_at_ms") VALUES ('github', 'GitHub', 'official', 0, '等待配置平台应用凭据', NULL, NULL, NULL, NULL, 0);
INSERT INTO "identity_schema" ("version", "name") VALUES (1, 'lwcc.identity.v1');
INSERT INTO "identity_system_state" ("singleton", "revision") VALUES (1, 1);
INSERT INTO "passport_bili_auth_config" ("singleton", "active_mode", "dm_enabled", "danmaku_enabled", "default_method", "bot_cookie_enc", "bot_refresh_token_enc", "bot_uid", "bot_name", "bot_face", "room_input", "real_room_id", "room_title", "room_anchor_name", "code_prefix", "code_ttl_seconds", "guidance_dm", "guidance_danmaku", "last_probe_at", "last_probe_ok", "last_probe_message", "revision", "updated_at", "updated_by", "proxy_url", "proxy_secret_enc") VALUES (1, 'disabled', 1, 1, 'danmaku', '', '', '', '', '', '', '', '', '', 'LWCC', 300, '', '', '', 0, '', 1, '', NULL, '', '');
INSERT INTO "passport_tos_policy" ("singleton", "enabled", "title", "url", "version", "updated_at", "updated_by") VALUES (1, 0, '', '', '', '', NULL);
INSERT INTO "sites" ("site_key", "label", "status", "manifest_json", "created_at_ms", "updated_at_ms") VALUES ('lwcc', 'Live with ChiliChill', 'active', '{}', 1763800000000, 1763800000000);

-- Explicit indexes
CREATE UNIQUE INDEX ba_account_provider_subject ON account (providerId, accountId);
CREATE UNIQUE INDEX ba_account_user_provider ON account (userId, providerId);
CREATE INDEX ba_session_user ON session (userId);
CREATE INDEX community_admin_audit_action ON community_admin_audit(action,applied_at_ms,operation_id);
CREATE INDEX community_admin_audit_actor ON community_admin_audit(actor_id,applied_at_ms,operation_id);
CREATE INDEX community_admin_audit_applied ON community_admin_audit(applied_at_ms,operation_id);
CREATE INDEX community_admin_audit_target ON community_admin_audit(target_kind,target_id,applied_at_ms,operation_id);
CREATE INDEX community_admin_operations_actor ON community_admin_operations(actor_id,accepted_at_ms,operation_id);
CREATE INDEX community_admin_operations_target ON community_admin_operations(target_kind,target_id,accepted_at_ms,operation_id);
CREATE INDEX community_e6_control_pending ON community_e6_control_progress(sync_state,updated_at_ms,operation_id);
CREATE INDEX community_e6_reconcile_lease_expiry ON community_e6_reconcile_leases(expires_at_ms);
CREATE INDEX community_e6_reconcile_nonce_expiry ON community_e6_reconcile_nonces(expires_at_ms);
CREATE INDEX content_safety_assessments_created_idx ON content_safety_assessments (created_at DESC, id DESC);
CREATE INDEX content_safety_assessments_target_idx
  ON content_safety_assessments (target_kind, target_id, created_at DESC);
CREATE INDEX content_safety_jobs_status_idx ON content_safety_jobs (status, created_at);
CREATE INDEX idx_identity_admin_audit_created ON identity_admin_audit(created_at DESC, audit_id DESC);
CREATE INDEX passkey_credentialID ON passkey(credentialID);
CREATE INDEX passkey_userId ON passkey(userId);
CREATE UNIQUE INDEX passport_bili_auth_challenges_code_idx ON passport_bili_auth_challenges (code);
CREATE INDEX passport_bili_auth_challenges_created_idx ON passport_bili_auth_challenges (created_at_ms DESC);
CREATE INDEX passport_bili_auth_challenges_status_exp_idx ON passport_bili_auth_challenges (status, expires_at_ms);
CREATE INDEX passport_gallery_items_enabled_sort_order_created_at
  ON passport_gallery_items(enabled, sort_order, created_at);
CREATE INDEX user_tos_consents_user_accepted_idx
  ON user_tos_consents (user_id, accepted_at DESC);

-- Views
CREATE VIEW community_control_versions AS
  SELECT r.user_id,r.revision,r.generation,
    coalesce(c.denied,0) AS denied,coalesce(c.sync_state,'completed') AS sync_state
  FROM community_user_control_revisions r LEFT JOIN community_user_controls c ON c.user_id=r.user_id;
CREATE VIEW community_effective_admins AS
  SELECT a.user_id,'legacy' AS source,a.command_id AS command_id,ack.iam_revision AS iam_revision,c.generation
  FROM community_admin_anchors a JOIN community_control_ack ack ON ack.command_id=a.command_id
  JOIN community_control_outbox o ON o.command_id=ack.command_id AND o.user_id=a.user_id AND o.generation=ack.generation
  JOIN community_user_controls c ON c.user_id=a.user_id AND c.generation=ack.generation AND c.denied=0 AND c.sync_state='completed'
  JOIN community_capability_grants g ON g.user_id=a.user_id AND g.capability='grants:manage' AND g.global_scope=1
  WHERE NOT EXISTS(SELECT 1 FROM community_e6_control_outbox e WHERE e.user_id=a.user_id)
  UNION ALL
  SELECT o.user_id,'e6',o.operation_id,a.iam_revision,c.generation
  FROM community_e6_control_outbox o JOIN community_e6_control_ack a ON a.operation_id=o.operation_id AND a.generation=o.generation
  JOIN community_e6_control_progress p ON p.operation_id=o.operation_id AND p.sync_state='completed'
  JOIN community_user_controls c ON c.user_id=o.user_id AND c.generation=o.generation AND c.denied=0 AND c.sync_state='completed'
  JOIN community_capability_grants g ON g.user_id=o.user_id AND g.capability='grants:manage' AND g.global_scope=1
  WHERE a.outcome='applied' AND a.observed_role='admin' AND a.observed_status='active'
    AND a.iam_revision=o.expected_iam_revision+1 AND a.revocation_fence=o.generation;

-- Triggers
CREATE TRIGGER community_ack_insert_guard BEFORE INSERT ON community_control_ack
WHEN EXISTS(SELECT 1 FROM community_control_ack WHERE command_id=NEW.command_id)
  OR NOT EXISTS(SELECT 1 FROM community_control_outbox o JOIN community_user_controls c ON c.user_id=o.user_id
    WHERE o.command_id=NEW.command_id AND o.generation=NEW.generation AND c.generation=NEW.generation AND c.denied=1 AND c.sync_state='pending')
BEGIN SELECT RAISE(ABORT,'stale control acknowledgement'); END;
CREATE TRIGGER community_ack_no_delete BEFORE DELETE ON community_control_ack
BEGIN SELECT RAISE(ABORT,'immutable control ack'); END;
CREATE TRIGGER community_ack_no_update BEFORE UPDATE ON community_control_ack
BEGIN SELECT RAISE(ABORT,'immutable control ack'); END;
CREATE TRIGGER community_admin_anchor_insert_guard BEFORE INSERT ON community_admin_anchors
WHEN EXISTS(SELECT 1 FROM community_admin_anchors WHERE user_id=NEW.user_id OR command_id=NEW.command_id)
  OR NOT EXISTS(SELECT 1 FROM community_control_ack a JOIN community_control_outbox o ON o.command_id=a.command_id
  JOIN community_user_controls c ON c.user_id=o.user_id AND c.generation=o.generation
    AND ((c.denied=0 AND c.sync_state='completed') OR (c.denied=1 AND c.sync_state='pending'))
  WHERE a.command_id=NEW.command_id AND o.user_id=NEW.user_id AND o.generation=a.generation)
  OR NOT EXISTS(SELECT 1 FROM community_capability_grants WHERE user_id=NEW.user_id AND capability='grants:manage' AND global_scope=1)
  OR EXISTS(SELECT 1 FROM community_e6_control_outbox WHERE user_id=NEW.user_id)
BEGIN SELECT RAISE(ABORT,'confirmed admin anchor required'); END;
CREATE TRIGGER community_admin_anchor_last_delete BEFORE DELETE ON community_admin_anchors
WHEN EXISTS(SELECT 1 FROM community_effective_admins WHERE user_id=OLD.user_id AND source='legacy')
  AND NOT EXISTS(SELECT 1 FROM community_effective_admins WHERE user_id<>OLD.user_id)
BEGIN SELECT RAISE(ABORT,'last effective admin'); END;
CREATE TRIGGER community_admin_anchor_no_update BEFORE UPDATE ON community_admin_anchors
BEGIN SELECT RAISE(ABORT,'replace confirmed admin anchor'); END;
CREATE TRIGGER community_admin_audit_insert_guard BEFORE INSERT ON community_admin_audit
WHEN EXISTS(SELECT 1 FROM community_admin_audit WHERE operation_id=NEW.operation_id)
  OR NOT EXISTS(SELECT 1 FROM community_admin_operations o WHERE o.operation_id=NEW.operation_id AND o.actor_id=NEW.actor_id
    AND o.action=NEW.action AND o.target_kind=NEW.target_kind AND o.target_id=NEW.target_id AND o.accepted_at_ms=NEW.applied_at_ms
    AND json_extract(o.manifest_json,'$.command.reason')=NEW.reason)
  OR NOT EXISTS(SELECT 1 FROM community_authz_epoch WHERE singleton=1 AND revision=NEW.authz_revision)
BEGIN SELECT RAISE(ABORT,'invalid admin audit'); END;
CREATE TRIGGER community_admin_audit_no_delete BEFORE DELETE ON community_admin_audit BEGIN SELECT RAISE(ABORT,'immutable admin audit'); END;
CREATE TRIGGER community_admin_audit_no_update BEFORE UPDATE ON community_admin_audit BEGIN SELECT RAISE(ABORT,'immutable admin audit'); END;
CREATE TRIGGER community_admin_key_insert_guard BEFORE INSERT ON community_admin_key_registry
WHEN EXISTS(SELECT 1 FROM community_admin_key_registry WHERE (actor_id=NEW.actor_id AND idempotency_key=NEW.idempotency_key) OR operation_id=NEW.operation_id)
  OR (NEW.family='control' AND NOT EXISTS(SELECT 1 FROM community_admin_operations o WHERE
    o.operation_id=NEW.operation_id AND o.actor_id=NEW.actor_id AND o.idempotency_key=NEW.idempotency_key AND o.action=NEW.action
    AND o.target_id=NEW.target_id AND o.command_digest=NEW.command_digest AND o.manifest_json=NEW.manifest_json AND o.accepted_at_ms=NEW.accepted_at_ms))
BEGIN SELECT RAISE(ABORT,'registry operation mismatch'); END;
CREATE TRIGGER community_admin_key_no_delete BEFORE DELETE ON community_admin_key_registry BEGIN SELECT RAISE(ABORT,'immutable admin key'); END;
CREATE TRIGGER community_admin_key_no_update BEFORE UPDATE ON community_admin_key_registry BEGIN SELECT RAISE(ABORT,'immutable admin key'); END;
CREATE TRIGGER community_admin_operation_key_guard BEFORE INSERT ON community_admin_operations
WHEN EXISTS(SELECT 1 FROM community_admin_key_registry WHERE actor_id=NEW.actor_id AND idempotency_key=NEW.idempotency_key)
BEGIN SELECT RAISE(ABORT,'admin key conflict'); END;
CREATE TRIGGER community_admin_operation_no_delete BEFORE DELETE ON community_admin_operations BEGIN SELECT RAISE(ABORT,'immutable admin operation'); END;
CREATE TRIGGER community_admin_operation_no_update BEFORE UPDATE ON community_admin_operations BEGIN SELECT RAISE(ABORT,'immutable admin operation'); END;
CREATE TRIGGER community_admin_operation_register AFTER INSERT ON community_admin_operations
BEGIN INSERT INTO community_admin_key_registry VALUES(NEW.actor_id,NEW.idempotency_key,NEW.operation_id,'control',NEW.action,NEW.target_id,
  NEW.command_digest,NEW.manifest_json,NEW.accepted_at_ms); END;
CREATE TRIGGER community_appeal_key_admin_op_guard BEFORE INSERT ON community_admin_operations
WHEN 0
BEGIN SELECT RAISE(ABORT,'appeal key conflict'); END;
CREATE TRIGGER community_appeal_key_binding_guard BEFORE INSERT ON community_step_up_bindings
WHEN 0
BEGIN SELECT RAISE(ABORT,'appeal key conflict'); END;
CREATE TRIGGER community_appeal_key_registry_guard BEFORE INSERT ON community_admin_key_registry
WHEN 0
BEGIN SELECT RAISE(ABORT,'appeal key conflict'); END;
CREATE TRIGGER community_authz_epoch_guard BEFORE UPDATE ON community_authz_epoch
WHEN NEW.singleton IS NOT OLD.singleton OR NEW.revision <> OLD.revision+1
BEGIN SELECT RAISE(ABORT,'authz epoch must advance'); END;
CREATE TRIGGER community_authz_epoch_insert_guard BEFORE INSERT ON community_authz_epoch
WHEN EXISTS(SELECT 1 FROM community_authz_epoch WHERE singleton=NEW.singleton)
BEGIN SELECT RAISE(ABORT,'authz epoch must advance'); END;
CREATE TRIGGER community_authz_epoch_no_delete BEFORE DELETE ON community_authz_epoch
BEGIN SELECT RAISE(ABORT,'authz epoch required'); END;
CREATE TRIGGER community_batch_binding_key_guard BEFORE INSERT ON community_step_up_bindings
BEGIN
  SELECT CASE WHEN EXISTS(SELECT 1 FROM community_step_up_bindings WHERE reference=NEW.reference
    OR (actor_id=NEW.actor_id AND idempotency_key=NEW.idempotency_key))
    THEN RAISE(ABORT,'UNIQUE constraint failed: community_step_up_bindings') END;
  SELECT CASE WHEN EXISTS(SELECT 1 FROM community_admin_key_registry WHERE actor_id=NEW.actor_id AND idempotency_key=NEW.idempotency_key)
    THEN RAISE(ABORT,'admin key conflict') END;
END;
CREATE TRIGGER community_batch_consumption_no_replace BEFORE INSERT ON community_step_up_consumptions
WHEN EXISTS(SELECT 1 FROM community_step_up_consumptions WHERE reference=NEW.reference OR operation_id=NEW.operation_id)
BEGIN SELECT RAISE(ABORT,'UNIQUE constraint failed: community_step_up_consumptions'); END;
CREATE TRIGGER community_batch_control_key_guard BEFORE INSERT ON community_admin_operations
WHEN EXISTS(SELECT 1 FROM community_admin_key_registry WHERE actor_id=NEW.actor_id AND idempotency_key=NEW.idempotency_key)
BEGIN SELECT RAISE(ABORT,'admin key conflict'); END;
CREATE TRIGGER community_batch_registry_key_guard BEFORE INSERT ON community_admin_key_registry
WHEN 0
BEGIN SELECT RAISE(ABORT,'admin key conflict'); END;
CREATE TRIGGER community_bootstrap_insert_guard BEFORE INSERT ON community_bootstrap_lock
WHEN EXISTS(SELECT 1 FROM community_bootstrap_lock WHERE singleton=NEW.singleton OR command_id=NEW.command_id)
BEGIN SELECT RAISE(ABORT,'immutable bootstrap lock'); END;
CREATE TRIGGER community_bootstrap_no_delete BEFORE DELETE ON community_bootstrap_lock
BEGIN SELECT RAISE(ABORT,'immutable bootstrap lock'); END;
CREATE TRIGGER community_bootstrap_no_update BEFORE UPDATE ON community_bootstrap_lock
BEGIN SELECT RAISE(ABORT,'immutable bootstrap lock'); END;
CREATE TRIGGER community_control_generation_guard BEFORE UPDATE ON community_user_controls
WHEN NEW.user_id IS NOT OLD.user_id
  OR (NEW.generation<>OLD.generation AND NOT (NEW.generation=OLD.generation+1 AND OLD.sync_state='completed' AND NEW.denied=1 AND NEW.sync_state='pending'))
  OR (NEW.generation=OLD.generation AND NOT (OLD.sync_state='pending' AND NEW.sync_state='completed' AND (
    EXISTS(SELECT 1 FROM community_control_ack a JOIN community_control_outbox o ON o.command_id=a.command_id
      WHERE o.user_id=NEW.user_id AND a.generation=NEW.generation AND o.generation=a.generation AND NEW.denied=0)
    OR EXISTS(SELECT 1 FROM community_e6_control_ack a JOIN community_e6_control_outbox o ON o.operation_id=a.operation_id
      JOIN community_e6_control_progress p ON p.operation_id=o.operation_id
      WHERE o.user_id=NEW.user_id AND a.generation=NEW.generation AND o.generation=a.generation
        AND p.sync_state=CASE a.outcome WHEN 'applied' THEN 'completed' ELSE 'sync_failed' END
        AND NEW.denied=CASE WHEN a.outcome='applied' AND a.observed_status='active' THEN 0 ELSE 1 END))))
BEGIN SELECT RAISE(ABORT,'control generation conflict'); END;
CREATE TRIGGER community_control_insert_epoch AFTER INSERT ON community_user_controls
BEGIN UPDATE community_authz_epoch SET revision=revision+1 WHERE singleton=1; END;
CREATE TRIGGER community_control_insert_guard BEFORE INSERT ON community_user_controls
WHEN EXISTS(SELECT 1 FROM community_user_controls WHERE user_id=NEW.user_id)
  OR NEW.generation<>1 OR NEW.denied<>1 OR NEW.sync_state<>'pending'
BEGIN SELECT RAISE(ABORT,'initial deny first control required'); END;
CREATE TRIGGER community_control_no_delete BEFORE DELETE ON community_user_controls
BEGIN SELECT RAISE(ABORT,'control row required'); END;
CREATE TRIGGER community_control_revision_control_insert AFTER INSERT ON community_user_controls
BEGIN
  UPDATE community_user_control_revisions SET revision=revision+1,generation=NEW.generation WHERE user_id=NEW.user_id;
  INSERT INTO community_user_control_revisions(user_id,revision,generation)
    SELECT NEW.user_id,NEW.generation,NEW.generation WHERE NOT EXISTS(SELECT 1 FROM community_user_control_revisions WHERE user_id=NEW.user_id);
END;
CREATE TRIGGER community_control_revision_control_update BEFORE UPDATE ON community_user_controls
WHEN NEW.generation=OLD.generation+1
BEGIN UPDATE community_user_control_revisions SET revision=revision+1,generation=NEW.generation WHERE user_id=OLD.user_id; END;
CREATE TRIGGER community_control_revision_epoch AFTER UPDATE ON community_user_control_revisions
BEGIN UPDATE community_authz_epoch SET revision=revision+1 WHERE singleton=1; END;
CREATE TRIGGER community_control_revision_insert_epoch AFTER INSERT ON community_user_control_revisions
BEGIN UPDATE community_authz_epoch SET revision=revision+1 WHERE singleton=1; END;
CREATE TRIGGER community_control_revision_insert_guard BEFORE INSERT ON community_user_control_revisions
WHEN EXISTS(SELECT 1 FROM community_user_control_revisions WHERE user_id=NEW.user_id)
  OR NEW.revision<>coalesce((SELECT generation FROM community_user_controls WHERE user_id=NEW.user_id),1)
  OR NEW.generation<>coalesce((SELECT generation FROM community_user_controls WHERE user_id=NEW.user_id),0)
BEGIN SELECT RAISE(ABORT,'control revision conflict'); END;
CREATE TRIGGER community_control_revision_no_delete BEFORE DELETE ON community_user_control_revisions
BEGIN SELECT RAISE(ABORT,'control revision required'); END;
CREATE TRIGGER community_control_revision_update_guard BEFORE UPDATE ON community_user_control_revisions
WHEN NEW.user_id IS NOT OLD.user_id OR NEW.revision<>OLD.revision+1
  OR NOT ((NEW.generation=OLD.generation AND NOT EXISTS(SELECT 1 FROM community_user_controls WHERE user_id=NEW.user_id AND (denied=1 OR sync_state<>'completed')))
    OR (NEW.generation=OLD.generation+1 AND EXISTS(SELECT 1 FROM community_user_controls c WHERE c.user_id=NEW.user_id
      AND ((c.generation=OLD.generation AND c.sync_state='completed') OR (OLD.generation=0 AND c.generation=1 AND c.sync_state='pending')))))
BEGIN SELECT RAISE(ABORT,'control revision conflict'); END;
CREATE TRIGGER community_control_update_epoch AFTER UPDATE ON community_user_controls
BEGIN UPDATE community_authz_epoch SET revision=revision+1 WHERE singleton=1; END;
CREATE TRIGGER community_e6_ack_insert_guard BEFORE INSERT ON community_e6_control_ack
WHEN EXISTS(SELECT 1 FROM community_e6_control_ack WHERE operation_id=NEW.operation_id)
  OR NOT EXISTS(SELECT 1 FROM community_e6_control_outbox o JOIN community_user_controls c ON c.user_id=o.user_id
  JOIN community_e6_control_progress p ON p.operation_id=o.operation_id
  WHERE o.operation_id=NEW.operation_id AND o.generation=NEW.generation AND c.generation=NEW.generation AND c.denied=1 AND c.sync_state='pending'
    AND p.sync_state='sync_pending' AND NEW.confirmed_at_ms>=p.updated_at_ms
    AND (NEW.outcome='rejected' OR (NEW.observed_role=o.requested_role AND NEW.observed_status=o.requested_status AND NEW.iam_revision=o.expected_iam_revision+1)))
BEGIN SELECT RAISE(ABORT,'stale control acknowledgement'); END;
CREATE TRIGGER community_e6_ack_no_delete BEFORE DELETE ON community_e6_control_ack BEGIN SELECT RAISE(ABORT,'immutable e6 ack'); END;
CREATE TRIGGER community_e6_ack_no_update BEFORE UPDATE ON community_e6_control_ack BEGIN SELECT RAISE(ABORT,'immutable e6 ack'); END;
CREATE TRIGGER community_e6_lease_insert_guard BEFORE INSERT ON community_e6_reconcile_leases
WHEN EXISTS(SELECT 1 FROM community_e6_reconcile_leases WHERE operation_id=NEW.operation_id AND expires_at_ms>NEW.updated_at_ms)
  OR NOT EXISTS(SELECT 1 FROM community_e6_control_progress WHERE operation_id=NEW.operation_id AND sync_state='sync_pending')
BEGIN SELECT RAISE(ABORT,'control lease unavailable'); END;
CREATE TRIGGER community_e6_lease_update_guard BEFORE UPDATE ON community_e6_reconcile_leases
WHEN NEW.operation_id IS NOT OLD.operation_id OR NEW.token=OLD.token OR NEW.updated_at_ms<OLD.expires_at_ms
  OR NOT EXISTS(SELECT 1 FROM community_e6_control_progress WHERE operation_id=NEW.operation_id AND sync_state='sync_pending')
BEGIN SELECT RAISE(ABORT,'control lease unavailable'); END;
CREATE TRIGGER community_e6_nonce_no_replace BEFORE INSERT ON community_e6_reconcile_nonces
WHEN EXISTS(SELECT 1 FROM community_e6_reconcile_nonces WHERE nonce=NEW.nonce)
BEGIN SELECT RAISE(ABORT,'reconcile nonce replay'); END;
CREATE TRIGGER community_e6_nonce_no_update BEFORE UPDATE ON community_e6_reconcile_nonces
BEGIN SELECT RAISE(ABORT,'immutable reconcile nonce'); END;
CREATE TRIGGER community_e6_outbox_insert_guard BEFORE INSERT ON community_e6_control_outbox
WHEN EXISTS(SELECT 1 FROM community_e6_control_outbox WHERE operation_id=NEW.operation_id OR (user_id=NEW.user_id AND generation=NEW.generation))
  OR NOT EXISTS(SELECT 1 FROM community_admin_operations o JOIN community_control_versions c ON c.user_id=o.target_id
  WHERE o.operation_id=NEW.operation_id AND o.target_kind='user' AND o.target_id=NEW.user_id
    AND o.action=CASE NEW.kind WHEN 'ban' THEN 'users:ban' WHEN 'unban' THEN 'users:unban' ELSE 'grants:manage' END
    AND c.revision=NEW.user_control_revision AND c.generation=NEW.generation AND c.denied=1 AND c.sync_state='pending')
BEGIN SELECT RAISE(ABORT,'deny first control required'); END;
CREATE TRIGGER community_e6_outbox_no_delete BEFORE DELETE ON community_e6_control_outbox BEGIN SELECT RAISE(ABORT,'immutable e6 outbox'); END;
CREATE TRIGGER community_e6_outbox_no_update BEFORE UPDATE ON community_e6_control_outbox BEGIN SELECT RAISE(ABORT,'immutable e6 outbox'); END;
CREATE TRIGGER community_e6_progress_insert_guard BEFORE INSERT ON community_e6_control_progress
WHEN EXISTS(SELECT 1 FROM community_e6_control_progress WHERE operation_id=NEW.operation_id)
  OR NEW.sync_state<>'sync_pending' OR NOT EXISTS(SELECT 1 FROM community_e6_control_outbox o JOIN community_admin_operations a ON a.operation_id=o.operation_id
  WHERE o.operation_id=NEW.operation_id AND a.accepted_at_ms=NEW.updated_at_ms)
BEGIN SELECT RAISE(ABORT,'invalid control progress'); END;
CREATE TRIGGER community_e6_progress_no_delete BEFORE DELETE ON community_e6_control_progress BEGIN SELECT RAISE(ABORT,'control progress required'); END;
CREATE TRIGGER community_e6_progress_update_guard BEFORE UPDATE ON community_e6_control_progress
WHEN NEW.operation_id IS NOT OLD.operation_id OR OLD.sync_state<>'sync_pending' OR NEW.updated_at_ms<OLD.updated_at_ms
  OR NOT EXISTS(SELECT 1 FROM community_e6_control_ack a WHERE a.operation_id=NEW.operation_id AND a.confirmed_at_ms=NEW.updated_at_ms
    AND NEW.sync_state=CASE a.outcome WHEN 'applied' THEN 'completed' ELSE 'sync_failed' END)
BEGIN SELECT RAISE(ABORT,'invalid control progress'); END;
CREATE TRIGGER community_grant_delete_epoch AFTER DELETE ON community_capability_grants
BEGIN UPDATE community_authz_epoch SET revision=revision+1 WHERE singleton=1; END;
CREATE TRIGGER community_grant_identity_guard BEFORE UPDATE ON community_capability_grants
WHEN NEW.user_id IS NOT OLD.user_id OR NEW.capability IS NOT OLD.capability
  OR (NEW.global_scope=1 AND EXISTS(SELECT 1 FROM community_grant_scopes WHERE user_id=OLD.user_id AND capability=OLD.capability))
BEGIN SELECT RAISE(ABORT,'illegal grant mutation'); END;
CREATE TRIGGER community_grant_insert_epoch AFTER INSERT ON community_capability_grants
BEGIN UPDATE community_authz_epoch SET revision=revision+1 WHERE singleton=1; END;
CREATE TRIGGER community_grant_insert_identity_guard BEFORE INSERT ON community_capability_grants
WHEN EXISTS(SELECT 1 FROM community_capability_grants WHERE user_id=NEW.user_id AND capability=NEW.capability)
BEGIN SELECT RAISE(ABORT,'replace grant through diff'); END;
CREATE TRIGGER community_grant_scopes_no_update BEFORE UPDATE ON community_grant_scopes
BEGIN SELECT RAISE(ABORT,'replace grant scope'); END;
CREATE TRIGGER community_grant_scopes_site_mirror_delete AFTER DELETE ON community_grant_scopes
WHEN EXISTS(SELECT 1 FROM site_grant_scopes s
  WHERE s.site_key='hengshan-park' AND s.user_id=OLD.user_id AND s.capability=OLD.capability AND s.resource_id=OLD.performance_id)
BEGIN
  DELETE FROM site_grant_scopes WHERE site_key='hengshan-park' AND user_id=OLD.user_id
    AND capability=OLD.capability AND resource_id=OLD.performance_id;
END;
CREATE TRIGGER community_grant_scopes_site_mirror_insert AFTER INSERT ON community_grant_scopes
WHEN NOT EXISTS(SELECT 1 FROM site_grant_scopes s
  WHERE s.site_key='hengshan-park' AND s.user_id=NEW.user_id AND s.capability=NEW.capability AND s.resource_id=NEW.performance_id)
BEGIN
  INSERT OR IGNORE INTO site_grant_scopes(site_key,user_id,capability,resource_id)
  VALUES('hengshan-park',NEW.user_id,NEW.capability,NEW.performance_id);
END;
CREATE TRIGGER community_grant_update_epoch AFTER UPDATE ON community_capability_grants
BEGIN UPDATE community_authz_epoch SET revision=revision+1 WHERE singleton=1; END;
CREATE TRIGGER community_last_admin_deny BEFORE UPDATE ON community_user_controls
WHEN (NEW.denied=1 OR NEW.sync_state<>'completed' OR NEW.generation<>OLD.generation)
  AND EXISTS(SELECT 1 FROM community_effective_admins WHERE user_id=OLD.user_id)
  AND NOT EXISTS(SELECT 1 FROM community_effective_admins WHERE user_id<>OLD.user_id)
BEGIN SELECT RAISE(ABORT,'last effective admin'); END;
CREATE TRIGGER community_last_admin_grant_delete BEFORE DELETE ON community_capability_grants
WHEN OLD.capability='grants:manage' AND EXISTS(SELECT 1 FROM community_effective_admins WHERE user_id=OLD.user_id)
  AND NOT EXISTS(SELECT 1 FROM community_effective_admins WHERE user_id<>OLD.user_id)
BEGIN SELECT RAISE(ABORT,'last effective admin'); END;
CREATE TRIGGER community_last_admin_grant_update BEFORE UPDATE ON community_capability_grants
WHEN OLD.capability='grants:manage' AND NEW.global_scope<>1 AND EXISTS(SELECT 1 FROM community_effective_admins WHERE user_id=OLD.user_id)
  AND NOT EXISTS(SELECT 1 FROM community_effective_admins WHERE user_id<>OLD.user_id)
BEGIN SELECT RAISE(ABORT,'last effective admin'); END;
CREATE TRIGGER community_outbox_insert_guard BEFORE INSERT ON community_control_outbox
WHEN EXISTS(SELECT 1 FROM community_control_outbox WHERE command_id=NEW.command_id OR (user_id=NEW.user_id AND generation=NEW.generation))
  OR NOT EXISTS(SELECT 1 FROM community_user_controls WHERE user_id=NEW.user_id AND generation=NEW.generation AND denied=1 AND sync_state='pending')
BEGIN SELECT RAISE(ABORT,'deny first control required'); END;
CREATE TRIGGER community_outbox_no_delete BEFORE DELETE ON community_control_outbox
BEGIN SELECT RAISE(ABORT,'immutable control outbox'); END;
CREATE TRIGGER community_outbox_no_update BEFORE UPDATE ON community_control_outbox
BEGIN SELECT RAISE(ABORT,'immutable control outbox'); END;
CREATE TRIGGER community_post_edit_legacy_binding_key_guard BEFORE INSERT ON community_step_up_bindings
WHEN 0
BEGIN SELECT RAISE(ABORT,'contract upgrade required'); END;
CREATE TRIGGER community_post_edit_legacy_registry_key_guard BEFORE INSERT ON community_admin_key_registry
WHEN 0
BEGIN SELECT RAISE(ABORT,'contract upgrade required'); END;
CREATE TRIGGER community_scope_delete_epoch AFTER DELETE ON site_grant_scopes
BEGIN UPDATE community_authz_epoch SET revision=revision+1 WHERE singleton=1; END;
CREATE TRIGGER community_scope_insert_epoch AFTER INSERT ON site_grant_scopes
BEGIN UPDATE community_authz_epoch SET revision=revision+1 WHERE singleton=1; END;
CREATE TRIGGER community_scope_insert_guard BEFORE INSERT ON site_grant_scopes
WHEN NEW.site_key NOT IN ('hengshan-park')
  OR NEW.capability NOT IN ('content:review','content:flag','content:hide','performance:manage')
  OR NOT EXISTS(SELECT 1 FROM community_capability_grants
    WHERE user_id=NEW.user_id AND capability=NEW.capability AND global_scope=0)
BEGIN SELECT RAISE(ABORT,'illegal grant scope'); END;
CREATE TRIGGER community_scope_no_update BEFORE UPDATE ON site_grant_scopes
BEGIN SELECT RAISE(ABORT,'replace grant scope'); END;
CREATE TRIGGER community_step_up_binding_current_guard BEFORE INSERT ON community_step_up_bindings
BEGIN
  SELECT CASE WHEN EXISTS(SELECT 1 FROM community_user_controls WHERE user_id=NEW.actor_id AND (denied=1 OR sync_state<>'completed'))
    THEN RAISE(ABORT,'step-up actor denied') END;
  SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM community_authz_epoch WHERE singleton=1 AND revision=NEW.authz_revision)
    THEN RAISE(ABORT,'step-up authorization changed') END;
END;
CREATE TRIGGER community_step_up_binding_no_delete BEFORE DELETE ON community_step_up_bindings
BEGIN SELECT RAISE(ABORT,'immutable step-up binding'); END;
CREATE TRIGGER community_step_up_binding_no_update BEFORE UPDATE ON community_step_up_bindings
BEGIN SELECT RAISE(ABORT,'immutable step-up binding'); END;
CREATE TRIGGER community_step_up_consumption_current_guard BEFORE INSERT ON community_step_up_consumptions
BEGIN
  SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM community_step_up_bindings b JOIN community_authz_epoch e
    ON e.singleton=1 AND e.revision=b.authz_revision WHERE b.reference=NEW.reference AND b.expires_at_ms>=NEW.proof_expires_at_ms
    AND NEW.verified_at_ms>=b.issued_at_ms AND NOT EXISTS(SELECT 1 FROM community_user_controls c
      WHERE c.user_id=b.actor_id AND (c.denied=1 OR c.sync_state<>'completed')))
    THEN RAISE(ABORT,'step-up consumption authorization changed') END;
END;
CREATE TRIGGER community_step_up_consumption_no_delete BEFORE DELETE ON community_step_up_consumptions
BEGIN SELECT RAISE(ABORT,'immutable step-up consumption'); END;
CREATE TRIGGER community_step_up_consumption_no_update BEFORE UPDATE ON community_step_up_consumptions
BEGIN SELECT RAISE(ABORT,'immutable step-up consumption'); END;
CREATE TRIGGER identity_account_step_up_no_delete BEFORE DELETE ON identity_account_step_up_consumptions
BEGIN SELECT RAISE(ABORT,'immutable account step-up consumption'); END;
CREATE TRIGGER identity_account_step_up_no_update BEFORE UPDATE ON identity_account_step_up_consumptions
BEGIN SELECT RAISE(ABORT,'immutable account step-up consumption'); END;
CREATE TRIGGER identity_control_receipt_no_delete BEFORE DELETE ON identity_control_receipts
BEGIN SELECT RAISE(ABORT, 'immutable identity control receipt'); END;
CREATE TRIGGER identity_control_receipt_no_update BEFORE UPDATE ON identity_control_receipts
BEGIN SELECT RAISE(ABORT, 'immutable identity control receipt'); END;
CREATE TRIGGER identity_step_up_immutable BEFORE UPDATE ON identity_step_up_challenges
WHEN NEW.reference_hash IS NOT OLD.reference_hash OR NEW.user_id IS NOT OLD.user_id
  OR NEW.session_public_id IS NOT OLD.session_public_id OR NEW.original_key IS NOT OLD.original_key
  OR NEW.binding_json IS NOT OLD.binding_json OR NEW.credential_digest IS NOT OLD.credential_digest
  OR NEW.issued_at IS NOT OLD.issued_at OR NEW.expires_at IS NOT OLD.expires_at
BEGIN SELECT RAISE(ABORT, 'immutable_step_up'); END;
CREATE TRIGGER identity_step_up_no_delete BEFORE DELETE ON identity_step_up_challenges
BEGIN SELECT RAISE(ABORT, 'immutable_step_up'); END;
CREATE TRIGGER identity_step_up_verify_cas BEFORE UPDATE OF verified_at ON identity_step_up_challenges
WHEN OLD.verified_at IS NOT NULL OR NEW.verified_at IS NULL
BEGIN SELECT RAISE(ABORT, 'step_up_cas'); END;
CREATE TRIGGER passport_bili_auth_challenge_revoke AFTER UPDATE OF revision, active_mode ON passport_bili_auth_config
WHEN NEW.revision <> OLD.revision OR NEW.active_mode <> OLD.active_mode
BEGIN
  UPDATE passport_bili_auth_challenges SET status = 'revoked' WHERE status = 'pending';
  DELETE FROM verification WHERE identifier LIKE 'oauth-pending-%'
    AND CASE WHEN json_valid(value) THEN json_extract(value, '$.providerId') END = 'bilibili';
  DELETE FROM verification WHERE identifier LIKE 'passkey-2fa-%'
    AND CASE WHEN json_valid(value) THEN json_type(value, '$.bili') END = 'object';
END;
CREATE TRIGGER passport_bili_auth_enterprise_guard BEFORE UPDATE ON identity_provider_config
WHEN NEW.provider = 'bilibili' AND (
    NEW.enabled <> (SELECT CASE WHEN active_mode = 'enterprise_api' THEN 1 ELSE 0 END FROM passport_bili_auth_config WHERE singleton = 1)
    OR (NEW.enabled = 1 AND (NEW.client_id IS NULL OR NEW.client_id = '' OR NEW.client_secret IS NULL OR trim(NEW.client_secret) = '')))
BEGIN SELECT RAISE(ABORT, 'passport_bili_provider_mode_conflict'); END;
CREATE TRIGGER passport_bili_auth_mode_guard BEFORE UPDATE ON passport_bili_auth_config
WHEN (NEW.active_mode = 'bili_auth' AND (
    NEW.bot_cookie_enc = '' OR (NEW.dm_enabled = 0 AND NEW.danmaku_enabled = 0)
    OR (NEW.dm_enabled = 1 AND NEW.bot_uid = '')
    OR (NEW.danmaku_enabled = 1 AND NEW.real_room_id = '')
    OR (NEW.default_method = 'dm' AND NEW.dm_enabled = 0)
    OR (NEW.default_method = 'danmaku' AND NEW.danmaku_enabled = 0)))
  OR (NEW.active_mode = 'enterprise_api' AND NOT EXISTS (
    SELECT 1 FROM identity_provider_config WHERE provider = 'bilibili'
      AND client_id IS NOT NULL AND client_id <> '' AND client_secret IS NOT NULL AND trim(client_secret) <> ''))
BEGIN SELECT RAISE(ABORT, 'passport_bili_provider_not_ready'); END;
CREATE TRIGGER passport_bili_auth_mode_sync AFTER UPDATE OF active_mode ON passport_bili_auth_config
WHEN NEW.active_mode <> OLD.active_mode
BEGIN
  UPDATE identity_provider_config SET enabled = CASE WHEN NEW.active_mode = 'enterprise_api' THEN 1 ELSE 0 END
    WHERE provider = 'bilibili';
END;
CREATE TRIGGER site_grant_scopes_legacy_mirror_delete AFTER DELETE ON site_grant_scopes
WHEN EXISTS(SELECT 1 FROM community_grant_scopes s
  WHERE s.user_id=OLD.user_id AND s.capability=OLD.capability AND s.performance_id=OLD.resource_id)
BEGIN
  DELETE FROM community_grant_scopes WHERE user_id=OLD.user_id
    AND capability=OLD.capability AND performance_id=OLD.resource_id;
END;
CREATE TRIGGER site_grant_scopes_legacy_mirror_insert AFTER INSERT ON site_grant_scopes
WHEN NOT EXISTS(SELECT 1 FROM community_grant_scopes s
  WHERE s.user_id=NEW.user_id AND s.capability=NEW.capability AND s.performance_id=NEW.resource_id)
BEGIN
  INSERT OR IGNORE INTO community_grant_scopes(user_id,capability,performance_id)
  VALUES(NEW.user_id,NEW.capability,NEW.resource_id);
END;
CREATE TRIGGER site_membership_delete_epoch AFTER DELETE ON site_membership
BEGIN UPDATE community_authz_epoch SET revision=revision+1 WHERE singleton=1; END;
CREATE TRIGGER site_membership_insert_epoch AFTER INSERT ON site_membership
BEGIN UPDATE community_authz_epoch SET revision=revision+1 WHERE singleton=1; END;
CREATE TRIGGER site_membership_update_epoch AFTER UPDATE ON site_membership
BEGIN UPDATE community_authz_epoch SET revision=revision+1 WHERE singleton=1; END;
CREATE TRIGGER site_status_update_epoch AFTER UPDATE OF status ON sites
BEGIN UPDATE community_authz_epoch SET revision=revision+1 WHERE singleton=1; END;
CREATE TRIGGER trg_identity_admin_audit_no_delete BEFORE DELETE ON identity_admin_audit
BEGIN SELECT RAISE(ABORT,'identity_admin_audit is immutable'); END;
CREATE TRIGGER trg_identity_admin_audit_no_update BEFORE UPDATE ON identity_admin_audit
BEGIN SELECT RAISE(ABORT,'identity_admin_audit is immutable'); END;
