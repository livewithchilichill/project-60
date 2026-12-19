import type { Hono } from 'hono';
import { COMMUNITY_CONTRACT_VERSION, ROLE_CAPABILITY_CEILINGS } from '@lwcc/contracts/v2';
import type { AdminGrant, Role } from '@lwcc/contracts/v2';
import { decodeAdminUserQueryParameters } from '@lwcc/contracts/admin-control-v2';
import { IDENTITY_PROVIDER_IDS } from '@lwcc/contracts/identity-v2';
import { fail } from '@lwcc/edge-core/errors';
import { identifier, readJson, validateIdempotencyKey } from '@lwcc/edge-core/validation';
import { adminAuthorization, authenticate, authenticateWrite, requireCapability, requireIdentitySystemAuthority, requireOrigin, requireRole } from './authz.ts';
import type { AppDependencies } from './ports.ts';
import { parseRevokeSessionsCommand, revokeSessionsIntent } from './session-revocation-intent.ts';
import { resolveStepUpAuthorization, stepUpConsumptionStatement } from './step-up.ts';
import { sessionPublicIdFor } from './identity-runtime.ts';

const PATH = '/api/admin/passport/users';
const headers = { 'Cache-Control': 'no-store', 'X-LWCC-Contract-Version': COMMUNITY_CONTRACT_VERSION };
const columns = `u.id, COALESCE(u.displayUsername, u.username) AS username, u.name AS displayName,
  u.email, u.emailVerified, u.role, u.status, u.createdAt, u.updatedAt, u.auth_revision AS iamRevision,
  COALESCE(r.revision, 0) AS userControlRevision,
  CASE WHEN c.denied = 1 OR u.status = 'suspended' THEN 'denied' ELSE 'active' END AS effectiveAccess,
  COALESCE(p.sync_state, CASE c.sync_state WHEN 'pending' THEN 'sync_pending' ELSE c.sync_state END, 'none') AS syncState,
  (SELECT COUNT(*) FROM passkey k WHERE k.userId = u.id) AS passkeyCount,
  COALESCE(s.passkey_single_factor, 0) AS passkeySingleFactor, COALESCE(s.totp_enabled, 0) AS totpEnabled,
  (SELECT json_group_array(DISTINCT a.providerId) FROM account a WHERE a.userId = u.id AND a.providerId <> 'credential') AS linkedProviders`;
const joins = `LEFT JOIN user_security_preferences s ON s.user_id = u.id
  LEFT JOIN community_user_controls c ON c.user_id = u.id
  LEFT JOIN community_user_control_revisions r ON r.user_id = u.id
  LEFT JOIN community_e6_control_outbox o ON o.user_id = u.id AND o.generation = c.generation
  LEFT JOIN community_e6_control_progress p ON p.operation_id = o.operation_id`;

interface UserRow {
  id: string; username: string | null; displayName: string; email: string; emailVerified: number;
  role: Role; status: 'active' | 'suspended'; createdAt: string; updatedAt: string;
  effectiveAccess: 'active' | 'denied'; syncState: string; passkeyCount: number;
  passkeySingleFactor: number; totpEnabled: number; linkedProviders: string;
  iamRevision: number; userControlRevision: number;
}

function userItem(row: UserRow) {
  const { iamRevision: _iam, userControlRevision: _control, ...item } = row;
  const linked: string[] = JSON.parse(row.linkedProviders);
  return { ...item, displayName: [...row.displayName.normalize('NFC')].slice(0, 64).join(''),
    emailVerified: row.emailVerified === 1, passkeySingleFactor: row.passkeySingleFactor === 1,
    totpEnabled: row.totpEnabled === 1, linkedProviders: IDENTITY_PROVIDER_IDS.filter(id => linked.includes(id)) };
}

async function authorize(deps: AppDependencies, request: Request, access: 'read' | 'write' | 'audit' = 'read') {
  const write = access === 'write';
  const site = request.headers.get('Sec-Fetch-Site');
  if (site !== null && site !== 'same-origin' && site !== 'none') fail('forbidden');
  if (!write && request.headers.has('Origin')) requireOrigin(deps.adminOrigin ? [deps.adminOrigin] : undefined, request.headers.get('Origin'));
  if (request.headers.get('X-LWCC-Contract-Version') !== COMMUNITY_CONTRACT_VERSION) fail('contract_mismatch');
  const principal = write ? await authenticateWrite(deps, request, 'admin') : await authenticate(deps, request);
  requireRole(principal, ['admin']);
  const snapshot = await adminAuthorization(deps, request, principal);
  if (write) {
    requireIdentitySystemAuthority(principal, snapshot);
    if (requireCapability(snapshot, 'grants:manage') !== null || requireCapability(snapshot, 'moderation:configure') !== null) fail('forbidden');
  } else if (access === 'audit') {
    if (requireCapability(snapshot, 'audit:read') !== null) fail('forbidden');
  } else if (!snapshot.grants.some(grant => grant.performanceIds === null
    && (grant.capability === 'users:suspend' || grant.capability === 'grants:manage'))) fail('forbidden');
  if (!deps.db) fail('service_unavailable');
  return { db: deps.db, principal, snapshot };
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function mountAdminPassportUsersRoutes(app: Hono<any>, deps: AppDependencies): void {
  app.get('/api/admin/passport/audit', async c => {
    const { db } = await authorize(deps, c.req.raw, 'audit');
    if (new URL(c.req.url).searchParams.size) fail('validation_failed');
    const rows = await db.withSession('first-primary').prepare(`SELECT audit_id AS id, actor_id AS actorId,
      target_id AS targetId, created_at AS createdAt,
      CASE
        WHEN json_extract(metadata_json, '$.operation') = 'revoke-sessions' THEN 'revoke-sessions'
        WHEN json_extract(metadata_json, '$.passkeyReset') = 1 THEN 'reset-passkeys'
        WHEN json_extract(metadata_json, '$.resource') = 'passport_gallery' THEN 'gallery-' || json_extract(metadata_json, '$.operation')
        WHEN target_id = 'email-policy' THEN 'email-policy'
        WHEN target_kind = 'identity_provider' THEN 'provider'
        ELSE 'security'
      END AS operation,
      CASE WHEN json_extract(metadata_json, '$.operation') = 'revoke-sessions'
        OR json_extract(metadata_json, '$.passkeyReset') = 1 OR target_id = 'email-policy'
        THEN reason ELSE NULL END AS reason
      FROM identity_admin_audit WHERE action = 'identity:system:update'
      ORDER BY created_at DESC, audit_id DESC LIMIT 50`).all();
    await authorize(deps, c.req.raw, 'audit');
    return c.json({ items: rows.results }, 200, headers);
  });
  app.get(PATH, async c => {
    const { db } = await authorize(deps, c.req.raw);
    const query = decodeAdminUserQueryParameters(new URL(c.req.url).searchParams);
    if (!query) fail('validation_failed');
    const conditions: string[] = [];
    const values: string[] = [];
    if (query.role) { conditions.push('u.role = ?'); values.push(query.role); }
    if (query.status) { conditions.push('u.status = ?'); values.push(query.status); }
    if (query.q) {
      const q = query.q.toLowerCase();
      const username = q.replace(/^@/, '');
      conditions.push(`(instr(lower(u.name), ?) > 0 OR instr(lower(u.email), ?) > 0 OR instr(lower(u.id), ?) > 0
        OR (? <> '' AND (instr(lower(u.username), ?) > 0 OR instr(lower(u.displayUsername), ?) > 0)))`);
      values.push(q, q, q, username, username, username);
    }
    const where = conditions.length ? `WHERE ${conditions.join(' AND ')}` : '';
    const direction = query.order === 'asc' ? 'ASC' : 'DESC';
    const order = query.sort === 'id' ? `u.id ${direction}` : `u.createdAt ${direction}, u.id ${direction}`;
    const primary = db.withSession('first-primary');
    const [count, rows] = await primary.batch<UserRow & { total: number }>([
      primary.prepare(`SELECT COUNT(*) AS total FROM user u ${where}`).bind(...values),
      primary.prepare(`SELECT ${columns} FROM user u ${joins} ${where} ORDER BY ${order} LIMIT ? OFFSET ?`)
        .bind(...values, query.pageSize, (query.page - 1) * query.pageSize),
    ]);
    await authorize(deps, c.req.raw);
    return c.json({ data: rows.results.map(userItem), total: count.results[0]!.total }, 200, headers);
  });

  app.get(`${PATH}/:id`, async c => {
    const { db } = await authorize(deps, c.req.raw);
    const id = identifier(c.req.param('id'));
    const primary = db.withSession('first-primary');
    const row = await primary.prepare(`SELECT ${columns}, e.revision AS authzRevision,
      (SELECT json_group_array(json_object('capability', g.capability, 'performanceIds',
        CASE g.global_scope WHEN 1 THEN NULL ELSE json((SELECT json_group_array(resource_id)
          FROM (SELECT resource_id FROM site_grant_scopes WHERE site_key = 'hengshan-park' AND user_id = g.user_id AND capability = g.capability ORDER BY resource_id))) END))
        FROM community_capability_grants g WHERE g.user_id = u.id) AS grants
      FROM user u ${joins} JOIN community_authz_epoch e ON e.singleton = 1 WHERE u.id = ?`)
      .bind(id).first<UserRow & { authzRevision: number; grants: string }>();
    await authorize(deps, c.req.raw);
    if (!row) fail('not_found');
    const { authzRevision, grants: rawGrants, ...user } = row;
    const grants: AdminGrant[] = JSON.parse(rawGrants);
    const effectiveCapabilities = user.effectiveAccess === 'active'
      ? grants.filter(grant => ROLE_CAPABILITY_CEILINGS[user.role].includes(grant.capability)
        && (grant.performanceIds === null || grant.performanceIds.length > 0)).map(grant => grant.capability) : [];
    return c.json({ ...userItem(user), grants, effectiveCapabilities, authzRevision,
      iamRevision: user.iamRevision, userControlRevision: user.userControlRevision }, 200, headers);
  });

  app.post(`${PATH}/:id/revoke-sessions`, async c => {
    const { db } = await authorize(deps, c.req.raw, 'write');
    const id = identifier(c.req.param('id'));
    const command = parseRevokeSessionsCommand(await readJson(c.req.raw));
    if (!command || id !== command.userId) fail('validation_failed');
    const key = validateIdempotencyKey(c.req.header('Idempotency-Key') ?? null);
    const proof = await resolveStepUpAuthorization(deps, c.req.raw, revokeSessionsIntent(command), key);
    const { principal } = await authorize(deps, c.req.raw, 'write');
    const primary = db.withSession('first-primary');
    const target = await primary.prepare('SELECT auth_revision FROM user WHERE id = ?').bind(id).first<number>('auth_revision');
    if (target === null) fail('not_found');
    if (target !== command.expectedIamRevision) fail('conflict');
    const at = deps.now?.() ?? Date.now();
    const timestamp = new Date(at).toISOString();
    const sessions = await primary.prepare('SELECT id, token FROM session WHERE userId = ? AND expiresAt > ?')
      .bind(principal.userId, timestamp).all<{ id: string; token: string }>();
    const actorSession = sessions.results.find(session => sessionPublicIdFor(session.token) === principal.sessionPublicId);
    if (!actorSession) fail('identity_changed');
    const operationId = crypto.randomUUID();
    const consumption = stepUpConsumptionStatement(db, proof, operationId, at, {
      reference: c.req.header('X-LWCC-Step-Up-Reference')!, checkedAt: at, afterIdentityAudit: true,
    }, { combinedDatabase: deps.combinedDatabase === true, batchKeyGuardsSql: deps.batchKeyGuardsSql });
    try {
      const [updated, , deleted] = await db.batch([
        db.prepare(`UPDATE user SET auth_revision = auth_revision + 1, updatedAt = ?
          WHERE id = ? AND auth_revision = ? AND EXISTS (SELECT 1 FROM user actor JOIN session ss ON ss.userId = actor.id
            WHERE actor.id = ? AND actor.role = 'admin' AND actor.status = 'active' AND actor.auth_revision = ? AND ss.id = ? AND ss.expiresAt > ?)`)
          .bind(timestamp, id, target, principal.userId, principal.iamRevision, actorSession.id, timestamp),
        db.prepare(`INSERT INTO identity_admin_audit
          (audit_id, actor_id, actor_role, action, target_kind, target_id, reason, metadata_json, created_at)
          SELECT ?, ?, 'admin', 'identity:system:update', 'identity_system', ?, ?,
            json_object('operation', 'revoke-sessions', 'deletedCount', (SELECT COUNT(*) FROM session WHERE userId = ?)), ?
          WHERE changes() = 1`)
          .bind(operationId, principal.userId, id, command.reason, id, at),
        db.prepare('DELETE FROM session WHERE userId = ? AND EXISTS (SELECT 1 FROM identity_admin_audit WHERE audit_id = ?)').bind(id, operationId),
        consumption,
      ]);
      if (updated.meta.changes !== 1) fail('conflict');
      return c.json({ ok: true, userId: id, deletedCount: deleted.meta.changes, updatedAt: timestamp }, 200, headers);
    } catch (error) {
      if (/UNIQUE constraint failed: community_step_up_consumptions.reference|step-up consumption authorization changed/.test(String(error))) fail('conflict');
      throw error;
    }
  });
}
