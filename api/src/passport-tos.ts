import { createHmac } from 'node:crypto';
import type { Hono } from 'hono';
import { COMMUNITY_CONTRACT_VERSION } from '@lwcc/contracts/v2';
import { fail } from '@lwcc/edge-core/errors';
import { readJson } from '@lwcc/edge-core/validation';
import { isHttpsLink } from '../../shared/inline-markdown.ts';
import { authorizePassportSettings } from './authz.ts';
import { rateLimitClientIp } from './identity-rate-limit.ts';
import type { AppDependencies } from './ports.ts';

export interface PassportTos {
  title: string;
  url: string;
  version: string;
}

interface TosPolicyRow {
  enabled: number;
  title: string;
  url: string;
  version: string;
  updated_at: string;
  updated_by: string | null;
}

async function readPolicyRow(db: D1Database): Promise<TosPolicyRow | null> {
  return db.prepare('SELECT enabled, title, url, version, updated_at, updated_by FROM passport_tos_policy WHERE singleton = 1')
    .first<TosPolicyRow>();
}

function adminPolicy(row: TosPolicyRow) {
  return { enabled: row.enabled === 1, title: row.title, url: row.url, version: row.version,
    updatedAt: row.updated_at, updatedBy: row.updated_by };
}

export async function readPassportTosPolicy(db: D1Database) {
  const row = await readPolicyRow(db);
  if (!row) fail('service_unavailable');
  return adminPolicy(row);
}

export async function readActivePassportTos(db: D1Database): Promise<PassportTos | null> {
  const row = await readPolicyRow(db);
  if (row?.enabled !== 1 || !row.title.trim() || !isHttpsLink(row.url)) return null;
  return { title: row.title.trim(), url: row.url, version: row.version };
}

export const TOS_CONSENT_REQUIRED = {
  code: 'tos_consent_required', message: 'Accept the current terms of service to create an account.',
} as const;

export interface PassportTosAcceptance {
  tos: PassportTos;
  acceptedAt: string;
  ipHash: string;
}

export function passportTosAcceptance(tos: PassportTos, request: Request | undefined, secret: string, now: number): PassportTosAcceptance {
  const ip = request ? rateLimitClientIp(request) : '';
  const ipHash = ip ? createHmac('sha256', secret).update(`passport-tos-ip:${ip}`).digest('hex') : '';
  return { tos, acceptedAt: new Date(now).toISOString(), ipHash };
}

export function recordUserTosConsentStatement(db: D1Database, input: PassportTosAcceptance & {
  userId: string;
  channel: 'email_register' | 'oauth_create' | 'bili_auth_create';
}): D1PreparedStatement {
  const { userId, tos, channel, acceptedAt, ipHash } = input;
  // The OAuth batch's earlier statements can be a no-op if another request
  // already consumed the challenge. Only a created user can have a receipt.
  return db.prepare(`INSERT INTO user_tos_consents (id, user_id, tos_title, tos_url, tos_version, channel, accepted_at, ip_hash)
    SELECT ?, ?, ?, ?, ?, ?, ?, ? FROM user WHERE id = ?`)
    .bind(crypto.randomUUID(), userId, tos.title, tos.url, tos.version, channel, acceptedAt, ipHash, userId);
}

function parsePolicy(input: unknown) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) fail('validation_failed');
  const fields = input as Record<string, unknown>;
  if (typeof fields.enabled !== 'boolean' || Object.keys(fields).some(key => !['enabled', 'title', 'url', 'version'].includes(key))) {
    fail('validation_failed');
  }
  const field = (key: string, max: number) => {
    const value = fields[key] ?? '';
    if (typeof value !== 'string' || [...value.trim()].length > max) fail('validation_failed');
    return value.trim();
  };
  const title = field('title', 120);
  const url = field('url', 512);
  const version = field('version', 120);
  if (fields.enabled && (!title || !isHttpsLink(url))) fail('validation_failed', 'An enabled policy needs a title and a valid HTTPS URL.');
  return { enabled: fields.enabled, title, url, version: version || (fields.enabled ? crypto.randomUUID() : '') };
}

const PATH = '/api/admin/passport/tos';
const HEADERS = { 'Cache-Control': 'no-store', 'X-LWCC-Contract-Version': COMMUNITY_CONTRACT_VERSION };

export function mountAdminPassportTosRoutes<E extends { Variables: { requestId: string } }>(app: Hono<E>, deps: AppDependencies): void {
  app.get(PATH, async c => {
    const { db } = await authorizePassportSettings(deps, c.req.raw, false);
    return c.json(await readPassportTosPolicy(db), 200, HEADERS);
  });
  app.put(PATH, async c => {
    const { db, actorId } = await authorizePassportSettings(deps, c.req.raw, true);
    const policy = parsePolicy(await readJson(c.req.raw));
    const now = (deps.now ?? Date.now)();
    const updatedAt = new Date(now).toISOString();
    await db.batch([
      db.prepare(`INSERT INTO passport_tos_policy (singleton, enabled, title, url, version, updated_at, updated_by)
        VALUES (1, ?, ?, ?, ?, ?, ?) ON CONFLICT(singleton) DO UPDATE SET enabled = excluded.enabled,
        title = excluded.title, url = excluded.url, version = excluded.version, updated_at = excluded.updated_at, updated_by = excluded.updated_by`)
        .bind(Number(policy.enabled), policy.title, policy.url, policy.version, updatedAt, actorId),
      db.prepare(`INSERT INTO identity_admin_audit
        (audit_id, actor_id, actor_role, action, target_kind, target_id, reason, metadata_json, created_at)
        VALUES (?, ?, 'admin', 'identity:system:update', 'identity_system', 'passport_tos', 'Passport ToS policy update', ?, ?)`)
        .bind(crypto.randomUUID(), actorId, JSON.stringify({ resource: 'passport_tos', ...policy }), now),
    ]);
    return c.json({ ...policy, updatedAt, updatedBy: actorId }, 200, HEADERS);
  });
}
