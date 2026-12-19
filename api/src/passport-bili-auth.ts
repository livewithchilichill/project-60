import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import type { Context, Hono } from 'hono';
import { COMMUNITY_CONTRACT_VERSION } from '@lwcc/contracts/v2';
import { ApiFailure, errorResponse, fail } from '@lwcc/edge-core/errors';
import { readJson } from '@lwcc/edge-core/validation';
import { authorizePassportSettings } from './authz.ts';
import { emailGateFailureResponse, requirePassportOrigin } from './identity-email.ts';
import { enforceRateLimit, rateLimitClientIp } from './identity-rate-limit.ts';
import { IdentityFailure, type IdentityResolution, type IdentityRuntime } from './identity-runtime.ts';
import {
  BiliCollectorError, biliDisplayText, biliFaceUrl, createBiliCollector, parseBiliRoomInput,
  type BiliBotIdentity, type BiliProxy, type BiliRoomIdentity, type BiliVerificationMessage,
} from './passport-bili-collector.ts';
import {
  biliMethods, biliNumericId, embeddedBiliCredentialsReady, enterpriseBiliCredentialsReady, publicBiliConfig,
  readPassportBiliConfig, type BiliAuthMethod, type BiliAuthMode, type BiliChallengeRow, type PassportBiliConfig,
} from './passport-bili-config.ts';
import { decryptBiliCredential, encryptBiliCredential } from './passport-bili-crypto.ts';
import { validateNext } from './passport-page.ts';
import type { AppDependencies } from './ports.ts';

export type { BiliCollectorPort } from './passport-bili-collector.ts';
export { createBiliCollector } from './passport-bili-collector.ts';

const PUBLIC_PATH = '/api/auth/bili-auth';
const ADMIN_PATH = '/api/admin/passport/bili-auth';
const ID = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
const MODES: readonly BiliAuthMode[] = ['disabled', 'bili_auth', 'enterprise_api'];
const METHODS: readonly BiliAuthMethod[] = ['dm', 'danmaku'];
const STATUSES = ['pending', 'verified', 'expired', 'revoked', 'failed'] as const;
const ADMIN_HEADERS = { 'Cache-Control': 'no-store', 'X-LWCC-Contract-Version': COMMUNITY_CONTRACT_VERSION };
const CAS_GUARD = "SELECT json(CASE WHEN changes() = 1 THEN 'true' ELSE 'bili revision conflict' END)";

type Env = { Variables: { requestId: string } };
type Ctx = Context<Env>;
type JsonObject = Record<string, unknown>;

class BiliFailure extends Error {
  readonly code: string;
  readonly status: 400 | 401 | 403 | 404 | 409 | 410 | 429 | 503;
  readonly detailCode?: string;
  constructor(code: string, status: BiliFailure['status'], detailCode?: string) {
    super(code);
    this.code = code;
    this.status = status;
    if (detailCode) this.detailCode = detailCode;
  }
}

function rejection(code: string, status: BiliFailure['status']): never {
  throw new BiliFailure(code, status);
}

function collectorRejection(stage: 'probeBot' | 'resolveRoom', error: unknown): never {
  const detail = error instanceof BiliCollectorError ? error.detail : 'collector_error';
  console.error('bili_collector_failed', { stage, detail });
  throw new BiliFailure(stage === 'probeBot' ? 'bili_bot_probe_failed' : 'bili_room_resolve_failed', 503, detail);
}

function route(handler: (c: Ctx) => Promise<Response>) {
  return async (c: Ctx) => {
    try { return await handler(c); }
    catch (error) {
      if (error instanceof BiliFailure) {
        return c.json({ error: { code: error.code, ...(error.detailCode ? { detailCode: error.detailCode } : {}),
          message: error.code, requestId: c.get('requestId') } }, error.status,
          { 'Cache-Control': 'no-store' });
      }
      const gate = emailGateFailureResponse(c, error);
      if (gate) return gate;
      if (error instanceof IdentityFailure) {
        return c.json({ error: { code: error.code, detailCode: error.detailCode, message: error.detailCode,
          requestId: c.get('requestId') } }, 400);
      }
      // Never serialize/log collector exceptions, SQL bindings or credentials.
      return errorResponse(error instanceof ApiFailure ? error : new ApiFailure('service_unavailable'), c.get('requestId'));
    }
  };
}

async function bodyOf(c: Ctx, allowed: readonly string[]): Promise<JsonObject> {
  const value = await readJson(c.req.raw);
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).some(key => !allowed.includes(key))) fail('validation_failed');
  return value as JsonObject;
}

async function configOf(db: D1Database): Promise<PassportBiliConfig> {
  const config = await readPassportBiliConfig(db);
  if (!config) fail('service_unavailable');
  return config;
}

function normalizeProxyUrl(value: unknown, allowLocal = false): string | null {
  if (value === '') return '';
  if (typeof value !== 'string' || value.length > 2048 || /[\x00-\x20\x7f\\?#]/.test(value)) return null;
  const authority = /^https?:\/\/([^/]+)/i.exec(value)?.[1];
  if (!authority || authority.includes('@')) return null;
  let url: URL;
  try { url = new URL(value); } catch { return null; }
  const host = url.hostname.replace(/\.$/, '');
  if (url.protocol === 'http:') {
    return allowLocal && /^(?:127\.0\.0\.1|localhost)(?::\d+)?$/i.test(authority) ? url.origin + url.pathname : null;
  }
  if (url.protocol !== 'https:') return null;
  // Test the canonical hostname so alternate IP spellings get the same policy.
  if (host.startsWith('[')) {
    const [first, second] = host.slice(1, -1).split(':', 2).map(part => Number.parseInt(part || '0', 16));
    if (first < 0x2000 || first >= 0x4000 || first === 0x2002
      || (first === 0x2001 && (second < 0x200 || second === 0xdb8))
      || (first === 0x3fff && second < 0x1000)) return null;
  } else if (/^\d+(?:\.\d+){3}$/.test(host)) {
    const [a, b, c] = host.split('.').map(Number);
    if (a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b <= 127)
      || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31)
      || (a === 192 && (b === 168 || (b === 0 && (c === 0 || c === 2)) || (b === 88 && c === 99)))
      || (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100)))
      || (a === 203 && b === 0 && c === 113)) return null;
  } else if (!host.includes('.') || /(?:^|\.)(?:localhost|local|internal|localdomain|lan|home\.arpa)$/.test(host)) {
    return null;
  }
  return url.origin + url.pathname;
}

async function collectorProxy(config: PassportBiliConfig, secret: string | undefined, allowLocal?: boolean): Promise<BiliProxy | undefined> {
  if (!config.proxy_url) return undefined;
  const url = normalizeProxyUrl(config.proxy_url, allowLocal);
  if (!url) throw new BiliCollectorError('invalid_proxy_url');
  if (!config.proxy_secret_enc) return { url };
  try { return { url, secret: await decryptBiliCredential(secret ?? '', 'proxy-secret', config.proxy_secret_enc) }; }
  catch { rejection('bili_credentials_unavailable', 503); }
}

function requireEmbeddedMode(config: PassportBiliConfig): void {
  if (config.active_mode === 'enterprise_api') rejection('provider_mode_conflict', 409);
  if (config.active_mode !== 'bili_auth') rejection('provider_disabled', 403);
}

async function requireReady(config: PassportBiliConfig, secret: string): Promise<void> {
  requireEmbeddedMode(config);
  if (!await embeddedBiliCredentialsReady(config, secret)) rejection('bili_provider_not_ready', 503);
}

function passportRequest(c: Ctx, deps: AppDependencies, read = false): string {
  const origin = deps.passportOrigin ?? new URL(deps.identityRuntime!.internal.baseURL).origin;
  if (new URL(c.req.url).origin !== origin) fail('forbidden');
  requirePassportOrigin(deps, c.req.raw, read ? { sameOriginGet: true } : undefined);
  return origin;
}

const hash = (value: string) => createHash('sha256').update(value).digest('hex');
const ipHash = (secret: string, request: Request) => createHmac('sha256', secret)
  .update(`passport-bili-ip:${rateLimitClientIp(request)}`).digest('hex');

function cookieName(request: Request) {
  return new URL(request.url).protocol === 'https:' ? '__Host-lwcc_bili_challenge' : 'lwcc_bili_challenge';
}

function challengeCookie(request: Request, value: string, maxAge: number): string {
  const secure = new URL(request.url).protocol === 'https:' ? '; Secure' : '';
  return `${cookieName(request)}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure}`;
}

function readToken(request: Request): string | null {
  const name = `${cookieName(request)}=`;
  const values = (request.headers.get('Cookie') ?? '').split(';').map(part => part.trim())
    .filter(part => part.startsWith(name)).map(part => part.slice(name.length));
  return values.length === 1 && /^[A-Za-z0-9_-]{43}(?:\.[A-Za-z0-9_-]{43})?$/.test(values[0]) ? values[0] : null;
}

function sameHash(a: string, b: string): boolean {
  return a.length === b.length && timingSafeEqual(new TextEncoder().encode(a), new TextEncoder().encode(b));
}

// Bind the link authorization to the real engine session and its current
// sensitive-operation policy/security facts for the lifetime of the challenge.
async function linkActor(runtime: IdentityRuntime, request: Request) {
  const resolved = await runtime.resolve(request.headers.get('Cookie'));
  if (resolved.session === null) fail('unauthenticated');
  const { resolution, session } = resolved;
  const { db } = runtime.internal;
  const [policy, security, keys, credential] = await Promise.all([
    db.prepare("SELECT requirement, updated_at_ms FROM identity_email_policy WHERE action = 'identity.unlink'").first<{
      requirement: string; updated_at_ms: number;
    }>(),
    db.prepare('SELECT passkey_single_factor, totp_enabled, updated_at FROM user_security_preferences WHERE user_id = ?')
      .bind(resolution.userId).first(),
    db.prepare('SELECT credentialID FROM passkey WHERE userId = ? ORDER BY credentialID').bind(resolution.userId).all(),
    db.prepare("SELECT id, updatedAt FROM account WHERE userId = ? AND providerId = 'credential'").bind(resolution.userId).first(),
  ]);
  if (!policy) fail('service_unavailable');
  const stamp = JSON.stringify([resolution.userId, resolution.sessionPublicId, resolution.iamRevision,
    resolution.authzRevision, policy, security, keys.results, credential]);
  return { resolution, session, stamp, policy };
}

function linkSignature(secret: string, nonce: string, stamp: string): string {
  return createHmac('sha256', secret).update(JSON.stringify(['passport-bili-link-v1', nonce, stamp])).digest('base64url');
}

function requireLinkBinding(secret: string, token: string, stamp: string): void {
  const [nonce, signature] = token.split('.');
  if (!signature || !sameHash(signature, linkSignature(secret, nonce, stamp))) rejection('bili_link_authorization_changed', 409);
}

function makeCode(prefix: string): string {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const suffix = Array.from(crypto.getRandomValues(new Uint8Array(6)), byte => alphabet[byte & 31]).join('');
  return `${prefix}-${suffix}`;
}

async function boundChallenge(db: D1Database, c: Ctx) {
  const id = c.req.param('id');
  const token = readToken(c.req.raw);
  if (!id || !ID.test(id) || !token) rejection('bili_challenge_unavailable', 404);
  const row = await db.prepare('SELECT * FROM passport_bili_auth_challenges WHERE id = ? AND token_hash = ?')
    .bind(id, hash(token)).first<BiliChallengeRow>();
  if (!row) rejection('bili_challenge_unavailable', 404);
  return { row, token };
}

async function requirePending(db: D1Database, row: BiliChallengeRow, at: number) {
  if (row.status === 'expired' || (row.status === 'pending' && row.expires_at_ms <= at)) {
    await db.prepare("UPDATE passport_bili_auth_challenges SET status = 'expired' WHERE id = ? AND status = 'pending' AND expires_at_ms <= ?")
      .bind(row.id, at).run();
    rejection('bili_challenge_expired', 410);
  }
  if (row.status !== 'pending') rejection('bili_challenge_unavailable', 409);
}

async function rejectLinkConflict(db: D1Database, userId: string, uid?: string) {
  if (uid) {
    const existing = await db.prepare("SELECT userId FROM account WHERE providerId = 'bilibili' AND accountId = ?")
      .bind(uid).first<{ userId: string }>();
    if (existing && existing.userId !== userId) rejection('account_already_linked_to_different_user', 409);
  }
  if (await db.prepare("SELECT 1 FROM account WHERE providerId = 'bilibili' AND userId = ?").bind(userId).first()) {
    rejection('provider_already_linked', 409);
  }
}

function matchingSender(messages: BiliVerificationMessage[], row: BiliChallengeRow, at: number) {
  const senders = new Map<string, BiliBotIdentity>();
  for (const message of messages) {
    const uid = biliNumericId(message.uid);
    const name = biliDisplayText(message.name, 48);
    if (message.text === row.code && uid && name && Number.isSafeInteger(message.sentAtMs)
      && message.sentAtMs >= row.created_at_ms - 5000 && message.sentAtMs <= Math.min(at + 5000, row.expires_at_ms)) {
      senders.set(uid, { uid, name, face: biliFaceUrl(message.face) });
    }
  }
  return [...senders.values()];
}

function isCasFailure(error: unknown): boolean {
  return /malformed JSON|bili revision conflict/i.test(String(error));
}

export function mountPassportBiliAuthRoutes(app: Hono<Env>, deps: AppDependencies,
  authorizeLink: (c: Ctx, actor: IdentityResolution, fields: JsonObject) => Promise<void>): void {
  const runtime = deps.identityRuntime;
  if (!runtime) return;
  const { db, secret, now } = runtime.internal;
  const collector = deps.biliCollector ?? createBiliCollector();

  app.get(`${PUBLIC_PATH}/status`, route(async c => {
    passportRequest(c, deps, true);
    const config = await configOf(db);
    const status = publicBiliConfig(config, await embeddedBiliCredentialsReady(config, secret));
    if (config.active_mode === 'enterprise_api') {
      return c.json({ ...status, error: { code: 'provider_mode_conflict', message: 'provider_mode_conflict', requestId: c.get('requestId') } }, 409);
    }
    return c.json(status);
  }));

  app.post(`${PUBLIC_PATH}/challenges`, route(async c => {
    const origin = passportRequest(c, deps);
    const config = await configOf(db);
    await requireReady(config, secret);
    await enforceRateLimit(db, { kind: 'bili-create-ip', subject: rateLimitClientIp(c.req.raw), limit: 12, now: now() });
    const body = await bodyOf(c, ['method', 'intent', 'next', 'replaceId', 'password', 'passkeyProof']);
    const method = body.method ?? config.default_method;
    const intent = body.intent ?? 'login';
    if (!biliMethods(config).includes(method as BiliAuthMethod) || (intent !== 'login' && intent !== 'link')) fail('validation_failed');
    if (body.next !== undefined && (typeof body.next !== 'string' || body.next.length > 2048)) fail('validation_failed');
    const replacing = body.replaceId;
    const previousToken = readToken(c.req.raw);
    let previous: BiliChallengeRow | null = null;
    if (replacing !== undefined) {
      if (typeof replacing !== 'string' || !ID.test(replacing) || !previousToken) fail('validation_failed');
      previous = await db.prepare('SELECT * FROM passport_bili_auth_challenges WHERE id = ? AND token_hash = ? AND intent = ?')
        .bind(replacing, hash(previousToken), intent).first<BiliChallengeRow>();
      if (!previous) rejection('bili_challenge_unavailable', 404);
      await requirePending(db, previous, now());
    }
    let userId: string | null = null;
    let token = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))))
      .replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
    if (intent === 'link') {
      const actor = await linkActor(runtime, c.req.raw);
      userId = actor.resolution.userId;
      await rejectLinkConflict(db, userId);
      await enforceRateLimit(db, { kind: 'bili-create-user', subject: userId, limit: 10, now: now() });
      if (previous) {
        if (previous.user_id !== userId) fail('forbidden');
        requireLinkBinding(secret, previousToken!, actor.stamp);
      } else {
        await authorizeLink(c, actor.resolution, body);
        const current = await linkActor(runtime, c.req.raw);
        if (actor.stamp !== current.stamp) rejection('bili_link_authorization_changed', 409);
      }
      token += `.${linkSignature(secret, token, actor.stamp)}`;
    }
    const next = intent === 'link' ? '/#linked' : previous?.next_url ?? validateNext(typeof body.next === 'string' ? body.next : null,
      [origin, deps.publicOrigin, deps.mapOrigin, deps.adminOrigin, deps.cardsOrigin].filter((value): value is string => Boolean(value)));
    const at = now();
    const expiresAt = previous?.expires_at_ms ?? at + config.code_ttl_seconds * 1000;
    if (expiresAt <= at) rejection('bili_challenge_expired', 410);
    const id = crypto.randomUUID();
    for (let attempt = 0; attempt < 5; attempt++) {
      const code = makeCode(config.code_prefix);
      // Replacement spends the old authorization and cannot extend its TTL.
      // All creation paths also assert the configuration revision at insertion.
      const guard = previous ? "AND EXISTS (SELECT 1 FROM passport_bili_auth_challenges WHERE id = ? AND token_hash = ? AND status = 'pending' AND expires_at_ms > ?)" : '';
      try {
        const [created] = await db.batch([
          db.prepare(`INSERT INTO passport_bili_auth_challenges (id, token_hash, code, method, intent, user_id, next_url, status, ip_hash, created_at_ms, expires_at_ms)
            SELECT ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ? WHERE EXISTS (SELECT 1 FROM passport_bili_auth_config WHERE singleton = 1
            AND active_mode = 'bili_auth' AND revision = ?) ${guard}`)
            .bind(id, hash(token), code, method, intent, userId, next, ipHash(secret, c.req.raw), at, expiresAt, config.revision,
              ...(previous ? [previous.id, previous.token_hash, at] : [])),
          db.prepare(`UPDATE passport_bili_auth_challenges SET status = 'revoked'
            WHERE token_hash = ? AND status = 'pending' AND changes() = 1`)
            .bind(previousToken ? hash(previousToken) : ''),
        ]);
        if (created.meta.changes !== 1) rejection('bili_challenge_unavailable', 409);
        return c.json({ id, code, method, intent, createdAtMs: at, expiresAtMs: expiresAt }, 201,
          { 'Set-Cookie': challengeCookie(c.req.raw, token, Math.ceil((expiresAt - at) / 1000)) });
      } catch (error) {
        if (!/UNIQUE constraint failed: passport_bili_auth_challenges\.code\b/i.test(String(error))) throw error;
      }
    }
    fail('service_unavailable');
  }));

  app.post(`${PUBLIC_PATH}/challenges/:id/verify`, route(async c => {
    passportRequest(c, deps);
    const config = await configOf(db);
    await requireReady(config, secret);
    const { row, token } = await boundChallenge(db, c);
    await requirePending(db, row, now());
    if (!biliMethods(config).includes(row.method)) rejection('bili_challenge_unavailable', 409);
    await enforceRateLimit(db, { kind: 'bili-verify-ip', subject: rateLimitClientIp(c.req.raw), limit: 40, now: now() });
    await enforceRateLimit(db, { kind: 'bili-verify-challenge', subject: row.id, limit: 20, now: now() });
    await enforceRateLimit(db, { kind: 'bili-verify-cadence', subject: row.id, limit: 1, windowMs: 2000, now: now() });
    if (row.intent === 'link') {
      const actor = await linkActor(runtime, c.req.raw);
      if (actor.resolution.userId !== row.user_id) fail('forbidden');
      requireLinkBinding(secret, token, actor.stamp);
    }
    let messages: BiliVerificationMessage[];
    try {
      const cookie = await decryptBiliCredential(secret, 'cookie', config.bot_cookie_enc);
      const proxy = await collectorProxy(config, secret, deps.allowBiliLocalProxy);
      const sinceMs = row.created_at_ms - 5000;
      messages = row.method === 'danmaku'
        ? await collector.fetchRecentDanmaku({ cookie, roomId: config.real_room_id, sinceMs }, proxy)
        : await collector.fetchRecentDmMessages({ cookie, botUid: config.bot_uid, sinceMs }, proxy);
      if (!Array.isArray(messages)) throw new Error('invalid collector response');
    } catch { rejection('bili_collector_unavailable', 503); }
    const checkedAt = now();
    await requirePending(db, row, checkedAt);
    const senders = matchingSender(messages, row, checkedAt);
    if (senders.length === 0) rejection('bili_code_not_found', 409);
    if (senders.length !== 1) {
      await db.prepare("UPDATE passport_bili_auth_challenges SET status = 'failed' WHERE id = ? AND status = 'pending'").bind(row.id).run();
      rejection('bili_message_ambiguous', 409);
    }
    const sender = senders[0];
    if (row.intent === 'login') {
      if (!runtime.authentication.completeBiliLogin) fail('service_unavailable');
      const response = await runtime.authentication.completeBiliLogin(c.req.raw, {
        challengeId: row.id, tokenHash: row.token_hash, revision: config.revision, ...sender, checkedAt,
      });
      const headers = new Headers(response.headers);
      if (response.ok) headers.append('Set-Cookie', challengeCookie(c.req.raw, '', 0));
      headers.set('Cache-Control', 'no-store');
      return new Response(response.body, { status: response.status, headers });
    }

    const actor = await linkActor(runtime, c.req.raw);
    if (actor.resolution.userId !== row.user_id) fail('forbidden');
    requireLinkBinding(secret, token, actor.stamp);
    const at = new Date(now()).toISOString();
    try {
      await db.batch([
        db.prepare(`UPDATE passport_bili_auth_challenges SET status = 'verified', bili_uid = ?, bili_name = ?, bili_face = ?, verified_at_ms = ?
          WHERE id = ? AND token_hash = ? AND status = 'pending' AND intent = 'link' AND user_id = ? AND expires_at_ms > ?
          AND EXISTS (SELECT 1 FROM passport_bili_auth_config WHERE singleton = 1 AND active_mode = 'bili_auth' AND revision = ?)
          AND EXISTS (SELECT 1 FROM session s JOIN user u ON u.id = s.userId WHERE s.token = ? AND u.id = ?
            AND s.expiresAt > ? AND u.status = 'active' AND u.auth_revision = ?)
          AND EXISTS (SELECT 1 FROM community_authz_epoch WHERE singleton = 1 AND revision = ?)
          AND EXISTS (SELECT 1 FROM identity_email_policy WHERE action = 'identity.unlink' AND requirement = ? AND updated_at_ms = ?)`)
          .bind(sender.uid, sender.name, sender.face, checkedAt, row.id, row.token_hash, row.user_id, now(), config.revision,
            actor.session.token, actor.resolution.userId, at, actor.resolution.iamRevision, actor.resolution.authzRevision,
            actor.policy.requirement, actor.policy.updated_at_ms),
        db.prepare(CAS_GUARD),
        db.prepare(`INSERT INTO account (id, providerId, accountId, userId, createdAt, updatedAt)
          VALUES (?, 'bilibili', ?, ?, ?, ?)`).bind(crypto.randomUUID(), sender.uid, row.user_id, at, at),
      ]);
    } catch (error) {
      await rejectLinkConflict(db, actor.resolution.userId, sender.uid);
      if (isCasFailure(error)) rejection('bili_challenge_unavailable', 409);
      throw error;
    }
    return c.json({ ok: true, redirectTo: '/#linked' }, 200, { 'Set-Cookie': challengeCookie(c.req.raw, '', 0) });
  }));

  app.post(`${PUBLIC_PATH}/challenges/:id/cancel`, route(async c => {
    passportRequest(c, deps);
    requireEmbeddedMode(await configOf(db));
    const { row } = await boundChallenge(db, c);
    await db.prepare(`UPDATE passport_bili_auth_challenges SET status = CASE WHEN expires_at_ms <= ? THEN 'expired' ELSE 'revoked' END
      WHERE id = ? AND token_hash = ? AND status = 'pending'`).bind(now(), row.id, row.token_hash).run();
    return c.json({ cancelled: true }, 200, { 'Set-Cookie': challengeCookie(c.req.raw, '', 0) });
  }));
}

async function adminConfig(db: D1Database, config: PassportBiliConfig, secret?: string) {
  const ready = await embeddedBiliCredentialsReady(config, secret);
  const identity = await db.prepare('SELECT revision FROM identity_system_state WHERE singleton = 1').first<{ revision: number }>();
  if (!identity) fail('service_unavailable');
  return {
    ...publicBiliConfig(config, ready),
    dmEnabled: config.dm_enabled === 1, danmakuEnabled: config.danmaku_enabled === 1,
    codePrefix: config.code_prefix, codeTtlSeconds: config.code_ttl_seconds, roomInput: config.room_input,
    cookieConfigured: Boolean(config.bot_cookie_enc), cookieMasked: config.bot_cookie_enc ? '********' : '',
    refreshTokenConfigured: Boolean(config.bot_refresh_token_enc), enterpriseReady: await enterpriseBiliCredentialsReady(db),
    proxyUrl: config.proxy_url ?? '', proxySecretConfigured: Boolean(config.proxy_secret_enc),
    proxySecretMasked: config.proxy_secret_enc ? '********' : '',
    lastProbe: { at: config.last_probe_at, ok: config.last_probe_ok === 1, message: config.last_probe_message },
    revision: config.revision, identityRevision: identity.revision, updatedAt: config.updated_at, updatedBy: config.updated_by,
  };
}

function audit(db: D1Database, actorId: string, operation: string, at: number, metadata: JsonObject = {}, targetId = 'passport-bili-auth', changedOnly = false) {
  return db.prepare(`INSERT INTO identity_admin_audit
    (audit_id, actor_id, actor_role, action, target_kind, target_id, reason, metadata_json, created_at)
    SELECT ?, ?, 'admin', 'identity:system:update', 'identity_system', ?, ?, ?, ?${changedOnly ? ' WHERE changes() = 1' : ''}`)
    .bind(crypto.randomUUID(), actorId, targetId, `Passport Bilibili ${operation}`,
      JSON.stringify({ resource: 'passport_bili_auth', operation, ...metadata }), at);
}

function requireRevision(body: JsonObject, config: PassportBiliConfig) {
  if (!Number.isSafeInteger(body.expectedRevision) || Number(body.expectedRevision) < 1) fail('validation_failed');
  if (body.expectedRevision !== config.revision) fail('conflict');
}

async function writeConfig(db: D1Database, mutation: D1PreparedStatement, auditRow: D1PreparedStatement, expectedIdentityRevision?: number) {
  try {
    const revision = expectedIdentityRevision === undefined
      ? db.prepare('UPDATE identity_system_state SET revision = revision + 1 WHERE singleton = 1')
      : db.prepare('UPDATE identity_system_state SET revision = revision + 1 WHERE singleton = 1 AND revision = ?').bind(expectedIdentityRevision);
    await db.batch([mutation, db.prepare(CAS_GUARD),
      revision, db.prepare(CAS_GUARD), auditRow]);
  } catch (error) {
    if (isCasFailure(error)) fail('conflict');
    if (String(error).includes('passport_bili_provider_not_ready')) rejection('bili_provider_not_ready', 409);
    throw error;
  }
}

function cleanBot(bot: BiliBotIdentity): BiliBotIdentity {
  const uid = biliNumericId(bot.uid);
  const name = biliDisplayText(bot.name);
  if (!uid || !name) throw new Error('invalid bot identity');
  return { uid, name, face: biliFaceUrl(bot.face) };
}

function cleanRoom(room: BiliRoomIdentity): BiliRoomIdentity {
  const realRoomId = biliNumericId(room.realRoomId);
  if (!realRoomId) throw new Error('invalid room identity');
  return { realRoomId, title: biliDisplayText(room.title), anchorName: biliDisplayText(room.anchorName) };
}

function optionalText(body: JsonObject, key: string, current: string, limit: number): string {
  const value = body[key];
  if (value === undefined) return current;
  if (typeof value !== 'string' || value.length > limit || /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(value)) fail('validation_failed');
  return value.trim();
}

function optionalFlag(body: JsonObject, key: string, current: number): number {
  if (body[key] === undefined) return current;
  if (typeof body[key] !== 'boolean') fail('validation_failed');
  return Number(body[key]);
}

function credentialInput(body: JsonObject, key: string): string | undefined {
  const value = body[key];
  if (value === undefined) return undefined;
  if (typeof value !== 'string' || value.length > 16_384 || /[^\x20-\x7e]/.test(value)) fail('validation_failed');
  return value.trim();
}

function pageNumber(value: string | null, fallback: number, maximum: number): number {
  if (value === null) return fallback;
  if (!/^[1-9][0-9]{0,4}$/.test(value) || Number(value) > maximum) fail('validation_failed');
  return Number(value);
}

export function mountAdminPassportBiliAuthRoutes(app: Hono<Env>, deps: AppDependencies): void {
  const collector = deps.biliCollector ?? createBiliCollector();
  const secret = deps.identityRuntime?.internal.secret;
  const now = deps.identityRuntime?.internal.now ?? deps.now ?? Date.now;
  const requireSecret = () => { if (!secret) fail('service_unavailable'); return secret; };

  app.get(ADMIN_PATH, route(async c => {
    const { db } = await authorizePassportSettings(deps, c.req.raw, false);
    return c.json(await adminConfig(db, await configOf(db), secret), 200, ADMIN_HEADERS);
  }));

  app.put(ADMIN_PATH, route(async c => {
    const { db, actorId } = await authorizePassportSettings(deps, c.req.raw, true);
    const old = await configOf(db);
    const body = await bodyOf(c, ['expectedRevision', 'dmEnabled', 'danmakuEnabled', 'defaultMethod', 'roomInput',
      'codePrefix', 'codeTtlSeconds', 'guidanceDm', 'guidanceDanmaku', 'botCookie', 'botRefreshToken', 'proxyUrl', 'proxySecret']);
    requireRevision(body, old);
    const next = { ...old };
    next.dm_enabled = optionalFlag(body, 'dmEnabled', old.dm_enabled);
    next.danmaku_enabled = optionalFlag(body, 'danmakuEnabled', old.danmaku_enabled);
    const methods = biliMethods(next);
    const method = body.defaultMethod ?? (methods.includes(old.default_method) ? old.default_method : methods[0] ?? old.default_method);
    if (!METHODS.includes(method as BiliAuthMethod) || (methods.length > 0 && !methods.includes(method as BiliAuthMethod))) fail('validation_failed');
    next.default_method = method as BiliAuthMethod;
    next.room_input = optionalText(body, 'roomInput', old.room_input, 256);
    if (next.room_input && !parseBiliRoomInput(next.room_input)) fail('validation_failed');
    next.code_prefix = optionalText(body, 'codePrefix', old.code_prefix, 12).toUpperCase();
    if (!/^[A-Z0-9]{1,12}$/.test(next.code_prefix)) fail('validation_failed');
    const ttl = body.codeTtlSeconds ?? old.code_ttl_seconds;
    if (!Number.isSafeInteger(ttl) || Number(ttl) < 60 || Number(ttl) > 900) fail('validation_failed');
    next.code_ttl_seconds = Number(ttl);
    next.guidance_dm = optionalText(body, 'guidanceDm', old.guidance_dm, 1000);
    next.guidance_danmaku = optionalText(body, 'guidanceDanmaku', old.guidance_danmaku, 1000);
    const newCookie = credentialInput(body, 'botCookie');
    const refresh = credentialInput(body, 'botRefreshToken');
    if (body.proxyUrl !== undefined) {
      const proxyUrl = normalizeProxyUrl(body.proxyUrl, deps.allowBiliLocalProxy);
      if (proxyUrl === null) fail('validation_failed');
      next.proxy_url = proxyUrl;
    }
    const proxySecret = body.proxySecret;
    if (proxySecret !== undefined) {
      if (typeof proxySecret !== 'string' || proxySecret.length > 512 || /[^\x21-\x7e]/.test(proxySecret)) fail('validation_failed');
      try { next.proxy_secret_enc = proxySecret ? await encryptBiliCredential(requireSecret(), 'proxy-secret', proxySecret) : ''; }
      catch { rejection('bili_credentials_unavailable', 503); }
    }
    const roomInputIncluded = Object.hasOwn(body, 'roomInput');
    const roomInputChanged = roomInputIncluded && next.room_input !== old.room_input;
    const shouldResolveRoom = roomInputIncluded && Boolean(next.room_input) && (roomInputChanged || !old.real_room_id);
    const proxy = newCookie || shouldResolveRoom ? await collectorProxy(next, secret, deps.allowBiliLocalProxy) : undefined;
    if (newCookie !== undefined || refresh !== undefined) {
      let encryptionSecret: string;
      try { encryptionSecret = requireSecret(); }
      catch { rejection('bili_credentials_unavailable', 503); }
      if (refresh !== undefined && newCookie === undefined && old.bot_cookie_enc) {
        try { await decryptBiliCredential(encryptionSecret!, 'cookie', old.bot_cookie_enc); }
        catch { rejection('bili_credentials_unavailable', 503); }
      }
      let bot: BiliBotIdentity | null = null;
      if (newCookie) {
        try { bot = cleanBot(await collector.probeBot(newCookie, proxy)); }
        catch (error) { collectorRejection('probeBot', error); }
      }
      try {
        if (newCookie !== undefined) {
          next.bot_cookie_enc = await encryptBiliCredential(encryptionSecret!, 'cookie', newCookie);
          next.bot_uid = bot?.uid ?? '';
          next.bot_name = bot?.name ?? '';
          next.bot_face = bot?.face ?? '';
          next.last_probe_at = new Date(now()).toISOString();
          next.last_probe_ok = Number(Boolean(bot));
          next.last_probe_message = bot ? 'bot_ready' : 'cookie_cleared';
          // A refresh credential belongs to the same bot login. A new Cookie
          // without a new refresh credential invalidates the old one.
          next.bot_refresh_token_enc = '';
        }
        if (refresh !== undefined) next.bot_refresh_token_enc = await encryptBiliCredential(encryptionSecret!, 'refresh-token', refresh);
      } catch { rejection('bili_credentials_unavailable', 503); }
    }
    if (roomInputIncluded && !next.room_input) {
      next.real_room_id = '';
      next.room_title = '';
      next.room_anchor_name = '';
    } else if (shouldResolveRoom) {
      let cookie = '';
      if (old.bot_cookie_enc && newCookie === undefined) {
        let roomSecret: string;
        try { roomSecret = requireSecret(); }
        catch { rejection('bili_credentials_unavailable', 503); }
        try { cookie = await decryptBiliCredential(roomSecret!, 'cookie', old.bot_cookie_enc); }
        catch { rejection('bili_credentials_unavailable', 503); }
      }
      try {
        const room = cleanRoom(await collector.resolveRoom(next.room_input, newCookie || cookie || undefined, proxy));
        next.real_room_id = room.realRoomId;
        next.room_title = room.title;
        next.room_anchor_name = room.anchorName;
      } catch (error) { collectorRejection('resolveRoom', error); }
    }
    if (next.active_mode === 'bili_auth') {
      if (!secret && (next.bot_cookie_enc || next.dm_enabled === 1 || next.danmaku_enabled === 1)) rejection('bili_credentials_unavailable', 503);
      if (secret && next.bot_cookie_enc) {
        try { await decryptBiliCredential(secret, 'cookie', next.bot_cookie_enc); }
        catch { rejection('bili_credentials_unavailable', 503); }
      }
      if (!await embeddedBiliCredentialsReady(next, secret)) rejection('bili_provider_not_ready', 409);
    }
    const at = now();
    // Recheck authority after upstream I/O, before writing the credential.
    if ((await authorizePassportSettings(deps, c.req.raw, true)).actorId !== actorId) fail('identity_changed');
    await writeConfig(db, db.prepare(`UPDATE passport_bili_auth_config SET dm_enabled = ?, danmaku_enabled = ?, default_method = ?,
      bot_cookie_enc = ?, bot_refresh_token_enc = ?, bot_uid = ?, bot_name = ?, bot_face = ?, room_input = ?, real_room_id = ?, room_title = ?,
      room_anchor_name = ?, code_prefix = ?, code_ttl_seconds = ?, guidance_dm = ?, guidance_danmaku = ?, last_probe_at = ?, last_probe_ok = ?,
      last_probe_message = ?, proxy_url = ?, proxy_secret_enc = ?, revision = revision + 1, updated_at = ?, updated_by = ? WHERE singleton = 1 AND revision = ?`)
      .bind(next.dm_enabled, next.danmaku_enabled, next.default_method, next.bot_cookie_enc, next.bot_refresh_token_enc,
        next.bot_uid, next.bot_name, next.bot_face, next.room_input, next.real_room_id, next.room_title, next.room_anchor_name,
        next.code_prefix, next.code_ttl_seconds, next.guidance_dm, next.guidance_danmaku, next.last_probe_at, next.last_probe_ok,
        next.last_probe_message, next.proxy_url ?? '', next.proxy_secret_enc ?? '', new Date(at).toISOString(), actorId, old.revision),
    audit(db, actorId, 'save', at, { cookieUpdated: newCookie !== undefined, refreshTokenUpdated: refresh !== undefined,
      proxyUrlUpdated: body.proxyUrl !== undefined, proxySecretUpdated: proxySecret !== undefined, expectedRevision: old.revision }));
    return c.json(await adminConfig(db, await configOf(db), secret), 200, ADMIN_HEADERS);
  }));

  app.put(`${ADMIN_PATH}/mode`, route(async c => {
    const { db, actorId } = await authorizePassportSettings(deps, c.req.raw, true);
    const config = await configOf(db);
    const body = await bodyOf(c, ['mode', 'expectedRevision', 'expectedIdentityRevision']);
    requireRevision(body, config);
    const expectedIdentityRevision = body.expectedIdentityRevision;
    if (expectedIdentityRevision !== undefined) {
      if (typeof expectedIdentityRevision !== 'number' || !Number.isSafeInteger(expectedIdentityRevision) || expectedIdentityRevision < 1) fail('validation_failed');
      const identity = await db.prepare('SELECT revision FROM identity_system_state WHERE singleton = 1').first<{ revision: number }>();
      if (identity?.revision !== expectedIdentityRevision) fail('conflict');
    }
    if (!MODES.includes(body.mode as BiliAuthMode)) fail('validation_failed');
    const mode = body.mode as BiliAuthMode;
    if ((mode === 'bili_auth' && !await embeddedBiliCredentialsReady(config, secret))
      || (mode === 'enterprise_api' && !await enterpriseBiliCredentialsReady(db))) rejection('bili_provider_not_ready', 409);
    const at = now();
    if (mode !== config.active_mode) {
      await writeConfig(db, db.prepare(`UPDATE passport_bili_auth_config SET active_mode = ?, revision = revision + 1, updated_at = ?, updated_by = ?
        WHERE singleton = 1 AND revision = ?`).bind(mode, new Date(at).toISOString(), actorId, config.revision),
      audit(db, actorId, 'mode', at, { from: config.active_mode, to: mode, expectedRevision: config.revision }), expectedIdentityRevision as number | undefined);
    }
    return c.json(await adminConfig(db, await configOf(db), secret), 200, ADMIN_HEADERS);
  }));

  app.post(`${ADMIN_PATH}/probe`, route(async c => {
    const { db, actorId } = await authorizePassportSettings(deps, c.req.raw, true);
    const config = await configOf(db);
    const body = await bodyOf(c, ['expectedRevision', 'testDanmaku']);
    requireRevision(body, config);
    if (body.testDanmaku !== undefined && typeof body.testDanmaku !== 'boolean') fail('validation_failed');
    if (body.testDanmaku === true && !biliNumericId(config.real_room_id)) fail('validation_failed');
    const at = now();
    let bot: BiliBotIdentity | null = null;
    let ok = false;
    let message = 'bot_unavailable';
    let danmakuCount: number | null = null;
    try {
      const cookie = await decryptBiliCredential(requireSecret(), 'cookie', config.bot_cookie_enc);
      if (!cookie) throw new Error('missing credential');
      const proxy = await collectorProxy(config, secret, deps.allowBiliLocalProxy);
      bot = cleanBot(await collector.probeBot(cookie, proxy));
      if (body.testDanmaku === true) {
        const messages = await collector.fetchRecentDanmaku({ cookie, roomId: config.real_room_id, sinceMs: at - 60_000 }, proxy);
        if (!Array.isArray(messages)) throw new Error('invalid collector response');
        danmakuCount = messages.length;
      }
      ok = true;
      message = 'bot_ready';
    } catch (error) {
      if (bot) message = error instanceof BiliCollectorError && error.detail.startsWith('proxy_http_')
        ? `danmaku_unavailable:${error.detail}` : 'danmaku_unavailable';
      else if (error instanceof BiliCollectorError) message = `bot_unavailable:${error.detail}`;
    }
    const identityChanged = bot !== null && bot.uid !== config.bot_uid;
    if ((await authorizePassportSettings(deps, c.req.raw, true)).actorId !== actorId) fail('identity_changed');
    await writeConfig(db, db.prepare(`UPDATE passport_bili_auth_config SET bot_uid = ?, bot_name = ?, bot_face = ?, last_probe_at = ?, last_probe_ok = ?,
      last_probe_message = ?, revision = revision + ?, updated_at = ?, updated_by = ? WHERE singleton = 1 AND revision = ?`)
      .bind(bot?.uid ?? config.bot_uid, bot?.name ?? config.bot_name, bot?.face ?? config.bot_face, new Date(now()).toISOString(), Number(ok), message,
        Number(identityChanged), new Date(now()).toISOString(), actorId, config.revision),
    audit(db, actorId, 'probe', now(), { ok, testDanmaku: body.testDanmaku === true, danmakuCount }));
    return c.json({ ...await adminConfig(db, await configOf(db), secret), danmakuCount }, 200, ADMIN_HEADERS);
  }));

  app.get(`${ADMIN_PATH}/challenges`, route(async c => {
    const { db } = await authorizePassportSettings(deps, c.req.raw, false);
    const query = new URL(c.req.url).searchParams;
    if ([...query.keys()].some(key => !['page', 'pageSize', 'status'].includes(key) || query.getAll(key).length !== 1)) fail('validation_failed');
    const page = pageNumber(query.get('page'), 1, 10000);
    const pageSize = pageNumber(query.get('pageSize'), 20, 50);
    const status = query.get('status');
    if (status !== null && !(STATUSES as readonly string[]).includes(status)) fail('validation_failed');
    const at = now();
    // Project expiry at read time so a read-only list never changes records.
    const from = `FROM (SELECT id, method, intent, user_id, bili_uid, bili_name, created_at_ms, expires_at_ms, verified_at_ms,
      CASE WHEN status = 'pending' AND expires_at_ms <= ? THEN 'expired' ELSE status END AS status FROM passport_bili_auth_challenges)
      ${status === null ? '' : 'WHERE status = ?'}`;
    const args = [at, ...(status === null ? [] : [status])];
    const total = await db.prepare(`SELECT count(*) AS total ${from}`).bind(...args).first<{ total: number }>();
    const rows = await db.prepare(`SELECT * ${from} ORDER BY created_at_ms DESC, id DESC LIMIT ? OFFSET ?`)
      .bind(...args, pageSize, (page - 1) * pageSize).all<BiliChallengeRow>();
    return c.json({ page, pageSize, total: total?.total ?? 0, items: rows.results.map(row => ({
      id: row.id, method: row.method, intent: row.intent, status: row.status, userId: row.user_id,
      biliUid: row.bili_uid, biliName: row.bili_name, createdAtMs: row.created_at_ms, expiresAtMs: row.expires_at_ms, verifiedAtMs: row.verified_at_ms,
    })) }, 200, ADMIN_HEADERS);
  }));

  app.post(`${ADMIN_PATH}/challenges/:id/revoke`, route(async c => {
    const { db, actorId } = await authorizePassportSettings(deps, c.req.raw, true);
    const id = c.req.param('id');
    if (!id || !ID.test(id)) fail('not_found');
    const at = now();
    const [revoked] = await db.batch([
      db.prepare("UPDATE passport_bili_auth_challenges SET status = 'revoked' WHERE id = ? AND status = 'pending' AND expires_at_ms > ?").bind(id, at),
      audit(db, actorId, 'revoke', at, {}, id, true),
    ]);
    if (revoked.meta.changes !== 1) rejection('bili_challenge_unavailable', 409);
    return c.json({ revoked: true }, 200, ADMIN_HEADERS);
  }));

  app.post(`${ADMIN_PATH}/challenges/cleanup`, route(async c => {
    const { db, actorId } = await authorizePassportSettings(deps, c.req.raw, true);
    const at = now();
    const [, removed] = await db.batch([
      db.prepare("UPDATE passport_bili_auth_challenges SET status = 'expired' WHERE status = 'pending' AND expires_at_ms <= ?").bind(at),
      db.prepare("DELETE FROM passport_bili_auth_challenges WHERE status = 'expired' AND expires_at_ms <= ?").bind(at),
      audit(db, actorId, 'cleanup', at),
    ]);
    return c.json({ deleted: removed.meta.changes ?? 0 }, 200, ADMIN_HEADERS);
  }));
}
