// Lw/CC identity application rules. Better Auth types and the HTTP/storage
// implementation live in identity-better-auth.ts. Multi-write controls keep
// their existing D1 atomic batches and deny-by-default failure protocols.
import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { COMMUNITY_CONTINUITY_HEADERS } from '@lwcc/contracts/community-session-v2';
import { COMMUNITY_CONTRACT_VERSION } from '@lwcc/contracts/v2';
import {
  IDENTITY_PROVIDER_ADAPTERS,
  IDENTITY_PROVIDER_IDS,
  IDENTITY_SCHEMA_VERSION,
  parseAdminIdentitySystemConfig,
  parseIdentityLinkStatus,
} from '@lwcc/contracts/identity-v2';
import type { IdentityStepUpIntent } from '@lwcc/contracts/identity-v2';
import type {
  AdminIdentityProviderConfig,
  AdminIdentityProviderSecretCommand,
  AdminIdentityProviderUpdateCommand,
  AdminIdentitySystemConfig,
  IdentityErrorCode,
  IdentityLinkStatus,
  IdentityProviderId,
} from '@lwcc/contracts/identity-v2';
import { createBetterAuthAdapter } from './identity-better-auth.ts';
import { embeddedBiliCredentialsReady, readPassportBiliConfig, type BiliAuthMode, type BiliProviderFace, type BiliLoginProof } from './passport-bili-config.ts';

// Preserve the existing Node facade and integration helpers. The live runtime
// exposes only IdentityAuthentication, never the return type of createProductionAuth.
// BA4-P2: the digest SQL proxy, the unverified cookie unpacking helpers and the
// hand-rolled OAuth engine left the production graph; the removed names are
// re-exported by the test fixture module instead.
export {
  buildProductionAuthOptions,
  createProductionAuth,
  digestSessionToken,
  hashLegacyPassword,
  isPlaceholderInvalidEmail,
  isSessionTokenDigest,
  MIGRATION_NAMESPACE,
  SECURE_SESSION_COOKIE_NAME,
  SESSION_COOKIE_NAME,
  SESSION_EXPIRES_IN_SECONDS,
  SESSION_RESPONSE_STRIP_PATHS,
  stripSessionTokenFields,
  SYNTHETIC_EMAIL_REJECTION,
  syntheticEmailFor,
  validRegistrationDisplayName,
  verifyLegacyPassword,
} from './identity-better-auth.ts';
export { USERNAME_PLUGIN_CONFIG, PASSPORT_PLUGIN_REGISTRY, activePassportPlugins } from './passport-plugins.ts';

const utf8Encoder = new TextEncoder();

function bytesToBase64url(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

function base64urlToBytes(value: string): Uint8Array {
  const base64 = value.replaceAll('-', '+').replaceAll('_', '/').padEnd(Math.ceil(value.length / 4) * 4, '=');
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index++) bytes[index] = binary.charCodeAt(index);
  return bytes;
}

export const IDENTITY_ENGINE_FLAG = 'better_auth';
// Header/endpoint names come from the frozen identity-v2 transport face; the admin
// step-up intent union (including identity:system:update) lives in the frozen
// @lwcc/contracts/admin-step-up-v2 (BA-4 absorbed the former local pin verbatim).
export const IDENTITY_STEP_UP_TTL_MS = 5 * 60 * 1000;

// ---- identity vertical failure surface (IDENTITY_ERROR_CODES only) ---------------------

export class IdentityFailure extends Error {
  readonly code: IdentityErrorCode;
  readonly detailCode: string;
  constructor(code: IdentityErrorCode, detailCode = 'identity_failure') {
    super(code);
    this.name = 'IdentityFailure';
    this.code = code;
    this.detailCode = detailCode;
  }
}

// Anchors: server/app.mjs sessionPublicId = digest(`session:${tokenHash}`);
// here the stored token IS the digest, so the formula is shape-identical.
export function sessionPublicIdFor(digest: string): string {
  return createHash('sha256').update(`session:${digest}`).digest('hex');
}

// ---- runtime configuration ------------------------------------------------------------

export interface IdentityRuntimeOptions {
  db: D1Database;
  secret: string;
  baseURL: string;
  biliAuthOrigin?: string | null;
  now?: () => number;
  // Development/test-only password-reset sink. Wave 3 wires the real delivery
  // channel; the sink receives the account email and never any token.
  resetDeliverySink?: (email: string) => void;
  // Browser origins allowed by the engine's origin check (front end + Dashboard).
  trustedOrigins?: string[];
  // BA-4 §4: production cross-subdomain cookie governance. Local/staging single-host
  // http leaves both unset so better-auth keeps its bare-name, host-only cookie.
  cookieDomain?: string;
  secureCookies?: boolean;
  // BA-4 §7: registration gate (default open) and reset not-ready face (default
  // ready, so local/test reset flows keep working; production passes true).
  registrationEnabled?: boolean;
  resetNotReady?: boolean;
  // BA-4 §6: the D1 attempt-ledger rate limits are a production-edge interim
  // (IP = CF-Connecting-IP). Enabled only in the production governance assembly;
  // local single-host keeps the historical unthrottled behavior so the shared
  // empty-IP bucket never collapses unrelated local sessions.
  rateLimitsEnabled?: boolean;
  // EMAIL_VERIFICATION_FREEZE §1/§2: the single email egress port. Supplied by
  // the production governance assembly (even when not ready — registration then
  // answers the honest 503 face). Absent keeps the legacy direct sign-up and
  // sink reset for local/test assemblies.
  emailDelivery?: import('./email-delivery.ts').EmailDeliveryPort;
}

// BA4-P2-A2: the official verified session facts. Produced exclusively by the
// engine adapter's official session verification (no unverified cookie unpacking);
// consumed by the deny-first business fact reads below.
export interface VerifiedSessionFacts {
  // The stored session digest (D1 session.token value).
  sessionTokenDigest: string;
  userId: string;
  sessionExpiresAt: number;
}

// ---- IAM bridge: continuity four heads, deny-first (ba2-iam-poc port) --------------------

export class IamUnavailableError extends Error {
  readonly code = 'service_unavailable';
  constructor(reason: string) {
    super(`IAM resolution deny-first: ${reason}`);
    this.name = 'IamUnavailableError';
  }
}

export type IdentityRole = 'user' | 'volunteer' | 'admin';

export interface IdentityResolution {
  userId: string;
  displayName: string;
  sessionPublicId: string;
  role: IdentityRole;
  active: true;
  sessionExpiresAt: number;
  iamRevision: number;
  authzRevision: number;
  permissions: readonly string[];
}

export function permissionsForRole(role: IdentityRole, status: string): readonly string[] {
  if (status !== 'active') return [];
  return ['ugc:read', 'ugc:create', 'ugc:manage-own', ...(['volunteer', 'admin'].includes(role) ? ['ugc:moderate'] : [])];
}

interface SessionRow { token: string; userId: string; expiresAt: string }
interface UserRow { id: string; name: string; displayUsername: string | null; role: string; status: string; auth_revision: number }

async function first<T>(statement: D1PreparedStatement, reason: string): Promise<T | null> {
  try { return await statement.first<T>(); } catch (error) {
    throw new IamUnavailableError(`${reason}: ${String(error)}`);
  }
}

// Deny-first session resolution: official verified facts → session digest lookup
// → user facts → authz epoch. The cookie never touches this path unverified: the
// engine adapter's official session verification (resolveVerified) decides
// authentication, this function decides the Lw/CC business facts. Any missing or
// invalid fact is a 503, never a degraded session.
export async function resolveIdentitySession(db: D1Database, verified: VerifiedSessionFacts | null, now: () => number = Date.now):
Promise<{ session: null; suspended?: boolean } | { session: SessionRow; user: UserRow; resolution: IdentityResolution }> {
  const lookupKey = verified?.sessionTokenDigest;
  if (!lookupKey) return { session: null };
  const isoNow = new Date(now()).toISOString();
  const session = await first<SessionRow>(
    db.prepare('SELECT token, userId, expiresAt FROM session WHERE token = ? AND expiresAt > ?').bind(lookupKey, isoNow),
    'session fact unreadable',
  );
  if (!session) return { session: null };
  const user = await first<UserRow>(
    db.prepare('SELECT id, name, displayUsername, role, status, auth_revision FROM user WHERE id = ?').bind(session.userId),
    'user fact unreadable',
  );
  if (!user || !Number.isSafeInteger(user.auth_revision) || user.auth_revision < 1
    || !['user', 'volunteer', 'admin'].includes(user.role) || !['active', 'suspended'].includes(user.status)) {
    throw new IamUnavailableError(`user ${session.userId} IAM facts missing or invalid`);
  }
  if (user.status !== 'active') {
    try { await db.prepare('DELETE FROM session WHERE token = ?').bind(session.token).run(); } catch (error) {
      throw new IamUnavailableError(`suspended session purge failed: ${String(error)}`);
    }
    return { session: null, suspended: true };
  }
  const epoch = await first<{ revision: number }>(
    db.prepare('SELECT revision FROM community_authz_epoch WHERE singleton = 1').bind(),
    'authz epoch unreadable',
  );
  if (!epoch || !Number.isSafeInteger(epoch.revision) || epoch.revision < 1) {
    throw new IamUnavailableError('authz epoch missing (deny-first)');
  }
  return {
    session,
    user,
    resolution: {
      userId: user.id,
      displayName: user.name,
      sessionPublicId: sessionPublicIdFor(session.token),
      role: user.role as IdentityRole,
      active: true,
      sessionExpiresAt: Date.parse(session.expiresAt),
      iamRevision: user.auth_revision,
      authzRevision: epoch.revision,
      permissions: permissionsForRole(user.role as IdentityRole, user.status),
    },
  };
}

// Continuity four-heads check (authz.requireContinuity equivalent).
export function requireContinuity(resolution: IdentityResolution, request: Request): void {
  const fields: readonly [string, string, boolean][] = [
    [COMMUNITY_CONTINUITY_HEADERS.user, resolution.userId, false],
    [COMMUNITY_CONTINUITY_HEADERS.session, resolution.sessionPublicId, false],
    [COMMUNITY_CONTINUITY_HEADERS.iamRevision, String(resolution.iamRevision), true],
    [COMMUNITY_CONTINUITY_HEADERS.authzRevision, String(resolution.authzRevision), true],
  ];
  for (const [header, fact, numeric] of fields) {
    const supplied = request.headers.get(header);
    if (supplied === null) continue;
    if (numeric ? !/^[1-9][0-9]*$/.test(supplied) : supplied.length === 0) throw new IdentityFailure('precondition_failed', 'continuity_header_invalid');
    if (supplied !== fact) throw new IdentityFailure('identity_revision_conflict', 'continuity_head_mismatch');
  }
}

// ---- identity step-up proof (HMAC, 5 min, bound to session + action) --------------------

interface StepUpPayload {
  userId: string;
  sessionPublicId: string;
  role: IdentityRole;
  iamRevision: number;
  authzRevision: number;
  action: string;
  intentDigest: string;
  verifiedAt: number;
  expiresAt: number;
}

// Replay-bound community proof (admin commandDigest pattern on the identity face):
// the mint request's intent {kind, provider} is digested into the payload and every
// consumption re-derives the digest from the actual command, so a proof minted for
// one command can never be replayed against another.
export function identityIntentDigest(intent: IdentityStepUpIntent): string {
  const canonical = JSON.stringify({ kind: intent.kind, provider: intent.provider });
  return createHash('sha256').update(canonical).digest('hex');
}

// BA4-P2/主张2: the hand-rolled OAuth engine left the runtime. OAuth state/PKCE
// rows no longer enter the engine verification table (private business state in a
// BA table is forbidden); when real providers land they ride the official
// genericOAuth plugin through the passport plugin registry (apps/api/src/passport-plugins.ts).

export function mintIdentityStepUp(secret: string, payload: Omit<StepUpPayload, 'action' | 'intentDigest' | 'verifiedAt' | 'expiresAt'>,
  intent: IdentityStepUpIntent, now: number): string {
  const full: StepUpPayload = { ...payload, action: 'identity:command', intentDigest: identityIntentDigest(intent), verifiedAt: now, expiresAt: now + IDENTITY_STEP_UP_TTL_MS };
  const body = bytesToBase64url(utf8Encoder.encode(JSON.stringify(full)));
  const signature = createHmac('sha256', secret).update(body).digest('base64url');
  return `${body}.${signature}`;
}

export function verifyIdentityStepUp(secret: string, token: unknown, resolution: IdentityResolution, now: number,
  intent: IdentityStepUpIntent): void {
  if (typeof token !== 'string' || !token.includes('.')) throw new IdentityFailure('precondition_failed', 'step_up_missing');
  const [body, signature] = token.split('.');
  const expected = createHmac('sha256', secret).update(body).digest('base64url');
  const left = utf8Encoder.encode(signature ?? '');
  const right = utf8Encoder.encode(expected);
  if (left.length !== right.length || !timingSafeEqual(left, right)) {
    throw new IdentityFailure('precondition_failed', 'step_up_invalid');
  }
  let payload: StepUpPayload;
  try { payload = JSON.parse(new TextDecoder().decode(base64urlToBytes(body))) as StepUpPayload; } catch {
    throw new IdentityFailure('precondition_failed', 'step_up_invalid');
  }
  if (payload.action !== 'identity:command' || payload.intentDigest !== identityIntentDigest(intent)
    || payload.userId !== resolution.userId
    || payload.sessionPublicId !== resolution.sessionPublicId || payload.role !== resolution.role
    || payload.iamRevision !== resolution.iamRevision || payload.authzRevision !== resolution.authzRevision
    || !Number.isFinite(payload.verifiedAt) || payload.verifiedAt > now || payload.verifiedAt < now - IDENTITY_STEP_UP_TTL_MS
    || payload.expiresAt <= now || payload.expiresAt > payload.verifiedAt + IDENTITY_STEP_UP_TTL_MS) {
    throw new IdentityFailure('precondition_failed', 'step_up_stale');
  }
}

// ---- provider definitions (server/providers.mjs order preserved; contract §2.3) ---------

interface ProviderDefinition {
  id: IdentityProviderId;
  name: string;
  // P4 (addendum R4): bilibili moves from the custom reserve to the generic
  // bridge adapter (self-hosted icyux/bili-auth OAuth bridge). The DB CHECK
  // (0024:85) already admits 'generic'; the frozen contract DTO label stays
  // untouched (packages/contracts is not a P4 write area).
  adapter: 'oauth2' | 'qq' | 'wechat' | 'custom' | 'generic';
  authorizeUrl: string;
  tokenUrl: string;
  profileUrl: string;
  scopes: string;
  subjectField: string;
  nameField?: string;
  pkce: boolean;
}

export const PROVIDER_DEFINITIONS: Readonly<Record<IdentityProviderId, ProviderDefinition>> = Object.freeze({
  google: { id: 'google', name: 'Google', adapter: 'oauth2', authorizeUrl: 'https://accounts.google.com/o/oauth2/v2/auth', tokenUrl: 'https://oauth2.googleapis.com/token', profileUrl: 'https://openidconnect.googleapis.com/v1/userinfo', scopes: 'openid profile email', subjectField: 'sub', pkce: true },
  microsoft: { id: 'microsoft', name: 'Microsoft', adapter: 'oauth2', authorizeUrl: 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize', tokenUrl: 'https://login.microsoftonline.com/common/oauth2/v2.0/token', profileUrl: 'https://graph.microsoft.com/oidc/userinfo', scopes: 'openid profile email', subjectField: 'sub', pkce: true },
  // P4 (addendum R4): generic bridge adapter. The endpoint paths are pinned by
  // icyux/bili-auth at commit c0fe76b094be3d3a5b64b1200eaf72dc774549be (v0.7.3,
  // doc/oauth.md + server/service/oauth.py + server/service/user_info.py); the
  // origin is the self-hosted instance (BILI_AUTH_ORIGIN) resolved at assembly
  // time by provider-assembly.ts. Subject = the Bilibili user id verbatim; the
  // bridge names that field `uid` (same numeric id the contract calls mid,
  // L1 §2.3 "subject 原样保持"). The bridge has no PKCE and no scope parameter
  // (source-verified: authorize.js drops code_challenge; the token endpoint
  // takes client_id/client_secret/code only) — pkce stays false honestly.
  bilibili: { id: 'bilibili', name: '哔哩哔哩', adapter: 'generic', authorizeUrl: '/oauth/authorize', tokenUrl: '/oauth/access_token', profileUrl: '/api/user', scopes: '', subjectField: 'uid', nameField: 'name', pkce: false },
  qq: { id: 'qq', name: 'QQ', adapter: 'qq', authorizeUrl: 'https://graph.qq.com/oauth2.0/authorize', tokenUrl: 'https://graph.qq.com/oauth2.0/token', profileUrl: 'https://graph.qq.com/user/get_user_info', scopes: 'get_user_info', subjectField: 'openid', pkce: false },
  wechat: { id: 'wechat', name: '微信', adapter: 'wechat', authorizeUrl: 'https://open.weixin.qq.com/connect/qrconnect', tokenUrl: 'https://api.weixin.qq.com/sns/oauth2/access_token', profileUrl: 'https://api.weixin.qq.com/sns/userinfo', scopes: 'snsapi_login', subjectField: 'openid', pkce: false },
  // 开放平台＝openaccount.xiaohongshu.com（用户 2026-11-25 纠正）。其 OAuth2 为授权码＋PKCE
  // （app-to-app）与 Device Grant（Web，服务端轮询），所有接入形态均不需要 redirect_uri，
  // subject＝per-app open_id。故非浏览器重定向插件：保留 custom 适配器与空重定向端点（诚实），
  // Web 登录须设备授权流适配另卡；不套 google/github 的 redirect 模型。
  xiaohongshu: { id: 'xiaohongshu', name: '小红书', adapter: 'custom', authorizeUrl: '', tokenUrl: '', profileUrl: '', scopes: '', subjectField: 'open_id', pkce: false },
  // PROVIDER_REDIRECT_URI_DESIGN §5/§7: GitHub OAuth App does not support PKCE
  // (code_challenge is ignored server-side); CSRF relies on state + client_secret.
  github: { id: 'github', name: 'GitHub', adapter: 'oauth2', authorizeUrl: 'https://github.com/login/oauth/authorize', tokenUrl: 'https://github.com/login/oauth/access_token', profileUrl: 'https://api.github.com/user', scopes: 'read:user user:email', subjectField: 'id', nameField: 'login', pkce: false },
});

interface ProviderConfigRow {
  provider: IdentityProviderId;
  name: string;
  adapter: string;
  enabled: number;
  reason: string | null;
  client_id: string | null;
  client_secret: string | null;
  callback_url: string | null;
  scopes: string | null;
  updated_at_ms: number;
}

const PROVIDER_CONFIG_COLUMNS = 'provider, name, adapter, enabled, reason, client_id, client_secret, callback_url, scopes, updated_at_ms';

function maskConfigValue(value: string): string {
  if (value.length <= 4) return '*'.repeat(Math.max(6, value.length));
  return `${value.slice(0, 2)}${'*'.repeat(Math.max(4, value.length - 4))}${value.slice(-2)}`;
}

// P4 (RESEARCH_FREEZE §3 verdict table): per-platform honest unavailable facts
// that outrank the stored row reason. The 0024 seed bytes stay frozen (the seed
// still carries the pre-P4 reserve text); the runtime surfaces the current
// verdict instead. xiaohongshu has no third-party login product at all;
// bilibili waits for the self-hosted bridge deployment and its credentials.
const PROVIDER_PLATFORM_REASONS: Partial<Readonly<Record<IdentityProviderId, string>>> = Object.freeze({
  xiaohongshu: '平台无第三方登录产品',
  bilibili: '自托管 bili-auth OAuth 桥待部署/凭据',
});

export function providerUnavailableReason(row: ProviderConfigRow): string {
  return PROVIDER_PLATFORM_REASONS[row.provider]
    ?? row.reason
    ?? (PROVIDER_DEFINITIONS[row.provider].adapter === 'custom' ? '预留接口，需官方授权资质及适配配置' : '等待配置平台应用凭据');
}

// ---- P4 bili-auth bridge readiness (addendum R3 circuit breaker) -------------------------
//
// The self-hosted bili-auth instance is an external service dependency. Its
// readiness is an assembly fact (BILI_AUTH_ORIGIN managed variable + health
// probe), never a D1 row: the worker assembly registers the probe outcome here
// before serving requests, and every provider gate/face reads the same fact.
// Default = unassembled/unhealthy, so any graph that never registered the bridge
// (local dev, tests, flag-off) keeps bilibili honestly disabled.
export interface BiliAuthBridgeState {
  // Validated https origin of the self-hosted instance; null = not assembled.
  origin: string | null;
  // Last probe outcome (GET /api/status → {status:'up'}); false = degraded/down.
  healthy: boolean;
  // Probe timestamp (ms); 0 = never probed.
  checkedAt: number;
  // Honest degradation detail when unhealthy (probe failure class, no secrets).
  detail: string | null;
}

let biliAuthBridgeState: BiliAuthBridgeState = { origin: null, healthy: false, checkedAt: 0, detail: null };

export function setBiliAuthBridgeState(next: BiliAuthBridgeState): void {
  biliAuthBridgeState = { ...next };
}

export function getBiliAuthBridgeState(): Readonly<BiliAuthBridgeState> {
  return biliAuthBridgeState;
}

// The bridge is ready only when an origin is assembled AND the last probe saw
// the instance up. Unreachable/degraded → the bilibili gate answers
// provider_disabled (honest circuit breaker) without touching other providers.
export function biliAuthBridgeReady(origin: string | null): boolean {
  return origin !== null && biliAuthBridgeState.origin === origin && biliAuthBridgeState.healthy;
}

export function biliAuthBridgeUnavailableReason(origin: string | null): string {
  const state = biliAuthBridgeState;
  if (origin === null) return PROVIDER_PLATFORM_REASONS.bilibili ?? '自托管 bili-auth OAuth 桥待部署/凭据';
  if (state.origin !== origin) return 'B 站企业 OAuth 桥健康状态待读取';
  return state.detail ?? '自托管 bili-auth OAuth 桥不可达，已熔断降级';
}

// BA-4 E-4 (freeze §16): the passport health face lists all seven platforms with
// their honest enabled/reason facts (production keeps enabled=0 until credentials).
// P4 (addendum R3): bilibili's effective enablement additionally requires the
// self-hosted bridge assembled and healthy — the face never advertises a
// provider the gate would reject.
async function resolveBiliProviderFace(db: D1Database | undefined, row: ProviderConfigRow | undefined,
  secret: string | undefined, biliAuthOrigin: string | null): Promise<BiliProviderFace> {
  const config = await readPassportBiliConfig(db);
  const mode = config?.active_mode ?? 'disabled';
  if (mode === 'bili_auth') {
    const enabled = await embeddedBiliCredentialsReady(config, secret);
    return { mode, enabled, reason: enabled ? 'ready' : '内嵌 B 站验证配置尚未就绪' };
  }
  if (mode === 'enterprise_api') {
    const enabled = Boolean(row?.enabled === 1 && row.client_id && row.client_secret?.trim() && biliAuthBridgeReady(biliAuthOrigin));
    return { mode, enabled, reason: enabled ? 'ready' : biliAuthBridgeUnavailableReason(biliAuthOrigin) };
  }
  return { mode, enabled: false, reason: 'B 站登录已停用' };
}

export async function passportProviderFaces(db: D1Database | undefined, secret?: string, biliAuthOrigin: string | null = null): Promise<{ id: IdentityProviderId; enabled: boolean; reason: string; mode?: BiliAuthMode }[]> {
  const rows = db ? (await db.prepare(`SELECT ${PROVIDER_CONFIG_COLUMNS} FROM identity_provider_config`).all<ProviderConfigRow>()).results ?? [] : [];
  const byId = new Map(rows.map(row => [row.provider, row]));
  const bili = await resolveBiliProviderFace(db, byId.get('bilibili'), secret, biliAuthOrigin);
  return IDENTITY_PROVIDER_IDS.map(id => {
    if (id === 'bilibili') return { id, ...bili };
    const row = byId.get(id);
    const enabled = Boolean(row && row.enabled === 1 && row.client_id && row.client_secret);
    const reason = enabled ? 'ready' : providerUnavailableReason(row ?? { provider: id, reason: null } as ProviderConfigRow);
    return { id, enabled, reason };
  });
}

// ---- D1 multi-write flows (contract §4.3; each is batch-atomic or guarded) --------------

export interface OAuthProfileIdentity {
  provider: IdentityProviderId;
  subject: string;
  displayName: string;
  email: string | null;
  emailVerified: boolean;
}

interface AccountRow { id: string; userId: string; providerId: string; accountId: string; password: string | null }

// P4 (addendum R3): enabled=1 AND credentials ready → the row passes to the
// real official flow (the HTTP producer rides the engine social surface once
// the P4 integration patch lands). Every other state answers an honest
// per-provider provider_disabled + reason. For the generic bilibili bridge the
// credentials alone are not enough: the self-hosted instance must be assembled
// (BILI_AUTH_ORIGIN) and its last health probe must be up — the circuit breaker
// degrades only this provider, never the others.
export async function requireEnabledProvider(db: D1Database, provider: IdentityProviderId, biliAuthOrigin: string | null = null): Promise<ProviderConfigRow> {
  if (provider === 'bilibili') {
    const mode = (await readPassportBiliConfig(db))?.active_mode ?? 'disabled';
    if (mode !== 'enterprise_api') throw new IdentityFailure('provider_disabled', mode === 'bili_auth' ? 'provider_mode_conflict' : 'B 站登录已停用');
  }
  const row = await first<ProviderConfigRow>(
    db.prepare(`SELECT ${PROVIDER_CONFIG_COLUMNS} FROM identity_provider_config WHERE provider = ?`).bind(provider),
    'provider config unreadable',
  );
  if (!row) throw new IdentityFailure('provider_unknown', 'not_configured');
  if (row.enabled !== 1 || !row.client_id || !row.client_secret) {
    throw new IdentityFailure('provider_disabled', providerUnavailableReason(row));
  }
  if (provider === 'bilibili' && !biliAuthBridgeReady(biliAuthOrigin)) {
    throw new IdentityFailure('provider_disabled', biliAuthBridgeUnavailableReason(biliAuthOrigin));
  }
  return row;
}


// Flow 5 (account unlink): last-login-method protection + guarded single delete.
export async function unlinkAccount(
  db: D1Database,
  userId: string,
  provider: IdentityProviderId,
): Promise<{ ok: true; removedAt: string } | { ok: false; code: IdentityErrorCode; detailCode: string }> {
  const counts = await first<{ n: number }>(
    db.prepare('SELECT count(*) AS n FROM account WHERE userId = ?').bind(userId),
    'account count failed',
  );
  if (!counts) throw new IamUnavailableError('account count unreadable');
  if (counts.n <= 1) return { ok: false, code: 'last_login_method_protected', detailCode: 'last_login_method' };
  const target = await first<AccountRow>(
    db.prepare('SELECT id, userId, providerId, accountId, password FROM account WHERE userId = ? AND providerId = ?').bind(userId, provider),
    'account lookup failed',
  );
  if (!target) return { ok: false, code: 'provider_unknown', detailCode: 'not_linked' };
  let deleted: D1Result<unknown>;
  try {
    // The count predicate is evaluated by the DELETE itself. A second
    // concurrent unlink therefore cannot remove the final login method after
    // the pre-read above has observed more than one row.
    deleted = await db.prepare(`DELETE FROM account
      WHERE id = ? AND userId = ? AND providerId = ?
        AND (SELECT count(*) FROM account WHERE userId = ?) > 1`)
      .bind(target.id, userId, provider, userId).run();
  } catch (error) {
    // Delete-only flow: failure leaves the link in place (default-deny for the caller).
    return { ok: false, code: 'precondition_failed', detailCode: `delete_failed:${String(error).slice(0, 60)}` };
  }
  if (Number(deleted.meta?.changes ?? 0) !== 1) {
    // A zero-row conditional delete is a rejection, never a successful unlink.
    // Re-read only to preserve the existing public distinction between the last
    // method and an already-unlinked provider.
    const remaining = await first<{ n: number }>(
      db.prepare('SELECT count(*) AS n FROM account WHERE userId = ?').bind(userId),
      'account count failed after conditional delete',
    );
    if (!remaining) throw new IamUnavailableError('account count unreadable after conditional delete');
    if (remaining.n <= 1) return { ok: false, code: 'last_login_method_protected', detailCode: 'last_login_method' };
    const stillLinked = await first<{ id: string }>(
      db.prepare('SELECT id FROM account WHERE id = ? AND userId = ? AND providerId = ?').bind(target.id, userId, provider),
      'account lookup failed after conditional delete',
    );
    if (!stillLinked) return { ok: false, code: 'provider_unknown', detailCode: 'not_linked' };
    return { ok: false, code: 'precondition_failed', detailCode: 'delete_conflict' };
  }
  return { ok: true, removedAt: new Date(Date.now()).toISOString() };
}

// BA4-P2: session rotation left with the hand-rolled OAuth engine — engine
// sessions are created only by the official handler now.

// ---- revocation: auth_revision CAS + session purge in one batch (ba2 mirror) -------------

export interface IdentityControlCommand {
  actorId: string;
  userId: string;
  kind: 'role' | 'ban' | 'unban';
  desired: { role: IdentityRole; status: 'active' | 'suspended' };
  expectedIamRevision: number;
}

export type ControlRejectionCode = 'iam_revision_conflict' | 'precondition_failed' | 'last_active_admin' | 'not_authorized' | 'not_found';

// BA-4 E-2 (freeze §9): the engine control adapter appends its receipt-ledger
// insert to the SAME atomic batch as the CAS update + session purge, so a lost
// CAS never leaves a receipt behind and a receipt never lands without the write.
// The callback receives the settled outcome facts; on rejection the extra
// statements run as their own batch (the rejected receipt is still durable).
export interface IdentityControlOutcome {
  outcome: 'applied' | 'rejected';
  rejectionCode: ControlRejectionCode | null;
  iamRevision: number;
  observed?: { role: string; status: string };
}

const IDENTITY_CONTROL_LAST_ADMIN_GUARD =
  "SELECT json(CASE WHEN EXISTS(SELECT 1 FROM user WHERE role = 'admin' AND status = 'active') THEN 'true' ELSE 'identity requires an active admin' END) AS complete";

export async function applyIdentityControlCommand(
  db: D1Database,
  command: IdentityControlCommand,
  now: () => number = Date.now,
  extraStatements?: (result: IdentityControlOutcome) => D1PreparedStatement[],
): Promise<IdentityControlOutcome> {
  if (!Number.isSafeInteger(command.expectedIamRevision) || command.expectedIamRevision < 1) {
    throw new IdentityFailure('precondition_failed', 'revision_invalid');
  }
  const actor = await first<UserRow>(
    db.prepare('SELECT id, name, displayUsername, role, status, auth_revision FROM user WHERE id = ?').bind(command.actorId),
    'actor unreadable',
  );
  if (!actor || actor.role !== 'admin' || actor.status !== 'active') {
    throw new IdentityFailure('not_authorized', 'actor_not_active_admin');
  }
  const target = await first<UserRow>(
    db.prepare('SELECT id, name, displayUsername, role, status, auth_revision FROM user WHERE id = ?').bind(command.userId),
    'target unreadable',
  );
  if (!target) throw new IdentityFailure('not_authorized', 'user_not_found');
  let rejection: ControlRejectionCode | null = null;
  if (target.auth_revision !== command.expectedIamRevision) rejection = 'iam_revision_conflict';
  else if ((command.kind === 'role' && command.desired.status !== target.status)
    || (command.kind !== 'role' && command.desired.role !== target.role)) rejection = 'precondition_failed';
  else if (target.role === 'admin' && target.status === 'active'
    && (command.desired.role !== 'admin' || command.desired.status !== 'active')) {
    const admins = await first<{ n: number }>(
      db.prepare("SELECT count(*) AS n FROM user WHERE role = 'admin' AND status = 'active'").bind(),
      'admin count unreadable',
    );
    if (!admins || admins.n <= 1) rejection = 'last_active_admin';
  }
  if (rejection) {
    const result: IdentityControlOutcome = { outcome: 'rejected', rejectionCode: rejection, iamRevision: target.auth_revision, observed: { role: target.role, status: target.status } };
    const extra = extraStatements?.(result) ?? [];
    if (extra.length) await db.batch(extra);
    return result;
  }
  // The actor predicate is evaluated inside the target UPDATE, preserving a
  // permitted self-demotion while another active admin remains. The immediate
  // changes() guard then pins results[0] to that UPDATE.
  const iso = new Date(now()).toISOString();
  const applied: IdentityControlOutcome = { outcome: 'applied', rejectionCode: null, iamRevision: target.auth_revision + 1 };
  let results: unknown[];
  try {
    results = await db.batch([
      db.prepare(`UPDATE user SET role = ?, status = ?, auth_revision = auth_revision + 1, updatedAt = ?
        WHERE id = ? AND auth_revision = ? AND role = ? AND status = ?
          AND EXISTS(SELECT 1 FROM user AS actor WHERE actor.id = ? AND actor.role = 'admin' AND actor.status = 'active')`)
        .bind(command.desired.role, command.desired.status, iso, command.userId, target.auth_revision, target.role, target.status,
          command.actorId),
      db.prepare(IDENTITY_REVISION_CAS_GUARD),
      db.prepare(IDENTITY_CONTROL_LAST_ADMIN_GUARD),
      db.prepare('DELETE FROM session WHERE userId = ?').bind(command.userId),
      ...(extraStatements?.(applied) ?? []),
    ]);
  } catch (error) {
    if (isIdentityRevisionCasFailure(error)) {
      throw new IamUnavailableError('CAS update missed (concurrent revocation conflict, deny-first)');
    }
    throw error;
  }
  const changes = Number((results[0] as { meta?: { changes?: unknown } } | undefined)?.meta?.changes ?? 0);
  if (changes !== 1) throw new IamUnavailableError('CAS update missed (concurrent revocation conflict, deny-first)');
  return applied;
}

// Revoke by public session id (ADR §4): enumerate the user's stored digests and
// delete the matching row. Delete-only + idempotent.
export async function revokeSessionByPublicId(db: D1Database, userId: string, sessionPublicId: string): Promise<number> {
  const rows = await db.prepare('SELECT token FROM session WHERE userId = ?').bind(userId).all<{ token: string }>();
  for (const row of rows.results ?? []) {
    if (sessionPublicIdFor(row.token) === sessionPublicId) {
      await db.prepare('DELETE FROM session WHERE token = ?').bind(row.token).run();
      return 1;
    }
  }
  return 0;
}

// ---- provider configuration domain (S6-SYSTEM-01, contract §4.5) -------------------------

async function systemRevision(db: D1Database): Promise<number> {
  const row = await first<{ revision: number }>(
    db.prepare('SELECT revision FROM identity_system_state WHERE singleton = 1').bind(),
    'identity system revision unreadable',
  );
  if (!row || !Number.isSafeInteger(row.revision) || row.revision < 1) {
    throw new IamUnavailableError('identity system revision missing');
  }
  return row.revision;
}

function providerConfigDto(row: ProviderConfigRow): AdminIdentityProviderConfig {
  const enabled = row.enabled === 1 && Boolean(row.client_id && row.client_secret);
  return {
    id: row.provider,
    name: row.name,
    adapter: IDENTITY_PROVIDER_ADAPTERS[row.provider],
    enabled,
    reason: enabled ? null : providerUnavailableReason(row),
    clientIdMasked: row.client_id ? maskConfigValue(row.client_id) : null,
    callbackUrl: row.callback_url,
    scopes: row.scopes,
    updatedAt: row.updated_at_ms > 0 ? new Date(row.updated_at_ms).toISOString() : null,
  };
}

export async function adminSystemConfig(db: D1Database): Promise<AdminIdentitySystemConfig> {
  const revision = await systemRevision(db);
  const rows = await db.prepare(`SELECT ${PROVIDER_CONFIG_COLUMNS} FROM identity_provider_config`).all<ProviderConfigRow>();
  const byId = new Map((rows.results ?? []).map((row) => [row.provider, row]));
  const providers = IDENTITY_PROVIDER_IDS.map((id) => {
    const row = byId.get(id);
    if (!row) throw new IamUnavailableError(`provider ${id} config missing`);
    return providerConfigDto(row);
  });
  const config: AdminIdentitySystemConfig = {
    contractVersion: COMMUNITY_CONTRACT_VERSION,
    schemaVersion: IDENTITY_SCHEMA_VERSION,
    revision,
    providers,
    invariants: {
      cookieCacheEnabled: false,
      statelessEnabled: false,
      secondaryStorageEnabled: false,
      summaryOnly: true,
      implicitLinkingDisabled: true,
    },
  };
  if (!parseAdminIdentitySystemConfig(config)) throw new IamUnavailableError('admin system config failed DTO validation');
  return config;
}

const AUDIT_INSERT = `INSERT INTO identity_admin_audit
  (audit_id, actor_id, actor_role, action, target_kind, target_id, reason, metadata_json, created_at)
  VALUES (?, ?, 'admin', 'identity:system:update', ?, ?, ?, ?, ?)`;

// D1 has no interactive transactions. This ordered statement is therefore part
// of each write batch: it aborts the batch when the immediately preceding CAS
// updates zero rows, rolling back config, audit, and step-up consumption together.
const IDENTITY_REVISION_CAS_GUARD =
  "SELECT json(CASE WHEN changes() = 1 THEN 'true' ELSE 'identity revision conflict' END) AS complete";

function isIdentityRevisionCasFailure(error: unknown): boolean {
  // SQLite/D1 reports the invalid-JSON branch as "malformed JSON"; some local
  // drivers include the guard literal in the error text. Both identify this
  // deliberate in-batch CAS abort, while normal audit/step-up failures remain
  // distinguishable and continue through their existing error paths.
  const message = String(error);
  return /identity revision conflict|malformed JSON/i.test(message);
}

function identityRevisionConflict(expectedRevision: number): { ok: false; code: 'identity_revision_conflict'; detailCode: string } {
  return { ok: false, code: 'identity_revision_conflict', detailCode: `expected ${expectedRevision} observed changed` };
}

// Admin provider update: revision CAS + config patch + audit in one atomic batch.
export async function adminProviderUpdate(
  db: D1Database,
  actorId: string,
  command: AdminIdentityProviderUpdateCommand,
  now: () => number = Date.now,
  consumption?: D1PreparedStatement,
): Promise<{ ok: true; provider: IdentityProviderId; revision: number; updatedAt: string; secretUpdated: false } | { ok: false; code: IdentityErrorCode; detailCode: string }> {
  const revision = await systemRevision(db);
  if (command.expectedRevision !== revision) {
    return { ok: false, code: 'identity_revision_conflict', detailCode: `expected ${command.expectedRevision} observed ${revision}` };
  }
  const row = await first<ProviderConfigRow>(
    db.prepare(`SELECT ${PROVIDER_CONFIG_COLUMNS} FROM identity_provider_config WHERE provider = ?`).bind(command.provider),
    'provider config unreadable',
  );
  if (!row) return { ok: false, code: 'provider_unknown', detailCode: 'not_configured' };
  const at = now();
  const nextEnabled = command.patch.enabled === undefined ? row.enabled : (command.patch.enabled ? 1 : 0);
  if (command.provider === 'bilibili') {
    const mode = (await readPassportBiliConfig(db))?.active_mode ?? 'disabled';
    if (nextEnabled !== Number(mode === 'enterprise_api')) {
      return { ok: false, code: 'provider_disabled', detailCode: 'provider_mode_conflict' };
    }
  }
  const nextClientId = command.patch.clientId ?? row.client_id;
  const nextCallback = command.patch.callbackUrl === undefined ? row.callback_url : command.patch.callbackUrl;
  const nextScopes = command.patch.scopes === undefined ? row.scopes : command.patch.scopes;
  const reason = nextEnabled === 1 ? null : (row.reason ?? '等待配置平台应用凭据');
  const auditId = `iau-${at}-${command.provider}-${actorId.slice(0, 8)}`;
  try {
    await db.batch([
      // The CAS and both zero-row guards are in this same ordered batch. A
      // stale writer fails before config/audit/consumption can commit; any
      // later failure rolls the whole batch back as well.
      db.prepare('UPDATE identity_system_state SET revision = revision + 1 WHERE singleton = 1 AND revision = ?').bind(revision),
      db.prepare(IDENTITY_REVISION_CAS_GUARD),
      db.prepare('UPDATE identity_provider_config SET enabled = ?, client_id = ?, callback_url = ?, scopes = ?, reason = ?, updated_at_ms = ? WHERE provider = ?')
        .bind(nextEnabled, nextClientId, nextCallback, nextScopes, reason, at, command.provider),
      db.prepare(IDENTITY_REVISION_CAS_GUARD),
      // Step-up consumption, configuration write, revision CAS and audit commit
      // atomically: an unconsumable proof rejects the whole command (media:retry
      // template, unified Admin command pattern).
      ...(consumption ? [consumption] : []),
      db.prepare(AUDIT_INSERT)
        .bind(auditId, actorId, 'identity_provider', command.provider, 'provider configuration updated',
          JSON.stringify({ patch: command.patch, expectedRevision: command.expectedRevision }), at),
    ]);
  } catch (error) {
    const message = String(error);
    if (message.includes('passport_bili_provider_mode_conflict')) return { ok: false, code: 'provider_disabled', detailCode: 'provider_mode_conflict' };
    if (isIdentityRevisionCasFailure(error)) return identityRevisionConflict(command.expectedRevision);
    if (/CHECK constraint|UNIQUE constraint failed: identity_admin_audit/i.test(message)) {
      return { ok: false, code: 'precondition_failed', detailCode: message.slice(0, 80) };
    }
    throw error;
  }
  return { ok: true, provider: command.provider, revision: revision + 1, updatedAt: new Date(at).toISOString(), secretUpdated: false };
}

// Admin provider secret: server-managed channel only; stored, never echoed.
export async function adminProviderSecret(
  db: D1Database,
  actorId: string,
  command: AdminIdentityProviderSecretCommand,
  now: () => number = Date.now,
  consumption?: D1PreparedStatement,
): Promise<{ ok: true; provider: IdentityProviderId; revision: number; updatedAt: string; secretUpdated: true } | { ok: false; code: IdentityErrorCode; detailCode: string }> {
  const revision = await systemRevision(db);
  if (command.expectedRevision !== revision) {
    return { ok: false, code: 'identity_revision_conflict', detailCode: `expected ${command.expectedRevision} observed ${revision}` };
  }
  const row = await first<ProviderConfigRow>(
    db.prepare(`SELECT ${PROVIDER_CONFIG_COLUMNS} FROM identity_provider_config WHERE provider = ?`).bind(command.provider),
    'provider config unreadable',
  );
  if (!row) return { ok: false, code: 'provider_unknown', detailCode: 'not_configured' };
  const at = now();
  const auditId = `iau-${at}-${command.provider}-secret-${actorId.slice(0, 8)}`;
  try {
    await db.batch([
      // Keep the secret CAS under the same fail-closed zero-row guards as the
      // non-secret provider patch; consumption and audit remain in this batch.
      db.prepare('UPDATE identity_system_state SET revision = revision + 1 WHERE singleton = 1 AND revision = ?').bind(revision),
      db.prepare(IDENTITY_REVISION_CAS_GUARD),
      db.prepare('UPDATE identity_provider_config SET client_secret = ?, updated_at_ms = ? WHERE provider = ?').bind(command.clientSecret, at, command.provider),
      db.prepare(IDENTITY_REVISION_CAS_GUARD),
      ...(consumption ? [consumption] : []),
      db.prepare(AUDIT_INSERT)
        .bind(auditId, actorId, 'identity_provider', command.provider, 'provider secret rotated via managed channel',
          JSON.stringify({ secretUpdated: true, expectedRevision: command.expectedRevision }), at),
    ]);
  } catch (error) {
    if (isIdentityRevisionCasFailure(error)) return identityRevisionConflict(command.expectedRevision);
    if (String(error).includes('passport_bili_provider_mode_conflict')) return { ok: false, code: 'provider_disabled', detailCode: 'provider_mode_conflict' };
    throw error;
  }
  return { ok: true, provider: command.provider, revision: revision + 1, updatedAt: new Date(at).toISOString(), secretUpdated: true };
}

// ---- community link flows -----------------------------------------------------------------

function subjectFingerprint(providerId: string, subject: string): string {
  const seed = `${providerId}:${subject}`;
  const head = seed.slice(0, 4).replace(/[^A-Za-z0-9:_-]/g, '_');
  return `${head}${'*'.repeat(Math.max(8, Math.min(44, seed.length)))}`;
}

export async function identityLinkStatus(db: D1Database, resolution: IdentityResolution, secret?: string, biliAuthOrigin: string | null = null): Promise<IdentityLinkStatus> {
  const accounts = await db.prepare('SELECT providerId, accountId, createdAt FROM account WHERE userId = ? ORDER BY createdAt, providerId')
    .bind(resolution.userId)
    .all<{ providerId: string; accountId: string; createdAt: string }>();
  const rows = (accounts.results ?? []);
  const credential = await first<{ n: number }>(
    db.prepare("SELECT count(*) AS n FROM account WHERE userId = ? AND providerId = 'credential'").bind(resolution.userId),
    'credential lookup failed',
  );
  if (!credential) throw new IamUnavailableError('credential lookup unreadable');
  const configs = await db.prepare(`SELECT ${PROVIDER_CONFIG_COLUMNS} FROM identity_provider_config`).all<ProviderConfigRow>();
  const byId = new Map((configs.results ?? []).map((row) => [row.provider, row]));
  const bili = await resolveBiliProviderFace(db, byId.get('bilibili'), secret, biliAuthOrigin);
  const providers = IDENTITY_PROVIDER_IDS.map((id) => {
    const row = byId.get(id);
    if (!row) throw new IamUnavailableError(`provider ${id} config missing`);
    const enabled = id === 'bilibili' ? bili.enabled : row.enabled === 1 && Boolean(row.client_id && row.client_secret);
    return {
      id, name: row.name, adapter: IDENTITY_PROVIDER_ADAPTERS[id], enabled,
      reason: enabled ? null
        : id === 'bilibili' ? bili.reason
        : providerUnavailableReason(row),
    };
  });
  const oauthRows = rows.filter((row) => (IDENTITY_PROVIDER_IDS as readonly string[]).includes(row.providerId));
  const status: IdentityLinkStatus = {
    contractVersion: COMMUNITY_CONTRACT_VERSION,
    schemaVersion: IDENTITY_SCHEMA_VERSION,
    actorId: resolution.userId,
    iamRevision: resolution.iamRevision,
    authzRevision: resolution.authzRevision,
    usernameLogin: { available: credential.n > 0 },
    links: oauthRows.map((row) => ({
      provider: row.providerId as IdentityProviderId,
      subjectFingerprint: subjectFingerprint(row.providerId, row.accountId),
      linkedAt: new Date(row.createdAt).toISOString(),
      isLastLoginMethod: rows.length === 1,
    })),
    providers,
  };
  if (!parseIdentityLinkStatus(status)) throw new IamUnavailableError('link status failed DTO validation');
  return status;
}

// ---- runtime assembly ----------------------------------------------------------------------

type AuthRequestDiagnostic =
  | { phase: 'context_rejected' | 'handler_rejected'; category: 'iam_unavailable' | 'error' | 'non_error' }
  | { phase: 'engine_5xx'; category: 'http_5xx'; status: number };
type AuthRequestObserver = (diagnostic: AuthRequestDiagnostic) => void;

function authRejectionCategory(error: unknown) {
  if (error instanceof IamUnavailableError) return 'iam_unavailable';
  return error instanceof Error ? 'error' : 'non_error';
}

function reportAuthRequestDiagnostic(observe: AuthRequestObserver, diagnostic: () => AuthRequestDiagnostic | undefined): void {
  try {
    const entry = diagnostic();
    if (entry) observe(entry);
  } catch {
    // Building or emitting a diagnostic must leave the original outcome intact.
  }
}

export interface IdentityAuthentication {
  handle(request: Request): Promise<Response>;
  ready(): Promise<void>;
  // BA4-P2-A2: the official verified session read (engine getSession with the
  // caller's cookie). Null = unauthenticated. The accepted harmless behavior:
  // official cleanup may delete expired sessions during verification.
  resolveVerified(cookieHeader: string | null): Promise<VerifiedSessionFacts | null>;
  updateDisplayName(request: Request, displayName: string): Promise<void>;
  // P2 (addendum R2): avatar URL projection rides the same engine single writer.
  updateImage(request: Request, image: string | null): Promise<void>;
  // Trusted, server-only consumption and completion of a matched challenge.
  completeBiliLogin?(request: Request, proof: BiliLoginProof): Promise<Response>;
}

export interface IdentityRuntime {
  authentication: IdentityAuthentication;
  internal: {
    db: D1Database;
    secret: string;
    now: () => number;
    // P4: the engine baseURL (passport origin). The login/link producers ride the
    // engine social surface through the authentication port and must address it
    // at its own baseURL, not the API host the community producer arrived on.
    baseURL: string;
    biliAuthOrigin?: string | null;
    // Keep engine-issued login cookies on the same production policy as the
    // Better Auth assembly (cross-subdomain Domain and Secure/prefix choice).
    cookieDomain?: string;
    secureCookies?: boolean;
    // BA-4 §7/§11: the registration gate fact, surfaced for the compat session face.
    registrationEnabled: boolean;
    // EMAIL_VERIFICATION_FREEZE §1: the egress port fact for the account faces.
    emailDelivery?: import('./email-delivery.ts').EmailDeliveryPort;
  };
  handleAuthRequest: (request: Request, observe?: AuthRequestObserver) => Promise<Response>;
  resolve: (cookieHeader: string | null) => Promise<
    { session: null; suspended?: boolean } | { session: SessionRow; user: UserRow; resolution: IdentityResolution }
  >;
}

export interface CreateIdentityRuntimeOptions extends IdentityRuntimeOptions {
  authentication?: IdentityAuthentication;
}

export function createIdentityRuntime(options: CreateIdentityRuntimeOptions): IdentityRuntime {
  if (typeof options.secret !== 'string' || new TextEncoder().encode(options.secret).byteLength < 32) {
    throw new Error('IDENTITY_ENGINE secret must be at least 32 bytes');
  }
  // Worker injects the adapter explicitly. Preserve the legacy local Node factory.
  const authentication = options.authentication ?? createBetterAuthAdapter(options);
  return {
    authentication,
    internal: {
      db: options.db,
      secret: options.secret,
      now: options.now ?? Date.now,
      baseURL: options.baseURL,
      biliAuthOrigin: options.biliAuthOrigin ?? null,
      registrationEnabled: options.registrationEnabled !== false,
      ...(options.cookieDomain !== undefined ? { cookieDomain: options.cookieDomain } : {}),
      ...(options.secureCookies !== undefined ? { secureCookies: options.secureCookies } : {}),
      ...(options.emailDelivery ? { emailDelivery: options.emailDelivery } : {}),
    },
    handleAuthRequest: async (request, observe) => {
      if (!observe) return authentication.handle(request);

      try {
        await authentication.ready();
      } catch (error) {
        reportAuthRequestDiagnostic(observe, () => ({ phase: 'context_rejected', category: authRejectionCategory(error) }));
        throw error;
      }

      let response: Response;
      try {
        response = await authentication.handle(request);
      } catch (error) {
        reportAuthRequestDiagnostic(observe, () => ({ phase: 'handler_rejected', category: authRejectionCategory(error) }));
        throw error;
      }

      reportAuthRequestDiagnostic(observe, () => {
        const status = response.status;
        return status >= 500 && status < 600 ? { phase: 'engine_5xx', category: 'http_5xx', status } : undefined;
      });
      return response;
    },
    // BA4-P2-A2: official verification first, deny-first business facts second.
    resolve: async (cookieHeader: string | null) =>
      resolveIdentitySession(options.db, await authentication.resolveVerified(cookieHeader), options.now ?? Date.now),
  };
}
