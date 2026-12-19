import { decryptBiliCredential } from './passport-bili-crypto.ts';

export type BiliAuthMode = 'disabled' | 'bili_auth' | 'enterprise_api';
export type BiliAuthMethod = 'dm' | 'danmaku';
export type BiliChallengeStatus = 'pending' | 'verified' | 'expired' | 'revoked' | 'failed';

export type BiliFlowBinding = { mode: 'bili_auth'; revision: number }
  | { mode: 'enterprise_api'; revision: number; origin: string };
export type BiliLoginBinding = BiliFlowBinding & { uid: string };

export function readBiliEnterpriseBinding(value: unknown): Extract<BiliFlowBinding, { mode: 'enterprise_api' }> | null {
  if (typeof value !== 'object' || value === null) return null;
  const { mode, revision, origin } = value as Record<string, unknown>;
  return mode === 'enterprise_api' && typeof revision === 'number' && Number.isSafeInteger(revision)
    && revision > 0 && typeof origin === 'string' ? { mode, revision, origin } : null;
}

export interface BiliChallengeRow {
  id: string;
  token_hash: string;
  code: string;
  method: BiliAuthMethod;
  intent: 'login' | 'link';
  user_id: string | null;
  next_url: string;
  status: BiliChallengeStatus;
  bili_uid: string;
  bili_name: string;
  bili_face: string;
  created_at_ms: number;
  expires_at_ms: number;
  verified_at_ms: number | null;
}

// This is an in-process port argument, produced only after collecting a
// matching message. The engine consumes the row before issuing any cookies.
export interface BiliLoginProof {
  challengeId: string;
  tokenHash: string;
  revision: number;
  uid: string;
  name: string;
  face: string;
  checkedAt: number;
}

export interface PassportBiliConfig {
  active_mode: BiliAuthMode;
  dm_enabled: number;
  danmaku_enabled: number;
  default_method: BiliAuthMethod;
  bot_cookie_enc: string;
  proxy_url?: string;
  proxy_secret_enc?: string;
  bot_refresh_token_enc: string;
  bot_uid: string;
  bot_name: string;
  bot_face: string;
  room_input: string;
  real_room_id: string;
  room_title: string;
  room_anchor_name: string;
  code_prefix: string;
  code_ttl_seconds: number;
  guidance_dm: string;
  guidance_danmaku: string;
  last_probe_at: string;
  last_probe_ok: number;
  last_probe_message: string;
  revision: number;
  updated_at: string;
  updated_by: string | null;
}

export async function readPassportBiliConfig(db: D1Database | undefined): Promise<PassportBiliConfig | null> {
  if (!db) return null;
  try {
    return await db.prepare('SELECT * FROM passport_bili_auth_config WHERE singleton = 1').first<PassportBiliConfig>();
  } catch (error) {
    // During an incremental migration the older identity schema can still
    // serve other providers. Bilibili remains disabled until 0036 is present.
    if (/no such table: (?:main\.)?passport_bili_auth_config\b/i.test(String(error))) return null;
    throw error;
  }
}

export function biliMethods(config: PassportBiliConfig): BiliAuthMethod[] {
  return [...(config.danmaku_enabled === 1 ? ['danmaku' as const] : []), ...(config.dm_enabled === 1 ? ['dm' as const] : [])];
}

export function biliNumericId(value: unknown): string {
  const text = typeof value === 'number' && Number.isSafeInteger(value) ? String(value) : typeof value === 'string' ? value : '';
  return /^[1-9][0-9]{0,15}$/.test(text) ? text : '';
}

export function embeddedBiliReady(config: PassportBiliConfig | null): boolean {
  return Boolean(config?.bot_cookie_enc && biliMethods(config).includes(config.default_method)
    && (config.dm_enabled === 0 || biliNumericId(config.bot_uid))
    && (config.danmaku_enabled === 0 || biliNumericId(config.real_room_id)));
}

export async function embeddedBiliCredentialsReady(config: PassportBiliConfig | null, secret: string | undefined): Promise<boolean> {
  if (!config || !secret || !embeddedBiliReady(config)) return false;
  try {
    return Boolean(await decryptBiliCredential(secret, 'cookie', config.bot_cookie_enc));
  } catch { return false; }
}

export async function enterpriseBiliCredentialsReady(db: D1Database): Promise<boolean> {
  return Boolean(await db.prepare(`SELECT 1 FROM identity_provider_config WHERE provider = 'bilibili'
    AND trim(client_id) <> '' AND trim(client_secret) <> ''`).first());
}

export async function isCurrentBiliLogin(db: D1Database, userId: string, binding: BiliLoginBinding): Promise<boolean> {
  return Boolean(await db.prepare(`SELECT 1 FROM passport_bili_auth_config c, account a JOIN user u ON u.id = a.userId
    WHERE c.singleton = 1 AND c.active_mode = ? AND c.revision = ? AND a.providerId = 'bilibili'
      AND a.accountId = ? AND a.userId = ? AND u.status = 'active'`)
    .bind(binding.mode, binding.revision, binding.uid, userId).first());
}

export function publicBiliConfig(config: PassportBiliConfig, ready: boolean) {
  const enabled = config.active_mode === 'bili_auth' && ready;
  return {
    mode: config.active_mode, enabled, ready, methods: enabled ? biliMethods(config) : [],
    defaultMethod: config.default_method, ttlSeconds: config.code_ttl_seconds,
    bot: { uid: config.bot_uid, name: config.bot_name, face: config.bot_face },
    room: { realRoomId: config.real_room_id, title: config.room_title, anchorName: config.room_anchor_name },
    guidanceDm: config.guidance_dm, guidanceDanmaku: config.guidance_danmaku,
  };
}

export type BiliProviderFace = { mode: BiliAuthMode; enabled: boolean; reason: string };
