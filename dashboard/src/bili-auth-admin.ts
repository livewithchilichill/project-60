import { BILI_AUTH_PATH, object } from './api.ts';
import { invalidPassportResponse, unsigned } from './passport-users.ts';
import type { PassportAdminTransport } from './passport-admin-transport.ts';

export const BILI_MODES = ['disabled', 'bili_auth', 'enterprise_api'] as const;
export type BiliMode = typeof BILI_MODES[number];
export const BILI_MODE_LABELS: Record<BiliMode, string> = {
  disabled: '停用', bili_auth: '内嵌 bili-auth（私信 / 弹幕）', enterprise_api: '企业 API（官方 OAuth）',
};
const methods = ['dm', 'danmaku'] as const;
export type BiliMethod = typeof methods[number];
export const BILI_STATUSES = ['pending', 'verified', 'expired', 'revoked', 'failed'] as const;
export type BiliStatus = typeof BILI_STATUSES[number];
export const BILI_STATUS_LABELS: Record<BiliStatus, string> = {
  pending: '待验证', verified: '已验证', expired: '已过期', revoked: '已撤销', failed: '验证失败',
};
export const BILI_METHOD_LABELS: Record<BiliMethod, string> = { dm: '私信验证', danmaku: '弹幕验证' };

export interface BiliAdminConfig {
  mode: BiliMode;
  enabled: boolean;
  ready: boolean;
  enterpriseReady: boolean;
  methods: BiliMethod[];
  dmEnabled: boolean;
  danmakuEnabled: boolean;
  defaultMethod: BiliMethod;
  bot: { uid: string; name: string; face: string };
  room: { realRoomId: string; title: string; anchorName: string };
  roomInput: string;
  codePrefix: string;
  codeTtlSeconds: number;
  ttlSeconds: number;
  guidanceDm: string;
  guidanceDanmaku: string;
  cookieConfigured: boolean;
  cookieMasked: string;
  refreshTokenConfigured: boolean;
  proxyUrl: string;
  proxySecretConfigured: boolean;
  proxySecretMasked: string;
  lastProbe: { at: string; ok: boolean; message: string };
  revision: number;
  identityRevision: number;
  updatedAt: string;
  updatedBy: string | null;
}

const numericId = (value: unknown): value is string => typeof value === 'string' && /^(?:[1-9][0-9]{0,15})?$/.test(value);
const text = (value: unknown): value is string => typeof value === 'string';
const method = (value: unknown): value is BiliMethod => (methods as readonly unknown[]).includes(value);
const mode = (value: unknown): value is BiliMode => (BILI_MODES as readonly unknown[]).includes(value);
const status = (value: unknown): value is BiliStatus => (BILI_STATUSES as readonly unknown[]).includes(value);
const revision = (value: unknown): value is number => unsigned(value) && value > 0;
const dateText = (value: unknown): value is string => text(value) && (!value || Number.isFinite(Date.parse(value)));
const bool = (value: unknown): value is boolean => typeof value === 'boolean';

export function parseBiliAdminConfig(value: unknown): BiliAdminConfig {
  if (!object(value)) invalidPassportResponse();
  const { mode: activeMode, enabled, ready, enterpriseReady, methods: enabledMethods, dmEnabled, danmakuEnabled,
    defaultMethod, bot, room, roomInput, codePrefix, codeTtlSeconds, ttlSeconds, guidanceDm, guidanceDanmaku,
    cookieConfigured, cookieMasked, refreshTokenConfigured, proxyUrl, proxySecretConfigured, proxySecretMasked,
    lastProbe, revision: configRevision, identityRevision, updatedAt, updatedBy } = value;
  if (!mode(activeMode) || !bool(enabled) || !bool(ready) || !bool(enterpriseReady) || !bool(dmEnabled) || !bool(danmakuEnabled)
    || !method(defaultMethod) || !Array.isArray(enabledMethods) || !enabledMethods.every(method)
    || !object(bot) || !numericId(bot.uid) || !text(bot.name) || !text(bot.face)
    || !object(room) || !numericId(room.realRoomId) || !text(room.title) || !text(room.anchorName)
    || !text(roomInput) || !text(codePrefix) || !/^[A-Z0-9]{1,12}$/.test(codePrefix)
    || !unsigned(codeTtlSeconds) || codeTtlSeconds < 60 || codeTtlSeconds > 900 || ttlSeconds !== codeTtlSeconds
    || !text(guidanceDm) || !text(guidanceDanmaku) || !bool(cookieConfigured) || cookieMasked !== (cookieConfigured ? '********' : '')
    || !bool(refreshTokenConfigured) || !object(lastProbe) || !dateText(lastProbe.at) || !bool(lastProbe.ok) || !text(lastProbe.message)
    || !text(proxyUrl) || !bool(proxySecretConfigured) || !text(proxySecretMasked) || proxySecretMasked !== (proxySecretConfigured ? '********' : '')
    || !revision(configRevision) || !revision(identityRevision) || !dateText(updatedAt) || !(updatedBy === null || text(updatedBy))) invalidPassportResponse();
  const expectedMethods = enabled ? [...(danmakuEnabled ? ['danmaku'] : []), ...(dmEnabled ? ['dm'] : [])] : [];
  if (enabled !== (activeMode === 'bili_auth' && ready) || enabledMethods.join(',') !== expectedMethods.join(',')
    || (ready && (!cookieConfigured || !(dmEnabled || danmakuEnabled) || (dmEnabled && !bot.uid) || (danmakuEnabled && !room.realRoomId)
      || (defaultMethod === 'dm' ? !dmEnabled : !danmakuEnabled)))) invalidPassportResponse();
  return { mode: activeMode, enabled, ready, enterpriseReady, methods: enabledMethods, dmEnabled, danmakuEnabled, defaultMethod,
    bot: { uid: bot.uid, name: bot.name, face: bot.face }, room: { realRoomId: room.realRoomId, title: room.title, anchorName: room.anchorName },
    roomInput, codePrefix, codeTtlSeconds, ttlSeconds: codeTtlSeconds, guidanceDm, guidanceDanmaku,
    cookieConfigured, cookieMasked: cookieConfigured ? '********' : '', refreshTokenConfigured,
    proxyUrl, proxySecretConfigured, proxySecretMasked,
    lastProbe: { at: lastProbe.at, ok: lastProbe.ok, message: lastProbe.message }, revision: configRevision, identityRevision, updatedAt, updatedBy };
}

export function parseBiliProbe(value: unknown) {
  if (!object(value) || !(value.danmakuCount === null || unsigned(value.danmakuCount))) invalidPassportResponse();
  return { config: parseBiliAdminConfig(value), danmakuCount: value.danmakuCount };
}

export function changeBiliMode(transport: PassportAdminTransport, config: BiliAdminConfig, next: BiliMode) {
  return transport.write(`${BILI_AUTH_PATH}/mode`, 'PUT', { mode: next, expectedRevision: config.revision, expectedIdentityRevision: config.identityRevision }, value => {
    const saved = parseBiliAdminConfig(value);
    const increment = Number(next !== config.mode);
    if (saved.mode !== next || saved.revision !== config.revision + increment || saved.identityRevision !== config.identityRevision + increment) invalidPassportResponse();
    return saved;
  });
}

export function saveBiliProxy(transport: PassportAdminTransport, config: BiliAdminConfig, patch: { proxyUrl: string; proxySecret?: string }) {
  return transport.write(BILI_AUTH_PATH, 'PUT', { ...patch, expectedRevision: config.revision }, value => {
    const saved = parseBiliAdminConfig(value);
    const url = patch.proxyUrl ? new URL(patch.proxyUrl) : null;
    if (saved.revision !== config.revision + 1 || saved.mode !== config.mode
      || saved.proxyUrl !== (url ? url.origin + url.pathname : '')
      || saved.proxySecretConfigured !== (patch.proxySecret === undefined ? config.proxySecretConfigured : Boolean(patch.proxySecret))) {
      invalidPassportResponse();
    }
    return saved;
  });
}

export interface BiliChallenge {
  id: string;
  method: BiliMethod;
  intent: 'login' | 'link';
  status: BiliStatus;
  userId: string | null;
  biliUid: string;
  biliName: string;
  createdAtMs: number;
  expiresAtMs: number;
  verifiedAtMs: number | null;
}
export interface BiliChallengePage { page: number; pageSize: number; total: number; items: BiliChallenge[] }

export function biliChallengePath(page: number, pageSize: number, filter: BiliStatus | '') {
  return `${BILI_AUTH_PATH}/challenges?page=${page}&pageSize=${pageSize}${filter ? `&status=${filter}` : ''}`;
}

export function parseBiliChallengePage(value: unknown, page: number, pageSize: number, filter: BiliStatus | ''): BiliChallengePage {
  if (!object(value) || value.page !== page || value.pageSize !== pageSize || !unsigned(value.total)
    || !Array.isArray(value.items) || value.items.length > pageSize) invalidPassportResponse();
  const seen = new Set<string>();
  const items: BiliChallenge[] = value.items.map(row => {
    if (!object(row)) invalidPassportResponse();
    const { id, method: channel, intent, status: state, userId, biliUid, biliName, createdAtMs, expiresAtMs, verifiedAtMs } = row;
    if (!text(id) || !/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(id) || seen.has(id)
      || !method(channel) || !(intent === 'login' || intent === 'link') || !status(state) || (filter && state !== filter)
      || !(userId === null || text(userId)) || !numericId(biliUid) || !text(biliName) || !unsigned(createdAtMs) || !unsigned(expiresAtMs)
      || expiresAtMs <= createdAtMs || !(verifiedAtMs === null || unsigned(verifiedAtMs))) invalidPassportResponse();
    seen.add(id);
    return { id, method: channel, intent, status: state, userId, biliUid, biliName, createdAtMs, expiresAtMs, verifiedAtMs };
  });
  return { page, pageSize, total: value.total, items };
}
