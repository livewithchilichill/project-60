// S5 motion contract (lwcc.motion.v1): Live Photos dual-track uploads, natural-week
// quota (Asia/Shanghai) with append-only credits, and external video click-to-embed.
// Frozen per docs/development/s5/S5_L1_CONTRACT_FREEZE.md (commit 34bedf4):
// - §2.2 LIVE_PHOTO_POLICY carries the full split caps; INITIAL_MOTION_POLICY in v2.ts
//   stays untouched.
// - §6.1 parseExternalVideoUrl is the single source of the YouTube/Bilibili whitelist
//   and canonical embedUrl construction.
// - §7.1 error envelope matches ApiError ({ error: { code, message, requestId, detailCode? } },
//   no ok:false); the frozen part is the detailCode -> HTTP status mapping.
// - Admin policy/credit commands freeze nativeVideoEnabled as literal false; Edge maps a
//   raw `nativeVideoEnabled: true` payload to 422 NATIVE_VIDEO_DISABLED before parsing.
import { COMMUNITY_CONTRACT_VERSION } from './v2.ts';
import type { MediaAssetView } from './media-v2.ts';
import { MEDIA_MOTION_CODECS, MEDIA_MOTION_MIME_TYPES } from './media-v2.ts';

export { COMMUNITY_CONTRACT_VERSION };
export const MOTION_SCHEMA_VERSION = 'lwcc.motion.v1' as const;
export const MOTION_VERSION_HEADER = 'X-LWCC-Motion-Version' as const;

export const LIVE_PHOTO_POLICY = Object.freeze({
  maxStillInputBytes: 15_000_000,
  maxMotionInputBytes: 8_000_000,
  maxDurationMs: 3_000,
  durationToleranceMs: 50,
  maxDimension: 1920,
  allowedStillMimeTypes: Object.freeze(['image/jpeg', 'image/png', 'image/webp', 'image/avif'] as const),
  allowedMotionMimeTypes: MEDIA_MOTION_MIME_TYPES,
  allowedMotionCodecs: MEDIA_MOTION_CODECS,
  allowedFtypBrands: Object.freeze(['isom', 'iso2', 'mp41', 'mp42', 'avc1', 'qt  '] as const),
  weeklyAttachmentLimit: 5,
  maxActiveAttempts: 2,
  maxLivePhotosPerPost: 1,
  nativeVideoEnabled: false as const,
  uploadAttemptTtlSeconds: 900,
  quotaTimezone: 'Asia/Shanghai',
  quotaWeekStartsOn: 'monday',
});

export const MOTION_ENDPOINTS = Object.freeze({
  uploadUrl: '/api/community/media/live-photo/upload-url',
  uploadStill: '/api/community/media/live-photo/upload/:assetId/still',
  uploadMotion: '/api/community/media/live-photo/upload/:assetId/motion',
  finalize: '/api/community/media/live-photo/finalize',
  motionPreview: '/api/community/media/assets/:assetId/motion-preview',
  motion: '/api/community/media/assets/:assetId/motion',
  quota: '/api/community/media/motion/quota',
  externalVideo: '/api/community/media/external-video',
  adminPolicy: '/api/admin/media/motion/policy',
  adminCredits: '/api/admin/media/motion/credits',
} as const);

// §7.1 detailCode -> HTTP status. error.code derives from the Edge ApiError set.
export const MOTION_ERROR_STATUS = Object.freeze({
  MOTION_PAYLOAD_TOO_LARGE: 413,
  UNSUPPORTED_MOTION_CONTAINER: 415,
  MOTION_DURATION_EXCEEDED: 422,
  MOTION_DIMENSIONS_EXCEEDED: 422,
  INVALID_EXTERNAL_VIDEO_URL: 422,
  NATIVE_VIDEO_DISABLED: 422,
  MOTION_WEEKLY_QUOTA_EXCEEDED: 429,
  MOTION_ACTIVE_ATTEMPTS_EXCEEDED: 429,
  MEDIA_ASSET_NOT_PUBLIC: 404,
  REVISION_CONFLICT: 409,
} as const);
export type MotionErrorDetailCode = keyof typeof MOTION_ERROR_STATUS;

export interface MotionQuotaView {
  weekKey: string;
  usedCount: number;
  effectiveLimit: number;
  remainingCount: number;
  activeAttempts: number;
  maxActiveAttempts: number;
  bonusCredits: number;
  nextResetAt: string;
}

export interface MotionPolicyView {
  revision: number;
  weeklyAttachmentLimit: number;
  maxActiveAttempts: number;
  maxDurationMs: number;
  durationToleranceMs: number;
  maxStillInputBytes: number;
  maxMotionInputBytes: number;
  maxDimension: number;
  maxLivePhotosPerPost: number;
  nativeVideoEnabled: false;
  updatedAt: string | null;
}

export interface MotionUploadUrlRequest {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof MOTION_SCHEMA_VERSION;
  stillMime: string;
  stillBytes: number;
  motionMime: string;
  motionBytes: number;
  declaredDurationMs?: number;
  altText?: string;
}

export interface MotionUploadUrlReceipt {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof MOTION_SCHEMA_VERSION;
  assetId: string;
  attemptId: string;
  uploadExpiresAt: string;
  stillUploadUrl: string;
  motionUploadUrl: string;
  uploadToken: string;
  quota: MotionQuotaView;
}

export interface MotionTrackUploadReceipt {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof MOTION_SCHEMA_VERSION;
  assetId: string;
  track: 'still' | 'motion';
  byteLength: number;
}

export interface MotionFinalizeRequest {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof MOTION_SCHEMA_VERSION;
  assetId: string;
  attemptId?: string;
}

export interface MotionFinalizeReceipt {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof MOTION_SCHEMA_VERSION;
  asset: MediaAssetView;
  quota: MotionQuotaView;
}

export interface MotionQuotaResponse {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof MOTION_SCHEMA_VERSION;
  quota: MotionQuotaView;
  policy: MotionPolicyView;
}

export interface ExternalVideoRefView {
  id: string;
  provider: 'youtube' | 'bilibili';
  videoId: string;
  canonicalUrl: string;
  embedUrl: string;
  title: string;
}

export interface ExternalVideoRequest {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof MOTION_SCHEMA_VERSION;
  url: string;
  title?: string;
}

export interface ExternalVideoRegistrationReceipt {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof MOTION_SCHEMA_VERSION;
  externalVideo: ExternalVideoRefView;
}

export interface MotionAuditLogView {
  auditId: string;
  actorId: string;
  action: 'motion:policy:update' | 'motion:credit:grant';
  targetKind: 'motion_policy' | 'motion_credit';
  targetId: string;
  reason: string;
  createdAt: string;
}

export interface MotionPolicyResponse {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof MOTION_SCHEMA_VERSION;
  policy: MotionPolicyView;
  auditLogs: readonly MotionAuditLogView[];
}

export interface MotionPolicyUpdateCommand {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof MOTION_SCHEMA_VERSION;
  expectedRevision: number;
  weeklyAttachmentLimit: number;
  maxActiveAttempts: number;
  nativeVideoEnabled: false;
  reason: string;
}

export interface MotionPolicyReceipt {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof MOTION_SCHEMA_VERSION;
  action: 'motion:policy:update';
  policy: MotionPolicyView;
  replayed: boolean;
  appliedAt: string;
}

export interface MotionCreditView {
  entryId: string;
  userDid: string;
  weekKey: string;
  delta: number;
  reason: string;
  expiresAtMs: number;
  createdAtMs: number;
}

export interface MotionCreditsResponse {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof MOTION_SCHEMA_VERSION;
  credits: readonly MotionCreditView[];
  auditLogs: readonly MotionAuditLogView[];
}

export interface MotionCreditGrantCommand {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof MOTION_SCHEMA_VERSION;
  userDid: string;
  deltaCredits: number;
  reason: string;
  weekKey?: string;
}

export interface MotionCreditGrantReceipt {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof MOTION_SCHEMA_VERSION;
  action: 'motion:credit:grant';
  credit: MotionCreditView;
  quota: MotionQuotaView;
  replayed: boolean;
  appliedAt: string;
}

export interface MotionErrorBody {
  error: { code: string; message: string; requestId: string; detailCode?: MotionErrorDetailCode };
}

type Data = Record<string, unknown>;
const WEEK_KEY_PATTERN = /^\d{4}-\d{2}-\d{2}$/;
const URL_PATTERN = /^https:\/\/[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]+$/;
const YOUTUBE_ID_PATTERN = /^[A-Za-z0-9_-]{11}$/;
const BILIBILI_BV_PATTERN = /^BV[A-Za-z0-9]{10}$/;
const BILIBILI_AV_PATTERN = /^av[1-9][0-9]{0,19}$/;

function object(value: unknown): value is Data {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null);
}
function exact(value: unknown, keys: readonly string[]): value is Data {
  return object(value) && Reflect.ownKeys(value).length === keys.length && keys.every((key) => {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    return descriptor !== undefined && Object.hasOwn(descriptor, 'value') && descriptor.enumerable;
  });
}
function dataCopy(value: unknown, ancestors = new Set<object>(), depth = 0, budget = { left: 16_384 }): unknown {
  if (--budget.left < 0 || depth > 12) throw new TypeError('Invalid motion data');
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return value;
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value !== 'object' || ancestors.has(value)) throw new TypeError('Invalid motion data');
  const array = Array.isArray(value), prototype = Object.getPrototypeOf(value);
  if (array ? prototype !== Array.prototype : prototype !== Object.prototype && prototype !== null) throw new TypeError('Invalid motion data');
  const keys = Reflect.ownKeys(value), length = array ? Object.getOwnPropertyDescriptor(value, 'length') : null;
  if (array ? !length || !Object.hasOwn(length, 'value') || !integer(length.value, 0, 64)
    || keys.length !== length.value + 1 : keys.length > 32) throw new TypeError('Invalid motion data');
  const result: Data | unknown[] = array ? [] : {};
  ancestors.add(value);
  for (const key of keys) {
    if (array && key === 'length') continue;
    if (typeof key !== 'string' || ['__proto__', 'prototype', 'constructor', 'toJSON'].includes(key)
      || (array && (!/^(0|[1-9][0-9]*)$/.test(key) || Number(key) >= length!.value))) throw new TypeError('Invalid motion data');
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || !descriptor.enumerable) throw new TypeError('Invalid motion data');
    Object.defineProperty(result, key, {
      value: dataCopy(descriptor.value, ancestors, depth + 1, budget),
      enumerable: true, configurable: true, writable: true,
    });
  }
  ancestors.delete(value);
  return result;
}
function decoded<T>(value: unknown, valid: (copy: unknown) => boolean): T | null {
  try {
    if (Object.getOwnPropertyDescriptor(Object.prototype, 'toJSON')
      || Object.getOwnPropertyDescriptor(Array.prototype, 'toJSON')) return null;
    const copy = dataCopy(value);
    return valid(copy) ? copy as T : null;
  } catch { return null; }
}
function id(value: unknown): value is string {
  return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_:-]{0,127}$/.test(value);
}
function text(value: unknown, max: number, required = true): value is string {
  return typeof value === 'string' && value.length <= max * 2 && value === value.normalize('NFC')
    && !/[\uD800-\uDFFF]/u.test(value) && !/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(value)
    && [...value].length <= max && (!required || value.trim().length > 0);
}
function time(value: unknown): value is string {
  return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)
    && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;
}
function integer(value: unknown, min = 1, max = Number.MAX_SAFE_INTEGER): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= min && value <= max;
}
function oneOf<T extends string>(value: unknown, values: readonly T[]): value is T {
  return typeof value === 'string' && (values as readonly string[]).includes(value);
}
function matches(value: unknown, pattern: RegExp): value is string {
  return typeof value === 'string' && pattern.exec(value)?.[0] === value;
}
function version(value: unknown): boolean {
  return value === COMMUNITY_CONTRACT_VERSION;
}
type MotionUrlConstructor = new (value: string) => { protocol: string; hostname: string; username: string; password: string; port: string; pathname: string; search: string; searchParams: { get(name: string): string | null; toString(): string } };
function httpsUrl(value: unknown): value is string {
  return typeof value === 'string' && value.length <= 2048 && URL_PATTERN.test(value);
}
function parseUrl(value: string): InstanceType<MotionUrlConstructor> | null {
  const StandardUrl = (globalThis as unknown as { URL?: MotionUrlConstructor }).URL;
  if (!StandardUrl) return null;
  try { return new StandardUrl(value); } catch { return null; }
}
function weekKey(value: unknown): value is string {
  if (!matches(value, WEEK_KEY_PATTERN)) return false;
  const parsed = new Date(`${value}T00:00:00.000Z`);
  return Number.isFinite(parsed.getTime()) && parsed.toISOString().startsWith(value) && parsed.getUTCDay() === 1;
}

// ---- §6.1 External video URL whitelist (single source for Edge + Community client) ----

export interface ExternalVideoParsed {
  provider: 'youtube' | 'bilibili';
  videoId: string;
  canonicalUrl: string;
  embedUrl: string;
}

const YOUTUBE_HOSTS = new Set(['www.youtube.com', 'youtube.com', 'm.youtube.com', 'youtu.be']);
const BILIBILI_HOSTS = new Set(['www.bilibili.com', 'bilibili.com', 'm.bilibili.com']);

export function parseExternalVideoUrl(value: unknown): ExternalVideoParsed | null {
  if (!httpsUrl(value)) return null;
  const url = parseUrl(value);
  if (!url) return null;
  if (url.username || url.password || url.port) return null;
  const host = url.hostname.toLowerCase();
  let provider: 'youtube' | 'bilibili'; let videoId: string; let canonicalUrl: string; let embedUrl: string;
  if (YOUTUBE_HOSTS.has(host)) {
    if (host === 'youtu.be') {
      const candidate = url.pathname.slice(1).split('/')[0] ?? '';
      if (!YOUTUBE_ID_PATTERN.test(candidate)) return null;
      videoId = candidate;
    } else if (url.pathname === '/watch') {
      const candidate = url.searchParams.get('v') ?? '';
      if (!YOUTUBE_ID_PATTERN.test(candidate) || url.searchParams.toString() !== `v=${candidate}`) return null;
      videoId = candidate;
    } else if (url.pathname.startsWith('/shorts/')) {
      const candidate = url.pathname.slice('/shorts/'.length).split('/')[0] ?? '';
      if (!YOUTUBE_ID_PATTERN.test(candidate)) return null;
      videoId = candidate;
    } else return null;
    provider = 'youtube';
    canonicalUrl = `https://www.youtube.com/watch?v=${videoId}`;
    embedUrl = `https://www.youtube-nocookie.com/embed/${videoId}?autoplay=1&rel=0`;
  } else if (BILIBILI_HOSTS.has(host)) {
    const match = /^\/video\/([A-Za-z0-9]+)\/?$/.exec(url.pathname);
    if (!match) return null;
    const candidate = match[1];
    const page = url.searchParams.get('p');
    if (!(page === null || page === '1')) return null;
    if (url.search && !(url.search === '?p=1')) return null;
    if (BILIBILI_BV_PATTERN.test(candidate)) {
      videoId = candidate;
      embedUrl = `https://player.bilibili.com/player.html?bvid=${videoId}&page=1&autoplay=1&danmaku=0`;
    } else if (BILIBILI_AV_PATTERN.test(candidate)) {
      videoId = candidate;
      embedUrl = `https://player.bilibili.com/player.html?aid=${videoId.slice(2)}&page=1&autoplay=1&danmaku=0`;
    } else return null;
    provider = 'bilibili';
    canonicalUrl = `https://www.bilibili.com/video/${videoId}`;
  } else return null;
  return { provider, videoId, canonicalUrl, embedUrl };
}

// ---- DTO parsers ----

// effectiveLimit is Admin-configurable (§2.2: 1..100), so the standalone quota view
// validates only internal consistency; parsers that ship quota alongside a policy view
// cross-check effectiveLimit === policy.weeklyAttachmentLimit + bonusCredits.
function validQuota(value: unknown): value is MotionQuotaView {
  if (!exact(value, ['weekKey', 'usedCount', 'effectiveLimit', 'remainingCount', 'activeAttempts',
    'maxActiveAttempts', 'bonusCredits', 'nextResetAt'])) return false;
  if (!weekKey(value.weekKey) || !integer(value.usedCount, 0) || !integer(value.effectiveLimit, 1, 1000)
    || value.remainingCount !== Math.max(0, value.effectiveLimit - value.usedCount)
    || !integer(value.activeAttempts, 0, 10) || !integer(value.maxActiveAttempts, 1, 10)
    || value.activeAttempts > value.maxActiveAttempts
    || !integer(value.bonusCredits, 0, value.effectiveLimit - LIVE_PHOTO_POLICY.weeklyAttachmentLimit < 0 ? 0 : 1000)
    || !time(value.nextResetAt)) return false;
  return true;
}
function quotaMatchesPolicy(quota: MotionQuotaView, policy: MotionPolicyView): boolean {
  return quota.effectiveLimit === policy.weeklyAttachmentLimit + quota.bonusCredits;
}

function validPolicy(value: unknown): value is MotionPolicyView {
  if (!exact(value, ['revision', 'weeklyAttachmentLimit', 'maxActiveAttempts', 'maxDurationMs', 'durationToleranceMs',
    'maxStillInputBytes', 'maxMotionInputBytes', 'maxDimension', 'maxLivePhotosPerPost', 'nativeVideoEnabled', 'updatedAt'])) return false;
  return integer(value.revision, 1)
    && integer(value.weeklyAttachmentLimit, 1, 100)
    && integer(value.maxActiveAttempts, 1, 10)
    && value.maxDurationMs === LIVE_PHOTO_POLICY.maxDurationMs
    && value.durationToleranceMs === LIVE_PHOTO_POLICY.durationToleranceMs
    && value.maxStillInputBytes === LIVE_PHOTO_POLICY.maxStillInputBytes
    && value.maxMotionInputBytes === LIVE_PHOTO_POLICY.maxMotionInputBytes
    && value.maxDimension === LIVE_PHOTO_POLICY.maxDimension
    && value.maxLivePhotosPerPost === 1
    && value.nativeVideoEnabled === false
    && (value.updatedAt === null || time(value.updatedAt));
}

function validAuditLog(value: unknown): value is MotionAuditLogView {
  if (!exact(value, ['auditId', 'actorId', 'action', 'targetKind', 'targetId', 'reason', 'createdAt'])) return false;
  if (!id(value.auditId) || !id(value.actorId)) return false;
  if (!oneOf(value.action, ['motion:policy:update', 'motion:credit:grant'])) return false;
  if (!oneOf(value.targetKind, ['motion_policy', 'motion_credit'])) return false;
  if (!id(value.targetId) || !text(value.reason, 200, false) || !time(value.createdAt)) return false;
  if ((value.action === 'motion:policy:update') !== (value.targetKind === 'motion_policy')) return false;
  return true;
}

function validCredit(value: unknown): value is MotionCreditView {
  if (!exact(value, ['entryId', 'userDid', 'weekKey', 'delta', 'reason', 'expiresAtMs', 'createdAtMs'])) return false;
  return id(value.entryId) && id(value.userDid) && weekKey(value.weekKey)
    && integer(value.delta, 1) && text(value.reason, 200, true)
    && integer(value.expiresAtMs, 1) && integer(value.createdAtMs, 1)
    && value.expiresAtMs > value.createdAtMs;
}

function validVersioned(value: Data): boolean {
  return version(value.contractVersion) && value.schemaVersion === MOTION_SCHEMA_VERSION;
}

export function parseMotionUploadUrlRequest(value: unknown): MotionUploadUrlRequest | null {
  return decoded(value, (copy) => {
    const hasDeclared = object(copy) && Object.hasOwn(copy, 'declaredDurationMs');
    const hasAlt = object(copy) && Object.hasOwn(copy, 'altText');
    const keys = ['contractVersion', 'schemaVersion', 'stillMime', 'stillBytes', 'motionMime', 'motionBytes'];
    if (hasDeclared) keys.push('declaredDurationMs');
    if (hasAlt) keys.push('altText');
    if (!exact(copy, keys) || !validVersioned(copy)) return false;
    if (!oneOf(copy.stillMime, LIVE_PHOTO_POLICY.allowedStillMimeTypes)
      || !oneOf(copy.motionMime, LIVE_PHOTO_POLICY.allowedMotionMimeTypes)) return false;
    if (!integer(copy.stillBytes, 1, LIVE_PHOTO_POLICY.maxStillInputBytes)
      || !integer(copy.motionBytes, 1, LIVE_PHOTO_POLICY.maxMotionInputBytes)) return false;
    if (hasDeclared && (copy.declaredDurationMs === null || !integer(copy.declaredDurationMs, 1,
      LIVE_PHOTO_POLICY.maxDurationMs + LIVE_PHOTO_POLICY.durationToleranceMs))) return false;
    if (hasAlt && !text(copy.altText, 300, false)) return false;
    return true;
  }) as MotionUploadUrlRequest | null;
}

export function parseMotionUploadUrlReceipt(value: unknown): MotionUploadUrlReceipt | null {
  return decoded(value, (copy) => exact(copy, ['contractVersion', 'schemaVersion', 'assetId', 'attemptId',
    'uploadExpiresAt', 'stillUploadUrl', 'motionUploadUrl', 'uploadToken', 'quota'])
    && validVersioned(copy) && id(copy.assetId) && id(copy.attemptId) && time(copy.uploadExpiresAt)
    && httpsUrl(copy.stillUploadUrl) && httpsUrl(copy.motionUploadUrl)
    && typeof copy.uploadToken === 'string' && copy.uploadToken.length >= 16 && copy.uploadToken.length <= 512
    && validQuota(copy.quota)) as MotionUploadUrlReceipt | null;
}

export function parseMotionTrackUploadReceipt(value: unknown): MotionTrackUploadReceipt | null {
  return decoded(value, (copy) => exact(copy, ['contractVersion', 'schemaVersion', 'assetId', 'track', 'byteLength'])
    && validVersioned(copy) && id(copy.assetId) && oneOf(copy.track, ['still', 'motion'])
    && (copy.track === 'still'
      ? integer(copy.byteLength, 1, LIVE_PHOTO_POLICY.maxStillInputBytes)
      : integer(copy.byteLength, 1, LIVE_PHOTO_POLICY.maxMotionInputBytes))) as MotionTrackUploadReceipt | null;
}

export function parseMotionFinalizeRequest(value: unknown): MotionFinalizeRequest | null {
  return decoded(value, (copy) => {
    const hasAttempt = object(copy) && Object.hasOwn(copy, 'attemptId');
    if (!exact(copy, hasAttempt ? ['contractVersion', 'schemaVersion', 'assetId', 'attemptId']
      : ['contractVersion', 'schemaVersion', 'assetId']) || !validVersioned(copy)) return false;
    if (!id(copy.assetId)) return false;
    return !hasAttempt || id(copy.attemptId);
  }) as MotionFinalizeRequest | null;
}

export function parseMotionFinalizeReceipt(value: unknown): MotionFinalizeReceipt | null {
  return decoded(value, (copy) => exact(copy, ['contractVersion', 'schemaVersion', 'asset', 'quota'])
    && validVersioned(copy) && object(copy.asset) && object(copy.quota)) as MotionFinalizeReceipt | null;
}

export function parseMotionQuotaResponse(value: unknown): MotionQuotaResponse | null {
  return decoded(value, (copy) => exact(copy, ['contractVersion', 'schemaVersion', 'quota', 'policy'])
    && validVersioned(copy) && validQuota(copy.quota) && validPolicy(copy.policy)
    && quotaMatchesPolicy(copy.quota as MotionQuotaView, copy.policy as MotionPolicyView)) as MotionQuotaResponse | null;
}

export function parseExternalVideoRequest(value: unknown): ExternalVideoRequest | null {
  return decoded(value, (copy) => {
    const hasTitle = object(copy) && Object.hasOwn(copy, 'title');
    if (!exact(copy, hasTitle ? ['contractVersion', 'schemaVersion', 'url', 'title']
      : ['contractVersion', 'schemaVersion', 'url']) || !validVersioned(copy)) return false;
    if (!parseExternalVideoUrl(copy.url)) return false;
    return !hasTitle || text(copy.title, 200, false);
  }) as ExternalVideoRequest | null;
}

export function parseExternalVideoRegistrationReceipt(value: unknown): ExternalVideoRegistrationReceipt | null {
  return decoded(value, (copy) => {
    if (!exact(copy, ['contractVersion', 'schemaVersion', 'externalVideo']) || !validVersioned(copy)) return false;
    const video = copy.externalVideo;
    if (!exact(video, ['id', 'provider', 'videoId', 'canonicalUrl', 'embedUrl', 'title'])) return false;
    if (!id(video.id) || !video.id.startsWith('extv_')) return false;
    if (video.provider !== 'youtube' && video.provider !== 'bilibili') return false;
    if (!text(video.videoId, 32, true) || !httpsUrl(video.canonicalUrl) || !httpsUrl(video.embedUrl)
      || !text(video.title, 200, false)) return false;
    return video.embedUrl.startsWith(video.provider === 'youtube'
      ? 'https://www.youtube-nocookie.com/embed/' : 'https://player.bilibili.com/player.html?');
  }) as ExternalVideoRegistrationReceipt | null;
}

export function parseMotionPolicyResponse(value: unknown): MotionPolicyResponse | null {
  return decoded(value, (copy) => {
    if (!exact(copy, ['contractVersion', 'schemaVersion', 'policy', 'auditLogs']) || !validVersioned(copy)) return false;
    if (!validPolicy(copy.policy) || !Array.isArray(copy.auditLogs) || copy.auditLogs.length > 100) return false;
    return copy.auditLogs.every((item: unknown) => validAuditLog(item));
  }) as MotionPolicyResponse | null;
}

export function parseMotionPolicyUpdateCommand(value: unknown): MotionPolicyUpdateCommand | null {
  return decoded(value, (copy) => exact(copy, ['contractVersion', 'schemaVersion', 'expectedRevision',
    'weeklyAttachmentLimit', 'maxActiveAttempts', 'nativeVideoEnabled', 'reason'])
    && validVersioned(copy) && integer(copy.expectedRevision, 1)
    && integer(copy.weeklyAttachmentLimit, 1, 100) && integer(copy.maxActiveAttempts, 1, 10)
    && copy.nativeVideoEnabled === false && text(copy.reason, 200, true)) as MotionPolicyUpdateCommand | null;
}

export function parseMotionPolicyReceipt(value: unknown): MotionPolicyReceipt | null {
  return decoded(value, (copy) => exact(copy, ['contractVersion', 'schemaVersion', 'action', 'policy', 'replayed', 'appliedAt'])
    && validVersioned(copy) && copy.action === 'motion:policy:update' && validPolicy(copy.policy)
    && typeof copy.replayed === 'boolean' && time(copy.appliedAt)) as MotionPolicyReceipt | null;
}

export function parseMotionCreditsResponse(value: unknown): MotionCreditsResponse | null {
  return decoded(value, (copy) => {
    if (!exact(copy, ['contractVersion', 'schemaVersion', 'credits', 'auditLogs']) || !validVersioned(copy)) return false;
    if (!Array.isArray(copy.credits) || copy.credits.length > 200 || !Array.isArray(copy.auditLogs) || copy.auditLogs.length > 100) return false;
    return copy.credits.every((item: unknown) => validCredit(item))
      && copy.auditLogs.every((item: unknown) => validAuditLog(item));
  }) as MotionCreditsResponse | null;
}

export function parseMotionCreditGrantCommand(value: unknown): MotionCreditGrantCommand | null {
  return decoded(value, (copy) => {
    const hasWeekKey = object(copy) && Object.hasOwn(copy, 'weekKey');
    if (!exact(copy, hasWeekKey ? ['contractVersion', 'schemaVersion', 'userDid', 'deltaCredits', 'reason', 'weekKey']
      : ['contractVersion', 'schemaVersion', 'userDid', 'deltaCredits', 'reason']) || !validVersioned(copy)) return false;
    if (!id(copy.userDid) || !integer(copy.deltaCredits, 1, 100) || !text(copy.reason, 200, true)) return false;
    return !hasWeekKey || weekKey(copy.weekKey);
  }) as MotionCreditGrantCommand | null;
}

export function parseMotionCreditGrantReceipt(value: unknown): MotionCreditGrantReceipt | null {
  return decoded(value, (copy) => exact(copy, ['contractVersion', 'schemaVersion', 'action', 'credit', 'quota', 'replayed', 'appliedAt'])
    && validVersioned(copy) && copy.action === 'motion:credit:grant'
    && validCredit(copy.credit) && validQuota(copy.quota)
    && typeof copy.replayed === 'boolean' && time(copy.appliedAt)) as MotionCreditGrantReceipt | null;
}

export function parseMotionError(value: unknown): MotionErrorBody | null {
  return decoded(value, (copy) => {
    if (!exact(copy, ['error']) || !object(copy.error)) return false;
    const error = copy.error;
    if (!exact(error, ['code', 'message', 'requestId', 'detailCode'])) return false;
    if (typeof error.code !== 'string' || error.code.length === 0 || error.code.length > 64) return false;
    if (!text(error.message, 300) || !id(error.requestId)) return false;
    return error.detailCode === null || oneOf(error.detailCode, Object.keys(MOTION_ERROR_STATUS));
  }) as MotionErrorBody | null;
}
