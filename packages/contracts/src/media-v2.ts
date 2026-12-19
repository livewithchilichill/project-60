import {
  ADMIN_COMMAND_LIMITS, COMMUNITY_CONTRACT_HEADER, COMMUNITY_CONTRACT_VERSION, COMMUNITY_IDENTIFIER_PATTERN,
} from './v2.ts';
import type { ExternalVideoProvider } from './v2.ts';

export { COMMUNITY_CONTRACT_HEADER, COMMUNITY_CONTRACT_VERSION };
export const MEDIA_SCHEMA_VERSION = 'lwcc.media.v1' as const;
export const MEDIA_VERSION_HEADER = 'X-LWCC-Media-Version' as const;

export const MEDIA_IMAGE_CONSTRAINTS = Object.freeze({
  allowedMimeTypes: Object.freeze(['image/jpeg', 'image/png', 'image/webp', 'image/avif'] as const),
  maxInputBytes: 15_000_000,
  maxDimension: 32_768,
  maxTotalPixels: 40_000_000,
  maxAttachmentsPerPost: 20,
  maxAltTextCodePoints: 300,
  uploadSessionTtlSeconds: 900,
  maxOutboxAttempts: 5,
  variants: Object.freeze(['thumb', 'card', 'lightbox'] as const),
});

export const MEDIA_VALIDATION_ERROR_PREFIXES = Object.freeze({
  payloadTooLarge: 'media_payload_too_large: exceeds 15000000 bytes',
  unsupportedFormat: 'media_unsupported_format: unsupported or malformed image bytes',
  dimensionsExceeded: 'media_dimensions_exceeded: image dimensions exceed safety cap',
});

export const MEDIA_ENDPOINTS = Object.freeze({
  uploadUrl: '/api/community/media/upload-url',
  upload: '/api/community/media/upload/:assetId',
  finalize: '/api/community/media/finalize',
  updateAlt: '/api/community/media/assets/:assetId/alt',
  preview: '/api/community/media/assets/:assetId/preview',
  variant: '/api/community/media/assets/:assetId/:variant',
  postMedia: '/api/community/posts/:postId/media',
  adminPostMedia: '/api/admin/posts/:postId/media',
  adminTasks: '/api/admin/media/tasks',
  adminTaskRetry: '/api/admin/media/tasks/:taskId/retry',
  adminReconcile: '/api/admin/media/reconcile',
});

const RESERVED_SUBDOMAIN_LIST = Object.freeze([
  'www', 'api', 'admin', 'dashboard', 'passport', 'auth', 'login', 'sso',
  'media', 'cdn', 'static', 'assets', 'img', 'video', 'stream', 'pouts',
  'map', 'radar', 'groups', 'club', 'clubs', 'i', 'me', 'my', 'u', 'user',
  'users', 'space', 'opensource', 'oss', 'code', 'git', 'mill', 'lab', 'labs',
  'donate', 'pay', 'sponsor', 'support', 'help', 'docs', 'status', 'blog',
  'news', 'mail', 'smtp', 'imap', 'pop', 'ftp', 'ws', 'wss', '707o',
  'chilichill', 'lwcc', 'official', 'root', 'system', 'security', 'abuse',
  'postmaster', 'webmaster',
] as const);

const reservedSubdomainSet = new Set<string>(RESERVED_SUBDOMAIN_LIST);
const readOnlyError = () => { throw new TypeError('RESERVED_SUBDOMAINS is immutable'); };
Object.defineProperties(reservedSubdomainSet, {
  add: { value: readOnlyError, enumerable: false, configurable: false },
  delete: { value: readOnlyError, enumerable: false, configurable: false },
  clear: { value: readOnlyError, enumerable: false, configurable: false },
});
export const RESERVED_SUBDOMAINS: ReadonlySet<string> = Object.freeze(reservedSubdomainSet);

export const SUBDOMAIN_TOPOLOGY = Object.freeze({
  apexDomain: 'livewith.cc',
  mediaHost: 'media.livewith.cc',
  apiHost: 'api.livewith.cc',
  // BA-4 assembly: the Dashboard production host is dashboard.livewith.cc
  // (user decision 2026-11-18; checklist §2.1), and passport is the site-group
  // central identity issuer. Media URLs keep the canonical full path
  // (/api/community/media/assets/...) with only the host prefix swapped.
  adminHost: 'dashboard.livewith.cc',
  passportHost: 'passport.livewith.cc',
  userSubdomainPattern: '^[a-z0-9](?:[a-z0-9-]{1,30}[a-z0-9])?$',
  reservedSubdomains: RESERVED_SUBDOMAINS,
});

const USER_SUBDOMAIN_REGEX = /^[a-z0-9](?:[a-z0-9-]{1,30}[a-z0-9])?$/;
export function isAllowedUserSubdomain(handle: string): boolean {
  return typeof handle === 'string'
    && USER_SUBDOMAIN_REGEX.exec(handle)?.[0] === handle
    && !handle.includes('--')
    && !RESERVED_SUBDOMAINS.has(handle);
}

export const MEDIA_ASSET_STATES = [
  'staged_upload', 'verifying', 'verified_private', 'frozen_private',
  'frozen_public', 'quarantined', 'expired', 'deleted',
] as const;
export type MediaAssetState = typeof MEDIA_ASSET_STATES[number];

export const MEDIA_VARIANT_NAMES = ['thumb', 'card', 'lightbox'] as const;
export type MediaVariantName = typeof MEDIA_VARIANT_NAMES[number];

export const MEDIA_PUBLIC_VARIANT_NAMES = ['thumb', 'card', 'lightbox', 'master'] as const;
export type MediaPublicVariantName = typeof MEDIA_PUBLIC_VARIANT_NAMES[number];

export const MEDIA_OUTBOX_TASK_TYPES = [
  'media.derive_variants', 'media.stage_cleanup', 'media.gc_reconcile',
] as const;
export type MediaOutboxTaskType = typeof MEDIA_OUTBOX_TASK_TYPES[number];

export const MEDIA_OUTBOX_STATES = [
  'pending', 'queued', 'processing', 'succeeded', 'failed_retryable', 'dlq',
] as const;
export type MediaOutboxState = typeof MEDIA_OUTBOX_STATES[number];

export type MediaMimeType = typeof MEDIA_IMAGE_CONSTRAINTS.allowedMimeTypes[number];

export interface MediaUploadUrlRequest {
  filename: string;
  mimeType: MediaMimeType;
  sizeBytes: number;
  sha256Hex?: string;
}

export interface MediaUploadConstraints {
  allowedMimeTypes: readonly MediaMimeType[];
  maxInputBytes: number;
  maxDimension: number;
  maxTotalPixels: number;
  maxAttachmentsPerPost: number;
  maxAltTextCodePoints: number;
}

export interface MediaUploadUrlResponse {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof MEDIA_SCHEMA_VERSION;
  assetId: string;
  uploadUrl: string;
  uploadMethod: 'PUT';
  uploadHeaders: {
    'x-lwcc-upload-token': string;
    'content-type': MediaMimeType;
  };
  expiresAt: string;
  constraints: MediaUploadConstraints;
}

export interface MediaUploadPutResponse {
  ok: true;
  assetId: string;
  stagedBytes: number;
}

export interface MediaFinalizeRequest {
  assetId: string;
  alt?: string;
}

export interface UpdateMediaAltRequest {
  alt: string;
}

export interface MediaVariantView {
  name: MediaVariantName;
  url: string;
  width: number;
  height: number;
  bytes: number;
}

export interface MediaAssetView {
  assetId: string;
  ownerId: string;
  kind: 'image';
  state: MediaAssetState;
  mimeType: MediaMimeType | null;
  bytes: number | null;
  width: number | null;
  height: number | null;
  sha256Hex: string | null;
  exifStripped: boolean;
  dominantColor: string | null;
  alt: string;
  deliveryEpoch: number;
  previewUrl: string | null;
  variants: readonly MediaVariantView[];
  createdAt: string;
  updatedAt: string;
  frozenAt: string | null;
  // S5 extension (§7.3): present only for Live Photo assets; S4 payloads omit it.
  livePhoto?: LivePhotoTrackView | null;
}

export interface PostMediaManifestResponse {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof MEDIA_SCHEMA_VERSION;
  postId: string;
  revision: number;
  attachments: readonly MediaAssetView[];
  // S5 extension (§7.3): omitted in S4 payloads.
  externalVideos?: readonly ExternalVideoAttachmentView[];
}

export interface AdminPostMediaComparisonResponse {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof MEDIA_SCHEMA_VERSION;
  postId: string;
  performanceId: string;
  publicRevision: number | null;
  publicAttachments: readonly MediaAssetView[];
  currentRevision: number;
  currentAttachments: readonly MediaAssetView[];
  // S5 extensions (§7.3): omitted in S4 payloads.
  publicExternalVideos?: readonly ExternalVideoAttachmentView[];
  currentExternalVideos?: readonly ExternalVideoAttachmentView[];
}

export interface AdminMediaTasksQuery {
  page: number;
  pageSize: number;
  state: MediaOutboxState | null;
  taskType: MediaOutboxTaskType | null;
}

export interface MediaOutboxTaskView {
  taskId: string;
  assetId: string;
  taskType: MediaOutboxTaskType;
  state: MediaOutboxState;
  attempts: number;
  maxAttempts: number;
  nextRunAt: string | null;
  lastError: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface MediaDlqItemView {
  dlqId: string;
  taskId: string;
  assetId: string;
  taskType: MediaOutboxTaskType;
  attempts: number;
  failureCode: string;
  failureDetail: string;
  failedAt: string;
  replayedAt: string | null;
  replayedBy: string | null;
}

export interface AdminMediaTasksResponse {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof MEDIA_SCHEMA_VERSION;
  items: readonly MediaOutboxTaskView[];
  dlqItems: readonly MediaDlqItemView[];
  total: number;
  counts: Record<MediaOutboxState, number>;
}

export interface AdminMediaRetryCommand {
  reason: string;
}

export interface AdminMediaRetryResponse {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof MEDIA_SCHEMA_VERSION;
  action: 'media:retry';
  taskId: string;
  assetId: string;
  previousState: MediaOutboxState;
  state: MediaOutboxState;
  consumedImmediately: boolean;
  retriedAt: string;
}

export interface AdminMediaReconcileCommand {
  scopeId: string;
  reason: string;
  dryRun?: boolean;
}

export interface AdminMediaReconcileResponse {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof MEDIA_SCHEMA_VERSION;
  action: 'media:reconcile';
  scopeId: string;
  dryRun: boolean;
  expiredStagesCleaned: number;
  staleLeasesReleased: number;
  missingVariantsEnqueued: number;
  reconciledAt: string;
}

type Data = Record<string, unknown>;
const SHA256_PATTERN = /^[a-f0-9]{64}$/;
const HEX_COLOR_PATTERN = /^#[0-9a-fA-F]{6}$/;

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
function integer(value: unknown, min = 1, max = Number.MAX_SAFE_INTEGER): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= min && value <= max;
}
function matches(value: unknown, pattern: RegExp): value is string {
  return typeof value === 'string' && pattern.exec(value)?.[0] === value;
}
function id(value: unknown): value is string {
  return matches(value, COMMUNITY_IDENTIFIER_PATTERN);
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
function oneOf<T extends string>(value: unknown, values: readonly T[]): value is T {
  return typeof value === 'string' && values.includes(value as T);
}
type MediaUrlConstructor = new (value: string) => { protocol: string; hostname: string; username: string; password: string; port: string };
function safeUrl(value: unknown, max = 2048): value is string {
  if (!text(value, max, true) || /[\s\\]/.test(value)) return false;
  if (value.startsWith('/')) return !value.startsWith('//');
  const StandardUrl = (globalThis as unknown as { URL?: MediaUrlConstructor }).URL;
  if (!StandardUrl) return false;
  try {
    const url = new StandardUrl(value);
    return url.protocol === 'https:' && Boolean(url.hostname) && !url.username && !url.password && !url.port;
  } catch { return false; }
}
// Copy data descriptors rather than executing getters or serialization hooks.
function dataCopy(value: unknown, ancestors = new Set<object>(), depth = 0, budget = { left: 16_384 }): unknown {
  if (--budget.left < 0 || depth > 12) throw new TypeError('Invalid media data');
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return value;
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value !== 'object' || value === null || ancestors.has(value)) throw new TypeError('Invalid media data');
  const array = Array.isArray(value), prototype = Object.getPrototypeOf(value);
  if (array ? prototype !== Array.prototype : prototype !== Object.prototype && prototype !== null) throw new TypeError('Invalid media data');
  const keys = Reflect.ownKeys(value), length = array ? Object.getOwnPropertyDescriptor(value, 'length') : null;
  if (array ? !length || !Object.hasOwn(length, 'value') || !integer(length.value, 0, 50)
    || keys.length !== length.value + 1 : keys.length > 32) throw new TypeError('Invalid media data');
  const result: Data | unknown[] = array ? [] : {};
  ancestors.add(value);
  for (const key of keys) {
    if (array && key === 'length') continue;
    if (typeof key !== 'string' || ['__proto__', 'prototype', 'constructor', 'toJSON'].includes(key)
      || (array && (!matches(key, /^(0|[1-9][0-9]*)$/) || Number(key) >= length!.value))) throw new TypeError('Invalid media data');
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || !descriptor.enumerable) throw new TypeError('Invalid media data');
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
    if (Object.getOwnPropertyDescriptor(Object.prototype, 'toJSON') || Object.getOwnPropertyDescriptor(Array.prototype, 'toJSON')) return null;
    const copy = dataCopy(value);
    return valid(copy) ? copy as T : null;
  } catch { return null; }
}
function version(value: Data): boolean {
  return value.contractVersion === COMMUNITY_CONTRACT_VERSION && value.schemaVersion === MEDIA_SCHEMA_VERSION;
}

export function acceptsMediaContract(base: unknown, media: unknown): boolean {
  return base === COMMUNITY_CONTRACT_VERSION && media === MEDIA_SCHEMA_VERSION;
}

export function parseMediaUploadUrlRequest(value: unknown): MediaUploadUrlRequest | null {
  return decoded(value, (copy) => {
    if (!object(copy)) return false;
    const keys = Object.hasOwn(copy, 'sha256Hex')
      ? ['filename', 'mimeType', 'sizeBytes', 'sha256Hex']
      : ['filename', 'mimeType', 'sizeBytes'];
    if (!exact(copy, keys)) return false;
    if (!text(copy.filename, 255, true)) return false;
    if (!oneOf(copy.mimeType, MEDIA_IMAGE_CONSTRAINTS.allowedMimeTypes)) return false;
    if (!integer(copy.sizeBytes, 1, MEDIA_IMAGE_CONSTRAINTS.maxInputBytes)) return false;
    if (Object.hasOwn(copy, 'sha256Hex') && !matches(copy.sha256Hex, SHA256_PATTERN)) return false;
    return true;
  });
}

function validConstraints(value: unknown): value is MediaUploadConstraints {
  if (!exact(value, ['allowedMimeTypes', 'maxInputBytes', 'maxDimension', 'maxTotalPixels', 'maxAttachmentsPerPost', 'maxAltTextCodePoints'])) {
    return false;
  }
  if (!Array.isArray(value.allowedMimeTypes) || value.allowedMimeTypes.length === 0
    || new Set(value.allowedMimeTypes).size !== value.allowedMimeTypes.length
    || !value.allowedMimeTypes.every((m) => oneOf(m, MEDIA_IMAGE_CONSTRAINTS.allowedMimeTypes))) return false;
  return value.maxInputBytes === MEDIA_IMAGE_CONSTRAINTS.maxInputBytes
    && value.maxDimension === MEDIA_IMAGE_CONSTRAINTS.maxDimension
    && value.maxTotalPixels === MEDIA_IMAGE_CONSTRAINTS.maxTotalPixels
    && value.maxAttachmentsPerPost === MEDIA_IMAGE_CONSTRAINTS.maxAttachmentsPerPost
    && value.maxAltTextCodePoints === MEDIA_IMAGE_CONSTRAINTS.maxAltTextCodePoints;
}

export function parseMediaUploadUrlResponse(value: unknown): MediaUploadUrlResponse | null {
  return decoded(value, (copy) => {
    if (!exact(copy, ['contractVersion', 'schemaVersion', 'assetId', 'uploadUrl', 'uploadMethod', 'uploadHeaders', 'expiresAt', 'constraints'])) {
      return false;
    }
    if (!version(copy) || !id(copy.assetId) || !safeUrl(copy.uploadUrl) || copy.uploadMethod !== 'PUT') return false;
    if (!exact(copy.uploadHeaders, ['x-lwcc-upload-token', 'content-type'])) return false;
    if (!text(copy.uploadHeaders['x-lwcc-upload-token'], 512, true)) return false;
    if (!oneOf(copy.uploadHeaders['content-type'], MEDIA_IMAGE_CONSTRAINTS.allowedMimeTypes)) return false;
    return time(copy.expiresAt) && validConstraints(copy.constraints);
  });
}

export function parseMediaUploadPutResponse(value: unknown): MediaUploadPutResponse | null {
  return decoded(value, (copy) => exact(copy, ['ok', 'assetId', 'stagedBytes'])
    && copy.ok === true && id(copy.assetId) && integer(copy.stagedBytes, 1, MEDIA_IMAGE_CONSTRAINTS.maxInputBytes));
}

export function parseMediaFinalizeRequest(value: unknown): MediaFinalizeRequest | null {
  return decoded(value, (copy) => {
    if (!object(copy)) return false;
    const keys = Object.hasOwn(copy, 'alt') ? ['assetId', 'alt'] : ['assetId'];
    if (!exact(copy, keys) || !id(copy.assetId)) return false;
    if (Object.hasOwn(copy, 'alt') && !text(copy.alt, MEDIA_IMAGE_CONSTRAINTS.maxAltTextCodePoints, false)) return false;
    return true;
  });
}

export function parseUpdateMediaAltRequest(value: unknown): UpdateMediaAltRequest | null {
  return decoded(value, (copy) => exact(copy, ['alt'])
    && text(copy.alt, MEDIA_IMAGE_CONSTRAINTS.maxAltTextCodePoints, false));
}

function validVariant(value: unknown): value is MediaVariantView {
  return exact(value, ['name', 'url', 'width', 'height', 'bytes'])
    && oneOf(value.name, MEDIA_VARIANT_NAMES)
    && safeUrl(value.url)
    && integer(value.width, 1, MEDIA_IMAGE_CONSTRAINTS.maxDimension)
    && integer(value.height, 1, MEDIA_IMAGE_CONSTRAINTS.maxDimension)
    && integer(value.bytes, 1, MEDIA_IMAGE_CONSTRAINTS.maxInputBytes);
}

// ---- S5 Live Photo & External Video extensions (frozen per S5_L1_CONTRACT_FREEZE §7.3).
// Parsers accept BOTH S4 payloads (extension fields omitted) and S5-enriched payloads,
// so zero S4 callers or tests regress.
export const MEDIA_MOTION_MIME_TYPES = Object.freeze(['video/mp4', 'video/quicktime'] as const);
export type MediaMotionMimeType = (typeof MEDIA_MOTION_MIME_TYPES)[number];
export const MEDIA_MOTION_CODECS = Object.freeze(['avc1', 'avc3', 'hvc1', 'hev1'] as const);
export type MediaMotionCodec = (typeof MEDIA_MOTION_CODECS)[number];

export interface LivePhotoTrackView {
  motionState: MediaAssetState;
  mimeType: MediaMotionMimeType;
  byteLength: number;
  width: number;
  height: number;
  durationMs: number;
  codec: MediaMotionCodec;
  metadataStripped: true;
  previewUrl: string | null;
  playbackUrl: string;
}

export interface ExternalVideoAttachmentView {
  id: string;
  provider: ExternalVideoProvider;
  videoId: string;
  title: string;
}

const livePhotoTrackKeys = [
  'motionState', 'mimeType', 'byteLength', 'width', 'height', 'durationMs',
  'codec', 'metadataStripped', 'previewUrl', 'playbackUrl',
] as const;

function validLivePhotoTrackView(value: unknown): value is LivePhotoTrackView {
  if (!exact(value, livePhotoTrackKeys)) return false;
  if (!oneOf(value.motionState, MEDIA_ASSET_STATES)) return false;
  if (!oneOf(value.mimeType, MEDIA_MOTION_MIME_TYPES)) return false;
  if (!integer(value.byteLength, 1, 8_000_000)) return false;
  if (!integer(value.width, 1, 1920) || !integer(value.height, 1, 1920)) return false;
  if (!integer(value.durationMs, 1, 3050)) return false;
  if (!oneOf(value.codec, MEDIA_MOTION_CODECS)) return false;
  if (value.metadataStripped !== true) return false;
  if (value.previewUrl !== null && !safeUrl(value.previewUrl)) return false;
  return typeof value.playbackUrl === 'string' && safeUrl(value.playbackUrl);
}

const externalVideoKeys = ['id', 'provider', 'videoId', 'title'] as const;

function validExternalVideoView(value: unknown): value is ExternalVideoAttachmentView {
  if (!exact(value, externalVideoKeys)) return false;
  if (!id(value.id) || !value.id.startsWith('extv_')) return false;
  if (value.provider !== 'youtube' && value.provider !== 'bilibili') return false;
  if (!text(value.videoId, 32, true) || !text(value.title, 200, false)) return false;
  return true;
}

const assetViewKeys = [
  'assetId', 'ownerId', 'kind', 'state', 'mimeType', 'bytes', 'width', 'height',
  'sha256Hex', 'exifStripped', 'dominantColor', 'alt', 'deliveryEpoch',
  'previewUrl', 'variants', 'createdAt', 'updatedAt', 'frozenAt',
] as const;

function validAssetView(value: unknown): value is MediaAssetView {
  const hasLivePhoto = object(value) && Object.hasOwn(value, 'livePhoto');
  if (!exact(value, hasLivePhoto ? [...assetViewKeys, 'livePhoto'] : assetViewKeys)) return false;
  if (hasLivePhoto && value.livePhoto !== null && !validLivePhotoTrackView(value.livePhoto)) return false;
  if (!id(value.assetId) || !id(value.ownerId) || value.kind !== 'image' || !oneOf(value.state, MEDIA_ASSET_STATES)) return false;
  if (value.mimeType !== null && !oneOf(value.mimeType, MEDIA_IMAGE_CONSTRAINTS.allowedMimeTypes)) return false;
  if (value.bytes !== null && !integer(value.bytes, 1, MEDIA_IMAGE_CONSTRAINTS.maxInputBytes)) return false;
  if (value.width !== null && !integer(value.width, 1, MEDIA_IMAGE_CONSTRAINTS.maxDimension)) return false;
  if (value.height !== null && !integer(value.height, 1, MEDIA_IMAGE_CONSTRAINTS.maxDimension)) return false;
  if ((value.width === null) !== (value.height === null)) return false;
  if (value.width !== null && value.height !== null && value.width * value.height > MEDIA_IMAGE_CONSTRAINTS.maxTotalPixels) return false;
  if (value.sha256Hex !== null && !matches(value.sha256Hex, SHA256_PATTERN)) return false;
  if (typeof value.exifStripped !== 'boolean') return false;
  if (value.dominantColor !== null && !matches(value.dominantColor, HEX_COLOR_PATTERN)) return false;
  if (!text(value.alt, MEDIA_IMAGE_CONSTRAINTS.maxAltTextCodePoints, false)) return false;
  if (!integer(value.deliveryEpoch, 1)) return false;
  if (value.previewUrl !== null && !safeUrl(value.previewUrl)) return false;
  if (!Array.isArray(value.variants) || value.variants.length > MEDIA_VARIANT_NAMES.length) return false;
  const variantNames = new Set<string>();
  for (const variant of value.variants) {
    if (!validVariant(variant) || variantNames.has(variant.name)) return false;
    variantNames.add(variant.name);
  }
  if (!time(value.createdAt) || !time(value.updatedAt) || value.createdAt > value.updatedAt) return false;
  if (value.frozenAt !== null && (!time(value.frozenAt) || value.frozenAt < value.createdAt || value.frozenAt > value.updatedAt)) return false;
  return true;
}

function validAssetList(value: unknown): value is readonly MediaAssetView[] {
  if (!Array.isArray(value) || value.length > MEDIA_IMAGE_CONSTRAINTS.maxAttachmentsPerPost) return false;
  const seen = new Set<string>();
  for (const item of value) {
    if (!validAssetView(item) || seen.has(item.assetId)) return false;
    seen.add(item.assetId);
  }
  return true;
}

export function parseMediaAssetView(value: unknown): MediaAssetView | null {
  return decoded(value, validAssetView);
}

export function parsePostMediaManifestResponse(value: unknown): PostMediaManifestResponse | null {
  return decoded(value, (copy) => {
    const hasExternalVideos = object(copy) && Object.hasOwn(copy, 'externalVideos');
    if (!exact(copy, hasExternalVideos
      ? ['contractVersion', 'schemaVersion', 'postId', 'revision', 'attachments', 'externalVideos']
      : ['contractVersion', 'schemaVersion', 'postId', 'revision', 'attachments'])) return false;
    if (!version(copy) || !id(copy.postId) || !integer(copy.revision, 1) || !validAssetList(copy.attachments)) return false;
    if (!hasExternalVideos) return true;
    if (!Array.isArray(copy.externalVideos) || copy.externalVideos.length > 20) return false;
    const refIds = new Set<string>();
    for (const item of copy.externalVideos) {
      if (!validExternalVideoView(item) || refIds.has(item.id)) return false;
      refIds.add(item.id);
    }
    return true;
  });
}

export function parseAdminPostMediaComparisonResponse(value: unknown): AdminPostMediaComparisonResponse | null {
  return decoded(value, (copy) => {
    const baseKeys = ['contractVersion', 'schemaVersion', 'postId', 'performanceId', 'publicRevision', 'publicAttachments', 'currentRevision', 'currentAttachments'];
    const extKeys = ['publicExternalVideos', 'currentExternalVideos'].filter((key) => object(copy) && Object.hasOwn(copy, key));
    if (!exact(copy, [...baseKeys, ...extKeys])) return false;
    if (!version(copy) || !id(copy.postId) || !id(copy.performanceId) || !integer(copy.currentRevision, 1)) return false;
    if (copy.publicRevision === null) {
      if (!Array.isArray(copy.publicAttachments) || copy.publicAttachments.length !== 0) return false;
    } else if (!integer(copy.publicRevision, 1) || copy.publicRevision > copy.currentRevision || !validAssetList(copy.publicAttachments)) {
      return false;
    }
    if (!validAssetList(copy.currentAttachments)) return false;
    for (const key of extKeys) {
      if (!Array.isArray(copy[key]) || copy[key].length > 20) return false;
      for (const item of copy[key]) {
        if (!validExternalVideoView(item)) return false;
      }
    }
    return true;
  });
}

export function parseAdminMediaTasksQuery(value: unknown): AdminMediaTasksQuery | null {
  return decoded(value, (copy) => exact(copy, ['page', 'pageSize', 'state', 'taskType'])
    && integer(copy.page, 1, 10_000) && integer(copy.pageSize, 1, 50)
    && (copy.state === null || oneOf(copy.state, MEDIA_OUTBOX_STATES))
    && (copy.taskType === null || oneOf(copy.taskType, MEDIA_OUTBOX_TASK_TYPES)));
}

function validOutboxTask(value: unknown): value is MediaOutboxTaskView {
  if (!exact(value, ['taskId', 'assetId', 'taskType', 'state', 'attempts', 'maxAttempts', 'nextRunAt', 'lastError', 'createdAt', 'updatedAt'])) {
    return false;
  }
  return id(value.taskId) && id(value.assetId)
    && oneOf(value.taskType, MEDIA_OUTBOX_TASK_TYPES) && oneOf(value.state, MEDIA_OUTBOX_STATES)
    && integer(value.attempts, 0, MEDIA_IMAGE_CONSTRAINTS.maxOutboxAttempts)
    && value.maxAttempts === MEDIA_IMAGE_CONSTRAINTS.maxOutboxAttempts
    && (value.nextRunAt === null || time(value.nextRunAt))
    && (value.lastError === null || text(value.lastError, 1000, false))
    && time(value.createdAt) && time(value.updatedAt) && value.createdAt <= value.updatedAt;
}

function validDlqItem(value: unknown): value is MediaDlqItemView {
  if (!exact(value, ['dlqId', 'taskId', 'assetId', 'taskType', 'attempts', 'failureCode', 'failureDetail', 'failedAt', 'replayedAt', 'replayedBy'])) {
    return false;
  }
  return id(value.dlqId) && id(value.taskId) && id(value.assetId)
    && oneOf(value.taskType, MEDIA_OUTBOX_TASK_TYPES)
    && integer(value.attempts, 1, MEDIA_IMAGE_CONSTRAINTS.maxOutboxAttempts)
    && text(value.failureCode, 128, true) && text(value.failureDetail, 1000, false)
    && time(value.failedAt)
    && (value.replayedAt === null ? value.replayedBy === null
      : time(value.replayedAt) && value.replayedAt >= value.failedAt && id(value.replayedBy));
}

export function parseAdminMediaTasksResponse(value: unknown): AdminMediaTasksResponse | null {
  return decoded(value, (copy) => {
    if (!exact(copy, ['contractVersion', 'schemaVersion', 'items', 'dlqItems', 'total', 'counts'])
      || !version(copy) || !integer(copy.total, 0)
      || !Array.isArray(copy.items) || !Array.isArray(copy.dlqItems)
      || !exact(copy.counts, MEDIA_OUTBOX_STATES)) return false;
    for (const state of MEDIA_OUTBOX_STATES) {
      if (!integer(copy.counts[state], 0)) return false;
    }
    const taskIds = new Set<string>();
    for (const item of copy.items) {
      if (!validOutboxTask(item) || taskIds.has(item.taskId)) return false;
      taskIds.add(item.taskId);
    }
    const dlqIds = new Set<string>();
    for (const dlq of copy.dlqItems) {
      if (!validDlqItem(dlq) || dlqIds.has(dlq.dlqId)) return false;
      dlqIds.add(dlq.dlqId);
    }
    return true;
  });
}

export function parseAdminMediaRetryCommand(value: unknown): AdminMediaRetryCommand | null {
  return decoded(value, (copy) => exact(copy, ['reason'])
    && text(copy.reason, ADMIN_COMMAND_LIMITS.reasonCharacters, true));
}

export function parseAdminMediaRetryResponse(value: unknown): AdminMediaRetryResponse | null {
  return decoded(value, (copy) => exact(copy, ['contractVersion', 'schemaVersion', 'action', 'taskId', 'assetId', 'previousState', 'state', 'consumedImmediately', 'retriedAt'])
    && version(copy) && copy.action === 'media:retry' && id(copy.taskId) && id(copy.assetId)
    && oneOf(copy.previousState, ['failed_retryable', 'dlq'])
    && oneOf(copy.state, MEDIA_OUTBOX_STATES)
    && typeof copy.consumedImmediately === 'boolean' && time(copy.retriedAt));
}

export function parseAdminMediaReconcileCommand(value: unknown): AdminMediaReconcileCommand | null {
  return decoded(value, (copy) => {
    if (!object(copy)) return false;
    const keys = Object.hasOwn(copy, 'dryRun') ? ['scopeId', 'reason', 'dryRun'] : ['scopeId', 'reason'];
    return exact(copy, keys)
      && id(copy.scopeId)
      && text(copy.reason, ADMIN_COMMAND_LIMITS.reasonCharacters, true)
      && (!Object.hasOwn(copy, 'dryRun') || typeof copy.dryRun === 'boolean');
  });
}

export function parseAdminMediaReconcileResponse(value: unknown): AdminMediaReconcileResponse | null {
  return decoded(value, (copy) => exact(copy, ['contractVersion', 'schemaVersion', 'action', 'scopeId', 'dryRun', 'expiredStagesCleaned', 'staleLeasesReleased', 'missingVariantsEnqueued', 'reconciledAt'])
    && version(copy) && copy.action === 'media:reconcile' && id(copy.scopeId)
    && typeof copy.dryRun === 'boolean'
    && integer(copy.expiredStagesCleaned, 0)
    && integer(copy.staleLeasesReleased, 0)
    && integer(copy.missingVariantsEnqueued, 0)
    && time(copy.reconciledAt));
}
