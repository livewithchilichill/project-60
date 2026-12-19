import {
  COMMUNITY_CONTRACT_HEADER, COMMUNITY_CONTRACT_VERSION, COMMUNITY_IDENTIFIER_PATTERN,
  COVER_SEED_PATTERN, INITIAL_MOTION_POLICY, TEXT_POST_LIMITS,
} from './v2.ts';
import type { PublicPost } from './v2.ts';

export { COMMUNITY_CONTRACT_HEADER, COMMUNITY_CONTRACT_VERSION };
export const COMMENTS_SCHEMA_VERSION = 'lwcc.comments.read.v1' as const;
export const COMMENT_TEXT_LIMITS = Object.freeze({ bodyCharacters: 2000 });
export const COMMENT_PAGE_LIMITS = Object.freeze({ default: 20, maximum: 50, cursorCharacters: 512 });
export const COMMENT_READ_ENDPOINTS = Object.freeze({
  postDetail: '/api/community/posts/:id',
  roots: '/api/community/posts/:id/comments',
  replies: '/api/community/comments/:rootId/replies',
});

export interface CommentCounts {
  visibleCommentCount: number;
  threadCount: number;
}
interface PublicCommentBase {
  id: string;
  postId: string;
  threadRootId: string | null;
  replyTargetId: string | null;
  createdAt: string;
  firstPublishedAt: string;
}
export interface PublicCommentVisible extends PublicCommentBase {
  state: 'visible';
  author: PublicPost['author'];
  body: string;
  // This is the immutable public revision, never a pending edit's content revision.
  revision: number;
}
export interface PublicCommentTombstone extends PublicCommentBase {
  state: 'tombstone';
  deletedAt: string;
}
export type PublicRootComment = (PublicCommentVisible | PublicCommentTombstone) & {
  threadRootId: null;
  replyTargetId: null;
  visibleReplyCount: number;
};
export type PublicReplyComment = (PublicCommentVisible | PublicCommentTombstone) & {
  threadRootId: string;
};
interface CommentReadVersion {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof COMMENTS_SCHEMA_VERSION;
  snapshotAt: string;
}
export interface PostDetail extends CommentReadVersion {
  post: PublicPost;
  counts: CommentCounts;
}
export interface CommentRootPage extends CommentReadVersion {
  postId: string;
  counts: CommentCounts;
  items: readonly PublicRootComment[];
  nextCursor: string | null;
}
export interface CommentReplyPage extends CommentReadVersion {
  postId: string;
  rootId: string;
  visibleReplyCount: number;
  items: readonly PublicReplyComment[];
  nextCursor: string | null;
}
export interface CommentPageQuery {
  cursor: string | null;
  limit: number;
}
export interface PostDetailExpectation { postId: string }
export interface RootCommentExpectation { postId: string; snapshotAt: string }
export interface ReplyCommentExpectation extends RootCommentExpectation { rootId: string }
export interface CommentRootPageExpectation extends PostDetailExpectation {
  limit: number;
  // Supply the first page's snapshot when loading a continuation.
  snapshotAt?: string;
}
export interface CommentReplyPageExpectation extends CommentRootPageExpectation { rootId: string }

type RecordValue = Record<string, unknown>;
function exact(value: unknown, keys: readonly string[]): value is RecordValue {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && [Object.prototype, null].includes(Object.getPrototypeOf(value))
    && Reflect.ownKeys(value).length === keys.length && keys.every(key => {
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      return descriptor !== undefined && Object.hasOwn(descriptor, 'value') && descriptor.enumerable;
    });
}
function denseArray(value: unknown, maximum: number): value is unknown[] {
  if (!Array.isArray(value) || Object.getPrototypeOf(value) !== Array.prototype || value.length > maximum
    || Reflect.ownKeys(value).length !== value.length + 1) return false;
  for (let index = 0; index < value.length; index++) {
    const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || !descriptor.enumerable) return false;
  }
  return true;
}
function integer(value: unknown, minimum = 0, maximum = Number.MAX_SAFE_INTEGER): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= minimum && value <= maximum;
}
function matches(value: unknown, pattern: RegExp): value is string {
  // JavaScript's $ anchor alone also accepts a final line terminator.
  return typeof value === 'string' && pattern.exec(value)?.[0] === value;
}
function id(value: unknown): value is string {
  return matches(value, COMMUNITY_IDENTIFIER_PATTERN);
}
function text(value: unknown, maximum: number, required = true): value is string {
  return typeof value === 'string' && value.length <= maximum * 2 && value === value.normalize('NFC')
    && !/[\uD800-\uDFFF]/u.test(value) && !/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(value)
    && [...value].length <= maximum && (!required || value.trim().length > 0);
}
function time(value: unknown): value is string {
  return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)
    && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;
}
function oneOf(value: unknown, values: readonly string[]): boolean {
  return typeof value === 'string' && values.includes(value);
}
function dataCopy(value: unknown, ancestors = new Set<object>(), depth = 0, budget = { remaining: 2048 }): unknown {
  if (--budget.remaining < 0 || depth > 8) throw new TypeError('Invalid contract data');
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return value;
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value !== 'object' || value === null || ancestors.has(value)) throw new TypeError('Invalid contract data');
  const array = Array.isArray(value);
  const prototype = Object.getPrototypeOf(value);
  if (array ? prototype !== Array.prototype : prototype !== Object.prototype && prototype !== null) throw new TypeError('Invalid contract data');
  const keys = Reflect.ownKeys(value);
  const length = array ? Object.getOwnPropertyDescriptor(value, 'length') : null;
  if (array ? !length || !Object.hasOwn(length, 'value') || !integer(length.value, 0, COMMENT_PAGE_LIMITS.maximum)
    || keys.length !== length.value + 1 : keys.length > 32) throw new TypeError('Invalid contract data');
  const result: unknown[] | RecordValue = array ? [] : {};
  ancestors.add(value);
  for (const key of keys) {
    if (array && key === 'length') continue;
    if (typeof key !== 'string' || ['__proto__', 'prototype', 'constructor', 'toJSON'].includes(key)
      || (array && (!matches(key, /^(0|[1-9][0-9]*)$/) || Number(key) >= length!.value))) throw new TypeError('Invalid contract data');
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || !descriptor.enumerable) throw new TypeError('Invalid contract data');
    Object.defineProperty(result, key, { value: dataCopy(descriptor.value, ancestors, depth + 1, budget),
      enumerable: true, configurable: true, writable: true });
  }
  ancestors.delete(value);
  return result;
}
function decoded<T>(value: unknown, valid: (copy: unknown) => boolean): T | null {
  try {
    if (Object.getOwnPropertyDescriptor(Object.prototype, 'toJSON') || Object.getOwnPropertyDescriptor(Array.prototype, 'toJSON')) return null;
    // Snapshot own data descriptors once; validation and return use that same detached value.
    const copy = dataCopy(value);
    return valid(copy) ? copy as T : null;
  } catch { return null; }
}
function author(value: unknown): boolean {
  return exact(value, ['id', 'displayName']) && id(value.id) && text(value.displayName, 64);
}
function cover(value: unknown): boolean {
  if (!exact(value, ['schemaVersion', 'template', 'templateVersion', 'fontVersion', 'palette', 'title', 'subtitle', 'align', 'aspect', 'seed'])) return false;
  return value.schemaVersion === 1 && value.templateVersion === 1 && value.fontVersion === 1
    && oneOf(value.template, ['moon-note', 'moon-orbit', 'tour-ticket'])
    && oneOf(value.palette, ['cream-moss', 'night-ink', 'chili-rust'])
    && oneOf(value.align, ['start', 'center']) && oneOf(value.aspect, ['1:1', '4:5'])
    && text(value.title, TEXT_POST_LIMITS.coverTitleCharacters) && !/[\p{Cc}\u2028\u2029]/u.test(value.title)
    && (value.subtitle === null || (text(value.subtitle, TEXT_POST_LIMITS.coverSubtitleCharacters, false) && !/[\p{Cc}\u2028\u2029]/u.test(value.subtitle)))
    && matches(value.seed, COVER_SEED_PATTERN);
}
// Use the shared web runtime's URL parser without importing Node or ambient DOM types.
type MediaUrlConstructor = new (value: string) => { protocol: string; username: string; password: string; port: string };
function mediaUrl(value: unknown): boolean {
  if (typeof value !== 'string' || !value || value.length > 4096 || /[\s\\\u0000-\u001f\u007f]/.test(value)
    || /[\uD800-\uDFFF]/u.test(value)) return false;
  if (value.startsWith('/') && !value.startsWith('//')) return true;
  const StandardUrl = (globalThis as unknown as { URL?: MediaUrlConstructor }).URL;
  if (!StandardUrl) return false;
  try {
    const url = new StandardUrl(value);
    return url.protocol === 'https:' && !url.username && !url.password && !url.port;
  } catch { return false; }
}
function attachment(value: unknown): boolean {
  if (exact(value, ['id', 'kind', 'previewUrl', 'width', 'height', 'alt']) && value.kind === 'image') {
    return id(value.id) && mediaUrl(value.previewUrl) && integer(value.width, 1, 32768)
      && integer(value.height, 1, 32768) && text(value.alt, 1000, false);
  }
  if (exact(value, ['id', 'kind', 'posterUrl', 'playbackUrl', 'width', 'height', 'durationMs']) && value.kind === 'motion') {
    return id(value.id) && mediaUrl(value.posterUrl) && mediaUrl(value.playbackUrl)
      && integer(value.width, 1, 32768) && integer(value.height, 1, 32768)
      && integer(value.durationMs, 1, INITIAL_MOTION_POLICY.maxDurationMs);
  }
  return exact(value, ['id', 'kind', 'provider', 'videoId', 'title']) && id(value.id) && value.kind === 'external_video'
    && text(value.title, 1000, false)
    && (value.provider === 'youtube' ? matches(value.videoId, /^[A-Za-z0-9_-]{11}$/)
      : value.provider === 'bilibili' && matches(value.videoId, /^(BV[A-Za-z0-9]{10}|av[1-9][0-9]{0,19})$/));
}
function post(value: unknown): value is PublicPost {
  return exact(value, ['id', 'performanceId', 'cityId', 'author', 'body', 'cover', 'attachments', 'publishedAt', 'revision', 'commentCount'])
    && id(value.id) && id(value.performanceId) && id(value.cityId) && author(value.author)
    && text(value.body, TEXT_POST_LIMITS.bodyCharacters, false) && (value.cover === null || cover(value.cover))
    && denseArray(value.attachments, 20) && value.attachments.every(attachment)
    && new Set(value.attachments.map(item => (item as RecordValue).id)).size === value.attachments.length
    && time(value.publishedAt) && integer(value.revision, 1) && integer(value.commentCount);
}
function counts(value: unknown): value is CommentCounts {
  return exact(value, ['visibleCommentCount', 'threadCount']) && integer(value.visibleCommentCount) && integer(value.threadCount)
    && value.threadCount <= value.visibleCommentCount && (value.threadCount === 0) === (value.visibleCommentCount === 0);
}
function readVersion(value: RecordValue): boolean {
  return value.contractVersion === COMMUNITY_CONTRACT_VERSION && value.schemaVersion === COMMENTS_SCHEMA_VERSION && time(value.snapshotAt);
}
function rootExpectation(value: unknown): value is RootCommentExpectation {
  return exact(value, ['postId', 'snapshotAt']) && id(value.postId) && time(value.snapshotAt);
}
function replyExpectation(value: unknown): value is ReplyCommentExpectation {
  return exact(value, ['postId', 'rootId', 'snapshotAt']) && id(value.postId) && id(value.rootId) && time(value.snapshotAt);
}
function comment(value: unknown, expected: RootCommentExpectation | ReplyCommentExpectation, root: boolean): value is PublicRootComment | PublicReplyComment {
  const baseKeys = ['state', 'id', 'postId', 'threadRootId', 'replyTargetId', 'createdAt', 'firstPublishedAt', ...(root ? ['visibleReplyCount'] : [])];
  const visible = exact(value, [...baseKeys, 'author', 'body', 'revision']) && value.state === 'visible'
    && author(value.author) && text(value.body, COMMENT_TEXT_LIMITS.bodyCharacters) && integer(value.revision, 1);
  const tombstone = !visible && exact(value, [...baseKeys, 'deletedAt']) && value.state === 'tombstone'
    && time(value.deletedAt) && time(value.firstPublishedAt) && value.deletedAt >= value.firstPublishedAt;
  if ((!visible && !tombstone) || !id(value.id) || value.postId !== expected.postId
    || !time(value.createdAt) || !time(value.firstPublishedAt) || value.createdAt > value.firstPublishedAt
    || value.firstPublishedAt > expected.snapshotAt) return false;
  if (root) return value.threadRootId === null && value.replyTargetId === null && integer(value.visibleReplyCount)
    && (visible || value.visibleReplyCount > 0);
  const rootId = (expected as ReplyCommentExpectation).rootId;
  return value.threadRootId === rootId && value.id !== rootId
    && (value.replyTargetId === null || (id(value.replyTargetId) && value.replyTargetId !== value.id));
}
function pageExpectation(value: unknown, reply: boolean): value is CommentRootPageExpectation | CommentReplyPageExpectation {
  const withSnapshot = value !== null && typeof value === 'object' && Object.hasOwn(value, 'snapshotAt');
  return exact(value, ['postId', 'limit', ...(reply ? ['rootId'] : []), ...(withSnapshot ? ['snapshotAt'] : [])])
    && id(value.postId) && integer(value.limit, 1, COMMENT_PAGE_LIMITS.maximum)
    && (!reply || id(value.rootId)) && (!withSnapshot || time(value.snapshotAt));
}
function pageItems(value: unknown[], snapshotAt: string, postId: string, rootId: string | null): boolean {
  const seen = new Set<string>();
  let previous: PublicRootComment | PublicReplyComment | undefined;
  const expectation = rootId === null ? { postId, snapshotAt } : { postId, rootId, snapshotAt };
  for (const item of value) {
    if (!comment(item, expectation, rootId === null) || seen.has(item.id)) return false;
    seen.add(item.id);
    if (previous) {
      // IDs are ASCII identifiers, so JS comparison matches SQLite BINARY ordering.
      const ascending = previous.createdAt < item.createdAt || (previous.createdAt === item.createdAt && previous.id < item.id);
      if (rootId === null ? ascending : !ascending) return false;
    }
    previous = item;
  }
  return true;
}

export function acceptsCommentsContract(value: unknown): value is typeof COMMUNITY_CONTRACT_VERSION {
  return value === COMMUNITY_CONTRACT_VERSION;
}
export function isCommentCursor(value: unknown): value is string {
  return matches(value, /^[A-Za-z0-9_-]+$/) && value.length <= COMMENT_PAGE_LIMITS.cursorCharacters;
}
export function parseCommentPageQuery(value: unknown): CommentPageQuery | null {
  return decoded(value, value => exact(value, ['cursor', 'limit']) && (value.cursor === null || isCommentCursor(value.cursor))
    && integer(value.limit, 1, COMMENT_PAGE_LIMITS.maximum));
}
export function decodeCommentPageParameters(input: Iterable<readonly [string, string]>): CommentPageQuery | null {
  try {
    const params: Record<string, string> = {};
    for (const [key, value] of input) {
      if (!['cursor', 'limit'].includes(key) || Object.hasOwn(params, key) || typeof value !== 'string') return null;
      params[key] = value;
    }
    if (params.limit !== undefined && !matches(params.limit, /^[1-9][0-9]?$/)) return null;
    return parseCommentPageQuery({ cursor: params.cursor ?? null, limit: params.limit === undefined ? COMMENT_PAGE_LIMITS.default : Number(params.limit) });
  } catch { return null; }
}
export function parsePublicPost(value: unknown): PublicPost | null {
  return decoded(value, value => post(value));
}
export function parseCommentCounts(value: unknown): CommentCounts | null {
  return decoded(value, value => counts(value));
}
export function parsePublicRootComment(value: unknown, expected: RootCommentExpectation): PublicRootComment | null {
  return decoded(value, value => {
    const context = dataCopy(expected);
    return rootExpectation(context) && comment(value, context, true);
  });
}
export function parsePublicReplyComment(value: unknown, expected: ReplyCommentExpectation): PublicReplyComment | null {
  return decoded(value, value => {
    const context = dataCopy(expected);
    return replyExpectation(context) && comment(value, context, false);
  });
}
export function parsePostDetail(value: unknown, expected: PostDetailExpectation): PostDetail | null {
  return decoded(value, value => {
    const context = dataCopy(expected);
    return exact(context, ['postId']) && id(context.postId)
      && exact(value, ['contractVersion', 'schemaVersion', 'snapshotAt', 'post', 'counts']) && readVersion(value)
      && post(value.post) && counts(value.counts) && value.post.id === context.postId
      && value.post.publishedAt <= (value.snapshotAt as string) && value.post.commentCount === value.counts.visibleCommentCount;
  });
}
export function parseCommentRootPage(value: unknown, expected: CommentRootPageExpectation): CommentRootPage | null {
  return decoded(value, value => {
    const context = dataCopy(expected);
    if (!pageExpectation(context, false) || !exact(value, ['contractVersion', 'schemaVersion', 'postId', 'snapshotAt', 'counts', 'items', 'nextCursor'])
      || !readVersion(value) || value.postId !== context.postId || (context.snapshotAt !== undefined && value.snapshotAt !== context.snapshotAt)
      || !counts(value.counts) || !denseArray(value.items, context.limit)
      || !(value.nextCursor === null || (value.items.length > 0 && isCommentCursor(value.nextCursor)))
      || !pageItems(value.items, value.snapshotAt as string, context.postId, null)
      || value.items.length > value.counts.threadCount) return false;
    const roots = value.items as PublicRootComment[];
    return roots.reduce((sum, item) => sum + (item.state === 'visible' ? 1 : 0) + item.visibleReplyCount, 0) <= value.counts.visibleCommentCount;
  });
}
export function parseCommentReplyPage(value: unknown, expected: CommentReplyPageExpectation): CommentReplyPage | null {
  return decoded(value, value => {
    const context = dataCopy(expected);
    return pageExpectation(context, true)
      && exact(value, ['contractVersion', 'schemaVersion', 'postId', 'rootId', 'snapshotAt', 'visibleReplyCount', 'items', 'nextCursor'])
      && readVersion(value) && value.postId === context.postId && value.rootId === (context as CommentReplyPageExpectation).rootId
      && (context.snapshotAt === undefined || value.snapshotAt === context.snapshotAt)
      && integer(value.visibleReplyCount) && denseArray(value.items, context.limit)
      && (value.nextCursor === null || (value.items.length > 0 && isCommentCursor(value.nextCursor)))
      && pageItems(value.items, value.snapshotAt as string, context.postId, (context as CommentReplyPageExpectation).rootId)
      && value.items.filter(item => (item as RecordValue).state === 'visible').length <= value.visibleReplyCount;
  });
}
