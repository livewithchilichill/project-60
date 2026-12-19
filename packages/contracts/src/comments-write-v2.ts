import { COMMUNITY_CONTRACT_HEADER, COMMUNITY_CONTRACT_VERSION, COMMUNITY_IDENTIFIER_PATTERN } from './v2.ts';
import type { ModerationPolicySnapshot, PublicationBasis } from './v2.ts';
import { COMMENT_PAGE_LIMITS, COMMENT_TEXT_LIMITS } from './comments-v2.ts';

export { COMMUNITY_CONTRACT_HEADER, COMMUNITY_CONTRACT_VERSION, COMMENT_PAGE_LIMITS, COMMENT_TEXT_LIMITS };
export const COMMENTS_WRITE_SCHEMA_VERSION = 'lwcc.comments.write.v1' as const;
export const COMMENT_WRITE_ENDPOINTS = Object.freeze({
  capabilities: '/api/community/comments/capabilities',
  own: '/api/community/comments/mine',
  createRoot: '/api/community/posts/:postId/comments',
  reply: '/api/community/comments/:rootId/replies',
  edit: '/api/community/comments/:commentId',
  delete: '/api/community/comments/:commentId',
});
export const COMMENT_WRITE_ACTIONS = Object.freeze(['create_root', 'reply', 'edit', 'delete'] as const);
export type CommentWriteAction = typeof COMMENT_WRITE_ACTIONS[number];
export type CommentWriteStatus = 'unpublished' | 'published' | 'hidden' | 'deleted';
export type CommentReviewState = 'pending_review' | 'approved' | 'rejected';
export interface CommentRatePolicy {
  revision: number;
  windowSeconds: 60;
  limits: { createRoot: number; reply: number; edit: number };
}
// Account-wide fixed UTC minute windows; only successful new mutations consume them.
export const INITIAL_COMMENT_RATE_POLICY: Readonly<CommentRatePolicy> = Object.freeze({
  revision: 1, windowSeconds: 60,
  limits: Object.freeze({ createRoot: 6, reply: 12, edit: 6 }),
});

interface CommentSubmissionExpectation {
  expectedPolicyRevision: number;
  expectedGlobalModerationRevision: number;
  expectedRatePolicyRevision: number;
}
export interface CreateRootCommentCommand extends CommentSubmissionExpectation { body: string }
export interface ReplyCommentCommand extends CreateRootCommentCommand {
  // null replies to the live root; an ID targets a live reply under the true root.
  replyTargetId: string | null;
}
export interface EditCommentCommand extends CreateRootCommentCommand {
  expectedContentRevision: number;
  expectedStateRevision: number;
}
export interface DeleteCommentCommand {
  expectedContentRevision: number;
  expectedStateRevision: number;
}
export interface CommentWriteState {
  status: CommentWriteStatus;
  // Review describes contentRevision; publicationBasis describes publicRevision.
  reviewState: CommentReviewState;
  contentRevision: number;
  stateRevision: number;
  publicRevision: number | null;
  publicationBasis: PublicationBasis | null;
  firstPublishedAt: string | null;
  deletedAt: string | null;
  submittedPolicy: ModerationPolicySnapshot;
}
interface CommentWriteVersion {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof COMMENTS_WRITE_SCHEMA_VERSION;
}
export interface CommentWriteCapabilities extends CommentWriteVersion {
  actorId: string;
  authzRevision: number;
  expiresAt: number;
  capabilities: {
    readOwnComments: boolean;
    createRootComments: boolean;
    replyToComments: boolean;
    updateOwnComments: boolean;
    deleteOwnComments: boolean;
  };
  ratePolicy: CommentRatePolicy;
}
export interface CommentWriteCapabilitiesExpectation {
  actorId: string;
  authzRevision: number;
  sessionExpiresAt: number;
}
export interface CommentWriteReceipt extends CommentWriteVersion, CommentWriteState {
  operationId: string;
  action: CommentWriteAction;
  actorId: string;
  postId: string;
  commentId: string;
  threadRootId: string | null;
  replyTargetId: string | null;
  createdAt: string;
  updatedAt: string;
  // delete is exempt; other actions bind the policy used for this operation.
  ratePolicyRevision: number | null;
  replayed: boolean;
}
export type CommentWriteReceiptExpectation = { actorId: string; postId: string; operationId?: string } & (
  | { action: 'create_root'; command: CreateRootCommentCommand }
  | { action: 'reply'; rootId: string; command: ReplyCommentCommand }
  | { action: 'edit'; commentId: string; command: EditCommentCommand }
  | { action: 'delete'; commentId: string; command: DeleteCommentCommand }
);
export interface OwnComment extends CommentWriteState {
  id: string;
  postId: string;
  threadRootId: string | null;
  replyTargetId: string | null;
  // Author-deleted entries retain safe metadata, not their text or feedback.
  body: string | null;
  createdAt: string;
  updatedAt: string;
  submittedAt: string;
  reviewedAt: string | null;
  authorFeedback: string | null;
}
export interface OwnCommentPage extends CommentWriteVersion {
  actorId: string;
  postId: string;
  snapshotAt: string;
  items: readonly OwnComment[];
  nextCursor: string | null;
}
export interface OwnCommentQuery { postId: string; cursor: string | null; limit: number }
export interface OwnCommentPageExpectation { actorId: string; postId: string; limit: number; snapshotAt?: string }

type RecordValue = Record<string, unknown>;
const stateKeys = ['status', 'reviewState', 'contentRevision', 'stateRevision', 'publicRevision', 'publicationBasis',
  'firstPublishedAt', 'deletedAt', 'submittedPolicy'] as const;
const submissionKeys = ['body', 'expectedPolicyRevision', 'expectedGlobalModerationRevision', 'expectedRatePolicyRevision'] as const;
const capabilityKeys = ['readOwnComments', 'createRootComments', 'replyToComments', 'updateOwnComments', 'deleteOwnComments'] as const;
function exact(value: unknown, keys: readonly string[]): value is RecordValue {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && [Object.prototype, null].includes(Object.getPrototypeOf(value))
    && Reflect.ownKeys(value).length === keys.length && keys.every(key => {
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      return descriptor !== undefined && Object.hasOwn(descriptor, 'value') && descriptor.enumerable;
    });
}
function integer(value: unknown, minimum = 1, maximum = Number.MAX_SAFE_INTEGER): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= minimum && value <= maximum;
}
function matches(value: unknown, pattern: RegExp): value is string {
  return typeof value === 'string' && pattern.exec(value)?.[0] === value;
}
function id(value: unknown): value is string { return typeof value === 'string' && value.length <= 128 && matches(value, COMMUNITY_IDENTIFIER_PATTERN); }
function text(value: unknown, maximum: number): value is string {
  return typeof value === 'string' && value.length <= maximum * 2 && value === value.normalize('NFC')
    && !/[\uD800-\uDFFF]/u.test(value) && !/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(value)
    && [...value].length <= maximum && value.trim().length > 0;
}
function time(value: unknown): value is string {
  return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)
    && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;
}
function oneOf(value: unknown, values: readonly string[]): boolean { return typeof value === 'string' && values.includes(value); }
function dataCopy(value: unknown, ancestors = new Set<object>(), depth = 0, budget = { remaining: 4096 }): unknown {
  if (--budget.remaining < 0 || depth > 8) throw new TypeError('Invalid comment write data');
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return value;
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value !== 'object' || value === null || ancestors.has(value)) throw new TypeError('Invalid comment write data');
  const array = Array.isArray(value), prototype = Object.getPrototypeOf(value);
  if (array ? prototype !== Array.prototype : prototype !== Object.prototype && prototype !== null) throw new TypeError('Invalid comment write data');
  const keys = Reflect.ownKeys(value), length = array ? Object.getOwnPropertyDescriptor(value, 'length') : null;
  if (array ? !length || !Object.hasOwn(length, 'value') || !integer(length.value, 0, COMMENT_PAGE_LIMITS.maximum)
    || keys.length !== length.value + 1 : keys.length > 32) throw new TypeError('Invalid comment write data');
  const result: unknown[] | RecordValue = array ? [] : {};
  ancestors.add(value);
  for (const key of keys) {
    if (array && key === 'length') continue;
    if (typeof key !== 'string' || ['__proto__', 'prototype', 'constructor', 'toJSON'].includes(key)
      || (array && (!matches(key, /^(0|[1-9][0-9]*)$/) || Number(key) >= length!.value))) throw new TypeError('Invalid comment write data');
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || !descriptor.enumerable) throw new TypeError('Invalid comment write data');
    Object.defineProperty(result, key, { value: dataCopy(descriptor.value, ancestors, depth + 1, budget),
      enumerable: true, configurable: true, writable: true });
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
function version(value: RecordValue): boolean {
  return value.contractVersion === COMMUNITY_CONTRACT_VERSION && value.schemaVersion === COMMENTS_WRITE_SCHEMA_VERSION;
}
function policy(value: unknown): value is ModerationPolicySnapshot {
  return exact(value, ['mode', 'source', 'performancePolicyRevision', 'globalModerationRevision'])
    && oneOf(value.mode, ['pre_moderation', 'post_moderation']) && oneOf(value.source, ['global', 'performance'])
    && integer(value.performancePolicyRevision) && integer(value.globalModerationRevision);
}
function ratePolicy(value: unknown): value is CommentRatePolicy {
  return exact(value, ['revision', 'windowSeconds', 'limits']) && integer(value.revision) && value.windowSeconds === 60
    && exact(value.limits, ['createRoot', 'reply', 'edit'])
    && Object.values(value.limits).every(limit => integer(limit, 1, 1000));
}
function submission(value: RecordValue): boolean {
  return text(value.body, COMMENT_TEXT_LIMITS.bodyCharacters) && integer(value.expectedPolicyRevision)
    && integer(value.expectedGlobalModerationRevision) && integer(value.expectedRatePolicyRevision);
}
function command(value: unknown, action: CommentWriteAction): boolean {
  if (action === 'delete') return exact(value, ['expectedContentRevision', 'expectedStateRevision'])
    && integer(value.expectedContentRevision) && integer(value.expectedStateRevision, 1, Number.MAX_SAFE_INTEGER - 1)
    && value.expectedStateRevision >= value.expectedContentRevision;
  const extra = action === 'reply' ? ['replyTargetId'] : action === 'edit' ? ['expectedContentRevision', 'expectedStateRevision'] : [];
  return exact(value, [...submissionKeys, ...extra]) && submission(value)
    && (action !== 'reply' || value.replyTargetId === null || id(value.replyTargetId))
    && (action !== 'edit' || (integer(value.expectedContentRevision, 1, Number.MAX_SAFE_INTEGER - 1)
      && integer(value.expectedStateRevision, 1, Number.MAX_SAFE_INTEGER - 1)
      && value.expectedStateRevision >= value.expectedContentRevision));
}
function relation(value: RecordValue, commentId: string): boolean {
  return value.threadRootId === null ? value.replyTargetId === null
    : id(value.threadRootId) && value.threadRootId !== commentId
      && (value.replyTargetId === null || (id(value.replyTargetId) && value.replyTargetId !== commentId && value.replyTargetId !== value.threadRootId));
}
function state(value: RecordValue): boolean {
  if (!oneOf(value.status, ['unpublished', 'published', 'hidden', 'deleted'])
    || !oneOf(value.reviewState, ['pending_review', 'approved', 'rejected'])
    || !integer(value.contentRevision) || !integer(value.stateRevision) || value.stateRevision < value.contentRevision
    || !policy(value.submittedPolicy) || !(value.firstPublishedAt === null || time(value.firstPublishedAt))
    || !(value.deletedAt === null || time(value.deletedAt))) return false;
  if (value.status === 'published') {
    if (!integer(value.publicRevision) || value.publicRevision > value.contentRevision || !time(value.firstPublishedAt)
      || value.deletedAt !== null || !oneOf(value.publicationBasis, ['human_approved', 'post_moderation_policy'])) return false;
    if (value.publicRevision === value.contentRevision) {
      return value.reviewState === 'approved' ? value.publicationBasis === 'human_approved'
        : value.reviewState === 'pending_review' && value.publicationBasis === 'post_moderation_policy'
          && value.submittedPolicy.mode === 'post_moderation';
    }
    // Only pre-moderated replacement submissions can retain an older public revision.
    return value.submittedPolicy.mode === 'pre_moderation' && value.reviewState !== 'approved';
  }
  if (value.publicRevision !== null || value.publicationBasis !== null) return false;
  if (value.status === 'unpublished') return value.firstPublishedAt === null && value.deletedAt === null
    && value.submittedPolicy.mode === 'pre_moderation' && value.reviewState !== 'approved';
  if (value.firstPublishedAt === null && (value.submittedPolicy.mode !== 'pre_moderation' || value.reviewState === 'approved')) return false;
  if (value.status === 'hidden') return value.deletedAt === null;
  return value.stateRevision > value.contentRevision && time(value.deletedAt)
    && (value.firstPublishedAt === null || value.deletedAt >= value.firstPublishedAt);
}
function times(value: RecordValue): boolean {
  return time(value.createdAt) && time(value.updatedAt) && value.createdAt <= value.updatedAt
    && (value.firstPublishedAt === null || (time(value.firstPublishedAt) && value.firstPublishedAt >= value.createdAt && value.firstPublishedAt <= value.updatedAt))
    && (value.deletedAt === null || (time(value.deletedAt) && value.deletedAt >= value.createdAt && value.deletedAt <= value.updatedAt));
}
function own(value: unknown, postId: string): value is OwnComment {
  if (!exact(value, [...stateKeys, 'id', 'postId', 'threadRootId', 'replyTargetId', 'body', 'createdAt', 'updatedAt',
    'submittedAt', 'reviewedAt', 'authorFeedback']) || !id(value.id) || value.postId !== postId || !relation(value, value.id)
    || !state(value) || !times(value) || !time(value.submittedAt) || value.submittedAt < (value.createdAt as string)
    || value.submittedAt > (value.updatedAt as string)
    || !(value.reviewedAt === null || (time(value.reviewedAt) && value.reviewedAt >= value.submittedAt && value.reviewedAt <= (value.updatedAt as string)))
    || (value.reviewState === 'pending_review' ? value.reviewedAt !== null : value.reviewedAt === null)
    || !(value.authorFeedback === null || (value.reviewState === 'rejected' && text(value.authorFeedback, 1000)))) return false;
  return value.status === 'deleted' ? value.body === null && value.authorFeedback === null
    && value.submittedAt <= (value.deletedAt as string) && (value.reviewedAt === null || value.reviewedAt <= (value.deletedAt as string))
    : text(value.body, COMMENT_TEXT_LIMITS.bodyCharacters);
}
function receiptExpectation(value: unknown): value is CommentWriteReceiptExpectation {
  if (value === null || typeof value !== 'object') return false;
  const input = value as RecordValue, action = input.action;
  if (!oneOf(action, COMMENT_WRITE_ACTIONS)) return false;
  const target = action === 'reply' ? ['rootId'] : action === 'edit' || action === 'delete' ? ['commentId'] : [];
  return exact(value, ['actorId', 'postId', 'action', 'command', ...target, ...(Object.hasOwn(value, 'operationId') ? ['operationId'] : [])])
    && id(input.actorId) && id(input.postId) && command(input.command, action as CommentWriteAction)
    && (!Object.hasOwn(value, 'operationId') || id(input.operationId)) && target.every(key => id(input[key]));
}

export function acceptsCommentsWriteContract(value: unknown): value is typeof COMMUNITY_CONTRACT_VERSION {
  return value === COMMUNITY_CONTRACT_VERSION;
}
export function parseCommentRatePolicy(value: unknown): CommentRatePolicy | null { return decoded(value, ratePolicy); }
export function parseCreateRootCommentCommand(value: unknown): CreateRootCommentCommand | null { return decoded(value, value => command(value, 'create_root')); }
export function parseReplyCommentCommand(value: unknown): ReplyCommentCommand | null { return decoded(value, value => command(value, 'reply')); }
export function parseEditCommentCommand(value: unknown): EditCommentCommand | null { return decoded(value, value => command(value, 'edit')); }
export function parseDeleteCommentCommand(value: unknown): DeleteCommentCommand | null { return decoded(value, value => command(value, 'delete')); }
export function parseCommentWriteCapabilities(value: unknown, expected: CommentWriteCapabilitiesExpectation): CommentWriteCapabilities | null {
  return decoded(value, value => {
    const context = dataCopy(expected);
    return exact(context, ['actorId', 'authzRevision', 'sessionExpiresAt']) && id(context.actorId)
      && integer(context.authzRevision) && integer(context.sessionExpiresAt, 1, 253402300799999)
      && exact(value, ['contractVersion', 'schemaVersion', 'actorId', 'authzRevision', 'expiresAt', 'capabilities', 'ratePolicy']) && version(value)
      && value.actorId === context.actorId && value.authzRevision === context.authzRevision
      && integer(value.expiresAt, 1, context.sessionExpiresAt) && exact(value.capabilities, capabilityKeys)
      && Object.values(value.capabilities).every(flag => typeof flag === 'boolean') && ratePolicy(value.ratePolicy);
  });
}
export function parseCommentWriteReceipt(value: unknown, expected: CommentWriteReceiptExpectation): CommentWriteReceipt | null {
  return decoded(value, value => {
    const context = dataCopy(expected);
    if (!receiptExpectation(context) || !exact(value, [...stateKeys, 'contractVersion', 'schemaVersion', 'operationId', 'action', 'actorId',
      'postId', 'commentId', 'threadRootId', 'replyTargetId', 'createdAt', 'updatedAt', 'ratePolicyRevision', 'replayed'])
      || !version(value) || !id(value.operationId) || (context.operationId !== undefined && value.operationId !== context.operationId)
      || value.actorId !== context.actorId || value.postId !== context.postId || value.action !== context.action
      || !id(value.commentId) || !relation(value, value.commentId) || !state(value) || !times(value) || typeof value.replayed !== 'boolean') return false;
    const input = context.command;
    if (context.action === 'create_root' || context.action === 'reply') {
      if (value.contentRevision !== 1 || value.stateRevision !== 1 || value.createdAt !== value.updatedAt
        || value.reviewState !== 'pending_review' || !oneOf(value.status, ['unpublished', 'published'])) return false;
      if (context.action === 'create_root' ? value.threadRootId !== null || value.replyTargetId !== null
        : value.threadRootId !== context.rootId || value.replyTargetId !== context.command.replyTargetId) return false;
    } else {
      const mutation = context.command;
      if (value.commentId !== context.commentId || value.stateRevision !== mutation.expectedStateRevision + 1
        || value.contentRevision !== mutation.expectedContentRevision + (context.action === 'edit' ? 1 : 0)) return false;
      if (context.action === 'delete') return value.status === 'deleted' && value.ratePolicyRevision === null;
      if (value.reviewState !== 'pending_review' || !oneOf(value.status, ['unpublished', 'published'])) return false;
    }
    const submissionInput = input as CreateRootCommentCommand;
    return value.ratePolicyRevision === submissionInput.expectedRatePolicyRevision
      && (value.submittedPolicy as ModerationPolicySnapshot).performancePolicyRevision === submissionInput.expectedPolicyRevision
      && (value.submittedPolicy as ModerationPolicySnapshot).globalModerationRevision === submissionInput.expectedGlobalModerationRevision;
  });
}
export function parseOwnCommentQuery(value: unknown): OwnCommentQuery | null {
  return decoded(value, value => exact(value, ['postId', 'cursor', 'limit']) && id(value.postId)
    && (value.cursor === null || (typeof value.cursor === 'string' && value.cursor.length <= COMMENT_PAGE_LIMITS.cursorCharacters
      && matches(value.cursor, /^[A-Za-z0-9_-]+$/)))
    && integer(value.limit, 1, COMMENT_PAGE_LIMITS.maximum));
}
export function decodeOwnCommentParameters(input: Iterable<readonly [string, string]>): OwnCommentQuery | null {
  try {
    const params: Record<string, string> = {};
    for (const [key, value] of input) {
      if (!['postId', 'cursor', 'limit'].includes(key) || Object.hasOwn(params, key) || typeof value !== 'string') return null;
      params[key] = value;
    }
    if (params.limit !== undefined && !matches(params.limit, /^[1-9][0-9]?$/)) return null;
    return parseOwnCommentQuery({ postId: params.postId, cursor: params.cursor ?? null,
      limit: params.limit === undefined ? COMMENT_PAGE_LIMITS.default : Number(params.limit) });
  } catch { return null; }
}
export function parseOwnComment(value: unknown, expected: { postId: string }): OwnComment | null {
  return decoded(value, value => {
    const context = dataCopy(expected);
    return exact(context, ['postId']) && id(context.postId) && own(value, context.postId);
  });
}
export function parseOwnCommentPage(value: unknown, expected: OwnCommentPageExpectation): OwnCommentPage | null {
  return decoded(value, value => {
    const context = dataCopy(expected), withSnapshot = context !== null && typeof context === 'object' && Object.hasOwn(context, 'snapshotAt');
    if (!exact(context, ['actorId', 'postId', 'limit', ...(withSnapshot ? ['snapshotAt'] : [])]) || !id(context.actorId) || !id(context.postId)
      || !integer(context.limit, 1, COMMENT_PAGE_LIMITS.maximum) || (withSnapshot && !time(context.snapshotAt))
      || !exact(value, ['contractVersion', 'schemaVersion', 'actorId', 'postId', 'snapshotAt', 'items', 'nextCursor'])
      || !version(value) || value.actorId !== context.actorId || value.postId !== context.postId || !time(value.snapshotAt)
      || (withSnapshot && value.snapshotAt !== context.snapshotAt) || !Array.isArray(value.items) || value.items.length > context.limit
      || !(value.nextCursor === null || (value.items.length > 0 && typeof value.nextCursor === 'string'
        && value.nextCursor.length <= COMMENT_PAGE_LIMITS.cursorCharacters && matches(value.nextCursor, /^[A-Za-z0-9_-]+$/)))) return false;
    const seen = new Set<string>(); let previous: OwnComment | undefined;
    for (const item of value.items) {
      if (!own(item, context.postId) || item.createdAt > value.snapshotAt || seen.has(item.id)
        || (previous && !(previous.createdAt > item.createdAt || (previous.createdAt === item.createdAt && previous.id > item.id)))) return false;
      seen.add(item.id); previous = item;
    }
    return true;
  });
}
export function parseCommentRetryAfter(value: unknown): number | null {
  return matches(value, /^([1-9]|[1-5][0-9]|60)$/) ? Number(value) : null;
}
