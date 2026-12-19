import {
  ADMIN_COMMAND_LIMITS, COMMUNITY_CONTRACT_HEADER, COMMUNITY_CONTRACT_VERSION,
  COMMUNITY_IDENTIFIER_PATTERN, COVER_SEED_PATTERN, TEXT_POST_LIMITS,
  parseApprovePostCommand, parseRejectPostCommand, parseHidePostCommand, parseRestorePostCommand, parseFlagPostCommand,
  parseOwnPost, parseModerationItem, parseModerationList,
} from './v2.ts';
import type {
  ApprovePostCommand, RejectPostCommand, HidePostCommand, RestorePostCommand, FlagPostCommand,
  CoverSpec, ModerationPolicySnapshot, PublicationBasis, ReviewState, OwnPost, ModerationItem, ModerationQuery,
} from './v2.ts';

export { COMMUNITY_CONTRACT_HEADER, COMMUNITY_CONTRACT_VERSION };
export const POST_EDIT_SCHEMA_VERSION = 'lwcc.posts.edit.v1' as const;
export const POST_EDIT_HEADER = 'X-LWCC-Post-Edit-Version' as const;
export const POST_EDIT_PAGE_LIMITS = Object.freeze({ default: 20, maximum: 50, cursorCharacters: 512 });
export const POST_EDIT_ENDPOINTS = Object.freeze({
  revisions: '/api/community/posts/:postId/revisions',
  own: '/api/community/posts/mine',
  moderation: '/api/admin/moderation',
  moderationItem: '/api/admin/posts/:postId/moderation',
  operationByKey: '/api/admin/moderation/operations/by-key',
});

interface PostEditVersion {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof POST_EDIT_SCHEMA_VERSION;
}
export interface PostRevisionContent {
  revision: number;
  body: string;
  cover: CoverSpec | null;
  attachmentIds: readonly string[];
}
export interface CurrentPostRevision extends PostRevisionContent {
  reviewState: ReviewState;
  submittedAt: string | null;
  reviewedAt: string | null;
  authorFeedback: string | null;
  submittedPolicy: ModerationPolicySnapshot | null;
}
export interface PublishedPostRevision extends PostRevisionContent {
  publicationRule: 'reviewed_replacement' | null;
  publicationBasis: PublicationBasis;
  submittedPolicy: ModerationPolicySnapshot;
}
interface PostRevisionViewBase extends PostEditVersion {
  postId: string;
  performanceId: string;
  authorId: string;
  status: 'published' | 'hidden';
  stateRevision: number;
  // null is an eligible, human-reviewed initial publication, not a replacement.
  publicationRule: 'reviewed_replacement' | null;
  firstPublishedAt: string;
  createdAt: string;
  updatedAt: string;
  public: PublishedPostRevision | null;
}
export interface OwnPostRevisionView extends PostRevisionViewBase {
  current: CurrentPostRevision;
  capabilities: { editPublishedRevisions: boolean };
}
// Unsubmitted author text/cover/policy is never exposed to a moderator.
export interface UnsubmittedPostRevision { revision: number; reviewState: 'not_submitted' }
export interface PostEditModerationItem extends PostRevisionViewBase {
  kind: 'post';
  current: CurrentPostRevision | UnsubmittedPostRevision;
}
export interface SavePostRevisionCommand {
  body: string;
  cover: CoverSpec | null;
  attachmentIds: readonly string[];
  intent: 'save_draft' | 'submit_for_review';
  expectedRevision: number;
  expectedStateRevision: number;
  expectedPolicyRevision: number;
  expectedGlobalModerationRevision: number;
}
export interface PostRevisionWriteReceipt extends PostEditVersion {
  operationId: string;
  action: 'posts:revise';
  replayed: boolean;
  // Immutable operation-time projection; GET is required to learn current state.
  post: OwnPostRevisionView;
}
export interface PostRevisionWriteExpectation {
  command: SavePostRevisionCommand;
  previous: OwnPostRevisionView;
  operationId?: string;
}
export type PostEditModerationExpectation = { previous: PostEditModerationItem; operationId?: string } & (
  | { action: 'posts:approve'; command: ApprovePostCommand }
  | { action: 'posts:reject'; command: RejectPostCommand }
  | { action: 'posts:hide'; command: HidePostCommand }
  | { action: 'posts:restore'; command: RestorePostCommand }
  | { action: 'posts:flag'; command: FlagPostCommand }
);
export interface PostEditModerationReceipt extends PostEditVersion {
  operationId: string;
  action: PostEditModerationExpectation['action'];
  outcome: 'applied';
  appliedAt: string;
  replayed: boolean;
  flagId: string | null;
  // The current policy checked during approval, distinct from submittedPolicy.
  policyCas: { performancePolicyRevision: number; globalModerationRevision: number } | null;
  post: PostEditModerationItem;
}
export interface PostEditModerationOperationStatus extends PostEditVersion {
  operationId: string;
  action: PostEditModerationExpectation['action'];
  state: 'applied';
  receipt: PostEditModerationReceipt;
  updatedAt: string;
}
export type PostEditOwnItem = { kind: 'initial'; post: OwnPost } | { kind: 'revision'; post: OwnPostRevisionView };
export interface PostEditOwnPage extends PostEditVersion {
  authorId: string;
  items: readonly PostEditOwnItem[];
  nextCursor: string | null;
  snapshotAt: string;
}
export type PostEditReviewItem = { kind: 'initial'; post: ModerationItem } | { kind: 'revision'; post: PostEditModerationItem };
export interface PostEditModerationPage extends PostEditVersion {
  data: readonly PostEditReviewItem[];
  total: number;
}

type Data = Record<string, unknown>;
const contentKeys = ['revision', 'body', 'cover', 'attachmentIds'];
const currentKeys = [...contentKeys, 'reviewState', 'submittedAt', 'reviewedAt', 'authorFeedback', 'submittedPolicy'];
const viewKeys = ['contractVersion', 'schemaVersion', 'postId', 'performanceId', 'authorId', 'status',
  'stateRevision', 'publicationRule', 'firstPublishedAt', 'createdAt', 'updatedAt', 'current', 'public'];
function exact(value: unknown, keys: readonly string[]): value is Data {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && Reflect.ownKeys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}
function integer(value: unknown, min = 1, max = Number.MAX_SAFE_INTEGER): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= min && value <= max;
}
function matches(value: unknown, pattern: RegExp): value is string {
  return typeof value === 'string' && pattern.exec(value)?.[0] === value;
}
function id(value: unknown): value is string { return matches(value, COMMUNITY_IDENTIFIER_PATTERN); }
function text(value: unknown, max: number, required = true): value is string {
  return typeof value === 'string' && value.length <= max * 2 && value === value.normalize('NFC')
    && !/[\uD800-\uDFFF]/u.test(value) && !/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(value)
    && [...value].length <= max && (!required || value.trim().length > 0);
}
function time(value: unknown): value is string {
  return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)
    && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;
}
function oneOf(value: unknown, values: readonly string[]): boolean { return typeof value === 'string' && values.includes(value); }
// Copy data descriptors rather than executing getters or serialization hooks.
function dataCopy(value: unknown, ancestors = new Set<object>(), depth = 0, budget = { left: 16_384 }): unknown {
  if (--budget.left < 0 || depth > 12) throw new TypeError('Invalid post edit data');
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return value;
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value !== 'object' || value === null || ancestors.has(value)) throw new TypeError('Invalid post edit data');
  const array = Array.isArray(value), prototype = Object.getPrototypeOf(value);
  if (array ? prototype !== Array.prototype : prototype !== Object.prototype && prototype !== null) throw new TypeError('Invalid post edit data');
  const keys = Reflect.ownKeys(value), length = array ? Object.getOwnPropertyDescriptor(value, 'length') : null;
  if (array ? !length || !Object.hasOwn(length, 'value') || !integer(length.value, 0, POST_EDIT_PAGE_LIMITS.maximum)
    || keys.length !== length.value + 1 : keys.length > 32) throw new TypeError('Invalid post edit data');
  const result: Data | unknown[] = array ? [] : {};
  ancestors.add(value);
  for (const key of keys) {
    if (array && key === 'length') continue;
    if (typeof key !== 'string' || ['__proto__', 'prototype', 'constructor', 'toJSON'].includes(key)
      || (array && (!matches(key, /^(0|[1-9][0-9]*)$/) || Number(key) >= length!.value))) throw new TypeError('Invalid post edit data');
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || !descriptor.enumerable) throw new TypeError('Invalid post edit data');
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
function same(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object' || Array.isArray(a) !== Array.isArray(b)) return false;
  const left = a as Data, right = b as Data, keys = Object.keys(left);
  return keys.length === Object.keys(right).length && keys.every(key => Object.hasOwn(right, key) && same(left[key], right[key]));
}
function version(value: Data): boolean {
  return value.contractVersion === COMMUNITY_CONTRACT_VERSION && value.schemaVersion === POST_EDIT_SCHEMA_VERSION;
}
function policy(value: unknown): value is ModerationPolicySnapshot {
  return exact(value, ['mode', 'source', 'performancePolicyRevision', 'globalModerationRevision'])
    && oneOf(value.mode, ['pre_moderation', 'post_moderation']) && oneOf(value.source, ['global', 'performance'])
    && integer(value.performancePolicyRevision) && integer(value.globalModerationRevision);
}
function cover(value: unknown): value is CoverSpec | null {
  return value === null || (exact(value, ['schemaVersion', 'template', 'templateVersion', 'fontVersion', 'palette', 'title', 'subtitle', 'align', 'aspect', 'seed'])
    && value.schemaVersion === 1 && value.templateVersion === 1 && value.fontVersion === 1
    && oneOf(value.template, ['moon-note', 'moon-orbit', 'tour-ticket']) && oneOf(value.palette, ['cream-moss', 'night-ink', 'chili-rust'])
    && text(value.title, TEXT_POST_LIMITS.coverTitleCharacters)
    && (value.subtitle === null || text(value.subtitle, TEXT_POST_LIMITS.coverSubtitleCharacters, false))
    && oneOf(value.align, ['start', 'center']) && oneOf(value.aspect, ['1:1', '4:5'])
    && matches(value.seed, COVER_SEED_PATTERN));
}
function validAttachmentIds(value: unknown, allowAttachments: boolean): value is readonly string[] {
  if (!Array.isArray(value)) return false;
  if (!allowAttachments) return value.length === 0;
  return value.length <= 20 && value.every(id) && new Set(value).size === value.length;
}
function content(value: Data, allowAttachments = false): boolean {
  return integer(value.revision) && text(value.body, TEXT_POST_LIMITS.bodyCharacters) && cover(value.cover)
    && validAttachmentIds(value.attachmentIds, allowAttachments);
}
function current(value: unknown, parent: Data, admin: boolean, allowAttachments = false): value is CurrentPostRevision | UnsubmittedPostRevision {
  if (admin && exact(value, ['revision', 'reviewState'])) return integer(value.revision) && value.reviewState === 'not_submitted';
  if (!exact(value, currentKeys) || !content(value, allowAttachments)
    || !oneOf(value.reviewState, ['not_submitted', 'pending_review', 'approved', 'rejected'])) return false;
  if (value.reviewState === 'not_submitted') return !admin && value.submittedAt === null && value.reviewedAt === null
    && value.authorFeedback === null && value.submittedPolicy === null;
  if (!policy(value.submittedPolicy) || !time(value.submittedAt) || value.submittedAt < (parent.createdAt as string)
    || value.submittedAt > (parent.updatedAt as string)
    || (parent.publicationRule === 'reviewed_replacement' && value.submittedAt < (parent.firstPublishedAt as string))) return false;
  if (value.reviewState === 'pending_review') return value.reviewedAt === null && value.authorFeedback === null;
  return time(value.reviewedAt) && value.reviewedAt >= value.submittedAt && value.reviewedAt <= (parent.updatedAt as string)
    && (value.reviewState === 'rejected' ? text(value.authorFeedback, ADMIN_COMMAND_LIMITS.authorFeedbackCharacters) : value.authorFeedback === null);
}
function publicRevision(value: unknown, allowAttachments = false): value is PublishedPostRevision {
  if (!exact(value, [...contentKeys, 'publicationRule', 'publicationBasis', 'submittedPolicy']) || !content(value, allowAttachments) || !policy(value.submittedPolicy)) return false;
  if (value.publicationRule === 'reviewed_replacement') return (value.revision as number) >= 2 && value.publicationBasis === 'human_approved';
  return value.publicationRule === null && (value.publicationBasis === 'human_approved' ? value.submittedPolicy.mode === 'pre_moderation'
    : value.publicationBasis === 'post_moderation_policy' && value.submittedPolicy.mode === 'post_moderation');
}
function sameContent(a: Data, b: Data): boolean { return contentKeys.every(key => same(a[key], b[key])); }
function view(value: unknown, admin: boolean, allowAttachments = false): value is OwnPostRevisionView | PostEditModerationItem {
  if (!exact(value, [...viewKeys, admin ? 'kind' : 'capabilities']) || !version(value)
    || !id(value.postId) || !id(value.performanceId) || !id(value.authorId)
    || !oneOf(value.status, ['published', 'hidden']) || !integer(value.stateRevision)
    || !(value.publicationRule === null || value.publicationRule === 'reviewed_replacement')
    || !time(value.createdAt) || !time(value.firstPublishedAt) || !time(value.updatedAt)
    || value.createdAt > value.firstPublishedAt || value.firstPublishedAt > value.updatedAt
    || !current(value.current, value, admin, allowAttachments) || value.stateRevision < value.current.revision) return false;
  if (admin ? value.kind !== 'post' : !exact(value.capabilities, ['editPublishedRevisions'])
    || typeof value.capabilities.editPublishedRevisions !== 'boolean') return false;
  const revision = value.current;
  if (value.publicationRule === null && (value.status !== 'published' || revision.reviewState !== 'approved')) return false;
  if (value.publicationRule === 'reviewed_replacement' && revision.revision < 2) return false;
  if (value.status === 'hidden') {
    if (value.public !== null || value.publicationRule !== 'reviewed_replacement') return false;
  } else {
    if (!publicRevision(value.public, allowAttachments) || value.public.revision > revision.revision) return false;
    if (revision.reviewState === 'approved') {
      if (!sameContent(revision as unknown as Data, value.public as unknown as Data)
        || !same((revision as CurrentPostRevision).submittedPolicy, value.public.submittedPolicy)) return false;
      if (value.publicationRule !== value.public.publicationRule) return false;
    } else if (value.publicationRule !== 'reviewed_replacement' || value.public.revision >= revision.revision) return false;
    if (value.publicationRule === null) {
      const initial = revision as CurrentPostRevision;
      if (initial.submittedAt! > value.firstPublishedAt || initial.reviewedAt! < value.firstPublishedAt
        || (value.public.publicationBasis === 'human_approved' ? value.firstPublishedAt !== initial.reviewedAt
          : value.firstPublishedAt !== initial.submittedAt)) return false;
    }
  }
  return admin || (value.capabilities as OwnPostRevisionView['capabilities']).editPublishedRevisions === false
    || (value.status === 'published' && revision.reviewState !== 'pending_review'
      && revision.revision < Number.MAX_SAFE_INTEGER && value.stateRevision < Number.MAX_SAFE_INTEGER);
}
function command(value: unknown, allowAttachments = false): value is SavePostRevisionCommand {
  return exact(value, ['body', 'cover', 'attachmentIds', 'intent', 'expectedRevision', 'expectedStateRevision',
    'expectedPolicyRevision', 'expectedGlobalModerationRevision'])
    && text(value.body, TEXT_POST_LIMITS.bodyCharacters) && cover(value.cover)
    && validAttachmentIds(value.attachmentIds, allowAttachments)
    && oneOf(value.intent, ['save_draft', 'submit_for_review'])
    && integer(value.expectedRevision, 1, Number.MAX_SAFE_INTEGER - 1)
    && integer(value.expectedStateRevision, value.expectedRevision, Number.MAX_SAFE_INTEGER - 1)
    && integer(value.expectedPolicyRevision) && integer(value.expectedGlobalModerationRevision);
}
function expectation(value: unknown, admin: boolean, allowAttachments = false): value is Data {
  if (!exact(value, ['command', 'previous', ...(admin ? ['action'] : []),
    ...(value !== null && typeof value === 'object' && Object.hasOwn(value, 'operationId') ? ['operationId'] : [])])
    || !view(value.previous, admin, allowAttachments) || (Object.hasOwn(value, 'operationId') && !id(value.operationId))) return false;
  if (!admin) return command(value.command, allowAttachments);
  return value.action === 'posts:approve' ? parseApprovePostCommand(value.command) !== null
    : value.action === 'posts:reject' ? parseRejectPostCommand(value.command) !== null
      : value.action === 'posts:hide' ? parseHidePostCommand(value.command) !== null
        : value.action === 'posts:restore' ? parseRestorePostCommand(value.command) !== null
          : value.action === 'posts:flag' && parseFlagPostCommand(value.command) !== null;
}
function stable(a: PostRevisionViewBase, b: PostRevisionViewBase): boolean {
  return a.postId === b.postId && a.authorId === b.authorId && a.performanceId === b.performanceId
    && a.firstPublishedAt === b.firstPublishedAt && a.createdAt === b.createdAt && a.updatedAt >= b.updatedAt;
}

export interface ParseSavePostRevisionOptions {
  allowAttachments?: boolean;
}
export type PostEditParseOptions = ParseSavePostRevisionOptions;
export function acceptsPostEditContract(base: unknown, edit: unknown): boolean {
  return base === COMMUNITY_CONTRACT_VERSION && edit === POST_EDIT_SCHEMA_VERSION;
}
export function parseSavePostRevisionCommand(
  value: unknown,
  options?: ParseSavePostRevisionOptions,
): SavePostRevisionCommand | null {
  return decoded(value, copy => command(copy, options?.allowAttachments === true));
}
export function parseOwnPostRevisionView(
  value: unknown,
  expected: { authorId: string; postId: string },
  options?: PostEditParseOptions,
): OwnPostRevisionView | null {
  const allowAttachments = options?.allowAttachments === true;
  return decoded(value, copy => {
    const context = dataCopy(expected);
    return exact(context, ['authorId', 'postId']) && id(context.authorId) && id(context.postId)
      && view(copy, false, allowAttachments) && copy.authorId === context.authorId && copy.postId === context.postId;
  });
}
export function parsePostEditModerationItem(
  value: unknown,
  expected: { postId: string },
  options?: PostEditParseOptions,
): PostEditModerationItem | null {
  const allowAttachments = options?.allowAttachments === true;
  return decoded(value, copy => {
    const context = dataCopy(expected);
    return exact(context, ['postId']) && id(context.postId) && view(copy, true, allowAttachments) && copy.postId === context.postId;
  });
}
export function parsePostRevisionWriteReceipt(
  value: unknown,
  expected: PostRevisionWriteExpectation,
  options?: PostEditParseOptions,
): PostRevisionWriteReceipt | null {
  const allowAttachments = options?.allowAttachments === true;
  return decoded(value, copy => {
    const context = dataCopy(expected);
    if (!expectation(context, false, allowAttachments) || !exact(copy, ['contractVersion', 'schemaVersion', 'operationId', 'action', 'replayed', 'post'])
      || !version(copy) || !id(copy.operationId) || (context.operationId !== undefined && copy.operationId !== context.operationId)
      || copy.action !== 'posts:revise' || typeof copy.replayed !== 'boolean' || !view(copy.post, false, allowAttachments)) return false;
    const input = context.command as unknown as SavePostRevisionCommand, before = context.previous as unknown as OwnPostRevisionView;
    const after = copy.post as OwnPostRevisionView, next = after.current;
    if (!before.capabilities.editPublishedRevisions || before.status !== 'published'
      || before.current.reviewState === 'pending_review' || input.expectedRevision !== before.current.revision
      || input.expectedStateRevision !== before.stateRevision || !stable(after, before) || after.status !== 'published'
      || after.publicationRule !== 'reviewed_replacement' || !same(after.public, before.public)
      || next.revision !== input.expectedRevision + 1 || after.stateRevision !== input.expectedStateRevision + 1
      || next.body !== input.body || !same(next.cover, input.cover) || !same(next.attachmentIds, input.attachmentIds)) return false;
    return input.intent === 'save_draft' ? next.reviewState === 'not_submitted'
      : next.reviewState === 'pending_review' && next.submittedAt === after.updatedAt
        && next.submittedPolicy?.performancePolicyRevision === input.expectedPolicyRevision
        && next.submittedPolicy.globalModerationRevision === input.expectedGlobalModerationRevision;
  });
}
export function parsePostEditModerationReceipt(
  value: unknown,
  expected: PostEditModerationExpectation,
  options?: PostEditParseOptions,
): PostEditModerationReceipt | null {
  const allowAttachments = options?.allowAttachments === true;
  return decoded(value, copy => {
    const context = dataCopy(expected);
    if (!expectation(context, true, allowAttachments) || !exact(copy, ['contractVersion', 'schemaVersion', 'operationId', 'action', 'outcome', 'appliedAt', 'replayed', 'flagId', 'policyCas', 'post'])
      || !version(copy) || !id(copy.operationId) || (context.operationId !== undefined && copy.operationId !== context.operationId)
      || copy.action !== context.action || copy.outcome !== 'applied' || !time(copy.appliedAt) || typeof copy.replayed !== 'boolean'
      || !view(copy.post, true, allowAttachments)) return false;
    const input = context.command as unknown as HidePostCommand | RestorePostCommand, before = context.previous as unknown as PostEditModerationItem;
    const after = copy.post as PostEditModerationItem;
    const expectedBeforeStatus = context.action === 'posts:restore' ? 'hidden' : 'published';
    if (before.publicationRule !== 'reviewed_replacement' || before.status !== expectedBeforeStatus || !stable(after, before)
      || after.publicationRule !== before.publicationRule || input.targetContentRevision !== before.current.revision
      || input.expectedStateRevision !== before.stateRevision || before.stateRevision >= Number.MAX_SAFE_INTEGER
      || after.stateRevision !== before.stateRevision + 1 || after.current.revision !== before.current.revision
      || after.updatedAt !== copy.appliedAt) return false;
    if (context.action === 'posts:approve') {
      const approve = context.command as unknown as ApprovePostCommand;
      if (!exact(copy.policyCas, ['performancePolicyRevision', 'globalModerationRevision'])
        || copy.policyCas.performancePolicyRevision !== approve.expectedPolicyRevision
        || copy.policyCas.globalModerationRevision !== approve.expectedGlobalModerationRevision) return false;
    } else if (copy.policyCas !== null) return false;
    if (context.action === 'posts:hide') return copy.flagId === null && after.status === 'hidden' && after.public === null && same(after.current, before.current);
    if (context.action === 'posts:restore') return copy.flagId === null && after.status === 'published' && after.public !== null && same(after.current, before.current);
    if (before.current.reviewState !== 'pending_review' || after.status !== 'published') return false;
    if (context.action === 'posts:flag') return id(copy.flagId) && same(after.current, before.current) && same(after.public, before.public);
    if (copy.flagId !== null || after.current.reviewState !== (context.action === 'posts:approve' ? 'approved' : 'rejected')) return false;
    const next = after.current as CurrentPostRevision, previous = before.current as CurrentPostRevision;
    if (!sameContent(next as unknown as Data, previous as unknown as Data) || !same(next.submittedPolicy, previous.submittedPolicy)
      || next.submittedAt !== previous.submittedAt || next.reviewedAt !== copy.appliedAt) return false;
    if (context.action === 'posts:reject') return next.authorFeedback === (context.command as unknown as RejectPostCommand).authorFeedback && same(after.public, before.public);
    return after.public !== null && after.public.revision === next.revision && after.public.publicationBasis === 'human_approved';
  });
}
export function parsePostEditModerationOperationStatus(
  value: unknown,
  expected: PostEditModerationExpectation,
  options?: PostEditParseOptions,
): PostEditModerationOperationStatus | null {
  return decoded(value, copy => {
    const context = dataCopy(expected);
    if (!expectation(context, true, options?.allowAttachments === true) || !exact(copy, ['contractVersion', 'schemaVersion', 'operationId', 'action', 'state', 'receipt', 'updatedAt'])
      || !version(copy) || !id(copy.operationId) || copy.action !== context.action || copy.state !== 'applied' || !time(copy.updatedAt)) return false;
    const receipt = parsePostEditModerationReceipt(copy.receipt, context as unknown as PostEditModerationExpectation, options);
    return receipt !== null && receipt.operationId === copy.operationId && receipt.appliedAt <= copy.updatedAt;
  });
}
export function parsePostEditOwnPage(
  value: unknown,
  expected: { authorId: string; limit: number; snapshotAt?: string },
  options?: PostEditParseOptions,
): PostEditOwnPage | null {
  const allowAttachments = options?.allowAttachments === true;
  return decoded(value, copy => {
    const context = dataCopy(expected);
    if (!exact(context, ['authorId', 'limit', ...(context !== null && typeof context === 'object' && Object.hasOwn(context, 'snapshotAt') ? ['snapshotAt'] : [])])
      || !id(context.authorId) || !integer(context.limit, 1, POST_EDIT_PAGE_LIMITS.maximum) || (Object.hasOwn(context, 'snapshotAt') && !time(context.snapshotAt))
      || !exact(copy, ['contractVersion', 'schemaVersion', 'authorId', 'items', 'nextCursor', 'snapshotAt']) || !version(copy)
      || copy.authorId !== context.authorId || !time(copy.snapshotAt) || (context.snapshotAt !== undefined && copy.snapshotAt !== context.snapshotAt)
      || !Array.isArray(copy.items) || copy.items.length > context.limit
      || !(copy.nextCursor === null || (copy.items.length > 0 && typeof copy.nextCursor === 'string' && copy.nextCursor.length <= POST_EDIT_PAGE_LIMITS.cursorCharacters
        && matches(copy.nextCursor, /^[A-Za-z0-9_-]+$/)))) return false;
    let previous: { id: string; updatedAt: string } | undefined;
    const seen = new Set<string>();
    for (const item of copy.items) {
      if (!exact(item, ['kind', 'post'])) return false;
      const post = item.kind === 'initial' ? parseOwnPost(item.post) : null;
      const revision = item.kind === 'revision' && view(item.post, false, allowAttachments) && item.post.publicationRule === 'reviewed_replacement'
        ? item.post as OwnPostRevisionView : null;
      if ((!post && !revision) || (revision && revision.authorId !== context.authorId)) return false;
      const entry = post ? { id: post.id, updatedAt: post.updatedAt } : { id: revision!.postId, updatedAt: revision!.updatedAt };
      // The cursor snapshot is an update-time admission bound, not a historical ACL.
      if (entry.updatedAt > copy.snapshotAt || seen.has(entry.id) || (previous && !(previous.updatedAt > entry.updatedAt
        || (previous.updatedAt === entry.updatedAt && previous.id > entry.id)))) return false;
      seen.add(entry.id); previous = entry;
    }
    return true;
  });
}
export function parsePostEditModerationPage(
  value: unknown,
  expected: ModerationQuery,
  options?: PostEditParseOptions,
): PostEditModerationPage | null {
  const allowAttachments = options?.allowAttachments === true;
  return decoded(value, copy => {
    const context = dataCopy(expected);
    // Reuse the frozen query validator without decoding replacement states as v2.
    if (parseModerationList({ data: [], total: 0 }, context as ModerationQuery) === null
      || !exact(copy, ['contractVersion', 'schemaVersion', 'data', 'total']) || !version(copy)
      || !integer(copy.total, 0) || !Array.isArray(copy.data)) return false;
    const query = context as ModerationQuery;
    if (copy.data.length !== Math.min(query.pageSize, Math.max(0, copy.total - (query.page - 1) * query.pageSize))) return false;
    const seen = new Set<string>();
    let previous: { id: string; sortKey: string } | undefined;
    return copy.data.every(item => {
      if (!exact(item, ['kind', 'post'])) return false;
      const initial = item.kind === 'initial' ? parseModerationItem(item.post) : null;
      const revision = item.kind === 'revision' && view(item.post, true, allowAttachments) && item.post.publicationRule === 'reviewed_replacement'
        ? item.post as PostEditModerationItem : null;
      const postId = initial?.id ?? revision?.postId;
      const status = initial?.status ?? revision?.status, reviewState = initial?.reviewState ?? revision?.current.reviewState;
      if (!postId || seen.has(postId) || (query.status !== null && status !== query.status)
        || (query.reviewState !== null && reviewState !== query.reviewState)) return false;
      const submittedAt = initial?.submittedAt ?? (revision!.current.reviewState === 'not_submitted' ? revision!.firstPublishedAt
        : (revision!.current as CurrentPostRevision).submittedAt!);
      const sortKey = query.sort === 'id' ? postId : submittedAt;
      if (previous) {
        const comparison = previous.sortKey === sortKey ? (previous.id < postId ? -1 : 1) : previous.sortKey < sortKey ? -1 : 1;
        if (query.order === 'asc' ? comparison >= 0 : comparison <= 0) return false;
      }
      seen.add(postId); previous = { id: postId, sortKey }; return true;
    });
  });
}
