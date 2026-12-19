import { COMMUNITY_CONTRACT_HEADER, COMMUNITY_CONTRACT_VERSION, COMMUNITY_IDENTIFIER_PATTERN } from './v2.ts';
import type { PublicationBasis } from './v2.ts';
import type { CommentReviewState, CommentWriteStatus } from './comments-write-v2.ts';

export { COMMUNITY_CONTRACT_HEADER, COMMUNITY_CONTRACT_VERSION };
export const COMMENTS_MODERATION_SCHEMA_VERSION = 'lwcc.comments.moderation.v1' as const;

export const COMMENT_MODERATION_ENDPOINTS = Object.freeze({
  approve: '/api/admin/comments/:commentId/approve',
  reject: '/api/admin/comments/:commentId/reject',
  flag: '/api/admin/comments/:commentId/flag',
  hide: '/api/admin/comments/:commentId/hide',
  restore: '/api/admin/comments/:commentId/restore',
  operationByKey: '/api/admin/comments/moderation/operations/by-key',
  queue: '/api/admin/comments/moderation/queue',
  detail: '/api/admin/comments/:commentId/moderation-detail',
});

// D1: approve/reject handle pre_moderation pending_review; flag/hide/restore
// handle already-public comments. restore only lifts staff_hide_hold (D5).
export const COMMENT_MODERATION_ACTIONS = Object.freeze([
  'comments:approve', 'comments:reject', 'comments:flag', 'comments:hide', 'comments:restore',
] as const);
export type CommentModerationAction = typeof COMMENT_MODERATION_ACTIONS[number];

// reason/feedback align with the reports evidence_note CHECK (1..500 code
// points, no NUL, NFC): legal input is a 400 concern, never a 503 DB failure.
export const COMMENT_MODERATION_LIMITS = Object.freeze({ reasonCodePoints: 500, feedbackCodePoints: 500 } as const);
export const COMMENT_MODERATION_PAGE_LIMITS = Object.freeze({ default: 20, max: 50 } as const);

// Dual CAS mirrors the comments-write delete predicate: contentRevision >= 1,
// stateRevision >= 1 (and <= MAX_SAFE_INTEGER - 1 so +1 stays safe), state >= content.
export interface ApproveCommentCommand {
  expectedContentRevision: number;
  expectedStateRevision: number;
}
export interface RejectCommentCommand extends ApproveCommentCommand {
  feedback: string;
}
export interface FlagCommentCommand extends ApproveCommentCommand {
  reason?: string;
}
export interface HideCommentCommand extends ApproveCommentCommand {
  reason: string;
  // D7: optional reportId binding the disposition; triage enqueue is not disposal.
  dispositionRef?: string;
}
export interface RestoreCommentCommand extends ApproveCommentCommand {
  reason: string;
  dispositionRef?: string;
}

interface CommentModerationVersion {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof COMMENTS_MODERATION_SCHEMA_VERSION;
}

// Reuses the comments-write dual-axis state; never exposes sensitive evidence.
export interface CommentModerationReceipt extends CommentModerationVersion {
  operationId: string;
  action: CommentModerationAction;
  actorId: string;
  postId: string;
  commentId: string;
  threadRootId: string | null;
  status: CommentWriteStatus;
  reviewState: CommentReviewState;
  contentRevision: number;
  stateRevision: number;
  publicRevision: number | null;
  publicationBasis: PublicationBasis | null;
  appliedAt: string;
  replayed: boolean;
}

// Restricted staff projection: queue/detail are scope-filtered and redacted.
// The five booleans follow role/scope (volunteer: approve/reject/flag only).
export interface CommentModerationCapabilities extends CommentModerationVersion {
  actorId: string;
  authzRevision: number;
  expiresAt: number;
  capabilities: {
    approveComments: boolean;
    rejectComments: boolean;
    flagComments: boolean;
    hideComments: boolean;
    restoreComments: boolean;
  };
}

// Restricted detail mirrors ReportCaseDetail: the comment body is review
// content (null for author-deleted tombstones); report evidence, credentials
// and tokens never appear. state filtering uses the comment status.
export interface CommentModerationCaseDetail extends CommentModerationVersion {
  commentId: string;
  postId: string;
  threadRootId: string | null;
  authorId: string;
  body: string | null;
  status: CommentWriteStatus;
  reviewState: CommentReviewState;
  contentRevision: number;
  stateRevision: number;
  publicRevision: number | null;
  publicationBasis: PublicationBasis | null;
  authorFeedback: string | null;
  createdAt: string;
  updatedAt: string;
  dispositionRef: string | null;
}

export interface CommentModerationCasePage extends CommentModerationVersion {
  snapshotAt: string;
  items: readonly CommentModerationCaseDetail[];
  nextCursor: string | null;
  total: number;
}

export interface CommentModerationQueueQuery {
  state: CommentWriteStatus | null;
  cursor: string | null;
  limit: number;
}

// By-key operation recovery (mirrors moderation-operation-v2). The idempotency
// key stays in its header; targetId is the commentId.
export interface CommentModerationOperationLookup {
  action: CommentModerationAction;
  targetId: string;
}
export type CommentModerationExpectation = { targetId: string; operationId?: string } & (
  | { action: 'comments:approve'; command: ApproveCommentCommand }
  | { action: 'comments:reject'; command: RejectCommentCommand }
  | { action: 'comments:flag'; command: FlagCommentCommand }
  | { action: 'comments:hide'; command: HideCommentCommand }
  | { action: 'comments:restore'; command: RestoreCommentCommand }
);
export interface CommentModerationOperationStatus {
  operationId: string;
  action: CommentModerationAction;
  state: 'applied';
  receipt: CommentModerationReceipt;
  updatedAt: string;
}

// ---- exact parsers (no silent coercion/default/strip; mirrors reports-v2) ----
type RecordValue = Record<string, unknown>;
function exact(value: unknown, keys: readonly string[]): value is RecordValue {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && [Object.prototype, null].includes(Object.getPrototypeOf(value))
    && Reflect.ownKeys(value).length === keys.length && keys.every(key => {
      const d = Object.getOwnPropertyDescriptor(value, key);
      return d !== undefined && Object.hasOwn(d, 'value') && d.enumerable;
    });
}
function id(value: unknown): value is string {
  return typeof value === 'string' && COMMUNITY_IDENTIFIER_PATTERN.test(value);
}
function integer(value: unknown, minimum = 1, maximum = Number.MAX_SAFE_INTEGER): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= minimum && value <= maximum;
}
function action(value: unknown): value is CommentModerationAction {
  return typeof value === 'string' && (COMMENT_MODERATION_ACTIONS as readonly string[]).includes(value);
}
function note(value: unknown, limit: number): value is string {
  if (typeof value !== 'string') return false;
  const codePoints = [...value].length;
  return codePoints >= 1 && codePoints <= limit && !value.includes('\u0000') && value === value.normalize('NFC');
}
function time(value: unknown): value is string {
  return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)
    && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;
}
function cas(value: RecordValue): boolean {
  return integer(value.expectedContentRevision) && integer(value.expectedStateRevision, 1, Number.MAX_SAFE_INTEGER - 1)
    && (value.expectedStateRevision as number) >= (value.expectedContentRevision as number);
}
const casKeys = ['expectedContentRevision', 'expectedStateRevision'] as const;

export function parseApproveCommentCommand(value: unknown): ApproveCommentCommand | null {
  if (!exact(value, casKeys) || !cas(value)) return null;
  return { expectedContentRevision: value.expectedContentRevision as number, expectedStateRevision: value.expectedStateRevision as number };
}
export function parseRejectCommentCommand(value: unknown): RejectCommentCommand | null {
  if (!exact(value, [...casKeys, 'feedback']) || !cas(value) || !note(value.feedback, COMMENT_MODERATION_LIMITS.feedbackCodePoints)) return null;
  return { expectedContentRevision: value.expectedContentRevision as number, expectedStateRevision: value.expectedStateRevision as number, feedback: value.feedback };
}
export function parseFlagCommentCommand(value: unknown): FlagCommentCommand | null {
  if (!exact(value, casKeys) && !exact(value, [...casKeys, 'reason'])) return null;
  if (!cas(value)) return null;
  const hasReason = Object.hasOwn(value, 'reason');
  if (hasReason && !note(value.reason, COMMENT_MODERATION_LIMITS.reasonCodePoints)) return null;
  return {
    expectedContentRevision: value.expectedContentRevision as number,
    expectedStateRevision: value.expectedStateRevision as number,
    ...(hasReason ? { reason: value.reason as string } : {}),
  };
}
function parseHoldCommand(value: unknown): { expectedContentRevision: number; expectedStateRevision: number; reason: string; dispositionRef?: string } | null {
  if (!exact(value, [...casKeys, 'reason']) && !exact(value, [...casKeys, 'reason', 'dispositionRef'])) return null;
  if (!cas(value) || !note(value.reason, COMMENT_MODERATION_LIMITS.reasonCodePoints)) return null;
  const hasRef = Object.hasOwn(value, 'dispositionRef');
  if (hasRef && !id(value.dispositionRef)) return null;
  return {
    expectedContentRevision: value.expectedContentRevision as number,
    expectedStateRevision: value.expectedStateRevision as number,
    reason: value.reason,
    ...(hasRef ? { dispositionRef: value.dispositionRef as string } : {}),
  };
}
export function parseHideCommentCommand(value: unknown): HideCommentCommand | null {
  return parseHoldCommand(value);
}
export function parseRestoreCommentCommand(value: unknown): RestoreCommentCommand | null {
  return parseHoldCommand(value);
}

function version(value: RecordValue): boolean {
  return value.contractVersion === COMMUNITY_CONTRACT_VERSION && value.schemaVersion === COMMENTS_MODERATION_SCHEMA_VERSION;
}
function receiptState(value: RecordValue): boolean {
  if (!integer(value.contentRevision) || !integer(value.stateRevision) || (value.stateRevision as number) < (value.contentRevision as number)) return false;
  if (value.status === 'published') {
    return integer(value.publicRevision) && (value.publicRevision as number) <= (value.contentRevision as number)
      && (value.publicationBasis === 'human_approved' || value.publicationBasis === 'post_moderation_policy');
  }
  return value.publicRevision === null && value.publicationBasis === null;
}
export function parseCommentModerationReceipt(value: unknown): CommentModerationReceipt | null {
  if (!exact(value, ['contractVersion', 'schemaVersion', 'operationId', 'action', 'actorId', 'postId', 'commentId',
    'threadRootId', 'status', 'reviewState', 'contentRevision', 'stateRevision', 'publicRevision', 'publicationBasis',
    'appliedAt', 'replayed']) || !version(value) || !id(value.operationId) || !action(value.action)
    || !id(value.actorId) || !id(value.postId) || !id(value.commentId)
    || !(value.threadRootId === null || (id(value.threadRootId) && value.threadRootId !== value.commentId))
    || !(value.status === 'unpublished' || value.status === 'published' || value.status === 'hidden' || value.status === 'deleted')
    || !(value.reviewState === 'pending_review' || value.reviewState === 'approved' || value.reviewState === 'rejected')
    || !receiptState(value) || !time(value.appliedAt) || typeof value.replayed !== 'boolean') return null;
  return {
    contractVersion: COMMUNITY_CONTRACT_VERSION,
    schemaVersion: COMMENTS_MODERATION_SCHEMA_VERSION,
    operationId: value.operationId,
    action: value.action,
    actorId: value.actorId,
    postId: value.postId,
    commentId: value.commentId,
    threadRootId: value.threadRootId,
    status: value.status,
    reviewState: value.reviewState,
    contentRevision: value.contentRevision as number,
    stateRevision: value.stateRevision as number,
    publicRevision: value.publicRevision as number | null,
    publicationBasis: value.publicationBasis as PublicationBasis | null,
    appliedAt: value.appliedAt,
    replayed: value.replayed,
  };
}

export function parseCommentModerationOperationLookup(value: unknown): CommentModerationOperationLookup | null {
  return exact(value, ['action', 'targetId']) && action(value.action) && id(value.targetId)
    ? { action: value.action, targetId: value.targetId } : null;
}
export function decodeCommentModerationOperationLookupParameters(input: Iterable<readonly [string, string]>): CommentModerationOperationLookup | null {
  const result: Record<string, string> = {};
  for (const [key, value] of input) {
    if (!['action', 'targetId'].includes(key) || Object.hasOwn(result, key) || typeof value !== 'string') return null;
    result[key] = value;
  }
  return parseCommentModerationOperationLookup(result);
}

// Existing decoders consume JSON. Check data descriptors before calling them on in-memory values.
function plainData(value: unknown, ancestors = new Set<object>(), depth = 0): boolean {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return true;
  if (typeof value === 'number') return Number.isFinite(value);
  if (typeof value !== 'object' || depth > 12 || ancestors.has(value)) return false;
  const array = Array.isArray(value);
  if (array ? Object.getPrototypeOf(value) !== Array.prototype || value.length > 20
    : ![Object.prototype, null].includes(Object.getPrototypeOf(value))) return false;
  const keys = Reflect.ownKeys(value);
  if (array ? keys.length !== value.length + 1 : keys.length > 32) return false;
  ancestors.add(value);
  for (const key of keys) {
    if (array && key === 'length') continue;
    if (typeof key !== 'string' || (array && !/^(0|[1-9][0-9]*)$/.test(key))) return false;
    const d = Object.getOwnPropertyDescriptor(value, key);
    if (!d || !Object.hasOwn(d, 'value') || !d.enumerable || !plainData(d.value, ancestors, depth + 1)) return false;
  }
  ancestors.delete(value);
  return true;
}
function clone<T>(value: T): T { return JSON.parse(JSON.stringify(value)) as T; }

export function parseCommentModerationOperationStatus(value: unknown, expected: CommentModerationExpectation): CommentModerationOperationStatus | null {
  const expectedKeys = expected && typeof expected === 'object' && Object.hasOwn(expected, 'operationId')
    ? ['action', 'targetId', 'command', 'operationId'] : ['action', 'targetId', 'command'];
  if (!exact(expected, expectedKeys) || !plainData(expected) || !action(expected.action)
    || !id(expected.targetId) || (Object.hasOwn(expected, 'operationId') && !id(expected.operationId))
    || !exact(value, ['operationId', 'action', 'state', 'receipt', 'updatedAt']) || !plainData(value)
    || !id(value.operationId) || value.action !== expected.action || value.state !== 'applied'
    || !time(value.updatedAt) || (expected.operationId !== undefined && value.operationId !== expected.operationId)) return null;
  const command = expected.action === 'comments:approve' ? parseApproveCommentCommand(expected.command)
    : expected.action === 'comments:reject' ? parseRejectCommentCommand(expected.command)
      : expected.action === 'comments:flag' ? parseFlagCommentCommand(expected.command)
        : expected.action === 'comments:hide' ? parseHideCommentCommand(expected.command) : parseRestoreCommentCommand(expected.command);
  const receipt = parseCommentModerationReceipt(value.receipt);
  if (!command || !receipt || receipt.action !== expected.action || receipt.commentId !== expected.targetId
    || receipt.operationId !== value.operationId || receipt.appliedAt > value.updatedAt
    || receipt.contentRevision !== command.expectedContentRevision
    || receipt.stateRevision !== command.expectedStateRevision + 1) return null;
  return clone(value) as unknown as CommentModerationOperationStatus;
}