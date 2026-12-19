import {
  ADMIN_COMMAND_LIMITS,
  COMMUNITY_CONTRACT_HEADER,
  COMMUNITY_CONTRACT_VERSION,
  COMMUNITY_IDENTIFIER_PATTERN,
} from './v2.ts';
import type { ContentStatus, PublicationBasis, ReviewState } from './v2.ts';
import type { CommentReviewState, CommentWriteStatus } from './comments-write-v2.ts';

export { COMMUNITY_CONTRACT_HEADER, COMMUNITY_CONTRACT_VERSION };
export const APPEALS_SCHEMA_VERSION = 'lwcc.appeals.v1' as const;

export const APPEAL_ENDPOINTS = Object.freeze({
  capabilities: '/api/community/appeals/capabilities',
  appealPost: '/api/community/posts/:postId/appeals',
  appealComment: '/api/community/comments/:commentId/appeals',
  mine: '/api/community/appeals/mine',
  ownDetail: '/api/community/appeals/:appealId',
  ownOperationByKey: '/api/community/appeals/operations/by-key',
  adminCapabilities: '/api/admin/appeals/capabilities',
  adminQueue: '/api/admin/appeals',
  adminDetail: '/api/admin/appeals/:appealId',
  adminTriage: '/api/admin/appeals/:appealId/triage',
  adminReview: '/api/admin/appeals/:appealId/review',
  adminResolve: '/api/admin/appeals/:appealId/resolve',
  adminOperationByKey: '/api/admin/appeals/operations/by-key',
});

export const APPEAL_REASONS = Object.freeze([
  'misapplied_policy',
  'context_misunderstood',
  'factual_error',
  'technical_issue',
  'other',
] as const);
export type AppealReason = typeof APPEAL_REASONS[number];

export const APPEAL_CASE_STATES = Object.freeze([
  'submitted',
  'under_review',
  'upheld',
  'dismissed',
] as const);
export type AppealCaseState = typeof APPEAL_CASE_STATES[number];

export const APPEAL_DECISION_KINDS = Object.freeze(['rejected', 'hidden'] as const);
export type AppealDecisionKind = typeof APPEAL_DECISION_KINDS[number];

export const APPEAL_ADMIN_ACTIONS = Object.freeze([
  'appeals:triage',
  'appeals:review',
  'appeals:resolve',
] as const);
export type AppealAdminAction = typeof APPEAL_ADMIN_ACTIONS[number];

export const APPEAL_LIMITS = Object.freeze({
  explanationCodePoints: 500,
  noteCodePoints: 500,
  reasonCodePoints: 500,
  deadlineMs: 1_209_600_000,
} as const);

export const APPEAL_PAGE_LIMITS = Object.freeze({
  default: 20,
  max: 50,
  cursorCharacters: 512,
} as const);

export interface AppealRatePolicy {
  revision: number;
  windowSeconds: 60;
  limits: { submit: number };
}

export const INITIAL_APPEAL_RATE_POLICY: Readonly<AppealRatePolicy> = Object.freeze({
  revision: 1,
  windowSeconds: 60,
  limits: Object.freeze({ submit: 5 }),
});

export type AppealTarget =
  | Readonly<{ kind: 'post'; postId: string }>
  | Readonly<{ kind: 'comment'; commentId: string }>;

export interface SubmitAppealCommand {
  reason: AppealReason;
  explanation: string;
  expectedRatePolicyRevision: number;
}

interface AppealVersion {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof APPEALS_SCHEMA_VERSION;
}

export interface AppealReceipt extends AppealVersion {
  operationId: string;
  appealId: string;
  appellantId: string;
  target: AppealTarget;
  decisionKind: AppealDecisionKind;
  decisionContentRevision: number;
  decisionStateRevision: number;
  reason: AppealReason;
  state: 'submitted';
  createdAt: string;
  deadlineAt: string;
  ratePolicyRevision: number;
  replayed: boolean;
}

export interface AppealCapabilities extends AppealVersion {
  actorId: string;
  authzRevision: number;
  expiresAt: number;
  ratePolicy: AppealRatePolicy;
}

export interface OwnAppealSummary extends AppealVersion {
  appealId: string;
  target: AppealTarget;
  postId: string;
  performanceId: string;
  decisionKind: AppealDecisionKind;
  decisionContentRevision: number;
  decisionStateRevision: number;
  reason: AppealReason;
  explanation: string;
  state: AppealCaseState;
  contentRevision: number;
  stateRevision: number;
  resolutionNote: string | null;
  createdAt: string;
  updatedAt: string;
  decidedAt: string | null;
  deadlineAt: string;
}

export type OwnAppealDetail = OwnAppealSummary;

export interface OwnAppealPage extends AppealVersion {
  snapshotAt: string;
  items: readonly OwnAppealSummary[];
  nextCursor: string | null;
  total: number;
}

export interface OwnAppealQueueQuery {
  state: AppealCaseState | null;
  cursor: string | null;
  limit: number;
}

export interface AppealDuplicateOpenError {
  code: 'duplicate_open';
  appealId: string;
  state: 'submitted' | 'under_review';
  requestId: string;
}

export interface AppealSubmissionOperationLookup {
  targetKind: 'post' | 'comment';
  targetId: string;
}

export interface AppealSubmissionOperationStatus extends AppealVersion {
  operationId: string;
  state: 'applied';
  receipt: AppealReceipt;
  updatedAt: string;
}

export interface AdminAppealCapabilities extends AppealVersion {
  actorId: string;
  authzRevision: number;
  expiresAt: number;
  capabilities: {
    triageAppeals: boolean;
    reviewRejectedAppeals: boolean;
    resolveHiddenAppeals: boolean;
    restorePosts: boolean;
    restoreComments: boolean;
  };
}

export interface AdminAppealDetail extends AppealVersion {
  appealId: string;
  target: AppealTarget;
  postId: string;
  performanceId: string;
  authorId: string;
  decisionKind: AppealDecisionKind;
  decisionContentRevision: number;
  decisionStateRevision: number;
  reason: AppealReason;
  explanation: string;
  state: AppealCaseState;
  contentRevision: number;
  stateRevision: number;
  targetCurrentStatus: ContentStatus | CommentWriteStatus;
  targetCurrentReviewState: ReviewState | CommentReviewState;
  targetContentRevision: number;
  targetStateRevision: number;
  currentPerformancePolicyRevision: number;
  currentGlobalModerationRevision: number;
  targetBodySnapshot: string | null;
  targetAuthorFeedback: string | null;
  resolutionNote: string | null;
  dispositionRef: string | null;
  createdAt: string;
  updatedAt: string;
  decidedAt: string | null;
  deadlineAt: string;
}

export interface AdminAppealPage extends AppealVersion {
  snapshotAt: string;
  items: readonly AdminAppealDetail[];
  nextCursor: string | null;
  total: number;
}

export interface AdminAppealQueueQuery {
  state: AppealCaseState | null;
  decisionKind: AppealDecisionKind | null;
  targetKind: 'post' | 'comment' | null;
  cursor: string | null;
  limit: number;
}

export interface TriageAppealCommand {
  expectedContentRevision: number;
  expectedStateRevision: number;
  note?: string;
}

export type ReviewAppealCommand =
  | {
    decision: 'dismiss';
    expectedContentRevision: number;
    expectedStateRevision: number;
    reason: string;
  }
  | {
    decision: 'uphold';
    expectedContentRevision: number;
    expectedStateRevision: number;
    targetExpectedContentRevision: number;
    targetExpectedStateRevision: number;
    expectedPolicyRevision: number;
    expectedGlobalModerationRevision: number;
    reason: string;
  };

export type ResolveHiddenAppealCommand =
  | {
    decision: 'dismiss';
    expectedContentRevision: number;
    expectedStateRevision: number;
    reason: string;
  }
  | {
    decision: 'uphold';
    expectedContentRevision: number;
    expectedStateRevision: number;
    targetExpectedContentRevision: number;
    targetExpectedStateRevision: number;
    reason: string;
  };

export interface AppealActionReceipt extends AppealVersion {
  operationId: string;
  action: AppealAdminAction;
  appealId: string;
  actorId: string;
  target: AppealTarget;
  decisionKind: AppealDecisionKind;
  decision: 'start_review' | 'uphold' | 'dismiss';
  state: AppealCaseState;
  contentRevision: number;
  stateRevision: number;
  targetStatus: ContentStatus | CommentWriteStatus;
  targetReviewState: ReviewState | CommentReviewState;
  targetContentRevision: number;
  targetStateRevision: number;
  targetPublicRevision: number | null;
  targetPublicationBasis: PublicationBasis | null;
  appliedAt: string;
  replayed: boolean;
}

export interface AppealAdminOperationLookup {
  action: AppealAdminAction;
  targetId: string;
}

export type AppealAdminExpectation = { targetId: string; operationId?: string } & (
  | { action: 'appeals:triage'; command: TriageAppealCommand }
  | { action: 'appeals:review'; command: ReviewAppealCommand }
  | { action: 'appeals:resolve'; command: ResolveHiddenAppealCommand }
);

export interface AppealAdminOperationStatus extends AppealVersion {
  operationId: string;
  action: AppealAdminAction;
  state: 'applied';
  receipt: AppealActionReceipt;
  updatedAt: string;
}

// ---- exact parsers (no silent coercion/default/strip) ----
type RecordValue = Record<string, unknown>;

function exact(value: unknown, keys: readonly string[]): value is RecordValue {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && [Object.prototype, null].includes(Object.getPrototypeOf(value))
    && Reflect.ownKeys(value).length === keys.length && keys.every(key => {
      const d = Object.getOwnPropertyDescriptor(value, key);
      return d !== undefined && Object.hasOwn(d, 'value') && d.enumerable;
    });
}

function plainData(value: unknown, ancestors = new Set<object>(), depth = 0): boolean {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return true;
  if (typeof value === 'number') return Number.isFinite(value);
  if (typeof value !== 'object' || depth > 12 || ancestors.has(value)) return false;
  const array = Array.isArray(value);
  if (array ? Object.getPrototypeOf(value) !== Array.prototype || value.length > APPEAL_PAGE_LIMITS.max
    : ![Object.prototype, null].includes(Object.getPrototypeOf(value))) return false;
  const keys = Reflect.ownKeys(value);
  if (array ? keys.length !== value.length + 1 : keys.length > 48) return false;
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

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function id(value: unknown): value is string {
  return typeof value === 'string' && COMMUNITY_IDENTIFIER_PATTERN.test(value);
}

function integer(value: unknown, minimum = 1, maximum = Number.MAX_SAFE_INTEGER): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= minimum && value <= maximum;
}

function oneOf<T extends string>(value: unknown, values: readonly T[]): value is T {
  return typeof value === 'string' && values.includes(value as T);
}

function text(value: unknown, limit: number, required = true): value is string {
  if (typeof value !== 'string') return false;
  if (value !== value.normalize('NFC')) return false;
  if (/[\uD800-\uDFFF]/u.test(value)) return false;
  if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(value)) return false;
  const codePoints = [...value].length;
  if (codePoints > limit) return false;
  return required ? codePoints >= 1 && value.trim().length > 0 : true;
}

function time(value: unknown): value is string {
  return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)
    && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;
}

function cursor(value: unknown): value is string {
  return typeof value === 'string' && value.length >= 1
    && value.length <= APPEAL_PAGE_LIMITS.cursorCharacters
    && /^[A-Za-z0-9_.-]+$/.test(value);
}

function version(value: RecordValue): boolean {
  return value.contractVersion === COMMUNITY_CONTRACT_VERSION && value.schemaVersion === APPEALS_SCHEMA_VERSION;
}

function cas(value: RecordValue, contentKey = 'expectedContentRevision', stateKey = 'expectedStateRevision'): boolean {
  return integer(value[contentKey])
    && integer(value[stateKey], 1, Number.MAX_SAFE_INTEGER - 1)
    && (value[stateKey] as number) >= (value[contentKey] as number);
}

function ratePolicy(value: unknown): value is AppealRatePolicy {
  return exact(value, ['revision', 'windowSeconds', 'limits'])
    && integer(value.revision)
    && value.windowSeconds === 60
    && exact(value.limits, ['submit'])
    && integer(value.limits.submit);
}

function targetStatus(value: unknown): value is ContentStatus | CommentWriteStatus {
  return oneOf(value, ['draft', 'pending_review', 'rejected', 'published', 'hidden', 'deleted', 'unpublished']);
}

function targetReviewState(value: unknown): value is ReviewState | CommentReviewState {
  return oneOf(value, ['not_submitted', 'pending_review', 'approved', 'rejected']);
}

export function parseAppealTarget(value: unknown): AppealTarget | null {
  if (exact(value, ['kind', 'postId']) && value.kind === 'post' && id(value.postId)) {
    return { kind: 'post', postId: value.postId };
  }
  if (exact(value, ['kind', 'commentId']) && value.kind === 'comment' && id(value.commentId)) {
    return { kind: 'comment', commentId: value.commentId };
  }
  return null;
}

export function parseSubmitAppealCommand(value: unknown): SubmitAppealCommand | null {
  if (!exact(value, ['reason', 'explanation', 'expectedRatePolicyRevision']) || !plainData(value)) return null;
  if (!oneOf(value.reason, APPEAL_REASONS)) return null;
  if (!text(value.explanation, APPEAL_LIMITS.explanationCodePoints)) return null;
  if (!integer(value.expectedRatePolicyRevision)) return null;
  return {
    reason: value.reason,
    explanation: value.explanation,
    expectedRatePolicyRevision: value.expectedRatePolicyRevision,
  };
}

export function parseAppealDuplicateOpenError(value: unknown): AppealDuplicateOpenError | null {
  if (!exact(value, ['code', 'appealId', 'state', 'requestId']) || !plainData(value)) return null;
  if (value.code !== 'duplicate_open') return null;
  if (!id(value.appealId) || !id(value.requestId)) return null;
  if (value.state !== 'submitted' && value.state !== 'under_review') return null;
  return {
    code: 'duplicate_open',
    appealId: value.appealId,
    state: value.state,
    requestId: value.requestId,
  };
}

export function parseAppealSubmissionOperationLookup(value: unknown): AppealSubmissionOperationLookup | null {
  if (!exact(value, ['targetKind', 'targetId'])) return null;
  if ((value.targetKind !== 'post' && value.targetKind !== 'comment') || !id(value.targetId)) return null;
  return { targetKind: value.targetKind, targetId: value.targetId };
}

export function decodeAppealSubmissionOperationLookupParameters(
  input: Iterable<readonly [string, string]>,
): AppealSubmissionOperationLookup | null {
  const result: Record<string, string> = {};
  for (const [key, value] of input) {
    if (!['targetKind', 'targetId'].includes(key) || Object.hasOwn(result, key) || typeof value !== 'string') return null;
    result[key] = value;
  }
  return parseAppealSubmissionOperationLookup(result);
}

export function parseAppealReceipt(value: unknown): AppealReceipt | null {
  if (!exact(value, [
    'contractVersion', 'schemaVersion', 'operationId', 'appealId', 'appellantId', 'target',
    'decisionKind', 'decisionContentRevision', 'decisionStateRevision', 'reason', 'state',
    'createdAt', 'deadlineAt', 'ratePolicyRevision', 'replayed',
  ]) || !plainData(value) || !version(value)) return null;
  const target = parseAppealTarget(value.target);
  if (!target || !id(value.operationId) || !id(value.appealId) || !id(value.appellantId)
    || !oneOf(value.decisionKind, APPEAL_DECISION_KINDS)
    || !integer(value.decisionContentRevision)
    || !integer(value.decisionStateRevision)
    || (value.decisionStateRevision as number) < (value.decisionContentRevision as number)
    || !oneOf(value.reason, APPEAL_REASONS)
    || value.state !== 'submitted'
    || !time(value.createdAt) || !time(value.deadlineAt) || value.createdAt > value.deadlineAt
    || !integer(value.ratePolicyRevision)
    || typeof value.replayed !== 'boolean') return null;
  return clone(value) as unknown as AppealReceipt;
}

export function parseAppealCapabilities(value: unknown): AppealCapabilities | null {
  if (!exact(value, ['contractVersion', 'schemaVersion', 'actorId', 'authzRevision', 'expiresAt', 'ratePolicy'])
    || !plainData(value) || !version(value)
    || !id(value.actorId) || !integer(value.authzRevision) || !integer(value.expiresAt, 0)
    || !ratePolicy(value.ratePolicy)) return null;
  return clone(value) as unknown as AppealCapabilities;
}

function validOwnAppeal(value: unknown): value is OwnAppealSummary {
  if (!exact(value, [
    'contractVersion', 'schemaVersion', 'appealId', 'target', 'postId', 'performanceId',
    'decisionKind', 'decisionContentRevision', 'decisionStateRevision', 'reason', 'explanation',
    'state', 'contentRevision', 'stateRevision', 'resolutionNote',
    'createdAt', 'updatedAt', 'decidedAt', 'deadlineAt',
  ]) || !version(value)) return false;
  const target = parseAppealTarget(value.target);
  if (!target || !id(value.appealId) || !id(value.postId) || !id(value.performanceId)) return false;
  if (target.kind === 'post' && target.postId !== value.postId) return false;
  if (!oneOf(value.decisionKind, APPEAL_DECISION_KINDS)
    || !integer(value.decisionContentRevision)
    || !integer(value.decisionStateRevision)
    || (value.decisionStateRevision as number) < (value.decisionContentRevision as number)
    || !oneOf(value.reason, APPEAL_REASONS)
    || !text(value.explanation, APPEAL_LIMITS.explanationCodePoints)
    || !oneOf(value.state, APPEAL_CASE_STATES)
    || !cas(value, 'contentRevision', 'stateRevision')
    || !(value.resolutionNote === null || text(value.resolutionNote, APPEAL_LIMITS.reasonCodePoints))
    || !time(value.createdAt) || !time(value.updatedAt) || !time(value.deadlineAt)
    || value.createdAt > value.updatedAt || value.createdAt > value.deadlineAt) return false;
  const terminal = value.state === 'upheld' || value.state === 'dismissed';
  if (terminal) {
    if (!time(value.decidedAt) || value.decidedAt < value.createdAt || value.decidedAt > value.updatedAt) return false;
  } else if (value.decidedAt !== null) {
    return false;
  }
  return true;
}

export function parseOwnAppealSummary(value: unknown): OwnAppealSummary | null {
  return plainData(value) && validOwnAppeal(value) ? clone(value) : null;
}

export function parseOwnAppealDetail(value: unknown): OwnAppealDetail | null {
  return parseOwnAppealSummary(value);
}

export function parseOwnAppealQueueQuery(value: unknown): OwnAppealQueueQuery | null {
  if (!exact(value, ['state', 'cursor', 'limit']) || !plainData(value)) return null;
  if (!(value.state === null || oneOf(value.state, APPEAL_CASE_STATES))) return null;
  if (!(value.cursor === null || cursor(value.cursor))) return null;
  if (!integer(value.limit, 1, APPEAL_PAGE_LIMITS.max)) return null;
  return clone(value) as unknown as OwnAppealQueueQuery;
}

export function parseOwnAppealPage(value: unknown, limit = APPEAL_PAGE_LIMITS.default): OwnAppealPage | null {
  if (!integer(limit, 1, APPEAL_PAGE_LIMITS.max)
    || !exact(value, ['contractVersion', 'schemaVersion', 'snapshotAt', 'items', 'nextCursor', 'total'])
    || !plainData(value) || !version(value)
    || !time(value.snapshotAt) || !integer(value.total, 0)
    || !(value.nextCursor === null || cursor(value.nextCursor))
    || !Array.isArray(value.items) || value.items.length > limit || value.items.length > (value.total as number)) return null;
  const seen = new Set<string>();
  for (const candidate of value.items) {
    if (!validOwnAppeal(candidate) || seen.has(candidate.appealId) || candidate.updatedAt > value.snapshotAt) return null;
    seen.add(candidate.appealId);
  }
  return clone(value) as unknown as OwnAppealPage;
}

export function parseAdminAppealCapabilities(value: unknown): AdminAppealCapabilities | null {
  if (!exact(value, ['contractVersion', 'schemaVersion', 'actorId', 'authzRevision', 'expiresAt', 'capabilities'])
    || !plainData(value) || !version(value)
    || !id(value.actorId) || !integer(value.authzRevision) || !integer(value.expiresAt, 0)) return null;
  const caps = value.capabilities;
  if (!exact(caps, ['triageAppeals', 'reviewRejectedAppeals', 'resolveHiddenAppeals', 'restorePosts', 'restoreComments'])) return null;
  if (typeof caps.triageAppeals !== 'boolean' || typeof caps.reviewRejectedAppeals !== 'boolean'
    || typeof caps.resolveHiddenAppeals !== 'boolean' || typeof caps.restorePosts !== 'boolean'
    || typeof caps.restoreComments !== 'boolean') return null;
  return clone(value) as unknown as AdminAppealCapabilities;
}

function validAdminAppealDetail(value: unknown): value is AdminAppealDetail {
  if (!exact(value, [
    'contractVersion', 'schemaVersion', 'appealId', 'target', 'postId', 'performanceId', 'authorId',
    'decisionKind', 'decisionContentRevision', 'decisionStateRevision', 'reason', 'explanation',
    'state', 'contentRevision', 'stateRevision',
    'targetCurrentStatus', 'targetCurrentReviewState', 'targetContentRevision', 'targetStateRevision',
    'currentPerformancePolicyRevision', 'currentGlobalModerationRevision',
    'targetBodySnapshot', 'targetAuthorFeedback', 'resolutionNote', 'dispositionRef',
    'createdAt', 'updatedAt', 'decidedAt', 'deadlineAt',
  ]) || !version(value)) return false;
  const target = parseAppealTarget(value.target);
  if (!target || !id(value.appealId) || !id(value.postId) || !id(value.performanceId) || !id(value.authorId)) return false;
  if (target.kind === 'post' && target.postId !== value.postId) return false;
  if (!oneOf(value.decisionKind, APPEAL_DECISION_KINDS)
    || !integer(value.decisionContentRevision)
    || !integer(value.decisionStateRevision)
    || (value.decisionStateRevision as number) < (value.decisionContentRevision as number)
    || !oneOf(value.reason, APPEAL_REASONS)
    || !text(value.explanation, APPEAL_LIMITS.explanationCodePoints)
    || !oneOf(value.state, APPEAL_CASE_STATES)
    || !cas(value, 'contentRevision', 'stateRevision')
    || !targetStatus(value.targetCurrentStatus)
    || !targetReviewState(value.targetCurrentReviewState)
    || !integer(value.targetContentRevision)
    || !integer(value.targetStateRevision)
    || (value.targetStateRevision as number) < (value.targetContentRevision as number)
    || !integer(value.currentPerformancePolicyRevision)
    || !integer(value.currentGlobalModerationRevision)
    || !(value.targetBodySnapshot === null || text(value.targetBodySnapshot, 5000, false))
    || !(value.targetAuthorFeedback === null || text(value.targetAuthorFeedback, ADMIN_COMMAND_LIMITS.authorFeedbackCharacters))
    || !(value.resolutionNote === null || text(value.resolutionNote, APPEAL_LIMITS.reasonCodePoints))
    || !(value.dispositionRef === null || id(value.dispositionRef))
    || !time(value.createdAt) || !time(value.updatedAt) || !time(value.deadlineAt)
    || value.createdAt > value.updatedAt || value.createdAt > value.deadlineAt) return false;
  const terminal = value.state === 'upheld' || value.state === 'dismissed';
  if (terminal) {
    if (!time(value.decidedAt) || value.decidedAt < value.createdAt || value.decidedAt > value.updatedAt) return false;
  } else if (value.decidedAt !== null) {
    return false;
  }
  return true;
}

export function parseAdminAppealDetail(value: unknown): AdminAppealDetail | null {
  return plainData(value) && validAdminAppealDetail(value) ? clone(value) : null;
}

export function parseAdminAppealQueueQuery(value: unknown): AdminAppealQueueQuery | null {
  if (!exact(value, ['state', 'decisionKind', 'targetKind', 'cursor', 'limit']) || !plainData(value)) return null;
  if (!(value.state === null || oneOf(value.state, APPEAL_CASE_STATES))) return null;
  if (!(value.decisionKind === null || oneOf(value.decisionKind, APPEAL_DECISION_KINDS))) return null;
  if (!(value.targetKind === null || value.targetKind === 'post' || value.targetKind === 'comment')) return null;
  if (!(value.cursor === null || cursor(value.cursor))) return null;
  if (!integer(value.limit, 1, APPEAL_PAGE_LIMITS.max)) return null;
  return clone(value) as unknown as AdminAppealQueueQuery;
}

export function parseAdminAppealPage(value: unknown, limit = APPEAL_PAGE_LIMITS.default): AdminAppealPage | null {
  if (!integer(limit, 1, APPEAL_PAGE_LIMITS.max)
    || !exact(value, ['contractVersion', 'schemaVersion', 'snapshotAt', 'items', 'nextCursor', 'total'])
    || !plainData(value) || !version(value)
    || !time(value.snapshotAt) || !integer(value.total, 0)
    || !(value.nextCursor === null || cursor(value.nextCursor))
    || !Array.isArray(value.items) || value.items.length > limit || value.items.length > (value.total as number)) return null;
  const seen = new Set<string>();
  for (const candidate of value.items) {
    if (!validAdminAppealDetail(candidate) || seen.has(candidate.appealId) || candidate.updatedAt > value.snapshotAt) return null;
    seen.add(candidate.appealId);
  }
  return clone(value) as unknown as AdminAppealPage;
}

const casKeys = ['expectedContentRevision', 'expectedStateRevision'] as const;

export function parseTriageAppealCommand(value: unknown): TriageAppealCommand | null {
  if (!plainData(value)) return null;
  const hasNote = value !== null && typeof value === 'object' && Object.hasOwn(value, 'note');
  if (!exact(value, hasNote ? [...casKeys, 'note'] : casKeys) || !cas(value)) return null;
  if (hasNote && !text(value.note, APPEAL_LIMITS.noteCodePoints)) return null;
  return {
    expectedContentRevision: value.expectedContentRevision as number,
    expectedStateRevision: value.expectedStateRevision as number,
    ...(hasNote ? { note: value.note as string } : {}),
  };
}

export function parseReviewAppealCommand(value: unknown): ReviewAppealCommand | null {
  if (!plainData(value) || value === null || typeof value !== 'object') return null;
  const decision = (value as RecordValue).decision;
  if (decision === 'dismiss') {
    if (!exact(value, ['decision', ...casKeys, 'reason']) || !cas(value)
      || !text(value.reason, APPEAL_LIMITS.reasonCodePoints)) return null;
    return clone(value) as unknown as ReviewAppealCommand;
  }
  if (decision === 'uphold') {
    if (!exact(value, [
      'decision', ...casKeys,
      'targetExpectedContentRevision', 'targetExpectedStateRevision',
      'expectedPolicyRevision', 'expectedGlobalModerationRevision', 'reason',
    ]) || !cas(value)
      || !cas(value, 'targetExpectedContentRevision', 'targetExpectedStateRevision')
      || !integer(value.expectedPolicyRevision)
      || !integer(value.expectedGlobalModerationRevision)
      || !text(value.reason, APPEAL_LIMITS.reasonCodePoints)) return null;
    return clone(value) as unknown as ReviewAppealCommand;
  }
  return null;
}

export function parseResolveHiddenAppealCommand(value: unknown): ResolveHiddenAppealCommand | null {
  if (!plainData(value) || value === null || typeof value !== 'object') return null;
  const decision = (value as RecordValue).decision;
  if (decision === 'dismiss') {
    if (!exact(value, ['decision', ...casKeys, 'reason']) || !cas(value)
      || !text(value.reason, APPEAL_LIMITS.reasonCodePoints)) return null;
    return clone(value) as unknown as ResolveHiddenAppealCommand;
  }
  if (decision === 'uphold') {
    if (!exact(value, [
      'decision', ...casKeys,
      'targetExpectedContentRevision', 'targetExpectedStateRevision', 'reason',
    ]) || !cas(value)
      || !cas(value, 'targetExpectedContentRevision', 'targetExpectedStateRevision')
      || !text(value.reason, APPEAL_LIMITS.reasonCodePoints)) return null;
    return clone(value) as unknown as ResolveHiddenAppealCommand;
  }
  return null;
}

export function parseAppealActionReceipt(value: unknown): AppealActionReceipt | null {
  if (!exact(value, [
    'contractVersion', 'schemaVersion', 'operationId', 'action', 'appealId', 'actorId',
    'target', 'decisionKind', 'decision', 'state', 'contentRevision', 'stateRevision',
    'targetStatus', 'targetReviewState', 'targetContentRevision', 'targetStateRevision',
    'targetPublicRevision', 'targetPublicationBasis', 'appliedAt', 'replayed',
  ]) || !plainData(value) || !version(value)) return null;
  const target = parseAppealTarget(value.target);
  if (!target || !id(value.operationId) || !oneOf(value.action, APPEAL_ADMIN_ACTIONS)
    || !id(value.appealId) || !id(value.actorId)
    || !oneOf(value.decisionKind, APPEAL_DECISION_KINDS)
    || !integer(value.contentRevision) || !integer(value.stateRevision)
    || (value.stateRevision as number) < (value.contentRevision as number)
    || !targetStatus(value.targetStatus) || !targetReviewState(value.targetReviewState)
    || !integer(value.targetContentRevision) || !integer(value.targetStateRevision)
    || (value.targetStateRevision as number) < (value.targetContentRevision as number)
    || !time(value.appliedAt) || typeof value.replayed !== 'boolean') return null;

  if (value.action === 'appeals:triage') {
    if (value.decision !== 'start_review' || value.state !== 'under_review') return null;
  } else if (value.action === 'appeals:review') {
    if (value.decisionKind !== 'rejected'
      || (value.decision !== 'uphold' && value.decision !== 'dismiss')
      || value.state !== (value.decision === 'uphold' ? 'upheld' : 'dismissed')) return null;
  } else if (value.action === 'appeals:resolve') {
    if (value.decisionKind !== 'hidden'
      || (value.decision !== 'uphold' && value.decision !== 'dismiss')
      || value.state !== (value.decision === 'uphold' ? 'upheld' : 'dismissed')) return null;
  }

  if (value.decision === 'uphold' && value.targetStatus !== 'published') return null;
  if (value.action === 'appeals:review' && value.decision === 'uphold' && value.targetReviewState !== 'approved') return null;

  if (value.targetStatus === 'published') {
    if (!integer(value.targetPublicRevision)
      || (value.targetPublicRevision as number) > (value.targetContentRevision as number)
      || (value.targetPublicationBasis !== 'human_approved' && value.targetPublicationBasis !== 'post_moderation_policy')) {
      return null;
    }
  } else if (value.targetPublicRevision !== null || value.targetPublicationBasis !== null) {
    return null;
  }

  return clone(value) as unknown as AppealActionReceipt;
}

export function parseAppealSubmissionOperationStatus(
  value: unknown,
  expected: { target: AppealTarget; operationId?: string },
): AppealSubmissionOperationStatus | null {
  const expectedKeys = expected && typeof expected === 'object' && Object.hasOwn(expected, 'operationId')
    ? ['target', 'operationId'] : ['target'];
  if (!exact(expected, expectedKeys) || !plainData(expected)) return null;
  const expectedTarget = parseAppealTarget(expected.target);
  if (!expectedTarget || (Object.hasOwn(expected, 'operationId') && !id(expected.operationId))) return null;
  if (!exact(value, ['contractVersion', 'schemaVersion', 'operationId', 'state', 'receipt', 'updatedAt'])
    || !plainData(value) || !version(value) || !id(value.operationId) || value.state !== 'applied'
    || !time(value.updatedAt) || (expected.operationId !== undefined && value.operationId !== expected.operationId)) return null;
  const receipt = parseAppealReceipt(value.receipt);
  if (!receipt || receipt.operationId !== value.operationId || receipt.createdAt > value.updatedAt) return null;
  if (receipt.target.kind !== expectedTarget.kind) return null;
  if (expectedTarget.kind === 'post' && (receipt.target as { kind: 'post'; postId: string }).postId !== expectedTarget.postId) return null;
  if (expectedTarget.kind === 'comment' && (receipt.target as { kind: 'comment'; commentId: string }).commentId !== expectedTarget.commentId) return null;
  return clone(value) as unknown as AppealSubmissionOperationStatus;
}

export function parseAppealAdminOperationLookup(value: unknown): AppealAdminOperationLookup | null {
  return exact(value, ['action', 'targetId']) && oneOf(value.action, APPEAL_ADMIN_ACTIONS) && id(value.targetId)
    ? { action: value.action, targetId: value.targetId }
    : null;
}

export function decodeAppealAdminOperationLookupParameters(
  input: Iterable<readonly [string, string]>,
): AppealAdminOperationLookup | null {
  const result: Record<string, string> = {};
  for (const [key, value] of input) {
    if (!['action', 'targetId'].includes(key) || Object.hasOwn(result, key) || typeof value !== 'string') return null;
    result[key] = value;
  }
  return parseAppealAdminOperationLookup(result);
}

export function parseAppealAdminOperationStatus(
  value: unknown,
  expected: AppealAdminExpectation,
): AppealAdminOperationStatus | null {
  const expectedKeys = expected && typeof expected === 'object' && Object.hasOwn(expected, 'operationId')
    ? ['action', 'targetId', 'command', 'operationId'] : ['action', 'targetId', 'command'];
  if (!exact(expected, expectedKeys) || !plainData(expected) || !oneOf(expected.action, APPEAL_ADMIN_ACTIONS)
    || !id(expected.targetId) || (Object.hasOwn(expected, 'operationId') && !id(expected.operationId))
    || !exact(value, ['contractVersion', 'schemaVersion', 'operationId', 'action', 'state', 'receipt', 'updatedAt'])
    || !plainData(value) || !version(value)
    || !id(value.operationId) || value.action !== expected.action || value.state !== 'applied'
    || !time(value.updatedAt) || (expected.operationId !== undefined && value.operationId !== expected.operationId)) return null;

  const command = expected.action === 'appeals:triage' ? parseTriageAppealCommand(expected.command)
    : expected.action === 'appeals:review' ? parseReviewAppealCommand(expected.command)
      : parseResolveHiddenAppealCommand(expected.command);
  const receipt = parseAppealActionReceipt(value.receipt);
  if (!command || !receipt || receipt.action !== expected.action || receipt.appealId !== expected.targetId
    || receipt.operationId !== value.operationId || receipt.appliedAt > value.updatedAt
    || receipt.contentRevision !== command.expectedContentRevision
    || receipt.stateRevision !== command.expectedStateRevision + 1) return null;

  if (expected.action === 'appeals:review' || expected.action === 'appeals:resolve') {
    const revCmd = command as ReviewAppealCommand | ResolveHiddenAppealCommand;
    if (receipt.decision !== revCmd.decision) return null;
    if (revCmd.decision === 'uphold') {
      if (receipt.targetContentRevision !== revCmd.targetExpectedContentRevision
        || receipt.targetStateRevision !== revCmd.targetExpectedStateRevision + 1
        || receipt.targetStatus !== 'published') return null;
    }
  }

  return clone(value) as unknown as AppealAdminOperationStatus;
}
