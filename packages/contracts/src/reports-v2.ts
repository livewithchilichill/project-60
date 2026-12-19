import { COMMUNITY_CONTRACT_HEADER, COMMUNITY_CONTRACT_VERSION, COMMUNITY_IDENTIFIER_PATTERN } from './v2.ts';

export { COMMUNITY_CONTRACT_HEADER, COMMUNITY_CONTRACT_VERSION };
export const REPORTS_SCHEMA_VERSION = 'lwcc.reports.v1' as const;

export const REPORT_ENDPOINTS = Object.freeze({
  reportPost: '/api/community/posts/:postId/reports',
  reportComment: '/api/community/comments/:commentId/reports',
  adminQueue: '/api/admin/reports',
  adminDetail: '/api/admin/reports/:reportId',
  adminTriage: '/api/admin/reports/:reportId/triage',
  adminOperationByKey: '/api/admin/reports/operations/by-key',
});

// D2: limited reason categories; `other` requires an evidence note.
export const REPORT_REASONS = Object.freeze([
  'spam', 'harassment', 'hate', 'violence', 'sexual', 'misinformation', 'other',
] as const);
export type ReportReason = typeof REPORT_REASONS[number];

export const REPORT_EVIDENCE_LIMITS = Object.freeze({ noteCodePoints: 500 } as const);
export const REPORT_PAGE_LIMITS = Object.freeze({ default: 20, max: 50 } as const);

// D1: only currently legal public-visible targets are reportable; hidden/deleted
// targets are rejected without leaking existence. Comment context is resolved
// server-side; the client never supplies postId/performanceId/threadRootId.
export type ReportTarget =
  | Readonly<{ kind: 'post'; postId: string }>
  | Readonly<{ kind: 'comment'; commentId: string }>;

export interface ReportEvidence { note: string }

export interface SubmitReportCommand {
  reason: ReportReason;
  evidence?: ReportEvidence;
  expectedRatePolicyRevision: number;
}

// D5: account-wide fixed UTC minute window; only successful new receptions
// consume it. Independent versioned policy; does not consume motion quota.
export interface ReportRatePolicy {
  revision: number;
  windowSeconds: 60;
  limits: { submit: number };
}
export const INITIAL_REPORT_RATE_POLICY: Readonly<ReportRatePolicy> = Object.freeze({
  revision: 1, windowSeconds: 60, limits: Object.freeze({ submit: 5 }),
});

// D7: triage state machine; resolved/dismissed are terminal (dual CAS + audit).
export const REPORT_CASE_STATES = Object.freeze(['received', 'triaging', 'resolved', 'dismissed'] as const);
export type ReportCaseState = typeof REPORT_CASE_STATES[number];

interface ReportVersion {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof REPORTS_SCHEMA_VERSION;
}

// Minimal reception receipt: confirms intake only, never claims takedown, and
// never exposes target body/author/sensitive evidence/disposition.
export interface ReportReceipt extends ReportVersion {
  operationId: string;
  reporterId: string;
  target: ReportTarget;
  reason: ReportReason;
  state: 'received';
  createdAt: string;
  ratePolicyRevision: number;
  replayed: boolean;
}

export interface ReportCapabilities extends ReportVersion {
  actorId: string;
  authzRevision: number;
  expiresAt: number;
  ratePolicy: ReportRatePolicy;
}

// Admin restricted detail: sensitive evidence is redacted; hidden target body is
// minimized by capability. Reviewers never see password hashes/OAuth tokens.
export interface ReportCaseDetail extends ReportVersion {
  reportId: string;
  target: ReportTarget;
  reporterId: string;
  reason: ReportReason;
  evidence: ReportEvidence | null;
  state: ReportCaseState;
  contentRevision: number;
  stateRevision: number;
  createdAt: string;
  updatedAt: string;
  dispositionRef: string | null;
}

export interface ReportCasePage extends ReportVersion {
  snapshotAt: string;
  items: readonly ReportCaseDetail[];
  nextCursor: string | null;
  total: number;
}

export interface ReportQueueQuery {
  state: ReportCaseState | null;
  cursor: string | null;
  limit: number;
}

export const REPORT_TRIAGE_ACTIONS = Object.freeze(['start_triage', 'resolve', 'dismiss'] as const);
export type ReportTriageAction = typeof REPORT_TRIAGE_ACTIONS[number];

export interface TriageReportCommand {
  action: ReportTriageAction;
  expectedContentRevision: number;
  expectedStateRevision: number;
  note?: string;
}

export interface ReportTriageReceipt extends ReportVersion {
  operationId: string;
  reportId: string;
  actorId: string;
  action: ReportTriageAction;
  state: ReportCaseState;
  contentRevision: number;
  stateRevision: number;
  updatedAt: string;
  replayed: boolean;
}

// D4 duplicate_open: a distinct reports-domain 409 body carrying the minimal
// reference to the existing open case (no target body/author/sensitive evidence).
// Kept separate from the shared ApiError union so other domains are unaffected.
export interface ReportDuplicateOpenError {
  code: 'duplicate_open';
  reportId: string;
  state: ReportCaseState;
  requestId: string;
}
export function parseReportDuplicateOpenError(value: unknown): ReportDuplicateOpenError | null {
  if (!exact(value, ['code', 'reportId', 'state', 'requestId'])) return null;
  if (value.code !== 'duplicate_open') return null;
  if (!id(value.reportId) || !id(value.requestId)) return null;
  if (value.state !== 'received' && value.state !== 'triaging') return null;
  return { code: 'duplicate_open', reportId: value.reportId, state: value.state, requestId: value.requestId };
}

// By-key triage operation recovery (mirrors moderation-operation-v2 shape).
// The idempotency key stays in its header; targetId is the reportId.
export interface ReportOperationLookup {
  action: 'reports:triage';
  targetId: string;
}
export interface ReportOperationStatus {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof REPORTS_SCHEMA_VERSION;
  operationId: string;
  action: 'reports:triage';
  state: 'applied';
  receipt: ReportTriageReceipt;
  updatedAt: string;
}
export function parseReportOperationLookup(value: unknown): ReportOperationLookup | null {
  if (!exact(value, ['action', 'targetId'])) return null;
  if (value.action !== 'reports:triage' || !id(value.targetId)) return null;
  return { action: 'reports:triage', targetId: value.targetId };
}

// ---- exact parsers (no silent coercion/default/strip; mirrors comments-write-v2) ----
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
function reason(value: unknown): value is ReportReason {
  return typeof value === 'string' && (REPORT_REASONS as readonly string[]).includes(value);
}
function note(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  const codePoints = [...value].length;
  // Align with the D1 evidence_note CHECK (1..500, no NUL): an empty or
  // NUL-bearing note is invalid input (400), never a database failure (503).
  return codePoints >= 1 && codePoints <= REPORT_EVIDENCE_LIMITS.noteCodePoints
    && !value.includes('\u0000')
    && value === value.normalize('NFC');
}
function evidence(value: unknown): value is ReportEvidence {
  return exact(value, ['note']) && note(value.note);
}
export function parseSubmitReportCommand(value: unknown): SubmitReportCommand | null {
  if (!exact(value, ['reason', 'expectedRatePolicyRevision'])
    && !exact(value, ['reason', 'evidence', 'expectedRatePolicyRevision'])) return null;
  if (!reason(value.reason)) return null;
  if (!Number.isSafeInteger(value.expectedRatePolicyRevision) || (value.expectedRatePolicyRevision as number) < 1) return null;
  const hasEvidence = Object.hasOwn(value, 'evidence');
  if (hasEvidence && !evidence(value.evidence)) return null;
  if (value.reason === 'other' && !hasEvidence) return null;
  return {
    reason: value.reason,
    ...(hasEvidence ? { evidence: value.evidence as ReportEvidence } : {}),
    expectedRatePolicyRevision: value.expectedRatePolicyRevision as number,
  };
}
export function parseReportTarget(value: unknown): ReportTarget | null {
  if (exact(value, ['kind', 'postId']) && value.kind === 'post' && id(value.postId)) {
    return { kind: 'post', postId: value.postId };
  }
  if (exact(value, ['kind', 'commentId']) && value.kind === 'comment' && id(value.commentId)) {
    return { kind: 'comment', commentId: value.commentId };
  }
  return null;
}
export function parseTriageReportCommand(value: unknown): TriageReportCommand | null {
  const base = ['action', 'expectedContentRevision', 'expectedStateRevision'] as const;
  if (!exact(value, base) && !exact(value, [...base, 'note'])) return null;
  if (typeof value.action !== 'string' || !(REPORT_TRIAGE_ACTIONS as readonly string[]).includes(value.action)) return null;
  if (!Number.isSafeInteger(value.expectedContentRevision) || (value.expectedContentRevision as number) < 0) return null;
  if (!Number.isSafeInteger(value.expectedStateRevision) || (value.expectedStateRevision as number) < 0) return null;
  if (Object.hasOwn(value, 'note') && !note(value.note)) return null;
  return {
    action: value.action as ReportTriageAction,
    expectedContentRevision: value.expectedContentRevision as number,
    expectedStateRevision: value.expectedStateRevision as number,
    ...(Object.hasOwn(value, 'note') ? { note: value.note as string } : {}),
  };
}