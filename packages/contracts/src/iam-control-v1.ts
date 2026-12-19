import {
  ADMIN_COMMAND_LIMITS, COMMUNITY_IDENTIFIER_PATTERN, COMMAND_DIGEST_PATTERN, parseRole,
} from './v2.ts';
import type { Role } from './v2.ts';
import { parseAdminUserQuery } from './admin-control-v2.ts';
import type { AdminUserQuery } from './admin-control-v2.ts';

// Private Node/Worker wire. This module is intentionally separate from the public v1/v2 entries.
export const IAM_CONTROL_WIRE_VERSION = 'lwcc.iam.control.v1' as const;
export const IAM_CONTROL_METHOD = 'POST' as const;
export const IAM_CONTROL_ENDPOINTS = Object.freeze({
  usersList: '/internal/community/users/list',
  usersDetail: '/internal/community/users/detail',
  apply: '/internal/community/user-control/apply',
  receipt: '/internal/community/user-control/receipt',
  current: '/internal/community/user-control/current',
});
export const IAM_CONTROL_LIMITS = Object.freeze({
  requestBytes: 16 * 1024,
  listResponseBytes: 128 * 1024,
  otherResponseBytes: 16 * 1024,
  deadlineMs: 5000,
  clockSkewMs: 30000,
  nonceTtlMs: 60001,
});
export const IAM_CONTROL_DISPATCH_DOMAIN = 'lwcc.iam.control.dispatch.v1' as const;
export const IAM_CONTROL_CHALLENGE_PATTERN = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;

export type IamControlStatus = 'active' | 'suspended';
export type IamControlKind = 'ban' | 'unban' | 'role';
export type IamControlRejectionCode = 'iam_revision_conflict' | 'last_active_admin' | 'precondition_failed';
export interface IamControlDesired {
  role: Role;
  status: IamControlStatus;
}
export interface IamControlCommand {
  commandId: string;
  userId: string;
  generation: number;
  kind: IamControlKind;
  expectedIamRevision: number;
  desired: IamControlDesired;
  reason: string;
}
export interface IamControlAuthorization {
  source: 'd1_control_outbox';
  operationId: string;
  actorUserId: string;
  actorSessionPublicId: string;
  actorIamRevision: number;
  actorAuthzRevision: number;
  userControlRevision: number;
  acceptedAt: string;
  adminCommandDigest: string;
}
export interface IamControlApplyRequest {
  wireVersion: typeof IAM_CONTROL_WIRE_VERSION;
  command: IamControlCommand;
  authorization: IamControlAuthorization;
}
export interface IamControlReceiptRequest {
  wireVersion: typeof IAM_CONTROL_WIRE_VERSION;
  commandId: string;
  userId: string;
}
export interface IamControlCurrentRequest extends IamControlReceiptRequest {
  generation: number;
  dispatchDigest: string;
  challenge: string;
}
export interface IamControlObserved extends IamControlDesired {
  iamRevision: number;
}
interface IamControlReceiptBase {
  wireVersion: typeof IAM_CONTROL_WIRE_VERSION;
  commandId: string;
  userId: string;
  generation: number;
  dispatchDigest: string;
  requested: IamControlDesired;
  observed: IamControlObserved;
  revocationGeneration: number;
}
export type IamControlReceipt = IamControlReceiptBase & (
  | { outcome: 'applied'; appliedAt: string; rejectedAt: null; rejectionCode: null }
  | { outcome: 'rejected'; appliedAt: null; rejectedAt: string; rejectionCode: IamControlRejectionCode }
);
export interface IamControlCurrentSnapshot extends IamControlObserved {
  generation: number;
  commandId: string;
  dispatchDigest: string;
  revocationGeneration: number;
  outcome: 'applied' | 'rejected';
}
export interface IamControlCurrentResponse {
  wireVersion: typeof IAM_CONTROL_WIRE_VERSION;
  challenge: string;
  observedAt: string;
  receipt: IamControlReceipt;
  current: IamControlCurrentSnapshot;
}
export interface IamControlCurrentConfirmation {
  outcome: 'confirmed' | 'terminal-rejected';
  response: IamControlCurrentResponse;
}
export interface IamUserListRequest {
  wireVersion: typeof IAM_CONTROL_WIRE_VERSION;
  query: AdminUserQuery;
}
export interface IamUserDetailRequest {
  wireVersion: typeof IAM_CONTROL_WIRE_VERSION;
  userId: string;
}
export interface IamDirectoryUser {
  id: string;
  displayName: string;
  role: Role;
  status: IamControlStatus;
  iamRevision: number;
  createdAt: string;
  updatedAt: string;
}
export interface IamDirectoryList {
  wireVersion: typeof IAM_CONTROL_WIRE_VERSION;
  data: readonly IamDirectoryUser[];
  total: number;
  snapshotAt: string;
}
export interface IamDirectoryDetail {
  wireVersion: typeof IAM_CONTROL_WIRE_VERSION;
  user: IamDirectoryUser;
  snapshotAt: string;
}

type RecordValue = Record<string, unknown>;
function exact(value: unknown, keys: readonly string[]): value is RecordValue {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)
    && Reflect.ownKeys(value).length === keys.length
    && keys.every((key) => {
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      return descriptor !== undefined && Object.hasOwn(descriptor, 'value') && descriptor.enumerable;
    });
}
function integer(value: unknown, minimum = 1): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= minimum;
}
function id(value: unknown): value is string {
  return typeof value === 'string' && COMMUNITY_IDENTIFIER_PATTERN.test(value);
}
function digest(value: unknown): value is string {
  return typeof value === 'string' && COMMAND_DIGEST_PATTERN.test(value);
}
function timestamp(value: unknown): value is string {
  return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)
    && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;
}
function text(value: unknown, limit: number): value is string {
  return typeof value === 'string' && value === value.normalize('NFC')
    && !/[\uD800-\uDFFF]/u.test(value) && !/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(value)
    && [...value].length <= limit && value.trim().length > 0;
}
function status(value: unknown): value is IamControlStatus {
  return value === 'active' || value === 'suspended';
}
function desired(value: unknown): value is IamControlDesired {
  return exact(value, ['role', 'status']) && parseRole(value.role) !== null && status(value.status);
}
function observed(value: unknown): value is IamControlObserved {
  return exact(value, ['role', 'status', 'iamRevision']) && parseRole(value.role) !== null
    && status(value.status) && integer(value.iamRevision);
}
function clone<T>(value: T): T { return JSON.parse(JSON.stringify(value)) as T; }

export function isIamControlChallenge(value: unknown): value is string {
  return typeof value === 'string' && IAM_CONTROL_CHALLENGE_PATTERN.test(value);
}
export function parseIamControlApplyRequest(value: unknown): IamControlApplyRequest | null {
  if (!exact(value, ['wireVersion', 'command', 'authorization']) || value.wireVersion !== IAM_CONTROL_WIRE_VERSION) return null;
  const command = value.command;
  const authorization = value.authorization;
  if (!exact(command, ['commandId', 'userId', 'generation', 'kind', 'expectedIamRevision', 'desired', 'reason'])
    || !id(command.commandId) || !id(command.userId) || !integer(command.generation)
    || !['ban', 'unban', 'role'].includes(command.kind as string)
    || !integer(command.expectedIamRevision) || command.expectedIamRevision >= Number.MAX_SAFE_INTEGER
    || !desired(command.desired) || !text(command.reason, ADMIN_COMMAND_LIMITS.reasonCharacters)
    || (command.kind === 'ban' && command.desired.status !== 'suspended')
    || (command.kind === 'unban' && command.desired.status !== 'active')) return null;
  if (!exact(authorization, ['source', 'operationId', 'actorUserId', 'actorSessionPublicId', 'actorIamRevision',
    'actorAuthzRevision', 'userControlRevision', 'acceptedAt', 'adminCommandDigest'])
    || authorization.source !== 'd1_control_outbox' || authorization.operationId !== command.commandId
    || !id(authorization.actorUserId) || !id(authorization.actorSessionPublicId)
    || !integer(authorization.actorIamRevision) || !integer(authorization.actorAuthzRevision)
    || !integer(authorization.userControlRevision) || authorization.userControlRevision < command.generation
    || !timestamp(authorization.acceptedAt)
    || !digest(authorization.adminCommandDigest)) return null;
  return clone(value) as unknown as IamControlApplyRequest;
}
export function parseIamControlReceiptRequest(value: unknown): IamControlReceiptRequest | null {
  return exact(value, ['wireVersion', 'commandId', 'userId']) && value.wireVersion === IAM_CONTROL_WIRE_VERSION
    && id(value.commandId) && id(value.userId) ? clone(value) as unknown as IamControlReceiptRequest : null;
}
export function parseIamControlCurrentRequest(value: unknown): IamControlCurrentRequest | null {
  return exact(value, ['wireVersion', 'commandId', 'userId', 'generation', 'dispatchDigest', 'challenge'])
    && value.wireVersion === IAM_CONTROL_WIRE_VERSION && id(value.commandId) && id(value.userId)
    && integer(value.generation) && digest(value.dispatchDigest) && isIamControlChallenge(value.challenge)
    ? clone(value) as unknown as IamControlCurrentRequest : null;
}
export function parseIamControlReceipt(value: unknown): IamControlReceipt | null {
  if (!exact(value, ['wireVersion', 'commandId', 'userId', 'generation', 'dispatchDigest', 'outcome', 'requested',
    'observed', 'revocationGeneration', 'appliedAt', 'rejectedAt', 'rejectionCode'])
    || value.wireVersion !== IAM_CONTROL_WIRE_VERSION || !id(value.commandId) || !id(value.userId)
    || !integer(value.generation) || !digest(value.dispatchDigest) || !desired(value.requested)
    || !observed(value.observed) || !integer(value.revocationGeneration, 0)) return null;
  if (value.outcome === 'applied') {
    if (value.requested.role !== value.observed.role || value.requested.status !== value.observed.status
      || value.revocationGeneration !== value.generation || !timestamp(value.appliedAt)
      || value.rejectedAt !== null || value.rejectionCode !== null) return null;
  } else if (value.outcome !== 'rejected' || value.appliedAt !== null || !timestamp(value.rejectedAt)
    || !['iam_revision_conflict', 'last_active_admin', 'precondition_failed'].includes(value.rejectionCode as string)
    || value.revocationGeneration >= value.generation) return null;
  return clone(value) as unknown as IamControlReceipt;
}
function currentSnapshot(value: unknown): value is IamControlCurrentSnapshot {
  if (!exact(value, ['generation', 'commandId', 'dispatchDigest', 'role', 'status', 'iamRevision', 'revocationGeneration', 'outcome'])
    || !integer(value.generation) || !id(value.commandId) || !digest(value.dispatchDigest)
    || !parseRole(value.role) || !status(value.status) || !integer(value.iamRevision)
    || !integer(value.revocationGeneration, 0)) return false;
  return value.outcome === 'applied' ? value.revocationGeneration === value.generation
    : value.outcome === 'rejected' && value.revocationGeneration < value.generation;
}
// A valid historical receipt may coexist with a newer current snapshot.
export function parseIamControlCurrentResponse(value: unknown): IamControlCurrentResponse | null {
  if (!exact(value, ['wireVersion', 'challenge', 'observedAt', 'receipt', 'current'])
    || value.wireVersion !== IAM_CONTROL_WIRE_VERSION || !isIamControlChallenge(value.challenge)
    || !timestamp(value.observedAt) || !currentSnapshot(value.current)) return null;
  const receipt = parseIamControlReceipt(value.receipt);
  return receipt ? { wireVersion: IAM_CONTROL_WIRE_VERSION, challenge: value.challenge,
    observedAt: value.observedAt, receipt, current: clone(value.current) } : null;
}

// Hash the UTF-8 bytes of this fixed-order, domain-separated sequence with SHA-256.
export function canonicalIamControlDispatch(value: unknown): string | null {
  const apply = parseIamControlApplyRequest(value);
  if (!apply) return null;
  const { command, authorization } = apply;
  return JSON.stringify({
    domain: IAM_CONTROL_DISPATCH_DOMAIN,
    wireVersion: apply.wireVersion,
    command: {
      commandId: command.commandId, userId: command.userId, generation: command.generation,
      kind: command.kind, expectedIamRevision: command.expectedIamRevision,
      desired: { role: command.desired.role, status: command.desired.status }, reason: command.reason,
    },
    authorization: {
      source: authorization.source, operationId: authorization.operationId, actorUserId: authorization.actorUserId,
      actorSessionPublicId: authorization.actorSessionPublicId, actorIamRevision: authorization.actorIamRevision,
      actorAuthzRevision: authorization.actorAuthzRevision, userControlRevision: authorization.userControlRevision,
      acceptedAt: authorization.acceptedAt, adminCommandDigest: authorization.adminCommandDigest,
    },
  });
}

// Callers supply the fresh request challenge and local request interval, not values read from the response.
export function matchIamControlCurrentResponse(
  originalApply: unknown, dispatchDigest: unknown, challenge: unknown, value: unknown,
  requestedAtMs: number, nowMs: number,
): IamControlCurrentConfirmation | null {
  const apply = parseIamControlApplyRequest(originalApply);
  const response = parseIamControlCurrentResponse(value);
  if (!apply || !response || !digest(dispatchDigest) || !isIamControlChallenge(challenge)
    || !integer(requestedAtMs, 0) || !integer(nowMs, 0) || nowMs < requestedAtMs
    || nowMs - requestedAtMs > IAM_CONTROL_LIMITS.deadlineMs || response.challenge !== challenge) return null;
  const observedAtMs = Date.parse(response.observedAt);
  if (observedAtMs < requestedAtMs - IAM_CONTROL_LIMITS.clockSkewMs
    || observedAtMs > nowMs + IAM_CONTROL_LIMITS.clockSkewMs) return null;
  const { command } = apply;
  const { receipt, current } = response;
  if (receipt.commandId !== command.commandId || receipt.userId !== command.userId
    || receipt.generation !== command.generation || receipt.dispatchDigest !== dispatchDigest
    || receipt.requested.role !== command.desired.role || receipt.requested.status !== command.desired.status
    || current.commandId !== command.commandId || current.generation !== command.generation
    || current.dispatchDigest !== dispatchDigest || current.outcome !== receipt.outcome
    || current.role !== receipt.observed.role || current.status !== receipt.observed.status
    || current.iamRevision !== receipt.observed.iamRevision
    || current.revocationGeneration !== receipt.revocationGeneration) return null;
  const terminalAt = receipt.outcome === 'applied' ? receipt.appliedAt : receipt.rejectedAt;
  if (Date.parse(terminalAt) > observedAtMs) return null;
  if (receipt.outcome === 'rejected') return { outcome: 'terminal-rejected', response };
  if (receipt.observed.iamRevision !== command.expectedIamRevision + 1
    || current.role !== command.desired.role || current.status !== command.desired.status
    || current.revocationGeneration !== command.generation) return null;
  return { outcome: 'confirmed', response };
}

function userQuery(value: unknown): AdminUserQuery | null {
  return exact(value, ['page', 'pageSize', 'q', 'role', 'status', 'sort', 'order']) ? parseAdminUserQuery(value) : null;
}
export function parseIamUserListRequest(value: unknown): IamUserListRequest | null {
  if (!exact(value, ['wireVersion', 'query']) || value.wireVersion !== IAM_CONTROL_WIRE_VERSION) return null;
  const query = userQuery(value.query);
  return query ? { wireVersion: IAM_CONTROL_WIRE_VERSION, query } : null;
}
export function parseIamUserDetailRequest(value: unknown): IamUserDetailRequest | null {
  return exact(value, ['wireVersion', 'userId']) && value.wireVersion === IAM_CONTROL_WIRE_VERSION && id(value.userId)
    ? { wireVersion: IAM_CONTROL_WIRE_VERSION, userId: value.userId } : null;
}
export function parseIamDirectoryUser(value: unknown): IamDirectoryUser | null {
  return exact(value, ['id', 'displayName', 'role', 'status', 'iamRevision', 'createdAt', 'updatedAt'])
    && id(value.id) && text(value.displayName, 64) && parseRole(value.role) !== null && status(value.status)
    && integer(value.iamRevision) && timestamp(value.createdAt) && timestamp(value.updatedAt)
    && value.createdAt <= value.updatedAt ? clone(value) as unknown as IamDirectoryUser : null;
}
// The Node directory supplies one snapshot/count page; D1 control enrichment is a separate boundary.
export function parseIamDirectoryList(value: unknown, query: AdminUserQuery): IamDirectoryList | null {
  const decodedQuery = userQuery(query);
  if (!decodedQuery || !exact(value, ['wireVersion', 'data', 'total', 'snapshotAt'])
    || value.wireVersion !== IAM_CONTROL_WIRE_VERSION || !timestamp(value.snapshotAt)
    || !integer(value.total, 0) || !Array.isArray(value.data)) return null;
  const offset = (decodedQuery.page - 1) * decodedQuery.pageSize;
  if (value.data.length !== Math.min(decodedQuery.pageSize, Math.max(0, value.total - offset))) return null;
  const users: IamDirectoryUser[] = [];
  const seen = new Set<string>();
  let previous: IamDirectoryUser | null = null;
  for (const candidate of value.data) {
    const user = parseIamDirectoryUser(candidate);
    if (!user || seen.has(user.id) || user.updatedAt > value.snapshotAt
      || (decodedQuery.role !== null && user.role !== decodedQuery.role)
      || (decodedQuery.status !== null && user.status !== decodedQuery.status)
      || (decodedQuery.q !== null && !user.id.includes(decodedQuery.q) && !user.displayName.includes(decodedQuery.q))) return null;
    if (previous) {
      const previousKey = previous[decodedQuery.sort];
      const currentKey = user[decodedQuery.sort];
      const comparison = previousKey === currentKey ? (previous.id < user.id ? -1 : 1)
        : previousKey < currentKey ? -1 : 1;
      if (decodedQuery.order === 'asc' ? comparison >= 0 : comparison <= 0) return null;
    }
    seen.add(user.id); users.push(user); previous = user;
  }
  return { wireVersion: IAM_CONTROL_WIRE_VERSION, data: users, total: value.total, snapshotAt: value.snapshotAt };
}
export function parseIamDirectoryDetail(value: unknown, userId: string): IamDirectoryDetail | null {
  if (!id(userId) || !exact(value, ['wireVersion', 'user', 'snapshotAt'])
    || value.wireVersion !== IAM_CONTROL_WIRE_VERSION || !timestamp(value.snapshotAt)) return null;
  const user = parseIamDirectoryUser(value.user);
  return user && user.id === userId && user.updatedAt <= value.snapshotAt
    ? { wireVersion: IAM_CONTROL_WIRE_VERSION, user, snapshotAt: value.snapshotAt } : null;
}
