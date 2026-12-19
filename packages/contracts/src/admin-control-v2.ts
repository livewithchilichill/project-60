import {
  COMMUNITY_CONTRACT_VERSION, COMMUNITY_IDENTIFIER_PATTERN, ROLE_CAPABILITY_CEILINGS,
  parseRole, parseModerationMode, parsePerformancePolicy, parseReplaceUserGrantsCommand,
  parseBanUserCommand, parseUserControlReceipt, parseGrantControlReceipt,
} from './v2.ts';
import type {
  Role, AdminAction, AdminCapability, AdminGrant, AdminList, PerformancePolicy,
  ModerationMode, UserRoleReceipt, ModerationPolicyReceipt, AdminOperationStatus,
} from './v2.ts';

export const E6_ACTIONS = ['users:ban', 'users:unban', 'grants:manage', 'grants:replace',
  'performance:manage', 'moderation:configure'] as const;
export type E6Action = typeof E6_ACTIONS[number];
export const ADMIN_CONTROL_ENDPOINTS = Object.freeze({
  users: '/api/admin/users', globalModeration: '/api/admin/policies/moderation',
  performanceModeration: '/api/admin/performances', audit: '/api/admin/audit',
  operations: '/api/admin/operations', operationByKey: '/api/admin/operations/by-key',
});
export interface AdminUserQuery {
  page: number; pageSize: number; q: string | null; role: Role | null;
  status: 'active' | 'suspended' | null; sort: 'createdAt' | 'id'; order: 'asc' | 'desc';
}
export interface AdminUserControl {
  userControlRevision: number;
  effectiveAccess: 'active' | 'denied';
  syncState: 'none' | 'sync_pending' | 'sync_failed' | 'completed';
  operationId: string | null;
  requestedRole: Role | null;
}
export interface AdminUserItem {
  id: string; displayName: string; role: Role; status: 'active' | 'suspended';
  iamRevision: number; createdAt: string; updatedAt: string; control: AdminUserControl;
}
export interface AdminReadAt { iam: string; authorization: string }
export interface AdminUserList extends AdminList<AdminUserItem> {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION; readAt: AdminReadAt;
}
export interface AdminUserDetail extends AdminUserItem {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION; readAt: AdminReadAt;
  authzRevision: number; grants: readonly AdminGrant[];
  effectiveCapabilities: readonly AdminCapability[];
}
export interface AdminGlobalModerationPolicy {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION; moderationMode: ModerationMode; revision: number;
}
export interface AdminPerformanceModerationPolicy {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION; policy: PerformancePolicy;
  moderationModeOverride: ModerationMode | null;
}
export type AdminAuditTarget = { kind: 'post' | 'user' | 'performance'; id: string } | { kind: 'system' };
export interface AdminAuditQuery {
  page: number; pageSize: number; actorId: string | null;
  action: Exclude<AdminAction, 'moderation:batch'> | null;
  targetKind: AdminAuditTarget['kind'] | null; targetId: string | null;
  sort: 'appliedAt' | 'id'; order: 'asc' | 'desc';
}
export interface AdminAuditItem {
  operationId: string; actorId: string; action: Exclude<AdminAction, 'moderation:batch'>;
  target: AdminAuditTarget; reason: string; appliedAt: string;
}
export interface AdminAuditList extends AdminList<AdminAuditItem> {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION; snapshotAt: string;
}
export interface AdminOperationLookup { action: E6Action; targetId: string | null }
export type AdminQueryParameters = Iterable<readonly [string, string]>;

type RecordValue = Record<string, unknown>;
const userKeys = ['id', 'displayName', 'role', 'status', 'iamRevision', 'createdAt', 'updatedAt', 'control'];
const userQueryKeys = ['page', 'pageSize', 'q', 'role', 'status', 'sort', 'order'];
const auditQueryKeys = ['page', 'pageSize', 'actorId', 'action', 'targetKind', 'targetId', 'sort', 'order'];
const auditActions = ['posts:approve', 'posts:reject', 'posts:flag', 'posts:hide', ...E6_ACTIONS] as const;
function exact(value: unknown, keys: readonly string[]): value is RecordValue {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && [Object.prototype, null].includes(Object.getPrototypeOf(value))
    && Reflect.ownKeys(value).length === keys.length && keys.every(key => {
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      return descriptor !== undefined && Object.hasOwn(descriptor, 'value') && descriptor.enumerable;
    });
}
function member<T extends string>(value: unknown, values: readonly T[]): value is T {
  return typeof value === 'string' && values.includes(value as T);
}
function integer(value: unknown, minimum = 1): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= minimum;
}
function id(value: unknown): value is string {
  return typeof value === 'string' && COMMUNITY_IDENTIFIER_PATTERN.test(value);
}
function text(value: unknown, limit: number): value is string {
  return typeof value === 'string' && value.normalize('NFC') === value && value.trim().length > 0
    && [...value].length <= limit && !/[\uD800-\uDFFF\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/u.test(value);
}
function time(value: unknown): value is string {
  return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)
    && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;
}
function clone<T>(value: T): T { return JSON.parse(JSON.stringify(value)) as T; }
function pagination(value: RecordValue): boolean {
  return integer(value.page) && value.page <= 10000 && integer(value.pageSize) && value.pageSize <= 50
    && member(value.order, ['asc', 'desc']);
}
function readAt(value: unknown): value is AdminReadAt {
  return exact(value, ['iam', 'authorization']) && time(value.iam) && time(value.authorization);
}
function targetKind(action: string): AdminAuditTarget['kind'] {
  return action.startsWith('posts:') ? 'post' : action.startsWith('users:') || action.startsWith('grants:')
    ? 'user' : action === 'performance:manage' ? 'performance' : 'system';
}
function target(value: unknown, action: string): value is AdminAuditTarget {
  const kind = targetKind(action);
  return kind === 'system' ? exact(value, ['kind']) && value.kind === kind
    : exact(value, ['kind', 'id']) && value.kind === kind && id(value.id);
}
function ordered<T>(items: readonly T[], key: (item: T) => string, identity: (item: T) => string, order: 'asc' | 'desc'): boolean {
  const seen = new Set<string>();
  let previous: T | undefined;
  for (const item of items) {
    const currentId = identity(item);
    if (seen.has(currentId)) return false;
    if (previous) {
      const a = key(previous), b = key(item), pa = identity(previous);
      const comparison = a === b ? (pa < currentId ? -1 : pa === currentId ? 0 : 1) : a < b ? -1 : 1;
      if (order === 'asc' ? comparison >= 0 : comparison <= 0) return false;
    }
    seen.add(currentId); previous = item;
  }
  return true;
}
function pageSizeMatches(total: unknown, size: number, query: { page: number; pageSize: number }): boolean {
  return integer(total, 0) && size === Math.min(query.pageSize, Math.max(0, total - (query.page - 1) * query.pageSize));
}

export function parseAdminUserQuery(value: unknown): AdminUserQuery | null {
  return exact(value, userQueryKeys) && pagination(value)
    && (value.q === null || (text(value.q, 100) && value.q.trim() === value.q))
    && (value.role === null || parseRole(value.role) !== null)
    && (value.status === null || member(value.status, ['active', 'suspended']))
    && member(value.sort, ['createdAt', 'id']) ? clone(value) as unknown as AdminUserQuery : null;
}
function parameters(input: AdminQueryParameters, keys: readonly string[]): Record<string, string> | null {
  const result: Record<string, string> = {};
  for (const [key, value] of input) {
    if (!keys.includes(key) || Object.hasOwn(result, key)) return null;
    result[key] = value;
  }
  return result;
}
function numberParameter(value: string | undefined, fallback: number): number {
  return value === undefined ? fallback : /^[1-9][0-9]*$/.test(value) ? Number(value) : NaN;
}
export function decodeAdminUserQueryParameters(input: AdminQueryParameters): AdminUserQuery | null {
  const p = parameters(input, userQueryKeys);
  if (!p) return null;
  return parseAdminUserQuery({ page: numberParameter(p.page, 1), pageSize: numberParameter(p.pageSize, 20),
    q: p.q === undefined ? null : p.q.trim().normalize('NFC') || null, role: p.role ?? null,
    status: p.status ?? null, sort: p.sort ?? 'createdAt', order: p.order ?? 'desc' });
}
function validControl(value: unknown): value is AdminUserControl {
  if (!exact(value, ['userControlRevision', 'effectiveAccess', 'syncState', 'operationId', 'requestedRole'])
    || !integer(value.userControlRevision, 0) || !member(value.effectiveAccess, ['active', 'denied'])
    || !member(value.syncState, ['none', 'sync_pending', 'sync_failed', 'completed'])
    || !(value.operationId === null || id(value.operationId))
    || !(value.requestedRole === null || parseRole(value.requestedRole))) return false;
  if (value.syncState === 'none') return value.operationId === null && value.requestedRole === null;
  if (value.userControlRevision < 1) return false;
  if (value.syncState !== 'completed' && value.effectiveAccess !== 'denied') return false;
  // Legacy bootstrap has no public Admin operation ID; preserve that real distinction.
  return value.operationId !== null || (value.requestedRole === 'admin' && value.syncState !== 'sync_failed');
}
function validUser(value: RecordValue): boolean {
  return id(value.id) && text(value.displayName, 64) && parseRole(value.role) !== null
    && member(value.status, ['active', 'suspended']) && integer(value.iamRevision)
    && time(value.createdAt) && time(value.updatedAt) && value.createdAt <= value.updatedAt
    && validControl(value.control) && !(value.status === 'suspended' && value.control.effectiveAccess === 'active');
}
export function parseAdminUserItem(value: unknown): AdminUserItem | null {
  return exact(value, userKeys) && validUser(value) ? clone(value) as unknown as AdminUserItem : null;
}
export function parseAdminUserList(value: unknown, query: AdminUserQuery): AdminUserList | null {
  if (!parseAdminUserQuery(query) || !exact(value, ['contractVersion', 'readAt', 'data', 'total'])
    || value.contractVersion !== COMMUNITY_CONTRACT_VERSION || !readAt(value.readAt)
    || !Array.isArray(value.data) || !pageSizeMatches(value.total, value.data.length, query)) return null;
  const items: AdminUserItem[] = [];
  for (const candidate of value.data) {
    const user = parseAdminUserItem(candidate);
    if (!user || user.updatedAt > value.readAt.iam || (query.role !== null && user.role !== query.role)
      || (query.status !== null && user.status !== query.status)
      || (query.q !== null && !user.id.includes(query.q) && !user.displayName.includes(query.q))) return null;
    items.push(user);
  }
  return ordered(items, item => item[query.sort], item => item.id, query.order)
    ? clone(value) as unknown as AdminUserList : null;
}
export function parseAdminUserDetail(value: unknown, userId: string): AdminUserDetail | null {
  if (!id(userId) || !exact(value, [...userKeys, 'contractVersion', 'readAt', 'authzRevision', 'grants', 'effectiveCapabilities'])
    || !validUser(value) || value.id !== userId || value.contractVersion !== COMMUNITY_CONTRACT_VERSION
    || !readAt(value.readAt) || !time(value.updatedAt) || value.updatedAt > value.readAt.iam
    || !integer(value.authzRevision) || !Array.isArray(value.effectiveCapabilities)
    || new Set(value.effectiveCapabilities).size !== value.effectiveCapabilities.length) return null;
  const grants = parseReplaceUserGrantsCommand({ expectedIamRevision: value.iamRevision,
    expectedUserControlRevision: 0, expectedAuthzRevision: value.authzRevision, grants: value.grants, reason: 'validate' }, value.role as Role)?.grants;
  if (!grants) return null;
  const expected = value.status === 'active' && (value.control as AdminUserControl).effectiveAccess === 'active'
    ? grants.filter(g => g.performanceIds === null || g.performanceIds.length > 0).map(g => g.capability) : [];
  return value.effectiveCapabilities.length === expected.length
    && value.effectiveCapabilities.every(cap => member(cap, ROLE_CAPABILITY_CEILINGS.admin) && expected.includes(cap))
    ? clone(value) as unknown as AdminUserDetail : null;
}
export function parseAdminGlobalModerationPolicy(value: unknown): AdminGlobalModerationPolicy | null {
  return exact(value, ['contractVersion', 'moderationMode', 'revision']) && value.contractVersion === COMMUNITY_CONTRACT_VERSION
    && parseModerationMode(value.moderationMode) && integer(value.revision)
    ? clone(value) as unknown as AdminGlobalModerationPolicy : null;
}
export function parseAdminPerformanceModerationPolicy(value: unknown, performanceId: string): AdminPerformanceModerationPolicy | null {
  if (!id(performanceId) || !exact(value, ['contractVersion', 'policy', 'moderationModeOverride'])
    || value.contractVersion !== COMMUNITY_CONTRACT_VERSION) return null;
  const policy = parsePerformancePolicy(value.policy);
  if (!policy || policy.performanceId !== performanceId) return null;
  return (value.moderationModeOverride === null ? policy.moderationModeSource === 'global'
    : parseModerationMode(value.moderationModeOverride) && policy.moderationModeSource === 'performance'
      && policy.moderationMode === value.moderationModeOverride)
    ? clone(value) as unknown as AdminPerformanceModerationPolicy : null;
}
export function parseAdminAuditQuery(value: unknown): AdminAuditQuery | null {
  if (!exact(value, auditQueryKeys) || !pagination(value) || !(value.actorId === null || id(value.actorId))
    || !(value.action === null || member(value.action, auditActions))
    || !(value.targetKind === null || member(value.targetKind, ['post', 'user', 'performance', 'system']))
    || !(value.targetId === null || id(value.targetId)) || !member(value.sort, ['appliedAt', 'id'])
    || (value.targetId !== null && (value.targetKind === null || value.targetKind === 'system'))
    || (value.action !== null && value.targetKind !== null && targetKind(value.action) !== value.targetKind)) return null;
  return clone(value) as unknown as AdminAuditQuery;
}
export function decodeAdminAuditQueryParameters(input: AdminQueryParameters): AdminAuditQuery | null {
  const p = parameters(input, auditQueryKeys);
  return p ? parseAdminAuditQuery({ page: numberParameter(p.page, 1), pageSize: numberParameter(p.pageSize, 20),
    actorId: p.actorId ?? null, action: p.action ?? null, targetKind: p.targetKind ?? null,
    targetId: p.targetId ?? null, sort: p.sort ?? 'appliedAt', order: p.order ?? 'desc' }) : null;
}
export function parseAdminAuditList(value: unknown, query: AdminAuditQuery): AdminAuditList | null {
  if (!parseAdminAuditQuery(query) || !exact(value, ['contractVersion', 'snapshotAt', 'data', 'total'])
    || value.contractVersion !== COMMUNITY_CONTRACT_VERSION || !time(value.snapshotAt)
    || !Array.isArray(value.data) || !pageSizeMatches(value.total, value.data.length, query)) return null;
  for (const item of value.data) {
    if (!exact(item, ['operationId', 'actorId', 'action', 'target', 'reason', 'appliedAt'])
      || !id(item.operationId) || !id(item.actorId) || !member(item.action, auditActions)
      || !target(item.target, item.action) || !parseBanUserCommand({ expectedUserControlRevision: 0, reason: item.reason })
      || !time(item.appliedAt) || item.appliedAt > value.snapshotAt
      || (query.actorId !== null && item.actorId !== query.actorId)
      || (query.action !== null && item.action !== query.action)
      || (query.targetKind !== null && item.target.kind !== query.targetKind)
      || (query.targetId !== null && (!('id' in item.target) || item.target.id !== query.targetId))) return null;
  }
  return ordered(value.data as AdminAuditItem[], item => query.sort === 'id' ? item.operationId : item.appliedAt,
    item => item.operationId, query.order) ? clone(value) as unknown as AdminAuditList : null;
}
export function parseUserRoleReceipt(value: unknown): UserRoleReceipt | null {
  return exact(value, ['contractVersion', 'operationId', 'outcome', 'appliedAt', 'replayed', 'action', 'userId',
    'requestedRole', 'userControlRevision', 'authzRevision', 'iamSync'])
    && receiptBase(value) && value.action === 'grants:manage' && id(value.userId) && parseRole(value.requestedRole)
    && integer(value.userControlRevision) && integer(value.authzRevision) && member(value.iamSync, ['pending', 'confirmed'])
    ? clone(value) as unknown as UserRoleReceipt : null;
}
function receiptBase(value: RecordValue): boolean {
  return value.contractVersion === COMMUNITY_CONTRACT_VERSION && id(value.operationId) && value.outcome === 'applied'
    && time(value.appliedAt) && typeof value.replayed === 'boolean';
}
export function parseModerationPolicyReceipt(value: unknown): ModerationPolicyReceipt | null {
  return exact(value, ['contractVersion', 'operationId', 'outcome', 'appliedAt', 'replayed', 'action', 'target', 'revision'])
    && receiptBase(value) && member(value.action, ['performance:manage', 'moderation:configure'])
    && (value.action === 'moderation:configure'
      ? exact(value.target, ['kind']) && value.target.kind === 'global'
      : exact(value.target, ['kind', 'performanceId']) && value.target.kind === 'performance' && id(value.target.performanceId))
    && integer(value.revision)
    ? clone(value) as unknown as ModerationPolicyReceipt : null;
}
export function parseAdminOperationLookup(value: unknown): AdminOperationLookup | null {
  return exact(value, ['action', 'targetId']) && member(value.action, E6_ACTIONS)
    && (value.action === 'moderation:configure' ? value.targetId === null : id(value.targetId))
    ? clone(value) as unknown as AdminOperationLookup : null;
}
export function decodeAdminOperationLookupParameters(input: AdminQueryParameters): AdminOperationLookup | null {
  const p = parameters(input, ['action', 'targetId']);
  return p ? parseAdminOperationLookup({ action: p.action, targetId: p.targetId ?? null }) : null;
}
// Bind current progress to its immutable original receipt; a completed sync may retain a pending receipt.
export function parseE6OperationStatus(value: unknown, expected: AdminOperationLookup & { operationId?: string }): AdminOperationStatus | null {
  if (!expected || typeof expected !== 'object') return null;
  const lookup = parseAdminOperationLookup({ action: expected.action, targetId: expected.targetId });
  if (!lookup || (expected.operationId !== undefined && !id(expected.operationId))
    || !exact(value, ['operationId', 'action', 'state', 'receipt', 'updatedAt'])
    || !id(value.operationId) || value.action !== lookup.action || !time(value.updatedAt)
    || (expected.operationId !== undefined && value.operationId !== expected.operationId)) return null;
  const receipt = value.action === 'users:ban' || value.action === 'users:unban' ? parseUserControlReceipt(value.receipt)
    : value.action === 'grants:manage' ? parseUserRoleReceipt(value.receipt)
      : value.action === 'grants:replace' ? parseGrantControlReceipt(value.receipt) : parseModerationPolicyReceipt(value.receipt);
  if (!receipt || receipt.action !== value.action || receipt.operationId !== value.operationId || receipt.appliedAt > value.updatedAt) return null;
  const targetId = 'userId' in receipt ? receipt.userId
    : receipt.target.kind === 'performance' ? receipt.target.performanceId : null;
  if (targetId !== lookup.targetId) return null;
  if ('iamSync' in receipt) {
    if (!member(value.state, ['sync_pending', 'sync_failed', 'completed'])
      || (receipt.iamSync === 'confirmed' && value.state !== 'completed')) return null;
  } else if (value.state !== 'applied') return null;
  return clone(value) as unknown as AdminOperationStatus;
}
