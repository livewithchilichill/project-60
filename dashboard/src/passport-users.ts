import { COMMUNITY_IDENTIFIER_PATTERN, parseRole, ROLE_CAPABILITY_CEILINGS } from '@lwcc/contracts/v2';
import type { AdminCapability, AdminGrant, Role } from '@lwcc/contracts/v2';
import type { AdminUserQuery } from '@lwcc/contracts/admin-control-v2';
import { parseReplaceUserGrantsCommand } from '@lwcc/contracts/v2';
import { AdminApiError, object } from './api.ts';

export const PASSPORT_USERS_PATH = '/api/admin/passport/users';
// 活动站点的通用范围目录：不透明 { resourceId, label } 列表，站点无法声明自定义端点时使用。
export const SITE_SCOPES_PATH = '/api/admin/site-scopes';

export interface PassportUser {
  id: string; username: string | null; displayName: string; email: string; role: Role; status: 'active' | 'suspended';
  effectiveAccess: 'active' | 'denied'; syncState: string; emailVerified: boolean; passkeyCount: number;
  passkeySingleFactor: boolean; totpEnabled: boolean; linkedProviders: string[]; createdAt: string; updatedAt: string;
}
export interface PassportUserDetail extends PassportUser {
  iamRevision: number; userControlRevision: number; authzRevision: number;
  grants: AdminGrant[]; effectiveCapabilities: AdminCapability[];
}
export interface SiteScope { resourceId: string; label: string }

const userKeys = ['id', 'username', 'displayName', 'email', 'role', 'status', 'effectiveAccess', 'syncState', 'emailVerified',
  'passkeyCount', 'passkeySingleFactor', 'totpEnabled', 'linkedProviders', 'createdAt', 'updatedAt'];
const detailKeys = [...userKeys, 'iamRevision', 'userControlRevision', 'authzRevision', 'grants', 'effectiveCapabilities'];
const exact = (value: Record<string, unknown>, keys: string[]) => Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));

const id = (value: unknown): value is string => typeof value === 'string' && COMMUNITY_IDENTIFIER_PATTERN.test(value);
export const unsigned = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
export function invalidPassportResponse(): never {
  throw new AdminApiError(502, 'invalid_response', '服务响应格式异常。');
}
function user(value: unknown): value is PassportUser {
  return object(value) && id(value.id) && (value.username === null || typeof value.username === 'string')
    && typeof value.displayName === 'string' && typeof value.email === 'string' && Boolean(parseRole(value.role))
    && (value.status === 'active' || value.status === 'suspended') && (value.effectiveAccess === 'active' || value.effectiveAccess === 'denied')
    && typeof value.syncState === 'string' && typeof value.emailVerified === 'boolean' && unsigned(value.passkeyCount)
    && typeof value.passkeySingleFactor === 'boolean' && typeof value.totpEnabled === 'boolean'
    && Array.isArray(value.linkedProviders) && value.linkedProviders.every(provider => typeof provider === 'string')
    && typeof value.createdAt === 'string' && Number.isFinite(Date.parse(value.createdAt))
    && typeof value.updatedAt === 'string' && Number.isFinite(Date.parse(value.updatedAt))
    && !(value.status === 'suspended' && value.effectiveAccess === 'active');
}
export function parsePassportUsers(value: unknown, query: AdminUserQuery) {
  if (!object(value) || !exact(value, ['data', 'total']) || !Array.isArray(value.data) || !unsigned(value.total)
    || value.data.length !== Math.max(0, Math.min(query.pageSize, value.total - (query.page - 1) * query.pageSize))) invalidPassportResponse();
  const data: PassportUser[] = [];
  const seen = new Set<string>();
  for (const row of value.data) {
    if (!user(row) || !exact(row as unknown as Record<string, unknown>, userKeys) || seen.has(row.id)
      || (query.role !== null && row.role !== query.role) || (query.status !== null && row.status !== query.status)) invalidPassportResponse();
    const prev = data.at(-1);
    if (prev) {
      const a = prev[query.sort], b = row[query.sort];
      if (query.order === 'asc' ? a > b || (a === b && prev.id > row.id) : a < b || (a === b && prev.id < row.id)) invalidPassportResponse();
    }
    seen.add(row.id);
    data.push(row);
  }
  return { data, total: value.total };
}
export function parsePassportUserDetail(value: unknown, expectedId: string): PassportUserDetail {
  if (!object(value) || !exact(value, detailKeys) || !user(value) || value.id !== expectedId || !unsigned(value.iamRevision) || value.iamRevision < 1
    || !unsigned(value.userControlRevision) || !unsigned(value.authzRevision) || !Array.isArray(value.effectiveCapabilities)
    || !value.effectiveCapabilities.every(capability => ROLE_CAPABILITY_CEILINGS[value.role].includes(capability))) invalidPassportResponse();
  const parsed = parseReplaceUserGrantsCommand({ expectedIamRevision: value.iamRevision,
    expectedUserControlRevision: value.userControlRevision, expectedAuthzRevision: value.authzRevision, reason: 'Read', grants: value.grants });
  if (!parsed) invalidPassportResponse();
  const effective = value.effectiveAccess === 'active' ? parsed.grants.filter(grant => ROLE_CAPABILITY_CEILINGS[value.role].includes(grant.capability)
    && (grant.performanceIds === null || grant.performanceIds.length > 0)).map(grant => grant.capability) : [];
  const actual = value.effectiveCapabilities;
  if (new Set(actual).size !== effective.length || actual.length !== effective.length
    || !effective.every(capability => actual.includes(capability))) invalidPassportResponse();
  return { ...value, grants: parsed.grants } as PassportUserDetail;
}
