import type { CrudFilter, CrudSort } from '@refinedev/core';
import { COMMUNITY_IDENTIFIER_PATTERN } from '@lwcc/contracts/v2';
import {
  decodeAdminUserQueryParameters, decodeAdminAuditQueryParameters, decodeAdminOperationLookupParameters,
} from '@lwcc/contracts/admin-control-v2';
import type { AdminUserQuery, AdminAuditQuery } from '@lwcc/contracts/admin-control-v2';
import { AdminApiError } from './api.ts';

type Pagination = { currentPage?: number; pageSize?: number; mode?: string };

function invalid(): never {
  throw new AdminApiError(400, 'validation_failed', 'Invalid control query parameters.');
}

function queryParameters(pagination: Pagination | undefined, filters: CrudFilter[], sorters: CrudSort[],
  fields: readonly string[], sortFields: readonly string[]): URLSearchParams {
  const page = pagination?.currentPage ?? 1;
  const pageSize = pagination?.pageSize ?? 20;
  if (pagination?.mode !== undefined && pagination.mode !== 'server'
    || !Number.isSafeInteger(page) || !Number.isSafeInteger(pageSize)) invalid();
  const params = new URLSearchParams({ page: String(page), pageSize: String(pageSize) });
  const seen = new Set<string>();
  for (const filter of filters) {
    if (!filter || !('field' in filter) || filter.operator !== 'eq' || !fields.includes(filter.field)
      || seen.has(filter.field) || typeof filter.value !== 'string') invalid();
    params.set(filter.field, filter.value);
    seen.add(filter.field);
  }
  if (sorters.length > 1) invalid();
  for (const sorter of sorters) {
    if (!sorter || !sortFields.includes(sorter.field) || !['asc', 'desc'].includes(sorter.order)) invalid();
    params.set('sort', sorter.field);
    params.set('order', sorter.order);
  }
  return params;
}

function canonicalParameters(query: AdminUserQuery | AdminAuditQuery): URLSearchParams {
  const params = new URLSearchParams();
  for (const [field, value] of Object.entries(query)) {
    if (value !== null) params.set(field, String(value));
  }
  return params;
}

export function usersQuery(pagination?: Pagination, filters: CrudFilter[] = [], sorters: CrudSort[] = []): {
  path: string; query: AdminUserQuery;
} {
  const query = decodeAdminUserQueryParameters(queryParameters(pagination, filters, sorters,
    ['q', 'role', 'status'], ['createdAt', 'id']));
  if (!query) invalid();
  return { path: `/api/admin/users?${canonicalParameters(query)}`, query };
}

export function auditQuery(pagination?: Pagination, filters: CrudFilter[] = [], sorters: CrudSort[] = []): {
  path: string; query: AdminAuditQuery;
} {
  const query = decodeAdminAuditQueryParameters(queryParameters(pagination, filters, sorters,
    ['actorId', 'action', 'targetKind', 'targetId'], ['appliedAt', 'id']));
  if (!query) invalid();
  return { path: `/api/admin/audit?${canonicalParameters(query)}`, query };
}

export function validateControlEndpoint(path: string, method: string): boolean {
  if (typeof path !== 'string' || typeof method !== 'string' || /[#\u0000-\u001f\u007f]/.test(path)) return false;
  const question = path.indexOf('?');
  const pathname = question === -1 ? path : path.slice(0, question);
  const rawQuery = question === -1 ? null : path.slice(question + 1);
  // Check the raw path before URL parsing can normalize traversal or encoded segments.
  if (!pathname.startsWith('/api/admin/') || /[%\\]/.test(pathname)) return false;
  if (rawQuery !== null) {
    try { decodeURIComponent(rawQuery.replace(/\+/g, ' ')); }
    catch { return false; }
  }
  const params = new URLSearchParams(rawQuery ?? '');
  if (pathname === '/api/admin/users' || pathname === '/api/admin/passport/users') {
    return method === 'GET' && decodeAdminUserQueryParameters(params) !== null;
  }
  if (pathname === '/api/admin/audit') return method === 'GET' && decodeAdminAuditQueryParameters(params) !== null;

  const segments = pathname.split('/');
  if (segments[3] === 'operations') {
    return method === 'GET' && segments.length === 5 && COMMUNITY_IDENTIFIER_PATTERN.test(segments[4])
      && decodeAdminOperationLookupParameters(params) !== null;
  }
  if (rawQuery !== null) return false;
  if (segments[3] === 'users' && COMMUNITY_IDENTIFIER_PATTERN.test(segments[4] ?? '')) {
    if (segments.length === 5) return method === 'GET';
    if (segments.length === 6) {
      if (segments[5] === 'ban' || segments[5] === 'unban') return method === 'POST';
      if (segments[5] === 'role' || segments[5] === 'grants') return method === 'PUT';
    }
  }
  return false;
}
