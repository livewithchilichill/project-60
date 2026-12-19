import { COMMUNITY_CONTINUITY_HEADERS } from '@lwcc/contracts/community-session-v2';
import { configureConsoleHost } from '../src/host.ts';

export class AdminApiError extends Error {
  statusCode;
  code;
  requestId;
  diagnosticMessage = null;
  error;
  constructor(statusCode, code, message, requestId = null, detailCode) {
    super(message);
    this.name = 'AdminApiError';
    this.statusCode = statusCode;
    this.code = code;
    this.requestId = typeof requestId === 'string' && /^[A-Za-z0-9][A-Za-z0-9_:-]{0,127}$/.test(requestId)
      ? requestId : null;
    if (detailCode) this.error = { detailCode };
  }
}

export function canAccess(value, resource, action, target, modules) {
  if (typeof action !== 'string' || action === '') return false;
  if (target !== undefined && target !== null && (typeof target !== 'object' || Array.isArray(target))) return false;
  if (value === null || typeof value !== 'object') return false;
  const capabilities = Array.isArray(value.capabilities) ? value.capabilities : [];
  const declared = Array.isArray(modules)
    ? modules.find(entry => entry && entry.id === resource && entry.disabled !== true)
    : undefined;
  if (declared) return declared.capabilities.some(capability => capabilities.includes(capability));
  return typeof resource === 'string' && capabilities.includes(resource);
}

export const readCapabilities = Object.freeze({
  users: Object.freeze(['users:suspend', 'grants:manage']),
  audit: Object.freeze(['audit:read']),
});

export function continuityHeaders(context) {
  const identity = context.assertCurrent();
  return {
    [COMMUNITY_CONTINUITY_HEADERS.user]: identity.user.id,
    [COMMUNITY_CONTINUITY_HEADERS.session]: identity.sessionPublicId,
    [COMMUNITY_CONTINUITY_HEADERS.iamRevision]: String(identity.iamRevision),
    [COMMUNITY_CONTINUITY_HEADERS.authzRevision]: String(identity.authzRevision),
  };
}

export const testHost = Object.freeze({
  AdminApiError,
  canAccess,
  readCapabilities,
  continuityHeaders,
});

configureConsoleHost(testHost);
