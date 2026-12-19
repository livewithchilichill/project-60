import { COMMUNITY_IDENTIFIER_PATTERN, parseAdminIdentity, roleAllowsCapability } from '@lwcc/contracts/v2';
import type { AdminCapability } from '@lwcc/contracts/v2';
import { object } from './api.ts';

export const RESOURCES = ['moderation', 'reports', 'comment-moderation', 'appeals', 'performance-policies', 'moderation-policies', 'users', 'audit', 'media-ops', 'identity-system', 'motion-quota', 'bili-auth'] as const;
export type Resource = typeof RESOURCES[number];
// S6-SYSTEM-01: the identity system capability is declared locally (frozen contracts
// union cannot be extended here); it gates the command client-side against the admin
// ceiling capability, while the server enforces its own authorization.
export const IDENTITY_SYSTEM_ACTION = 'identity:system:update';
// S5-QUOTA-01: motion actions are part of the frozen contracts union (@lwcc/contracts/v2
// AdminAction + admin-step-up-v2), so they are consumed verbatim without a local pin.
export const MOTION_POLICY_UPDATE_ACTION = 'motion:policy:update';
export const MOTION_CREDIT_GRANT_ACTION = 'motion:credit:grant';
export const readCapabilities: Record<Resource, readonly AdminCapability[]> = {
  moderation: ['content:review', 'content:flag'], reports: ['content:review'], 'comment-moderation': ['content:review'],
  appeals: ['content:review'],
  'performance-policies': ['performance:manage'],
  'moderation-policies': ['moderation:configure'], users: ['users:suspend', 'grants:manage'], audit: ['audit:read'],
  'media-ops': ['moderation:configure'],
  'identity-system': ['moderation:configure'],
  'bili-auth': ['moderation:configure'],
  'motion-quota': ['moderation:configure'],
};
const actionCapabilities: Record<string, AdminCapability> = {
  approve: 'content:review', reject: 'content:review', flag: 'content:flag', hide: 'content:hide', restore: 'content:hide',
  'comments:approve': 'content:review', 'comments:reject': 'content:review', 'comments:flag': 'content:flag',
  'comments:hide': 'content:hide', 'comments:restore': 'content:hide',
  'appeals:triage': 'content:review', 'appeals:review': 'content:review', 'appeals:resolve': 'content:hide',
  start_triage: 'content:review', resolve: 'content:review', dismiss: 'content:review',
  ban: 'users:suspend', unban: 'users:suspend', 'replace-grants': 'grants:manage', 'set-role': 'grants:manage',
  'set-policy': 'performance:manage', 'set-global-policy': 'moderation:configure',
  'media:retry': 'moderation:configure', 'media:reconcile': 'moderation:configure',
  [IDENTITY_SYSTEM_ACTION]: 'moderation:configure',
  [MOTION_POLICY_UPDATE_ACTION]: 'moderation:configure',
  [MOTION_CREDIT_GRANT_ACTION]: 'moderation:configure',
};
const actionsByResource: Record<Resource, readonly string[]> = {
  moderation: ['approve', 'reject', 'flag', 'hide', 'restore'], reports: ['start_triage', 'resolve', 'dismiss'],
  'comment-moderation': ['comments:approve', 'comments:reject', 'comments:flag', 'comments:hide', 'comments:restore'],
  appeals: ['appeals:triage', 'appeals:review', 'appeals:resolve'],
  users: ['ban', 'unban', 'replace-grants', 'set-role'],
  'performance-policies': ['set-policy'], 'moderation-policies': ['set-global-policy'], audit: [],
  'media-ops': ['media:retry', 'media:reconcile'],
  'identity-system': [IDENTITY_SYSTEM_ACTION],
  'bili-auth': [IDENTITY_SYSTEM_ACTION],
  'motion-quota': [MOTION_POLICY_UPDATE_ACTION, MOTION_CREDIT_GRANT_ACTION],
};

// F-08: registry-derived projection for modules beyond the frozen RESOURCES tuple.
// The structural shape keeps authorization free of an import cycle with
// dashboard-module; the registry passes its own module list at every entry.
export interface ModuleCapabilityProjection {
  readonly id: string;
  readonly capabilities: readonly AdminCapability[];
  readonly disabled?: boolean;
}

// Both route and button guards consume this projection; it never authorizes a server write.
// Reports/comment-moderation/appeals: the client guards capability + role + grant existence only;
// performance scope is resolved and enforced server-side.
export function canAccess(value: unknown, resource: string | undefined, action: string, target?: unknown,
  modules?: readonly ModuleCapabilityProjection[]): boolean {
  const identity = parseAdminIdentity(value);
  if (!identity || !resource) return false;
  const name = resource as Resource;
  if (!RESOURCES.includes(name)) {
    // Extended module read gate: capability ceiling + declared capabilities + grant
    // existence (scope-agnostic). Commands stay server-authoritative through the
    // registry command whitelist; no client action map is synthesized here.
    const extended = modules?.find(entry => entry.id === resource && entry.disabled !== true);
    if (extended === undefined || (action !== 'list' && action !== 'show')) return false;
    return extended.capabilities.some((capability) => roleAllowsCapability(identity.role, capability)
      && identity.capabilities.includes(capability) && identity.grants.some((grant) => grant.capability === capability
        && (grant.performanceIds === null || grant.performanceIds.length > 0)));
  }
  if (name !== 'moderation' && name !== 'reports' && name !== 'comment-moderation' && name !== 'appeals'
    && name !== 'identity-system' && identity.role !== 'admin') return false;
  const reading = action === 'list' || action === 'show';
  if (!reading && !actionsByResource[name].includes(action)) return false;
  const capabilities = reading ? readCapabilities[name] : [actionCapabilities[action]];
  const performanceScoped = name === 'moderation' || name === 'performance-policies';
  const scopeAgnostic = name === 'reports' || name === 'comment-moderation' || name === 'appeals';
  if (target !== undefined && (!object(target) || (performanceScoped
    && (typeof target.performanceId !== 'string' || !COMMUNITY_IDENTIFIER_PATTERN.test(target.performanceId))))) return false;
  const allowed = capabilities.some((capability) => roleAllowsCapability(identity.role, capability)
    && identity.capabilities.includes(capability) && identity.grants.some((grant) => grant.capability === capability
      && (grant.performanceIds === null || scopeAgnostic || (performanceScoped && grant.performanceIds.length > 0
        && (target === undefined || (object(target) && typeof target.performanceId === 'string' && grant.performanceIds.includes(target.performanceId)))))));
  if (!allowed || reading) return allowed;
  if (name === 'reports') return true;
  // D4 self-recusal: staff never moderate their own comment (server enforces 403/not_found).
  if (name === 'comment-moderation') {
    return !object(target) || typeof target.authorId !== 'string' || target.authorId !== identity.user.id;
  }
  if (name === 'appeals') {
    if (object(target) && typeof target.authorId === 'string' && target.authorId === identity.user.id) return false;
    if (action === 'appeals:resolve' && identity.role !== 'admin') return false;
    if (action === 'appeals:review' && object(target) && typeof target.decisionKind === 'string' && target.decisionKind !== 'rejected') return false;
    if (action === 'appeals:resolve' && object(target) && typeof target.decisionKind === 'string' && target.decisionKind !== 'hidden') return false;
    return true;
  }
  if (name !== 'moderation') return name !== 'performance-policies' || target !== undefined;
  if (!object(target)) return false;
  if (action === 'hide') return identity.role === 'admin' && target.status === 'published';
  if (action === 'restore') return identity.role === 'admin' && target.status === 'hidden'
    && typeof target.authorId === 'string' && target.authorId !== identity.user.id;
  if (target.reviewState !== 'pending_review' || !['pending_review', 'published'].includes(String(target.status))) return false;
  return action === 'flag' || (typeof target.authorId === 'string' && target.authorId !== identity.user.id);
}

export function readWorkspace(hash: string, modules?: readonly ModuleCapabilityProjection[]): string {
  const value = hash.replace(/^#/, '');
  if (RESOURCES.includes(value as Resource)) return value;
  if (modules?.some(entry => entry.id === value)) return value;
  return 'moderation';
}

export function visibleWorkspaces(identity: unknown): readonly Resource[] {
  return RESOURCES.filter((resource) => canAccess(identity, resource, 'list'));
}
