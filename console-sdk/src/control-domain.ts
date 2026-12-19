import {
  parseAdminIdentity, parseBanUserCommand, parseUnbanUserCommand, parseSetUserRoleCommand,
  parseReplaceUserGrantsCommand, parseUserControlReceipt, parseGrantControlReceipt, parseRole,
} from '@lwcc/contracts/v2';
import type {
  AdminCapability, AdminGrant, AdminIdentity, AdminOperationStatus, BanUserCommand, UnbanUserCommand,
  SetUserRoleCommand, ReplaceUserGrantsCommand, SetPerformanceModerationCommand, SetGlobalModerationCommand,
  UserControlReceipt, UserRoleReceipt, GrantControlReceipt, ModerationPolicyReceipt, Role,
} from '@lwcc/contracts/v2';
import {
  parseAdminOperationLookup, parseAdminUserDetail, parseUserRoleReceipt, parseE6OperationStatus,
} from '@lwcc/contracts/admin-control-v2';
import type { E6Action } from '@lwcc/contracts/admin-control-v2';
import { consoleHost } from './host.ts';
import type { ConsoleApiError, ConsoleCommandContext } from './host.ts';

// Platform user/grant actions plus contract-level E6 policy actions.
// Policy endpoint paths come from frozen admin-control-v2; site UI modules live in
// @lwcc/hengshan-park-console. Both consumers share one domain mapping so the
// control runtime does not fork.
export type ControlInput = { action: E6Action; targetId: string | null; command: unknown };
export type ControlCommand = BanUserCommand | UnbanUserCommand | SetUserRoleCommand | ReplaceUserGrantsCommand
  | SetPerformanceModerationCommand | SetGlobalModerationCommand;
export type ControlReceipt = UserControlReceipt | UserRoleReceipt | GrantControlReceipt | ModerationPolicyReceipt;
export type PreparedControl = {
  readonly handle: string;
  readonly action: E6Action;
  readonly targetId: string | null;
  readonly command: ControlCommand;
  readonly key: string;
};

type IdentityAction = 'users:ban' | 'users:unban' | 'grants:manage' | 'grants:replace';
const capabilities: Readonly<Record<IdentityAction, AdminCapability>> = Object.freeze({
  'users:ban': 'users:suspend', 'users:unban': 'users:suspend',
  'grants:manage': 'grants:manage', 'grants:replace': 'grants:manage',
});
function identityAction(action: E6Action): IdentityAction | null {
  switch (action) {
    case 'users:ban':
    case 'users:unban':
    case 'grants:manage':
    case 'grants:replace':
      return action;
    default:
      return null;
  }
}

type Failure = 'input' | 'response' | 'permission';
function apiError(statusCode: number, code: string, message: string): ConsoleApiError {
  return new (consoleHost().AdminApiError)(statusCode, code, message);
}
function failure(kind: Failure): never {
  if (kind === 'input') throw apiError(400, 'validation_failed', 'Control input is invalid.');
  if (kind === 'permission') throw apiError(403, 'forbidden', 'Control permission is required.');
  throw apiError(502, 'invalid_response', 'Control response is invalid.');
}

function validated<T>(read: () => T | null, kind: Failure): T {
  try {
    const value = read();
    if (value !== null) return value;
  } catch { /* Parser exceptions must not expose response or input contents. */ }
  return failure(kind);
}

function commandFor(action: E6Action, command: unknown, targetRole?: Role): ControlCommand | null {
  const identity = identityAction(action);
  if (!identity) return null;
  switch (identity) {
    case 'users:ban': return parseBanUserCommand(command);
    case 'users:unban': return parseUnbanUserCommand(command);
    case 'grants:manage': return parseSetUserRoleCommand(command);
    case 'grants:replace': return targetRole !== undefined && !parseRole(targetRole)
      ? null : parseReplaceUserGrantsCommand(command, targetRole);
  }
}

export function canControl(identity: unknown, action: E6Action, targetId: string | null): boolean {
  try {
    const lookup = parseAdminOperationLookup({ action, targetId });
    const current = parseAdminIdentity(identity);
    if (!lookup || !current || current.role !== 'admin') return false;
    const kind = identityAction(lookup.action);
    if (!kind) return false;
    const capability = capabilities[kind];
    return current.capabilities.includes(capability) && current.grants.some(grant => grant.capability === capability
      && grant.performanceIds === null);
  } catch { return false; }
}

export function parseControlInput(input: ControlInput, identity: AdminIdentity, targetRole?: Role): ControlInput & { command: ControlCommand } {
  const parsed = validated(() => {
    const lookup = parseAdminOperationLookup({ action: input.action, targetId: input.targetId });
    const command = lookup && commandFor(lookup.action, input.command, targetRole);
    return lookup && command ? { ...lookup, command } : null;
  }, 'input');
  if (!canControl(identity, parsed.action, parsed.targetId)) failure('permission');
  return parsed;
}

export function controlEndpoint(action: E6Action, targetId: string | null): { path: string; method: 'POST' | 'PUT' } {
  const lookup = validated(() => parseAdminOperationLookup({ action, targetId }), 'input');
  const identity = identityAction(lookup.action);
  if (!identity) return failure('input');
  switch (identity) {
    case 'users:ban': return { path: `/api/admin/users/${lookup.targetId}/ban`, method: 'POST' };
    case 'users:unban': return { path: `/api/admin/users/${lookup.targetId}/unban`, method: 'POST' };
    case 'grants:manage': return { path: `/api/admin/users/${lookup.targetId}/role`, method: 'PUT' };
    case 'grants:replace': return { path: `/api/admin/users/${lookup.targetId}/grants`, method: 'PUT' };
  }
}

export function controlResource(action: E6Action, targetId: string | null):
  { kind: 'user' | 'performance'; id: string } | { kind: 'system' } {
  const lookup = validated(() => parseAdminOperationLookup({ action, targetId }), 'input');
  if (!identityAction(lookup.action)) return failure('input');
  return { kind: 'user', id: lookup.targetId! };
}

function sameGrants(actual: readonly AdminGrant[], expected: readonly AdminGrant[]): boolean {
  return actual.length === expected.length && actual.every(grant => {
    const wanted = expected.find(item => item.capability === grant.capability);
    return wanted !== undefined && (grant.performanceIds === null ? wanted.performanceIds === null
      : wanted.performanceIds !== null && grant.performanceIds.length === wanted.performanceIds.length
        && grant.performanceIds.every(id => wanted.performanceIds!.includes(id)));
  });
}

function receiptFor(value: unknown, input: ControlInput): ControlReceipt | null {
  const lookup = parseAdminOperationLookup({ action: input.action, targetId: input.targetId });
  const command = lookup && commandFor(lookup.action, input.command);
  if (!lookup || !command) return null;
  if (!identityAction(lookup.action)) return null;
  const receipt = lookup.action === 'users:ban' || lookup.action === 'users:unban' ? parseUserControlReceipt(value)
    : lookup.action === 'grants:manage' ? parseUserRoleReceipt(value)
      : lookup.action === 'grants:replace' ? parseGrantControlReceipt(value) : null;
  if (!receipt || receipt.action !== lookup.action) return null;
  if (!('userId' in receipt)) return null;
  if (receipt.userId !== lookup.targetId || !('expectedUserControlRevision' in command)
    || receipt.userControlRevision !== command.expectedUserControlRevision + 1) return null;
  if ('expectedAuthzRevision' in command && receipt.authzRevision <= command.expectedAuthzRevision) return null;
  if ('requestedRole' in receipt && (!('role' in command) || receipt.requestedRole !== command.role)) return null;
  if ('grants' in receipt && (!('grants' in command) || receipt.iamRevision !== command.expectedIamRevision
    || !sameGrants(receipt.grants, command.grants))) return null;
  return receipt;
}

function conflict(): never {
  throw apiError(409, 'conflict', 'Control facts changed.');
}

export function readIdentityPath(parsed: ControlInput): string {
  if (!parsed.targetId || !identityAction(parsed.action)) return failure('input');
  return `/api/admin/users/${parsed.targetId}`;
}

export function absorbIdentityRead(input: ControlInput, identity: AdminIdentity, value: unknown, context: ConsoleCommandContext) {
  const parsed = parseControlInput(input, identity);
  const detail = parseAdminUserDetail(value, parsed.targetId!);
  if (!detail) failure('response');
  const next = parseControlInput(input, identity, detail.role);
  const command = next.command;
  if (!('expectedUserControlRevision' in command) || command.expectedUserControlRevision !== detail.control.userControlRevision
    || detail.control.syncState === 'sync_pending') conflict();
  if ('expectedIamRevision' in command && (command.expectedIamRevision !== detail.iamRevision
    || command.expectedAuthzRevision !== detail.authzRevision || detail.authzRevision !== context.identity.authzRevision)) conflict();
  return next;
}

export const identityControlDomain = Object.freeze({
  parseControlInput, controlEndpoint, controlResource, canControl, confirmControlReceipt, confirmControlOperation,
  readPath: readIdentityPath,
  absorbRead: absorbIdentityRead,
});

export function confirmControlReceipt(value: unknown, input: ControlInput): ControlReceipt {
  return validated(() => receiptFor(value, input), 'response');
}

export function confirmControlOperation(value: unknown, input: ControlInput, operationId?: string): AdminOperationStatus {
  return validated(() => {
    const operation = parseE6OperationStatus(value, { action: input.action, targetId: input.targetId,
      ...(operationId === undefined ? {} : { operationId }) });
    return operation && receiptFor(operation.receipt, input) ? operation : null;
  }, 'response');
}
