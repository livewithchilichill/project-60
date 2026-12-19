import {
  COMMUNITY_CONTRACT_VERSION, COMMAND_DIGEST_PATTERN, parseSessionIdentity,
  parseApprovePostCommand, parseRejectPostCommand, parseFlagPostCommand, parseHidePostCommand, parseRestorePostCommand,
  parseBanUserCommand, parseUnbanUserCommand, parseSetUserRoleCommand, parseReplaceUserGrantsCommand,
  parseSetPerformanceModerationCommand, parseSetGlobalModerationCommand, parseBatchModerationCommand,
} from './v2.ts';
import type {
  SessionIdentity, ApprovePostCommand, RejectPostCommand, FlagPostCommand, HidePostCommand, RestorePostCommand,
  BanUserCommand, UnbanUserCommand, SetUserRoleCommand, ReplaceUserGrantsCommand,
  SetPerformanceModerationCommand, SetGlobalModerationCommand, BatchModerationCommand,
  TrustedStepUpProof,
} from './v2.ts';
import { parseTriageReportCommand } from './reports-v2.ts';
import type { TriageReportCommand } from './reports-v2.ts';
import {
  parseApproveCommentCommand, parseRejectCommentCommand, parseFlagCommentCommand,
  parseHideCommentCommand, parseRestoreCommentCommand,
} from './comments-moderation-v2.ts';
import type {
  ApproveCommentCommand, RejectCommentCommand, FlagCommentCommand, HideCommentCommand, RestoreCommentCommand,
} from './comments-moderation-v2.ts';
import {
  parseTriageAppealCommand, parseReviewAppealCommand, parseResolveHiddenAppealCommand,
} from './appeals-v2.ts';
import type {
  TriageAppealCommand, ReviewAppealCommand, ResolveHiddenAppealCommand,
} from './appeals-v2.ts';
import {
  parseAdminMediaRetryCommand, parseAdminMediaReconcileCommand,
} from './media-v2.ts';
import type {
  AdminMediaRetryCommand, AdminMediaReconcileCommand,
} from './media-v2.ts';
import { parseMotionCreditGrantCommand, parseMotionPolicyUpdateCommand } from './motion-v2.ts';
import type { MotionCreditGrantCommand, MotionPolicyUpdateCommand } from './motion-v2.ts';
import {
  IDENTITY_PROVIDER_IDS, IDENTITY_SCHEMA_VERSION,
  parseAdminIdentityProviderSecretCommand, parseAdminIdentityProviderUpdateCommand,
} from './identity-v2.ts';
import type {
  AdminIdentityProviderSecretCommand, AdminIdentityProviderUpdateCommand, IdentityProviderId,
} from './identity-v2.ts';
// EMAIL_VERIFICATION_FREEZE §6: additive email-policy branch (passkeyReset R7
// precedent — same action, same resource kind, id pinned to 'email-policy').
import { EMAIL_POLICY_RESOURCE_ID, parseAdminEmailPolicyUpdateCommand } from './identity-email-v2.ts';
import type { AdminEmailPolicyUpdateCommand } from './identity-email-v2.ts';

export const ADMIN_STEP_UP_ENDPOINTS = Object.freeze({
  csrf: '/api/admin/csrf',
  readiness: '/api/admin/step-up/readiness',
  challenges: '/api/admin/step-up/challenges',
  verifyPassword: '/api/admin/step-up/verify-password',
});
export const ADMIN_STEP_UP_REFERENCE_HEADER = 'X-LWCC-Step-Up-Reference' as const;
export const ADMIN_STEP_UP_MAX_AGE_MS = 300_000;
// Canonical unpadded base64url for exactly 32 random bytes.
export const ADMIN_STEP_UP_REFERENCE_PATTERN = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;

// P3 (addendum R7): passkey recovery rides the EXISTING identity:system:update
// step-up action — no new admin action and no CHECK-table rebuild. The command
// union gains this additive branch; action and resource kind stay unchanged.
// resource.id binds to the target userId (the motion:credit:grant userDid pattern),
// so the proof is replay-bound to exactly the user whose passkeys are cleared.
export interface AdminPasskeyResetCommand {
  userId: string;
  reason: string;
}
const PASSKEY_RESET_USER_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_:-]{0,127}$/;
export function parseAdminPasskeyResetCommand(value: unknown): AdminPasskeyResetCommand | null {
  if (!exact(value, ['userId', 'reason'])) return null;
  if (typeof value.userId !== 'string' || !PASSKEY_RESET_USER_ID_PATTERN.test(value.userId)) return null;
  if (typeof value.reason !== 'string' || value.reason.length < 1 || value.reason.length > 1000 || !/\S/.test(value.reason)) return null;
  return { userId: value.userId, reason: value.reason };
}

// Additive receipt for the passkey-reset branch (no provider / system revision
// change: the command clears passkey rows only, never role/status, no outbox).
export interface AdminPasskeyResetReceipt {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof IDENTITY_SCHEMA_VERSION;
  ok: true;
  userId: string;
  deletedCount: number;
  updatedAt: string;
}
export function parseAdminPasskeyResetReceipt(value: unknown): AdminPasskeyResetReceipt | null {
  if (!exact(value, ['contractVersion', 'schemaVersion', 'ok', 'userId', 'deletedCount', 'updatedAt'])
    || value.contractVersion !== COMMUNITY_CONTRACT_VERSION || value.schemaVersion !== IDENTITY_SCHEMA_VERSION
    || value.ok !== true || typeof value.userId !== 'string' || !PASSKEY_RESET_USER_ID_PATTERN.test(value.userId)
    || !integer(value.deletedCount, 0) || typeof value.updatedAt !== 'string'
    || !Number.isFinite(Date.parse(value.updatedAt))) return null;
  return clone(value) as unknown as AdminPasskeyResetReceipt;
}

type Intent =
  | { action: 'posts:approve'; resource: { kind: 'post'; id: string }; command: ApprovePostCommand }
  | { action: 'posts:reject'; resource: { kind: 'post'; id: string }; command: RejectPostCommand }
  | { action: 'posts:flag'; resource: { kind: 'post'; id: string }; command: FlagPostCommand }
  | { action: 'posts:hide'; resource: { kind: 'post'; id: string }; command: HidePostCommand }
  | { action: 'posts:restore'; resource: { kind: 'post'; id: string }; command: RestorePostCommand }
  | { action: 'comments:approve'; resource: { kind: 'comment'; id: string }; command: ApproveCommentCommand }
  | { action: 'comments:reject'; resource: { kind: 'comment'; id: string }; command: RejectCommentCommand }
  | { action: 'comments:flag'; resource: { kind: 'comment'; id: string }; command: FlagCommentCommand }
  | { action: 'comments:hide'; resource: { kind: 'comment'; id: string }; command: HideCommentCommand }
  | { action: 'comments:restore'; resource: { kind: 'comment'; id: string }; command: RestoreCommentCommand }
  | { action: 'users:ban'; resource: { kind: 'user'; id: string }; command: BanUserCommand }
  | { action: 'users:unban'; resource: { kind: 'user'; id: string }; command: UnbanUserCommand }
  | { action: 'grants:manage'; resource: { kind: 'user'; id: string }; command: SetUserRoleCommand }
  | { action: 'grants:replace'; resource: { kind: 'user'; id: string }; command: ReplaceUserGrantsCommand }
  | { action: 'performance:manage'; resource: { kind: 'performance'; id: string }; command: SetPerformanceModerationCommand }
  | { action: 'moderation:configure'; resource: { kind: 'system' }; command: SetGlobalModerationCommand }
  | { action: 'moderation:batch'; resource: { kind: 'batch'; id: string }; command: BatchModerationCommand }
  | { action: 'reports:triage'; resource: { kind: 'report'; id: string }; command: TriageReportCommand }
  | { action: 'appeals:triage'; resource: { kind: 'appeal'; id: string }; command: TriageAppealCommand }
  | { action: 'appeals:review'; resource: { kind: 'appeal'; id: string }; command: ReviewAppealCommand }
  | { action: 'appeals:resolve'; resource: { kind: 'appeal'; id: string }; command: ResolveHiddenAppealCommand }
  | { action: 'media:retry'; resource: { kind: 'media_task'; id: string }; command: AdminMediaRetryCommand }
  | { action: 'media:reconcile'; resource: { kind: 'media_task'; id: string }; command: AdminMediaReconcileCommand }
  | { action: 'motion:policy:update'; resource: { kind: 'motion_policy'; id: 'global' }; command: MotionPolicyUpdateCommand }
  | { action: 'motion:credit:grant'; resource: { kind: 'motion_credit'; id: string }; command: MotionCreditGrantCommand }
  // BA-4 cutover: the S6-SYSTEM-01 local pin (apps/api/src/identity-stepup.ts,
  // apps/admin/src/identity-system-transport.ts) is absorbed here verbatim; the
  // canonical digest bytes are unchanged (frozen golden vectors in the test suite).
  | { action: 'identity:system:update'; resource: { kind: 'identity_provider'; id: IdentityProviderId }; command: AdminIdentityProviderUpdateCommand | AdminIdentityProviderSecretCommand }
  // P3 (addendum R7): additive passkey-reset branch. The resource kind stays
  // identity_provider (no new kind / CHECK chain); id binds to the target userId.
  | { action: 'identity:system:update'; resource: { kind: 'identity_provider'; id: string }; command: AdminPasskeyResetCommand }
  // EMAIL_VERIFICATION_FREEZE §6: additive email-policy branch. Resource kind
  // stays identity_provider; id is the fixed 'email-policy' literal.
  | { action: 'identity:system:update'; resource: { kind: 'identity_provider'; id: typeof EMAIL_POLICY_RESOURCE_ID }; command: AdminEmailPolicyUpdateCommand };

// Private admin transport only. Identity and operation key are supplied by trusted context/headers.
export type StepUpChallengeInput = Intent & { contractVersion: typeof COMMUNITY_CONTRACT_VERSION };
export interface StepUpVerifyPasswordInput {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  reference: string;
  password: string;
}
export interface StepUpChallengeResponse {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  reference: string;
  action: TrustedStepUpProof['action'];
  resource: TrustedStepUpProof['resource'];
  commandDigest: string;
  status: 'issued' | 'verified';
  verifiedAt: number | null;
  expiresAt: number;
}
export interface AdminCsrfResponse {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  identity: SessionIdentity;
  authzRevision: number;
  expiresAt: number;
  csrfToken: string;
}
export type StepUpReadinessResponse = { contractVersion: typeof COMMUNITY_CONTRACT_VERSION; method: 'password' } & (
  | { available: true; reason: null }
  | { available: false; reason: 'password_credentials_unavailable' | 'service_not_ready' }
);

function exact(value: unknown, keys: readonly string[]): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)
    && Reflect.ownKeys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}
function integer(value: unknown, minimum = 1): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= minimum;
}
function resource(value: unknown, kind: string): value is TrustedStepUpProof['resource'] {
  return kind === 'system' ? exact(value, ['kind']) && value.kind === kind
    : exact(value, ['kind', 'id']) && value.kind === kind && typeof value.id === 'string'
      && /^[A-Za-z0-9][A-Za-z0-9_:-]{0,127}$/.test(value.id);
}
function clone<T>(value: T): T { return JSON.parse(JSON.stringify(value)) as T; }
export function isStepUpReference(value: unknown): value is string {
  return typeof value === 'string' && ADMIN_STEP_UP_REFERENCE_PATTERN.test(value);
}

export function parseStepUpChallengeInput(value: unknown): StepUpChallengeInput | null {
  if (!exact(value, ['contractVersion', 'action', 'resource', 'command'])
    || value.contractVersion !== COMMUNITY_CONTRACT_VERSION) return null;
  let command: Intent['command'] | null;
  let kind: string;
  switch (value.action) {
    case 'posts:approve': kind = 'post'; command = parseApprovePostCommand(value.command); break;
    case 'posts:reject': kind = 'post'; command = parseRejectPostCommand(value.command); break;
    case 'posts:flag': kind = 'post'; command = parseFlagPostCommand(value.command); break;
    case 'posts:hide': kind = 'post'; command = parseHidePostCommand(value.command); break;
    case 'posts:restore': kind = 'post'; command = parseRestorePostCommand(value.command); break;
    case 'comments:approve': kind = 'comment'; command = parseApproveCommentCommand(value.command); break;
    case 'comments:reject': kind = 'comment'; command = parseRejectCommentCommand(value.command); break;
    case 'comments:flag': kind = 'comment'; command = parseFlagCommentCommand(value.command); break;
    case 'comments:hide': kind = 'comment'; command = parseHideCommentCommand(value.command); break;
    case 'comments:restore': kind = 'comment'; command = parseRestoreCommentCommand(value.command); break;
    case 'users:ban': kind = 'user'; command = parseBanUserCommand(value.command); break;
    case 'users:unban': kind = 'user'; command = parseUnbanUserCommand(value.command); break;
    case 'grants:manage': kind = 'user'; command = parseSetUserRoleCommand(value.command); break;
    case 'grants:replace': kind = 'user'; command = parseReplaceUserGrantsCommand(value.command); break;
    case 'performance:manage': kind = 'performance'; command = parseSetPerformanceModerationCommand(value.command); break;
    case 'moderation:configure': kind = 'system'; command = parseSetGlobalModerationCommand(value.command); break;
    case 'moderation:batch': kind = 'batch'; command = parseBatchModerationCommand(value.command); break;
    case 'reports:triage': kind = 'report'; command = parseTriageReportCommand(value.command); break;
    case 'appeals:triage': kind = 'appeal'; command = parseTriageAppealCommand(value.command); break;
    case 'appeals:review': kind = 'appeal'; command = parseReviewAppealCommand(value.command); break;
    case 'appeals:resolve': kind = 'appeal'; command = parseResolveHiddenAppealCommand(value.command); break;
    case 'media:retry': kind = 'media_task'; command = parseAdminMediaRetryCommand(value.command); break;
    case 'media:reconcile': kind = 'media_task'; command = parseAdminMediaReconcileCommand(value.command); break;
    case 'motion:policy:update': kind = 'motion_policy'; command = parseMotionPolicyUpdateCommand(value.command); break;
    case 'motion:credit:grant': kind = 'motion_credit'; command = parseMotionCreditGrantCommand(value.command); break;
    case 'identity:system:update': kind = 'identity_provider';
      command = parseAdminIdentityProviderUpdateCommand(value.command)
        ?? parseAdminIdentityProviderSecretCommand(value.command)
        ?? parseAdminPasskeyResetCommand(value.command)
        ?? parseAdminEmailPolicyUpdateCommand(value.command); break;
    default: return null;
  }
  // P3 (addendum R7): the passkey-reset branch binds resource.id to the target
  // userId; the provider update/secret branches keep the frozen platform-id binding
  // byte-for-byte (golden digests unchanged).
  const passkeyReset = value.action === 'identity:system:update' && command !== null
    && Object.hasOwn(command, 'userId') && !Object.hasOwn(command, 'provider');
  // EMAIL_VERIFICATION_FREEZE §6: the email-policy branch binds resource.id to
  // the fixed 'email-policy' literal; provider update/secret/passkey-reset
  // bindings stay byte-for-byte (golden digests unchanged).
  const emailPolicy = value.action === 'identity:system:update' && command !== null
    && Object.hasOwn(command, 'patch') && Object.hasOwn(command, 'expectedRevision')
    && !Object.hasOwn(command, 'provider') && !Object.hasOwn(command, 'userId');
  if (!command || !resource(value.resource, kind)
    || (value.action === 'moderation:batch' && (value.resource as { id: string }).id !== (command as BatchModerationCommand).batchId)
    || (value.action === 'media:reconcile' && (value.resource as { id: string }).id !== (command as AdminMediaReconcileCommand).scopeId)
    || (value.action === 'motion:policy:update' && (value.resource as { id: string }).id !== 'global')
    || (value.action === 'motion:credit:grant' && (value.resource as { id: string }).id !== (command as MotionCreditGrantCommand).userDid)
    || (passkeyReset && (value.resource as { id: string }).id !== (command as AdminPasskeyResetCommand).userId)
    || (emailPolicy && (value.resource as { id: string }).id !== EMAIL_POLICY_RESOURCE_ID)
    // Strengthening over the deleted local pin: the resource id must equal the
    // command's own provider, and must be a frozen platform id.
    || (value.action === 'identity:system:update' && !passkeyReset && !emailPolicy
      && (!(IDENTITY_PROVIDER_IDS as readonly string[]).includes((value.resource as { id: string }).id)
        || (value.resource as { id: string }).id !== (command as AdminIdentityProviderUpdateCommand).provider))) return null;
  return { contractVersion: COMMUNITY_CONTRACT_VERSION, action: value.action, resource: clone(value.resource), command } as StepUpChallengeInput;
}

export function parseStepUpVerifyPasswordInput(value: unknown): StepUpVerifyPasswordInput | null {
  if (!exact(value, ['contractVersion', 'reference', 'password']) || value.contractVersion !== COMMUNITY_CONTRACT_VERSION
    || !isStepUpReference(value.reference) || typeof value.password !== 'string'
    || value.password.length < 12 || value.password.length > 128) return null;
  // Password bytes are preserved, never trimmed or Unicode-normalized.
  return { contractVersion: COMMUNITY_CONTRACT_VERSION, reference: value.reference, password: value.password };
}

const resourceKinds: Record<TrustedStepUpProof['action'], string> = {
  'posts:approve': 'post', 'posts:reject': 'post', 'posts:flag': 'post', 'posts:hide': 'post', 'posts:restore': 'post',
  'comments:approve': 'comment', 'comments:reject': 'comment', 'comments:flag': 'comment', 'comments:hide': 'comment', 'comments:restore': 'comment',
  'users:ban': 'user', 'users:unban': 'user', 'grants:manage': 'user', 'grants:replace': 'user',
  'performance:manage': 'performance', 'moderation:configure': 'system', 'moderation:batch': 'batch',
  'reports:triage': 'report',
  'appeals:triage': 'appeal', 'appeals:review': 'appeal', 'appeals:resolve': 'appeal',
  'media:retry': 'media_task', 'media:reconcile': 'media_task',
  'motion:policy:update': 'motion_policy', 'motion:credit:grant': 'motion_credit',
  'identity:system:update': 'identity_provider',
};
export function parseStepUpChallengeResponse(value: unknown): StepUpChallengeResponse | null {
  if (!exact(value, ['contractVersion', 'reference', 'action', 'resource', 'commandDigest', 'status', 'verifiedAt', 'expiresAt'])
    || value.contractVersion !== COMMUNITY_CONTRACT_VERSION || !isStepUpReference(value.reference)
    || typeof value.action !== 'string' || !Object.hasOwn(resourceKinds, value.action)
    || !resource(value.resource, resourceKinds[value.action as TrustedStepUpProof['action']])
    || typeof value.commandDigest !== 'string' || !COMMAND_DIGEST_PATTERN.test(value.commandDigest)
    || !integer(value.expiresAt)
    || (value.status === 'issued' ? value.verifiedAt !== null
      : value.status !== 'verified' || !integer(value.verifiedAt, 0)
        || value.expiresAt <= value.verifiedAt || value.expiresAt - value.verifiedAt > ADMIN_STEP_UP_MAX_AGE_MS)) return null;
  return clone(value) as unknown as StepUpChallengeResponse;
}
export function parseStepUpReadinessResponse(value: unknown): StepUpReadinessResponse | null {
  if (!exact(value, ['contractVersion', 'method', 'available', 'reason'])
    || value.contractVersion !== COMMUNITY_CONTRACT_VERSION || value.method !== 'password'
    || (value.available === true ? value.reason !== null : value.available !== false
      || !['password_credentials_unavailable', 'service_not_ready'].includes(value.reason as string))) return null;
  return clone(value) as unknown as StepUpReadinessResponse;
}
export function parseAdminCsrfResponse(value: unknown): AdminCsrfResponse | null {
  if (!exact(value, ['contractVersion', 'identity', 'authzRevision', 'expiresAt', 'csrfToken'])
    || value.contractVersion !== COMMUNITY_CONTRACT_VERSION || !integer(value.authzRevision)
    || !integer(value.expiresAt) || !isStepUpReference(value.csrfToken)) return null;
  const identity = parseSessionIdentity(value.identity);
  if (!identity || identity.role === 'user' || /[\p{Cc}\p{Cf}]/u.test(identity.user.displayName)) return null;
  return { contractVersion: COMMUNITY_CONTRACT_VERSION, identity, authzRevision: value.authzRevision,
    expiresAt: value.expiresAt, csrfToken: value.csrfToken };
}

function sortedJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(sortedJson).join(',')}]`;
  const record = value as Record<string, unknown>;
  return `{${Object.keys(record).sort().map(key => `${JSON.stringify(key)}:${sortedJson(record[key])}`).join(',')}}`;
}
// The server hashes this text with SHA-256. Batch digest excludes its own digest field.
export function canonicalStepUpCommand(value: unknown): string | null {
  const input = parseStepUpChallengeInput(value);
  if (!input) return null;
  return sortedJson(input.action === 'moderation:batch'
    ? { contractVersion: input.contractVersion, batchId: input.command.batchId, items: input.command.items }
    : input);
}
