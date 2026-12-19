import { parseRole, COMMUNITY_IDENTIFIER_PATTERN, COMMAND_DIGEST_PATTERN } from '@lwcc/contracts/v2';
import { parseStepUpChallengeInput, canonicalStepUpCommand, isStepUpReference } from '@lwcc/contracts/admin-step-up-v2';
import type { StepUpChallengeInput } from '@lwcc/contracts/admin-step-up-v2';
import { canonicalRevokeSessionsIntent, parseRevokeSessionsIntent } from './session-revocation-intent.ts';
import { composeSiteActionPolicy } from './site-action-policy.ts';
import type { SiteActionPolicy } from './site-action-policy.ts';
import type { StepUpBinding } from './principal.ts';
// BA-4 §8: the identity:system:update intent joined the frozen admin-step-up-v2
// union (the S6-SYSTEM-01 local pin was absorbed verbatim, golden digests unchanged).
// 保留现有命令的冻结校验，强制退出使用单独定义的命令格式。
// Site command digests are computed by @lwcc/identity-protocol/step-up-command so
// identity and site packages agree without importing each other. Identity also owns
// the separate revoke-sessions intent shape, so this wrapper keeps hashing its
// canonical form (the protocol module handles the frozen contract union only).
export { stepUpEmbeddedDigest } from './step-up-command.ts';
export async function stepUpDigest(intent: StepUpChallengeInput): Promise<string> {
  const canonical = canonicalAdminStepUpIntent(intent);
  if (!canonical) throw new Error('Invalid step-up command');
  return [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical)))]
    .map(byte => byte.toString(16).padStart(2, '0')).join('');
}

export const STEP_UP_INTERNAL_PATHS = Object.freeze({
  context: '/internal/community/admin-context',
  create: '/internal/community/step-up/challenges',
  verify: '/internal/community/step-up/verify-password',
  resolve: '/internal/community/resolve-step-up',
});
export type { StepUpBinding };
export function parseAdminStepUpIntent(value: unknown): StepUpChallengeInput | null {
  return parseStepUpChallengeInput(value) ?? parseRevokeSessionsIntent(value);
}
export function canonicalAdminStepUpIntent(value: unknown): string | null {
  return canonicalStepUpCommand(value) ?? canonicalRevokeSessionsIntent(value);
}
export function exactObject(value: unknown, keys: readonly string[]): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value)
    && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)
    && Reflect.ownKeys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}
export function parseStepUpBinding(value: unknown, policy?: SiteActionPolicy): StepUpBinding | null {
  if (!exactObject(value, ['reference', 'userId', 'sessionPublicId', 'role', 'iamRevision', 'authzRevision',
    'idempotencyKey', 'intent', 'commandDigest', 'issuedAt', 'expiresAt']) || !isStepUpReference(value.reference)
    || typeof value.userId !== 'string' || !COMMUNITY_IDENTIFIER_PATTERN.test(value.userId)
    || typeof value.sessionPublicId !== 'string' || !COMMUNITY_IDENTIFIER_PATTERN.test(value.sessionPublicId)
    || !parseRole(value.role) || value.role === 'user'
    || ![value.iamRevision, value.authzRevision, value.issuedAt, value.expiresAt].every(item => typeof item === 'number' && Number.isSafeInteger(item) && item >= 1)
    || (value.expiresAt as number) <= (value.issuedAt as number) || (value.expiresAt as number) - (value.issuedAt as number) > 300000
    || typeof value.idempotencyKey !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/.test(value.idempotencyKey)
    || typeof value.commandDigest !== 'string' || !COMMAND_DIGEST_PATTERN.test(value.commandDigest)) return null;
  const intent = parseAdminStepUpIntent(value.intent);
  if (!intent) return null;
  // Volunteer bindings are allowed only for actions the injected site policy
  // declares volunteer-permitted; identity actions are never volunteer-allowed.
  if (value.role === 'volunteer' && !composeSiteActionPolicy(policy).volunteerAllowed(intent.action)) return null;
  return { reference: value.reference, userId: value.userId, sessionPublicId: value.sessionPublicId, role: value.role,
    iamRevision: value.iamRevision, authzRevision: value.authzRevision, idempotencyKey: value.idempotencyKey,
    intent, commandDigest: value.commandDigest, issuedAt: value.issuedAt, expiresAt: value.expiresAt } as StepUpBinding;
}
