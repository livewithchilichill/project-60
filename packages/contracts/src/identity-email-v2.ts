// EMAIL_VERIFICATION_FREEZE (2026-11-25): Passport email verification and the
// five-tier sensitive-operation policy. Additive surface — identity-v2 frozen
// bytes stay untouched; the admin step-up union gains one additive branch in
// admin-step-up-v2 (AdminEmailPolicyUpdateCommand, resource id 'email-policy').
// Parser idiom mirrors identity-v2: exact-key, getter-safe dataCopy, outlet
// re-validation on the server.
import { COMMUNITY_CONTRACT_VERSION } from './v2.ts';

export const EMAIL_SCHEMA_VERSION = 'lwcc.identity.email.v1' as const;
export const EMAIL_VERSION_HEADER = 'X-LWCC-Email-Version' as const;

// Frozen managed-operation set (freeze §4.1).
export const EMAIL_VERIFICATION_ACTIONS = Object.freeze([
  'password.change', 'email.change', 'profile.displayName', 'profile.avatar', 'identity.unlink',
] as const);
export type EmailVerificationAction = (typeof EMAIL_VERIFICATION_ACTIONS)[number];

// Frozen five-tier requirement set (freeze §0 ruling 6).
export const EMAIL_REQUIREMENTS = Object.freeze([
  'none', 'email', 'passkey', 'email_and_passkey', 'email_or_passkey',
] as const);
export type EmailRequirement = (typeof EMAIL_REQUIREMENTS)[number];

export const ACCOUNT_STEP_UP_HEADER = 'X-LWCC-Account-StepUp' as const;
export const EMAIL_POLICY_RESOURCE_ID = 'email-policy' as const;
export const ACCOUNT_STEP_UP_TTL_MS = 300_000;
export const EMAIL_CODE_TTL_SECONDS = 600;

// Seed defaults (freeze §5); Admin may change every row via the managed channel.
export const DEFAULT_EMAIL_POLICY: Readonly<Record<EmailVerificationAction, EmailRequirement>> = Object.freeze({
  'password.change': 'email_or_passkey',
  'email.change': 'none',
  'profile.displayName': 'none',
  'profile.avatar': 'none',
  'identity.unlink': 'email_or_passkey',
});

export type EmailPolicy = Record<EmailVerificationAction, EmailRequirement>;

export interface AccountSecurityState {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof EMAIL_SCHEMA_VERSION;
  email: { address: string | null; verified: boolean };
  factors: { email: boolean; passkey: boolean };
  policy: EmailPolicy;
}

export interface AccountEmailSendReceipt {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof EMAIL_SCHEMA_VERSION;
  ok: true;
  action: EmailVerificationAction;
  expiresAt: number;
}

export interface AccountStepUpRequest {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof EMAIL_SCHEMA_VERSION;
  action: EmailVerificationAction;
  method: 'password' | 'email' | 'passkey';
  password?: string;
  code?: string;
  response?: unknown;
}

export interface AccountStepUpReceipt {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof EMAIL_SCHEMA_VERSION;
  ok: true;
  proof: string;
}

export interface AccountEmailChangeStartRequest {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof EMAIL_SCHEMA_VERSION;
  newEmail: string;
}

export interface AccountEmailChangeStartReceipt {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof EMAIL_SCHEMA_VERSION;
  ok: true;
  expiresAt: number;
  oldEmailConfirmationRequired: boolean;
}

export interface AccountEmailChangeVerifyRequest {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof EMAIL_SCHEMA_VERSION;
  code: string;
  oldCode?: string;
}

export interface AccountEmailChangeReceipt {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof EMAIL_SCHEMA_VERSION;
  ok: true;
  email: string;
  verifiedAt: string;
}

// Admin managed-channel command (freeze §6): rides identity:system:update,
// resource { kind:'identity_provider', id:'email-policy' } — no new admin
// action, no CHECK-table rebuild (passkeyReset R7 precedent).
export interface AdminEmailPolicyUpdateCommand {
  expectedRevision: number;
  patch: Partial<EmailPolicy>;
  reason: string;
}

export interface AdminEmailPolicyReceipt {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof EMAIL_SCHEMA_VERSION;
  ok: true;
  revision: number;
  updatedAt: string;
}

// Admin read face (additive endpoint; the frozen AdminIdentitySystemConfig
// bytes stay untouched — policy rides its own GET/POST pair).
export interface AdminEmailPolicyState {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof EMAIL_SCHEMA_VERSION;
  revision: number;
  policy: EmailPolicy;
}

// Frozen error detailCodes for the email surface (house governance envelope:
// code=precondition_failed carries these detailCodes; §12.1 calibration). The
// engine plugin surfaces its own uppercase codes (INVALID_CODE etc.) separately.
export const EMAIL_ERROR_CODES = Object.freeze([
  'email_delivery_not_ready', 'email_send_failed', 'email_not_bound', 'email_in_use',
  'passkey_not_registered', 'account_step_up_required', 'account_step_up_invalid',
  'account_step_up_stale', 'account_step_up_missing', 'policy_email_not_required',
  'policy_passkey_not_required', 'invalid_code', 'invalid_email', 'email_code_locked',
  'email_change_conflict',
] as const);
export type EmailErrorCode = (typeof EMAIL_ERROR_CODES)[number];

// ---- parser helpers (identity-v2 idiom, self-contained) -----------------------------------

type Data = Record<string, unknown>;
const actionIds: readonly string[] = EMAIL_VERIFICATION_ACTIONS;
const requirements: readonly string[] = EMAIL_REQUIREMENTS;
// F11: require a dotted domain with an alphabetic TLD of 2+ letters (z.email()
// parity — rejects numeric/single-char TLDs like a@b.c).
const EMAIL_PATTERN = /^[^\s@,;<>()[\]\\"]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.[A-Za-z]{2,}$/;
const CODE_PATTERN = /^[0-9]{6}$/;
const PROOF_PATTERN = /^[A-Za-z0-9_-]{16,2048}\.[A-Za-z0-9_-]{16,128}$/;

function object(value: unknown): value is Data {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null);
}
function exact(value: unknown, keys: readonly string[]): value is Data {
  return object(value) && Reflect.ownKeys(value).length === keys.length && keys.every((key) => {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    return descriptor !== undefined && Object.hasOwn(descriptor, 'value') && descriptor.enumerable;
  });
}
function dataCopy(value: unknown, ancestors = new Set<object>(), depth = 0, budget = { left: 16_384 }): unknown {
  if (--budget.left < 0 || depth > 12) throw new TypeError('Invalid email contract data');
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return value;
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value !== 'object' || ancestors.has(value)) throw new TypeError('Invalid email contract data');
  const array = Array.isArray(value), prototype = Object.getPrototypeOf(value);
  if (array ? prototype !== Array.prototype : prototype !== Object.prototype && prototype !== null) throw new TypeError('Invalid email contract data');
  const keys = Reflect.ownKeys(value), length = array ? Object.getOwnPropertyDescriptor(value, 'length') : null;
  if (array ? !length || !Object.hasOwn(length, 'value') || !integer(length.value, 0, 64)
    || keys.length !== length.value + 1 : keys.length > 32) throw new TypeError('Invalid email contract data');
  const result: Data | unknown[] = array ? [] : {};
  ancestors.add(value);
  for (const key of keys) {
    if (array && key === 'length') continue;
    if (typeof key !== 'string' || ['__proto__', 'prototype', 'constructor', 'toJSON'].includes(key)
      || (array && (!/^(0|[1-9][0-9]*)$/.test(key) || Number(key) >= length!.value))) throw new TypeError('Invalid email contract data');
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || !descriptor.enumerable) throw new TypeError('Invalid email contract data');
    Object.defineProperty(result, key, {
      value: dataCopy(descriptor.value, ancestors, depth + 1, budget),
      enumerable: true, configurable: true, writable: true,
    });
  }
  ancestors.delete(value);
  return result;
}
function decoded<T>(value: unknown, valid: (copy: unknown) => boolean): T | null {
  try {
    if (Object.getOwnPropertyDescriptor(Object.prototype, 'toJSON')
      || Object.getOwnPropertyDescriptor(Array.prototype, 'toJSON')) return null;
    const copy = dataCopy(value);
    return valid(copy) ? copy as T : null;
  } catch { return null; }
}
function integer(value: unknown, min = 1, max = Number.MAX_SAFE_INTEGER): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= min && value <= max;
}
function oneOf<T extends string>(value: unknown, values: readonly T[]): value is T {
  return typeof value === 'string' && (values as readonly string[]).includes(value);
}
function version(value: unknown): boolean {
  return value === COMMUNITY_CONTRACT_VERSION;
}
function schema(value: unknown): boolean {
  return value === EMAIL_SCHEMA_VERSION;
}
function time(value: unknown): value is string {
  return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)
    && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;
}
export function isRealEmailAddress(value: unknown): value is string {
  return typeof value === 'string' && value.length <= 254 && EMAIL_PATTERN.test(value);
}
function policyShape(value: unknown, partial: boolean): value is EmailPolicy {
  if (!object(value)) return false;
  const keys = Reflect.ownKeys(value);
  if (partial ? keys.length < 1 || keys.length > actionIds.length : keys.length !== actionIds.length) return false;
  return keys.every((key) => typeof key === 'string' && actionIds.includes(key) && oneOf(value[key], requirements));
}

// ---- parsers ------------------------------------------------------------------------------

export function parseAccountSecurityState(value: unknown): AccountSecurityState | null {
  return decoded(value, (copy) => exact(copy, ['contractVersion', 'schemaVersion', 'email', 'factors', 'policy'])
    && version(copy.contractVersion) && schema(copy.schemaVersion)
    && exact(copy.email, ['address', 'verified'])
    && (copy.email.address === null || isRealEmailAddress(copy.email.address))
    && typeof copy.email.verified === 'boolean'
    && exact(copy.factors, ['email', 'passkey'])
    && typeof copy.factors.email === 'boolean' && typeof copy.factors.passkey === 'boolean'
    && policyShape(copy.policy, false)) as AccountSecurityState | null;
}

export function parseAccountEmailSendReceipt(value: unknown): AccountEmailSendReceipt | null {
  return decoded(value, (copy) => exact(copy, ['contractVersion', 'schemaVersion', 'ok', 'action', 'expiresAt'])
    && version(copy.contractVersion) && schema(copy.schemaVersion) && copy.ok === true
    && oneOf(copy.action, actionIds) && integer(copy.expiresAt, 0)) as AccountEmailSendReceipt | null;
}

export function parseAccountStepUpRequest(value: unknown): AccountStepUpRequest | null {
  return decoded(value, (copy) => {
    if (!object(copy) || !version(copy.contractVersion) || !schema(copy.schemaVersion)
      || !oneOf(copy.action, actionIds) || !oneOf(copy.method, ['password', 'email', 'passkey'] as const)) return false;
    const keys = Reflect.ownKeys(copy);
    const allowed = ['contractVersion', 'schemaVersion', 'action', 'method', 'password', 'code', 'response'];
    if (!keys.every((key) => typeof key === 'string' && allowed.includes(key))) return false;
    if (copy.method === 'password') {
      if (typeof copy.password !== 'string' || copy.password.length < 1 || copy.password.length > 128) return false;
      if (Object.hasOwn(copy, 'code') || Object.hasOwn(copy, 'response')) return false;
    } else if (copy.method === 'email') {
      if (typeof copy.code !== 'string' || !CODE_PATTERN.test(copy.code)) return false;
      if (Object.hasOwn(copy, 'password') || Object.hasOwn(copy, 'response')) return false;
    } else {
      if (!object(copy.response)) return false;
      if (Object.hasOwn(copy, 'password') || Object.hasOwn(copy, 'code')) return false;
    }
    return true;
  }) as AccountStepUpRequest | null;
}

export function parseAccountStepUpReceipt(value: unknown): AccountStepUpReceipt | null {
  return decoded(value, (copy) => exact(copy, ['contractVersion', 'schemaVersion', 'ok', 'proof'])
    && version(copy.contractVersion) && schema(copy.schemaVersion) && copy.ok === true
    && typeof copy.proof === 'string' && PROOF_PATTERN.test(copy.proof)) as AccountStepUpReceipt | null;
}

export function parseAccountEmailChangeStartRequest(value: unknown): AccountEmailChangeStartRequest | null {
  return decoded(value, (copy) => exact(copy, ['contractVersion', 'schemaVersion', 'newEmail'])
    && version(copy.contractVersion) && schema(copy.schemaVersion)
    && isRealEmailAddress(copy.newEmail)) as AccountEmailChangeStartRequest | null;
}

export function parseAccountEmailChangeStartReceipt(value: unknown): AccountEmailChangeStartReceipt | null {
  return decoded(value, (copy) => exact(copy, ['contractVersion', 'schemaVersion', 'ok', 'expiresAt', 'oldEmailConfirmationRequired'])
    && version(copy.contractVersion) && schema(copy.schemaVersion) && copy.ok === true
    && integer(copy.expiresAt, 0) && typeof copy.oldEmailConfirmationRequired === 'boolean') as AccountEmailChangeStartReceipt | null;
}

export function parseAccountEmailChangeVerifyRequest(value: unknown): AccountEmailChangeVerifyRequest | null {
  return decoded(value, (copy) => {
    if (!object(copy) || !version(copy.contractVersion) || !schema(copy.schemaVersion)) return false;
    const keys = Reflect.ownKeys(copy);
    if (!keys.every((key) => typeof key === 'string' && ['contractVersion', 'schemaVersion', 'code', 'oldCode'].includes(key))) return false;
    if (typeof copy.code !== 'string' || !CODE_PATTERN.test(copy.code)) return false;
    if (Object.hasOwn(copy, 'oldCode') && (typeof copy.oldCode !== 'string' || !CODE_PATTERN.test(copy.oldCode))) return false;
    return true;
  }) as AccountEmailChangeVerifyRequest | null;
}

export function parseAccountEmailChangeReceipt(value: unknown): AccountEmailChangeReceipt | null {
  return decoded(value, (copy) => exact(copy, ['contractVersion', 'schemaVersion', 'ok', 'email', 'verifiedAt'])
    && version(copy.contractVersion) && schema(copy.schemaVersion) && copy.ok === true
    && isRealEmailAddress(copy.email) && time(copy.verifiedAt)) as AccountEmailChangeReceipt | null;
}

export function parseAdminEmailPolicyUpdateCommand(value: unknown): AdminEmailPolicyUpdateCommand | null {
  // F9: route through the getter-safe dataCopy idiom every other parser uses.
  return decoded(value, (copy) => exact(copy, ['expectedRevision', 'patch', 'reason'])
    && integer(copy.expectedRevision, 1) && policyShape(copy.patch, true)
    && typeof copy.reason === 'string' && copy.reason.length >= 1 && copy.reason.length <= 1000 && /\S/.test(copy.reason)) as AdminEmailPolicyUpdateCommand | null;
}

export function parseAdminEmailPolicyReceipt(value: unknown): AdminEmailPolicyReceipt | null {
  return decoded(value, (copy) => exact(copy, ['contractVersion', 'schemaVersion', 'ok', 'revision', 'updatedAt'])
    && version(copy.contractVersion) && schema(copy.schemaVersion) && copy.ok === true
    && integer(copy.revision, 1) && time(copy.updatedAt)) as AdminEmailPolicyReceipt | null;
}

export function parseAdminEmailPolicyState(value: unknown): AdminEmailPolicyState | null {
  return decoded(value, (copy) => exact(copy, ['contractVersion', 'schemaVersion', 'revision', 'policy'])
    && version(copy.contractVersion) && schema(copy.schemaVersion)
    && integer(copy.revision, 1) && policyShape(copy.policy, false)) as AdminEmailPolicyState | null;
}

// Account step-up proof header payload: {"proofs":["<p1>",...]} — one proof per
// satisfied factor; AND tier carries two (freeze §4.2).
export function parseAccountStepUpHeader(value: unknown): string[] | null {
  const copy = decoded<{ proofs: string[] }>(value, (candidate) => exact(candidate, ['proofs'])
    && Array.isArray(candidate.proofs) && candidate.proofs.length >= 1 && candidate.proofs.length <= 2
    && candidate.proofs.every((proof) => typeof proof === 'string' && PROOF_PATTERN.test(proof)));
  return copy ? copy.proofs : null;
}