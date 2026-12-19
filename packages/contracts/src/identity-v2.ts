// S6-ID identity cutover contract (lwcc.identity.v1).
// Frozen per docs/development/s6/IDENTITY_L1_CONTRACT_FREEZE.md (review READY):
// - Community account-link status DTO + link/unlink commands (explicit flows only,
//   disableImplicitLinking pinned; synthetic placeholder.invalid emails are never
//   linkable or recoverable keys - ADR §3/§6).
// - Admin identity system-config DTO (S6-SYSTEM-01 split): provider enablement,
//   non-sensitive parameters, reasons; secrets never enter any DTO.
// - ADR §4 hard constraints are observable invariants in the admin config DTO.
// - Subject values never appear verbatim in any DTO; only masked fingerprints.
import { COMMUNITY_CONTRACT_VERSION } from './v2.ts';

export { COMMUNITY_CONTRACT_VERSION };
export const IDENTITY_SCHEMA_VERSION = 'lwcc.identity.v1' as const;
export const IDENTITY_VERSION_HEADER = 'X-LWCC-Identity-Version' as const;

// Existing platform order is preserved (contract §2.3; server/providers.mjs definitions order).
export const IDENTITY_PROVIDER_IDS = Object.freeze([
  'google', 'microsoft', 'bilibili', 'qq', 'wechat', 'xiaohongshu', 'github',
] as const);
export type IdentityProviderId = (typeof IDENTITY_PROVIDER_IDS)[number];

// Per-platform integration mechanisms pinned by contract §2.3:
// official = Better Auth built-in provider; generic = Generic OAuth extension point;
// custom = reserved adapter requiring official credentials (bilibili, xiaohongshu).
export const IDENTITY_PROVIDER_ADAPTERS = Object.freeze({
  google: 'official', microsoft: 'official', github: 'official', wechat: 'official',
  qq: 'generic', bilibili: 'custom', xiaohongshu: 'custom',
} as const) satisfies Record<IdentityProviderId, 'official' | 'generic' | 'custom'>;
export const IDENTITY_ADAPTER_KINDS = Object.freeze(['official', 'generic', 'custom'] as const);
export type IdentityAdapterKind = (typeof IDENTITY_ADAPTER_KINDS)[number];

export const IDENTITY_ENDPOINTS = Object.freeze({
  links: '/api/community/identity/links',
  linkStart: '/api/community/identity/links/start',
  // BA-4 cutover: anonymous OAuth login producer (callback consumer already
  // supports mode:'login'); requires no actor, only Origin + rate limit + enabled provider.
  loginStart: '/api/community/identity/login/start',
  unlink: '/api/community/identity/links/:provider',
  stepUp: '/api/community/identity/step-up',
  adminSystem: '/api/admin/identity/system',
  adminProviderUpdate: '/api/admin/identity/system/providers/:provider',
  adminProviderSecret: '/api/admin/identity/system/providers/:provider/secret',
} as const);

// Community-origin password step-up transport face (single source for Edge
// runtime and Community client). The proof itself is an opaque Edge-minted
// token; the client never inspects it. The request carries an intent binding
// (kind + provider) so the Edge runtime can bind the proof to the exact
// command it will be replayed against (replay-bound proof, admin-engine
// commandDigest pattern applied to the identity face).
export const IDENTITY_STEPUP_HEADER = 'X-LWCC-Identity-StepUp' as const;
export const IDENTITY_STEPUP_INTENT_KINDS = Object.freeze(['link', 'unlink'] as const);
export type IdentityStepUpIntentKind = (typeof IDENTITY_STEPUP_INTENT_KINDS)[number];

export interface IdentityStepUpIntent {
  kind: IdentityStepUpIntentKind;
  provider: IdentityProviderId;
}

export interface IdentityStepUpRequest {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof IDENTITY_SCHEMA_VERSION;
  password: string;
  intent: IdentityStepUpIntent;
}

export interface IdentityStepUpReceipt {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof IDENTITY_SCHEMA_VERSION;
  ok: true;
  proof: string;
}

// Frozen error codes for the identity vertical slice. Values mirror the existing
// Node IAM error surface and the ADR rejection set; new codes require a contract revision.
export const IDENTITY_ERROR_CODES = Object.freeze([
  'account_not_linked', 'provider_already_linked', 'last_login_method_protected',
  'provider_disabled', 'provider_unknown', 'synthetic_email_not_linkable',
  'identity_revision_conflict', 'precondition_failed', 'not_authorized',
  // BA-4: production registration gate (IDENTITY_REGISTRATION_ENABLED=false).
  'registration_closed',
] as const);
export type IdentityErrorCode = (typeof IDENTITY_ERROR_CODES)[number];

// ADR §4 hard constraints exposed as observable invariants. The parser enforces
// these exact values, so any implementation that turns one on fails DTO validation.
export const IDENTITY_SESSION_INVARIANTS = Object.freeze({
  cookieCacheEnabled: false,
  statelessEnabled: false,
  secondaryStorageEnabled: false,
  summaryOnly: true,
  implicitLinkingDisabled: true,
} as const);

export interface IdentityProviderPublic {
  id: IdentityProviderId;
  name: string;
  adapter: IdentityAdapterKind;
  enabled: boolean;
  reason: string | null;
}

export interface IdentityLinkItem {
  provider: IdentityProviderId;
  // Masked fingerprint only: 6-64 chars of [A-Za-z0-9*:_-] containing at least one
  // '*'; the raw provider subject must never be returned to any client.
  subjectFingerprint: string;
  linkedAt: string;
  isLastLoginMethod: boolean;
}

export interface IdentityLinkStatus {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof IDENTITY_SCHEMA_VERSION;
  actorId: string;
  iamRevision: number;
  authzRevision: number;
  usernameLogin: { available: boolean };
  links: readonly IdentityLinkItem[];
  providers: readonly IdentityProviderPublic[];
}

export interface IdentityLinkStartRequest {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof IDENTITY_SCHEMA_VERSION;
  provider: IdentityProviderId;
}

export interface IdentityLinkStartReceipt {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof IDENTITY_SCHEMA_VERSION;
  authorizeUrl: string;
}

// BA-4 login-mode producer request; the receipt reuses IdentityLinkStartReceipt
// (authorizeUrl only — the state row carries mode:'login' with null actor fields).
export interface IdentityLoginStartRequest {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof IDENTITY_SCHEMA_VERSION;
  provider: IdentityProviderId;
}

export interface IdentityUnlinkCommand {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof IDENTITY_SCHEMA_VERSION;
  provider: IdentityProviderId;
  expectedIamRevision: number;
}

export interface IdentityUnlinkReceipt {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof IDENTITY_SCHEMA_VERSION;
  ok: true;
  provider: IdentityProviderId;
  iamRevision: number;
  removedAt: string;
}

export interface IdentityErrorBody {
  ok: false;
  error: { code: IdentityErrorCode; message: string; requestId: string; detailCode?: string };
}

export interface AdminIdentityProviderConfig {
  id: IdentityProviderId;
  name: string;
  adapter: IdentityAdapterKind;
  enabled: boolean;
  reason: string | null;
  // Masked clientId (contains '*') or null when not configured. Secrets never appear.
  clientIdMasked: string | null;
  callbackUrl: string | null;
  scopes: string | null;
  updatedAt: string | null;
}

export interface AdminIdentitySystemConfig {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof IDENTITY_SCHEMA_VERSION;
  revision: number;
  providers: readonly AdminIdentityProviderConfig[];
  invariants: typeof IDENTITY_SESSION_INVARIANTS;
}

export interface AdminIdentityProviderUpdateCommand {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof IDENTITY_SCHEMA_VERSION;
  provider: IdentityProviderId;
  expectedRevision: number;
  patch: { enabled?: boolean; clientId?: string; callbackUrl?: string; scopes?: string };
}

export interface AdminIdentityProviderSecretCommand {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof IDENTITY_SCHEMA_VERSION;
  provider: IdentityProviderId;
  expectedRevision: number;
  // Server-managed deployment channel only; never echoed in any response DTO.
  clientSecret: string;
}

export interface AdminIdentitySystemReceipt {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof IDENTITY_SCHEMA_VERSION;
  ok: true;
  provider: IdentityProviderId;
  revision: number;
  updatedAt: string;
  // The submitted secret (if any) is stored server-side and never echoed; presence flag only.
  secretUpdated: boolean;
}

type Data = Record<string, unknown>;
const providerIds: readonly string[] = IDENTITY_PROVIDER_IDS;
const FINGERPRINT_PATTERN = /^(?=[A-Za-z0-9*:_-]{6,64}$)(?=.*\*)[A-Za-z0-9*:_-]+$/;
const URL_PATTERN = /^https:\/\/[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]+$/;
const CLIENT_ID_MASKED_PATTERN = /^[A-Za-z0-9._*-]{0,120}$/;
// Raw clientId as submitted in update commands (no mask required; secrets are never clientIds).
const CLIENT_ID_PATTERN = /^[A-Za-z0-9._-]{1,120}$/;
const SCOPES_PATTERN = /^[A-Za-z0-9._, -]{0,200}$/;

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
// Copy data descriptors rather than executing getters or serialization hooks (media-v2 pattern).
function dataCopy(value: unknown, ancestors = new Set<object>(), depth = 0, budget = { left: 16_384 }): unknown {
  if (--budget.left < 0 || depth > 12) throw new TypeError('Invalid identity data');
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return value;
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value !== 'object' || ancestors.has(value)) throw new TypeError('Invalid identity data');
  const array = Array.isArray(value), prototype = Object.getPrototypeOf(value);
  if (array ? prototype !== Array.prototype : prototype !== Object.prototype && prototype !== null) throw new TypeError('Invalid identity data');
  const keys = Reflect.ownKeys(value), length = array ? Object.getOwnPropertyDescriptor(value, 'length') : null;
  if (array ? !length || !Object.hasOwn(length, 'value') || !integer(length.value, 0, 64)
    || keys.length !== length.value + 1 : keys.length > 32) throw new TypeError('Invalid identity data');
  const result: Data | unknown[] = array ? [] : {};
  ancestors.add(value);
  for (const key of keys) {
    if (array && key === 'length') continue;
    if (typeof key !== 'string' || ['__proto__', 'prototype', 'constructor', 'toJSON'].includes(key)
      || (array && (!/^(0|[1-9][0-9]*)$/.test(key) || Number(key) >= length!.value))) throw new TypeError('Invalid identity data');
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || !descriptor.enumerable) throw new TypeError('Invalid identity data');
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
function id(value: unknown): value is string {
  return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_:-]{0,127}$/.test(value);
}
function text(value: unknown, max: number, required = true): value is string {
  return typeof value === 'string' && value.length <= max * 2 && value === value.normalize('NFC')
    && !/[\uD800-\uDFFF]/u.test(value) && !/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(value)
    && [...value].length <= max && (!required || value.trim().length > 0);
}
function time(value: unknown): value is string {
  return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)
    && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;
}
function revision(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 1;
}
function integer(value: unknown, min = 1, max = Number.MAX_SAFE_INTEGER): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= min && value <= max;
}
function oneOf<T extends string>(value: unknown, values: readonly T[]): value is T {
  return typeof value === 'string' && (values as readonly string[]).includes(value);
}
function provider(value: unknown): value is IdentityProviderId {
  return typeof value === 'string' && providerIds.includes(value);
}
function version(value: unknown): boolean {
  return value === COMMUNITY_CONTRACT_VERSION;
}
function httpsUrl(value: unknown): value is string {
  return typeof value === 'string' && URL_PATTERN.test(value);
}
function masked(value: unknown): value is string {
  return typeof value === 'string' && CLIENT_ID_MASKED_PATTERN.test(value) && value.includes('*');
}

function validProviderPublic(value: Data): boolean {
  return exact(value, ['id', 'name', 'adapter', 'enabled', 'reason'])
    && provider(value.id) && text(value.name, 64) && oneOf(value.adapter, IDENTITY_ADAPTER_KINDS)
    && typeof value.enabled === 'boolean'
    && (value.reason === null || (text(value.reason, 200) && value.reason.trim() === value.reason));
}

export function parseIdentityLinkStatus(value: unknown): IdentityLinkStatus | null {
  return decoded(value, (copy) => {
    if (!exact(copy, ['contractVersion', 'schemaVersion', 'actorId', 'iamRevision', 'authzRevision',
      'usernameLogin', 'links', 'providers'])
      || !version(copy.contractVersion) || copy.schemaVersion !== IDENTITY_SCHEMA_VERSION
      || !id(copy.actorId) || !revision(copy.iamRevision) || !revision(copy.authzRevision)
      || !exact(copy.usernameLogin, ['available']) || typeof copy.usernameLogin.available !== 'boolean'
      || !Array.isArray(copy.links) || !Array.isArray(copy.providers)) return false;
    for (const link of copy.links) {
      if (!exact(link, ['provider', 'subjectFingerprint', 'linkedAt', 'isLastLoginMethod'])
        || !provider(link.provider) || typeof link.subjectFingerprint !== 'string'
        || !FINGERPRINT_PATTERN.test(link.subjectFingerprint) || !time(link.linkedAt)
        || typeof link.isLastLoginMethod !== 'boolean') return false;
    }
    for (const item of copy.providers) {
      if (!object(item) || !validProviderPublic(item)) return false;
    }
    return true;
  }) as IdentityLinkStatus | null;
}

export function parseIdentityLinkStartRequest(value: unknown): IdentityLinkStartRequest | null {
  return decoded(value, (copy) => exact(copy, ['contractVersion', 'schemaVersion', 'provider'])
    && version(copy.contractVersion) && copy.schemaVersion === IDENTITY_SCHEMA_VERSION
    && provider(copy.provider)) as IdentityLinkStartRequest | null;
}

export function parseIdentityLoginStartRequest(value: unknown): IdentityLoginStartRequest | null {
  return decoded(value, (copy) => exact(copy, ['contractVersion', 'schemaVersion', 'provider'])
    && version(copy.contractVersion) && copy.schemaVersion === IDENTITY_SCHEMA_VERSION
    && provider(copy.provider)) as IdentityLoginStartRequest | null;
}

export function parseIdentityLinkStartReceipt(value: unknown): IdentityLinkStartReceipt | null {
  return decoded(value, (copy) => exact(copy, ['contractVersion', 'schemaVersion', 'authorizeUrl'])
    && version(copy.contractVersion) && copy.schemaVersion === IDENTITY_SCHEMA_VERSION
    && httpsUrl(copy.authorizeUrl)) as IdentityLinkStartReceipt | null;
}

export function parseIdentityUnlinkCommand(value: unknown): IdentityUnlinkCommand | null {
  return decoded(value, (copy) => exact(copy, ['contractVersion', 'schemaVersion', 'provider', 'expectedIamRevision'])
    && version(copy.contractVersion) && copy.schemaVersion === IDENTITY_SCHEMA_VERSION
    && provider(copy.provider) && revision(copy.expectedIamRevision)) as IdentityUnlinkCommand | null;
}

export function parseIdentityUnlinkReceipt(value: unknown): IdentityUnlinkReceipt | null {
  return decoded(value, (copy) => exact(copy, ['contractVersion', 'schemaVersion', 'ok', 'provider', 'iamRevision', 'removedAt'])
    && version(copy.contractVersion) && copy.schemaVersion === IDENTITY_SCHEMA_VERSION
    && copy.ok === true && provider(copy.provider) && revision(copy.iamRevision)
    && time(copy.removedAt)) as IdentityUnlinkReceipt | null;
}

export function parseIdentityError(value: unknown): IdentityErrorBody | null {
  return decoded(value, (copy) => {
    if (!exact(copy, ['ok', 'error']) || copy.ok !== false || !object(copy.error)) return false;
    const error = copy.error;
    return exact(error, ['code', 'message', 'requestId', 'detailCode'])
      && oneOf(error.code, IDENTITY_ERROR_CODES) && text(error.message, 300)
      && id(error.requestId) && (error.detailCode === null
        || (typeof error.detailCode === 'string' && error.detailCode.length > 0
          && error.detailCode.length <= 80));
  }) as IdentityErrorBody | null;
}

export function parseAdminIdentitySystemConfig(value: unknown): AdminIdentitySystemConfig | null {
  return decoded(value, (copy) => {
    if (!exact(copy, ['contractVersion', 'schemaVersion', 'revision', 'providers', 'invariants'])
      || !version(copy.contractVersion) || copy.schemaVersion !== IDENTITY_SCHEMA_VERSION
      || !revision(copy.revision) || !Array.isArray(copy.providers)
      || !exact(copy.invariants, ['cookieCacheEnabled', 'statelessEnabled', 'secondaryStorageEnabled',
        'summaryOnly', 'implicitLinkingDisabled'])) return false;
    const invariants = copy.invariants;
    if (invariants.cookieCacheEnabled !== IDENTITY_SESSION_INVARIANTS.cookieCacheEnabled
      || invariants.statelessEnabled !== IDENTITY_SESSION_INVARIANTS.statelessEnabled
      || invariants.secondaryStorageEnabled !== IDENTITY_SESSION_INVARIANTS.secondaryStorageEnabled
      || invariants.summaryOnly !== IDENTITY_SESSION_INVARIANTS.summaryOnly
      || invariants.implicitLinkingDisabled !== IDENTITY_SESSION_INVARIANTS.implicitLinkingDisabled) return false;
    for (const item of copy.providers) {
      if (!exact(item, ['id', 'name', 'adapter', 'enabled', 'reason', 'clientIdMasked', 'callbackUrl',
        'scopes', 'updatedAt'])
        || !provider(item.id) || !text(item.name, 64) || !oneOf(item.adapter, IDENTITY_ADAPTER_KINDS)
        || typeof item.enabled !== 'boolean'
        || (item.reason !== null && !(text(item.reason, 200) && item.reason.trim() === item.reason))
        || !(item.clientIdMasked === null || masked(item.clientIdMasked))
        || !(item.callbackUrl === null || httpsUrl(item.callbackUrl))
        || !(item.scopes === null || (typeof item.scopes === 'string' && SCOPES_PATTERN.test(item.scopes)))
        || !(item.updatedAt === null || time(item.updatedAt))) return false;
    }
    return true;
  }) as AdminIdentitySystemConfig | null;
}

export function parseAdminIdentityProviderUpdateCommand(value: unknown): AdminIdentityProviderUpdateCommand | null {
  return decoded(value, (copy) => {
    if (!exact(copy, ['contractVersion', 'schemaVersion', 'provider', 'expectedRevision', 'patch'])
      || !version(copy.contractVersion) || copy.schemaVersion === undefined
      || copy.schemaVersion !== IDENTITY_SCHEMA_VERSION
      || !provider(copy.provider) || !revision(copy.expectedRevision) || !object(copy.patch)) return false;
    const patch = copy.patch;
    const patchKeys = Reflect.ownKeys(patch);
    if (!patchKeys.length || patchKeys.length > 4) return false;
    if (!patchKeys.every((key) => key === 'enabled' || key === 'clientId'
      || key === 'callbackUrl' || key === 'scopes')) return false;
    if (Object.hasOwn(patch, 'enabled') && typeof patch.enabled !== 'boolean') return false;
    if (Object.hasOwn(patch, 'clientId')
      && !(typeof patch.clientId === 'string' && CLIENT_ID_PATTERN.test(patch.clientId))) return false;
    if (Object.hasOwn(patch, 'callbackUrl')
      && !(patch.callbackUrl === null || httpsUrl(patch.callbackUrl))) return false;
    if (Object.hasOwn(patch, 'scopes')
      && !(patch.scopes === null || (typeof patch.scopes === 'string' && SCOPES_PATTERN.test(patch.scopes)))) return false;
    return true;
  }) as AdminIdentityProviderUpdateCommand | null;
}

export function parseAdminIdentityProviderSecretCommand(value: unknown): AdminIdentityProviderSecretCommand | null {
  return decoded(value, (copy) => exact(copy, ['contractVersion', 'schemaVersion', 'provider', 'expectedRevision', 'clientSecret'])
    && version(copy.contractVersion) && copy.schemaVersion === IDENTITY_SCHEMA_VERSION
    && provider(copy.provider) && revision(copy.expectedRevision)
    && typeof copy.clientSecret === 'string' && copy.clientSecret.length >= 8
    && copy.clientSecret.length <= 512) as AdminIdentityProviderSecretCommand | null;
}

export function parseAdminIdentitySystemReceipt(value: unknown): AdminIdentitySystemReceipt | null {
  return decoded(value, (copy) => exact(copy, ['contractVersion', 'schemaVersion', 'ok', 'provider', 'revision', 'updatedAt', 'secretUpdated'])
    && version(copy.contractVersion) && copy.schemaVersion === IDENTITY_SCHEMA_VERSION
    && copy.ok === true && provider(copy.provider) && revision(copy.revision)
    && time(copy.updatedAt) && typeof copy.secretUpdated === 'boolean') as AdminIdentitySystemReceipt | null;
}

const PROOF_PATTERN = /^[A-Za-z0-9_-]{16,1024}\.[A-Za-z0-9_-]{16,1024}$/;

export function parseIdentityStepUpRequest(value: unknown): IdentityStepUpRequest | null {
  return decoded(value, (copy) => {
    if (!exact(copy, ['contractVersion', 'schemaVersion', 'password', 'intent'])
      || !version(copy.contractVersion) || copy.schemaVersion !== IDENTITY_SCHEMA_VERSION) return false;
    const { password, intent } = copy;
    if (typeof password !== 'string' || password.length < 1 || password.length > 128) return false;
    if (!exact(intent, ['kind', 'provider']) || !oneOf(intent.kind, IDENTITY_STEPUP_INTENT_KINDS)
      || !provider(intent.provider)) return false;
    return true;
  }) as IdentityStepUpRequest | null;
}

export function parseIdentityStepUpReceipt(value: unknown): IdentityStepUpReceipt | null {
  return decoded(value, (copy) => exact(copy, ['contractVersion', 'schemaVersion', 'ok', 'proof'])
    && version(copy.contractVersion) && copy.schemaVersion === IDENTITY_SCHEMA_VERSION
    && copy.ok === true && typeof copy.proof === 'string' && PROOF_PATTERN.test(copy.proof)) as IdentityStepUpReceipt | null;
}
