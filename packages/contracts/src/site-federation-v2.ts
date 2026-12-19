// Site federation standard interface (lwcc.site-federation.v1).
// Design freeze: docs/development/s6/SITE_FEDERATION_DESIGN_FREEZE.md (2026-11-24).
// Declarative plug-in within MODULARITY_PLAN:41 constraints: modules are compile-time
// approved adapters; plug-in = declarative enable/register; zero-code onboarding =
// submit a site manifest (data, not code) + configure approved adapters. No dynamic
// code loading, no arbitrary URLs, no generic plugin engine.
//
// Faces frozen here (B0):
// - Site manifest + console site catalog (console-self-management read face).
// - Module descriptor extension (declarative endpoints + settings schema reference).
// - Settings schema DSL v1 (bounded field schema rendered over the existing step-up pipeline).
// - Site-line protocol v1 (siteKey as a step-up-bound command resource binding; never a
//   query/header authorization input; resolved server-side against the trusted registry).
// - Site membership/authority scaffolding (delegated grant execution is P2).
// Exact-key validation + getter-safe dataCopy (media-v2 / identity-v2 pattern).
import { COMMUNITY_CONTRACT_VERSION, type AdminCapability } from './v2.ts';

export { COMMUNITY_CONTRACT_VERSION };
export const SITE_FEDERATION_SCHEMA_VERSION = 'lwcc.site-federation.v1' as const;
export const SITE_FEDERATION_VERSION_HEADER = 'X-LWCC-Site-Federation-Version' as const;

// Console-self-management read endpoints (additive; frozen request shapes unchanged).
export const CONSOLE_ENDPOINTS = Object.freeze({
  sites: '/api/admin/console/sites',
  modules: '/api/admin/console/modules',
  overview: '/api/admin/console/overview',
} as const);

// Site lifecycle status. 'pending' = manifest submitted, awaiting approval; 'revoked'
// = deny-first 403 (mirrors admin-sites revoke). Production seed 'lwcc' is 'active'.
export const SITE_STATUSES = Object.freeze(['active', 'pending', 'revoked'] as const);
export type SiteStatus = (typeof SITE_STATUSES)[number];

// Site authority scaffolding. 'admin' = site-scoped delegable authority (P2 executes
// delegation); 'member' = site access only. Global role user|volunteer|admin is unchanged.
export const SITE_AUTHORITIES = Object.freeze(['member', 'admin'] as const);
export type SiteAuthority = (typeof SITE_AUTHORITIES)[number];

// Module scope mirrors DashboardModuleScope; platform = console-self + Passport only.
export const MODULE_SCOPES = Object.freeze(['platform', 'site'] as const);
export type ModuleScope = (typeof MODULE_SCOPES)[number];

export const SETTINGS_FIELD_TYPES = Object.freeze(['string', 'number', 'boolean', 'enum', 'secret'] as const);
export type SettingsFieldType = (typeof SETTINGS_FIELD_TYPES)[number];

export const ENDPOINT_METHODS = Object.freeze(['GET', 'POST', 'PUT', 'PATCH', 'DELETE'] as const);
export type EndpointMethod = (typeof ENDPOINT_METHODS)[number];

// Frozen error codes for the federation face; new codes require a contract revision.
export const SITE_FEDERATION_ERROR_CODES = Object.freeze([
  'site_unknown', 'site_revoked', 'site_not_authorized', 'manifest_invalid',
  'module_unknown', 'settings_schema_invalid', 'site_revision_conflict',
] as const);
export type SiteFederationErrorCode = (typeof SITE_FEDERATION_ERROR_CODES)[number];

// ── Module descriptor extension (declarative endpoints + settings reference) ──
export interface EndpointPattern {
  method: EndpointMethod;
  // Path pattern with :param segments; merged into the client whitelist by the registry.
  pattern: string;
}
export interface SettingsSchemaRef {
  id: string;
  revision: number;
}

// ── Settings schema DSL v1 ──
export interface SettingsFieldBounds {
  min?: number;
  max?: number;
  maxLength?: number;
}
export interface SettingsFieldOption {
  value: string;
  label: string;
}
export interface SettingsField {
  key: string;
  label: string;
  type: SettingsFieldType;
  bounds?: SettingsFieldBounds;
  options?: readonly SettingsFieldOption[];
  required?: boolean;
  redact?: boolean;
  casSource?: string;
}
export interface SettingsSchema {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof SITE_FEDERATION_SCHEMA_VERSION;
  id: string;
  revision: number;
  fields: readonly SettingsField[];
}

// ── Site manifest (zero-code onboarding declaration; data, not code) ──
export interface SiteManifest {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof SITE_FEDERATION_SCHEMA_VERSION;
  siteKey: string;
  label: string;
  modules: readonly string[];
  settings: readonly SettingsSchemaRef[];
  requiredCapabilities: readonly AdminCapability[];
  status: SiteStatus;
}

// ── Console read DTOs (console-self-management) ──
export interface AdminConsoleSite {
  siteKey: string;
  label: string;
  status: SiteStatus;
  authority: SiteAuthority | null;
  moduleCount: number;
  updatedAt: string;
}
export interface AdminConsoleModule {
  id: string;
  scope: ModuleScope;
  group: string;
  label: string;
  english: string;
  capabilities: readonly AdminCapability[];
  endpoints: readonly EndpointPattern[];
  settings: SettingsSchemaRef | null;
  enabled: boolean;
}
export interface AdminConsoleCatalog {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof SITE_FEDERATION_SCHEMA_VERSION;
  sites: readonly AdminConsoleSite[];
  modules: readonly AdminConsoleModule[];
}
export interface AdminConsoleOverview {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  schemaVersion: typeof SITE_FEDERATION_SCHEMA_VERSION;
  siteCount: number;
  activeSiteCount: number;
  moduleCount: number;
  pendingSiteCount: number;
}

// ── Site-line protocol v1: siteKey as a step-up-bound command resource binding ──
export interface SiteResourceBinding {
  kind: 'site';
  id: string;
}

// ── Site membership/authority scaffolding ──
export interface SiteMembership {
  siteKey: string;
  userId: string;
  authority: SiteAuthority;
}

type Data = Record<string, unknown>;

function exact(value: Data, keys: readonly string[]): boolean {
  const own = Object.keys(value);
  return own.length === keys.length && keys.every(key => Object.hasOwn(value, key));
}
function dataCopy(value: unknown, ancestors = new Set<object>(), depth = 0, budget = { left: 16_384 }): unknown {
  if (--budget.left < 0 || depth > 12) throw new TypeError('Invalid site federation data');
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return value;
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value !== 'object' || ancestors.has(value)) throw new TypeError('Invalid site federation data');
  const array = Array.isArray(value), prototype = Object.getPrototypeOf(value);
  if (array ? prototype !== Array.prototype : prototype !== Object.prototype && prototype !== null) throw new TypeError('Invalid site federation data');
  const keys = Reflect.ownKeys(value), length = array ? Object.getOwnPropertyDescriptor(value, 'length') : null;
  if (array ? !length || !Object.hasOwn(length, 'value') || !integer(length.value, 0, 64)
    || keys.length !== length.value + 1 : keys.length > 32) throw new TypeError('Invalid site federation data');
  const result: Data | unknown[] = array ? [] : {};
  ancestors.add(value);
  for (const key of keys) {
    if (array && key === 'length') continue;
    if (typeof key !== 'string' || ['__proto__', 'prototype', 'constructor', 'toJSON'].includes(key)
      || (array && (!/^(0|[1-9][0-9]*)$/.test(key) || Number(key) >= length!.value))) throw new TypeError('Invalid site federation data');
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || !descriptor.enumerable) throw new TypeError('Invalid site federation data');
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
function siteKey(value: unknown): value is string {
  return typeof value === 'string' && /^[a-z0-9][a-z0-9-]{0,63}$/.test(value);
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
function integer(value: unknown, min = 0, max = Number.MAX_SAFE_INTEGER): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= min && value <= max;
}
function oneOf<T extends string>(value: unknown, values: readonly T[]): value is T {
  return typeof value === 'string' && (values as readonly string[]).includes(value);
}
function version(value: unknown): boolean {
  return value === COMMUNITY_CONTRACT_VERSION;
}
function schemaVersion(value: unknown): boolean {
  return value === SITE_FEDERATION_SCHEMA_VERSION;
}
const ENDPOINT_PATTERN = /^\/api\/[A-Za-z0-9/_:-]{1,200}$/;
function endpointPattern(value: unknown): value is string {
  return typeof value === 'string' && ENDPOINT_PATTERN.test(value) && !value.includes('//');
}
const CAPABILITIES: readonly AdminCapability[] = [
  'content:review', 'content:flag', 'content:hide', 'performance:manage',
  'moderation:configure', 'users:suspend', 'grants:manage', 'audit:read',
];
function capability(value: unknown): value is AdminCapability {
  return typeof value === 'string' && (CAPABILITIES as readonly string[]).includes(value);
}
function arrayOf<T>(value: unknown, max: number, item: (entry: unknown) => entry is T): value is readonly T[] {
  return Array.isArray(value) && value.length <= max && value.every(entry => item(entry));
}

function validEndpointPattern(value: Data): boolean {
  return exact(value, ['method', 'pattern']) && oneOf(value.method, ENDPOINT_METHODS) && endpointPattern(value.pattern);
}
function validSettingsSchemaRef(value: Data): boolean {
  return exact(value, ['id', 'revision']) && id(value.id) && revision(value.revision);
}
function validBounds(value: Data): boolean {
  const keys = Object.keys(value);
  return keys.length <= 3 && keys.every(k => ['min', 'max', 'maxLength'].includes(k))
    && (value.min === undefined || integer(value.min, -1_000_000_000, 1_000_000_000))
    && (value.max === undefined || integer(value.max, -1_000_000_000, 1_000_000_000))
    && (value.maxLength === undefined || integer(value.maxLength, 1, 100_000));
}
function validOption(value: Data): boolean {
  return exact(value, ['value', 'label']) && text(value.value, 128) && text(value.label, 128);
}
function validSettingsField(value: Data): boolean {
  if (!oneOf(value.type, SETTINGS_FIELD_TYPES) || !id(value.key) || !text(value.label, 128)) return false;
  const allowed = ['key', 'label', 'type', 'bounds', 'options', 'required', 'redact', 'casSource'];
  if (!Object.keys(value).every(k => allowed.includes(k))) return false;
  if (value.bounds !== undefined && (typeof value.bounds !== 'object' || value.bounds === null || !validBounds(value.bounds as Data))) return false;
  if (value.options !== undefined && !arrayOf(value.options, 64, (e): e is SettingsFieldOption => typeof e === 'object' && e !== null && validOption(e as Data))) return false;
  if (value.type === 'enum' && (value.options === undefined || !Array.isArray(value.options) || value.options.length === 0)) return false;
  if (value.required !== undefined && typeof value.required !== 'boolean') return false;
  if (value.redact !== undefined && typeof value.redact !== 'boolean') return false;
  if (value.casSource !== undefined && !id(value.casSource)) return false;
  return true;
}
export function parseSettingsSchema(value: unknown): SettingsSchema | null {
  return decoded<SettingsSchema>(value, copy => {
    const v = copy as Data;
    return exact(v, ['contractVersion', 'schemaVersion', 'id', 'revision', 'fields'])
      && version(v.contractVersion) && schemaVersion(v.schemaVersion) && id(v.id) && revision(v.revision)
      && arrayOf(v.fields, 64, (e): e is SettingsField => typeof e === 'object' && e !== null && validSettingsField(e as Data));
  });
}
export function parseSiteManifest(value: unknown): SiteManifest | null {
  return decoded<SiteManifest>(value, copy => {
    const v = copy as Data;
    return exact(v, ['contractVersion', 'schemaVersion', 'siteKey', 'label', 'modules', 'settings', 'requiredCapabilities', 'status'])
      && version(v.contractVersion) && schemaVersion(v.schemaVersion) && siteKey(v.siteKey) && text(v.label, 128)
      && arrayOf(v.modules, 64, id)
      && arrayOf(v.settings, 64, (e): e is SettingsSchemaRef => typeof e === 'object' && e !== null && validSettingsSchemaRef(e as Data))
      && arrayOf(v.requiredCapabilities, 8, capability)
      && oneOf(v.status, SITE_STATUSES);
  });
}
function validConsoleSite(value: Data): boolean {
  return exact(value, ['siteKey', 'label', 'status', 'authority', 'moduleCount', 'updatedAt'])
    && siteKey(value.siteKey) && text(value.label, 128) && oneOf(value.status, SITE_STATUSES)
    && (value.authority === null || oneOf(value.authority, SITE_AUTHORITIES))
    && integer(value.moduleCount, 0, 64) && time(value.updatedAt);
}
function validConsoleModule(value: Data): boolean {
  return exact(value, ['id', 'scope', 'group', 'label', 'english', 'capabilities', 'endpoints', 'settings', 'enabled'])
    && id(value.id) && oneOf(value.scope, MODULE_SCOPES) && text(value.group, 64) && text(value.label, 128) && text(value.english, 128)
    && arrayOf(value.capabilities, 8, capability)
    && arrayOf(value.endpoints, 32, (e): e is EndpointPattern => typeof e === 'object' && e !== null && validEndpointPattern(e as Data))
    && (value.settings === null || (typeof value.settings === 'object' && value.settings !== null && validSettingsSchemaRef(value.settings as Data)))
    && typeof value.enabled === 'boolean';
}
export function parseAdminConsoleCatalog(value: unknown): AdminConsoleCatalog | null {
  return decoded<AdminConsoleCatalog>(value, copy => {
    const v = copy as Data;
    return exact(v, ['contractVersion', 'schemaVersion', 'sites', 'modules'])
      && version(v.contractVersion) && schemaVersion(v.schemaVersion)
      && arrayOf(v.sites, 64, (e): e is AdminConsoleSite => typeof e === 'object' && e !== null && validConsoleSite(e as Data))
      && arrayOf(v.modules, 64, (e): e is AdminConsoleModule => typeof e === 'object' && e !== null && validConsoleModule(e as Data));
  });
}
export function parseAdminConsoleOverview(value: unknown): AdminConsoleOverview | null {
  return decoded<AdminConsoleOverview>(value, copy => {
    const v = copy as Data;
    return exact(v, ['contractVersion', 'schemaVersion', 'siteCount', 'activeSiteCount', 'moduleCount', 'pendingSiteCount'])
      && version(v.contractVersion) && schemaVersion(v.schemaVersion)
      && integer(v.siteCount, 0, 64) && integer(v.activeSiteCount, 0, 64)
      && integer(v.moduleCount, 0, 64) && integer(v.pendingSiteCount, 0, 64);
  });
}
export function parseSiteResourceBinding(value: unknown): SiteResourceBinding | null {
  return decoded<SiteResourceBinding>(value, copy => {
    const v = copy as Data;
    return exact(v, ['kind', 'id']) && v.kind === 'site' && siteKey(v.id);
  });
}
export function parseSiteMembership(value: unknown): SiteMembership | null {
  return decoded<SiteMembership>(value, copy => {
    const v = copy as Data;
    return exact(v, ['siteKey', 'userId', 'authority']) && siteKey(v.siteKey) && id(v.userId) && oneOf(v.authority, SITE_AUTHORITIES);
  });
}