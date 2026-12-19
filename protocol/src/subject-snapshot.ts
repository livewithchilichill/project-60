import { parseRole, ROLE_CAPABILITY_CEILINGS } from '@lwcc/contracts/v2';
import type { AdminCapability, Role } from '@lwcc/contracts/v2';
import type { CapabilityGrant } from './subject-state.ts';
import type { Principal } from './principal.ts';
import { isSiteKey } from './site-key.ts';

/** Capabilities whose grants may carry resource ids; the other capabilities are global-only. */
export const SCOPED_CAPABILITIES: readonly AdminCapability[] = Object.freeze([
  'content:review', 'content:flag', 'content:hide', 'performance:manage',
]);

/** Domain separator keeps snapshot HMACs distinct from Step-Up assertion signatures. */
export const SUBJECT_SNAPSHOT_DOMAIN = 'lwcc.subject-snapshot.v1';

const IDENTIFIER_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const SIGNATURE_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const TEXT = new TextEncoder();

export interface SubjectSnapshotClaims {
  siteKey: string;
  subjectId: string;
  sessionPublicId: string;
  role: Role;
  iamRevision: number;
  authzRevision: number;
  denied: boolean;
  canCreatePosts: boolean;
  sessionExpiresAt: number;
  grants: CapabilityGrant[];
  issuedAt: number;
  expiresAt: number;
}

export interface SignedSubjectSnapshot {
  claims: SubjectSnapshotClaims;
  /** base64url (unpadded) HMAC-SHA256 over the domain-separated canonical claims. */
  signature: string;
}

export type SubjectSnapshotErrorCode =
  | 'invalid_secret'
  | 'invalid_token'
  | 'invalid_claims'
  | 'tampered'
  | 'not_yet_valid'
  | 'expired'
  | 'session_expired'
  | 'site_mismatch'
  | 'subject_mismatch'
  | 'session_mismatch'
  | 'role_mismatch'
  | 'iam_revision_mismatch'
  | 'authz_revision_mismatch'
  | 'denied_mismatch'
  | 'can_create_posts_mismatch'
  | 'session_expiry_mismatch';

export class SubjectSnapshotError extends Error {
  readonly code: SubjectSnapshotErrorCode;

  constructor(code: SubjectSnapshotErrorCode, message?: string) {
    super(message ?? code);
    this.code = code;
  }
}

/** Facts the verifier expects the signed snapshot to be bound to. */
export type SubjectSnapshotExpectation = Partial<Pick<SubjectSnapshotClaims,
  'siteKey' | 'subjectId' | 'sessionPublicId' | 'role' | 'iamRevision' | 'authzRevision'
  | 'denied' | 'canCreatePosts' | 'sessionExpiresAt'>>;
export type SubjectSnapshotExpectations = SubjectSnapshotExpectation;

/** Resolves a fresh, signed snapshot from canonical identity state for a live principal. */
export interface SubjectSnapshotResolver {
  resolve(principal: Principal): Promise<SignedSubjectSnapshot>;
}

/** Applies a signed snapshot to a site-local authorization projection. */
export interface SubjectSnapshotProjection {
  accept(signed: SignedSubjectSnapshot): Promise<void>;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function exactKeys(value: Record<string, unknown>, keys: readonly string[]): boolean {
  return Reflect.ownKeys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key));
}

const CLAIM_KEYS = [
  'siteKey', 'subjectId', 'sessionPublicId', 'role', 'iamRevision', 'authzRevision',
  'denied', 'canCreatePosts', 'sessionExpiresAt', 'grants', 'issuedAt', 'expiresAt',
] as const;

function validGrant(value: unknown): value is CapabilityGrant {
  if (!isPlainObject(value) || !exactKeys(value, ['capability', 'performanceIds'])) return false;
  const capability = value.capability;
  if (typeof capability !== 'string' || !ROLE_CAPABILITY_CEILINGS.admin.includes(capability as AdminCapability)) return false;
  const ids = value.performanceIds;
  if (ids === null) return true;
  if (!Array.isArray(ids) || new Set(ids).size !== ids.length) return false;
  if (ids.some((id) => typeof id !== 'string' || !IDENTIFIER_PATTERN.test(id))) return false;
  if (!SCOPED_CAPABILITIES.includes(capability as AdminCapability) && ids.length > 0) return false;
  return true;
}

function validClaims(value: unknown): value is SubjectSnapshotClaims {
  if (!isPlainObject(value) || !exactKeys(value, CLAIM_KEYS)) return false;
  return isSiteKey(value.siteKey)
    && typeof value.subjectId === 'string' && IDENTIFIER_PATTERN.test(value.subjectId)
    && typeof value.sessionPublicId === 'string' && IDENTIFIER_PATTERN.test(value.sessionPublicId)
    && typeof value.role === 'string' && parseRole(value.role) !== null
    && Number.isSafeInteger(value.iamRevision) && (value.iamRevision as number) >= 1
    && Number.isSafeInteger(value.authzRevision) && (value.authzRevision as number) >= 1
    && typeof value.denied === 'boolean'
    && typeof value.canCreatePosts === 'boolean'
    && Number.isSafeInteger(value.sessionExpiresAt) && (value.sessionExpiresAt as number) > 0
    && Number.isSafeInteger(value.issuedAt) && (value.issuedAt as number) > 0
    && Number.isSafeInteger(value.expiresAt) && (value.expiresAt as number) > (value.issuedAt as number)
    && (value.expiresAt as number) <= (value.sessionExpiresAt as number)
    && Array.isArray(value.grants) && value.grants.every(validGrant)
    && new Set(value.grants.map((grant) => grant.capability)).size === value.grants.length;
}

function canonicalJson(value: unknown): string {
  if (value === null || typeof value === 'string' || typeof value === 'boolean' || typeof value === 'number') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (isPlainObject(value)) {
    const keys = Reflect.ownKeys(value);
    if (keys.some((key) => typeof key !== 'string')) throw new SubjectSnapshotError('invalid_claims');
    const sorted = (keys as string[]).sort();
    return `{${sorted.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(',')}}`;
  }
  throw new SubjectSnapshotError('invalid_claims');
}

/**
 * Canonical, key-sorted JSON serialization of the claims. Grant object keys and
 * all nested object keys are sorted; array order (grants, resource ids) is
 * preserved as signed.
 */
export function canonicalSubjectSnapshotClaims(claims: SubjectSnapshotClaims): string {
  if (!validClaims(claims)) throw new SubjectSnapshotError('invalid_claims');
  return canonicalJson(claims);
}

function cloneClaims(claims: SubjectSnapshotClaims): SubjectSnapshotClaims {
  return {
    siteKey: claims.siteKey,
    subjectId: claims.subjectId,
    sessionPublicId: claims.sessionPublicId,
    role: claims.role,
    iamRevision: claims.iamRevision,
    authzRevision: claims.authzRevision,
    denied: claims.denied,
    canCreatePosts: claims.canCreatePosts,
    sessionExpiresAt: claims.sessionExpiresAt,
    grants: claims.grants.map((grant) => ({
      capability: grant.capability,
      performanceIds: grant.performanceIds === null ? null : [...grant.performanceIds],
    })),
    issuedAt: claims.issuedAt,
    expiresAt: claims.expiresAt,
  };
}

function asBufferSource(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer instanceof ArrayBuffer && bytes.byteOffset === 0 && bytes.byteLength === bytes.buffer.byteLength
    ? bytes.buffer
    : bytes.slice().buffer;
}

function base64UrlEncode(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlDecode(value: string): Uint8Array {
  const padded = value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (value.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function usableSecret(secret: Uint8Array): boolean {
  return secret instanceof Uint8Array && secret.byteLength >= 32;
}

async function hmacKey(secret: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', asBufferSource(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
}

function signedPayload(claims: SubjectSnapshotClaims): Uint8Array {
  return TEXT.encode(`${SUBJECT_SNAPSHOT_DOMAIN}:${canonicalSubjectSnapshotClaims(claims)}`);
}

export async function signSubjectSnapshot(secret: Uint8Array, claims: SubjectSnapshotClaims): Promise<SignedSubjectSnapshot> {
  if (!usableSecret(secret)) throw new SubjectSnapshotError('invalid_secret');
  if (!validClaims(claims)) throw new SubjectSnapshotError('invalid_claims');
  const normalized = cloneClaims(claims);
  const signature = new Uint8Array(await crypto.subtle.sign('HMAC', await hmacKey(secret), asBufferSource(signedPayload(normalized))));
  return { claims: normalized, signature: base64UrlEncode(signature) };
}

function assertEnvelope(value: unknown): asserts value is SignedSubjectSnapshot {
  if (!isPlainObject(value) || !exactKeys(value, ['claims', 'signature'])
    || typeof value.signature !== 'string' || !SIGNATURE_PATTERN.test(value.signature)) {
    throw new SubjectSnapshotError('invalid_token');
  }
}

export function validateSubjectSnapshotClaims(
  signed: SignedSubjectSnapshot,
  expectations: SubjectSnapshotExpectation = {},
  now: number = Date.now(),
): SubjectSnapshotClaims {
  assertEnvelope(signed);
  const claims = signed.claims;
  if (!validClaims(claims)) throw new SubjectSnapshotError('invalid_claims');
  if (claims.sessionExpiresAt <= now) throw new SubjectSnapshotError('session_expired');
  if (claims.expiresAt <= now) throw new SubjectSnapshotError('expired');
  if (claims.issuedAt > now) throw new SubjectSnapshotError('not_yet_valid');
  if (expectations.siteKey !== undefined && expectations.siteKey !== claims.siteKey) {
    throw new SubjectSnapshotError('site_mismatch');
  }
  if (expectations.subjectId !== undefined && expectations.subjectId !== claims.subjectId) {
    throw new SubjectSnapshotError('subject_mismatch');
  }
  if (expectations.sessionPublicId !== undefined && expectations.sessionPublicId !== claims.sessionPublicId) {
    throw new SubjectSnapshotError('session_mismatch');
  }
  if (expectations.role !== undefined && expectations.role !== claims.role) {
    throw new SubjectSnapshotError('role_mismatch');
  }
  if (expectations.iamRevision !== undefined && expectations.iamRevision !== claims.iamRevision) {
    throw new SubjectSnapshotError('iam_revision_mismatch');
  }
  if (expectations.authzRevision !== undefined && expectations.authzRevision !== claims.authzRevision) {
    throw new SubjectSnapshotError('authz_revision_mismatch');
  }
  if (expectations.denied !== undefined && expectations.denied !== claims.denied) {
    throw new SubjectSnapshotError('denied_mismatch');
  }
  if (expectations.canCreatePosts !== undefined && expectations.canCreatePosts !== claims.canCreatePosts) {
    throw new SubjectSnapshotError('can_create_posts_mismatch');
  }
  if (expectations.sessionExpiresAt !== undefined && expectations.sessionExpiresAt !== claims.sessionExpiresAt) {
    throw new SubjectSnapshotError('session_expiry_mismatch');
  }
  return cloneClaims(claims);
}

export async function verifySubjectSnapshot(
  secret: Uint8Array,
  signed: SignedSubjectSnapshot,
  expectations: SubjectSnapshotExpectation = {},
  now: number = Date.now(),
): Promise<SubjectSnapshotClaims> {
  if (!usableSecret(secret)) throw new SubjectSnapshotError('invalid_secret');
  assertEnvelope(signed);
  let signature: Uint8Array;
  try {
    signature = base64UrlDecode(signed.signature);
  } catch {
    throw new SubjectSnapshotError('invalid_token');
  }
  if (signature.byteLength !== 32) throw new SubjectSnapshotError('invalid_token');
  let payload: Uint8Array;
  try {
    // The MAC is checked over the canonical form of whatever claims were
    // presented, so tampering with the payload surfaces as `tampered` even when
    // the tampered shape is itself invalid.
    payload = TEXT.encode(`${SUBJECT_SNAPSHOT_DOMAIN}:${canonicalJson(signed.claims)}`);
  } catch {
    throw new SubjectSnapshotError('invalid_token');
  }
  const ok = await crypto.subtle.verify('HMAC', await hmacKey(secret), asBufferSource(signature), asBufferSource(payload));
  if (!ok) throw new SubjectSnapshotError('tampered');
  return validateSubjectSnapshotClaims(signed, expectations, now);
}
