import { isSiteKey } from './site-key.ts';

export interface StepUpAssertionClaims {
  siteKey: string;
  action: string;
  resourceId: string;
  commandDigest: string;
  authzRevision: number;
  jti: string;
  subjectId: string;
  issuedAt: number;
  expiresAt: number;
}

export type StepUpAssertionExpectation = Partial<Pick<
  StepUpAssertionClaims,
  'siteKey' | 'action' | 'resourceId' | 'subjectId' | 'commandDigest' | 'authzRevision'
>>;

export class StepUpAssertionError extends Error {
  readonly code:
    | 'invalid_token'
    | 'tampered'
    | 'expired'
    | 'action_mismatch'
    | 'target_mismatch'
    | 'subject_mismatch'
    | 'site_mismatch'
    | 'digest_mismatch'
    | 'revision_mismatch';

  constructor(code: StepUpAssertionError['code'], message?: string) {
    super(message ?? code);
    this.code = code;
  }
}

const TEXT = new TextEncoder();

function base64UrlEncode(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlDecode(value: string): Uint8Array {
  const padded = value.replace(/-/g, '+').replace(/_/g, '/')
    + '='.repeat((4 - (value.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function exactClaims(value: unknown): value is StepUpAssertionClaims {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const keys = [
    'siteKey', 'action', 'resourceId', 'commandDigest', 'authzRevision',
    'jti', 'subjectId', 'issuedAt', 'expiresAt',
  ] as const;
  const record = value as Record<string, unknown>;
  if (Reflect.ownKeys(record).length !== keys.length || keys.some((key) => !Object.hasOwn(record, key))) {
    return false;
  }
  return isSiteKey(record.siteKey)
    && typeof record.action === 'string' && /^[a-z][a-z0-9:_-]{0,127}$/.test(record.action)
    && typeof record.resourceId === 'string' && /^[A-Za-z0-9][A-Za-z0-9_:-]{0,127}$/.test(record.resourceId)
    && typeof record.commandDigest === 'string' && /^[a-f0-9]{64}$/.test(record.commandDigest)
    && Number.isSafeInteger(record.authzRevision) && (record.authzRevision as number) >= 1
    && typeof record.jti === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/.test(record.jti)
    && typeof record.subjectId === 'string' && /^[A-Za-z0-9][A-Za-z0-9_:-]{0,127}$/.test(record.subjectId)
    && Number.isSafeInteger(record.issuedAt) && (record.issuedAt as number) > 0
    && Number.isSafeInteger(record.expiresAt) && (record.expiresAt as number) > (record.issuedAt as number);
}

function asBufferSource(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer instanceof ArrayBuffer && bytes.byteOffset === 0 && bytes.byteLength === bytes.buffer.byteLength
    ? bytes.buffer
    : bytes.slice().buffer;
}

async function hmacKey(secret: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    'raw',
    asBufferSource(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify'],
  );
}

export async function signStepUpAssertion(
  secret: Uint8Array,
  claims: StepUpAssertionClaims,
): Promise<string> {
  if (!exactClaims(claims)) throw new StepUpAssertionError('invalid_token', 'invalid_claims');
  const payload = base64UrlEncode(TEXT.encode(JSON.stringify(claims)));
  const signature = new Uint8Array(await crypto.subtle.sign('HMAC', await hmacKey(secret), TEXT.encode(payload)));
  return `${payload}.${base64UrlEncode(signature)}`;
}

export async function verifyStepUpAssertion(
  secret: Uint8Array,
  token: string,
  expectations: StepUpAssertionExpectation = {},
  now: number = Date.now(),
): Promise<StepUpAssertionClaims> {
  if (typeof token !== 'string' || token.split('.').length !== 2) {
    throw new StepUpAssertionError('invalid_token');
  }
  const [payload, signature] = token.split('.') as [string, string];
  let sigBytes: Uint8Array;
  try {
    sigBytes = base64UrlDecode(signature);
  } catch {
    throw new StepUpAssertionError('invalid_token');
  }
  const ok = await crypto.subtle.verify(
    'HMAC',
    await hmacKey(secret),
    asBufferSource(sigBytes),
    TEXT.encode(payload),
  );
  if (!ok) throw new StepUpAssertionError('tampered');

  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(base64UrlDecode(payload)));
  } catch {
    throw new StepUpAssertionError('invalid_token');
  }
  if (!exactClaims(parsed)) throw new StepUpAssertionError('invalid_token');
  if (parsed.expiresAt <= now) throw new StepUpAssertionError('expired');
  if (expectations.siteKey !== undefined && expectations.siteKey !== parsed.siteKey) {
    throw new StepUpAssertionError('site_mismatch');
  }
  if (expectations.action !== undefined && expectations.action !== parsed.action) {
    throw new StepUpAssertionError('action_mismatch');
  }
  if (expectations.resourceId !== undefined && expectations.resourceId !== parsed.resourceId) {
    throw new StepUpAssertionError('target_mismatch');
  }
  if (expectations.subjectId !== undefined && expectations.subjectId !== parsed.subjectId) {
    throw new StepUpAssertionError('subject_mismatch');
  }
  if (expectations.commandDigest !== undefined && expectations.commandDigest !== parsed.commandDigest) {
    throw new StepUpAssertionError('digest_mismatch');
  }
  if (expectations.authzRevision !== undefined && expectations.authzRevision !== parsed.authzRevision) {
    throw new StepUpAssertionError('revision_mismatch');
  }
  return { ...parsed };
}
