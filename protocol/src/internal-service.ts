import { COMMUNITY_IDENTIFIER_PATTERN, IAM_BRIDGE_VERSION, parseRole, parseTrustedStepUpProof } from '@lwcc/contracts/v2';
import type { Role, TrustedStepUpProof } from '@lwcc/contracts/v2';
import type { Principal } from './principal.ts';

export const INTERNAL_SERVICE_VERSION = 'lwcc.internal-service.v1';

export const INTERNAL_SERVICES = Object.freeze({
  identity: 'identity-service',
  hengshan: 'hengshan-service',
} as const);
export type InternalServiceName = (typeof INTERNAL_SERVICES)[keyof typeof INTERNAL_SERVICES];

export const INTERNAL_SERVICE_ORIGINS: Readonly<Record<InternalServiceName, string>> = Object.freeze({
  'identity-service': 'https://identity-service.internal',
  'hengshan-service': 'https://hengshan-service.internal',
});

export const INTERNAL_SERVICE_HEADERS = Object.freeze({
  version: 'X-LWCC-Internal-Version',
  service: 'X-LWCC-Internal-Service',
  timestamp: 'X-LWCC-Internal-Timestamp',
  nonce: 'X-LWCC-Internal-Nonce',
  signature: 'X-LWCC-Internal-Signature',
  responseTimestamp: 'X-LWCC-Internal-Response-Timestamp',
  responseSignature: 'X-LWCC-Internal-Response-Signature',
});

export const INTERNAL_SERVICE_LIMITS = Object.freeze({
  clockSkewMs: 30_000,
  timeoutMs: 8_000,
  jsonBytes: 64 * 1024,
  stepUpJsonBytes: 300 * 1024,
  proxyBodyBytes: 4 * 1024 * 1024,
  responseBytes: 4 * 1024 * 1024,
  pathCharacters: 4_096,
});

export const INTERNAL_IDENTITY_SERVICE_PATHS = Object.freeze({
  sessionAuthorize: '/internal/identity-service/session/authorize',
  csrfVerify: '/internal/identity-service/csrf/verify',
  stepUpResolve: '/internal/identity-service/step-up/resolve',
  stepUpBinding: '/internal/identity-service/step-up/binding',
  stepUpReadiness: '/internal/identity-service/step-up/readiness',
  proxyPrefix: '/internal/identity-service/proxy',
});

export const INTERNAL_HENGSHAN_SERVICE_PATHS = Object.freeze({
  proxyPrefix: '/internal/hengshan-service/proxy',
  projectionPush: '/internal/hengshan-service/projection/push',
});

export type InternalServiceErrorCode =
  | 'configuration_invalid'
  | 'invalid_request'
  | 'body_too_large'
  | 'unauthorized'
  | 'forbidden'
  | 'not_found'
  | 'method_not_allowed'
  | 'timeout'
  | 'redirect_refused'
  | 'invalid_response'
  | 'upstream_error';

const STATUS_BY_INTERNAL_ERROR: Readonly<Record<InternalServiceErrorCode, number>> = Object.freeze({
  configuration_invalid: 503,
  invalid_request: 400,
  body_too_large: 413,
  unauthorized: 401,
  forbidden: 403,
  not_found: 404,
  method_not_allowed: 405,
  timeout: 504,
  redirect_refused: 502,
  invalid_response: 502,
  upstream_error: 503,
});

export class InternalServiceError extends Error {
  readonly code: InternalServiceErrorCode;
  readonly status: number;

  constructor(code: InternalServiceErrorCode, message?: string) {
    super(message ?? code);
    this.name = 'InternalServiceError';
    this.code = code;
    this.status = STATUS_BY_INTERNAL_ERROR[code];
  }
}

const TEXT = new TextEncoder();
const JSON_CONTENT_TYPE = /^application\/json(?:[ \t]*;[ \t]*charset[ \t]*=[ \t]*(?:utf-8|"utf-8"))?[ \t]*$/i;
const NONCE_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const SIGNATURE_PATTERN = /^[a-f0-9]{64}$/;
const TIMESTAMP_PATTERN = /^(?:0|[1-9][0-9]*)$/;
const IDENTIFIER_SEGMENT = 'A-Za-z0-9._:-';

function fail(code: InternalServiceErrorCode, message?: string): never {
  throw new InternalServiceError(code, message);
}

function asBytes(value: string | Uint8Array): Uint8Array {
  return typeof value === 'string' ? TEXT.encode(value) : value;
}

function secretBytes(secret: string | Uint8Array): Uint8Array {
  const bytes = typeof secret === 'string' ? TEXT.encode(secret) : secret;
  if (!(bytes instanceof Uint8Array) || bytes.byteLength < 32 || bytes.byteLength > 4096) {
    fail('configuration_invalid', 'internal service secret must be 32..4096 bytes');
  }
  return bytes;
}

function asBufferSource(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer instanceof ArrayBuffer && bytes.byteOffset === 0 && bytes.byteLength === bytes.buffer.byteLength
    ? bytes.buffer
    : bytes.slice().buffer;
}

function toHex(bytes: Uint8Array): string {
  return [...bytes].map((byte) => byte.toString(16).padStart(2, '0')).join('');
}

function fromHex(value: string): Uint8Array {
  if (!SIGNATURE_PATTERN.test(value)) fail('invalid_request', 'invalid hex signature');
  const bytes = new Uint8Array(value.length / 2);
  for (let index = 0; index < bytes.length; index++) {
    bytes[index] = Number.parseInt(value.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

function base64Url(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  return toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', asBufferSource(bytes))));
}

async function hmacKey(secret: string | Uint8Array, usage: ('sign' | 'verify')[]): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', asBufferSource(secretBytes(secret)), { name: 'HMAC', hash: 'SHA-256' }, false, usage);
}

function clockOf(now?: () => number): number {
  const value = now ? now() : Date.now();
  if (!Number.isSafeInteger(value) || value < 0) fail('configuration_invalid', 'invalid clock');
  return value;
}

function validatePathWithQuery(raw: string): { url: URL; pathWithQuery: string; pathname: string; search: string } {
  if (typeof raw !== 'string' || raw.length < 1 || raw.length > INTERNAL_SERVICE_LIMITS.pathCharacters
    || !raw.startsWith('/') || raw.startsWith('//') || raw.includes('#') || raw.includes('\\')
    || /[\u0000-\u001f\u007f]/.test(raw)) fail('invalid_request', 'invalid internal path');
  let url: URL;
  try { url = new URL(raw, INTERNAL_SERVICE_ORIGINS['identity-service']); }
  catch { return fail('invalid_request', 'invalid internal path'); }
  if (url.origin !== INTERNAL_SERVICE_ORIGINS['identity-service'] || url.hash) fail('invalid_request', 'invalid internal path');
  // Raw encoding or dot segments must never be normalized into another route.
  if (url.pathname + url.search !== raw) fail('invalid_request', 'non-canonical internal path');
  if (raw.split('?')[0]!.split('/').some((segment) => segment === '.' || segment === '..')) {
    fail('invalid_request', 'dot segments are not allowed');
  }
  return { url, pathWithQuery: raw, pathname: url.pathname, search: url.search };
}

function validSegmentPath(path: string): boolean {
  return path.split('/').every((segment, index) => index === 0
    ? segment === ''
    : segment.length > 0 && segment !== '.' && segment !== '..' && /^[A-Za-z0-9._~:-]+$/.test(segment));
}

const IDENTITY_AUTH_PATH = /^\/api\/auth(?:\/[A-Za-z0-9._~:-]+)+$/;
const IDENTITY_ACCOUNT_PATH = new RegExp(`^\\/api\\/account(?:\\/[${IDENTIFIER_SEGMENT}]+)*$`);
const IDENTITY_STEP_UP_READINESS_PATH = '/api/admin/step-up/readiness';
const IDENTITY_STEP_UP_CHALLENGE_PATHS = new Set(['/api/admin/step-up/challenges', '/api/admin/step-up/verify-password']);
const SAFE_METHOD = /^(?:GET|HEAD|POST|PUT|PATCH|DELETE)$/;

export function isAllowedIdentityProxyPath(method: string, publicPathname: string): boolean {
  if (!SAFE_METHOD.test(method) || !validSegmentPath(publicPathname)) return false;
  if (IDENTITY_AUTH_PATH.test(publicPathname)) return true;
  if (IDENTITY_ACCOUNT_PATH.test(publicPathname)) return ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(method);
  if (publicPathname === IDENTITY_STEP_UP_READINESS_PATH) return method === 'GET';
  if (IDENTITY_STEP_UP_CHALLENGE_PATHS.has(publicPathname)) return method === 'POST';
  return false;
}

interface AdminPathRule {
  pattern: RegExp;
  methods: readonly string[];
}

const GET_ONLY = ['GET'] as const;
const GET_POST = ['GET', 'POST'] as const;
const GET_PUT = ['GET', 'PUT'] as const;
const POST_ONLY = ['POST'] as const;

const HENGSHAN_ADMIN_PATH_RULES: readonly AdminPathRule[] = Object.freeze([
  { pattern: /^\/api\/admin\/moderation$/, methods: GET_ONLY },
  { pattern: /^\/api\/admin\/moderation\/batch$/, methods: GET_POST },
  { pattern: /^\/api\/admin\/moderation\/operations\/by-key$/, methods: GET_ONLY },
  { pattern: /^\/api\/admin\/moderation\/operations\/[A-Za-z0-9._:-]+$/, methods: GET_ONLY },
  { pattern: /^\/api\/admin\/moderation\/\x70erformances\/[A-Za-z0-9._:-]+\/policy$/, methods: GET_ONLY },
  { pattern: /^\/api\/admin\/\x70osts\/[A-Za-z0-9._:-]+\/moderation$/, methods: GET_ONLY },
  { pattern: /^\/api\/admin\/\x70osts\/[A-Za-z0-9._:-]+\/media$/, methods: GET_ONLY },
  { pattern: /^\/api\/admin\/\x70osts\/[A-Za-z0-9._:-]+\/(?:approve|reject|flag|hide|restore)$/, methods: POST_ONLY },
  { pattern: /^\/api\/admin\/comments\/moderation\/(?:queue|capabilities|operations\/by-key)$/, methods: GET_ONLY },
  { pattern: /^\/api\/admin\/comments\/[A-Za-z0-9._:-]+\/moderation-detail$/, methods: GET_ONLY },
  { pattern: /^\/api\/admin\/comments\/[A-Za-z0-9._:-]+\/(?:approve|reject|flag|hide|restore)$/, methods: POST_ONLY },
  { pattern: /^\/api\/admin\/reports$/, methods: GET_ONLY },
  { pattern: /^\/api\/admin\/reports\/operations\/by-key$/, methods: GET_ONLY },
  { pattern: /^\/api\/admin\/reports\/[A-Za-z0-9._:-]+$/, methods: GET_ONLY },
  { pattern: /^\/api\/admin\/reports\/[A-Za-z0-9._:-]+\/triage$/, methods: POST_ONLY },
  { pattern: /^\/api\/admin\/appeals$/, methods: GET_ONLY },
  { pattern: /^\/api\/admin\/appeals\/capabilities$/, methods: GET_ONLY },
  { pattern: /^\/api\/admin\/appeals\/operations\/by-key$/, methods: GET_ONLY },
  { pattern: /^\/api\/admin\/appeals\/[A-Za-z0-9._:-]+$/, methods: GET_ONLY },
  { pattern: /^\/api\/admin\/appeals\/[A-Za-z0-9._:-]+\/(?:triage|review|resolve)$/, methods: POST_ONLY },
  { pattern: /^\/api\/admin\/media\/tasks$/, methods: GET_ONLY },
  { pattern: /^\/api\/admin\/media\/tasks\/[A-Za-z0-9._:-]+\/retry$/, methods: POST_ONLY },
  { pattern: /^\/api\/admin\/media\/reconcile$/, methods: POST_ONLY },
  { pattern: /^\/api\/admin\/media\/motion\/policy$/, methods: GET_PUT },
  { pattern: /^\/api\/admin\/media\/motion\/credits$/, methods: GET_POST },
  { pattern: /^\/api\/admin\/policies\/moderation$/, methods: GET_PUT },
  { pattern: /^\/api\/admin\/\x70erformances\/[A-Za-z0-9._:-]+\/policy$/, methods: GET_PUT },
  { pattern: /^\/api\/admin\/content-safety\/status$/, methods: GET_ONLY },
  { pattern: /^\/api\/admin\/content-safety\/policies$/, methods: GET_ONLY },
  { pattern: /^\/api\/admin\/content-safety\/policies\/[a-z_]+$/, methods: ['PUT'] },
  { pattern: /^\/api\/admin\/content-safety\/rules$/, methods: GET_POST },
  { pattern: /^\/api\/admin\/content-safety\/rules\/[A-Za-z0-9._:-]+$/, methods: ['DELETE'] },
  { pattern: /^\/api\/admin\/content-safety\/assessments$/, methods: GET_ONLY },
  { pattern: /^\/api\/admin\/site-scopes$/, methods: GET_ONLY },
  { pattern: /^\/api\/admin\/passport\/\x70erformances$/, methods: GET_ONLY },
  // Composite audit stays split across domains in D-1; project-60 proxies this
  // path only where the site's community audit slice is served.
  { pattern: /^\/api\/admin\/audit$/, methods: GET_ONLY },
]);

export function isAllowedHengshanAdminPath(method: string, publicPathname: string): boolean {
  if (!SAFE_METHOD.test(method) || !validSegmentPath(publicPathname)) return false;
  return HENGSHAN_ADMIN_PATH_RULES.some((rule) => rule.methods.includes(method) && rule.pattern.test(publicPathname));
}

export type IdentityServiceOperation =
  | 'session_authorize'
  | 'csrf_verify'
  | 'step_up_resolve'
  | 'step_up_binding'
  | 'step_up_readiness'
  | 'proxy';

export type HengshanServiceOperation = 'projection_push' | 'proxy';

export interface InternalRouteMatch<Operation extends string> {
  operation: Operation;
  publicPath?: string;
  maxBodyBytes: number;
  json: boolean;
}

export function matchIdentityServiceRoute(method: string, pathname: string): InternalRouteMatch<IdentityServiceOperation> | null {
  if (method === 'POST' && pathname === INTERNAL_IDENTITY_SERVICE_PATHS.sessionAuthorize) {
    return { operation: 'session_authorize', maxBodyBytes: INTERNAL_SERVICE_LIMITS.jsonBytes, json: true };
  }
  if (method === 'POST' && pathname === INTERNAL_IDENTITY_SERVICE_PATHS.csrfVerify) {
    return { operation: 'csrf_verify', maxBodyBytes: INTERNAL_SERVICE_LIMITS.jsonBytes, json: true };
  }
  if (method === 'POST' && pathname === INTERNAL_IDENTITY_SERVICE_PATHS.stepUpResolve) {
    return { operation: 'step_up_resolve', maxBodyBytes: INTERNAL_SERVICE_LIMITS.stepUpJsonBytes, json: true };
  }
  if (method === 'POST' && pathname === INTERNAL_IDENTITY_SERVICE_PATHS.stepUpBinding) {
    return { operation: 'step_up_binding', maxBodyBytes: INTERNAL_SERVICE_LIMITS.jsonBytes, json: true };
  }
  if (method === 'POST' && pathname === INTERNAL_IDENTITY_SERVICE_PATHS.stepUpReadiness) {
    return { operation: 'step_up_readiness', maxBodyBytes: INTERNAL_SERVICE_LIMITS.jsonBytes, json: true };
  }
  const prefix = INTERNAL_IDENTITY_SERVICE_PATHS.proxyPrefix;
  if (pathname.startsWith(`${prefix}/`)) {
    const publicPath = pathname.slice(prefix.length);
    if (isAllowedIdentityProxyPath(method, publicPath)) {
      return { operation: 'proxy', publicPath, maxBodyBytes: INTERNAL_SERVICE_LIMITS.proxyBodyBytes, json: false };
    }
  }
  return null;
}

export function matchHengshanServiceRoute(method: string, pathname: string): InternalRouteMatch<HengshanServiceOperation> | null {
  if (method === 'POST' && pathname === INTERNAL_HENGSHAN_SERVICE_PATHS.projectionPush) {
    return { operation: 'projection_push', maxBodyBytes: INTERNAL_SERVICE_LIMITS.jsonBytes, json: true };
  }
  const prefix = INTERNAL_HENGSHAN_SERVICE_PATHS.proxyPrefix;
  if (pathname.startsWith(`${prefix}/`)) {
    const publicPath = pathname.slice(prefix.length);
    if (isAllowedHengshanAdminPath(method, publicPath)) {
      return { operation: 'proxy', publicPath, maxBodyBytes: INTERNAL_SERVICE_LIMITS.proxyBodyBytes, json: false };
    }
  }
  return null;
}

export function matchInternalServiceRoute(service: InternalServiceName, method: string, pathname: string):
  InternalRouteMatch<IdentityServiceOperation | HengshanServiceOperation> | null {
  return service === INTERNAL_SERVICES.identity
    ? matchIdentityServiceRoute(method, pathname)
    : matchHengshanServiceRoute(method, pathname);
}

// Explicit proxy header allowlists. No caller can smuggle an arbitrary header
// through the internal tunnel: both the client and the receiving server rebuild
// Headers from these lists only. Internal auth headers never appear here.
const CONTINUITY_REQUEST_HEADERS = [
  'x-expected-userid', 'x-expected-session-id', 'x-expected-iam-revision', 'x-expected-authz-revision',
] as const;
export const IDENTITY_PROXY_REQUEST_HEADERS: readonly string[] = Object.freeze([
  'accept', 'accept-language', 'authorization', 'cookie', 'content-type', 'origin', 'referer', 'user-agent',
  'cache-control', 'sec-fetch-site', 'sec-fetch-mode', 'sec-fetch-dest',
  'x-csrf-token', 'idempotency-key', 'if-match',
  'x-lwcc-contract-version', 'x-lwcc-step-up-reference', 'x-lwcc-step-up-proof',
  'x-lwcc-identity-version', 'x-lwcc-identity-stepup', 'x-lwcc-media-version',
  'x-lwcc-motion-version', 'x-lwcc-post-edit-version',
  ...CONTINUITY_REQUEST_HEADERS,
]);
export const HENGSHAN_PROXY_REQUEST_HEADERS: readonly string[] = Object.freeze([
  'accept', 'accept-language', 'cookie', 'content-type', 'origin', 'referer',
  'cache-control', 'sec-fetch-site', 'sec-fetch-mode', 'sec-fetch-dest',
  'x-csrf-token', 'idempotency-key', 'if-match', 'x-admin-reason',
  'x-lwcc-contract-version', 'x-lwcc-step-up-reference', 'x-lwcc-step-up-proof',
  'x-lwcc-media-version', 'x-lwcc-motion-version', 'x-lwcc-post-edit-version',
  ...CONTINUITY_REQUEST_HEADERS,
]);
export const IDENTITY_PROXY_RESPONSE_HEADERS: readonly string[] = Object.freeze([
  'content-type', 'cache-control', 'set-cookie', 'vary', 'etag', 'last-modified',
  'x-lwcc-contract-version', 'x-request-id', 'www-authenticate', 'allow', 'retry-after',
  'content-disposition',
]);
export const HENGSHAN_PROXY_RESPONSE_HEADERS: readonly string[] = Object.freeze([
  'content-type', 'cache-control', 'etag', 'x-lwcc-contract-version', 'x-request-id',
  'allow', 'retry-after', 'content-disposition',
]);

export function pickAllowlistedHeaders(source: HeadersInit | Headers, allowlist: readonly string[]): Headers {
  const input = source instanceof Headers ? source : new Headers(source);
  const picked = new Headers();
  for (const rawName of allowlist) {
    const name = rawName.toLowerCase();
    if (name === 'set-cookie') {
      const getSetCookie = (input as Headers & { getSetCookie?: () => string[] }).getSetCookie;
      if (typeof getSetCookie === 'function') {
        for (const value of getSetCookie.call(input)) picked.append('Set-Cookie', value);
        continue;
      }
    }
    const value = input.get(name);
    if (value !== null) picked.set(name, value);
  }
  return picked;
}

export interface InternalReplayCache {
  accept(service: InternalServiceName, nonce: string, timestamp: number, now: number): boolean;
  size(): number;
}

/**
 * Per-isolate replay guard for the timestamped internal envelope. Entries are
 * retained for twice the accepted clock window; workers also run the path and
 * domain-level idempotency/reference guards behind this transport layer.
 */
export function createInternalReplayCache(windowMs: number = INTERNAL_SERVICE_LIMITS.clockSkewMs): InternalReplayCache {
  if (!Number.isSafeInteger(windowMs) || windowMs < 1) fail('configuration_invalid', 'invalid replay window');
  const seen = new Map<string, number>();
  let lastSweep = 0;
  return {
    accept(service, nonce, timestamp, now) {
      if (now - lastSweep > windowMs) {
        lastSweep = now;
        for (const [key, expiresAt] of seen) if (expiresAt <= now) seen.delete(key);
      }
      const key = `${service}\n${nonce}`;
      if (seen.has(key)) return false;
      seen.set(key, timestamp + windowMs * 2);
      return true;
    },
    size: () => seen.size,
  };
}

async function readBoundedBytes(body: ReadableStream<Uint8Array> | null, maxBytes: number, declaredLength?: string | null,
  signal?: AbortSignal): Promise<Uint8Array> {
  if (declaredLength !== undefined && declaredLength !== null) {
    if (!TIMESTAMP_PATTERN.test(declaredLength) || !Number.isSafeInteger(Number(declaredLength)) || Number(declaredLength) > maxBytes) {
      fail('body_too_large', 'declared body size exceeds limit');
    }
  }
  if (!body) {
    if (declaredLength !== undefined && declaredLength !== null && Number(declaredLength) !== 0) {
      fail('invalid_request', 'body missing');
    }
    return new Uint8Array(0);
  }
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  let aborted = signal?.aborted === true;
  const onAbort = () => {
    aborted = true;
    void reader.cancel().catch(() => {});
  };
  signal?.addEventListener('abort', onAbort, { once: true });
  try {
    for (;;) {
      if (aborted) fail('timeout', 'internal service deadline exceeded');
      const next = await reader.read();
      if (aborted) fail('timeout', 'internal service deadline exceeded');
      if (next.done) break;
      size += next.value.byteLength;
      if (size > maxBytes) {
        await reader.cancel().catch(() => {});
        fail('body_too_large', 'body exceeds limit');
      }
      chunks.push(next.value);
    }
  } finally {
    signal?.removeEventListener('abort', onAbort);
    reader.releaseLock();
  }
  if (declaredLength !== undefined && declaredLength !== null && Number(declaredLength) !== size) {
    fail('invalid_request', 'body length mismatch');
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  return bytes;
}

function requestCanonical(service: InternalServiceName, method: string, pathWithQuery: string, timestamp: string,
  nonce: string, bodyHash: string): string {
  return `${INTERNAL_SERVICE_VERSION}\n${service}\n${method}\n${pathWithQuery}\n${timestamp}\n${nonce}\n${bodyHash}`;
}

function responseCanonical(service: InternalServiceName, method: string, pathWithQuery: string, requestTimestamp: string,
  requestNonce: string, status: number, responseTimestamp: string, bodyHash: string): string {
  return `${INTERNAL_SERVICE_VERSION}\nresponse\n${service}\n${method}\n${pathWithQuery}\n${requestTimestamp}\n${requestNonce}\n${status}\n${responseTimestamp}\n${bodyHash}`;
}

export interface SignedInternalRequestOptions {
  service: InternalServiceName;
  secret: string | Uint8Array;
  method: string;
  /** Internal path (including query), bound into the HMAC. */
  path: string;
  headers?: HeadersInit;
  body?: Uint8Array | string;
  now?: () => number;
  timestamp?: number;
  nonce?: string;
}

export async function createSignedInternalRequest(options: SignedInternalRequestOptions): Promise<Request> {
  const method = options.method.toUpperCase();
  if (!SAFE_METHOD.test(method)) fail('invalid_request', 'invalid method');
  const path = validatePathWithQuery(options.path);
  if (!matchInternalServiceRoute(options.service, method, path.pathname)) fail('not_found', 'internal route is not whitelisted');
  if (options.nonce !== undefined && !NONCE_PATTERN.test(options.nonce)) fail('invalid_request', 'invalid nonce');
  const timestamp = options.timestamp ?? clockOf(options.now);
  if (!Number.isSafeInteger(timestamp) || timestamp < 0) fail('invalid_request', 'invalid timestamp');
  const nonce = options.nonce ?? base64Url(crypto.getRandomValues(new Uint8Array(32)));
  const body = options.body === undefined ? new Uint8Array(0) : asBytes(options.body);
  if ((method === 'GET' || method === 'HEAD') && body.byteLength > 0) fail('invalid_request', 'GET/HEAD body is not allowed');
  if (body.byteLength > INTERNAL_SERVICE_LIMITS.proxyBodyBytes) fail('body_too_large', 'request body exceeds limit');
  const bodyHash = await sha256Hex(body);
  const signature = toHex(new Uint8Array(await crypto.subtle.sign(
    'HMAC',
    await hmacKey(options.secret, ['sign']),
    TEXT.encode(requestCanonical(options.service, method, path.pathWithQuery, String(timestamp), nonce, bodyHash)),
  )));
  const headers = new Headers(options.headers);
  headers.set(INTERNAL_SERVICE_HEADERS.version, INTERNAL_SERVICE_VERSION);
  headers.set(INTERNAL_SERVICE_HEADERS.service, options.service);
  headers.set(INTERNAL_SERVICE_HEADERS.timestamp, String(timestamp));
  headers.set(INTERNAL_SERVICE_HEADERS.nonce, nonce);
  headers.set(INTERNAL_SERVICE_HEADERS.signature, signature);
  return new Request(`${INTERNAL_SERVICE_ORIGINS[options.service]}${path.pathWithQuery}`, {
    method,
    headers,
    ...(method === 'GET' || method === 'HEAD' ? {} : { body: asBufferSource(body) }),
    redirect: 'manual',
  });
}

export interface VerifiedInternalRequest {
  service: InternalServiceName;
  operation: IdentityServiceOperation | HengshanServiceOperation;
  method: string;
  pathWithQuery: string;
  pathname: string;
  search: string;
  publicPath?: string;
  body: Uint8Array;
  headers: Headers;
  requestTimestamp: string;
  requestNonce: string;
}

export interface VerifyInternalRequestOptions {
  service: InternalServiceName;
  secret: string | Uint8Array;
  now?: () => number;
  replayCache?: InternalReplayCache;
}

export async function verifyInternalServiceRequest(
  request: Request,
  options: VerifyInternalRequestOptions,
): Promise<VerifiedInternalRequest> {
  const service = options.service;
  const method = request.method.toUpperCase();
  if (!SAFE_METHOD.test(method)) fail('method_not_allowed', 'method not allowed');
  let url: URL;
  try { url = new URL(request.url); } catch { return fail('invalid_request', 'invalid url'); }
  if (url.username || url.password || url.hash) fail('invalid_request', 'invalid internal url');
  const path = validatePathWithQuery(`${url.pathname}${url.search}`);
  const route = matchInternalServiceRoute(service, method, path.pathname);
  if (!route) fail('not_found', 'internal route is not whitelisted');
  if (request.headers.has('Content-Encoding')) fail('invalid_request', 'content encoding is not supported');
  if (route.json && !JSON_CONTENT_TYPE.test(request.headers.get('Content-Type') ?? '')) {
    fail('invalid_request', 'internal JSON content-type required');
  }
  const headerVersion = request.headers.get(INTERNAL_SERVICE_HEADERS.version);
  if (headerVersion !== INTERNAL_SERVICE_VERSION) fail('unauthorized', 'invalid internal service version');
  if (request.headers.get(INTERNAL_SERVICE_HEADERS.service) !== service) fail('unauthorized', 'invalid internal service');
  const timestampRaw = request.headers.get(INTERNAL_SERVICE_HEADERS.timestamp);
  const nonce = request.headers.get(INTERNAL_SERVICE_HEADERS.nonce);
  const signature = request.headers.get(INTERNAL_SERVICE_HEADERS.signature);
  if (timestampRaw === null || !TIMESTAMP_PATTERN.test(timestampRaw) || !Number.isSafeInteger(Number(timestampRaw))) {
    fail('unauthorized', 'invalid internal timestamp');
  }
  if (nonce === null || !NONCE_PATTERN.test(nonce)) fail('unauthorized', 'invalid internal nonce');
  if (signature === null || !SIGNATURE_PATTERN.test(signature)) fail('unauthorized', 'invalid internal signature');
  const now = clockOf(options.now);
  const timestamp = Number(timestampRaw);
  if (Math.abs(now - timestamp) > INTERNAL_SERVICE_LIMITS.clockSkewMs) fail('unauthorized', 'internal timestamp outside window');
  const body = await readBoundedBytes(request.body, route.maxBodyBytes, request.headers.get('Content-Length'));
  const bodyHash = await sha256Hex(body);
  const canonical = requestCanonical(service, method, path.pathWithQuery, timestampRaw, nonce, bodyHash);
  const verified = await crypto.subtle.verify(
    'HMAC',
    await hmacKey(options.secret, ['verify']),
    asBufferSource(fromHex(signature)),
    TEXT.encode(canonical),
  );
  if (!verified) fail('unauthorized', 'invalid internal signature');
  if (options.replayCache && !options.replayCache.accept(service, nonce, timestamp, now)) {
    fail('unauthorized', 'internal request replay');
  }
  return {
    service,
    operation: route.operation,
    method,
    pathWithQuery: path.pathWithQuery,
    pathname: path.pathname,
    search: path.search,
    ...(route.publicPath !== undefined ? { publicPath: route.publicPath } : {}),
    body,
    headers: request.headers,
    requestTimestamp: timestampRaw,
    requestNonce: nonce,
  };
}

export interface SignedInternalResponseOptions {
  request: VerifiedInternalRequest;
  secret: string | Uint8Array;
  status?: number;
  headers?: HeadersInit;
  body?: Uint8Array | string;
  now?: () => number;
}

export async function createSignedInternalResponse(options: SignedInternalResponseOptions): Promise<Response> {
  const status = options.status ?? 200;
  if (!Number.isSafeInteger(status) || status < 200 || status > 599) fail('configuration_invalid', 'invalid response status');
  const body = options.body === undefined ? new Uint8Array(0) : asBytes(options.body);
  if (body.byteLength > INTERNAL_SERVICE_LIMITS.responseBytes) fail('body_too_large', 'response body exceeds limit');
  const timestamp = String(clockOf(options.now));
  const bodyHash = await sha256Hex(body);
  const signature = toHex(new Uint8Array(await crypto.subtle.sign(
    'HMAC',
    await hmacKey(options.secret, ['sign']),
    TEXT.encode(responseCanonical(
      options.request.service, options.request.method, options.request.pathWithQuery,
      options.request.requestTimestamp, options.request.requestNonce, status, timestamp, bodyHash,
    )),
  )));
  const headers = new Headers(options.headers);
  headers.delete('content-length');
  headers.set(INTERNAL_SERVICE_HEADERS.responseTimestamp, timestamp);
  headers.set(INTERNAL_SERVICE_HEADERS.responseSignature, signature);
  return new Response(status === 204 || status === 304 ? null : asBufferSource(body), { status, headers });
}

export interface InternalServiceFetchResult {
  status: number;
  headers: Headers;
  body: Uint8Array;
}

export interface InternalServiceFetcher {
  fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
}

export interface InternalServiceClientOptions {
  service: InternalServiceName;
  secret: string | Uint8Array;
  fetcher: InternalServiceFetcher;
  now?: () => number;
  timeoutMs?: number;
  maxResponseBytes?: number;
  nonce?: () => string;
}

export interface InternalServiceCall {
  method: string;
  path: string;
  headers?: HeadersInit;
  body?: Uint8Array | string;
}

export async function callInternalService(
  options: InternalServiceClientOptions,
  call: InternalServiceCall,
): Promise<InternalServiceFetchResult> {
  const timeoutMs = options.timeoutMs ?? INTERNAL_SERVICE_LIMITS.timeoutMs;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 120_000) fail('configuration_invalid', 'invalid timeout');
  const maxResponseBytes = options.maxResponseBytes ?? INTERNAL_SERVICE_LIMITS.responseBytes;
  if (!Number.isSafeInteger(maxResponseBytes) || maxResponseBytes < 1 || maxResponseBytes > 16 * 1024 * 1024) {
    fail('configuration_invalid', 'invalid response limit');
  }
  const request = await createSignedInternalRequest({
    service: options.service,
    secret: options.secret,
    method: call.method,
    path: call.path,
    headers: call.headers,
    body: call.body,
    now: options.now,
    ...(options.nonce ? { nonce: options.nonce() } : {}),
  });
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      reject(new InternalServiceError('timeout', 'internal service deadline exceeded'));
    }, timeoutMs);
  });
  try {
    let response: Response;
    try {
      const pending = options.fetcher.fetch(request.url, {
        method: request.method,
        headers: request.headers,
        ...(request.method === 'GET' || request.method === 'HEAD' ? {} : { body: await request.arrayBuffer() }),
        redirect: 'manual',
        signal: controller.signal,
      });
      response = await Promise.race([pending, timeout]);
    } catch (error) {
      if (error instanceof InternalServiceError) throw error;
      return fail('upstream_error', 'internal service transport failed');
    }
    if (response.redirected || (response.status >= 300 && response.status < 400)) {
      void response.body?.cancel().catch(() => {});
      fail('redirect_refused', 'internal service redirect refused');
    }
    if (response.headers.has('Content-Encoding')) {
      void response.body?.cancel().catch(() => {});
      fail('invalid_response', 'compressed internal response refused');
    }
    const timestampRaw = response.headers.get(INTERNAL_SERVICE_HEADERS.responseTimestamp);
    const signature = response.headers.get(INTERNAL_SERVICE_HEADERS.responseSignature);
    if (timestampRaw === null || !TIMESTAMP_PATTERN.test(timestampRaw) || !Number.isSafeInteger(Number(timestampRaw))
      || !Number.isSafeInteger(Number(timestampRaw)) || signature === null || !SIGNATURE_PATTERN.test(signature)) {
      void response.body?.cancel().catch(() => {});
      fail('invalid_response', 'missing internal response authentication');
    }
    const now = clockOf(options.now);
    if (Math.abs(now - Number(timestampRaw)) > INTERNAL_SERVICE_LIMITS.clockSkewMs) {
      void response.body?.cancel().catch(() => {});
      fail('invalid_response', 'internal response timestamp outside window');
    }
    let body: Uint8Array;
    try {
      body = await Promise.race([
        readBoundedBytes(response.body, maxResponseBytes, response.headers.get('Content-Length'), controller.signal),
        timeout,
      ]);
    } catch (error) {
      if (error instanceof InternalServiceError) throw error;
      return fail('invalid_response', 'internal response body unreadable');
    }
    const bodyHash = await sha256Hex(body);
    const canonical = responseCanonical(
      options.service,
      request.method,
      new URL(request.url).pathname + new URL(request.url).search,
      request.headers.get(INTERNAL_SERVICE_HEADERS.timestamp)!,
      request.headers.get(INTERNAL_SERVICE_HEADERS.nonce)!,
      response.status,
      timestampRaw,
      bodyHash,
    );
    const verified = await crypto.subtle.verify(
      'HMAC',
      await hmacKey(options.secret, ['verify']),
      asBufferSource(fromHex(signature)),
      TEXT.encode(canonical),
    );
    if (!verified) fail('invalid_response', 'invalid internal response signature');
    return { status: response.status, headers: new Headers(response.headers), body };
  } catch (error) {
    if (error instanceof InternalServiceError) throw error;
    return fail('invalid_response', 'internal response body unreadable');
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

export function encodeInternalJson(value: unknown): Uint8Array {
  return TEXT.encode(JSON.stringify(value));
}

export function parseInternalJson(bytes: Uint8Array, maxBytes: number = INTERNAL_SERVICE_LIMITS.jsonBytes): unknown {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0 || bytes.byteLength > maxBytes) {
    fail('invalid_request', 'invalid internal JSON body');
  }
  try {
    return JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(bytes)) as unknown;
  } catch {
    return fail('invalid_request', 'invalid internal JSON body');
  }
}

export function exactInternalKeys(value: unknown, keys: readonly string[]): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) return false;
  const own = Reflect.ownKeys(value);
  return own.length === keys.length && keys.every((key) => Object.hasOwn(value, key));
}

/** Strict runtime parser for Principal values crossing the internal service boundary. */
export function parseInternalPrincipal(value: unknown): Principal | null {
  if (!exactInternalKeys(value, [
    'bridgeVersion', 'userId', 'displayName', 'sessionPublicId', 'role', 'active',
    'sessionExpiresAt', 'iamRevision', 'permissions', 'stepUp',
  ])) return null;
  if (value.bridgeVersion !== IAM_BRIDGE_VERSION
    || typeof value.userId !== 'string' || !COMMUNITY_IDENTIFIER_PATTERN.test(value.userId)
    || typeof value.displayName !== 'string' || /[\p{Cc}\p{Cf}]/u.test(value.displayName)
    || typeof value.sessionPublicId !== 'string' || !COMMUNITY_IDENTIFIER_PATTERN.test(value.sessionPublicId)
    || typeof value.role !== 'string' || parseRole(value.role) === null || typeof value.active !== 'boolean'
    || !Number.isSafeInteger(value.sessionExpiresAt) || (value.sessionExpiresAt as number) < 0
    || !Number.isSafeInteger(value.iamRevision) || (value.iamRevision as number) < 1
    || !Array.isArray(value.permissions) || new Set(value.permissions).size !== value.permissions.length
    || value.permissions.some((permission) => typeof permission !== 'string'
      || !['ugc:read', 'ugc:create', 'ugc:manage-own', 'ugc:moderate'].includes(permission))
    || (value.role === 'user' && value.permissions.includes('ugc:moderate'))) return null;
  const stepUp: TrustedStepUpProof | null = value.stepUp === null ? null : parseTrustedStepUpProof(value.stepUp);
  if (value.stepUp !== null && stepUp === null) return null;
  return {
    bridgeVersion: IAM_BRIDGE_VERSION,
    userId: value.userId,
    displayName: value.displayName,
    sessionPublicId: value.sessionPublicId,
    role: parseRole(value.role) as Role,
    active: value.active,
    sessionExpiresAt: value.sessionExpiresAt as number,
    iamRevision: value.iamRevision as number,
    permissions: [...value.permissions] as string[],
    stepUp,
  };
}

/** Build the end-user Headers view forwarded through an internal proxy. */
export function forwardedProxyHeaders(source: Headers, allowlist: readonly string[]): Headers {
  return pickAllowlistedHeaders(source, allowlist);
}

export interface IdentitySessionAuthorizeRequest {
  contractVersion: typeof INTERNAL_SERVICE_VERSION;
}

export function parseVersionOnlyInternalRequest(value: unknown): boolean {
  return exactInternalKeys(value, ['contractVersion']) && value.contractVersion === INTERNAL_SERVICE_VERSION;
}

export interface IdentityCsrfVerifyRequest {
  contractVersion: typeof INTERNAL_SERVICE_VERSION;
  csrfToken: string;
}

export function parseIdentityCsrfVerifyRequest(value: unknown): IdentityCsrfVerifyRequest | null {
  if (!exactInternalKeys(value, ['contractVersion', 'csrfToken'])
    || value.contractVersion !== INTERNAL_SERVICE_VERSION
    || typeof value.csrfToken !== 'string' || value.csrfToken.length > 512
    || /[\u0000-\u001f\u007f]/.test(value.csrfToken)) return null;
  return { contractVersion: INTERNAL_SERVICE_VERSION, csrfToken: value.csrfToken };
}

export interface IdentityStepUpResolveRequest {
  contractVersion: typeof INTERNAL_SERVICE_VERSION;
  intent: unknown;
  key: string;
}

export function parseIdentityStepUpResolveRequest(value: unknown): IdentityStepUpResolveRequest | null {
  if (!exactInternalKeys(value, ['contractVersion', 'intent', 'key'])
    || value.contractVersion !== INTERNAL_SERVICE_VERSION
    || typeof value.key !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/.test(value.key)
    || value.intent === undefined || value.intent === null || typeof value.intent !== 'object') return null;
  return { contractVersion: INTERNAL_SERVICE_VERSION, intent: value.intent, key: value.key };
}

export interface IdentityStepUpBindingRequest {
  contractVersion: typeof INTERNAL_SERVICE_VERSION;
  userId: string;
  reference?: string;
  key?: string;
}

export function parseIdentityStepUpBindingRequest(value: unknown): IdentityStepUpBindingRequest | null {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return null;
  const record = value as Record<string, unknown>;
  if (record.contractVersion !== INTERNAL_SERVICE_VERSION
    || typeof record.userId !== 'string' || !COMMUNITY_IDENTIFIER_PATTERN.test(record.userId)) return null;
  if (Reflect.ownKeys(record).length === 3 && Object.hasOwn(record, 'reference')
    && typeof record.reference === 'string' && /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(record.reference)) {
    return { contractVersion: INTERNAL_SERVICE_VERSION, userId: record.userId, reference: record.reference };
  }
  if (Reflect.ownKeys(record).length === 3 && Object.hasOwn(record, 'key')
    && typeof record.key === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/.test(record.key)) {
    return { contractVersion: INTERNAL_SERVICE_VERSION, userId: record.userId, key: record.key };
  }
  return null;
}

export interface HengshanProjectionPushRequest {
  contractVersion: typeof INTERNAL_SERVICE_VERSION;
  snapshot: unknown;
}

export function parseHengshanProjectionPushRequest(value: unknown): HengshanProjectionPushRequest | null {
  if (!exactInternalKeys(value, ['contractVersion', 'snapshot'])
    || value.contractVersion !== INTERNAL_SERVICE_VERSION
    || value.snapshot === null || typeof value.snapshot !== 'object' || Array.isArray(value.snapshot)) return null;
  if (!exactInternalKeys(value.snapshot, ['claims', 'signature'])) return null;
  return { contractVersion: INTERNAL_SERVICE_VERSION, snapshot: value.snapshot };
}

export interface InternalErrorEnvelope {
  code: string;
  message: string;
}

export function parseInternalErrorEnvelope(value: unknown): InternalErrorEnvelope | null {
  if (!exactInternalKeys(value, ['error']) || !exactInternalKeys(value.error, ['code', 'message'])) return null;
  if (typeof value.error.code !== 'string' || typeof value.error.message !== 'string') return null;
  return { code: value.error.code, message: value.error.message };
}
