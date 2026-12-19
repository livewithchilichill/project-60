// IDENTITY_SERVICE wire endpoint host (project-60 side).
//
// The handler is deliberately independent of any HTTP host router: it accepts
// only the fixed internal paths and verifies the signed internal-service
// envelope (shared secret, timestamp, nonce, body digest, fixed path whitelist
// and replay cache) before touching IAM, canonical snapshots, Step-Up state or
// the transitional proxy. Every successful or domain-error response is signed.
import { ADMIN_STEP_UP_REFERENCE_HEADER, isStepUpReference } from '@lwcc/contracts/admin-step-up-v2';
import { ApiFailure, fail } from '@lwcc/edge-core/errors';
import { authenticate } from '@lwcc/identity-protocol/authz';
import {
  resolveStepUpAuthorization, readStepUpExecution, readStepUpExecutionRecord,
} from '@lwcc/identity-protocol/step-up';
import {
  parseAdminStepUpIntent, parseStepUpBinding, stepUpDigest, stepUpEmbeddedDigest,
} from '@lwcc/identity-protocol/step-up-wire';
import {
  INTERNAL_IDENTITY_SERVICE_PATHS, INTERNAL_SERVICE_LIMITS,
  INTERNAL_SERVICE_VERSION, INTERNAL_SERVICES,
  InternalServiceError, callInternalService, createInternalReplayCache,
  createSignedInternalResponse, encodeInternalJson,
  parseIdentityCsrfVerifyRequest, parseIdentityStepUpBindingRequest, parseIdentityStepUpResolveRequest,
  parseInternalErrorEnvelope, parseInternalJson, parseVersionOnlyInternalRequest,
  pickAllowlistedHeaders, verifyInternalServiceRequest,
  IDENTITY_PROXY_REQUEST_HEADERS, IDENTITY_PROXY_RESPONSE_HEADERS,
  type InternalReplayCache, type VerifiedInternalRequest,
} from '@lwcc/identity-protocol/internal-service';
import { stepUpSiteKey, stepUpResourceId } from '@lwcc/identity-protocol/step-up-assertion-issuer';
import { verifyStepUpAssertion } from '@lwcc/identity-protocol/step-up-assertion';
import { verifySubjectSnapshot, validateSubjectSnapshotClaims } from '@lwcc/identity-protocol/subject-snapshot';
import { HENGSHAN_PARK_SITE_KEY } from '@lwcc/identity-protocol/site-key';
import type { Principal } from '@lwcc/identity-protocol/principal';
import type { Project60Dependencies } from './ports.ts';

export interface IdentityServiceHandlerOptions {
  deps: Project60Dependencies;
  /** Internal-service transport + response-signing secret (>=32 bytes). */
  secret: string | Uint8Array;
  now?: () => number;
  replayCache?: InternalReplayCache;
  /** Transitional proxy executor (receives an end-user Request reconstructed from allowlisted headers). */
  forward?: (request: Request) => Promise<Response>;
  /** Maximum time a proxied request may run before fail-closed. */
  proxyTimeoutMs?: number;
}

export interface IdentityServiceClientOptions {
  secret: string | Uint8Array;
  fetcher: { fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> };
  now?: () => number;
  timeoutMs?: number;
  maxResponseBytes?: number;
}

export interface IdentityProxyRequestOptions {
  headers?: HeadersInit;
  body?: Uint8Array | string;
}

function statusForRouteError(error: unknown): { status: number; code: string; message: string } {
  if (error instanceof ApiFailure) {
    return { status: error.status, code: error.code, message: error.message };
  }
  if (error instanceof InternalServiceError) {
    if (error.code === 'invalid_request' || error.code === 'body_too_large') {
      return { status: error.status, code: 'validation_failed', message: error.message };
    }
    if (error.code === 'redirect_refused') {
      return { status: 502, code: 'service_unavailable', message: 'The identity upstream attempted a redirect.' };
    }
    return { status: 503, code: 'service_unavailable', message: 'The identity service is unavailable.' };
  }
  return { status: 503, code: 'service_unavailable', message: 'The identity service is unavailable.' };
}

function unsignedError(status: number, code: string, message: string): Response {
  return new Response(JSON.stringify({ error: { code, message } }), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
  });
}

function endUserHeaders(verified: VerifiedInternalRequest, allowlist: readonly string[]): Headers {
  return pickAllowlistedHeaders(verified.headers, allowlist);
}

function endUserRequest(verified: VerifiedInternalRequest, path: string, method = 'GET', withBody = false): Request {
  const headers = endUserHeaders(verified, IDENTITY_PROXY_REQUEST_HEADERS);
  const body = withBody && method !== 'GET' && method !== 'HEAD'
    ? verified.body.slice().buffer as ArrayBuffer
    : undefined;
  return new Request(`https://api.livewith.cc${path}${verified.search}`, {
    method,
    headers,
    ...(body === undefined ? {} : { body }),
    redirect: 'manual',
  });
}

function assertSnapshotSecret(deps: Project60Dependencies): Uint8Array {
  const secret = deps.stepUpAssertionSecret;
  if (!secret || secret.byteLength < 32) fail('service_unavailable');
  return secret;
}

async function verifyLiveSnapshot(deps: Project60Dependencies, principal: Principal, now: () => number) {
  if (!deps.identityAuthorization) fail('service_unavailable');
  const signed = await deps.identityAuthorization.resolve(principal);
  // The resolver signs the snapshot with the live clock (issuedAt is sampled
  // after the canonical read). Verification must therefore read the clock
  // after signing as well: a timestamp captured before the D1 round trip can be
  // older than issuedAt and would reject every freshly minted snapshot with
  // `not_yet_valid` as soon as the request crosses a millisecond boundary.
  const verifiedAt = now();
  const expectations = {
    subjectId: principal.userId,
    sessionPublicId: principal.sessionPublicId,
    role: principal.role,
    iamRevision: principal.iamRevision,
    sessionExpiresAt: principal.sessionExpiresAt,
  };
  validateSubjectSnapshotClaims(signed, expectations, verifiedAt);
  await verifySubjectSnapshot(assertSnapshotSecret(deps), signed, {
    ...expectations,
    siteKey: HENGSHAN_PARK_SITE_KEY,
  }, verifiedAt);
  if (signed.claims.siteKey !== HENGSHAN_PARK_SITE_KEY) fail('service_unavailable');
  return signed;
}

function proofMatchesBinding(material: ReturnType<typeof readStepUpExecution>): void {
  const { binding, proof, execution } = material;
  if (execution.reference !== binding.reference
    || execution.actorId !== proof.userId
    || execution.sessionPublicId !== binding.sessionPublicId || execution.sessionPublicId !== proof.sessionPublicId
    || execution.actorRole !== binding.role || execution.actorRole !== proof.role
    || execution.iamRevision !== binding.iamRevision || execution.iamRevision !== proof.iamRevision
    || execution.authzRevision !== binding.authzRevision || execution.authzRevision !== proof.authzRevision
    || execution.idempotencyKey !== binding.idempotencyKey
    || execution.commandDigest !== binding.commandDigest || execution.commandDigest !== proof.commandDigest
    || execution.manifestJson !== JSON.stringify(binding.intent)
    || execution.verifiedAtMs !== proof.verifiedAt || execution.proofExpiresAtMs !== proof.expiresAt
    || execution.bindingExpiresAtMs !== binding.expiresAt
    || execution.action !== proof.action
    || execution.resourceId !== (proof.resource.kind === 'system' ? 'system' : proof.resource.id)) {
    fail('service_unavailable');
  }
}

async function handleRoute(
  verified: VerifiedInternalRequest,
  options: IdentityServiceHandlerOptions,
  now: () => number,
): Promise<Response> {
  const { deps, secret } = options;
  const reply = (status: number, value: unknown, headers?: HeadersInit) => createSignedInternalResponse({
    request: verified, secret, status, now, headers: { 'Content-Type': 'application/json; charset=utf-8', ...headers },
    body: encodeInternalJson(value),
  });
  switch (verified.operation) {
    case 'session_authorize': {
      if (!parseVersionOnlyInternalRequest(parseInternalJson(verified.body))) fail('validation_failed');
      const request = endUserRequest(verified, '/api/community/me');
      const principal = await authenticate(deps, request);
      const signed = await verifyLiveSnapshot(deps, principal, now);
      return reply(200, { contractVersion: INTERNAL_SERVICE_VERSION, principal, snapshot: signed });
    }
    case 'csrf_verify': {
      const parsed = parseIdentityCsrfVerifyRequest(parseInternalJson(verified.body));
      if (!parsed) fail('validation_failed');
      if (!deps.iam) fail('service_unavailable');
      const request = endUserRequest(verified, '/api/community/me');
      const principal = await authenticate(deps, request);
      const valid = await deps.iam.verifyCsrf(principal, parsed.csrfToken);
      return reply(200, { contractVersion: INTERNAL_SERVICE_VERSION, valid: valid === true });
    }
    case 'step_up_resolve': {
      const parsed = parseIdentityStepUpResolveRequest(parseInternalJson(verified.body, INTERNAL_SERVICE_LIMITS.stepUpJsonBytes));
      if (!parsed) fail('validation_failed');
      const headerKey = verified.headers.get('Idempotency-Key');
      const reference = verified.headers.get(ADMIN_STEP_UP_REFERENCE_HEADER);
      if (headerKey === null || headerKey !== parsed.key) fail('validation_failed');
      if (reference === null) fail('step_up_required');
      if (!isStepUpReference(reference)) fail('validation_failed');
      const intent = parseAdminStepUpIntent(parsed.intent);
      if (!intent) fail('validation_failed');
      const digest = await stepUpDigest(intent);
      const embedded = stepUpEmbeddedDigest(intent, deps.siteActionPolicy);
      if (embedded !== null && embedded !== digest) fail('validation_failed');
      const request = endUserRequest(verified, '/api/admin/step-up/resolve', 'POST');
      // Ensure the reconstructed request carries the exact parsed headers. The
      // internal allowlist already kept these headers; assign defensively so a
      // future allowlist change cannot silently bypass this check.
      headersForStepUp(request, reference, parsed.key);
      const handle = await resolveStepUpAuthorization(deps, request, intent, parsed.key);
      const material = readStepUpExecution(handle);
      proofMatchesBinding(material);
      const secretBytes = assertSnapshotSecret(deps);
      try {
        await verifyStepUpAssertion(secretBytes, material.assertion, {
          siteKey: stepUpSiteKey(material.proof.action),
          action: material.proof.action,
          resourceId: stepUpResourceId(material.proof.resource),
          subjectId: material.proof.userId,
          commandDigest: material.proof.commandDigest,
          authzRevision: material.proof.authzRevision,
        }, now());
      } catch {
        fail('service_unavailable');
      }
      if ((material.execution.action === 'moderation:batch') !== (intent.action === 'moderation:batch')) {
        fail('step_up_required');
      }
      const principal = await authenticate(deps, request);
      if (principal.userId !== material.proof.userId
        || principal.sessionPublicId !== material.proof.sessionPublicId
        || principal.role !== material.proof.role
        || principal.iamRevision !== material.proof.iamRevision) fail('identity_changed');
      const current = { ...principal, stepUp: material.proof };
      const execution = readStepUpExecutionRecord(handle);
      return reply(200, {
        contractVersion: INTERNAL_SERVICE_VERSION,
        principal: current,
        proof: material.proof,
        binding: material.binding,
        assertion: material.assertion,
        execution,
      });
    }
    case 'step_up_binding': {
      const parsed = parseIdentityStepUpBindingRequest(parseInternalJson(verified.body));
      if (!parsed) fail('validation_failed');
      if (!deps.stepUpRepository) fail('service_unavailable');
      const raw = parsed.reference !== undefined
        ? await deps.stepUpRepository.getByReference(parsed.userId, parsed.reference)
        : await deps.stepUpRepository.getByKey(parsed.userId, parsed.key!);
      if (!raw) return reply(200, { contractVersion: INTERNAL_SERVICE_VERSION, binding: null });
      const binding = parseStepUpBinding(raw, deps.siteActionPolicy);
      if (!binding) fail('service_unavailable');
      return reply(200, { contractVersion: INTERNAL_SERVICE_VERSION, binding });
    }
    case 'step_up_readiness': {
      if (!parseVersionOnlyInternalRequest(parseInternalJson(verified.body))) fail('validation_failed');
      if (!deps.stepUpRepository) fail('service_unavailable');
      const readiness = await deps.stepUpRepository.readiness();
      if (typeof readiness?.ready !== 'boolean' || !Array.isArray(readiness.reasons)
        || readiness.reasons.some((reason) => typeof reason !== 'string')) fail('service_unavailable');
      return reply(200, {
        contractVersion: INTERNAL_SERVICE_VERSION,
        ready: readiness.ready,
        reasons: [...readiness.reasons],
      });
    }
    case 'proxy': {
      if (!verified.publicPath || !options.forward) fail('service_unavailable');
      if (typeof options.proxyTimeoutMs !== 'number' || !Number.isSafeInteger(options.proxyTimeoutMs) || options.proxyTimeoutMs < 1) {
        fail('service_unavailable');
      }
      const request = endUserRequest(verified, verified.publicPath, verified.method, true);
      let timer: ReturnType<typeof setTimeout> | undefined;
      const timeout = new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new InternalServiceError('timeout')), options.proxyTimeoutMs);
      });
      try {
        let upstream: Response;
        try {
          upstream = await Promise.race([options.forward(request), timeout]);
        } catch {
          return fail('service_unavailable');
        }
        if (upstream.redirected || (upstream.status >= 300 && upstream.status < 400)) {
          void upstream.body?.cancel().catch(() => {});
          fail('service_unavailable', 'The identity upstream attempted a redirect.');
        }
        let bytes: Uint8Array;
        try {
          const buffer = await Promise.race([upstream.arrayBuffer(), timeout]);
          if (buffer.byteLength > INTERNAL_SERVICE_LIMITS.responseBytes) fail('service_unavailable');
          bytes = new Uint8Array(buffer);
        } catch (error) {
          if (error instanceof ApiFailure) throw error;
          fail('service_unavailable');
        }
        const headers = pickAllowlistedHeaders(upstream.headers, IDENTITY_PROXY_RESPONSE_HEADERS);
        headers.delete('content-length');
        return createSignedInternalResponse({
          request: verified, secret, status: upstream.status, headers, now, body: bytes,
        });
      } catch (error) {
        if (error instanceof ApiFailure) throw error;
        return fail('service_unavailable');
      } finally {
        if (timer !== undefined) clearTimeout(timer);
      }
    }
    default:
      return fail('not_found');
  }
}

function headersForStepUp(request: Request, reference: string, key: string): void {
  // Request headers are mutable only via a new Request; the caller built the
  // Request from the same verified internal headers, so this assertion is a
  // defensive invariant check rather than a mutation point.
  if (request.headers.get(ADMIN_STEP_UP_REFERENCE_HEADER) !== reference
    || request.headers.get('Idempotency-Key') !== key) fail('step_up_required');
}

export function createIdentityServiceHandler(options: IdentityServiceHandlerOptions): (request: Request) => Promise<Response> {
  const now = options.now ?? Date.now;
  const replayCache = options.replayCache ?? createInternalReplayCache();
  const proxyTimeoutMs = options.proxyTimeoutMs ?? INTERNAL_SERVICE_LIMITS.timeoutMs;
  return async (request: Request): Promise<Response> => {
    let verified: VerifiedInternalRequest;
    try {
      verified = await verifyInternalServiceRequest(request, {
        service: INTERNAL_SERVICES.identity,
        secret: options.secret,
        now,
        replayCache,
      });
    } catch (error) {
      const failure = statusForRouteError(error);
      const internal = error instanceof InternalServiceError ? error : null;
      const status = internal && internal.code === 'not_found' ? 404
        : internal && internal.code === 'configuration_invalid' ? 503
          : internal && internal.code === 'body_too_large' ? 413
            : 401;
      const code = status === 404 ? 'not_found'
        : status === 503 ? 'service_unavailable'
          : status === 413 ? 'validation_failed' : 'service_unavailable';
      return unsignedError(status, code, status === 401 ? 'Internal service authentication failed.' : failure.message);
    }
    try {
      return await handleRoute(verified, { ...options, proxyTimeoutMs }, now);
    } catch (error) {
      const failure = statusForRouteError(error);
      return createSignedInternalResponse({
        request: verified,
        secret: options.secret,
        status: failure.status,
        now,
        headers: { 'Content-Type': 'application/json; charset=utf-8' },
        body: encodeInternalJson({ error: { code: failure.code, message: failure.message } }),
      });
    }
  };
}

export interface IdentityProxyClientOptions {
  service: { fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> };
  secret: string | Uint8Array;
  now?: () => number;
  timeoutMs?: number;
  maxResponseBytes?: number;
}

function mapIdentityFailure(result: { status: number; body: Uint8Array }): never {
  let parsed: unknown;
  try { parsed = parseInternalJson(result.body); } catch { fail('service_unavailable'); }
  const envelope = parseInternalErrorEnvelope(parsed);
  if (result.status === 401 && envelope?.code === 'unauthenticated') fail('unauthenticated');
  if (result.status === 403 && envelope?.code === 'forbidden') fail('forbidden');
  if (result.status === 403 && envelope?.code === 'step_up_required') fail('step_up_required');
  if (result.status === 401 && envelope?.code === 'identity_changed') fail('identity_changed');
  if (result.status === 404 && envelope?.code === 'not_found') fail('not_found');
  if (result.status === 409 && envelope?.code === 'conflict') fail('conflict');
  if (result.status === 400 && envelope?.code === 'validation_failed') fail('validation_failed');
  if (result.status === 429 && envelope?.code === 'quota_exceeded') fail('quota_exceeded');
  return fail('service_unavailable');
}

function identityCallError(error: unknown): never {
  if (error instanceof ApiFailure) throw error;
  if (error instanceof InternalServiceError) {
    if (error.code === 'invalid_request' || error.code === 'body_too_large') fail('validation_failed');
    if (error.code === 'not_found') fail('not_found');
    fail('service_unavailable');
  }
  fail('service_unavailable');
}

export function createIdentityServiceClient(options: IdentityServiceClientOptions) {
  const base = {
    service: INTERNAL_SERVICES.identity,
    secret: options.secret,
    fetcher: options.fetcher,
    now: options.now,
    timeoutMs: options.timeoutMs,
    maxResponseBytes: options.maxResponseBytes,
  } as const;
  async function call(path: string, body: Uint8Array, headers?: HeadersInit) {
    const merged = new Headers(headers);
    merged.set('Content-Type', 'application/json');
    try {
      return await callInternalService(base, {
        method: 'POST',
        path,
        headers: merged,
        body,
      });
    } catch (error) {
      identityCallError(error);
    }
  }
  function okJson(result: { status: number; body: Uint8Array }) {
    if (result.status !== 200) mapIdentityFailure(result);
    try { return parseInternalJson(result.body); }
    catch { return fail('service_unavailable'); }
  }
  return Object.freeze({
    async authorizeSession(headers: HeadersInit) {
      const result = await call(
        INTERNAL_IDENTITY_SERVICE_PATHS.sessionAuthorize,
        encodeInternalJson({ contractVersion: INTERNAL_SERVICE_VERSION }),
        pickAllowlistedHeaders(headers, IDENTITY_PROXY_REQUEST_HEADERS),
      );
      return okJson(result);
    },
    async verifyCsrf(headers: HeadersInit, csrfToken: string) {
      const result = await call(
        INTERNAL_IDENTITY_SERVICE_PATHS.csrfVerify,
        encodeInternalJson({ contractVersion: INTERNAL_SERVICE_VERSION, csrfToken }),
        pickAllowlistedHeaders(headers, IDENTITY_PROXY_REQUEST_HEADERS),
      );
      return okJson(result);
    },
    async resolveStepUp(headers: HeadersInit, intent: unknown, key: string, reference: string) {
      const forwarded = pickAllowlistedHeaders(headers, IDENTITY_PROXY_REQUEST_HEADERS);
      forwarded.set('Idempotency-Key', key);
      forwarded.set(ADMIN_STEP_UP_REFERENCE_HEADER, reference);
      const result = await call(
        INTERNAL_IDENTITY_SERVICE_PATHS.stepUpResolve,
        encodeInternalJson({ contractVersion: INTERNAL_SERVICE_VERSION, intent, key }),
        forwarded,
      );
      return okJson(result);
    },
    async readStepUpBinding(userId: string, locator: { reference: string } | { key: string }) {
      const body = 'reference' in locator
        ? { contractVersion: INTERNAL_SERVICE_VERSION, userId, reference: locator.reference }
        : { contractVersion: INTERNAL_SERVICE_VERSION, userId, key: locator.key };
      return okJson(await call(INTERNAL_IDENTITY_SERVICE_PATHS.stepUpBinding, encodeInternalJson(body)));
    },
    async readStepUpReadiness() {
      return okJson(await call(
        INTERNAL_IDENTITY_SERVICE_PATHS.stepUpReadiness,
        encodeInternalJson({ contractVersion: INTERNAL_SERVICE_VERSION }),
      ));
    },
    async proxy(request: Request, forwardedBody?: Uint8Array) {
      const publicPath = new URL(request.url).pathname;
      const allowlist = IDENTITY_PROXY_REQUEST_HEADERS;
      const headers = pickAllowlistedHeaders(request.headers, allowlist);
      const method = request.method.toUpperCase();
      const body = forwardedBody ?? (method === 'GET' || method === 'HEAD' ? undefined : new Uint8Array(await request.arrayBuffer()));
      const path = `${INTERNAL_IDENTITY_SERVICE_PATHS.proxyPrefix}${publicPath}${new URL(request.url).search}`;
      let result;
      try {
        result = await callInternalService(base, { method, path, headers, ...(body ? { body } : {}) });
      } catch (error) { identityCallError(error); }
      if (result.status >= 300 && result.status < 400) fail('service_unavailable');
      if (result.status >= 500 && /^application\/json\b/i.test(result.headers.get('Content-Type') ?? '')) {
        // Preserve the house error contract for failed upstream responses.
        try {
          const value = parseInternalJson(result.body) as unknown;
          const envelope = parseInternalErrorEnvelope(value);
          if (envelope) {
            const code = envelope.code;
            if (['validation_failed', 'unauthenticated', 'identity_changed', 'forbidden', 'step_up_required', 'conflict',
              'contract_mismatch', 'quota_exceeded', 'service_unavailable', 'not_found', 'content_safety_blocked',
              'content_safety_review_required'].includes(code)) {
              throw new ApiFailure(code as ApiFailure['code'], envelope.message);
            }
          }
        } catch (error) { if (error instanceof ApiFailure) throw error; }
      }
      const responseHeaders = pickAllowlistedHeaders(result.headers, IDENTITY_PROXY_RESPONSE_HEADERS);
      responseHeaders.delete('content-length');
      return new Response(
        result.status === 204 || result.status === 304
          ? null
          : result.body.slice().buffer as ArrayBuffer,
        { status: result.status, headers: responseHeaders },
      );
    },
    async forwardProxy(request: Request) {
      return this.proxy(request);
    },
  });
}
