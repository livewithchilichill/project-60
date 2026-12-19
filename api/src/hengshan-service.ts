// HENGSHAN_SERVICE client adapter consumed by the project-60 Worker.
//
// It forwards only protocol-whitelisted first-station admin paths (rebuilding
// the header set from the explicit evidence allowlist) and pushes freshly
// signed subject snapshots through the fixed projection endpoint.
import { ApiFailure, fail } from '@lwcc/edge-core/errors';
import { HENGSHAN_PARK_SITE_KEY } from '@lwcc/identity-protocol/site-key';
import { validateSubjectSnapshotClaims } from '@lwcc/identity-protocol/subject-snapshot';
import type { SignedSubjectSnapshot } from '@lwcc/identity-protocol/subject-snapshot';
import {
  HENGSHAN_PROXY_REQUEST_HEADERS, HENGSHAN_PROXY_RESPONSE_HEADERS,
  INTERNAL_HENGSHAN_SERVICE_PATHS, INTERNAL_SERVICE_VERSION, INTERNAL_SERVICES,
  InternalServiceError, callInternalService, encodeInternalJson, exactInternalKeys,
  isAllowedHengshanAdminPath, parseInternalErrorEnvelope, parseInternalJson,
  pickAllowlistedHeaders,
  type InternalServiceFetcher,
} from '@lwcc/identity-protocol/internal-service';

export interface HengshanServiceClientOptions {
  service?: InternalServiceFetcher;
  secret?: string;
  now?: () => number;
  timeoutMs?: number;
  maxResponseBytes?: number;
}

const ERROR_CODES = new Set<string>([
  'validation_failed', 'unauthenticated', 'identity_changed', 'forbidden', 'step_up_required',
  'conflict', 'contract_mismatch', 'quota_exceeded', 'service_unavailable', 'not_found',
]);

export interface HengshanServiceClient {
  readonly available: boolean;
  proxy(request: Request): Promise<Response>;
  pushProjection(snapshot: SignedSubjectSnapshot): Promise<{ subjectId: string; authzRevision: number }>;
}

export function createHengshanServiceClient(options: HengshanServiceClientOptions): HengshanServiceClient {
  const now = options.now ?? Date.now;
  const configured = Boolean(options.service && typeof options.secret === 'string'
    && new TextEncoder().encode(options.secret).byteLength >= 32);

  function requireConfigured() {
    if (!configured || !options.service || !options.secret) fail('service_unavailable');
    return { service: options.service, secret: options.secret };
  }

  async function call(method: string, path: string, headers?: HeadersInit, body?: Uint8Array) {
    const runtime = requireConfigured();
    try {
      return await callInternalService({
        service: INTERNAL_SERVICES.hengshan,
        secret: runtime.secret,
        fetcher: runtime.service,
        now,
        timeoutMs: options.timeoutMs,
        maxResponseBytes: options.maxResponseBytes,
      }, {
        method,
        path,
        ...(headers === undefined ? {} : { headers }),
        ...(body === undefined ? {} : { body }),
      });
    } catch (error) {
      if (error instanceof ApiFailure) throw error;
      if (error instanceof InternalServiceError) {
        if (error.code === 'invalid_request' || error.code === 'body_too_large') fail('validation_failed');
        if (error.code === 'not_found') fail('not_found');
        fail('service_unavailable');
      }
      fail('service_unavailable');
    }
  }

  function failureFrom(result: { status: number; body: Uint8Array }): never {
    if (result.status >= 300 && result.status < 400) fail('service_unavailable');
    let parsed: unknown;
    try { parsed = parseInternalJson(result.body); } catch { fail('service_unavailable'); }
    const envelope = parseInternalErrorEnvelope(parsed);
    if (envelope && ERROR_CODES.has(envelope.code) && result.status >= 400 && result.status < 500) {
      const code = envelope.code as ApiFailure['code'];
      if ((code === 'forbidden' && result.status === 403)
        || (code === 'step_up_required' && result.status === 403)
        || (code === 'identity_changed' && result.status === 401)
        || (code === 'not_found' && result.status === 404)
        || (code === 'validation_failed' && result.status === 400)
        || (code === 'conflict' && result.status === 409)) {
        fail(code);
      }
    }
    fail('service_unavailable');
  }

  return Object.freeze({
    available: configured,
    async proxy(request: Request): Promise<Response> {
      const url = new URL(request.url);
      const method = request.method.toUpperCase();
      if (!isAllowedHengshanAdminPath(method, url.pathname)) fail('not_found');
      const headers = pickAllowlistedHeaders(request.headers, HENGSHAN_PROXY_REQUEST_HEADERS);
      const body = method === 'GET' || method === 'HEAD' ? undefined : new Uint8Array(await request.arrayBuffer());
      const result = await call(
        method,
        `${INTERNAL_HENGSHAN_SERVICE_PATHS.proxyPrefix}${url.pathname}${url.search}`,
        headers,
        body,
      );
      if (result.status >= 300 && result.status < 400) fail('service_unavailable');
      const responseHeaders = pickAllowlistedHeaders(result.headers, HENGSHAN_PROXY_RESPONSE_HEADERS);
      responseHeaders.delete('content-length');
      return new Response(
        result.status === 204 || result.status === 304 ? null : result.body.slice().buffer as ArrayBuffer,
        { status: result.status, headers: responseHeaders },
      );
    },
    async pushProjection(snapshot: SignedSubjectSnapshot) {
      if (!snapshot || typeof snapshot !== 'object' || !exactInternalKeys(snapshot, ['claims', 'signature'])) {
        fail('service_unavailable');
      }
      let claims;
      try {
        claims = validateSubjectSnapshotClaims(snapshot, { siteKey: HENGSHAN_PARK_SITE_KEY }, now());
      } catch {
        return fail('service_unavailable');
      }
      if (claims.expiresAt - claims.issuedAt > 5 * 60 * 1000) fail('service_unavailable');
      const result = await call(
        'POST',
        INTERNAL_HENGSHAN_SERVICE_PATHS.projectionPush,
        { 'Content-Type': 'application/json' },
        encodeInternalJson({ contractVersion: INTERNAL_SERVICE_VERSION, snapshot }),
      );
      if (result.status !== 200) failureFrom(result);
      let value: unknown;
      try { value = parseInternalJson(result.body); } catch { fail('service_unavailable'); }
      if (!exactInternalKeys(value, ['contractVersion', 'accepted', 'subjectId', 'authzRevision'])
        || value.contractVersion !== INTERNAL_SERVICE_VERSION || value.accepted !== true
        || value.subjectId !== claims.subjectId
        || value.authzRevision !== claims.authzRevision) fail('service_unavailable');
      return { subjectId: claims.subjectId, authzRevision: claims.authzRevision };
    },
  });
}
