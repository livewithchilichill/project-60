import type { Hono } from 'hono';
import { COMMUNITY_CONTRACT_VERSION } from '@lwcc/contracts/v2';
import { fail } from '@lwcc/edge-core/errors';
import { readJson, validateIdempotencyKey } from '@lwcc/edge-core/validation';
import {
  adminAuthorization,
  authenticate,
  authenticateWrite,
  requireIdentitySystemAuthority,
  requireOrigin,
  requireRole,
} from './authz.ts';
import type { AppDependencies, Principal } from './ports.ts';

export const CAP_ADMIN_ENDPOINTS = Object.freeze({
  overview: '/api/admin/cap/overview',
  keys: '/api/admin/cap/keys',
  key: '/api/admin/cap/keys/:siteKey',
  rotateSecret: '/api/admin/cap/keys/:siteKey/rotate-secret',
  events: '/api/admin/cap/events',
});

const UPSTREAM_TIMEOUT_MS = 8_000;
const CAP_BINDING_ORIGIN = 'https://cap.invalid';
const SITE_KEY_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const ETAG_RE = /^"v[1-9][0-9]*"$/;

function normalizedOrigin(raw: string | undefined): string | undefined {
  const value = raw?.trim().replace(/\/+$/, '');
  if (!value) return undefined;
  try {
    const parsed = new URL(value);
    return (parsed.protocol === 'https:' || parsed.protocol === 'http:') && parsed.origin === value ? value : undefined;
  } catch {
    return undefined;
  }
}

function sanitizeHeaderText(value: string | null | undefined, max = 200): string | undefined {
  if (!value) return undefined;
  let decoded = value;
  try {
    decoded = decodeURIComponent(value);
  } catch {
    decoded = value;
  }
  const cleaned = decoded.replace(/[\u0000-\u001f\u007f]/g, ' ').trim();
  if (!cleaned) return undefined;
  return [...cleaned].slice(0, max).join('');
}

function parseSiteKey(raw: string | undefined): string {
  if (!raw || raw !== raw.trim() || !SITE_KEY_RE.test(raw) || raw.includes('..') || raw.endsWith('.')) {
    fail('validation_failed', 'siteKey 格式无效。');
  }
  return raw;
}

function parseValidatedIfMatch(request: Request): string | undefined {
  const header = request.headers.get('If-Match');
  if (header === null) return undefined;
  const value = header.trim();
  if (!ETAG_RE.test(value)) fail('validation_failed', 'If-Match 版本标识无效。');
  return value;
}

function validatedIdempotencyKey(request: Request): string | undefined {
  const value = request.headers.get('Idempotency-Key');
  return value === null ? undefined : validateIdempotencyKey(value);
}

function safeForwardedSearch(request: Request): string {
  const search = new URL(request.url).search;
  if (search.length > 4_096 || /[\u0000-\u001f\u007f]/.test(search)) fail('validation_failed');
  return search;
}

function requireCapRuntime(deps: AppDependencies) {
  const origin = normalizedOrigin(deps.capOrigin);
  if ((!deps.capService && !origin) || !deps.capAdminToken) {
    fail('service_unavailable', 'Cap 管理代理尚未配置（缺少 CAP_SERVICE 或 CAP_ORIGIN 与 CAP_ADMIN_TOKEN）。');
  }
  return {
    baseUrl: origin ?? CAP_BINDING_ORIGIN,
    token: deps.capAdminToken,
    fetcher: deps.capService,
  };
}

function requireCapContractVersion(request: Request): void {
  if (request.headers.get('X-LWCC-Contract-Version') !== COMMUNITY_CONTRACT_VERSION) fail('contract_mismatch');
}

function rejectCrossSiteFetch(request: Request): void {
  const site = request.headers.get('Sec-Fetch-Site');
  if (site !== null && site !== 'same-origin' && site !== 'none') fail('forbidden');
}

async function authorizeCapRead(deps: AppDependencies, request: Request): Promise<Principal> {
  rejectCrossSiteFetch(request);
  if (request.headers.has('Origin')) {
    requireOrigin(deps.adminOrigin ? [deps.adminOrigin] : undefined, request.headers.get('Origin'));
  }
  const principal = await authenticate(deps, request);
  requireRole(principal, ['admin']);
  requireCapContractVersion(request);
  const snapshot = await adminAuthorization(deps, request, principal);
  requireIdentitySystemAuthority(principal, snapshot);
  return principal;
}

async function authorizeCapWrite(deps: AppDependencies, request: Request): Promise<Principal> {
  rejectCrossSiteFetch(request);
  const principal = await authenticateWrite(deps, request, 'admin');
  requireRole(principal, ['admin']);
  requireCapContractVersion(request);
  const snapshot = await adminAuthorization(deps, request, principal);
  requireIdentitySystemAuthority(principal, snapshot);
  return principal;
}

interface UpstreamResult {
  status: number;
  ok: boolean;
  body: Record<string, unknown> | null;
  etag: string | null;
}

async function fetchCapUpstream(url: string, init: RequestInit, deps: AppDependencies): Promise<UpstreamResult> {
  const runtime = requireCapRuntime(deps);
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      reject(new Error('cap upstream deadline exceeded'));
    }, UPSTREAM_TIMEOUT_MS);
  });

  try {
    const request = runtime.fetcher
      ? runtime.fetcher.fetch(url, { ...init, signal: controller.signal })
      : fetch(url, { ...init, signal: controller.signal });
    const upstream = await Promise.race([request, timeout]);
    if (upstream.status === 204) return { status: 204, ok: true, body: null, etag: null };

    let body: Record<string, unknown> | null = null;
    try {
      const parsed = await Promise.race([upstream.json(), timeout]);
      if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
        body = parsed as Record<string, unknown>;
      }
    } catch {
      body = null;
    }
    return {
      status: upstream.status,
      ok: upstream.ok,
      body,
      etag: upstream.headers.get('ETag'),
    };
  } catch {
    return fail('service_unavailable', '无法连接到 Cap 服务，请稍后重试。');
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

async function forwardCapRequest(
  deps: AppDependencies,
  principal: Principal,
  options: {
    method: 'GET' | 'POST' | 'PATCH' | 'DELETE';
    path: string;
    body?: unknown;
    ifMatch?: string;
    idempotencyKey?: string;
    reason?: string;
  },
): Promise<Response> {
  const runtime = requireCapRuntime(deps);
  const headers: Record<string, string> = {
    Authorization: `Bearer ${runtime.token}`,
    Accept: 'application/json',
    'X-Admin-Actor-Sub': encodeURIComponent(principal.userId),
    'X-Admin-Actor-Name': encodeURIComponent(principal.displayName),
  };
  if (options.reason) headers['X-Admin-Reason'] = encodeURIComponent(options.reason);
  if (options.ifMatch) headers['If-Match'] = options.ifMatch;
  if (options.idempotencyKey) headers['Idempotency-Key'] = options.idempotencyKey;

  let payload: string | undefined;
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    payload = JSON.stringify(options.body);
  }

  const upstream = await fetchCapUpstream(
    `${runtime.baseUrl}${options.path}`,
    {
      method: options.method,
      headers,
      ...(payload !== undefined ? { body: payload } : {}),
      cache: 'no-store',
      redirect: 'manual',
    },
    deps,
  );

  if (upstream.status === 204) {
    return new Response(null, {
      status: 204,
      headers: {
        'Cache-Control': 'no-store',
        'X-LWCC-Contract-Version': COMMUNITY_CONTRACT_VERSION,
      },
    });
  }

  if (!upstream.ok || !upstream.body) {
    if (upstream.status === 404) fail('not_found', '未找到指定 Cap 资源。');
    if (upstream.status === 409 || upstream.status === 412) fail('conflict', 'Cap 资源版本冲突，请刷新后重试。');
    if (upstream.status === 400 || upstream.status === 422) fail('validation_failed', 'Cap 请求数据校验失败。');
    fail('service_unavailable', 'Cap 上游服务响应异常，请稍后重试。');
  }

  const responseHeaders = new Headers({
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-LWCC-Contract-Version': COMMUNITY_CONTRACT_VERSION,
  });
  if (upstream.etag) responseHeaders.set('ETag', upstream.etag);
  return new Response(JSON.stringify(upstream.body), { status: upstream.status, headers: responseHeaders });
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function mountAdminCapRoutes(app: Hono<any>, deps: AppDependencies): void {
  app.get(CAP_ADMIN_ENDPOINTS.overview, async (c) => {
    const principal = await authorizeCapRead(deps, c.req.raw);
    return forwardCapRequest(deps, principal, { method: 'GET', path: '/api/v1/admin/overview' });
  });

  app.get(CAP_ADMIN_ENDPOINTS.keys, async (c) => {
    const principal = await authorizeCapRead(deps, c.req.raw);
    return forwardCapRequest(deps, principal, {
      method: 'GET',
      path: `/api/v1/admin/keys${safeForwardedSearch(c.req.raw)}`,
    });
  });

  app.post(CAP_ADMIN_ENDPOINTS.keys, async (c) => {
    const principal = await authorizeCapWrite(deps, c.req.raw);
    const body = await readJson(c.req.raw);
    return forwardCapRequest(deps, principal, {
      method: 'POST',
      path: '/api/v1/admin/keys',
      body,
      idempotencyKey: validatedIdempotencyKey(c.req.raw),
      reason: sanitizeHeaderText(c.req.header('X-Admin-Reason')),
    });
  });

  app.patch(CAP_ADMIN_ENDPOINTS.key, async (c) => {
    const principal = await authorizeCapWrite(deps, c.req.raw);
    const siteKey = parseSiteKey(c.req.param('siteKey'));
    const body = await readJson(c.req.raw);
    return forwardCapRequest(deps, principal, {
      method: 'PATCH',
      path: `/api/v1/admin/keys/${encodeURIComponent(siteKey)}`,
      body,
      ifMatch: parseValidatedIfMatch(c.req.raw),
      idempotencyKey: validatedIdempotencyKey(c.req.raw),
      reason: sanitizeHeaderText(c.req.header('X-Admin-Reason')),
    });
  });

  app.delete(CAP_ADMIN_ENDPOINTS.key, async (c) => {
    const principal = await authorizeCapWrite(deps, c.req.raw);
    const siteKey = parseSiteKey(c.req.param('siteKey'));
    return forwardCapRequest(deps, principal, {
      method: 'DELETE',
      path: `/api/v1/admin/keys/${encodeURIComponent(siteKey)}`,
      ifMatch: parseValidatedIfMatch(c.req.raw),
      idempotencyKey: validatedIdempotencyKey(c.req.raw),
      reason: sanitizeHeaderText(c.req.header('X-Admin-Reason')),
    });
  });

  app.post(CAP_ADMIN_ENDPOINTS.rotateSecret, async (c) => {
    const principal = await authorizeCapWrite(deps, c.req.raw);
    const siteKey = parseSiteKey(c.req.param('siteKey'));
    return forwardCapRequest(deps, principal, {
      method: 'POST',
      path: `/api/v1/admin/keys/${encodeURIComponent(siteKey)}/rotate-secret`,
      idempotencyKey: validatedIdempotencyKey(c.req.raw),
      reason: sanitizeHeaderText(c.req.header('X-Admin-Reason')),
    });
  });

  app.get(CAP_ADMIN_ENDPOINTS.events, async (c) => {
    const principal = await authorizeCapRead(deps, c.req.raw);
    return forwardCapRequest(deps, principal, {
      method: 'GET',
      path: `/api/v1/admin/events${safeForwardedSearch(c.req.raw)}`,
    });
  });
}
