// Standalone project-60 Cloudflare Worker entry.
//
// Hosts: passport.livewith.cc and dashboard.livewith.cc. It owns IDENTITY_DB,
// PASSPORT_MEDIA_BUCKET (with config-driven legacy bucket dual read), EMAIL,
// CAP_SERVICE, Passport's optional attached-site origin, and the signed
// HENGSHAN_SERVICE admin proxy, plus
// the fixed IDENTITY_SERVICE internal endpoints and the minute control cron.
// It never imports hengshan-park API source.
import { createProject60WorkerApp } from './worker-app.ts';
import { createIdentityServiceHandler } from './identity-service.ts';
import { createHengshanServiceClient } from './hengshan-service.ts';
import { createCanonicalSubjectSnapshotResolver, type ProjectionSubjectSnapshotResolver } from './subject-snapshot-resolver.ts';
import { createStepUpRepository } from './db/step-up.ts';
import { authorizationReadiness } from './db/authorization.ts';
import { createControlRuntime } from './control-runtime.ts';
import { createControlReconcileTrigger, dispatchControlReconcile, RECONCILE_PATH } from './control-reconcile.ts';
import { parseConfiguredSiteActionPolicy } from './site-action-policy-config.ts';
import { createIdentityRuntime, IDENTITY_ENGINE_FLAG, passportProviderFaces } from './identity-runtime.ts';
import type { IdentityRuntime } from './identity-runtime.ts';
import { createBetterAuthAdapter } from './identity-better-auth.ts';
import { cachedIdentityRuntime } from './identity-worker-cache.ts';
import {
  parseBiliAuthOrigin, refreshBiliAuthBridge, biliAuthProbeDue, assembleOfficialProviders,
} from './provider-assembly.ts';
import { createEngineIamAdapter } from './identity-iam-adapter.ts';
import { configuredIamUrl, createIamAdapter } from './iam-bridge.ts';
import { createSendEmailDelivery, type SendEmailBinding } from './email-delivery.ts';
import { createD1AdminSiteRegistry, productionAdminSiteRegistry } from './admin-sites.ts';
import { PASSPORT_CSP, passportAsset, passportBackNav, passportFaceCsp, passportPageHtml, validateNext } from './passport-page.ts';
import { readPendingOAuthIdentifier } from './passport-oauth-choice.ts';
import { passportCapWidgetConfig } from './cap-client.ts';
import { pickRandomGalleryItem, servePassportGalleryImage } from './passport-gallery.ts';
import { readActivePassportTos } from './passport-tos.ts';
import { readPendingIdentifier } from './passport-passkey.ts';
import { createContentSafetyService } from '@lwcc/edge-core/content-safety';
import { createImageSanitizer } from '@lwcc/edge-core/media-sanitizer';
import { errorResponse } from '@lwcc/edge-core/errors';
import type { ReadinessReason } from '@lwcc/edge-core/readiness';
import type { MediaStoragePort } from '@lwcc/identity-protocol/core-ports';
import { corsTier, preflightResponse, withCors } from '@lwcc/identity-protocol/cors';
import { createInternalReplayCache, isAllowedHengshanAdminPath } from '@lwcc/identity-protocol/internal-service';
import { IDENTITY_CONTENT_SAFETY_SCENES } from '@lwcc/identity-protocol/content-safety-rules';
import type { AppDependencies, Project60AdminProxyPlugin } from './ports.ts';

export type { Project60AdminProxyPlugin } from './ports.ts';

/**
 * Explicit compile-time composition for the standalone Worker entry.
 *
 * The public default entry carries no site business. A private production
 * entry passes its admin proxy plugins here so they are mounted into the
 * single `createProject60WorkerApp(runtime.deps)` request path. Omitting the
 * composition (or supplying no plugins) leaves the default behavior unchanged.
 */
export type Project60WorkerComposition = {
  readonly adminProxyPlugins?: readonly Project60AdminProxyPlugin[];
};

export interface Bindings {
  LOCAL_ONLY?: string;
  PUBLIC_ORIGIN?: string;
  MAP_ORIGIN?: string;
  API_ORIGIN?: string;
  ADMIN_ORIGIN?: string;
  PASSPORT_ORIGIN?: string;
  CARDS_ORIGIN?: string;
  MEDIA_PUBLIC_BASE_URL?: string;
  CAP_ORIGIN?: string;
  CAP_ADMIN_TOKEN?: string;
  CAP_PASSPORT_SITE_KEY?: string;
  CAP_PASSPORT_SECRET?: string;
  CAP_SERVICE?: { fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> };
  HENGSHAN_SERVICE?: { fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> };
  IDENTITY_DB?: D1Database;
  PASSPORT_MEDIA_BUCKET?: R2Bucket;
  PASSPORT_MEDIA_LEGACY_BUCKET?: R2Bucket;
  PASSPORT_MEDIA_LEGACY_PREFIX?: string;
  PASSPORT_MEDIA_LEGACY_READ?: string;
  EMAIL?: SendEmailBinding;
  ASSETS?: Fetcher;
  IDENTITY_ENGINE?: string;
  IDENTITY_ENGINE_SECRET?: string;
  IDENTITY_REGISTRATION_ENABLED?: string;
  IAM_BRIDGE_URL?: string;
  IAM_BRIDGE_SECRET?: string;
  STEP_UP_ASSERTION_SECRET?: string;
  ADMIN_CONTROL_ENABLED?: string;
  ADMIN_CONTROL_RECONCILE_SECRET?: string;
  BILI_AUTH_ORIGIN?: string;
  INTERNAL_SERVICE_SECRET?: string;
  IDENTITY_SERVICE_SECRET?: string;
  HENGSHAN_SERVICE_SECRET?: string;
  /**
   * Static JSON descriptor of the site-owned Step-Up actions this identity
   * deployment issues assertions for (deployment overlay; never carries secret
   * material). Missing or malformed keeps site actions fail-closed.
   */
  SITE_ACTION_POLICY?: string;
}

interface HostOrigins {
  publicOrigin?: string;
  mapOrigin?: string;
  apiOrigin?: string;
  adminOrigin?: string;
  passportOrigin?: string;
  cardsOrigin?: string;
  mediaBaseUrl?: string;
}

type HostArea = 'legacy' | 'unknown' | 'dashboard' | 'passport' | 'api' | 'media' | 'map' | 'community';

function cookieDomainFor(origin: string): string | undefined {
  try {
    const hostname = new URL(origin).hostname;
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname) || hostname.includes(':')) return undefined;
    if (hostname === 'localhost' || hostname.endsWith('.localhost')) return '.localhost';
    const labels = hostname.split('.');
    return labels.length >= 2 ? `.${labels.slice(-2).join('.')}` : undefined;
  } catch { return undefined; }
}

function configuredOrigin(value: string | undefined, request: Request, localOnly: boolean): string | undefined {
  if (!value) return undefined;
  try {
    const origin = new URL(value);
    if (origin.origin !== value) return undefined;
    if (origin.protocol === 'https:') return value;
    const loopback = (hostname: string) => ['127.0.0.1', 'localhost', '[::1]'].includes(hostname)
      || hostname.endsWith('.localhost') || hostname.endsWith('.test');
    if (localOnly && origin.protocol === 'http:' && loopback(origin.hostname) && loopback(new URL(request.url).hostname)) return value;
  } catch { /* Invalid server configuration leaves this face unavailable. */ }
  return undefined;
}

function resolveHostOrigins(env: Bindings, request: Request, localOnly: boolean): HostOrigins {
  const publicOrigin = configuredOrigin(env.PUBLIC_ORIGIN, request, localOnly);
  const mapOrigin = configuredOrigin(env.MAP_ORIGIN, request, localOnly);
  return {
    publicOrigin,
    mapOrigin,
    apiOrigin: configuredOrigin(env.API_ORIGIN, request, localOnly) ?? (localOnly ? publicOrigin : undefined),
    adminOrigin: configuredOrigin(env.ADMIN_ORIGIN, request, localOnly),
    passportOrigin: configuredOrigin(env.PASSPORT_ORIGIN, request, localOnly),
    cardsOrigin: configuredOrigin(env.CARDS_ORIGIN, request, localOnly),
    mediaBaseUrl: configuredOrigin(env.MEDIA_PUBLIC_BASE_URL, request, localOnly),
  };
}

// Runtime assembly (identity engine baseURL, trusted origins, cookie policy and
// Passport governance) must not depend on which URL the request happened to
// arrive on. Service-binding calls from lwcc-hengshan (and any other
// host-agnostic internal request) use an internal origin that is not one of the
// configured public faces; deriving the runtime options from that URL would
// build the cached identity engine with an internal baseURL and empty trusted
// origins. Resolve the configured origins from a probe built from the
// environment values instead, so the cached runtime is identical regardless of
// which face (or internal binding) hits the isolate first.
export function configuredRuntimeOrigins(env: Bindings, localOnly: boolean): HostOrigins {
  const candidates = [env.PASSPORT_ORIGIN, env.ADMIN_ORIGIN, env.PUBLIC_ORIGIN, env.MAP_ORIGIN, env.API_ORIGIN, env.MEDIA_PUBLIC_BASE_URL];
  for (const candidate of candidates) {
    if (!candidate) continue;
    try {
      const origin = new URL(candidate);
      if (origin.origin !== candidate) continue;
      const resolved = resolveHostOrigins(env, new Request(`${origin.origin}/`), localOnly);
      if (resolved.passportOrigin || resolved.adminOrigin || resolved.publicOrigin || resolved.apiOrigin || resolved.mediaBaseUrl) return resolved;
    } catch { /* try the next configured origin */ }
  }
  return {};
}

function resolveHostArea(request: Request, origins: HostOrigins): HostArea {
  if (!origins.passportOrigin && !origins.adminOrigin) return 'legacy';
  let host: string;
  try { host = new URL(request.url).host; } catch { return 'unknown'; }
  const hostOf = (value?: string) => { try { return value ? new URL(value).host : null; } catch { return null; } };
  if (host === hostOf(origins.passportOrigin)) return 'passport';
  if (host === hostOf(origins.adminOrigin)) return 'dashboard';
  if (host === hostOf(origins.mediaBaseUrl)) return 'media';
  if (host === hostOf(origins.apiOrigin)) return 'api';
  if (host === hostOf(origins.mapOrigin)) return 'map';
  if (host === hostOf(origins.publicOrigin)) return 'community';
  return 'unknown';
}

function json(value: unknown, status = 200, headers?: Record<string, string>): Response {
  return new Response(JSON.stringify(value), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers },
  });
}
function houseNotFound(): Response {
  return json({ error: { code: 'not_found', message: 'The resource was not found.', requestId: crypto.randomUUID() } }, 404);
}
function cspOrigin(value?: string): string | undefined {
  if (!value) return undefined;
  try { const origin = new URL(value); return origin.origin === value ? value : undefined; }
  catch { return undefined; }
}
function setCspDirective(csp: string, directive: string, sources: readonly string[]): string {
  const unique = [...new Set(sources.filter(Boolean))];
  const replacement = `${directive} ${unique.join(' ')}`;
  const start = csp.indexOf(`${directive} `);
  if (start < 0) return `${csp}; ${replacement}`;
  const end = csp.indexOf(';', start);
  return end < 0 ? `${csp.slice(0, start)}${replacement}` : `${csp.slice(0, start)}${replacement}${csp.slice(end)}`;
}
export function dashboardFaceCsp(origins: HostOrigins): string {
  const api = cspOrigin(origins.apiOrigin);
  const media = cspOrigin(origins.mediaBaseUrl);
  const passport = cspOrigin(origins.passportOrigin);
  const firstPartyMedia = ["'self'", ...(api ? [api] : []), ...(media ? [media] : [])];
  const firstPartyImages = [...firstPartyMedia, ...(passport ? [passport] : [])];
  return setCspDirective(setCspDirective(PASSPORT_CSP, 'img-src', firstPartyImages), 'media-src', firstPartyMedia);
}

function assertionSecretFromEnv(env: Bindings): Uint8Array | undefined {
  const raw = env.STEP_UP_ASSERTION_SECRET ?? env.IDENTITY_ENGINE_SECRET ?? env.IAM_BRIDGE_SECRET;
  if (!raw) return undefined;
  const bytes = new TextEncoder().encode(raw);
  return bytes.byteLength >= 32 ? bytes : undefined;
}

export function createPassportMediaStorage(primary: R2Bucket, options: {
  legacyBucket?: R2Bucket;
  legacyPrefix?: string;
  legacyRead?: boolean;
}): MediaStoragePort {
  const prefix = (options.legacyPrefix ?? '').trim();
  if (prefix && (prefix.includes('..') || prefix.startsWith('/') || /[\u0000-\u001f\u007f]/.test(prefix))) {
    throw new Error('Invalid PASSPORT_MEDIA_LEGACY_PREFIX');
  }
  const useLegacy = Boolean(options.legacyBucket) && options.legacyRead === true;
  const fallbackKey = (key: string): string | null => {
    if (!useLegacy || !options.legacyBucket || !isPassportMediaKey(key)) return null;
    return `${prefix}${key}`;
  };
  async function read(bucket: R2Bucket, key: string) {
    const object = await bucket.get(key);
    if (!object) return null;
    return {
      body: new Uint8Array(await object.arrayBuffer()),
      contentType: object.httpMetadata?.contentType ?? 'application/octet-stream',
    };
  }
  async function head(bucket: R2Bucket, key: string) {
    const object = await bucket.head(key);
    return object ? { bytes: object.size, ...(object.httpMetadata?.contentType ? { contentType: object.httpMetadata.contentType } : {}) } : null;
  }
  return {
    async putObject(key, body, contentType) {
      await primary.put(key, body.slice().buffer, { httpMetadata: { contentType } });
    },
    async getObject(key) {
      const primaryObject = await read(primary, key);
      if (primaryObject) return primaryObject;
      const legacyKey = fallbackKey(key);
      if (legacyKey !== null) return read(options.legacyBucket!, legacyKey);
      return null;
    },
    async deleteObject(key) {
      // Delete the legacy copy first so a failure cannot leave primary gone
      // while the old object is still fallback-readable. Only the two
      // passport-owned prefixes are ever removed from the legacy bucket.
      if (options.legacyBucket && isPassportMediaKey(key)) {
        await options.legacyBucket.delete(`${prefix}${key}`);
      }
      await primary.delete(key);
    },
    async headObject(key) {
      const primaryHead = await head(primary, key);
      if (primaryHead) return primaryHead;
      const legacyKey = fallbackKey(key);
      if (legacyKey !== null) return head(options.legacyBucket!, legacyKey);
      return null;
    },
  };
}

function isPassportMediaKey(key: string): boolean {
  if (typeof key !== 'string' || key.length > 1024) return false;
  const prefix = ['avatars/', 'passport-gallery/'].find(candidate => key.startsWith(candidate));
  if (!prefix) return false;
  const suffix = key.slice(prefix.length);
  if (!suffix || /[\u0000-\u001f\u007f\\]/.test(suffix)) return false;
  return suffix.split('/').every(segment => segment.length > 0 && segment !== '.' && segment !== '..');
}

function capDependencies(env: Bindings, includeAdminToken: boolean): Partial<AppDependencies> {
  return {
    ...(env.CAP_ORIGIN ? { capOrigin: env.CAP_ORIGIN } : {}),
    ...(includeAdminToken && env.CAP_ADMIN_TOKEN ? { capAdminToken: env.CAP_ADMIN_TOKEN } : {}),
    ...(env.CAP_PASSPORT_SITE_KEY ? { capPassportSiteKey: env.CAP_PASSPORT_SITE_KEY } : {}),
    ...(env.CAP_PASSPORT_SECRET ? { capPassportSecret: env.CAP_PASSPORT_SECRET } : {}),
    ...(env.CAP_SERVICE ? { capService: env.CAP_SERVICE } : {}),
  };
}

interface Runtime {
  deps: AppDependencies;
  identityAuthorization?: ProjectionSubjectSnapshotResolver;
  hengshanClient: ReturnType<typeof createHengshanServiceClient>;
}

const IDENTITY_REPLAY_CACHE = createInternalReplayCache();

async function assembleRuntime(
  env: Bindings, request: Request, hostOrigins: HostOrigins, localOnly: boolean, ctx: ExecutionContext | undefined,
  composition?: Project60WorkerComposition,
): Promise<Runtime> {
  const database = env.IDENTITY_DB;
  const internalSecret = env.INTERNAL_SERVICE_SECRET ?? env.HENGSHAN_SERVICE_SECRET;
  const reasons: ReadinessReason[] = [];
  if (!database) reasons.push('database_binding_missing');
  const mediaStorage = env.PASSPORT_MEDIA_BUCKET
    ? createPassportMediaStorage(env.PASSPORT_MEDIA_BUCKET, {
      ...(env.PASSPORT_MEDIA_LEGACY_BUCKET ? { legacyBucket: env.PASSPORT_MEDIA_LEGACY_BUCKET } : {}),
      ...(env.PASSPORT_MEDIA_LEGACY_PREFIX ? { legacyPrefix: env.PASSPORT_MEDIA_LEGACY_PREFIX } : {}),
      legacyRead: env.PASSPORT_MEDIA_LEGACY_READ === 'true',
    }) : undefined;
  const contentSafety = database ? createContentSafetyService(database, {
    allowMissingSchema: localOnly,
    scenes: IDENTITY_CONTENT_SAFETY_SCENES,
  }) : undefined;
  const iamUrl = configuredIamUrl(env.IAM_BRIDGE_URL, request, localOnly);
  const bridgeIam = iamUrl && env.IAM_BRIDGE_SECRET && new TextEncoder().encode(env.IAM_BRIDGE_SECRET).byteLength >= 32
    ? createIamAdapter(fetch, iamUrl, env.IAM_BRIDGE_SECRET) : undefined;
  const identitySecretCandidate = env.IDENTITY_ENGINE_SECRET ?? env.IAM_BRIDGE_SECRET;
  const engineSecretValid = Boolean(
    env.IDENTITY_ENGINE === IDENTITY_ENGINE_FLAG && database && identitySecretCandidate
    && new TextEncoder().encode(identitySecretCandidate).byteLength >= 32,
  );
  const siteActionPolicy = parseConfiguredSiteActionPolicy(env.SITE_ACTION_POLICY);
  let identityRuntime: IdentityRuntime | undefined;
  let engineIam: ReturnType<typeof createEngineIamAdapter> | undefined;
  let engineSecret: string | undefined;
  let passkeyRpId: string | undefined;
  let passkeyOrigins: string[] | undefined;
  if (engineSecretValid && database && identitySecretCandidate) {
    const identitySecret = identitySecretCandidate;
    engineSecret = identitySecret;
    const trustedOrigins = [
      hostOrigins.publicOrigin, hostOrigins.mapOrigin, hostOrigins.adminOrigin,
      hostOrigins.passportOrigin, hostOrigins.cardsOrigin,
    ].filter((origin): origin is string => Boolean(origin));
    const baseURL = hostOrigins.passportOrigin ?? new URL(request.url).origin;
    const emailDelivery = createSendEmailDelivery(env.EMAIL);
    passkeyRpId = localOnly ? 'localhost' : 'livewith.cc';
    passkeyOrigins = trustedOrigins;
    const governance = hostOrigins.passportOrigin ? {
      cookieDomain: cookieDomainFor(hostOrigins.passportOrigin),
      secureCookies: new URL(hostOrigins.passportOrigin).protocol === 'https:',
      resetNotReady: !emailDelivery.ready,
      rateLimitsEnabled: true,
      emailDelivery,
    } : {};
    const biliAuthOrigin = parseBiliAuthOrigin(env.BILI_AUTH_ORIGIN);
    let providerAssembly: Awaited<ReturnType<typeof assembleOfficialProviders>> | undefined;
    try {
      providerAssembly = await assembleOfficialProviders(database, biliAuthOrigin, identitySecret);
      if (providerAssembly.biliMode === 'enterprise_api' && biliAuthOrigin !== null && biliAuthProbeDue(undefined, undefined, biliAuthOrigin)) {
        ctx?.waitUntil(refreshBiliAuthBridge(biliAuthOrigin));
      }
    } catch { /* Provider assembly failure leaves the engine unassembled (fail-closed). */ }
    if (providerAssembly) {
      try {
        const { configs: officialProviders, fingerprint: providerFingerprint } = providerAssembly;
        identityRuntime = cachedIdentityRuntime(database, identitySecret, () => {
          const options = {
            db: database,
            contentSafety,
            secret: identitySecret,
            baseURL,
            biliAuthOrigin,
            registrationEnabled: env.IDENTITY_REGISTRATION_ENABLED !== 'false',
            ...governance,
            ...(trustedOrigins.length ? { trustedOrigins } : {}),
            pluginContext: {
              ...(hostOrigins.passportOrigin ? { oauthChoiceOrigin: hostOrigins.passportOrigin } : {}),
              passkeyOptions: {
                rpID: localOnly ? 'localhost' : 'livewith.cc',
                origins: trustedOrigins,
                challengeOrigin: hostOrigins.passportOrigin ?? baseURL,
              },
              ...(officialProviders.length ? { officialProviders } : {}),
            },
          };
          return createIdentityRuntime({ ...options, authentication: createBetterAuthAdapter(options) });
        }, providerFingerprint);
      } catch { /* Keep honest unavailable identity runtime. */ }
    }
    if (identityRuntime && !bridgeIam) {
      engineIam = createEngineIamAdapter(identityRuntime, database, identitySecret, Date.now, siteActionPolicy);
    }
  }
  const iam = bridgeIam ?? engineIam;
  const controlEnabled = env.ADMIN_CONTROL_ENABLED === 'true';
  const control = controlEnabled ? createControlRuntime({
    database, iamUrl, iamSecret: env.IAM_BRIDGE_SECRET, adminOrigin: hostOrigins.adminOrigin,
    reconcileSecret: env.ADMIN_CONTROL_RECONCILE_SECRET, moderationAuditSelect: '',
    combinedDatabase: false,
    ...(engineIam && engineSecret ? { engine: { secret: engineSecret } } : {}),
  }) : undefined;
  const stepUpSecret = assertionSecretFromEnv(env);
  const canonicalIdentityAuthorization = database && stepUpSecret
    ? createCanonicalSubjectSnapshotResolver({ database, secret: stepUpSecret, combinedDatabase: false })
    : undefined;
  const hengshanClient = createHengshanServiceClient({
    ...(env.HENGSHAN_SERVICE ? { service: env.HENGSHAN_SERVICE } : {}),
    ...(internalSecret ? { secret: internalSecret } : {}),
    now: Date.now,
  });
  const reconcileSubjectProjection = canonicalIdentityAuthorization && hengshanClient.available
    ? async (userId: string) => {
      await hengshanClient.pushProjection(await canonicalIdentityAuthorization.resolveProjection(userId));
    }
    : undefined;
  // Admin proxy plugins enter only through the explicit composition seam;
  // without any, the field stays absent and the app remains core-only.
  const adminProxyPlugins = composition?.adminProxyPlugins;
  const deps: AppDependencies = {
    publicOrigin: hostOrigins.publicOrigin,
    mapOrigin: hostOrigins.mapOrigin,
    adminOrigin: hostOrigins.adminOrigin,
    passportOrigin: hostOrigins.passportOrigin,
    cardsOrigin: hostOrigins.cardsOrigin,
    mediaBaseUrl: hostOrigins.mediaBaseUrl,
    ...(adminProxyPlugins && adminProxyPlugins.length > 0 ? { adminProxyPlugins } : {}),
    allowBiliLocalProxy: localOnly,
    contentSafety,
    combinedDatabase: false,
    ...(siteActionPolicy ? { siteActionPolicy } : {}),
    ...(canonicalIdentityAuthorization ? { identityAuthorization: canonicalIdentityAuthorization } : {}),
    ...(reconcileSubjectProjection ? { reconcileSubjectProjection } : {}),
    ...capDependencies(env, true),
    ...(passkeyRpId ? { passkeyRpId } : {}),
    ...(passkeyOrigins?.length ? { passkeyOrigins } : {}),
    ...(control ? {
      adminControl: control.adminControl,
      adminControlReconcile: control.adminControlReconcile,
      adminControlConfigurationReason: control.configurationReason,
    } : {}),
    ...(database ? {
      db: database,
      ...(stepUpSecret ? {
        stepUpRepository: createStepUpRepository(database, { siteActionPolicy, combinedDatabase: false }) as AppDependencies['stepUpRepository'],
      } : {}),
    } : {}),
    ...(stepUpSecret ? { stepUpAssertionSecret: stepUpSecret } : {}),
    ...(iam ? { iam, loginMode: bridgeIam ? 'legacy' as const : 'engine' as const } : {}),
    ...(identityRuntime ? { identityRuntime } : {}),
    ...(mediaStorage ? { mediaStorage } : {}),
    imageSanitizer: createImageSanitizer(),
    adminSites: database ? createD1AdminSiteRegistry(database, productionAdminSiteRegistry()) : productionAdminSiteRegistry(),
    authorizationReadiness: async () => database
      ? authorizationReadiness(database.withSession('first-primary'), { combinedDatabase: false })
      : { ready: false, reasons },
  };
  return { deps, identityAuthorization: canonicalIdentityAuthorization, hengshanClient };
}

const MICROSOFT_IDENTITY_ASSOCIATION_PATH = '/.well-known/microsoft-identity-association.json';
const MEDIA_PREVIEW_PATH = /^\/api\/community\/media\/assets\/[^/]+\/(?:preview|motion-preview)$/;
const DASHBOARD_ROOT_FAVICONS = new Set(['/favicon.ico', '/favicon.svg']);

async function passportFace(
  request: Request, env: Bindings, origins: HostOrigins, deps: AppDependencies, app: ReturnType<typeof createProject60WorkerApp>,
): Promise<Response> {
  const url = new URL(request.url);
  const pathname = url.pathname;
  if ((request.method === 'GET' || request.method === 'HEAD') && pathname === MICROSOFT_IDENTITY_ASSOCIATION_PATH) {
    const body = request.method === 'HEAD' ? null : JSON.stringify({
      associatedApplications: [{ applicationId: '8c59f8ff-ec65-44f5-816d-02a3a211574a' }],
    });
    return new Response(body, {
      status: 200,
      headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'public, max-age=3600' },
    });
  }
  if (request.method === 'GET' && pathname.startsWith('/passport-gallery/')) {
    try { return await servePassportGalleryImage(deps, url) ?? houseNotFound(); }
    catch (error) {
      console.error('Passport gallery image unavailable', error);
      return new Response(null, { status: 503, headers: { 'Cache-Control': 'no-store' } });
    }
  }
  if (pathname === '/api/passport/health') {
    const providers = await passportProviderFaces(deps.db, deps.identityRuntime?.internal.secret, deps.identityRuntime?.internal.biliAuthOrigin);
    return json({
      engine: deps.identityRuntime ? 'ready' : 'not_ready',
      registration: env.IDENTITY_REGISTRATION_ENABLED !== 'false',
      resetDelivery: typeof env.EMAIL?.send === 'function' ? 'ready' : 'not_ready',
      providers,
    });
  }
  if (pathname.startsWith('/api/auth/') || pathname === '/api/account' || pathname.startsWith('/api/account/')) {
    return app.fetch(request);
  }
  if (request.method === 'GET' && (pathname === '/' || pathname === '/login' || pathname === '/register' || pathname === '/reset')) {
    const page: 'login' | 'register' | 'reset' = pathname === '/register' ? 'register' : pathname === '/reset' ? 'reset' : 'login';
    const whitelist = [origins.publicOrigin, origins.mapOrigin, origins.adminOrigin, origins.passportOrigin, origins.cardsOrigin]
      .filter((origin): origin is string => Boolean(origin));
    const service = url.searchParams.get('service');
    const serviceOrigin = service === 'community' ? origins.publicOrigin
      : service === 'dashboard' ? origins.adminOrigin
        : service === 'passport' ? origins.passportOrigin
          : (service === 'ilwcc' || service === 'cards') ? origins.cardsOrigin : null;
    const next = validateNext(url.searchParams.get('next') ?? (serviceOrigin ? `${serviceOrigin}/` : null), whitelist);
    const backNav = passportBackNav(next, request.headers.get('Referer'), origins);
    let user: { id: string; username: string | null; displayName: string; role: string; image: string | null; expiresAt: number } | null = null;
    let passkeyPending = false;
    let oauthPending = false;
    let providers: Awaited<ReturnType<typeof passportProviderFaces>> = [];
    if (page === 'login' && deps) {
      const resolved = deps.identityRuntime
        ? await deps.identityRuntime.resolve(request.headers.get('Cookie')).catch(() => null)
        : null;
      const signedIn = resolved !== null && resolved.session !== null;
      if (deps.db && deps.identityRuntime) {
        const identifier = await readPendingIdentifier(request.headers.get('Cookie'), deps.identityRuntime.internal.secret);
        if (identifier) {
          const row = await deps.db.prepare('SELECT identifier FROM verification WHERE identifier = ? AND expiresAt > ?')
            .bind(identifier, new Date().toISOString()).first();
          passkeyPending = Boolean(row);
        }
        const oauthIdentifier = await readPendingOAuthIdentifier(request.headers.get('Cookie'), deps.identityRuntime.internal.secret);
        if (oauthIdentifier) {
          const row = await deps.db.prepare('SELECT id FROM verification WHERE id = ? AND identifier = ? AND expiresAt > ?')
            .bind(oauthIdentifier, oauthIdentifier, new Date().toISOString()).first();
          oauthPending = Boolean(row);
        }
      }
      if (signedIn && !oauthPending && (url.searchParams.has('next') || serviceOrigin)) {
        return new Response(null, { status: 302, headers: { Location: next, 'Cache-Control': 'no-store' } });
      }
      if (signedIn && deps.db) {
        const row = await deps.db.prepare('SELECT id, username, name, role, image FROM user WHERE id = ?')
          .bind(resolved!.resolution.userId).first<{ id: string; username: string | null; name: string; role: string; image: string | null }>();
        if (row) user = { id: row.id, username: row.username, displayName: row.name, role: row.role, image: row.image ?? null, expiresAt: resolved!.resolution.sessionExpiresAt };
      }
      providers = await passportProviderFaces(deps.db, deps.identityRuntime?.internal.secret, deps.identityRuntime?.internal.biliAuthOrigin);
    }
    const gallery = (!user || passkeyPending) && deps.db && deps.mediaStorage
      ? await pickRandomGalleryItem(deps.db).catch((error) => { console.warn('Passport gallery unavailable', error); return null; })
      : null;
    const capConfig = passportCapWidgetConfig(deps);
    const cap = capConfig?.origin !== url.origin ? capConfig : undefined;
    const tos = deps.db && page !== 'reset' ? await readActivePassportTos(deps.db).catch(error => { console.warn('Passport ToS policy unavailable', error); return null; }) : null;
    const html = passportPageHtml({
      page, next, backNav, registrationEnabled: env.IDENTITY_REGISTRATION_ENABLED !== 'false',
      resetNotReady: typeof env.EMAIL?.send !== 'function',
      resetHasToken: page === 'reset' && Boolean(url.searchParams.get('token')),
      providers, user, passkeyPending, oauthPending, gallery, tos, cap,
    }, url.origin);
    return new Response(html, {
      status: 200,
      headers: { 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': passportFaceCsp(cap?.origin), 'Cache-Control': 'no-store' },
    });
  }
  if (request.method === 'GET' && pathname.startsWith('/passport-assets/')) {
    const asset = passportAsset(pathname);
    if (asset) return new Response(asset.body, { status: 200, headers: { 'Content-Type': asset.contentType, 'Cache-Control': 'public, max-age=31536000, immutable' } });
    return houseNotFound();
  }
  return houseNotFound();
}

async function dashboardFace(
  request: Request, env: Bindings, origins: HostOrigins, deps: AppDependencies,
  app: ReturnType<typeof createProject60WorkerApp>, runtime: Runtime,
): Promise<Response> {
  const url = new URL(request.url);
  const pathname = url.pathname;
  if (pathname === '/') return new Response(null, { status: 302, headers: { Location: '/admin/', 'Cache-Control': 'no-store' } });
  if (pathname === '/api/admin/health') {
    const ready = async (probe?: () => Promise<{ ready: boolean }>) => {
      if (!probe) return false;
      try { return (await probe()).ready === true; } catch { return false; }
    };
    const [stepUp, control] = await Promise.all([
      ready(deps.stepUpRepository ? () => deps.stepUpRepository!.readiness() : undefined),
      ready(deps.adminControl ? () => deps.adminControl!.repository.readiness(true) : undefined),
    ]);
    const identity = deps.loginMode === 'engine'
      ? deps.identityRuntime && deps.iam ? 'engine' : 'unavailable'
      : deps.loginMode === 'legacy'
        ? deps.iam ? 'legacy' : 'unavailable'
        : deps.identityRuntime && deps.iam ? 'engine' : deps.iam ? 'legacy' : 'unavailable';
    return json({ control, batch: false, stepUp, identity });
  }
  const rootFavicon = DASHBOARD_ROOT_FAVICONS.has(pathname)
    && (request.method === 'GET' || request.method === 'HEAD');
  if (pathname.startsWith('/admin/') || rootFavicon) {
    if (!env.ASSETS) return houseNotFound();
    const asset = await env.ASSETS.fetch(request);
    const headers = new Headers(asset.headers);
    headers.set('Content-Security-Policy', dashboardFaceCsp(origins));
    if (rootFavicon) headers.set('Cache-Control', 'no-cache');
    return new Response(rootFavicon && request.method === 'HEAD' ? null : asset.body, { status: asset.status, statusText: asset.statusText, headers });
  }
  if (isAllowedHengshanAdminPath(request.method.toUpperCase(), pathname)) {
    try { return await runtime.hengshanClient.proxy(request); }
    catch (error) {
      const requestId = crypto.randomUUID();
      const response = errorResponse(error, requestId);
      response.headers.set('X-Request-Id', requestId);
      return response;
    }
  }
  if (pathname.startsWith('/api/admin/') || MEDIA_PREVIEW_PATH.test(pathname)
    || (request.method === 'GET' && (pathname === '/api/auth/session' || pathname === '/api/auth/providers'))) {
    return app.fetch(request);
  }
  return houseNotFound();
}

export default {
  async fetch(
    request: Request, env: Bindings, ctx?: ExecutionContext, composition?: Project60WorkerComposition,
  ): Promise<Response> {
    try {
      const localOnly = env.LOCAL_ONLY === 'true';
      const hostOrigins = resolveHostOrigins(env, request, localOnly);
      // Runtime assembly uses the configured public origins (independent of the
      // request URL); host routing below still uses the request-derived origins.
      const runtimeOrigins = configuredRuntimeOrigins(env, localOnly);
      const runtime = await assembleRuntime(env, request, runtimeOrigins, localOnly, ctx, composition);
      let app: ReturnType<typeof createProject60WorkerApp>;
      const reconcile = runtime.deps.adminControlReconcile;
      if (reconcile && typeof reconcile.secret === 'string'
        && new TextEncoder().encode(reconcile.secret).byteLength >= 32) {
        // BA-4 E-2: the engine-only control plane self-reconciles a freshly
        // accepted outbox row immediately (ban/role/grants take effect without
        // waiting for the next cron sweep). The trigger self-signs the reconcile
        // request and dispatches it through the same app that handles requests.
        runtime.deps.controlReconcileTrigger = createControlReconcileTrigger(
          runtime.deps, reconcile.secret, req => Promise.resolve(app.fetch(req)), new URL(request.url).origin, ctx,
        );
      }
      app = createProject60WorkerApp(runtime.deps);
      const url = new URL(request.url);
      if (url.pathname.startsWith('/internal/identity-service/')) {
        const secret = env.INTERNAL_SERVICE_SECRET ?? env.IDENTITY_SERVICE_SECRET ?? '';
        const handler = createIdentityServiceHandler({
          deps: runtime.deps,
          secret,
          replayCache: IDENTITY_REPLAY_CACHE,
          forward: req => Promise.resolve(app.fetch(req)),
          now: Date.now,
        });
        return handler(request);
      }
      const area = resolveHostArea(request, hostOrigins);
      if (url.pathname === MICROSOFT_IDENTITY_ASSOCIATION_PATH && area !== 'passport') return houseNotFound();
      if (area === 'legacy') return app.fetch(request);
      if (area === 'unknown') return houseNotFound();
      if (url.pathname === RECONCILE_PATH) return app.fetch(request);
      const whitelist = [hostOrigins.publicOrigin, hostOrigins.mapOrigin, hostOrigins.adminOrigin,
        hostOrigins.passportOrigin, hostOrigins.cardsOrigin].filter((origin): origin is string => Boolean(origin));
      const effectiveMethod = request.method === 'OPTIONS'
        ? (request.headers.get('Access-Control-Request-Method') ?? request.method) : request.method;
      const tier = corsTier(area, url.pathname, effectiveMethod);
      if (tier) {
        const preflight = preflightResponse(request, tier, whitelist);
        if (preflight) return preflight;
      }
      let response: Response;
      if (area === 'passport') response = await passportFace(request, env, hostOrigins, runtime.deps, app);
      else if (area === 'dashboard') response = await dashboardFace(request, env, hostOrigins, runtime.deps, app, runtime);
      else response = houseNotFound();
      return tier ? withCors(response, request, tier, whitelist) : response;
    } catch (error) {
      const requestId = crypto.randomUUID();
      const response = errorResponse(error, requestId);
      response.headers.set('X-Request-Id', requestId);
      return response;
    }
  },
  async scheduled(_event: ScheduledEvent, env: Bindings, ctx: ExecutionContext): Promise<void> {
    if (env.ADMIN_CONTROL_ENABLED !== 'true' || env.IDENTITY_ENGINE !== IDENTITY_ENGINE_FLAG || !env.IDENTITY_DB) return;
    const probe = new Request('http://127.0.0.1/');
    const localOnly = env.LOCAL_ONLY === 'true';
    const iamUrl = configuredIamUrl(env.IAM_BRIDGE_URL, probe, localOnly);
    if (iamUrl && env.IAM_BRIDGE_SECRET && new TextEncoder().encode(env.IAM_BRIDGE_SECRET).byteLength >= 32) return;
    const engineSecret = env.IDENTITY_ENGINE_SECRET ?? env.IAM_BRIDGE_SECRET;
    if (!engineSecret || new TextEncoder().encode(engineSecret).byteLength < 32) return;
    let rows: { operation_id: string }[];
    try {
      const result = await env.IDENTITY_DB.prepare(
        "SELECT operation_id FROM community_e6_control_progress WHERE sync_state='sync_pending' ORDER BY updated_at_ms, operation_id LIMIT 25",
      ).all<{ operation_id: string }>();
      rows = result.results ?? [];
    } catch (error) {
      console.error({ event: 'control_reconcile_cron_query_failed', message: error instanceof Error ? error.message : String(error) });
      return;
    }
    if (rows.length === 0) return;
    const hostOrigins = resolveHostOrigins(env, probe, localOnly);
    const control = createControlRuntime({
      database: env.IDENTITY_DB,
      adminOrigin: hostOrigins.adminOrigin,
      reconcileSecret: env.ADMIN_CONTROL_RECONCILE_SECRET,
      moderationAuditSelect: '',
      engine: { secret: engineSecret },
      combinedDatabase: false,
    });
    if (control.configurationReason || !control.adminControlReconcile) {
      console.warn({ event: 'control_reconcile_cron_not_ready', reason: control.configurationReason ?? 'control_runtime_ports_not_ready' });
      return;
    }
    const scheduledSecret = assertionSecretFromEnv(env);
    const scheduledResolver = scheduledSecret
      ? createCanonicalSubjectSnapshotResolver({ database: env.IDENTITY_DB, secret: scheduledSecret, combinedDatabase: false })
      : undefined;
    const internalSecret = env.INTERNAL_SERVICE_SECRET ?? env.HENGSHAN_SERVICE_SECRET;
    const scheduledClient = createHengshanServiceClient({
      ...(env.HENGSHAN_SERVICE ? { service: env.HENGSHAN_SERVICE } : {}),
      ...(internalSecret ? { secret: internalSecret } : {}),
      now: Date.now,
    });
    const reconcileSubjectProjection = scheduledResolver && scheduledClient.available
      ? async (userId: string) => {
        await scheduledClient.pushProjection(await scheduledResolver.resolveProjection(userId));
      }
      : undefined;
    const deps: AppDependencies = {
      adminControlReconcile: control.adminControlReconcile,
      ...(reconcileSubjectProjection ? { reconcileSubjectProjection } : {}),
    };
    const app = createProject60WorkerApp(deps);
    const entryFetch = (req: Request) => Promise.resolve(app.fetch(req));
    const reconcileOrigin = hostOrigins.apiOrigin ?? hostOrigins.publicOrigin
      ?? hostOrigins.passportOrigin ?? hostOrigins.adminOrigin ?? hostOrigins.mediaBaseUrl ?? 'http://127.0.0.1';
    for (const row of rows) {
      ctx.waitUntil(
        dispatchControlReconcile(deps, control.adminControlReconcile.secret, row.operation_id, Date.now, entryFetch, reconcileOrigin)
          .then((response) => {
            if (!response.ok) console.warn({ event: 'control_reconcile_cron_dispatch_unsettled', operationId: row.operation_id, status: response.status });
          })
          .catch((error) => {
            console.error({
              event: 'control_reconcile_cron_dispatch_failed',
              operationId: row.operation_id,
              message: error instanceof Error ? error.message : String(error),
            });
          }),
      );
    }
  },
};
