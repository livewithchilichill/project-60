// BA-4 E-4 (freeze §3), whitelist extended by COMMUNITY_LAUNCH_FREEZE §2: the
// three-tier CORS response face. Replaces the legacy "no cross-origin CORS" stance
// (apps/api/README.md:72, superseded per freeze §3). Applied by the host-router in
// the multi-host production assembly; the legacy single-host fallback keeps its
// historical same-origin behavior unchanged.
//
// - Tier-1 (api/dashboard/passport /api/community/*, /api/admin/*, /api/auth/*, /api/account*):
//   exact four-origin whitelist (we + apex + admin + passport), credentials true,
//   Vary:Origin, explicit method and header lists, preflight 204 Max-Age 600 /
//   non-whitelist Origin 403.
// - Tier-2 (token-auth media upload PUT): the same four-origin whitelist,
//   credentials false (token auth never rides cookies).
// - Tier-3 (media host delivery): wildcard origin, GET/HEAD only, credentials false.
// The apex map / we community static faces carry no API surface and therefore no
// CORS tier (their /api/* paths 404 before any tier applies).

export type CorsTier = 'tier1' | 'tier2' | 'tier3';

export const CORS_TIER1_METHODS = 'GET,POST,PUT,PATCH,DELETE,OPTIONS';
export const CORS_TIER1_HEADERS = [
  'Content-Type', 'Idempotency-Key', 'If-Match', 'X-Admin-Reason', 'X-CSRF-Token', 'X-Expected-UserId', 'X-Expected-Session-Id',
  'X-Expected-IAM-Revision', 'X-Expected-Authz-Revision', 'X-LWCC-Contract-Version', 'X-LWCC-Media-Version',
  'X-LWCC-Motion-Version', 'X-LWCC-Post-Edit-Version', 'X-LWCC-Identity-Version', 'X-LWCC-Step-Up-Reference',
  'X-LWCC-Identity-StepUp', 'Authorization',
].join(', ');
export const CORS_TIER2_HEADERS = 'Content-Type, Content-Length, x-lwcc-upload-token';
export const CORS_TIER3_METHODS = 'GET,HEAD';
const MAX_AGE = '600';

// The token-auth upload PUT faces (S4 still + S5 live-photo still/motion) ride Tier-2.
function isUploadPut(pathname: string, method: string): boolean {
  return method === 'PUT' && /^\/api\/community\/media\/(?:upload\/[^/]+|live-photo\/upload\/[^/]+\/(?:still|motion))$/.test(pathname);
}

export function corsTier(area: string, pathname: string, method: string): CorsTier | null {
  if (area === 'media') return 'tier3';
  if (area === 'legacy') return null;
  // Static faces (apex map / we community) serve no API surface: no tier, so an
  // /api/* preflight on those hosts falls through to the face's house 404.
  if (area === 'map' || area === 'community') return null;
  if (isUploadPut(pathname, method)) return 'tier2';
  if (pathname.startsWith('/api/community/') || pathname.startsWith('/api/admin/') || pathname.startsWith('/api/auth/')
    || pathname === '/api/account' || pathname.startsWith('/api/account/')) return 'tier1';
  return null;
}

function originAllowed(origin: string | null, whitelist: readonly string[]): boolean {
  return origin !== null && origin !== 'null' && whitelist.includes(origin);
}

// Preflight (OPTIONS carrying Origin + Access-Control-Request-Method). Returns a
// terminal Response, or null when the request is not a CORS preflight.
export function preflightResponse(request: Request, tier: CorsTier, whitelist: readonly string[]): Response | null {
  if (request.method !== 'OPTIONS' || !request.headers.has('Origin') || !request.headers.has('Access-Control-Request-Method')) return null;
  const origin = request.headers.get('Origin');
  const headers = new Headers({ Vary: 'Origin', 'Cache-Control': 'no-store' });
  if (tier === 'tier3') {
    headers.set('Access-Control-Allow-Origin', '*');
    headers.set('Access-Control-Allow-Methods', CORS_TIER3_METHODS);
    headers.set('Access-Control-Allow-Credentials', 'false');
    headers.set('Access-Control-Max-Age', MAX_AGE);
    return new Response(null, { status: 204, headers });
  }
  if (!originAllowed(origin, whitelist)) {
    return new Response(JSON.stringify({ error: { code: 'forbidden', message: 'This action is not permitted.' } }), {
      status: 403, headers: { 'Content-Type': 'application/json', Vary: 'Origin', 'Cache-Control': 'no-store' },
    });
  }
  headers.set('Access-Control-Allow-Origin', origin!);
  headers.set('Access-Control-Allow-Credentials', tier === 'tier1' ? 'true' : 'false');
  headers.set('Access-Control-Allow-Methods', tier === 'tier1' ? CORS_TIER1_METHODS : 'PUT');
  headers.set('Access-Control-Allow-Headers', tier === 'tier1' ? CORS_TIER1_HEADERS : CORS_TIER2_HEADERS);
  headers.set('Access-Control-Max-Age', MAX_AGE);
  return new Response(null, { status: 204, headers });
}

// Apply the tier's CORS headers to an actual (non-preflight) response. A new
// Response is returned so immutable upstream headers stay untouched.
export function withCors(response: Response, request: Request, tier: CorsTier, whitelist: readonly string[]): Response {
  const headers = new Headers(response.headers);
  const origin = request.headers.get('Origin');
  if (tier === 'tier3') {
    headers.set('Access-Control-Allow-Origin', '*');
    headers.set('Access-Control-Allow-Credentials', 'false');
    headers.set('Access-Control-Allow-Methods', CORS_TIER3_METHODS);
    headers.append('Vary', 'Origin');
  } else {
    headers.append('Vary', 'Origin');
    if (originAllowed(origin, whitelist)) {
      headers.set('Access-Control-Allow-Origin', origin!);
      headers.set('Access-Control-Allow-Credentials', tier === 'tier1' ? 'true' : 'false');
    }
  }
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}
