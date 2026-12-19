import { Hono } from 'hono';
import type { Context } from 'hono';
import { mountAdminRoutes } from './admin.ts';
import { assetResponse } from './assets.ts';
import { createChallenge, redeemChallenge } from './core.ts';
import type { ValidateChallengeBody } from './core.ts';
import {
  assertSiteKey,
  CAP_TABLES,
  consumeNonce,
  consumeVerificationToken,
  enforceRateLimit,
  ensureBootstrapSite,
  logEvent,
  RateLimitExceeded,
  SiteNotFound,
  SiteRejected,
  siteByKey,
  siteForOrigin,
  storeVerificationToken,
} from './db.ts';
import { apiError, json, readObjectBody } from './http.ts';
import { passportFrame, passportFrameAsset } from './passport-frame.ts';
import { ConfigurationError, constantTimeEqual, InputError, normalizeOrigin, sha256Hex } from './security.ts';
import type { ChallengeConfig, Env, PublicSite } from './types.ts';

type WorkerContext = { Bindings: Env; Variables: { publicSite: PublicSite } };
const app = new Hono<WorkerContext>();

function publicCors(response: Response, origin: string): Response {
  const headers = new Headers(response.headers);
  headers.set('Access-Control-Allow-Origin', origin);
  headers.set('Access-Control-Allow-Methods', 'POST, OPTIONS');
  headers.set('Access-Control-Allow-Headers', 'Content-Type');
  headers.set('Access-Control-Max-Age', '600');
  headers.set('Vary', 'Origin');
  return new Response(response.body, { status: response.status, headers });
}

function preflight(origin: string): Response {
  return publicCors(new Response(null, { status: 204 }), origin);
}

function errorResponse(error: unknown): Response {
  if (error instanceof RateLimitExceeded) {
    return json(
      { success: false, error: 'Rate limit exceeded' },
      429,
      { 'Retry-After': String(error.retryAfterSeconds) },
    );
  }
  if (error instanceof SiteRejected) return apiError(403, 'Origin is not allowed');
  if (error instanceof InputError) return apiError(400, error.message);
  if (error instanceof ConfigurationError) return apiError(503, 'CAP service is not ready');
  return apiError(503, 'CAP service is not ready');
}

function normalizeSolutions(value: unknown): unknown[] {
  if (Array.isArray(value)) return value;
  if (typeof value === 'string') {
    try {
      const parsed: unknown = JSON.parse(value);
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }
  return [];
}

function publicSiteKey(path: string): string {
  const match = /^\/([^/]+)\/(?:challenge|redeem)$/.exec(path);
  if (!match?.[1]) throw new InputError('Invalid public route');
  return decodeURIComponent(match[1]);
}

function failureReason(error: unknown): string {
  if (error instanceof RateLimitExceeded) return 'rate_limited';
  if (error instanceof SiteRejected) return 'origin_rejected';
  if (error instanceof InputError) return error.message;
  if (error instanceof ConfigurationError) return 'not_ready';
  return 'internal_error';
}

function configuredChallenge(site: PublicSite, request: Request): ChallengeConfig {
  if (
    site.challenge.protocol === 'hashwx'
    && site.challenge.sha256Fallback
    && new URL(request.url).searchParams.get('wasm') === '0'
  ) {
    return { ...site.challenge, protocol: 'sha256-pow', difficulty: 4 };
  }
  return site.challenge;
}

app.use('*', async (c, next) => {
  const path = new URL(c.req.url).pathname;
  const publicMatch = /^\/[^/]+\/(challenge|redeem)$/.exec(path);
  if (!publicMatch) return next();

  const origin = c.req.header('Origin');
  if (!origin) return apiError(403, 'Origin is required');
  try {
    const siteKey = publicSiteKey(path);
    await ensureBootstrapSite(c.env, siteKey, Date.now());
    const site = await siteForOrigin(c.env, origin, siteKey);
    c.set('publicSite', site);
    if (c.req.method === 'OPTIONS') return preflight(origin);
  } catch (error) {
    return errorResponse(error);
  }
  await next();
  c.res = publicCors(c.res, origin);
});

app.post('/:siteKey/challenge', async c => {
  const now = Date.now();
  const site = c.get('publicSite');
  try {
    await enforceRateLimit(c.env, site.siteKey, 'challenge', c.req.raw, now);
    const challenge = await createChallenge(
      site.secret,
      `site:${site.siteKey}`,
      configuredChallenge(site, c.req.raw),
    );
    await logEvent(c.env, {
      siteKey: site.siteKey,
      eventType: 'challenge',
      request: c.req.raw,
      now,
    });
    return json(challenge);
  } catch (error) {
    await logEvent(c.env, {
      siteKey: site.siteKey,
      eventType: 'challenge_fail',
      request: c.req.raw,
      reason: failureReason(error),
      now,
    });
    return errorResponse(error);
  }
});

app.post('/:siteKey/redeem', async c => {
  const now = Date.now();
  const site = c.get('publicSite');
  const siteKey = site.siteKey;
  try {
    await enforceRateLimit(c.env, site.siteKey, 'redeem', c.req.raw, now);
    const body = await readObjectBody(c.req.raw);
    const token = typeof body.token === 'string' ? body.token : '';
    const challengeBody: ValidateChallengeBody = {
      token,
      solutions: normalizeSolutions(body.solutions) as ValidateChallengeBody['solutions'],
      ...(body.instr && typeof body.instr === 'object' && !Array.isArray(body.instr)
        ? { instr: body.instr as NonNullable<ValidateChallengeBody['instr']> }
        : {}),
    };
    const result = await redeemChallenge(site.secret, challengeBody, {
      scope: `site:${site.siteKey}`,
      consumeNonce: async (signature, ttlMs) =>
        consumeNonce(c.env.CAP_DB, signature, ttlMs, Date.now()),
    });
    if (!result.success) {
      await logEvent(c.env, {
        siteKey,
        eventType: 'redeem_fail',
        request: c.req.raw,
        reason: result.reason,
        now,
      });
      return apiError(400, 'Invalid solution', { reason: result.reason });
    }
    if (!result.tokenKey) throw new ConfigurationError('capjs-core did not issue a token key');
    await storeVerificationToken(
      c.env.CAP_DB,
      site.siteKey,
      result.tokenKey,
      result.scope ?? `site:${site.siteKey}`,
      result.expires,
      result.riskFlags,
      Date.now(),
    );
    await logEvent(c.env, {
      siteKey,
      eventType: 'redeem_ok',
      request: c.req.raw,
      now,
    });
    return json({
      success: true,
      token: result.token,
      expires: result.expires,
    });
  } catch (error) {
    await logEvent(c.env, {
      siteKey,
      eventType: 'redeem_fail',
      request: c.req.raw,
      reason: failureReason(error),
      now,
    });
    return errorResponse(error);
  }
});

app.post('/:siteKey/siteverify', async c => {
  const now = Date.now();
  const origin = c.req.header('Origin');
  const pathSiteKey = c.req.param('siteKey');
  const siteKey = pathSiteKey;
  let allowedOrigin: string | undefined;
  const reply = (response: Response) => allowedOrigin ? publicCors(response, allowedOrigin) : response;
  try {
    await ensureBootstrapSite(c.env, siteKey, now);
    const body = await readObjectBody(c.req.raw);
    const bodyKey = body.siteKey ?? body.sitekey ?? body.site_key;
    if (bodyKey !== undefined && bodyKey !== pathSiteKey) {
      throw new InputError('siteKey does not match request path');
    }
    const site = await siteByKey(c.env, siteKey);
    if (!site.enabled) throw new SiteRejected('Site is disabled');
    if (origin !== undefined) {
      if (!site.allowedOrigins.includes(origin)) throw new SiteRejected('Origin is not allowed');
      allowedOrigin = origin;
    }
    await enforceRateLimit(c.env, site.siteKey, 'siteverify', c.req.raw, now);
    const suppliedSecret = body.secret;
    if (
      typeof suppliedSecret !== 'string'
      || !await constantTimeEqual(await sha256Hex(suppliedSecret), site.secretHash)
    ) {
      await logEvent(c.env, {
        siteKey,
        eventType: 'verify_fail',
        request: c.req.raw,
        reason: 'invalid_site_secret',
        now,
      });
      return reply(apiError(403, 'Invalid site secret'));
    }
    const tokenValue = body.response ?? body.token;
    if (typeof tokenValue !== 'string' || !tokenValue) throw new InputError('token is required');
    const token = await consumeVerificationToken(c.env.CAP_DB, site.siteKey, tokenValue);
    const consumed = token !== null && token.expires_at_ms > Date.now();
    const riskFlags: unknown = consumed ? JSON.parse(token.risk_flags_json ?? '[]') : [];
    if (!Array.isArray(riskFlags) || riskFlags.some(flag => typeof flag !== 'string')) {
      throw new ConfigurationError('Stored risk flags are invalid');
    }
    await logEvent(c.env, {
      siteKey,
      eventType: consumed ? 'verify_ok' : 'verify_fail',
      request: c.req.raw,
      reason: consumed ? null : 'Token not found',
      now,
    });
    if (!consumed) return reply(apiError(404, 'Token not found'));
    return reply(json({ success: true, siteKey: site.siteKey, riskFlags }));
  } catch (error) {
    await logEvent(c.env, {
      siteKey,
      eventType: 'verify_fail',
      request: c.req.raw,
      reason: failureReason(error),
      now,
    });
    return reply(errorResponse(error));
  }
});

app.options('/:siteKey/siteverify', async c => {
  const origin = c.req.header('Origin');
  if (!origin) return apiError(403, 'Origin is required');
  try {
    const siteKey = c.req.param('siteKey');
    await ensureBootstrapSite(c.env, siteKey, Date.now());
    await siteForOrigin(c.env, origin, siteKey);
    return preflight(origin);
  } catch (error) {
    return errorResponse(error);
  }
});

app.get('/passport-frame', async c => {
  const parent = c.req.query('parent') ?? '';
  let siteKey: string;
  try {
    if (normalizeOrigin(parent) !== parent || parent === new URL(c.req.url).origin
      || !/^https?:\/\/[a-z0-9.:[\]-]+$/i.test(parent)) throw new InputError('Invalid parent origin');
    siteKey = assertSiteKey(c.req.query('site'));
  } catch { return apiError(400, 'Invalid Passport frame parameters'); }
  await ensureBootstrapSite(c.env, siteKey, Date.now());
  await siteForOrigin(c.env, parent, siteKey);
  return passportFrame(parent);
});

app.get('/assets/:asset', c => {
  const path = new URL(c.req.url).pathname;
  const response = passportFrameAsset(path) ?? assetResponse(path);
  return response ?? apiError(404, 'Asset not found');
});

app.get('/health/live', _c => json({
  status: 'ok',
  service: 'lwcc-cap',
  version: '0.1.0',
}));

async function healthReady(c: Context<WorkerContext>): Promise<Response> {
  try {
    const rows = await c.env.CAP_DB.prepare(`SELECT name
      FROM sqlite_master
      WHERE type = 'table' AND name IN (${CAP_TABLES.map(() => '?').join(', ')})`)
      .bind(...CAP_TABLES)
      .all<{ name: string }>();
    const present = new Set(rows.results.map(row => row.name));
    const missing = CAP_TABLES.filter(table => !present.has(table));
    const adminConfigured = Boolean(c.env.CAP_ADMIN_TOKEN && c.env.CAP_ADMIN_TOKEN.length >= 16);
    const bootstrapSecret = c.env.CAP_BOOTSTRAP_SECRET;
    const bootstrapConfigured = Boolean(bootstrapSecret && bootstrapSecret.length >= 16);
    const ready = missing.length === 0;
    return json({
      status: ready ? 'ready' : 'not_ready',
      service: 'lwcc-cap',
      dependencies: {
        database: 'ready',
        schema: ready ? 'ready' : 'missing',
        missingTables: missing,
        adminCredentials: adminConfigured ? 'configured' : 'missing',
        bootstrapCredentials: bootstrapConfigured ? 'configured' : 'not_provisioned_by_env',
      },
    }, ready ? 200 : 503);
  } catch {
    return json({
      status: 'not_ready',
      service: 'lwcc-cap',
      dependencies: {
        database: 'unavailable',
        schema: 'unknown',
      },
    }, 503);
  }
}

app.get('/health/ready', healthReady);
app.get('/health', healthReady);

mountAdminRoutes(app);

app.notFound(_c => apiError(404, 'Not found'));
app.onError((error) => {
  if (error instanceof SiteNotFound) return apiError(404, error.message);
  return errorResponse(error);
});

export default app;
