import type { Hono } from 'hono';
import {
  createSite,
  deleteSite,
  normalizeDifficulty,
  normalizeProtocol,
  rotateSiteSecret,
  updateSite,
} from './db.ts';
import { hasAdminBearer, InputError, parseOriginList } from './security.ts';
import { booleanField, json, readObjectBody } from './http.ts';
import type { Env, PublicSite } from './types.ts';

type AdminApp = Hono<{ Bindings: Env; Variables: { publicSite: PublicSite } }>;

interface SiteRow {
  site_key: string;
  name: string;
  allowed_origins_json: string;
  protocol: string;
  hashwx_difficulty: number;
  sha256_fallback: number;
  instrumentation: number;
  block_automated_browsers: number;
  enabled: number;
  created_at: string;
  updated_at: string;
}

interface EventRow {
  id: string;
  site_key: string | null;
  event_type: string;
  reason: string | null;
  ip_prefix: string | null;
  created_at_ms: number;
}

function serializeSite(row: SiteRow): Record<string, unknown> {
  let allowedOrigins: string[] = [];
  try {
    allowedOrigins = parseOriginList(JSON.parse(row.allowed_origins_json) as unknown);
  } catch {
    allowedOrigins = [];
  }
  return {
    siteKey: row.site_key,
    name: row.name,
    allowedOrigins,
    protocol: row.protocol,
    difficulty: row.hashwx_difficulty,
    sha256Fallback: row.sha256_fallback === 1,
    instrumentation: row.instrumentation === 1,
    blockAutomatedBrowsers: row.block_automated_browsers === 1,
    enabled: row.enabled === 1,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function serializePublicSite(site: PublicSite): Record<string, unknown> {
  return {
    siteKey: site.siteKey,
    name: site.name,
    allowedOrigins: site.allowedOrigins,
    protocol: site.challenge.protocol,
    difficulty: site.challenge.difficulty,
    sha256Fallback: site.challenge.sha256Fallback,
    instrumentation: site.challenge.instrumentation,
    blockAutomatedBrowsers: site.challenge.blockAutomatedBrowsers,
    enabled: site.enabled,
  };
}

function boundedInteger(value: string | undefined, fallback: number, minimum: number, maximum: number): number {
  const parsed = Number.parseInt(value ?? '', 10);
  if (!Number.isFinite(parsed)) return fallback;
  return Math.max(minimum, Math.min(maximum, parsed));
}

function siteName(value: unknown): string {
  if (typeof value !== 'string' || !value.trim() || value.trim().length > 120) {
    throw new InputError('name must contain 1 to 120 characters');
  }
  return value.trim();
}

interface EventCount { event_type: string; day: number; week: number }

function summarize(rows: EventCount[], period: 'day' | 'week') {
  const counts = new Map(rows.map(row => [row.event_type, row[period]]));
  const count = (type: string) => counts.get(type) ?? 0;
  const result = (prefix: string) => {
    const ok = count(`${prefix}_ok`);
    const fail = count(`${prefix}_fail`);
    return { ok, fail, passRate: ok + fail === 0 ? null : ok / (ok + fail) };
  };
  return {
    events: rows.reduce((sum, row) => sum + row[period], 0),
    challenge: { issued: count('challenge'), rejected: count('challenge_fail') },
    redeem: result('redeem'),
    verify: result('verify'),
  };
}

export function mountAdminRoutes(app: AdminApp): void {
  app.use('/api/v1/admin/*', async (c, next) => {
    if (!await hasAdminBearer(c.req.raw, c.env.CAP_ADMIN_TOKEN)) {
      return json(
        { success: false, error: 'Unauthorized' },
        401,
        { 'WWW-Authenticate': 'Bearer realm="lwcc-cap-admin"' },
      );
    }
    await next();
  });

  app.get('/api/v1/admin/overview', async c => {
    const now = Date.now();
    const dayAgo = now - 24 * 60 * 60 * 1000;
    const weekAgo = now - 7 * 24 * 60 * 60 * 1000;
    const [sites, stats, rates] = await Promise.all([
      c.env.CAP_DB.prepare(`SELECT
          COUNT(*) AS total,
          COALESCE(SUM(CASE WHEN enabled = 1 THEN 1 ELSE 0 END), 0) AS enabled,
          COALESCE(SUM(CASE WHEN enabled = 0 THEN 1 ELSE 0 END), 0) AS disabled
        FROM cap_site_keys`)
        .first<{ total: number; enabled: number; disabled: number }>(),
      c.env.CAP_DB.prepare(`SELECT event_type, SUM(created_at_ms >= ?) AS day, COUNT(*) AS week
        FROM cap_events WHERE created_at_ms >= ? GROUP BY event_type`)
        .bind(dayAgo, weekAgo).all<EventCount>(),
      c.env.CAP_DB.prepare(`SELECT
          COUNT(*) AS active_buckets,
          COALESCE(SUM(count), 0) AS requests
        FROM cap_rate_limits
        WHERE reset_at_ms > ?`)
        .bind(now)
        .first<{ active_buckets: number; requests: number }>(),
    ]);

    return json({
      siteCounts: {
        total: sites?.total ?? 0,
        enabled: sites?.enabled ?? 0,
        disabled: sites?.disabled ?? 0,
      },
      stats: {
        last24h: summarize(stats.results, 'day'),
        last7d: summarize(stats.results, 'week'),
      },
      rates: {
        activeBuckets: rates?.active_buckets ?? 0,
        requests: rates?.requests ?? 0,
      },
      generatedAt: now,
    });
  });

  app.get('/api/v1/admin/keys', async c => {
    const rows = await c.env.CAP_DB.prepare(`SELECT site_key, name, allowed_origins_json,
        protocol, hashwx_difficulty, sha256_fallback, instrumentation,
        block_automated_browsers, enabled, created_at, updated_at
      FROM cap_site_keys
      ORDER BY name`)
      .all<SiteRow>();
    return json({ keys: rows.results.map(serializeSite) });
  });

  app.post('/api/v1/admin/keys', async c => {
    const body = await readObjectBody(c.req.raw);
    const name = siteName(body.name);
    const allowedOrigins = parseOriginList(body.allowedOrigins ?? body.allowed_origins);
    const enabled = body.enabled === undefined ? true : booleanField(body.enabled, 'enabled');
    const protocol = normalizeProtocol(body.protocol);
    const difficulty = normalizeDifficulty(protocol, body.hashwxDifficulty ?? body.difficulty);
    const sha256Fallback = body.sha256Fallback === undefined
      ? true
      : booleanField(body.sha256Fallback, 'sha256Fallback');
    const instrumentation = body.instrumentation === undefined
      ? true
      : booleanField(body.instrumentation, 'instrumentation');
    const blockAutomatedBrowsers = body.blockAutomatedBrowsers === undefined
      ? false
      : booleanField(body.blockAutomatedBrowsers, 'blockAutomatedBrowsers');
    const created = await createSite(c.env, {
      name,
      allowedOrigins,
      enabled,
      protocol,
      difficulty,
      sha256Fallback,
      instrumentation,
      blockAutomatedBrowsers,
    }, Date.now());
    return json({ key: serializePublicSite(created.site), secret: created.secret }, 201);
  });

  app.patch('/api/v1/admin/keys/:siteKey', async c => {
    const body = await readObjectBody(c.req.raw);
    const name = body.name === undefined ? undefined : siteName(body.name);
    const allowedOrigins = body.allowedOrigins === undefined && body.allowed_origins === undefined
      ? undefined
      : parseOriginList(body.allowedOrigins ?? body.allowed_origins);
    const enabled = body.enabled === undefined ? undefined : booleanField(body.enabled, 'enabled');
    const protocol = body.protocol === undefined ? undefined : normalizeProtocol(body.protocol);
    const rawDifficulty = body.hashwxDifficulty ?? body.difficulty;
    const difficulty = rawDifficulty === undefined
      ? undefined
      : normalizeDifficulty(protocol ?? 'hashwx', rawDifficulty);
    const sha256Fallback = body.sha256Fallback === undefined
      ? undefined
      : booleanField(body.sha256Fallback, 'sha256Fallback');
    const instrumentation = body.instrumentation === undefined
      ? undefined
      : booleanField(body.instrumentation, 'instrumentation');
    const blockAutomatedBrowsers = body.blockAutomatedBrowsers === undefined
      ? undefined
      : booleanField(body.blockAutomatedBrowsers, 'blockAutomatedBrowsers');
    if (
      name === undefined
      && allowedOrigins === undefined
      && enabled === undefined
      && protocol === undefined
      && difficulty === undefined
      && sha256Fallback === undefined
      && instrumentation === undefined
      && blockAutomatedBrowsers === undefined
    ) {
      throw new InputError('PATCH requires a mutable site field');
    }
    const site = await updateSite(c.env, c.req.param('siteKey'), {
      name,
      allowedOrigins,
      enabled,
      protocol,
      difficulty,
      sha256Fallback,
      instrumentation,
      blockAutomatedBrowsers,
    }, Date.now());
    return json({ key: serializePublicSite(site) });
  });

  app.delete('/api/v1/admin/keys/:siteKey', async c => {
    const siteKey = c.req.param('siteKey');
    await deleteSite(c.env, siteKey);
    return json({ success: true, siteKey });
  });

  app.post('/api/v1/admin/keys/:siteKey/rotate-secret', async c => {
    const siteKey = c.req.param('siteKey');
    const secret = await rotateSiteSecret(c.env, siteKey, Date.now());
    return json({ success: true, siteKey, secret });
  });

  app.get('/api/v1/admin/events', async c => {
    const siteKey = c.req.query('siteKey');
    const eventType = c.req.query('eventType');
    const limit = boundedInteger(c.req.query('limit'), 50, 1, 200);
    const cursorValue = c.req.query('cursor');
    const offset = cursorValue === undefined
      ? boundedInteger(c.req.query('offset'), 0, 0, 1_000_000)
      : 0;
    const cursor = cursorValue ? cursorValue.slice(0, 128) : null;

    const conditions: string[] = [];
    const bindings: unknown[] = [];
    if (siteKey) {
      conditions.push('site_key = ?');
      bindings.push(siteKey.slice(0, 64));
    }
    if (eventType) {
      conditions.push('event_type = ?');
      bindings.push(eventType.slice(0, 64));
    }
    if (cursor !== null) {
      conditions.push('id < ?');
      bindings.push(cursor);
    }
    const where = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
    bindings.push(limit + 1, offset);
    const rows = await c.env.CAP_DB.prepare(`SELECT id, site_key, event_type, reason,
        ip_prefix, created_at_ms
      FROM cap_events
      ${where}
      ORDER BY id DESC
      LIMIT ? OFFSET ?`)
      .bind(...bindings)
      .all<EventRow>();
    const hasMore = rows.results.length > limit;
    const selected = rows.results.slice(0, limit);
    return json({
      events: selected.map(row => ({
        id: row.id,
        siteKey: row.site_key,
        eventType: row.event_type,
        reason: row.reason,
        ipPrefix: row.ip_prefix,
        createdAt: row.created_at_ms,
      })),
      nextCursor: hasMore && selected.length > 0 ? selected[selected.length - 1]?.id ?? null : null,
      hasMore,
    });
  });
}
