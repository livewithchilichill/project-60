// Appearance preference face: GET/PUT /api/auth/appearance.
// DB table user_appearance_preference is owned by edge-infra (migration 0032);
// this module only reads/writes. Session gate mirrors /api/account; write Origin
// gate mirrors PATCH /api/account/profile (first-party whitelist + SameSite cookie).
import type { Hono } from 'hono';
import { ApiFailure, errorResponse, fail } from '@lwcc/edge-core/errors';
import { communityBrowserOrigins, requireOrigin } from './authz.ts';
import type { AppDependencies } from './ports.ts';

export const APPEARANCE_MODES = ['auto', 'day', 'night'] as const;
export const APPEARANCE_LIGHT_PALETTES = ['bad-aqua', 'bon-voyage'] as const;

export type AppearanceMode = (typeof APPEARANCE_MODES)[number];
export type AppearanceLightPalette = (typeof APPEARANCE_LIGHT_PALETTES)[number];

export interface AppearancePreference {
  mode: AppearanceMode;
  lightPalette: AppearanceLightPalette;
}

export const DEFAULT_APPEARANCE: AppearancePreference = Object.freeze({
  mode: 'auto',
  lightPalette: 'bad-aqua',
});

interface AppearanceRow {
  mode: string;
  light_palette: string;
}

function isMode(value: unknown): value is AppearanceMode {
  return typeof value === 'string' && (APPEARANCE_MODES as readonly string[]).includes(value);
}

function isLightPalette(value: unknown): value is AppearanceLightPalette {
  return typeof value === 'string' && (APPEARANCE_LIGHT_PALETTES as readonly string[]).includes(value);
}

function fromRow(row: AppearanceRow | null): AppearancePreference {
  if (!row) return { ...DEFAULT_APPEARANCE };
  return {
    mode: isMode(row.mode) ? row.mode : DEFAULT_APPEARANCE.mode,
    lightPalette: isLightPalette(row.light_palette) ? row.light_palette : DEFAULT_APPEARANCE.lightPalette,
  };
}

function parseBody(body: unknown): AppearancePreference {
  if (!body || typeof body !== 'object' || Array.isArray(body)) fail('validation_failed');
  const record = body as Record<string, unknown>;
  const keys = Object.keys(record);
  if (keys.length !== 2 || !keys.includes('mode') || !keys.includes('lightPalette')) fail('validation_failed');
  if (!isMode(record.mode) || !isLightPalette(record.lightPalette)) fail('validation_failed');
  return { mode: record.mode, lightPalette: record.lightPalette };
}

export function mountIdentityAppearance<E extends { Variables: { requestId: string } }>(app: Hono<E>, deps: AppDependencies): void {
  const runtime = deps.identityRuntime;
  if (!runtime) return;
  const { db } = runtime.internal;
  const now = deps.now ?? Date.now;
  const failResponse = (c: { get: (key: 'requestId') => string }, error: unknown) =>
    errorResponse(error instanceof ApiFailure ? error : new ApiFailure('service_unavailable'), c.get('requestId'));

  const accountWriteOrigins = [...new Set([
    deps.passportOrigin,
    deps.adminOrigin,
    ...(communityBrowserOrigins(deps) ?? []),
  ].filter((origin): origin is string => Boolean(origin)))];

  async function readPreference(userId: string): Promise<AppearancePreference> {
    const row = await db.prepare(
      'SELECT mode, light_palette FROM user_appearance_preference WHERE user_id = ?',
    ).bind(userId).first<AppearanceRow>();
    return fromRow(row);
  }

  async function upsertPreference(userId: string, preference: AppearancePreference): Promise<AppearancePreference> {
    const updatedAt = now();
    await db.prepare(
      `INSERT INTO user_appearance_preference (user_id, mode, light_palette, updated_at_ms)
       VALUES (?, ?, ?, ?)
       ON CONFLICT(user_id) DO UPDATE SET
         mode = excluded.mode,
         light_palette = excluded.light_palette,
         updated_at_ms = excluded.updated_at_ms`,
    ).bind(userId, preference.mode, preference.lightPalette, updatedAt).run();
    return preference;
  }

  app.get('/api/auth/appearance', async (c) => {
    try {
      const result = await runtime.resolve(c.req.raw.headers.get('Cookie'));
      if (result.session === null) fail('unauthenticated');
      return c.json(await readPreference(result.resolution.userId));
    } catch (error) { return failResponse(c, error); }
  });

  app.put('/api/auth/appearance', async (c) => {
    try {
      const result = await runtime.resolve(c.req.raw.headers.get('Cookie'));
      if (result.session === null) fail('unauthenticated');
      requireOrigin(accountWriteOrigins.length ? accountWriteOrigins : undefined, c.req.header('Origin') ?? null);
      const preference = parseBody(await c.req.json().catch(() => null));
      return c.json(await upsertPreference(result.resolution.userId, preference));
    } catch (error) { return failResponse(c, error); }
  });
}
