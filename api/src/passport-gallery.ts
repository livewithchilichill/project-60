import type { Hono } from 'hono';
import { COMMUNITY_CONTRACT_VERSION } from '@lwcc/contracts/v2';
import type { MediaMimeType } from '@lwcc/contracts/media-v2';
import { fail } from '@lwcc/edge-core/errors';
import { readJson } from '@lwcc/edge-core/validation';
import { authorizePassportSettings } from './authz.ts';
import type { AppDependencies } from './ports.ts';

const ADMIN_PATH = '/api/admin/passport/gallery';
const IMAGE_PREFIX = '/passport-gallery/';
const ID = /^[A-Za-z0-9_-]{1,128}$/;
const IMAGE_LIMIT = 5 * 1024 * 1024;
const FORM_LIMIT = IMAGE_LIMIT + 64 * 1024;
const MIME_TYPES: readonly MediaMimeType[] = ['image/png', 'image/jpeg', 'image/webp', 'image/avif'];

interface GalleryRow {
  id: string;
  mime_type: MediaMimeType;
  sha256: string;
  width: number | null;
  height: number | null;
  caption: string;
  attribution: string;
  license: string;
  enabled: number;
  sort_order: number;
  created_at: string;
  updated_at: string;
}

export interface PassportGalleryItem {
  id: string;
  imageUrl: string;
  width: number | null;
  height: number | null;
  caption: string;
  attribution: string;
  license: string;
}

type PublicGalleryRow = Pick<GalleryRow, 'id' | 'sha256' | 'width' | 'height' | 'caption' | 'attribution' | 'license'>;

function publicItem(row: PublicGalleryRow): PassportGalleryItem {
  return {
    id: row.id,
    imageUrl: `${IMAGE_PREFIX}${encodeURIComponent(row.id)}?v=${row.sha256.slice(0, 12)}`,
    width: row.width, height: row.height, caption: row.caption, attribution: row.attribution, license: row.license,
  };
}

function adminItem(row: GalleryRow) {
  return {
    ...publicItem(row), mimeType: row.mime_type, sha256: row.sha256, enabled: row.enabled === 1,
    sortOrder: row.sort_order, createdAt: row.created_at, updatedAt: row.updated_at,
  };
}

export async function pickRandomGalleryItem(db: D1Database): Promise<PassportGalleryItem | null> {
  const row = await db.prepare(`SELECT id, sha256, width, height, caption, attribution, license FROM passport_gallery_items
    WHERE enabled = 1 ORDER BY random() LIMIT 1`).first<PublicGalleryRow>();
  return row ? publicItem(row) : null;
}

export async function servePassportGalleryImage(deps: AppDependencies, url: URL): Promise<Response | null> {
  const id = url.pathname.slice(IMAGE_PREFIX.length);
  if (!ID.test(id) || !deps.db || !deps.mediaStorage) return null;
  const row = await deps.db.prepare('SELECT mime_type, sha256 FROM passport_gallery_items WHERE id = ?')
    .bind(id).first<Pick<GalleryRow, 'mime_type' | 'sha256'>>();
  if (!row || !MIME_TYPES.includes(row.mime_type)) return null;
  const image = await deps.mediaStorage.getObject(`passport-gallery/${id}`);
  if (!image) return null;
  const versions = url.searchParams.getAll('v');
  const immutable = versions.length === 1 && versions[0] === row.sha256.slice(0, 12);
  return new Response(image.body, { headers: {
    'Content-Type': row.mime_type,
    'Cache-Control': immutable ? 'public, max-age=31536000, immutable' : 'public, max-age=60, must-revalidate',
    'X-Content-Type-Options': 'nosniff',
    'Content-Security-Policy': "default-src 'none'; sandbox",
    'Cross-Origin-Resource-Policy': 'cross-origin',
  } });
}

interface GalleryPatch { caption?: string; attribution?: string; license?: string; enabled?: boolean; sortOrder?: number }

function galleryPatch(input: unknown): GalleryPatch {
  if (!input || typeof input !== 'object' || Array.isArray(input)) fail('validation_failed');
  const patch: GalleryPatch = {};
  for (const [key, value] of Object.entries(input)) {
    if ((key === 'caption' || key === 'attribution' || key === 'license') && typeof value === 'string') {
      const trimmed = value.trim();
      if ([...trimmed].length > (key === 'caption' ? 240 : 200)) fail('validation_failed');
      patch[key] = trimmed;
    } else if (key === 'enabled' && typeof value === 'boolean') {
      patch.enabled = value;
    } else if (key === 'sortOrder' && typeof value === 'number' && Number.isSafeInteger(value)) {
      patch.sortOrder = value;
    } else {
      fail('validation_failed');
    }
  }
  return patch;
}

function imageMime(raw: string): MediaMimeType {
  const mime = raw.split(';')[0].trim().toLowerCase();
  const allowed = MIME_TYPES.find((type) => type === mime);
  if (!allowed) fail('validation_failed', '请选择 PNG、JPG、WebP 或 AVIF 图片。');
  return allowed;
}

async function readBytes(request: Request, max: number): Promise<Uint8Array<ArrayBuffer>> {
  const length = request.headers.get('Content-Length');
  if (length !== null && (!/^\d+$/.test(length) || Number(length) > max)) fail('validation_failed');
  if (!request.body) fail('validation_failed');
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > max) {
        await reader.cancel().catch(() => undefined);
        fail('validation_failed');
      }
      chunks.push(value);
    }
  } finally { reader.releaseLock(); }
  if (!size) fail('validation_failed');
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes;
}

async function readUpload(request: Request) {
  const contentType = request.headers.get('Content-Type') ?? '';
  if (!/^multipart\/form-data\s*(?:;|$)/i.test(contentType)) {
    const mime = imageMime(contentType);
    return { mime, bytes: await readBytes(request, IMAGE_LIMIT), patch: {} as GalleryPatch };
  }
  const envelope = await readBytes(request, FORM_LIMIT);
  const form = await new Response(envelope, { headers: { 'Content-Type': contentType } }).formData()
    .catch(() => fail('validation_failed'));
  const file = form.get('file');
  if (!(file instanceof File) || form.getAll('file').length !== 1 || !file.size || file.size > IMAGE_LIMIT) fail('validation_failed');
  const values: Record<string, unknown> = Object.create(null);
  for (const [key, value] of form) {
    if (key === 'file') continue;
    if (typeof value !== 'string' || Object.hasOwn(values, key)) fail('validation_failed');
    if (key === 'enabled' && (value === 'true' || value === 'false')) values[key] = value === 'true';
    else if (key === 'sortOrder' && /^-?\d+$/.test(value)) values[key] = Number(value);
    else values[key] = value;
  }
  return { mime: imageMime(file.type), bytes: new Uint8Array(await file.arrayBuffer()), patch: galleryPatch(values) };
}

function audit(db: D1Database, actorId: string, id: string, operation: 'upload' | 'update' | 'delete', at: number) {
  // Runs after the mutation in the same D1 batch, including when two writes race.
  return db.prepare(`INSERT INTO identity_admin_audit
    (audit_id, actor_id, actor_role, action, target_kind, target_id, reason, metadata_json, created_at)
    SELECT ?, ?, 'admin', 'identity:system:update', 'identity_system', ?, ?, ?, ? WHERE changes() = 1`)
    .bind(crypto.randomUUID(), actorId, id, `Passport gallery ${operation}`, JSON.stringify({ resource: 'passport_gallery', operation }), at);
}

const ADMIN_HEADERS = { 'Cache-Control': 'no-store', 'X-LWCC-Contract-Version': COMMUNITY_CONTRACT_VERSION };

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function mountAdminPassportGalleryRoutes(app: Hono<any>, deps: AppDependencies): void {
  app.get(ADMIN_PATH, async (c) => {
    const { db } = await authorizePassportSettings(deps, c.req.raw, false);
    const rows = await db.prepare('SELECT * FROM passport_gallery_items ORDER BY sort_order ASC, created_at DESC, id ASC').all<GalleryRow>();
    return c.json({ items: rows.results.map(adminItem) }, 200, ADMIN_HEADERS);
  });

  app.post(ADMIN_PATH, async (c) => {
    const { db, actorId } = await authorizePassportSettings(deps, c.req.raw, true);
    const { imageSanitizer, mediaStorage } = deps;
    if (!imageSanitizer || !mediaStorage) fail('service_unavailable');
    const { mime, bytes, patch } = await readUpload(c.req.raw);
    const image = await imageSanitizer.sanitize(bytes, mime);
    const id = crypto.randomUUID();
    const key = `passport-gallery/${id}`;
    const at = Date.now();
    const timestamp = new Date(at).toISOString();
    const row: GalleryRow = {
      id, mime_type: image.mimeType, sha256: image.sha256Hex, width: image.width, height: image.height,
      caption: patch.caption ?? '', attribution: patch.attribution ?? '', license: patch.license ?? '',
      enabled: patch.enabled === false ? 0 : 1, sort_order: patch.sortOrder ?? 0,
      created_at: timestamp, updated_at: timestamp,
    };
    await mediaStorage.putObject(key, image.bytes, image.mimeType);
    try {
      await db.batch([
        db.prepare(`INSERT INTO passport_gallery_items
          (id, image_key, mime_type, sha256, width, height, caption, attribution, license, enabled, sort_order, created_at, updated_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
          .bind(id, key, row.mime_type, row.sha256, row.width, row.height, row.caption, row.attribution, row.license,
            row.enabled, row.sort_order, timestamp, timestamp),
        audit(db, actorId, id, 'upload', at),
      ]);
    } catch (error) {
      await mediaStorage.deleteObject(key).catch((cleanupError) => console.error('Passport gallery upload cleanup failed', id, cleanupError));
      throw error;
    }
    return c.json(adminItem(row), 201, ADMIN_HEADERS);
  });

  app.patch(`${ADMIN_PATH}/:id`, async (c) => {
    const { db, actorId } = await authorizePassportSettings(deps, c.req.raw, true);
    const id = c.req.param('id');
    if (!ID.test(id)) fail('not_found');
    const patch = galleryPatch(await readJson(c.req.raw));
    if (Object.keys(patch).length === 0) fail('validation_failed');
    const { caption, attribution, license, enabled, sortOrder } = patch;
    const at = Date.now();
    const [update] = await db.batch<GalleryRow>([
      db.prepare(`UPDATE passport_gallery_items SET caption = COALESCE(?, caption), attribution = COALESCE(?, attribution),
        license = COALESCE(?, license), enabled = COALESCE(?, enabled),
        sort_order = COALESCE(?, sort_order), updated_at = ? WHERE id = ? RETURNING *`)
        .bind(caption ?? null, attribution ?? null, license ?? null, enabled === undefined ? null : Number(enabled),
          sortOrder ?? null, new Date(at).toISOString(), id),
      audit(db, actorId, id, 'update', at),
    ]);
    if (!update.results[0]) fail('not_found');
    return c.json(adminItem(update.results[0]), 200, ADMIN_HEADERS);
  });

  app.delete(`${ADMIN_PATH}/:id`, async (c) => {
    const { db, actorId } = await authorizePassportSettings(deps, c.req.raw, true);
    const id = c.req.param('id');
    if (!ID.test(id)) fail('not_found');
    if (!deps.mediaStorage) fail('service_unavailable');
    const [deleted] = await db.batch([
      db.prepare('DELETE FROM passport_gallery_items WHERE id = ?').bind(id),
      audit(db, actorId, id, 'delete', Date.now()),
    ]);
    // Unpublish first. Repeating DELETE also retries a failed R2 cleanup.
    await deps.mediaStorage.deleteObject(`passport-gallery/${id}`);
    if (deleted.meta.changes !== 1) fail('not_found');
    return c.body(null, 204, ADMIN_HEADERS);
  });
}
