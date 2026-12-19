// P2（规划 v3 / 补件 R1/R2）：Passport 独立 C 端头像面。全落 /api/account/*
// （host-router 已转发，零路由改）；不走 media frozen_public 硬门（identity 域新面）。
// 消毒复用 createImageSanitizer（EXIF strip＋sniff），存储复用 MediaStoragePort
// （avatars/ 前缀）；user.image 单 writer 经引擎 updateUser（updateImage 端口）。
// 写面会话门与 compat PATCH /api/account/profile 同形（SameSite=Lax cookie＋
// 跨源预检无 CORS 头即拒）；公共读按 ?v= 哈希给 immutable／must-revalidate。
import type { Hono } from 'hono';
import type { MediaMimeType } from '@lwcc/contracts/media-v2';
import { ApiFailure, errorResponse, fail } from '@lwcc/edge-core/errors';
import { requireContentSafetyAllowed } from '@lwcc/edge-core/content-safety';
import { communityBrowserOrigins, requireOrigin } from './authz.ts';
import { gateAccountOperation, emailGateFailureResponse } from './identity-email.ts';
import type { AppDependencies } from './ports.ts';

const AVATAR_MAX_BYTES = 2_000_000;
const AVATAR_MIMES: readonly string[] = ['image/jpeg', 'image/png', 'image/webp', 'image/avif'];

async function readLimitedAvatarBytes(request: Request): Promise<Uint8Array> {
  if (!request.body) fail('validation_failed');
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const part = await reader.read();
      if (part.done) break;
      total += part.value.byteLength;
      if (total > AVATAR_MAX_BYTES) {
        void reader.cancel();
        fail('validation_failed');
      }
      chunks.push(part.value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  return bytes;
}

export function mountIdentityAccount<E extends { Variables: { requestId: string } }>(app: Hono<E>, deps: AppDependencies): void {
  const runtime = deps.identityRuntime;
  if (!runtime) return;
  const { db } = runtime.internal;
  const failResponse = (c: { get: (key: 'requestId') => string; json: (body: unknown, status?: number) => Response }, error: unknown) => {
    const gate = emailGateFailureResponse(c, error);
    if (gate) return gate;
    return errorResponse(error instanceof ApiFailure ? error : new ApiFailure('service_unavailable'), c.get('requestId'));
  };
  const storage = () => {
    if (!deps.mediaStorage) fail('service_unavailable');
    return deps.mediaStorage;
  };
  const sessionUserId = async (cookie: string | null): Promise<string> => {
    const result = await runtime.resolve(cookie);
    if (result.session === null) fail('unauthenticated');
    return result.resolution.userId;
  };
  const sessionResolution = async (cookie: string | null) => {
    const result = await runtime.resolve(cookie);
    if (result.session === null) fail('unauthenticated');
    return result.resolution;
  };
  // EMAIL_VERIFICATION_FREEZE §4.3: avatar writes ride the profile.avatar policy
  // gate; consumption commits before the storage/engine write (fail-closed).
  const accountWriteOrigins = [...new Set([
    deps.passportOrigin,
    deps.adminOrigin,
    ...(communityBrowserOrigins(deps) ?? []),
  ].filter((origin): origin is string => Boolean(origin)))];
  const avatarGate = async (c: { req: { raw: Request; header: (name: string) => string | undefined } }) => {
    const resolution = await sessionResolution(c.req.header('Cookie') ?? null);
    requireOrigin(accountWriteOrigins.length ? accountWriteOrigins : undefined, c.req.header('Origin') ?? null);
    const consumptions = await gateAccountOperation(db, runtime.internal.secret, resolution, 'profile.avatar', c.req.raw, (deps.now ?? Date.now)());
    if (consumptions.length) await db.batch(consumptions);
    return resolution.userId;
  };
  const imageRow = async (userId: string) =>
    db.prepare('SELECT image FROM user WHERE id = ?').bind(userId).first<{ image: string | null }>();

  async function serveAvatar(c: { req: { url: string; param: (k: string) => string }; get: (key: 'requestId') => string }, userId: string) {
    const row = await imageRow(userId);
    if (!row?.image) fail('not_found');
    const expected = row.image.split('?v=')[1] ?? null;
    const v = new URL(c.req.url).searchParams.get('v');
    const object = await storage().getObject(`avatars/${userId}`);
    if (!object) fail('not_found');
    const immutable = v !== null && expected !== null && v === expected;
    return new Response(object.body, {
      status: 200,
      headers: {
        'Content-Type': object.contentType,
        'Cache-Control': immutable ? 'public, max-age=31536000, immutable' : 'public, max-age=60, must-revalidate',
        'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy': "default-src 'none'; sandbox",
      },
    });
  }

  app.get('/api/account/avatar', async (c) => {
    try {
      const userId = await sessionUserId(c.req.header('Cookie') ?? null);
      return await serveAvatar(c, userId);
    } catch (error) { return failResponse(c, error); }
  });

  app.post('/api/account/avatar', async (c) => {
    try {
      const userId = await avatarGate(c);
      const declared = (c.req.header('Content-Type') ?? '').split(';')[0].trim();
      if (!AVATAR_MIMES.includes(declared)) fail('validation_failed');
      // P2 remediation (review P3-2a): mirror the media upload body-limit idiom —
      // declared Content-Length early reject plus a streaming cap, so a logged-in
      // caller cannot force a large allocation before the limit is checked.
      const contentLength = c.req.header('Content-Length');
      if (contentLength != null) {
        if (!/^[0-9]+$/.test(contentLength)) fail('validation_failed');
        if (Number(contentLength) > AVATAR_MAX_BYTES) fail('validation_failed');
      }
      const bytes = await readLimitedAvatarBytes(c.req.raw);
      if (bytes.byteLength === 0) fail('validation_failed');
      if (!deps.imageSanitizer) fail('service_unavailable');
      const sanitized = await deps.imageSanitizer.sanitize(bytes, declared as MediaMimeType);
      requireContentSafetyAllowed(await deps.contentSafety?.screenMedia({
        scene: 'avatar', targetKind: 'user', targetId: userId, bytes: sanitized.bytes,
      }));
      await storage().putObject(`avatars/${userId}`, sanitized.bytes, sanitized.mimeType);
      // Review #3: absolute passport-origin URL so apex/dashboard consumers resolve
      // the avatar cross-host (dashboard face does not serve /api/account/*).
      const image = `${deps.passportOrigin ?? ''}/api/account/avatar/${userId}?v=${sanitized.sha256Hex.slice(0, 12)}`;
      await runtime.authentication.updateImage(c.req.raw, image);
      return c.json({ image });
    } catch (error) { return failResponse(c, error); }
  });

  app.delete('/api/account/avatar', async (c) => {
    try {
      const userId = await avatarGate(c);
      await storage().deleteObject(`avatars/${userId}`);
      await runtime.authentication.updateImage(c.req.raw, null);
      return c.json({ image: null });
    } catch (error) { return failResponse(c, error); }
  });

  app.get('/api/account/avatar/:userId', async (c) => {
    try {
      return await serveAvatar(c, c.req.param('userId'));
    } catch (error) { return failResponse(c, error); }
  });
}
