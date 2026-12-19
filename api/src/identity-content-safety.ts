import type { ContentSafetyPort } from '@lwcc/edge-core/core-ports';
import { requireContentSafetyAllowed } from '@lwcc/edge-core/content-safety';
import { errorResponse } from '@lwcc/edge-core/errors';

// Better Auth endpoints can short-circuit with the gateway's error envelope.
// Account writes have no manual review queue in this wave.
export async function profileSafetyRejection(
  safety: ContentSafetyPort | undefined, targetKind: string, targetId: string, text: string,
): Promise<Response | undefined> {
  try {
    requireContentSafetyAllowed(await safety?.screenText({ scene: 'profile', targetKind, targetId, text }));
  } catch (error) {
    const response = errorResponse(error, crypto.randomUUID());
    response.headers.set('Cache-Control', 'no-store');
    return response;
  }
}
