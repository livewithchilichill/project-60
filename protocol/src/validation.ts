import { COMMUNITY_IDENTIFIER_PATTERN } from '@lwcc/contracts';
import { fail } from './errors.ts';

export const INPUT_LIMITS = Object.freeze({
  jsonBytes: 65_536,
});

export function isIdentifier(value: unknown): value is string {
  return typeof value === 'string' && COMMUNITY_IDENTIFIER_PATTERN.test(value);
}

export function identifier(value: unknown): string {
  if (!isIdentifier(value)) fail('validation_failed');
  return value;
}

export function revision(value: unknown): number {
  if (!Number.isSafeInteger(value) || (value as number) < 1) fail('validation_failed');
  return value as number;
}

export function validateIdempotencyKey(value: string | null): string {
  if (value === null || !/^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/.test(value)) fail('validation_failed');
  return value;
}

export function validateJsonHeaders(request: Request, maximum: number = INPUT_LIMITS.jsonBytes): void {
  if (!Number.isSafeInteger(maximum) || maximum <= 0) fail('validation_failed');
  if (!/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(request.headers.get('Content-Type') ?? '')) fail('validation_failed');
  const size = request.headers.get('Content-Length');
  if (size !== null && (!/^[0-9]+$/.test(size) || Number(size) > maximum)) fail('validation_failed');
}

export async function readJson(request: Request): Promise<unknown> {
  validateJsonHeaders(request);
  if (!request.body) fail('validation_failed');
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const part = await reader.read();
      if (part.done) break;
      size += part.value.byteLength;
      if (size > INPUT_LIMITS.jsonBytes) {
        await reader.cancel();
        fail('validation_failed');
      }
      chunks.push(part.value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  try { return JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(bytes)); }
  catch { return fail('validation_failed'); }
}
