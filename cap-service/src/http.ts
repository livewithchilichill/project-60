import { InputError } from './security.ts';

const MAX_BODY_CHARS = 64 * 1024;

export function json(body: unknown, status = 200, headers: HeadersInit = {}): Response {
  const responseHeaders = new Headers(headers);
  responseHeaders.set('Content-Type', 'application/json; charset=utf-8');
  responseHeaders.set('Cache-Control', 'no-store');
  responseHeaders.set('X-Content-Type-Options', 'nosniff');
  return new Response(JSON.stringify(body), { status, headers: responseHeaders });
}

export function apiError(status: number, error: string, extra: Record<string, unknown> = {}): Response {
  return json({ success: false, error, ...extra }, status);
}

export async function readObjectBody(request: Request): Promise<Record<string, unknown>> {
  const text = await request.text();
  if (text.length > MAX_BODY_CHARS) throw new InputError('Request body is too large');
  if (!text.trim()) return {};

  const contentType = request.headers.get('Content-Type')?.toLowerCase() ?? '';
  if (contentType.includes('application/json')) {
    let value: unknown;
    try {
      value = JSON.parse(text);
    } catch {
      throw new InputError('Malformed JSON body');
    }
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
      throw new InputError('JSON body must be an object');
    }
    return value as Record<string, unknown>;
  }

  if (contentType.includes('application/x-www-form-urlencoded')) {
    return Object.fromEntries(new URLSearchParams(text));
  }

  throw new InputError('Expected application/json or application/x-www-form-urlencoded');
}

export function bodySiteKey(body: Record<string, unknown>): string | undefined {
  const value = body.siteKey ?? body.sitekey ?? body.site_key;
  return typeof value === 'string' ? value : undefined;
}

export function requestSiteKey(request: Request): string | undefined {
  const header = request.headers.get('X-Cap-Site-Key');
  const query = new URL(request.url).searchParams.get('siteKey');
  return header || query || undefined;
}

export function booleanField(value: unknown, field: string): boolean {
  if (typeof value !== 'boolean') throw new InputError(`${field} must be a boolean`);
  return value;
}
