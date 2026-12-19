import type { AppDependencies } from './ports.ts';

export const CAP_VERIFY_TIMEOUT_MS = 5_000;

const CAP_BINDING_ORIGIN = 'https://cap.invalid';

function normalizedOrigin(raw: string | undefined): string | undefined {
  const value = raw?.trim().replace(/\/+$/, '');
  if (!value) return undefined;
  try {
    const parsed = new URL(value);
    return (parsed.protocol === 'https:' || parsed.protocol === 'http:') && parsed.origin === value ? value : undefined;
  } catch {
    return undefined;
  }
}

export function passportCapWidgetConfig(deps: AppDependencies): { origin: string; siteKey: string } | undefined {
  const origin = normalizedOrigin(deps.capOrigin);
  const siteKey = deps.capPassportSiteKey?.trim();
  if (!origin || !siteKey || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(siteKey) || siteKey.includes('..') || siteKey.endsWith('.')) return;
  return { origin, siteKey };
}

function capVerifyUrl(deps: AppDependencies, siteKey: string): string | undefined {
  const origin = normalizedOrigin(deps.capOrigin) ?? (deps.capService ? CAP_BINDING_ORIGIN : undefined);
  if (!origin) return undefined;
  return `${origin}/${encodeURIComponent(siteKey)}/siteverify`;
}

export function isCapConfigured(deps: AppDependencies): boolean {
  return Boolean(
    (deps.capService || normalizedOrigin(deps.capOrigin))
      && deps.capPassportSiteKey?.trim()
      && deps.capPassportSecret,
  );
}

export async function verifyCapToken(deps: AppDependencies, token: string): Promise<boolean> {
  const siteKey = deps.capPassportSiteKey?.trim();
  const secret = deps.capPassportSecret;
  if (!siteKey || !secret || typeof token !== 'string' || !token || token.length > 16_384) return false;
  const url = capVerifyUrl(deps, siteKey);
  if (!url) return false;

  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      reject(new Error('cap verification deadline exceeded'));
    }, CAP_VERIFY_TIMEOUT_MS);
  });

  try {
    const init: RequestInit = {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ secret, response: token }),
      cache: 'no-store',
      redirect: 'manual',
      signal: controller.signal,
    };
    const request = deps.capService
      ? deps.capService.fetch(url, init)
      : fetch(url, init);
    const response = await Promise.race([request, timeout]);
    if (response.status !== 200) return false;

    const payload = await Promise.race([response.json(), timeout]);
    return typeof payload === 'object'
      && payload !== null
      && !Array.isArray(payload)
      && (payload as Record<string, unknown>).success === true;
  } catch {
    return false;
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}
