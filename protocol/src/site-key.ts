export type SiteKey = string;

export const HENGSHAN_PARK_SITE_KEY = 'hengshan-park' as const;
export const PASSPORT_SITE_KEY = 'passport' as const;

const SITE_KEY_PATTERN = /^[a-z][a-z0-9-]{0,63}$/;

export function isSiteKey(value: unknown): value is SiteKey {
  return typeof value === 'string' && SITE_KEY_PATTERN.test(value);
}

export function requireSiteKey(value: unknown): SiteKey {
  if (!isSiteKey(value)) throw new Error('invalid_site_key');
  return value;
}
