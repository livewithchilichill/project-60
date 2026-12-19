// BA-4 E-4 (freeze §2/§3) + 规划 v3 P1：Passport 页面装配器。
// Worker-rendered HTML with external hash-named JS/CSS and an isolated Cap frame
// (Profile B CSP: script-src 'self', frame-ancestors 'none'). UI 拆分于
// passport-ui-html/css/js.ts，文案单一来源 passport-copy.ts，
// 同源字体/图标字节来自生成模块 passport-ui-assets.ts（scripts/brand/generate-passport-font-assets.mjs）。
// 表单经 fetch JSON 提交引擎面（sign-in/username、sign-up/email、change-password），
// 成功后跳转已校验的 ?next=；重置入口与关闭注册均诚实展示。
import { createHash } from 'node:crypto';
import {
  PASSPORT_COPY,
  PASSPORT_ERROR_MESSAGES,
  PASSPORT_GENERIC_ERROR,
  PASSPORT_PROVIDER_LABELS,
} from './passport-copy.ts';
import { PASSPORT_CSS } from './passport-ui-css.ts';
import { PASSPORT_JS } from './passport-ui-js.ts';
import { passportPageHtml as renderHtml, type PassportPageOptions } from './passport-ui-html.ts';
import {
  DISPLAY_WOFF2, SANS_WOFF2, MONO_WOFF2, ICON_SVG,
  provider_google, provider_microsoft, provider_bilibili, provider_qq, provider_wechat, provider_xiaohongshu, provider_github,
} from './passport-ui-assets.ts';

const PASSPORT_IMAGE_ORIGINS = ['https://api.livewith.cc', 'https://media.livewith.cc'];

// Profile B (freeze §3). connect-src 'self' covers the same-origin engine fetches;
// img-src carries the api/media hosts for brand assets. 与 Dashboard /admin/* 共用，不得改值。
export const PASSPORT_CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
  + `img-src 'self' ${PASSPORT_IMAGE_ORIGINS.join(' ')}; font-src 'self' https://fonts.gstatic.cn; `
  + "frame-src 'none'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'";

export function passportFaceCsp(capOrigin?: string): string {
  if (!capOrigin) return PASSPORT_CSP;
  return PASSPORT_CSP
    .replace("connect-src 'self'", `connect-src 'self' ${capOrigin}`)
    .replace("frame-src 'none'", `frame-src ${capOrigin}`);
}

const SAFE_NEXT_PATHS = new Set(['/', '/community', '/schedule']);
const SAFE_NEXT_SCOPE_KEYS = new Set(['city', 'performance']);
const SAFE_NEXT_VIEW_VALUES = new Set(['schedule']);
const SAFE_NEXT_SCOPE_VALUE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

function validScopeValue(value: string): boolean {
  return SAFE_NEXT_SCOPE_VALUE.exec(value)?.[0] === value;
}

function validNextQuery(path: string, entries: ReadonlyArray<readonly [string, string]>): boolean {
  const keys = entries.map(([key]) => key);
  if (new Set(keys).size !== keys.length) return false;
  const params = new Map(entries);
  const city = params.get('city');
  const performance = params.get('performance');
  const view = params.get('view');
  const event = params.get('event');
  if ([...params.keys()].some((key) => key !== 'view' && key !== 'event' && !SAFE_NEXT_SCOPE_KEYS.has(key))) return false;
  if (city !== undefined && !validScopeValue(city)) return false;
  if (performance !== undefined && !validScopeValue(performance)) return false;
  if (view !== undefined && !SAFE_NEXT_VIEW_VALUES.has(view)) return false;
  if (event !== undefined && !validScopeValue(event)) return false;
  if (city !== undefined && performance !== undefined) return false;

  if (path === '/community') {
    return view === undefined && event === undefined && entries.length <= 1;
  }
  if (path === '/schedule') {
    return city === undefined && performance === undefined && view === undefined
      && (entries.length === 0 || (event !== undefined && entries.length === 1));
  }
  if (view !== undefined) {
    return city === undefined && performance === undefined
      && (entries.length === 1 || (event !== undefined && entries.length === 2));
  }
  return event === undefined && entries.length <= 1;
}

function rawUrlPath(raw: string): string | null {
  if (raw.includes('\\')) return null;
  const scheme = raw.indexOf('://');
  if (scheme < 1) return null;
  const authorityEnd = raw.slice(scheme + 3).search(/[/?#]/);
  const authority = authorityEnd < 0
    ? raw.slice(scheme + 3)
    : raw.slice(scheme + 3, scheme + 3 + authorityEnd);
  if (authority.includes('@')) return null;
  for (let index = scheme + 3; index < raw.length; index += 1) {
    if (raw[index] === '/') {
      const end = raw.slice(index).search(/[?#]/);
      return end < 0 ? raw.slice(index) : raw.slice(index, index + end);
    }
    if (raw[index] === '?' || raw[index] === '#') return '';
  }
  return '';
}

function hasNonCanonicalRawChars(raw: string): boolean {
  return raw.trim() !== raw || /[\u0000-\u001f\u007f]/.test(raw);
}

// ?next= is only a whitelist origin with an exact documented face path
// ('/', '/community', '/schedule'). Historical /account and view=account
// collapse to Passport itself ('/') — the dedicated account face is gone.
// Map and community faces may carry one city or performance scope; schedule
// may carry an event. Anything malformed collapses to the passport root.
export function validateNext(raw: string | null, whitelist: readonly string[]): string {
  if (!raw) return '/';
  let url: URL;
  try { url = new URL(raw); } catch { return '/'; }
  if (!whitelist.includes(url.origin)) return '/';
  if (url.username || url.password || raw.includes('#') || hasNonCanonicalRawChars(raw)) return '/';
  const rawPath = rawUrlPath(raw);
  const exactPath = rawPath === '' ? '/' : rawPath;
  // Retired account surface: keep the open-redirect guard closed and land on Passport.
  if (exactPath === '/account' || url.searchParams.get('view') === 'account') return '/';
  if (exactPath !== url.pathname || !SAFE_NEXT_PATHS.has(exactPath)) return '/';

  const queryAt = raw.indexOf('?');
  if (queryAt >= 0 && raw.slice(queryAt + 1).split('&').some((part) => part.length === 0)) return '/';
  const scope = [...url.searchParams];
  if (queryAt >= 0 && scope.length === 0) return '/';
  if (scope.length === 0) return `${url.origin}${exactPath}`;
  if (!validNextQuery(exactPath, scope)) return '/';
  const query = scope
    .map(([key, value]) => `${encodeURIComponent(key)}=${encodeURIComponent(value)}`)
    .join('&');
  return `${url.origin}${exactPath}?${query}`;
}

export interface PassportAsset { body: string | Uint8Array; contentType: string; }
const ASSET_ROOT = '/passport-assets/';
const assets = new Map<string, PassportAsset>();

function registerAsset(stem: string, ext: string, body: PassportAsset['body'], contentType: string): string {
  const hash = createHash('sha256').update(body).digest('hex').slice(0, 16);
  const name = `${stem}-${hash}.${ext}`;
  assets.set(ASSET_ROOT + name, { body, contentType });
  return name;
}

const decodeBase64 = (encoded: string) => Uint8Array.from(Buffer.from(encoded, 'base64'));
const DISPLAY_NAME = registerAsset('font', 'woff2', decodeBase64(DISPLAY_WOFF2), 'font/woff2');
const SANS_NAME = registerAsset('font', 'woff2', decodeBase64(SANS_WOFF2), 'font/woff2');
const MONO_NAME = registerAsset('font', 'woff2', decodeBase64(MONO_WOFF2), 'font/woff2');
const registerSvg = (stem: string, encoded: string) => registerAsset(stem, 'svg', decodeBase64(encoded), 'image/svg+xml');
const ICON_NAME = registerSvg('icon', ICON_SVG);
const PROVIDER_ICON_PATHS = Object.fromEntries(Object.entries({
  google: provider_google, microsoft: provider_microsoft, bilibili: provider_bilibili, qq: provider_qq,
  wechat: provider_wechat, xiaohongshu: provider_xiaohongshu, github: provider_github,
}).map(([id, encoded]) => [id, ASSET_ROOT + registerSvg(`provider-${id}`, encoded)]));

// Hash CSS/JS after substituting their content-addressed dependencies.
const CSS = PASSPORT_CSS
  .replaceAll('__DISPLAY_NAME__', DISPLAY_NAME)
  .replaceAll('__SANS_NAME__', SANS_NAME)
  .replaceAll('__MONO_NAME__', MONO_NAME);
const JS = PASSPORT_JS
  .replace('__COPY__', JSON.stringify(PASSPORT_COPY))
  .replace('__ERRORS__', JSON.stringify(PASSPORT_ERROR_MESSAGES))
  .replace('__LABELS__', JSON.stringify(PASSPORT_PROVIDER_LABELS))
  .replace('__PROVIDER_ICON_PATHS__', JSON.stringify(PROVIDER_ICON_PATHS))
  .replace('__GENERIC__', JSON.stringify(PASSPORT_GENERIC_ERROR));

const JS_NAME = registerAsset('login', 'js', JS, 'application/javascript; charset=utf-8');
const CSS_NAME = registerAsset('login', 'css', CSS, 'text/css; charset=utf-8');

export const PASSPORT_ASSET_NAMES = Object.freeze({ js: JS_NAME, css: CSS_NAME, display: DISPLAY_NAME, sans: SANS_NAME, mono: MONO_NAME, icon: ICON_NAME });

export function passportAsset(pathname: string): PassportAsset | null {
  return assets.get(pathname) ?? null;
}

export type { PassportPageOptions };
export function passportBackNav(next: string, referer: string | null, origins: {
  mapOrigin?: string; publicOrigin?: string; passportOrigin?: string;
}): NonNullable<PassportPageOptions['backNav']> {
  const originOf = (value: string | null) => {
    try { return value ? new URL(value).origin : null; } catch { return null; }
  };
  const nextOrigin = originOf(next);
  const externalNext = nextOrigin !== null && nextOrigin !== origins.passportOrigin;
  const source = externalNext ? nextOrigin : originOf(referer);
  if (source && source === origins.mapOrigin) return { kind: 'map', href: externalNext ? next : `${source}/` };
  if (source && source === origins.publicOrigin) return { kind: 'community', href: externalNext ? next : `${source}/` };
  return { kind: 'network' };
}

function passportAvatarSrc(image: string | null, origin?: string): string | null {
  if (!image) return null;
  try {
    const url = new URL(image, origin);
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
    if (url.username || url.password) return null;
    return url.origin === origin || PASSPORT_IMAGE_ORIGINS.includes(url.origin) ? url.href : null;
  } catch {
    return null;
  }
}

export function passportPageHtml(options: PassportPageOptions, origin?: string): string {
  // OAuth images may be stored on the profile. Only send renderable URLs to the
  // Passport panel, where a null image uses the existing display-name initial.
  const user = options.user ? { ...options.user, image: passportAvatarSrc(options.user.image, origin) } : options.user;
  return renderHtml({ ...options, user })
    .replaceAll('__JS_NAME__', JS_NAME)
    .replaceAll('__CSS_NAME__', CSS_NAME)
    .replaceAll('__ICON_NAME__', ICON_NAME);
}
