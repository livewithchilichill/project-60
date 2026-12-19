// Passport 页面 HTML（zh-CN，无 inline style 属性；
// pinned 契约保持：#login-form / input names / submit / data-* 属性）。
import { PASSPORT_COPY } from './passport-copy.ts';
import type { PassportGalleryItem } from './passport-gallery.ts';
import { escapeHtml, renderInlineMarkdown, stripInlineMarkdown } from './passport-markdown.ts';
import type { PassportTos } from './passport-tos.ts';
import { isHttpsLink } from '../../shared/inline-markdown.ts';
import type { BiliAuthMode } from './passport-bili-config.ts';

export interface PassportPageOptions {
  // 'login' (GET /|/login) keeps the login form + collapsed platforms; 'register'
  // (GET /register) and 'reset' (GET /reset) are standalone pages, not in-page tabs.
  page?: 'login' | 'register' | 'reset';
  next: string;
  registrationEnabled: boolean;
  resetNotReady: boolean;
  providers?: readonly { id: string; enabled: boolean; reason: string; mode?: BiliAuthMode }[];
  backNav?: { kind: 'map' | 'community'; href: string } | { kind: 'network' };
  resetHasToken?: boolean;
  user?: { id: string; username: string | null; displayName: string; role: string; image: string | null; expiresAt: number } | null;
  passkeyPending?: boolean;
  oauthPending?: boolean;
  gallery?: PassportGalleryItem | null;
  tos?: PassportTos | null;
  cap?: { origin: string; siteKey: string };
}

function renderGallery(item: PassportGalleryItem | null | undefined): string {
  if (!item) return '<figure class="gallery-frame gallery-empty" aria-hidden="true"></figure>';
  const dimensions = item.width && item.height ? ` width="${item.width}" height="${item.height}"` : '';
  const { caption, attribution = '', license = '' } = item;
  const alt = escapeHtml(stripInlineMarkdown(caption) || PASSPORT_COPY.galleryAlt);
  return `<figure class="gallery-frame">
      <img class="gallery-img" src="${escapeHtml(item.imageUrl)}" alt="${alt}"${dimensions} decoding="async">
      <figcaption class="gallery-caption"${caption || attribution || license ? '' : ' hidden'}>
        ${caption ? `<p class="gallery-caption-main">${renderInlineMarkdown(caption)}</p>` : ''}
        ${attribution || license ? `<div class="gallery-caption-meta">
          ${attribution ? `<span class="gallery-attribution">${renderInlineMarkdown(attribution)}</span>` : ''}
          ${license ? `<span class="gallery-license">${renderInlineMarkdown(license)}</span>` : ''}
        </div>` : ''}
      </figcaption>
    </figure>`;
}

function renderTos(tos: PassportTos | null | undefined, id: 'reg-tos' | 'oauth-create-tos'): string {
  if (!tos || !isHttpsLink(tos.url)) return '';
  return `<div class="tos-consent">
    <label class="tos-label" for="${id}">
      <input type="checkbox" id="${id}" name="tosAccepted" required aria-describedby="${id}-err" data-error="${id}-err">
      <span>${PASSPORT_COPY.tosAgree} 《<a href="${escapeHtml(tos.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(tos.title)}</a>》</span>
    </label>
    <span class="err-msg" id="${id}-err" aria-live="polite" hidden></span>
  </div>`;
}

const EYE_SHOW_SVG = '<svg class="ic-show" viewBox="0 0 24 24" aria-hidden="true"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7z"/><circle cx="12" cy="12" r="3"/></svg>';
const EYE_HIDE_SVG = '<svg class="ic-hide" viewBox="0 0 24 24" aria-hidden="true"><path d="M17.94 17.94A10.94 10.94 0 0 1 12 19c-6.5 0-10-7-10-7a18.45 18.45 0 0 1 5.06-5.94"/><path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c6.5 0 10 8 10 8a18.5 18.5 0 0 1-2.16 3.19"/><path d="M14.12 14.12a3 3 0 1 1-4.24-4.24"/><path d="M2 2l20 20"/></svg>';
const CHEVRON_SVG = '<svg class="chev" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 9l6 6 6-6"/></svg>';
const SUN_SVG = '<svg class="ic-theme ic-day" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41"/></svg>';
const MOON_SVG = '<svg class="ic-theme ic-night" viewBox="0 0 24 24" aria-hidden="true"><path d="M20 14.5A8 8 0 0 1 9.5 4 8 8 0 1 0 20 14.5z"/></svg>';
const AUTO_SVG = '<svg class="ic-theme ic-auto" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><path d="M12 4a8 8 0 0 0 0 16z" fill="currentColor" stroke="none"/></svg>';
const KEY_SVG = '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="8" cy="14" r="4"/><path d="M10.8 11.2L20 2M16 6l3 3M18 4l2 2"/></svg>';
const WARN_SVG = '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 8v5M12 16.5v.5"/></svg>';
const INFO_SVG = '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8v.5"/></svg>';
const USER_ICON_SVG = '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="8" r="4"/><path d="M4 20c1.5-3.8 4.8-5.5 8-5.5s6.5 1.7 8 5.5"/></svg>';
const BADGE_ICON_SVG = '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="3"/><path d="M7 10h6M7 14h10"/></svg>';
const LOCK_ICON_SVG = '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg>';
const LINK_ICON_SVG = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M10 13a5 5 0 0 0 7.07 0l2.83-2.83a5 5 0 0 0-7.07-7.07L11.4 4.5"/><path d="M14 11a5 5 0 0 0-7.07 0L4.1 13.83a5 5 0 1 0 7.07 7.07l1.4-1.4"/></svg>';
const MAIL_ICON_SVG = '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 7l9 6 9-6"/></svg>';
// Lucide controls from the former AccountPage: LogOut and ArrowUpRight.
const LOG_OUT_SVG = '<svg class="action-icon" width="15" height="15" viewBox="0 0 24 24" aria-hidden="true"><path d="m16 17 5-5-5-5"/><path d="M21 12H9"/><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/></svg>';
const ARROW_UP_RIGHT_SVG = '<svg class="action-icon" width="17" height="17" viewBox="0 0 24 24" aria-hidden="true"><path d="M7 7h10v10"/><path d="M7 17 17 7"/></svg>';

function pwToggleButton(showLabel: string): string {
  return `<button type="button" class="pw-toggle" aria-label="${showLabel}" aria-pressed="false">${EYE_SHOW_SVG}${EYE_HIDE_SVG}</button>`;
}

function codeField(id: string, label: string): string {
  return `<div class="field"><label for="${id}">${label}</label>
    <input class="security-data" id="${id}" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="6" pattern="[0-9]{6}" required></div>`;
}

export function passportPageHtml(options: PassportPageOptions): string {
  const c = PASSPORT_COPY;
  const page = options.page ?? 'login';
  const next = escapeHtml(options.next);
  const registration = options.registrationEnabled ? 'true' : 'false';
  const reset = options.resetNotReady ? 'not-ready' : 'ready';
  const providers = escapeHtml(JSON.stringify(options.providers ?? []));
  const backNav = options.backNav ?? { kind: 'network' };
  const back = backNav.kind === 'network'
    ? `<div class="network-nav">
        <button class="back surface" type="button" id="network-menu-btn" aria-controls="network-dropdown" aria-haspopup="menu" aria-expanded="false">${c.networkMenu}${CHEVRON_SVG}</button>
        <div class="network-dropdown surface" id="network-dropdown" role="menu" aria-labelledby="network-menu-btn" hidden>
          <span role="menuitem" aria-disabled="true" tabindex="-1">${c.networkPlaceholder}</span>
        </div>
      </div>`
    : `<a class="back surface" href="${escapeHtml(backNav.href)}"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M15 5l-7 7 7 7"/></svg>${backNav.kind === 'map' ? c.backToMap : c.backToCommunity}</a>`;
  const initialView = options.passkeyPending ? 'passkey' : options.user ? 'user' : options.oauthPending ? 'oauth-choice' : 'guest';
  const resetUnavailable = options.resetNotReady && !options.resetHasToken;
  const hiddenHeadTitle = initialView === 'passkey' ? 'two-factor-title'
    : initialView === 'oauth-choice' ? 'oauth-choice-title'
      : page === 'reset' && resetUnavailable ? 'reset-not-ready-title' : '';
  const panelTitle = initialView === 'passkey' ? c.panel2fa
    : initialView === 'user' ? c.panelUser
      : page === 'register' ? c.panelRegister
        : page === 'reset' ? c.panelReset
          : c.panelLogin;
  const panelSub = initialView === 'passkey' ? c.sub2fa
    : initialView === 'user' ? c.subUser
      : page === 'register' ? c.subRegister
        : page === 'reset' ? c.subReset
          : c.subLogin;
  const nextSuffix = options.next && options.next !== '/' ? `?next=${escapeHtml(encodeURIComponent(options.next))}` : '';
  const loginHref = `/login${nextSuffix}`;
  const registerHref = `/register${nextSuffix}`;
  const resetHref = `/reset${nextSuffix}`;
  const capWidget = options.cap
    ? `<iframe class="cap-frame" title="${c.captchaTitle}" sandbox="allow-scripts allow-same-origin"
        data-cap-origin="${escapeHtml(options.cap.origin)}" data-cap-site="${escapeHtml(options.cap.siteKey)}"></iframe>` : '';

  const loginForm = `<form id="login-form" class="auth-form">
            <div class="field float-field">
              <div class="float-wrap">
                <input id="login-username" name="username" type="text" autocomplete="username" autocorrect="off" autocapitalize="none" spellcheck="false" enterkeyhint="next" required aria-invalid="false" data-error="login-username-err" placeholder=" ">
                <label class="float-label" for="login-username">${c.username}</label>
              </div>
              <span class="err-msg" id="login-username-err" hidden></span>
            </div>
            <div class="field float-field">
              <div class="pw-wrap has-passkey float-wrap">
                <input id="login-password" name="password" type="password" autocomplete="current-password" enterkeyhint="done" required aria-invalid="false" data-error="login-password-err" placeholder=" ">
                <label class="float-label" for="login-password">${c.password}</label>
                <div class="pw-actions">
                  <button class="icon-btn" id="passkey-login-btn" type="button" aria-label="${c.passkeyLogin}" title="${c.passkeyLogin}">${KEY_SVG}</button>
                  ${pwToggleButton(c.showPassword)}
                </div>
              </div>
              <span class="err-msg" id="login-password-err" hidden></span>
            </div>
            ${capWidget}
            <button class="btn filled full" type="submit"><span class="spin" aria-hidden="true"></span><span class="btn-label">${c.signIn}</span>${ARROW_UP_RIGHT_SVG}</button>
          </form>`;

  const registerForm = `<form id="register-form" class="auth-form">
            <div class="field">
              <label for="reg-username">${c.username}</label>
              <span class="field-hint" id="reg-username-hint">${c.usernameHint}</span>
              <input id="reg-username" name="username" type="text" autocomplete="username" autocorrect="off" autocapitalize="none" spellcheck="false" enterkeyhint="next" minlength="3" maxlength="32" required aria-invalid="false" aria-describedby="reg-username-hint" data-error="reg-username-err">
              <span class="err-msg" id="reg-username-err" hidden></span>
            </div>
            <div class="field">
              <label for="reg-name">${c.displayName}</label>
              <span class="field-hint" id="reg-name-hint">${c.displayNameHint}</span>
              <input id="reg-name" name="name" type="text" autocomplete="nickname" enterkeyhint="next" minlength="2" maxlength="48" required aria-invalid="false" aria-describedby="reg-name-hint" data-error="reg-name-err">
              <span class="err-msg" id="reg-name-err" hidden></span>
            </div>
            <div class="field">
              <label for="reg-email">${c.email}</label>
              <span class="field-hint" id="reg-email-hint">${c.emailHint}</span>
              <input id="reg-email" name="email" type="email" autocomplete="email" autocorrect="off" autocapitalize="none" spellcheck="false" enterkeyhint="next" required aria-invalid="false" aria-describedby="reg-email-hint" data-error="reg-email-err">
              <span class="err-msg" id="reg-email-err" hidden></span>
            </div>
            <div class="field">
              <label for="reg-password">${c.password}</label>
              <span class="field-hint" id="reg-password-hint">${c.passwordHint}</span>
              <div class="pw-wrap">
                <input id="reg-password" name="password" type="password" autocomplete="new-password" enterkeyhint="next" minlength="12" maxlength="128" required aria-invalid="false" aria-describedby="reg-password-hint" data-error="reg-password-err">
                ${pwToggleButton(c.showPassword)}
              </div>
              <span class="err-msg" id="reg-password-err" hidden></span>
            </div>
            <div class="field">
              <label for="reg-confirm">${c.confirmPassword}</label>
              <div class="pw-wrap">
                <input id="reg-confirm" name="confirmPassword" type="password" autocomplete="new-password" enterkeyhint="done" minlength="12" maxlength="128" required aria-invalid="false" data-error="reg-confirm-err">
                ${pwToggleButton(c.showPassword)}
              </div>
              <span class="err-msg" id="reg-confirm-err" hidden></span>
            </div>
            <p class="fine">${options.resetNotReady ? c.registerPasswordReminder : c.registerPasswordReminderReady}</p>
            ${capWidget}
            ${renderTos(options.tos, 'reg-tos')}
            <button class="btn filled full" type="submit"><span class="spin" aria-hidden="true"></span><span class="btn-label">${c.signUp}</span>${ARROW_UP_RIGHT_SVG}</button>
          </form>
          <form id="register-code-form" class="auth-form" hidden>
            <h2 class="code-title">${c.registerCodeTitle}</h2>
            <p class="fine" id="register-code-body"></p>
            <div class="field">
              <label for="reg-code">${c.emailCode}</label>
              <span class="field-hint" id="reg-code-hint">${c.emailCodeHint}</span>
              <input id="reg-code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" autocorrect="off" spellcheck="false" enterkeyhint="done" pattern="[0-9]{6}" maxlength="6" required aria-invalid="false" aria-describedby="reg-code-hint" data-error="reg-code-err">
              <span class="err-msg" id="reg-code-err" hidden></span>
            </div>
            <button class="btn filled full" type="submit"><span class="spin" aria-hidden="true"></span><span class="btn-label">${c.verifyEmail}</span>${ARROW_UP_RIGHT_SVG}</button>
            <div class="code-actions">
              <button class="btn text" type="button" id="reg-resend"><span class="btn-label">${c.resendCode}</span></button>
              <button class="btn text" type="button" id="reg-back">${c.backToEdit}</button>
            </div>
          </form>`;

  const changeDetails = `<details class="m3-item pw" id="change-details">
              <summary>
                <span class="item-icon accent">${LOCK_ICON_SVG}</span>
                <span class="item-copy"><span class="item-title">${c.changeSummary}</span><span class="field-hint">${c.changeSub}</span></span>
                ${CHEVRON_SVG}
              </summary>
              <form id="change-form" class="in auth-form">
                <div class="field">
                  <label for="chg-current">${c.currentPassword}</label>
                  <div class="pw-wrap">
                    <input id="chg-current" name="currentPassword" type="password" autocomplete="current-password" enterkeyhint="next" required aria-invalid="false" data-error="chg-current-err">
                    ${pwToggleButton(c.showPassword)}
                  </div>
                  <span class="err-msg" id="chg-current-err" hidden></span>
                </div>
                <div class="field">
                  <label for="chg-new">${c.newPassword}</label>
                  <span class="field-hint" id="chg-new-hint">${c.passwordHint}</span>
                  <div class="pw-wrap">
                    <input id="chg-new" name="newPassword" type="password" autocomplete="new-password" enterkeyhint="next" minlength="12" maxlength="128" required aria-invalid="false" aria-describedby="chg-new-hint" data-error="chg-new-err">
                    ${pwToggleButton(c.showPassword)}
                  </div>
                  <span class="err-msg" id="chg-new-err" hidden></span>
                </div>
                <div class="field">
                  <label for="chg-confirm">${c.confirmNewPassword}</label>
                  <div class="pw-wrap">
                    <input id="chg-confirm" name="confirmNewPassword" type="password" autocomplete="new-password" enterkeyhint="done" minlength="12" maxlength="128" required aria-invalid="false" data-error="chg-confirm-err">
                    ${pwToggleButton(c.showPassword)}
                  </div>
                  <span class="err-msg" id="chg-confirm-err" hidden></span>
                </div>
                <button class="btn tonal full" type="submit"><span class="spin" aria-hidden="true"></span><span class="btn-label">${c.changeSubmit}</span></button>
              </form>
            </details>`;

  const guestBody = page === 'register'
    ? `<noscript><p class="notice">${c.noscript}</p></noscript>
      <div class="notice notice-warn" id="register-closed"${options.registrationEnabled ? ' hidden' : ''}>${c.registrationClosed}</div>
      ${registerForm}
      <p class="auth-foot">${c.hasAccountPrompt} <a id="back-to-login" href="${loginHref}">${c.toLogin}</a></p>`
    : page === 'reset'
      ? `<noscript><p class="notice">${c.noscript}</p></noscript>
      <div class="reset-face" id="reset-not-ready"${resetUnavailable ? '' : ' hidden'}>
        <div class="state-icon">${INFO_SVG}</div>
        <h2 id="reset-not-ready-title">${c.resetPageTitle}</h2>
        <p>${c.resetPageBody}</p>
        <a id="back-to-login" href="${loginHref}" class="btn tonal full">${c.toLogin}</a>
      </div>
      <form id="reset-request-form" class="auth-form"${options.resetNotReady || options.resetHasToken ? ' hidden' : ''}>
        <div class="field">
          <label for="reset-email">${c.resetEmail}</label>
          <input id="reset-email" name="email" type="email" autocomplete="email" autocorrect="off" autocapitalize="none" spellcheck="false" enterkeyhint="done" required aria-invalid="false" data-error="reset-email-err">
          <span class="err-msg" id="reset-email-err" hidden></span>
        </div>
        ${capWidget}
        <button class="btn filled full" type="submit"><span class="spin" aria-hidden="true"></span><span class="btn-label">${c.resetSend}</span></button>
        <p class="auth-foot"><a href="${loginHref}">${c.toLogin}</a></p>
      </form>
      <form id="reset-new-form" class="auth-form"${options.resetHasToken ? '' : ' hidden'}>
        <h2 class="code-title">${c.resetNewTitle}</h2>
        <p class="fine">${c.resetNewBody}</p>
        <div class="field">
          <label for="reset-new">${c.newPassword}</label>
          <span class="field-hint" id="reset-new-hint">${c.passwordHint}</span>
          <div class="pw-wrap">
            <input id="reset-new" name="newPassword" type="password" autocomplete="new-password" enterkeyhint="next" minlength="12" maxlength="128" required aria-invalid="false" aria-describedby="reset-new-hint" data-error="reset-new-err">
            ${pwToggleButton(c.showPassword)}
          </div>
          <span class="err-msg" id="reset-new-err" hidden></span>
        </div>
        <div class="field">
          <label for="reset-confirm">${c.confirmNewPassword}</label>
          <div class="pw-wrap">
            <input id="reset-confirm" name="confirmNewPassword" type="password" autocomplete="new-password" enterkeyhint="done" minlength="12" maxlength="128" required aria-invalid="false" data-error="reset-confirm-err">
            ${pwToggleButton(c.showPassword)}
          </div>
          <span class="err-msg" id="reset-confirm-err" hidden></span>
        </div>
        <button class="btn filled full" type="submit"><span class="spin" aria-hidden="true"></span><span class="btn-label">${c.resetSubmit}</span></button>
      </form>`
      : `<noscript><p class="notice">${c.noscript}</p></noscript>
      <div class="platforms" id="platforms" hidden></div>
      <div class="divider" id="auth-divider" hidden><span>${c.orWithPassword}</span></div>
      ${loginForm}
      <div class="auth-foot auth-foot-split"><a id="reset-link" href="${resetHref}" class="field-link">${c.resetLink}</a><span class="auth-foot-register">${c.noAccountPrompt} <a id="register-link" href="${registerHref}">${c.toRegister}</a></span></div>`;

  const hasImage = Boolean(options.user && options.user.image);

  return `<!DOCTYPE html>
<html lang="zh-CN" data-theme="auto" data-palette="bad-aqua">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="theme-color" content="#edf3fa">
<title>${c.title}</title>
<link rel="icon" href="/passport-assets/__ICON_NAME__" type="image/svg+xml" sizes="any">
<link rel="stylesheet" href="/passport-assets/__CSS_NAME__">
<script src="/passport-assets/__JS_NAME__" defer></script>
</head>
<body data-page="${page}" data-active-view="${initialView}" data-next="${next}" data-registration="${registration}" data-reset="${reset}" data-providers="${providers}"${page === 'login' && initialView === 'guest' ? ' data-mobile-login="cover"' : ''}${hiddenHeadTitle ? ' data-hide-panel-head="true"' : ''}${options.user ? ` data-user="${escapeHtml(JSON.stringify(options.user))}"` : ''}${options.passkeyPending ? ' data-passkey-pending="true"' : ''}${options.oauthPending ? ' data-oauth-pending="true"' : ''}>
<a class="skip" href="#panel">${c.skip}</a>
<header class="top">
  ${back}
  <div class="top-actions">
    <button class="icon-btn" id="theme-btn" type="button" aria-label="${c.themeAuto}" title="${c.themeAuto}">${SUN_SVG}${MOON_SVG}${AUTO_SVG}</button>
    <button class="icon-btn" id="palette-btn" type="button" aria-label="${c.paletteBadAqua}" title="${c.paletteBadAqua}" data-palette-option="bad-aqua">
      <span class="palette-style-swatch" aria-hidden="true"></span>
    </button>
  </div>
</header>
<main class="pp">
  <section class="intro" aria-label="Passport 介绍">
    <span class="intro-kicker">${c.eyebrow}</span>
    <p class="intro-copy">${c.intro}</p>
    ${page === 'login' && initialView === 'guest' ? `<button class="btn filled full mobile-login-trigger" id="mobile-login-trigger" type="button" aria-controls="panel" aria-expanded="false"><span class="btn-label">${c.signIn}</span>${ARROW_UP_RIGHT_SVG}</button>` : ''}
    ${initialView === 'user' ? '' : renderGallery(options.gallery)}
  </section>
  <section class="panel card-s" id="panel" aria-labelledby="${hiddenHeadTitle || 'panel-title'}">
    <div class="panel-head">
      <h1 id="panel-title">${panelTitle}</h1>
      <p class="panel-sub" id="panel-sub">${panelSub}</p>
    </div>
    <div class="view${initialView === 'guest' ? ' on' : ''}" data-view="guest">
      ${guestBody}
    </div>
    <div class="view${initialView === 'user' ? ' on' : ''}" data-view="user">
      <div class="settings-grid">
        <article class="passport" aria-label="我的乐迷护照">
          <div class="pp-top"><span class="pp-kicker">Live with ChiliChill · Passport</span><span class="holo" aria-hidden="true"></span></div>
          <div class="pp-id"><span class="pp-av" id="pp-av" aria-hidden="true"></span><div class="pp-meta"><span class="role-chip" id="pp-role"></span><h2 id="pp-nick"></h2><span class="mono-label" id="pp-uid"></span></div></div>
          <div class="mrz" id="pp-mrz" aria-hidden="true"></div>
        </article>
        <div class="settings-main">
          <section class="m3-section" aria-labelledby="grp-profile">
            <h2 class="group-title" id="grp-profile">${c.sectionProfile}</h2>
            <div class="m3-group">
              <form class="m3-item" id="avatar-form">
                <div class="item-head">
                  <span class="item-icon">${USER_ICON_SVG}</span>
                  <div class="item-copy">
                    <label for="avatar-input" class="item-title">${c.avatar}</label>
                    <span class="field-hint" id="avatar-hint">${c.avatarHint}</span>
                  </div>
                </div>
                <div class="item-body">
                  <div class="avatar-controls">
                  <div class="field file-field">
                    <input class="file-input" type="file" id="avatar-input" accept="image/png,image/jpeg,image/webp,image/avif" aria-describedby="avatar-hint" data-error="avatar-err">
                    <label class="btn tonal file-picker" for="avatar-input">${c.avatarChoose}</label>
                    <span class="file-name" id="avatar-file-name">${c.avatarNone}</span>
                  </div>
                    <button class="btn tonal" type="submit"><span class="spin" aria-hidden="true"></span><span class="btn-label">${c.avatarUpload}</span></button>
                    <button class="btn text danger-text" type="button" id="avatar-remove"${hasImage ? '' : ' hidden'}>${c.avatarRemove}</button>
                  </div>
                  <span class="err-msg" id="avatar-err" hidden></span>
                </div>
              </form>
              <form class="m3-item" id="nick-form">
                <div class="item-head">
                  <span class="item-icon">${BADGE_ICON_SVG}</span>
                  <div class="item-copy">
                    <label for="nick-input" class="item-title">${c.nick}</label>
                    <span class="field-hint" id="nick-hint">${c.displayNameHint}</span>
                  </div>
                </div>
                <div class="item-body">
                  <div class="nick-row">
                    <div class="field">
                      <input id="nick-input" name="displayName" minlength="2" maxlength="48" enterkeyhint="done" required aria-invalid="false" aria-describedby="nick-hint" data-error="nick-err">
                    </div>
                    <button class="btn tonal" type="submit"><span class="spin" aria-hidden="true"></span><span class="btn-label">${c.nickSave}</span></button>
                  </div>
                  <span class="err-msg" id="nick-err" hidden></span>
                </div>
              </form>
            </div>
          </section>
          <section class="m3-section" aria-labelledby="grp-security">
            <h2 class="group-title" id="grp-security">${c.sectionSecurity}</h2>
            <div class="m3-group">
              <div class="m3-item" id="email-item">
                <div class="item-head item-head-action">
                  <span class="item-icon accent">${MAIL_ICON_SVG}</span>
                  <div class="item-copy">
                    <span class="item-title">${c.emailCardTitle}</span>
                    <span class="field-hint" id="email-note">${c.emailLoading}</span>
                  </div>
                  <button class="btn tonal sm" type="button" id="email-action-btn" hidden><span class="spin" aria-hidden="true"></span><span class="btn-label">${c.emailBind}</span></button>
                </div>
                <p class="err-msg" id="email-err" hidden></p>
              </div>
              <details class="m3-item pw" id="email-details" hidden>
                <summary>
                  <span class="item-icon accent">${MAIL_ICON_SVG}</span>
                  <span class="item-copy"><span class="item-title" id="email-details-title">${c.emailBindTitle}</span></span>
                  ${CHEVRON_SVG}
                </summary>
                <form id="email-change-form" class="in auth-form">
                  <p class="fine" id="email-change-body">${c.emailBindBody}</p>
                  <div class="field">
                    <label for="email-new">${c.newEmail}</label>
                    <span class="field-hint" id="email-new-hint">${c.newEmailHint}</span>
                    <input id="email-new" name="newEmail" type="email" autocomplete="email" autocorrect="off" autocapitalize="none" spellcheck="false" enterkeyhint="next" required aria-invalid="false" aria-describedby="email-new-hint" data-error="email-new-err">
                    <span class="err-msg" id="email-new-err" hidden></span>
                  </div>
                  <button class="btn tonal full" type="button" id="email-send-code"><span class="spin" aria-hidden="true"></span><span class="btn-label">${c.sendCode}</span></button>
                  <div id="email-code-stage" hidden>
                    <div class="field">
                      <label for="email-code">${c.emailCode}</label>
                      <input id="email-code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="6" pattern="[0-9]{6}" required aria-invalid="false" data-error="email-code-err">
                      <span class="err-msg" id="email-code-err" hidden></span>
                    </div>
                    <div class="field" id="email-old-field" hidden>
                      <label for="email-old-code">${c.oldEmailCode}</label>
                      <span class="field-hint" id="email-old-hint"></span>
                      <input id="email-old-code" name="oldCode" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="6" pattern="[0-9]{6}" aria-invalid="false" aria-describedby="email-old-hint" data-error="email-old-err">
                      <span class="err-msg" id="email-old-err" hidden></span>
                    </div>
                    <button class="btn filled full" type="submit"><span class="spin" aria-hidden="true"></span><span class="btn-label">${c.emailChangeSubmit}</span></button>
                  </div>
                  <p class="err-msg" id="email-change-err" hidden></p>
                </form>
              </details>
              <div class="m3-item">
                <div class="item-head item-head-action">
                  <span class="item-icon accent">${KEY_SVG}</span>
                  <div class="item-copy">
                    <span class="item-title">${c.passkeyManageTitle}</span>
                    <span class="field-hint" id="passkey-note">${c.passkeyNote}</span>
                  </div>
                  <button class="btn tonal sm" type="button" id="passkey-register-btn"><span class="spin" aria-hidden="true"></span><span class="btn-label">${c.passkeyRegister}</span></button>
                </div>
                <div class="linked" id="passkey-list" hidden></div>
                <form class="auth-form" id="passkey-register-email-form" hidden>
                  <p class="fine">${c.passkeyRegisterEmailSent}</p>
                  ${codeField('passkey-register-code', c.emailCode)}
                  <div class="form-actions">
                    <button class="btn filled" type="submit">${c.verifyNow}</button>
                    <button class="btn text" type="button" id="passkey-register-cancel">${c.securityCancel}</button>
                  </div>
                </form>
                <p class="err-msg" id="passkey-manage-err" role="alert" hidden></p>
              </div>
              <div class="m3-item security-card" id="single-factor-item">
                <div class="item-head item-head-action">
                  <span class="item-icon accent">${KEY_SVG}</span>
                  <div class="item-copy">
                    <span class="item-title" id="single-factor-title">${c.passkeySingleFactor}</span>
                    <span class="field-hint" id="single-factor-hint">${c.passkeySingleFactorHint}</span>
                    <span class="field-hint" id="single-factor-status" role="status">${c.securityLoading}</span>
                  </div>
                  <button class="btn tonal sm" type="button" role="switch" id="single-factor-toggle" aria-checked="false" aria-labelledby="single-factor-title" aria-describedby="single-factor-hint single-factor-status" disabled>${c.passkeySingleFactorOff}</button>
                </div>
                <p class="err-msg" id="single-factor-err" role="alert" hidden></p>
              </div>
              <div class="m3-item security-card" id="totp-item">
                <div class="item-head item-head-action">
                  <span class="item-icon accent">${LOCK_ICON_SVG}</span>
                  <div class="item-copy">
                    <span class="item-title">${c.totpTitle}</span>
                    <span class="field-hint" id="totp-status" role="status">${c.securityLoading}</span>
                  </div>
                  <button class="btn tonal sm" id="totp-setup-btn" type="button" disabled>${c.totpSetup}</button>
                </div>
                <form class="auth-form" id="totp-setup-form" hidden>
                  <div class="totp-setup-layout">
                    <div class="totp-qr-wrap" id="totp-qr"></div>
                    <div class="totp-setup-fields">
                      <p class="fine" id="totp-scan">${c.totpScan}</p>
                      <div class="totp-secret-row">
                        <div class="field">
                          <label for="totp-secret">${c.totpSecret}</label>
                          <input class="security-data" id="totp-secret" type="text" readonly autocomplete="off" spellcheck="false">
                        </div>
                        <button class="btn tonal sm" id="totp-copy-btn" type="button">${c.totpCopy}</button>
                      </div>
                      <div class="totp-confirm-row">
                        ${codeField('totp-enable-code', c.totpCode)}
                        <div class="form-actions">
                          <button class="btn filled" type="submit">${c.totpEnable}</button>
                          <button class="btn text" id="totp-setup-cancel" type="button">${c.securityCancel}</button>
                        </div>
                      </div>
                    </div>
                  </div>
                </form>
                <form class="auth-form" id="totp-disable-form" hidden>
                  <div class="totp-disable-row">
                    ${codeField('totp-disable-code', c.totpCode)}
                    <button class="btn outline danger-text" type="submit">${c.totpDisable}</button>
                  </div>
                </form>
                <p class="err-msg" id="totp-err" role="alert" hidden></p>
              </div>
              ${changeDetails}
              <div class="m3-item" id="stepup-block" hidden>
                <div class="item-head">
                  <span class="item-icon accent">${KEY_SVG}</span>
                  <div class="item-copy">
                    <span class="item-title">${c.factorRequired}</span>
                    <span class="field-hint" id="stepup-note"></span>
                  </div>
                </div>
                <div class="item-body">
                  <div class="code-actions">
                    <button class="btn tonal sm" type="button" id="stepup-email-btn"><span class="spin" aria-hidden="true"></span><span class="btn-label">${c.factorEmailRequired}</span></button>
                    <button class="btn tonal sm" type="button" id="stepup-passkey-btn"><span class="spin" aria-hidden="true"></span><span class="btn-label">${c.factorPasskeyRequired}</span></button>
                  </div>
                  <div id="stepup-email-stage" hidden>
                    <div class="field">
                      <label for="stepup-code">${c.emailCode}</label>
                      <input id="stepup-code" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="6" pattern="[0-9]{6}" aria-invalid="false" data-error="stepup-code-err">
                      <span class="err-msg" id="stepup-code-err" hidden></span>
                    </div>
                    <button class="btn filled sm" type="button" id="stepup-code-submit"><span class="spin" aria-hidden="true"></span><span class="btn-label">${c.verifyNow}</span></button>
                  </div>
                  <p class="err-msg" id="stepup-err" hidden></p>
                </div>
              </div>
            </div>
          </section>
          <section class="m3-section" aria-labelledby="grp-linked">
            <h2 class="group-title" id="grp-linked">${c.sectionLinked}</h2>
            <div class="m3-group">
              <div class="m3-item">
                <div class="item-head">
                  <span class="item-icon">${LINK_ICON_SVG}</span>
                  <div class="item-copy">
                    <span class="item-title">${c.linkedTitle}</span>
                  </div>
                </div>
                <div class="linked" id="linked">
                  <p class="fine" id="oauth-links-status" role="status">${c.securityLoading}</p>
                  <button class="btn tonal sm oauth-links-retry" id="oauth-links-retry" type="button" hidden>${c.retry}</button>
                  <div class="linked" id="oauth-links-list" hidden></div>
                  <form class="auth-form oauth-confirm" id="oauth-link-confirm" method="post" hidden>
                    <div class="field">
                      <label id="oauth-link-confirm-label" for="oauth-link-password">${c.currentPassword}</label>
                      <input id="oauth-link-password" name="password" type="password" autocomplete="current-password" required>
                    </div>
                    <div class="form-actions">
                      <button class="btn tonal sm" id="oauth-link-confirm-submit" type="submit">${c.verifyNow}</button>
                      <button class="btn text sm" id="oauth-link-confirm-cancel" type="button">${c.securityCancel}</button>
                    </div>
                  </form>
                  <p class="err-msg" id="oauth-links-error" role="alert" hidden></p>
                </div>
              </div>
            </div>
          </section>
        </div>
        <div class="sess sess-card">
          <div class="sess-meta"><span class="live-dot" aria-hidden="true"></span><span id="sess-note"></span></div>
          <button class="btn outline full" type="button" id="signout-btn">${LOG_OUT_SVG}${c.signOut}</button>
        </div>
      </div>
    </div>
    <div class="view" data-view="bili-auth">
      <header class="oauth-choice-head">
        <div id="bili-provider-mark" aria-hidden="true"></div>
        <h2 id="bili-auth-title" tabindex="-1">${c.biliAuthLogin}</h2>
      </header>
      <div class="oauth-modes bili-methods" id="bili-methods" role="group" aria-label="${c.biliChooseMethod}" hidden>
        <button class="btn text" id="bili-method-danmaku" type="button" aria-pressed="false">${c.biliDanmaku}</button>
        <button class="btn text" id="bili-method-dm" type="button" aria-pressed="false">${c.biliDm}</button>
      </div>
      <div id="bili-challenge-panel" class="bili-challenge">
        <p id="bili-guidance" class="notice bili-guidance"></p>
        <div class="bili-code-card">
          <div class="bili-code-top"><label for="bili-code">${c.biliCode}</label></div>
          <div class="bili-code-row"><input id="bili-code" type="text" readonly autocomplete="off" spellcheck="false">
            <button class="btn tonal sm" id="bili-copy" type="button">${c.biliCopyCode}</button></div>
        </div>
        <p class="fine">${c.biliExactCode}</p>
        <a class="btn outline full" id="bili-destination" target="_blank" rel="noopener noreferrer"></a>
        <button class="btn filled full" id="bili-verify" type="button"><span class="spin" aria-hidden="true"></span><span class="btn-label">${c.biliVerify}</span></button>
      </div>
      <p id="bili-countdown" class="fine"></p>
      <p class="err-msg" id="bili-error" role="alert" hidden></p>
      <button class="btn tonal full" id="bili-renew" type="button" hidden>${c.biliRenew}</button>
      <button class="btn text full" id="bili-back" type="button">${c.biliBack}</button>
    </div>
    <div class="view${initialView === 'oauth-choice' ? ' on' : ''}" data-view="oauth-choice">
      <header class="oauth-choice-head">
        <div id="oauth-choice-provider-mark" aria-hidden="true" hidden></div>
        <h2 id="oauth-choice-title" tabindex="-1">${c.oauthChoiceHeading}</h2>
        <p class="fine" id="oauth-choice-identity" hidden></p>
      </header>
      <noscript><p class="notice">${c.noscript}</p></noscript>
      <p class="fine" id="oauth-choice-loading" role="status">${c.securityLoading}</p>
      <div class="oauth-modes" id="oauth-modes" role="tablist" aria-label="${c.oauthChoiceMode}" hidden>
        <button class="btn text" id="oauth-mode-bind" type="button" role="tab" aria-selected="true" aria-controls="oauth-bind-form">${c.oauthModeBind}</button>
        <button class="btn text" id="oauth-mode-create" type="button" role="tab" aria-selected="false" aria-controls="oauth-create-form" tabindex="-1"${options.registrationEnabled ? '' : ' hidden'}>${c.oauthModeCreate}</button>
      </div>
      <form class="auth-form" id="oauth-bind-form" method="post" role="tabpanel" aria-labelledby="oauth-mode-bind" hidden>
        <div class="field">
          <label for="oauth-bind-username">${c.oauthBindIdentifier}</label>
          <input id="oauth-bind-username" name="username" type="text" autocomplete="username" autocorrect="off" autocapitalize="none" spellcheck="false" enterkeyhint="next" maxlength="254" required>
        </div>
        <div class="field">
          <label for="oauth-bind-password">${c.password}</label>
          <div class="pw-wrap">
            <input id="oauth-bind-password" name="password" type="password" autocomplete="current-password" enterkeyhint="done" required>
            <div class="pw-actions"><button class="icon-btn" id="oauth-bind-passkey-btn" type="button" aria-label="${c.passkeyLogin}" title="${c.passkeyLogin}">${KEY_SVG}</button></div>
          </div>
        </div>
        <button class="btn filled full" id="oauth-bind-submit" type="submit"><span class="spin" aria-hidden="true"></span><span class="btn-label">${c.oauthBindSubmit}</span></button>
      </form>
      <form class="auth-form" id="oauth-create-form" method="post" role="tabpanel" aria-labelledby="oauth-mode-create" hidden>
        <div class="field">
          <label for="oauth-create-username">${c.username}</label>
          <span class="field-hint" id="oauth-create-username-hint">${c.usernameHint}</span>
          <input id="oauth-create-username" name="username" type="text" autocomplete="username" autocorrect="off" autocapitalize="none" spellcheck="false" enterkeyhint="next" minlength="3" maxlength="32" aria-describedby="oauth-create-username-hint" required>
        </div>
        <div class="field">
          <label for="oauth-create-name">${c.displayName}</label>
          <input id="oauth-create-name" name="displayName" type="text" autocomplete="nickname" enterkeyhint="done" minlength="2" maxlength="48" required>
        </div>
        ${options.oauthPending ? renderTos(options.tos, 'oauth-create-tos') : ''}
        <button class="btn filled full" id="oauth-create-submit" type="submit"><span class="spin" aria-hidden="true"></span><span class="btn-label">${c.oauthCreateSubmit}</span></button>
      </form>
      <button class="btn text full" id="oauth-choice-cancel" type="button">${c.oauthChoiceCancel}</button>
    </div>
    <div class="view${initialView === 'passkey' ? ' on' : ''}" data-view="passkey">
      <div class="err">
        <div class="state-icon">${KEY_SVG}</div>
        <h2 id="two-factor-title" tabindex="-1">${c.twoFactorTitle}</h2>
        <p id="two-factor-loading" role="status">${c.securityLoading}</p>
        <div class="auth-form second-factor" id="passkey-2fa-stage" hidden>
          <p>${c.passkeyBody}</p>
          <button class="btn filled full" type="button" id="passkey-verify-btn"><span class="spin" aria-hidden="true"></span><span class="btn-label">${c.passkeyVerify}</span></button>
        </div>
        <form class="auth-form second-factor" id="totp-2fa-form" hidden>
          <p>${c.twoFactorTotpBody}</p>
          ${codeField('totp-2fa-code', c.totpCode)}
          <button class="btn filled full" type="submit">${c.totpVerify}</button>
        </form>
        <button class="btn text" type="button" id="two-factor-switch" hidden>${c.twoFactorUseTotp}</button>
        <p class="err-msg" id="passkey-err" role="alert" hidden></p>
        <button class="btn text" type="button" id="passkey-cancel">${c.passkeyCancel}</button>
      </div>
    </div>
    <div class="view" data-view="down">
      <div class="err">
        <div class="state-icon">${WARN_SVG}</div>
        <h2 id="down-title">${c.downTitle}</h2>
        <p>${c.downBody}</p>
        <button class="btn filled full" type="button" id="retry-btn"><span class="spin" aria-hidden="true"></span><span class="btn-label">${c.retry}</span></button>
      </div>
    </div>
    <p id="status" role="status" aria-live="polite" hidden></p>
  </section>
</main>
<div id="field-announcer" class="visually-hidden" aria-live="polite"></div>
<div class="toast-host" id="toasts" role="status" aria-live="polite"></div>
</body>
</html>
`;
}
