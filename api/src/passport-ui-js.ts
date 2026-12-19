// Passport 外置 JS（zero-inline：经 hash 命名外置 serve）。
// 文案/错误表/平台标签由装配器以 JSON 注入，单一事实来源 passport-copy.ts。
// pinned 契约保持：#login-form、input[name=username|password]、button[type=submit]、
// body[data-next|data-registration|data-reset]。
export const PASSPORT_JS = `(() => {
  'use strict';
  const COPY = __COPY__;
  const EMAIL_CONTRACT = { contractVersion: 'lwcc.community.v2', schemaVersion: 'lwcc.identity.email.v1' };
  const ERRORS = __ERRORS__;
  const LABELS = __LABELS__;
  const providerIconPaths = new Map(Object.entries(__PROVIDER_ICON_PATHS__));
  const GENERIC = __GENERIC__;
  const body = document.body;
  const next = body.getAttribute('data-next') || '/';
  const registrationEnabled = body.getAttribute('data-registration') !== 'false';
  const page = body.getAttribute('data-page') || 'login';
  const status = document.getElementById('status');
  const announcer = document.getElementById('field-announcer');
  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => Array.prototype.slice.call((r || document).querySelectorAll(s));
  const byId = (id) => document.getElementById(id);
  const showMessage = (el, message = '') => { el.textContent = message; el.hidden = !message; };
  const networkMenu = byId('network-menu-btn');
  const networkDropdown = byId('network-dropdown');
  if (networkMenu && networkDropdown) {
    const setMenu = (open, focus) => {
      networkDropdown.hidden = !open;
      networkMenu.setAttribute('aria-expanded', String(open));
      if (focus) (open ? $('[role="menuitem"]', networkDropdown) : networkMenu).focus();
    };
    networkMenu.addEventListener('click', () => setMenu(networkDropdown.hidden, networkDropdown.hidden));
    networkMenu.addEventListener('keydown', (event) => {
      if (event.isComposing || event.keyCode === 229 || !['ArrowDown', 'ArrowUp'].includes(event.key)) return;
      event.preventDefault();
      setMenu(true, true);
    });
    document.addEventListener('click', (event) => {
      if (!networkMenu.closest('.network-nav').contains(event.target)) setMenu(false, false);
    });
    document.addEventListener('focusin', (event) => {
      if (!networkMenu.closest('.network-nav').contains(event.target)) setMenu(false, false);
    });
    document.addEventListener('keydown', (event) => {
      if (event.isComposing || event.keyCode === 229 || event.key !== 'Escape' || networkDropdown.hidden) return;
      event.preventDefault();
      setMenu(false, true);
    });
  }
  const say = (message, kind) => {
    if (!status) return;
    if (!message) {
      status.textContent = '';
      status.removeAttribute('data-kind');
      status.hidden = true;
      return;
    }
    status.textContent = message;
    status.setAttribute('data-kind', kind || 'info');
    status.hidden = false;
  };
  const toast = (message, kind) => {
    const host = document.getElementById('toasts');
    if (!host) return;
    const el = document.createElement('div');
    el.className = 'toast';
    if (kind) el.setAttribute('data-kind', kind);
    el.textContent = message;
    host.append(el);
    setTimeout(() => el.remove(), 3200);
  };
  const errorCode = (data) => (data?.error || data)?.detailCode || (data?.error || data)?.code;
  const errorText = (data) => {
    const error = data && (data.error || data);
    const code = errorCode(data);
    // Email verification also uses invalid_code in JSON responses.
    const messageCode = code === 'invalid_code' ? 'INVALID_CODE' : code;
    if (messageCode && Object.hasOwn(ERRORS, messageCode)) return ERRORS[messageCode];
    if (code === 'provider_disabled' && error.message) return error.message;
    return GENERIC;
  };
  const post = async (path, payload, extraHeaders, signal) => {
    const response = await fetch(path, {
      method: 'POST', credentials: 'same-origin', signal,
      headers: { 'Content-Type': 'application/json', ...(extraHeaders || {}) }, body: JSON.stringify(payload),
    });
    let data = null;
    try { data = await response.json(); } catch (e) { /* non-JSON body */ }
    return { response, data };
  };
  const get = async (path, extraHeaders, signal) => {
    const response = await fetch(path, { credentials: 'same-origin', signal, headers: { Accept: 'application/json', ...extraHeaders } });
    return { response, data: await response.json().catch(() => null) };
  };
  const stepUpHeader = (proof) => ({ 'X-LWCC-Account-StepUp': JSON.stringify({ proofs: [proof] }) });
  const capFrames = new Map($$('.cap-frame').map((frame) => [frame, { token: '' }]));
  if (capFrames.size) {
    window.addEventListener('message', async (event) => {
      const frame = [...capFrames.keys()].find((item) => event.origin === item.dataset.capOrigin && event.source === item.contentWindow);
      if (!frame || !event.data || typeof event.data !== 'object') return;
      const data = event.data;
      const state = capFrames.get(frame);
      if (data.type === 'lwcc-cap-token') {
        state.token = typeof data.token === 'string' && data.token.length <= 16384 ? data.token : '';
        return;
      }
      if (data.type !== 'lwcc-cap-request' || !Number.isSafeInteger(data.id)) return;
      const challenge = data.path === '/challenge' || data.path === '/challenge?wasm=0';
      if (!challenge && (data.path !== '/redeem' || typeof data.body !== 'string' || data.body.length > 65536)) return;
      let status = 503;
      let body = '{"error":"Cap verification unavailable"}';
      try {
        // Use the Passport origin for the Cap service's existing site-origin check.
        const url = frame.dataset.capOrigin + '/' + encodeURIComponent(frame.dataset.capSite) + data.path;
        const response = await fetch(url, {
          method: 'POST', credentials: 'omit', cache: 'no-store', redirect: 'manual', signal: AbortSignal.timeout(15000),
          ...(challenge ? {} : { headers: { 'Content-Type': 'application/json' }, body: data.body }),
        });
        if (response.status >= 200 && response.headers.get('Content-Type')?.includes('application/json')) {
          body = await response.text();
          status = response.status;
        }
      } catch { /* The frame presents a retryable verification error. */ }
      frame.contentWindow?.postMessage({ type: 'lwcc-cap-response', id: data.id, status, body }, frame.dataset.capOrigin);
    });
    for (const frame of capFrames.keys()) {
      const query = new URLSearchParams({ site: frame.dataset.capSite, parent: location.origin });
      frame.src = frame.dataset.capOrigin + '/passport-frame?' + query;
    }
  }
  const capFor = (form) => {
    const frame = $('.cap-frame', form);
    if (!frame) return {};
    const token = capFrames.get(frame)?.token;
    if (!token) { say(ERRORS.captcha_failed, 'error'); return null; }
    return { frame, headers: { 'X-LWCC-Cap-Token': token } };
  };
  const postWithCap = async (path, payload, cap) => {
    try { return await post(path, payload, cap.headers); }
    finally {
      if (cap.frame) {
        capFrames.get(cap.frame).token = '';
        cap.frame.contentWindow?.postMessage({ type: 'lwcc-cap-reset' }, cap.frame.dataset.capOrigin);
      }
    }
  };
  const makeKeyIcon = () => {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('aria-hidden', 'true');
    const c = document.createElementNS(ns, 'circle');
    c.setAttribute('cx', '8'); c.setAttribute('cy', '14'); c.setAttribute('r', '4');
    const p = document.createElementNS(ns, 'path');
    p.setAttribute('d', 'M10.8 11.2L20 2M16 6l3 3M18 4l2 2');
    svg.append(c, p);
    return svg;
  };
  // ── appearance (theme mode + light palette; Cookie + localStorage sync) ──
  const root = document.documentElement;
  const APPEARANCE_COOKIE = 'lwcc_appearance';
  const APPEARANCE_STORAGE = 'lwcc_appearance';
  const LEGACY_THEME_KEY = 'lwcc-passport-theme';
  const LEGACY_PALETTE_KEY = 'lwcc.nautical-palette.v1';
  const MODES = ['auto', 'day', 'night'];
  const LIGHT_PALETTES = ['bad-aqua', 'bon-voyage'];
  const themeBtn = document.getElementById('theme-btn');
  const paletteBtn = document.getElementById('palette-btn');
  const schemeMeta = document.querySelector('meta[name="color-scheme"]');
  const themeColorMeta = document.querySelector('meta[name="theme-color"]');
  const darkScheme = window.matchMedia('(prefers-color-scheme: dark)');
  const isLivewithHost = (() => {
    const host = location.hostname;
    return host === 'livewith.cc' || host.endsWith('.livewith.cc');
  })();
  const themeLabel = (mode) => mode === 'day' ? COPY.themeDay : mode === 'night' ? COPY.themeNight : COPY.themeAuto;
  const paletteLabel = (palette) => palette === 'bon-voyage' ? COPY.paletteBonVoyage : COPY.paletteBadAqua;
  const normalizeAppearance = (input) => {
    const mode = MODES.includes(input && input.mode) ? input.mode : 'auto';
    const lightPalette = LIGHT_PALETTES.includes(input && input.lightPalette) ? input.lightPalette : 'bad-aqua';
    return { mode, lightPalette };
  };
  const readCookie = (name) => {
    // NOTE: PASSPORT_JS is itself a template literal — never write \${...} here.
    const cookieSource = document['cookie'] || '';
    const parts = cookieSource.split(';');
    for (let i = 0; i < parts.length; i += 1) {
      const part = parts[i].trim();
      if (!part.startsWith(name + '=')) continue;
      try { return decodeURIComponent(part.slice(name.length + 1)); } catch (e) { return part.slice(name.length + 1); }
    }
    return null;
  };
  const writeAppearanceCookie = (pref) => {
    const value = encodeURIComponent(JSON.stringify({ mode: pref.mode, lightPalette: pref.lightPalette }));
    let cookie = APPEARANCE_COOKIE + '=' + value + '; Path=/; Max-Age=31536000; SameSite=Lax';
    if (isLivewithHost) cookie += '; Domain=.livewith.cc; Secure';
    document.cookie = cookie;
  };
  const persistLocal = (pref) => {
    try { localStorage.setItem(APPEARANCE_STORAGE, JSON.stringify(pref)); } catch (e) { /* storage blocked */ }
    try { localStorage.setItem(LEGACY_THEME_KEY, pref.mode); } catch (e) { /* storage blocked */ }
    try {
      localStorage.setItem(LEGACY_PALETTE_KEY, JSON.stringify({
        version: 1,
        lightPalette: pref.lightPalette,
        lockedNight: pref.mode === 'night',
        followSystem: pref.mode === 'auto',
      }));
    } catch (e) { /* storage blocked */ }
  };
  const readLegacyAppearance = () => {
    let mode = 'auto';
    let lightPalette = 'bad-aqua';
    try {
      const legacyTheme = localStorage.getItem(LEGACY_THEME_KEY);
      if (MODES.includes(legacyTheme)) mode = legacyTheme;
    } catch (e) { /* storage blocked */ }
    try {
      const raw = localStorage.getItem(LEGACY_PALETTE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === 'object') {
          if (LIGHT_PALETTES.includes(parsed.lightPalette)) lightPalette = parsed.lightPalette;
          if (parsed.lockedNight === true) mode = 'night';
          else if (parsed.followSystem === true) mode = 'auto';
          else if (LIGHT_PALETTES.includes(parsed.lightPalette) || parsed.followSystem === false) mode = mode === 'night' ? 'night' : 'day';
        }
      }
    } catch (e) { /* storage blocked */ }
    return { mode, lightPalette };
  };
  const readStoredAppearance = () => {
    const cookieRaw = readCookie(APPEARANCE_COOKIE);
    if (cookieRaw) {
      try { return normalizeAppearance(JSON.parse(cookieRaw)); } catch (e) { /* fall through */ }
    }
    try {
      const stored = localStorage.getItem(APPEARANCE_STORAGE);
      if (stored) return normalizeAppearance(JSON.parse(stored));
    } catch (e) { /* fall through */ }
    return normalizeAppearance(readLegacyAppearance());
  };
  const readAppearancePreview = (stored) => {
    const params = new URLSearchParams(location.search);
    const palette = params.get('palette');
    if (LIGHT_PALETTES.includes(palette)) return { mode: 'day', lightPalette: palette };
    if (palette === 'ahead-flank' || params.get('theme') === 'night') return { ...stored, mode: 'night' };
    if (params.get('theme') === 'day') return { mode: 'day', lightPalette: 'bad-aqua' };
    return null;
  };
  const syncPalette = () => {
    const dark = appearance.mode === 'night' || (appearance.mode === 'auto' && darkScheme.matches);
    root.setAttribute('data-palette', dark ? 'ahead-flank' : appearance.lightPalette);
    // In Passport --surface is the page background; --s-lowest is the paper.
    if (themeColorMeta) themeColorMeta.content = getComputedStyle(root).getPropertyValue('--surface').trim();
  };
  const applyAppearance = (next) => {
    appearance = normalizeAppearance(next);
    root.setAttribute('data-theme', appearance.mode);
    syncPalette();
    if (schemeMeta) schemeMeta.setAttribute('content', appearance.mode === 'day' ? 'light' : appearance.mode === 'night' ? 'dark' : 'light dark');
    if (themeBtn) {
      const label = themeLabel(appearance.mode);
      themeBtn.setAttribute('aria-label', label);
      themeBtn.setAttribute('title', label);
    }
    if (paletteBtn) {
      paletteBtn.disabled = appearance.mode === 'night';
      if (paletteBtn.disabled) paletteBtn.setAttribute('aria-disabled', 'true');
      else paletteBtn.removeAttribute('aria-disabled');
      paletteBtn.setAttribute('data-palette-option', appearance.lightPalette);
      const label = paletteBtn.disabled ? COPY.paletteDisabledInNight : paletteLabel(appearance.lightPalette);
      paletteBtn.setAttribute('aria-label', label);
      paletteBtn.title = label;
    }
  };
  let appearanceEdited = false;
  const saveAppearance = (next, { syncRemote, instant } = { syncRemote: true, instant: false }) => {
    if (syncRemote) appearanceEdited = true;
    if (instant) root.classList.add('theme-switching');
    applyAppearance(next);
    if (instant) {
      void root.offsetHeight;
      requestAnimationFrame(() => root.classList.remove('theme-switching'));
    }
    writeAppearanceCookie(appearance);
    persistLocal(appearance);
    if (syncRemote && body.getAttribute('data-user')) {
      fetch('/api/auth/appearance', {
        method: 'PUT',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify(appearance),
      }).catch(() => { /* non-blocking */ });
    }
  };
  let appearance = readStoredAppearance();
  // Read the URL once; a preview never writes preferences or changes auth parameters.
  const preview = readAppearancePreview(appearance);
  applyAppearance(preview || appearance);
  if (!preview) {
    writeAppearanceCookie(appearance);
    persistLocal(appearance);
  }
  darkScheme.addEventListener('change', () => {
    if (appearance.mode === 'auto') syncPalette();
  });
  if (themeBtn) themeBtn.addEventListener('click', () => {
    const mode = appearance.mode === 'auto' ? 'day' : appearance.mode === 'day' ? 'night' : 'auto';
    saveAppearance({ mode, lightPalette: appearance.lightPalette }, { syncRemote: true, instant: true });
  });
  if (paletteBtn) paletteBtn.addEventListener('click', () => {
    if (appearance.mode === 'night') return;
    const lightPalette = appearance.lightPalette === 'bad-aqua' ? 'bon-voyage' : 'bad-aqua';
    saveAppearance({ mode: appearance.mode, lightPalette }, { syncRemote: true, instant: true });
  });
  if (!preview && body.getAttribute('data-user')) {
    fetch('/api/auth/appearance', { credentials: 'same-origin', headers: { Accept: 'application/json' } })
      .then(async (response) => {
        if (!response.ok) return;
        const data = await response.json().catch(() => null);
        if (!data || appearanceEdited) return;
        saveAppearance(data, { syncRemote: false });
      })
      .catch(() => { /* keep local preference */ });
  }
  // ── views ──
  let activeView = ($('.view.on') && $('.view.on').getAttribute('data-view')) || 'guest';
  const trigger = byId('mobile-login-trigger');
  const panel = byId('panel');
  let mobileLoginAnimations = [];
  const commitMobileLogin = () => {
    body.setAttribute('data-mobile-login', 'open');
    trigger?.setAttribute('aria-expanded', 'true');
    panel.inert = false;
    mobileLoginAnimations.forEach((animation) => animation.cancel());
    mobileLoginAnimations = [];
  };
  trigger?.addEventListener('click', async () => {
    if (activeView !== 'guest' || body.getAttribute('data-mobile-login') !== 'cover') return;
    const focusLogin = () => byId('login-username')?.focus({ preventScroll: true });
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches || !panel.animate) {
      commitMobileLogin();
      focusLogin();
      return;
    }
    const btnRect = trigger.getBoundingClientRect();
    body.setAttribute('data-mobile-login', 'opening');
    trigger.setAttribute('aria-expanded', 'true');
    panel.inert = true;
    try {
      const panelRect = panel.getBoundingClientRect();
      const panelRadius = Number.parseFloat(getComputedStyle(panel).borderTopLeftRadius);
      const startRadius = Math.min(Math.round(btnRect.height / 2), panelRadius);
      const dy = btnRect.top + btnRect.height / 2 - panelRect.top - panelRect.height / 2;
      // Keep the whole trigger inside the translated panel before clipping it.
      const offsetY = Math.min(btnRect.top - panelRect.top,
        Math.max(btnRect.bottom - panelRect.bottom, Math.round(dy * 0.15)));
      const topInset = btnRect.top - panelRect.top - offsetY;
      const rightInset = panelRect.right - btnRect.right;
      const bottomInset = panelRect.bottom + offsetY - btnRect.bottom;
      const leftInset = btnRect.left - panelRect.left;
      const easing = 'cubic-bezier(0.31, 0.94, 0.34, 1)';

      mobileLoginAnimations.push(trigger.animate([
        { opacity: 1 }, { opacity: 0 },
      ], { duration: 160, easing, fill: 'both' }));
      for (const el of $$('.intro-kicker, .intro-copy, .gallery-frame')) {
        mobileLoginAnimations.push(el.animate([
          { opacity: 1, translate: '0' }, { opacity: 0, translate: '0 -8px' },
        ], { duration: 200, easing, fill: 'both' }));
      }
      mobileLoginAnimations.push(panel.animate([
        {
          clipPath: 'inset(' + topInset + 'px ' + rightInset + 'px ' + bottomInset + 'px ' + leftInset + 'px round ' + startRadius + 'px)',
          transform: 'translateY(' + offsetY + 'px)', opacity: 0.96,
        },
        { clipPath: 'inset(0px 0px 0px 0px round ' + panelRadius + 'px)', transform: 'translateY(0px)', opacity: 1 },
      ], { duration: 420, easing: 'cubic-bezier(0.22, 1, 0.36, 1)', fill: 'both' }));
      for (const el of $$('.panel-head, .view.on', panel)) {
        mobileLoginAnimations.push(el.animate([
          { opacity: 0, translate: '0 10px' }, { opacity: 1, translate: '0' },
        ], { delay: 100, duration: 240, easing, fill: 'both' }));
      }
      await Promise.allSettled(mobileLoginAnimations.map((animation) => animation.finished));
    } finally {
      if (body.getAttribute('data-mobile-login') === 'opening') {
        commitMobileLogin();
        if (activeView === 'guest') focusLogin();
      }
    }
  });
  const setView = (name) => {
    if (activeView !== name) say('');
    activeView = name;
    body.setAttribute('data-active-view', name);
    if (name !== 'guest') commitMobileLogin();
    const hideTitle = name === 'down' ? 'down-title' : name === 'passkey' ? 'two-factor-title'
      : name === 'oauth-choice' ? 'oauth-choice-title'
      : name === 'bili-auth' ? 'bili-auth-title'
      : page === 'reset' && byId('reset-not-ready')?.hidden === false ? 'reset-not-ready-title' : '';
    if (hideTitle) body.setAttribute('data-hide-panel-head', 'true');
    else body.removeAttribute('data-hide-panel-head');
    byId('panel').setAttribute('aria-labelledby', hideTitle || 'panel-title');
    $$('.view').forEach((v) => v.classList.toggle('on', v.getAttribute('data-view') === name));
    const title = document.getElementById('panel-title');
    const sub = document.getElementById('panel-sub');
    if (name === 'down') {
      if (title) title.textContent = COPY.panelDown;
      if (sub) sub.textContent = COPY.subDown;
    } else if (name === 'user') {
      if (title) title.textContent = COPY.panelUser;
      if (sub) sub.textContent = COPY.subUser;
    } else if (name === 'passkey') {
      if (title) title.textContent = COPY.panel2fa;
      if (sub) sub.textContent = COPY.sub2fa;
    } else {
      if (title) title.textContent = page === 'register' ? COPY.panelRegister : page === 'reset' ? COPY.panelReset : COPY.panelLogin;
      if (sub) sub.textContent = page === 'register' ? COPY.subRegister : page === 'reset' ? COPY.subReset : COPY.subLogin;
    }
  };
  const load = async () => {
    try {
      const response = await fetch('/api/auth/session', { credentials: 'same-origin', headers: { Accept: 'application/json' } });
      if (!response.ok) throw new Error('session face unavailable');
      setView('guest');
      return true;
    } catch (e) {
      setView('down');
      return false;
    }
  };
  const retry = document.getElementById('retry-btn');
  const busy = (btn, on, busyLabel, idleLabel) => {
    if (!btn) return;
    btn.disabled = on;
    if (on) btn.setAttribute('aria-busy', 'true'); else btn.removeAttribute('aria-busy');
    const lbl = btn.querySelector('.btn-label');
    if (lbl && busyLabel && idleLabel) lbl.textContent = on ? busyLabel : idleLabel;
  };
  if (retry) retry.addEventListener('click', async () => {
    say('');
    busy(retry, true, COPY.retrying, COPY.retry);
    await load();
    busy(retry, false, COPY.retrying, COPY.retry);
  });
  // ── 登录平台 ──
  const platforms = document.getElementById('platforms');
  const authDivider = document.getElementById('auth-divider');
  let providers = [];
  try { providers = JSON.parse(body.getAttribute('data-providers') || '[]'); } catch (e) { providers = []; }
  const makeProviderMark = (id) => {
    const mk = document.createElement('span');
    const src = providerIconPaths.get(id);
    mk.className = src ? 'mk provider-mark' : 'mk';
    mk.setAttribute('aria-hidden', 'true');
    if (src) {
      const img = document.createElement('img');
      img.alt = '';
      img.setAttribute('aria-hidden', 'true');
      img.draggable = false;
      img.src = src;
      mk.append(img);
    } else {
      mk.textContent = String(id).slice(0, 2).toUpperCase();
    }
    return mk;
  };
  const makePlat = (p, layout) => {
    const label = LABELS[p.id];
    const action = COPY.platformContinue.replace('{label}', label);
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'plat' + (layout === 'pair' ? ' plat-compact' : layout === 'icons' ? ' plat-tile' : '');
    btn.setAttribute('data-provider', p.id);
    btn.setAttribute('aria-label', action);
    btn.title = action;
    const text = document.createElement('span');
    text.className = 'plat-label';
    text.textContent = layout === 'single' ? action : label;
    btn.append(makeProviderMark(p.id), text);
    btn.addEventListener('click', async () => {
      btn.disabled = true;
      try {
        if (p.id === 'bilibili' && p.mode === 'bili_auth') {
          await openBiliAuth('login');
          return;
        }
        const { response, data } = await post('/api/auth/sign-in/social', { provider: p.id, callbackURL: next });
        if (response.ok && data && data.url) { window.location.assign(data.url); return; }
        toast(errorText(data), 'error');
      } catch (e) { toast(e instanceof PassportUiError ? e.message : COPY.networkError, 'error'); }
      finally { btn.disabled = false; }
    });
    return btn;
  };
  if (platforms) {
    const enabled = providers.filter((p) => p.enabled && Object.hasOwn(LABELS, p.id));
    if (enabled.length) {
      const layout = enabled.length === 1 ? 'single' : enabled.length === 2 ? 'pair' : 'icons';
      platforms.setAttribute('data-layout', layout);
      platforms.replaceChildren(...enabled.map((p) => makePlat(p, layout)));
      platforms.hidden = false;
      if (authDivider) authDivider.hidden = false;
    }
  }
  // ── login / register are separate pages ──
  const loginForm = document.getElementById('login-form');
  const registerForm = document.getElementById('register-form');
  if (!registrationEnabled) {
    const note = document.getElementById('register-closed');
    if (note) note.hidden = false;
    if (registerForm) $$('input, button', registerForm).forEach((el) => { el.disabled = true; });
  }
  // ── password visibility (scoped to nearest .pw-wrap so multi-field forms toggle independently) ──
  $$('.pw-toggle').forEach((btn) => {
    btn.addEventListener('click', () => {
      const wrap = btn.closest('.pw-wrap');
      const input = wrap && wrap.querySelector('input');
      if (!input) return;
      const show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      btn.setAttribute('aria-pressed', String(show));
      btn.setAttribute('aria-label', show ? COPY.hidePassword : COPY.showPassword);
    });
  });
  // ── accessible validation + :user-invalid sync + IME guard ──
  const composing = new WeakSet();
  const dirtyState = new WeakMap();
  const flagged = new WeakSet();
  const announced = new WeakSet();
  let announceTimer;
  let announcedField;
  const linkError = (input, shown) => {
    const errorId = input.dataset ? input.dataset.error : input.getAttribute('data-error');
    if (!errorId) return;
    const ids = (input.getAttribute('aria-describedby') || '').split(/\\s+/).filter((id) => id && id !== errorId);
    if (shown) ids.push(errorId);
    if (ids.length) input.setAttribute('aria-describedby', ids.join(' '));
    else input.removeAttribute('aria-describedby');
  };
  const showFieldError = (input, message) => {
    input.setAttribute('aria-invalid', 'true');
    const errorId = input.dataset ? input.dataset.error : input.getAttribute('data-error');
    const err = errorId && document.getElementById(errorId);
    if (err) { err.textContent = message; err.hidden = false; }
    linkError(input, true);
  };
  const clearFieldError = (input) => {
    input.setAttribute('aria-invalid', 'false');
    input.classList.remove('user-invalid-fallback');
    const errorId = input.dataset ? input.dataset.error : input.getAttribute('data-error');
    const err = errorId && document.getElementById(errorId);
    if (err) { err.textContent = ''; err.hidden = true; }
    linkError(input, false);
  };
  const announceError = (input, message) => {
    if (!announcer || !message) return;
    const labelEl = input.labels && input.labels[0];
    const prefix = labelEl ? labelEl.textContent.trim() + '：' : '';
    clearTimeout(announceTimer);
    announcer.textContent = '';
    announcedField = input;
    announceTimer = setTimeout(() => { announcer.textContent = prefix + message; }, 400);
  };
  const validityMessage = (input) => {
    const v = input.validity;
    if (!v || v.valid) return '';
    if (v.valueMissing) return input.name === 'tosAccepted' ? COPY.tosRequired : COPY.valRequired;
    if (v.typeMismatch && input.type === 'email') return COPY.valEmail;
    if (v.tooShort && input.minLength > 0) return COPY.valMinLength.replace('{min}', String(input.minLength));
    return COPY.valInvalid;
  };
  const supportsUserInvalid = typeof CSS !== 'undefined' && CSS.supports && CSS.supports('selector(:user-invalid)');
  const isFieldUserInvalid = (input) => {
    if (supportsUserInvalid) return input.matches(':user-invalid');
    const st = dirtyState.get(input);
    return Boolean(st && st.hasBlurred && st.hasInteracted && !input.validity.valid);
  };
  const syncAria = (input, announce) => {
    if (!input || !input.matches || !input.matches('input') || input.type === 'file') return;
    const invalid = isFieldUserInvalid(input);
    if (invalid) {
      const msg = validityMessage(input);
      if (!supportsUserInvalid) input.classList.add('user-invalid-fallback');
      showFieldError(input, msg);
      flagged.add(input);
      if (announce && !announced.has(input)) {
        announceError(input, msg);
        announced.add(input);
      }
    } else if (flagged.has(input) || input.getAttribute('aria-invalid') !== 'true') {
      clearFieldError(input);
      flagged.delete(input);
      announced.delete(input);
      if (announcedField === input && announcer) {
        clearTimeout(announceTimer);
        announcer.textContent = '';
      }
    }
  };
  $$('form input').forEach((input) => {
    if (input.type !== 'file' && !input.hasAttribute('aria-invalid')) input.setAttribute('aria-invalid', 'false');
    input.addEventListener('compositionstart', () => composing.add(input));
    input.addEventListener('compositionend', () => composing.delete(input));
    input.addEventListener('input', () => {
      if (input.type === 'file') {
        clearFieldError(input);
        return;
      }
      const st = dirtyState.get(input) || { hasInteracted: false, hasBlurred: false };
      st.hasInteracted = true;
      dirtyState.set(input, st);
      if (input.getAttribute('aria-invalid') === 'true' && !flagged.has(input)) {
        clearFieldError(input);
      } else if (flagged.has(input) || st.hasBlurred) {
        syncAria(input, false);
      }
      say('');
    });
    input.addEventListener('blur', () => {
      if (input.type === 'file') return;
      const st = dirtyState.get(input) || { hasInteracted: false, hasBlurred: false };
      st.hasBlurred = true;
      dirtyState.set(input, st);
      if (st.hasInteracted) syncAria(input, true);
    });
    input.addEventListener('invalid', (event) => {
      if (input.name === 'tosAccepted') {
        event.preventDefault();
        showFieldError(input, COPY.tosRequired);
        input.focus();
        return;
      }
      dirtyState.set(input, { hasInteracted: true, hasBlurred: true });
      announced.add(input);
      syncAria(input, false);
    });
  });
  document.addEventListener('reset', (event) => {
    const form = event.target;
    if (!form || !form.elements) return;
    setTimeout(() => {
      Array.prototype.slice.call(form.elements).forEach((el) => {
        if (el.tagName === 'INPUT') {
          dirtyState.delete(el);
          flagged.delete(el);
          announced.delete(el);
          clearFieldError(el);
        }
      });
    });
  }, true);
  const fieldError = (form, name, message) => {
    const input = form.querySelector('input[name="' + name + '"]');
    if (!input) { say(message, 'error'); return; }
    flagged.delete(input);
    showFieldError(input, message);
    say('');
    input.focus();
  };
  const tosConsent = (form) => {
    const checkbox = $('input[name="tosAccepted"]', form);
    if (!checkbox) return {};
    if (checkbox.checked) return { tosAccepted: true };
    fieldError(form, 'tosAccepted', COPY.tosRequired);
    return null;
  };
  const routeError = (form, data, fallbackField) => {
    const error = data && (data.error || data);
    const code = error && (error.detailCode || error.code);
    const message = errorText(data);
    const fieldByCode = {
      INVALID_USERNAME_OR_PASSWORD: 'password',
      INVALID_PASSWORD: 'password',
      INVALID_USERNAME: 'username',
      USER_ALREADY_EXISTS: 'username',
      INVALID_DISPLAY_NAME: 'name',
      INVALID_EMAIL: 'email',
      SYNTHETIC_EMAIL_NOT_USABLE: 'email',
      tos_consent_required: 'tosAccepted',
    };
    const field = fieldByCode[code] || fallbackField;
    if (field) fieldError(form, field, message); else say(message, 'error');
  };
  // ── login ──
  if (loginForm) loginForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    if ($$('input', loginForm).some((input) => composing.has(input))) { say(COPY.composing, 'info'); return; }
    const username = loginForm.querySelector('input[name="username"]').value;
    const password = loginForm.querySelector('input[name="password"]').value;
    const btn = loginForm.querySelector('button[type="submit"]');
    if (btn.disabled) return;
    const cap = capFor(loginForm);
    if (!cap) return;
    busy(btn, true);
    say(COPY.signingIn, 'info');
    try {
      const { response, data } = await postWithCap('/api/auth/sign-in/username', { username, password }, cap);
      if (response.ok && data && data.twoFactorRedirect) { await openTwoFactor(data.methods); busy(btn, false); return; }
      if (response.ok) { say(COPY.signedIn, 'ok'); window.location.assign(next); return; }
      routeError(loginForm, data, 'password');
    } catch (e) { say(COPY.networkError, 'error'); }
    busy(btn, false);
  });
  // ── register (EMAIL_VERIFICATION_FREEZE §2: verify-then-create) ──
  const registerCodeForm = document.getElementById('register-code-form');
  let pendingRegistration = null; // { username, name, email, password } kept in memory only
  let resendTimer = null;
  const startResendCountdown = (seconds) => {
    const resendBtn = document.getElementById('reg-resend');
    if (!resendBtn) return;
    let left = seconds;
    resendBtn.disabled = true;
    const label = resendBtn.querySelector('.btn-label');
    const tick = () => {
      if (label) label.textContent = COPY.resendWait.replace('{seconds}', String(left));
      if (left <= 0) {
        clearInterval(resendTimer); resendTimer = null;
        resendBtn.disabled = false;
        if (label) label.textContent = COPY.resendCode;
        return;
      }
      left -= 1;
    };
    tick();
    resendTimer = setInterval(tick, 1000);
  };
  if (registerForm) registerForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    if ($$('input', registerForm).some((input) => composing.has(input))) { say(COPY.composing, 'info'); return; }
    if (!registrationEnabled) { say(COPY.registrationClosed, 'error'); return; }
    const consent = tosConsent(registerForm);
    if (!consent) return;
    const username = registerForm.querySelector('input[name="username"]').value;
    const name = registerForm.querySelector('input[name="name"]').value;
    const email = registerForm.querySelector('input[name="email"]').value;
    const password = registerForm.querySelector('input[name="password"]').value;
    const confirm = registerForm.querySelector('input[name="confirmPassword"]');
    if (confirm && confirm.value !== password) { fieldError(registerForm, 'confirmPassword', COPY.confirmMismatch); return; }
    const btn = registerForm.querySelector('button[type="submit"]');
    const cap = capFor(registerForm);
    if (!cap || btn.disabled) return;
    busy(btn, true);
    say(COPY.creating, 'info');
    try {
      const { response, data } = await postWithCap('/api/auth/sign-up/email', { username, name, email, password, ...consent }, cap);
      if (response.ok && data && data.emailVerificationPending) {
        pendingRegistration = { username, name, email, password };
        say('');
        registerForm.hidden = true;
        if (registerCodeForm) {
          registerCodeForm.hidden = false;
          const codeBody = document.getElementById('register-code-body');
          if (codeBody) codeBody.textContent = COPY.registerCodeBody.replace('{email}', email);
          const codeInput = document.getElementById('reg-code');
          if (codeInput) codeInput.value = '';
          startResendCountdown(60);
          if (codeInput) codeInput.focus();
        }
        busy(btn, false);
        return;
      }
      if (response.ok && data && data.twoFactorRedirect) { say(COPY.passkeyPending, 'error'); busy(btn, false); return; }
      if (response.ok) { say(COPY.created, 'ok'); window.location.assign(next); return; }
      routeError(registerForm, data, null);
    } catch (e) { say(COPY.networkError, 'error'); }
    busy(btn, false);
  });
  if (registerCodeForm) registerCodeForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (!pendingRegistration) { say(COPY.networkError, 'error'); return; }
    const codeInput = registerCodeForm.querySelector('input[name="code"]');
    const code = codeInput ? codeInput.value.trim() : '';
    if (!/^[0-9]{6}$/.test(code)) { fieldError(registerCodeForm, 'code', COPY.valInvalid); return; }
    const btn = registerCodeForm.querySelector('button[type="submit"]');
    busy(btn, true);
    say(COPY.verifyingEmail, 'info');
    try {
      const { response, data } = await post('/api/auth/email-register/verify', { code, password: pendingRegistration.password });
      if (response.ok) { say(COPY.created, 'ok'); window.location.assign(next); return; }
      if (errorCode(data) === 'tos_consent_required') say(COPY.tosReload, 'error');
      else routeError(registerCodeForm, data, 'code');
    } catch (e) { say(COPY.networkError, 'error'); }
    busy(btn, false);
  });
  const regResend = document.getElementById('reg-resend');
  if (regResend) regResend.addEventListener('click', async () => {
    if (regResend.disabled) return;
    regResend.disabled = true;
    try {
      const { response, data } = await post('/api/auth/email-register/resend', {});
      if (response.ok) { toast(COPY.codeSent); startResendCountdown(60); return; }
      say(errorText(data), 'error');
      regResend.disabled = false;
    } catch (e) { say(COPY.networkError, 'error'); regResend.disabled = false; }
  });
  const regBack = document.getElementById('reg-back');
  if (regBack) regBack.addEventListener('click', () => {
    if (resendTimer) { clearInterval(resendTimer); resendTimer = null; }
    if (registerCodeForm) registerCodeForm.hidden = true;
    if (registerForm) registerForm.hidden = false;
    say('');
  });
  // ── reset (EMAIL_VERIFICATION_FREEZE §7: real delivery when ready) ──
  const resetRequestForm = document.getElementById('reset-request-form');
  const resetNewForm = document.getElementById('reset-new-form');
  const resetToken = new URLSearchParams(window.location.search).get('token');
  if (resetToken && resetNewForm) {
    if (resetRequestForm) resetRequestForm.hidden = true;
    const notReady = document.getElementById('reset-not-ready');
    if (notReady) notReady.hidden = true;
    resetNewForm.hidden = false;
    setView(activeView);
  }
  if (resetRequestForm) resetRequestForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const emailInput = resetRequestForm.querySelector('input[name="email"]');
    const email = emailInput ? emailInput.value.trim() : '';
    if (!email) { fieldError(resetRequestForm, 'email', COPY.valRequired); return; }
    const btn = resetRequestForm.querySelector('button[type="submit"]');
    const cap = capFor(resetRequestForm);
    if (!cap || btn.disabled) return;
    busy(btn, true);
    say(COPY.resetSending, 'info');
    try {
      const { response, data } = await postWithCap('/api/auth/request-password-reset', { email, redirectTo: window.location.origin + '/reset' }, cap);
      if (response.ok) { say(COPY.resetSent, 'ok'); resetRequestForm.reset(); busy(btn, false); return; }
      routeError(resetRequestForm, data, 'email');
    } catch (e) { say(COPY.networkError, 'error'); }
    busy(btn, false);
  });
  if (resetNewForm) resetNewForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const newPassword = resetNewForm.querySelector('input[name="newPassword"]').value;
    const confirm = resetNewForm.querySelector('input[name="confirmNewPassword"]');
    if (confirm && confirm.value !== newPassword) { fieldError(resetNewForm, 'confirmNewPassword', COPY.confirmMismatch); return; }
    const btn = resetNewForm.querySelector('button[type="submit"]');
    busy(btn, true);
    say(COPY.resetSubmitting, 'info');
    try {
      const { response, data } = await post('/api/auth/reset-password', { token: resetToken, newPassword });
      if (response.ok) {
        say(COPY.resetDone, 'ok');
        resetNewForm.hidden = true;
        const loginLink = document.createElement('a');
        loginLink.href = '/login';
        loginLink.className = 'btn tonal full';
        loginLink.textContent = COPY.toLogin;
        resetNewForm.after(loginLink);
        busy(btn, false);
        return;
      }
      routeError(resetNewForm, data, 'newPassword');
    } catch (e) { say(COPY.networkError, 'error'); }
    busy(btn, false);
  });
  // ── change password (handler lives in renderUser: policy step-up gate) ──
  const changeDetails = document.getElementById('change-details');
  // ── signed-in panel (server injects data-user) ──
  const renderUser = async () => {
    let user = null;
    try { user = JSON.parse(body.getAttribute('data-user') || 'null'); } catch (e) { user = null; }
    if (!user) { await load(); return; }
    setView('user');
    const nick = document.getElementById('pp-nick');
    const uid = document.getElementById('pp-uid');
    const role = document.getElementById('pp-role');
    const av = document.getElementById('pp-av');
    const mrz = document.getElementById('pp-mrz');
    const sessNote = document.getElementById('sess-note');
    const nickInput = document.getElementById('nick-input');
    const avatarRemove = document.getElementById('avatar-remove');
    const roleLabel = user.role === 'admin' ? COPY.roleAdmin : user.role === 'volunteer' ? COPY.roleVolunteer : COPY.roleFan;
    if (nick) nick.textContent = user.displayName;
    if (uid) uid.textContent = (user.username ? '@' + user.username + ' · ' : '') + 'UID ' + String(user.id).slice(0, 8).toUpperCase();
    if (role) role.textContent = roleLabel;
    if (mrz) mrz.textContent = ('P<LWCC<' + String(user.username || '').toUpperCase() + '<' + String(user.displayName || '').toUpperCase().replace(/[^A-Z0-9]+/g, '<') + '<<<<<<<<<<<<<<<<<<<<<<<<<<<<').slice(0, 44);
    if (sessNote) sessNote.textContent = COPY.sessionValid + ' ' + new Date(user.expiresAt).toLocaleString('zh-CN', { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' });
    if (nickInput) nickInput.value = user.displayName;
    const paintAvatar = (image) => {
      user.image = image || null;
      if (avatarRemove) avatarRemove.hidden = !image;
      if (!av) return;
      av.textContent = '';
      if (image) {
        const img = document.createElement('img');
        img.src = image;
        img.alt = '';
        av.append(img);
      } else {
        av.textContent = String(user.displayName || '?').slice(0, 1);
      }
    };
    paintAvatar(user.image);
    // Attach sign-out synchronously before any panel network fetch (W1 race fix).
    const signout = document.getElementById('signout-btn');
    if (signout) signout.addEventListener('click', async () => {
      signout.disabled = true;
      try {
        await fetch('/api/auth/sign-out', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: '{}' });
      } catch (e) { /* navigate regardless; cookie cleared server-side when reachable */ }
      window.location.assign(window.location.origin + '/');
    });
    const avatarForm = document.getElementById('avatar-form');
    const avatarInput = document.getElementById('avatar-input');
    const avatarFileName = document.getElementById('avatar-file-name');
    const showAvatarFileName = () => {
      if (!avatarFileName) return;
      const file = avatarInput && avatarInput.files && avatarInput.files[0];
      avatarFileName.textContent = file ? file.name : COPY.avatarNone;
    };
    if (avatarInput) avatarInput.addEventListener('change', showAvatarFileName);
    if (avatarForm) avatarForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (avatarInput) clearFieldError(avatarInput);
      if (!requirementMet('profile.avatar')) { openStepup('profile.avatar'); toast(COPY.factorRequired, 'info'); return; }
      const file = avatarInput && avatarInput.files && avatarInput.files[0];
      if (!file) { if (avatarInput) showFieldError(avatarInput, COPY.avatarSelectFirst); return; }
      if (file.size > 2000000) { showFieldError(avatarInput, COPY.avatarTooLarge); return; }
      const btn = avatarForm.querySelector('button[type="submit"]');
      busy(btn, true);
      try {
        const response = await fetch('/api/account/avatar', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': file.type, ...proofHeader('profile.avatar') }, body: file });
        const data = await response.json().catch(() => null);
        if (response.ok && data && data.image) {
          paintAvatar(data.image);
          avatarForm.reset();
          showAvatarFileName();
          proofs['profile.avatar'] = [];
          toast(COPY.avatarUpdated);
        } else {
          const code = data && (data.error || data) && ((data.error || data).detailCode || (data.error || data).code);
          if (code === 'account_step_up_required' || code === 'email_not_bound' || code === 'passkey_not_registered') { proofs['profile.avatar'] = []; openStepup('profile.avatar'); }
          showFieldError(avatarInput, errorText(data));
        }
      } catch (e) { showFieldError(avatarInput, COPY.networkError); }
      busy(btn, false);
    });
    if (avatarRemove) avatarRemove.addEventListener('click', async () => {
      if (!requirementMet('profile.avatar')) { openStepup('profile.avatar'); toast(COPY.factorRequired, 'info'); return; }
      avatarRemove.disabled = true;
      try {
        const response = await fetch('/api/account/avatar', { method: 'DELETE', credentials: 'same-origin', headers: { ...proofHeader('profile.avatar') } });
        if (response.ok) { paintAvatar(null); proofs['profile.avatar'] = []; toast(COPY.avatarRemoved); }
        else toast(errorText(await response.json().catch(() => null)), 'error');
      } catch (e) { toast(COPY.networkError, 'error'); }
      avatarRemove.disabled = false;
    });
    const nickForm = document.getElementById('nick-form');
    if (nickForm) nickForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      if ($$('input', nickForm).some((input) => composing.has(input))) { say(COPY.composing, 'info'); return; }
      if (!requirementMet('profile.displayName')) { openStepup('profile.displayName'); toast(COPY.factorRequired, 'info'); return; }
      const btn = nickForm.querySelector('button[type="submit"]');
      busy(btn, true);
      try {
        const response = await fetch('/api/account/profile', {
          method: 'PATCH', credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json', ...proofHeader('profile.displayName') }, body: JSON.stringify({ displayName: nickInput.value }),
        });
        const data = await response.json().catch(() => null);
        if (response.ok && data && data.user) {
          user.displayName = data.user.displayName;
          if (nick) nick.textContent = user.displayName;
          if (!user.image) paintAvatar(null);
          clearFieldError(nickInput);
          proofs['profile.displayName'] = [];
          toast(COPY.nickSaved);
        } else {
          const code = data && (data.error || data) && ((data.error || data).detailCode || (data.error || data).code);
          if (code === 'account_step_up_required' || code === 'email_not_bound' || code === 'passkey_not_registered') { proofs['profile.displayName'] = []; openStepup('profile.displayName'); }
          showFieldError(nickInput, errorText(data));
        }
      } catch (e) { showFieldError(nickInput, COPY.networkError); }
      busy(btn, false);
    });
    // ── EMAIL_VERIFICATION_FREEZE §3/§4: email card, bind/change flow, policy step-up ──
    let security = null; // { email:{address,verified}, factors:{email,passkey}, policy:{action:tier} }
    const proofs = {}; // action -> [proof strings] collected via the step-up face
    const emailNote = document.getElementById('email-note');
    const emailActionBtn = document.getElementById('email-action-btn');
    const emailDetails = document.getElementById('email-details');
    const emailDetailsTitle = document.getElementById('email-details-title');
    const emailChangeBody = document.getElementById('email-change-body');
    const emailChangeForm = document.getElementById('email-change-form');
    const emailSendCode = document.getElementById('email-send-code');
    const emailCodeStage = document.getElementById('email-code-stage');
    const emailOldField = document.getElementById('email-old-field');
    const emailOldHint = document.getElementById('email-old-hint');
    const emailChangeErr = document.getElementById('email-change-err');
    const stepupBlock = document.getElementById('stepup-block');
    const stepupNote = document.getElementById('stepup-note');
    const stepupEmailBtn = document.getElementById('stepup-email-btn');
    const stepupPasskeyBtn = document.getElementById('stepup-passkey-btn');
    const stepupEmailStage = document.getElementById('stepup-email-stage');
    const stepupErr = document.getElementById('stepup-err');
    let stepupAction = null;
    const maskEmail = (address) => {
      const [local, domain] = String(address).split('@');
      return (local || '').slice(0, 1) + '***@' + (domain || '');
    };
    const showEmailErr = (message) => {
      if (emailChangeErr) { emailChangeErr.textContent = message; emailChangeErr.hidden = false; }
    };
    const paintEmailCard = () => {
      if (!emailNote || !emailActionBtn) return;
      emailActionBtn.hidden = false;
      const label = emailActionBtn.querySelector('.btn-label');
      if (security && security.email && security.email.address) {
        emailNote.textContent = maskEmail(security.email.address) + ' · ' + COPY.emailVerified;
        if (label) label.textContent = COPY.emailChange;
      } else {
        emailNote.textContent = COPY.emailNotBoundHint;
        if (label) label.textContent = COPY.emailBind;
      }
    };
    const loadSecurity = async () => {
      try {
        const response = await fetch('/api/account/security', { credentials: 'same-origin', headers: { Accept: 'application/json' } });
        if (response.ok) security = await response.json();
      } catch (e) { security = null; }
      paintEmailCard();
    };
    const openEmail = () => {
      if (!emailDetails) return;
      const bound = Boolean(security && security.email && security.email.address);
      if (emailDetailsTitle) emailDetailsTitle.textContent = bound ? COPY.emailChangeTitle : COPY.emailBindTitle;
      if (emailChangeBody) emailChangeBody.textContent = bound ? COPY.emailChangeBody : COPY.emailBindBody;
      if (emailChangeForm) emailChangeForm.reset();
      if (emailCodeStage) emailCodeStage.hidden = true;
      if (emailOldField) emailOldField.hidden = true;
      if (emailChangeErr) emailChangeErr.hidden = true;
      emailDetails.hidden = false;
      emailDetails.open = true;
      const input = document.getElementById('email-new');
      if (input) input.focus();
    };
    if (emailActionBtn) emailActionBtn.addEventListener('click', openEmail);
    await Promise.all([loadSecurity(), initSecurityMethods(openEmail, loadSecurity)]);
    // Step-up block: collect the factors the policy demands for an action.
    const requirementFor = (action) => (security && security.policy && security.policy[action]) || 'none';
    const collectedFactors = (action) => {
      // Proofs are opaque; the factor set is tracked by the mint method below.
      return (proofs[action] || []).map((entry) => entry.factor);
    };
    const requirementMet = (action) => {
      const tier = requirementFor(action);
      const factors = collectedFactors(action);
      if (action === 'email.change') {
        const available = (security && security.factors) || { email: false, passkey: false };
        if (tier === 'none') return true;
        if (tier === 'email') return available.email;
        if (tier === 'passkey') return factors.includes('passkey');
        if (tier === 'email_and_passkey') return available.email && factors.includes('passkey');
        return available.email || factors.includes('passkey');
      }
      if (tier === 'none') return true;
      if (tier === 'email') return factors.includes('email');
      if (tier === 'passkey') return factors.includes('passkey');
      if (tier === 'email_and_passkey') return factors.includes('email') && factors.includes('passkey');
      return factors.includes('email') || factors.includes('passkey');
    };
    const openStepup = (action) => {
      stepupAction = action;
      if (!stepupBlock) return;
      const tier = requirementFor(action);
      const factors = security ? security.factors : { email: false, passkey: false };
      // For email.change, the email factor runs via oldCode in /change/verify;
      // pre-start step-up only collects passkey (when passkey is required or
      // email_or_passkey falls back to passkey because no email is bound).
      const needEmail = action !== 'email.change'
        && (tier === 'email' || tier === 'email_and_passkey' || tier === 'email_or_passkey');
      const needPasskey = action === 'email.change'
        ? (tier === 'passkey' || tier === 'email_and_passkey' || (tier === 'email_or_passkey' && !factors.email))
        : (tier === 'passkey' || tier === 'email_and_passkey' || tier === 'email_or_passkey');
      if (stepupNote) {
        stepupNote.textContent = action === 'email.change'
          ? (tier === 'email_and_passkey' ? COPY.factorBothRequired : COPY.factorPasskeyRequired)
          : tier === 'email_and_passkey' ? COPY.factorBothRequired
            : tier === 'email_or_passkey' ? COPY.factorEitherRequired
              : tier === 'email' ? COPY.factorEmailRequired : COPY.factorPasskeyRequired;
      }
      if (stepupEmailBtn) {
        stepupEmailBtn.hidden = !needEmail;
        stepupEmailBtn.disabled = !factors.email;
      }
      if (stepupPasskeyBtn) {
        stepupPasskeyBtn.hidden = !needPasskey;
        stepupPasskeyBtn.disabled = !factors.passkey;
      }
      if (stepupEmailStage) stepupEmailStage.hidden = true;
      if (stepupErr) {
        const missing = action === 'email.change'
          ? (((tier === 'email' || tier === 'email_and_passkey') && !factors.email) ? COPY.factorEmailMissing
            : (tier === 'email_or_passkey' && !factors.email && !factors.passkey) ? COPY.factorEmailMissing
              : (needPasskey && !factors.passkey) ? COPY.factorPasskeyMissing : '')
          : ((needEmail && !factors.email && (tier !== 'email_or_passkey' || !factors.passkey)) ? COPY.factorEmailMissing
            : (needPasskey && !factors.passkey && (tier !== 'email_or_passkey' || !factors.email)) ? COPY.factorPasskeyMissing : '');
        stepupErr.textContent = missing;
        stepupErr.hidden = !missing;
      }
      stepupBlock.hidden = false;
      stepupBlock.scrollIntoView({ block: 'nearest' });
    };
    const proofHeader = (action) => {
      const entries = proofs[action] || [];
      return entries.length ? { 'X-LWCC-Account-StepUp': JSON.stringify({ proofs: entries.map((entry) => entry.proof) }) } : {};
    };
    const rememberProof = (action, factor, proof) => {
      proofs[action] = [...(proofs[action] || []).filter((entry) => entry.factor !== factor), { factor, proof }];
    };
    if (stepupEmailBtn) stepupEmailBtn.addEventListener('click', async () => {
      if (!stepupAction) return;
      busy(stepupEmailBtn, true);
      if (stepupErr) stepupErr.hidden = true;
      try {
        const { response, data } = await post('/api/account/security/email/send', { action: stepupAction });
        if (response.ok) {
          if (stepupEmailStage) stepupEmailStage.hidden = false;
          const input = document.getElementById('stepup-code');
          if (input) { input.value = ''; input.focus(); }
          toast(COPY.codeSent);
        } else if (stepupErr) { stepupErr.textContent = errorText(data); stepupErr.hidden = false; }
      } catch (e) { if (stepupErr) { stepupErr.textContent = COPY.networkError; stepupErr.hidden = false; } }
      busy(stepupEmailBtn, false);
    });
    const stepupCodeSubmit = document.getElementById('stepup-code-submit');
    if (stepupCodeSubmit) stepupCodeSubmit.addEventListener('click', async () => {
      if (!stepupAction) return;
      const input = document.getElementById('stepup-code');
      const code = input ? input.value.trim() : '';
      if (!/^[0-9]{6}$/.test(code)) { if (stepupErr) { stepupErr.textContent = COPY.valInvalid; stepupErr.hidden = false; } return; }
      busy(stepupCodeSubmit, true);
      try {
        const { response, data } = await post('/api/account/security/step-up', { ...EMAIL_CONTRACT, action: stepupAction, method: 'email', code });
        if (response.ok && data && data.proof) {
          rememberProof(stepupAction, 'email', data.proof);
          if (stepupEmailStage) stepupEmailStage.hidden = true;
          toast(COPY.stepUpDone);
          if (requirementMet(stepupAction) && stepupBlock) stepupBlock.hidden = true;
        } else if (stepupErr) { stepupErr.textContent = errorText(data); stepupErr.hidden = false; }
      } catch (e) { if (stepupErr) { stepupErr.textContent = COPY.networkError; stepupErr.hidden = false; } }
      busy(stepupCodeSubmit, false);
    });
    if (stepupPasskeyBtn) stepupPasskeyBtn.addEventListener('click', async () => {
      if (!stepupAction) return;
      busy(stepupPasskeyBtn, true);
      if (stepupErr) stepupErr.hidden = true;
      try {
        const optionsResponse = await fetch('/api/account/security/passkey/options', {
          method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
          body: JSON.stringify({ action: stepupAction }),
        });
        const options = await optionsResponse.json().catch(() => null);
        if (!optionsResponse.ok || !options || !options.challenge) {
          if (stepupErr) { stepupErr.textContent = errorText(options); stepupErr.hidden = false; }
          busy(stepupPasskeyBtn, false);
          return;
        }
        options.challenge = b64urlToBuf(options.challenge);
        if (Array.isArray(options.allowCredentials)) {
          options.allowCredentials = options.allowCredentials.map((cred) => ({ ...cred, id: b64urlToBuf(cred.id) }));
        }
        const assertion = await navigator.credentials.get({ publicKey: options });
        const responsePayload = {
          id: assertion.id,
          rawId: bufToB64url(assertion.rawId),
          type: assertion.type,
          response: {
            authenticatorData: bufToB64url(assertion.response.authenticatorData),
            clientDataJSON: bufToB64url(assertion.response.clientDataJSON),
            signature: bufToB64url(assertion.response.signature),
            userHandle: assertion.response.userHandle ? bufToB64url(assertion.response.userHandle) : null,
          },
          clientExtensionResults: assertion.getClientExtensionResults(),
        };
        const { response, data } = await post('/api/account/security/step-up', { ...EMAIL_CONTRACT, action: stepupAction, method: 'passkey', response: responsePayload });
        if (response.ok && data && data.proof) {
          rememberProof(stepupAction, 'passkey', data.proof);
          toast(COPY.stepUpDone);
          if (requirementMet(stepupAction) && stepupBlock) stepupBlock.hidden = true;
        } else if (stepupErr) { stepupErr.textContent = errorText(data); stepupErr.hidden = false; }
      } catch (e) {
        if (stepupErr) { stepupErr.textContent = COPY.passkeyFailed; stepupErr.hidden = false; }
      }
      busy(stepupPasskeyBtn, false);
    });
    void initOAuthLinks({
      requirementFor, requirementMet, openStepup, proofHeader,
      clearProofs(action) { proofs[action] = []; },
    });
    // Email bind/change: send code to the new address, then verify (+ old code).
    if (emailSendCode) emailSendCode.addEventListener('click', async () => {
      const input = document.getElementById('email-new');
      const newEmail = input ? input.value.trim() : '';
      if (!newEmail) { showEmailErr(COPY.valRequired); return; }
      if (emailChangeErr) emailChangeErr.hidden = true;
      // The policy may demand a passkey proof before start (new-email code is
      // hardcoded mandatory; the email factor rides the old-address code below).
      const tier = requirementFor('email.change');
      const secFactors = (security && security.factors) || { email: false, passkey: false };
      if ((tier === 'email' || tier === 'email_and_passkey') && !secFactors.email) {
        showEmailErr(COPY.factorEmailMissing);
        return;
      }
      if (!requirementMet('email.change')) {
        openStepup('email.change');
        showEmailErr(COPY.factorRequired);
        return;
      }
      busy(emailSendCode, true);
      try {
        const { response, data } = await post('/api/account/email/change/start', { ...EMAIL_CONTRACT, newEmail }, proofHeader('email.change'));
        if (response.ok) {
          proofs['email.change'] = [];
          if (emailCodeStage) emailCodeStage.hidden = false;
          if (emailOldField) emailOldField.hidden = !data.oldEmailConfirmationRequired;
          if (emailOldHint && security && security.email && security.email.address) {
            emailOldHint.textContent = COPY.oldEmailCodeHint.replace('{email}', maskEmail(security.email.address));
          }
          const codeInput = document.getElementById('email-code');
          if (codeInput) { codeInput.value = ''; codeInput.focus(); }
          toast(COPY.codeSent);
        } else {
          const error = data && (data.error || data);
          const code = error && (error.detailCode || error.code);
          if (code === 'passkey_not_registered' || code === 'account_step_up_required' || code === 'account_step_up_invalid' || code === 'account_step_up_stale') {
            proofs['email.change'] = [];
            openStepup('email.change');
          }
          showEmailErr(errorText(data));
        }
      } catch (e) { showEmailErr(COPY.networkError); }
      busy(emailSendCode, false);
    });
    if (emailChangeForm) emailChangeForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      const codeInput = document.getElementById('email-code');
      const oldInput = document.getElementById('email-old-code');
      const code = codeInput ? codeInput.value.trim() : '';
      if (!/^[0-9]{6}$/.test(code)) { showEmailErr(COPY.valInvalid); return; }
      const body = { ...EMAIL_CONTRACT, code };
      if (emailOldField && !emailOldField.hidden && oldInput) body.oldCode = oldInput.value.trim();
      const btn = emailChangeForm.querySelector('button[type="submit"]');
      busy(btn, true);
      try {
        const { response, data } = await post('/api/account/email/change/verify', body);
        if (response.ok) {
          toast(COPY.emailChangeDone);
          if (emailDetails) { emailDetails.open = false; emailDetails.hidden = true; }
          proofs['email.change'] = [];
          await loadSecurity();
        } else {
          showEmailErr(errorText(data));
        }
      } catch (e) { showEmailErr(COPY.networkError); }
      busy(btn, false);
    });
    // Change password: the policy gate demands the configured factors on top of
    // the engine's currentPassword check (freeze §4.3).
    const changeForm = document.getElementById('change-form');
    if (changeForm) changeForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      if ($$('input', changeForm).some((input) => composing.has(input))) { say(COPY.composing, 'info'); return; }
      if (!requirementMet('password.change')) { openStepup('password.change'); say(COPY.factorRequired, 'info'); return; }
      const currentPassword = changeForm.querySelector('input[name="currentPassword"]').value;
      const newPassword = changeForm.querySelector('input[name="newPassword"]').value;
      const confirmNew = changeForm.querySelector('input[name="confirmNewPassword"]');
      if (confirmNew && confirmNew.value !== newPassword) { fieldError(changeForm, 'confirmNewPassword', COPY.confirmMismatch); return; }
      const btn = changeForm.querySelector('button[type="submit"]');
      busy(btn, true);
      say(COPY.changing, 'info');
      try {
        const { response, data } = await post('/api/auth/change-password', { currentPassword, newPassword }, proofHeader('password.change'));
        if (response.ok) {
          say('');
          toast(COPY.changed);
          changeForm.reset();
          proofs['password.change'] = [];
          if (changeDetails) changeDetails.open = false;
          busy(btn, false);
          return;
        }
        if (response.status === 401) { say(COPY.needLogin, 'error'); busy(btn, false); return; }
        const error = data && (data.error || data);
        const code = error && (error.detailCode || error.code);
        if (code === 'INVALID_USERNAME_OR_PASSWORD' || code === 'INVALID_PASSWORD') {
          fieldError(changeForm, code === 'INVALID_USERNAME_OR_PASSWORD' ? 'currentPassword' : 'newPassword', errorText(data));
        } else if (code === 'account_step_up_required' || code === 'account_step_up_invalid' || code === 'account_step_up_stale' || code === 'email_not_bound' || code === 'passkey_not_registered') {
          proofs['password.change'] = [];
          openStepup('password.change');
          say(errorText(data), 'error');
        } else {
          routeError(changeForm, data, 'newPassword');
        }
      } catch (e) { say(COPY.networkError, 'error'); }
      busy(btn, false);
    });
    body.setAttribute('data-panel-ready', 'true');
  };
  // ── WebAuthn ceremonies ──
  const b64urlToBuf = (s) => {
    const pad = s.replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(pad + '='.repeat((4 - pad.length % 4) % 4));
    const buf = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
    return buf.buffer;
  };
  const bufToB64url = (buf) => {
    const bytes = new Uint8Array(buf);
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
  };
  const webauthnAvailable = () => Boolean(window.PublicKeyCredential && navigator.credentials);
  const requireOk = ({ response, data }, fallback = GENERIC) => {
    if (response.ok) return data;
    const message = errorText(data);
    throw new PassportUiError(message === GENERIC ? fallback : message);
  };
  class PassportUiError extends Error {}
  const runSecurity = async (button, report, task, fallback = COPY.networkError) => {
    if (button.disabled) return;
    report('');
    busy(button, true);
    try { await task(); }
    catch (error) { report(error instanceof PassportUiError ? error.message : fallback); }
    finally { busy(button, false); }
  };
  const requestAssertion = async (options, signal) => {
    if (!webauthnAvailable()) throw new PassportUiError(COPY.passkeyUnsupported);
    try {
      const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON?.(options) ?? {
        ...options, challenge: b64urlToBuf(options.challenge),
        allowCredentials: (options.allowCredentials || []).map((cred) => ({ ...cred, id: b64urlToBuf(cred.id) })),
      };
      const assertion = await navigator.credentials.get({ publicKey, signal });
      if (!assertion) throw new Error();
      const response = assertion.response;
      return assertion.toJSON?.() ?? {
        id: assertion.id, rawId: bufToB64url(assertion.rawId), type: assertion.type,
        response: {
          authenticatorData: bufToB64url(response.authenticatorData),
          clientDataJSON: bufToB64url(response.clientDataJSON), signature: bufToB64url(response.signature),
          userHandle: response.userHandle ? bufToB64url(response.userHandle) : null,
        },
        clientExtensionResults: assertion.getClientExtensionResults?.() ?? {},
      };
    } catch (error) { throw new PassportUiError(COPY.passkeyFailed); }
  };
  const signedIn = () => { say(COPY.signedIn, 'ok'); window.location.assign(next); };
  // ── Passport 内嵌哔哩哔哩验证 ──
  const biliPath = '/api/auth/bili-auth';
  const biliMethods = ['danmaku', 'dm'];
  const biliTitle = byId('bili-auth-title');
  const biliPanel = byId('bili-challenge-panel');
  const biliCode = byId('bili-code');
  const biliCountdown = byId('bili-countdown');
  const biliDestination = byId('bili-destination');
  const biliVerify = byId('bili-verify');
  const biliCopy = byId('bili-copy');
  const biliRenew = byId('bili-renew');
  const biliBack = byId('bili-back');
  let biliJourney = null;
  let biliChallenge = null;
  let biliBusy = false;
  let biliTimer;
  const biliReport = (message = '') => showMessage(byId('bili-error'), message);
  const stopBiliTimer = () => { clearInterval(biliTimer); biliTimer = undefined; };
  const biliButton = (method) => byId('bili-method-' + method);
  const biliRemaining = () => biliChallenge ? Math.max(0, Math.ceil((biliChallenge.deadline - performance.now()) / 1000)) : 0;
  const paintBiliControls = () => {
    const available = biliRemaining() > 0;
    biliVerify.disabled = biliBusy || !available;
    biliCopy.disabled = biliBusy || !available;
    biliBack.disabled = biliBusy;
    biliRenew.disabled = biliBusy;
    biliRenew.hidden = available;
    for (const method of biliMethods) biliButton(method).disabled = biliBusy || !available || !biliJourney?.config?.methods.includes(method);
  };
  const updateBiliTime = () => {
    const seconds = biliRemaining();
    biliCountdown.textContent = seconds ? COPY.biliExpires.replace('{time}', Math.floor(seconds / 60) + ':' + String(seconds % 60).padStart(2, '0')) : COPY.biliExpired;
    if (!seconds) { stopBiliTimer(); biliCode.value = ''; biliPanel.hidden = true; }
    paintBiliControls();
  };
  const paintBiliChallenge = () => {
    const { method, code } = biliChallenge;
    const config = biliJourney.config;
    const dm = method === 'dm';
    byId('bili-guidance').textContent = dm ? config.guidanceDm || COPY.biliDmGuide : config.guidanceDanmaku || COPY.biliDanmakuGuide;
    const label = dm ? config.bot.name || config.bot.uid : config.room.title || config.room.realRoomId;
    biliDestination.textContent = (dm ? COPY.biliBotLink : COPY.biliRoomLink) + (label ? ' · ' + label : '');
    biliDestination.href = dm ? 'https://message.bilibili.com/#/whisper/mid' + config.bot.uid : 'https://live.bilibili.com/' + config.room.realRoomId;
    for (const item of biliMethods) biliButton(item).setAttribute('aria-pressed', String(item === method));
    biliCode.value = code;
    biliPanel.hidden = false;
    stopBiliTimer();
    updateBiliTime();
    if (biliRemaining()) biliTimer = setInterval(updateBiliTime, 250);
  };
  const runBili = async (task) => {
    if (biliBusy) return;
    biliBusy = true;
    biliReport();
    paintBiliControls();
    try { await task(); }
    catch (error) { biliReport(error instanceof PassportUiError ? error.message : COPY.networkError); }
    finally { biliBusy = false; paintBiliControls(); }
  };
  const issueBiliChallenge = async (method, fields = {}, headers, replaceId) => {
    const startedAt = performance.now();
    const data = requireOk(await post(biliPath + '/challenges', {
      intent: biliJourney.intent, method, next, ...fields, ...(replaceId ? { replaceId } : {}),
    }, headers), COPY.biliStartFailed);
    if (typeof data?.id !== 'string' || !/^[a-f0-9-]{36}$/.test(data.id) || !/^[A-Z0-9]{1,12}-[A-Z2-9]{6}$/.test(data.code)
      || data.intent !== biliJourney.intent || data.method !== method || !Number.isFinite(data.createdAtMs) || !Number.isFinite(data.expiresAtMs)
      || data.expiresAtMs <= data.createdAtMs || data.expiresAtMs - data.createdAtMs > 900000) throw new PassportUiError(COPY.biliStartFailed);
    biliChallenge = { ...data, deadline: startedAt + data.expiresAtMs - data.createdAtMs };
    paintBiliChallenge();
  };
  const readBiliConfig = async () => {
    const config = requireOk(await get(biliPath + '/status'), COPY.biliStartFailed);
    if (config?.mode !== 'bili_auth' || config.enabled !== true || !Array.isArray(config.methods)
      || !config.methods.length || !config.methods.every(method => biliMethods.includes(method)) || !config.methods.includes(config.defaultMethod)
      || (config.methods.includes('dm') && !/^[1-9][0-9]{0,15}$/.test(config.bot?.uid))
      || (config.methods.includes('danmaku') && !/^[1-9][0-9]{0,15}$/.test(config.room?.realRoomId))) throw new PassportUiError(ERRORS.bili_provider_not_ready);
    return config;
  };
  const openBiliAuth = async (intent, fields = {}, headers, returnFocus) => {
    if (biliBusy || biliJourney) throw new PassportUiError(COPY.biliStartFailed);
    biliBusy = true;
    try {
      const config = await readBiliConfig();
      biliJourney = { intent, config, returnFocus: returnFocus || document.activeElement };
      await issueBiliChallenge(config.defaultMethod, fields, headers);
      biliTitle.textContent = intent === 'link' ? COPY.biliAuthLink : COPY.biliAuthLogin;
      byId('bili-provider-mark').replaceChildren(makeProviderMark('bilibili'));
      byId('bili-methods').hidden = config.methods.length < 2;
      for (const item of biliMethods) biliButton(item).hidden = !config.methods.includes(item);
      biliReport();
      setView('bili-auth');
      biliTitle.focus();
    } catch (error) {
      biliJourney = null; biliChallenge = null; stopBiliTimer();
      throw error;
    } finally { biliBusy = false; paintBiliControls(); }
  };
  const leaveBili = () => {
    const journey = biliJourney;
    stopBiliTimer();
    biliJourney = null;
    biliChallenge = null;
    biliCode.value = '';
    biliDestination.removeAttribute('href');
    biliPanel.hidden = true;
    biliReport();
    if (journey) {
      setView(journey.intent === 'link' ? 'user' : 'guest');
      journey.returnFocus?.focus();
    }
  };
  if (biliBack) {
    for (const method of biliMethods) biliButton(method).addEventListener('click', () => {
      if (!biliJourney || !biliChallenge || method === biliChallenge.method || !biliJourney.config.methods.includes(method)) return;
      void runBili(() => issueBiliChallenge(method, {}, undefined, biliChallenge.id));
    });
    biliCopy.addEventListener('click', async () => {
      try { await navigator.clipboard.writeText(biliCode.value); toast(COPY.biliCopied); }
      catch { biliCode.focus(); biliCode.select(); toast(COPY.biliCopyFailed); }
    });
    biliVerify.addEventListener('click', () => void runBili(async () => {
      if (!biliChallenge || !biliRemaining()) return;
      busy(biliVerify, true, COPY.biliVerifying, COPY.biliVerify);
      try {
        const result = await post(biliPath + '/challenges/' + biliChallenge.id + '/verify', {});
        if (!result.response.ok) {
          if (['provider_mode_conflict', 'provider_disabled', 'bili_challenge_expired', 'bili_challenge_unavailable', 'bili_message_ambiguous',
            'bili_link_authorization_changed', 'INVALID_OAUTH_PENDING', 'ACCOUNT_LOCKED', 'account_unavailable'].includes(errorCode(result.data))) {
            biliChallenge = null; updateBiliTime();
          }
          requireOk(result);
        }
        const data = result.data;
        if (data?.twoFactorRedirect === true && biliJourney.intent === 'login') { leaveBili(); await openTwoFactor(data.methods); return; }
        let target;
        if (biliJourney.intent === 'link' && data?.ok === true && data.redirectTo === '/#linked') target = '/?linked=bilibili#linked';
        else if (biliJourney.intent === 'login' && data?.redirectTo === next) target = next;
        else if (biliJourney.intent === 'login' && typeof data?.redirectTo === 'string' && data.redirectTo.startsWith('/?oauth_choice=1')) {
          const url = new URL(data.redirectTo, location.origin);
          if (url.origin === location.origin && url.pathname === '/' && url.searchParams.get('oauth_choice') === '1') target = url.href;
        }
        if (!target) throw new PassportUiError(GENERIC);
        stopBiliTimer(); biliChallenge = null; biliCode.value = '';
        window.location.assign(target);
      } finally { busy(biliVerify, false, COPY.biliVerifying, COPY.biliVerify); }
    }));
    biliBack.addEventListener('click', () => void runBili(async () => {
      if (biliChallenge) {
        const result = await post(biliPath + '/challenges/' + biliChallenge.id + '/cancel', {});
        if (!result.response.ok && ![403, 404, 409, 410].includes(result.response.status)) requireOk(result);
      }
      leaveBili();
    }));
    biliRenew.addEventListener('click', () => void runBili(async () => {
      if (!biliJourney) return;
      if (biliJourney.intent === 'link') { leaveBili(); return; }
      biliJourney.config = await readBiliConfig();
      byId('bili-methods').hidden = biliJourney.config.methods.length < 2;
      for (const method of biliMethods) biliButton(method).hidden = !biliJourney.config.methods.includes(method);
      await issueBiliChallenge(biliJourney.config.defaultMethod);
    }));
  }
  // ── 第三方账号管理 ──
  const initOAuthLinks = async (security) => {
    const card = byId('linked');
    const list = byId('oauth-links-list');
    const note = byId('oauth-links-status');
    const retryLinks = byId('oauth-links-retry');
    const form = byId('oauth-link-confirm');
    const password = byId('oauth-link-password');
    const submit = byId('oauth-link-confirm-submit');
    const cancel = byId('oauth-link-confirm-cancel');
    const report = (message) => showMessage(byId('oauth-links-error'), message);
    let selected = null;
    let working = false;
    const closeConfirm = () => {
      form.reset();
      form.hidden = true;
      selected = null;
    };
    const openConfirm = (item) => {
      selected = item;
      const action = item.provider.linked ? COPY.unlinkProvider : COPY.linkProvider;
      byId('oauth-link-confirm-label').textContent = COPY.oauthConfirmPassword.replace('{action}', action).replace('{label}', item.label);
      form.hidden = false;
      password.focus();
    };
    const run = async (item, button, task) => {
      if (working) return;
      working = true;
      list.inert = true;
      cancel.disabled = true;
      report('');
      busy(button, true);
      try { await task(); }
      catch (error) { report(error instanceof PassportUiError ? error.message : COPY.networkError); }
      finally {
        busy(button, false);
        cancel.disabled = false;
        list.inert = false;
        working = false;
        if (activeView !== 'user') return;
        if (selected === item) password.focus();
        else if (item.button.isConnected) item.button.focus();
        else {
          const updated = $$('button[data-provider]', list).find((btn) => btn.dataset.provider === item.provider.id);
          (list.hidden ? retryLinks : updated)?.focus();
        }
      }
    };
    const changeLink = async (item, fields = {}, headers) => {
      const { id, linked } = item.provider;
      if (!linked && id === 'bilibili' && item.provider.mode === 'bili_auth') {
        await openBiliAuth('link', fields, headers, item.button);
        closeConfirm();
        return;
      }
      const path = linked ? '/api/account/oauth/unlink' : '/api/account/oauth/link/start';
      const data = requireOk(await post(path, { provider: id, ...fields }, headers));
      if (!linked) {
        if (!data?.authorizeUrl) throw new PassportUiError(GENERIC);
        closeConfirm();
        window.location.assign(data.authorizeUrl);
        return;
      }
      closeConfirm();
      toast(COPY.oauthUnlinked);
      await refresh();
    };
    const createRow = (provider, methods) => {
      const { id, linked, canUnlink } = provider;
      const label = LABELS[id] || provider.name;
      const row = document.createElement('div');
      row.className = 'lk';
      row.dataset.provider = id;
      row.dataset.linked = String(linked);
      const name = document.createElement('b');
      name.textContent = label;
      const badge = document.createElement('span');
      badge.className = 's';
      badge.textContent = linked ? COPY.linkedStatus : COPY.unlinkedStatus;
      const button = document.createElement('button');
      button.type = 'button';
      button.className = linked ? 'btn outline sm danger-text' : 'btn tonal sm';
      button.dataset.provider = id;
      button.textContent = linked ? COPY.unlinkProvider : COPY.linkProvider;
      button.setAttribute('aria-label', button.textContent + ' ' + label);
      row.append(makeProviderMark(id), name, badge, button);
      if (linked && !canUnlink) {
        button.disabled = true;
        button.title = COPY.keepLoginMethod;
        const hint = document.createElement('span');
        hint.className = 'field-hint lk-hint';
        hint.textContent = COPY.keepLoginMethod;
        row.append(hint);
      }
      const item = { provider, label, button };
      button.addEventListener('click', () => {
        if (working) return;
        closeConfirm();
        report('');
        if (!linked && id === 'bilibili' && provider.mode === 'bili_auth') {
          const action = 'identity.unlink';
          const requirement = security.requirementFor(action);
          const strict = ['email', 'passkey', 'email_and_passkey'].includes(requirement);
          if (strict) {
            if (!security.requirementMet(action)) { security.openStepup(action); return; }
            void run(item, button, async () => {
              try { await changeLink(item, {}, security.proofHeader(action)); }
              finally { security.clearProofs(action); }
            });
            return;
          }
        }
        const canUsePassword = methods.hasPassword && !methods.passkeySingleFactor;
        if (!methods.passkeyCount && canUsePassword) { openConfirm(item); return; }
        void run(item, button, async () => {
          let headers;
          if (methods.passkeyCount) {
            try {
              if (!webauthnAvailable()) throw new PassportUiError(COPY.passkeyUnsupported);
              const action = 'identity.unlink';
              const options = requireOk(await post('/api/account/security/passkey/options', { action }), COPY.passkeyFailed);
              const response = await requestAssertion(options);
              const data = requireOk(await post('/api/account/security/step-up', { ...EMAIL_CONTRACT, action, method: 'passkey', response }), COPY.passkeyFailed);
              if (!data?.proof) throw new PassportUiError(COPY.passkeyFailed);
              headers = stepUpHeader(data.proof);
            } catch (error) {
              if (canUsePassword) openConfirm(item);
              throw error;
            }
          }
          await changeLink(item, {}, headers);
        });
      });
      return row;
    };
    const refresh = async () => {
      card.setAttribute('aria-busy', 'true');
      retryLinks.hidden = true;
      list.hidden = true;
      showMessage(note, COPY.securityLoading);
      try {
        const data = requireOk(await get('/api/account/oauth/links'), COPY.linkedLoadFailed);
        if (!Array.isArray(data?.providers)) throw new PassportUiError(COPY.linkedLoadFailed);
        const rows = data.providers.filter((p) => p.enabled || p.linked).map((p) => createRow(p, data));
        list.replaceChildren(...rows);
        list.hidden = !rows.length;
        showMessage(note, rows.length ? '' : COPY.linkedEmpty);
      } catch (error) {
        showMessage(note, error instanceof PassportUiError ? error.message : COPY.linkedLoadFailed);
        retryLinks.hidden = false;
      } finally { card.removeAttribute('aria-busy'); }
    };
    form.addEventListener('submit', (event) => {
      event.preventDefault();
      if (!selected || working) return;
      void run(selected, submit, async () => {
        const value = password.value;
        password.value = '';
        await changeLink(selected, { password: value });
      });
    });
    cancel.addEventListener('click', () => {
      const button = selected?.button;
      closeConfirm();
      report('');
      button?.focus();
    });
    retryLinks.addEventListener('click', async () => {
      await refresh();
      (list.hidden ? (retryLinks.hidden ? null : retryLinks) : $('button:not(:disabled)', list))?.focus();
    });
    await refresh();
  };
  const passkeyLogin = byId('passkey-login-btn');
  passkeyLogin?.addEventListener('click', () => {
    const submit = $('#login-form button[type="submit"]');
    if (submit.disabled) return;
    submit.disabled = true;
    void runSecurity(passkeyLogin, (message) => say(message, 'error'), async () => {
      if (!webauthnAvailable()) throw new PassportUiError(COPY.passkeyUnsupported);
      const username = byId('login-username').value.trim();
      const options = requireOk(await post('/api/auth/passkey-login/options', username ? { username } : {}), COPY.passkeyFailed);
      const response = await requestAssertion(options);
      requireOk(await post('/api/auth/passkey-login/verify', { response }), COPY.passkeyFailed);
      signedIn();
    }).finally(() => { submit.disabled = false; });
  });

  // ── 第三方登录后的通行证选择 ──
  const oauthModes = byId('oauth-modes');
  const oauthBindMode = byId('oauth-mode-bind');
  const oauthCreateMode = byId('oauth-mode-create');
  const oauthBindForm = byId('oauth-bind-form');
  const oauthCreateForm = byId('oauth-create-form');
  const oauthBindPasskey = byId('oauth-bind-passkey-btn');
  const oauthChoiceCancel = byId('oauth-choice-cancel');
  const reportOAuthChoice = (message) => say(message, 'error');
  let oauthChoiceBusy = false;
  const selectOAuthMode = (tab) => {
    const bind = tab === oauthBindMode;
    if (bind && !oauthBindForm.hidden && oauthCreateForm.hidden) return;
    if (!bind) oauthBindForm.reset();
    oauthBindForm.hidden = !bind;
    oauthCreateForm.hidden = bind;
    oauthBindMode.setAttribute('aria-selected', String(bind));
    oauthCreateMode.setAttribute('aria-selected', String(!bind));
    oauthBindMode.tabIndex = bind ? 0 : -1;
    oauthCreateMode.tabIndex = bind ? -1 : 0;
    say('');
  };
  [oauthBindMode, oauthCreateMode].forEach((tab) => tab.addEventListener('click', () => selectOAuthMode(tab)));
  oauthModes.addEventListener('keydown', (event) => {
    if (event.isComposing || oauthCreateMode.hidden) return;
    const focused = event.target;
    if (focused !== oauthBindMode && focused !== oauthCreateMode) return;
    let target;
    if (event.key === 'Home') target = oauthBindMode;
    else if (event.key === 'End') target = oauthCreateMode;
    else if (event.key === 'ArrowLeft' || event.key === 'ArrowRight') target = focused === oauthBindMode ? oauthCreateMode : oauthBindMode;
    else return;
    event.preventDefault();
    selectOAuthMode(target);
    target.focus();
  });
  const clearOAuthPending = () => {
    body.removeAttribute('data-oauth-pending');
    const url = new URL(location.href);
    if (url.searchParams.has('oauth_choice')) {
      url.searchParams.delete('oauth_choice');
      history.replaceState(history.state, '', url);
    }
  };
  const loadAfterOAuth = async () => {
    clearOAuthPending();
    if (await load()) byId('login-username')?.focus();
  };
  const openOAuthChoice = async () => {
    setView('oauth-choice');
    const heading = byId('oauth-choice-title');
    heading.focus({ preventScroll: true });
    oauthChoiceCancel.disabled = true;
    try {
      const data = requireOk(await get('/api/auth/oauth-pending/status'));
      if (!data?.pending || !Object.hasOwn(LABELS, data.provider)) {
        await loadAfterOAuth();
        reportOAuthChoice(ERRORS.INVALID_OAUTH_PENDING);
        return;
      }
      const mark = byId('oauth-choice-provider-mark');
      mark.dataset.provider = data.provider;
      mark.replaceChildren(makeProviderMark(data.provider));
      mark.hidden = false;
      heading.textContent = COPY.oauthChoiceWelcome.replace('{provider}', LABELS[data.provider]);
      showMessage(byId('oauth-choice-identity'), [data.name, data.emailMasked].filter(Boolean).join(' · '));
      const canCreate = registrationEnabled && data.registrationEnabled;
      oauthCreateMode.hidden = !canCreate;
      oauthBindPasskey.hidden = !webauthnAvailable();
      oauthModes.hidden = false;
      selectOAuthMode(canCreate && !data.emailExists ? oauthCreateMode : oauthBindMode);
    } catch (error) { reportOAuthChoice(error instanceof PassportUiError ? error.message : COPY.networkError); }
    finally {
      byId('oauth-choice-loading').hidden = true;
      oauthChoiceCancel.disabled = false;
    }
  };
  const runOAuthChoice = async (button, task) => {
    if (oauthChoiceBusy || button.disabled) return;
    oauthChoiceBusy = true;
    oauthModes.inert = true;
    oauthChoiceCancel.disabled = button !== oauthChoiceCancel;
    const alternate = button === oauthBindPasskey ? byId('oauth-bind-submit') : button === byId('oauth-bind-submit') ? oauthBindPasskey : null;
    if (alternate) alternate.disabled = true;
    try { await runSecurity(button, reportOAuthChoice, task); }
    finally {
      if (alternate) alternate.disabled = false;
      oauthChoiceCancel.disabled = false;
      oauthModes.inert = false;
      oauthChoiceBusy = false;
    }
  };
  oauthBindForm.addEventListener('submit', (event) => {
    event.preventDefault();
    if ($$('input', oauthBindForm).some((input) => composing.has(input))) { say(COPY.composing, 'info'); return; }
    void runOAuthChoice(byId('oauth-bind-submit'), async () => {
      const username = byId('oauth-bind-username').value.trim();
      const password = byId('oauth-bind-password');
      const data = requireOk(await post('/api/auth/oauth-pending/bind', { username, password: password.value }));
      password.value = '';
      if (data?.twoFactorRedirect) await openTwoFactor(data.methods);
      else signedIn();
    });
  });
  oauthBindPasskey.addEventListener('click', () => void runOAuthChoice(oauthBindPasskey, async () => {
    if (!webauthnAvailable()) throw new PassportUiError(COPY.passkeyUnsupported);
    const username = byId('oauth-bind-username').value.trim();
    // 邮箱绑定使用可发现的通行密钥，指定账号时由服务端限定凭据。
    const options = requireOk(await post('/api/auth/oauth-pending/bind-passkey/options', username && !username.includes('@') ? { username } : {}), COPY.passkeyFailed);
    const response = await requestAssertion(options);
    requireOk(await post('/api/auth/oauth-pending/bind-passkey/verify', { response }), COPY.passkeyFailed);
    signedIn();
  }));
  oauthCreateForm.addEventListener('submit', (event) => {
    event.preventDefault();
    if ($$('input', oauthCreateForm).some((input) => composing.has(input))) { say(COPY.composing, 'info'); return; }
    const consent = tosConsent(oauthCreateForm);
    if (!consent) return;
    void runOAuthChoice(byId('oauth-create-submit'), async () => {
      const username = byId('oauth-create-username').value.trim();
      const name = byId('oauth-create-name').value.trim();
      const result = await post('/api/auth/oauth-pending/create', { username, name, ...consent });
      if (errorCode(result.data) === 'tos_consent_required') {
        if ($('input[name="tosAccepted"]', oauthCreateForm)) fieldError(oauthCreateForm, 'tosAccepted', COPY.tosRequired);
        else say(COPY.tosReload, 'error');
        return;
      }
      requireOk(result);
      signedIn();
    });
  });
  oauthChoiceCancel.addEventListener('click', () => void runOAuthChoice(oauthChoiceCancel, async () => {
    requireOk(await post('/api/auth/oauth-pending/cancel', {}));
    oauthBindForm.reset();
    oauthCreateForm.reset();
    await loadAfterOAuth();
  }));

  // QR Model 2, byte mode, level L. Prefer versions 3–6 and grow for longer account labels.
  const makeTotpQr = (uri) => {
    const bytes = new TextEncoder().encode(uri);
    // Data codewords, block count, ECC codewords per block, alignment centers.
    const versions = [
      [55, 1, 15, [6, 22]], [80, 1, 20, [6, 26]], [108, 1, 26, [6, 30]], [136, 2, 18, [6, 34]],
      [156, 2, 20, [6, 22, 38]], [194, 2, 24, [6, 24, 42]], [232, 2, 30, [6, 26, 46]], [274, 4, 18, [6, 28, 50]],
    ];
    const index = versions.findIndex(([capacity], i) => bytes.length <= capacity - (i < 7 ? 2 : 3));
    if (index < 0) return null;
    const version = index + 3;
    const [capacity, blockCount, eccLength, centers] = versions[index];
    const bits = [];
    const appendBits = (value, count) => {
      for (let shift = count - 1; shift >= 0; shift--) bits.push((value >>> shift) & 1);
    };
    appendBits(4, 4);
    appendBits(bytes.length, version < 10 ? 8 : 16);
    for (const byte of bytes) appendBits(byte, 8);
    appendBits(0, Math.min(4, capacity * 8 - bits.length));
    while (bits.length % 8) bits.push(0);
    const data = [];
    for (let i = 0; i < bits.length; i += 8) data.push(bits.slice(i, i + 8).reduce((value, bit) => value * 2 + bit, 0));
    for (let pad = 0; data.length < capacity; pad++) data.push(pad % 2 ? 0x11 : 0xec);

    // Reed–Solomon over GF(256), primitive polynomial x^8 + x^4 + x^3 + x^2 + 1.
    const multiply = (left, right) => {
      let product = 0;
      while (right) {
        if (right & 1) product ^= left;
        left <<= 1;
        if (left & 256) left ^= 0x11d;
        right >>>= 1;
      }
      return product;
    };
    let generator = [1];
    for (let i = 0, root = 1; i < eccLength; i++, root = multiply(root, 2)) {
      const next = [1];
      for (let j = 1; j <= generator.length; j++) next[j] = (generator[j] || 0) ^ multiply(generator[j - 1], root);
      generator = next;
    }
    const blocks = [];
    const redundancy = [];
    const shortLength = Math.floor(capacity / blockCount);
    const shortCount = blockCount - capacity % blockCount;
    for (let block = 0, start = 0; block < blockCount; block++) {
      const length = shortLength + Number(block >= shortCount);
      const chunk = data.slice(start, start + length);
      start += length;
      const remainder = [...chunk, ...Array(eccLength).fill(0)];
      for (let i = 0; i < length; i++) {
        const factor = remainder[i];
        for (let j = 1; j < generator.length; j++) remainder[i + j] ^= multiply(generator[j], factor);
      }
      blocks.push(chunk);
      redundancy.push(remainder.slice(length));
    }
    const codewords = [];
    for (const group of [blocks, redundancy]) {
      for (let col = 0; col < group[group.length - 1].length; col++) {
        for (const row of group) if (col < row.length) codewords.push(row[col]);
      }
    }

    const size = version * 4 + 17;
    const modules = Array.from({ length: size }, () => Array(size).fill(null));
    const place = (x, y, value) => {
      if (x >= 0 && y >= 0 && x < size && y < size) modules[y][x] = value;
    };
    const square = (x, y, radius, isDark) => {
      for (let dy = -radius; dy <= radius; dy++) {
        for (let dx = -radius; dx <= radius; dx++) place(x + dx, y + dy, isDark(Math.max(Math.abs(dx), Math.abs(dy))));
      }
    };
    for (let i = 0; i < size; i++) { place(6, i, i % 2 === 0); place(i, 6, i % 2 === 0); }
    const far = size - 4;
    for (const [x, y] of [[3, 3], [far, 3], [3, far]]) square(x, y, 4, (distance) => distance !== 2 && distance !== 4);
    const last = centers[centers.length - 1];
    for (const x of centers) for (const y of centers) {
      if ((x === 6 && (y === 6 || y === last)) || (x === last && y === 6)) continue;
      square(x, y, 2, (distance) => distance !== 1);
    }
    // Format bits for level L and mask 0, including BCH and the format XOR mask.
    const format = (i) => Boolean((0x77c4 >>> i) & 1);
    for (let i = 0; i < 6; i++) place(8, i, format(i));
    place(8, 7, format(6)); place(8, 8, format(7)); place(7, 8, format(8));
    for (let i = 9; i < 15; i++) place(14 - i, 8, format(i));
    for (let i = 0; i < 8; i++) place(size - 1 - i, 8, format(i));
    for (let i = 8; i < 15; i++) place(8, size - 15 + i, format(i));
    place(8, size - 8, true);
    if (version >= 7) {
      let remainder = version;
      for (let i = 0; i < 12; i++) remainder = (remainder << 1) ^ ((remainder >>> 11) * 0x1f25);
      const word = (version << 12) | remainder;
      for (let i = 0; i < 18; i++) {
        const x = size - 11 + i % 3;
        const y = Math.floor(i / 3);
        place(x, y, Boolean((word >>> i) & 1));
        place(y, x, Boolean((word >>> i) & 1));
      }
    }
    let bit = 0;
    let upward = true;
    for (let right = size - 1; right > 0; right -= 2) {
      if (right === 6) right = 5;
      for (let row = 0; row < size; row++) {
        const y = upward ? size - 1 - row : row;
        for (let x = right; x >= right - 1; x--) {
          if (modules[y][x] !== null) continue;
          const value = (codewords[bit >>> 3] >>> (7 - (bit & 7))) & 1;
          place(x, y, Boolean(value ^ Number((x + y) % 2 === 0)));
          bit++;
        }
      }
      upward = !upward;
    }
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('class', 'totp-qr');
    svg.setAttribute('viewBox', '0 0 ' + (size + 8) + ' ' + (size + 8));
    svg.setAttribute('shape-rendering', 'crispEdges');
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', COPY.totpQr);
    const path = document.createElementNS(ns, 'path');
    const commands = [];
    for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) {
      if (modules[y][x]) commands.push('M' + (x + 4) + ' ' + (y + 4) + 'h1v1h-1z');
    }
    path.setAttribute('d', commands.join(''));
    svg.append(path);
    return svg;
  };

  const initSecurityMethods = async (openEmail, loadEmail) => {
    const passkeyList = byId('passkey-list');
    const register = byId('passkey-register-btn');
    const emailForm = byId('passkey-register-email-form');
    const emailCode = byId('passkey-register-code');
    const emailCancel = byId('passkey-register-cancel');
    const singleFactor = byId('single-factor-toggle');
    const singleStatus = byId('single-factor-status');
    const totpSetup = byId('totp-setup-btn');
    const totpStatus = byId('totp-status');
    const totpSetupForm = byId('totp-setup-form');
    const totpDisableForm = byId('totp-disable-form');
    const totpSecret = byId('totp-secret');
    const totpQr = byId('totp-qr');
    const totpCancel = byId('totp-setup-cancel');
    const passkeyError = (message) => showMessage(byId('passkey-manage-err'), message);
    const singleError = (message) => showMessage(byId('single-factor-err'), message);
    const totpError = (message) => showMessage(byId('totp-err'), message);
    let methods = null;
    let methodsRead = 0;
    let methodsRequest = null;
    let keyBusy = true;
    let totpBusy = false;
    let totpEnrolling = false;
    const paintMethods = () => {
      const enabled = methods?.passkeySingleFactor === true;
      singleFactor.disabled = keyBusy || !methods || (!enabled && methods.passkeyCount < 2);
      singleFactor.setAttribute('aria-checked', String(enabled));
      singleFactor.textContent = enabled ? COPY.passkeySingleFactorOn : COPY.passkeySingleFactorOff;
      singleStatus.textContent = methods && !enabled && methods.passkeyCount < 2
        ? COPY.passkeySingleFactorCount.replace('{count}', methods.passkeyCount).replace('{remaining}', 2 - methods.passkeyCount) : '';
      singleStatus.hidden = !singleStatus.textContent;
      register.disabled = keyBusy;
      const totpEnabled = methods?.totpEnabled === true;
      totpSetup.disabled = totpBusy || !methods;
      totpSetup.hidden = totpEnabled || totpEnrolling;
      totpDisableForm.hidden = !totpEnabled;
      totpStatus.textContent = totpEnabled ? COPY.totpEnabled : '';
      totpStatus.hidden = !totpStatus.textContent;
    };
    const refreshMethods = () => {
      const read = ++methodsRead;
      methodsRequest = (async () => {
        try {
          const data = requireOk(await get('/api/account/security/methods'));
          if (read !== methodsRead) return methodsRequest;
          if (!Number.isInteger(data?.passkeyCount) || typeof data.passkeySingleFactor !== 'boolean' || typeof data.totpEnabled !== 'boolean') throw new Error();
          methods = data;
          singleError('');
          if (!totpBusy) totpError('');
          return true;
        } catch (error) {
          if (read !== methodsRead) return methodsRequest;
          methods = null;
          const message = error instanceof PassportUiError ? error.message : COPY.networkError;
          singleError(message);
          totpError(message);
          return false;
        } finally { if (read === methodsRead) paintMethods(); }
      })();
      return methodsRequest;
    };
    const makeButton = (label, className, type = 'button') => {
      const button = document.createElement('button');
      button.type = type;
      button.className = className;
      button.textContent = label;
      return button;
    };
    const runKey = async (button, report, task, fallback) => {
      if (keyBusy || button.disabled) return;
      await runSecurity(button, report, async () => {
        keyBusy = true;
        paintMethods();
        await task();
      }, fallback);
      keyBusy = false;
      paintMethods();
    };
    const refreshPasskeys = async (focusId) => {
      try {
        const rows = requireOk(await get('/api/auth/passkey/list-user-passkeys'));
        if (!Array.isArray(rows)) throw new Error();
        passkeyList.replaceChildren();
        passkeyList.hidden = rows.length === 0;
        byId('passkey-note').hidden = rows.length > 0;
        for (const row of rows) {
          const item = document.createElement('div');
          item.className = 'passkey-row';
          const display = document.createElement('div');
          display.className = 'lk';
          const icon = document.createElement('span');
          icon.className = 'mk';
          icon.append(makeKeyIcon());
          const name = document.createElement('b');
          name.textContent = row.name || COPY.passkeyDefaultName;
          const device = document.createElement('span');
          device.className = 's';
          device.textContent = row.deviceType === 'singleDevice' ? COPY.passkeyDeviceSingle : COPY.passkeyDeviceMulti;
          const actions = document.createElement('div');
          actions.className = 'form-actions';
          const rename = makeButton(COPY.passkeyRename, 'btn text');
          const remove = makeButton(COPY.passkeyDelete, 'btn text danger-text');
          const form = document.createElement('form');
          form.className = 'auth-form';
          form.hidden = true;
          const field = document.createElement('label');
          field.className = 'field';
          const input = document.createElement('input');
          input.type = 'text';
          input.required = true;
          input.maxLength = 128;
          field.append(COPY.passkeyName, input);
          const formActions = document.createElement('div');
          formActions.className = 'form-actions';
          const save = makeButton(COPY.securitySave, 'btn tonal sm', 'submit');
          const cancel = makeButton(COPY.securityCancel, 'btn text');
          formActions.append(save, cancel);
          form.append(field, formActions);
          rename.addEventListener('click', () => {
            passkeyError('');
            input.value = name.textContent;
            form.hidden = false;
            input.focus();
            input.select();
          });
          cancel.addEventListener('click', () => { form.hidden = true; passkeyError(''); rename.focus(); });
          form.addEventListener('submit', (event) => {
            event.preventDefault();
            void runKey(save, passkeyError, async () => {
              const value = input.value.trim();
              if (!value || [...value].length > 64) throw new PassportUiError(ERRORS.invalid_passkey_name);
              const response = await fetch('/api/account/passkeys/' + encodeURIComponent(row.id), {
                method: 'PATCH', credentials: 'same-origin',
                headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: value }),
              });
              requireOk({ response, data: await response.json().catch(() => null) });
              toast(COPY.passkeyRenameSaved);
              await refreshPasskeys(row.id);
            });
          });
          remove.addEventListener('click', () => void runKey(remove, passkeyError, async () => {
            const result = await post('/api/auth/passkey/delete-passkey', { id: row.id });
            if (result.response.status === 409 && errorCode(result.data) === 'passkey_single_factor_min_keys') {
              throw new PassportUiError(ERRORS.passkey_single_factor_min_keys);
            }
            requireOk(result);
            toast(COPY.passkeyDeleted);
            await Promise.all([refreshPasskeys(), refreshMethods(), loadEmail()]);
          }).then(() => { if (!remove.isConnected) register.focus(); }));
          actions.append(rename, remove);
          display.append(icon, name, device, actions);
          item.append(display, form);
          passkeyList.append(item);
          if (row.id === focusId) rename.focus();
        }
      } catch (error) { passkeyError(error instanceof PassportUiError ? error.message : COPY.networkError); }
    };
    const getProof = async (action, method, payload) => {
      const data = requireOk(await post('/api/account/passkeys/register/step-up', { action, method, ...payload }));
      if (typeof data?.proof !== 'string' || !data.proof) throw new PassportUiError(GENERIC);
      return data.proof;
    };
    const passkeyProof = async (action) => {
      if (!webauthnAvailable()) throw new PassportUiError(COPY.passkeyUnsupported);
      const options = requireOk(await post('/api/account/passkeys/register/passkey/options', { action }));
      if (!options?.allowCredentials?.length) throw new PassportUiError(COPY.passkeyFailed);
      return getProof(action, 'passkey', { response: await requestAssertion(options) });
    };
    const closeEmailCode = () => { emailForm.reset(); emailForm.hidden = true; };
    const createPasskey = async (proof) => {
      const headers = stepUpHeader(proof);
      const options = requireOk(await get('/api/auth/passkey/generate-register-options', headers), COPY.passkeyRegisterFailed);
      let encoded;
      try {
        const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON?.(options) ?? {
          ...options, challenge: b64urlToBuf(options.challenge), user: { ...options.user, id: b64urlToBuf(options.user.id) },
          excludeCredentials: (options.excludeCredentials || []).map((cred) => ({ ...cred, id: b64urlToBuf(cred.id) })),
        };
        const credential = await navigator.credentials.create({ publicKey });
        if (!credential) throw new Error();
        const response = credential.response;
        encoded = credential.toJSON?.() ?? {
          id: credential.id, rawId: bufToB64url(credential.rawId), type: credential.type,
          response: {
            clientDataJSON: bufToB64url(response.clientDataJSON), attestationObject: bufToB64url(response.attestationObject),
            transports: response.getTransports?.() ?? [],
          },
          clientExtensionResults: credential.getClientExtensionResults?.() ?? {},
        };
      } catch (error) { throw new PassportUiError(COPY.passkeyRegisterFailed); }
      requireOk(await post('/api/auth/passkey/verify-registration', { response: encoded, name: COPY.passkeyDefaultName }, headers), COPY.passkeyRegisterFailed);
      toast(COPY.passkeyRegistered);
      await Promise.all([refreshPasskeys(), refreshMethods(), loadEmail()]);
    };
    register.addEventListener('click', () => void runKey(register, passkeyError, async () => {
      if (!webauthnAvailable()) throw new PassportUiError(COPY.passkeyUnsupported);
      if (!await refreshMethods()) throw new PassportUiError(COPY.networkError);
      if (methods.passkeyCount === 0) {
        const result = await post('/api/account/passkeys/register/email/send', {});
        if (!result.response.ok && errorCode(result.data) === 'email_not_bound') openEmail();
        requireOk(result);
        emailForm.reset();
        emailForm.hidden = false;
        emailCode.focus();
      } else {
        closeEmailCode();
        toast(COPY.passkeyRegisterStepUp);
        await createPasskey(await passkeyProof('passkey.register'));
      }
    }).then(() => { if (register.isConnected && emailForm.hidden && !document.activeElement.closest('#email-details')) register.focus(); }));
    emailForm.addEventListener('submit', (event) => {
      event.preventDefault();
      const button = $('button[type="submit"]', emailForm);
      if (keyBusy) return;
      void runKey(button, passkeyError, async () => {
        emailCancel.disabled = true;
        try {
          const proof = await getProof('passkey.register', 'email', { code: emailCode.value });
          closeEmailCode();
          await createPasskey(proof);
        } finally { emailCancel.disabled = false; }
      }).then(() => { if (emailForm.hidden) register.focus(); });
    });
    emailCancel.addEventListener('click', () => { closeEmailCode(); passkeyError(''); register.focus(); });
    singleFactor.addEventListener('click', () => void runKey(singleFactor, singleError, async () => {
      const enabled = !methods.passkeySingleFactor;
      toast(COPY.passkeyRegisterStepUp);
      const proof = await passkeyProof('passkey.single_factor');
      requireOk(await post('/api/account/security/passkey-single-factor', { enabled }, stepUpHeader(proof)));
      await refreshMethods();
      toast(enabled ? COPY.passkeySingleFactorOn : COPY.passkeySingleFactorOff);
    }).then(() => { if (!singleFactor.disabled) singleFactor.focus(); }));

    const clearTotpSetup = () => {
      totpEnrolling = false;
      totpSetupForm.hidden = true;
      totpSetupForm.reset();
      totpSecret.value = '';
      totpQr.replaceChildren();
    };
    const runTotp = async (button, task) => {
      if (totpBusy || button.disabled) return;
      await runSecurity(button, totpError, async () => {
        totpBusy = true;
        totpCancel.disabled = true;
        paintMethods();
        await task();
      });
      totpBusy = false;
      totpCancel.disabled = false;
      paintMethods();
    };
    totpSetup.addEventListener('click', () => void runTotp(totpSetup, async () => {
      const data = requireOk(await post('/api/account/security/totp/setup', {}));
      if (typeof data?.secret !== 'string' || typeof data.otpauthUri !== 'string') throw new PassportUiError(GENERIC);
      const qr = makeTotpQr(data.otpauthUri);
      totpQr.replaceChildren(...(qr ? [qr] : []));
      byId('totp-scan').textContent = qr ? COPY.totpScan : COPY.totpManual;
      totpSecret.value = data.secret;
      totpEnrolling = true;
      totpSetupForm.hidden = false;
      byId('totp-enable-code').focus();
    }));
    totpCancel.addEventListener('click', () => { clearTotpSetup(); totpError(''); paintMethods(); totpSetup.focus(); });
    byId('totp-copy-btn').addEventListener('click', async () => {
      try { await navigator.clipboard.writeText(totpSecret.value); toast(COPY.totpCopied); }
      catch (error) { totpSecret.focus(); totpSecret.select(); toast(COPY.totpCopyFailed); }
    });
    totpSetupForm.addEventListener('submit', (event) => {
      event.preventDefault();
      void runTotp($('button[type="submit"]', totpSetupForm), async () => {
        const result = await post('/api/account/security/totp/enable', { code: byId('totp-enable-code').value });
        if (!result.response.ok && errorCode(result.data) === 'totp_setup_expired') clearTotpSetup();
        requireOk(result);
        clearTotpSetup();
        await refreshMethods();
        toast(COPY.totpEnabled);
        if (!totpDisableForm.hidden) byId('totp-disable-code').focus();
      }).then(() => { if (!totpEnrolling && !totpSetup.hidden && !totpSetup.disabled) totpSetup.focus(); });
    });
    totpDisableForm.addEventListener('submit', (event) => {
      event.preventDefault();
      void runTotp($('button[type="submit"]', totpDisableForm), async () => {
        requireOk(await post('/api/account/security/totp/disable', { code: byId('totp-disable-code').value }));
        totpDisableForm.reset();
        await refreshMethods();
        toast(COPY.totpDisabled);
      }).then(() => { if (!totpSetup.hidden && !totpSetup.disabled) totpSetup.focus(); });
    });
    register.disabled = true;
    await Promise.all([refreshPasskeys(), refreshMethods()]);
    keyBusy = false;
    paintMethods();
  };
  // ── Pending login second factor ──
  const passkeyErr = (message) => showMessage(byId('passkey-err'), message);
  const passkeyStage = byId('passkey-2fa-stage');
  const passkeyVerify = byId('passkey-verify-btn');
  const passkeyCancel = byId('passkey-cancel');
  const totpVerifyForm = byId('totp-2fa-form');
  const totpVerifyCode = byId('totp-2fa-code');
  const totpVerifySubmit = $('button[type="submit"]', totpVerifyForm);
  const factorSwitch = byId('two-factor-switch');
  let factor = null;
  let factorMethods = [];
  let factorRequest = null;
  const paintFactor = (selected) => {
    factor = selected;
    passkeyStage.hidden = factor !== 'passkey';
    totpVerifyForm.hidden = factor !== 'totp';
    factorSwitch.hidden = factorMethods.length < 2;
    factorSwitch.textContent = factor === 'passkey' ? COPY.twoFactorUseTotp : COPY.twoFactorUsePasskey;
  };
  const openTwoFactor = async (methods) => {
    setView('passkey');
    byId('two-factor-title').focus();
    passkeyErr('');
    totpVerifyForm.reset();
    factorMethods = [];
    paintFactor(null);
    const loading = byId('two-factor-loading');
    loading.hidden = false;
    passkeyCancel.disabled = true;
    try {
      if (!Array.isArray(methods)) {
        const data = requireOk(await get('/api/auth/2fa/status'));
        methods = data?.pending ? data.methods : [];
      }
      factorMethods = ['passkey', 'totp'].filter((method) => Array.isArray(methods) && methods.includes(method));
      const initial = factorMethods.includes('totp') && !webauthnAvailable() ? 'totp' : factorMethods[0];
      paintFactor(initial);
      if (!initial) passkeyErr(COPY.twoFactorUnavailable);
    } catch (error) { passkeyErr(error instanceof PassportUiError ? error.message : COPY.networkError); }
    finally { loading.hidden = true; passkeyCancel.disabled = false; }
  };
  factorSwitch.addEventListener('click', () => {
    factorRequest?.abort();
    factorRequest = null;
    busy(passkeyVerify, false);
    busy(totpVerifySubmit, false);
    passkeyCancel.disabled = false;
    passkeyErr('');
    totpVerifyForm.reset();
    paintFactor(factor === 'passkey' ? 'totp' : 'passkey');
    (factor === 'totp' ? totpVerifyCode : passkeyVerify).focus();
  });
  const runFactor = async (button, task) => {
    if (factorRequest || button.disabled || factorSwitch.disabled) return;
    const request = new AbortController();
    factorRequest = request;
    passkeyErr('');
    busy(button, true);
    try { await task(request.signal); }
    catch (error) {
      if (!request.signal.aborted) passkeyErr(error instanceof PassportUiError ? error.message : COPY.networkError);
    } finally {
      if (factorRequest === request) {
        factorRequest = null;
        busy(button, false);
        passkeyCancel.disabled = false;
      }
    }
  };
  passkeyVerify.addEventListener('click', () => void runFactor(passkeyVerify, async (signal) => {
    if (!webauthnAvailable()) throw new PassportUiError(COPY.passkeyUnsupported);
    const options = requireOk(await get('/api/auth/passkey-2fa/generate-options', undefined, signal), COPY.passkeyFailed);
    if (signal.aborted) return;
    if (!options?.allowCredentials?.length) throw new PassportUiError(COPY.passkeyFailed);
    const response = await requestAssertion(options, signal);
    if (signal.aborted) return;
    passkeyCancel.disabled = true;
    requireOk(await post('/api/auth/passkey-2fa/verify', { response }, undefined, signal), COPY.passkeyFailed);
    if (!signal.aborted) signedIn();
  }));
  totpVerifyForm.addEventListener('submit', (event) => {
    event.preventDefault();
    void runFactor(totpVerifySubmit, async (signal) => {
      passkeyCancel.disabled = true;
      requireOk(await post('/api/auth/totp-2fa/verify', { code: totpVerifyCode.value }, undefined, signal));
      if (!signal.aborted) signedIn();
    });
  });
  passkeyCancel.addEventListener('click', () => void runSecurity(passkeyCancel, passkeyErr, async () => {
    factorRequest?.abort();
    factorRequest = null;
    busy(passkeyVerify, false);
    busy(totpVerifySubmit, false);
    factorSwitch.disabled = true;
    try {
      if (body.getAttribute('data-oauth-pending') === 'true') {
        requireOk(await post('/api/auth/oauth-pending/cancel', {}));
        clearOAuthPending();
      } else {
        requireOk(await post('/api/auth/passkey-2fa/cancel', {}));
      }
      totpVerifyForm.reset();
      body.removeAttribute('data-passkey-pending');
      if (await load()) byId('login-username')?.focus();
    } finally { factorSwitch.disabled = false; }
  }));
  const showOAuthFeedback = () => {
    const url = new URL(window.location.href);
    const params = url.searchParams;
    const linked = params.get('linked');
    const error = params.get('error');
    const knownProvider = Object.hasOwn(LABELS, linked);
    if (knownProvider) toast(COPY.oauthLinked.replace('{label}', LABELS[linked]));
    if (params.has('error')) toast(Object.hasOwn(ERRORS, error) ? ERRORS[error] : GENERIC, 'error');
    if (knownProvider) params.delete('linked');
    if (params.has('error')) {
      params.delete('error');
      params.delete('error_description');
    }
    if (url.href !== window.location.href) history.replaceState(history.state, '', url);
  };
  const init = async () => {
    if (body.getAttribute('data-passkey-pending') === 'true') await openTwoFactor();
    else if (body.hasAttribute('data-user')) await renderUser();
    else if (body.getAttribute('data-oauth-pending') === 'true') await openOAuthChoice();
    else await load();
    showOAuthFeedback();
    body.setAttribute('data-ready', '1');
  };
  init();
})();
`;
