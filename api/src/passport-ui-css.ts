// Passport 外置 CSS（M3E 规范对齐、zero-inline、Profile B CSP style-src 'self'）。
// Fraunces 优先同源全轴字体；其余拉丁字体优先 fonts.gstatic.cn，同源哈希资产兜底；CJK 按区段加载。
import { PASSPORT_WEBFONTS_CSS } from './passport-webfonts.ts';

export const PASSPORT_CSS = PASSPORT_WEBFONTS_CSS + `@property --sl { syntax: '<color>'; inherits: false; initial-value: transparent; }
:root {
  color-scheme: light dark;
  --r-sm: 12px; --r-md: 20px; --r-lg: 28px; --r-xl: 36px;
  --target: 40px; --hit: 24px;
  --spring-fast: linear(0, 0.038 2.5%, 0.13 5%, 0.254 7.5%, 0.386 10%, 0.526 12.5%, 0.658 15%, 0.769 17.5%, 0.868 20%, 0.948 22.5%, 1.005 25%, 1.048 27.5%, 1.075 30%, 1.089 32.5%, 1.09 37.5%, 1.006 57.5%, 1);
  --spring-fast-ms: 400ms;
  --spring-default: linear(0, 0.023 2.5%, 0.081 5%, 0.16 7.5%, 0.528 17.5%, 0.681 22.5%, 0.746 25%, 0.802 27.5%, 0.889 32.5%, 0.947 37.5%, 0.994 45%, 1.014 55%, 1);
  --spring-default-ms: 450ms;
  --ease-effects: cubic-bezier(.31, .94, .34, 1);
  --ease-effects-fast-ms: 150ms;
  --ease-effects-default-ms: 200ms;
  --mono: 'Chivo Mono', 'Noto Sans SC', ui-monospace, 'Microsoft YaHei', Consolas, monospace;
  --sans: 'Atkinson Hyperlegible Next', 'Noto Sans SC', 'PingFang SC', 'Microsoft YaHei', system-ui, sans-serif;
  --display: 'Fraunces', 'Noto Serif SC', 'Source Han Serif SC', 'Songti SC', 'STSong', 'SimSun', Georgia, serif;
  /* Fixed scan contrast: ahead-flank background and light on-primary. */
  --qr-ink: #000000; --qr-paper: #ffffff;
}
/* Passport --surface is the page background, --s-lowest is the card paper. */
:root,
:root[data-palette='bad-aqua'] {
  --primary: #0b59ad; --on-primary: #ffffff; --primary-c: #d4e3ff; --on-primary-c: #00285a;
  --secondary: #3e7fc4; --secondary-c: #d9e4f3; --on-secondary-c: #0a2544;
  --tertiary: #8f5600; --tertiary-c: #f4e2c3;
  --error: #bd234e; --error-c: #fbdde5; --on-error-c: #4a0c1d; --danger: var(--error);
  --s-lowest: #fafdff; --surface: #edf3fa; --s-low: #f1f6fc; --s-cont: #e3ecf7; --s-high: #dae6f5; --s-top: #cfdeef;
  --on-surface: #0a2544; --on-var: #445f7d; --outline: #687a8e; --outline-v: #c0d2e6;
  --success: #24783a; --brand-mark-bg: var(--s-lowest);
  --scrim: rgb(10 37 68 / 38%);
  --glass: rgb(250 253 255 / 82%);
  --grid: #c9d9ea;
  --glow: 0 0 0 transparent;
  --sh1: 0 8px 32px rgb(10 37 68 / 8%), 0 1px 2px rgb(10 37 68 / 5%);
  --sh3: 0 12px 40px rgb(10 37 68 / 16%), 0 2px 6px rgb(10 37 68 / 8%);
}
:root[data-theme='day'],
:root[data-palette='bad-aqua'][data-theme='day'],
:root[data-palette='bon-voyage'][data-theme='day'] { color-scheme: light; }
:root[data-theme='night'],
:root[data-palette][data-theme='night'],
:root[data-palette='ahead-flank'] { color-scheme: dark; }
:root[data-palette='bon-voyage'] {
  --primary: #1a5875; --on-primary: #ffffff; --primary-c: #c8e3f1; --on-primary-c: #0b3446;
  --secondary: #638660; --secondary-c: #dae5df; --on-secondary-c: #0f2a3d;
  --tertiary: #8e6119; --tertiary-c: #f5ecd7;
  --error: #b83a24; --error-c: #f8ddd6; --on-error-c: #4a140c; --danger: var(--error);
  --s-lowest: #f7f8f4; --surface: #eceee8; --s-low: #f2f3ef; --s-cont: #e4e8e1; --s-high: #dde2da; --s-top: #d3d9d0;
  --on-surface: #0f2a3d; --on-var: #44596a; --outline: #6b7a83; --outline-v: #bec8c3;
  --success: #24783a; --brand-mark-bg: var(--s-lowest);
  --scrim: rgb(15 42 61 / 38%);
  --glass: rgb(247 248 244 / 82%);
  --grid: #c9d1c8;
  --glow: 0 0 0 transparent;
  --sh1: 0 8px 32px rgb(15 42 61 / 8%), 0 1px 2px rgb(15 42 61 / 5%);
  --sh3: 0 12px 40px rgb(15 42 61 / 16%), 0 2px 6px rgb(15 42 61 / 8%);
}
:root[data-theme='night'],
:root[data-palette][data-theme='night'],
:root[data-palette='ahead-flank'] {
  --primary: #6bbfdc; --on-primary: #06212e; --primary-c: #0f4b63; --on-primary-c: #c6ecfb;
  --secondary: #6bbfdc; --secondary-c: #1c3748; --on-secondary-c: #d3e7f2;
  --tertiary: #e3b04b; --tertiary-c: #3d2f0d;
  --error: #ff795c; --error-c: #5c1d10; --on-error-c: #ffd9d0; --danger: var(--error);
  --s-lowest: #0a141c; --surface: #000000; --s-low: var(--s-lowest); --s-cont: #0e1b25; --s-high: #132330; --s-top: #1a2e3e;
  --on-surface: #e2ecf2; --on-var: #97b0be; --outline: #6d8594; --outline-v: #1e3445;
  --success: #7fd28f; --brand-mark-bg: #e6eef2; /* --m-day-ocean */
  --scrim: rgb(0 0 0 / 60%); --glass: rgb(10 20 28 / 82%); --grid: #12222e;
  --glow: 0 0 0 transparent;
  --sh1: 0 8px 32px rgb(0 0 0 / 50%), 0 1px 3px rgb(0 0 0 / 60%); --sh3: 0 12px 40px #000a, 0 2px 6px #0004;
}
@media (prefers-color-scheme: dark) {
  :root[data-theme='auto'],
  :root[data-palette][data-theme='auto'] {
    --primary: #6bbfdc; --on-primary: #06212e; --primary-c: #0f4b63; --on-primary-c: #c6ecfb;
    --secondary: #6bbfdc; --secondary-c: #1c3748; --on-secondary-c: #d3e7f2;
    --tertiary: #e3b04b; --tertiary-c: #3d2f0d;
    --error: #ff795c; --error-c: #5c1d10; --on-error-c: #ffd9d0; --danger: var(--error);
    --s-lowest: #0a141c; --surface: #000000; --s-low: var(--s-lowest); --s-cont: #0e1b25; --s-high: #132330; --s-top: #1a2e3e;
    --on-surface: #e2ecf2; --on-var: #97b0be; --outline: #6d8594; --outline-v: #1e3445;
    --success: #7fd28f; --brand-mark-bg: #e6eef2; /* --m-day-ocean */
    --scrim: rgb(0 0 0 / 60%); --glass: rgb(10 20 28 / 82%); --grid: #12222e;
    --glow: 0 0 0 transparent;
    --sh1: 0 8px 32px rgb(0 0 0 / 50%), 0 1px 3px rgb(0 0 0 / 60%); --sh3: 0 12px 40px #000a, 0 2px 6px #0004;
  }
}
* { box-sizing: border-box; }
::selection { background: color-mix(in srgb, var(--primary) 28%, transparent); color: var(--on-surface); }
[hidden] { display: none !important; }
body {
  margin: 0; overflow: auto; background: var(--surface); color: var(--on-surface);
  font-family: var(--sans); font-size: 15px; line-height: 1.55;
  -webkit-font-smoothing: antialiased;
}
body::before {
  content: ''; position: fixed; inset: 0; z-index: -1; background:
    radial-gradient(60% 50% at 85% 0%, color-mix(in oklab, var(--primary) 14%, transparent), transparent 70%),
    radial-gradient(50% 45% at 0% 100%, color-mix(in oklab, var(--tertiary) 14%, transparent), transparent 70%),
    radial-gradient(circle at 1.5px 1.5px, var(--grid) 1.1px, transparent 1.4px) 0 0 / 22px 22px;
}
.visually-hidden:where(:not(:focus-within, :active)) {
  position: absolute !important;
  clip-path: inset(50%) !important;
  overflow: hidden !important;
  width: 1px !important;
  height: 1px !important;
  margin: -1px !important;
  padding: 0 !important;
  border: 0 !important;
  white-space: nowrap !important;
}
.mono-label { font: 600 11px/1.4 var(--mono); letter-spacing: .12em; text-transform: uppercase; color: var(--on-var); }
.spacer { flex: 1; }
.surface { background: var(--glass); backdrop-filter: blur(22px) saturate(1.18); border: 1px solid var(--outline-v); box-shadow: var(--sh1); }
.card-s { background: var(--glass); backdrop-filter: blur(22px) saturate(1.18); border: 1px solid var(--outline-v); border-radius: var(--r-xl); box-shadow: var(--sh1); position: relative; overflow: visible; }
.card-s::before { content: ''; position: absolute; inset: 0; border-radius: inherit; background: linear-gradient(90deg, transparent, var(--tertiary), transparent) top / 100% 2px no-repeat; opacity: .7; pointer-events: none; transition: opacity var(--ease-effects-default-ms) var(--ease-effects); }
.skip { position: absolute !important; top: -9999px; left: -9999px; z-index: 99; padding: 10px 16px; border-radius: 0 0 12px 0; background: var(--primary); color: var(--on-primary); font-weight: 700; text-decoration: none; }
.skip:focus { top: 0; left: 0; }
.top { position: fixed; inset: max(14px, env(safe-area-inset-top)) 16px auto; display: flex; justify-content: space-between; align-items: center; z-index: 5; pointer-events: none; overflow: visible; }
.top > * { pointer-events: auto; }
.top-actions { display: flex; align-items: center; gap: 8px; overflow: visible; }
.back { display: flex; align-items: center; gap: 6px; height: var(--target); padding: 0 18px 0 12px; border-radius: 9999px; text-decoration: none; color: inherit; font-weight: 700; font-size: 14px; background-image: linear-gradient(var(--sl), var(--sl)); transition: --sl var(--ease-effects-fast-ms) var(--ease-effects), border-radius var(--spring-fast-ms) var(--spring-fast), border-color var(--ease-effects-fast-ms) var(--ease-effects); }
.back[aria-expanded='true']:not(:active) { border-radius: 16px; border-color: var(--outline); }
.back:active { border-radius: 8px; }
.network-nav { position: relative; min-width: 0; }
#network-menu-btn { cursor: pointer; font-family: var(--sans); text-align: start; line-height: 1.15; height: auto; min-height: var(--target); max-width: 100%; }
#network-menu-btn[aria-expanded='true'] .chev { rotate: 180deg; }
.network-dropdown { position: absolute; top: calc(100% + 8px); inset-inline-start: 0; width: max-content; max-width: calc(100vw - 32px); padding: 12px 16px; border-radius: var(--r-sm); background: var(--s-lowest); color: var(--on-var); }
.icon-btn { flex: none; width: var(--target); height: var(--target); display: grid; place-items: center; border-radius: 50%; border: 1px solid var(--outline-v); background: var(--glass); backdrop-filter: blur(22px) saturate(1.18); box-shadow: var(--sh1); color: inherit; cursor: pointer; background-image: linear-gradient(var(--sl), var(--sl)); transition: --sl var(--ease-effects-fast-ms) var(--ease-effects), border-radius var(--spring-fast-ms) var(--spring-fast), background-color var(--ease-effects-fast-ms) var(--ease-effects), border-color var(--ease-effects-fast-ms) var(--ease-effects); }
@media (hover: hover) {
  .back:hover:not(:active) { border-radius: 16px; border-color: var(--outline); }
  .icon-btn:hover:not(:disabled) { border-radius: 16px; border-color: var(--outline); }
}
.icon-btn:active:not(:disabled) { border-radius: 8px; }
.icon-btn:disabled { opacity: .38; filter: grayscale(.65); cursor: not-allowed; --sl: transparent; }
.icon-btn svg, .back svg { width: 18px; height: 18px; fill: none; stroke: currentColor; stroke-width: 2; stroke-linecap: round; stroke-linejoin: round; }
.ic-theme { display: none; }
[data-theme='day'] .ic-day,
[data-theme='night'] .ic-night,
[data-theme='auto'] .ic-auto { display: block; }
.palette-style-swatch {
  width: 18px; height: 18px; border-radius: 50%;
  border: 1px solid var(--outline-v);
  background: conic-gradient(var(--palette-swatch-a) 0 33%, var(--palette-swatch-b) 33% 66%, var(--palette-swatch-c) 66% 100%);
  box-shadow: 0 0 0 1px color-mix(in srgb, var(--s-lowest) 80%, transparent);
}
/* Preview the selected light palette's primary, day land, and orbit colors. */
#palette-btn[data-palette-option='bad-aqua'] {
  --palette-swatch-a: #0b59ad; --palette-swatch-b: #3e7fc4; --palette-swatch-c: #f09d18;
}
#palette-btn[data-palette-option='bon-voyage'] {
  --palette-swatch-a: #1a5875; --palette-swatch-b: #638660; --palette-swatch-c: #b8893a;
}
.pp { min-height: 100dvh; display: grid; grid-template-columns: minmax(0, 1fr) minmax(380px, 472px); gap: clamp(24px, 5vw, 72px); align-items: center; max-width: 1120px; margin: 0 auto; padding: 88px 24px 80px; }
.intro { display: grid; justify-items: start; gap: 10px; }
.intro-kicker { font: 600 .875rem/1.25 var(--sans); color: var(--on-var); }
.intro-copy { font-size: 16px; color: var(--on-var); max-width: 34ch; margin: 0; line-height: 1.6; }
.gallery-frame {
  position: relative; display: grid; justify-items: center; gap: 12px;
  width: 100%; min-width: 0; margin: 18px 0 0; padding: 12px;
  border: 1px solid var(--outline-v); outline: 1px solid var(--outline-v); outline-offset: 4px;
  background: var(--s-low);
}
.gallery-frame::before, .gallery-frame::after {
  content: ''; position: absolute; inset: -1px; pointer-events: none;
  background:
    linear-gradient(var(--tertiary), var(--tertiary)) top left / 14px 1px,
    linear-gradient(var(--tertiary), var(--tertiary)) top left / 1px 14px,
    linear-gradient(var(--tertiary), var(--tertiary)) bottom right / 14px 1px,
    linear-gradient(var(--tertiary), var(--tertiary)) bottom right / 1px 14px;
  background-repeat: no-repeat;
}
.gallery-frame::after { transform: scaleX(-1); }
.gallery-empty { min-height: clamp(112px, 27vh, 240px); background: transparent; }
.gallery-img {
  max-width: 100%; max-height: min(54vh, 440px); width: auto; height: auto;
  object-fit: contain; display: block;
}
.gallery-caption { width: 100%; font: 400 .875rem/1.65 var(--sans); color: var(--on-var); overflow-wrap: anywhere; }
.gallery-caption-main { margin: 0; }
.gallery-caption-meta {
  --on-surface-var: var(--on-var);
  font-size: 0.75rem; color: var(--on-surface-var); display: flex; justify-content: space-between;
  align-items: baseline; gap: 6px 12px; flex-wrap: wrap;
}
.gallery-caption-main + .gallery-caption-meta { margin-top: 4px; }
.gallery-license { margin-left: auto; text-align: right; }
.gallery-caption a, .tos-label a { color: var(--primary); text-underline-offset: .15em; }
.mono-label, .mrz, .bili-code-row input { font-variant-numeric: tabular-nums; }
.panel { padding: 30px; display: grid; gap: 22px; min-width: 0; }
.panel-head { display: grid; gap: 4px; min-width: 0; }
body[data-hide-panel-head='true'] .panel-head { display: none; }
.panel-head h1, .oauth-choice-head h2, .reset-face h2, .err h2, .code-title, .pp-id h2, .intro h1, .intro h2 { font-family: var(--display); font-weight: 600; letter-spacing: 0; font-variation-settings: 'SOFT' 100; }
.panel-head h1 { margin: 0; font-size: 28px; line-height: 1.25; }
.panel-sub { margin: 0; font-size: 13.5px; color: var(--on-var); }
.view { display: none; gap: 18px; }
.view.on { display: grid; }
@keyframes rise { from { opacity: 0; translate: 0 6px; } to { opacity: 1; translate: 0 0; } }
.platforms { display: grid; gap: 10px; }
.plat { display: flex; align-items: center; gap: 14px; min-height: 60px; padding: 8px 16px 8px 12px; border-radius: var(--r-md); border: 1px solid var(--outline-v); background: var(--s-low); color: inherit; text-align: left; font: inherit; cursor: pointer; background-image: linear-gradient(var(--sl), var(--sl)); transition: --sl var(--ease-effects-fast-ms) var(--ease-effects), border-radius var(--spring-default-ms) var(--spring-default), transform var(--spring-fast-ms) var(--spring-fast), background-color var(--ease-effects-fast-ms) var(--ease-effects), border-color var(--ease-effects-fast-ms) var(--ease-effects), box-shadow var(--ease-effects-default-ms) var(--ease-effects); }
.plat:hover:not(:disabled) { border-radius: var(--r-lg); border-color: var(--outline); box-shadow: var(--sh1); }
.plat:active:not(:disabled) { transform: scale(.98); }
.plat .mk { width: 40px; height: 40px; border-radius: var(--r-sm); display: grid; place-items: center; font: 800 13px var(--sans); color: var(--on-surface); background: var(--s-high); flex-shrink: 0; }
.plat-label { min-width: 0; font-size: 14px; line-height: 1.3; font-weight: 700; overflow-wrap: anywhere; }
.platforms[data-layout='single'] { grid-template-columns: minmax(0, 1fr); }
.platforms[data-layout='pair'] { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
.platforms[data-layout='pair'] .plat { min-height: 48px; padding: 8px 12px; gap: 10px; }
.platforms[data-layout='pair'] .mk, .platforms[data-layout='icons'] .mk { width: 30px; height: 30px; }
.platforms[data-layout='pair'] .plat-label { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.platforms[data-layout='icons'] { display: flex; flex-wrap: wrap; justify-content: center; gap: 10px; }
.platforms[data-layout='icons'] .plat { flex: 0 1 76px; min-width: 68px; min-height: 64px; padding: 10px 8px 8px; flex-direction: column; justify-content: center; text-align: center; gap: 6px; border-radius: var(--r-lg); }
.platforms[data-layout='icons'] .plat-label { font-size: 12px; }
@media (max-width: 340px) {
  .platforms[data-layout='pair'] { grid-template-columns: minmax(0, 1fr); }
}
.oauth-choice-head { display: grid; justify-items: center; gap: 8px; text-align: center; overflow-wrap: anywhere; }
.oauth-choice-head h2 { margin: 0; font-size: 26px; line-height: 1.25; }
.oauth-choice-head .mk { width: 48px; height: 48px; display: grid; place-items: center; border-radius: 50%; }
.oauth-modes { display: grid; grid-auto-columns: minmax(0, 1fr); grid-auto-flow: column; gap: 8px; padding: 4px; border-radius: var(--r-lg); background: var(--s-cont); }
.oauth-modes .btn { white-space: normal; text-align: center; padding-inline: 6px; border-radius: var(--r-md); }
.oauth-modes .btn[aria-selected='true'] { background: var(--primary-c); color: var(--on-primary-c); text-decoration: underline; text-underline-offset: .25em; }
.bili-methods .btn[aria-pressed='true'] { background: var(--primary-c); color: var(--on-primary-c); font-weight: 700; }
.bili-challenge { display: grid; gap: 14px; min-width: 0; }
.bili-guidance { margin: 0; white-space: pre-wrap; overflow-wrap: anywhere; }
.bili-code-card { display: grid; gap: 10px; padding: 14px; border: 1px solid var(--outline-v); background: var(--s-low); border-radius: var(--r-lg); }
.bili-code-top { display: flex; align-items: baseline; justify-content: space-between; flex-wrap: wrap; gap: 8px; font-size: 13px; font-weight: 600; }
.bili-code-row { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; }
.bili-code-row input { flex: 1 1 12ch; min-width: 0; width: 100%; color: var(--on-primary-c); background: var(--primary-c); border: 0; border-radius: var(--r-sm); padding: 12px; text-align: center; font: 700 clamp(1rem, 3.6vw, 1.3rem)/1.4 var(--mono); letter-spacing: .025em; }
.bili-code-row .btn { flex: 0 0 auto; }
#bili-countdown { font-variant-numeric: tabular-nums; }
#bili-destination { text-align: center; white-space: normal; overflow-wrap: anywhere; }
.chev { width: 18px; height: 18px; fill: none; stroke: currentColor; stroke-width: 2; stroke-linecap: round; stroke-linejoin: round; flex-shrink: 0; transition: rotate var(--spring-fast-ms) var(--spring-fast); }
details[open] > summary .chev { rotate: 180deg; }
details::details-content { interpolate-size: allow-keywords; overflow: clip; contain: layout; }
details:not([open])::details-content { block-size: 0; }
@media (prefers-reduced-motion: no-preference) {
  details::details-content { transition: block-size .26s var(--ease-effects), content-visibility .26s allow-discrete, display .26s allow-discrete; }
}
.divider { display: flex; align-items: center; gap: 12px; font-size: 12px; font-weight: 600; color: var(--on-var); }
.divider::before, .divider::after { content: ''; height: 1px; flex: 1; background: var(--outline-v); }
.auth-form { display: grid; gap: 16px; }
.cap-frame { display: block; width: 100%; min-width: 0; height: 68px; border: 0; }
.tos-consent { display: grid; gap: 4px; }
.tos-label {
  display: grid; grid-template-columns: auto minmax(0, 1fr); align-items: start; gap: 8px;
  color: var(--on-surface); font: 400 .875rem/1.5 var(--sans); overflow-wrap: anywhere;
}
.tos-label input { margin: .15em 0 0; inline-size: 1rem; block-size: 1rem; accent-color: var(--primary); }
.form-actions { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.field { display: grid; gap: 6px; min-width: 0; }
.field label { font-size: 13px; font-weight: 600; color: var(--on-surface); }
.field-hint { font-size: 12px; font-weight: 400; color: var(--on-var); line-height: 1.45; }
.field-link { font-size: 12px; font-weight: 600; color: var(--primary); text-decoration: none; }
.field-link:hover, .field-link:focus-visible { text-decoration: underline; text-underline-offset: 3px; }
.field input[type='text'],
.field input[type='email'],
.field input[type='password'],
.field input:not([type]) {
  width: 100%; min-width: 0; min-height: 52px; height: 52px;
  border: 1px solid var(--outline); border-radius: 16px;
  background: var(--s-lowest); padding: 0 16px;
  color: var(--on-surface); font: inherit; font-size: max(1rem, 1em);
  background-image: linear-gradient(var(--sl), var(--sl));
  transition: --sl var(--ease-effects-fast-ms) var(--ease-effects), border-color var(--ease-effects-fast-ms) var(--ease-effects), box-shadow var(--ease-effects-fast-ms) var(--ease-effects), background-color var(--ease-effects-fast-ms) var(--ease-effects);
}
.field input[type='text']:hover,
.field input[type='email']:hover,
.field input[type='password']:hover,
.field input:not([type]):hover {
  border-color: var(--on-surface);
}
.field input[type='text']:focus,
.field input[type='email']:focus,
.field input[type='password']:focus,
.field input:not([type]):focus {
  border-color: var(--primary);
}
.field :is(input:user-invalid, input.user-invalid-fallback, input[aria-invalid='true']) {
  border-color: var(--error);
  box-shadow: inset 0 0 0 1px var(--error);
  background: color-mix(in oklab, var(--error-c) 25%, var(--s-lowest));
}
.field input[type='file'] {
  width: 100%; min-width: 0; min-height: 50px; padding: 6px 12px;
  border: 1px dashed var(--outline); border-radius: 16px;
  background: var(--s-low); color: var(--on-var); font: inherit; font-size: 13px;
  display: flex; align-items: center;
}
.field input[type='file']::file-selector-button {
  margin-right: 10px; border: 0; border-radius: 9999px;
  padding: 6px 14px; height: 34px;
  background: var(--secondary-c); color: var(--on-secondary-c);
  font: 600 12px var(--sans); cursor: pointer;
}
.pw-wrap, .float-wrap { position: relative; display: grid; }
.float-wrap input::placeholder { color: transparent; }
.float-wrap .float-label {
  position: absolute; inset-inline-start: 16px; top: 50%; translate: 0 -50%;
  margin: 0; font-size: 15px; font-weight: 400; line-height: 1;
  color: color-mix(in srgb, var(--on-var) 72%, transparent); pointer-events: none;
  transition: top var(--ease-effects-fast-ms) var(--ease-effects),
    font-size var(--ease-effects-fast-ms) var(--ease-effects),
    color var(--ease-effects-fast-ms) var(--ease-effects),
    background-color var(--ease-effects-fast-ms) var(--ease-effects);
}
.float-wrap input:is(:focus, :not(:placeholder-shown), :autofill, :-webkit-autofill) + .float-label {
  top: 0; inset-inline-start: 12px; padding: 0 5px; font-size: 12px; font-weight: 600;
  background: var(--s-lowest); border-radius: 4px; color: var(--on-var);
}
.float-wrap input:focus + .float-label { color: var(--primary); }
.float-wrap input:is(:user-invalid, .user-invalid-fallback, [aria-invalid='true']):is(:focus, :not(:placeholder-shown)) + .float-label {
  color: var(--error);
}
.field .pw-wrap input { padding-right: calc(var(--target) + 12px); }
.field .pw-wrap.has-passkey input { padding-right: calc(var(--target) * 2 + 20px); }
.pw-actions { position: absolute; inset-inline-end: 6px; top: 50%; translate: 0 -50%; display: flex; align-items: center; gap: 8px; }
.pw-actions .pw-toggle { position: relative; inset: auto; translate: none; }
.pw-actions .icon-btn { border: 0; box-shadow: none; backdrop-filter: none; background-color: transparent; color: var(--on-var); }
.pw-toggle { position: absolute; right: 6px; top: 50%; translate: 0 -50%; width: var(--target); height: var(--target); display: grid; place-items: center; border: 0; border-radius: 9999px; background: transparent; color: var(--on-var); cursor: pointer; background-image: linear-gradient(var(--sl), var(--sl)); transition: --sl var(--ease-effects-fast-ms) var(--ease-effects), border-radius var(--spring-fast-ms) var(--spring-fast), background-color var(--ease-effects-fast-ms) var(--ease-effects), color var(--ease-effects-fast-ms) var(--ease-effects); }
.pw-toggle svg { width: 18px; height: 18px; fill: none; stroke: currentColor; stroke-width: 2; stroke-linecap: round; stroke-linejoin: round; }
.pw-toggle[aria-pressed='false'] .ic-hide,
.pw-toggle[aria-pressed='true'] .ic-show { display: none; }
.err-msg { font-size: 12px; font-weight: 500; color: var(--error); line-height: 1.45; }
.fine { font-size: 12px; color: var(--on-var); margin: 0; line-height: 1.5; }
.fine a { color: var(--primary); font-weight: 600; text-decoration: none; }
.fine a:hover { text-decoration: underline; }
.auth-foot { margin: 0; text-align: center; font-size: 13px; color: var(--on-var); }
.auth-foot a { display: inline-flex; align-items: center; justify-content: center; min-width: var(--hit); min-height: var(--hit); color: var(--primary); font-weight: 700; text-decoration: none; }
.auth-foot a:hover, .auth-foot a:focus-visible { text-decoration: underline; text-underline-offset: 3px; }
.auth-foot-split { display: flex; align-items: baseline; justify-content: space-between; gap: 8px 16px; flex-wrap: wrap; text-align: start; }
.auth-foot-split .field-link { font-size: inherit; }
.auth-foot-register { margin-inline-start: auto; text-align: end; }
.btn { display: inline-flex; align-items: center; justify-content: center; gap: 8px; border: 0; border-radius: 9999px; padding: 0 22px; min-height: var(--target); font: 700 14px var(--sans); white-space: nowrap; flex: 0 0 auto; cursor: pointer; text-decoration: none; background-image: linear-gradient(var(--sl), var(--sl)); transition: --sl var(--ease-effects-fast-ms) var(--ease-effects), border-radius var(--spring-fast-ms) var(--spring-fast), background-color var(--ease-effects-fast-ms) var(--ease-effects), box-shadow var(--ease-effects-default-ms) var(--ease-effects), opacity var(--ease-effects-fast-ms) var(--ease-effects); }
.mobile-login-trigger { display: none; }
.btn.sm { padding: 0 16px; font-size: 13px; }
@media (hover: hover) {
  .pw-toggle:hover { color: var(--on-surface); border-radius: 16px; }
  .btn:hover:not(:disabled) { border-radius: 16px; }
}
.btn:active:not(:disabled), .pw-toggle:active { border-radius: 8px; }
.oauth-modes .btn:active:not(:disabled) { border-radius: 4px; }
.btn.full { width: 100%; }
.btn.filled { background: var(--primary); color: var(--on-primary); }
.btn.tonal { background: var(--secondary-c); color: var(--on-secondary-c); }
.btn.outline { border: 1px solid var(--outline); background: transparent; color: var(--on-surface); }
.btn.text { background: transparent; color: var(--primary); padding: 0 14px; }
.btn.danger-text { color: var(--error); }
.btn:disabled { opacity: .38; cursor: not-allowed; }
.spin { display: none; width: 16px; height: 16px; border-radius: 50%; border: 2px solid currentColor; border-top-color: transparent; animation: spin .8s linear infinite; }
@keyframes spin { to { rotate: 360deg; } }
.btn[aria-busy='true'] .spin { display: inline-block; }
.btn .action-icon { flex: none; fill: none; stroke: currentColor; stroke-width: 2; stroke-linecap: round; stroke-linejoin: round; }
.btn[aria-busy='true'] .action-icon { display: none; }
#status { margin: 0; padding: 12px 16px; border-radius: 16px; font-size: 13px; font-weight: 500; background: var(--s-low); color: var(--on-surface); }
#status[data-kind='error'] { background: var(--error-c); color: var(--on-error-c); }
#status[data-kind='ok'] { background: var(--secondary-c); color: var(--on-secondary-c); }
.notice { padding: 12px 16px; border-radius: 16px; background: var(--s-low); border: 1px solid var(--outline-v); font-size: 13px; color: var(--on-surface); line-height: 1.5; }
.notice-warn { border-color: color-mix(in oklab, var(--error) 35%, var(--outline-v)); background: var(--error-c); color: var(--on-error-c); font-weight: 600; }
.reset-face { display: grid; justify-items: center; text-align: center; gap: 14px; padding: 16px 8px 6px; }
.reset-face h2 { margin: 0; font-size: 18px; }
.reset-face p { margin: 0; color: var(--on-var); line-height: 1.6; max-width: 38ch; }
.code-title { margin: 0; font-size: 18px; }
.code-actions { display: flex; gap: 8px; justify-content: space-between; flex-wrap: wrap; }
#stepup-block .code-actions { justify-content: flex-start; }
#email-code-stage, #stepup-email-stage { display: grid; gap: 16px; }
.err { display: grid; justify-items: center; text-align: center; gap: 14px; padding: 16px 8px 6px; }
.state-icon { width: 76px; height: 76px; display: grid; place-items: center; border-radius: 36% 64% 58% 42% / 50% 40% 60% 50%; background: var(--primary-c); color: var(--on-primary-c); }
.view[data-view='down'] .state-icon { background: var(--error-c); color: var(--on-error-c); }
.state-icon svg { width: 32px; height: 32px; fill: none; stroke: currentColor; stroke-width: 2; stroke-linecap: round; stroke-linejoin: round; }
.err h2 { margin: 0; font-size: 18px; }
.err p { margin: 0; color: var(--on-var); max-width: 34ch; line-height: 1.6; }
.err .err-msg { color: var(--error); }
.err h2, .reset-face h2 { font-size: 1.375rem; }
.second-factor { width: 100%; max-width: 34ch; justify-items: stretch; }
.second-factor .field { text-align: start; }
.passkey-row { display: grid; gap: 6px; }
.passkey-row .lk { flex-wrap: wrap; }
.passkey-row .form-actions { margin-inline-start: auto; }
.btn:is(.filled, .tonal, .outline, .text) { background-image: linear-gradient(var(--sl), var(--sl)); }
.field input.security-data { font-family: var(--mono); font-variant-numeric: tabular-nums; }
#single-factor-status { font-variant-numeric: tabular-nums; }
#totp-setup-form, #totp-disable-form {
  margin-top: 4px; padding-top: 14px; border-top: 1px solid var(--outline-v);
}
#totp-setup-form { gap: 12px; }
.totp-setup-layout { display: grid; grid-template-columns: auto minmax(0, 1fr); gap: 12px 18px; align-items: start; }
.totp-qr-wrap {
  width: 156px; padding: 6px; border: 1px solid var(--outline-v); border-radius: var(--r-sm);
  background: var(--qr-paper); forced-color-adjust: none;
}
.totp-qr-wrap:empty { display: none; }
.totp-qr-wrap:empty + .totp-setup-fields { grid-column: 1 / -1; }
.totp-qr { display: block; width: 100%; height: auto; color: var(--qr-ink); fill: currentColor; }
.totp-setup-fields { display: grid; gap: 12px; min-width: 0; }
.totp-secret-row, .totp-confirm-row, .totp-disable-row {
  display: grid; grid-template-columns: minmax(0, 1fr) auto; align-items: end; gap: 8px;
}
.totp-disable-row { gap: 10px; }
#totp-secret { min-height: 44px; height: 44px; }
#totp-enable-code { padding-inline: 10px; }
.totp-confirm-row .form-actions { gap: 8px; }
.totp-confirm-row .btn { padding-inline: 12px; }
.toast-host { position: fixed; left: 50%; translate: -50% 0; bottom: 24px; display: grid; gap: 8px; z-index: 60; }
.toast { padding: 10px 18px; border-radius: 9999px; background: var(--on-surface); color: var(--s-lowest); box-shadow: var(--sh3); font-size: 13px; font-weight: 600; animation: rise .22s var(--ease-effects); }
.toast[data-kind='error'] { background: var(--error-c); color: var(--on-error-c); }
/* ── 已登录两栏 M3E 设置工作区 ── */
body[data-active-view='user'] .intro { display: none; }
body[data-active-view='user'] .pp { grid-template-columns: minmax(0, 1fr); max-width: 1040px; align-items: start; padding: 88px 24px 72px; }
body[data-active-view='user'] .panel { background: transparent; border: 0; box-shadow: none; backdrop-filter: none; padding: 0; overflow: visible; gap: 24px; }
body[data-active-view='user'] .panel::before { display: none; }
.settings-grid { display: grid; grid-template-columns: 356px minmax(0, 1fr); grid-template-rows: auto 1fr; gap: 20px 28px; align-items: start; }
.settings-grid > .passport { grid-column: 1; grid-row: 1; }
.settings-grid > .sess-card { grid-column: 1; grid-row: 2; }
.settings-grid > .settings-main { grid-column: 2; grid-row: 1 / span 2; display: grid; gap: 22px; min-width: 0; }
.passport { min-width: 0; border-radius: var(--r-lg); padding: 22px; color: var(--on-primary-c); background: radial-gradient(120% 80% at 100% 0%, color-mix(in oklab, var(--tertiary) 22%, transparent), transparent 60%), linear-gradient(150deg, var(--primary-c), color-mix(in oklab, var(--primary-c) 76%, var(--primary))); position: relative; overflow: hidden; box-shadow: var(--sh3); }
.pp-top { display: flex; justify-content: space-between; align-items: center; gap: 10px; }
.pp-kicker { font: 500 .8125rem/1.25rem var(--sans); color: var(--on-primary-c); }
.holo { width: 40px; height: 26px; border-radius: 8px; background: linear-gradient(135deg, var(--tertiary), var(--secondary), var(--primary-c)); }
.pp-id { display: flex; gap: 14px; align-items: center; margin: 18px 0 14px; }
.pp-meta { display: grid; gap: 4px; min-width: 0; }
.role-chip { justify-self: start; font: 600 11px var(--sans); padding: 3px 9px; border-radius: 9999px; background: color-mix(in oklab, var(--s-lowest) 55%, transparent); color: var(--on-primary-c); }
.pp-av { width: 76px; height: 76px; flex-shrink: 0; border-radius: 20px 50% 50% 50%; background: var(--primary); color: var(--on-primary); display: grid; place-items: center; font: 600 30px var(--sans); transition: border-radius var(--spring-default-ms) var(--spring-default); position: relative; overflow: hidden; }
.pp-av img { width: 100%; height: 100%; object-fit: cover; }
.pp-av:hover { border-radius: 50%; }
.pp-id h2 { margin: 0; font-size: 22px; line-height: 1.2; overflow-wrap: anywhere; }
.pp-id .mono-label { color: var(--on-primary-c); opacity: .82; }
.mrz { font: 600 9.5px/1.5 var(--mono); letter-spacing: .06em; opacity: .75; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; margin-top: 8px; }
.sess-card { background: var(--s-lowest); border: 1px solid var(--outline-v); border-radius: var(--r-lg); padding: 18px 20px; box-shadow: var(--sh1); display: grid; gap: 14px; }
.sess-meta { display: flex; align-items: center; gap: 10px; font-size: 12.5px; color: var(--on-var); }
.live-dot { width: 8px; height: 8px; border-radius: 50%; background: var(--success); flex-shrink: 0; }
.m3-section { display: grid; gap: 10px; min-width: 0; }
.group-title { margin: 0 0 0 6px; font-size: 13px; font-weight: 700; letter-spacing: .04em; color: var(--primary); }
.m3-group { display: grid; gap: 3px; min-width: 0; }
.m3-item { background: var(--s-lowest); border: 1px solid var(--outline-v); border-radius: 8px; padding: 18px 20px; display: grid; gap: 14px; box-shadow: 0 1px 2px color-mix(in srgb, var(--on-surface) 6%, transparent); min-width: 0; }
.m3-group > .m3-item:first-child { border-top-left-radius: 24px; border-top-right-radius: 24px; }
.m3-group > .m3-item:last-child { border-bottom-left-radius: 24px; border-bottom-right-radius: 24px; }
details.m3-item.pw { padding: 0; gap: 0; }
details.m3-item.pw > summary { list-style: none; cursor: pointer; display: flex; align-items: center; gap: 14px; min-height: 64px; padding: 16px 20px; background-image: linear-gradient(var(--sl), var(--sl)); transition: --sl var(--ease-effects-fast-ms) var(--ease-effects), background-color var(--ease-effects-fast-ms) var(--ease-effects); }
details.m3-item.pw > summary::-webkit-details-marker { display: none; }
details.m3-item.pw .in { display: grid; gap: 16px; padding: 18px 20px 20px; border-top: 1px solid var(--outline-v); }
.item-head { display: flex; align-items: center; gap: 14px; min-width: 0; }
.item-head-action { flex-wrap: wrap; }
.item-head-action .btn { margin-left: auto; }
.item-icon { width: 40px; height: 40px; border-radius: 12px; background: var(--secondary-c); color: var(--on-secondary-c); display: grid; place-items: center; flex-shrink: 0; }
.item-icon.accent { background: var(--primary-c); color: var(--on-primary-c); }
.item-icon svg { width: 20px; height: 20px; fill: none; stroke: currentColor; stroke-width: 2; stroke-linecap: round; stroke-linejoin: round; }
.item-copy { display: grid; gap: 2px; min-width: 0; flex: 1; }
.item-title { font-size: 15px; font-weight: 700; color: var(--on-surface); line-height: 1.3; }
.item-body { display: grid; gap: 8px; min-width: 0; }
.avatar-controls { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
.avatar-controls .file-field { position: relative; flex: 1 1 220px; display: flex; align-items: center; gap: 10px; min-width: 0; }
.file-input {
  position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden;
  clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0;
}
.file-picker { flex: none; cursor: pointer; }
.file-name { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 13px; color: var(--on-var); }
.nick-row { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 12px; align-items: center; }
.linked { display: grid; gap: 8px; }
.lk { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; padding: 10px 14px; border-radius: var(--r-lg); background: var(--s-low); border: 1px solid var(--outline-v); }
.lk .mk { width: 32px; height: 32px; border-radius: 8px; display: grid; place-items: center; font: 800 12px var(--sans); flex-shrink: 0; }
.lk .mk:not(.provider-mark) { background: var(--primary-c); color: var(--on-primary-c); }
.lk .mk svg { width: 16px; height: 16px; fill: none; stroke: currentColor; stroke-width: 2; stroke-linecap: round; stroke-linejoin: round; }
.plat .provider-mark, .lk .provider-mark, .oauth-choice-head .provider-mark { border-radius: 50%; background: var(--brand-mark-bg); }
.provider-mark img { display: block; width: 24px; height: 24px; object-fit: contain; }
[data-provider='google'] .provider-mark img { width: 100%; height: 100%; }
.lk b { flex: 1; font-size: 13.5px; min-width: 0; overflow-wrap: anywhere; }
.lk .s { padding: 3px 7px; border-radius: 9999px; background: var(--s-high); color: var(--on-var); font: 600 11px var(--sans); white-space: nowrap; }
.lk[data-linked='true'] .s { background: var(--secondary-c); color: var(--on-secondary-c); }
.lk-hint { flex-basis: 100%; }
.oauth-confirm { padding: 12px; border: 1px solid var(--outline-v); border-radius: var(--r-lg); background: var(--s-low); }
.oauth-links-retry { justify-self: start; }
:focus-visible, .file-input:focus-visible + .file-picker { outline: 3px solid var(--primary); outline-offset: 2px; }
@media (pointer: coarse) {
  :root { --hit: 44px; }
  .back, .icon-btn, .btn { position: relative; }
  /* Adjacent controls keep an 8px gap. Absolute insets start inside the border. */
  :is(.back, .icon-btn, .pw-toggle, .btn)::after {
    content: ''; position: absolute; inset: -4px;
  }
  :is(.back, .top .icon-btn, .btn.outline)::after { inset: -5px; }
}
@media (max-width: 900px) {
  html { scrollbar-gutter: stable; scroll-padding-top: calc(var(--target) + max(10px, env(safe-area-inset-top)) + 22px); }
  .top { position: sticky; top: 0; right: auto; bottom: auto; left: auto; width: 100%; min-height: calc(var(--target) + max(10px, env(safe-area-inset-top)) + 21px); gap: 8px; padding: max(10px, env(safe-area-inset-top)) 16px 10px; background: var(--s-lowest); background: var(--glass); backdrop-filter: blur(16px); border-bottom: 1px solid var(--outline-v); pointer-events: auto; overflow: visible; }
  .pp {
    --first-screen-height: calc(100dvh - var(--target) - max(10px, env(safe-area-inset-top)) - 21px);
    grid-template-columns: minmax(0, 472px); justify-content: center; padding: 24px 16px;
    gap: 0; align-items: start; min-height: var(--first-screen-height);
  }
  .pp > .panel { margin-block: auto; }
  body[data-active-view='user'] .pp { grid-template-columns: minmax(0, 1fr); min-height: auto; padding: 18px 16px 40px; }
  body[data-active-view='user'] .pp > .panel { margin-block: 0; }
  .intro { display: none; }
  .panel { padding: 22px 20px; border-radius: var(--r-lg); }
  body[data-page='login'][data-active-view='guest']:is([data-mobile-login='cover'], [data-mobile-login='opening']) .intro { display: grid; gap: 14px; justify-items: stretch; }
  body[data-page='login'][data-active-view='guest'][data-mobile-login='cover'] .intro { grid-row: 1; margin-block: auto; }
  body[data-page='login'][data-active-view='guest']:is([data-mobile-login='cover'], [data-mobile-login='opening']) .mobile-login-trigger { display: inline-flex; }
  body[data-page='login'][data-active-view='guest'][data-mobile-login='cover'] .mobile-login-trigger { transform: none; }
  body[data-page='login'][data-active-view='guest'][data-mobile-login='cover'] .panel { display: none; }
  body[data-page='login'][data-active-view='guest'][data-mobile-login='opening'] .pp { position: relative; }
  /* 复用封面栏宽，表单展开时按钮只淡出。 */
  body[data-page='login'][data-active-view='guest'][data-mobile-login='opening'] .intro {
    position: absolute; top: 0; left: 0; right: 0; width: min(100%, 504px); margin: 0 auto;
    padding: 24px 16px; min-height: var(--first-screen-height); align-content: center;
    box-sizing: border-box; pointer-events: none; z-index: 1;
  }
  body[data-page='login'][data-active-view='guest'][data-mobile-login='opening'] .mobile-login-trigger { transition: none; transform: none; }
  body[data-page='login'][data-active-view='guest'][data-mobile-login='opening'] .panel { overflow: clip; box-shadow: none; }
  body[data-mobile-login='opening'] .card-s::before { opacity: 0; }
  body[data-page='login'][data-active-view='guest'][data-mobile-login='open'] .intro { display: none; }
  body[data-page='login'][data-active-view='guest'][data-mobile-login='open'] .panel { transition: box-shadow var(--ease-effects-default-ms) var(--ease-effects); }
  .settings-grid { grid-template-columns: 1fr; grid-template-rows: auto; gap: 18px; }
  .settings-grid > .passport,
  .settings-grid > .sess-card,
  .settings-grid > .settings-main { grid-column: auto; grid-row: auto; }
}
@media (max-width: 560px) {
  .totp-setup-layout { grid-template-columns: minmax(0, 1fr); }
  .totp-qr-wrap { width: min(100%, 184px); justify-self: center; }
}
@media (max-width: 520px) {
  .nick-row { grid-template-columns: 1fr; }
  .nick-row .btn { width: 100%; }
}
@media (max-width: 440px) {
  .totp-secret-row, .totp-confirm-row, .totp-disable-row { grid-template-columns: minmax(0, 1fr); }
}
/* M3E 状态层：悬停 8%（仅鼠标指针）、焦点与按下 10%，叠加在组件底色之上 */
@media (hover: hover) {
  .back:hover, .icon-btn:hover:not(:disabled), .plat:hover:not(:disabled),
  .pw-toggle:hover, .btn:hover:not(:disabled), details.m3-item.pw > summary:hover,
  .field input[type='text']:hover, .field input[type='email']:hover,
  .field input[type='password']:hover, .field input:not([type]):hover {
    --sl: color-mix(in srgb, currentColor 8%, transparent);
  }
}
.back:is(:focus-visible, :active), .icon-btn:is(:focus-visible, :active):not(:disabled),
.plat:is(:focus-visible, :active):not(:disabled),
.pw-toggle:is(:focus-visible, :active), .btn:is(:focus-visible, :active):not(:disabled),
details.m3-item.pw > summary:is(:focus-visible, :active),
.field input[type='text']:is(:focus-visible, :active), .field input[type='email']:is(:focus-visible, :active),
.field input[type='password']:is(:focus-visible, :active), .field input:not([type]):is(:focus-visible, :active) {
  --sl: color-mix(in srgb, currentColor 10%, transparent);
}
@media (prefers-reduced-transparency: reduce) {
  .surface, .card-s, .icon-btn { backdrop-filter: none; background-color: var(--s-lowest); }
  .top { backdrop-filter: none; background: var(--s-lowest); }
  .scrim { background: var(--surface); }
}
@media (forced-colors: active) {
  .surface, .card-s, .icon-btn, .pw-actions .icon-btn, .plat, .btn, .pw-toggle, .back { border: 1px solid CanvasText; background: Canvas; color: CanvasText; }
  :is(.back, .icon-btn, .pw-toggle, .btn)::after { inset: -5px; }
  .btn.filled { background: Highlight; color: HighlightText; }
  :focus-visible, .file-input:focus-visible + .file-picker { outline-color: Highlight; }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { animation-duration: .001ms !important; animation-iteration-count: 1 !important; transition-duration: .001ms !important; }
  .float-label { transition-duration: 0s !important; }
}
:root.theme-switching, :root.theme-switching *, :root.theme-switching *::before, :root.theme-switching *::after {
  transition: none !important;
}
`;
