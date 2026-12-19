import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { LOGIN_PATH, PASSPORT_LOGIN_FALLBACK, PASSPORT_ORIGIN, passportLoginUrl } from '../src/api.ts';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
const passportOrigin = 'https://passport.livewith.cc';
const dashboardOrigin = 'https://dashboard.livewith.cc';
const localPassportOrigin = 'http://127.0.0.1:5173';
const localDashboardOrigin = 'http://127.0.0.1:5174';
const localPassportLink = 'http://127.0.0.1:5173/?next=http%3A%2F%2F127.0.0.1%3A5174%2F';

test('configured HTTPS Passport receives the current Dashboard origin and root only as next', () => {
  const currentPage = new URL(`${dashboardOrigin}/admin/?view=queue#moderation`);
  const link = new URL(passportLoginUrl(passportOrigin, currentPage.origin));
  assert.equal(link.origin, passportOrigin);
  assert.equal(link.pathname, '/');
  assert.equal(link.hash, '');
  assert.deepEqual([...link.searchParams], [['next', `${dashboardOrigin}/`]]);
});

test('configured HTTPS Passport without a Dashboard window omits next instead of guessing one', () => {
  assert.equal(passportLoginUrl(passportOrigin, null), `${passportOrigin}/`);
});

test('missing Passport configuration exposes no login URL in non-DEV builds or Node', () => {
  for (const absent of [null, '']) {
    assert.equal(passportLoginUrl(absent, null), null);
    assert.equal(passportLoginUrl(absent, dashboardOrigin, false), null);
    assert.equal(passportLoginUrl(absent, localDashboardOrigin, false), null);
  }
  // Use the real module defaults: Node has no Vite env and no Dashboard window.
  assert.equal(PASSPORT_ORIGIN, null);
  assert.equal(LOGIN_PATH, null);
});

test('missing Passport configuration retains the local account-view fallback in DEV', () => {
  assert.equal(PASSPORT_LOGIN_FALLBACK, 'http://127.0.0.1:5173/?view=account');
  for (const absent of [null, '']) {
    assert.equal(passportLoginUrl(absent, localDashboardOrigin, true), PASSPORT_LOGIN_FALLBACK);
  }
});

test('explicit HTTP loopback Passport requires an isolated loopback Dashboard', () => {
  assert.equal(passportLoginUrl(localPassportOrigin, localDashboardOrigin), localPassportLink);
  assert.equal(passportLoginUrl(localPassportOrigin, dashboardOrigin), null);
  assert.equal(passportLoginUrl(localPassportOrigin, null), null);
  assert.equal(passportLoginUrl(localPassportOrigin, 'http://127.0.0.1.example.invalid:5174'), null);
});

test('HTTPS does not make a loopback Passport usable from a remote Dashboard', () => {
  const localHttpsPassport = 'https://127.0.0.1:5173';
  assert.equal(passportLoginUrl(localHttpsPassport, 'https://127.0.0.1:5174'),
    'https://127.0.0.1:5173/?next=https%3A%2F%2F127.0.0.1%3A5174%2F');
  assert.equal(passportLoginUrl(localHttpsPassport, dashboardOrigin), null);
});

for (const [reason, untrustedOrigin] of [
  ['non-loopback HTTP', 'http://passport.livewith.cc'],
  ['a path', `${passportOrigin}/account`],
  ['a query', `${passportOrigin}?view=account`],
  ['a fragment', `${passportOrigin}#account`],
  ['userinfo', 'https://operator@passport.livewith.cc'],
  ['a protocol-relative URL', '//passport.livewith.cc'],
  ['malformed text', 'not an origin'],
]) {
  test(`Passport configuration with ${reason} yields no login URL`, () => {
    assert.equal(passportLoginUrl(untrustedOrigin, dashboardOrigin), null);
  });
}

test('invalid explicit Passport configuration does not select the DEV fallback', () => {
  assert.equal(passportLoginUrl(localPassportOrigin, localDashboardOrigin, true), localPassportLink);
  assert.equal(passportLoginUrl(`${localPassportOrigin}/account`, localDashboardOrigin, true), null);
});

test('vite env declaration exposes VITE_PASSPORT_ORIGIN as an optional build-time string', () => {
  const declaration = read('../src/vite-env.d.ts');
  assert.match(declaration, /\/\/\/ <reference types="vite\/client" \/>/);
  assert.match(declaration, /readonly VITE_PASSPORT_ORIGIN\?: string;/);
});

// Dashboard login controls and unavailable copy are covered in the built app's real DOM
// by scripts/acceptance/s6-identity-joint-acceptance.smoke.mjs; provider redirects are exercised in providers.test.mjs.

test('step-up transport paths and DTOs are untouched by the login cutover', () => {
  const api = read('../src/api.ts');
  // The private admin allowlist still speaks the same step-up endpoints; the login
  // cutover changes only the entry URL and copy, never the transport surface.
  assert.match(api, /'\/api\/admin\/step-up\/challenges', '\/api\/admin\/step-up\/verify-password'/);
  assert.match(api, /'\/api\/admin\/me', '\/api\/admin\/csrf', '\/api\/admin\/step-up\/readiness'/);
});
