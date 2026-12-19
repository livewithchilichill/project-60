import test from 'node:test';
import assert from 'node:assert/strict';
import {
  COMMUNITY_CONTRACT_VERSION,
  SITE_FEDERATION_SCHEMA_VERSION,
  SITE_FEDERATION_VERSION_HEADER,
  CONSOLE_ENDPOINTS,
  SITE_STATUSES,
  SITE_AUTHORITIES,
  SETTINGS_FIELD_TYPES,
  parseSettingsSchema,
  parseSiteManifest,
  parseAdminConsoleCatalog,
  parseAdminConsoleOverview,
  parseSiteResourceBinding,
  parseSiteMembership,
} from '../src/site-federation-v2.ts';

const V = COMMUNITY_CONTRACT_VERSION;
const S = SITE_FEDERATION_SCHEMA_VERSION;

const settingsSchema = () => ({
  contractVersion: V, schemaVersion: S, id: 'site-settings', revision: 1,
  fields: [
    { key: 'title', label: '站点标题', type: 'string', bounds: { maxLength: 64 }, required: true },
    { key: 'quota', label: '额度', type: 'number', bounds: { min: 0, max: 100 } },
    { key: 'mode', label: '模式', type: 'enum', options: [{ value: 'a', label: 'A' }, { value: 'b', label: 'B' }] },
    { key: 'token', label: '密钥', type: 'secret', redact: true },
    { key: 'enabled', label: '启用', type: 'boolean' },
  ],
});
const manifest = () => ({
  contractVersion: V, schemaVersion: S, siteKey: 'lwcc', label: 'Live with ChiliChill',
  modules: ['moderation', 'media-ops'], settings: [{ id: 'site-settings', revision: 1 }],
  requiredCapabilities: ['content:review'], status: 'active',
});
const catalog = () => ({
  contractVersion: V, schemaVersion: S,
  sites: [{ siteKey: 'lwcc', label: 'Live with ChiliChill', status: 'active', authority: 'admin', moduleCount: 2, updatedAt: '2026-11-24T00:00:00.000Z' }],
  modules: [{ id: 'moderation', scope: 'site', group: '站点内容', label: '内容审核', english: 'Moderation', capabilities: ['content:review'], endpoints: [{ method: 'GET', pattern: '/api/admin/moderation' }], settings: null, enabled: true }],
});

test('frozen version surface and endpoints', () => {
  assert.equal(S, 'lwcc.site-federation.v1');
  assert.equal(SITE_FEDERATION_VERSION_HEADER, 'X-LWCC-Site-Federation-Version');
  assert.equal(CONSOLE_ENDPOINTS.sites, '/api/admin/console/sites');
  assert.deepEqual([...SITE_STATUSES], ['active', 'pending', 'revoked']);
  assert.deepEqual([...SITE_AUTHORITIES], ['member', 'admin']);
  assert.deepEqual([...SETTINGS_FIELD_TYPES], ['string', 'number', 'boolean', 'enum', 'secret']);
});

test('parseSettingsSchema accepts a valid bounded schema', () => {
  assert.ok(parseSettingsSchema(settingsSchema()));
});
test('parseSettingsSchema rejects enum without options', () => {
  const s = settingsSchema();
  s.fields[2] = { key: 'mode', label: '模式', type: 'enum' };
  assert.equal(parseSettingsSchema(s), null);
});
test('parseSettingsSchema rejects an unknown field type', () => {
  const s = settingsSchema();
  s.fields[0].type = 'code';
  assert.equal(parseSettingsSchema(s), null);
});
test('parseSettingsSchema rejects extra keys (exact-key)', () => {
  const s = settingsSchema();
  s.extra = true;
  assert.equal(parseSettingsSchema(s), null);
});
test('parseSettingsSchema rejects a non-data getter (getter-safe)', () => {
  const s = settingsSchema();
  Object.defineProperty(s, 'id', { get: () => 'site-settings', enumerable: true, configurable: true });
  assert.equal(parseSettingsSchema(s), null);
});
test('parseSettingsSchema rejects wrong schema version', () => {
  const s = settingsSchema();
  s.schemaVersion = 'lwcc.site-federation.v2';
  assert.equal(parseSettingsSchema(s), null);
});

test('parseSiteManifest accepts a valid manifest', () => {
  assert.ok(parseSiteManifest(manifest()));
});
test('parseSiteManifest rejects an invalid siteKey', () => {
  const m = manifest();
  m.siteKey = 'Bad Key!';
  assert.equal(parseSiteManifest(m), null);
});
test('parseSiteManifest rejects an unknown capability', () => {
  const m = manifest();
  m.requiredCapabilities = ['site:admin'];
  assert.equal(parseSiteManifest(m), null);
});
test('parseSiteManifest rejects an unknown status', () => {
  const m = manifest();
  m.status = 'deleted';
  assert.equal(parseSiteManifest(m), null);
});
test('parseSiteManifest rejects extra keys', () => {
  const m = manifest();
  m.code = 'evil()';
  assert.equal(parseSiteManifest(m), null);
});

test('parseAdminConsoleCatalog accepts a valid catalog', () => {
  assert.ok(parseAdminConsoleCatalog(catalog()));
});
test('parseAdminConsoleCatalog rejects a bad endpoint pattern', () => {
  const c = catalog();
  c.modules[0].endpoints = [{ method: 'GET', pattern: 'https://evil.example/x' }];
  assert.equal(parseAdminConsoleCatalog(c), null);
});
test('parseAdminConsoleCatalog rejects a bad authority', () => {
  const c = catalog();
  c.sites[0].authority = 'owner';
  assert.equal(parseAdminConsoleCatalog(c), null);
});
test('parseAdminConsoleCatalog rejects a non-ISO updatedAt', () => {
  const c = catalog();
  c.sites[0].updatedAt = '2026-11-24';
  assert.equal(parseAdminConsoleCatalog(c), null);
});

test('parseAdminConsoleOverview accepts valid counts', () => {
  assert.ok(parseAdminConsoleOverview({ contractVersion: V, schemaVersion: S, siteCount: 1, activeSiteCount: 1, moduleCount: 11, pendingSiteCount: 0 }));
});
test('parseAdminConsoleOverview rejects negative counts', () => {
  assert.equal(parseAdminConsoleOverview({ contractVersion: V, schemaVersion: S, siteCount: -1, activeSiteCount: 1, moduleCount: 11, pendingSiteCount: 0 }), null);
});

test('parseSiteResourceBinding accepts kind site + valid key', () => {
  assert.deepEqual(parseSiteResourceBinding({ kind: 'site', id: 'lwcc' }), { kind: 'site', id: 'lwcc' });
});
test('parseSiteResourceBinding rejects a non-site kind', () => {
  assert.equal(parseSiteResourceBinding({ kind: 'user', id: 'lwcc' }), null);
});
test('parseSiteResourceBinding rejects extra keys', () => {
  assert.equal(parseSiteResourceBinding({ kind: 'site', id: 'lwcc', scope: 'global' }), null);
});

test('parseSiteMembership accepts a valid membership', () => {
  assert.ok(parseSiteMembership({ siteKey: 'lwcc', userId: 'user-1', authority: 'admin' }));
});
test('parseSiteMembership rejects an unknown authority', () => {
  assert.equal(parseSiteMembership({ siteKey: 'lwcc', userId: 'user-1', authority: 'superadmin' }), null);
});