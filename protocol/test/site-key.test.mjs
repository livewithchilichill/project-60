import test from 'node:test';
import assert from 'node:assert/strict';
import { HENGSHAN_PARK_SITE_KEY, isSiteKey, requireSiteKey } from '../src/site-key.ts';

test('site keys accept lowercase hyphenated identifiers', () => {
  assert.equal(isSiteKey(HENGSHAN_PARK_SITE_KEY), true);
  assert.equal(isSiteKey('passport'), true);
  assert.equal(isSiteKey('ILWCC'), false);
  assert.equal(isSiteKey(''), false);
  assert.throws(() => requireSiteKey(1), /invalid_site_key/);
});
