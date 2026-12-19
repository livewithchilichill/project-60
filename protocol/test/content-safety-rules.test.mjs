import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CONTENT_SAFETY_SCENES,
  stronger,
  validContentSafetyPattern,
  validContentSafetySceneScope,
} from '../src/content-safety-rules.ts';

test('scene scope accepts * and unique known scenes', () => {
  assert.equal(validContentSafetySceneScope('*'), true);
  assert.equal(validContentSafetySceneScope('profile,avatar'), true);
  assert.equal(validContentSafetySceneScope('profile,profile'), false);
  assert.equal(validContentSafetySceneScope('unknown'), false);
  assert.equal(CONTENT_SAFETY_SCENES.length, 7);
});

test('pattern validator accepts keyword/regex/hash and rejects unsafe regex', () => {
  assert.equal(validContentSafetyPattern('keyword', 'spam'), true);
  assert.equal(validContentSafetyPattern('regex', '^spam|scam$'), true);
  assert.equal(validContentSafetyPattern('media_sha256', 'a'.repeat(64)), true);
  assert.equal(validContentSafetyPattern('regex', '(a+)+$'), false);
  assert.equal(validContentSafetyPattern('media_sha256', 'zz'), false);
});

test('stronger keeps the higher severity decision', () => {
  assert.equal(stronger('allow', 'review'), 'review');
  assert.equal(stronger('block', 'review'), 'block');
});
