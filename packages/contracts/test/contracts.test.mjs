import assert from 'node:assert/strict';
import { test } from 'node:test';
import { COMMUNITY_CONTRACT_VERSION, COMMUNITY_ENDPOINTS, COMMUNITY_IDENTIFIER_PATTERN, COVER_SEED_PATTERN, FEED_SEARCH_MAX_LENGTH, INITIAL_MOTION_POLICY, TEXT_POST_LIMITS } from '../src/index.ts';

test('community contract has a stable explicit version and disjoint API namespace', () => {
  assert.equal(COMMUNITY_CONTRACT_VERSION, 'lwcc.community.v1');
  assert.match(COMMUNITY_ENDPOINTS.feed, /^\/api\/community\//);
  assert.match(COMMUNITY_ENDPOINTS.adminMe, /^\/api\/admin\//);
  assert.equal(Object.isFrozen(COMMUNITY_ENDPOINTS), true);
});

test('motion initial policy follows the agreed product boundary', () => {
  assert.equal(INITIAL_MOTION_POLICY.maxDurationMs, 3000);
  assert.equal(INITIAL_MOTION_POLICY.maxInputBytes, 20_000_000);
  assert.equal(INITIAL_MOTION_POLICY.weeklyAttachmentLimit, 5);
  assert.equal(INITIAL_MOTION_POLICY.quotaTimezone, 'Asia/Shanghai');
  assert.equal(INITIAL_MOTION_POLICY.maxActiveAttempts, 2);
  assert.equal(INITIAL_MOTION_POLICY.nativeVideoEnabled, false);
  assert.equal(Object.isFrozen(INITIAL_MOTION_POLICY), true);
});

test('feed search has one shared Unicode code point limit', () => {
  assert.equal(FEED_SEARCH_MAX_LENGTH, 100);
});

test('text post limits and cover seed grammar are shared across runtimes', () => {
  assert.deepEqual(TEXT_POST_LIMITS, { bodyCharacters: 5000, coverTitleCharacters: 48, coverSubtitleCharacters: 96, coverSeedCharacters: 96 });
  assert.equal(Object.isFrozen(TEXT_POST_LIMITS), true);
  for (const seed of ['preview-show', 'ticket.v1:123', 'a'.repeat(96)]) assert.equal(COVER_SEED_PATTERN.test(seed), true);
  for (const seed of ['', '-seed', 'a'.repeat(97), '空白', 'with space']) assert.equal(COVER_SEED_PATTERN.test(seed), false);
});

test('community identifiers share the storage/import/HTTP ASCII grammar', () => {
  for (const id of ['shanghai', 'tour:city-1', 'a'.repeat(128), '123_user']) assert.equal(COMMUNITY_IDENTIFIER_PATTERN.test(id), true);
  for (const id of ['', '_test', ':test', '-test', 'test.show', '上海', 'a'.repeat(129)]) assert.equal(COMMUNITY_IDENTIFIER_PATTERN.test(id), false);
});
