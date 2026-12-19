import test from 'node:test';
import assert from 'node:assert/strict';
import { COMMUNITY_CONTINUITY_HEADERS } from '../src/continuity.ts';

test('continuity headers stay pinned to the four Expected axes', () => {
  assert.deepEqual(COMMUNITY_CONTINUITY_HEADERS, {
    user: 'X-Expected-UserId',
    session: 'X-Expected-Session-Id',
    iamRevision: 'X-Expected-IAM-Revision',
    authzRevision: 'X-Expected-Authz-Revision',
  });
});
