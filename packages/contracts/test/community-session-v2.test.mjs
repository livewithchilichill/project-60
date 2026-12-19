import test from 'node:test';
import assert from 'node:assert/strict';
import { COMMUNITY_CONTRACT_VERSION } from '../src/v2.ts';
import { COMMUNITY_SESSION_ENDPOINT, COMMUNITY_CONTINUITY_HEADERS, parseCommunitySessionResponse } from '../src/community-session-v2.ts';

const session = { contractVersion: COMMUNITY_CONTRACT_VERSION,
  identity: { user: { id: 'author-1', displayName: '现场听众' }, role: 'user', sessionPublicId: 'public-session-1', iamRevision: 2 },
  authzRevision: 3, expiresAt: 1791849600000,
  capabilities: { readOwnPosts: false, createPosts: false, updateOwnPosts: false } };

test('L2 session contract adds a separate entry without changing C1 or the default v1 entry', () => {
  assert.equal(COMMUNITY_SESSION_ENDPOINT, '/api/community/me');
  assert.equal(COMMUNITY_CONTINUITY_HEADERS.user, 'X-Expected-UserId');
  assert.equal(COMMUNITY_CONTRACT_VERSION, 'lwcc.community.v2');
});
for (const role of ['user', 'volunteer', 'admin']) {
  test('L2 transport decodes canonical ' + role + ' with disabled v2 capabilities', () => {
    const value = { ...session, identity: { ...session.identity, role } };
    assert.deepEqual(parseCommunitySessionResponse(value), value);
  });
}
const invalid = [
  { ...session, contractVersion: 'lwcc.community.v1' },
  { ...session, authzRevision: 0 }, { ...session, authzRevision: 1.5 },
  { ...session, expiresAt: 0 }, { ...session, expiresAt: Number.MAX_SAFE_INTEGER + 1 },
  { ...session, capabilities: { ...session.capabilities, createPosts: 'true' } },
  { ...session, capabilities: { readOwnPosts: true, createPosts: true } },
  { ...session, capabilities: { ...session.capabilities, admin: true } },
  { ...session, identity: { ...session.identity, role: 'member' } },
  { ...session, identity: { ...session.identity, iamRevision: undefined } },
  { ...session, identity: { ...session.identity, user: { ...session.identity.user, displayName: 'e\u0301' } } },
  { ...session, identity: { ...session.identity, user: { ...session.identity.user, displayName: 'x\u200by' } } },
  ...['csrfToken', 'cookie', 'signature', 'nonce', 'stepUp', 'password', 'internalSecret'].map((key) => ({ ...session, [key]: 'private-value' })),
];
for (const [index, value] of invalid.entries()) {
  test('L2 transport rejects malformed or secret-bearing projection ' + index, () => {
    assert.equal(parseCommunitySessionResponse(value), null);
  });
}
test('L2 decoded transport is detached from later response mutation', () => {
  const input = structuredClone(session); const decoded = parseCommunitySessionResponse(input);
  input.identity.user.displayName = 'changed'; input.capabilities.createPosts = true;
  assert.deepEqual(decoded, session);
});
