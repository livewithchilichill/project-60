import assert from 'node:assert/strict';
import test from 'node:test';
import { COMMUNITY_CONTRACT_HEADER, COMMUNITY_CONTRACT_VERSION } from '@lwcc/contracts/v2';
import { COMMUNITY_CONTINUITY_HEADERS } from '@lwcc/contracts/community-session-v2';
import { consoleHost } from '../src/host.ts';
import {
  createPrivateCommandTransport,
  freezeCommand,
  privateHeaders,
  safeCommandError,
} from '../src/private-command-transport.ts';

function operatorContext() {
  const identity = {
    user: { id: 'admin-1', displayName: 'Admin' },
    sessionPublicId: 'session-1',
    role: 'admin',
    iamRevision: 2,
    authzRevision: 3,
  };
  return {
    epoch: 4,
    identity,
    signal: new AbortController().signal,
    assertCurrent() { return identity; },
  };
}

function session() {
  return {
    async verifyForCommand() { return operatorContext(); },
    invalidate() {},
    getSnapshot() {
      return { status: 'ready', identity: operatorContext().identity, error: null, epoch: 4 };
    },
    subscribe() { return () => {}; },
    async readContext() { return operatorContext(); },
    async check() { return operatorContext().identity; },
  };
}

function client() {
  return {
    request() { return Promise.reject(new Error('request is not used by this smoke')); },
    requestWithStatus() { return Promise.reject(new Error('requestWithStatus is not used by this smoke')); },
    registerEndpointPatterns() {},
  };
}

test('safeCommandError projects known codes and drops raw diagnostics', () => {
  const AdminApiError = consoleHost().AdminApiError;
  const known = safeCommandError({
    code: 'not_found',
    statusCode: 404,
    requestId: 'request-1',
    message: 'SECRET path',
    writeMayHaveStarted: false,
  }, 4);
  assert.ok(known instanceof AdminApiError);
  assert.equal(known.code, 'not_found');
  assert.equal(known.statusCode, 404);
  assert.equal(known.requestId, 'request-1');
  assert.equal(known.privateEpoch, 4);
  assert.equal(known.writeMayHaveStarted, false);
  assert.equal(known.message, 'Review target not found.');
  assert.equal(known.diagnosticMessage, null);
  const unknown = safeCommandError({ code: 'explode', statusCode: 500, message: 'SECRET payload' });
  assert.equal(unknown.code, 'service_unavailable');
  assert.equal(unknown.statusCode, 500);
  assert.equal(unknown.privateEpoch, undefined);
  assert.doesNotMatch(unknown.message, /SECRET/);
});

test('freezeCommand deep-freezes objects and leaves primitives intact', () => {
  const value = { command: { reason: 'Evidence checked' }, grants: [{ capability: 'audit:read' }] };
  assert.equal(freezeCommand(value), value);
  assert.equal(Object.isFrozen(value), true);
  assert.equal(Object.isFrozen(value.command), true);
  assert.equal(Object.isFrozen(value.grants[0]), true);
  assert.equal(freezeCommand('plain'), 'plain');
  assert.equal(freezeCommand(null), null);
});

test('privateHeaders merges the contract header with host continuity headers', () => {
  const headers = privateHeaders(operatorContext());
  assert.equal(headers.Accept, 'application/json');
  assert.equal(headers[COMMUNITY_CONTRACT_HEADER], COMMUNITY_CONTRACT_VERSION);
  assert.equal(headers[COMMUNITY_CONTINUITY_HEADERS.user], 'admin-1');
  assert.equal(headers[COMMUNITY_CONTINUITY_HEADERS.session], 'session-1');
  assert.equal(headers[COMMUNITY_CONTINUITY_HEADERS.iamRevision], '2');
  assert.equal(headers[COMMUNITY_CONTINUITY_HEADERS.authzRevision], '3');
  assert.equal(headers['X-CSRF-Token'], undefined);
  assert.deepEqual(Object.keys(headers).sort(), [
    'Accept',
    COMMUNITY_CONTRACT_HEADER,
    COMMUNITY_CONTINUITY_HEADERS.authzRevision,
    COMMUNITY_CONTINUITY_HEADERS.iamRevision,
    COMMUNITY_CONTINUITY_HEADERS.session,
    COMMUNITY_CONTINUITY_HEADERS.user,
  ].sort());
});

test('createPrivateCommandTransport rejects a malformed step-up intent and clear stays callable', async () => {
  const transport = createPrivateCommandTransport(client(), session(), {
    async prepare() {
      return {
        data: { targetId: 'user-1' },
        intent: { action: 'not-an-action', resource: { kind: 'user', id: 'user-1' }, command: {} },
      };
    },
    authorize() { return true; },
    endpoint() { return { path: '/api/admin/users/user-1/ban', method: 'POST' }; },
    receipt() { return { ok: true }; },
  });
  await assert.rejects(
    transport.prepare({ action: 'users:ban' }),
    (error) => error instanceof consoleHost().AdminApiError
      && error.code === 'validation_failed'
      && error.statusCode === 400
      && !/SECRET/.test(error.message),
  );
  transport.clear();
  await assert.rejects(transport.prepare({ action: 'users:ban' }), { code: 'validation_failed' });
});
