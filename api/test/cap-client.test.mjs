import assert from 'node:assert/strict';
import test from 'node:test';
import {
  CAP_VERIFY_TIMEOUT_MS,
  isCapConfigured,
  verifyCapToken,
} from '../src/cap-client.ts';

const baseDeps = {
  capOrigin: 'https://cap.livewith.cc',
  capPassportSiteKey: 'passport',
  capPassportSecret: 'passport-secret',
};

test('Cap configuration requires a transport, site key, and secret', () => {
  assert.equal(isCapConfigured(baseDeps), true);
  assert.equal(isCapConfigured({ ...baseDeps, capOrigin: undefined }), false);
  assert.equal(isCapConfigured({ ...baseDeps, capOrigin: undefined, capService: { fetch() {} } }), true);
  assert.equal(isCapConfigured({ ...baseDeps, capPassportSiteKey: '' }), false);
  assert.equal(isCapConfigured({ ...baseDeps, capPassportSecret: undefined }), false);
});

test('siteverify prefers the service binding and sends only the expected JSON without following redirects', async () => {
  const requests = [];
  const deps = {
    ...baseDeps,
    capService: {
      async fetch(input, init) {
        requests.push({ input: String(input), init });
        return new Response(null, { status: 302, headers: { Location: 'https://evil.invalid/steal' } });
      },
    },
  };

  assert.equal(await verifyCapToken(deps, 'turnstile-response'), false);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].input, `https://cap.livewith.cc/${encodeURIComponent('passport')}/siteverify`);
  assert.equal(requests[0].init.method, 'POST');
  assert.equal(requests[0].init.redirect, 'manual');
  assert.deepEqual(JSON.parse(requests[0].init.body), {
    secret: 'passport-secret',
    response: 'turnstile-response',
  });
});

test('siteverify honors binding without capOrigin and requires HTTP 200 plus success === true', async () => {
  let status = 200;
  let payload = { success: true };
  const requests = [];
  const deps = {
    capPassportSiteKey: 'passport',
    capPassportSecret: 'passport-secret',
    capService: {
      async fetch(input, init) {
        requests.push({ input: String(input), init });
        return Response.json(payload, { status });
      },
    },
  };

  assert.equal(await verifyCapToken(deps, 'token'), true);
  assert.equal(requests.at(-1).input, 'https://cap.invalid/passport/siteverify');

  status = 500;
  assert.equal(await verifyCapToken(deps, 'token'), false);

  status = 200;
  payload = { success: 'true' };
  assert.equal(await verifyCapToken(deps, 'token'), false);

  payload = { success: false };
  assert.equal(await verifyCapToken(deps, 'token'), false);
});

test('siteverify falls back to origin fetch and fails closed on transport or JSON errors', async (t) => {
  const originalFetch = globalThis.fetch;
  const requests = [];
  globalThis.fetch = async (input, init) => {
    requests.push({ input: String(input), init });
    return Response.json({ success: true });
  };
  t.after(() => { globalThis.fetch = originalFetch; });

  assert.equal(await verifyCapToken(baseDeps, 'fallback-token'), true);
  assert.equal(requests[0].input, 'https://cap.livewith.cc/passport/siteverify');

  globalThis.fetch = async () => { throw new Error('network down'); };
  assert.equal(await verifyCapToken(baseDeps, 'fallback-token'), false);

  globalThis.fetch = async () => new Response('not-json', { status: 200 });
  assert.equal(await verifyCapToken(baseDeps, 'fallback-token'), false);
  assert.equal(CAP_VERIFY_TIMEOUT_MS, 5_000);
});
