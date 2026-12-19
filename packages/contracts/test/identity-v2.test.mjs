import test from 'node:test';
import assert from 'node:assert/strict';
import {
  COMMUNITY_CONTRACT_VERSION,
  IDENTITY_SCHEMA_VERSION,
  IDENTITY_VERSION_HEADER,
  IDENTITY_PROVIDER_IDS,
  IDENTITY_PROVIDER_ADAPTERS,
  IDENTITY_ADAPTER_KINDS,
  IDENTITY_ENDPOINTS,
  IDENTITY_ERROR_CODES,
  IDENTITY_SESSION_INVARIANTS,
  parseIdentityLinkStatus,
  parseIdentityLinkStartRequest,
  parseIdentityLoginStartRequest,
  parseIdentityLinkStartReceipt,
  parseIdentityUnlinkCommand,
  parseIdentityUnlinkReceipt,
  parseIdentityError,
  parseAdminIdentitySystemConfig,
  parseAdminIdentityProviderUpdateCommand,
  parseAdminIdentityProviderSecretCommand,
  parseAdminIdentitySystemReceipt,
  parseIdentityStepUpRequest,
  parseIdentityStepUpReceipt,
  IDENTITY_STEPUP_HEADER,
  IDENTITY_STEPUP_INTENT_KINDS,
} from '../src/identity-v2.ts';

const v = COMMUNITY_CONTRACT_VERSION;
const s = IDENTITY_SCHEMA_VERSION;
const base = { contractVersion: v, schemaVersion: s };
const validProvider = { id: 'github', name: 'GitHub', adapter: 'official', enabled: false, reason: null };
const validLink = {
  provider: 'github', subjectFingerprint: 'gh:****9f2a', linkedAt: '2026-11-16T08:00:00.000Z',
  isLastLoginMethod: false,
};
const validStatus = {
  ...base, actorId: 'u-legacy-uuid-0001', iamRevision: 4, authzRevision: 2,
  usernameLogin: { available: true },
  links: [validLink],
  providers: [validProvider],
};

function rejectsInvalid(fn, label, ...values) {
  for (const value of values) {
    assert.equal(fn(value), null, `${label} should reject ${JSON.stringify(value)}`);
  }
}

test('frozen constants: schema version, header, providers, adapters, invariants', () => {
  assert.equal(IDENTITY_SCHEMA_VERSION, 'lwcc.identity.v1');
  assert.equal(IDENTITY_VERSION_HEADER, 'X-LWCC-Identity-Version');
  assert.deepEqual(IDENTITY_PROVIDER_IDS, ['google', 'microsoft', 'bilibili', 'qq', 'wechat', 'xiaohongshu', 'github']);
  assert.deepEqual(IDENTITY_PROVIDER_ADAPTERS, {
    google: 'official', microsoft: 'official', github: 'official', wechat: 'official',
    qq: 'generic', bilibili: 'custom', xiaohongshu: 'custom',
  });
  assert.deepEqual(IDENTITY_ADAPTER_KINDS, ['official', 'generic', 'custom']);
  assert.deepEqual(IDENTITY_SESSION_INVARIANTS, {
    cookieCacheEnabled: false, statelessEnabled: false, secondaryStorageEnabled: false,
    summaryOnly: true, implicitLinkingDisabled: true,
  });
  assert.equal(IDENTITY_ENDPOINTS.unlink, '/api/community/identity/links/:provider');
  assert.equal(IDENTITY_ENDPOINTS.stepUp, '/api/community/identity/step-up');
  assert.equal(IDENTITY_ENDPOINTS.adminProviderSecret, '/api/admin/identity/system/providers/:provider/secret');
  assert.equal(IDENTITY_STEPUP_HEADER, 'X-LWCC-Identity-StepUp');
  assert.deepEqual(IDENTITY_STEPUP_INTENT_KINDS, ['link', 'unlink']);
  assert.ok(IDENTITY_ERROR_CODES.includes('account_not_linked'));
  assert.ok(IDENTITY_ERROR_CODES.includes('last_login_method_protected'));
  assert.ok(IDENTITY_ERROR_CODES.includes('synthetic_email_not_linkable'));
});

test('parseIdentityLinkStatus accepts the frozen shape and deep-clones', () => {
  const parsed = parseIdentityLinkStatus(validStatus);
  assert.ok(parsed);
  assert.equal(parsed.links[0].subjectFingerprint, 'gh:****9f2a');
  assert.notEqual(parsed, validStatus);
  assert.deepEqual(parsed, validStatus);
});

test('parseIdentityLinkStatus rejects wrong shapes', () => {
  rejectsInvalid(parseIdentityLinkStatus, 'link status',
    null,
    { ...validStatus, schemaVersion: 'lwcc.identity.v2' },
    { ...validStatus, contractVersion: 'lwcc.community.v0' },
    { ...validStatus, actorId: 'bad id!' },
    { ...validStatus, iamRevision: 0 },
    { ...validStatus, usernameLogin: { available: 'yes' } },
    { ...validStatus, usernameLogin: { available: true, extra: 1 } },
    { ...validStatus, links: [{ ...validLink, provider: 'tiktok' }] },
    { ...validLink, provider: 'github' },
    { ...validLink, linkedAt: '2026-11-16T08:00:00Z' },
    { ...validLink, isLastLoginMethod: 1 },
    { ...validStatus, providers: [{ ...validProvider, adapter: 'builtin' }] },
    { ...validStatus, providers: [{ ...validProvider, extra: null }] },
    { ...validStatus, extra: 1 },
    [],
    'status',
  );
});

test('subject fingerprints must be masked, never verbatim subjects', () => {
  const raw = { ...validStatus };
  raw.links = [{ ...validLink, subjectFingerprint: 'plain-subject-no-star' }];
  assert.equal(parseIdentityLinkStatus(raw), null);
  raw.links = [{ ...validLink, subjectFingerprint: 'ab*1' }];
  assert.equal(parseIdentityLinkStatus(raw), null);
  raw.links = [{ ...validLink, subjectFingerprint: 'subject-with space*' }];
  assert.equal(parseIdentityLinkStatus(raw), null);
});

test('parseIdentityLinkStartRequest/Receipt round trip', () => {
  const request = parseIdentityLinkStartRequest({ ...base, provider: 'wechat' });
  assert.ok(request);
  assert.equal(request.provider, 'wechat');
  const receipt = parseIdentityLinkStartReceipt({
    ...base, authorizeUrl: 'https://open.weixin.qq.com/connect/qrconnect?appid=123',
  });
  assert.ok(receipt);
  rejectsInvalid(parseIdentityLinkStartRequest, 'link start request',
    { ...base, provider: 'tiktok' }, { ...base, provider: 'wechat', extra: 1 }, { provider: 'wechat' });
  rejectsInvalid(parseIdentityLinkStartReceipt, 'link start receipt',
    { ...base, authorizeUrl: 'http://insecure.example.com/x' },
    { ...base, authorizeUrl: 'not a url' },
    { ...base, authorizeUrl: 'https://ok.example.com/x', extra: null });
});

test('parseIdentityUnlinkCommand/Receipt enforce CAS revision and timestamp shape', () => {
  const command = parseIdentityUnlinkCommand({ ...base, provider: 'github', expectedIamRevision: 4 });
  assert.ok(command);
  const receipt = parseIdentityUnlinkReceipt({
    ...base, ok: true, provider: 'github', iamRevision: 5, removedAt: '2026-11-16T08:01:00.000Z',
  });
  assert.ok(receipt);
  rejectsInvalid(parseIdentityUnlinkCommand, 'unlink command',
    { ...base, provider: 'github' },
    { ...base, provider: 'github', expectedIamRevision: 0 },
    { ...base, provider: 'github', expectedIamRevision: 1.5 },
    { ...base, provider: 'unknown', expectedIamRevision: 1 });
  rejectsInvalid(parseIdentityUnlinkReceipt, 'unlink receipt',
    { ...base, ok: false, provider: 'github', iamRevision: 5, removedAt: '2026-11-16T08:01:00.000Z' },
    { ...base, ok: true, provider: 'github', iamRevision: 5, removedAt: '2026-11-16 08:01:00' },
    { ...base, ok: true, provider: 'github', iamRevision: 5 });
});

test('parseIdentityError accepts the frozen error envelope and code set only', () => {
  const body = parseIdentityError({
    ok: false,
    error: { code: 'last_login_method_protected', message: '保留最后一种登录方式。', requestId: 'req-1', detailCode: null },
  });
  assert.ok(body);
  assert.equal(body.error.code, 'last_login_method_protected');
  const noDetail = parseIdentityError({
    ok: false,
    error: { code: 'provider_disabled', message: '平台未启用。', requestId: 'req-2', detailCode: 'waiting_credentials' },
  });
  assert.ok(noDetail);
  rejectsInvalid(parseIdentityError, 'error body',
    { ok: true, error: { code: 'provider_disabled', message: 'x', requestId: 'r', detailCode: null } },
    { ok: false, error: { code: 'not_a_frozen_code', message: 'x', requestId: 'r', detailCode: null } },
    { ok: false, error: { code: 'provider_disabled', message: '', requestId: 'r', detailCode: null } },
    { ok: false, error: { code: 'provider_disabled', message: 'x', requestId: 'r' } },
    { ok: false, error: { code: 'provider_disabled', message: 'x', requestId: 'r', detailCode: null, extra: 1 } });
});

test('parseAdminIdentitySystemConfig enforces ADR invariants as exact values', () => {
  const valid = {
    ...base, revision: 7,
    providers: [{
      id: 'google', name: 'Google', adapter: 'official', enabled: true, reason: null,
      clientIdMasked: '123456****apps.googleusercontent.com', callbackUrl: 'https://api.livewith.cc/api/auth/callback/google',
      scopes: 'openid profile', updatedAt: '2026-11-16T09:00:00.000Z',
    }, {
      id: 'bilibili', name: '哔哩哔哩', adapter: 'custom', enabled: false,
      reason: '预留接口，需官方授权资质及适配配置', clientIdMasked: null, callbackUrl: null,
      scopes: null, updatedAt: null,
    }],
    invariants: { ...IDENTITY_SESSION_INVARIANTS },
  };
  const parsed = parseAdminIdentitySystemConfig(valid);
  assert.ok(parsed);
  assert.deepEqual(parsed.invariants, IDENTITY_SESSION_INVARIANTS);
  // Turning any ADR hard constraint on must fail DTO validation.
  for (const [key, value] of [
    ['cookieCacheEnabled', true], ['statelessEnabled', true], ['secondaryStorageEnabled', true],
    ['summaryOnly', false], ['implicitLinkingDisabled', false],
  ]) {
    const broken = { ...valid, invariants: { ...IDENTITY_SESSION_INVARIANTS, [key]: value } };
    assert.equal(parseAdminIdentitySystemConfig(broken), null, `${key}=${value} must be rejected`);
  }
  rejectsInvalid(parseAdminIdentitySystemConfig, 'admin config',
    { ...valid, revision: 0 },
    { ...valid, providers: [{ ...valid.providers[0], clientIdMasked: 'raw-client-id-no-star' }] },
    { ...valid, providers: [{ ...valid.providers[0], callbackUrl: 'http://api.livewith.cc/x' }] },
    { ...valid, providers: [{ ...valid.providers[0], extra: 1 }] },
    { ...valid, providers: [{ ...valid.providers[0], updatedAt: '2026-11-16T09:00:00Z' }] });
});

test('parseAdminIdentityProviderUpdateCommand validates patch keys and values', () => {
  const command = parseAdminIdentityProviderUpdateCommand({
    ...base, provider: 'qq', expectedRevision: 3, patch: { enabled: true, clientId: '100000000' },
  });
  assert.ok(command);
  assert.deepEqual(command.patch, { enabled: true, clientId: '100000000' });
  rejectsInvalid(parseAdminIdentityProviderUpdateCommand, 'provider update',
    { ...base, provider: 'qq', expectedRevision: 3, patch: {} },
    { ...base, provider: 'qq', expectedRevision: 3, patch: { enabled: true, extra: 1 } },
    { ...base, provider: 'qq', expectedRevision: 3, patch: { enabled: 'yes' } },
    { ...base, provider: 'qq', expectedRevision: 3, patch: { clientId: 'has*star' } },
    { ...base, provider: 'qq', expectedRevision: 3, patch: { callbackUrl: 'http://x.example.com' } },
    { ...base, provider: 'qq', expectedRevision: 3, patch: { scopes: 'openid;profile;drop table' } });
});

test('parseAdminIdentityProviderSecretCommand never echoes; receipt carries presence flag only', () => {
  const command = parseAdminIdentityProviderSecretCommand({
    ...base, provider: 'google', expectedRevision: 3, clientSecret: 'GOCSPX-real-secret-value',
  });
  assert.ok(command);
  rejectsInvalid(parseAdminIdentityProviderSecretCommand, 'secret command',
    { ...base, provider: 'google', expectedRevision: 3, clientSecret: 'short' },
    { ...base, provider: 'google', expectedRevision: 3, clientSecret: 12345678 },
    { ...base, provider: 'google', expectedRevision: 3 });
  const receipt = parseAdminIdentitySystemReceipt({
    ...base, ok: true, provider: 'google', revision: 4, updatedAt: '2026-11-16T09:05:00.000Z', secretUpdated: true,
  });
  assert.ok(receipt);
  assert.equal(Object.hasOwn(receipt, 'clientSecret'), false);
  rejectsInvalid(parseAdminIdentitySystemReceipt, 'system receipt',
    { ...base, ok: true, provider: 'google', revision: 4, updatedAt: '2026-11-16T09:05:00.000Z' },
    { ...base, ok: true, provider: 'google', revision: 4, updatedAt: '2026-11-16T09:05:00.000Z', secretUpdated: 'yes' });
});

test('parseIdentityStepUpRequest binds intent (kind + provider) and password bounds', () => {
  const request = parseIdentityStepUpRequest({
    ...base, password: 'correct-horse', intent: { kind: 'link', provider: 'wechat' },
  });
  assert.ok(request);
  assert.deepEqual(request.intent, { kind: 'link', provider: 'wechat' });
  const unlinkIntent = parseIdentityStepUpRequest({
    ...base, password: 'x', intent: { kind: 'unlink', provider: 'github' },
  });
  assert.ok(unlinkIntent);
  rejectsInvalid(parseIdentityStepUpRequest, 'step-up request',
    { ...base, password: '', intent: { kind: 'link', provider: 'wechat' } },
    { ...base, password: 'x'.repeat(129), intent: { kind: 'link', provider: 'wechat' } },
    { ...base, password: 'correct-horse', intent: { kind: 'signin', provider: 'wechat' } },
    { ...base, password: 'correct-horse', intent: { kind: 'link', provider: 'tiktok' } },
    { ...base, password: 'correct-horse', intent: { kind: 'link' } },
    { ...base, password: 'correct-horse' },
    { ...base, password: 'correct-horse', intent: { kind: 'link', provider: 'wechat', extra: 1 } });
});

test('parseIdentityStepUpReceipt accepts only opaque dotted proof tokens', () => {
  const receipt = parseIdentityStepUpReceipt({
    ...base, ok: true, proof: 'eyJ1c2VySWQiOiJ1LTEifQ.5uQ1S1GNzO0E7rGpYQvAHzK3B0sV8lWqYwNnT4jXyZc',
  });
  assert.ok(receipt);
  rejectsInvalid(parseIdentityStepUpReceipt, 'step-up receipt',
    { ...base, ok: true, proof: 'no-dot-token' },
    { ...base, ok: true, proof: 'a.b' },
    { ...base, ok: true, proof: 'body.sig;drop' },
    { ...base, ok: false, proof: 'body.sig' },
    { ...base, ok: true, proof: 12345 });
});

test('BA-4 login-mode producer endpoint and request face are frozen', () => {
  assert.equal(IDENTITY_ENDPOINTS.loginStart, '/api/community/identity/login/start');
  const request = { contractVersion: v, schemaVersion: s, provider: 'github' };
  assert.deepEqual(parseIdentityLoginStartRequest(request), request);
  for (const bad of [{ ...request, provider: 'tiktok' }, { ...request, provider: 'google', extra: 1 },
    { contractVersion: v, schemaVersion: s }, { ...request, schemaVersion: 'lwcc.identity.v0' },
    { ...request, contractVersion: 'lwcc.community.v1' }]) {
    assert.equal(parseIdentityLoginStartRequest(bad), null);
  }
  // The login receipt reuses the link-start receipt shape (authorizeUrl only).
  assert.ok(parseIdentityLinkStartReceipt({ contractVersion: v, schemaVersion: s, authorizeUrl: 'https://passport.livewith.cc/api/auth/callback/github' }));
});

test('BA-4 registration gate error code is part of the frozen identity surface', () => {
  assert.ok(IDENTITY_ERROR_CODES.includes('registration_closed'));
  assert.ok(parseIdentityError({
    ok: false,
    error: { code: 'registration_closed', message: 'Registration is closed.', requestId: 'req-ba4-1', detailCode: 'registration_closed' },
  }));
});
