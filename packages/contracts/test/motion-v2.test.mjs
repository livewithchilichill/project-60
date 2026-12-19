import test from 'node:test';
import assert from 'node:assert/strict';
import {
  COMMUNITY_CONTRACT_VERSION,
  MOTION_SCHEMA_VERSION,
  MOTION_VERSION_HEADER,
  LIVE_PHOTO_POLICY,
  MOTION_ENDPOINTS,
  MOTION_ERROR_STATUS,
  parseExternalVideoUrl,
  parseMotionUploadUrlRequest,
  parseMotionUploadUrlReceipt,
  parseMotionTrackUploadReceipt,
  parseMotionFinalizeRequest,
  parseMotionFinalizeReceipt,
  parseMotionQuotaResponse,
  parseExternalVideoRequest,
  parseExternalVideoRegistrationReceipt,
  parseMotionPolicyResponse,
  parseMotionPolicyUpdateCommand,
  parseMotionPolicyReceipt,
  parseMotionCreditsResponse,
  parseMotionCreditGrantCommand,
  parseMotionCreditGrantReceipt,
  parseMotionError,
} from '../src/motion-v2.ts';
import { parseMediaAssetView, parsePostMediaManifestResponse, parseAdminPostMediaComparisonResponse } from '../src/media-v2.ts';
import { parseStepUpChallengeInput, canonicalStepUpCommand } from '../src/admin-step-up-v2.ts';

const v = COMMUNITY_CONTRACT_VERSION;
const s = MOTION_SCHEMA_VERSION;
const base = { contractVersion: v, schemaVersion: s };
const weekKey = '2026-11-16'; // Monday
const validQuota = {
  weekKey, usedCount: 2, effectiveLimit: 6, remainingCount: 4,
  activeAttempts: 1, maxActiveAttempts: 2, bonusCredits: 1,
  nextResetAt: '2026-11-23T00:00:00.000Z',
};
const validPolicy = {
  revision: 3, weeklyAttachmentLimit: 5, maxActiveAttempts: 2, maxDurationMs: 3000,
  durationToleranceMs: 50, maxStillInputBytes: 15000000, maxMotionInputBytes: 8000000,
  maxDimension: 1920, maxLivePhotosPerPost: 1, nativeVideoEnabled: false, updatedAt: null,
};
const validAsset = {
  assetId: 'asset_lp_0001', ownerId: 'owner-1', kind: 'image', state: 'verified_private',
  mimeType: 'image/jpeg', bytes: 1024, width: 800, height: 600, sha256Hex: null,
  exifStripped: true, dominantColor: null, alt: '', deliveryEpoch: 1, previewUrl: null,
  variants: [], createdAt: '2026-11-17T00:00:00.000Z', updatedAt: '2026-11-17T00:00:00.000Z', frozenAt: null,
};
const livePhoto = {
  motionState: 'verified_private', mimeType: 'video/mp4', byteLength: 2048,
  width: 800, height: 600, durationMs: 2500, codec: 'avc1', metadataStripped: true,
  previewUrl: null, playbackUrl: 'https://api.livewith.cc/api/community/media/assets/asset_lp_0001/motion?v=1',
};

function rejectsInvalid(fn, label, ...values) {
  for (const value of values) {
    assert.equal(fn(value), null, `${label} should reject ${JSON.stringify(value)}`);
  }
}

test('frozen constants: policy split caps, endpoints, error status map', () => {
  assert.equal(MOTION_SCHEMA_VERSION, 'lwcc.motion.v1');
  assert.equal(MOTION_VERSION_HEADER, 'X-LWCC-Motion-Version');
  assert.equal(LIVE_PHOTO_POLICY.maxStillInputBytes, 15_000_000);
  assert.equal(LIVE_PHOTO_POLICY.maxMotionInputBytes, 8_000_000);
  assert.equal(LIVE_PHOTO_POLICY.maxDurationMs, 3000);
  assert.equal(LIVE_PHOTO_POLICY.durationToleranceMs, 50);
  assert.equal(LIVE_PHOTO_POLICY.maxDimension, 1920);
  assert.equal(LIVE_PHOTO_POLICY.weeklyAttachmentLimit, 5);
  assert.equal(LIVE_PHOTO_POLICY.maxActiveAttempts, 2);
  assert.equal(LIVE_PHOTO_POLICY.maxLivePhotosPerPost, 1);
  assert.equal(LIVE_PHOTO_POLICY.nativeVideoEnabled, false);
  assert.equal(LIVE_PHOTO_POLICY.quotaTimezone, 'Asia/Shanghai');
  assert.deepEqual(LIVE_PHOTO_POLICY.allowedMotionCodecs, ['avc1', 'avc3', 'hvc1', 'hev1']);
  assert.deepEqual(LIVE_PHOTO_POLICY.allowedFtypBrands, ['isom', 'iso2', 'mp41', 'mp42', 'avc1', 'qt  ']);
  assert.equal(MOTION_ENDPOINTS.uploadUrl, '/api/community/media/live-photo/upload-url');
  assert.equal(MOTION_ENDPOINTS.motion, '/api/community/media/assets/:assetId/motion');
  assert.equal(MOTION_ENDPOINTS.adminPolicy, '/api/admin/media/motion/policy');
  assert.equal(MOTION_ERROR_STATUS.MOTION_PAYLOAD_TOO_LARGE, 413);
  assert.equal(MOTION_ERROR_STATUS.UNSUPPORTED_MOTION_CONTAINER, 415);
  assert.equal(MOTION_ERROR_STATUS.MOTION_DURATION_EXCEEDED, 422);
  assert.equal(MOTION_ERROR_STATUS.MOTION_WEEKLY_QUOTA_EXCEEDED, 429);
  assert.equal(MOTION_ERROR_STATUS.MEDIA_ASSET_NOT_PUBLIC, 404);
  assert.equal(MOTION_ERROR_STATUS.REVISION_CONFLICT, 409);
});

test('parseExternalVideoUrl: YouTube whitelist forms and canonical embedUrl', () => {
  const watch = parseExternalVideoUrl('https://www.youtube.com/watch?v=dQw4w9WgXcQ');
  assert.ok(watch);
  assert.equal(watch.provider, 'youtube');
  assert.equal(watch.videoId, 'dQw4w9WgXcQ');
  assert.equal(watch.canonicalUrl, 'https://www.youtube.com/watch?v=dQw4w9WgXcQ');
  assert.equal(watch.embedUrl, 'https://www.youtube-nocookie.com/embed/dQw4w9WgXcQ?autoplay=1&rel=0');
  assert.ok(parseExternalVideoUrl('https://youtu.be/dQw4w9WgXcQ'));
  assert.ok(parseExternalVideoUrl('https://m.youtube.com/watch?v=dQw4w9WgXcQ'));
  assert.ok(parseExternalVideoUrl('https://www.youtube.com/shorts/dQw4w9WgXcQ'));
  rejectsInvalid(parseExternalVideoUrl, 'youtube rejects',
    'https://www.youtube-nocookie.com/embed/dQw4w9WgXcQ',
    'https://evil.com/watch?v=dQw4w9WgXcQ',
    'https://www.youtube.com/watch?v=short-id',
    'https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=30s',
    'https://www.youtube.com/embed/dQw4w9WgXcQ',
    'javascript:alert(1)',
    'data:text/html,x',
    'http://www.youtube.com/watch?v=dQw4w9WgXcQ',
    'https://www.youtube.com/watch?v=dQw4w9WgXcQ&feature=share');
});

test('parseExternalVideoUrl: Bilibili BV/av whitelist, page=1 only', () => {
  const bv = parseExternalVideoUrl('https://www.bilibili.com/video/BV1xx411c79H/');
  assert.ok(bv);
  assert.equal(bv.provider, 'bilibili');
  assert.equal(bv.videoId, 'BV1xx411c79H');
  assert.equal(bv.embedUrl, 'https://player.bilibili.com/player.html?bvid=BV1xx411c79H&page=1&autoplay=1&danmaku=0');
  assert.ok(parseExternalVideoUrl('https://bilibili.com/video/av170001'));
  assert.ok(parseExternalVideoUrl('https://m.bilibili.com/video/BV1xx411c79H?p=1'));
  const av = parseExternalVideoUrl('https://www.bilibili.com/video/av170001');
  assert.equal(av.embedUrl, 'https://player.bilibili.com/player.html?aid=170001&page=1&autoplay=1&danmaku=0');
  rejectsInvalid(parseExternalVideoUrl, 'bilibili rejects',
    'https://www.bilibili.com/video/BV1xx411c79H?p=2',
    'https://www.bilibili.com/video/BV1xx411c79H?p=1&spm=1',
    'https://www.bilibili.com/video/av0',
    'https://www.bilibili.com/video/notacid10',
    'https://b23.tv/BV1xx411c79H');
});

test('parseMotionUploadUrlRequest: dual-track caps and optional fields', () => {
  const request = parseMotionUploadUrlRequest({
    ...base, stillMime: 'image/jpeg', stillBytes: 1024, motionMime: 'video/mp4', motionBytes: 2048,
    declaredDurationMs: 2500, altText: '门口的猫',
  });
  assert.ok(request);
  assert.equal(request.altText, '门口的猫');
  const minimal = parseMotionUploadUrlRequest({
    ...base, stillMime: 'image/png', stillBytes: 1, motionMime: 'video/quicktime', motionBytes: 1,
  });
  assert.ok(minimal);
  assert.equal(Object.hasOwn(minimal, 'declaredDurationMs'), false);
  rejectsInvalid(parseMotionUploadUrlRequest, 'upload url request',
    { ...base, stillMime: 'video/mp4', stillBytes: 1, motionMime: 'video/mp4', motionBytes: 1 },
    { ...base, stillMime: 'image/jpeg', stillBytes: 15_000_001, motionMime: 'video/mp4', motionBytes: 1 },
    { ...base, stillMime: 'image/jpeg', stillBytes: 1, motionMime: 'video/mp4', motionBytes: 8_000_001 },
    { ...base, stillMime: 'image/jpeg', stillBytes: 1, motionMime: 'video/mp4', motionBytes: 1, declaredDurationMs: 3051 },
    { ...base, stillMime: 'image/jpeg', stillBytes: 1, motionMime: 'video/mp4', motionBytes: 1, altText: 123 },
    { ...base, stillMime: 'image/jpeg', stillBytes: 1, motionMime: 'video/mp4', motionBytes: 1, extra: 1 });
});

test('parseMotionUploadUrlReceipt and track receipts', () => {
  const receipt = parseMotionUploadUrlReceipt({
    ...base, assetId: 'asset_lp_0001', attemptId: 'attempt_0001',
    uploadExpiresAt: '2026-11-17T01:15:00.000Z',
    stillUploadUrl: 'https://r2.example.com/staging/asset_lp_0001/raw?sig=1',
    motionUploadUrl: 'https://r2.example.com/staging/asset_lp_0001/motion-raw?sig=1',
    uploadToken: 'mtok_0123456789abcdef', quota: validQuota,
  });
  assert.ok(receipt);
  const still = parseMotionTrackUploadReceipt({ ...base, assetId: 'asset_lp_0001', track: 'still', byteLength: 1024 });
  assert.ok(still);
  const motion = parseMotionTrackUploadReceipt({ ...base, assetId: 'asset_lp_0001', track: 'motion', byteLength: 2048 });
  assert.ok(motion);
  rejectsInvalid(parseMotionTrackUploadReceipt, 'track receipt',
    { ...base, assetId: 'asset_lp_0001', track: 'audio', byteLength: 1 },
    { ...base, assetId: 'asset_lp_0001', track: 'motion', byteLength: 8_000_001 },
    { ...base, assetId: 'asset_lp_0001', track: 'still', byteLength: 0 });
});

test('parseMotionQuotaResponse enforces remaining math and policy lock', () => {
  const response = parseMotionQuotaResponse({ ...base, quota: validQuota, policy: validPolicy });
  assert.ok(response);
  assert.equal(response.quota.remainingCount, 4);
  rejectsInvalid(parseMotionQuotaResponse, 'quota response',
    { ...base, quota: { ...validQuota, remainingCount: 5 }, policy: validPolicy },
    { ...base, quota: { ...validQuota, effectiveLimit: 100 }, policy: validPolicy },
    // effectiveLimit must match the shipped policy view + bonusCredits (configurable policy).
    { ...base, quota: { ...validQuota, effectiveLimit: 10, remainingCount: 8, bonusCredits: 1 }, policy: validPolicy },
    { ...base, quota: validQuota, policy: { ...validPolicy, maxDurationMs: 5000 } },
    { ...base, quota: validQuota, policy: { ...validPolicy, nativeVideoEnabled: true } },
    { ...base, quota: validQuota, policy: { ...validPolicy, maxLivePhotosPerPost: 2 } },
    { ...base, quota: { ...validQuota, weekKey: '2026-11-17' }, policy: validPolicy });
});

test('parseMotionFinalizeRequest/Receipt', () => {
  const request = parseMotionFinalizeRequest({ ...base, assetId: 'asset_lp_0001', attemptId: 'attempt_0001' });
  assert.ok(request);
  const bare = parseMotionFinalizeRequest({ ...base, assetId: 'asset_lp_0001' });
  assert.ok(bare);
  const asset = parseMediaAssetView({ ...validAsset, livePhoto });
  assert.ok(asset);
  const receipt = parseMotionFinalizeReceipt({ ...base, asset: { ...validAsset, livePhoto }, quota: validQuota });
  assert.ok(receipt);
  assert.ok(receipt.asset.livePhoto);
  assert.equal(receipt.asset.livePhoto.durationMs, 2500);
  // Standalone quota (no policy shipped) only enforces internal consistency - an
  // Admin-raised effectiveLimit is valid without the default-5 coupling.
  const raised = parseMotionFinalizeReceipt({
    ...base, asset: { ...validAsset, livePhoto },
    quota: { ...validQuota, usedCount: 9, effectiveLimit: 10, remainingCount: 1, bonusCredits: 5 },
  });
  assert.ok(raised);
  rejectsInvalid(parseMotionFinalizeReceipt, 'finalize receipt',
    { ...base, asset: validAsset, quota: validQuota, extra: 1 });
});

test('media-v2 extensions: S4 payload unchanged, S5 payload accepted', () => {
  const mediaHeaders = { contractVersion: v, schemaVersion: 'lwcc.media.v1' };
  // S4 payload (no livePhoto) must still parse.
  const s4Asset = parseMediaAssetView(validAsset);
  assert.ok(s4Asset);
  assert.equal(Object.hasOwn(s4Asset, 'livePhoto'), false);
  // S5 payload with livePhoto parses and deep-clones.
  const s5Asset = parseMediaAssetView({ ...validAsset, livePhoto });
  assert.ok(s5Asset);
  assert.equal(s5Asset.livePhoto.codec, 'avc1');
  // Broken livePhoto payload must be rejected.
  rejectsInvalid(parseMediaAssetView, 'asset with livePhoto',
    { ...validAsset, livePhoto: { ...livePhoto, codec: 'vp9' } },
    { ...validAsset, livePhoto: { ...livePhoto, durationMs: 4000 } },
    { ...validAsset, livePhoto: { ...livePhoto, metadataStripped: false } },
    { ...validAsset, livePhoto: 'not-an-object' });
  // Manifest: S4 without externalVideos, S5 with them.
  const s4Manifest = parsePostMediaManifestResponse({ ...mediaHeaders, postId: 'post-1', revision: 1, attachments: [validAsset] });
  assert.ok(s4Manifest);
  const s5Manifest = parsePostMediaManifestResponse({
    ...mediaHeaders, postId: 'post-1', revision: 1, attachments: [validAsset],
    externalVideos: [{ id: 'extv_1', provider: 'youtube', videoId: 'dQw4w9WgXcQ', title: '' }],
  });
  assert.ok(s5Manifest);
  rejectsInvalid(parsePostMediaManifestResponse, 'manifest',
    { ...base, postId: 'post-1', revision: 1, attachments: [validAsset], externalVideos: [{ id: 'asset_1', provider: 'youtube', videoId: 'x', title: '' }] });
  // Comparison: extension fields optional and validated.
  const cmp = parseAdminPostMediaComparisonResponse({
    ...mediaHeaders, postId: 'post-1', performanceId: 'perf-1', publicRevision: 1,
    publicAttachments: [validAsset], currentRevision: 1, currentAttachments: [{ ...validAsset, livePhoto }],
    publicExternalVideos: [], currentExternalVideos: [{ id: 'extv_2', provider: 'bilibili', videoId: 'BV1xx411c79H', title: '标题' }],
  });
  assert.ok(cmp);
});

test('external video request and registration receipt', () => {
  const request = parseExternalVideoRequest({ ...base, url: 'https://youtu.be/dQw4w9WgXcQ', title: '现场' });
  assert.ok(request);
  const receipt = parseExternalVideoRegistrationReceipt({
    ...base,
    externalVideo: {
      id: 'extv_abc123', provider: 'youtube', videoId: 'dQw4w9WgXcQ',
      canonicalUrl: 'https://www.youtube.com/watch?v=dQw4w9WgXcQ',
      embedUrl: 'https://www.youtube-nocookie.com/embed/dQw4w9WgXcQ?autoplay=1&rel=0', title: '现场',
    },
  });
  assert.ok(receipt);
  rejectsInvalid(parseExternalVideoRequest, 'external video request',
    { ...base, url: 'https://evil.com/watch?v=dQw4w9WgXcQ' },
    { ...base, url: 'https://youtu.be/dQw4w9WgXcQ', title: 'x'.repeat(201) },
    { ...base, url: 'https://www.bilibili.com/video/BV1xx411c79H?p=2' });
  rejectsInvalid(parseExternalVideoRegistrationReceipt, 'registration receipt',
    { ...base, externalVideo: { id: 'asset_1', provider: 'youtube', videoId: 'dQw4w9WgXcQ', canonicalUrl: 'https://www.youtube.com/watch?v=dQw4w9WgXcQ', embedUrl: 'https://www.youtube-nocookie.com/embed/dQw4w9WgXcQ?autoplay=1&rel=0', title: '' } },
    { ...base, externalVideo: { id: 'extv_abc123', provider: 'youtube', videoId: 'dQw4w9WgXcQ', canonicalUrl: 'https://www.youtube.com/watch?v=dQw4w9WgXcQ', embedUrl: 'https://evil.com/embed/x', title: '' } });
});

test('admin policy update command: nativeVideoEnabled locked false, ranges', () => {
  const command = parseMotionPolicyUpdateCommand({
    ...base, expectedRevision: 3, weeklyAttachmentLimit: 8, maxActiveAttempts: 3,
    nativeVideoEnabled: false, reason: '巡演周临时扩容',
  });
  assert.ok(command);
  rejectsInvalid(parseMotionPolicyUpdateCommand, 'policy update',
    { ...base, expectedRevision: 3, weeklyAttachmentLimit: 8, maxActiveAttempts: 3, nativeVideoEnabled: true, reason: 'r' },
    { ...base, expectedRevision: 3, weeklyAttachmentLimit: 0, maxActiveAttempts: 3, nativeVideoEnabled: false, reason: 'r' },
    { ...base, expectedRevision: 3, weeklyAttachmentLimit: 101, maxActiveAttempts: 3, nativeVideoEnabled: false, reason: 'r' },
    { ...base, expectedRevision: 3, weeklyAttachmentLimit: 8, maxActiveAttempts: 11, nativeVideoEnabled: false, reason: 'r' },
    { ...base, expectedRevision: 3, weeklyAttachmentLimit: 8, maxActiveAttempts: 3, nativeVideoEnabled: false, reason: '' });
});

test('admin policy/credits responses and credit grant', () => {
  const audit = {
    auditId: 'aud_0001', actorId: 'admin-1', action: 'motion:credit:grant', targetKind: 'motion_credit',
    targetId: 'user-1', reason: '线下活动补偿', createdAt: '2026-11-17T02:00:00.000Z',
  };
  const policy = parseMotionPolicyResponse({ ...base, policy: validPolicy, auditLogs: [audit] });
  assert.ok(policy);
  const credit = {
    entryId: 'entry_0001', userDid: 'user-1', weekKey, delta: 2,
    reason: '线下活动补偿', expiresAtMs: 1764441600000, createdAtMs: 1764355200000,
  };
  const credits = parseMotionCreditsResponse({ ...base, credits: [credit], auditLogs: [audit] });
  assert.ok(credits);
  const grant = parseMotionCreditGrantCommand({ ...base, userDid: 'user-1', deltaCredits: 2, reason: '线下活动补偿', weekKey });
  assert.ok(grant);
  const receipt = parseMotionCreditGrantReceipt({
    ...base, action: 'motion:credit:grant', credit, quota: validQuota, replayed: false, appliedAt: '2026-11-17T02:00:01.000Z',
  });
  assert.ok(receipt);
  rejectsInvalid(parseMotionPolicyResponse, 'policy response',
    { ...base, policy: validPolicy, auditLogs: [{ ...audit, action: 'motion:policy:update', targetKind: 'motion_credit' }] },
    { ...base, policy: validPolicy, auditLogs: 'no' });
  rejectsInvalid(parseMotionCreditsResponse, 'credits response',
    { ...base, credits: [{ ...credit, delta: -1 }], auditLogs: [] },
    { ...base, credits: [{ ...credit, weekKey: '2026-11-17' }], auditLogs: [] });
  rejectsInvalid(parseMotionCreditGrantCommand, 'credit grant',
    { ...base, userDid: 'user-1', deltaCredits: 0, reason: 'r' },
    { ...base, userDid: 'user-1', deltaCredits: 101, reason: 'r' },
    { ...base, userDid: 'user-1', deltaCredits: 2, reason: 'r', weekKey: '2026-11-17' },
    { ...base, userDid: 'user-1', deltaCredits: 2, reason: 'r', weekKey: 'not-monday-ok' });
  rejectsInvalid(parseMotionCreditGrantReceipt, 'credit receipt',
    { ...base, action: 'motion:policy:update', credit, quota: validQuota, replayed: false, appliedAt: '2026-11-17T02:00:01.000Z' });
});

test('parseMotionError: ApiError envelope with frozen detailCode set', () => {
  const body = parseMotionError({
    error: { code: 'quota_exceeded', message: '本周实况额度已用完。', requestId: 'req-1', detailCode: 'MOTION_WEEKLY_QUOTA_EXCEEDED' },
  });
  assert.ok(body);
  assert.equal(Object.hasOwn(body, 'ok'), false);
  const noDetail = parseMotionError({
    error: { code: 'not_found', message: '不存在。', requestId: 'req-2', detailCode: 'MEDIA_ASSET_NOT_PUBLIC' },
  });
  assert.ok(noDetail);
  rejectsInvalid(parseMotionError, 'motion error',
    { ok: false, error: { code: 'x', message: 'm', requestId: 'r', detailCode: null } },
    { error: { code: 'x', message: 'm', requestId: 'r', detailCode: 'NOT_A_FROZEN_DETAIL' } },
    { error: { code: '', message: 'm', requestId: 'r', detailCode: null } },
    { error: { code: 'x', message: 'm', requestId: 'r' } });
});

test('step-up intent union accepts motion actions with cross-binding', () => {
  const policyIntent = parseStepUpChallengeInput({
    contractVersion: v,
    action: 'motion:policy:update',
    resource: { kind: 'motion_policy', id: 'global' },
    command: { contractVersion: v, schemaVersion: s, expectedRevision: 3, weeklyAttachmentLimit: 8,
      maxActiveAttempts: 3, nativeVideoEnabled: false, reason: '巡演周临时扩容' },
  });
  assert.ok(policyIntent);
  assert.equal(policyIntent.resource.kind, 'motion_policy');
  const creditIntent = parseStepUpChallengeInput({
    contractVersion: v,
    action: 'motion:credit:grant',
    resource: { kind: 'motion_credit', id: 'user-1' },
    command: { contractVersion: v, schemaVersion: s, userDid: 'user-1', deltaCredits: 2, reason: '线下活动补偿' },
  });
  assert.ok(creditIntent);
  assert.ok(canonicalStepUpCommand(creditIntent));
  rejectsInvalid(parseStepUpChallengeInput, 'motion intents',
    { contractVersion: v, action: 'motion:policy:update', resource: { kind: 'motion_policy', id: 'provider-x' },
      command: { contractVersion: v, schemaVersion: s, expectedRevision: 3, weeklyAttachmentLimit: 8,
        maxActiveAttempts: 3, nativeVideoEnabled: false, reason: 'r' } },
    { contractVersion: v, action: 'motion:credit:grant', resource: { kind: 'motion_credit', id: 'user-2' },
      command: { contractVersion: v, schemaVersion: s, userDid: 'user-1', deltaCredits: 2, reason: 'r' } },
    { contractVersion: v, action: 'motion:credit:grant', resource: { kind: 'motion_credit', id: 'user-1' },
      command: { contractVersion: v, schemaVersion: s, userDid: 'user-1', deltaCredits: 0, reason: 'r' } });
});
