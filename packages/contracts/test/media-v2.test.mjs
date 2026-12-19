import test from 'node:test';
import assert from 'node:assert/strict';
import {
  COMMUNITY_CONTRACT_VERSION,
  MEDIA_SCHEMA_VERSION,
  MEDIA_VERSION_HEADER,
  MEDIA_IMAGE_CONSTRAINTS,
  MEDIA_VALIDATION_ERROR_PREFIXES,
  RESERVED_SUBDOMAINS,
  SUBDOMAIN_TOPOLOGY,
  isAllowedUserSubdomain,
  acceptsMediaContract,
  parseMediaUploadUrlRequest,
  parseMediaUploadUrlResponse,
  parseMediaUploadPutResponse,
  parseMediaFinalizeRequest,
  parseUpdateMediaAltRequest,
  parseMediaAssetView,
  parsePostMediaManifestResponse,
  parseAdminPostMediaComparisonResponse,
  parseAdminMediaTasksQuery,
  parseAdminMediaTasksResponse,
  parseAdminMediaRetryCommand,
  parseAdminMediaRetryResponse,
  parseAdminMediaReconcileCommand,
  parseAdminMediaReconcileResponse,
} from '../src/media-v2.ts';
import {
  parseSavePostRevisionCommand,
  parseOwnPostRevisionView,
  parsePostEditModerationItem,
  parsePostRevisionWriteReceipt,
  parsePostEditModerationReceipt,
  parsePostEditOwnPage,
  parsePostEditModerationPage,
} from '../src/posts-edit-v2.ts';
import { parseTrustedStepUpProof } from '../src/v2.ts';
import { canonicalStepUpCommand, parseStepUpChallengeInput, parseStepUpChallengeResponse } from '../src/admin-step-up-v2.ts';

const v = COMMUNITY_CONTRACT_VERSION;
const mv = MEDIA_SCHEMA_VERSION;
const ts1 = '2026-11-14T12:00:00.000Z';
const ts2 = '2026-11-14T12:05:00.000Z';
const sha = 'a'.repeat(64);

function sampleAsset(overrides = {}) {
  return {
    assetId: 'asset-1',
    ownerId: 'user-1',
    kind: 'image',
    state: 'verified_private',
    mimeType: 'image/webp',
    bytes: 12345,
    width: 1200,
    height: 800,
    sha256Hex: sha,
    exifStripped: true,
    dominantColor: '#1a2b3c',
    alt: 'Live stage photo',
    deliveryEpoch: 1,
    previewUrl: '/api/community/media/assets/asset-1/preview',
    variants: [
      { name: 'thumb', url: '/api/community/media/assets/asset-1/thumb?v=1', width: 320, height: 213, bytes: 4200 },
      { name: 'card', url: '/api/community/media/assets/asset-1/card?v=1', width: 960, height: 640, bytes: 18000 },
    ],
    createdAt: ts1,
    updatedAt: ts2,
    frozenAt: null,
    ...overrides,
  };
}

test('media-v2 constants, subdomain topology, and reserved subdomains are frozen and enforced', () => {
  assert.equal(MEDIA_SCHEMA_VERSION, 'lwcc.media.v1');
  assert.equal(MEDIA_VERSION_HEADER, 'X-LWCC-Media-Version');
  assert.equal(MEDIA_IMAGE_CONSTRAINTS.maxInputBytes, 15_000_000);
  assert.equal(MEDIA_IMAGE_CONSTRAINTS.maxDimension, 32_768);
  assert.equal(MEDIA_IMAGE_CONSTRAINTS.maxTotalPixels, 40_000_000);
  assert.equal(MEDIA_IMAGE_CONSTRAINTS.maxAttachmentsPerPost, 20);
  assert.equal(MEDIA_IMAGE_CONSTRAINTS.maxAltTextCodePoints, 300);
  assert.equal(MEDIA_IMAGE_CONSTRAINTS.uploadSessionTtlSeconds, 900);
  assert.equal(MEDIA_IMAGE_CONSTRAINTS.maxOutboxAttempts, 5);
  assert.deepEqual(MEDIA_IMAGE_CONSTRAINTS.allowedMimeTypes, ['image/jpeg', 'image/png', 'image/webp', 'image/avif']);
  assert.deepEqual(MEDIA_IMAGE_CONSTRAINTS.variants, ['thumb', 'card', 'lightbox']);
  assert.ok(MEDIA_VALIDATION_ERROR_PREFIXES.payloadTooLarge.startsWith('media_payload_too_large:'));
  assert.equal(SUBDOMAIN_TOPOLOGY.apexDomain, 'livewith.cc');
  assert.equal(SUBDOMAIN_TOPOLOGY.mediaHost, 'media.livewith.cc');
  // BA-4 assembly: Dashboard production host + site-group passport issuer.
  assert.equal(SUBDOMAIN_TOPOLOGY.apiHost, 'api.livewith.cc');
  assert.equal(SUBDOMAIN_TOPOLOGY.adminHost, 'dashboard.livewith.cc');
  assert.equal(SUBDOMAIN_TOPOLOGY.passportHost, 'passport.livewith.cc');
  assert.ok(SUBDOMAIN_TOPOLOGY.reservedSubdomains.has('passport'));
  assert.ok(SUBDOMAIN_TOPOLOGY.reservedSubdomains.has('dashboard'));
  assert.equal(acceptsMediaContract(v, mv), true);
  assert.equal(acceptsMediaContract(v, 'other'), false);

  assert.throws(() => RESERVED_SUBDOMAINS.add('custom'));
  assert.throws(() => RESERVED_SUBDOMAINS.delete('api'));
  assert.throws(() => RESERVED_SUBDOMAINS.clear());

  for (const reserved of ['www', 'api', 'admin', 'media', '707o', 'chilichill', 'lwcc', 'security', 'webmaster']) {
    assert.equal(RESERVED_SUBDOMAINS.has(reserved), true);
    assert.equal(isAllowedUserSubdomain(reserved), false);
  }
  assert.equal(isAllowedUserSubdomain('alice-01'), true);
  assert.equal(isAllowedUserSubdomain('a'), true);
  assert.equal(isAllowedUserSubdomain('a--b'), false);
  assert.equal(isAllowedUserSubdomain('Alice'), false);
  assert.equal(isAllowedUserSubdomain('-alice'), false);
  assert.equal(isAllowedUserSubdomain('alice-'), false);
  assert.equal(isAllowedUserSubdomain('alice\n'), false);
  assert.equal(isAllowedUserSubdomain('ab'), false);
});

test('upload-url, upload put, finalize, and alt requests enforce constraints and Unicode safety', () => {
  const uploadReq = { filename: 'photo.jpg', mimeType: 'image/jpeg', sizeBytes: 1024, sha256Hex: sha };
  assert.deepEqual(parseMediaUploadUrlRequest(uploadReq), uploadReq);
  assert.deepEqual(parseMediaUploadUrlRequest({ filename: 'photo.png', mimeType: 'image/png', sizeBytes: 1 }), {
    filename: 'photo.png', mimeType: 'image/png', sizeBytes: 1,
  });
  assert.equal(parseMediaUploadUrlRequest({ ...uploadReq, sizeBytes: 15_000_001 }), null);
  assert.equal(parseMediaUploadUrlRequest({ ...uploadReq, sizeBytes: 0 }), null);
  assert.equal(parseMediaUploadUrlRequest({ ...uploadReq, mimeType: 'image/gif' }), null);
  assert.equal(parseMediaUploadUrlRequest({ ...uploadReq, filename: 'e\u0301.jpg' }), null);
  assert.equal(parseMediaUploadUrlRequest({ ...uploadReq, extra: 1 }), null);

  const uploadRes = {
    contractVersion: v,
    schemaVersion: mv,
    assetId: 'asset-1',
    uploadUrl: '/api/community/media/upload/asset-1',
    uploadMethod: 'PUT',
    uploadHeaders: { 'x-lwcc-upload-token': 'tok-123', 'content-type': 'image/jpeg' },
    expiresAt: ts2,
    constraints: {
      allowedMimeTypes: [...MEDIA_IMAGE_CONSTRAINTS.allowedMimeTypes],
      maxInputBytes: MEDIA_IMAGE_CONSTRAINTS.maxInputBytes,
      maxDimension: MEDIA_IMAGE_CONSTRAINTS.maxDimension,
      maxTotalPixels: MEDIA_IMAGE_CONSTRAINTS.maxTotalPixels,
      maxAttachmentsPerPost: MEDIA_IMAGE_CONSTRAINTS.maxAttachmentsPerPost,
      maxAltTextCodePoints: MEDIA_IMAGE_CONSTRAINTS.maxAltTextCodePoints,
    },
  };
  assert.deepEqual(parseMediaUploadUrlResponse(uploadRes), uploadRes);
  assert.equal(parseMediaUploadUrlResponse({ ...uploadRes, uploadMethod: 'POST' }), null);

  const putRes = { ok: true, assetId: 'asset-1', stagedBytes: 1024 };
  assert.deepEqual(parseMediaUploadPutResponse(putRes), putRes);
  assert.equal(parseMediaUploadPutResponse({ ...putRes, stagedBytes: 0 }), null);

  assert.deepEqual(parseMediaFinalizeRequest({ assetId: 'asset-1' }), { assetId: 'asset-1' });
  assert.deepEqual(parseMediaFinalizeRequest({ assetId: 'asset-1', alt: '\u{1F31B}'.repeat(300) }), {
    assetId: 'asset-1', alt: '\u{1F31B}'.repeat(300),
  });
  assert.equal(parseMediaFinalizeRequest({ assetId: 'asset-1', alt: '\u{1F31B}'.repeat(301) }), null);
  assert.equal(parseMediaFinalizeRequest({ assetId: 'asset-1', alt: 'bad\u0000' }), null);

  assert.deepEqual(parseUpdateMediaAltRequest({ alt: '' }), { alt: '' });
  assert.equal(parseUpdateMediaAltRequest({ alt: 'e\u0301' }), null);
});

test('MediaAssetView, PostMediaManifestResponse, and AdminPostMediaComparisonResponse validate bounds and isolation', () => {
  const asset = sampleAsset();
  const parsed = parseMediaAssetView(asset);
  assert.deepEqual(parsed, asset);
  asset.variants[0].width = 999;
  assert.equal(parsed.variants[0].width, 320);

  // Pixel bomb cap: 8000 * 5001 = 40_008_000 > 40_000_000
  assert.equal(parseMediaAssetView(sampleAsset({ width: 8000, height: 5001 })), null);
  assert.ok(parseMediaAssetView(sampleAsset({ width: 8000, height: 5000 })));
  assert.equal(parseMediaAssetView(sampleAsset({ width: 32_769, height: 1 })), null);

  const manifest = { contractVersion: v, schemaVersion: mv, postId: 'post-1', revision: 2, attachments: [sampleAsset()] };
  assert.deepEqual(parsePostMediaManifestResponse(manifest), manifest);
  assert.equal(parsePostMediaManifestResponse({
    ...manifest,
    attachments: [sampleAsset(), sampleAsset()],
  }), null);

  const comparison = {
    contractVersion: v,
    schemaVersion: mv,
    postId: 'post-1',
    performanceId: 'perf-1',
    publicRevision: 1,
    publicAttachments: [sampleAsset({ assetId: 'asset-1', state: 'frozen_public', frozenAt: ts2 })],
    currentRevision: 2,
    currentAttachments: [sampleAsset({ assetId: 'asset-2', state: 'frozen_private', frozenAt: ts2 })],
  };
  assert.deepEqual(parseAdminPostMediaComparisonResponse(comparison), comparison);
  assert.equal(parseAdminPostMediaComparisonResponse({
    ...comparison,
    publicRevision: null,
    publicAttachments: [sampleAsset()],
  }), null);
});

test('Admin media ops DTOs and Step-Up media:retry / media:reconcile enforce admin-only ceiling', () => {
  const query = { page: 1, pageSize: 20, state: 'dlq', taskType: 'media.derive_variants' };
  assert.deepEqual(parseAdminMediaTasksQuery(query), query);
  assert.equal(parseAdminMediaTasksQuery({ ...query, pageSize: 51 }), null);

  const tasksRes = {
    contractVersion: v,
    schemaVersion: mv,
    items: [{
      taskId: 'task-1',
      assetId: 'asset-1',
      taskType: 'media.derive_variants',
      state: 'dlq',
      attempts: 5,
      maxAttempts: 5,
      nextRunAt: null,
      lastError: 'sanitizer timeout',
      createdAt: ts1,
      updatedAt: ts2,
    }],
    dlqItems: [{
      dlqId: 'dlq-1',
      taskId: 'task-1',
      assetId: 'asset-1',
      taskType: 'media.derive_variants',
      attempts: 5,
      failureCode: 'timeout',
      failureDetail: 'timed out after 5 attempts',
      failedAt: ts2,
      replayedAt: null,
      replayedBy: null,
    }],
    total: 1,
    counts: { pending: 0, queued: 0, processing: 0, succeeded: 0, failed_retryable: 0, dlq: 1 },
  };
  assert.deepEqual(parseAdminMediaTasksResponse(tasksRes), tasksRes);

  const retryCmd = { reason: 'Retry after worker recovery' };
  assert.deepEqual(parseAdminMediaRetryCommand(retryCmd), retryCmd);
  const retryRes = {
    contractVersion: v,
    schemaVersion: mv,
    action: 'media:retry',
    taskId: 'task-1',
    assetId: 'asset-1',
    previousState: 'dlq',
    state: 'succeeded',
    consumedImmediately: true,
    retriedAt: ts2,
  };
  assert.deepEqual(parseAdminMediaRetryResponse(retryRes), retryRes);

  const reconcileCmd = { scopeId: 'all', reason: 'Nightly cleanup', dryRun: true };
  assert.deepEqual(parseAdminMediaReconcileCommand(reconcileCmd), reconcileCmd);
  assert.deepEqual(parseAdminMediaReconcileCommand({ scopeId: 'all', reason: 'Nightly cleanup' }), {
    scopeId: 'all', reason: 'Nightly cleanup',
  });
  assert.equal(parseAdminMediaReconcileCommand({ scopeId: 'all', reason: 'Nightly cleanup', dryRun: 'true' }), null);
  const reconcileRes = {
    contractVersion: v,
    schemaVersion: mv,
    action: 'media:reconcile',
    scopeId: 'all',
    dryRun: true,
    expiredStagesCleaned: 2,
    staleLeasesReleased: 1,
    missingVariantsEnqueued: 0,
    reconciledAt: ts2,
  };
  assert.deepEqual(parseAdminMediaReconcileResponse(reconcileRes), reconcileRes);

  const retryIntent = { contractVersion: v, action: 'media:retry', resource: { kind: 'media_task', id: 'task-1' }, command: retryCmd };
  assert.deepEqual(parseStepUpChallengeInput(retryIntent), retryIntent);
  assert.ok(canonicalStepUpCommand(retryIntent));

  const reconcileIntent = { contractVersion: v, action: 'media:reconcile', resource: { kind: 'media_task', id: 'all' }, command: reconcileCmd };
  assert.deepEqual(parseStepUpChallengeInput(reconcileIntent), reconcileIntent);
  assert.equal(parseStepUpChallengeInput({ ...reconcileIntent, resource: { kind: 'media_task', id: 'other' } }), null);

  const proofBase = {
    userId: 'admin-1',
    sessionPublicId: 'sess-1',
    role: 'admin',
    iamRevision: 1,
    authzRevision: 1,
    action: 'media:retry',
    resource: { kind: 'media_task', id: 'task-1' },
    commandDigest: sha,
    verifiedAt: 1000,
    expiresAt: 2000,
  };
  assert.deepEqual(parseTrustedStepUpProof(proofBase), proofBase);
  assert.deepEqual(parseTrustedStepUpProof({ ...proofBase, action: 'media:reconcile', resource: { kind: 'media_task', id: 'all' } }), {
    ...proofBase, action: 'media:reconcile', resource: { kind: 'media_task', id: 'all' },
  });
  assert.equal(parseTrustedStepUpProof({ ...proofBase, role: 'volunteer' }), null);
  assert.equal(parseTrustedStepUpProof({ ...proofBase, action: 'media:reconcile', role: 'volunteer' }), null);
  assert.equal(parseTrustedStepUpProof({ ...proofBase, resource: { kind: 'system' } }), null);

  const challengeRes = {
    contractVersion: v,
    reference: 'a'.repeat(42) + 'A',
    action: 'media:reconcile',
    resource: { kind: 'media_task', id: 'all' },
    commandDigest: sha,
    status: 'issued',
    verifiedAt: null,
    expiresAt: 300_001,
  };
  assert.deepEqual(parseStepUpChallengeResponse(challengeRes), challengeRes);
});

test('media-v2 rejects getters, toJSON, non-plain prototypes, cycles, NaN/Infinity, __proto__, and unsafe URLs/Unicode', () => {
  const getterObj = { filename: 'a.jpg', mimeType: 'image/jpeg' };
  Object.defineProperty(getterObj, 'sizeBytes', { enumerable: true, get: () => 100 });
  assert.equal(parseMediaUploadUrlRequest(getterObj), null);
  assert.equal(parseMediaUploadUrlRequest({ filename: 'a.jpg', mimeType: 'image/jpeg', sizeBytes: 100, toJSON() { return {}; } }), null);
  assert.equal(parseMediaUploadUrlRequest(Object.assign(Object.create({ extra: 1 }), { filename: 'a.jpg', mimeType: 'image/jpeg', sizeBytes: 100 })), null);

  const cycle = sampleAsset();
  cycle.variants.push(cycle);
  assert.equal(parseMediaAssetView(cycle), null);

  for (const badNum of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
    assert.equal(parseMediaUploadUrlRequest({ filename: 'a.jpg', mimeType: 'image/jpeg', sizeBytes: badNum }), null);
  }
  const protoPolluted = { filename: 'a.jpg', mimeType: 'image/jpeg', sizeBytes: 100 };
  Object.defineProperty(protoPolluted, '__proto__', { value: { admin: true }, enumerable: true });
  assert.equal(parseMediaUploadUrlRequest(protoPolluted), null);
  assert.equal(parseMediaUploadUrlRequest({ filename: 'a.jpg', mimeType: 'image/jpeg', sizeBytes: 100, constructor: {} }), null);
  assert.equal(parseMediaUploadUrlRequest({ filename: 'a.jpg', mimeType: 'image/jpeg', sizeBytes: 100, prototype: {} }), null);

  for (const badText of ['bad\u007f', 'bad\ud800', 'bad\udfff']) {
    assert.equal(parseMediaUploadUrlRequest({ filename: badText, mimeType: 'image/jpeg', sizeBytes: 100 }), null);
    assert.equal(parseUpdateMediaAltRequest({ alt: badText }), null);
  }

  for (const badUrl of ['//evil.com/x', 'https://', 'https://user:pass@media.livewith.cc/x', 'https://media.livewith.cc:8443/x', 'http://media.livewith.cc/x']) {
    assert.equal(parseMediaAssetView(sampleAsset({ previewUrl: badUrl })), null);
  }
  assert.ok(parseMediaAssetView(sampleAsset({ previewUrl: 'https://media.livewith.cc/assets/asset-1/card?v=1' })));
});

test('posts-edit-v2 preserves default rejection and supports allowAttachments opt-in across command, views, and receipts', () => {
  const twenty = Array.from({ length: 20 }, (_, i) => `asset-${i + 1}`);
  const base = {
    body: 'Revised body',
    cover: null,
    attachmentIds: ['asset-1', 'asset-2'],
    intent: 'submit_for_review',
    expectedRevision: 1,
    expectedStateRevision: 1,
    expectedPolicyRevision: 1,
    expectedGlobalModerationRevision: 1,
  };
  assert.equal(parseSavePostRevisionCommand(base), null);
  assert.deepEqual(parseSavePostRevisionCommand({ ...base, attachmentIds: [] }), { ...base, attachmentIds: [] });
  assert.deepEqual(parseSavePostRevisionCommand({ ...base, attachmentIds: [] }, { allowAttachments: true }), { ...base, attachmentIds: [] });
  assert.deepEqual(parseSavePostRevisionCommand(base, { allowAttachments: true }), base);
  assert.deepEqual(parseSavePostRevisionCommand({ ...base, attachmentIds: twenty }, { allowAttachments: true }), { ...base, attachmentIds: twenty });
  assert.equal(parseSavePostRevisionCommand({ ...base, attachmentIds: ['asset-1', 'asset-1'] }, { allowAttachments: true }), null);
  assert.equal(parseSavePostRevisionCommand({ ...base, attachmentIds: ['bad id'] }, { allowAttachments: true }), null);
  assert.equal(parseSavePostRevisionCommand({ ...base, attachmentIds: {} }, { allowAttachments: true }), null);
  assert.equal(parseSavePostRevisionCommand({
    ...base,
    attachmentIds: Array.from({ length: 21 }, (_, i) => `asset-${i + 1}`),
  }, { allowAttachments: true }), null);

  const policy = { mode: 'pre_moderation', source: 'global', performancePolicyRevision: 1, globalModerationRevision: 1 };
  const makeView = (attachmentIds, extra = {}) => ({
    contractVersion: v,
    schemaVersion: 'lwcc.posts.edit.v1',
    postId: 'post-1',
    performanceId: 'perf-1',
    authorId: 'user-1',
    status: 'published',
    stateRevision: 1,
    publicationRule: null,
    firstPublishedAt: ts1,
    createdAt: ts1,
    updatedAt: ts1,
    current: {
      revision: 1,
      body: 'Initial body',
      cover: null,
      attachmentIds,
      reviewState: 'approved',
      submittedAt: ts1,
      reviewedAt: ts1,
      authorFeedback: null,
      submittedPolicy: policy,
    },
    public: {
      revision: 1,
      body: 'Initial body',
      cover: null,
      attachmentIds,
      publicationRule: null,
      publicationBasis: 'human_approved',
      submittedPolicy: policy,
    },
    capabilities: { editPublishedRevisions: true },
    ...extra,
  });

  const previous = makeView(['asset-0']);
  assert.equal(parseOwnPostRevisionView(previous, { authorId: 'user-1', postId: 'post-1' }), null);
  assert.deepEqual(parseOwnPostRevisionView(previous, { authorId: 'user-1', postId: 'post-1' }, { allowAttachments: true }), previous);

  const nextView = makeView(['asset-1', 'asset-2'], {
    stateRevision: 2,
    publicationRule: 'reviewed_replacement',
    updatedAt: ts2,
    current: {
      revision: 2,
      body: 'Revised body',
      cover: null,
      attachmentIds: ['asset-1', 'asset-2'],
      reviewState: 'pending_review',
      submittedAt: ts2,
      reviewedAt: null,
      authorFeedback: null,
      submittedPolicy: policy,
    },
    public: previous.public,
    capabilities: { editPublishedRevisions: false },
  });
  const receipt = {
    contractVersion: v,
    schemaVersion: 'lwcc.posts.edit.v1',
    operationId: 'op-1',
    action: 'posts:revise',
    replayed: false,
    post: nextView,
  };
  assert.equal(parsePostRevisionWriteReceipt(receipt, { command: base, previous }), null);
  assert.deepEqual(parsePostRevisionWriteReceipt(receipt, { command: base, previous }, { allowAttachments: true }), receipt);

  const modItem = { ...nextView, kind: 'post' };
  delete modItem.capabilities;
  assert.equal(parsePostEditModerationItem(modItem, { postId: 'post-1' }), null);
  assert.deepEqual(parsePostEditModerationItem(modItem, { postId: 'post-1' }, { allowAttachments: true }), modItem);

  const ownPage = { contractVersion: v, schemaVersion: 'lwcc.posts.edit.v1', authorId: 'user-1', items: [{ kind: 'revision', post: nextView }], nextCursor: null, snapshotAt: ts2 };
  assert.equal(parsePostEditOwnPage(ownPage, { authorId: 'user-1', limit: 20 }), null);
  assert.deepEqual(parsePostEditOwnPage(ownPage, { authorId: 'user-1', limit: 20 }, { allowAttachments: true }), ownPage);

  const modQuery = { page: 1, pageSize: 20, kind: 'post', status: null, reviewState: null, sort: 'submittedAt', order: 'desc' };
  const modPage = { contractVersion: v, schemaVersion: 'lwcc.posts.edit.v1', data: [{ kind: 'revision', post: modItem }], total: 1 };
  assert.equal(parsePostEditModerationPage(modPage, modQuery), null);
  assert.deepEqual(parsePostEditModerationPage(modPage, modQuery, { allowAttachments: true }), modPage);

  const approveCmd = { targetContentRevision: 2, expectedStateRevision: 2, reason: 'ok', expectedPolicyRevision: 1, expectedGlobalModerationRevision: 1 };
  const approvedModItem = {
    ...modItem,
    stateRevision: 3,
    updatedAt: ts2,
    current: { ...modItem.current, reviewState: 'approved', reviewedAt: ts2 },
    public: {
      revision: 2,
      body: 'Revised body',
      cover: null,
      attachmentIds: ['asset-1', 'asset-2'],
      publicationRule: 'reviewed_replacement',
      publicationBasis: 'human_approved',
      submittedPolicy: policy,
    },
  };
  const modReceipt = {
    contractVersion: v,
    schemaVersion: 'lwcc.posts.edit.v1',
    operationId: 'op-2',
    action: 'posts:approve',
    outcome: 'applied',
    appliedAt: ts2,
    replayed: false,
    flagId: null,
    policyCas: { performancePolicyRevision: 1, globalModerationRevision: 1 },
    post: approvedModItem,
  };
  assert.equal(parsePostEditModerationReceipt(modReceipt, { action: 'posts:approve', command: approveCmd, previous: modItem }), null);
  assert.deepEqual(parsePostEditModerationReceipt(modReceipt, { action: 'posts:approve', command: approveCmd, previous: modItem }, { allowAttachments: true }), modReceipt);
});
