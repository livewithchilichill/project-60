// Isolated loopback simulation. Never imported by the app or production server.
import { createServer } from 'node:http';
import { createHash, randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { resolve, sep } from 'node:path';
import { COMMUNITY_CONTRACT_VERSION, ROLE_CAPABILITY_CEILINGS,
  parseApprovePostCommand, parseRejectPostCommand, parseFlagPostCommand, parseHidePostCommand,
  parseBanUserCommand, parseUnbanUserCommand, parseBatchModerationCommand } from '@lwcc/contracts/v2';
import { E6_ACTIONS } from '@lwcc/contracts/admin-control-v2';
import { POST_EDIT_HEADER, POST_EDIT_SCHEMA_VERSION } from '@lwcc/contracts/posts-edit-v2';
import { canonicalStepUpCommand, parseStepUpChallengeInput, parseStepUpVerifyPasswordInput } from '@lwcc/contracts/admin-step-up-v2';

const root = fileURLToPath(new URL('../dist/', import.meta.url));
const modes = ['admin', 'volunteer', 'user', 'legacy', 'unavailable', 'noaccess'];
const failures = ['none', 'unknown-once', 'conflict', 'bad-receipt', 'forbidden', 'unauthenticated', 'unavailable', 'hang',
  'lookup-failure-once', 'policy-conflict-once'];
let mode = 'volunteer', failure = 'none', readiness = 'ready', expiryMs = 300_000, delayMs = 0;
let identityRevision = 1, sessionRevision = 1;
let conflictIssued = false, unknownIssued = false, lookupFailurePending = false;
let lookupFailureTriggered = false, policyConflictTriggered = false;
let queueReadsCompleted = 0;
const apiRequests = [], protocolRequests = [], challenges = new Map(), csrfTokens = new Map(), receipts = new Map();
const batchReceipts = new Map(), controlReceipts = new Map();
const capabilityGrants = (role) => ROLE_CAPABILITY_CEILINGS[role].map((capability) => ({ capability,
  performanceIds: role === 'volunteer' ? ['fixture-show'] : null }));
const identity = (role = mode) => ({ user: { id: identityRevision === 1 ? 'fixture-operator' : 'fixture-operator-next', displayName: 'Isolated test operator' },
  sessionPublicId: `fixture-session-${identityRevision}-${sessionRevision}`, role,
  iamRevision: identityRevision, authzRevision: identityRevision,
  capabilities: [...(ROLE_CAPABILITY_CEILINGS[role] ?? [])], grants: role in ROLE_CAPABILITY_CEILINGS ? capabilityGrants(role) : [], stepUpExpiresAt: null });
const baseItem = { id: 'fixture-post', kind: 'post', authorId: 'fixture-author', performanceId: 'fixture-show', body: 'Isolated pre-moderation fixture',
  revision: 3, stateRevision: 6, status: 'pending_review', reviewState: 'pending_review', publicRevision: null, publicationBasis: null,
  publishedAt: null, submittedAt: '2026-10-13T00:00:00.000Z',
  submittedPolicy: { mode: 'pre_moderation', source: 'global', performancePolicyRevision: 1, globalModerationRevision: 1 } };
function initialItems() {
  const post = { ...baseItem, id: 'fixture-post-public', status: 'published', publicRevision: 3, publicationBasis: 'post_moderation_policy',
    body: 'Isolated post-moderation fixture', publishedAt: baseItem.submittedAt, submittedPolicy: { ...baseItem.submittedPolicy, mode: 'post_moderation' } };
  return [structuredClone(baseItem), post, { ...post, id: 'fixture-post-approved', reviewState: 'approved', body: 'Isolated approved publication for Admin hide' },
    { ...structuredClone(baseItem), id: 'fixture-post-self', authorId: 'fixture-operator', body: 'Isolated self-review restriction' },
    { ...structuredClone(baseItem), id: 'fixture-post-outside', performanceId: 'fixture-other-show', body: 'Outside volunteer scope' }];
}
let items = initialItems();
function initialPolicy() {
  return { performanceId: 'fixture-show', eligibility: 'held_confirmed', newPostsMode: 'open', commentsMode: 'frozen',
    allowedAttachmentKinds: ['image'], textPostsEnabled: true, revision: 1, publicNote: 'Isolated fixture policy',
    moderationMode: 'pre_moderation', moderationModeSource: 'global', globalModerationRevision: 1 };
}
let policy = initialPolicy();
export const FIXTURE_REPLACEMENT_CURRENT_COVER = Object.freeze({
  schemaVersion: 1,
  template: 'moon-orbit',
  templateVersion: 1,
  fontVersion: 1,
  palette: 'night-ink',
  title: 'Replacement current cover',
  subtitle: '',
  align: 'start',
  aspect: '4:5',
  seed: 'replacement-current-cover',
});
export const FIXTURE_REPLACEMENT_PUBLIC_COVER = Object.freeze({
  schemaVersion: 1,
  template: 'tour-ticket',
  templateVersion: 1,
  fontVersion: 1,
  palette: 'chili-rust',
  title: 'Replacement public cover',
  subtitle: 'Published original artwork',
  align: 'center',
  aspect: '1:1',
  seed: 'replacement-public-cover',
});
const unsubmittedPublicCover = {
  schemaVersion: 1,
  template: 'moon-note',
  templateVersion: 1,
  fontVersion: 1,
  palette: 'cream-moss',
  title: 'Unsubmitted public cover',
  subtitle: 'Published before the private draft',
  align: 'start',
  aspect: '4:5',
  seed: 'unsubmitted-public-cover',
};
function replacementItems() {
  const submittedPolicy = { mode: 'pre_moderation', source: 'global', performancePolicyRevision: 1, globalModerationRevision: 1 };
  return new Map([
    ['fixture-replacement', {
      contractVersion: COMMUNITY_CONTRACT_VERSION,
      schemaVersion: POST_EDIT_SCHEMA_VERSION,
      kind: 'post',
      postId: 'fixture-replacement',
      performanceId: 'fixture-show',
      authorId: 'fixture-author',
      status: 'published',
      stateRevision: 7,
      publicationRule: 'reviewed_replacement',
      firstPublishedAt: '2026-10-14T00:00:00.000Z',
      createdAt: '2026-10-13T00:00:00.000Z',
      updatedAt: '2026-10-17T00:00:00.000Z',
      current: {
        revision: 2,
        body: 'Isolated replacement pending human review',
        cover: structuredClone(FIXTURE_REPLACEMENT_CURRENT_COVER),
        attachmentIds: [],
        reviewState: 'pending_review',
        submittedAt: '2026-10-16T00:00:00.000Z',
        reviewedAt: null,
        authorFeedback: null,
        submittedPolicy,
      },
      public: {
        revision: 1,
        body: 'Isolated original public revision',
        cover: structuredClone(FIXTURE_REPLACEMENT_PUBLIC_COVER),
        attachmentIds: [],
        publicationRule: null,
        publicationBasis: 'human_approved',
        submittedPolicy,
      },
    }],
    ['fixture-unsubmitted', {
      contractVersion: COMMUNITY_CONTRACT_VERSION,
      schemaVersion: POST_EDIT_SCHEMA_VERSION,
      kind: 'post',
      postId: 'fixture-unsubmitted',
      performanceId: 'fixture-show',
      authorId: 'fixture-author',
      status: 'published',
      stateRevision: 8,
      publicationRule: 'reviewed_replacement',
      firstPublishedAt: '2026-10-12T00:00:00.000Z',
      createdAt: '2026-10-11T00:00:00.000Z',
      updatedAt: '2026-10-18T00:00:00.000Z',
      current: { revision: 3, reviewState: 'not_submitted' },
      public: {
        revision: 1,
        body: 'Isolated unsubmitted draft public revision',
        cover: structuredClone(unsubmittedPublicCover),
        attachmentIds: [],
        publicationRule: null,
        publicationBasis: 'human_approved',
        submittedPolicy,
      },
    }],
  ]);
}
let replacements = replacementItems();
const fixtureReadAt = Object.freeze({ iam: '2099-01-01T00:00:00.000Z',
  authorization: '2099-01-01T00:00:00.000Z' });
const fixtureUserGrants = Object.freeze([
  Object.freeze({ capability: 'content:review', performanceIds: null }),
]);
function initialControlUser() {
  return {
    id: 'fixture-user',
    displayName: 'Isolated control user',
    role: 'admin',
    status: 'active',
    iamRevision: 1,
    createdAt: '2026-10-01T00:00:00.000Z',
    updatedAt: '2026-10-02T00:00:00.000Z',
    control: {
      userControlRevision: 0,
      effectiveAccess: 'active',
      syncState: 'none',
      operationId: null,
      requestedRole: null,
    },
  };
}
let controlUser = initialControlUser();
function controlUserItem() {
  return {
    id: controlUser.id,
    displayName: controlUser.displayName,
    role: controlUser.role,
    status: controlUser.status,
    iamRevision: controlUser.iamRevision,
    createdAt: controlUser.createdAt,
    updatedAt: controlUser.updatedAt,
    control: structuredClone(controlUser.control),
  };
}
function controlUserDetail() {
  return {
    ...controlUserItem(),
    contractVersion: COMMUNITY_CONTRACT_VERSION,
    readAt: structuredClone(fixtureReadAt),
    authzRevision: 1,
    grants: structuredClone(fixtureUserGrants),
    effectiveCapabilities: controlUser.status === 'active'
      && controlUser.control.effectiveAccess === 'active' ? ['content:review'] : [],
  };
}
function passportUser() {
  return {
    id: controlUser.id,
    username: 'fixture-user',
    displayName: controlUser.displayName,
    email: 'fixture-user@example.test',
    role: controlUser.role,
    status: controlUser.status,
    effectiveAccess: controlUser.control.effectiveAccess,
    syncState: controlUser.control.syncState,
    emailVerified: true,
    passkeyCount: 0,
    passkeySingleFactor: false,
    totpEnabled: false,
    linkedProviders: [],
    createdAt: controlUser.createdAt,
    updatedAt: controlUser.updatedAt,
  };
}
function passportUserDetail() {
  return {
    ...passportUser(),
    iamRevision: controlUser.iamRevision,
    userControlRevision: controlUser.control.userControlRevision,
    authzRevision: 1,
    grants: structuredClone(fixtureUserGrants),
    effectiveCapabilities: controlUser.status === 'active'
      && controlUser.control.effectiveAccess === 'active' ? ['content:review'] : [],
  };
}
function postEditRequest(request) {
  return request.headers[POST_EDIT_HEADER.toLowerCase()] === POST_EDIT_SCHEMA_VERSION;
}
function mixedModerationPage(url) {
  const kind = url.searchParams.get('kind'), status = url.searchParams.get('status'), reviewState = url.searchParams.get('reviewState');
  const mixed = [
    ...items.map(post => ({
      kind: 'initial',
      post,
      id: post.id,
      status: post.status,
      reviewState: post.reviewState,
      sortKey: post.submittedAt,
    })),
    ...[...replacements.values()].map(post => ({
      kind: 'revision',
      post,
      id: post.postId,
      status: post.status,
      reviewState: post.current.reviewState,
      sortKey: post.current.reviewState === 'not_submitted' ? post.firstPublishedAt : post.current.submittedAt,
    })),
  ].filter(value => (mode !== 'volunteer' || value.post.performanceId === 'fixture-show')
    && (kind === null || value.post.kind === kind)
    && (status === null || value.status === status)
    && (reviewState === null || value.reviewState === reviewState));
  const order = url.searchParams.get('order') === 'desc' ? -1 : 1;
  const sort = url.searchParams.get('sort') ?? 'submittedAt';
  mixed.sort((left, right) => {
    const leftKey = sort === 'id' ? left.id : left.sortKey;
    const rightKey = sort === 'id' ? right.id : right.sortKey;
    return order * (String(leftKey).localeCompare(String(rightKey)) || left.id.localeCompare(right.id));
  });
  const page = Number(url.searchParams.get('page') ?? 1), pageSize = Number(url.searchParams.get('pageSize') ?? 20);
  return {
    contractVersion: COMMUNITY_CONTRACT_VERSION,
    schemaVersion: POST_EDIT_SCHEMA_VERSION,
    data: mixed.slice((page - 1) * pageSize, page * pageSize)
      .map(({ kind, post }) => ({ kind, post: structuredClone(post) })),
    total: mixed.length,
  };
}
function postEditReceiptFor(item, action, command, operationId, appliedAt = new Date().toISOString()) {
  const post = structuredClone(item);
  post.stateRevision += 1;
  post.updatedAt = appliedAt;
  if (action === 'approve') {
    post.current = {
      ...post.current,
      reviewState: 'approved',
      reviewedAt: appliedAt,
      authorFeedback: null,
    };
    post.public = {
      revision: post.current.revision,
      body: post.current.body,
      cover: post.current.cover,
      attachmentIds: post.current.attachmentIds,
      publicationRule: 'reviewed_replacement',
      publicationBasis: 'human_approved',
      submittedPolicy: post.current.submittedPolicy,
    };
  } else if (action === 'reject') {
    post.current = {
      ...post.current,
      reviewState: 'rejected',
      reviewedAt: appliedAt,
      authorFeedback: command.authorFeedback,
    };
  } else if (action === 'hide') {
    post.status = 'hidden';
    post.public = null;
  }
  return {
    contractVersion: COMMUNITY_CONTRACT_VERSION,
    schemaVersion: POST_EDIT_SCHEMA_VERSION,
    operationId,
    action: `posts:${action}`,
    outcome: 'applied',
    appliedAt,
    replayed: false,
    flagId: action === 'flag' ? `fixture-flag-${operationId}` : null,
    policyCas: action === 'approve' ? {
      performancePolicyRevision: command.expectedPolicyRevision,
      globalModerationRevision: command.expectedGlobalModerationRevision,
    } : null,
    post,
  };
}
function applyLegacyAction(post, action, command, appliedAt) {
  if (action === 'approve') Object.assign(post, { status: 'published', reviewState: 'approved',
    publicRevision: post.revision, publicationBasis: post.publicationBasis ?? 'human_approved',
    publishedAt: post.publishedAt ?? appliedAt });
  if (action === 'reject') Object.assign(post, { status: 'rejected', reviewState: 'rejected',
    publicRevision: null, publicationBasis: null });
  if (action === 'hide') Object.assign(post, { status: 'hidden', publicRevision: null, publicationBasis: null });
  post.stateRevision += 1;
}
function legacyReceiptFor(item, action, command, operationId, appliedAt = new Date().toISOString()) {
  const post = structuredClone(item);
  applyLegacyAction(post, action, command, appliedAt);
  return {
    contractVersion: COMMUNITY_CONTRACT_VERSION,
    operationId,
    outcome: 'applied',
    appliedAt,
    replayed: false,
    action: `posts:${action}`,
    postId: post.id,
    contentRevision: post.revision,
    stateRevision: post.stateRevision,
    status: post.status,
    ...(action === 'flag'
      ? { flagId: `fixture-flag-${operationId}` }
      : {
        reviewState: post.reviewState,
        publicRevision: post.publicRevision,
        publicationBasis: post.publicationBasis,
        publishedAt: post.publishedAt,
        submittedPolicy: post.submittedPolicy,
      }),
  };
}
let batchSequence = 0;
function batchReceiptFor(command) {
  batchSequence += 1;
  const appliedAt = new Date().toISOString();
  const operationId = `fixture-batch-op-${batchSequence}`;
  const results = command.items.map((item, index) => {
    const post = items.find((candidate) => candidate.id === item.postId);
    if (!post) throw new Error('batch fixture target missing');
    const result = {
      itemId: item.itemId,
      postId: item.postId,
      outcome: 'applied',
      receipt: legacyReceiptFor(post, item.action.replace('posts:', ''), item.input,
        `fixture-batch-item-${batchSequence}-${index + 1}`, appliedAt),
    };
    applyLegacyAction(post, item.action.replace('posts:', ''), item.input, appliedAt);
    return result;
  });
  return {
    receipt: {
      contractVersion: COMMUNITY_CONTRACT_VERSION,
      operationId,
      batchId: command.batchId,
      commandDigest: command.commandDigest,
      results,
    },
    updatedAt: appliedAt,
  };
}
let controlSequence = 0;
function controlReceiptFor(action, command) {
  controlSequence += 1;
  const operationId = `fixture-control-op-${controlSequence}`;
  const appliedAt = new Date().toISOString();
  controlUser.control = {
    userControlRevision: command.expectedUserControlRevision + 1,
    effectiveAccess: action === 'users:ban' ? 'denied' : 'active',
    syncState: 'completed',
    operationId,
    requestedRole: null,
  };
  controlUser.status = action === 'users:ban' ? 'suspended' : 'active';
  controlUser.updatedAt = appliedAt;
  return {
    contractVersion: COMMUNITY_CONTRACT_VERSION,
    operationId,
    outcome: 'applied',
    appliedAt,
    replayed: false,
    action,
    userId: controlUser.id,
    userControlRevision: controlUser.control.userControlRevision,
    authzRevision: 2,
    effectiveAccess: controlUser.control.effectiveAccess,
    iamSync: 'pending',
  };
}
function json(response, value, status = 200) {
  if (response.destroyed) return;
  response.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'X-LWCC-Contract-Version': COMMUNITY_CONTRACT_VERSION }); response.end(JSON.stringify(value));
}
function error(response, status, code) { return json(response, { error: { code, message: 'Isolated fixture response', requestId: 'fixture-response' } }, status); }
async function body(request) {
  let value = '';
  for await (const chunk of request) { value += chunk; if (value.length > 20_000) throw new Error('body limit'); }
  return JSON.parse(value);
}
function sameContext(request) {
  const actor = identity();
  return request.headers['x-expected-userid'] === actor.user.id && request.headers['x-expected-session-id'] === actor.sessionPublicId
    && request.headers['x-expected-iam-revision'] === String(actor.iamRevision) && request.headers['x-expected-authz-revision'] === String(actor.authzRevision);
}
function contextKey() {
  const actor = identity();
  return [actor.user.id, actor.sessionPublicId, actor.role, actor.iamRevision, actor.authzRevision].join('|');
}
function allowed(action, item) {
  if (!['admin', 'volunteer'].includes(mode) || !item || mode === 'volunteer' && item.performanceId !== 'fixture-show') return false;
  if (action === 'hide') return mode === 'admin' && item.status === 'published';
  const reviewState = item.current && typeof item.current === 'object'
    ? item.current.reviewState
    : item.reviewState;
  return reviewState === 'pending_review' && ['published', 'pending_review'].includes(item.status)
    && (action === 'flag' || item.authorId !== identity().user.id);
}
function allowedControl(intent) {
  if (!intent || !E6_ACTIONS.includes(intent.action) || mode !== 'admin') return false;
  if (intent.action === 'users:ban' || intent.action === 'users:unban') {
    return intent.resource.kind === 'user' && intent.resource.id === controlUser.id;
  }
  return false;
}
function allowedBatch(intent) {
  if (!intent || intent.action !== 'moderation:batch' || !Array.isArray(intent.command?.items)) return false;
  return intent.command.items.every((item) => {
    const post = items.find((candidate) => candidate.id === item.postId);
    return post && allowed(item.action.replace('posts:', ''), post);
  });
}
const commandParsers = { approve: parseApprovePostCommand, reject: parseRejectPostCommand, flag: parseFlagPostCommand, hide: parseHidePostCommand };
const types = { '.js': 'text/javascript', '.css': 'text/css', '.html': 'text/html', '.woff': 'font/woff', '.woff2': 'font/woff2' };
export const server = createServer(async (request, response) => {
  const url = new URL(request.url, 'http://127.0.0.1');
  if (url.pathname === '/__fixture/status') return json(response, {
    mode,
    failure,
    readiness,
    expiryMs,
    delayMs,
    identityRevision,
    sessionRevision,
    queueReadsCompleted,
    policyRevision: policy.revision,
    globalModerationRevision: policy.globalModerationRevision,
    failureTriggered: {
      unknownOnce: unknownIssued,
      conflict: conflictIssued,
      lookupFailureOnce: lookupFailureTriggered,
      policyConflictOnce: policyConflictTriggered,
    },
    lookupFailureTriggered,
    policyConflictTriggered,
    apiRequests: [...apiRequests],
    protocolRequests: [...protocolRequests],
    batchOperationCount: batchReceipts.size,
    controlOperationCount: controlReceipts.size,
  });
  if (url.pathname === '/__fixture/control') {
    if (request.method !== 'GET') return error(response, 405, 'validation_failed');
    const next = url.searchParams.get('mode'), nextFailure = url.searchParams.get('failure'), nextReadiness = url.searchParams.get('readiness');
    if (next && !modes.includes(next) || nextFailure && !failures.includes(nextFailure)
      || nextReadiness && !['ready', 'password_credentials_unavailable', 'service_not_ready'].includes(nextReadiness)) return error(response, 400, 'validation_failed');
    if (next) mode = next;
    if (nextFailure) {
      failure = nextFailure;
      conflictIssued = false;
      unknownIssued = false;
      lookupFailurePending = false;
      lookupFailureTriggered = false;
      policyConflictTriggered = false;
    }
    if (nextReadiness) readiness = nextReadiness;
    if (url.searchParams.has('expiryMs')) expiryMs = Math.min(300_000, Math.max(100, Number(url.searchParams.get('expiryMs')) || 100));
    if (url.searchParams.has('delayMs')) delayMs = Math.min(30_000, Math.max(0, Number(url.searchParams.get('delayMs')) || 0));
    if (url.searchParams.get('switchIdentity') === '1') identityRevision++;
    if (url.searchParams.get('rotateSession') === '1') sessionRevision++;
    if (url.searchParams.get('reset') === '1') {
      apiRequests.length = 0;
      protocolRequests.length = 0;
      challenges.clear();
      csrfTokens.clear();
      receipts.clear();
      batchReceipts.clear();
      controlReceipts.clear();
      items = initialItems();
      replacements = replacementItems();
      policy = initialPolicy();
      controlUser = initialControlUser();
      identityRevision = 1;
      sessionRevision = 1;
      queueReadsCompleted = 0;
      batchSequence = 0;
      controlSequence = 0;
      conflictIssued = false;
      unknownIssued = false;
      lookupFailurePending = false;
      lookupFailureTriggered = false;
      policyConflictTriggered = false;
    }
    return json(response, { mode, failure, readiness, expiryMs, delayMs, identityRevision, sessionRevision });
  }
  const switchMode = /^\/__fixture\/(admin|volunteer|user|legacy|unavailable|noaccess)$/.exec(url.pathname);
  if (switchMode) {
    mode = switchMode[1];
    const hash = url.searchParams.get('hash');
    const target = hash && /^#(moderation|performance-policies|moderation-policies|users|audit)$/.test(hash) ? hash : '#moderation';
    response.writeHead(302, { Location: '/admin/' + target }); response.end(); return;
  }
  // Logs contain method/path only. No headers, request input, password or proof snapshots.
  if (url.pathname.startsWith('/api/')) {
    apiRequests.push({ method: request.method, path: url.pathname });
    protocolRequests.push({
      method: request.method,
      path: url.pathname,
      search: url.search,
      postEdit: postEditRequest(request),
    });
  }
  if (url.pathname === '/api/admin/me' && request.method === 'GET') {
    const captured = identity();
    if (delayMs) await new Promise((done) => setTimeout(done, delayMs));
    if (mode === 'unavailable') return error(response, 503, 'service_unavailable');
    if (mode === 'user') return error(response, 403, 'forbidden');
    if (mode === 'legacy') { const { role, iamRevision, grants, ...legacy } = identity('admin'); void role; void iamRevision; void grants; return json(response, legacy); }
    if (mode === 'noaccess') return json(response, { ...identity('admin'), capabilities: ['content:hide'], grants: [{ capability: 'content:hide', performanceIds: null }] });
    return json(response, captured);
  }
  if (url.pathname.startsWith('/api/')) {
    if (!sameContext(request)) return error(response, 401, 'identity_changed');
    if (!['admin', 'volunteer'].includes(mode)) return error(response, 403, 'forbidden');
    if (request.headers['x-lwcc-contract-version'] !== COMMUNITY_CONTRACT_VERSION) return error(response, 400, 'validation_failed');
    if (url.pathname === '/api/admin/csrf' && request.method === 'GET') {
      const csrfToken = randomBytes(32).toString('base64url'); csrfTokens.set(csrfToken, contextKey());
      const { user, sessionPublicId, role, iamRevision, authzRevision } = identity();
      return json(response, { contractVersion: COMMUNITY_CONTRACT_VERSION, identity: { user, sessionPublicId, role, iamRevision }, authzRevision, expiresAt: Date.now() + 300_000, csrfToken });
    }
    if (url.pathname === '/api/admin/step-up/readiness' && request.method === 'GET') return json(response, { contractVersion: COMMUNITY_CONTRACT_VERSION, method: 'password', available: readiness === 'ready', reason: readiness === 'ready' ? null : readiness });
    if (url.pathname === '/api/admin/moderation' && request.method === 'GET') {
      if (delayMs) await new Promise((done) => setTimeout(done, delayMs));
      queueReadsCompleted += 1;
      if (postEditRequest(request)) return json(response, mixedModerationPage(url));
      const filtered = items.filter((value) => (mode !== 'volunteer' || value.performanceId === 'fixture-show')
        && ['kind', 'status', 'reviewState'].every((field) => !url.searchParams.has(field) || value[field] === url.searchParams.get(field)));
      const order = url.searchParams.get('order') === 'desc' ? -1 : 1, sort = url.searchParams.get('sort') ?? 'submittedAt';
      filtered.sort((a, b) => order * (String(a[sort]).localeCompare(String(b[sort])) || a.id.localeCompare(b.id)));
      const page = Number(url.searchParams.get('page') ?? 1), pageSize = Number(url.searchParams.get('pageSize') ?? 20);
      return json(response, { data: filtered.slice((page - 1) * pageSize, page * pageSize), total: filtered.length });
    }
    if (url.pathname === '/api/admin/users' && request.method === 'GET') {
      const q = url.searchParams.get('q'), role = url.searchParams.get('role'), status = url.searchParams.get('status');
      const visible = controlUserItem();
      const matches = (!q || visible.id.includes(q) || visible.displayName.includes(q))
        && (!role || visible.role === role) && (!status || visible.status === status);
      return json(response, {
        contractVersion: COMMUNITY_CONTRACT_VERSION,
        readAt: structuredClone(fixtureReadAt),
        data: matches ? [visible] : [],
        total: matches ? 1 : 0,
      });
    }
    if (url.pathname === '/api/admin/passport/users' && request.method === 'GET') {
      const q = url.searchParams.get('q'), role = url.searchParams.get('role'), status = url.searchParams.get('status');
      const page = Number(url.searchParams.get('page') ?? 1), pageSize = Number(url.searchParams.get('pageSize') ?? 20);
      const visible = passportUser();
      const all = (!q || visible.id.includes(q) || visible.displayName.includes(q)
        || visible.username.includes(q) || visible.email.includes(q))
        && (!role || visible.role === role) && (!status || visible.status === status) ? [visible] : [];
      const start = (page - 1) * pageSize;
      return json(response, { data: all.slice(start, start + pageSize), total: all.length });
    }
    const controlUserPath = /^\/api\/admin\/users\/([A-Za-z0-9_:-]+)$/.exec(url.pathname);
    if (controlUserPath && request.method === 'GET') {
      if (controlUserPath[1] !== controlUser.id) return error(response, 404, 'not_found');
      return json(response, controlUserDetail());
    }
    const passportUserPath = /^\/api\/admin\/passport\/users\/([A-Za-z0-9_:-]+)$/.exec(url.pathname);
    if (passportUserPath && request.method === 'GET') {
      if (passportUserPath[1] !== controlUser.id) return error(response, 404, 'not_found');
      return json(response, passportUserDetail());
    }
    const detailPath = /^\/api\/admin\/posts\/([A-Za-z0-9_:-]+)\/moderation$/.exec(url.pathname);
    if (detailPath && request.method === 'GET') {
      if (!postEditRequest(request)) return error(response, 400, 'contract_mismatch');
      const item = replacements.get(detailPath[1]);
      if (!item || mode === 'volunteer' && item.performanceId !== 'fixture-show') return error(response, 404, 'not_found');
      return json(response, structuredClone(item));
    }
    if (url.pathname.startsWith('/api/admin/moderation/operations/') && request.method === 'GET') {
      const [, locator] = /^\/api\/admin\/moderation\/operations\/([^/]+)$/.exec(url.pathname) ?? [];
      const action = url.searchParams.get('action'), targetId = url.searchParams.get('targetId');
      if (!locator || !action || !targetId) return error(response, 400, 'validation_failed');
      if (failure === 'lookup-failure-once' && lookupFailurePending) {
        lookupFailurePending = false;
        lookupFailureTriggered = true;
        return error(response, 503, 'service_unavailable');
      }
      const suppliedKey = request.headers['idempotency-key'];
      if (locator === 'by-key' && typeof suppliedKey !== 'string') return error(response, 400, 'validation_failed');
      const batchEntry = locator === 'by-key'
        ? batchReceipts.get(suppliedKey)
        : [...batchReceipts.values()].find(candidate => candidate.receipt.operationId === locator);
      if (batchEntry) {
        if (action !== 'moderation:batch' || targetId !== batchEntry.receipt.batchId) return error(response, 404, 'not_found');
        return json(response, {
          contractVersion: COMMUNITY_CONTRACT_VERSION,
          operationId: batchEntry.receipt.operationId,
          action: 'moderation:batch',
          batchId: batchEntry.receipt.batchId,
          commandDigest: batchEntry.receipt.commandDigest,
          state: 'completed',
          receipt: structuredClone(batchEntry.receipt),
          updatedAt: batchEntry.updatedAt,
        });
      }
      let entry;
      if (locator === 'by-key') {
        entry = receipts.get(contextKey() + '|' + suppliedKey);
      } else {
        entry = [...receipts.values()].find(candidate => candidate.kind === 'post-edit'
          && candidate.receipt.operationId === locator);
      }
      if (!entry || entry.kind !== 'post-edit' || entry.receipt.action !== action
        || entry.receipt.post.postId !== targetId) return error(response, 404, 'not_found');
      return json(response, {
        contractVersion: COMMUNITY_CONTRACT_VERSION,
        schemaVersion: POST_EDIT_SCHEMA_VERSION,
        operationId: entry.receipt.operationId,
        action: entry.receipt.action,
        state: 'applied',
        receipt: structuredClone(entry.receipt),
        updatedAt: entry.receipt.appliedAt,
      });
    }
    if (url.pathname.startsWith('/api/admin/operations/') && request.method === 'GET') {
      const [, locator] = /^\/api\/admin\/operations\/([^/]+)$/.exec(url.pathname) ?? [];
      const action = url.searchParams.get('action'), targetId = url.searchParams.get('targetId');
      if (!locator || !action) return error(response, 400, 'validation_failed');
      const suppliedKey = request.headers['idempotency-key'];
      if (locator === 'by-key' && typeof suppliedKey !== 'string') return error(response, 400, 'validation_failed');
      const entry = locator === 'by-key'
        ? controlReceipts.get(suppliedKey)
        : [...controlReceipts.values()].find(candidate => candidate.receipt.operationId === locator);
      if (!entry || entry.receipt.action !== action
        || ('userId' in entry.receipt ? entry.receipt.userId : null) !== (targetId ?? null)) {
        return error(response, 404, 'not_found');
      }
      return json(response, {
        operationId: entry.receipt.operationId,
        action: entry.receipt.action,
        state: 'completed',
        receipt: structuredClone(entry.receipt),
        updatedAt: entry.updatedAt,
      });
    }
    const policyPath = /^\/api\/(?:community|admin\/moderation)\/performances\/(fixture-show|fixture-other-show)\/policy$/.exec(url.pathname);
    if (policyPath && request.method === 'GET') return mode === 'volunteer' && policyPath[1] !== 'fixture-show' ? error(response, 403, 'forbidden') : json(response, { ...policy, performanceId: policyPath[1] });
    if (request.method !== 'POST') return error(response, 503, 'service_unavailable');
    const token = request.headers['x-csrf-token'];
    if (typeof token !== 'string' || csrfTokens.get(token) !== contextKey()) return error(response, 403, 'csrf_failed');
    csrfTokens.delete(token);
    const suppliedKey = request.headers['idempotency-key'];
    if (typeof suppliedKey !== 'string' || suppliedKey.length < 8) return error(response, 400, 'validation_failed');
    const key = contextKey() + '|' + suppliedKey;
    let input;
    try { input = await body(request); } catch { return error(response, 400, 'validation_failed'); }
    if (url.pathname === '/api/admin/step-up/challenges') {
      const intent = parseStepUpChallengeInput(input);
      const legacyItem = intent && intent.resource.kind === 'post'
        ? items.find((value) => value.id === intent.resource.id) : undefined;
      const replacement = intent && intent.resource.kind === 'post'
        ? replacements.get(intent.resource.id) : undefined;
      const item = legacyItem ?? replacement;
      const authorized = intent?.action === 'moderation:batch' ? allowedBatch(intent)
        : intent && E6_ACTIONS.includes(intent.action) ? allowedControl(intent)
          : intent && allowed(intent.action.replace('posts:', ''), item);
      if (!intent || !authorized) return error(response, 403, 'forbidden');
      if (failure === 'unavailable'
        && (intent.action === 'moderation:batch' || E6_ACTIONS.includes(intent.action))) {
        return error(response, 503, 'service_unavailable');
      }
      const commandDigest = createHash('sha256').update(canonicalStepUpCommand(intent)).digest('hex'), existing = challenges.get(key);
      if (existing && existing.commandDigest !== commandDigest) return error(response, 409, 'conflict');
      if (existing) return json(response, existing);
      const challenge = { contractVersion: COMMUNITY_CONTRACT_VERSION, reference: randomBytes(32).toString('base64url'), action: intent.action, resource: intent.resource,
        commandDigest, status: 'issued', verifiedAt: null, expiresAt: Date.now() + expiryMs };
      challenges.set(key, challenge); return json(response, challenge);
    }
    if (url.pathname === '/api/admin/step-up/verify-password') {
      const verification = parseStepUpVerifyPasswordInput(input), challenge = challenges.get(key);
      if (!verification || !challenge || challenge.reference !== verification.reference || challenge.expiresAt <= Date.now()) return error(response, 403, 'step_up_required');
      // Valid-length synthetic input works, and is never retained or exposed.
      challenge.status = 'verified'; challenge.verifiedAt = Date.now();
      if (delayMs) await new Promise((done) => setTimeout(done, delayMs));
      if (!sameContext(request)) return error(response, 401, 'identity_changed');
      return json(response, challenge);
    }
    if (url.pathname === '/api/admin/moderation/batch') {
      const command = parseBatchModerationCommand(input);
      if (!command) return error(response, 400, 'validation_failed');
      const existing = batchReceipts.get(suppliedKey);
      if (existing) return existing.receipt.commandDigest === command.commandDigest
        ? json(response, existing.receipt) : error(response, 409, 'conflict');
      if (!allowedBatch({ action: 'moderation:batch', command })) return error(response, 403, 'forbidden');
      const challenge = challenges.get(key), digest = createHash('sha256').update(canonicalStepUpCommand({
        contractVersion: COMMUNITY_CONTRACT_VERSION,
        action: 'moderation:batch',
        resource: { kind: 'batch', id: command.batchId },
        command,
      })).digest('hex');
      if (!challenge || challenge.commandDigest !== digest || challenge.status !== 'verified'
        || challenge.expiresAt <= Date.now()
        || request.headers['x-lwcc-step-up-reference'] !== challenge.reference) {
        return error(response, 403, 'step_up_required');
      }
      if (failure === 'unauthenticated') return error(response, 401, 'unauthenticated');
      if (failure === 'forbidden') return error(response, 403, 'forbidden');
      if (failure === 'unavailable') return error(response, 503, 'service_unavailable');
      if (failure === 'hang') return;
      const completed = batchReceiptFor(command);
      batchReceipts.set(suppliedKey, { receipt: completed.receipt, updatedAt: completed.updatedAt });
      if (failure === 'unknown-once' && !unknownIssued) {
        unknownIssued = true;
        return error(response, 503, 'service_unavailable');
      }
      return json(response, completed.receipt);
    }
    const controlPath = /^\/api\/admin\/users\/([A-Za-z0-9_:-]+)\/(ban|unban)$/.exec(url.pathname);
    if (controlPath) {
      const [, userId, actionName] = controlPath;
      if (userId !== controlUser.id) return error(response, 404, 'not_found');
      const action = `users:${actionName}`;
      const command = actionName === 'ban' ? parseBanUserCommand(input) : parseUnbanUserCommand(input);
      if (!command) return error(response, 400, 'validation_failed');
      const existing = controlReceipts.get(suppliedKey);
      if (existing) return existing.receipt.action === action ? json(response, existing.receipt)
        : error(response, 409, 'conflict');
      if (command.expectedUserControlRevision !== controlUser.control.userControlRevision
        || actionName === 'ban' && controlUser.status !== 'active'
        || actionName === 'unban' && controlUser.status !== 'suspended') {
        return error(response, 409, 'conflict');
      }
      const challenge = challenges.get(key), digest = createHash('sha256').update(canonicalStepUpCommand({
        contractVersion: COMMUNITY_CONTRACT_VERSION,
        action,
        resource: { kind: 'user', id: userId },
        command,
      })).digest('hex');
      if (!challenge || challenge.commandDigest !== digest || challenge.status !== 'verified'
        || challenge.expiresAt <= Date.now()
        || request.headers['x-lwcc-step-up-reference'] !== challenge.reference) {
        return error(response, 403, 'step_up_required');
      }
      if (failure === 'unauthenticated') return error(response, 401, 'unauthenticated');
      if (failure === 'forbidden') return error(response, 403, 'forbidden');
      if (failure === 'unavailable') return error(response, 503, 'service_unavailable');
      if (failure === 'hang') return;
      const receipt = controlReceiptFor(action, command);
      controlReceipts.set(suppliedKey, { receipt, updatedAt: receipt.appliedAt });
      if (failure === 'unknown-once' && !unknownIssued) {
        unknownIssued = true;
        return error(response, 503, 'service_unavailable');
      }
      return json(response, receipt);
    }
    const finalPath = /^\/api\/admin\/posts\/([A-Za-z0-9_:-]+)\/(approve|reject|flag|hide)$/.exec(url.pathname);
    if (finalPath) {
      const [, postId, action] = finalPath, command = commandParsers[action](input);
      if (!command) return error(response, 400, 'validation_failed');
      const postEdit = postEditRequest(request);
      const signature = JSON.stringify({ kind: postEdit ? 'post-edit' : 'legacy', postId, action, command });
      const existing = receipts.get(key);
      if (existing) return existing.signature === signature ? json(response, { ...existing.receipt, replayed: true }) : error(response, 409, 'conflict');
      const item = postEdit ? replacements.get(postId) : items.find((value) => value.id === postId);
      if (!allowed(action, item)) return error(response, 403, 'forbidden');
      const challenge = challenges.get(key), digest = createHash('sha256').update(canonicalStepUpCommand({ contractVersion: COMMUNITY_CONTRACT_VERSION,
        action: `posts:${action}`, resource: { kind: 'post', id: postId }, command })).digest('hex');
      if (!challenge || challenge.commandDigest !== digest || challenge.status !== 'verified' || challenge.expiresAt <= Date.now()
        || request.headers['x-lwcc-step-up-reference'] !== challenge.reference) return error(response, 403, 'step_up_required');
      if (failure === 'unauthenticated') return error(response, 401, 'unauthenticated');
      if (failure === 'forbidden') return error(response, 403, 'forbidden');
      if (failure === 'unavailable') return error(response, 503, 'service_unavailable');
      if (failure === 'hang') return;
      if (failure === 'policy-conflict-once' && !policyConflictTriggered) {
        policyConflictTriggered = true;
        policy.revision++;
        policy.globalModerationRevision++;
        return error(response, 409, 'conflict');
      }
      if (failure === 'conflict' && !conflictIssued) { conflictIssued = true; item.stateRevision++; return error(response, 409, 'conflict'); }
      const currentRevision = postEdit ? item.current.revision : item.revision;
      if (currentRevision !== command.targetContentRevision || item.stateRevision !== command.expectedStateRevision
        || action === 'approve' && (command.expectedPolicyRevision !== policy.revision || command.expectedGlobalModerationRevision !== policy.globalModerationRevision)) return error(response, 409, 'conflict');
      let receipt;
      if (postEdit) {
        receipt = postEditReceiptFor(item, action, command, `fixture-op-${receipts.size + 1}`);
        replacements.set(postId, receipt.post);
      } else {
        const operationId = `fixture-op-${receipts.size + 1}`;
        receipt = legacyReceiptFor(item, action, command, operationId);
        applyLegacyAction(item, action, command, receipt.appliedAt);
      }
      receipts.set(key, { kind: postEdit ? 'post-edit' : 'legacy', receipt, signature });
      if (postEdit && failure === 'lookup-failure-once' && !lookupFailureTriggered) lookupFailurePending = true;
      if (failure === 'unknown-once' && !unknownIssued) { unknownIssued = true; return error(response, 503, 'service_unavailable'); }
      if (failure === 'bad-receipt') return json(response, postEdit
        ? { ...receipt, post: { ...receipt.post, postId: 'fixture-wrong-target' } }
        : { ...receipt, postId: 'fixture-wrong-target' });
      return json(response, receipt);
    }
    return error(response, 503, 'service_unavailable');
  }
  if (request.method !== 'GET') return error(response, 405, 'validation_failed');
  try {
    const relative = decodeURIComponent(url.pathname).replace(/^\/admin\//, ''), path = resolve(root, relative || 'index.html');
    if (!path.startsWith(root.endsWith(sep) ? root : root + sep)) { response.writeHead(404); response.end(); return; }
    const bytes = await readFile(path);
    response.writeHead(200, { 'Content-Type': types[path.slice(path.lastIndexOf('.'))] ?? 'application/octet-stream', 'Cache-Control': 'no-store' }); response.end(bytes);
  } catch { response.writeHead(404); response.end(); }
});
function openFixture() {
  return new Promise((done, fail) => {
    const onError = (error) => fail(error);
    server.once('error', onError);
    server.listen(0, '127.0.0.1', () => {
      server.off('error', onError);
      done('http://127.0.0.1:' + server.address().port);
    });
  });
}

// 同一进程里前一个测试关掉监听后，下一个测试可以重新绑定端口。
// listening 仍为 true 但端口已拒绝连接时，先关掉再重新监听。
let ready = openFixture();

async function originResponds(origin) {
  try {
    const response = await fetch(`${origin}/api/admin/me`, { signal: AbortSignal.timeout(1000) });
    return response.status > 0;
  } catch {
    return false;
  }
}

async function closeFixture() {
  if (!server.listening) return;
  server.closeAllConnections();
  await new Promise((resolve) => server.close(resolve));
}

export async function ensureFixture() {
  if (server.listening) {
    const origin = await ready;
    if (await originResponds(origin)) return origin;
    await closeFixture();
  }
  ready = openFixture();
  return ready;
}

export { ready };
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  console.log('Isolated Admin fixture: ' + await ready + '/admin/');
}
