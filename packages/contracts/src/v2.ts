export const COMMUNITY_CONTRACT_VERSION = 'lwcc.community.v2' as const;
export const COMMUNITY_CONTRACT_HEADER = 'X-LWCC-Contract-Version' as const;
export const IAM_BRIDGE_VERSION = 'lwcc.iam.v2' as const;
export const COMMUNITY_IDENTIFIER_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_:-]{0,127}$/;
export const COMMAND_DIGEST_PATTERN = /^[a-f0-9]{64}$/;

export const ROLE_VALUES = ['user', 'volunteer', 'admin'] as const;
export type Role = typeof ROLE_VALUES[number];
export const MODERATION_MODE_VALUES = ['pre_moderation', 'post_moderation'] as const;
export type ModerationMode = typeof MODERATION_MODE_VALUES[number];

export const INITIAL_MOTION_POLICY = Object.freeze({
  maxDurationMs: 3000,
  maxInputBytes: 20_000_000,
  weeklyAttachmentLimit: 5,
  quotaTimezone: 'Asia/Shanghai',
  weekStartsOn: 'monday',
  maxActiveAttempts: 2,
  nativeVideoEnabled: false,
});

export type AttachmentKind = 'image' | 'motion' | 'external_video';
export type ExternalVideoProvider = 'youtube' | 'bilibili';
export type PerformanceEligibility = 'held_confirmed' | 'announced_confirmed' | 'needs_verification' | 'cancelled';
export type ContentStatus = 'draft' | 'pending_review' | 'rejected' | 'published' | 'hidden' | 'deleted';
export type ReviewState = 'not_submitted' | 'pending_review' | 'approved' | 'rejected';
export type PublicationBasis = 'human_approved' | 'post_moderation_policy';
export type AdminCapability =
  | 'content:review' | 'content:flag' | 'content:hide'
  | 'performance:manage' | 'moderation:configure'
  | 'users:suspend' | 'grants:manage' | 'audit:read';

export const ROLE_CAPABILITY_CEILINGS: Readonly<Record<Role, readonly AdminCapability[]>> = Object.freeze({
  user: Object.freeze<AdminCapability[]>([]),
  volunteer: Object.freeze<AdminCapability[]>(['content:review', 'content:flag']),
  admin: Object.freeze<AdminCapability[]>(['content:review', 'content:flag', 'content:hide', 'performance:manage', 'moderation:configure', 'users:suspend', 'grants:manage', 'audit:read']),
});

export const FEED_SEARCH_MAX_LENGTH = 100;
export const TEXT_POST_LIMITS = Object.freeze({
  bodyCharacters: 5000,
  coverTitleCharacters: 48,
  coverSubtitleCharacters: 96,
  coverSeedCharacters: 96,
});
export const ADMIN_COMMAND_LIMITS = Object.freeze({
  reasonCharacters: 1000,
  authorFeedbackCharacters: 1000,
  batchItems: 20,
});
export const COVER_SEED_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$/;

export type FeedScope =
  | { kind: 'all' }
  | { kind: 'city'; cityId: string }
  | { kind: 'performance'; performanceId: string };

// Public feeds use publishedAt DESC, id DESC within a scope and search snapshot.
export interface FeedQuery {
  scope: FeedScope;
  q: string | null;
  cursor: string | null;
  limit: number;
}

export interface ModerationPolicySnapshot {
  mode: ModerationMode;
  source: 'global' | 'performance';
  performancePolicyRevision: number;
  globalModerationRevision: number;
}

export interface PerformancePolicy {
  performanceId: string;
  eligibility: PerformanceEligibility;
  newPostsMode: 'open' | 'frozen';
  commentsMode: 'open' | 'frozen';
  allowedAttachmentKinds: readonly AttachmentKind[];
  textPostsEnabled: boolean;
  moderationMode: ModerationMode;
  moderationModeSource: 'global' | 'performance';
  globalModerationRevision: number;
  revision: number;
  publicNote: string;
}

export interface CoverSpec {
  schemaVersion: 1;
  template: 'moon-note' | 'moon-orbit' | 'tour-ticket';
  templateVersion: 1;
  fontVersion: 1;
  palette: 'cream-moss' | 'night-ink' | 'chili-rust';
  title: string;
  subtitle: string | null;
  align: 'start' | 'center';
  aspect: '1:1' | '4:5';
  seed: string;
}

export interface PublicAuthor {
  id: string;
  displayName: string;
}

// Private identity DTO; role comes exclusively from the live IAM principal.
export interface SessionIdentity {
  user: PublicAuthor;
  sessionPublicId: string;
  role: Role;
  iamRevision: number;
}

export type AdminAction =
  | 'posts:approve' | 'posts:reject' | 'posts:flag' | 'posts:hide' | 'posts:restore'
  | 'comments:approve' | 'comments:reject' | 'comments:flag' | 'comments:hide' | 'comments:restore'
  | 'moderation:batch'
  | 'users:ban' | 'users:unban' | 'grants:manage' | 'grants:replace'
  | 'performance:manage' | 'moderation:configure'
  | 'reports:triage'
  | 'appeals:triage' | 'appeals:review' | 'appeals:resolve'
  | 'media:retry' | 'media:reconcile'
  | 'motion:policy:update' | 'motion:credit:grant'
  | 'identity:system:update';

// Server-to-server proof, never a browser-supplied authority.
export interface TrustedStepUpProof {
  userId: string;
  sessionPublicId: string;
  role: Role;
  iamRevision: number;
  authzRevision: number;
  action: AdminAction;
  resource: { kind: 'post' | 'comment' | 'user' | 'performance' | 'batch' | 'report' | 'appeal' | 'media_task' | 'motion_policy' | 'motion_credit' | 'identity_provider'; id: string } | { kind: 'system' };
  commandDigest: string;
  verifiedAt: number;
  expiresAt: number;
}

export interface IamSessionResolution {
  bridgeVersion: typeof IAM_BRIDGE_VERSION;
  userId: string;
  displayName: string;
  sessionPublicId: string;
  role: Role;
  active: boolean;
  sessionExpiresAt: number;
  iamRevision: number;
  permissions: readonly string[];
  csrfValid: boolean;
  stepUp: TrustedStepUpProof | null;
}

export type PublicAttachment =
  | { id: string; kind: 'image'; previewUrl: string; width: number; height: number; alt: string }
  | { id: string; kind: 'motion'; posterUrl: string; playbackUrl: string; width: number; height: number; durationMs: number }
  | { id: string; kind: 'external_video'; provider: ExternalVideoProvider; videoId: string; title: string };

// Only the active public revision is exposed, including policy-published pending content.
export interface PublicPost {
  id: string;
  performanceId: string;
  // Derived from the trusted performance record, never supplied by a post author.
  cityId: string;
  author: PublicAuthor;
  body: string;
  cover: CoverSpec | null;
  attachments: readonly PublicAttachment[];
  publishedAt: string;
  revision: number;
  commentCount: number;
}

export interface FeedPage {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  items: readonly PublicPost[];
  nextCursor: string | null;
  snapshotAt: string;
}

export interface PublicComment {
  id: string;
  postId: string;
  author: PublicAuthor;
  threadRootId: string | null;
  replyTargetId: string | null;
  body: string;
  publishedAt: string;
  revision: number;
}

export interface CommentPage {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  items: readonly PublicComment[];
  nextCursor: string | null;
}

export interface CreatePostInput {
  performanceId: string;
  body: string;
  cover: CoverSpec | null;
  attachmentIds: readonly string[];
  expectedPolicyRevision: number;
  expectedGlobalModerationRevision: number;
}

// The intent requests submission; the trusted effective policy decides visibility.
export type PostWriteIntent = 'save_draft' | 'submit_for_review';
export type OwnPostStatus = Exclude<ContentStatus, 'deleted'>;

export interface CreatePostCommand extends CreatePostInput {
  intent: PostWriteIntent;
}

export interface UpdatePostCommand extends Omit<CreatePostInput, 'performanceId'> {
  expectedRevision: number;
  expectedStateRevision: number;
  intent: PostWriteIntent;
}

export interface PostModerationState {
  status: OwnPostStatus;
  reviewState: ReviewState;
  stateRevision: number;
  publicRevision: number | null;
  publicationBasis: PublicationBasis | null;
  publishedAt: string | null;
  submittedPolicy: ModerationPolicySnapshot | null;
}

export interface PostWriteReceipt extends PostModerationState {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  operationId: string;
  postId: string;
  // Immutable content revision; moderation alone does not increment it.
  revision: number;
  updatedAt: string;
  replayed: boolean;
}

// Read-only compatibility projection for existing v1 operation ledger replays.
export interface LegacyPostWriteReceipt {
  operationId: string;
  postId: string;
  status: 'draft' | 'pending_review';
  revision: number;
  updatedAt: string;
  replayed: boolean;
}
export type PostWriteResponse = PostWriteReceipt | LegacyPostWriteReceipt;

export interface OwnPost extends PostModerationState {
  id: string;
  performanceId: string;
  revision: number;
  body: string;
  cover: CoverSpec | null;
  createdAt: string;
  updatedAt: string;
  submittedAt: string | null;
  reviewedAt: string | null;
  authorFeedback: string | null;
}

export interface OwnPostPage {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  items: readonly OwnPost[];
  nextCursor: string | null;
  snapshotAt: string;
}

// Target IDs belong in the URL; actor/role/key are not accepted in command bodies.
export interface PostModerationCommandInput {
  targetContentRevision: number;
  expectedStateRevision: number;
  reason: string;
}

export interface ApprovePostCommand extends PostModerationCommandInput {
  expectedPolicyRevision: number;
  expectedGlobalModerationRevision: number;
}
export interface RejectPostCommand extends PostModerationCommandInput {
  authorFeedback: string;
}
export interface HidePostCommand extends PostModerationCommandInput {}
export interface RestorePostCommand extends PostModerationCommandInput {
  dispositionRef?: string;
}
export interface FlagPostCommand extends PostModerationCommandInput {
  reasonCode: 'spam' | 'harmful' | 'other';
}

export interface BanUserCommand {
  expectedUserControlRevision: number;
  reason: string;
}
export interface UnbanUserCommand {
  expectedUserControlRevision: number;
  reason: string;
}
export interface SetUserRoleCommand {
  expectedIamRevision: number;
  expectedUserControlRevision: number;
  expectedAuthzRevision: number;
  role: Role;
  reason: string;
}
export interface ReplaceUserGrantsCommand {
  expectedIamRevision: number;
  expectedUserControlRevision: number;
  expectedAuthzRevision: number;
  grants: readonly AdminGrant[];
  reason: string;
}
export interface SetPerformanceModerationCommand {
  expectedPolicyRevision: number;
  expectedGlobalModerationRevision: number;
  moderationMode: ModerationMode | null;
  reason: string;
}
export interface SetGlobalModerationCommand {
  expectedRevision: number;
  moderationMode: ModerationMode;
  reason: string;
}

export interface AdminReceiptBase {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  operationId: string;
  outcome: 'applied';
  appliedAt: string;
  replayed: boolean;
}
export interface PostModerationReceipt extends AdminReceiptBase, PostModerationState {
  action: 'posts:approve' | 'posts:reject' | 'posts:hide' | 'posts:restore';
  postId: string;
  contentRevision: number;
}
export interface FlagPostReceipt extends AdminReceiptBase {
  action: 'posts:flag';
  postId: string;
  flagId: string;
  contentRevision: number;
  // A new flag advances stateRevision once; an idempotent replay keeps the original value.
  stateRevision: number;
  // Flagging alone does not change publication or suspend the author.
  status: OwnPostStatus;
}
export interface UserControlReceipt extends AdminReceiptBase {
  action: 'users:ban' | 'users:unban';
  userId: string;
  userControlRevision: number;
  authzRevision: number;
  effectiveAccess: 'denied' | 'active';
  iamSync: 'pending' | 'confirmed';
}
export interface ModerationPolicyReceipt extends AdminReceiptBase {
  action: 'performance:manage' | 'moderation:configure';
  target: { kind: 'performance'; performanceId: string } | { kind: 'global' };
  revision: number;
}
export interface UserRoleReceipt extends AdminReceiptBase {
  action: 'grants:manage';
  userId: string;
  requestedRole: Role;
  userControlRevision: number;
  authzRevision: number;
  iamSync: 'pending' | 'confirmed';
}
export interface GrantControlReceipt extends AdminReceiptBase {
  action: 'grants:replace';
  userId: string;
  iamRevision: number;
  userControlRevision: number;
  authzRevision: number;
  grants: readonly AdminGrant[];
}
export type AdminCommandReceipt = PostModerationReceipt | FlagPostReceipt | UserControlReceipt | ModerationPolicyReceipt | UserRoleReceipt | GrantControlReceipt;

export interface AdminOperationStatus {
  operationId: string;
  action: AdminAction;
  state: 'applied' | 'sync_pending' | 'sync_failed' | 'completed';
  receipt: AdminCommandReceipt | BatchModerationReceipt;
  updatedAt: string;
}

export interface AdminGrant {
  capability: AdminCapability;
  // null means global; an empty array grants no resource.
  performanceIds: readonly string[] | null;
}
export interface AdminIdentity extends SessionIdentity {
  capabilities: readonly AdminCapability[];
  grants: readonly AdminGrant[];
  authzRevision: number;
  stepUpExpiresAt: string | null;
}

export interface ModerationItem extends PostModerationState {
  id: string;
  kind: 'post';
  performanceId: string;
  authorId: string;
  body: string;
  revision: number;
  submittedAt: string;
}

export interface AdminList<T> {
  data: readonly T[];
  total: number;
}

export interface ModerationQuery {
  page: number;
  pageSize: number;
  kind: 'post' | null;
  status: 'pending_review' | 'rejected' | 'published' | 'hidden' | null;
  reviewState: Exclude<ReviewState, 'not_submitted'> | null;
  sort: 'submittedAt' | 'id';
  order: 'asc' | 'desc';
}

export type BatchModerationItem = { itemId: string; postId: string } & (
  | { action: 'posts:approve'; input: ApprovePostCommand }
  | { action: 'posts:reject'; input: RejectPostCommand }
  | { action: 'posts:flag'; input: FlagPostCommand }
);
export interface BatchModerationCommand {
  batchId: string;
  commandDigest: string;
  items: readonly BatchModerationItem[];
}
export type BatchModerationItemResult = { itemId: string; postId: string } & (
  | { outcome: 'applied'; receipt: PostModerationReceipt | FlagPostReceipt }
  | { outcome: 'failed'; error: ApiError['error'] }
  | { outcome: 'not_attempted'; error: ApiError['error'] }
);
export interface BatchModerationReceipt {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  operationId: string;
  batchId: string;
  commandDigest: string;
  results: readonly BatchModerationItemResult[];
}

export interface ApiError {
  error: {
    code: 'validation_failed' | 'unauthenticated' | 'identity_changed' | 'forbidden' | 'step_up_required' | 'conflict' | 'contract_mismatch' | 'quota_exceeded' | 'service_unavailable' | 'not_found';
    message: string;
    requestId: string;
  };
}

export const COMMUNITY_ENDPOINTS = Object.freeze({
  feed: '/api/community/feed',
  posts: '/api/community/posts',
  ownPosts: '/api/community/posts/mine',
  adminMe: '/api/admin/me',
  adminModeration: '/api/admin/moderation',
  adminModerationItem: '/api/admin/posts/:postId/moderation',
  adminBatchModeration: '/api/admin/moderation/batch',
  adminUsers: '/api/admin/users',
  adminGlobalModeration: '/api/admin/policies/moderation',
});

const revisionSchema = { type: 'integer', minimum: 1 } as const;
const initialControlRevisionSchema = { type: 'integer', minimum: 0 } as const;
const identifierSchema = { type: 'string', pattern: '^[A-Za-z0-9][A-Za-z0-9_:-]{0,127}$' } as const;
const timestampSchema = { type: 'string', format: 'date-time' } as const;
const reasonSchema = { type: 'string', minLength: 1, maxLength: ADMIN_COMMAND_LIMITS.reasonCharacters, pattern: '\\S' } as const;
const postCommandProperties = {
  targetContentRevision: revisionSchema,
  expectedStateRevision: revisionSchema,
  reason: reasonSchema,
} as const;
const policySnapshotSchema = {
  type: 'object', additionalProperties: false,
  required: ['mode', 'source', 'performancePolicyRevision', 'globalModerationRevision'],
  properties: {
    mode: { enum: MODERATION_MODE_VALUES }, source: { enum: ['global', 'performance'] },
    performancePolicyRevision: revisionSchema, globalModerationRevision: revisionSchema,
  },
} as const;
const receiptProperties = {
  contractVersion: { const: COMMUNITY_CONTRACT_VERSION },
  operationId: identifierSchema, outcome: { const: 'applied' },
  appliedAt: timestampSchema, replayed: { type: 'boolean' },
} as const;
const postReceiptProperties = {
  ...receiptProperties,
  postId: identifierSchema, contentRevision: revisionSchema,
  status: { enum: ['draft', 'pending_review', 'rejected', 'published', 'hidden'] },
  reviewState: { enum: ['not_submitted', 'pending_review', 'approved', 'rejected'] },
  stateRevision: revisionSchema,
  publicRevision: { anyOf: [revisionSchema, { type: 'null' }] },
  publicationBasis: { enum: ['human_approved', 'post_moderation_policy', null] },
  publishedAt: { anyOf: [timestampSchema, { type: 'null' }] },
  submittedPolicy: { anyOf: [policySnapshotSchema, { type: 'null' }] },
} as const;
const postReceiptRequired = [...Object.keys(postReceiptProperties), 'action'];
const userReceiptProperties = {
  ...receiptProperties,
  userId: identifierSchema, userControlRevision: revisionSchema, authzRevision: revisionSchema,
  effectiveAccess: { enum: ['denied', 'active'] }, iamSync: { enum: ['pending', 'confirmed'] },
} as const;
const grantsSchema = {
  type: 'array', maxItems: 8,
  items: {
    type: 'object', additionalProperties: false, required: ['capability', 'performanceIds'],
    properties: {
      capability: { enum: ['content:review', 'content:flag', 'content:hide', 'performance:manage', 'moderation:configure', 'users:suspend', 'grants:manage', 'audit:read'] },
      performanceIds: { anyOf: [{ type: 'null' }, { type: 'array', uniqueItems: true, items: identifierSchema }] },
    },
  },
} as const;

// Standalone JSON Schemas; consumers must also enforce the state invariants in the proposal.
export const ADMIN_COMMAND_JSON_SCHEMAS = Object.freeze({
  ApprovePostRequest: {
    type: 'object', additionalProperties: false,
    required: [...Object.keys(postCommandProperties), 'expectedPolicyRevision', 'expectedGlobalModerationRevision'],
    properties: { ...postCommandProperties, expectedPolicyRevision: revisionSchema, expectedGlobalModerationRevision: revisionSchema },
  },
  RejectPostRequest: {
    type: 'object', additionalProperties: false,
    required: [...Object.keys(postCommandProperties), 'authorFeedback'],
    properties: { ...postCommandProperties, authorFeedback: { ...reasonSchema, maxLength: ADMIN_COMMAND_LIMITS.authorFeedbackCharacters } },
  },
  HidePostRequest: {
    type: 'object', additionalProperties: false,
    required: Object.keys(postCommandProperties), properties: postCommandProperties,
  },
  RestorePostRequest: {
    type: 'object', additionalProperties: false,
    required: Object.keys(postCommandProperties),
    properties: { ...postCommandProperties, dispositionRef: identifierSchema },
  },
  FlagPostRequest: {
    type: 'object', additionalProperties: false,
    required: [...Object.keys(postCommandProperties), 'reasonCode'],
    properties: { ...postCommandProperties, reasonCode: { enum: ['spam', 'harmful', 'other'] } },
  },
  BanUserRequest: {
    type: 'object', additionalProperties: false,
    required: ['expectedUserControlRevision', 'reason'],
    properties: { expectedUserControlRevision: initialControlRevisionSchema, reason: reasonSchema },
  },
  UnbanUserRequest: {
    type: 'object', additionalProperties: false,
    required: ['expectedUserControlRevision', 'reason'],
    properties: { expectedUserControlRevision: revisionSchema, reason: reasonSchema },
  },
  ApprovePostResponse: {
    type: 'object', additionalProperties: false, required: postReceiptRequired,
    properties: { ...postReceiptProperties, action: { const: 'posts:approve' }, status: { const: 'published' }, reviewState: { const: 'approved' }, publicRevision: revisionSchema, publicationBasis: { enum: ['human_approved', 'post_moderation_policy'] }, publishedAt: timestampSchema, submittedPolicy: policySnapshotSchema },
  },
  RejectPostResponse: {
    type: 'object', additionalProperties: false, required: postReceiptRequired,
    properties: { ...postReceiptProperties, action: { const: 'posts:reject' }, status: { const: 'rejected' }, reviewState: { const: 'rejected' }, publicRevision: { type: 'null' }, publicationBasis: { type: 'null' }, submittedPolicy: policySnapshotSchema },
  },
  HidePostResponse: {
    type: 'object', additionalProperties: false, required: postReceiptRequired,
    properties: { ...postReceiptProperties, action: { const: 'posts:hide' }, status: { const: 'hidden' }, publicRevision: { type: 'null' }, publicationBasis: { type: 'null' } },
  },
  RestorePostResponse: {
    type: 'object', additionalProperties: false, required: postReceiptRequired,
    properties: { ...postReceiptProperties, action: { const: 'posts:restore' }, status: { const: 'published' }, publicRevision: revisionSchema, publicationBasis: { enum: ['human_approved', 'post_moderation_policy'] }, publishedAt: timestampSchema, submittedPolicy: policySnapshotSchema },
  },
  BanUserResponse: {
    type: 'object', additionalProperties: false, required: [...Object.keys(userReceiptProperties), 'action'],
    properties: { ...userReceiptProperties, action: { const: 'users:ban' }, effectiveAccess: { const: 'denied' } },
  },
  UnbanUserResponse: {
    type: 'object', additionalProperties: false, required: [...Object.keys(userReceiptProperties), 'action'],
    properties: { ...userReceiptProperties, action: { const: 'users:unban' } },
    if: { properties: { iamSync: { const: 'pending' } } },
    then: { properties: { effectiveAccess: { const: 'denied' } } },
  },
  ReplaceUserGrantsRequest: {
    type: 'object', additionalProperties: false,
    required: ['expectedIamRevision', 'expectedAuthzRevision', 'expectedUserControlRevision', 'grants', 'reason'],
    properties: { expectedIamRevision: revisionSchema, expectedAuthzRevision: revisionSchema, expectedUserControlRevision: initialControlRevisionSchema, grants: grantsSchema, reason: reasonSchema },
  },
  ReplaceUserGrantsResponse: {
    type: 'object', additionalProperties: false,
    required: [...Object.keys(receiptProperties), 'action', 'userId', 'iamRevision', 'authzRevision', 'userControlRevision', 'grants'],
    properties: { ...receiptProperties, action: { const: 'grants:replace' }, userId: identifierSchema, iamRevision: revisionSchema, authzRevision: revisionSchema, userControlRevision: revisionSchema, grants: grantsSchema },
  },
});

export * from './v2-validation.ts';
