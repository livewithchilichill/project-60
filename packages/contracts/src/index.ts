export const COMMUNITY_CONTRACT_VERSION = 'lwcc.community.v1' as const;
export const COMMUNITY_IDENTIFIER_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_:-]{0,127}$/;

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
export type ContentStatus = 'draft' | 'pending_review' | 'published' | 'hidden' | 'deleted';
export type AdminCapability = 'content:review' | 'performance:manage' | 'users:suspend' | 'grants:manage' | 'audit:read';

export const FEED_SEARCH_MAX_LENGTH = 100;
export const TEXT_POST_LIMITS = Object.freeze({
  bodyCharacters: 5000,
  coverTitleCharacters: 48,
  coverSubtitleCharacters: 96,
  coverSeedCharacters: 96,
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

export interface PerformancePolicy {
  performanceId: string;
  eligibility: PerformanceEligibility;
  newPostsMode: 'open' | 'frozen';
  commentsMode: 'open' | 'frozen';
  allowedAttachmentKinds: readonly AttachmentKind[];
  textPostsEnabled: boolean;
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

export type PublicAttachment =
  | { id: string; kind: 'image'; previewUrl: string; width: number; height: number; alt: string }
  | { id: string; kind: 'motion'; posterUrl: string; playbackUrl: string; width: number; height: number; durationMs: number }
  | { id: string; kind: 'external_video'; provider: ExternalVideoProvider; videoId: string; title: string };

// These DTOs expose approved revisions only, never storage keys or IAM tokens.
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
}

export type PostWriteIntent = 'save_draft' | 'submit_for_review';
export type OwnPostStatus = Extract<ContentStatus, 'draft' | 'pending_review'>;

export interface CreatePostCommand extends CreatePostInput {
  intent: PostWriteIntent;
}

export interface UpdatePostCommand extends Omit<CreatePostInput, 'performanceId'> {
  expectedRevision: number;
  intent: PostWriteIntent;
}

export interface PostWriteReceipt {
  operationId: string;
  postId: string;
  status: OwnPostStatus;
  revision: number;
  updatedAt: string;
  replayed: boolean;
}

export interface OwnPost {
  id: string;
  performanceId: string;
  status: OwnPostStatus;
  revision: number;
  body: string;
  cover: CoverSpec | null;
  createdAt: string;
  updatedAt: string;
  submittedAt: string | null;
}

export interface OwnPostPage {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  items: readonly OwnPost[];
  nextCursor: string | null;
  snapshotAt: string;
}

export interface CommandInput {
  expectedRevision: number;
  reason: string;
}

export interface CommandReceipt {
  operationId: string;
  outcome: 'applied';
  newRevision: number;
}

export interface AdminIdentity {
  user: PublicAuthor;
  sessionPublicId: string;
  capabilities: readonly AdminCapability[];
  authzRevision: number;
  stepUpExpiresAt: string | null;
}

export interface ModerationItem {
  id: string;
  kind: 'post' | 'comment';
  performanceId: string;
  body: string;
  status: ContentStatus;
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
  kind: 'post' | 'comment' | null;
  status: 'pending_review' | 'published' | 'hidden' | null;
  sort: 'submittedAt' | 'id';
  order: 'asc' | 'desc';
}

export interface ApiError {
  error: {
    code: 'validation_failed' | 'unauthenticated' | 'identity_changed' | 'forbidden' | 'step_up_required' | 'conflict' | 'quota_exceeded' | 'service_unavailable' | 'not_found';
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
});
