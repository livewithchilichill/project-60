import { ROLE_CAPABILITY_CEILINGS } from '@lwcc/contracts/v2';
import type { MediaMimeType } from '@lwcc/contracts/media-v2';
import type { SiteAuthority, SiteStatus } from '@lwcc/contracts/site-federation-v2';
import type {
  ContentSafetyJobInput,
  ContentSafetyMediaRequest,
  ContentSafetyPort,
  ContentSafetyReadiness,
  ContentSafetyScene,
  ContentSafetyTarget,
  ContentSafetyTextRequest,
  ContentSafetyVerdict,
} from './content-safety-rules.ts';
import {
  CONTENT_SAFETY_SCENES,
} from './content-safety-rules.ts';
import type {
  IAMAdapter,
  Principal,
  StepUpBinding,
  StepUpProof,
  StepUpRepository,
} from './principal.ts';
import type { SiteAwareStepUpRepository } from './step-up-ports.ts';
import type {
  AuthorizationSnapshot,
  CapabilityGrant,
} from './subject-state.ts';
import type {
  SubjectSnapshotProjection,
  SubjectSnapshotResolver,
} from './subject-snapshot.ts';
import type { SiteActionPolicy } from './site-action-policy.ts';

export type { FeedQuery } from '@lwcc/contracts';
export type {
  ContentSafetyJobInput, ContentSafetyMediaRequest, ContentSafetyPort, ContentSafetyReadiness,
  ContentSafetyScene, ContentSafetyTarget, ContentSafetyTextRequest, ContentSafetyVerdict,
};
export type { IAMAdapter, Principal, SiteAwareStepUpRepository, StepUpBinding, StepUpProof, StepUpRepository };
export type { AuthorizationSnapshot, CapabilityGrant };
export { CONTENT_SAFETY_SCENES };

export type ContentSafetyDecision = import('./content-safety-rules.ts').ContentSafetyDecision;

export interface MediaStoragePort {
  putObject(key: string, body: Uint8Array, contentType: string): Promise<void>;
  getObject(key: string): Promise<{ body: Uint8Array; contentType: string } | null>;
  deleteObject(key: string): Promise<void>;
  headObject?(key: string): Promise<{ bytes: number; contentType?: string } | null>;
}

export interface SanitizedImageResult {
  mimeType: MediaMimeType;
  bytes: Uint8Array;
  width: number;
  height: number;
  sha256Hex: string;
  exifStripped: true;
  dominantColor: string | null;
}

export interface ImageSanitizerPort {
  sanitize(bytes: Uint8Array, declaredMime: MediaMimeType): Promise<SanitizedImageResult>;
}

export interface OwnPostQuery {
  cursor: string | null;
  limit: number;
}

export interface AdminSiteDescriptor {
  readonly siteKey: string;
  readonly label: string;
}

export interface AdminSiteFact {
  readonly siteKey: string;
  readonly label: string;
  readonly status: SiteStatus;
  readonly authority: SiteAuthority | null;
  readonly modules: readonly string[] | null;
  readonly updatedAt: string;
}

export interface AdminSiteRegistry {
  readonly list: () => readonly AdminSiteDescriptor[];
  readonly authorize: (userId: string) => AdminSiteDescriptor;
  readonly revoke: (siteKey: string) => void;
  readonly authorizedSites: (userId: string) => readonly AdminSiteDescriptor[];
  readonly refresh?: () => Promise<void>;
  readonly siteFacts: (userId: string) => readonly AdminSiteFact[];
}

export interface CoreDependencies {
  iam?: IAMAdapter;
  adminSites?: AdminSiteRegistry;
  identityAuthorization?: SubjectSnapshotResolver;
  siteProjection?: SubjectSnapshotProjection;
  siteActionPolicy?: SiteActionPolicy;
  repository?: {
    getAuthorization(userId: string, sessionPublicId: string): Promise<AuthorizationSnapshot | null>;
  };
  publicOrigin?: string;
  mapOrigin?: string;
  adminOrigin?: string;
  mediaStorage?: MediaStoragePort;
  imageSanitizer?: ImageSanitizerPort;
  contentSafety?: ContentSafetyPort;
  mediaExecutionCtx?: { waitUntil(promise: Promise<unknown>): void };
  mediaBaseUrl?: string;
  now?: () => number;
}

export const ADMIN_CAPABILITIES = ROLE_CAPABILITY_CEILINGS.admin;
