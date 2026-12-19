import type { AdminCapability } from '@lwcc/contracts/v2';

export interface CapabilityGrant {
  capability: AdminCapability;
  /** Opaque site resource ids. Null means global within the grant site. */
  performanceIds: readonly string[] | null;
}

export interface AuthorizationSnapshot {
  userId: string;
  sessionPublicId: string;
  denied: boolean;
  canCreatePosts: boolean;
  authzRevision: number;
  grants: readonly CapabilityGrant[];
}

export interface SubjectState {
  subjectId: string;
  sessionPublicId: string;
  denied: boolean;
  authzRevision: number;
  roleCeiling: string;
}
