import type { IAM_BRIDGE_VERSION, Role, TrustedStepUpProof } from '@lwcc/contracts/v2';
import type { StepUpChallengeInput, StepUpChallengeResponse } from '@lwcc/contracts/admin-step-up-v2';

export type StepUpProof = TrustedStepUpProof;

export interface StepUpBinding {
  reference: string;
  userId: string;
  sessionPublicId: string;
  role: Role;
  iamRevision: number;
  authzRevision: number;
  idempotencyKey: string;
  intent: StepUpChallengeInput;
  commandDigest: string;
  issuedAt: number;
  expiresAt: number;
}

export interface Principal {
  bridgeVersion: typeof IAM_BRIDGE_VERSION;
  userId: string;
  displayName: string;
  sessionPublicId: string;
  role: Role;
  active: boolean;
  sessionExpiresAt: number;
  iamRevision: number;
  permissions: readonly string[];
  stepUp: StepUpProof | null;
}

export interface PublicReadReadiness {
  ready: boolean;
  reasons: readonly string[];
}

export interface IAMAdapter {
  authenticate(request: Request): Promise<Principal | null>;
  verifyCsrf(principal: Principal, token: string): Promise<boolean>;
  adminContext?(request: Request): Promise<{
    principal: Principal;
    csrfToken: string;
    passwordAvailable: boolean;
    stepUpReady: boolean;
  }>;
  createStepUp?(request: Request, binding: StepUpBinding): Promise<{
    principal: Principal;
    challenge: StepUpChallengeResponse;
  }>;
  verifyStepUp?(request: Request, binding: StepUpBinding, password: string): Promise<{
    principal: Principal;
    challenge: StepUpChallengeResponse;
  }>;
  resolveStepUp?(request: Request, binding: StepUpBinding): Promise<Principal>;
}

export interface StepUpRepository {
  readiness(): Promise<PublicReadReadiness>;
  getByKey(userId: string, key: string): Promise<StepUpBinding | null>;
  getByReference(userId: string, reference: string): Promise<StepUpBinding | null>;
  create(binding: StepUpBinding): Promise<StepUpBinding>;
}
