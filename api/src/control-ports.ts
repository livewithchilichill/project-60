import type { AdminCommandReceipt, AdminOperationStatus, UserControlReceipt, UserRoleReceipt, GrantControlReceipt, ModerationPolicyReceipt } from '@lwcc/contracts/v2';
import type { AdminUserQuery, AdminUserList, AdminUserDetail, AdminAuditQuery, AdminAuditList, AdminOperationLookup, E6Action } from '@lwcc/contracts/admin-control-v2';
import type { StepUpChallengeInput } from '@lwcc/contracts/admin-step-up-v2';
import type { IamControlApplyRequest, IamControlCurrentConfirmation } from '@lwcc/contracts/iam-control-v1';
import type { Principal } from './ports.ts';
import type { IamControlAdapter } from './iam-control-bridge.ts';
import type { PublicReadReadiness } from '@lwcc/edge-core/readiness';
import type { StepUpExecutionAuthorization } from './step-up.ts';

export type ControlActor = Pick<Principal, 'userId' | 'role' | 'sessionPublicId' | 'iamRevision'> & { authzRevision: number };
export type ControlIntent = Extract<StepUpChallengeInput, { action: E6Action }>;
export type ControlReceipt = UserControlReceipt | UserRoleReceipt | GrantControlReceipt | ModerationPolicyReceipt;
export interface ControlReads {
  users(actor: ControlActor, query: AdminUserQuery): Promise<AdminUserList>;
  detail(actor: ControlActor, userId: string): Promise<AdminUserDetail>;
  audit(actor: ControlActor, query: AdminAuditQuery): Promise<AdminAuditList>;
  operation(actor: ControlActor, lookup: AdminOperationLookup, locator: { operationId: string } | { key: string }): Promise<AdminOperationStatus>;
}
export interface ControlRepository extends ControlReads {
  readiness(write: boolean): Promise<PublicReadReadiness>;
  replay(actor: ControlActor, intent: ControlIntent, key: string): Promise<ControlReceipt | null>;
  execute(actor: ControlActor, intent: ControlIntent, key: string, proof: StepUpExecutionAuthorization): Promise<ControlReceipt>;
}
export interface ControlLease {
  operationId: string;
  token: string;
  expiresAt: number;
  apply: IamControlApplyRequest;
  dispatchDigest: string;
}
export interface ControlReconcileRepository {
  consumeNonce(nonce: string, now: number): Promise<'accepted' | 'replay' | 'busy'>;
  claim(operationId: string, now: number): Promise<ControlLease | null>;
  settle(lease: ControlLease, confirmation: IamControlCurrentConfirmation, now: number): Promise<boolean>;
  release(lease: ControlLease, now: number): Promise<void>;
}
export interface AdminControlServices {
  repository: ControlRepository;
}
export interface AdminControlReconcileServices {
  repository: ControlReconcileRepository;
  iam: IamControlAdapter;
  secret: string;
}
export type { AdminCommandReceipt };
