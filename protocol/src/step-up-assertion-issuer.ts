import { HENGSHAN_PARK_SITE_KEY, PASSPORT_SITE_KEY } from './site-key.ts';
import { signStepUpAssertion } from './step-up-assertion.ts';
import type { StepUpAssertionClaims } from './step-up-assertion.ts';
import type { TrustedStepUpProof } from '@lwcc/contracts/v2';

const PASSPORT_ACTIONS = new Set([
  'users:ban',
  'users:unban',
  'grants:manage',
  'grants:replace',
  'identity:system:update',
]);

export function stepUpSiteKey(action: string): string {
  return PASSPORT_ACTIONS.has(action) ? PASSPORT_SITE_KEY : HENGSHAN_PARK_SITE_KEY;
}

export function stepUpResourceId(resource: TrustedStepUpProof['resource']): string {
  return resource.kind === 'system' ? 'system' : resource.id;
}

// Step-up references may start with "-" or "_", which the assertion jti grammar rejects.
export function stepUpAssertionJti(reference: string): string {
  return `s.${reference}`;
}

export async function issueStepUpAssertion(secret: Uint8Array, claims: StepUpAssertionClaims): Promise<string> {
  return signStepUpAssertion(secret, claims);
}
