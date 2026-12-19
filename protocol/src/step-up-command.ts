import { canonicalStepUpCommand } from '@lwcc/contracts/admin-step-up-v2';
import type { StepUpChallengeInput } from '@lwcc/contracts/admin-step-up-v2';
import { composeSiteActionPolicy } from './site-action-policy.ts';
import type { SiteActionPolicy } from './site-action-policy.ts';

/**
 * Digest over the canonical intent text. canonicalStepUpCommand hashes
 * {contractVersion,action,resource,command} with sorted-keys JSON, so digests
 * match across every package that computes them from the fixed contract.
 */
export async function stepUpDigest(intent: StepUpChallengeInput): Promise<string> {
  const canonical = canonicalStepUpCommand(intent);
  if (!canonical) throw new Error('Invalid step-up command');
  return [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical)))]
    .map(byte => byte.toString(16).padStart(2, '0')).join('');
}

/**
 * Digest embedded inside the command itself (if the site's batch action carries
 * one). Null when the action has no embedded self-digest.
 */
export function stepUpEmbeddedDigest(intent: StepUpChallengeInput, policy?: SiteActionPolicy): string | null {
  const effective = composeSiteActionPolicy(policy);
  if (!effective.batch?.isBatch(intent.action)) return null;
  return effective.batch.embeddedDigest(intent);
}
