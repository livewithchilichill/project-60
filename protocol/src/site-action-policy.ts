import type { AdminCapability } from '@lwcc/contracts/v2';
import type { StepUpChallengeInput } from '@lwcc/contracts/admin-step-up-v2';

/**
 * A single member action expanded from a batch-style intent. The intent is the
 * canonical single-action intent reconstructed from the batch member so the
 * generic step-up engine can authorize it through the same path as a direct
 * challenge.
 */
export interface SiteActionBatchItem {
  action: string;
  resource: { kind: string; id: string };
  intent: StepUpChallengeInput;
}

/**
 * Optional description of a batch parent action. Identity owns the step-up
 * engine, but only a site knows which of its actions aggregate member commands.
 */
export interface SiteActionBatchPolicy {
  /** Whether `action` is a batch parent handled by `items()`/`embeddedDigest()`. */
  isBatch(action: string): boolean;
  /** Member actions of a batch intent, in contract order. */
  items(intent: StepUpChallengeInput): readonly SiteActionBatchItem[];
  /** Digest embedded inside the command itself for self-check, or null when absent. */
  embeddedDigest(intent: StepUpChallengeInput): string | null;
}

/**
 * Site-declared authorization shape for step-up actions. Identity-owned actions
 * (account control, grants, system configuration) are built in; every other
 * action is declared by the owning site and injected through dependencies.
 */
export interface SiteActionPolicy {
  /** Capability required for the action; null for actions authorized outside the capability map. */
  capability(action: string): AdminCapability | null;
  /** Whether a volunteer-role binding may carry this action. */
  volunteerAllowed(action: string): boolean;
  /** Whether the action requires the admin role even when the capability is held. */
  adminOnly(action: string): boolean;
  /** Optional: the action's target must exist before a challenge can be issued. */
  requiresExistingTarget?(action: string): boolean;
  /** Optional batch-parent declaration. */
  batch?: SiteActionBatchPolicy;
}

const IDENTITY_ACTIONS: readonly string[] = [
  'users:ban', 'users:unban', 'grants:manage', 'grants:replace', 'identity:system:update',
];

/** Built-in policy for identity-owned step-up actions. */
export const IDENTITY_ACTION_POLICY: SiteActionPolicy = Object.freeze({
  capability(action: string): AdminCapability | null {
    if (action === 'users:ban' || action === 'users:unban') return 'users:suspend';
    if (action === 'grants:manage' || action === 'grants:replace') return 'grants:manage';
    return null;
  },
  volunteerAllowed(_action: string): boolean {
    return false;
  },
  adminOnly(action: string): boolean {
    return IDENTITY_ACTIONS.includes(action);
  },
});

/**
 * Compose the built-in identity policy with an optional site-declared policy.
 * Site declarations add site actions; identity actions and the admin-only
 * identity floor cannot be relaxed by a site policy. When no site policy is
 * injected (isolated fixtures) only identity actions are known, which is
 * fail-closed for site actions.
 */
export function composeSiteActionPolicy(site?: SiteActionPolicy): SiteActionPolicy {
  const composed: SiteActionPolicy = {
    capability(action: string): AdminCapability | null {
      // Identity-owned actions keep their built-in capability (or null when
      // authorized outside the capability map); a site cannot re-shape them.
      if (IDENTITY_ACTION_POLICY.adminOnly(action)) return IDENTITY_ACTION_POLICY.capability(action);
      return site?.capability(action) ?? null;
    },
    volunteerAllowed(action: string): boolean {
      if (IDENTITY_ACTION_POLICY.adminOnly(action)) return false;
      return site?.volunteerAllowed(action) === true;
    },
    adminOnly(action: string): boolean {
      return IDENTITY_ACTION_POLICY.adminOnly(action) || site?.adminOnly(action) === true;
    },
  };
  const requiresExistingTarget = site?.requiresExistingTarget;
  if (typeof requiresExistingTarget === 'function') {
    composed.requiresExistingTarget = (action: string) => requiresExistingTarget.call(site, action) === true;
  }
  if (site?.batch) composed.batch = site.batch;
  return composed;
}
