// Static site-action Step-Up policy descriptor for the standalone identity Worker.
//
// The identity Worker is the Step-Up issuer, but site-owned action descriptors
// belong to the site's deployment declaration. The monorepo single-Worker
// assembly injects the site policy object directly; the split identity Worker
// receives the same declaration as a static JSON value through the
// SITE_ACTION_POLICY environment variable (deployment overlay). project-60
// source therefore never carries first-station action literals and the identity
// issuer keeps checking the admin's own capability for every site action.
//
// The descriptor is data only: it cannot add new actions beyond the frozen
// Step-Up contract parser, cannot grant capabilities outside the shipped admin
// ceiling, and a malformed descriptor leaves site actions fail-closed (only the
// built-in identity actions remain issuable).
import type { AdminCapability } from '@lwcc/contracts/v2';
import { ROLE_CAPABILITY_CEILINGS } from '@lwcc/contracts/v2';
import { parseStepUpChallengeInput } from '@lwcc/contracts/admin-step-up-v2';
import type { StepUpChallengeInput } from '@lwcc/contracts/admin-step-up-v2';
import { fail } from '@lwcc/edge-core/errors';
import type { SiteActionBatchItem, SiteActionBatchPolicy, SiteActionPolicy } from '@lwcc/identity-protocol/site-action-policy';

export interface SiteActionDescriptor {
  readonly capability: AdminCapability | null;
  readonly volunteerAllowed?: boolean;
  readonly adminOnly?: boolean;
  readonly requiresExistingTarget?: boolean;
}

export interface SiteActionBatchDescriptor {
  readonly action: string;
  readonly resourceKind: string;
  readonly itemActionField: string;
  readonly itemIdField: string;
  readonly itemInputField: string;
  readonly embeddedDigestField: string;
}

export interface SiteActionPolicyDescriptor {
  readonly actions: Readonly<Record<string, SiteActionDescriptor>>;
  readonly batch?: SiteActionBatchDescriptor;
}

const ACTION_PATTERN = /^[a-z][a-z0-9:_-]{0,127}$/;
const FIELD_PATTERN = /^[A-Za-z][A-Za-z0-9_]{0,63}$/;
const DESCRIPTOR_KEYS = ['actions', 'batch'] as const;
const ACTION_KEYS = ['capability', 'volunteerAllowed', 'adminOnly', 'requiresExistingTarget'] as const;
const BATCH_KEYS = ['action', 'resourceKind', 'itemActionField', 'itemIdField', 'itemInputField', 'embeddedDigestField'] as const;

function isRecord(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function exactKeys(value: Record<string, unknown>, allowed: readonly string[], required: readonly string[] = allowed): boolean {
  const keys = Object.keys(value);
  return keys.every((key) => allowed.includes(key)) && required.every((key) => Object.hasOwn(value, key));
}

function isAdminCapability(value: unknown): value is AdminCapability {
  return typeof value === 'string' && (ROLE_CAPABILITY_CEILINGS.admin as readonly string[]).includes(value);
}

/** Validates an untrusted policy descriptor; returns null when any field is invalid. */
export function parseSiteActionPolicyDescriptor(value: unknown): SiteActionPolicyDescriptor | null {
  if (!isRecord(value) || !exactKeys(value, DESCRIPTOR_KEYS, ['actions'])) return null;
  if (!isRecord(value.actions)) return null;
  const actionEntries = Object.entries(value.actions);
  if (actionEntries.length === 0 || actionEntries.length > 128) return null;
  const actions: Record<string, SiteActionDescriptor> = {};
  for (const [action, raw] of actionEntries) {
    if (!ACTION_PATTERN.test(action) || !isRecord(raw) || !exactKeys(raw, ACTION_KEYS, ['capability'])) return null;
    const { capability, volunteerAllowed, adminOnly, requiresExistingTarget } = raw;
    if (capability !== null && !isAdminCapability(capability)) return null;
    if (volunteerAllowed !== undefined && typeof volunteerAllowed !== 'boolean') return null;
    if (adminOnly !== undefined && typeof adminOnly !== 'boolean') return null;
    if (requiresExistingTarget !== undefined && typeof requiresExistingTarget !== 'boolean') return null;
    const entry: SiteActionDescriptor = {
      capability: capability as AdminCapability | null,
      ...(volunteerAllowed === undefined ? {} : { volunteerAllowed: volunteerAllowed as boolean }),
      ...(adminOnly === undefined ? {} : { adminOnly: adminOnly as boolean }),
      ...(requiresExistingTarget === undefined ? {} : { requiresExistingTarget: requiresExistingTarget as boolean }),
    };
    actions[action] = Object.freeze(entry);
  }
  let batch: SiteActionBatchDescriptor | undefined;
  if (value.batch !== undefined) {
    const raw = value.batch;
    if (!isRecord(raw) || !exactKeys(raw, BATCH_KEYS) || !ACTION_PATTERN.test(String(raw.action))) return null;
    for (const key of ['resourceKind', 'itemActionField', 'itemIdField', 'itemInputField', 'embeddedDigestField'] as const) {
      if (typeof raw[key] !== 'string' || !FIELD_PATTERN.test(raw[key] as string)) return null;
    }
    if (!Object.hasOwn(actions, raw.action as string)) return null;
    batch = Object.freeze({
      action: raw.action as string,
      resourceKind: raw.resourceKind as string,
      itemActionField: raw.itemActionField as string,
      itemIdField: raw.itemIdField as string,
      itemInputField: raw.itemInputField as string,
      embeddedDigestField: raw.embeddedDigestField as string,
    });
  }
  return Object.freeze({ actions: Object.freeze(actions), ...(batch ? { batch } : {}) });
}

/** Builds the runtime SiteActionPolicy from a validated descriptor. */
export function createConfiguredSiteActionPolicy(descriptor: SiteActionPolicyDescriptor): SiteActionPolicy {
  const actions = new Map(Object.entries(descriptor.actions));
  const spec = descriptor.batch;
  const batch: SiteActionBatchPolicy | undefined = spec ? Object.freeze({
    isBatch(action: string): boolean {
      return action === spec.action;
    },
    items(intent: StepUpChallengeInput): readonly SiteActionBatchItem[] {
      if (intent.action !== spec.action) return [];
      const command = intent.command as unknown as Record<string, unknown>;
      const raw = command?.items;
      if (!Array.isArray(raw)) fail('validation_failed');
      return raw.map((item) => {
        if (!isRecord(item)) fail('validation_failed');
        const action = item[spec.itemActionField];
        const id = item[spec.itemIdField];
        const input = item[spec.itemInputField];
        if (typeof action !== 'string' || typeof id !== 'string' || !ACTION_PATTERN.test(action)) fail('validation_failed');
        const parsed = parseStepUpChallengeInput({
          contractVersion: intent.contractVersion,
          action,
          resource: { kind: spec.resourceKind, id },
          command: input,
        });
        if (!parsed) fail('validation_failed');
        return {
          action,
          resource: { kind: spec.resourceKind, id },
          intent: parsed,
        } as SiteActionBatchItem;
      });
    },
    embeddedDigest(intent: StepUpChallengeInput): string | null {
      if (intent.action !== spec.action) return null;
      const command = intent.command as unknown as Record<string, unknown>;
      const digest = command?.[spec.embeddedDigestField];
      return typeof digest === 'string' ? digest : null;
    },
  }) : undefined;
  return Object.freeze({
    capability: (action: string) => actions.get(action)?.capability ?? null,
    volunteerAllowed: (action: string) => actions.get(action)?.volunteerAllowed === true,
    adminOnly: (action: string) => actions.get(action)?.adminOnly === true,
    requiresExistingTarget: (action: string) => actions.get(action)?.requiresExistingTarget === true,
    ...(batch ? { batch } : {}),
  });
}

/**
 * Parses the SITE_ACTION_POLICY environment value. Returns undefined for a
 * missing or malformed descriptor so site actions stay fail-closed instead of
 * breaking the identity Worker boot; identity-owned actions keep working.
 */
export function parseConfiguredSiteActionPolicy(raw: string | undefined | null): SiteActionPolicy | undefined {
  if (typeof raw !== 'string' || raw.trim() === '') return undefined;
  let value: unknown;
  try { value = JSON.parse(raw); } catch { return undefined; }
  const descriptor = parseSiteActionPolicyDescriptor(value);
  return descriptor ? createConfiguredSiteActionPolicy(descriptor) : undefined;
}
