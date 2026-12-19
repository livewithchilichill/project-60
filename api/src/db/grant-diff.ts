import { COMMUNITY_IDENTIFIER_PATTERN, parseRole, ROLE_CAPABILITY_CEILINGS } from '@lwcc/contracts/v2';
import type { AdminCapability, Role } from '@lwcc/contracts/v2';
import type { CapabilityGrant } from '../ports.ts';
import { fail } from '@lwcc/edge-core/errors';
import { HENGSHAN_PARK_SITE_KEY } from '@lwcc/identity-protocol/site-key';

type Database = D1Database | D1DatabaseSession;
const scopedCapabilities: readonly AdminCapability[] = ['content:review', 'content:flag', 'content:hide', 'performance:manage'];
const SITE_KEY = HENGSHAN_PARK_SITE_KEY;

function grantsByCapability(grants: readonly CapabilityGrant[]): Map<AdminCapability, CapabilityGrant> {
  if (!Array.isArray(grants)) fail('validation_failed');
  const result = new Map<AdminCapability, CapabilityGrant>();
  for (const grant of grants) {
    if (!grant || typeof grant !== 'object' || Array.isArray(grant)
      || Reflect.ownKeys(grant).length !== 2 || !Object.hasOwn(grant, 'capability') || !Object.hasOwn(grant, 'performanceIds')
      || !ROLE_CAPABILITY_CEILINGS.admin.includes(grant.capability) || result.has(grant.capability)) fail('validation_failed');
    const ids = grant.performanceIds;
    if (ids !== null) {
      if (!scopedCapabilities.includes(grant.capability) || !Array.isArray(ids)) fail('validation_failed');
      const seen = new Set<string>();
      for (const id of ids) {
        if (typeof id !== 'string' || !COMMUNITY_IDENTIFIER_PATTERN.test(id) || seen.has(id)) fail('validation_failed');
        seen.add(id);
      }
    }
    result.set(grant.capability, { capability: grant.capability, performanceIds: ids === null ? null : [...ids].sort() });
  }
  return result;
}

/** Build statements only; the caller owns the trusted Role lookup and the complete D1 acceptance transaction. */
export function grantDiffStatements(
  db: Database, userId: string, current: readonly CapabilityGrant[], desired: readonly CapabilityGrant[], role: Role,
): D1PreparedStatement[] {
  if (!parseRole(role) || typeof userId !== 'string' || !COMMUNITY_IDENTIFIER_PATTERN.test(userId)) fail('validation_failed');
  const before = grantsByCapability(current);
  const after = grantsByCapability(desired);
  for (const capability of after.keys()) {
    if (!ROLE_CAPABILITY_CEILINGS[role].includes(capability)) fail('validation_failed');
  }
  const statements: D1PreparedStatement[] = [];
  const capabilities = [...new Set([...before.keys(), ...after.keys()])].sort();
  for (const capability of capabilities) {
    const oldGrant = before.get(capability);
    const newGrant = after.get(capability);
    if (!newGrant) {
      statements.push(db.prepare('DELETE FROM community_capability_grants WHERE user_id=? AND capability=?').bind(userId, capability));
      continue;
    }
    if (!oldGrant) {
      statements.push(db.prepare('INSERT INTO community_capability_grants(user_id,capability,global_scope) VALUES(?,?,?)')
        .bind(userId, capability, newGrant.performanceIds === null ? 1 : 0));
    } else if (oldGrant.performanceIds !== null) {
      for (const id of oldGrant.performanceIds) {
        if (newGrant.performanceIds === null || !newGrant.performanceIds.includes(id)) {
          statements.push(db.prepare('DELETE FROM site_grant_scopes WHERE site_key=? AND user_id=? AND capability=? AND resource_id=?')
            .bind(SITE_KEY, userId, capability, id));
        }
      }
    }
    if (oldGrant && (oldGrant.performanceIds === null) !== (newGrant.performanceIds === null)) {
      statements.push(db.prepare('UPDATE community_capability_grants SET global_scope=? WHERE user_id=? AND capability=?')
        .bind(newGrant.performanceIds === null ? 1 : 0, userId, capability));
    }
    for (const id of newGrant.performanceIds ?? []) {
      if (!oldGrant || oldGrant.performanceIds === null || !oldGrant.performanceIds.includes(id)) {
        statements.push(db.prepare('INSERT INTO site_grant_scopes(site_key,user_id,capability,resource_id) VALUES(?,?,?,?)')
          .bind(SITE_KEY, userId, capability, id));
      }
    }
  }
  return statements;
}

/** A target Role can only retain or remove existing grants; upgrading never creates grants. */
export function roleGrantCeilingStatements(
  db: Database, userId: string, current: readonly CapabilityGrant[], role: Role,
): D1PreparedStatement[] {
  if (!parseRole(role)) fail('validation_failed');
  const validated = [...grantsByCapability(current).values()];
  const desired = validated.filter(grant => ROLE_CAPABILITY_CEILINGS[role].includes(grant.capability));
  return grantDiffStatements(db, userId, validated, desired, role);
}
