import { COMMUNITY_CONTRACT_VERSION, IAM_BRIDGE_VERSION, parseSessionIdentity, parseTrustedStepUpProof, ROLE_CAPABILITY_CEILINGS } from '@lwcc/contracts/v2';
import type { AdminCapability, Role } from '@lwcc/contracts/v2';
import { COMMUNITY_CONTINUITY_HEADERS } from '@lwcc/contracts/community-session-v2';
import { ApiFailure, fail } from './errors.ts';
import { ADMIN_CAPABILITIES } from './core-ports.ts';
import type {
  AdminSiteDescriptor, AuthorizationSnapshot, CoreDependencies, Principal,
} from './core-ports.ts';
import { isIdentifier } from './validation.ts';
import { validateSubjectSnapshotClaims } from './subject-snapshot.ts';
import type { SubjectSnapshotProjection, SubjectSnapshotResolver } from './subject-snapshot.ts';
import type { SiteActionPolicy } from './site-action-policy.ts';

/** Dependencies consumed by authorization: legacy repository or injected signed-snapshot ports. */
export type AuthorizationDependencies = CoreDependencies & {
  identityAuthorization?: SubjectSnapshotResolver;
  siteProjection?: SubjectSnapshotProjection;
  siteActionPolicy?: SiteActionPolicy;
};

export const STEP_UP_MAX_AGE_MS = 5 * 60 * 1000;
const COMMUNITY_PERMISSIONS = ['ugc:read', 'ugc:create', 'ugc:manage-own', 'ugc:moderate'] as const;
const authorizedRoles = new WeakMap<AuthorizationSnapshot, Role>();
const RESOURCE_CAPABILITIES: readonly AdminCapability[] = ['content:review', 'content:flag', 'content:hide', 'performance:manage'];

export async function authenticate(deps: CoreDependencies, request: Request): Promise<Principal> {
  if (!deps.iam) fail('service_unavailable');
  const principal = await deps.iam.authenticate(request);
  if (!principal) fail('unauthenticated');
  if (principal.active === false) fail('forbidden');
  if (principal.active !== true || principal.bridgeVersion !== IAM_BRIDGE_VERSION
      || !parseSessionIdentity({ user: { id: principal.userId, displayName: principal.displayName },
        sessionPublicId: principal.sessionPublicId, role: principal.role, iamRevision: principal.iamRevision })
      || /[\p{Cc}\p{Cf}]/u.test(principal.displayName)
      || !Number.isSafeInteger(principal.sessionExpiresAt) || principal.sessionExpiresAt < 0 || !Array.isArray(principal.permissions)
      || new Set(principal.permissions).size !== principal.permissions.length
      || principal.permissions.some((permission) => !COMMUNITY_PERMISSIONS.includes(permission as typeof COMMUNITY_PERMISSIONS[number]))
      || (principal.role === 'user' && principal.permissions.includes('ugc:moderate'))) fail('service_unavailable');
  if (principal.sessionExpiresAt <= (deps.now?.() ?? Date.now())) fail('unauthenticated');
  return principal;
}

export function requireExpectedUser(principal: Principal, expectedUserId: string | undefined): void {
  if (expectedUserId === undefined) return;
  if (!isIdentifier(expectedUserId)) fail('validation_failed');
  // This header only detects a client/account transition; it never provides an identity or permission.
  if (principal.userId !== expectedUserId) fail('identity_changed');
}

export function requireCommunityPermission(principal: Principal, permission: typeof COMMUNITY_PERMISSIONS[number]): void {
  if (!principal.permissions.includes(permission)) fail('forbidden');
}

export function requireRole(principal: Principal, roles: readonly Role[]): void {
  if (!roles.includes(principal.role)) fail('forbidden');
}

export function requireContinuity(request: Request, principal: Principal, snapshot: AuthorizationSnapshot): void {
  const fields = [
    [COMMUNITY_CONTINUITY_HEADERS.user, principal.userId, false],
    [COMMUNITY_CONTINUITY_HEADERS.session, principal.sessionPublicId, false],
    [COMMUNITY_CONTINUITY_HEADERS.iamRevision, String(principal.iamRevision), true],
    [COMMUNITY_CONTINUITY_HEADERS.authzRevision, String(snapshot.authzRevision), true],
  ] as const;
  const supplied = fields.map(([header, fact, numeric]) => {
    const value = request.headers.get(header);
    if (value !== null && (numeric ? !/^[1-9][0-9]*$/.test(value) || !Number.isSafeInteger(Number(value)) : !isIdentifier(value))) {
      fail('validation_failed');
    }
    return { value, fact };
  });
  if (supplied.some(({ value, fact }) => value !== null && value !== fact)) fail('identity_changed');
}

// BA4 §3: the resolved site rides a WeakMap side channel (the csrfProofs pattern)
// so the frozen snapshot/DTO shapes stay untouched until the site wire protocol
// is frozen by a dedicated card.
const adminSitesBySnapshot = new WeakMap<AuthorizationSnapshot, AdminSiteDescriptor>();
// SITE_FEDERATION B1 (§2.4): the full authorized SET rides the same side channel.
// The single-site entry above stays its first member, so every existing consumer
// keeps resolving exactly the site it resolved before.
const adminSiteSetsBySnapshot = new WeakMap<AuthorizationSnapshot, readonly AdminSiteDescriptor[]>();

export function adminSiteFor(snapshot: AuthorizationSnapshot): AdminSiteDescriptor | undefined {
  return adminSitesBySnapshot.get(snapshot);
}

export function adminSitesFor(snapshot: AuthorizationSnapshot): readonly AdminSiteDescriptor[] {
  return adminSiteSetsBySnapshot.get(snapshot) ?? [];
}

export async function privateAuthorization(deps: CoreDependencies, request: Request, principal: Principal): Promise<AuthorizationSnapshot> {
  // Community and admin surfaces share this fact resolution; the site decision
  // deliberately does NOT live here — ordinary community accounts must never be
  // subject to admin site membership (F-03: multi-site assemblies would 403
  // /api/community/* for plain users).
  const snapshot = await authorization(deps, principal);
  requireContinuity(request, principal, snapshot);
  return snapshot;
}

// BA4 §3 server side: the ADMIN-only authorization path. Every /api/admin/*
// surface (app.ts admin routes, admin-control context, appeals-admin) resolves
// through here so a site revocation lands as deny-first 403 before any admin
// read or write runs — including the admin-control routes that bypass
// privateAuthorization.
export async function adminAuthorization(deps: CoreDependencies, request: Request, principal: Principal): Promise<AuthorizationSnapshot> {
  const snapshot = await privateAuthorization(deps, request, principal);
  return attachAdminSite(deps, snapshot, principal.userId);
}

// Site gate for surfaces that own their continuity timing (admin-control's
// context resolves the snapshot BEFORE its own per-route continuity passes, so
// it takes authorization() + this attach instead of adminAuthorization — the
// deferred-reconcile epoch advance must not race a second continuity check).
// SITE_FEDERATION B1: a D1-backed registry loads its trusted facts here (awaited)
// before the decision, so a revocation never serves a stale grant.
export async function attachAdminSite(deps: CoreDependencies, snapshot: AuthorizationSnapshot, userId: string): Promise<AuthorizationSnapshot> {
  if (deps.adminSites) {
    await deps.adminSites.refresh?.();
    const sites = deps.adminSites.authorizedSites(userId);
    if (!sites.length) fail('forbidden');
    adminSiteSetsBySnapshot.set(snapshot, sites);
    adminSitesBySnapshot.set(snapshot, sites[0]);
  }
  return snapshot;
}

export function requireOrigin(origins: readonly string[] | undefined, origin: string | null): void {
  if (!origins?.length) fail('service_unavailable');
  if (!origin || origin === 'null' || !origins.includes(origin)) fail('forbidden');
  // Configuration must also be an exact serialized origin, never a URL prefix.
  try { if (new URL(origin).origin !== origin) fail('forbidden'); }
  catch { fail('forbidden'); }
}

// COMMUNITY_LAUNCH_FREEZE §2: the community browser faces are we (PUBLIC_ORIGIN)
// and the apex map (MAP_ORIGIN). Community-facing write/upload Origin guards accept
// both exact origins; with neither configured the guard stays fail-closed
// (service_unavailable), and assemblies without MAP_ORIGIN keep the historical
// single-origin behavior byte-for-byte.
export function communityBrowserOrigins(deps: CoreDependencies): string[] | undefined {
  const origins = [deps.publicOrigin, deps.mapOrigin].filter((origin): origin is string => Boolean(origin));
  return origins.length ? origins : undefined;
}

export async function authenticateWrite(deps: CoreDependencies, request: Request, area: 'community' | 'admin'): Promise<Principal> {
  const configuredOrigins = area === 'community' ? communityBrowserOrigins(deps)
    : deps.adminOrigin ? [deps.adminOrigin] : undefined;
  requireOrigin(configuredOrigins, request.headers.get('Origin'));
  const principal = await authenticate(deps, request);
  const token = request.headers.get('X-CSRF-Token');
  if (!token || token.length > 512) fail('forbidden');
  if (!deps.iam || !await deps.iam.verifyCsrf(principal, token)) fail('forbidden');
  return principal;
}

export async function authorization(deps: AuthorizationDependencies, principal: Principal): Promise<AuthorizationSnapshot> {
  let snapshot: Pick<AuthorizationSnapshot, 'denied' | 'canCreatePosts' | 'authzRevision' | 'grants'>;
  if (deps.identityAuthorization) {
    // Hybrid deny-first path: the canonical resolver reads fresh primary facts
    // and returns a short-lived signed snapshot bound to this live principal.
    let signed;
    let claims;
    try {
      signed = await deps.identityAuthorization.resolve(principal);
      claims = validateSubjectSnapshotClaims(signed, {
        subjectId: principal.userId,
        sessionPublicId: principal.sessionPublicId,
        role: principal.role,
        iamRevision: principal.iamRevision,
        sessionExpiresAt: principal.sessionExpiresAt,
      }, deps.now?.() ?? Date.now());
    } catch (error) {
      if (error instanceof ApiFailure) throw error;
      fail('service_unavailable');
    }
    if (deps.siteProjection) {
      // Reconcile the site-local projection before any deny/ceiling decision so
      // the very next request after a ban or revocation already carries the new
      // revision and local writes are rejected by projection mismatch.
      try { await deps.siteProjection.accept(signed); }
      catch (error) { if (error instanceof ApiFailure) throw error; fail('service_unavailable'); }
    }
    snapshot = {
      denied: claims.denied, canCreatePosts: claims.canCreatePosts,
      authzRevision: claims.authzRevision, grants: claims.grants,
    };
  } else {
    // Legacy fallback for isolated unit fixtures without an injected port.
    if (!deps.repository) fail('service_unavailable');
    const legacy = await deps.repository.getAuthorization(principal.userId, principal.sessionPublicId);
    if (!legacy || legacy.userId !== principal.userId || legacy.sessionPublicId !== principal.sessionPublicId
        || typeof legacy.denied !== 'boolean' || typeof legacy.canCreatePosts !== 'boolean'
        || !Number.isSafeInteger(legacy.authzRevision) || legacy.authzRevision < 1 || !Array.isArray(legacy.grants)
        || legacy.grants.some((grant) => !grant || !ADMIN_CAPABILITIES.includes(grant.capability)
          || (grant.performanceIds !== null && (!Array.isArray(grant.performanceIds)
            || new Set(grant.performanceIds).size !== grant.performanceIds.length
            || grant.performanceIds.some((id: unknown) => typeof id !== 'string' || !isIdentifier(id))
            || (!RESOURCE_CAPABILITIES.includes(grant.capability) && grant.performanceIds.length > 0))))
        || new Set(legacy.grants.map((grant) => grant.capability)).size !== legacy.grants.length) fail('service_unavailable');
    snapshot = legacy;
  }
  if (snapshot.denied) fail('forbidden');
  const ceiling = ROLE_CAPABILITY_CEILINGS[principal.role];
  if (!ceiling) fail('service_unavailable');
  const effective: AuthorizationSnapshot = {
    userId: principal.userId, sessionPublicId: principal.sessionPublicId, denied: false,
    canCreatePosts: snapshot.canCreatePosts && principal.permissions.includes('ugc:create'),
    authzRevision: snapshot.authzRevision,
    grants: snapshot.grants.filter((grant) => ceiling.includes(grant.capability)).map((grant) => ({
      capability: grant.capability, performanceIds: grant.performanceIds === null ? null : [...grant.performanceIds],
    })),
  };
  authorizedRoles.set(effective, principal.role);
  return effective;
}

export function requireCapability(snapshot: AuthorizationSnapshot, capability: AdminCapability, performanceId?: string): readonly string[] | null {
  const role = authorizedRoles.get(snapshot);
  if (!role || !ROLE_CAPABILITY_CEILINGS[role].includes(capability)) fail('forbidden');
  const grants = snapshot.grants.filter((grant) => grant.capability === capability);
  if (!grants.length) fail('forbidden');
  if (grants.some((grant) => grant.performanceIds === null)) return null;
  const scope = [...new Set(grants.flatMap((grant) => grant.performanceIds ?? []))];
  if (!scope.length || (performanceId !== undefined && !scope.includes(performanceId))) fail('forbidden');
  return scope;
}

export function requireAdmin(snapshot: AuthorizationSnapshot): void {
  const role = authorizedRoles.get(snapshot);
  if (role !== 'admin' && role !== 'volunteer') fail('forbidden');
  if (!snapshot.grants.some((grant) => grant.performanceIds === null || grant.performanceIds.length)) fail('forbidden');
}

export function hasScopeForPerformance(snapshot: AuthorizationSnapshot, capability: AdminCapability, performanceId?: string): boolean {
  try {
    requireCapability(snapshot, capability, performanceId);
    return true;
  } catch (error) {
    if (error instanceof ApiFailure && error.code === 'forbidden') return false;
    throw error;
  }
}

export function requireIdentitySystemAuthority(principal: Principal, snapshot: AuthorizationSnapshot): void {
  requireRole(principal, ['admin']);
  requireAdmin(snapshot);
}

export async function authorizePassportSettings<Db>(deps: CoreDependencies & { db?: Db }, request: Request, write: boolean) {
  const site = request.headers.get('Sec-Fetch-Site');
  if (site !== null && site !== 'same-origin' && site !== 'none') fail('forbidden');
  if (!write && request.headers.has('Origin')) {
    requireOrigin(deps.adminOrigin ? [deps.adminOrigin] : undefined, request.headers.get('Origin'));
  }
  const principal = write ? await authenticateWrite(deps, request, 'admin') : await authenticate(deps, request);
  requireRole(principal, ['admin']);
  if (request.headers.get('X-LWCC-Contract-Version') !== COMMUNITY_CONTRACT_VERSION) fail('contract_mismatch');
  requireIdentitySystemAuthority(principal, await adminAuthorization(deps, request, principal));
  if (!deps.db) fail('service_unavailable');
  return { db: deps.db, actorId: principal.userId };
}

export function requireStepUp(principal: Principal, snapshot: AuthorizationSnapshot, now: number, expectedAction: string): void {
  if (typeof expectedAction !== 'string' || !/^[a-z][a-z0-9:_-]{0,127}$/.test(expectedAction)) fail('service_unavailable');
  const proof = parseTrustedStepUpProof(principal.stepUp);
  if (!proof || proof.userId !== principal.userId || proof.sessionPublicId !== principal.sessionPublicId
      || proof.action !== expectedAction || proof.authzRevision !== snapshot.authzRevision
      || proof.role !== principal.role || proof.iamRevision !== principal.iamRevision || proof.expiresAt > principal.sessionExpiresAt
      || !Number.isFinite(proof.verifiedAt) || !Number.isFinite(proof.expiresAt)
      || proof.verifiedAt > now || proof.verifiedAt < now - STEP_UP_MAX_AGE_MS
      || proof.expiresAt <= now || proof.expiresAt > proof.verifiedAt + STEP_UP_MAX_AGE_MS) fail('step_up_required');
}
