// BA4 §3「Dashboard 的单面板与站点边界」server side: the trusted site registry and
// the account→site authorization decision. The siteKey NEVER rides a query
// parameter, header or performanceIds — it resolves from this trusted registry
// against the authenticated principal. Production registers ONLY Lw/CC (every
// admin principal is authorized on it, so the decision is invisible to the frozen
// request shapes); a second site exists only in test assemblies, where the
// registry injects explicit principal→site bindings and revocation answers 403.
//
// SITE_FEDERATION B1 (design freeze §4): the trusted facts persist in D1 (0030
// sites/site_membership). createD1AdminSiteRegistry reads them per request and
// falls back to the compile-time production seed when the table is absent/empty.
// The decision API is unchanged (deny-first 403); authorizedSites exposes the full
// authorized SET for the multi-site console, and siteFacts carries the read-only
// console-self-management projection. Delegated grant EXECUTION stays P2.
import { fail, unavailable } from '@lwcc/edge-core/errors';
import { parseSiteManifest } from '@lwcc/contracts/site-federation-v2';
import type { AdminSiteDescriptor, AdminSiteFact, AdminSiteRegistry } from '@lwcc/edge-core/core-ports';
import type { SiteAuthority, SiteMembership, SiteStatus } from '@lwcc/contracts/site-federation-v2';
export type { AdminSiteDescriptor, AdminSiteFact, AdminSiteRegistry };


// Production: exactly one site. The key mirrors the Dashboard assembly's
// PRODUCTION_SITE_KEY so both sides resolve the same trusted fact.
export const PRODUCTION_ADMIN_SITE: AdminSiteDescriptor = { siteKey: 'lwcc', label: 'Live with ChiliChill' };

// The compile-time seed's declared update instant mirrors migration 0030's
// production row, so a registry without D1 answers the console read face with the
// same fact rather than a fabricated "now".
const SEED_UPDATED_AT_MS = 1763800000000;
const SEED_UPDATED_AT = new Date(SEED_UPDATED_AT_MS).toISOString();

// SITE_FEDERATION B1: the console-self-management read projection of a registered
// site. `authority` is the principal's site_membership authority (null = no
// explicit row, e.g. the production implicit grant); `modules` is the site
// manifest's declared module ids (null = undeclared, the console then projects the
// default site catalog). Neither field is an authorization input.


export function createAdminSiteRegistry(
  sites: readonly AdminSiteDescriptor[],
  bindings: readonly { siteKey: string; userIds: readonly string[] }[] = [],
): AdminSiteRegistry {
  const registered = new Map(sites.map(site => [site.siteKey, site]));
  const membership = new Map<string, Set<string>>(
    bindings.map(binding => [binding.siteKey, new Set(binding.userIds)]),
  );
  // Whether the implicit single-site grant applies: it must survive only while
  // the registered set still contains the original implicit site (a revoke that
  // empties or replaces the registry must not silently re-grant it).
  const implicitSingleSite = sites.length === 1 && bindings.length === 0;
  const authorizedSites = (userId: string): readonly AdminSiteDescriptor[] => {
    // Production shape: one registered site, no explicit bindings — every admin
    // principal is authorized on it (the decision is invisible to the frozen
    // request shapes). Multi-site assemblies (test factories) require explicit
    // membership on a registered site; anything else is deny-first 403.
    if (implicitSingleSite && registered.has(sites[0].siteKey)) return [sites[0]];
    const authorized: AdminSiteDescriptor[] = [];
    for (const [siteKey, userIds] of membership) {
      if (userIds.has(userId) && registered.has(siteKey)) authorized.push(registered.get(siteKey)!);
    }
    return authorized;
  };
  return {
    list: () => [...registered.values()],
    authorizedSites,
    authorize: (userId: string): AdminSiteDescriptor => {
      const authorized = authorizedSites(userId);
      if (!authorized.length) fail('forbidden');
      return authorized[0];
    },
    revoke: (siteKey: string): void => { registered.delete(siteKey); },
    siteFacts: (userId: string): readonly AdminSiteFact[] => [...registered.values()].map(site => ({
      siteKey: site.siteKey,
      label: site.label,
      status: 'active' as SiteStatus,
      // Compile-time bindings carry no authority column; an explicit binding is
      // site access ('member', the 0030 column default), the implicit grant none.
      authority: membership.get(site.siteKey)?.has(userId) ? 'member' as SiteAuthority : null,
      modules: null,
      updatedAt: SEED_UPDATED_AT,
    })),
  };
}

export function productionAdminSiteRegistry(): AdminSiteRegistry {
  return createAdminSiteRegistry([PRODUCTION_ADMIN_SITE]);
}

// ── D1-backed trusted registry (SITE_FEDERATION B1, migration 0030) ──
interface SiteRow {
  readonly site_key: string;
  readonly label: string;
  readonly status: SiteStatus;
  readonly manifest_json: string;
  readonly updated_at_ms: number;
}

const SITE_STATUSES: readonly SiteStatus[] = ['active', 'pending', 'revoked'];

function declaredModules(siteKey: string, manifestJson: string): readonly string[] | null {
  // The manifest is data, not code: only a fully valid frozen manifest FOR THIS
  // site declares modules. '{}' (the production seed), a malformed row and a
  // manifest naming another site stay undeclared.
  try {
    const manifest = parseSiteManifest(JSON.parse(manifestJson));
    return manifest && manifest.siteKey === siteKey ? manifest.modules : null;
  } catch { return null; }
}

// A per-request instance: the loaded rows are THIS request's trusted snapshot, so
// no cross-request cache can serve a stale grant. Every authorization path awaits
// refresh() before deciding; before the first load the compile-time seed answers.
export function createD1AdminSiteRegistry(db: D1Database, fallback: AdminSiteRegistry): AdminSiteRegistry {
  let rows: readonly SiteRow[] | null = null;
  let members: readonly SiteMembership[] = [];
  const revoked = new Set<string>();

  async function refresh(): Promise<void> {
    const primary = db.withSession('first-primary');
    let siteRows: SiteRow[];
    try {
      siteRows = (await primary.prepare(
        'SELECT site_key, label, status, manifest_json, updated_at_ms FROM sites ORDER BY site_key',
      ).all<SiteRow>()).results ?? [];
    } catch (error) {
      // The site registry is additive: a database without 0030 keeps the
      // compile-time production seed. Any other read failure deny-closes (503).
      if (/no such (table|column)/i.test(String(error))) { rows = null; members = []; return; }
      unavailable('database_unavailable');
    }
    if (!siteRows.length) { rows = null; members = []; return; }
    if (siteRows.some(row => !SITE_STATUSES.includes(row.status) || typeof row.site_key !== 'string'
      || typeof row.label !== 'string' || !Number.isSafeInteger(row.updated_at_ms) || row.updated_at_ms < 0)) {
      unavailable('schema_missing_or_incompatible');
    }
    let memberRows: { site_key: string; user_id: string; authority: SiteAuthority }[];
    try {
      memberRows = (await primary.prepare(
        'SELECT site_key, user_id, authority FROM site_membership ORDER BY site_key, user_id',
      ).all<{ site_key: string; user_id: string; authority: SiteAuthority }>()).results ?? [];
    } catch {
      // sites exists but its membership table does not: an incomplete migration is
      // never silently treated as "no bindings" (that would re-enable the implicit
      // grant on a multi-site database).
      unavailable('schema_missing_or_incompatible');
    }
    if (memberRows.some(row => !['member', 'admin'].includes(row.authority))) unavailable('schema_missing_or_incompatible');
    rows = siteRows;
    members = memberRows.map(row => ({ siteKey: row.site_key, userId: row.user_id, authority: row.authority }));
    revoked.clear();
  }

  const descriptor = (row: SiteRow): AdminSiteDescriptor => ({ siteKey: row.site_key, label: row.label });
  const statusOf = (row: SiteRow): SiteStatus => (revoked.has(row.site_key) ? 'revoked' : row.status);
  const activeRows = (): readonly SiteRow[] => (rows ?? []).filter(row => statusOf(row) === 'active');
  // The production implicit single-site grant survives while the single ACTIVE
  // registered site matches the compile-time seed site and the principal holds
  // no explicit membership bound to a non-active (pending/revoked) site. Adding
  // a pending/revoked second row must not lock out existing unbound admins,
  // while explicit members of pending/revoked sites remain deny-closed.
  const implicitRow = (userId: string): SiteRow | null => {
    const seed = fallback.list();
    const active = activeRows();
    if (rows === null || active.length !== 1 || seed.length !== 1 || active[0].site_key !== seed[0].siteKey) {
      return null;
    }
    if (members.some(member => member.userId === userId && member.siteKey !== active[0].site_key)) {
      return null;
    }
    return active[0];
  };
  const authorizedSites = (userId: string): readonly AdminSiteDescriptor[] => {
    if (rows === null) return fallback.authorizedSites(userId);
    const matched = activeRows().filter(row => members.some(member => member.siteKey === row.site_key && member.userId === userId));
    if (matched.length) return matched.map(descriptor);
    const implicit = implicitRow(userId);
    return implicit ? [descriptor(implicit)] : [];
  };
  return {
    refresh,
    list: () => (rows === null ? fallback.list() : rows.map(descriptor)),
    authorizedSites,
    authorize: (userId: string): AdminSiteDescriptor => {
      const authorized = authorizedSites(userId);
      if (!authorized.length) fail('forbidden');
      return authorized[0];
    },
    // B1 owns no durable site-lifecycle write face (zero-code onboarding is P2);
    // revoke marks the loaded snapshot revoked so the remainder of this request
    // deny-closes, exactly like the compile-time registry's revoke.
    revoke: (siteKey: string): void => {
      if (rows === null) { fallback.revoke(siteKey); return; }
      revoked.add(siteKey);
    },
    siteFacts: (userId: string): readonly AdminSiteFact[] => {
      if (rows === null) return fallback.siteFacts(userId);
      return rows.map(row => ({
        siteKey: row.site_key,
        label: row.label,
        status: statusOf(row),
        authority: members.find(member => member.siteKey === row.site_key && member.userId === userId)?.authority ?? null,
        modules: declaredModules(row.site_key, row.manifest_json),
        updatedAt: new Date(row.updated_at_ms).toISOString(),
      }));
    },
  };
}
