// SITE_FEDERATION B1 (design freeze §3/§4): the console-self-management READ face.
// Platform self-management is admin-only (控制台总＝仅自管理＋Passport); the site
// decision still rides adminAuthorization, so a revoked/unbound principal 403s
// before any catalog fact is read. The module catalog below is a compile-time
// constant mirroring the production Dashboard modules (declarative plug-in within
// MODULARITY_PLAN:41 — no dynamic code, no arbitrary URLs); the endpoint patterns
// are the server-side declaration seam the client whitelist merges against.
// siteKey never rides a query parameter or header: these reads take no parameters
// and resolve every fact against the authenticated principal.
import type { Env, Hono } from 'hono';
import {
  COMMUNITY_CONTRACT_VERSION, CONSOLE_ENDPOINTS, SITE_FEDERATION_SCHEMA_VERSION, SITE_FEDERATION_VERSION_HEADER,
  parseAdminConsoleCatalog, parseAdminConsoleOverview,
} from '@lwcc/contracts/site-federation-v2';
import type {
  AdminConsoleCatalog, AdminConsoleModule, AdminConsoleOverview, EndpointMethod, EndpointPattern,
} from '@lwcc/contracts/site-federation-v2';
import { adminAuthorization, authenticate, requireOrigin, requireRole } from './authz.ts';
import type { AppDependencies } from './ports.ts';
import { fail } from '@lwcc/edge-core/errors';

const read = (pattern: string): EndpointPattern => ({ method: 'GET', pattern });
const write = (method: EndpointMethod, pattern: string): EndpointPattern => ({ method, pattern });

// Platform = console-self + Passport (users/identity-system/audit). First-station
// site modules are declared by the site registry and injected at the edge mount.
export const ADMIN_CONSOLE_MODULES: readonly AdminConsoleModule[] = Object.freeze([
  {
    id: 'console', scope: 'platform', group: '平台治理', label: '控制台自管理', english: 'CONSOLE SELF-MANAGEMENT',
    capabilities: ['grants:manage', 'audit:read'],
    endpoints: [read(CONSOLE_ENDPOINTS.sites), read(CONSOLE_ENDPOINTS.modules), read(CONSOLE_ENDPOINTS.overview)],
    settings: null, enabled: true,
  },
  {
    id: 'users', scope: 'platform', group: '平台治理', label: '用户状态', english: 'USER STATUS',
    capabilities: ['users:suspend', 'grants:manage'],
    endpoints: [read('/api/admin/users'), read('/api/admin/users/:id'),
      write('POST', '/api/admin/users/:id/ban'), write('POST', '/api/admin/users/:id/unban'),
      write('PUT', '/api/admin/users/:id/role'), write('PUT', '/api/admin/users/:id/grants'),
      read('/api/admin/operations/:operationId'), read('/api/admin/operations/by-key')],
    settings: null, enabled: true,
  },
  {
    id: 'identity-system', scope: 'platform', group: '平台治理', label: '身份系统', english: 'IDENTITY SYSTEM',
    capabilities: ['moderation:configure'],
    endpoints: [write('POST', '/api/admin/identity/system/passkey-reset')],
    settings: null, enabled: true,
  },
  {
    id: 'audit', scope: 'platform', group: '平台治理', label: '管理审计', english: 'ADMIN AUDIT',
    capabilities: ['audit:read'],
    endpoints: [read('/api/admin/audit')],
    settings: null, enabled: true,
  },
]);

function siteModules(deps: AppDependencies): readonly AdminConsoleModule[] {
  return (deps.siteConsoleModules ?? []).filter(module => module.scope === 'site');
}

// A site's module count is its manifest declaration projected onto the approved
// site catalog; an undeclared manifest ('{}', the production seed) runs the full
// site catalog. Unknown/platform ids never count (they are not site services).
function siteModuleCount(declared: readonly string[] | null, modules: readonly AdminConsoleModule[]): number {
  const ids = modules.map(module => module.id);
  const selected = [...new Set(declared ?? ids)];
  return selected.filter(id => ids.includes(id)).length;
}

async function consoleContext(deps: AppDependencies, request: Request) {
  const principal = await authenticate(deps, request);
  const snapshot = await adminAuthorization(deps, request, principal);
  requireRole(principal, ['admin']);
  if (request.headers.get('Sec-Fetch-Site') === 'cross-site') fail('forbidden');
  if (request.headers.has('Origin')) requireOrigin(deps.adminOrigin ? [deps.adminOrigin] : undefined, request.headers.get('Origin'));
  // No query parameter is admitted at all — the site decision is principal-only.
  if (new URL(request.url).searchParams.size) fail('validation_failed');
  return { principal, snapshot };
}

function dto<T>(value: T | null): T {
  if (value === null) fail('service_unavailable');
  return value;
}

function catalogFor(deps: AppDependencies, userId: string): AdminConsoleCatalog {
  const registry = deps.adminSites;
  if (!registry) fail('service_unavailable');
  const site = siteModules(deps);
  return {
    contractVersion: COMMUNITY_CONTRACT_VERSION,
    schemaVersion: SITE_FEDERATION_SCHEMA_VERSION,
    sites: registry.siteFacts(userId).map(fact => ({
      siteKey: fact.siteKey, label: fact.label, status: fact.status, authority: fact.authority,
      moduleCount: siteModuleCount(fact.modules, site), updatedAt: fact.updatedAt,
    })),
    modules: [...ADMIN_CONSOLE_MODULES, ...site],
  };
}

// Both read faces answer the full frozen catalog DTO: the contract freezes ONE
// catalog shape (sites + modules), so either endpoint parses with
// parseAdminConsoleCatalog and a consumer never needs a second fetch.
export async function readConsoleCatalog(deps: AppDependencies, request: Request): Promise<AdminConsoleCatalog> {
  const { principal } = await consoleContext(deps, request);
  return dto(parseAdminConsoleCatalog(catalogFor(deps, principal.userId)));
}

export async function readConsoleOverview(deps: AppDependencies, request: Request): Promise<AdminConsoleOverview> {
  const { principal } = await consoleContext(deps, request);
  const catalog = dto(parseAdminConsoleCatalog(catalogFor(deps, principal.userId)));
  return dto(parseAdminConsoleOverview({
    contractVersion: COMMUNITY_CONTRACT_VERSION,
    schemaVersion: SITE_FEDERATION_SCHEMA_VERSION,
    siteCount: catalog.sites.length,
    activeSiteCount: catalog.sites.filter(site => site.status === 'active').length,
    moduleCount: catalog.modules.length,
    pendingSiteCount: catalog.sites.filter(site => site.status === 'pending').length,
  }));
}

export function mountAdminConsoleRoutes<E extends Env>(app: Hono<E>, deps: AppDependencies): void {
  const headers = {
    'X-LWCC-Contract-Version': COMMUNITY_CONTRACT_VERSION,
    [SITE_FEDERATION_VERSION_HEADER]: SITE_FEDERATION_SCHEMA_VERSION,
  };
  app.get(CONSOLE_ENDPOINTS.sites, async c => c.json(await readConsoleCatalog(deps, c.req.raw), 200, headers));
  app.get(CONSOLE_ENDPOINTS.modules, async c => c.json(await readConsoleCatalog(deps, c.req.raw), 200, headers));
  app.get(CONSOLE_ENDPOINTS.overview, async c => c.json(await readConsoleOverview(deps, c.req.raw), 200, headers));
}
