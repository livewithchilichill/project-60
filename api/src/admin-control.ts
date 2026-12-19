import type { Env, Hono } from 'hono';
import {
  COMMUNITY_CONTRACT_VERSION, parseUserControlReceipt, parseGrantControlReceipt, parseReplaceUserGrantsCommand,
} from '@lwcc/contracts/v2';
import type { AdminCapability } from '@lwcc/contracts/v2';
import {
  decodeAdminUserQueryParameters, decodeAdminAuditQueryParameters, decodeAdminOperationLookupParameters,
  parseAdminUserList, parseAdminUserDetail, parseAdminAuditList, parseE6OperationStatus, parseUserRoleReceipt,
  parseModerationPolicyReceipt,
} from '@lwcc/contracts/admin-control-v2';
import type { AdminOperationLookup, E6Action } from '@lwcc/contracts/admin-control-v2';
import { parseStepUpChallengeInput } from '@lwcc/contracts/admin-step-up-v2';
import { COMMUNITY_CONTINUITY_HEADERS } from '@lwcc/contracts/community-session-v2';
import {
  authenticate, authenticateWrite, attachAdminSite, authorization, requireContinuity,
  requireRole, requireCapability, requireOrigin,
} from './authz.ts';
import type { AppDependencies, Principal } from './ports.ts';
import type { ControlActor, ControlIntent, ControlRepository, ControlReceipt } from './control-ports.ts';
import { fail } from '@lwcc/edge-core/errors';
import { identifier, readJson, validateIdempotencyKey } from '@lwcc/edge-core/validation';
import { resolveStepUpAuthorization } from './step-up.ts';

// Account-control and grant actions map to their capability; the remaining
// control-plane actions use the frozen capability of the same name. No
// site-specific action literal is needed here.
function controlCapability(action: E6Action): AdminCapability {
  if (action === 'users:ban' || action === 'users:unban') return 'users:suspend';
  if (action === 'grants:replace') return 'grants:manage';
  return action;
}

async function context(deps: AppDependencies, request: Request, write: boolean) {
  const principal = write ? await authenticateWrite(deps, request, 'admin') : await authenticate(deps, request);
  // BA4 §3: the site decision attaches to the plain authorization snapshot (the
  // continuity timing stays owned by the per-route continuity() helper, whose
  // ordering tolerates the deferred-reconcile epoch advance).
  const snapshot = await attachAdminSite(deps, await authorization(deps, principal), principal.userId);
  requireRole(principal, ['admin']);
  if (request.headers.get('Sec-Fetch-Site') === 'cross-site') fail('forbidden');
  if (!write && request.headers.has('Origin')) requireOrigin(deps.adminOrigin ? [deps.adminOrigin] : undefined, request.headers.get('Origin'));
  if (write && Object.values(COMMUNITY_CONTINUITY_HEADERS).some(header => !request.headers.has(header))) fail('validation_failed');
  return { principal: { ...principal, permissions: [...principal.permissions] }, snapshot };
}
type State = Awaited<ReturnType<typeof context>>;
type Acl = (state: State) => void;
function continuity(request: Request, state: State, accepted = false) {
  if (!accepted) return requireContinuity(request, state.principal, state.snapshot);
  // The accepted transaction may legitimately advance the authorization epoch.
  const headers = new Headers(request.headers);
  headers.delete(COMMUNITY_CONTINUITY_HEADERS.authzRevision);
  requireContinuity(new Request(request.url, { headers }), state.principal, state.snapshot);
}
function global(state: State, capability: AdminCapability) {
  if (requireCapability(state.snapshot, capability) !== null) fail('forbidden');
}
function usersAcl(state: State) {
  if (!state.snapshot.grants.some(grant => grant.performanceIds === null
    && (grant.capability === 'users:suspend' || grant.capability === 'grants:manage'))) fail('forbidden');
}
function actionAcl(lookup: AdminOperationLookup): Acl {
  const capability = controlCapability(lookup.action);
  return state => capability === 'performance:manage' && lookup.targetId !== null
    ? void requireCapability(state.snapshot, capability, lookup.targetId)
    : global(state, capability);
}
function actor(state: State): ControlActor {
  const { userId, role, sessionPublicId, iamRevision } = state.principal;
  return { userId, role, sessionPublicId, iamRevision, authzRevision: state.snapshot.authzRevision };
}
function sameIdentity(a: Principal, b: Principal) {
  return a.userId === b.userId && a.sessionPublicId === b.sessionPublicId && a.role === b.role
    && a.iamRevision === b.iamRevision && a.permissions.join(',') === b.permissions.join(',');
}
async function current(deps: AppDependencies, request: Request, before: State, write: boolean, acl: Acl, accepted = false) {
  const after = await context(deps, request, write);
  acl(after);
  continuity(request, after, accepted);
  if (!sameIdentity(before.principal, after.principal)
    || (accepted ? after.snapshot.authzRevision < before.snapshot.authzRevision
      : after.snapshot.authzRevision !== before.snapshot.authzRevision)) fail('identity_changed');
}
function repository(deps: AppDependencies): ControlRepository {
  if (!deps.adminControl?.repository) fail('service_unavailable');
  return deps.adminControl.repository;
}
async function ready(repo: ControlRepository, write: boolean) {
  if (!(await repo.readiness(write)).ready) fail('service_unavailable');
}
function noQuery(request: Request) {
  if (new URL(request.url).searchParams.size) fail('validation_failed');
}
function dto<T>(value: T | null): T {
  if (value === null) fail('service_unavailable');
  return value;
}

export async function readAdminUsers(deps: AppDependencies, request: Request, userId?: string) {
  const state = await context(deps, request, false);
  usersAcl(state);
  continuity(request, state);
  try {
    const repo = repository(deps);
    if (userId !== undefined) {
      userId = identifier(userId); noQuery(request);
      await ready(repo, false);
      return dto(parseAdminUserDetail(await repo.detail(actor(state), userId), userId));
    }
    const query = decodeAdminUserQueryParameters(new URL(request.url).searchParams);
    if (!query) fail('validation_failed');
    await ready(repo, false);
    return dto(parseAdminUserList(await repo.users(actor(state), query), query));
  } finally { await current(deps, request, state, false, usersAcl); }
}

export async function readAdminAudit(deps: AppDependencies, request: Request) {
  const state = await context(deps, request, false);
  const acl: Acl = value => global(value, 'audit:read'); acl(state); continuity(request, state);
  try {
    const query = decodeAdminAuditQueryParameters(new URL(request.url).searchParams);
    if (!query) fail('validation_failed');
    const repo = repository(deps); await ready(repo, false);
    return dto(parseAdminAuditList(await repo.audit(actor(state), query), query));
  } finally { await current(deps, request, state, false, acl); }
}

export async function readAdminOperation(deps: AppDependencies, request: Request, operationId?: string) {
  const state = await context(deps, request, false);
  const lookup = decodeAdminOperationLookupParameters(new URL(request.url).searchParams);
  if (!lookup) fail('validation_failed');
  const acl = actionAcl(lookup); acl(state); continuity(request, state);
  try {
    const locator = operationId === undefined ? { key: validateIdempotencyKey(request.headers.get('Idempotency-Key')) }
      : { operationId: identifier(operationId) };
    const repo = repository(deps); await ready(repo, false);
    return dto(parseE6OperationStatus(await repo.operation(actor(state), lookup, locator), { ...lookup, ...('operationId' in locator ? locator : {}) }));
  } finally { await current(deps, request, state, false, acl); }
}

function receipt(value: unknown, intent: ControlIntent): ControlReceipt {
  const result = intent.action === 'users:ban' || intent.action === 'users:unban' ? parseUserControlReceipt(value)
    : intent.action === 'grants:manage' ? parseUserRoleReceipt(value)
      : intent.action === 'grants:replace' ? parseGrantControlReceipt(value) : parseModerationPolicyReceipt(value);
  if (!result || result.action !== intent.action) fail('service_unavailable');
  if ('userId' in result) {
    if (intent.resource.kind !== 'user' || result.userId !== intent.resource.id) fail('service_unavailable');
  } else if (result.target.kind === 'performance') {
    if (intent.resource.kind !== 'performance' || result.target.performanceId !== intent.resource.id) fail('service_unavailable');
  } else if (intent.resource.kind !== 'system') fail('service_unavailable');
  if (intent.action === 'grants:manage' && 'requestedRole' in result && result.requestedRole !== intent.command.role) fail('service_unavailable');
  if (intent.action === 'grants:replace' && 'grants' in result) {
    const expected = intent.command.grants;
    if (result.grants.length !== expected.length || result.grants.some(grant => {
      const match = expected.find(item => item.capability === grant.capability);
      return !match || (grant.performanceIds === null ? match.performanceIds !== null
        : match.performanceIds === null || grant.performanceIds.length !== match.performanceIds.length
          || grant.performanceIds.some(id => !match.performanceIds!.includes(id)));
    })) fail('service_unavailable');
  }
  return result;
}

export async function executeAdminControl(deps: AppDependencies, request: Request, action: E6Action, targetId?: string) {
  if (action !== 'users:ban' && action !== 'users:unban' && action !== 'grants:manage' && action !== 'grants:replace') fail('validation_failed');
  const state = await context(deps, request, true);
  const lookup: AdminOperationLookup = { action, targetId: identifier(targetId) };
  const acl = actionAcl(lookup); acl(state); continuity(request, state);
  let accepted = false;
  try {
    noQuery(request);
    if (request.headers.get('X-LWCC-Contract-Version') !== COMMUNITY_CONTRACT_VERSION) fail('contract_mismatch');
    const intent = parseStepUpChallengeInput({ contractVersion: COMMUNITY_CONTRACT_VERSION, action,
      resource: { kind: 'user', id: lookup.targetId }, command: await readJson(request) }) as ControlIntent | null;
    if (!intent) fail('validation_failed');
    const key = validateIdempotencyKey(request.headers.get('Idempotency-Key'));
    const repo = repository(deps), who = actor(state);
    const prior = await repo.replay(who, intent, key);
    if (prior) return receipt(prior, intent);
    await ready(repo, true);
    if (intent.action === 'grants:replace') {
      const target = dto(parseAdminUserDetail(await repo.detail(who, intent.resource.id), intent.resource.id));
      if (!parseReplaceUserGrantsCommand(intent.command, target.role)) fail('validation_failed');
    }
    const proof = await resolveStepUpAuthorization(deps, request, intent, key);
    await current(deps, request, state, true, acl);
    const raw = await repo.execute(who, intent, key, proof);
    accepted = true;
    // BA-4 E-2 (freeze §9): engine-only immediate self-reconcile of the freshly
    // accepted outbox row. The trigger never rejects (the worker swallows dispatch
    // failures; the cron sweep retries sync_pending), so an accepted command's
    // receipt is never lost to a reconcile hiccup.
    await deps.controlReconcileTrigger?.(raw.operationId);
    // Deny/revocation facts are canonical immediately; refresh the owning
    // site's local subject projection before acknowledging so cross-subject
    // guards (for example restoring a banned author's content) see the ban
    // without waiting for that user's next request.
    if (intent.resource.kind === 'user') await deps.reconcileSubjectProjection?.(intent.resource.id);
    return receipt(raw, intent);
  } finally { await current(deps, request, state, true, acl, accepted); }
}

export function mountAdminControlRoutes<E extends Env>(app: Hono<E>, deps: AppDependencies): void {
  app.use('/api/admin/*', async (c, next) => { await next(); c.header('Cache-Control', 'no-store'); });
  app.get('/api/admin/users', async c => c.json(await readAdminUsers(deps, c.req.raw)));
  app.get('/api/admin/users/:id', async c => c.json(await readAdminUsers(deps, c.req.raw, c.req.param('id'))));
  app.get('/api/admin/audit', async c => c.json(await readAdminAudit(deps, c.req.raw)));
  app.get('/api/admin/operations/by-key', async c => c.json(await readAdminOperation(deps, c.req.raw)));
  app.get('/api/admin/operations/:operationId', async c => c.json(await readAdminOperation(deps, c.req.raw, c.req.param('operationId'))));
  app.post('/api/admin/users/:id/ban', async c => c.json(await executeAdminControl(deps, c.req.raw, 'users:ban', c.req.param('id'))));
  app.post('/api/admin/users/:id/unban', async c => c.json(await executeAdminControl(deps, c.req.raw, 'users:unban', c.req.param('id'))));
  app.put('/api/admin/users/:id/role', async c => c.json(await executeAdminControl(deps, c.req.raw, 'grants:manage', c.req.param('id'))));
  app.put('/api/admin/users/:id/grants', async c => c.json(await executeAdminControl(deps, c.req.raw, 'grants:replace', c.req.param('id'))));
}
