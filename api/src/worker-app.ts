// Identity-only HTTP application for the standalone project-60 Worker.
// It mounts identity, Passport admin, platform control and Step-Up issuance
// routes; first-station admin APIs are reached over HENGSHAN_SERVICE instead.
import { Hono } from 'hono';
import { secureHeaders } from 'hono/secure-headers';
import { parseAdminIdentity } from '@lwcc/contracts/v2';
import { ApiFailure, errorResponse, fail, unavailable } from '@lwcc/edge-core/errors';
import { adminAuthorization, authenticate, requireAdmin, requireRole } from './authz.ts';
import { adminCsrf, adminStepUpReadiness, createAdminStepUp, verifyAdminStepUp } from './step-up.ts';
import { mountAdminConsoleRoutes } from './admin-console.ts';
import { mountAdminCapRoutes } from './admin-cap.ts';
import { mountAdminPassportGalleryRoutes } from './passport-gallery.ts';
import { mountAdminPassportBiliAuthRoutes } from './passport-bili-auth.ts';
import { mountAdminPassportTosRoutes } from './passport-tos.ts';
import { mountAdminPassportUsersRoutes } from './admin-passport-users.ts';
import { mountIdentityRoutes } from './identity-http.ts';
import { mountAdminControlRoutes } from './admin-control.ts';
import { reconcileControl } from './control-reconcile.ts';
import type { AppDependencies } from './ports.ts';

type Environment = { Variables: { requestId: string } };

export function createProject60WorkerApp(dependencies: AppDependencies = {}) {
  const deps: AppDependencies = { ...dependencies };
  const app = new Hono<Environment>();
  app.use('*', async (c, next) => {
    c.set('requestId', crypto.randomUUID());
    await next();
    c.header('X-Request-Id', c.get('requestId'));
    if (!c.res.headers.has('Cache-Control')) c.header('Cache-Control', 'no-store');
  });
  app.use('*', secureHeaders({
    contentSecurityPolicy: {
      defaultSrc: ["'none'"], baseUri: ["'none'"], frameAncestors: ["'none'"], formAction: ["'none'"],
    },
  }));
  app.onError((error, c) => {
    const path = new URL(c.req.url).pathname;
    const control = /^\/api\/admin\/(?:users(?:\/|$)|operations(?:\/|$)|audit$|policies\/moderation$|\x70erformances\/[^/]+\/policy$)/.test(path);
    if (control && deps.adminControlConfigurationReason && error instanceof ApiFailure && error.code === 'service_unavailable') {
      try {
        unavailable(deps.adminControlConfigurationReason);
      } catch (failure) {
        return errorResponse(failure, c.get('requestId'));
      }
    }
    return errorResponse(error, c.get('requestId'));
  });
  app.notFound((c) => errorResponse(new ApiFailure('not_found'), c.get('requestId')));

  mountAdminConsoleRoutes(app, deps);
  mountAdminCapRoutes(app, deps);
  mountAdminPassportGalleryRoutes(app, deps);
  mountAdminPassportBiliAuthRoutes(app, deps);
  mountAdminPassportTosRoutes(app, deps);
  mountAdminPassportUsersRoutes(app, deps);
  for (const mountProxy of deps.adminProxyPlugins ?? []) mountProxy(app, deps);

  app.get('/api/admin/me', async (c) => {
    const principal = await authenticate(deps, c.req.raw);
    const snapshot = await adminAuthorization(deps, c.req.raw, principal);
    requireRole(principal, ['volunteer', 'admin']);
    requireAdmin(snapshot);
    const grants = snapshot.grants.filter((grant) => grant.performanceIds === null || grant.performanceIds.length > 0);
    const identity = parseAdminIdentity({
      user: { id: principal.userId, displayName: principal.displayName }, sessionPublicId: principal.sessionPublicId,
      role: principal.role, iamRevision: principal.iamRevision,
      capabilities: grants.map((grant) => grant.capability), grants,
      authzRevision: snapshot.authzRevision, stepUpExpiresAt: null,
    });
    if (!identity) fail('service_unavailable');
    return c.json(identity);
  });
  app.get('/api/admin/csrf', async c => c.json(await adminCsrf(deps, c.req.raw)));
  app.get('/api/admin/step-up/readiness', async c => c.json(await adminStepUpReadiness(deps, c.req.raw)));
  app.post('/api/admin/step-up/challenges', async c => c.json(await createAdminStepUp(deps, c.req.raw)));
  app.post('/api/admin/step-up/verify-password', async c => c.json(await verifyAdminStepUp(deps, c.req.raw)));

  if (deps.identityRuntime) mountIdentityRoutes(app, deps);
  if (deps.adminControl) mountAdminControlRoutes(app, deps);
  if (deps.adminControlReconcile) app.post('/internal/admin/user-controls/reconcile', c => reconcileControl(deps, c.req.raw));
  return app;
}
