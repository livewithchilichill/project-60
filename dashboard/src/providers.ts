import type { AccessControlProvider, AuthProvider, BaseRecord, DataProvider } from '@refinedev/core';
import { AdminApiError, LOGIN_PATH, object } from './api.ts';
import type { AdminClient } from './api.ts';
import type { AdminSession } from './session.ts';
import { canAccess } from './authorization.ts';
import { createDashboardDataPlane } from './dashboard-module.ts';
import type { DashboardRegistry } from './dashboard-module.ts';

// Shell 职责的三个 Refine provider：auth/accessControl 属于会话与权限展示，保留在
// 本文件；dataProvider 只按注册表分发到模块 dataHandler，不再持有任何领域分支。

export { canAccess, RESOURCES } from './authorization.ts';

function denied(message = '此操作未在管理台中开放。'): never { throw new AdminApiError(403, 'forbidden', message); }
function unavailable(message: string): never { throw new AdminApiError(503, 'service_unavailable', message); }

export function createAuthProvider(session: AdminSession, loginPath: string | null = LOGIN_PATH): AuthProvider {
  const loginRedirect = loginPath === null ? {} : { redirectTo: loginPath };
  const passportNotReady = 'Passport 未就绪，当前没有可用的账户入口。';
  return {
    login: async () => loginPath === null
      ? { success: false, error: new AdminApiError(503, 'service_unavailable', passportNotReady) }
      : { success: true, ...loginRedirect },
    logout: async () => ({
      success: false,
      error: new AdminApiError(503, 'service_unavailable', loginPath === null
        ? passportNotReady : '请到 Passport 账户入口管理或退出会话。'),
    }),
    check: async () => {
      // Refine checks on mount; rotating here would unmount and remount this same query tree forever.
      try {
        const context = await session.readContext();
        context.assertCurrent();
        return { authenticated: true };
      }
      catch (error) {
        const apiError = error as AdminApiError;
        return { authenticated: false, error: apiError, ...(apiError.statusCode === 401 ? { ...loginRedirect, logout: true } : {}) };
      }
    },
    getIdentity: () => session.identity(),
    getPermissions: async () => (await session.identity()).capabilities,
    onError: async (error) => {
      // Old operation errors must not invalidate a newer operator.
      if (error.code === 'session_changed') return { logout: false, error };
      if (typeof error.privateEpoch === 'number' && error.privateEpoch !== session.getSnapshot().epoch) return { logout: false, error };
      if (error.statusCode === 401 || error.statusCode === 403 && error.code === 'forbidden') {
        session.invalidate(error);
        return { logout: error.statusCode === 401, ...(error.statusCode === 401 ? loginRedirect : {}), error };
      }
      return { logout: false, error };
    },
  };
}

export function createAccessControlProvider(session: AdminSession, registry?: Pick<DashboardRegistry, 'modules'>): AccessControlProvider {
  return {
    can: async ({ resource, action, params }) => {
      try {
        const context = await session.readContext();
        const can = canAccess(context.identity, resource, action, params?.target, registry?.modules);
        context.assertCurrent();
        return { can, reason: can ? undefined : '角色、授权范围或当前内容状态不允许此操作。' };
      } catch { return { can: false, reason: '请先完成管理身份验证。' }; }
    },
    options: { buttons: { enableAccessControl: true, hideIfUnauthorized: true } },
  };
}

export function createDataProvider(client: AdminClient, session: AdminSession, registry: DashboardRegistry): DataProvider {
  const plane = createDashboardDataPlane(client, session, registry.modules);
  function resolveDataModule(resource: string) {
    const definition = registry.dataModule(resource);
    // 未知资源与显式禁用模块在请求入口一致收敛（403 forbidden）。
    if (!definition) denied('该资源未在管理台白名单中。');
    return definition;
  }
  return {
    getApiUrl: () => '/api/admin',
    getList: async <T extends BaseRecord = BaseRecord>({ resource, pagination, filters, sorters, meta }: Parameters<DataProvider['getList']>[0]) => {
      const definition = resolveDataModule(resource);
      // SITE-FEDERATION §3：站点门仅施加于 site 模块；平台（控制台自管理＋Passport）读取
      // 不随活动站点撤销而收敛（平台注册表常驻）。
      if (definition.scope === 'site') registry.assertSiteAuthorized();
      const listHandler = registry.runtime(definition.id)!.dataHandler.getList;
      if (!listHandler) {
        await plane.authorize(definition.id);
        unavailable('该工作区读取服务尚未接入，等待对应领域端点冻结。');
      }
      const result = await listHandler({ resource, pagination, filters: filters ?? [], sorters: sorters ?? [], meta }, plane);
      return { ...result, data: result.data as unknown as T[], total: result.total };
    },
    getOne: async <T extends BaseRecord = BaseRecord>({ resource, id, meta }: Parameters<DataProvider['getOne']>[0]) => {
      const definition = resolveDataModule(resource);
      if (definition.scope === 'site') registry.assertSiteAuthorized();
      const detailHandler = registry.runtime(definition.id)!.dataHandler.getOne;
      if (detailHandler) {
        const result = await detailHandler({ resource, id: id as string, meta }, plane);
        return { ...result, data: result.data as unknown as T };
      }
      const target = plane.safeId(id);
      await plane.authorize(definition.id, { performanceId: target });
      unavailable('该资源详情读取服务尚未接入。');
    },
    create: async () => denied('请使用已登记的领域命令，通用创建已关闭。'),
    update: async () => denied('请使用已登记的领域命令，通用字段修改已关闭。'),
    deleteOne: async () => denied('通用删除已关闭。'),
    custom: async <T extends BaseRecord = BaseRecord>({ url, method, payload, headers, query, meta }: Parameters<NonNullable<DataProvider['custom']>>[0]) => {
      const empty = (value: unknown) => value === undefined || object(value) && Reflect.ownKeys(value).length === 0;
      const handle = object(payload) && Reflect.ownKeys(payload).length === 1 && typeof payload.handle === 'string'
        ? payload.handle : null;
      if (!registry.commandUrls().includes(url) || method !== 'post' || !empty(headers) || !empty(query) || !empty(meta)
        || handle === null) denied();
      // 站点门仅施加于 site 模块持有的命令；平台命令不随活动站点撤销收敛。
      const owner = registry.modules.find(module => (module.commands ?? []).includes(url));
      if (owner?.scope === 'site') registry.assertSiteAuthorized();
      const runtime = registry.commandTarget(url);
      const executeCommand = runtime?.dataHandler.executeCommand;
      if (runtime === null || executeCommand === undefined) unavailable('领域命令 transport 尚未装配。');
      const receipt = await executeCommand(url, handle);
      return { data: receipt as unknown as T };
    },
  };
}
