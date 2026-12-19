import type { AdminPasskeyResetReceipt } from '@lwcc/contracts/admin-step-up-v2';
import { object } from '../../api.ts';
import { PASSPORT_USERS_PATH, SITE_SCOPES_PATH, invalidPassportResponse, parsePassportUserDetail, parsePassportUsers } from '../../passport-users.ts';
import type { SiteScope } from '../../passport-users.ts';
import { createSessionRevocationController, REVOKE_SESSIONS_PATH } from '../../session-revocation-transport.ts';
import type { SessionRevocationController } from '../../session-revocation-transport.ts';
import { readCapabilities } from '../../authorization.ts';
import { usersQuery } from '../../control-queries.ts';
import { validEndpointDeclaration } from '../../dashboard-module.ts';
import type {
  DashboardDataHandler,
  DashboardModuleContext,
  DashboardModuleDefinition,
  DashboardModuleRuntime,
} from '../../dashboard-module.ts';
import { createPasskeyResetTransport, PASSKEY_RESET_PATH } from '../../passkey-reset-transport.ts';
import type { PasskeyResetController, PasskeyResetInput, PasskeyResetTransport, PreparedPasskeyReset } from '../../passkey-reset-transport.ts';
import { createReviewController } from '@lwcc/console-sdk';
import { sharedControlRuntime } from '../control/runtime.ts';
import type { ControlSharedRuntime } from '../control/runtime.ts';

// 用户状态模块：查看业务状态，协调身份停用与会话撤销。control 命令域由共享
// control runtime 承载（命令 URL 'users-control-command' 归本模块声明）；P3 通行密钥
// 重置命令 'passkey-reset-command' 骑同一模块挂载。

const RESOURCE_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/;

function parseSiteScopeCatalog(value: unknown): SiteScope[] {
  if (!object(value) || !Array.isArray(value.items) || value.items.length > 200) invalidPassportResponse();
  return value.items.map(item => {
    if (!object(item) || Object.keys(item).length !== 2
      || typeof item.resourceId !== 'string' || !RESOURCE_ID_PATTERN.test(item.resourceId)
      || typeof item.label !== 'string' || item.label.length < 1 || [...item.label].length > 200) invalidPassportResponse();
    return { resourceId: item.resourceId, label: item.label };
  });
}

export interface UsersModuleRuntime extends DashboardModuleRuntime {
  readonly controller: ControlSharedRuntime['controller'];
  readonly control: ControlSharedRuntime;
  readonly passkeyResetController: PasskeyResetController;
  readonly passkeyResetTransport: PasskeyResetTransport;
  readonly sessionRevocationController: SessionRevocationController;
}

function createUsersDataHandler(
  moduleContext: DashboardModuleContext,
  control: ControlSharedRuntime,
  passkeyResetController: PasskeyResetController,
): DashboardDataHandler {
  return {
    async getList(request, plane) {
      const context = await plane.authorize('users');
      if (request.resource === 'site-scopes') {
        if (!context.identity.grants.some(grant => grant.capability === 'grants:manage' && grant.performanceIds === null)) plane.denied();
        // 活动站点可声明自己的范围目录端点；未声明时走通用目录。声明的端点必须
        // 通过端点白名单形状校验，读取前动态注册进客户端白名单。
        const declared = moduleContext.activeSiteDescriptor?.()?.resourceCatalogEndpoint;
        const endpoint = typeof declared === 'string' && declared !== '' ? declared : SITE_SCOPES_PATH;
        if (endpoint !== SITE_SCOPES_PATH) {
          if (!validEndpointDeclaration({ method: 'GET', pattern: endpoint })) plane.invalid('资源目录端点无效。');
          moduleContext.client.registerEndpointPatterns([{ method: 'GET', pattern: endpoint }]);
        }
        const data = await plane.read(context, endpoint, parseSiteScopeCatalog);
        return { data, total: data.length };
      }
      const { path, query } = usersQuery(request.pagination, request.filters, request.sorters);
      return plane.read(context, path.replace('/api/admin/users?', `${PASSPORT_USERS_PATH}?`), value => parsePassportUsers(value, query));
    },
    async getOne(request, plane) {
      const target = plane.safeId(request.id);
      const context = await plane.authorize('users', { performanceId: target });
      return { data: await plane.read(context, `${PASSPORT_USERS_PATH}/${target}`, value => parsePassportUserDetail(value, target)) };
    },
    executeCommand: (url, handle) => (url === 'passkey-reset-command'
      ? passkeyResetController.execute(handle)
      : control.controller.execute(handle)),
  };
}

function createUsersRuntime(context: DashboardModuleContext): UsersModuleRuntime {
  const control = sharedControlRuntime(context);
  const passkeyResetTransport = createPasskeyResetTransport(context.client, context.session);
  const passkeyResetController = createReviewController<PasskeyResetInput, PreparedPasskeyReset, AdminPasskeyResetReceipt>(passkeyResetTransport);
  const sessionRevocationController = createSessionRevocationController(context.client, context.session);
  return {
    controller: control.controller,
    control,
    passkeyResetController,
    passkeyResetTransport,
    sessionRevocationController,
    dataHandler: createUsersDataHandler(context, control, passkeyResetController),
    hasPending: () => control.hasPending() || passkeyResetController.hasPending() || sessionRevocationController.hasPending(),
    clear: () => {
      control.clear();
      passkeyResetController.clear();
      sessionRevocationController.clear();
    },
    // 会话 epoch 轮换由 control controller 自身订阅处理（seal 恢复语义）。
    clearOnSessionRotation: () => {
      control.clearOnSessionRotation();
      passkeyResetController.clear();
      sessionRevocationController.clear();
    },
  };
}

export const usersModule: DashboardModuleDefinition = {
  id: 'users',
  scope: 'platform',
  group: '平台治理',
  number: '03',
  label: '用户管理',
  english: 'USER STATUS',
  description: '用户状态与封禁管理。',
  capabilities: readCapabilities.users,
  dataResources: ['site-scopes'],
  commands: ['users-control-command', 'passkey-reset-command'],
  endpoints: [
    { method: 'POST', pattern: PASSKEY_RESET_PATH },
    { method: 'GET', pattern: `${PASSPORT_USERS_PATH}/:id` },
    { method: 'GET', pattern: SITE_SCOPES_PATH },
    { method: 'POST', pattern: REVOKE_SESSIONS_PATH },
  ],
  createRuntime: createUsersRuntime,
  loadComponent: async () => ({ default: (await import('./view.tsx')).UsersModuleView }),
};
