import { AdminApiError } from '../../api.ts';
import {
  CONSOLE_ENDPOINTS,
  parseAdminConsoleCatalog,
  parseAdminConsoleOverview,
} from '@lwcc/contracts/site-federation-v2';
import type { AdminConsoleCatalog, AdminConsoleOverview } from '@lwcc/contracts/site-federation-v2';
import { createReviewController } from '@lwcc/console-sdk';
import type { ReviewController } from '@lwcc/console-sdk';
import { createConsoleSettingsTransport, CONSOLE_SETTINGS_SCHEMA } from '../../console-settings-transport.ts';
import type { ConsoleSettingsTransport, ConsoleSettingsInput, PreparedConsoleSettings } from '../../console-settings-transport.ts';
import type { ModerationPolicyReceipt } from '@lwcc/contracts/v2';
import type {
  DashboardDataHandler,
  DashboardModuleContext,
  DashboardModuleDefinition,
  DashboardModuleRuntime,
} from '../../dashboard-module.ts';

// SITE-FEDERATION §2.1/§3：控制台自管理模块（平台「总」之一）。面：控制台概览首页、
// 站点目录/状态、模块服务目录、权限委托（只读展示）、审核默认策略。读取经冻结 DTO
// parser 校验；端点经定义 endpoints 字段声明式注册进客户端白名单（不再中央编辑 api.ts）。
// 平台 scope：不随活动站点切换重建。

export interface AdminHealthStatus {
  readonly id: 'health';
  readonly control: boolean;
  readonly batch: boolean;
  readonly stepUp: boolean;
  readonly identity: string;
}

export interface ConsoleModuleRuntime extends DashboardModuleRuntime {
  readonly controller: ReviewController<ConsoleSettingsInput, PreparedConsoleSettings, ModerationPolicyReceipt>;
  readonly transport: ConsoleSettingsTransport;
}

function parseAdminHealth(value: unknown): AdminHealthStatus | null {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const record = value as Record<string, unknown>;
  if (typeof record.control !== 'boolean' || typeof record.batch !== 'boolean'
    || typeof record.stepUp !== 'boolean' || typeof record.identity !== 'string' || record.identity === '') {
    return null;
  }
  return {
    id: 'health',
    control: record.control,
    batch: record.batch,
    stepUp: record.stepUp,
    identity: record.identity,
  };
}

function catalogOrInvalid(value: AdminConsoleCatalog | null): AdminConsoleCatalog {
  if (!value) throw new AdminApiError(502, 'invalid_response', '控制台目录响应未通过契约校验。');
  return value;
}
function overviewOrInvalid(value: AdminConsoleOverview | null): AdminConsoleOverview {
  if (!value) throw new AdminApiError(502, 'invalid_response', '控制台概览响应未通过契约校验。');
  return value;
}

function createConsoleDataHandler(
  controller: ReviewController<ConsoleSettingsInput, PreparedConsoleSettings, ModerationPolicyReceipt>,
): DashboardDataHandler {
  return {
    async getList(request, plane) {
      const context = await plane.authorize('console');
      const meta = request.meta && typeof request.meta === 'object' && !Array.isArray(request.meta)
        ? request.meta as Record<string, unknown> : {};
      const view = typeof meta.view === 'string' ? meta.view : 'overview';
      if (view === 'sites') {
        const catalog = catalogOrInvalid(await plane.read(context, CONSOLE_ENDPOINTS.sites, parseAdminConsoleCatalog));
        return { data: catalog.sites.map(site => ({ ...site, id: site.siteKey })), total: catalog.sites.length, sites: catalog.sites, modules: catalog.modules };
      }
      if (view === 'modules') {
        const catalog = catalogOrInvalid(await plane.read(context, CONSOLE_ENDPOINTS.modules, parseAdminConsoleCatalog));
        return { data: catalog.modules.map(module => ({ ...module, id: module.id })), total: catalog.modules.length, sites: catalog.sites, modules: catalog.modules };
      }
      const overview = overviewOrInvalid(await plane.read(context, CONSOLE_ENDPOINTS.overview, parseAdminConsoleOverview));
      return { data: [], total: 0, overview };
    },
    async getOne(request, plane) {
      const target = plane.safeId(request.id);
      const context = await plane.authorize('console');
      if (target !== 'health') plane.invalid('仅支持读取 health 状态。');
      const health = await plane.read(context, '/api/admin/health', parseAdminHealth);
      if (!health) throw new AdminApiError(502, 'invalid_response', '健康检查响应异常。');
      return { data: health };
    },
    executeCommand: (_url, handle) => controller.execute(handle),
  };
}

function createConsoleRuntime(context: DashboardModuleContext): ConsoleModuleRuntime {
  const transport = createConsoleSettingsTransport(context.client, context.session);
  const controller = createReviewController<ConsoleSettingsInput, PreparedConsoleSettings, ModerationPolicyReceipt>(transport);
  return {
    controller,
    transport,
    dataHandler: createConsoleDataHandler(controller),
    hasPending: () => controller.hasPending(),
    clear: () => controller.clear(),
    clearOnSessionRotation: () => controller.clear(),
  };
}

export const consoleModule: DashboardModuleDefinition = {
  id: 'console',
  scope: 'platform',
  group: '平台治理',
  number: '00',
  label: '控制台总览',
  english: 'CONSOLE',
  description: '站点接入、模块目录与平台设置。',
  // F-08 扩展模块（不在冻结 RESOURCES 内）：按声明能力判定启用。控制台治理读取面向
  // 持 grants:manage 或 audit:read 的管理者；服务端对 /api/admin/console/* 自行权威鉴权。
  capabilities: ['grants:manage', 'audit:read'],
  endpoints: [
    { method: 'GET', pattern: CONSOLE_ENDPOINTS.sites },
    { method: 'GET', pattern: CONSOLE_ENDPOINTS.modules },
    { method: 'GET', pattern: CONSOLE_ENDPOINTS.overview },
    { method: 'GET', pattern: '/api/admin/health' },
  ],
  settings: { id: CONSOLE_SETTINGS_SCHEMA.id, revision: CONSOLE_SETTINGS_SCHEMA.revision },
  commands: ['console-settings-command'],
  createRuntime: createConsoleRuntime,
  loadComponent: async () => ({ default: (await import('./view.tsx')).ConsoleModuleView }),
};