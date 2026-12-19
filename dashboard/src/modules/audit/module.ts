import { AdminApiError, object } from '../../api.ts';
import { parseAdminAuditList } from '@lwcc/contracts/admin-control-v2';
import { readCapabilities } from '../../authorization.ts';
import { auditQuery } from '../../control-queries.ts';
import { invalidPassportResponse, unsigned } from '../../passport-users.ts';
import type {
  DashboardDataHandler,
  DashboardModuleContext,
  DashboardModuleDefinition,
  DashboardModuleRuntime,
} from '../../dashboard-module.ts';
import { sharedControlRuntime } from '../control/runtime.ts';
import type { ControlSharedRuntime } from '../control/runtime.ts';

// 管理审计模块：读取服务端权威审计，追溯管理操作。命令域复用共享 control runtime。

export interface AuditModuleRuntime extends DashboardModuleRuntime {
  readonly controller: ControlSharedRuntime['controller'];
  readonly control: ControlSharedRuntime;
}

const passportAuditPath = '/api/admin/passport/audit';
export interface PassportAuditItem {
  id: string;
  actorId: string;
  targetId: string;
  operation: string;
  createdAt: number;
  reason: string | null;
}
function parsePassportAudit(value: unknown) {
  if (!object(value) || !Array.isArray(value.items) || value.items.length > 50) invalidPassportResponse();
  return value.items.map((row: unknown): PassportAuditItem => {
    if (!object(row) || typeof row.id !== 'string' || typeof row.actorId !== 'string' || typeof row.targetId !== 'string'
      || typeof row.operation !== 'string' || !unsigned(row.createdAt) || row.createdAt > 8.64e15
      || !(row.reason === null || typeof row.reason === 'string')) invalidPassportResponse();
    const { id, actorId, targetId, operation, createdAt, reason } = row;
    return { id, actorId, targetId, operation, createdAt, reason };
  });
}

function createAuditDataHandler(): DashboardDataHandler {
  return {
    async getList(request, plane) {
      const context = await plane.authorize('audit');
      if (request.resource === 'passport-audit') {
        const data = await plane.read(context, passportAuditPath, parsePassportAudit);
        return { data, total: data.length };
      }
      const { path, query } = auditQuery(request.pagination, request.filters, request.sorters);
      const result = await plane.read(context, path, value => parseAdminAuditList(value, query));
      if (!result) throw new AdminApiError(502, 'invalid_response', '审计列表响应异常。');
      return {
        data: result.data.map(item => ({ ...item, id: item.operationId })),
        total: result.total,
        snapshotAt: result.snapshotAt,
      };
    },
    // 审计无 getOne：沿用默认路径（authorize 后显式 503），由 dataProvider 兜底。
  };
}

function createAuditRuntime(context: DashboardModuleContext): AuditModuleRuntime {
  const control = sharedControlRuntime(context);
  return {
    controller: control.controller,
    control,
    dataHandler: createAuditDataHandler(),
    hasPending: control.hasPending,
    clear: control.clear,
    clearOnSessionRotation: control.clearOnSessionRotation,
  };
}

export const auditModule: DashboardModuleDefinition = {
  id: 'audit',
  scope: 'platform',
  group: '平台治理',
  number: '05',
  label: '管理审计',
  english: 'ADMIN AUDIT',
  description: '管理操作权威审计。',
  capabilities: readCapabilities.audit,
  dataResources: ['passport-audit'],
  endpoints: [{ method: 'GET', pattern: passportAuditPath }],
  createRuntime: createAuditRuntime,
  loadComponent: async () => ({ default: (await import('./view.tsx')).AuditModuleView }),
};
