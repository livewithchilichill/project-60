import { readCapabilities } from '../../authorization.ts';
import type { DashboardModuleDefinition } from '../../dashboard-module.ts';
import { createPassportAdminTransport } from '../../passport-admin-transport.ts';

export const CAP_PATH = '/api/admin/cap';
export const capServiceModule: DashboardModuleDefinition = {
  id: 'cap-service', scope: 'platform', group: 'Passport', number: '15',
  label: '人机验证', english: 'HUMAN VERIFICATION', description: '查看验证服务状态，管理站点密钥与验证记录。',
  capabilities: readCapabilities['identity-system'],
  endpoints: [{ method: 'GET', pattern: `${CAP_PATH}/overview` }, { method: 'GET', pattern: `${CAP_PATH}/keys` },
    { method: 'GET', pattern: `${CAP_PATH}/events` }, { method: 'POST', pattern: `${CAP_PATH}/keys` },
    { method: 'PATCH', pattern: `${CAP_PATH}/keys/:id` }, { method: 'DELETE', pattern: `${CAP_PATH}/keys/:id` },
    { method: 'POST', pattern: `${CAP_PATH}/keys/:id/rotate-secret` }],
  createRuntime(context) {
    const controller = createPassportAdminTransport(context);
    return { controller, dataHandler: {}, hasPending: controller.hasPending, clear: controller.clear, clearOnSessionRotation: controller.clear };
  },
  loadComponent: async () => ({ default: (await import('../../CapServiceWorkspace.tsx')).CapServiceWorkspace }),
};
