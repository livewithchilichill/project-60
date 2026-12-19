import { BILI_AUTH_PATH } from '../../api.ts';
import { readCapabilities } from '../../authorization.ts';
import type { DashboardModuleDefinition } from '../../dashboard-module.ts';
import { createPassportAdminTransport } from '../../passport-admin-transport.ts';

export const biliAuthModule: DashboardModuleDefinition = {
  id: 'bili-auth', scope: 'platform', group: 'Passport', number: '16',
  label: 'B站验证', english: 'BILIBILI VERIFICATION', description: '管理 Passport 内嵌私信、弹幕验证及验证请求。',
  capabilities: readCapabilities['bili-auth'],
  endpoints: [
    { method: 'GET', pattern: BILI_AUTH_PATH }, { method: 'PUT', pattern: BILI_AUTH_PATH },
    { method: 'PUT', pattern: `${BILI_AUTH_PATH}/mode` },
    { method: 'POST', pattern: `${BILI_AUTH_PATH}/probe` },
    { method: 'GET', pattern: `${BILI_AUTH_PATH}/challenges` },
    { method: 'POST', pattern: `${BILI_AUTH_PATH}/challenges/:id/revoke` },
    { method: 'POST', pattern: `${BILI_AUTH_PATH}/challenges/cleanup` },
  ],
  createRuntime(context) {
    const controller = createPassportAdminTransport(context);
    return { controller, dataHandler: {}, hasPending: controller.hasPending, clear: controller.clear, clearOnSessionRotation: controller.clear };
  },
  loadComponent: async () => ({ default: (await import('./view.tsx')).BiliAuthModuleView }),
};
