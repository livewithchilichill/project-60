import { readCapabilities } from '../../authorization.ts';
import { PASSPORT_TOS_PATH } from '../../api.ts';
import { createPassportAdminTransport, type PassportAdminTransport } from '../../passport-admin-transport.ts';
import { createIdentitySystemTransport } from '../../identity-system-transport.ts';
import type { IdentitySystemTransport } from '../../identity-system-transport.ts';
import { createIdentitySystemController } from '../../identity-system-controller.ts';
import type { IdentitySystemController } from '../../identity-system-controller.ts';
// EMAIL_VERIFICATION_FREEZE §6：五档策略受管通道（加法第二命令）。
import { createEmailPolicyTransport, EMAIL_POLICY_SCHEMA } from '../../email-policy-transport.ts';
import type { EmailPolicyTransport, EmailPolicyInput, PreparedEmailPolicy } from '../../email-policy-transport.ts';
import { createReviewController } from '@lwcc/console-sdk';
import type { ReviewController } from '@lwcc/console-sdk';
import type { AdminEmailPolicyReceipt } from '@lwcc/contracts/identity-email-v2';
import type {
  DashboardDataHandler,
  DashboardModuleContext,
  DashboardModuleDefinition,
  DashboardModuleRuntime,
} from '../../dashboard-module.ts';

// 身份系统模块：读取 OAuth provider 配置与会话不变量，执行受控变更与 secret 受管通道。

export type EmailPolicyController = ReviewController<EmailPolicyInput, PreparedEmailPolicy, AdminEmailPolicyReceipt>;

export interface IdentitySystemModuleRuntime extends DashboardModuleRuntime {
  readonly controller: IdentitySystemController;
  readonly transport: IdentitySystemTransport;
  readonly policyController: EmailPolicyController;
  readonly policyTransport: EmailPolicyTransport;
  readonly passportTransport: PassportAdminTransport;
}

function createIdentitySystemDataHandler(runtime: Pick<IdentitySystemModuleRuntime, 'transport' | 'controller' | 'policyController' | 'policyTransport'>): DashboardDataHandler {
  return {
    async getList(_request, plane) {
      const context = await plane.authorize('identity-system');
      const config = await plane.consume(context, () => runtime.transport.readConfig(context));
      const emailPolicy = await plane.consume(context, () => runtime.policyTransport.readPolicy(context));
      return {
        data: config.providers.map(provider => ({ ...provider, id: provider.id })),
        total: config.providers.length,
        config,
        emailPolicy,
      };
    },
    executeCommand: (url, handle) => (url === 'identity-email-policy-command'
      ? runtime.policyController.execute(handle)
      : runtime.controller.execute(handle)),
  };
}

function createIdentitySystemRuntime(context: DashboardModuleContext): IdentitySystemModuleRuntime {
  const transport = createIdentitySystemTransport(context.client, context.session);
  const controller = createIdentitySystemController(transport);
  const policyTransport = createEmailPolicyTransport(context.client, context.session);
  const policyController = createReviewController<EmailPolicyInput, PreparedEmailPolicy, AdminEmailPolicyReceipt>(policyTransport);
  const passportTransport = createPassportAdminTransport(context);
  const clear = () => { controller.clear(); policyController.clear(); passportTransport.clear(); };
  return {
    controller,
    transport,
    policyController,
    policyTransport,
    passportTransport,
    dataHandler: createIdentitySystemDataHandler({ transport, controller, policyController, policyTransport }),
    hasPending: () => controller.hasPending() || policyController.hasPending() || passportTransport.hasPending(),
    clear,
    clearOnSessionRotation: clear,
  };
}

export const identitySystemModule: DashboardModuleDefinition = {
  id: 'identity-system',
  scope: 'platform',
  group: '平台治理',
  number: '10',
  label: '身份系统',
  english: 'IDENTITY SYSTEM',
  description: '登录方式与账户安全配置。',
  capabilities: readCapabilities['identity-system'],
  commands: ['identity-system-command', 'identity-email-policy-command'],
  endpoints: [
    { method: 'GET', pattern: '/api/admin/identity/system/email-policy' },
    { method: 'POST', pattern: '/api/admin/identity/system/email-policy' },
    { method: 'GET', pattern: PASSPORT_TOS_PATH },
    { method: 'PUT', pattern: PASSPORT_TOS_PATH },
  ],
  settings: { id: EMAIL_POLICY_SCHEMA.id, revision: EMAIL_POLICY_SCHEMA.revision },
  createRuntime: createIdentitySystemRuntime,
  loadComponent: async () => ({ default: (await import('./view.tsx')).IdentitySystemModuleView }),
};
