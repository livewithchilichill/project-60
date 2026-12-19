// EMAIL_VERIFICATION_FREEZE §6：五档敏感操作策略的 Admin 受管通道。schema 驱动表单
// （SettingsForm）骑既有 createPrivateCommandTransport 五段 step-up 管线；命令映射到
// 冻结 admin-step-up-v2 的加法 email-policy 分支（identity:system:update /
// identity_provider / id='email-policy'），端点/动作/资源编译期固定。
import { COMMUNITY_CONTRACT_VERSION } from '@lwcc/contracts/v2';
import {
  EMAIL_VERIFICATION_ACTIONS, EMAIL_REQUIREMENTS, EMAIL_POLICY_RESOURCE_ID,
  parseAdminEmailPolicyUpdateCommand, parseAdminEmailPolicyState, parseAdminEmailPolicyReceipt,
} from '@lwcc/contracts/identity-email-v2';
import type {
  AdminEmailPolicyUpdateCommand, AdminEmailPolicyReceipt, AdminEmailPolicyState,
  EmailVerificationAction, EmailRequirement,
} from '@lwcc/contracts/identity-email-v2';
import { parseStepUpChallengeInput } from '@lwcc/contracts/admin-step-up-v2';
import { SITE_FEDERATION_SCHEMA_VERSION } from '@lwcc/contracts/site-federation-v2';
import type { SettingsSchema } from '@lwcc/contracts/site-federation-v2';
import { AdminApiError, abortable } from './api.ts';
import type { AdminClient } from './api.ts';
import { canAccess } from './authorization.ts';
import { IDENTITY_SYSTEM_CAPABILITY } from './identity-system-transport.ts';
import { createPrivateCommandTransport, privateHeaders } from '@lwcc/console-sdk';
import type { AdminSession, CommandSessionContext } from './session.ts';

const EMAIL_POLICY_PATH = '/api/admin/identity/system/email-policy';

const actionLabels: Record<EmailVerificationAction, string> = {
  'password.change': '修改密码',
  'email.change': '更换邮箱（新邮箱验证码始终必需）',
  'profile.displayName': '修改昵称',
  'profile.avatar': '修改头像',
  'identity.unlink': '解绑关联账号（密码验证始终可用）',
};
const requirementLabels: Record<EmailRequirement, string> = {
  none: '无额外验证 (none)',
  email: '邮箱验证 (email)',
  passkey: '通行密钥 (passkey)',
  email_and_passkey: '邮箱且通行密钥 (AND)',
  email_or_passkey: '邮箱或通行密钥 (OR)',
};

export const EMAIL_POLICY_SCHEMA: SettingsSchema = {
  contractVersion: COMMUNITY_CONTRACT_VERSION,
  schemaVersion: SITE_FEDERATION_SCHEMA_VERSION,
  id: 'identity-email-policy',
  revision: 1,
  fields: [
    ...EMAIL_VERIFICATION_ACTIONS.map(action => ({
      key: action, label: actionLabels[action], type: 'enum' as const, required: true,
      options: EMAIL_REQUIREMENTS.map(requirement => ({ value: requirement, label: requirementLabels[requirement] })),
    })),
    { key: 'expectedRevision', label: '当前修订号（CAS）', type: 'number' as const, required: true, bounds: { min: 1, max: 1_000_000_000 }, casSource: 'revision' as const },
    { key: 'reason', label: '变更理由', type: 'string' as const, required: true, bounds: { maxLength: 1000 } },
  ],
};

export interface EmailPolicyInput {
  expectedRevision: number;
  patch: Partial<Record<EmailVerificationAction, EmailRequirement>>;
  reason: string;
}
export interface PreparedEmailPolicy {
  readonly handle: string;
  readonly key: string;
  readonly expectedRevision: number;
  readonly command: AdminEmailPolicyUpdateCommand;
}

function fail(code: 'validation_failed' | 'forbidden' | 'conflict', statusCode = 409): never {
  throw new AdminApiError(statusCode, code, 'Email policy command rejected.');
}
function invalid(message = 'Invalid email policy response.'): never {
  throw new AdminApiError(502, 'invalid_response', message);
}

function policyReceipt(value: unknown, prepared: PreparedEmailPolicy): AdminEmailPolicyReceipt {
  const parsed = parseAdminEmailPolicyReceipt(value);
  if (!parsed || parsed.revision !== prepared.expectedRevision + 1) invalid();
  return parsed;
}

export function createEmailPolicyTransport(
  client: AdminClient,
  session: AdminSession,
  options: { now?: () => number; key?: () => string } = {},
) {
  const transport = createPrivateCommandTransport<EmailPolicyInput, PreparedEmailPolicy, AdminEmailPolicyReceipt>(
    client,
    session,
    {
      async prepare(input, context, signal) {
        if (!canAccess(context.identity, 'identity-system', IDENTITY_SYSTEM_CAPABILITY)) fail('forbidden', 403);
        if (!Number.isSafeInteger(input.expectedRevision) || input.expectedRevision < 1) fail('validation_failed', 400);
        const command = parseAdminEmailPolicyUpdateCommand({
          expectedRevision: input.expectedRevision,
          patch: input.patch,
          reason: input.reason,
        });
        if (!command) fail('validation_failed', 400);
        // CAS 前置核验：读取当前策略修订（与 provider 配置同一 identity_system_state）。
        const value = await abortable(
          () => client.request(EMAIL_POLICY_PATH, { signal, headers: privateHeaders(context) }), signal);
        context.assertCurrent();
        const state: AdminEmailPolicyState | null = parseAdminEmailPolicyState(value);
        if (!state) invalid();
        if (command.expectedRevision !== state.revision) fail('conflict', 409);
        const intent = parseStepUpChallengeInput({
          contractVersion: COMMUNITY_CONTRACT_VERSION,
          action: 'identity:system:update',
          resource: { kind: 'identity_provider', id: EMAIL_POLICY_RESOURCE_ID },
          command,
        });
        if (!intent) fail('validation_failed', 400);
        return { data: { expectedRevision: input.expectedRevision, command }, intent };
      },
      authorize(identity) {
        return canAccess(identity, 'identity-system', IDENTITY_SYSTEM_CAPABILITY);
      },
      endpoint() {
        return { path: EMAIL_POLICY_PATH, method: 'POST' };
      },
      receipt(value, prepared) {
        return policyReceipt(value, prepared);
      },
    },
    options,
  );
  return {
    ...transport,
    // 读面：当前五档策略 + 修订号（与 provider 配置同一 CAS 单例）。
    async readPolicy(context: CommandSessionContext): Promise<AdminEmailPolicyState> {
      if (!canAccess(context.identity, 'identity-system', 'list')) fail('forbidden', 403);
      const value = await abortable(
        () => client.request(EMAIL_POLICY_PATH, { signal: context.signal, headers: privateHeaders(context) }), context.signal);
      context.assertCurrent();
      const state = parseAdminEmailPolicyState(value);
      if (!state) invalid();
      return state;
    },
  };
}

export type EmailPolicyTransport = ReturnType<typeof createEmailPolicyTransport>;