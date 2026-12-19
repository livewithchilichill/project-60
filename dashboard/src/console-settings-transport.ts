import { COMMUNITY_CONTRACT_VERSION, parseSetGlobalModerationCommand } from '@lwcc/contracts/v2';
import type { ModerationMode, ModerationPolicyReceipt, SetGlobalModerationCommand } from '@lwcc/contracts/v2';
import { parseAdminGlobalModerationPolicy, parseModerationPolicyReceipt } from '@lwcc/contracts/admin-control-v2';
import { parseStepUpChallengeInput } from '@lwcc/contracts/admin-step-up-v2';
import { SITE_FEDERATION_SCHEMA_VERSION } from '@lwcc/contracts/site-federation-v2';
import type { SettingsSchema } from '@lwcc/contracts/site-federation-v2';
import { AdminApiError, abortable } from './api.ts';
import type { AdminClient } from './api.ts';
import { canAccess } from './authorization.ts';
import { createPrivateCommandTransport, privateHeaders } from '@lwcc/console-sdk';
import type { AdminSession } from './session.ts';

// SITE-FEDERATION §2.3：设置渲染器地基的获准适配器（演示面）。schema 驱动表单，命令映射
// 到冻结的全局审核默认策略命令（moderation:configure / resource system / CAS expectedRevision），
// 骑既有 createPrivateCommandTransport 五段 step-up 管线。这是已编译适配器上的数据驱动
// 配置面，非通用插件引擎：端点/动作/资源全部编译期固定，不接受任意代码或 URL。
//
// 站点线协议 v1（siteKey 作为 step-up 资源 binding）由 Lead 另行冻结进 admin-step-up-v2；
// 本 P1 地基复用既有 system 资源形状，不破坏冻结 intent 元组。

export const CONSOLE_SETTINGS_SCHEMA: SettingsSchema = {
  contractVersion: COMMUNITY_CONTRACT_VERSION,
  schemaVersion: SITE_FEDERATION_SCHEMA_VERSION,
  id: 'console-settings',
  revision: 1,
  fields: [
    {
      key: 'moderationMode', label: '默认审核模式', type: 'enum', required: true,
      options: [
        { value: 'pre_moderation', label: '先审后发 (pre_moderation)' },
        { value: 'post_moderation', label: '先发后审 (post_moderation)' },
      ],
    },
    { key: 'expectedRevision', label: '当前修订号（CAS）', type: 'number', required: true, bounds: { min: 1, max: 1_000_000_000 }, casSource: 'revision' },
    { key: 'reason', label: '变更理由', type: 'string', required: true, bounds: { maxLength: 1000 } },
  ],
};

export interface ConsoleSettingsInput {
  expectedRevision: number;
  moderationMode: ModerationMode;
  reason: string;
}
export interface PreparedConsoleSettings {
  readonly handle: string;
  readonly key: string;
  readonly expectedRevision: number;
  readonly command: SetGlobalModerationCommand;
}

function fail(code: 'validation_failed' | 'forbidden' | 'conflict', statusCode = 409): never {
  throw new AdminApiError(statusCode, code, 'Console settings command rejected.');
}
function invalid(message = 'Invalid console settings response.'): never {
  throw new AdminApiError(502, 'invalid_response', message);
}

const GLOBAL_POLICY_PATH = '/api/admin/policies/moderation';

function settingsReceipt(value: unknown, prepared: PreparedConsoleSettings): ModerationPolicyReceipt {
  const parsed = parseModerationPolicyReceipt(value);
  // CAS 语义：被接受的更新（新鲜或重放）落在 expectedRevision + 1。
  if (!parsed || parsed.action !== 'moderation:configure' || parsed.target.kind !== 'global'
    || parsed.revision !== prepared.expectedRevision + 1) invalid();
  return parsed;
}

export function createConsoleSettingsTransport(
  client: AdminClient,
  session: AdminSession,
  options: { now?: () => number; key?: () => string } = {},
) {
  return createPrivateCommandTransport<ConsoleSettingsInput, PreparedConsoleSettings, ModerationPolicyReceipt>(
    client,
    session,
    {
      async prepare(input, context, signal) {
        if (!canAccess(context.identity, 'moderation-policies', 'set-global-policy')) fail('forbidden', 403);
        if (!Number.isSafeInteger(input.expectedRevision) || input.expectedRevision < 1) fail('validation_failed', 400);
        const command = parseSetGlobalModerationCommand({
          expectedRevision: input.expectedRevision,
          moderationMode: input.moderationMode,
          reason: input.reason,
        });
        if (!command) fail('validation_failed', 400);
        // CAS 前置核验：读取当前全局策略，修订不一致即拒绝（沿用 control 域语义）。
        const value = await abortable(
          () => client.request(GLOBAL_POLICY_PATH, { signal, headers: privateHeaders(context) }), signal);
        context.assertCurrent();
        const detail = parseAdminGlobalModerationPolicy(value);
        if (!detail) invalid();
        if (command.expectedRevision !== detail.revision) fail('conflict', 409);
        const intent = parseStepUpChallengeInput({
          contractVersion: COMMUNITY_CONTRACT_VERSION,
          action: 'moderation:configure',
          resource: { kind: 'system' },
          command,
        });
        if (!intent) fail('validation_failed', 400);
        return { data: { expectedRevision: input.expectedRevision, command }, intent };
      },
      authorize(identity) {
        return canAccess(identity, 'moderation-policies', 'set-global-policy');
      },
      endpoint() {
        return { path: GLOBAL_POLICY_PATH, method: 'PUT' };
      },
      receipt(value, prepared) {
        return settingsReceipt(value, prepared);
      },
      finalResponse(status, value, prepared) {
        if (status !== 200) invalid();
        return settingsReceipt(value, prepared);
      },
    },
    options,
  );
}

export type ConsoleSettingsTransport = ReturnType<typeof createConsoleSettingsTransport>;