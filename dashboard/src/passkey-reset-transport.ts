// P3 addendum R7: Admin passkey-reset transport over the frozen
// identity:system:update step-up action (action + identity_provider resource
// kind kept verbatim; resource.id binds to the target userId).
import { COMMUNITY_CONTRACT_VERSION } from '@lwcc/contracts/v2';
import {
  parseAdminPasskeyResetCommand,
  parseAdminPasskeyResetReceipt,
  parseStepUpChallengeInput,
} from '@lwcc/contracts/admin-step-up-v2';
import type {
  AdminPasskeyResetCommand,
  AdminPasskeyResetReceipt,
} from '@lwcc/contracts/admin-step-up-v2';
import { AdminApiError } from './api.ts';
import type { AdminClient } from './api.ts';
import { canAccess } from './authorization.ts';
import { IDENTITY_SYSTEM_CAPABILITY } from './identity-system-transport.ts';
import { createPrivateCommandTransport } from '@lwcc/console-sdk';
import type { ReviewController } from '@lwcc/console-sdk';
import type { AdminSession } from './session.ts';

export const PASSKEY_RESET_PATH = '/api/admin/identity/system/passkey-reset';

export interface PasskeyResetInput {
  userId: string;
  reason: string;
}

export interface PreparedPasskeyReset {
  readonly handle: string;
  readonly key: string;
  readonly userId: string;
  readonly command: AdminPasskeyResetCommand;
}

export type PasskeyResetController = ReviewController<
  PasskeyResetInput,
  PreparedPasskeyReset,
  AdminPasskeyResetReceipt
>;

function fail(code: 'validation_failed' | 'forbidden', statusCode: number): never {
  throw new AdminApiError(statusCode, code, 'Passkey reset command rejected.');
}

function invalid(message = 'Invalid passkey reset response.'): never {
  throw new AdminApiError(502, 'invalid_response', message);
}

function canResetPasskey(identity: { role: string } & Parameters<typeof canAccess>[0]): boolean {
  return identity.role === 'admin' && canAccess(identity, 'identity-system', IDENTITY_SYSTEM_CAPABILITY);
}

export function createPasskeyResetTransport(
  client: AdminClient,
  session: AdminSession,
  options: { now?: () => number; key?: () => string } = {},
) {
  return createPrivateCommandTransport<PasskeyResetInput, PreparedPasskeyReset, AdminPasskeyResetReceipt>(
    client,
    session,
    {
      async prepare(input, context) {
        if (!canResetPasskey(context.identity)) fail('forbidden', 403);
        const command = parseAdminPasskeyResetCommand({
          userId: input.userId,
          reason: input.reason,
        });
        if (!command) fail('validation_failed', 400);
        const intent = parseStepUpChallengeInput({
          contractVersion: COMMUNITY_CONTRACT_VERSION,
          action: 'identity:system:update',
          resource: { kind: 'identity_provider', id: command.userId },
          command,
        });
        if (!intent) fail('validation_failed', 400);
        return { data: { userId: command.userId, command }, intent };
      },
      authorize(identity) {
        return canResetPasskey(identity);
      },
      endpoint() {
        return { path: PASSKEY_RESET_PATH, method: 'POST' };
      },
      receipt(value, prepared) {
        const parsed = parseAdminPasskeyResetReceipt(value);
        if (!parsed || parsed.userId !== prepared.userId) invalid();
        return parsed;
      },
    },
    options,
  );
}

export type PasskeyResetTransport = ReturnType<typeof createPasskeyResetTransport>;
