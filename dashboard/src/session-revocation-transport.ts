import { ADMIN_COMMAND_LIMITS, COMMUNITY_CONTRACT_VERSION, COMMUNITY_IDENTIFIER_PATTERN } from '@lwcc/contracts/v2';
import type { AdminIdentity } from '@lwcc/contracts/v2';
import { AdminApiError, object } from './api.ts';
import type { AdminClient } from './api.ts';
import { canAccess, IDENTITY_SYSTEM_ACTION } from './authorization.ts';
import { createPrivateCommandTransport } from '@lwcc/console-sdk';
import { createReviewController } from '@lwcc/console-sdk';
import type { AdminSession } from './session.ts';

export const REVOKE_SESSIONS_PATH = '/api/admin/passport/users/:id/revoke-sessions';
type Input = { userId: string; reason: string; expectedIamRevision: number };
type Prepared = { handle: string; key: string; userId: string };
type Receipt = { deletedCount: number };

export function canRevokeSessions(identity: AdminIdentity) {
  return identity.role === 'admin' && canAccess(identity, 'identity-system', IDENTITY_SYSTEM_ACTION)
    && canAccess(identity, 'users', 'set-role');
}

export function createSessionRevocationController(client: AdminClient, session: AdminSession) {
  return createReviewController(createPrivateCommandTransport<Input, Prepared, Receipt>(client, session, {
    async prepare(input, context) {
      if (!canRevokeSessions(context.identity)) throw new AdminApiError(403, 'forbidden', 'Permission denied.');
      const { userId, reason, expectedIamRevision } = input;
      if (!COMMUNITY_IDENTIFIER_PATTERN.test(userId) || !reason.trim() || reason.length > ADMIN_COMMAND_LIMITS.reasonCharacters
        || !Number.isSafeInteger(expectedIamRevision) || expectedIamRevision < 1) {
        throw new AdminApiError(400, 'validation_failed', 'Invalid session revocation.');
      }
      return { data: { userId }, intent: { action: IDENTITY_SYSTEM_ACTION,
        command: { expectedIamRevision, operation: 'revoke-sessions', reason, userId },
        contractVersion: COMMUNITY_CONTRACT_VERSION, resource: { id: userId, kind: 'identity_provider' } } };
    },
    encodeIntent: intent => ({ intent, canonical: JSON.stringify(intent) }),
    authorize: canRevokeSessions,
    endpoint: ({ userId }) => ({ path: REVOKE_SESSIONS_PATH.replace(':id', userId), method: 'POST' }),
    receipt(value, prepared) {
      if (!object(value) || value.ok !== true || value.userId !== prepared.userId || typeof value.deletedCount !== 'number'
        || !Number.isSafeInteger(value.deletedCount) || value.deletedCount < 0 || typeof value.updatedAt !== 'string'
        || !Number.isFinite(Date.parse(value.updatedAt))) throw new AdminApiError(502, 'invalid_response', 'Invalid session revocation response.');
      return { deletedCount: value.deletedCount };
    },
  }));
}
export type SessionRevocationController = ReturnType<typeof createSessionRevocationController>;
