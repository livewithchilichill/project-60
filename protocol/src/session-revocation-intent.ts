import { ADMIN_COMMAND_LIMITS, COMMUNITY_CONTRACT_VERSION, COMMUNITY_IDENTIFIER_PATTERN } from '@lwcc/contracts/v2';

export interface RevokeSessionsCommand {
  operation: 'revoke-sessions';
  userId: string;
  reason: string;
  expectedIamRevision: number;
}

export function parseRevokeSessionsCommand(value: unknown): RevokeSessionsCommand | null {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const { operation, userId, reason, expectedIamRevision } = value as Record<string, unknown>;
  if (Object.keys(value).length !== 4 || operation !== 'revoke-sessions'
    || typeof userId !== 'string' || !COMMUNITY_IDENTIFIER_PATTERN.test(userId)
    || typeof reason !== 'string' || reason.length > ADMIN_COMMAND_LIMITS.reasonCharacters || !reason.trim()
    || typeof expectedIamRevision !== 'number' || !Number.isSafeInteger(expectedIamRevision) || expectedIamRevision < 1) return null;
  return { operation, userId, reason, expectedIamRevision };
}

export function revokeSessionsIntent(command: RevokeSessionsCommand) {
  return {
    contractVersion: COMMUNITY_CONTRACT_VERSION,
    action: 'identity:system:update' as const,
    resource: { kind: 'identity_provider' as const, id: command.userId },
    command,
  };
}

export function parseRevokeSessionsIntent(value: unknown) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length !== 4) return null;
  const { contractVersion, action, resource, command } = value as ReturnType<typeof revokeSessionsIntent>;
  if (contractVersion !== COMMUNITY_CONTRACT_VERSION || action !== 'identity:system:update'
    || !resource || typeof resource !== 'object' || Object.keys(resource).length !== 2 || resource.kind !== 'identity_provider') return null;
  const parsed = parseRevokeSessionsCommand(command);
  return parsed && resource.id === parsed.userId ? revokeSessionsIntent(parsed) : null;
}

export function canonicalRevokeSessionsIntent(value: unknown): string | null {
  const intent = parseRevokeSessionsIntent(value);
  if (!intent) return null;
  const { operation, userId, reason, expectedIamRevision } = intent.command;
  return JSON.stringify({ action: intent.action, command: { expectedIamRevision, operation, reason, userId },
    contractVersion: intent.contractVersion, resource: { id: userId, kind: intent.resource.kind } });
}
