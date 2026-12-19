import { COMMUNITY_CONTRACT_VERSION, parseSessionIdentity } from './v2.ts';
import type { SessionIdentity } from './v2.ts';

export const COMMUNITY_SESSION_ENDPOINT = '/api/community/me' as const;
export const COMMUNITY_CONTINUITY_HEADERS = Object.freeze({
  user: 'X-Expected-UserId', session: 'X-Expected-Session-Id',
  iamRevision: 'X-Expected-IAM-Revision', authzRevision: 'X-Expected-Authz-Revision',
});

// Private transport DTO. SessionPort keeps continuity fields out of its UI snapshot.
export interface CommunitySessionResponse {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  identity: SessionIdentity;
  authzRevision: number;
  expiresAt: number;
  capabilities: {
    readOwnPosts: boolean;
    createPosts: boolean;
    updateOwnPosts: boolean;
  };
}

function exact(value: unknown, keys: readonly string[]): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)
    && Reflect.ownKeys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key));
}

export function parseCommunitySessionResponse(value: unknown): CommunitySessionResponse | null {
  if (!exact(value, ['contractVersion', 'identity', 'authzRevision', 'expiresAt', 'capabilities'])
    || value.contractVersion !== COMMUNITY_CONTRACT_VERSION
    || !Number.isSafeInteger(value.authzRevision) || (value.authzRevision as number) < 1
    || !Number.isSafeInteger(value.expiresAt) || (value.expiresAt as number) < 1
    || !exact(value.capabilities, ['readOwnPosts', 'createPosts', 'updateOwnPosts'])
    || Object.values(value.capabilities).some((capability) => typeof capability !== 'boolean')) return null;
  const identity = parseSessionIdentity(value.identity);
  if (!identity || /[\p{Cc}\p{Cf}]/u.test(identity.user.displayName)) return null;
  return { contractVersion: COMMUNITY_CONTRACT_VERSION, identity,
    authzRevision: value.authzRevision as number, expiresAt: value.expiresAt as number,
    capabilities: { readOwnPosts: value.capabilities.readOwnPosts as boolean,
      createPosts: value.capabilities.createPosts as boolean, updateOwnPosts: value.capabilities.updateOwnPosts as boolean } };
}
