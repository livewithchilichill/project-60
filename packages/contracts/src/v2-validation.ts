import {
  ADMIN_COMMAND_JSON_SCHEMAS, ADMIN_COMMAND_LIMITS, COMMUNITY_CONTRACT_VERSION,
  COMMUNITY_IDENTIFIER_PATTERN, IAM_BRIDGE_VERSION, MODERATION_MODE_VALUES,
  ROLE_CAPABILITY_CEILINGS, ROLE_VALUES, COMMAND_DIGEST_PATTERN,
} from './v2.ts';
import type {
  AdminAction, AdminCapability, AdminGrant, AdminIdentity, ApprovePostCommand,
  BanUserCommand, BatchModerationCommand, FlagPostCommand, HidePostCommand, RestorePostCommand,
  IamSessionResolution, LegacyPostWriteReceipt, ModerationMode, PerformancePolicy,
  PostModerationReceipt, PostModerationState, PostWriteReceipt, PostWriteResponse,
  RejectPostCommand, ReplaceUserGrantsCommand, Role, SessionIdentity,
  SetGlobalModerationCommand, SetPerformanceModerationCommand, SetUserRoleCommand,
  TrustedStepUpProof, UnbanUserCommand, UserControlReceipt, GrantControlReceipt,
  BatchModerationReceipt, FlagPostReceipt, OwnPost, OwnPostPage,
  ModerationItem, ModerationQuery, AdminList,
} from './v2.ts';

type RecordValue = Record<string, unknown>;
const capabilities = (): readonly AdminCapability[] => ROLE_CAPABILITY_CEILINGS.admin;
const permissions = ['ugc:read', 'ugc:create', 'ugc:manage-own', 'ugc:moderate'];
const actions: readonly AdminAction[] = [
  'posts:approve', 'posts:reject', 'posts:flag', 'posts:hide', 'posts:restore',
  'comments:approve', 'comments:reject', 'comments:flag', 'comments:hide', 'comments:restore',
  'moderation:batch',
  'users:ban', 'users:unban', 'grants:manage', 'grants:replace',
  'performance:manage', 'moderation:configure', 'reports:triage',
  'appeals:triage', 'appeals:review', 'appeals:resolve',
  'media:retry', 'media:reconcile',
  'motion:policy:update', 'motion:credit:grant',
  'identity:system:update',
];
const stateKeys = ['status', 'reviewState', 'stateRevision', 'publicRevision', 'publicationBasis', 'publishedAt', 'submittedPolicy'];

function object(value: unknown): value is RecordValue {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null);
}
function exact(value: unknown, keys: readonly string[]): value is RecordValue {
  return object(value) && Reflect.ownKeys(value).length === keys.length
    && keys.every((key) => Object.hasOwn(value, key));
}
function enumeration<T extends string>(value: unknown, values: readonly T[]): value is T {
  return typeof value === 'string' && values.includes(value as T);
}
function revision(value: unknown, minimum = 1): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= minimum;
}
function id(value: unknown): value is string {
  return typeof value === 'string' && COMMUNITY_IDENTIFIER_PATTERN.test(value);
}
function text(value: unknown, limit: number, required = true): value is string {
  return typeof value === 'string' && value === value.normalize('NFC')
    && !/[\uD800-\uDFFF]/u.test(value) && !/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(value)
    && [...value].length <= limit && (!required || value.trim().length > 0);
}
function cloneContract<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}
function timestamp(value: unknown): value is string {
  return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)
    && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;
}

export function parseRole(value: unknown): Role | null {
  return enumeration(value, ROLE_VALUES) ? value : null;
}
export function parseModerationMode(value: unknown): ModerationMode | null {
  return enumeration(value, MODERATION_MODE_VALUES) ? value : null;
}
export function roleAllowsCapability(role: Role, capability: AdminCapability): boolean {
  return ROLE_CAPABILITY_CEILINGS[role]?.includes(capability) === true;
}

// This validator implements only the subset used by our exported schemas.
function schemaMatches(value: unknown, schemaValue: unknown): boolean {
  if (!object(schemaValue)) return false;
  const schema = schemaValue;
  if (Object.hasOwn(schema, 'const') && value !== schema.const) return false;
  if (Array.isArray(schema.enum) && !schema.enum.includes(value)) return false;
  if (Array.isArray(schema.anyOf) && !schema.anyOf.some((part) => schemaMatches(value, part))) return false;
  if (schema.type === 'null' && value !== null) return false;
  if (schema.type === 'boolean' && typeof value !== 'boolean') return false;
  if (schema.type === 'integer' && !revision(value, typeof schema.minimum === 'number' ? schema.minimum : 0)) return false;
  if (schema.type === 'string') {
    if (!text(value, typeof schema.maxLength === 'number' ? schema.maxLength : 8192, false)) return false;
    if (typeof schema.minLength === 'number' && [...value].length < schema.minLength) return false;
    if (typeof schema.pattern === 'string' && !new RegExp(schema.pattern).test(value)) return false;
    if (schema.format === 'date-time' && !timestamp(value)) return false;
  }
  if (schema.type === 'array') {
    if (!Array.isArray(value)) return false;
    if (typeof schema.maxItems === 'number' && value.length > schema.maxItems) return false;
    if (schema.uniqueItems === true && new Set(value.map((item) => JSON.stringify(item))).size !== value.length) return false;
    if (schema.items && !value.every((item) => schemaMatches(item, schema.items))) return false;
  }
  if (schema.type === 'object' || schema.properties) {
    if (!object(value)) return false;
    const properties = object(schema.properties) ? schema.properties : {};
    if (Array.isArray(schema.required) && !schema.required.every((key) => typeof key === 'string' && Object.hasOwn(value, key))) return false;
    if (schema.additionalProperties === false && Reflect.ownKeys(value).some((key) => typeof key !== 'string' || !Object.hasOwn(properties, key))) return false;
    for (const [key, child] of Object.entries(properties)) {
      if (Object.hasOwn(value, key) && !schemaMatches(value[key], child)) return false;
    }
  }
  if (schema.if && schemaMatches(value, schema.if) && schema.then && !schemaMatches(value, schema.then)) return false;
  return true;
}

export function validateAdminCommandSchema(name: keyof typeof ADMIN_COMMAND_JSON_SCHEMAS, value: unknown): boolean {
  return Object.hasOwn(ADMIN_COMMAND_JSON_SCHEMAS, name) && schemaMatches(value, ADMIN_COMMAND_JSON_SCHEMAS[name]);
}
function decodeSchema<T>(name: keyof typeof ADMIN_COMMAND_JSON_SCHEMAS, value: unknown): T | null {
  return validateAdminCommandSchema(name, value) ? cloneContract(value) as T : null;
}
export const parseApprovePostCommand = (value: unknown): ApprovePostCommand | null => decodeSchema('ApprovePostRequest', value);
export const parseRejectPostCommand = (value: unknown): RejectPostCommand | null => decodeSchema('RejectPostRequest', value);
export const parseHidePostCommand = (value: unknown): HidePostCommand | null => decodeSchema('HidePostRequest', value);
export const parseRestorePostCommand = (value: unknown): RestorePostCommand | null => decodeSchema('RestorePostRequest', value);
export const parseFlagPostCommand = (value: unknown): FlagPostCommand | null => decodeSchema('FlagPostRequest', value);
export const parseBanUserCommand = (value: unknown): BanUserCommand | null => decodeSchema('BanUserRequest', value);
export const parseUnbanUserCommand = (value: unknown): UnbanUserCommand | null => decodeSchema('UnbanUserRequest', value);

function validGrants(value: unknown, role?: Role): value is readonly AdminGrant[] {
  if (!Array.isArray(value) || value.length > capabilities().length) return false;
  const seen = new Set<string>();
  return value.every((grant) => {
    if (!exact(grant, ['capability', 'performanceIds']) || !enumeration(grant.capability, capabilities())
      || seen.has(grant.capability) || (role && !roleAllowsCapability(role, grant.capability))) return false;
    seen.add(grant.capability);
    return grant.performanceIds === null || (Array.isArray(grant.performanceIds)
      && grant.performanceIds.every(id) && new Set(grant.performanceIds).size === grant.performanceIds.length);
  });
}
export function parseReplaceUserGrantsCommand(value: unknown, targetRole?: Role): ReplaceUserGrantsCommand | null {
  const decoded = decodeSchema<ReplaceUserGrantsCommand>('ReplaceUserGrantsRequest', value);
  return decoded && validGrants(decoded.grants, targetRole) ? decoded : null;
}
export function parseSetUserRoleCommand(value: unknown): SetUserRoleCommand | null {
  return exact(value, ['expectedIamRevision', 'expectedUserControlRevision', 'expectedAuthzRevision', 'role', 'reason'])
    && revision(value.expectedIamRevision) && revision(value.expectedUserControlRevision, 0)
    && revision(value.expectedAuthzRevision) && parseRole(value.role)
    && text(value.reason, ADMIN_COMMAND_LIMITS.reasonCharacters) ? cloneContract(value) as unknown as SetUserRoleCommand : null;
}
export function parseSetGlobalModerationCommand(value: unknown): SetGlobalModerationCommand | null {
  return exact(value, ['expectedRevision', 'moderationMode', 'reason']) && revision(value.expectedRevision)
    && parseModerationMode(value.moderationMode) && text(value.reason, ADMIN_COMMAND_LIMITS.reasonCharacters)
    ? cloneContract(value) as unknown as SetGlobalModerationCommand : null;
}
export function parseSetPerformanceModerationCommand(value: unknown): SetPerformanceModerationCommand | null {
  return exact(value, ['expectedPolicyRevision', 'expectedGlobalModerationRevision', 'moderationMode', 'reason'])
    && revision(value.expectedPolicyRevision) && revision(value.expectedGlobalModerationRevision)
    && (value.moderationMode === null || parseModerationMode(value.moderationMode)) && text(value.reason, ADMIN_COMMAND_LIMITS.reasonCharacters)
    ? cloneContract(value) as unknown as SetPerformanceModerationCommand : null;
}

function validUser(value: unknown): boolean {
  return exact(value, ['id', 'displayName']) && id(value.id) && text(value.displayName, 64);
}
function identityFields(value: RecordValue): boolean {
  return validUser(value.user) && id(value.sessionPublicId) && !!parseRole(value.role) && revision(value.iamRevision);
}
export function parseSessionIdentity(value: unknown): SessionIdentity | null {
  return exact(value, ['user', 'sessionPublicId', 'role', 'iamRevision']) && identityFields(value)
    ? cloneContract(value) as unknown as SessionIdentity : null;
}
export function parseAdminIdentity(value: unknown): AdminIdentity | null {
  if (!exact(value, ['user', 'sessionPublicId', 'role', 'iamRevision', 'capabilities', 'grants', 'authzRevision', 'stepUpExpiresAt'])
    || !identityFields(value) || value.role === 'user' || !revision(value.authzRevision)
    || !(value.stepUpExpiresAt === null || timestamp(value.stepUpExpiresAt))
    || !validGrants(value.grants, value.role as Role) || !Array.isArray(value.capabilities)) return null;
  const granted = new Set(value.grants.filter((grant) => grant.performanceIds === null || grant.performanceIds.length > 0).map((grant) => grant.capability));
  if (granted.size === 0 || value.capabilities.length !== granted.size
    || new Set(value.capabilities).size !== value.capabilities.length
    || !value.capabilities.every((capability) => granted.has(capability))) return null;
  return cloneContract(value) as unknown as AdminIdentity;
}

export function parseTrustedStepUpProof(value: unknown): TrustedStepUpProof | null {
  if (!exact(value, ['userId', 'sessionPublicId', 'role', 'iamRevision', 'authzRevision', 'action', 'resource', 'commandDigest', 'verifiedAt', 'expiresAt'])
    || !id(value.userId) || !id(value.sessionPublicId) || !parseRole(value.role) || value.role === 'user'
    || !revision(value.iamRevision) || !revision(value.authzRevision) || !enumeration(value.action, actions)
    || typeof value.commandDigest !== 'string' || !COMMAND_DIGEST_PATTERN.test(value.commandDigest)
    || !revision(value.verifiedAt, 0) || !revision(value.expiresAt, 0)
    || value.expiresAt <= value.verifiedAt || value.expiresAt - value.verifiedAt > 300_000) return null;
  if (value.role === 'volunteer' && !['posts:approve', 'posts:reject', 'posts:flag', 'comments:approve', 'comments:reject', 'comments:flag', 'moderation:batch', 'reports:triage', 'appeals:triage', 'appeals:review'].includes(value.action)) return null;
  const resource = value.resource;
  const expectedKind = value.action.startsWith('posts:') ? 'post'
    : value.action.startsWith('comments:') ? 'comment'
      : value.action.startsWith('appeals:') ? 'appeal'
        : value.action.startsWith('media:') ? 'media_task'
          : value.action === 'motion:policy:update' ? 'motion_policy'
            : value.action === 'motion:credit:grant' ? 'motion_credit'
              : value.action === 'identity:system:update' ? 'identity_provider'
              : value.action === 'moderation:batch' ? 'batch'
                : value.action.startsWith('users:') || value.action.startsWith('grants:') ? 'user'
                  : value.action === 'performance:manage' ? 'performance'
                    : value.action === 'reports:triage' ? 'report' : 'system';
  if (expectedKind === 'system' ? !exact(resource, ['kind']) || resource.kind !== 'system'
    : !exact(resource, ['kind', 'id']) || resource.kind !== expectedKind || !id(resource.id)) return null;
  return cloneContract(value) as unknown as TrustedStepUpProof;
}
export function parseIamSessionResolution(value: unknown): IamSessionResolution | null {
  if (!exact(value, ['bridgeVersion', 'userId', 'displayName', 'sessionPublicId', 'role', 'active', 'sessionExpiresAt', 'iamRevision', 'permissions', 'csrfValid', 'stepUp'])
    || value.bridgeVersion !== IAM_BRIDGE_VERSION || !id(value.userId) || !text(value.displayName, 64)
    || !id(value.sessionPublicId) || !parseRole(value.role) || typeof value.active !== 'boolean'
    || !revision(value.sessionExpiresAt, 0) || !revision(value.iamRevision) || typeof value.csrfValid !== 'boolean'
    || !Array.isArray(value.permissions) || new Set(value.permissions).size !== value.permissions.length
    || !value.permissions.every((permission) => enumeration(permission, permissions))) return null;
  if (value.role === 'user' && value.permissions.includes('ugc:moderate')) return null;
  if (value.stepUp !== null) {
    const proof = parseTrustedStepUpProof(value.stepUp);
    if (!proof || proof.userId !== value.userId || proof.sessionPublicId !== value.sessionPublicId
      || proof.role !== value.role || proof.iamRevision !== value.iamRevision || proof.expiresAt > value.sessionExpiresAt) return null;
  }
  return cloneContract(value) as unknown as IamSessionResolution;
}

export function parsePerformancePolicy(value: unknown): PerformancePolicy | null {
  if (!exact(value, ['performanceId', 'eligibility', 'newPostsMode', 'commentsMode', 'allowedAttachmentKinds', 'textPostsEnabled', 'moderationMode', 'moderationModeSource', 'globalModerationRevision', 'revision', 'publicNote'])
    || !id(value.performanceId) || !enumeration(value.eligibility, ['held_confirmed', 'announced_confirmed', 'needs_verification', 'cancelled'])
    || !enumeration(value.newPostsMode, ['open', 'frozen']) || !enumeration(value.commentsMode, ['open', 'frozen'])
    || !Array.isArray(value.allowedAttachmentKinds) || new Set(value.allowedAttachmentKinds).size !== value.allowedAttachmentKinds.length
    || !value.allowedAttachmentKinds.every((kind) => enumeration(kind, ['image', 'motion', 'external_video']))
    || typeof value.textPostsEnabled !== 'boolean' || !parseModerationMode(value.moderationMode)
    || !enumeration(value.moderationModeSource, ['global', 'performance']) || !revision(value.globalModerationRevision)
    || !revision(value.revision) || !text(value.publicNote, 1000, false)) return null;
  return cloneContract(value) as unknown as PerformancePolicy;
}

function validState(value: RecordValue, contentRevision: unknown): boolean {
  if (!revision(contentRevision) || !revision(value.stateRevision)
    || !enumeration(value.status, ['draft', 'pending_review', 'rejected', 'published', 'hidden'])
    || !enumeration(value.reviewState, ['not_submitted', 'pending_review', 'approved', 'rejected'])
    || !(value.publishedAt === null || timestamp(value.publishedAt))) return false;
  const policy = value.submittedPolicy;
  if (policy !== null && (!exact(policy, ['mode', 'source', 'performancePolicyRevision', 'globalModerationRevision'])
    || !parseModerationMode(policy.mode) || !enumeration(policy.source, ['global', 'performance'])
    || !revision(policy.performancePolicyRevision) || !revision(policy.globalModerationRevision))) return false;
  if (value.status === 'published') {
    if (value.publicRevision !== contentRevision || !timestamp(value.publishedAt) || !object(policy)) return false;
    if (value.publicationBasis === 'human_approved') return value.reviewState === 'approved' && policy.mode === 'pre_moderation';
    return value.publicationBasis === 'post_moderation_policy' && policy.mode === 'post_moderation'
      && ['pending_review', 'approved'].includes(value.reviewState);
  }
  if (value.publicRevision !== null || value.publicationBasis !== null) return false;
  if (value.status === 'draft') return value.reviewState === 'not_submitted' && policy === null;
  if (value.status === 'pending_review') return value.reviewState === 'pending_review' && object(policy) && policy.mode === 'pre_moderation';
  if (value.status === 'rejected') return value.reviewState === 'rejected' && object(policy);
  return object(policy) && timestamp(value.publishedAt) && ['pending_review', 'approved'].includes(value.reviewState);
}
export function parsePostModerationState(value: unknown, contentRevision: number): PostModerationState | null {
  return exact(value, stateKeys) && validState(value, contentRevision) ? cloneContract(value) as unknown as PostModerationState : null;
}
export function parseModerationItem(value: unknown): ModerationItem | null {
  if (!exact(value, [...stateKeys, 'id', 'kind', 'performanceId', 'authorId', 'body', 'revision', 'submittedAt'])
    || !id(value.id) || value.kind !== 'post' || !id(value.performanceId) || !id(value.authorId)
    || !text(value.body, 5000, false) || !timestamp(value.submittedAt) || !validState(value, value.revision)
    || value.status === 'draft' || value.reviewState === 'not_submitted') return null;
  return cloneContract(value) as unknown as ModerationItem;
}
function validModerationQuery(value: unknown): value is ModerationQuery {
  return exact(value, ['page', 'pageSize', 'kind', 'status', 'reviewState', 'sort', 'order'])
    && revision(value.page) && value.page <= 10000 && revision(value.pageSize) && value.pageSize <= 50
    && (value.kind === null || value.kind === 'post')
    && (value.status === null || enumeration(value.status, ['pending_review', 'rejected', 'published', 'hidden']))
    && (value.reviewState === null || enumeration(value.reviewState, ['pending_review', 'approved', 'rejected']))
    && enumeration(value.sort, ['submittedAt', 'id']) && enumeration(value.order, ['asc', 'desc']);
}
// Correlate the response with its query; live authorization and scope remain API responsibilities.
export function parseModerationList(value: unknown, query: ModerationQuery): AdminList<ModerationItem> | null {
  if (!validModerationQuery(query) || !exact(value, ['data', 'total']) || !revision(value.total, 0)
    || !Array.isArray(value.data)) return null;
  const offset = (query.page - 1) * query.pageSize;
  if (value.data.length !== Math.min(query.pageSize, Math.max(0, value.total - offset))) return null;
  const seen = new Set<string>();
  let previous: ModerationItem | null = null;
  for (const candidate of value.data) {
    const item = parseModerationItem(candidate);
    if (!item || seen.has(item.id) || (query.status !== null && item.status !== query.status)
      || (query.reviewState !== null && item.reviewState !== query.reviewState)) return null;
    if (previous) {
      const currentKey = query.sort === 'id' ? item.id : item.submittedAt;
      const previousKey = query.sort === 'id' ? previous.id : previous.submittedAt;
      const comparison = currentKey === previousKey
        ? (item.id < previous.id ? -1 : 1) : (currentKey < previousKey ? -1 : 1);
      if (query.order === 'asc' ? comparison < 0 : comparison > 0) return null;
    }
    seen.add(item.id); previous = item;
  }
  return cloneContract(value) as unknown as AdminList<ModerationItem>;
}
export function parsePostWriteReceipt(value: unknown): PostWriteReceipt | null {
  return exact(value, [...stateKeys, 'contractVersion', 'operationId', 'postId', 'revision', 'updatedAt', 'replayed'])
    && value.contractVersion === COMMUNITY_CONTRACT_VERSION && id(value.operationId) && id(value.postId)
    && timestamp(value.updatedAt) && typeof value.replayed === 'boolean' && validState(value, value.revision)
    && (value.publishedAt === null || (typeof value.publishedAt === 'string' && value.publishedAt <= value.updatedAt))
    && (value.status === 'draft' || value.status === 'pending_review'
      || (value.status === 'published' && value.reviewState === 'pending_review'))
    ? cloneContract(value) as unknown as PostWriteReceipt : null;
}
export function parseLegacyPostWriteReceipt(value: unknown): LegacyPostWriteReceipt | null {
  return exact(value, ['operationId', 'postId', 'status', 'revision', 'updatedAt', 'replayed'])
    && id(value.operationId) && id(value.postId) && enumeration(value.status, ['draft', 'pending_review'])
    && revision(value.revision) && timestamp(value.updatedAt) && value.replayed === true
    ? cloneContract(value) as unknown as LegacyPostWriteReceipt : null;
}
export function parsePostWriteResponse(value: unknown, options: { allowLegacyReplay?: boolean } = {}): PostWriteResponse | null {
  if (object(value) && Object.hasOwn(value, 'contractVersion')) return parsePostWriteReceipt(value);
  return options.allowLegacyReplay === true ? parseLegacyPostWriteReceipt(value) : null;
}
export function parsePostModerationReceipt(value: unknown): PostModerationReceipt | null {
  if (!object(value) || !enumeration(value.action, ['posts:approve', 'posts:reject', 'posts:hide', 'posts:restore'])) return null;
  const name = value.action === 'posts:approve' ? 'ApprovePostResponse'
    : value.action === 'posts:reject' ? 'RejectPostResponse'
      : value.action === 'posts:hide' ? 'HidePostResponse' : 'RestorePostResponse';
  return validateAdminCommandSchema(name, value) && validState(value, value.contentRevision)
    && (value.publishedAt === null || (typeof value.publishedAt === 'string' && typeof value.appliedAt === 'string' && value.publishedAt <= value.appliedAt))
    ? cloneContract(value) as unknown as PostModerationReceipt : null;
}
export function parseUserControlReceipt(value: unknown): UserControlReceipt | null {
  if (!object(value) || !enumeration(value.action, ['users:ban', 'users:unban'])) return null;
  return decodeSchema(value.action === 'users:ban' ? 'BanUserResponse' : 'UnbanUserResponse', value);
}
export function parseGrantControlReceipt(value: unknown): GrantControlReceipt | null {
  const receipt = decodeSchema<GrantControlReceipt>('ReplaceUserGrantsResponse', value);
  return receipt && validGrants(receipt.grants) ? receipt : null;
}

export function parseBatchModerationCommand(value: unknown): BatchModerationCommand | null {
  if (!exact(value, ['batchId', 'commandDigest', 'items']) || !id(value.batchId)
    || typeof value.commandDigest !== 'string' || !COMMAND_DIGEST_PATTERN.test(value.commandDigest)
    || !Array.isArray(value.items) || value.items.length < 1 || value.items.length > ADMIN_COMMAND_LIMITS.batchItems) return null;
  const itemIds = new Set<string>();
  const postIds = new Set<string>();
  for (const item of value.items) {
    if (!exact(item, ['itemId', 'postId', 'action', 'input']) || !id(item.itemId) || !id(item.postId)
      || itemIds.has(item.itemId) || postIds.has(item.postId)) return null;
    const decoded = item.action === 'posts:approve' ? parseApprovePostCommand(item.input)
      : item.action === 'posts:reject' ? parseRejectPostCommand(item.input)
        : item.action === 'posts:flag' ? parseFlagPostCommand(item.input) : null;
    if (!decoded) return null;
    itemIds.add(item.itemId); postIds.add(item.postId);
  }
  return cloneContract(value) as unknown as BatchModerationCommand;
}

function receiptBase(value: RecordValue): boolean {
  return value.contractVersion === COMMUNITY_CONTRACT_VERSION && id(value.operationId)
    && value.outcome === 'applied' && timestamp(value.appliedAt) && typeof value.replayed === 'boolean';
}
export function parseFlagPostReceipt(value: unknown): FlagPostReceipt | null {
  return exact(value, ['contractVersion', 'operationId', 'outcome', 'appliedAt', 'replayed', 'action', 'postId', 'flagId', 'contentRevision', 'stateRevision', 'status'])
    && receiptBase(value) && value.action === 'posts:flag' && id(value.postId) && id(value.flagId)
    && revision(value.contentRevision) && revision(value.stateRevision)
    && enumeration(value.status, ['pending_review', 'published'])
    ? cloneContract(value) as unknown as FlagPostReceipt : null;
}
function validError(value: unknown): value is { code: string; message: string; requestId: string } {
  return exact(value, ['code', 'message', 'requestId']) && enumeration(value.code, [
    'validation_failed', 'unauthenticated', 'identity_changed', 'forbidden', 'step_up_required',
    'conflict', 'contract_mismatch', 'quota_exceeded', 'service_unavailable', 'not_found',
  ]) && text(value.message, 8192) && id(value.requestId);
}
// Results are accepted only against the exact immutable request manifest.
export function parseBatchModerationReceipt(value: unknown, command: BatchModerationCommand): BatchModerationReceipt | null {
  if (!parseBatchModerationCommand(command) || !exact(value, ['contractVersion', 'operationId', 'batchId', 'commandDigest', 'results'])
    || value.contractVersion !== COMMUNITY_CONTRACT_VERSION || !id(value.operationId)
    || value.batchId !== command.batchId || value.commandDigest !== command.commandDigest
    || !Array.isArray(value.results) || value.results.length !== command.items.length) return null;
  let interrupted = false;
  for (let index = 0; index < command.items.length; index += 1) {
    const result = value.results[index];
    const item = command.items[index];
    if (!object(result) || result.itemId !== item.itemId || result.postId !== item.postId) return null;
    if (result.outcome === 'applied') {
      if (interrupted || !exact(result, ['itemId', 'postId', 'outcome', 'receipt'])) return null;
      const receipt = item.action === 'posts:flag' ? parseFlagPostReceipt(result.receipt) : parsePostModerationReceipt(result.receipt);
      if (!receipt || receipt.action !== item.action || receipt.postId !== item.postId
        || receipt.contentRevision !== item.input.targetContentRevision
        || receipt.stateRevision !== item.input.expectedStateRevision + 1) return null;
    } else {
      if (!exact(result, ['itemId', 'postId', 'outcome', 'error'])
        || !enumeration(result.outcome, ['failed', 'not_attempted']) || !validError(result.error)) return null;
      if (result.outcome === 'not_attempted' || ['unauthenticated', 'identity_changed', 'forbidden', 'step_up_required'].includes(result.error.code)) interrupted = true;
    }
  }
  return cloneContract(value) as unknown as BatchModerationReceipt;
}

function validCover(value: unknown): boolean {
  return exact(value, ['schemaVersion', 'template', 'templateVersion', 'fontVersion', 'palette', 'title', 'subtitle', 'align', 'aspect', 'seed'])
    && value.schemaVersion === 1 && value.templateVersion === 1 && value.fontVersion === 1
    && enumeration(value.template, ['moon-note', 'moon-orbit', 'tour-ticket'])
    && enumeration(value.palette, ['cream-moss', 'night-ink', 'chili-rust'])
    && text(value.title, 48) && (value.subtitle === null || text(value.subtitle, 96, false))
    && enumeration(value.align, ['start', 'center']) && enumeration(value.aspect, ['1:1', '4:5'])
    && typeof value.seed === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$/.test(value.seed);
}
export function parseOwnPost(value: unknown): OwnPost | null {
  if (!exact(value, [...stateKeys, 'id', 'performanceId', 'revision', 'body', 'cover', 'createdAt', 'updatedAt', 'submittedAt', 'reviewedAt', 'authorFeedback'])
    || !id(value.id) || !id(value.performanceId) || !validState(value, value.revision)
    || !text(value.body, 5000, false) || !(value.cover === null || validCover(value.cover))
    || !timestamp(value.createdAt) || !timestamp(value.updatedAt) || value.createdAt > value.updatedAt
    || !(value.authorFeedback === null || text(value.authorFeedback, ADMIN_COMMAND_LIMITS.authorFeedbackCharacters))) return null;
  for (const field of ['submittedAt', 'reviewedAt', 'publishedAt']) {
    const time = value[field];
    if (time !== null && (!timestamp(time) || time < value.createdAt || time > value.updatedAt)) return null;
  }
  if (value.status === 'draft') {
    if (value.submittedAt !== null || value.reviewedAt !== null || value.authorFeedback !== null) return null;
  } else if (!timestamp(value.submittedAt)) return null;
  if (value.reviewState === 'pending_review' && (value.reviewedAt !== null || value.authorFeedback !== null)) return null;
  if (['approved', 'rejected'].includes(value.reviewState as string)
    && (!timestamp(value.reviewedAt) || !timestamp(value.submittedAt) || value.reviewedAt < value.submittedAt)) return null;
  if (value.reviewState === 'rejected' && !text(value.authorFeedback, ADMIN_COMMAND_LIMITS.authorFeedbackCharacters)) return null;
  return cloneContract(value) as unknown as OwnPost;
}
export function parseOwnPostPage(value: unknown, limit = 20): OwnPostPage | null {
  if (!revision(limit) || !exact(value, ['contractVersion', 'items', 'nextCursor', 'snapshotAt'])
    || value.contractVersion !== COMMUNITY_CONTRACT_VERSION || !timestamp(value.snapshotAt)
    || !(value.nextCursor === null || text(value.nextCursor, 8192))
    || !Array.isArray(value.items) || value.items.length > limit) return null;
  const seen = new Set<string>();
  let previous: OwnPost | null = null;
  for (const candidate of value.items) {
    const post = parseOwnPost(candidate);
    if (!post || seen.has(post.id) || post.updatedAt > value.snapshotAt
      || (previous && (post.updatedAt > previous.updatedAt || (post.updatedAt === previous.updatedAt && post.id >= previous.id)))) return null;
    seen.add(post.id); previous = post;
  }
  return cloneContract(value) as unknown as OwnPostPage;
}
