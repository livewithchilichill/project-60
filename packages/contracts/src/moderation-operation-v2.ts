import {
  COMMUNITY_CONTRACT_VERSION, COMMUNITY_IDENTIFIER_PATTERN,
  parseApprovePostCommand, parseRejectPostCommand, parseFlagPostCommand, parseHidePostCommand, parseRestorePostCommand,
  parsePostModerationReceipt, parseFlagPostReceipt, parseBatchModerationCommand, parseBatchModerationReceipt,
} from './v2.ts';
import type {
  ApprovePostCommand, RejectPostCommand, FlagPostCommand, HidePostCommand, RestorePostCommand,
  PostModerationReceipt, FlagPostReceipt, BatchModerationCommand, BatchModerationReceipt,
} from './v2.ts';

export const MODERATION_OPERATION_ENDPOINTS = Object.freeze({
  batch: '/api/admin/moderation/batch',
  operations: '/api/admin/moderation/operations',
  operationByKey: '/api/admin/moderation/operations/by-key',
});
export const SINGLE_MODERATION_ACTIONS = ['posts:approve', 'posts:reject', 'posts:flag', 'posts:hide', 'posts:restore'] as const;
export type SingleModerationAction = typeof SINGLE_MODERATION_ACTIONS[number];
export interface ModerationOperationLookup {
  action: SingleModerationAction | 'moderation:batch';
  // postId for a single command, batchId for a batch. The key stays in its header.
  targetId: string;
}
export type SingleModerationExpectation = { targetId: string; operationId?: string } & (
  | { action: 'posts:approve'; command: ApprovePostCommand }
  | { action: 'posts:reject'; command: RejectPostCommand }
  | { action: 'posts:flag'; command: FlagPostCommand }
  | { action: 'posts:hide'; command: HidePostCommand }
  | { action: 'posts:restore'; command: RestorePostCommand }
);
export type SingleModerationOperationStatus = {
  operationId: string; state: 'applied'; updatedAt: string;
} & (
  | { action: PostModerationReceipt['action']; receipt: PostModerationReceipt }
  | { action: 'posts:flag'; receipt: FlagPostReceipt }
);
export type BatchOperationStatus = {
  contractVersion: typeof COMMUNITY_CONTRACT_VERSION;
  operationId: string;
  action: 'moderation:batch';
  batchId: string;
  commandDigest: string;
  updatedAt: string;
} & (
  // Running includes paused work. GET neither resumes nor terminates it.
  | { state: 'running'; receipt: null }
  | { state: 'completed'; receipt: BatchModerationReceipt }
);
export type ModerationOperationStatus = SingleModerationOperationStatus | BatchOperationStatus;
export type BatchModerationPostResponse =
  | { status: 200; body: BatchModerationReceipt }
  | { status: 202; body: Extract<BatchOperationStatus, { state: 'running' }> };

type RecordValue = Record<string, unknown>;
function exact(value: unknown, keys: readonly string[]): value is RecordValue {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && [Object.prototype, null].includes(Object.getPrototypeOf(value))
    && Reflect.ownKeys(value).length === keys.length && keys.every(key => {
      const d = Object.getOwnPropertyDescriptor(value, key);
      return d !== undefined && Object.hasOwn(d, 'value') && d.enumerable;
    });
}
function id(value: unknown): value is string {
  return typeof value === 'string' && COMMUNITY_IDENTIFIER_PATTERN.test(value);
}
function time(value: unknown): value is string {
  return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)
    && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;
}
function singleAction(value: unknown): value is SingleModerationAction {
  return typeof value === 'string' && SINGLE_MODERATION_ACTIONS.includes(value as SingleModerationAction);
}
// Existing C1 decoders consume JSON. Check data descriptors before calling them on in-memory values.
function plainData(value: unknown, ancestors = new Set<object>(), depth = 0): boolean {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return true;
  if (typeof value === 'number') return Number.isFinite(value);
  if (typeof value !== 'object' || depth > 12 || ancestors.has(value)) return false;
  const array = Array.isArray(value);
  if (array ? Object.getPrototypeOf(value) !== Array.prototype || value.length > 20
    : ![Object.prototype, null].includes(Object.getPrototypeOf(value))) return false;
  const keys = Reflect.ownKeys(value);
  if (array ? keys.length !== value.length + 1 : keys.length > 32) return false;
  ancestors.add(value);
  for (const key of keys) {
    if (array && key === 'length') continue;
    if (typeof key !== 'string' || (array && !/^(0|[1-9][0-9]*)$/.test(key))) return false;
    const d = Object.getOwnPropertyDescriptor(value, key);
    if (!d || !Object.hasOwn(d, 'value') || !d.enumerable || !plainData(d.value, ancestors, depth + 1)) return false;
  }
  ancestors.delete(value);
  return true;
}
function clone<T>(value: T): T { return JSON.parse(JSON.stringify(value)) as T; }

export function parseModerationOperationLookup(value: unknown): ModerationOperationLookup | null {
  return exact(value, ['action', 'targetId']) && id(value.targetId)
    && (singleAction(value.action) || value.action === 'moderation:batch')
    ? { action: value.action, targetId: value.targetId } : null;
}
export function decodeModerationOperationLookupParameters(input: Iterable<readonly [string, string]>): ModerationOperationLookup | null {
  const result: Record<string, string> = {};
  for (const [key, value] of input) {
    if (!['action', 'targetId'].includes(key) || Object.hasOwn(result, key) || typeof value !== 'string') return null;
    result[key] = value;
  }
  return parseModerationOperationLookup(result);
}

export function parseSingleModerationOperationStatus(value: unknown, expected: SingleModerationExpectation): SingleModerationOperationStatus | null {
  const expectedKeys = expected && typeof expected === 'object' && Object.hasOwn(expected, 'operationId')
    ? ['action', 'targetId', 'command', 'operationId'] : ['action', 'targetId', 'command'];
  if (!exact(expected, expectedKeys) || !plainData(expected) || !singleAction(expected.action)
    || !id(expected.targetId) || (Object.hasOwn(expected, 'operationId') && !id(expected.operationId))
    || !exact(value, ['operationId', 'action', 'state', 'receipt', 'updatedAt']) || !plainData(value)
    || !id(value.operationId) || value.action !== expected.action || value.state !== 'applied'
    || !time(value.updatedAt) || (expected.operationId !== undefined && value.operationId !== expected.operationId)) return null;
  const command = expected.action === 'posts:approve' ? parseApprovePostCommand(expected.command)
    : expected.action === 'posts:reject' ? parseRejectPostCommand(expected.command)
      : expected.action === 'posts:flag' ? parseFlagPostCommand(expected.command)
        : expected.action === 'posts:hide' ? parseHidePostCommand(expected.command) : parseRestorePostCommand(expected.command);
  const receipt = expected.action === 'posts:flag' ? parseFlagPostReceipt(value.receipt) : parsePostModerationReceipt(value.receipt);
  if (!command || !receipt || receipt.action !== expected.action || receipt.postId !== expected.targetId
    || receipt.operationId !== value.operationId || receipt.appliedAt > value.updatedAt
    || receipt.contentRevision !== command.targetContentRevision
    || receipt.stateRevision !== command.expectedStateRevision + 1) return null;
  return clone(value) as unknown as SingleModerationOperationStatus;
}

function finalReceipt(value: unknown, command: BatchModerationCommand, operationId?: string): BatchModerationReceipt | null {
  if (!plainData(value)) return null;
  const receipt = parseBatchModerationReceipt(value, command);
  if (!receipt || (operationId !== undefined && receipt.operationId !== operationId)) return null;
  const operations = new Set([receipt.operationId]);
  let stopped = false;
  for (const result of receipt.results) {
    if (stopped && result.outcome !== 'not_attempted') return null;
    if (result.outcome === 'applied') {
      if (operations.has(result.receipt.operationId)) return null;
      operations.add(result.receipt.operationId);
    } else if (result.outcome === 'not_attempted'
      || ['unauthenticated', 'identity_changed', 'forbidden', 'step_up_required'].includes(result.error.code)) stopped = true;
  }
  return receipt;
}
export function parseBatchOperationStatus(value: unknown, command: BatchModerationCommand, operationId?: string): BatchOperationStatus | null {
  if (!plainData(command) || !parseBatchModerationCommand(command)
    || (operationId !== undefined && !id(operationId))
    || !exact(value, ['contractVersion', 'operationId', 'action', 'batchId', 'commandDigest', 'state', 'receipt', 'updatedAt'])
    || value.contractVersion !== COMMUNITY_CONTRACT_VERSION || value.action !== 'moderation:batch'
    || !id(value.operationId) || (operationId !== undefined && value.operationId !== operationId)
    || value.batchId !== command.batchId || value.commandDigest !== command.commandDigest || !time(value.updatedAt)) return null;
  if (value.state === 'running') return value.receipt === null ? clone(value) as BatchOperationStatus : null;
  if (value.state !== 'completed') return null;
  const receipt = finalReceipt(value.receipt, command, value.operationId);
  const updatedAt = value.updatedAt;
  if (!receipt || receipt.results.some(result => result.outcome === 'applied' && result.receipt.appliedAt > updatedAt)) return null;
  return { ...clone(value), receipt } as BatchOperationStatus;
}
// HTTP 200 is a complete per-item receipt, not a claim that every item succeeded.
export function parseBatchModerationPostResponse(status: number, value: unknown, command: BatchModerationCommand, operationId?: string): BatchModerationPostResponse | null {
  if (!plainData(command) || !parseBatchModerationCommand(command) || (operationId !== undefined && !id(operationId))) return null;
  if (status === 200) {
    const receipt = finalReceipt(value, command, operationId);
    return receipt ? { status, body: receipt } : null;
  }
  if (status !== 202) return null;
  const progress = parseBatchOperationStatus(value, command, operationId);
  return progress?.state === 'running' ? { status, body: progress } : null;
}
