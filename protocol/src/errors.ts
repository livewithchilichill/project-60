import type { ApiError } from '@lwcc/contracts/v2';
import { MOTION_ERROR_STATUS } from '@lwcc/contracts/motion-v2';

type ErrorCode = ApiError['error']['code'] | 'content_safety_blocked' | 'content_safety_review_required';
export type MotionErrorDetailCode = keyof typeof MOTION_ERROR_STATUS;

const errors: Record<ErrorCode, { status: number; message: string }> = {
  validation_failed: { status: 400, message: 'Request validation failed.' },
  unauthenticated: { status: 401, message: 'Sign in is required.' },
  identity_changed: { status: 401, message: 'The signed-in account has changed.' },
  forbidden: { status: 403, message: 'This action is not permitted.' },
  step_up_required: { status: 403, message: 'Recent verification is required.' },
  conflict: { status: 409, message: 'The resource revision has changed.' },
  contract_mismatch: { status: 503, message: 'Post writes require lwcc.community.v2. Upgrade the client and retry the original command and key.' },
  quota_exceeded: { status: 429, message: 'The current quota is exhausted.' },
  service_unavailable: { status: 503, message: 'The required service is not ready.' },
  not_found: { status: 404, message: 'The resource was not found.' },
  content_safety_blocked: { status: 422, message: 'The submitted content was blocked by the content safety policy.' },
  content_safety_review_required: { status: 422, message: 'The submitted content requires review before it can be used.' },
};

const responseHeadersByFailure = new WeakMap<ApiFailure, HeadersInit | undefined>();
// S5 motion (§7.1): domain failures carry a machine-readable detailCode plus the exact
// domain HTTP status (413/415/422/429/404/409) on top of the shared ApiError envelope.
// Both ride a WeakMap so the failure instance's enumerable shape stays exactly { code }.
const failureOptionsByFailure = new WeakMap<ApiFailure, { detailCode: string | null; status?: number }>();

export interface ApiFailureOptions {
  detailCode?: MotionErrorDetailCode;
  status?: number;
}

export class ApiFailure extends Error {
  readonly code: ErrorCode;

  constructor(code: ErrorCode, message?: string, responseHeaders?: HeadersInit, options?: ApiFailureOptions) {
    super(message ?? errors[code].message);
    this.code = code;
    responseHeadersByFailure.set(this, responseHeaders);
    failureOptionsByFailure.set(this, { detailCode: options?.detailCode ?? null, status: options?.status });
  }

  get status() { return failureOptionsByFailure.get(this)?.status ?? errors[this.code].status; }
  get detailCode() { return failureOptionsByFailure.get(this)?.detailCode ?? null; }
  get responseHeaders() { return responseHeadersByFailure.get(this); }
}

export type ServiceNotReadyReason =
  | 'database_binding_missing' | 'cursor_secret_missing_or_invalid' | 'schema_missing_or_incompatible' | 'database_unavailable'
  | 'identity_bridge_not_ready' | 'media_storage_not_ready' | 'media_queue_not_ready' | 'media_sanitizer_not_ready'
  | 'moderation_repository_not_ready' | 'historical_post_metadata_incomplete'
  | 'admin_origin_missing_or_invalid' | 'control_reconcile_secret_missing_or_invalid' | 'control_runtime_ports_not_ready'
  | 'moderation_batch_disabled' | 'moderation_batch_paid_tier_required' | 'moderation_batch_runtime_ports_not_ready'
  // BA-4 §7: the production reset face is not-ready until the delivery channel lands.
  | 'reset_delivery_not_ready';

const readinessMessages: Record<ServiceNotReadyReason, string> = {
  database_binding_missing: 'The community database binding is missing.',
  cursor_secret_missing_or_invalid: 'The feed cursor signing secret is missing or invalid.',
  schema_missing_or_incompatible: 'The community database migration is missing or incompatible.',
  database_unavailable: 'The community database is unavailable.',
  identity_bridge_not_ready: 'The trusted identity bridge is not ready.',
  media_storage_not_ready: 'The media storage service is not ready.',
  media_queue_not_ready: 'The media processing queue is not ready.',
  media_sanitizer_not_ready: 'The media image sanitizer is not ready.',
  moderation_repository_not_ready: 'The moderation repository is not ready.',
  historical_post_metadata_incomplete: 'Historical post content, submission policy, submission time or author feedback metadata is incomplete.',
  admin_origin_missing_or_invalid: 'The admin origin configuration is missing or invalid.',
  control_reconcile_secret_missing_or_invalid: 'The independent control reconciliation credential is missing or invalid.',
  control_runtime_ports_not_ready: 'The control runtime service ports are not ready.',
  moderation_batch_disabled: 'The moderation batch runtime is not enabled.',
  moderation_batch_paid_tier_required: 'The moderation batch runtime requires an explicit paid D1 tier.',
  moderation_batch_runtime_ports_not_ready: 'The moderation batch runtime service ports are not ready.',
  reset_delivery_not_ready: 'Password reset delivery is not ready.',
};

export function unavailable(reason: ServiceNotReadyReason): never {
  throw new ApiFailure('service_unavailable', readinessMessages[reason]);
}

export function fail(code: ErrorCode, message?: string): never {
  throw new ApiFailure(code, message);
}

export function motionFail(detailCode: MotionErrorDetailCode, message?: string): never {
  const status = MOTION_ERROR_STATUS[detailCode];
  const code: ErrorCode = status === 429
    ? 'quota_exceeded'
    : status === 404
      ? 'not_found'
      : status === 409
        ? 'conflict'
        : 'validation_failed';
  throw new ApiFailure(code, message, undefined, { detailCode, status });
}

export function errorResponse(error: unknown, requestId: string): Response {
  const failure = error instanceof ApiFailure ? error : new ApiFailure('service_unavailable');
  const body = { error: { code: failure.code, message: failure.message, requestId,
    ...(failure.detailCode === null ? {} : { detailCode: failure.detailCode }) } };
  return Response.json(body, { status: failure.status, headers: failure.responseHeaders });
}
