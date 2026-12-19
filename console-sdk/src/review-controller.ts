import type { StepUpReadinessResponse } from '@lwcc/contracts/admin-step-up-v2';

export type ReviewStage = 'idle' | 'preparing' | 'unavailable' | 'password' | 'verified' | 'sending'
  | 'unknown' | 'conflict' | 'expired' | 'success' | 'error';
export interface ReviewError {
  readonly message: string;
  readonly code: string;
  readonly statusCode: number;
  readonly requestId: string | null;
}
export interface ReviewSnapshot<Input = unknown, Prepared = { handle: string }, Receipt = unknown> {
  readonly stage: ReviewStage;
  readonly operation: Prepared | null;
  readonly input: Input | null;
  readonly expiresAt: number | null;
  readonly error: ReviewError | null;
  readonly receipt: Receipt | null;
  readonly finalDispatched: boolean;
  readonly readinessReason: 'password_credentials_unavailable' | 'service_not_ready' | null;
}
export interface ReviewTransport<Input = unknown, Prepared = { handle: string }, Receipt = unknown> {
  prepare(input: Input): Promise<Prepared>;
  readiness(operation: Prepared): Promise<StepUpReadinessResponse>;
  challenge(operation: Prepared): Promise<{ expiresAt: number; verified: boolean }>;
  verify(operation: Prepared, password: string): Promise<{ expiresAt: number; verified: true }>;
  final(operation: Prepared, onDispatch: () => void): Promise<Receipt>;
  clear(): void;
}
export interface ReviewController<Input = unknown, Prepared = { handle: string }, Receipt = unknown> {
  subscribe(listener: () => void): () => void;
  getSnapshot(): ReviewSnapshot<Input, Prepared, Receipt>;
  begin(input: Input): Promise<void>;
  verifyPassword(password: string): Promise<void>;
  execute(handle: string): Promise<Receipt>;
  hasPending(): boolean;
  clear(): void;
}

const codes = new Set(['validation_failed', 'unauthenticated', 'identity_changed', 'forbidden', 'step_up_required',
  'conflict', 'contract_mismatch', 'quota_exceeded', 'service_unavailable', 'not_found', 'invalid_response',
  'timeout', 'aborted', 'cancelled', 'expired', 'binding_expired', 'csrf_expired', 'session_changed',
  'final_already_dispatched', 'invalid_context',
  // Identity vertical slice error envelope (contracts identity-v2, S6-SYSTEM-01): preserve
  // the CAS conflict and provider gate codes verbatim so the UI can drive recovery.
  'identity_revision_conflict', 'precondition_failed', 'provider_disabled', 'provider_unknown', 'not_authorized']);
function safeError(value: unknown): Error & ReviewError & { privateEpoch?: number } {
  const source = value && typeof value === 'object' ? value as Record<string, unknown> : {};
  const code = typeof source.code === 'string' && codes.has(source.code) ? source.code : 'service_unavailable';
  const statusCode = Number.isInteger(source.statusCode) && Number(source.statusCode) >= 0
    && Number(source.statusCode) <= 599 ? Number(source.statusCode) : 503;
  const requestId = typeof source.requestId === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(source.requestId)
    ? source.requestId : null;
  const error = Object.assign(new Error('Review operation failed.'), { code, statusCode, requestId }) as Error & ReviewError & { privateEpoch?: number };
  if (Number.isSafeInteger(source.privateEpoch) && Number(source.privateEpoch) >= 0) error.privateEpoch = Number(source.privateEpoch);
  return error;
}
function failure(code: string, statusCode = 409) { return safeError({ code, statusCode }); }
function project(error: ReviewError): ReviewError {
  return Object.freeze({ message: error.message, code: error.code, statusCode: error.statusCode, requestId: error.requestId });
}
function freeze<T>(value: T): T {
  if (value && typeof value === 'object') {
    for (const child of Object.values(value)) freeze(child);
    Object.freeze(value);
  }
  return value;
}
function initial<Input, Prepared, Receipt>(): ReviewSnapshot<Input, Prepared, Receipt> {
  return Object.freeze({ stage: 'idle', operation: null, input: null, expiresAt: null, error: null,
    receipt: null, finalDispatched: false, readinessReason: null });
}

export function createReviewController<Input = unknown, Prepared extends { handle: string } = { handle: string }, Receipt = unknown>(
  transport: ReviewTransport<Input, Prepared, Receipt>,
  options: { now?: () => number; redactInput?: (input: Input) => Input } = {}): ReviewController<Input, Prepared, Receipt> {
  const now = options.now ?? Date.now;
  const redactInput = options.redactInput;
  const listeners = new Set<() => void>();
  let snapshot = initial<Input, Prepared, Receipt>();
  let generation = 0;
  let busy = false;
  let expiryTimer: ReturnType<typeof setTimeout> | undefined;
  function stopTimer() { if (expiryTimer !== undefined) clearTimeout(expiryTimer); expiryTimer = undefined; }
  function publish(patch: Partial<ReviewSnapshot<Input, Prepared, Receipt>>) {
    snapshot = Object.freeze({ ...snapshot, ...patch });
    for (const listener of listeners) listener();
  }
  function expired() { return snapshot.expiresAt !== null && now() >= snapshot.expiresAt; }
  function armExpiry() {
    stopTimer();
    if (snapshot.expiresAt === null || snapshot.finalDispatched) return;
    const current = generation;
    expiryTimer = setTimeout(() => {
      expiryTimer = undefined;
      if (current !== generation || snapshot.finalDispatched) return;
      if (expired() && (snapshot.stage === 'password' || snapshot.stage === 'verified')) {
        publish({ stage: 'expired', error: project(failure('expired')) });
      }
    }, Math.max(0, Math.min(snapshot.expiresAt - now(), 2_147_483_647)));
    // Pending in-memory UI work must not keep a Node test/process alive.
    (expiryTimer as unknown as { unref?: () => void }).unref?.();
  }
  function current(token: number) { return token === generation; }
  function handleError(value: unknown, token: number) {
    const error = safeError(value);
    if (!current(token)) return error;
    if (error.statusCode === 401 || error.code === 'unauthenticated' || error.code === 'identity_changed'
      || error.code === 'session_changed' || error.code === 'cancelled' && !snapshot.finalDispatched
      || (error.statusCode === 403 && error.code === 'forbidden')) {
      stopTimer();
      transport.clear();
      publish({ ...initial<Input, Prepared, Receipt>(), stage: 'error', error: project(error) });
    } else if (error.statusCode === 409 && error.code === 'conflict') {
      stopTimer();
      publish({ stage: 'conflict', error: project(error) });
    } else if (snapshot.finalDispatched) {
      stopTimer();
      publish({ stage: 'unknown', error: project(error), receipt: null });
    } else if (error.code === 'binding_expired' || error.code === 'expired') {
      stopTimer();
      publish({ stage: 'expired', error: project(error) });
    } else if (error.code === 'step_up_required') {
      publish({ stage: snapshot.expiresAt !== null && !expired() ? 'password' : 'expired', error: project(error) });
      armExpiry();
    } else {
      publish({ stage: expired() ? 'expired' : snapshot.expiresAt !== null ? 'password' : 'error', error: project(error) });
    }
    return error;
  }
  function pending() {
    return snapshot.operation !== null && !['idle', 'success'].includes(snapshot.stage)
      || snapshot.stage === 'preparing';
  }
  return {
    subscribe(listener) { listeners.add(listener); return () => { listeners.delete(listener); }; },
    getSnapshot() { return snapshot; },
    hasPending: pending,
    clear() {
      ++generation;
      busy = false;
      stopTimer();
      transport.clear();
      publish(initial<Input, Prepared, Receipt>());
    },
    async begin(input) {
      if (busy || ['password', 'verified', 'sending', 'unknown'].includes(snapshot.stage)) return;
      const token = ++generation;
      stopTimer();
      transport.clear();
      busy = true;
      const captured = freeze(structuredClone(input));
      // The snapshot never retains sensitive command fields (e.g. clientSecret); the
      // unredacted capture is only passed to the transport for dispatch.
      publish({ ...initial<Input, Prepared, Receipt>(), stage: 'preparing',
        input: redactInput ? redactInput(captured) : captured });
      try {
        const operation = await transport.prepare(captured);
        if (!current(token)) return;
        publish({ operation });
        const readiness = await transport.readiness(operation);
        if (!current(token)) return;
        if (!readiness.available) {
          publish({ stage: 'unavailable', readinessReason: readiness.reason });
          return;
        }
        const binding = await transport.challenge(operation);
        if (!current(token)) return;
        publish({ expiresAt: binding.expiresAt, stage: now() >= binding.expiresAt ? 'expired'
          : binding.verified ? 'verified' : 'password' });
        armExpiry();
      } catch (error) { handleError(error, token); }
      finally { if (current(token)) busy = false; }
    },
    async verifyPassword(password) {
      if (busy || snapshot.stage !== 'password' || !snapshot.operation || snapshot.finalDispatched) return;
      if (expired()) { publish({ stage: 'expired', error: project(failure('expired')) }); return; }
      const token = generation;
      const operation = snapshot.operation;
      const fixedExpiry = snapshot.expiresAt;
      busy = true;
      publish({ stage: 'preparing', error: null });
      try {
        const binding = await transport.verify(operation, password);
        if (!current(token)) return;
        if (binding.expiresAt !== fixedExpiry || binding.verified !== true) throw failure('invalid_response', 502);
        publish({ stage: expired() ? 'expired' : 'verified', error: null });
        armExpiry();
      } catch (error) { handleError(error, token); }
      finally { password = ''; if (current(token)) busy = false; }
    },
    async execute(handle) {
      if (busy || !snapshot.operation || snapshot.operation.handle !== handle
        || !['verified', 'unknown', 'success'].includes(snapshot.stage)) throw failure('conflict');
      if (!snapshot.finalDispatched && expired()) {
        publish({ stage: 'expired', error: project(failure('expired')) });
        throw failure('expired');
      }
      const token = generation;
      const operation = snapshot.operation;
      busy = true;
      stopTimer();
      publish({ stage: 'sending', error: null });
      try {
        const receipt = await transport.final(operation, () => {
          if (current(token)) publish({ finalDispatched: true });
        });
        if (!current(token)) throw failure('cancelled');
        publish({ stage: 'success', receipt, error: null });
        return receipt;
      } catch (error) {
        throw handleError(error, token);
      } finally { if (current(token)) busy = false; }
    },
  };
}
