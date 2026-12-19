import type { AdminOperationStatus } from '@lwcc/contracts/v2';
import type { ConsoleAdminSession, ConsoleApiError } from './host.ts';
import { createReviewController } from './review-controller.ts';
import type { ReviewSnapshot, ReviewTransport } from './review-controller.ts';
import type { ControlInput, PreparedControl, ControlReceipt } from './control-domain.ts';
import { safeCommandError } from './private-command-transport.ts';

export interface ControlRecoveryEvidence {
  readonly sealed: boolean;
  readonly operation: PreparedControl | null;
  readonly receipt: ControlReceipt | null;
}

export interface ControlRecoveryTransport extends ReviewTransport<ControlInput, PreparedControl, ControlReceipt> {
  recovery(): ControlRecoveryEvidence | null;
  seal(): void;
  discard(): void;
  lookup(): Promise<AdminOperationStatus>;
  isLookupCurrent(value: unknown): boolean;
}

export interface ControlSnapshot extends ReviewSnapshot<ControlInput, PreparedControl, ControlReceipt> {
  readonly recovery: 'none' | 'sealed' | 'ready' | 'checking';
  readonly progress: AdminOperationStatus | null;
}

export function createControlController(
  transport: ControlRecoveryTransport,
  session: ConsoleAdminSession,
  options: { now?: () => number } = {},
) {
  const core = createReviewController<ControlInput, PreparedControl, ControlReceipt>(transport, options);
  const listeners = new Set<() => void>();
  let epoch = session.getSnapshot().epoch;
  let progress: AdminOperationStatus | null = null;
  let checking = false;
  let lookupGeneration = 0;
  let lookupError: (ConsoleApiError & { writeMayHaveStarted?: boolean }) | null = null;
  let snapshot: ControlSnapshot;
  function publish() {
    const base = core.getSnapshot();
    const evidence = transport.recovery();
    const sealed = evidence?.sealed === true;
    const receipt = evidence?.receipt ?? base.receipt;
    snapshot = Object.freeze({ ...base,
      ...(sealed ? { stage: progress || evidence.receipt ? 'success' as const : 'unknown' as const, operation: evidence.operation,
        input: null, expiresAt: null, finalDispatched: true, receipt: evidence.receipt, readinessReason: null,
        error: lookupError } : { stage: receipt ? 'success' as const : base.stage, receipt,
        error: lookupError ?? (receipt ? null : base.error) }),
      recovery: checking ? 'checking' : sealed ? evidence.operation ? 'ready' : 'sealed' : 'none', progress });
    for (const listener of listeners) listener();
  }
  core.subscribe(publish);
  session.subscribe(() => {
    const state = session.getSnapshot();
    if (state.epoch !== epoch) {
      epoch = state.epoch;
      progress = null; lookupError = null;
      transport.seal();
      core.clear();
    }
    publish();
  });
  publish();
  return {
    subscribe(listener: () => void) { listeners.add(listener); return () => { listeners.delete(listener); }; },
    getSnapshot: () => snapshot,
    hasPending() { return core.hasPending() || transport.recovery() !== null || checking; },
    async begin(input: ControlInput) {
      if (checking || transport.recovery()) return;
      progress = null; lookupError = null;
      await core.begin(input);
    },
    verifyPassword: core.verifyPassword,
    async execute(handle: string) {
      if (transport.recovery()?.sealed || checking) throw safeCommandError({ code: 'session_changed', statusCode: 409 });
      lookupError = null;
      try { return await core.execute(handle); } finally { publish(); }
    },
    async lookup() {
      if (checking) return;
      const current = ++lookupGeneration;
      checking = true; lookupError = null; publish();
      try {
        const result = await transport.lookup();
        if (current === lookupGeneration && transport.isLookupCurrent(result)) progress = result;
      } catch (error) {
        if (current === lookupGeneration && transport.isLookupCurrent(error)) {
          lookupError = safeCommandError(error);
          if (!transport.recovery()) { progress = null; core.clear(); }
        }
      }
      finally { if (current === lookupGeneration) { checking = false; publish(); } }
    },
    clear() {
      ++lookupGeneration; checking = false; progress = null; lookupError = null;
      transport.discard(); core.clear(); publish();
    },
  };
}
export type ControlController = ReturnType<typeof createControlController>;
