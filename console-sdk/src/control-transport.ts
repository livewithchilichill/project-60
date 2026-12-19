import type { AdminOperationStatus } from '@lwcc/contracts/v2';
import { COMMUNITY_CONTRACT_VERSION } from '@lwcc/contracts/v2';
import { parseStepUpChallengeInput } from '@lwcc/contracts/admin-step-up-v2';
import { abortable } from './abortable.ts';
import { consoleHost } from './host.ts';
import type { ConsoleAdminClient, ConsoleAdminSession, ConsoleApiError, ConsoleCommandContext } from './host.ts';
import { createPrivateCommandTransport, freezeCommand, privateHeaders, safeCommandError } from './private-command-transport.ts';
import { identityControlDomain } from './control-domain.ts';
import type { ControlInput, PreparedControl, ControlReceipt } from './control-domain.ts';

export type ControlDomain = typeof identityControlDomain;

function apiError(statusCode: number, code: string, message: string): ConsoleApiError {
  return new (consoleHost().AdminApiError)(statusCode, code, message);
}

// This record is matching evidence only. No context, proof, CSRF or password survives an epoch.
interface RecoveryRecord {
  actorUserId: string;
  operation: PreparedControl;
  operationId: string | null;
  firstReceipt: ControlReceipt | null;
  sealed: boolean;
}

export function createControlTransport(client: ConsoleAdminClient, session: ConsoleAdminSession,
  options: { now?: () => number; key?: () => string; domain?: ControlDomain } = {}) {
  const domain = options.domain ?? identityControlDomain;
  let record: RecoveryRecord | null = null;
  let recoveryLifetime = new AbortController();
  // Publication guards stay private, including when an await resumes after an epoch change.
  const lookupGuards = new WeakMap<object, () => void>();
  const core = createPrivateCommandTransport<ControlInput, PreparedControl, ControlReceipt>(client, session, {
    async prepare(input, context, signal) {
      const parsed = domain.parseControlInput(input, context.identity);
      const value = await abortable(() => client.request(domain.readPath(parsed), { signal, headers: privateHeaders(context) }), signal);
      context.assertCurrent();
      const prepared = domain.absorbRead(input, context.identity, value, context);
      const intent = parseStepUpChallengeInput({ contractVersion: COMMUNITY_CONTRACT_VERSION, action: prepared.action,
        resource: domain.controlResource(prepared.action, prepared.targetId), command: prepared.command });
      if (!intent) throw apiError(400, 'validation_failed', 'Invalid control intent.');
      return { data: prepared, intent };
    },
    authorize: (identity, operation) => domain.canControl(identity, operation.action, operation.targetId),
    endpoint: operation => domain.controlEndpoint(operation.action, operation.targetId),
    receipt: domain.confirmControlReceipt,
  }, options);

  function discard() {
    record = null;
    const previous = recoveryLifetime;
    recoveryLifetime = new AbortController();
    previous.abort(apiError(0, 'cancelled', 'Recovery discarded.'));
    core.clear();
  }
  function recovery() {
    if (!record) return null;
    const state = session.getSnapshot();
    if (state.status === 'ready') {
      if (state.identity.user.id !== record.actorUserId || !domain.canControl(state.identity, record.operation.action, record.operation.targetId)) {
        discard(); return null;
      }
      return { sealed: record.sealed, operation: record.operation, receipt: record.firstReceipt };
    }
    if (state.status === 'forbidden' || state.status === 'login' && state.error.code !== 'identity_changed') {
      discard(); return null;
    }
    return { sealed: true, operation: null, receipt: null };
  }
  return {
    ...core,
    async final(operation: PreparedControl, onDispatch: () => void) {
      const context = await session.readContext();
      context.assertCurrent();
      const actorUserId = context.identity.user.id;
      const receipt = await core.final(operation, () => {
        record ??= { actorUserId, operation, operationId: null, firstReceipt: null, sealed: false };
        onDispatch();
      });
      context.assertCurrent();
      if (record?.operation === operation) {
        record.operationId = receipt.operationId;
        record.firstReceipt ??= receipt;
      }
      return receipt;
    },
    seal() { if (record) record.sealed = true; core.clear(); },
    recovery,
    discard,
    isLookupCurrent(value: unknown): boolean {
      if (!value || typeof value !== 'object') return false;
      const guard = lookupGuards.get(value);
      if (!guard) return false;
      try { guard(); return true; } catch { return false; }
    },
    async lookup(): Promise<AdminOperationStatus> {
      const captured = record;
      const generation = recoveryLifetime;
      let context: ConsoleCommandContext | undefined;
      let lookupEpoch = session.getSnapshot().epoch;
      function assertLookupCurrent() {
        if (captured !== record || generation !== recoveryLifetime || generation.signal.aborted) throw apiError(0, 'cancelled', 'Recovery discarded.');
        if (context) context.assertCurrent();
        else if (session.getSnapshot().epoch !== lookupEpoch) throw apiError(409, 'session_changed', 'Operator context changed.');
      }
      try {
        if (!captured) throw apiError(409, 'invalid_context', 'No dispatched operation.');
        try { context = await session.verifyForCommand(generation.signal); }
        catch (error) {
          const code = safeCommandError(error).code;
          if (code !== 'identity_changed' && code !== 'session_changed') throw error;
          captured.sealed = true;
          const checking = session.check();
          lookupEpoch = session.getSnapshot().epoch;
          await checking;
          context = await session.readContext();
        }
        assertLookupCurrent();
        if (context.identity.user.id !== captured.actorUserId || !domain.canControl(context.identity, captured.operation.action, captured.operation.targetId)) {
          discard(); throw apiError(403, 'forbidden', 'Current control permission required.');
        }
        const params = new URLSearchParams({ action: captured.operation.action });
        if (captured.operation.targetId !== null) params.set('targetId', captured.operation.targetId);
        const path = `/api/admin/operations/${captured.operationId ?? 'by-key'}?${params}`;
        const headers: Record<string, string> = { ...privateHeaders(context) };
        if (captured.operationId === null) headers['Idempotency-Key'] = captured.operation.key;
        const signal = AbortSignal.any([context.signal, generation.signal]);
        const value = await abortable(() => client.request(path, { headers, signal }), signal);
        assertLookupCurrent();
        const operation = freezeCommand(domain.confirmControlOperation(value, captured.operation, captured.operationId ?? undefined));
        captured.operationId = operation.operationId;
        captured.firstReceipt ??= freezeCommand(operation.receipt as ControlReceipt);
        lookupGuards.set(operation, assertLookupCurrent);
        return operation;
      } catch (error) {
        let projected = safeCommandError(error);
        try {
          assertLookupCurrent();
          if (projected.statusCode === 401 && projected.code !== 'identity_changed' || projected.code === 'forbidden') {
            session.invalidate(projected);
            discard();
          }
        } catch (stale) { projected = safeCommandError(stale); }
        lookupGuards.set(projected, assertLookupCurrent);
        throw projected;
      }
    },
  };
}
export type ControlTransport = ReturnType<typeof createControlTransport>;
