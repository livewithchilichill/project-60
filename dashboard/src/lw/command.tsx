// Lw/CC Dashboard 模板命令面（step-up / CAS / secret 受管通道的真实生命周期渲染）。
// 骑既有 createReviewController / createControlController 等真实控制器：begin → readiness
// → challenge → password → verified → final(custom {handle}) → success/unknown/conflict/expired。
// 本组件只把真实快照渲染成模板 .lw-* 形态，不伪造任何写入；最终提交经 Refine custom
// 命令入口分发到模块 dataHandler.executeCommand（注册表白名单）。

import { useEffect, useRef, useSyncExternalStore } from 'react';
import { useCustomMutation, useInvalidate } from '@refinedev/core';

export interface LwCommandSnapshot {
  readonly stage: string;
  readonly operation: { readonly handle: string; readonly key?: string; readonly command?: unknown } | null;
  readonly expiresAt: number | null;
  readonly error: { readonly message: string; readonly code: string; readonly statusCode: number; readonly requestId: string | null } | null;
  readonly receipt: unknown;
  readonly finalDispatched: boolean;
  readonly readinessReason: string | null;
  readonly recovery?: string;
  readonly progress?: { readonly state: string; readonly operationId?: string; readonly updatedAt?: string } | null;
}

export interface LwCommandController {
  subscribe(listener: () => void): () => void;
  getSnapshot(): LwCommandSnapshot;
  hasPending(): boolean;
  clear(): void;
  verifyPassword(password: string): Promise<void>;
  lookup?(): Promise<void>;
}

export const LW_STAGE_LABELS: Readonly<Record<string, string>> = {
  idle: '等待选择', preparing: '正在准备命令与二次验证', unavailable: '二次验证尚未就绪',
  password: '验证操作者密码', verified: '等待最终确认', sending: '正在提交原命令',
  unknown: '结果待确认', conflict: '目标修订已变化', expired: '二次验证已到期',
  success: '服务端已确认', error: '操作未完成',
};

export const LW_ERROR_LABELS: Readonly<Record<string, string>> = {
  validation_failed: '请检查理由、反馈和输入格式。',
  forbidden: '当前权限已发生变化，请重新检查工作区。',
  unauthenticated: '管理会话已结束，请重新登录。',
  identity_changed: '操作者身份已变化，请重新读取当前工作区。',
  step_up_required: '本次命令需要有效的密码二次验证。',
  conflict: '服务端修订已变化，请读取当前事实后重新确认。',
  identity_revision_conflict: '配置修订已变化（CAS 冲突），请重新读取后以最新修订号重试。',
  precondition_failed: '前置条件不满足，请重新读取后重试。',
  provider_disabled: '目标 provider 当前不可用。',
  provider_unknown: '目标 provider 不存在。',
  not_authorized: '当前操作者未被授权执行此变更。',
  expired: '本次二次验证已到期。', binding_expired: '本次二次验证已到期。',
  timeout: '请求超时，请使用原操作键确认结果。',
  invalid_response: '服务端回执未通过核验，请保留原操作确认结果。',
  service_unavailable: '服务暂时不可用，请稍后检查。',
  quota_exceeded: '请求频率较高，请稍后重试。',
  session_changed: '管理会话已变化，请重新读取工作区。',
  cancelled: '本地请求已取消。', aborted: '本地请求已取消。',
  contract_mismatch: '管理服务等待兼容的 v2 契约。',
  not_found: '当前查询尚未找到受理记录，原操作仍待确认。',
};

export function useLwSnapshot(controller: LwCommandController): LwCommandSnapshot {
  return useSyncExternalStore(controller.subscribe, controller.getSnapshot, controller.getSnapshot);
}

// 模板命令面板：渲染真实 step-up 生命周期。commandUrl 为该模块注册的真实命令 URL；
// invalidateResources 为成功后需要刷新的读面；onSuccess 用于 toast/清空选中。
export function LwCommandPanel({ controller, commandUrl, invalidateResources = [], onSuccess, title = '核对本次命令' }: {
  controller: LwCommandController;
  commandUrl: string;
  invalidateResources?: readonly string[];
  onSuccess?: (receipt: unknown) => void;
  title?: string;
}) {
  const state = useLwSnapshot(controller);
  const mutation = useCustomMutation();
  const invalidate = useInvalidate();
  const password = useRef<HTMLInputElement>(null);
  const lastReceipt = useRef<unknown>(null);
  const recovery = state.recovery ?? 'none';
  const visible = state.stage !== 'idle' || recovery !== 'none';

  useEffect(() => {
    if (password.current) password.current.value = '';
    if (state.stage === 'password') password.current?.focus();
    return () => { if (password.current) password.current.value = ''; };
  }, [state.stage]);

  useEffect(() => {
    if (state.stage !== 'success' || !state.receipt || lastReceipt.current === state.receipt) return;
    lastReceipt.current = state.receipt;
    for (const resource of invalidateResources) void invalidate({ resource, invalidates: ['list', 'detail'] });
    onSuccess?.(state.receipt);
  }, [state.stage, state.receipt, invalidate, onSuccess, invalidateResources]);

  if (!visible) return null;
  const busy = state.stage === 'preparing' || state.stage === 'sending' || recovery === 'checking' || mutation.mutation.isPending;
  const operation = state.operation;

  async function verify() {
    if (controller.getSnapshot().stage !== 'password' || !password.current) return;
    const input = password.current;
    const value = input.value;
    input.value = '';
    try { await controller.verifyPassword(value); } finally { input.value = ''; }
  }
  function submit() {
    const current = controller.getSnapshot();
    if (!current.operation || !['verified', 'unknown', 'success'].includes(current.stage) || busy || recovery !== 'none') return;
    mutation.mutate({ url: commandUrl, method: 'post', values: { handle: current.operation.handle },
      errorNotification: false, successNotification: false });
  }
  function clear() {
    if (password.current) password.current.value = '';
    controller.clear();
    mutation.mutation.reset();
  }

  return <section className="lw-card" data-lw-command-stage={state.stage} aria-label={title} style={{ marginTop: 14 }}>
    <div className="lw-card-head">
      <h2 className="lw-h2">{title}</h2>
      <span className="lw-mono lw-muted">{LW_STAGE_LABELS[state.stage] ?? state.stage}</span>
    </div>
    {operation && <dl className="lw-kv">
      <dt>原操作键</dt><dd><code className="lw-code">{operation.key ?? operation.handle}</code></dd>
      {state.expiresAt !== null && <><dt>验证到期</dt><dd>{new Date(state.expiresAt).toLocaleString()}</dd></>}
      {operation.command !== undefined && <><dt>冻结命令</dt><dd><code className="lw-code">{JSON.stringify(operation.command)}</code></dd></>}
    </dl>}
    {state.stage === 'password' && <form onSubmit={event => { event.preventDefault(); void verify(); }}>
      <label className="lw-label" htmlFor="lw-command-password">验证当前操作者密码</label>
      <input ref={password} id="lw-command-password" className="lw-field" type="password"
        autoComplete="current-password" minLength={12} maxLength={128} required />
      <p className="lw-note">原样验证输入的空格和 Unicode；提交后立即清空输入框。</p>
      <div className="lw-row" style={{ marginTop: 10 }}><button type="submit" className="lw-btn" disabled={busy}>验证密码</button></div>
    </form>}
    <div className="lw-note" role="status" aria-live="polite">
      {state.stage === 'verified' && <p>请核对目标、理由与冻结修订，然后最终确认提交。</p>}
      {state.stage === 'unknown' && <p>提交结果待确认。保留原操作键，向服务端确认；请勿以新操作重复提交。</p>}
      {state.stage === 'unavailable' && <p>{state.readinessReason === 'password_credentials_unavailable' ? '当前账户未配置可用密码凭据，请联系账户服务。' : '密码二次验证服务尚未就绪，请稍后重试。'}</p>}
      {state.stage === 'conflict' && <p>服务端内容或状态已变化。理由已保留，读取当前事实后再次确认。</p>}
      {state.stage === 'expired' && <p>{state.finalDispatched ? '业务命令已派发，请保留原操作确认结果。' : '本次验证已结束。读取当前事实后再明确准备新命令。'}</p>}
      {recovery !== 'none' && <p>原操作恢复记录已保留。使用当前身份查询；恢复通道只读。</p>}
      {state.progress?.state === 'sync_pending' && <p>已受理，身份同步中；访问继续受限。</p>}
      {state.progress?.state === 'sync_failed' && <p>身份同步失败，访问仍受限。读取真实详情后显式确认纠正命令。</p>}
      {state.progress?.state === 'completed' && <p>身份同步已完成。实际访问状态以最新详情为准。</p>}
      {state.error && <p className="lw-err">{LW_ERROR_LABELS[state.error.code] ?? '操作暂未完成，请检查当前状态后继续。'}</p>}
      {state.error?.requestId && <p className="lw-mono lw-muted">请求编号：{state.error.requestId}</p>}
    </div>
    {state.receipt != null && state.stage === 'success' && <div className="lw-rev lw-rev--one" style={{ marginTop: 10 }}>
      <div><span className="lw-mono">服务端已确认</span><code className="lw-code">{JSON.stringify(state.receipt)}</code></div>
    </div>}
    <div className="lw-row" style={{ marginTop: 12 }}>
      {(state.stage === 'verified' || state.stage === 'unknown') && operation && recovery === 'none' &&
        <button type="button" className="lw-btn" disabled={busy} onClick={submit}>{state.stage === 'unknown' ? '使用原操作键确认结果' : '最终确认并提交'}</button>}
      {state.stage === 'success' && operation &&
        <button type="button" className="lw-btn lw-btn--tonal" disabled={busy} onClick={submit}>重新读取原键回执</button>}
      {controller.lookup && (state.finalDispatched || state.receipt != null || recovery !== 'none') &&
        <button type="button" className="lw-btn lw-btn--tonal" disabled={busy} onClick={() => { void controller.lookup?.(); }}>查询原操作结果（只读）</button>}
      <button type="button" className="lw-btn lw-btn--tonal" disabled={busy} onClick={clear}>结束 / 放弃本地确认</button>
    </div>
  </section>;
}
