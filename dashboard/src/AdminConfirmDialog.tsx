import { useId, useLayoutEffect, useRef, useState } from 'react';
import type { FormEvent, ReactNode } from 'react';
import { ADMIN_COMMAND_LIMITS } from '@lwcc/contracts/v2';
import { biliCollectorErrorMessage } from './api.ts';
import './passport-admin.css';

export interface AdminConfirmation {
  title: string;
  description?: string;
  reasonRequired?: boolean;
  passwordRequired?: boolean;
  destructive?: boolean;
  execute(reason: string, password: string): Promise<void>;
  refresh(): Promise<void>;
  dismiss?(): void;
}

export function adminActionError(error: unknown): string {
  const { code, statusCode, error: detail } = (error ?? {}) as {
    code?: string; statusCode?: number; error?: { detailCode?: unknown };
  };
  if (code === 'verification_unavailable') return '当前账户没有可用的管理员密码，或验证服务尚未就绪。';
  if (code === 'step_up_required') return '密码验证未通过，请核对管理员密码后重试。';
  if (code === 'expired' || code === 'binding_expired') return '验证已过期，请重新确认。';
  if (code === 'identity_changed' || code === 'session_changed' || statusCode === 401) return '登录状态已变化，请重新登录。';
  if (code === 'provider_partial') return '部分登录配置已保存，其余配置未确认。请刷新后检查配置。';
  if (code === 'bili_provider_not_ready') return '所选 B 站验证通道尚未就绪，请先完成配置。';
  if (code === 'provider_mode_conflict') return 'B 站登录模式已变化，请重新读取配置。';
  if (code === 'bili_collector_unavailable') return 'B 站服务暂不可用，请检查机器人 Cookie、直播间和转发出口配置。';
  if (code === 'bili_credentials_unavailable') return 'B 站凭据无法安全读取或保存，请检查身份加密密钥及已保存凭据。';
  const collectorMessage = biliCollectorErrorMessage(code, detail?.detailCode);
  if (collectorMessage) return collectorMessage;
  if (code === 'bili_challenge_unavailable') return '该验证请求已结束，请刷新验证流水。';
  if (code === 'outcome_unknown') return '暂时无法确认操作结果。请先刷新最新状态再决定是否重试。';
  if (statusCode === 409 || statusCode === 412 || code === 'identity_revision_conflict') return '此记录已更新，请刷新后再试。';
  if (statusCode === 403) return '当前账号没有执行此操作的权限。';
  if (statusCode === 404) return '找不到这条记录，可能已被移除。';
  if (statusCode === 400 || statusCode === 422) return '请检查填写内容后再试。';
  if (statusCode === 429) return '操作过于频繁，请稍后再试。';
  return '暂时无法完成操作，请稍后再试。';
}

type ConfirmationController<Input, Receipt> = {
  begin(input: Input): Promise<void>;
  verifyPassword(password: string): Promise<void>;
  execute(handle: string): Promise<Receipt>;
  getSnapshot(): { stage: string; operation: { handle: string } | null; error: unknown };
};

export async function executeAdminConfirmation<Input, Receipt>(
  controller: ConfirmationController<Input, Receipt>, input: Input, password: string,
): Promise<Receipt> {
  await controller.begin(input);
  let state = controller.getSnapshot();
  if (state.stage === 'password') {
    try { await controller.verifyPassword(password); } finally { password = ''; }
    state = controller.getSnapshot();
  }
  if (state.stage !== 'verified' || !state.operation) {
    throw state.error ?? { code: state.stage === 'unavailable' ? 'verification_unavailable' : state.stage };
  }
  try { return await controller.execute(state.operation.handle); }
  catch (error) {
    if (controller.getSnapshot().stage === 'unknown') {
      const code = (error as { code?: string } | null)?.code;
      if (code !== 'identity_revision_conflict' && code !== 'precondition_failed') throw { code: 'outcome_unknown' };
    }
    throw error;
  }
}

export function AdminModal({ title, description, onDismiss, busy = false, children }: {
  title: string; description?: string; onDismiss(): void; busy?: boolean; children: ReactNode;
}) {
  const id = useId();
  const dialog = useRef<HTMLDialogElement>(null);
  useLayoutEffect(() => {
    const element = dialog.current;
    const opener = document.activeElement;
    element?.showModal?.();
    return () => {
      if (element?.open) element.close();
      if (opener instanceof HTMLElement && opener.isConnected) opener.focus();
    };
  }, []);
  return <dialog ref={dialog} className="lw-dialog lw-passport-modal" aria-labelledby={`${id}-title`}
    aria-describedby={description ? `${id}-description` : undefined}
    onCancel={event => { event.preventDefault(); if (!busy) onDismiss(); }}>
    <h1 id={`${id}-title`}>{title}</h1>
    {description && <p id={`${id}-description`} className="lw-muted">{description}</p>}
    {children}
  </dialog>;
}

export function AdminConfirmDialog({ action, onClose }: { action: AdminConfirmation; onClose(): void }) {
  const password = useRef<HTMLInputElement>(null);
  const running = useRef(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [refreshFirst, setRefreshFirst] = useState(false);

  function close() {
    if (running.current) return;
    if (password.current) password.current.value = '';
    action.dismiss?.();
    onClose();
  }

  async function confirm(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (running.current || refreshFirst) return;
    const reason = String(new FormData(event.currentTarget).get('reason') ?? '').trim();
    if (action.reasonRequired && !reason) { setError('请填写操作理由。'); return; }
    const value = password.current?.value ?? '';
    if (password.current) password.current.value = '';
    running.current = true;
    setBusy(true);
    setError('');
    try {
      await action.execute(reason, value);
      onClose();
    } catch (failure) {
      setError(adminActionError(failure));
      const { code, statusCode } = (failure ?? {}) as { code?: string; statusCode?: number };
      setRefreshFirst(statusCode === 409 || statusCode === 412 || code === 'outcome_unknown'
        || code === 'identity_revision_conflict' || code === 'provider_partial');
    } finally {
      running.current = false;
      setBusy(false);
    }
  }

  async function refresh() {
    if (running.current) return;
    running.current = true;
    setBusy(true);
    try { await action.refresh(); onClose(); }
    catch (failure) { setError(adminActionError(failure)); }
    finally { running.current = false; setBusy(false); }
  }

  return <AdminModal title={action.title} description={action.description} onDismiss={close} busy={busy}>
    <form className="lw-passport-stack" onSubmit={event => { void confirm(event); }}
      onKeyDown={event => { if (event.key === 'Enter' && event.nativeEvent.isComposing) event.preventDefault(); }}>
      {action.reasonRequired && <label>操作理由<textarea name="reason" className="lw-textarea" rows={3} required
        maxLength={ADMIN_COMMAND_LIMITS.reasonCharacters} readOnly={busy} autoFocus={!action.destructive} /></label>}
      {action.passwordRequired && <label>管理员密码<input ref={password} className="lw-field" type="password"
        autoComplete="current-password" minLength={12} maxLength={128} required readOnly={busy}
        autoFocus={!action.destructive && !action.reasonRequired} /></label>}
      {busy && <p role="status" className="lw-muted">正在处理，请稍候…</p>}
      {error && <p role="alert" className="lw-err">{error}</p>}
      <div className="lw-row">
        <button type="button" className="lw-btn lw-btn--tonal" disabled={busy} onClick={close}
          autoFocus={action.destructive || (!action.passwordRequired && !action.reasonRequired)}>取消</button>
        <button className={`lw-btn${action.destructive ? ' lw-passport-danger' : ''}`} disabled={busy || refreshFirst}>确认执行</button>
        {error && <button type="button" className="lw-btn lw-btn--tonal" disabled={busy} onClick={() => { void refresh(); }}>刷新最新状态</button>}
      </div>
    </form>
  </AdminModal>;
}
