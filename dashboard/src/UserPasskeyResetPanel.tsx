import { useRef, useState, useSyncExternalStore } from 'react';
import { useCustomMutation } from '@refinedev/core';
import { ADMIN_COMMAND_LIMITS } from '@lwcc/contracts/v2';
import type { AdminIdentity } from '@lwcc/contracts/v2';
import type { AdminUserDetail } from '@lwcc/contracts/admin-control-v2';
import { canAccess } from './authorization.ts';
import { IDENTITY_SYSTEM_CAPABILITY } from './identity-system-transport.ts';
import type { PasskeyResetController } from './passkey-reset-transport.ts';

const stageLabels: Record<string, string> = {
  idle: '未发起',
  preparing: '正在准备恢复命令...',
  password: '等待管理员密码验证',
  verifying: '正在校验密码...',
  verified: '已完成验证，等待提交原命令',
  submitting: '正在执行通行密钥重置...',
  unknown: '原命令结果未知，可再次提交原命令确认',
  success: '已清除目标用户全部通行密钥',
  error: '命令未完成',
};

const errorLabels: Record<string, string> = {
  validation_failed: '请输入有效的恢复理由（1–1000 个字符）。',
  forbidden: '仅限持有身份系统修改权限的管理员执行通行密钥重置。',
  step_up_required: '需要完成当前管理员密码二次验证。',
  not_found: '目标用户不存在。',
  service_unavailable: '身份服务暂不可用，请稍后重试。',
};

export function UserPasskeyResetPanel({
  identity,
  controller,
  user,
}: {
  identity: AdminIdentity;
  controller: PasskeyResetController;
  user: AdminUserDetail;
}) {
  const snapshot = useSyncExternalStore(controller.subscribe, controller.getSnapshot, controller.getSnapshot);
  const finalMutation = useCustomMutation();
  const [reason, setReason] = useState('');
  const [formError, setFormError] = useState('');
  const password = useRef<HTMLInputElement | null>(null);

  if (identity.role !== 'admin' || !canAccess(identity, 'identity-system', IDENTITY_SYSTEM_CAPABILITY)) {
    return null;
  }

  const operation = snapshot.operation;
  const activeForOtherUser = Boolean(operation && operation.userId !== user.id);
  const commandPending = snapshot.stage === 'preparing' || snapshot.stage === 'sending' || finalMutation.mutation.isPending;
  const locked = commandPending || Boolean(operation);

  async function startReset() {
    if (locked) return;
    if (!/\S/.test(reason) || reason.length > ADMIN_COMMAND_LIMITS.reasonCharacters) {
      setFormError('请填写恢复理由。');
      return;
    }
    setFormError('');
    await controller.begin({ userId: user.id, reason });
  }

  async function verify() {
    const input = password.current;
    if (!input || snapshot.stage !== 'password') return;
    const value = input.value;
    input.value = '';
    try {
      await controller.verifyPassword(value);
    } finally {
      input.value = '';
    }
  }

  function sendFinal() {
    if (!operation || finalMutation.mutation.isPending || !['verified', 'unknown', 'success'].includes(snapshot.stage)) {
      return;
    }
    finalMutation.mutate({
      url: 'passkey-reset-command',
      method: 'post',
      values: { handle: operation.handle },
      errorNotification: false,
      successNotification: false,
    });
  }

  function clearCommand() {
    if (password.current) password.current.value = '';
    controller.clear();
    finalMutation.mutation.reset();
    setFormError('');
  }

  return (
    <section className="policy-card control-form" data-user-passkey-reset>
      <h3>通行密钥重置（丢失设备恢复）</h3>
      <p>清除目标用户已注册的全部 Passkey；不更改角色、封禁状态或现有会话。</p>
      <label htmlFor="user-passkey-reset-reason">恢复理由</label>
      <textarea
        id="user-passkey-reset-reason"
        rows={3}
        value={reason}
        readOnly={locked}
        maxLength={ADMIN_COMMAND_LIMITS.reasonCharacters}
        onChange={(event) => setReason(event.target.value)}
      />
      {formError && <p role="alert" data-passkey-reset-form-error>{formError}</p>}
      <div className="actions">
        <button
          type="button"
          className="button"
          disabled={locked || !reason.trim()}
          onClick={() => { void startReset(); }}
        >
          清除通行密钥并准备验证
        </button>
      </div>

      {(operation || snapshot.stage !== 'idle') && (
        <section className="review-command" data-passkey-reset-stage={snapshot.stage}>
          <div className="card-meta">
            <span className="pill chili">STEP-UP / 通行密钥重置</span>
            <span className="mono">{stageLabels[snapshot.stage] ?? snapshot.stage}</span>
          </div>
          {activeForOtherUser && (
            <p className="fine-print" role="status">
              当前有另一目标用户（{operation?.userId}）的未决重置命令，请先完成或清除。
            </p>
          )}
          {operation && (
            <div className="command-facts">
              <dl className="record-details">
                <div><dt>目标用户 ID</dt><dd>{operation.userId}</dd></div>
                <div><dt>原操作键</dt><dd className="review-key">{operation.key}</dd></div>
              </dl>
            </div>
          )}
          {snapshot.stage === 'password' && !activeForOtherUser && (
            <form className="review-form password-form" onSubmit={(event) => { event.preventDefault(); void verify(); }}>
              <label htmlFor="user-passkey-reset-password">验证当前管理员密码</label>
              <input
                ref={password}
                id="user-passkey-reset-password"
                type="password"
                autoComplete="current-password"
                minLength={12}
                maxLength={128}
                required
              />
              <button type="submit" className="button primary">验证密码</button>
            </form>
          )}
          {snapshot.error && (
            <p className="form-error" data-passkey-reset-error>
              {errorLabels[snapshot.error.code] ?? snapshot.error.message}
            </p>
          )}
          <div className="review-actions">
            {!activeForOtherUser && ['verified', 'unknown', 'success'].includes(snapshot.stage) && (
              <button
                type="button"
                className="button primary"
                disabled={finalMutation.mutation.isPending}
                onClick={sendFinal}
              >
                提交原命令
              </button>
            )}
            <button type="button" className="button" disabled={commandPending} onClick={clearCommand}>
              清除命令面板
            </button>
          </div>
        </section>
      )}

      {snapshot.stage === 'success' && snapshot.receipt && (
        <div className="review-receipt" data-passkey-reset-receipt>
          <p className="eyebrow">RECEIPT / 通行密钥已重置</p>
          <dl className="record-details">
            <div><dt>目标用户 ID</dt><dd>{snapshot.receipt.userId}</dd></div>
            <div><dt>已清除数量</dt><dd>{snapshot.receipt.deletedCount}</dd></div>
            <div><dt>updatedAt</dt><dd>{snapshot.receipt.updatedAt}</dd></div>
          </dl>
        </div>
      )}
    </section>
  );
}
