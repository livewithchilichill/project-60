import { useState, useSyncExternalStore } from 'react';
import { ADMIN_COMMAND_LIMITS, parseBanUserCommand, parseUnbanUserCommand } from '@lwcc/contracts/v2';
import type { AdminIdentity } from '@lwcc/contracts/v2';
import type { AdminUserDetail } from '@lwcc/contracts/admin-control-v2';
import { canControl } from '@lwcc/console-sdk';
import type { ControlController } from '@lwcc/console-sdk';

export function UserControlPanel({ identity, controller, user, onRefresh }: { identity: AdminIdentity; controller: ControlController; user: AdminUserDetail; onRefresh: () => void }) {
  const state = useSyncExternalStore(controller.subscribe, controller.getSnapshot, controller.getSnapshot);
  const [reason, setReason] = useState('');
  const [error, setError] = useState('');
  if (!canControl(identity, 'users:ban', user.id) && !canControl(identity, 'users:unban', user.id)) return null;
  const locked = controller.hasPending() || Boolean(state.operation) || state.recovery !== 'none';
  const pending = user.control.syncState === 'sync_pending';
  async function prepare(action: 'users:ban' | 'users:unban') {
    if (locked || pending || !canControl(identity, action, user.id)) return;
    const command = (action === 'users:ban' ? parseBanUserCommand : parseUnbanUserCommand)({ expectedUserControlRevision: user.control.userControlRevision, reason });
    if (!command) { setError('请填写有效控制理由。'); return; }
    setError(''); await controller.begin({ action, targetId: user.id, command });
  }
  return <section className="policy-card control-form"><h3>封禁与解封</h3><p>用户实际状态：{user.status}；访问状态：{user.control.effectiveAccess}；身份同步：{user.control.syncState}。</p>
    {pending && <p role="status">当前用户已受理的身份控制正在同步，新的用户控制暂时关闭。</p>}
    {user.control.syncState === 'sync_failed' && <p role="status">身份同步失败，访问仍受限。请先读取当前事实，再显式确认纠正操作。</p>}
    <label htmlFor="user-control-reason">控制理由</label><textarea id="user-control-reason" rows={3} value={reason} readOnly={locked} maxLength={ADMIN_COMMAND_LIMITS.reasonCharacters} onChange={(event) => setReason(event.target.value)} />
    <p className="fine-print">本次 CAS：userControlRevision {user.control.userControlRevision}。理由在冲突和取消后保留。</p>
    {error && <p role="status">{error}</p>}<div className="actions">
      {canControl(identity, 'users:ban', user.id) && <button type="button" className="button" disabled={locked || pending || !reason.trim()} onClick={() => { void prepare('users:ban'); }}>确认封禁并准备验证</button>}
      {canControl(identity, 'users:unban', user.id) && <button type="button" className="button" disabled={locked || pending || !reason.trim()} onClick={() => { void prepare('users:unban'); }}>确认解封并准备验证</button>}
      <button type="button" className="button" onClick={onRefresh}>读取当前用户事实</button></div></section>;
}
