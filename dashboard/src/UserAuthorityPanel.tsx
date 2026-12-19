import { useState, useSyncExternalStore } from 'react';
import { ADMIN_COMMAND_LIMITS, ROLE_VALUES, parseSetUserRoleCommand, parseReplaceUserGrantsCommand } from '@lwcc/contracts/v2';
import type { AdminIdentity, Role } from '@lwcc/contracts/v2';
import type { AdminUserDetail } from '@lwcc/contracts/admin-control-v2';
import { canControl } from '@lwcc/console-sdk';
import type { ControlController } from '@lwcc/console-sdk';

export function UserAuthorityPanel({ identity, controller, user, onRefresh }: { identity: AdminIdentity; controller: ControlController; user: AdminUserDetail; onRefresh: () => void }) {
  const state = useSyncExternalStore(controller.subscribe, controller.getSnapshot, controller.getSnapshot);
  const [role, setRole] = useState<Role>(user.role);
  const [grants, setGrants] = useState(() => JSON.stringify(user.grants, null, 2));
  const [reason, setReason] = useState('');
  const [error, setError] = useState('');
  if (!canControl(identity, 'grants:manage', user.id) && !canControl(identity, 'grants:replace', user.id)) return null;
  const locked = controller.hasPending() || Boolean(state.operation) || state.recovery !== 'none';
  const pending = user.control.syncState === 'sync_pending';
  async function prepare(action: 'grants:manage' | 'grants:replace') {
    if (locked || pending || !canControl(identity, action, user.id)) return;
    const revisions = { expectedIamRevision: user.iamRevision, expectedUserControlRevision: user.control.userControlRevision, expectedAuthzRevision: user.authzRevision, reason };
    let command;
    try { command = action === 'grants:manage' ? parseSetUserRoleCommand({ ...revisions, role })
      : parseReplaceUserGrantsCommand({ ...revisions, grants: JSON.parse(grants) }, user.role); } catch { command = null; }
    if (!command) { setError('请检查理由与完整 grants JSON：能力须在当前实际角色上限内，标识合法且无重复。'); return; }
    setError(''); await controller.begin({ action, targetId: user.id, command });
  }
  return <section className="policy-card control-form"><h3>角色与完整授权</h3>
    <p>实际角色：{user.role}。角色变更同步完成后，读取最新用户详情，再单独确认完整授权替换。</p>
    <p className="fine-print">IAM / userControl / 全局 authz CAS：{user.iamRevision} / {user.control.userControlRevision} / {user.authzRevision}</p>
    {pending && <p role="status">身份同步中，当前用户的新控制已关闭。</p>}
    <label htmlFor="user-authority-reason">变更理由</label><textarea id="user-authority-reason" value={reason} readOnly={locked} rows={3} maxLength={ADMIN_COMMAND_LIMITS.reasonCharacters} onChange={(event) => setReason(event.target.value)} />
    {canControl(identity, 'grants:manage', user.id) && <><label htmlFor="user-next-role">目标角色</label><select id="user-next-role" value={role} disabled={locked} onChange={(event) => setRole(event.target.value as Role)}>{ROLE_VALUES.map((value) => <option key={value} value={value}>{value}</option>)}</select><button type="button" className="button" disabled={locked || pending || !reason.trim()} onClick={() => { void prepare('grants:manage'); }}>确认角色并准备验证</button></>}
    {canControl(identity, 'grants:replace', user.id) && <><label htmlFor="user-complete-grants">完整 grants 替换（JSON）</label><textarea id="user-complete-grants" className="control-json" value={grants} readOnly={locked} rows={10} onChange={(event) => setGrants(event.target.value)} />
      <p className="fine-print">整个数组替换原授权；顶层 [] 清空全部授权。每项 performanceIds: null 表示全局，[] 表示无场次，具体 ID 数组表示指定场次。按当前实际角色 {user.role} 校验能力上限。</p>
      <button type="button" className="button" disabled={locked || pending || !reason.trim()} onClick={() => { void prepare('grants:replace'); }}>确认完整授权并准备验证</button></>}
    {error && <p role="status">{error}</p>}<button type="button" className="button" onClick={onRefresh}>读取当前用户事实（保留输入）</button>
  </section>;
}
