import { useEffect, useState } from 'react';
import { useList } from '@refinedev/core';
import { E6_ACTIONS } from '@lwcc/contracts/admin-control-v2';
import type { AdminAuditItem } from '@lwcc/contracts/admin-control-v2';
import { COMMUNITY_IDENTIFIER_PATTERN } from '@lwcc/contracts/v2';
import type { AdminIdentity } from '@lwcc/contracts/v2';
import { canAccess } from './authorization.ts';
import { useDashboardRegistry } from './dashboard-module.ts';
import type { DashboardLinkPort } from './dashboard-module.ts';
import type { ControlController } from '@lwcc/console-sdk';
import type { AdminApiError } from './api.ts';
import type { PassportAuditItem } from './modules/audit/module.ts';
import { adminActionError } from './AdminConfirmDialog.tsx';
import '@lwcc/console-sdk/control.css';

type Props = { identity: AdminIdentity; controller: ControlController; linkPort?: DashboardLinkPort | null };
type Filters = { actorId: string; action: string; targetKind: string; targetId: string };
const empty: Filters = { actorId: '', action: '', targetKind: '', targetId: '' };
const linkTargetKinds = ['post', 'user', 'performance'];
const passportOperations: Record<string, string> = {
  'revoke-sessions': '强制退出所有设备', 'reset-passkeys': '重置通行密钥', 'email-policy': '更新敏感操作验证策略',
  provider: '更新第三方登录配置', 'gallery-upload': '上传相册照片', 'gallery-update': '更新相册照片',
  'gallery-delete': '删除相册照片',
};
const auditTime = new Intl.DateTimeFormat('zh-CN', { dateStyle: 'short', timeStyle: 'medium' });

function PassportAudit({ linkPort }: { linkPort?: DashboardLinkPort | null }) {
  const { query, result } = useList<PassportAuditItem, AdminApiError>({ resource: 'passport-audit', pagination: { mode: 'off' },
    queryOptions: { retry: false }, errorNotification: false });
  return <section className="lw-card lw-passport-stack" aria-label="Passport 操作日志">
    <div className="lw-row"><h2>最近 50 条 Passport 操作</h2><button className="lw-btn lw-btn--tonal" type="button"
      disabled={query.isFetching} onClick={() => { void query.refetch(); }}>刷新日志</button></div>
    {query.isFetching && <p role="status">正在读取操作日志…</p>}
    {query.error && <p role="alert" className="lw-err">{adminActionError(query.error)}</p>}
    {query.isSuccess && (result.data.length ? <div className="lw-table-wrap" tabIndex={0} aria-label="Passport 操作日志，可横向滚动">
      <table className="lw-table"><thead><tr><th scope="col">时间</th><th scope="col">操作</th><th scope="col">操作者</th>
        <th scope="col">目标</th><th scope="col">理由</th></tr></thead><tbody>{result.data.map(item => {
        const userOperation = item.operation === 'revoke-sessions' || item.operation === 'reset-passkeys';
        const time = new Date(item.createdAt);
        return <tr key={item.id}><td><time className="lw-passport-data" dateTime={time.toISOString()}>{auditTime.format(time)}</time></td>
          <td>{Object.hasOwn(passportOperations, item.operation) ? passportOperations[item.operation] : '更新账号安全设置'}</td>
          <td className="lw-passport-data">{item.actorId}</td>
          <td className="lw-passport-data">{userOperation && linkPort ? <button className="lw-btn lw-btn--tonal" type="button"
            onClick={() => linkPort.open({ module: 'users', resourceType: 'user', resourceId: item.targetId })}>{item.targetId}</button> : item.targetId}</td>
          <td>{item.reason || '未填写'}</td></tr>;
      })}</tbody></table></div> : <p>暂无 Passport 操作记录。</p>)}
  </section>;
}
export function AuditWorkspace(props: Props) {
  return canAccess(props.identity, 'audit', 'list') ? <>
    <div className="lw-passport lw-passport-stack"><PassportAudit linkPort={props.linkPort} /></div>
    <AuditContent linkPort={props.linkPort} />
  </> : null;
}
function AuditContent({ linkPort }: { linkPort?: DashboardLinkPort | null }) {
  const registry = useDashboardRegistry();
  // 站点（及平台）自有审计动作来自合并后的注册表元数据；壳级 E6/身份动作来自契约。
  // 无 Provider（独立渲染/测试）时退化为壳级动作，不伪造站点动作。
  const actions = [...new Set<string>([...(registry?.auditActions ?? []), ...E6_ACTIONS])];
  const [draft, setDraft] = useState<Filters>(empty);
  const [filters, setFilters] = useState<Filters>(empty);
  const [page, setPage] = useState(1);
  const [error, setError] = useState('');
  const { query, result } = useList<AdminAuditItem & { id: string }, AdminApiError>({ resource: 'audit', pagination: { currentPage: page, pageSize: 20 },
    filters: Object.entries(filters).filter(([, value]) => value !== '').map(([field, value]) => ({ field, operator: 'eq' as const, value })),
    sorters: [{ field: 'appliedAt', order: 'desc' }], queryOptions: { retry: false }, errorNotification: false });
  const snapshotAt = (result as typeof result & { snapshotAt?: string }).snapshotAt;
  // 跨模块待决链接（如审核回执 → 审计）：挂载时消费一次，预填目标类别与目标 ID。
  useEffect(() => {
    const link = linkPort?.takePendingLink('audit');
    if (!link || !linkTargetKinds.includes(link.resourceType)) return;
    const next = { ...empty, targetKind: link.resourceType, targetId: link.resourceId };
    setDraft(next);
    setFilters(next);
    setPage(1);
  }, [linkPort]);
  return <div className="control-workspace"><form className="control-filters" onKeyDown={(event) => { if (event.key === 'Enter' && event.nativeEvent.isComposing) event.preventDefault(); }} onSubmit={(event) => {
    event.preventDefault();
    if (draft.actorId && !COMMUNITY_IDENTIFIER_PATTERN.test(draft.actorId) || draft.targetId && (!COMMUNITY_IDENTIFIER_PATTERN.test(draft.targetId) || !draft.targetKind || draft.targetKind === 'system')) { setError('请检查操作者和目标 ID；目标 ID 需要对应的资源类别。'); return; }
    setError(''); setFilters({ ...draft }); setPage(1);
  }}>
    <label>操作者 ID<input value={draft.actorId} maxLength={128} onChange={(event) => setDraft({ ...draft, actorId: event.target.value })} /></label>
    <label>服务端动作<select value={draft.action} onChange={(event) => setDraft({ ...draft, action: event.target.value })}><option value="">全部动作</option>{actions.map((action) => <option key={action} value={action}>{action}</option>)}</select></label>
    <label>目标类别<select value={draft.targetKind} onChange={(event) => setDraft({ ...draft, targetKind: event.target.value, targetId: '' })}><option value="">全部类别</option><option value="post">post</option><option value="user">user</option><option value="performance">performance</option><option value="system">system（全局）</option></select></label>
    <label>目标 ID<input value={draft.targetId} readOnly={draft.targetKind === 'system'} maxLength={128} onChange={(event) => setDraft({ ...draft, targetId: event.target.value })} /></label><button className="button primary" disabled={query.isFetching}>查询审计</button></form>
    {error && <p role="status">{error}</p>}{snapshotAt && <p className="fine-print">服务端审计快照：{snapshotAt} · appliedAt / operationId 稳定倒序</p>}
    {query.isFetching ? <p role="status">正在读取审计记录...</p> : query.error ? <section className="empty-panel" role="status"><h2>审计记录读取失败</h2><button type="button" className="button" onClick={() => { void query.refetch(); }}>重新读取</button></section>
      : result.data.length === 0 ? <section className="empty-panel"><h2>当前查询没有审计记录</h2></section> : <div className="control-audit-list">{result.data.map((item) => {
        const targetUserId = item.target.kind === 'user' && 'id' in item.target ? item.target.id : null;
        return <article className="policy-card" key={item.operationId}><div className="card-meta"><span className="pill">{item.action}</span><time>{item.appliedAt}</time></div><dl className="record-details"><div><dt>操作编号</dt><dd>{item.operationId}</dd></div><div><dt>操作者</dt><dd>{item.actorId}</dd></div><div><dt>目标</dt><dd>{item.target.kind}{'id' in item.target ? ` / ${item.target.id}` : ' / 全局'}</dd></div></dl><p className="content-body">{item.reason}</p>
          {targetUserId !== null && linkPort && <button type="button" className="button" onClick={() => {
            // 类型化跨模块链接：审计行目标用户 → 用户状态工作区。
            linkPort.open({ module: 'users', resourceType: 'user', resourceId: targetUserId });
          }}>查看用户状态 ↗</button>}</article>;
      })}</div>}
    {query.isSuccess && <div className="pagination"><span>服务端总数 {result.total} · 第 {page} 页</span><button type="button" className="button" disabled={page === 1 || query.isFetching} onClick={() => setPage(page - 1)}>上一页</button><button type="button" className="button" disabled={page * 20 >= (result.total ?? 0) || query.isFetching} onClick={() => setPage(page + 1)}>下一页</button></div>}
  </div>;
}
