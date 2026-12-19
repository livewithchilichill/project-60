import { useEffect, useState, useSyncExternalStore } from 'react';
import { useList, useOne } from '@refinedev/core';
import { ROLE_VALUES, ROLE_CAPABILITY_CEILINGS, parseReplaceUserGrantsCommand } from '@lwcc/contracts/v2';
import type { AdminCapability, AdminGrant, AdminIdentity, Role } from '@lwcc/contracts/v2';
import { AdminApiError } from './api.ts';
import { canAccess, IDENTITY_SYSTEM_ACTION } from './authorization.ts';
import type { DashboardLinkPort } from './dashboard-module.ts';
import { canControl } from '@lwcc/console-sdk';
import type { ControlInput } from '@lwcc/console-sdk';
import type { ControlController } from '@lwcc/console-sdk';
import type { PasskeyResetController } from './passkey-reset-transport.ts';
import { canRevokeSessions } from './session-revocation-transport.ts';
import type { SessionRevocationController } from './session-revocation-transport.ts';
import type { PassportUser, PassportUserDetail, SiteScope } from './passport-users.ts';
import { AdminConfirmDialog, adminActionError, executeAdminConfirmation } from './AdminConfirmDialog.tsx';
import type { AdminConfirmation } from './AdminConfirmDialog.tsx';

type Props = {
  identity: AdminIdentity; controller: ControlController; passkeyResetController?: PasskeyResetController | null;
  sessionRevocationController?: SessionRevocationController; linkPort?: DashboardLinkPort | null;
};
const roleLabels: Record<Role, string> = { user: '普通乐迷', volunteer: '志愿者', admin: '管理员' };
const statusLabels = { active: '正常', suspended: '已封禁' } as const;
const capabilityLabels: Record<AdminCapability, string> = {
  'content:review': '审核投稿和评论、处理举报和申诉', 'content:flag': '标记待复核内容',
  'content:hide': '隐藏或恢复内容、处理隐藏申诉', 'performance:manage': '管理演出审核策略',
  'moderation:configure': '管理全站审核策略和媒体任务', 'users:suspend': '封禁和解封账号',
  'grants:manage': '管理角色与权限', 'audit:read': '查看操作日志',
};
const scoped = new Set<AdminCapability>(['content:review', 'content:flag', 'content:hide', 'performance:manage']);
const pageSize = 20;
const formatDate = new Intl.DateTimeFormat('zh-CN', { dateStyle: 'medium' });
function Badge({ children, tone }: { children: React.ReactNode; tone?: 'ok' | 'warn' }) {
  return <span className={`lw-pill${tone ? ` lw-pill--${tone}` : ''}`}>{children}</span>;
}
function SecurityBadges({ user }: { user: PassportUser }) {
  return <div className="lw-row">
    <Badge tone={user.emailVerified ? 'ok' : undefined}>{user.emailVerified ? '邮箱已验证' : '邮箱未验证'}</Badge>
    <Badge><span className="lw-passport-data">{user.passkeyCount}</span> 把通行密钥</Badge>
    {user.passkeySingleFactor && <Badge>单因素</Badge>}{user.totpEnabled && <Badge>TOTP</Badge>}
  </div>;
}
function Filters<T extends string>({ label, value, options, onChange }: {
  label: string; value: T | ''; options: Record<T, string>; onChange(value: T | ''): void;
}) {
  return <fieldset><legend>{label}</legend><div className="lw-row">
    {(['', ...Object.keys(options)] as (T | '')[]).map(key => <button key={key} type="button"
      className="lw-btn lw-btn--tonal lw-passport-filter" aria-pressed={value === key} onClick={() => onChange(key)}>
      {key ? options[key] : '全部'}
    </button>)}
  </div></fieldset>;
}

export function UsersWorkspace(props: Props) {
  return canAccess(props.identity, 'users', 'list') ? <UsersContent {...props} /> : null;
}
function UsersContent(props: Props) {
  const { controller, linkPort } = props;
  const state = useSyncExternalStore(controller.subscribe, controller.getSnapshot, controller.getSnapshot);
  const [search, setSearch] = useState('');
  const [q, setQ] = useState('');
  const [role, setRole] = useState<Role | ''>('');
  const [status, setStatus] = useState<keyof typeof statusLabels | ''>('');
  const [page, setPage] = useState(1);
  const [selected, setSelected] = useState('');
  const [action, setAction] = useState<AdminConfirmation | null>(null);
  const [notice, setNotice] = useState('');
  useEffect(() => {
    const link = linkPort?.takePendingLink('users');
    if (link?.resourceType === 'user') setSelected(link.resourceId);
  }, [linkPort]);

  const { query, result } = useList<PassportUser, AdminApiError>({ resource: 'users', pagination: { currentPage: page, pageSize },
    filters: [...(q ? [{ field: 'q', operator: 'eq' as const, value: q }] : []), ...(role ? [{ field: 'role', operator: 'eq' as const, value: role }] : []),
      ...(status ? [{ field: 'status', operator: 'eq' as const, value: status }] : [])], queryOptions: { retry: false }, errorNotification: false });
  const detail = useOne<PassportUserDetail, AdminApiError>({ resource: 'users', id: selected,
    queryOptions: { enabled: Boolean(selected), retry: false }, errorNotification: false });
  const user = detail.result?.id === selected ? detail.result : undefined;
  async function refresh() {
    const refreshed = await Promise.all([query.refetch(), ...(selected ? [detail.query.refetch()] : [])]);
    const failure = refreshed.find(response => response.error)?.error;
    if (failure) throw failure;
  }
  async function checkOutcome() {
    await controller.lookup();
    const latest = controller.getSnapshot();
    if (latest.error) throw latest.error;
    if (latest.stage === 'unknown') throw { code: 'outcome_unknown' };
    if (latest.progress || latest.receipt) setNotice('已查到操作结果。');
    await refresh();
    controller.clear();
  }

  return <div className="lw-passport lw-passport-stack">
    <section className="lw-card lw-passport-stack" aria-label="筛选用户">
      <form className="lw-row" role="search" onSubmit={event => { event.preventDefault(); setQ(search.trim()); setPage(1); }}
        onKeyDown={event => { if (event.key === 'Enter' && event.nativeEvent.isComposing) event.preventDefault(); }}>
        <label>搜索用户<input className="lw-field" type="search" value={search} maxLength={100} onChange={event => setSearch(event.target.value)}
          placeholder="搜索昵称、用户名、邮箱或 UID" /></label>
        <button className="lw-btn">搜索</button>
      </form>
      <Filters label="角色" value={role} options={roleLabels} onChange={value => { setRole(value); setPage(1); }} />
      <Filters label="状态" value={status} options={statusLabels} onChange={value => { setStatus(value); setPage(1); }} />
      {query.isSuccess && <p role="status">符合条件的用户 <strong className="lw-passport-data">{result.total}</strong> 人</p>}
    </section>
    {notice && <p role="status">{notice}</p>}
    {(state.recovery !== 'none' || state.stage === 'unknown') && !action && <section className="lw-card lw-passport-stack">
      <p>有一项操作需要核对结果。</p>
      <button type="button" className="lw-btn lw-btn--tonal" disabled={state.recovery === 'checking'}
        onClick={() => { void checkOutcome().catch(error => setNotice(adminActionError(error))); }}>查询操作结果</button>
    </section>}
    <div className="lw-passport-split">
      <section className="lw-card lw-passport-stack" aria-label="用户列表">
        {query.isFetching && <p role="status">正在读取用户…</p>}
        {query.error ? <><p role="alert">{adminActionError(query.error)}</p><button type="button" className="lw-btn lw-btn--tonal" onClick={() => { void query.refetch(); }}>重新读取</button></>
          : query.isSuccess && (result.data.length === 0 ? <p>没有符合条件的用户。</p> : <div className="lw-table-wrap" tabIndex={0} aria-label="用户列表，可横向滚动">
            <table className="lw-table"><thead><tr><th scope="col">用户</th><th scope="col">角色</th><th scope="col">状态</th><th scope="col">安全保护</th><th scope="col">创建时间</th></tr></thead>
              <tbody>{result.data.map(item => <tr key={item.id}>
                <td><button type="button" className="lw-btn lw-btn--tonal lw-passport-filter" aria-pressed={selected === item.id}
                  onClick={() => setSelected(item.id)}>{item.displayName}</button>{item.username && <div className="lw-passport-data">@{item.username}</div>}</td>
                <td><Badge>{roleLabels[item.role]}</Badge></td>
                <td><Badge tone={item.effectiveAccess === 'denied' ? 'warn' : 'ok'}>{item.effectiveAccess === 'denied' && item.status === 'active' ? '访问受限' : statusLabels[item.status]}</Badge></td>
                <td><SecurityBadges user={item} /></td>
                <td><time className="lw-passport-data" dateTime={item.createdAt}>{Number.isFinite(Date.parse(item.createdAt)) ? formatDate.format(new Date(item.createdAt)) : item.createdAt}</time></td>
              </tr>)}</tbody>
            </table></div>)}
        {query.isSuccess && <div className="lw-row"><span>第 <span className="lw-passport-data">{page}</span> 页</span>
          <button type="button" className="lw-btn lw-btn--tonal" disabled={page <= 1 || query.isFetching} onClick={() => setPage(page - 1)}>上一页</button>
          <button type="button" className="lw-btn lw-btn--tonal" disabled={page * pageSize >= (result.total ?? 0) || query.isFetching} onClick={() => setPage(page + 1)}>下一页</button>
        </div>}
      </section>
      {selected && <section className="lw-passport-detail lw-passport-stack" aria-label="用户详情">
        <button type="button" className="lw-btn lw-btn--tonal" onClick={() => setSelected('')}>关闭详情</button>
        {detail.query.isFetching && <p role="status">正在读取用户详情…</p>}
        {detail.query.error && <><p role="alert">{adminActionError(detail.query.error)}</p><button type="button" className="lw-btn lw-btn--tonal" onClick={() => { void detail.query.refetch(); }}>重新读取详情</button></>}
        {user && !detail.query.error && <UserDetail key={`${user.id}:${user.iamRevision}:${user.userControlRevision}:${user.authzRevision}`} {...props} user={user}
          disabled={detail.query.isFetching || controller.hasPending()} open={setAction} refresh={refresh} checkOutcome={checkOutcome} notify={setNotice} />}
      </section>}
    </div>
    {action && <AdminConfirmDialog action={action} onClose={() => setAction(null)} />}
  </div>;
}

function UserDetail({ identity, controller, passkeyResetController, sessionRevocationController, user, disabled, open, refresh, checkOutcome, notify }: Props & {
  user: PassportUserDetail; disabled: boolean; open(action: AdminConfirmation): void;
  refresh(): Promise<void>; checkOutcome(): Promise<void>; notify(message: string): void;
}) {
  const [role, setRole] = useState(user.role);
  const [grants, setGrants] = useState(user.grants);
  const canEdit = canControl(identity, 'grants:replace', user.id);
  const allowed = ROLE_CAPABILITY_CEILINGS[user.role];
  const syncPending = user.syncState === 'sync_pending';
  const label = user.username ? `@${user.username}` : user.displayName;
  const scopeCatalog = useList<SiteScope, AdminApiError>({ resource: 'site-scopes',
    queryOptions: { enabled: canEdit && grants.some(grant => grant.performanceIds !== null), retry: false }, errorNotification: false });
  const revisions = { expectedIamRevision: user.iamRevision, expectedUserControlRevision: user.userControlRevision, expectedAuthzRevision: user.authzRevision };
  function replaceGrant(capability: AdminCapability, performanceIds: string[] | null | undefined) {
    setGrants(current => {
      const remaining = current.filter(grant => grant.capability !== capability);
      return performanceIds === undefined ? remaining : [...remaining, { capability, performanceIds }];
    });
  }
  function confirmControl(title: string, action: ControlInput['action'], description: string, values = {}, destructive = false) {
    open({ title, description, destructive, reasonRequired: true, passwordRequired: true,
      async execute(reason, credential) {
        const command = action === 'users:ban' || action === 'users:unban'
          ? { expectedUserControlRevision: user.userControlRevision, reason }
          : { ...revisions, ...values, reason };
        await executeAdminConfirmation(controller, { action, targetId: user.id, command }, credential);
        controller.clear();
        notify(action === 'grants:manage' || action.startsWith('users:') ? '操作已受理。账号状态更新后可在详情中查看。' : '权限配置已保存。');
        void refresh().catch(() => notify('操作已受理。读取最新状态失败，请刷新页面。'));
      },
      async refresh() {
        if (controller.getSnapshot().stage === 'unknown' || controller.getSnapshot().recovery !== 'none') await checkOutcome();
        else { await refresh(); controller.clear(); }
      },
      dismiss() { if (controller.getSnapshot().stage !== 'unknown' && controller.getSnapshot().recovery === 'none') controller.clear(); },
    });
  }
  const blocked = user.effectiveAccess === 'denied';
  const banAction = blocked ? 'users:unban' : 'users:ban';
  const resetAllowed = passkeyResetController && identity.role === 'admin' && canAccess(identity, 'identity-system', IDENTITY_SYSTEM_ACTION);
  const revokeAllowed = sessionRevocationController && canRevokeSessions(identity);
  const editableGrants = grants.filter(grant => allowed.includes(grant.capability));
  function grantsSignature(items: AdminGrant[]) {
    return JSON.stringify(items.map(grant => [grant.capability, grant.performanceIds === null ? null : [...grant.performanceIds].sort()]).sort());
  }
  return <>
    <article className="lw-card lw-passport-stack"><h2>{user.displayName}</h2>
      <div className="lw-row"><Badge>{roleLabels[user.role]}</Badge><Badge tone={blocked ? 'warn' : 'ok'}>{blocked ? '访问受限' : '正常'}</Badge></div>
      <dl className="lw-passport-facts">
        <div><dt>用户名</dt><dd className="lw-passport-data">{user.username ? `@${user.username}` : '未设置'}</dd></div>
        <div><dt>UID</dt><dd className="lw-passport-data">{user.id}</dd></div>
        <div><dt>邮箱</dt><dd>{user.email} · {user.emailVerified ? '已验证' : '未验证'}</dd></div>
        <div><dt>通行密钥</dt><dd><span className="lw-passport-data">{user.passkeyCount}</span> 把</dd></div>
        <div><dt>单因素登录</dt><dd>{user.passkeySingleFactor ? '已开启' : '未开启'}</dd></div>
        <div><dt>实验性 TOTP</dt><dd>{user.totpEnabled ? '已开启' : '未开启'}</dd></div>
        <div><dt>已关联账号</dt><dd>{user.linkedProviders.join('、') || '无'}</dd></div>
      </dl>
      {syncPending && <p role="status">账号状态正在同步，请稍后刷新。</p>}
      {user.syncState === 'sync_failed' && <p role="status">账号状态同步失败，请刷新后检查当前访问状态。</p>}
      <button type="button" className="lw-btn lw-btn--tonal" onClick={() => { void refresh().catch(error => notify(adminActionError(error))); }}>刷新用户详情</button>
    </article>
    <section className="lw-card lw-passport-stack"><h3>角色与权限</h3>
      {canControl(identity, 'grants:manage', user.id) && <fieldset disabled={disabled || syncPending}>
        <legend>账号角色</legend><div className="lw-passport-grid">{ROLE_VALUES.map(value => <label key={value} className="lw-opt lw-passport-option">
          <input type="radio" name="passport-role" value={value} checked={role === value} onChange={() => setRole(value)} />
          <span>{roleLabels[value]} <span className="lw-passport-data">({value})</span></span>
        </label>)}</div>
        <button type="button" className="lw-btn lw-btn--tonal" disabled={role === user.role}
          onClick={() => confirmControl(`即将调整 ${label} 的角色`, 'grants:manage', `新角色为${roleLabels[role]}。角色更新后，请核对该用户的权限。`, { role })}>保存角色变更</button>
      </fieldset>}
      {canEdit && <fieldset disabled={disabled || syncPending}><legend>权限配置</legend>
        <p className="lw-muted">可分配权限由当前角色「{roleLabels[user.role]}」决定。</p>
        <div className="lw-passport-stack">{allowed.length === 0 && <p>此角色没有管理权限。</p>}{allowed.map(capability => {
          const grant = grants.find(item => item.capability === capability);
          const ids = grant?.performanceIds;
          const options = scopeCatalog.result.data;
          return <div key={capability} className="lw-passport-stack">
            <label className="lw-opt lw-passport-option"><input type="checkbox" checked={Boolean(grant)} onChange={event => replaceGrant(capability, event.target.checked ? null : undefined)} />{capabilityLabels[capability]}</label>
            {grant && scoped.has(capability) && <label>作用域<select value={ids === null ? 'all' : 'specific'} onChange={event => replaceGrant(capability, event.target.value === 'all' ? null : [])}>
              <option value="all">全站全部演出</option><option value="specific">指定演出场次</option>
            </select></label>}
            {ids && <>
              {scopeCatalog.query.isFetching && <p role="status">正在读取演出场次…</p>}
              {scopeCatalog.query.error && <button type="button" className="lw-btn lw-btn--tonal" onClick={() => { void scopeCatalog.query.refetch(); }}>重新读取演出场次</button>}
              <label>演出场次（可多选）<select multiple size={5} value={ids} onChange={event => replaceGrant(capability, Array.from(event.target.selectedOptions, option => option.value))}>
                {ids.filter(id => !options.some(option => option.resourceId === id)).map(id => <option key={id} value={id}>{id}</option>)}
                {options.map(option => <option key={option.resourceId} value={option.resourceId}>{option.label}</option>)}
              </select></label>
            </>}
          </div>;
        })}</div>
        <button type="button" className="lw-btn lw-btn--tonal" disabled={grantsSignature(editableGrants) === grantsSignature(user.grants)
          || editableGrants.some(grant => grant.performanceIds?.length === 0)
          || !parseReplaceUserGrantsCommand({ ...revisions, reason: '保存权限', grants: editableGrants }, user.role)}
          onClick={() => confirmControl(`即将更新 ${label} 的权限`, 'grants:replace', '新配置将替换该用户现有的权限。', { grants: editableGrants })}>保存权限配置</button>
      </fieldset>}
      <details><summary>查看高级授权数据（只读 JSON）</summary><pre className="lw-passport-data">{JSON.stringify({ grants: user.grants, effectiveCapabilities: user.effectiveCapabilities }, null, 2)}</pre></details>
    </section>
    {(canControl(identity, banAction, user.id) || resetAllowed || revokeAllowed) && <section className="lw-card lw-passport-stack"><h3>账号管控</h3>
      <div className="lw-row">
        {canControl(identity, banAction, user.id) && <button type="button" className={`lw-btn ${blocked ? 'lw-btn--tonal' : 'lw-passport-danger'}`} disabled={disabled || syncPending}
          onClick={() => confirmControl(blocked ? `即将解除 ${label} 的封禁` : `即将封禁用户 ${label}`, banAction,
            blocked ? '账号恢复访问后可以重新登录。' : '该用户将失去账号访问权限。', {}, !blocked)}>{blocked ? '解除封禁' : '封禁账号'}</button>}
        {resetAllowed && <button type="button" className="lw-btn lw-btn--tonal" disabled={disabled} onClick={() => open({
          title: `即将重置 ${label} 的全部通行密钥`, description: '清除全部通行密钥，关闭单因素登录。用户可使用账号上其他已设置的登录方式。',
          destructive: true, reasonRequired: true, passwordRequired: true,
          async execute(reason, credential) {
            const receipt = await executeAdminConfirmation(passkeyResetController, { userId: user.id, reason }, credential);
            passkeyResetController.clear(); notify(`通行密钥已重置，已移除 ${receipt.deletedCount} 把。`);
            void refresh().catch(() => notify('通行密钥已重置。读取最新状态失败，请刷新页面。'));
          }, async refresh() { await refresh(); passkeyResetController.clear(); }, dismiss: passkeyResetController.clear,
        })}>重置通行密钥</button>}
        {revokeAllowed && <button type="button" className="lw-btn lw-passport-danger" disabled={disabled} onClick={() => open({
          title: `即将退出 ${label} 的所有设备`, description: '所有设备上的登录会话都会结束。用户仍可重新登录。',
          destructive: true, reasonRequired: true, passwordRequired: true,
          async execute(reason, credential) {
            const receipt = await executeAdminConfirmation(sessionRevocationController, { userId: user.id, reason, expectedIamRevision: user.iamRevision }, credential);
            sessionRevocationController.clear(); notify(`已结束 ${receipt.deletedCount} 个登录会话。`);
            void refresh().catch(() => notify('设备会话已结束。读取最新状态失败，请刷新页面。'));
          }, async refresh() { await refresh(); sessionRevocationController.clear(); }, dismiss: sessionRevocationController.clear,
        })}>强制退出所有设备</button>}
      </div>
    </section>}
  </>;
}
