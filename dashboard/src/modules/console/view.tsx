import { useEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react';
import { useList, useOne } from '@refinedev/core';
import type { AdminConsoleSite } from '@lwcc/contracts/site-federation-v2';
import type { AdminGlobalModerationPolicy, AdminUserItem } from '@lwcc/contracts/admin-control-v2';
import type { AdminIdentityProviderConfig } from '@lwcc/contracts/identity-v2';
import type { AdminIdentity, ModerationMode } from '@lwcc/contracts/v2';
import { ADMIN_COMMAND_LIMITS } from '@lwcc/contracts/v2';
import type { AdminApiError } from '../../api.ts';
import { canAccess } from '../../authorization.ts';
import { useLwPage, useLwToast } from '../../lw/context.tsx';
import { Empty, Glyph, HonestCount, Kpi, Pill, ViewHead } from '../../lw/render.tsx';
import { LwCommandPanel } from '../../lw/command.tsx';
import { activeLwContextById, activeLwContexts, lwHash } from '../../lw/config.ts';
import { CONSOLE_SETTINGS_SCHEMA } from '../../console-settings-transport.ts';
import { useDashboardRegistry } from '../../dashboard-module.ts';
import type { DashboardModuleDefinition, DashboardWorkspaceProps } from '../../dashboard-module.ts';

import type { AdminHealthStatus, ConsoleModuleRuntime } from './module.ts';

// 控制台自管理（平台「总面板」）：模板四面 overview / sites / admins / settings，全部真实读取。
// 站点目录、健康状态、第三方登录、iLwCC 状态、管理员角色列表与全局审核默认策略均取自真实接口；
// 尚未开放的站点接入与权限委托只以禁用+「规划中」呈现，不伪造写入弹窗。

const siteStatus: Record<AdminConsoleSite['status'], { tone: '' | 'ok' | 'warn' | 'err'; label: string }> = {
  active: { tone: 'ok', label: '运行中' }, pending: { tone: 'warn', label: '待审批' }, revoked: { tone: 'err', label: '已撤销' },
};

const PAGE_SIZE = 50;

function useConsoleStaff(identity: AdminIdentity, adminPage = 1, volunteerPage = 1) {
  const canReadUsers = canAccess(identity, 'users', 'list');
  const adminsQuery = useList<AdminUserItem, AdminApiError>({
    resource: 'users',
    pagination: { currentPage: adminPage, pageSize: PAGE_SIZE },
    filters: [{ field: 'role', operator: 'eq', value: 'admin' }],
    sorters: [{ field: 'createdAt', order: 'desc' }],
    queryOptions: { enabled: canReadUsers, retry: false },
    errorNotification: false,
  });
  const volunteersQuery = useList<AdminUserItem, AdminApiError>({
    resource: 'users',
    pagination: { currentPage: volunteerPage, pageSize: PAGE_SIZE },
    filters: [{ field: 'role', operator: 'eq', value: 'volunteer' }],
    sorters: [{ field: 'createdAt', order: 'desc' }],
    queryOptions: { enabled: canReadUsers, retry: false },
    errorNotification: false,
  });
  const adminsData = (adminsQuery.result.data ?? []).filter(user => user.role !== 'user');
  const volunteersData = (volunteersQuery.result.data ?? []).filter(user => user.role !== 'user');
  const byId = new Map<string, AdminUserItem>();
  for (const user of [...adminsData, ...volunteersData]) byId.set(user.id, user);
  const staff = [...byId.values()];
  // 测试替身按 resource 静态返回且可能忽略 filters；仅当角色互不越界时累加服务端 total。
  const filterIgnored = volunteersData.some(user => user.role === 'admin')
    || adminsData.some(user => user.role === 'volunteer');
  const rawAdminsTotal = (adminsQuery.result as { total?: number }).total ?? adminsData.length;
  const rawVolunteersTotal = (volunteersQuery.result as { total?: number }).total ?? volunteersData.length;
  const adminCount = filterIgnored ? adminsData.filter(user => user.role === 'admin').length : rawAdminsTotal;
  const volunteerCount = filterIgnored ? volunteersData.filter(user => user.role === 'volunteer').length : rawVolunteersTotal;
  const staffTotal = filterIgnored ? staff.length : Math.max(staff.length, adminCount + volunteerCount);
  return {
    canReadUsers,
    adminsQuery,
    volunteersQuery,
    staff,
    staffTotal,
    adminCount,
    adminsTotal: adminCount,
    volunteersTotal: volunteerCount,
    fetching: canReadUsers && (adminsQuery.query.isFetching || volunteersQuery.query.isFetching),
    error: canReadUsers ? (adminsQuery.query.error ?? volunteersQuery.query.error ?? null) : null,
  };
}

function readHealth(query: ReturnType<typeof useOne<AdminHealthStatus, AdminApiError>>): AdminHealthStatus | null {
  const result = query.result as unknown as AdminHealthStatus | undefined;
  if (!result || typeof result.control !== 'boolean' || typeof result.batch !== 'boolean'
    || typeof result.stepUp !== 'boolean' || typeof result.identity !== 'string') {
    return null;
  }
  return result;
}

function siteSummaryPill(
  canRead: boolean,
  query: { isFetching: boolean; error: unknown },
  summary: string | null,
) {
  if (!canRead) return <Pill tone="" text="未授权" />;
  if (query.isFetching) return <Pill tone="" text="检查中" />;
  if (query.error) return <Pill tone="err" text="未就绪" />;
  if (summary) return <Pill tone="ok" text="运行中" />;
  return <Pill tone="" text="状态未知" />;
}

function siteSummaryDotClass(
  canRead: boolean,
  query: { isFetching: boolean; error: unknown },
  summary: string | null,
): string {
  return `lw-dot${!canRead || query.isFetching || !summary
    ? (query.error ? ' lw-dot--err' : ' lw-dot--off') : ''}`;
}

function ConsoleSiteSummaryRow({ identity, module, registry, render }: {
  identity: AdminIdentity;
  module: DashboardModuleDefinition;
  registry: ReturnType<typeof useDashboardRegistry>;
  render: 'overview' | 'sites';
}) {
  const summary = module.siteSummary;
  const canRead = summary !== undefined && (registry?.isModuleEnabled(identity, module.id) ?? false);
  const { query, result } = useList<{ id: string }, AdminApiError>({
    resource: module.id,
    meta: { view: 'settings' },
    queryOptions: { enabled: canRead, retry: false },
    errorNotification: false,
  });
  if (!summary) return null;
  const text = summary.summarize(result);
  if (render === 'sites') {
    return <tr>
      <td><b>{summary.label}</b> <small className="lw-muted">{summary.detail}</small></td>
      <td><code className="lw-code">{summary.siteKey}</code></td>
      <td><Pill tone="" text={summary.kindLabel} /></td>
      <td>{summary.moduleCount}</td>
      <td>{summary.adminLabel}</td>
      <td>{siteSummaryPill(canRead, query, text)}</td>
    </tr>;
  }
  return <div>
    <span className={siteSummaryDotClass(canRead, query, text)} />
    <div>{summary.label}<small>{text ?? summary.detail}</small></div>
    {siteSummaryPill(canRead, query, text)}
  </div>;
}

function SitesPage({ identity }: { identity: AdminIdentity }) {
  const registry = useDashboardRegistry();
  const { query, result } = useList<AdminConsoleSite & { id: string }, AdminApiError>({
    resource: 'console', meta: { view: 'sites' }, queryOptions: { retry: false }, errorNotification: false });
  const sites = (result as unknown as { sites?: readonly AdminConsoleSite[] }).sites ?? null;
  const healthQuery = useOne<AdminHealthStatus, AdminApiError>({
    resource: 'console', id: 'health', queryOptions: { retry: false }, errorNotification: false });
  const health = readHealth(healthQuery);
  const siteSummaries = (registry?.modules ?? []).filter(module => module.siteSummary !== undefined);
  const staffState = useConsoleStaff(identity);

  const passportStatusPill = healthQuery.query.isFetching
    ? <Pill tone="" text="检查中" />
    : healthQuery.query.error || !health
      ? <Pill tone="warn" text="状态未知" />
      : health.identity === 'engine'
        ? <Pill tone="ok" text="运行中" />
        : health.identity === 'legacy'
          ? <Pill tone="warn" text="兼容模式" />
          : <Pill tone="err" text="未就绪" />;

  return <>
    <ViewHead kicker="Platform · sites" title="站点" action="接入站点" actionDisabled actionTag="规划中" />
    <article className="lw-card">
      <div className="lw-table-wrap">
        <table className="lw-table">
          <thead><tr><th>名称</th><th>标识</th><th>类型</th><th>模块</th><th>管理员</th><th>状态</th></tr></thead>
          <tbody>
            <tr className="is-pinned">
              <td><b>Lw/CC Passport</b></td><td><code className="lw-code">passport</code></td>
              <td><Pill tone="" text="系统" /></td><td>{activeLwContextById('passport').modules.length}</td>
              <td>{!staffState.canReadUsers ? '—' : <HonestCount fetching={staffState.adminsQuery.query.isFetching} error={staffState.adminsQuery.query.error} value={staffState.adminCount} />}</td>
              <td>{passportStatusPill}</td>
            </tr>
            {query.isFetching ? <tr><td colSpan={6}><span className="lw-muted">正在读取站点目录…</span></td></tr>
              : query.error ? <tr><td colSpan={6}><span className="lw-muted">站点目录读取失败：{query.error.message}</span></td></tr>
                : (sites ?? []).map(site => <tr key={site.siteKey}>
                  <td><b>{site.label}</b></td><td><code className="lw-code">{site.siteKey}</code></td>
                  <td><Pill tone="" text="子站" /></td><td>{site.moduleCount}</td>
                  <td>{site.authority ? (site.authority === 'admin' ? '站点管理员' : '站点成员') : '—'}</td>
                  <td><Pill tone={siteStatus[site.status].tone} text={siteStatus[site.status].label} /></td>
                </tr>)}
            {!query.isFetching && !query.error && (sites ?? []).length === 0 &&
              <tr><td colSpan={6}><Empty>尚未接入真实站点</Empty></td></tr>}
            {siteSummaries.map(module => <ConsoleSiteSummaryRow key={module.id} identity={identity}
              module={module} registry={registry} render="sites" />)}
          </tbody>
        </table>
      </div>
      <p className="lw-note">Passport 固定置顶，不可移除；站点接入功能规划中，由服务端目录统一注册。</p>
    </article>
  </>;
}

function AdminsPage({ identity }: { identity: AdminIdentity }) {
  const [adminPage, setAdminPage] = useState(1);
  const [volunteerPage, setVolunteerPage] = useState(1);
  const staffState = useConsoleStaff(identity, adminPage, volunteerPage);
  const rolePill = (role: string) => role === 'admin' ? <Pill tone="ok" text="admin" /> : role === 'volunteer' ? <Pill tone="" text="volunteer" /> : '—';
  const adminTotalPages = Math.max(1, Math.ceil(staffState.adminsTotal / PAGE_SIZE));
  const volunteerTotalPages = Math.max(1, Math.ceil(staffState.volunteersTotal / PAGE_SIZE));
  return <>
    <ViewHead kicker="Platform · admins" title="管理员" action="委托" actionDisabled actionTag="规划中" />
    <article className="lw-card">
      {!staffState.canReadUsers ? <Empty>当前账户无读取用户列表权限。</Empty>
        : <>
          <div className="lw-table-wrap">
            <table className="lw-table">
              <thead><tr><th>账号</th><th>总面板</th><th>Passport</th><th>Lw/CC 主站</th></tr></thead>
              <tbody>
                {staffState.fetching ? <tr><td colSpan={4}><span className="lw-muted">正在读取管理员…</span></td></tr>
                  : staffState.error ? <tr><td colSpan={4}><span className="lw-muted">管理员读取失败：{staffState.error.message}</span></td></tr>
                    : staffState.staff.length === 0 ? <tr><td colSpan={4}><Empty>暂无管理员或志愿者</Empty></td></tr>
                      : staffState.staff.map(user => <tr key={user.id}>
                        <td><b>{user.displayName || user.id}</b></td>
                        <td>{user.role === 'admin' ? <Pill tone="ok" text="admin" /> : '—'}</td>
                        <td>{user.role === 'admin' ? <Pill tone="ok" text="admin" /> : '—'}</td>
                        <td>{rolePill(user.role)}</td>
                      </tr>)}
              </tbody>
            </table>
          </div>
          {(adminTotalPages > 1 || volunteerTotalPages > 1) && <div className="lw-row" style={{ marginTop: 12 }}>
            {adminTotalPages > 1 && <>
              <span className="lw-mono lw-muted">管理员 {adminPage}/{adminTotalPages}</span>
              <button type="button" className="lw-btn lw-btn--tonal" disabled={adminPage <= 1} onClick={() => setAdminPage(p => Math.max(1, p - 1))}>上一页</button>
              <button type="button" className="lw-btn lw-btn--tonal" disabled={adminPage >= adminTotalPages} onClick={() => setAdminPage(p => p + 1)}>下一页</button>
            </>}
            {volunteerTotalPages > 1 && <>
              <span className="lw-mono lw-muted">志愿者 {volunteerPage}/{volunteerTotalPages}</span>
              <button type="button" className="lw-btn lw-btn--tonal" disabled={volunteerPage <= 1} onClick={() => setVolunteerPage(p => Math.max(1, p - 1))}>上一页</button>
              <button type="button" className="lw-btn lw-btn--tonal" disabled={volunteerPage >= volunteerTotalPages} onClick={() => setVolunteerPage(p => p + 1)}>下一页</button>
            </>}
          </div>}
        </>}
      <p className="lw-note">角色与授权以服务端真实用户事实为准；权限委托功能规划中。</p>
    </article>
  </>;
}

function SettingsPage({ identity, runtime }: DashboardWorkspaceProps) {
  const { controller } = runtime as ConsoleModuleRuntime;
  const say = useLwToast();
  const canConfigure = canAccess(identity, 'moderation-policies', 'set-global-policy');
  const policyQuery = useOne<AdminGlobalModerationPolicy & { id: string }, AdminApiError>({
    resource: 'moderation-policies', id: 'global', queryOptions: { enabled: canConfigure, retry: false }, errorNotification: false });
  const rawPolicy = policyQuery.result as unknown as Partial<AdminGlobalModerationPolicy> | undefined;
  const policy = rawPolicy && typeof rawPolicy.revision === 'number'
    && (rawPolicy.moderationMode === 'pre_moderation' || rawPolicy.moderationMode === 'post_moderation')
    ? rawPolicy as AdminGlobalModerationPolicy : null;
  const [mode, setMode] = useState<ModerationMode>(() => policy?.moderationMode ?? 'pre_moderation');
  const [revision, setRevision] = useState(() => (policy ? String(policy.revision) : ''));
  const [reason, setReason] = useState('');
  const [error, setError] = useState('');
  const syncedRevision = useRef<number | null>(policy?.revision ?? null);
  useEffect(() => {
    if (!policy || syncedRevision.current === policy.revision) return;
    syncedRevision.current = policy.revision;
    setMode(policy.moderationMode);
    setRevision(String(policy.revision));
  }, [policy]);
  const snapshot = useSyncExternalStore(controller.subscribe, controller.getSnapshot, controller.getSnapshot);
  const locked = controller.hasPending() || Boolean(snapshot.operation);
  function submit() {
    if (!canConfigure || locked) return;
    const expectedRevision = Number(revision);
    if (!Number.isSafeInteger(expectedRevision) || expectedRevision < 1) { setError('当前修订号须为大于 0 的整数。'); return; }
    if (!reason.trim()) { setError('请填写变更理由。'); return; }
    setError('');
    void controller.begin({ expectedRevision, moderationMode: mode, reason });
  }
  return <>
    <ViewHead kicker="Platform · settings" title="平台设置" />
    <article className="lw-card" style={{ maxWidth: 760 }}>
      <div className="lw-card-head">
        <h2 className="lw-h2">Lw/CC 主站全局审核默认策略</h2>
        <span className="lw-mono lw-muted">
          {!canConfigure ? '只读' : policyQuery.query.isFetching ? '读取当前策略中…' : policy ? `服务端当前 v${policy.revision}` : '未读取到修订'}
        </span>
      </div>
      <p className="lw-note" style={{ marginTop: 0, marginBottom: 14 }}>
        管理 Lw/CC 主站后续新提交内容的全局审核默认模式（与 <code className="lw-code">#lwcc/policy</code> 共用同一 CAS 策略）。
      </p>
      {!canConfigure && <p className="lw-note" style={{ marginBottom: 12 }}>当前账户无修改权限，设置只读。</p>}
      {canConfigure && policyQuery.query.error && <div className="lw-row" style={{ marginBottom: 12 }}>
        <span className="lw-err" style={{ marginTop: 0 }}>当前全局策略读取失败：{policyQuery.query.error.message}</span>
        <button type="button" className="lw-btn lw-btn--tonal" onClick={() => { void policyQuery.query.refetch(); }}>重新读取</button>
      </div>}
      <div className="lw-grid">
        {([['pre_moderation', '发布前审核', '通过后才公开'], ['post_moderation', '公开后审核', '先公开，再抽检']] as const).map(([value, label, desc]) =>
          <label key={value} className="lw-opt">
            <input type="radio" name="console-mode" value={value} checked={mode === value} disabled={locked || !canConfigure}
              onChange={() => setMode(value)} />
            <span><b>{label}</b><small>{desc}</small></span>
          </label>)}
      </div>
      <div className="lw-fields" style={{ marginTop: 14 }}>
        <div className="lw-fld"><div>当前修订号（CAS）<small>服务端全局政策修订</small></div>
          <div><input className="lw-field lw-field--num" type="number" min={1} step={1} value={revision} placeholder="待读取"
            disabled={locked || !canConfigure} aria-label="expectedRevision" onChange={event => setRevision(event.target.value)} /></div></div>
        <div className="lw-fld"><div>变更理由<small>必填，保留于审计</small></div>
          <div><textarea className="lw-textarea" rows={2} value={reason} maxLength={ADMIN_COMMAND_LIMITS.reasonCharacters}
            readOnly={locked || !canConfigure} aria-label="reason" onChange={event => setReason(event.target.value)} /></div></div>
      </div>
      <p className="lw-err" aria-live="polite">{error}</p>
      <div className="lw-row" style={{ marginTop: 12 }}>
        <button type="button" className="lw-btn" disabled={locked || !canConfigure} onClick={submit}>保存</button>
        <span className="lw-mono lw-muted">{CONSOLE_SETTINGS_SCHEMA.id}@{CONSOLE_SETTINGS_SCHEMA.revision}</span>
      </div>
      <LwCommandPanel controller={controller} commandUrl="console-settings-command"
        invalidateResources={['moderation-policies']} onSuccess={() => say('已保存平台设置')} title="平台设置命令" />
    </article>
  </>;
}

function OverviewPage({ identity }: { identity: AdminIdentity }) {
  const registry = useDashboardRegistry();
  // 帖子修订审核 schema 版本由站点 moderation 模块声明并经注册表元数据暴露；
  // 未声明时保持 legacy 读取（不带 meta）。
  const moderationSchemaVersion = registry?.meta.find(module => module.id === 'moderation')?.postEditSchemaVersion ?? null;
  const moderationMeta = useMemo(() => moderationSchemaVersion === null
    ? undefined : Object.freeze({ postEditSchema: moderationSchemaVersion }), [moderationSchemaVersion]);
  const sitesQuery = useList<AdminConsoleSite & { id: string }, AdminApiError>({
    resource: 'console', meta: { view: 'sites' }, queryOptions: { retry: false }, errorNotification: false });
  const sites = (sitesQuery.result as unknown as { sites?: readonly AdminConsoleSite[] }).sites ?? null;
  const healthQuery = useOne<AdminHealthStatus, AdminApiError>({
    resource: 'console', id: 'health', queryOptions: { retry: false }, errorNotification: false });
  const health = readHealth(healthQuery);
  const canReadIdentity = canAccess(identity, 'identity-system', 'list');
  const identityQuery = useList<AdminIdentityProviderConfig & { id: string }, AdminApiError>({
    resource: 'identity-system', queryOptions: { enabled: canReadIdentity, retry: false }, errorNotification: false });
  const identityResult = identityQuery.result as unknown as {
    config?: { providers?: readonly AdminIdentityProviderConfig[] };
    data?: readonly AdminIdentityProviderConfig[];
  };
  const providers = identityResult.config?.providers
    ?? (identityResult.data && identityResult.data.length > 0 ? identityResult.data : null);
  const siteSummaries = (registry?.modules ?? []).filter(module => module.siteSummary !== undefined);

  const staffState = useConsoleStaff(identity);
  const usersQuery = useList<AdminUserItem, AdminApiError>({ resource: 'users',
    pagination: { currentPage: 1, pageSize: 1 }, queryOptions: { enabled: staffState.canReadUsers, retry: false }, errorNotification: false });
  const canReadModeration = canAccess(identity, 'moderation', 'list');
  const canReadReports = canAccess(identity, 'reports', 'list');
  const canReadAppeals = canAccess(identity, 'appeals', 'list');
  const canReadComments = canAccess(identity, 'comment-moderation', 'list');
  const moderationCount = useList<{ id: string }, AdminApiError>({ resource: 'moderation',
    pagination: { currentPage: 1, pageSize: 1 }, meta: moderationMeta,
    filters: [{ field: 'reviewState', operator: 'eq', value: 'pending_review' }],
    queryOptions: { enabled: canReadModeration, retry: false }, errorNotification: false });
  const reportsCount = useList<{ id: string }, AdminApiError>({ resource: 'reports',
    pagination: { mode: 'off' }, meta: { limit: 1 }, filters: [{ field: 'state', operator: 'eq', value: 'received' }],
    queryOptions: { enabled: canReadReports, retry: false }, errorNotification: false });
  const appealsCount = useList<{ id: string }, AdminApiError>({ resource: 'appeals',
    pagination: { mode: 'off' }, meta: { limit: 1 }, filters: [{ field: 'state', operator: 'eq', value: 'submitted' }],
    queryOptions: { enabled: canReadAppeals, retry: false }, errorNotification: false });
  const commentsCount = useList<{ id: string }, AdminApiError>({ resource: 'comment-moderation',
    pagination: { mode: 'off' }, meta: { limit: 1 }, filters: [{ field: 'reviewState', operator: 'eq', value: 'pending_review' }],
    queryOptions: { enabled: canReadComments, retry: false }, errorNotification: false });
  const todoAllowed = canReadModeration && canReadReports && canReadAppeals && canReadComments;
  const todoQueries = [moderationCount, reportsCount, appealsCount, commentsCount];
  const todoTotal = todoQueries.reduce((sum, entry) => sum + ((entry.result as { total?: number }).total ?? 0), 0);
  const todoFetching = todoAllowed && todoQueries.some(entry => entry.query.isFetching);
  const todoError = !todoAllowed || todoQueries.some(entry => entry.query.error);
  const siteCount = sites?.length ?? 0;

  const enabledModule = (id: string) => typeof registry?.isModuleEnabled === 'function'
    ? registry.isModuleEnabled(identity, id)
    : canAccess(identity, id, 'list');
  const enterContexts = activeLwContexts().filter(context => context.id !== 'console'
    && context.modules.some(module => module.registryModule !== '' && enabledModule(module.registryModule)));
  const enterCards = enterContexts.map(context => {
    return <button key={context.id} type="button" className="lw-ctx-card" onClick={() => window.location.assign(lwHash(context.id, context.modules[0].id))}>
      <Glyph context={context} />
      <span className="lw-grow"><b>{context.label}</b>{context.tag ? <span className="lw-tag">{context.tag}</span> : null}
        <small className="lw-muted">{context.modules.length} 个模块</small></span>
      <span aria-hidden="true">→</span>
    </button>;
  });

  const enabledProviders = providers ? providers.filter(provider => provider.enabled).length : 0;
  const configuredProviders = providers
    ? providers.filter(provider => typeof provider.clientIdMasked === 'string' && provider.clientIdMasked !== '').length
    : 0;

  return <>
    <ViewHead kicker="Platform" title="概览" />
    <div className="lw-grid lw-g4" style={{ marginBottom: 14 }}>
      <Kpi label="站点" href={lwHash('console', 'sites')}
        value={<HonestCount fetching={sitesQuery.query.isFetching} error={sitesQuery.query.error} value={siteCount + 1 + siteSummaries.length} />}
        sub={`系统 1 · 子站 ${siteCount} · 附属 ${siteSummaries.length}`} />
      <Kpi label="管理员" href={lwHash('console', 'admins')}
        value={<HonestCount fetching={staffState.fetching} error={!staffState.canReadUsers || staffState.error} value={staffState.staffTotal} />}
        sub="真实角色统计" />
      <Kpi label="待办合计" href={lwHash('lwcc', 'moderation')} alert={todoTotal > 0}
        value={<HonestCount fetching={todoFetching} error={todoError} value={todoTotal} />} sub="Lw/CC 队列" />
      <Kpi label="账户总数"
        value={<HonestCount fetching={staffState.canReadUsers && usersQuery.query.isFetching} error={!staffState.canReadUsers || usersQuery.query.error} value={(usersQuery.result as { total?: number }).total ?? 0} />}
        sub="Passport 用户" />
    </div>
    <div className="lw-grid lw-g-main">
      <article className="lw-card"><div className="lw-card-head"><h2 className="lw-h2">进入</h2></div>
        {enterCards.length > 0 ? <div className="lw-grid">{enterCards}</div> : <Empty>当前账户无跨站点入口</Empty>}
      </article>
      <article className="lw-card"><div className="lw-card-head"><h2 className="lw-h2">服务</h2></div>
        <div className="lw-list">
          {healthQuery.query.isFetching
            ? <div><span className="lw-dot lw-dot--off" /><div>Edge API<small>正在检查健康状态…</small></div><Pill tone="" text="检查中" /></div>
            : healthQuery.query.error || !health
              ? <div><span className="lw-dot lw-dot--err" /><div>Edge API<small>{healthQuery.query.error ? '健康检查失败' : '状态未知'}</small></div><Pill tone="err" text="未就绪" /></div>
              : health.control && health.stepUp && health.identity === 'engine'
                ? <div><span className="lw-dot" /><div>Edge API<small>{`控制就绪 · 批审${health.batch ? '就绪' : '关闭'} · 身份 ${health.identity}`}</small></div><Pill tone="ok" text="正常" /></div>
                : <div><span className="lw-dot lw-dot--warn" /><div>Edge API<small>{`控制${health.control ? '就绪' : '关闭'} · 验证${health.stepUp ? '就绪' : '关闭'} · 身份 ${health.identity}`}</small></div><Pill tone="warn" text="受限" /></div>}
          {!canReadIdentity
            ? <div><span className="lw-dot lw-dot--off" /><div>第三方登录<small>无读取权限</small></div><Pill tone="" text="未授权" /></div>
            : identityQuery.query.isFetching
              ? <div><span className="lw-dot lw-dot--off" /><div>第三方登录<small>正在读取配置…</small></div><Pill tone="" text="检查中" /></div>
              : identityQuery.query.error || !providers
                ? <div><span className="lw-dot lw-dot--warn" /><div>第三方登录<small>{identityQuery.query.error ? '配置读取失败' : '状态未知'}</small></div><Pill tone="warn" text="状态未知" /></div>
                : enabledProviders > 0
                  ? <div><span className="lw-dot" /><div>第三方登录<small>{`${enabledProviders}/${providers.length} 已启用 · ${configuredProviders} 已配凭据`}</small></div><Pill tone="ok" text="已启用" /></div>
                  : <div><span className="lw-dot lw-dot--warn" /><div>第三方登录<small>{`0/${providers.length} 已启用（全部悬置）`}</small></div><Pill tone="warn" text="悬置" /></div>}
          {siteSummaries.map(module => <ConsoleSiteSummaryRow key={module.id} identity={identity}
            module={module} registry={registry} render="overview" />)}
        </div>
      </article>
    </div>
  </>;
}

export function ConsoleModuleView(props: DashboardWorkspaceProps) {
  const page = useLwPage();
  const which = page?.page ?? 'overview';
  if (which === 'sites') return <SitesPage identity={props.identity} />;
  if (which === 'admins') return <AdminsPage identity={props.identity} />;
  if (which === 'settings') return <SettingsPage {...props} />;
  return <OverviewPage identity={props.identity} />;
}
