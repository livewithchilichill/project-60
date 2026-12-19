import { lazy, Suspense, useContext, useEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react';
import { CanAccess, Refine } from '@refinedev/core';
import { AdminApiError, createAdminClient, LOGIN_PATH, PASSPORT_NOT_READY_REASON, PASSPORT_ORIGIN } from './api.ts';
import { createAdminSession } from './session.ts';
import { createAccessControlProvider, createAuthProvider, createDataProvider } from './providers.ts';
import { DashboardLinkContext, DashboardRegistryContext, createDashboardLinkPort, workspaceBoundaryClears } from './dashboard-module.ts';
import type { DashboardRegistry } from './dashboard-module.ts';
import { createProductionDashboardRegistry } from './dashboard-registry.ts';
import {
  LW_APP_TITLE, LW_GROUP_LABELS, LW_SITE_URLS, activeLwContextById, activeLwContexts,
  lwHash, lwModuleHash, resolveLwRoute, resolveLwTargetModule, roleForIdentity,
} from './lw/config.ts';
import type { LwContextDef, LwContextId, LwRoute } from './lw/config.ts';
import type { LwRole } from './lw/config.ts';
import { Glyph } from './lw/render.tsx';
import { LwDialogContext, LwPageContext, LwToastContext } from './lw/context.tsx';
import type { LwDialogRequest } from './lw/context.tsx';
import type { DashboardWorkspaceProps } from './dashboard-module.ts';
import type { ComponentType } from 'react';

// 模板壳（忠实移植 docs/brand/vi/dashboard/index.html + app.js）：lw-skip / lw-shell
// （lw-rail + lw-main>lw-topbar+lw-page）/ lw-dialog / lw-toast。三层上下文 console（平台）
// / passport（系统，置顶不可移除）/ lwcc（站点）由会话能力 + 注册表派生；切换器按平台/系统/
// 站点分组；hash 路由 #ctx/mod。读面/命令面/视图全部由注册表装配到模块 runtime，壳只负责
// 会话、上下文、路由、未决命令保护与清理生命周期。演示视角切换条（.lw-demo）已整块移除。

const client = createAdminClient({ onUnauthenticated: error => {
  session.invalidate(error);
  if (error.code === 'identity_changed') queueMicrotask(() => { void session.check().catch(() => {}); });
} });
const session = createAdminSession(client);
const productionRegistry = createProductionDashboardRegistry(client, session);
const authProvider = createAuthProvider(session);
const mainSite = import.meta.env?.DEV === true ? 'http://127.0.0.1:5173/' : 'https://livewith.cc/';
const accountLink = LOGIN_PATH;

// 退出登录：dashboard 面对 /api/auth/sign-out 保持 404（host isolation），故打 Passport
// origin 的真实 sign-out（cookie Domain=.livewith.cc 跨子域共享）；无论网络成败都清本地
// 会话并离开到登录入口，避免残留已撤销会话的假就绪态。
async function signOutAndLeave() {
  const origin = PASSPORT_ORIGIN ?? window.location.origin;
  try {
    await fetch(`${origin}/api/auth/sign-out`, {
      method: 'POST', credentials: 'include',
      headers: { 'Content-Type': 'application/json' }, body: '{}',
    });
  } catch { /* 网络失败也清本地并离开 */ }
  session.invalidate();
  window.location.assign(accountLink ?? `${window.location.origin}/admin/`);
}

const PALETTE_STORAGE_KEY = 'lwcc.admin.palette';
const LWCC_PALETTES = ['bad-aqua', 'bon-voyage', 'ahead-flank'] as const;
type Palette = (typeof LWCC_PALETTES)[number];
const PALETTE_LABELS: Record<Palette, string> = {
  'bad-aqua': 'Bad² Aqua',
  'bon-voyage': 'Bon Voyage',
  'ahead-flank': 'Ahead Flank',
};
const LEGACY_PALETTE: Record<string, Palette> = {
  a: 'bon-voyage',
  c: 'ahead-flank',
  day: 'bad-aqua',
  night: 'ahead-flank',
};
function isPalette(value: string | null): value is Palette {
  return value !== null && (LWCC_PALETTES as readonly string[]).includes(value);
}
function readStoredPalette(): Palette {
  try {
    const raw = window.localStorage.getItem(PALETTE_STORAGE_KEY);
    if (isPalette(raw)) return raw;
    if (raw && raw in LEGACY_PALETTE) return LEGACY_PALETTE[raw]!;
  } catch { /* 存储不可用时回退默认 */ }
  return 'bad-aqua';
}
function nextPalette(current: Palette): Palette {
  const index = LWCC_PALETTES.indexOf(current);
  return LWCC_PALETTES[(index + 1) % LWCC_PALETTES.length]!;
}
function initialsOf(name: string): string {
  const trimmed = name.trim();
  if (trimmed === '') return '··';
  const words = trimmed.split(/\s+/);
  if (words.length >= 2) return (words[0][0] + words[1][0]).toUpperCase();
  return trimmed.slice(0, 2).toUpperCase();
}

// 壳不再发起投机队列摘要读取（导航徽标 / 切换器待办 / 全局搜索条目）。
// 旧 useQueueSummaries 在 epoch 键控的 Refine 内对 moderation/comments/reports/appeals
// 发 useList：这些读取经 dataProvider→plane.read 绑定会话 lifetime.signal，且 client
// 把每个在途请求登记进 pending。会话轮换（session.check / invalidate / verifyForCommand
// 检出授权变化）一律 rotate()：lifetime.abort + client.cancelPrivateRequests 会取消所有
// 在途私有读取，epoch 键控的 Refine 随之重挂载。于是轮换瞬间在途的徽标读取被取消，
// 浏览器记为 net::ERR_ABORTED；S6 joint 失败审计只声明了 community/me、community/feed、
// admin/identity/system 三类自然取消，徽标读取不在其列 → M6 审计判为未声明自然失败。
// 把徽标读取 hoist 出 epoch 子树或换稳定 queryClient 都绕不开 rotate 的 lifetime 取消
// （这是冻结的 epoch 隔离安全语义：旧 epoch 的私有读取不得落地）；要保留实时徽标须另建
// 脱离会话生命周期的投机读面，代价与安全风险都不划算。故壳改为安静静态徽标（「—」占位，
// 不伪造数字），真实队列 total 由各工作区自身读面承载；切换器不渲染虚构待办数，全局搜索
// 仅匹配模块名。投机读取既不存在，逐模块 isModuleEnabled 门控所防的 403→invalidate→
// remount 死循环也无从触发（工作区读面仍按注册表 enabledModules / CanAccess 门控）。

function ErrorPanel({ error, retry }: { error: AdminApiError; retry: () => void }) {
  const needsLogin = error.statusCode === 401;
  const passportUnavailable = needsLogin && accountLink === null;
  const title = needsLogin ? (passportUnavailable ? 'Passport 未就绪' : '请先登录账户')
    : error.code === 'contract_mismatch' ? '管理服务等待 v2 升级' : error.statusCode === 403 ? '当前工作区需要权限'
    : error.statusCode === 404 ? '尚无已核验记录' : error.statusCode === 409 || error.statusCode === 412 ? '修订已发生变化'
    : error.statusCode === 429 ? '请求频率较高' : '服务暂未就绪';
  // data-status 携带「状态码 / 错误码」 frozen 验收语义（S6 joint M7 读取 401 / unauthenticated）；
  // 动作行同时挂模板 lw-row 与旧壳 actions 类名：登录锚点选择器 .actions a 与 DOM 变异
  // 保护区 .lw-row 都落在同一真实容器上，锚点集合不随类名改写漂移。
  return <div className="lw-card" role="status" data-dashboard-guest data-status={`${error.statusCode} / ${error.code}`}>
    <div className="lw-card-head"><h2 className="lw-h2">{title}</h2><span className="lw-mono lw-muted lw-status-code">{error.statusCode} / {error.code}</span></div>
    <p className="lw-muted">{error.message}</p>
    {passportUnavailable && <p className="lw-note">{PASSPORT_NOT_READY_REASON}</p>}
    {error.requestId && <p className="lw-mono lw-muted">请求编号：{error.requestId}</p>}
    <div className="lw-row actions" style={{ marginTop: 12 }}>
      {needsLogin && accountLink !== null && <a className="lw-btn" href={accountLink}>前往 Passport 登录</a>}
      <button type="button" className="lw-btn lw-btn--tonal" onClick={retry}>重新检查</button>
      <a href={mainSite}>返回公演地图 ↗</a>
    </div>
  </div>;
}

function SwitcherMenu({ contexts, activeCtx, onPick, menuRef }: {
  contexts: readonly LwContextDef[]; activeCtx: LwContextId;
  onPick: (ctx: LwContextId) => void; menuRef: React.RefObject<HTMLDivElement | null>;
}) {
  const byGroup = (group: string) => contexts.filter(context => context.group === group);
  const item = (context: LwContextDef) => {
    return <button key={context.id} type="button" role="menuitem" className="lw-menu-item" data-ctx={context.id}
      aria-current={context.id === activeCtx ? 'true' : undefined} onClick={() => onPick(context.id)}>
      <Glyph context={context} />
      <span><b>{context.label}</b>{context.tag ? <span className="lw-tag">{context.tag}</span> : null}<small>{context.sub}</small></span>
    </button>;
  };
  const groups: readonly string[] = ['platform', 'system', 'site'];
  return <div className="lw-menu" id="sw-menu" role="menu" ref={menuRef}>
    {groups.map(group => byGroup(group).length > 0 ? <div key={group}>
      <span className="lw-mono lw-menu-label">{LW_GROUP_LABELS[group as keyof typeof LW_GROUP_LABELS]}</span>
      {byGroup(group).map(item)}
    </div> : null)}
    {contexts.some(context => context.id === 'console') &&
      <button type="button" role="menuitem" className="lw-menu-item" disabled aria-disabled="true" title="站点接入功能规划中">
        <span className="lw-glyph lw-glyph--sm" style={{ background: 'var(--lw-surface-2)' }}>＋</span>
        <span><b>接入站点</b><span className="lw-tag">规划中</span><small>由服务端目录统一注册</small></span>
      </button>}
  </div>;
}

interface ChromeProps {
  registry: DashboardRegistry;
  role: LwRole;
  allowed: readonly LwContextId[];
  route: LwRoute | null;
  ready: boolean;
  loading: boolean;
  sessionError: AdminApiError | null;
  identity: DashboardWorkspaceProps['identity'] | null;
  palette: Palette;
  toggleTheme: () => void;
  onLogout: () => void;
  lazyViews: Map<string, ComponentType<DashboardWorkspaceProps>>;
  retry: () => void;
}

// 壳内 chrome（Refine 内）：导航保持纯净无虚构徽标，页面视图经 CanAccess 渲染。
function ShellChrome({ registry, role, allowed, route, ready, loading, sessionError, identity, palette, toggleTheme, onLogout, lazyViews, retry }: ChromeProps) {
  const activeContext = route?.context ?? null;
  const activeModule = route?.module ?? null;

  const [switcherOpen, setSwitcherOpen] = useState(false);
  const switcherRef = useRef<HTMLDivElement>(null);
  const swBtnRef = useRef<HTMLButtonElement>(null);
  const swMenuRef = useRef<HTMLDivElement>(null);
  function closeSwitcher(returnFocus = false) {
    setSwitcherOpen(false);
    if (returnFocus) swBtnRef.current?.focus();
  }
  useEffect(() => {
    if (!switcherOpen) return;
    const items = swMenuRef.current ? [...swMenuRef.current.querySelectorAll<HTMLButtonElement>('[role="menuitem"]:not(:disabled)')] : [];
    const activeIndex = items.findIndex(item => item.getAttribute('aria-current') === 'true');
    (items[activeIndex >= 0 ? activeIndex : 0])?.focus();
    const onPointerDown = (event: PointerEvent) => {
      if (switcherRef.current && event.target instanceof Node && !switcherRef.current.contains(event.target)) closeSwitcher(false);
    };
    document.addEventListener('pointerdown', onPointerDown);
    return () => document.removeEventListener('pointerdown', onPointerDown);
  }, [switcherOpen]);
  function pickContext(ctx: LwContextId) {
    closeSwitcher(false);
    window.location.assign(lwHash(ctx, activeLwContextById(ctx).modules[0].id));
  }

  const searchInput = useRef<HTMLInputElement>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [searchActive, setSearchActive] = useState(-1);
  const searchMatches = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    if (!query) return [];
    const out: { title: string; sub: string; hash: string }[] = [];
    for (const ctx of allowed) {
      const context = activeLwContextById(ctx);
      for (const module of context.modules) {
        if (!identity || registry.isModuleEnabled(identity, module.registryModule)) {
          out.push({ title: module.label, sub: context.label, hash: lwHash(ctx, module.id) });
        }
      }
    }
    return out.filter(entry => entry.title.toLowerCase().includes(query) || entry.sub.toLowerCase().includes(query)).slice(0, 7);
  }, [searchQuery, allowed, identity, registry]);
  const searchOpen = searchQuery.trim() !== '';
  useEffect(() => { setSearchActive(searchMatches.length ? 0 : -1); }, [searchMatches.length]);
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') { event.preventDefault(); searchInput.current?.focus(); }
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, []);
  function pickSearch(index: number) {
    const match = searchMatches[index];
    if (!match) return;
    setSearchQuery('');
    window.location.assign(match.hash);
  }

  const avatarInitials = identity ? initialsOf(identity.user.displayName) : '··';

  useEffect(() => {
    document.title = activeContext && activeModule
      ? `${activeModule.label} · ${activeContext.label} · ${LW_APP_TITLE}`
      : LW_APP_TITLE;
  }, [activeContext, activeModule]);

  const pageBody = () => {
    if (loading) return <div className="lw-card" role="status" aria-busy="true"><p className="lw-muted">正在验证管理会话…</p></div>;
    if (!ready || !identity) return sessionError
      ? <ErrorPanel error={sessionError} retry={retry} />
      : <div className="lw-card" role="status"><p className="lw-muted">管理会话未就绪。</p></div>;
    if (!route || !activeModule) return <div className="lw-card" role="status"><p className="lw-muted">当前账户无可用的管理上下文。</p></div>;
    const View = lazyViews.get(activeModule.registryModule);
    if (!View) return <div className="lw-card" role="status"><p className="lw-muted">模块视图尚未装配。</p></div>;
    return <CanAccess resource={activeModule.registryModule} action="list"
      fallback={<ErrorPanel error={new AdminApiError(403, 'forbidden', '当前账户缺少此工作区的业务能力。')} retry={retry} />}>
      <LwPageContext.Provider value={{ ctx: route.ctx, mod: route.mod, page: activeModule.page ?? null, kind: activeModule.kind }}>
        <Suspense fallback={<div className="lw-card" role="status"><p className="lw-muted">正在加载工作区…</p></div>}>
          <View identity={identity} runtime={registry.runtime(activeModule.registryModule)!} />
        </Suspense>
      </LwPageContext.Provider>
    </CanAccess>;
  };
  const siteUrl = activeContext ? activeContext.url ?? LW_SITE_URLS[activeContext.id] : undefined;

  return <>
    <a className="lw-skip" href="#lw-page">跳到正文</a>
    <div className="lw-shell">
      <aside className="lw-rail" id="lw-rail" aria-label="导航">
        {activeContext && <>
          <div className="lw-ctx-head" style={{ ['--lw-ctx' as string]: activeContext.tone }}>
            <Glyph context={activeContext} />
            <div><b>{activeContext.label}</b><small>{activeContext.sub}</small></div>
          </div>
          <nav className="lw-nav" aria-label={activeContext.label}>
            {activeContext.modules
              .filter(module => !identity || registry.isModuleEnabled(identity, module.registryModule))
              .map(module =>
                <a key={module.id} className="lw-nav-item" href={lwHash(activeContext.id, module.id)}
                  aria-current={module.id === route?.mod ? 'page' : undefined}>
                  <span className="lw-ico" aria-hidden="true">{module.ico}</span>{module.label}
                </a>)}
          </nav>
          <div className="lw-rail-foot" data-rail-foot>
            <span className="lw-mono"><span className="lw-dot" />&nbsp; {role.label}</span>
            <button type="button" className="lw-link" data-theme-toggle onClick={toggleTheme}>
              色板 · {PALETTE_LABELS[palette]}
            </button>
            {siteUrl ? <a href={siteUrl} target="_blank" rel="noreferrer">打开 {activeContext.short} ↗</a> : null}
            {accountLink !== null ? <a href={accountLink}>Passport 账户入口 ↗</a> : null}
          </div>
        </>}
        {!activeContext && <div className="lw-rail-foot" data-rail-foot>
          {accountLink !== null ? <a href={accountLink}>Passport 账户入口 ↗</a> : null}
        </div>}
      </aside>
      <div className="lw-main">
        <header className="lw-topbar">
          <div className="lw-switcher" ref={switcherRef}>
            <button type="button" className="lw-switch-btn" id="sw-btn" ref={swBtnRef}
              aria-haspopup="menu" aria-expanded={switcherOpen}
              onClick={() => setSwitcherOpen(previous => !previous)}>
              {activeContext && <Glyph context={activeContext} small />}
              <span>{activeContext?.short ?? '…'}</span><span aria-hidden="true">▾</span>
            </button>
            {switcherOpen && activeContext && <SwitcherMenu
              contexts={activeLwContexts().filter(context => allowed.includes(context.id))}
              activeCtx={activeContext.id}
              onPick={pickContext}
              menuRef={swMenuRef} />}
          </div>
          <nav className="lw-crumbs" id="lw-crumbs" aria-label="位置">
            <span>{activeContext?.label ?? (loading ? '…' : sessionError?.statusCode === 403 ? '权限边界' : sessionError?.statusCode === 401 ? '通行证' : '…')}</span><i>/</i><b>{activeModule?.label ?? (loading ? '正在加载' : sessionError?.statusCode === 403 ? '访问受限' : sessionError?.statusCode === 401 ? '请先登录' : '未就绪')}</b>
          </nav>
          <span className="lw-spacer" />
          <label className="lw-search">
            <span aria-hidden="true">⌕</span>
            <input id="lw-search-input" ref={searchInput} type="search" placeholder="搜索" aria-label="全局搜索"
              role="combobox" aria-expanded={searchOpen} aria-controls="lw-results" autoComplete="off"
              value={searchQuery}
              onChange={event => setSearchQuery(event.target.value)}
              onKeyDown={event => {
                if (!searchOpen) return;
                if (event.key === 'ArrowDown') { event.preventDefault(); if (searchMatches.length) setSearchActive(previous => (previous + 1) % searchMatches.length); }
                else if (event.key === 'ArrowUp') { event.preventDefault(); if (searchMatches.length) setSearchActive(previous => (previous - 1 + searchMatches.length) % searchMatches.length); }
                else if (event.key === 'Enter' && searchActive >= 0) { event.preventDefault(); pickSearch(searchActive); }
                else if (event.key === 'Escape') { setSearchQuery(''); searchInput.current?.blur(); }
              }} />
            <kbd className="lw-kbd">Ctrl K</kbd>
            <div className="lw-results" id="lw-results" role="listbox" aria-label="搜索结果" hidden={!searchOpen}>
              {searchMatches.length === 0 ? <div className="lw-empty" style={{ padding: 12 }}>无匹配结果</div>
                : searchMatches.map((match, index) => <button key={`${match.hash}:${match.title}:${index}`} type="button"
                  className="lw-result" role="option" aria-selected={index === searchActive} data-sr={index}
                  onClick={() => pickSearch(index)}>{match.title}<small>{match.sub}</small></button>)}
            </div>
          </label>
          <span className="lw-status" data-connection-ready={ready ? 'true' : 'false'}><span className={`lw-dot${ready ? '' : ' lw-dot--warn'}`} />{ready ? '服务正常' : loading ? '正在检查' : sessionError?.statusCode === 403 ? '权限不足' : sessionError?.statusCode === 401 ? '未登录' : '服务未就绪'}</span>
          <AvatarButton initials={avatarInitials} roleLabel={role.label} palette={palette} ready={ready} toggleTheme={toggleTheme} onLogout={onLogout} />
        </header>
        <main className="lw-page" id="lw-page" tabIndex={-1}>
          <div className="lw-screen">{pageBody()}</div>
        </main>
      </div>
    </div>
  </>;
}

function AvatarButton({ initials, roleLabel, palette, ready, toggleTheme, onLogout }: {
  initials: string; roleLabel: string; palette: Palette; ready: boolean; toggleTheme: () => void; onLogout: () => void;
}) {
  const openDialog = useContext(LwDialogContext);
  return <button type="button" className="lw-avatar" id="lw-avatar-btn" aria-label="账户"
    onClick={() => openDialog({ title: roleLabel, confirmText: `切换至 ${PALETTE_LABELS[nextPalette(palette)]}`,
      body: <>
        <p className="lw-muted">当前色板：{PALETTE_LABELS[palette]} · 管理会话：{ready ? '已验证' : '未就绪'}</p>
        <div className="lw-row" style={{ marginTop: 12 }}>
          <button type="button" className="lw-btn lw-btn--danger" data-logout onClick={onLogout}>退出登录</button>
        </div>
      </>,
      onConfirm: () => { toggleTheme(); } })}>{initials}</button>;
}

export function AdminApp({ registry: injectedRegistry }: { registry?: DashboardRegistry } = {}) {
  const registry = injectedRegistry ?? productionRegistry;
  const state = useSyncExternalStore(session.subscribe, session.getSnapshot);
  const identity = state.status === 'ready' ? state.identity : null;
  const role = useMemo(() => roleForIdentity(identity, registry), [identity, registry]);
  const allowed = role.contexts;
  const dataProvider = useMemo(() => createDataProvider(client, session, registry), [registry]);
  const accessControlProvider = useMemo(() => createAccessControlProvider(session, registry), [registry]);

  const [palette, setPalette] = useState<Palette>(readStoredPalette);
  useEffect(() => {
    document.documentElement.dataset.palette = palette;
    document.documentElement.dataset.lwPalette = palette;
    document.documentElement.dataset.lwTheme = palette === 'ahead-flank' ? 'night' : 'day';
    try { window.localStorage.setItem(PALETTE_STORAGE_KEY, palette); } catch { /* 存储不可用时仅本次会话生效 */ }
  }, [palette]);
  function toggleTheme() {
    const next = nextPalette(palette);
    setPalette(next);
    say(`已切换至 ${PALETTE_LABELS[next]}`);
  }

  const [hash, setHash] = useState(() => window.location.hash);
  const acceptedHash = useRef(hash);
  const [leaveTarget, setLeaveTarget] = useState<string | null>(null);
  const leaveDialog = useRef<HTMLDialogElement>(null);
  const admittedModule = useRef<string | null>(null);

  const route = useMemo(
    () => resolveLwRoute(hash, allowed, identity ? id => registry.isModuleEnabled(identity, id) : undefined),
    [hash, allowed, identity, registry],
  );
  const canonical = route ? lwHash(route.ctx, route.mod) : '';
  useEffect(() => {
    if (canonical && window.location.hash !== canonical) {
      window.history.replaceState(null, '', window.location.pathname + window.location.search + canonical);
      acceptedHash.current = canonical;
      setHash(canonical);
    }
  }, [canonical]);

  const linkPort = useMemo(() => createDashboardLinkPort({
    registry,
    identity: () => { const snapshot = session.getSnapshot(); return snapshot.status === 'ready' ? snapshot.identity : null; },
    navigate: moduleId => {
      const next = lwModuleHash(moduleId);
      if (window.location.hash === next) { linkPort.dropPending(); return; }
      window.location.assign(next);
    },
  }), [registry]);

  const privateEpoch = useRef(session.getSnapshot().epoch);
  useEffect(() => session.subscribe(() => {
    const epoch = session.getSnapshot().epoch;
    if (epoch !== privateEpoch.current) {
      privateEpoch.current = epoch;
      registry.clearOnSessionRotation();
      linkPort.dropPending();
    }
  }), [registry, linkPort]);

  useEffect(() => {
    void session.check().catch(() => {});
    const navigate = () => {
      if (registry.hasPending() && window.location.hash !== acceptedHash.current) {
        setLeaveTarget(window.location.hash);
        window.history.replaceState(null, '', window.location.pathname + window.location.search + acceptedHash.current);
      } else {
        acceptedHash.current = window.location.hash;
        setHash(acceptedHash.current);
        const pendingTarget = linkPort.pendingTarget();
        if (pendingTarget !== null && resolveLwTargetModule(acceptedHash.current) !== pendingTarget) linkPort.dropPending();
      }
    };
    const onUnload = (event: BeforeUnloadEvent) => { if (registry.hasPending()) event.preventDefault(); };
    window.addEventListener('hashchange', navigate);
    window.addEventListener('beforeunload', onUnload);
    return () => {
      registry.clearAll();
      window.removeEventListener('hashchange', navigate);
      window.removeEventListener('beforeunload', onUnload);
    };
  }, [registry, linkPort]);

  useEffect(() => {
    const nextModule = route?.module.registryModule ?? null;
    const previous = admittedModule.current;
    if (workspaceBoundaryClears(previous, nextModule)) registry.clearAll();
    admittedModule.current = nextModule ?? previous;
  }, [route?.module.registryModule, registry]);

  useEffect(() => { if (leaveTarget !== null) leaveDialog.current?.showModal(); }, [leaveTarget]);

  const lazyViews = useMemo(() => new Map(registry.modules.map(definition => [definition.id, lazy(() => definition.loadComponent())])), [registry]);

  const [toast, setToast] = useState<string | null>(null);
  const toastTimer = useRef<number | undefined>(undefined);
  function say(text: string) {
    setToast(text);
    window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToast(null), 2000);
  }
  const [dialog, setDialog] = useState<LwDialogRequest | null>(null);
  const dialogRef = useRef<HTMLDialogElement>(null);
  const dialogReturnFocus = useRef<HTMLElement | null>(null);
  function openDialog(request: LwDialogRequest) {
    dialogReturnFocus.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    setDialog(request);
  }
  useEffect(() => { if (dialog) dialogRef.current?.showModal(); }, [dialog]);
  function closeDialog() {
    dialogRef.current?.close();
    setDialog(null);
    dialogReturnFocus.current?.focus();
    dialogReturnFocus.current = null;
  }

  const enabled = identity ? registry.enabledModules(identity) : [];
  const retry = () => { void session.check().catch(() => {}); };

  return <div className="lw-app">
    <DashboardRegistryContext.Provider value={registry}>
    <DashboardLinkContext.Provider value={linkPort}>
      <LwToastContext.Provider value={say}>
        <LwDialogContext.Provider value={openDialog}>
          {/* Refine 在挂载时执行 authProvider.check（真实 /me 探针，会 rotate epoch）。模板壳
              无条件挂载 Refine：若 key 始终跟随 epoch，访客态每次 check 都 rotate→remount→再
              check，形成无限重挂载循环（/me 风暴，会话永远停在 loading）。因此仅在 ready 态用
              epoch 作 key（会话轮换时重置私有查询树）；非 ready 态用稳定 key，check 探针由壳的
              session.check 与 authProvider.check 各收敛一次，访客面板正常渲染。 */}
          <Refine key={state.status === 'ready' ? state.epoch : 'guest'} authProvider={authProvider} dataProvider={dataProvider} accessControlProvider={accessControlProvider}
            resources={enabled.map(definition => ({ name: definition.id, meta: { label: definition.label } }))}
            options={{ mutationMode: 'pessimistic', disableTelemetry: true, reactQuery: { clientConfig: { defaultOptions: { queries: { retry: false, gcTime: 0, refetchOnWindowFocus: false }, mutations: { retry: false } } } } }}>
            <ShellChrome registry={registry} role={role} allowed={allowed} route={route}
              ready={state.status === 'ready'} loading={state.status === 'loading'}
              sessionError={state.status === 'ready' || state.status === 'loading' ? null : state.error}
              identity={identity} palette={palette} toggleTheme={toggleTheme} onLogout={() => { void signOutAndLeave(); }} lazyViews={lazyViews} retry={retry} />
          </Refine>
          <dialog className="lw-dialog" id="lw-dialog" ref={dialogRef}
            onCancel={event => { event.preventDefault(); closeDialog(); }}>
            {dialog && <form method="dialog" onSubmit={event => {
              event.preventDefault();
              const ok = dialog.onConfirm ? dialog.onConfirm() : true;
              if (ok !== false) closeDialog();
            }}>
              <h2 className="lw-h2">{dialog.title}</h2>
              <div style={{ marginTop: 10 }}>{dialog.body}</div>
              <div className="lw-row" style={{ marginTop: 16, justifyContent: 'flex-end' }}>
                <button type="button" className="lw-btn lw-btn--tonal" data-dlg-cancel onClick={closeDialog}>取消</button>
                <button type="submit" className="lw-btn">{dialog.confirmText ?? '确认'}</button>
              </div>
            </form>}
          </dialog>
          {leaveTarget !== null && <dialog className="lw-dialog" ref={leaveDialog} aria-labelledby="leave-review-title"
            onCancel={event => { event.preventDefault(); setLeaveTarget(null); linkPort.dropPending(); }}>
            <h2 className="lw-h2" id="leave-review-title">离开未完成的操作？</h2>
            <p className="lw-muted">当前命令仅保存在内存。离开将清除本地确认记录；已发送请求的服务端结果仍需核实。</p>
            <div className="lw-row" style={{ justifyContent: 'flex-end' }}>
              <button type="button" className="lw-btn lw-btn--tonal" autoFocus onClick={() => { setLeaveTarget(null); linkPort.dropPending(); }}>继续处理</button>
              <button type="button" className="lw-btn" onClick={() => {
                const target = leaveTarget; registry.clearAll(); setLeaveTarget(null); window.location.assign(target);
              }}>清除并离开</button>
            </div>
          </dialog>}
          <div className={`lw-toast${toast !== null ? ' is-show' : ''}`} id="lw-toast" role="status" aria-live="polite">{toast}</div>
        </LwDialogContext.Provider>
      </LwToastContext.Provider>
    </DashboardLinkContext.Provider>
    </DashboardRegistryContext.Provider>
  </div>;
}
