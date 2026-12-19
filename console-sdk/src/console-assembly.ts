import type { ConsoleAdminClient, ConsoleAdminSession } from './host.ts';
import { PASSPORT_SITE_KEY, createDashboardRegistry, createSiteDirectory } from './dashboard-module.ts';
import type {
  DashboardModuleDefinition,
  DashboardRegistry,
  DashboardSiteDescriptor,
  DashboardSiteDirectory,
} from './dashboard-module.ts';

// SITE-CENTRIC IA：云厂商风格控制台装配，以「站点」为第一概念。三层注册表：
//   · platformRegistry＝控制台自管理（console），常驻平台区，独立于站点列表；
//   · passportRegistry＝Passport 伪分站（身份模块集 users/identity-system/audit），跨站点
//     常驻、置顶且不可撤站（第一公民）；
//   · siteRegistry＝活动站点层：活动站点为 passport 时即 passportRegistry，否则为该真实
//     站点的业务注册表（切站重建并执行完整取消边界）。
// 合并视图＝平台＋Passport＋活动真实站点业务模块。Passport 身份读取跨站点常驻（Lw/CC 概览
// 的最近审计等仍可读），业务模块仅在对应真实站点活动时进入合并视图。复合注册表对外仍呈现
// DashboardRegistry 形状，壳与 provider 的既有派生/生命周期不变；站点切换器经 siteSwitcher
// 端口暴露，在 passport 与真实站点之间切换。
//
// 站点门（assertSiteAuthorized）仅施加于真实站点业务模块（scope=site）；平台与 Passport
// 读取不随真实站点撤销收敛。撤站时该站直请求收敛 403；Passport 不可撤站。

export interface ConsoleRegistryOptions<TClient = ConsoleAdminClient, TSession = ConsoleAdminSession> {
  readonly client: TClient;
  readonly session: TSession;
  readonly platformModules: readonly DashboardModuleDefinition[];
  readonly siteModules: readonly DashboardModuleDefinition[];
  // Passport 伪分站身份模块集（缺省为空＝无身份伪分站的纯平台/站点装配）。
  readonly passportModules?: readonly DashboardModuleDefinition[];
  readonly initialSiteKey: string;
  readonly sites?: readonly DashboardSiteDescriptor[];
  readonly siteDirectory?: DashboardSiteDirectory;
}

export interface ConsoleRegistry extends DashboardRegistry {
  readonly platformRegistry: DashboardRegistry;
  readonly passportRegistry: DashboardRegistry;
  readonly siteRegistry: DashboardRegistry;
}

export function createConsoleRegistry<TClient extends ConsoleAdminClient, TSession extends ConsoleAdminSession>(
  options: ConsoleRegistryOptions<TClient, TSession>,
): ConsoleRegistry {
  const { client, session, platformModules, siteModules, initialSiteKey } = options;
  const passportModules = options.passportModules ?? [];
  const siteDirectory = options.siteDirectory
    ?? createSiteDirectory(options.sites ?? [{ siteKey: initialSiteKey, label: initialSiteKey, platformView: true }]);
  let activeSiteKey = initialSiteKey;
  const descriptorFor = (key: string): DashboardSiteDescriptor | null =>
    siteDirectory.list().find(site => site.siteKey === key) ?? null;
  const platformRegistry = createDashboardRegistry({
    client, session, siteKey: initialSiteKey, siteDirectory, modules: platformModules,
    activeSiteDescriptor: () => descriptorFor(initialSiteKey),
  });
  // Passport 伪分站注册表常驻（siteKey=passport）；身份模块跨站点生效，不随切站重建。
  // 用户范围选择器读的是活动真实站点，而不是 Passport 伪分站本身。
  const passportRegistry = createDashboardRegistry({
    client, session, siteKey: PASSPORT_SITE_KEY, siteDirectory, modules: passportModules,
    activeSiteDescriptor: () => activeSiteKey === PASSPORT_SITE_KEY ? null : descriptorFor(activeSiteKey),
  });
  const siteCache = new Map<string, DashboardRegistry>();
  const listeners = new Set<() => void>();
  function buildSite(siteKey: string): DashboardRegistry {
    const registry = createDashboardRegistry({
      client, session, siteKey, siteDirectory, modules: siteModules,
      activeSiteDescriptor: () => descriptorFor(siteKey),
    });
    siteCache.set(siteKey, registry);
    return registry;
  }
  if (initialSiteKey !== PASSPORT_SITE_KEY) buildSite(initialSiteKey);
  // 活动真实站点业务注册表；活动站点为 passport 时为 null（业务模块不进入合并视图）。
  const business = (): DashboardRegistry | null => activeSiteKey === PASSPORT_SITE_KEY ? null : siteCache.get(activeSiteKey)!;
  // 活动站点层注册表：passport 时为身份伪分站，否则为真实站点业务注册表。
  const activeLayer = (): DashboardRegistry => activeSiteKey === PASSPORT_SITE_KEY ? passportRegistry : business()!;
  function notify() { for (const listener of listeners) listener(); }
  function switchSite(siteKey: string): boolean {
    if (typeof siteKey !== 'string' || siteKey === '') return false;
    if (siteKey === activeSiteKey) return true;
    if (!siteDirectory.isAuthorized(siteKey)) return false;
    // 未决站点命令保护：离开真实站点前必须完成或清除。平台与 Passport 常驻，不阻塞切站、
    // 也不被切站清除（与平台命令常驻语义一致）。
    const outgoing = business();
    if (outgoing !== null) {
      if (outgoing.hasPending()) return false;
      outgoing.clearAll();
    }
    activeSiteKey = siteKey;
    if (siteKey !== PASSPORT_SITE_KEY) buildSite(siteKey);
    notify();
    return true;
  }
  return {
    get siteKey() { return activeSiteKey; },
    siteDirectory,
    get modules() { return [...platformRegistry.modules, ...passportRegistry.modules, ...(business()?.modules ?? [])]; },
    get meta() { return [...platformRegistry.meta, ...passportRegistry.meta, ...(business()?.meta ?? [])]; },
    get auditActions() {
      return [...new Set([
        ...platformRegistry.auditActions,
        ...passportRegistry.auditActions,
        ...(business()?.auditActions ?? []),
      ])];
    },
    runtime: id => platformRegistry.runtime(id) ?? passportRegistry.runtime(id) ?? business()?.runtime(id) ?? null,
    dataModule: resource => platformRegistry.dataModule(resource) ?? passportRegistry.dataModule(resource) ?? business()?.dataModule(resource) ?? null,
    commandTarget: url => platformRegistry.commandTarget(url)
      ?? passportRegistry.commandTarget(url)
      ?? business()?.commandTarget(url)
      ?? null,
    commandUrls: () => [...platformRegistry.commandUrls(), ...passportRegistry.commandUrls(), ...(business()?.commandUrls() ?? [])],
    endpointPatterns: () => [...platformRegistry.endpointPatterns(), ...passportRegistry.endpointPatterns(), ...(business()?.endpointPatterns() ?? [])],
    isModuleEnabled: (identity, id) => platformRegistry.isModuleEnabled(identity, id) || passportRegistry.isModuleEnabled(identity, id) || (business()?.isModuleEnabled(identity, id) ?? false),
    enabledModules: identity => [...platformRegistry.enabledModules(identity), ...passportRegistry.enabledModules(identity), ...(business()?.enabledModules(identity) ?? [])],
    hasPending: () => platformRegistry.hasPending() || passportRegistry.hasPending() || (business()?.hasPending() ?? false),
    preservesRecoveryLocation: () => platformRegistry.preservesRecoveryLocation() || passportRegistry.preservesRecoveryLocation() || (business()?.preservesRecoveryLocation() ?? false),
    clearAll: () => { platformRegistry.clearAll(); passportRegistry.clearAll(); business()?.clearAll(); },
    clearOnSessionRotation: () => { platformRegistry.clearOnSessionRotation(); passportRegistry.clearOnSessionRotation(); business()?.clearOnSessionRotation(); },
    assertSiteAuthorized: () => { business()?.assertSiteAuthorized(); },
    siteSwitcher: {
      get activeSiteKey() { return activeSiteKey; },
      sites: () => siteDirectory.list(),
      switchSite,
      subscribeSite: listener => { listeners.add(listener); return () => { listeners.delete(listener); }; },
    },
    platformRegistry,
    passportRegistry,
    get siteRegistry() { return activeLayer(); },
  };
}
