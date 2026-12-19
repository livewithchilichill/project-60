import { createContext, useContext } from 'react';
import type { ComponentType } from 'react';
import type { CrudFilter, CrudSort } from '@refinedev/core';
import { COMMUNITY_IDENTIFIER_PATTERN } from '@lwcc/contracts/v2';
import type { AdminCapability, AdminIdentity } from '@lwcc/contracts/v2';
import { ENDPOINT_METHODS } from '@lwcc/contracts/site-federation-v2';
import type { EndpointPattern, SettingsSchemaRef } from '@lwcc/contracts/site-federation-v2';
import { consoleHost } from './host.ts';
import type { ConsoleAdminClient, ConsoleAdminSession, ConsoleCapabilityModule, ConsoleCommandContext } from './host.ts';

// BA-4 §3「Dashboard 的单面板与站点边界」：编译期注册表是导航、读取路由、Refine
// resources、页面装配与禁用判断的单一来源。壳持有 Passport 会话、站点选择、路由、
// 导航、权限展示、待确认命令提示及清理生命周期；每模块持有自己的读、命令、视图及
// 取消边界。本文件只定义契约与共享装配机制，不引入任何具体领域实现。

export type DashboardModuleId = string;
export type DashboardModuleScope = 'platform' | 'site';

// 站点标识只来自可信装配：生产注册 Lw/CC（真实站点）与 Passport（身份伪分站），第二个
// 测试站只在测试工厂注入。不以站点查询参数、Header 或 performanceIds 直接赋权。
export const PRODUCTION_SITE_KEY = 'lwcc';
export const PASSPORT_SITE_KEY = 'passport';

// SITE-CENTRIC IA：站点目录以「站点」为第一概念。kind 区分真实站点（site）与身份伪分站
// （identity）；pinned 标记置顶（目录列表恒排首位）；removable=false 标记不可撤站。
// platformView 为历史平台视图标记，保留供旧装配兼容，导航分层不再依赖它。
export interface DashboardSiteDescriptor {
  readonly siteKey: string;
  readonly label: string;
  readonly platformView?: boolean;
  readonly kind?: 'identity' | 'site';
  readonly pinned?: boolean;
  readonly removable?: boolean;
  // 活动站点的通用资源目录。志愿者范围选择器读取它并得到不透明 { resourceId, label }。
  // 未声明时使用通用的 /api/admin/site-scopes 目录端点。
  readonly resourceCatalogEndpoint?: string;
}

export const PRODUCTION_SITE: DashboardSiteDescriptor = {
  siteKey: PRODUCTION_SITE_KEY,
  label: 'Live with ChiliChill',
  kind: 'site',
  platformView: true,
};

// Passport 伪分站：看似一个接入站点，实为身份系统本身。对持账号系统操作权限的用户
// （admin）置顶且不可移除，是站点切换器中的第一公民；不是真实接入站点，不可撤站。
export const PASSPORT_SITE: DashboardSiteDescriptor = {
  siteKey: PASSPORT_SITE_KEY,
  label: 'Passport',
  kind: 'identity',
  pinned: true,
  removable: false,
};

export interface DashboardSiteDirectory {
  readonly list: () => readonly DashboardSiteDescriptor[];
  readonly isAuthorized: (siteKey: string) => boolean;
  readonly revoke: (siteKey: string) => void;
}

export function createSiteDirectory(sites: readonly DashboardSiteDescriptor[]): DashboardSiteDirectory {
  const authorized = new Map(sites.map(site => [site.siteKey, site]));
  return {
    // 置顶站点（pinned）恒排首位，其余保持注册顺序（Array.sort 稳定）。
    list: () => [...authorized.values()].sort((left, right) => Number(right.pinned === true) - Number(left.pinned === true)),
    isAuthorized: siteKey => authorized.has(siteKey),
    // 不可移除站点（removable=false，如 Passport 伪分站）拒绝撤站：调用收敛为 no-op。
    revoke: siteKey => {
      const site = authorized.get(siteKey);
      if (site !== undefined && site.removable === false) return;
      authorized.delete(siteKey);
    },
  };
}

// ---------------------------------------------------------------------------
// 数据面：保持既有请求形状（连续性头、契约头、strict200）与迟到响应丢弃语义，
// 供壳的 dataProvider 与各模块 dataHandler 共用。
// ---------------------------------------------------------------------------

export interface DashboardDataPlane {
  readonly readContext: () => Promise<ConsoleCommandContext>;
  readonly authorize: (resource: string, target?: unknown) => Promise<ConsoleCommandContext>;
  readonly read: <T>(context: ConsoleCommandContext, path: string,
    parse: (value: unknown) => T, extraHeaders?: Readonly<Record<string, string>>, strict200?: boolean) => Promise<T>;
  // transport 读取包装：401/403 标记 privateEpoch 并 invalidate；成功后 assertCurrent。
  readonly consume: <T>(context: ConsoleCommandContext, operation: () => Promise<T>) => Promise<T>;
  readonly assertScope: (context: ConsoleCommandContext, resource: string, target: unknown, message: string) => void;
  readonly safeId: (id: unknown) => string;
  readonly invalid: (message: string) => never;
  readonly denied: (message?: string) => never;
  readonly unavailable: (message: string) => never;
}

export function createDashboardDataPlane(client: ConsoleAdminClient, session: ConsoleAdminSession,
  modules?: readonly ConsoleCapabilityModule[]): DashboardDataPlane {
  const { AdminApiError, canAccess, continuityHeaders } = consoleHost();
  function denied(message = '此操作未在管理台中开放。'): never {
    throw new AdminApiError(403, 'forbidden', message);
  }
  function invalid(message: string): never {
    throw new AdminApiError(400, 'validation_failed', message);
  }
  function unavailable(message: string): never {
    throw new AdminApiError(503, 'service_unavailable', message);
  }
  function safeId(id: unknown): string {
    if (typeof id !== 'string' || !COMMUNITY_IDENTIFIER_PATTERN.test(id)) invalid('资源 ID 格式错误。');
    return id;
  }
  async function authorize(resource: string, target?: unknown) {
    const context = await session.readContext();
    if (!canAccess(context.identity, resource, 'show', target, modules)) denied('当前账户缺少该工作区或资源的能力。');
    return context;
  }
  async function read<T>(context: ConsoleCommandContext, path: string,
    parse: (value: unknown) => T, extraHeaders: Readonly<Record<string, string>> = {},
    strict200 = false): Promise<T> {
    try {
      const response = strict200
        ? await client.requestWithStatus(path, {
          signal: context.signal,
          headers: { ...continuityHeaders(context), ...extraHeaders },
        })
        : {
          status: 200,
          body: await client.request(path, {
            signal: context.signal,
            headers: { ...continuityHeaders(context), ...extraHeaders },
          }),
        };
      context.assertCurrent();
      if (strict200 && response.status !== 200) {
        throw new AdminApiError(502, 'invalid_response', '帖子修订审核响应状态异常。');
      }
      return parse(response.body);
    } catch (error) {
      context.assertCurrent();
      if (error instanceof AdminApiError && (error.statusCode === 401 || error.statusCode === 403)) {
        error.privateEpoch = context.epoch;
        session.invalidate(error);
      }
      throw error;
    }
  }
  async function consume<T>(context: ConsoleCommandContext, operation: () => Promise<T>): Promise<T> {
    try {
      const value = await operation();
      context.assertCurrent();
      return value;
    } catch (error) {
      context.assertCurrent();
      if (error instanceof AdminApiError && (error.statusCode === 401 || error.statusCode === 403)) {
        error.privateEpoch = context.epoch;
        session.invalidate(error);
      }
      throw error;
    }
  }
  function assertScope(context: ConsoleCommandContext, resource: string, target: unknown, message: string): void {
    if (!canAccess(context.identity, resource, 'show', target, modules)) {
      throw new AdminApiError(502, 'invalid_response', message);
    }
  }
  return {
    readContext: () => session.readContext(),
    authorize, read, consume, assertScope, safeId, invalid, denied, unavailable,
  };
}

// ---------------------------------------------------------------------------
// 模块契约
// ---------------------------------------------------------------------------

export interface DashboardListRequest {
  readonly resource: string;
  readonly pagination?: { currentPage?: number; pageSize?: number; mode?: string };
  readonly filters: CrudFilter[];
  readonly sorters: CrudSort[];
  readonly meta: unknown;
}

export type DashboardListPayload = {
  readonly data: readonly unknown[];
  readonly total: number;
} & Record<string, unknown>;

export interface DashboardDetailRequest {
  readonly resource: string;
  // 原始 id：资源 ID 白名单校验（safeId）由各 dataHandler 按既有顺序执行。
  readonly id: string;
  readonly meta: unknown;
}

export type DashboardDetailPayload = {
  readonly data: unknown;
} & Record<string, unknown>;

export interface DashboardDataHandler {
  readonly getList?: (request: DashboardListRequest, plane: DashboardDataPlane) => Promise<DashboardListPayload>;
  readonly getOne?: (request: DashboardDetailRequest, plane: DashboardDataPlane) => Promise<DashboardDetailPayload>;
  // url 必须落在模块 definition.commands 声明的白名单内（注册表已校验唯一性）。
  readonly executeCommand?: (url: string, handle: string) => Promise<unknown>;
}

export interface DashboardModuleRuntime {
  // 模块视图消费的控制器；跨模块端口不传递该对象，仅本模块视图按具体类型收敛。
  readonly controller: unknown;
  readonly dataHandler: DashboardDataHandler;
  readonly hasPending: () => boolean;
  // 完整取消边界：切工作区、离开确认、卸载与切站时调用。
  readonly clear: () => void;
  // 会话 epoch 轮换边界：自管理会话轮换的模块（batch/control 恢复 seal）保持 no-op，
  // 其余模块只清除不自管理的控制器部分。
  readonly clearOnSessionRotation: () => void;
  // 身份复核失败时是否保留当前深链（沿用原 Shell 仅 control 恢复面保留位置的语义）。
  readonly preservesLocationOnRefresh?: () => boolean;
}

// 模块视图统一 props：懒加载组件只接收 identity 与模块 runtime；具体控制器类型由
// 模块自有视图收敛（runtime.controller 在契约层擦除为 unknown）。
export interface DashboardWorkspaceProps {
  readonly identity: AdminIdentity;
  readonly runtime: DashboardModuleRuntime;
}

export interface DashboardModuleContext<TClient = any, TSession = any> {
  readonly client: TClient;
  readonly session: TSession;
  readonly siteKey: string;
  readonly activeSiteDescriptor: () => DashboardSiteDescriptor | null;
}

export interface DashboardModuleDefinition {
  readonly id: DashboardModuleId;
  readonly scope: DashboardModuleScope;
  // 导航分组（如「站点内容」「平台治理」），注册顺序即渲染顺序。
  readonly group: string;
  readonly number: string;
  readonly label: string;
  readonly english: string;
  readonly description: string;
  // 所需读取能力，复用 authorization 语义；注册表校验其与 readCapabilities 一致。
  readonly capabilities: readonly AdminCapability[];
  // 显式禁用：导航、路由、Refine resources 与请求入口四处一致收敛。
  readonly disabled?: boolean;
  // 除 id 外可由本模块 dataHandler 处理的数据资源别名（如 admin-post-media）。
  readonly dataResources?: readonly string[];
  // 模块持有的 Refine custom 命令 URL（不透明 handle 分发）。
  readonly commands?: readonly string[];
  // SITE-FEDERATION §2.1：模块自声明读/写端点模式。注册表合并校验进客户端白名单，
  // 新增模块不再需要中央编辑 api.ts 白名单（加法；既有中央条目保持有效）。
  readonly endpoints?: readonly EndpointPattern[];
  // 模块自有读取端点的查询语法（如搜索词需要 UTF-8 百分号编码）。每个条目必须
  // 精确匹配本模块已声明的一个端点；不修改其他模块或共享白名单的查询约束。
  readonly endpointQueries?: readonly DashboardEndpointQuery[];
  // 控制台总览/站点目录中的外部/附属站点摘要卡片。站点模块提供该描述后，壳只做
  // 通用渲染与模块自有 settings 读取，不硬编码任何具体站点。
  readonly siteSummary?: DashboardSiteSummary;
  // SITE-FEDERATION §2.3：指向声明式设置 schema 的引用（数据驱动配置面，编译期适配器）。
  readonly settings?: SettingsSchemaRef;
  // 站点自主声明的审计动作（服务端动作枚举），由活动注册表合并后供审计筛选使用。
  readonly auditActions?: readonly string[];
  // 站点自主声明的帖子修订审核 schema 版本；未声明时工作区走 legacy 读取（不带 meta）。
  readonly postEditSchemaVersion?: string;
  readonly createRuntime: (context: DashboardModuleContext) => DashboardModuleRuntime;
  // 懒加载视图：React.lazy 直接消费该 loader。
  readonly loadComponent: () => Promise<{ default: ComponentType<DashboardWorkspaceProps> }>;
}

export interface DashboardEndpointQuery {
  readonly method: EndpointPattern['method'];
  readonly pattern: string;
  readonly query: RegExp;
}

export interface DashboardSiteSummary {
  readonly siteKey: string;
  readonly label: string;
  readonly detail: string;
  readonly kindLabel: string;
  readonly adminLabel: string;
  readonly moduleCount: number;
  readonly summarize: (result: unknown) => string | null;
}

export interface DashboardModuleMeta {
  readonly id: DashboardModuleId;
  readonly scope: DashboardModuleScope;
  readonly group: string;
  readonly number: string;
  readonly label: string;
  readonly english: string;
  readonly description: string;
  readonly capabilities: readonly AdminCapability[];
  readonly disabled: boolean;
  readonly dataResources: readonly string[];
  readonly commands: readonly string[];
  // SITE-FEDERATION §2.1：可序列化 manifest 的端点/设置声明（模块目录数据源）。
  readonly endpoints: readonly EndpointPattern[];
  readonly settings: SettingsSchemaRef | null;
  readonly auditActions: readonly string[];
  readonly postEditSchemaVersion: string | null;
}

// 工作区边界切换规则：仅在两个已进入工作区之间切换时执行完整取消边界；
// loading/error 恢复路径与同工作区复核不清理（沿用原 WorkspaceBoundary 语义）。
export function workspaceBoundaryClears(previous: string | null, next: string | null): boolean {
  return previous !== null && next !== null && previous !== next;
}

export function moduleMeta(definition: DashboardModuleDefinition): DashboardModuleMeta {
  return {
    id: definition.id,
    scope: definition.scope,
    group: definition.group,
    number: definition.number,
    label: definition.label,
    english: definition.english,
    description: definition.description,
    capabilities: definition.capabilities,
    disabled: definition.disabled === true,
    dataResources: definition.dataResources ?? [],
    commands: definition.commands ?? [],
    endpoints: definition.endpoints ?? [],
    settings: definition.settings ?? null,
    auditActions: [...(definition.auditActions ?? [])],
    postEditSchemaVersion: definition.postEditSchemaVersion ?? null,
  };
}

// SITE-FEDERATION §2.1：端点模式形状校验（与冻结契约 endpointPattern 同形）。
// 路径仅允许 /api/ 前缀下的字母数字/_/:/- 段，:param 段编译为有界标识符正则。
const ENDPOINT_PATH_PATTERN = /^\/api\/[A-Za-z0-9/_:-]{1,200}$/;
const ENDPOINT_PARAM_SEGMENT = /^:[A-Za-z][A-Za-z0-9_]*$/;
export function validEndpointDeclaration(value: unknown): value is EndpointPattern {
  if (value === null || typeof value !== 'object') return false;
  const entry = value as Record<string, unknown>;
  const keys = Object.keys(entry);
  return keys.length === 2 && Object.hasOwn(entry, 'method') && Object.hasOwn(entry, 'pattern')
    && typeof entry.method === 'string' && (ENDPOINT_METHODS as readonly string[]).includes(entry.method)
    && typeof entry.pattern === 'string' && ENDPOINT_PATH_PATTERN.test(entry.pattern) && !entry.pattern.includes('//')
    && entry.pattern.split('/').every(segment => segment === '' || /^[A-Za-z0-9_-]+$/.test(segment) || ENDPOINT_PARAM_SEGMENT.test(segment));
}

// 启用 = 未显式禁用 且 当前身份可 list 该资源（authorization 语义）。F-08: 模块
// 清单本身作为能力投影传入——扩展模块（不在冻结 RESOURCES 内）按声明能力判定，
// 不再被硬编码元组截断。
export function enabledModuleIds(modules: readonly DashboardModuleDefinition[], identity: unknown): readonly string[] {
  const { canAccess } = consoleHost();
  return modules.filter(definition => definition.disabled !== true && canAccess(identity, definition.id, 'list', undefined, modules))
    .map(definition => definition.id);
}

// ---------------------------------------------------------------------------
// 注册表（单一事实来源）
// ---------------------------------------------------------------------------

export interface DashboardRegistryOptions<TClient = ConsoleAdminClient, TSession = ConsoleAdminSession> {
  readonly client: TClient;
  readonly session: TSession;
  readonly siteKey: string;
  readonly sites?: readonly DashboardSiteDescriptor[];
  // 可共享的站点目录：多站点装配共用同一份注册（撤站一致收敛到所有装配）。
  readonly siteDirectory?: DashboardSiteDirectory;
  readonly activeSiteDescriptor?: () => DashboardSiteDescriptor | null;
  readonly modules: readonly DashboardModuleDefinition[];
}

// SITE-FEDERATION §2.4/§3：站点切换器。平台注册表常驻，站点切换重建活动站点注册表。
// 只有控制台复合装配（console-assembly）提供该端口；单一注册表注入时为 undefined。
export interface DashboardSiteSwitcher {
  readonly activeSiteKey: string;
  readonly sites: () => readonly DashboardSiteDescriptor[];
  // 切换活动站点；存在未决站点命令或目标未授权时拒绝（返回 false），保持命令保护边界。
  readonly switchSite: (siteKey: string) => boolean;
  readonly subscribeSite: (listener: () => void) => () => void;
}

export interface DashboardRegistry {
  readonly siteKey: string;
  readonly siteDirectory: DashboardSiteDirectory;
  readonly meta: readonly DashboardModuleMeta[];
  readonly modules: readonly DashboardModuleDefinition[];
  // 各模块声明的审计动作合并（按注册顺序去重）；平台/身份/活动站点模块都经此汇总。
  readonly auditActions: readonly string[];
  // SITE-FEDERATION §2.1：注册表合并后的模块声明端点（已排除显式禁用模块）。
  readonly endpointPatterns: () => readonly EndpointPattern[];
  readonly siteSwitcher?: DashboardSiteSwitcher;
  readonly runtime: (id: DashboardModuleId) => DashboardModuleRuntime | null;
  // 请求入口解析：未知资源或显式禁用模块一律返回 null（与白名单外资源同收敛）。
  readonly dataModule: (resource: string) => DashboardModuleDefinition | null;
  readonly commandTarget: (url: string) => DashboardModuleRuntime | null;
  readonly commandUrls: () => readonly string[];
  readonly isModuleEnabled: (identity: unknown, id: DashboardModuleId) => boolean;
  readonly enabledModules: (identity: unknown) => readonly DashboardModuleDefinition[];
  readonly hasPending: () => boolean;
  readonly preservesRecoveryLocation: () => boolean;
  readonly clearAll: () => void;
  readonly clearOnSessionRotation: () => void;
  // 撤站后该站直请求按未授权处理（前端侧，403 forbidden）。
  readonly assertSiteAuthorized: () => void;
}

function sameMembers(left: readonly string[], right: readonly string[]): boolean {
  return JSON.stringify([...left].sort()) === JSON.stringify([...right].sort());
}

function sharedControlController(runtime: DashboardModuleRuntime | undefined): object | null {
  const controller = (runtime as { control?: { controller?: object } } | undefined)?.control?.controller;
  return controller !== null && typeof controller === 'object' ? controller : null;
}

export function createDashboardRegistry<TClient extends ConsoleAdminClient, TSession extends ConsoleAdminSession>(
  options: DashboardRegistryOptions<TClient, TSession>,
): DashboardRegistry {
  const { AdminApiError, canAccess, readCapabilities } = consoleHost();
  const { client, session, siteKey, modules } = options;
  const siteDirectory = options.siteDirectory
    ?? createSiteDirectory(options.sites ?? [{ siteKey, label: siteKey, platformView: true }]);
  const activeSiteDescriptor = options.activeSiteDescriptor
    ?? (() => siteDirectory.list().find(site => site.siteKey === siteKey) ?? null);
  const seenIds = new Set<string>();
  const dataOwners = new Map<string, DashboardModuleDefinition>();
  const commandOwners = new Map<string, DashboardModuleDefinition>();
  const endpointOwners = new Map<string, DashboardModuleDefinition>();
  const endpointQueryPolicies = new Map<string, { readonly method: string; readonly pattern: string; readonly query: RegExp }>();
  for (const definition of modules) {
    if (typeof definition.id !== 'string' || definition.id === '') {
      throw new Error('Dashboard module id must be a non-empty string.');
    }
    if (seenIds.has(definition.id)) throw new Error(`Duplicate dashboard module id: ${definition.id}`);
    seenIds.add(definition.id);
    if (definition.scope !== 'platform' && definition.scope !== 'site') {
      throw new Error(`Dashboard module ${definition.id} must declare scope platform|site.`);
    }
    for (const field of ['group', 'number', 'label', 'english', 'description'] as const) {
      if (typeof definition[field] !== 'string' || definition[field] === '') {
        throw new Error(`Dashboard module ${definition.id} must declare a non-empty ${field}.`);
      }
    }
    // 声明完整性：至少声明一项读取能力；生产资源的能力投影必须与 authorization
    // 语义一致（契约层防止两处漂移）。测试模块（不在 RESOURCES 内）只做非空校验。
    if (definition.capabilities.length === 0) {
      throw new Error(`Dashboard module ${definition.id} must declare at least one capability.`);
    }
    const authorizationCapabilities = readCapabilities[definition.id];
    if (authorizationCapabilities !== undefined
      && !sameMembers(definition.capabilities as readonly string[], authorizationCapabilities as readonly string[])) {
      throw new Error(`Dashboard module ${definition.id} capabilities must match authorization readCapabilities.`);
    }
    // SITE-FEDERATION §2.3：设置引用形状校验（id 非空、revision 为正安全整数）。
    if (definition.settings !== undefined) {
      const ref = definition.settings;
      if (ref === null || typeof ref !== 'object' || typeof ref.id !== 'string' || ref.id === ''
        || !Number.isSafeInteger(ref.revision) || ref.revision < 1) {
        throw new Error(`Dashboard module ${definition.id} declares an invalid settings schema reference.`);
      }
    }
    if (definition.auditActions !== undefined) {
      if (!Array.isArray(definition.auditActions)
        || definition.auditActions.some(action => typeof action !== 'string' || action === '')) {
        throw new Error(`Dashboard module ${definition.id} declares invalid auditActions.`);
      }
    }
    if (definition.postEditSchemaVersion !== undefined
      && (typeof definition.postEditSchemaVersion !== 'string' || definition.postEditSchemaVersion === '')) {
      throw new Error(`Dashboard module ${definition.id} declares an invalid postEditSchemaVersion.`);
    }
  }
  // 数据资源（id + 别名）与命令 URL 全局唯一，保证请求入口与命令分发无歧义。
  for (const definition of modules) {
    for (const resource of [definition.id, ...(definition.dataResources ?? [])]) {
      if (dataOwners.has(resource)) {
        throw new Error(`Dashboard data resource is already owned by ${dataOwners.get(resource)!.id}: ${resource}`);
      }
      dataOwners.set(resource, definition);
    }
    // SITE-FEDERATION §2.1：端点声明形状校验＋跨模块所有权唯一（同 commandUrls 范式）。
    for (const endpoint of definition.endpoints ?? []) {
      if (!validEndpointDeclaration(endpoint)) {
        throw new Error(`Dashboard module ${definition.id} declares an invalid endpoint pattern.`);
      }
      const key = `${endpoint.method} ${endpoint.pattern}`;
      if (endpointOwners.has(key)) {
        throw new Error(`Dashboard endpoint is already owned by ${endpointOwners.get(key)!.id}: ${key}`);
      }
      endpointOwners.set(key, definition);
    }
    for (const policy of definition.endpointQueries ?? []) {
      const key = `${policy.method} ${policy.pattern}`;
      if (!(definition.endpoints ?? []).some(endpoint => endpoint.method === policy.method && endpoint.pattern === policy.pattern)) {
        throw new Error(`Dashboard module ${definition.id} declares a query policy without an owned endpoint: ${key}`);
      }
      if (!(policy.query instanceof RegExp)) {
        throw new Error(`Dashboard module ${definition.id} declares an invalid endpoint query policy: ${key}`);
      }
      if (endpointQueryPolicies.has(key)) {
        throw new Error(`Dashboard module ${definition.id} declares a duplicate endpoint query policy: ${key}`);
      }
      endpointQueryPolicies.set(key, { method: policy.method, pattern: policy.pattern, query: policy.query });
    }
  }
  // runtimes 先于命令所有权装配：同一 control controller 可以共同声明一条命令 URL
  // （公演政策与审核策略共用 site-policy-command）。其余重复仍然拒绝。
  const moduleContext: DashboardModuleContext<TClient, TSession> = Object.freeze({
    client, session, siteKey, activeSiteDescriptor,
  });
  const runtimes = new Map<DashboardModuleId, DashboardModuleRuntime>();
  for (const definition of modules) {
    runtimes.set(definition.id, definition.createRuntime(moduleContext));
  }
  for (const definition of modules) {
    for (const url of definition.commands ?? []) {
      if (typeof url !== 'string' || url === '') {
        throw new Error(`Dashboard module ${definition.id} declares an empty command url.`);
      }
      const previous = commandOwners.get(url);
      if (previous !== undefined) {
        const left = sharedControlController(runtimes.get(previous.id));
        const right = sharedControlController(runtimes.get(definition.id));
        if (left === null || left !== right) {
          throw new Error(`Dashboard command url is already owned by ${previous.id}: ${url}`);
        }
        if (previous.disabled === true && definition.disabled !== true) commandOwners.set(url, definition);
        continue;
      }
      commandOwners.set(url, definition);
    }
  }
  // 合并模块声明端点进客户端白名单（排除显式禁用模块，与 commandUrls 一致收敛）。
  // 既有中央白名单条目保持有效；本 seam 只做加法注册。
  const declaredEndpoints = [...endpointOwners.entries()]
    .filter(([, owner]) => owner.disabled !== true)
    .map(([key]) => {
      const [method, pattern] = key.split(' ');
      return { method: method as EndpointPattern['method'], pattern };
    });
  client.registerEndpointPatterns(declaredEndpoints);
  const declaredQueryPolicies = [...endpointQueryPolicies.entries()]
    .filter(([key]) => endpointOwners.get(key)?.disabled !== true)
    .map(([, policy]) => policy);
  client.registerEndpointQueryPolicies?.(declaredQueryPolicies);
  const meta = modules.map(moduleMeta);
  const auditActions = [...new Set(modules.flatMap(definition => definition.auditActions ?? []))];
  return {
    siteKey,
    siteDirectory,
    meta,
    modules,
    auditActions,
    runtime: id => runtimes.get(id) ?? null,
    dataModule: resource => {
      const owner = dataOwners.get(resource) ?? null;
      return owner !== null && owner.disabled !== true ? owner : null;
    },
    commandTarget: url => {
      const owner = commandOwners.get(url);
      return owner === undefined || owner.disabled === true ? null : runtimes.get(owner.id) ?? null;
    },
    // 显式禁用模块的命令 URL 不进入白名单：请求入口与其余三处一致收敛（403）。
    commandUrls: () => [...commandOwners.entries()]
      .filter(([, owner]) => owner.disabled !== true)
      .map(([url]) => url),
    endpointPatterns: () => declaredEndpoints,
    isModuleEnabled: (identity, id) => {
      const definition = modules.find(entry => entry.id === id);
      return definition !== undefined && definition.disabled !== true && canAccess(identity, definition.id, 'list', undefined, modules);
    },
    enabledModules: identity => modules.filter(definition => definition.disabled !== true && canAccess(identity, definition.id, 'list', undefined, modules)),
    hasPending: () => modules.some(definition => runtimes.get(definition.id)!.hasPending()),
    preservesRecoveryLocation: () => modules.some(definition => runtimes.get(definition.id)!.preservesLocationOnRefresh?.() === true),
    clearAll: () => {
      for (const definition of modules) runtimes.get(definition.id)!.clear();
    },
    clearOnSessionRotation: () => {
      for (const definition of modules) runtimes.get(definition.id)!.clearOnSessionRotation();
    },
    assertSiteAuthorized: () => {
      if (!siteDirectory.isAuthorized(siteKey)) {
        throw new AdminApiError(403, 'forbidden', '当前站点未在可信站点注册中。');
      }
    },
  };
}

// ---------------------------------------------------------------------------
// 跨模块类型化 links：只携带目标模块 id、资源类型、资源 id 与站点上下文，
// 不传 controller 或数据库对象。
// ---------------------------------------------------------------------------

export interface DashboardModuleLinkInput {
  readonly module: DashboardModuleId;
  readonly resourceType: string;
  readonly resourceId: string;
}

export interface DashboardModuleLink extends DashboardModuleLinkInput {
  readonly siteKey: string;
}

export interface DashboardLinkPort {
  // 校验目标模块启用且站点一致后导航；目标模块挂载时经 takePendingLink 消费。
  readonly open: (link: DashboardModuleLinkInput) => boolean;
  readonly takePendingLink: (moduleId: DashboardModuleId) => DashboardModuleLink | null;
  readonly pendingTarget: () => DashboardModuleId | null;
  readonly dropPending: () => void;
}

export function createDashboardLinkPort(options: {
  registry: Pick<DashboardRegistry, 'siteKey' | 'isModuleEnabled'>;
  identity: () => AdminIdentity | null;
  navigate: (moduleId: DashboardModuleId) => void;
}): DashboardLinkPort {
  let pending: DashboardModuleLink | null = null;
  return {
    open(link) {
      const current = options.identity();
      if (!current) return false;
      if (typeof link.module !== 'string' || link.module === '') return false;
      if (typeof link.resourceType !== 'string' || link.resourceType === '') return false;
      if (typeof link.resourceId !== 'string' || link.resourceId === '') return false;
      if (!options.registry.isModuleEnabled(current, link.module)) return false;
      pending = { ...link, siteKey: options.registry.siteKey };
      options.navigate(link.module);
      return true;
    },
    takePendingLink(moduleId) {
      if (pending === null || pending.module !== moduleId) return null;
      const link = pending;
      pending = null;
      return link;
    },
    pendingTarget: () => pending?.module ?? null,
    dropPending() { pending = null; },
  };
}

export const DashboardLinkContext = createContext<DashboardLinkPort | null>(null);

// 无 Provider 时返回 null：工作区组件在无壳环境（测试/独立渲染）安全降级。
export function useDashboardLinkPort(): DashboardLinkPort | null {
  return useContext(DashboardLinkContext);
}

// 注册表 React 上下文：壳在 AdminApp 顶层注入，工作区据此读取合并后的模块元数据
// （如审计动作、站点 schema 版本）。无 Provider 时返回 null，独立渲染/测试安全降级。
export const DashboardRegistryContext = createContext<DashboardRegistry | null>(null);

export function useDashboardRegistry(): DashboardRegistry | null {
  return useContext(DashboardRegistryContext);
}
