// Lw/CC Dashboard 模板配置（掏空演示数据后的声明区）。
// 结构忠实沿用 docs/brand/vi/dashboard/config.js 的三层上下文（console=平台 /
// passport=系统 / lwcc=站点）与五种页面形态（overview/table/form/timeline/queue）。
// 与模板的唯一差异：modules 不再携带演示 rows/items，而是映射到真实注册表模块 id
// （dashboard-registry.ts）；读面与命令面由各模块 runtime 的真实 transport/controller 承载。
// 本文件只声明导航/形态/分组，不持有任何业务数据，也不拼接 HTML。

import type { AdminIdentity } from '@lwcc/contracts/v2';
import type { DashboardRegistry } from '../dashboard-module.ts';

export type LwPageKind = 'overview' | 'table' | 'form' | 'timeline' | 'queue';
export type LwGroup = 'platform' | 'system' | 'site';
export type LwContextId = 'console' | 'passport' | 'lwcc' | (string & {});

export interface LwModuleDef {
  // 模板内的模块 id（hash 路由 #ctx/mod 的 mod 段）。
  readonly id: string;
  readonly label: string;
  readonly ico: string;
  readonly kind: LwPageKind;
  // 真实注册表模块 id（dataProvider / runtime / 命令分发据此收敛）。
  readonly registryModule: string;
  // console 上下文四个面共用同一注册表模块，用 page 区分子视图。
  readonly page?: string;
}

export interface LwContextDef {
  readonly id: LwContextId;
  readonly label: string;
  readonly short: string;
  readonly sub: string;
  readonly glyph: string;
  readonly tone: string;
  readonly group: LwGroup;
  readonly sys?: boolean;
  readonly tag?: string;
  // 可选站点入口 URL（由装配方随站点上下文提供；壳不再内置具体站点地址）。
  readonly url?: string;
  // 站点上下文使用品牌标记（内联 SVG，无外链）替代字形。
  readonly mark?: boolean;
  readonly modules: readonly LwModuleDef[];
}

export const LW_APP_TITLE = 'Lw/CC Dashboard';
export const LW_SITE_URLS: Readonly<Record<string, string>> = {
  lwcc: 'https://livewith.cc',
};

// 壳上下文（平台 / Passport）与站点上下文分开。站点上下文（含 ilwcc 等附属站）
// 由 console-assembly 通过 installSiteContexts 注入；壳默认只含 console/passport/lwcc。
const consoleContext: LwContextDef = {
    id: 'console', label: '总面板', short: '总面板', sub: 'Platform', glyph: '◎',
    tone: 'var(--lw-ctx-console)', group: 'platform',
    modules: [
      { id: 'overview', label: '概览', ico: '◎', kind: 'overview', registryModule: 'console', page: 'overview' },
      { id: 'sites', label: '站点', ico: '⌘', kind: 'table', registryModule: 'console', page: 'sites' },
      { id: 'admins', label: '管理员', ico: '☺', kind: 'table', registryModule: 'console', page: 'admins' },
      { id: 'settings', label: '平台设置', ico: '⚙', kind: 'form', registryModule: 'console', page: 'settings' },
    ],
};

const passportContext: LwContextDef = {
    id: 'passport', label: 'Lw/CC Passport', short: 'Passport', sub: 'Passport', glyph: '⚿',
    sys: true, tone: 'var(--lw-ctx-passport)', group: 'system', tag: '系统',
    modules: [
      { id: 'users', label: '用户管理', ico: '☺', kind: 'table', registryModule: 'users' },
      { id: 'providers', label: '登录与安全策略', ico: '⚿', kind: 'form', registryModule: 'identity-system' },
      { id: 'bili-auth', label: 'B站验证', ico: '▣', kind: 'form', registryModule: 'bili-auth' },
      { id: 'gallery', label: '登录页相册', ico: '▧', kind: 'form', registryModule: 'passport-gallery' },
      { id: 'captcha', label: '人机验证', ico: '◇', kind: 'table', registryModule: 'cap-service' },
      { id: 'audit', label: '操作日志', ico: '☰', kind: 'timeline', registryModule: 'audit' },
    ],
};

export const LWCC_CONTEXT: LwContextDef = {
    id: 'lwcc', label: 'Lw/CC 主站', short: 'Lw/CC', sub: 'lwcc', glyph: '♪', mark: true,
    tone: 'var(--lw-ctx-site)', group: 'site',
    modules: [
      { id: 'moderation', label: '内容审核', ico: '✎', kind: 'queue', registryModule: 'moderation' },
      { id: 'comments', label: '评论审核', ico: '✉', kind: 'queue', registryModule: 'comment-moderation' },
      { id: 'reports', label: '举报', ico: '⚑', kind: 'queue', registryModule: 'reports' },
      { id: 'appeals', label: '申诉', ico: '↺', kind: 'queue', registryModule: 'appeals' },
      { id: 'policy', label: '审核策略', ico: '⚖', kind: 'form', registryModule: 'moderation-policies' },
      { id: 'shows', label: '公演', ico: '♪', kind: 'table', registryModule: 'performance-policies' },
      { id: 'media', label: '媒体', ico: '▣', kind: 'table', registryModule: 'media-ops' },
      { id: 'quota', label: '实况额度', ico: '◐', kind: 'form', registryModule: 'motion-quota' },
    ],
};

export const LW_SHELL_CONTEXTS = Object.freeze({
  console: consoleContext,
  passport: passportContext,
});

export function assembleLwContexts(siteContexts: readonly LwContextDef[]): readonly LwContextDef[] {
  return [LW_SHELL_CONTEXTS.console, LW_SHELL_CONTEXTS.passport, ...siteContexts];
}

let installedSiteContexts: readonly LwContextDef[] | null = null;

export function installSiteContexts(siteContexts: readonly LwContextDef[]): void {
  installedSiteContexts = siteContexts;
}

export function activeLwContexts(): readonly LwContextDef[] {
  return installedSiteContexts ? assembleLwContexts(installedSiteContexts) : LW_CONTEXTS;
}

export function activeLwContextById(id: LwContextId): LwContextDef {
  const found = activeLwContexts().find(context => context.id === id);
  if (!found) throw new Error(`Unknown dashboard context: ${id}`);
  return found;
}

export const LW_CONTEXTS: readonly LwContextDef[] = assembleLwContexts([LWCC_CONTEXT]);

export const LW_CONTEXT_BY_ID: Readonly<Record<LwContextId, LwContextDef>> = Object.freeze(
  Object.fromEntries(LW_CONTEXTS.map(context => [context.id, context])),
) as Readonly<Record<LwContextId, LwContextDef>>;

// 角色由会话能力派生（模板 super/site 两档）：持平台/系统读取能力＝总管理员（可见三层）；
// 仅站点业务能力＝Lw/CC 管理员（仅站点层）。生产单一 admin 账户自然落在 super。
export interface LwRole {
  readonly id: 'super' | 'site';
  readonly label: string;
  readonly contexts: readonly LwContextId[];
}

export function roleForIdentity(identity: AdminIdentity | null, registry: DashboardRegistry): LwRole {
  if (identity === null) return { id: 'site', label: 'Lw/CC 管理员', contexts: [] };
  const enabled = (id: string) => registry.isModuleEnabled(identity, id);
  const contexts: LwContextId[] = [];
  for (const context of activeLwContexts()) {
    if (context.modules.some(module => module.registryModule !== '' && enabled(module.registryModule))) {
      contexts.push(context.id);
    }
  }
  const superRole = contexts.includes('console') || contexts.includes('passport');
  return {
    id: superRole ? 'super' : 'site',
    label: superRole ? '总管理员' : 'Lw/CC 管理员',
    contexts,
  };
}

export interface LwRoute {
  readonly ctx: LwContextId;
  readonly mod: string;
  readonly context: LwContextDef;
  readonly module: LwModuleDef;
}

// hash 路由 #ctx/mod → 上下文/模块。旧版深链 #<registryModule>（如 #identity-system /
// #moderation / #users）首段不是上下文 id 时，按 registryModule 在允许上下文内查找对应
// LW 模块并路由到其 {ctx, mod}（壳随后把 URL 规范化为 #ctx/mod）。非法或越权 hash 收敛
// 到首个允许上下文的首个模块。
export function resolveLwRoute(
  hash: string,
  allowed: readonly LwContextId[],
  isModuleAllowed: (registryModule: string) => boolean = () => true,
): LwRoute | null {
  if (allowed.length === 0) return null;
  const [rawCtx, rawMod] = hash.replace(/^#/, '').split('/');
  const contexts = activeLwContexts();
  if (!contexts.some(context => context.id === rawCtx)) {
    for (const ctx of allowed) {
      const context = contexts.find(entry => entry.id === ctx);
      if (!context) continue;
      const module = context.modules.find(entry => entry.registryModule === rawCtx && isModuleAllowed(entry.registryModule));
      if (module) return { ctx, mod: module.id, context, module };
    }
  }
  const ctx = (allowed as readonly string[]).includes(rawCtx) ? rawCtx as LwContextId : allowed[0];
  const context = contexts.find(entry => entry.id === ctx) ?? activeLwContextById(ctx);
  const module = context.modules.find(entry => entry.id === rawMod && isModuleAllowed(entry.registryModule))
    ?? context.modules.find(entry => isModuleAllowed(entry.registryModule))
    ?? context.modules[0];
  return { ctx, mod: module.id, context, module };
}

export function lwHash(ctx: LwContextId, mod: string): string {
  return `#${ctx}/${mod}`;
}

export function lwModuleHash(registryModule: string): string {
  for (const context of activeLwContexts()) {
    const module = context.modules.find(entry => entry.registryModule === registryModule);
    if (module) return lwHash(context.id, module.id);
  }
  return `#${registryModule}`;
}

export function resolveLwTargetModule(hash: string): string | null {
  const normalized = hash.replace(/^#/, '');
  if (!normalized) return null;
  const parts = normalized.split('/');
  if (parts.length === 2) {
    const context = activeLwContexts().find(entry => entry.id === parts[0]);
    const module = context?.modules.find(entry => entry.id === parts[1]);
    return module?.registryModule ?? null;
  }
  if (parts.length === 1) {
    for (const context of activeLwContexts()) {
      const module = context.modules.find(entry => entry.registryModule === parts[0]);
      if (module) return module.registryModule;
    }
  }
  return null;
}

// 切换器分组标签（平台/系统/站点）。
export const LW_GROUP_LABELS: Readonly<Record<LwGroup, string>> = {
  platform: '平台', system: '系统', site: '站点',
};
