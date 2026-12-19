// 模板壳 wiring pins（comment-moderation-wiring 范式）：切换器/分层导航/面包屑/账户菜单
// 必须存在于真实 AdminApp 入口，忠实采用 docs/brand/vi/dashboard 模板，默认绑定不得静默漂移。
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const appSource = readFileSync(new URL('../src/AdminApp.tsx', import.meta.url), 'utf8');
const lwConfigSource = readFileSync(new URL('../src/lw/config.ts', import.meta.url), 'utf8');

test('AdminApp shell exposes the template switcher, layered nav, breadcrumb and account menu without Potemkin stubs', () => {
  assert.match(appSource, /className="lw-switch-btn" id="sw-btn" ref=\{swBtnRef\}/);
  assert.match(appSource, /aria-haspopup="menu"/);
  assert.match(appSource, /aria-expanded=\{switcherOpen\}/);
  assert.match(appSource, /className="lw-menu" id="sw-menu" role="menu"/);
  assert.match(appSource, /role="menuitem"/);
  // 「接入站点」在服务端接入开放前保持诚实禁用态（规划中），不渲染假导航或假确认弹窗。
  assert.equal(appSource.includes('data-go="console/sites"'), false);
  assert.match(appSource, /disabled aria-disabled="true"[\s\S]*?接入站点<\/b><span className="lw-tag">规划中<\/span>/);
  assert.equal(appSource.includes('<select data-site-switcher'), false);
  // 侧边栏与切换器不渲染虚构「—」静默徽标或恒 0 todo 占位。
  assert.equal(appSource.includes('lw-badge--quiet'), false);
  assert.equal(appSource.includes('contextTodo'), false);
  // 切换器按平台/系统/站点分组（模板 LW_GROUP_LABELS）。
  assert.match(appSource, /LW_GROUP_LABELS\[group as keyof typeof LW_GROUP_LABELS\]/);
  assert.match(lwConfigSource, /platform: '平台', system: '系统', site: '站点'/);
  // 导轨导航 + 面包屑 + 账户菜单。
  assert.match(appSource, /<nav className="lw-nav" aria-label=\{activeContext\.label\}>/);
  assert.match(appSource, /<nav className="lw-crumbs" id="lw-crumbs" aria-label="位置">/);
  assert.match(appSource, /className="lw-avatar" id="lw-avatar-btn" aria-label="账户"/);
  // 三层上下文由会话能力 + 注册表派生（功能化，非装饰）。
  assert.match(appSource, /roleForIdentity\(identity, registry\)/);
});

test('AdminApp topbar follows web best practices: one connection indicator, button theme toggle, no redundant scope pill', () => {
  // 单一连接指示器（模板 lw-status，携 data-connection-ready 供登录往返验收），三色板切换是 button 动作。
  assert.match(appSource, /<span className="lw-status" data-connection-ready=\{ready \? 'true' : 'false'\}>/);
  assert.match(appSource, /服务正常/);
  assert.match(appSource, /<button type="button" className="lw-link" data-theme-toggle onClick=\{toggleTheme\}>/);
  // 主题桥接：bad-aqua|bon-voyage|ahead-flank ↔ data-lw-palette + 兼容 data-lw-theme。
  assert.match(appSource, /document\.documentElement\.dataset\.lwPalette = palette;/);
  assert.match(appSource, /document\.documentElement\.dataset\.lwTheme = palette === 'ahead-flank' \? 'night' : 'day';/);
  assert.equal(appSource.includes("type Palette = 'a' | 'c'"), false);
  assert.equal(appSource.includes('data-scope-pill'), false);
});

test('AdminApp shell renders Passport as a pinned first-class system context derived from the registry', () => {
  // 模板三层：Passport 为系统层（sys），带「系统」标签，置顶不可移除（站点目录 pinned）。
  assert.match(lwConfigSource, /id: 'passport'[\s\S]*?sys: true[\s\S]*?group: 'system', tag: '系统'/);
  assert.match(appSource, /context\.tag \? <span className="lw-tag">\{context\.tag\}<\/span>/);
  // 上下文可见性由装配后的上下文清单和注册表启用判断派生。
  assert.match(lwConfigSource, /assembleLwContexts\(\[LWCC_CONTEXT\]\)/);
  assert.match(lwConfigSource, /for \(const context of activeLwContexts\(\)\)/);
  assert.match(lwConfigSource, /context\.modules\.some\(module => module\.registryModule !== '' && enabled\(module\.registryModule\)\)/);
  // Passport 伪分站置顶且不可撤站（冻结站点目录，现位于 console-sdk）。
  const moduleSource = readFileSync(new URL('../../console-sdk/src/dashboard-module.ts', import.meta.url), 'utf8');
  assert.match(moduleSource, /pinned: true,\s*removable: false,/);
  // 演示视角切换条已整块移除（不渲染 .lw-demo 元素）。
  assert.equal(appSource.includes('className="lw-demo"'), false);
});

test('AdminApp resolves cross-module deep links against canonical #ctx/mod hashes without dropping pending links', () => {
  assert.match(appSource, /lwModuleHash\(moduleId\)/);
  assert.match(appSource, /resolveLwTargetModule\(acceptedHash\.current\) !== pendingTarget/);
});

test('AdminApp guest state mounts Refine with a stable key and the frozen guest DOM contract', () => {
  assert.match(appSource, /<Refine key=\{state\.status === 'ready' \? state\.epoch : 'guest'\}/);
  // S6 joint M7 冻结访客 DOM：data-dashboard-guest 面板携带「状态码 / 错误码」data-status，
  // 动作行同时是 .actions（登录锚点选择器）与 .lw-row（DOM 变异保护区）。
  assert.match(appSource, /data-dashboard-guest data-status=\{`\$\{error\.statusCode\} \/ \$\{error\.code\}`\}/);
  assert.match(appSource, /className="lw-row actions"/);
  assert.match(lwConfigSource, /entry\.registryModule === rawCtx/);
});
