import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
const html = read('../index.html');
const app = read('../src/AdminApp.tsx');
const readme = read('../README.md');
const brand = 'Lw/CC Dashboard';

test('Dashboard HTML title and description use the official name and retain indexing policy', () => {
  assert.equal(html.match(/<title>([^<]+)<\/title>/)?.[1], brand);
  const description = html.match(/<meta name="description" content="([^"]+)"\s*\/>/)?.[1];
  assert.ok(description?.includes(brand));
  assert.ok(description.includes('Live with ChiliChill'));
  assert.match(html, /<meta name="robots" content="noindex,nofollow"\s*\/>/);
});

test('Dashboard shell adopts the Lw/CC template chrome and exposes accessible branding', () => {
  // 模板壳（docs/brand/vi/dashboard）：lw-app 根 + lw-rail 导航 + lw-topbar 顶栏。
  assert.match(app, /<div className="lw-app">/);
  assert.match(app, /<aside className="lw-rail" id="lw-rail" aria-label="导航">/);
  assert.match(app, /<header className="lw-topbar">/);
  assert.match(app, /<main className="lw-page" id="lw-page" tabIndex=\{-1\}>/);
  // 品牌名经 document.title 暴露（模板 app.js 同形），不改写工作区函数名。
  assert.match(app, /document\.title = activeContext && activeModule/);
  assert.match(app, /LW_APP_TITLE/);
  assert.doesNotMatch(app, />OPERATIONS DESK<|>LWCC \/ COMMUNITY V2</);
  // 演示视角切换条已整块移除（不渲染 .lw-demo 元素）。
  assert.equal(app.includes('className="lw-demo"'), false);
});

test('Dashboard naming preserves the main-site return name, product and technical identifiers', () => {
  assert.match(app, /<a href=\{mainSite\}>返回公演地图 ↗<\/a>/);
  assert.equal(JSON.parse(read('../package.json')).name, '@lwcc/admin');
  assert.match(read('../vite.config.ts'), /base: '\/admin\/'/);
  assert.match(app, /export function AdminApp\(/);
});

test('Dashboard README documents the standalone package, scope and commands without legacy handoffs', () => {
  assert.equal(readme.split(/\r?\n/)[0], '# ' + brand);
  assert.ok(readme.includes('`@lwcc/admin`'));
  assert.ok(readme.includes('`/admin/`'));
  assert.ok(readme.includes('npm run check --workspace @lwcc/admin'));
  assert.ok(readme.includes('npm run build --workspace @lwcc/admin'));
  assert.ok(readme.includes('npm run test --workspace @lwcc/admin'));
  assert.doesNotMatch(readme, /A2.*A3.*A4|a739fd2|apps\/admin|console-assembly|ilwcc/);
});
