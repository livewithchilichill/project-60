# Live with ChiliChill — project-60

`project-60` 是 Live with ChiliChill（Lw/CC）的私有身份与公共底座仓库：Passport 身份系统、控制台框架与 `console` / Passport 模块、Cap 人机验证、B 站验证桥，以及随本仓发布的共享 `@lwcc/*` 包。

本仓不包含第一站的帖文、评论、审核、媒体或地图源码；`dashboard.livewith.cc` 的统一装配仍由私有集成仓库负责。软件许可证为私有库占位，尚待发布审查决定。

## 目录

| 目录 | 职责 |
| --- | --- |
| `api/` | 身份引擎、Passport、Step-Up 签发、站点注册、用户与封禁控制、平台/身份审计、`HENGSHAN_SERVICE` 管理代理 |
| `dashboard/` | 不依赖第一站源码的控制台壳与 Platform / Passport 模块 |
| `console-sdk/` | `@lwcc/console-sdk` 控制台注册表、表单、队列与传输基座 |
| `protocol/` | `@lwcc/identity-protocol` 版本化协议、签名断言与验签器 |
| `packages/` | 归本仓发布的 `@lwcc/contracts`、`@lwcc/browser-ports`、`@lwcc/edge-core`、`@lwcc/ui` |
| `cap-service/` | 独立 Cap 人机验证 Worker |
| `bili-auth/` | 可选自托管 B 站验证桥 |
| `shared/` | `inline-markdown.ts` 等无依赖共享源码 |
| `docs/` | 身份、Passport、控制台与桥接说明 |
| `scripts/` | 仓库边界、schema 耦合、迁移基线预检、包打包脚本 |

本地仅使用全零占位 `database_id`；生产/预发资源 ID 与密钥由仓库之外的部署覆盖注入。导出副本的 `cap-service` 生产 `database_id` 已归零，`api/wrangler.jsonc` 不含第三方 `CARDS_SERVICE` 绑定。

## 开发与验证

需要 Node.js 24 或更高版本。

```sh
npm ci
npm run check
npm run build
npm run test
```

- `npm run check`：仓库边界、schema 耦合、迁移基线预检与各 workspace 静态检查（`tsc -p tsconfig.json`，`packages/ui` 另含 typescale 校验），不运行测试或构建。
- `npm run build`：各 workspace 构建（Dashboard、`api` Worker 与 `cap-service`）；`cap-service` 以 `wrangler deploy --dry-run` 验证打包，该命令在构建阶段仅执行一次，产物写入 `cap-service/dist/`。
- `npm run test`：各 workspace 测试脚本，每个测试恰好执行一次；包含 `cap-service` 的真实 workerd + D1 集成测试与 `api/test/worker.workerd.smoke.mjs` 的真实 workerd + D1 冒烟测试。`cap-service` 在 `dist/index.js` 不存在时会自动先构建；`api` 冒烟测试依赖先执行 `npm run build`。

## 打包共享包

```sh
npm run pack:packages
```

默认在仓库同级的 `.packed-lwcc/` 生成六个 `lwcc-*-0.1.0.tgz`：`contracts`、`browser-ports`、`identity-protocol`、`edge-core`、`ui`、`console-sdk`。`hengshan-park` 可通过私有 GitHub Packages 或该离线 `.tgz` 包目录消费它们；干跑导出树使用相对路径 `../.packed-lwcc/*.tgz`，不含本机绝对路径。

## 安全

漏洞报告方式见 [SECURITY.md](SECURITY.md)。提交前请确认没有真实 `database_id`、Cloudflare account id、密钥或本机绝对路径。
