# Live with ChiliChill — project-60

`project-60` 是 Live with ChiliChill 的网群身份与公共底座仓库：Passport 身份系统、控制台框架与 `console` / Passport 模块、Cap 人机验证、B 站验证桥，以及随本仓发布的共享 `@lwcc/*` 包。

本仓不包含第一站的帖文、评论、审核、媒体或地图源码；`dashboard.livewith.cc` 的统一装配由外部组合入口负责。本仓原创软件代码采用 Apache License 2.0。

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

## 打包与发布共享包

推送 `packages-v*` tag 会由 [`.github/workflows/release-packages.yml`](.github/workflows/release-packages.yml) 自动打包、审计并发布六个 `lwcc-*.tgz` 到公开 GitHub Release（`contracts`、`browser-ports`、`identity-protocol`、`edge-core`、`ui`、`console-sdk`），供 `hengshan-park` 等仓库免鉴权直接消费。

如需本地离线联调未发布改动，可在仓库根目录执行：

```sh
npm run pack:packages
```

默认在仓库同级的 `.packed-lwcc/` 生成同样六个 `lwcc-*-0.1.0.tgz`。

## 安全

漏洞报告方式见 [SECURITY.md](SECURITY.md)。提交前请确认没有真实 `database_id`、Cloudflare account id、密钥或本机绝对路径。

## 许可与归属

Copyright © 2026 zukunftsholz<br>
Copyright © 2026 Contributors to PNIC / Live with ChiliChill Network

- 本仓原创软件代码采用 [Apache-2.0](LICENSE) 开源；下游透传归属见 [NOTICE](NOTICE)，第三方资产与依赖许可见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
- 本项目由 zukunftsholz 代表厚嘴唇星网络信息中心（PNIC）与 Live with ChiliChill 网群维护，简称 PNIC & Lw/CC，门户 <https://nic.livewith.cc>。这是一个非商业乐迷社区项目，与独立音乐组合 ChiliChill 无官方关联；相关品牌名称与演出资料仅作非商业合理使用，商业复用或无关部署须移除相关标识，详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
