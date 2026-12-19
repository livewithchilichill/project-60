# 控制面板（Dashboard）、网群联邦标准与附属站接入

> 适用项目：`project-60`  
> 核心前端：`project-60/dashboard/src/`（`AdminApp.tsx`、`dashboard-registry.ts`、`console-assembly.ts`、`lw/`、`modules/`）
>
> 核心后端：`project-60/api/src/`（`admin-sites.ts`、`admin-console.ts`、`admin-control.ts`、`authz.ts`）；外部站点管理代理由装配方通过通用插件端口显式挂载。

---

## 一、三层界面结构与模板体系

Dashboard（展示名 `Lw/CC Dashboard`，包 `@lwcc/admin`，路由 `/admin/`）已于 2026-11-25 掏空官方原型演示数据并直接套用 `lw-` 模板壳与五种标准页面形态（`overview` / `table` / `form` / `timeline` / `queue`），支持日间/夜航双主题切换：

| 上下文分组 | 上下文 ID | 承载模块（对应 `dashboard-registry.ts`） | 特征 |
| --- | --- | --- | --- |
| **平台（总）** | `console` | `console`（概览 / 站点目录 / 管理员 / 平台设置） | 常驻平台自管理 |
| **系统（Passport）** | `passport` | `users`（用户/角色/封禁）、`identity-system`（OAuth 与邮箱策略）、`audit`（管理审计） | **置顶、不可移除**的第一公民伪分站，跨真实站点生效 |
| **站点（分·主站）** | `lwcc` | `moderation`（帖子审核）、`comment-moderation`（评论审核）、`reports`（举报）、`appeals`（申诉）、`moderation-policies`（审核策略）、`performance-policies`（公演政策）、`media-ops`（媒体运维）、`motion-quota`（实况额度） | 按活动站点过滤与门控；由 `@lwcc/console-assembly` 注入 |
| **站点（分·附属）** | `ilwcc` | `ilwcc`（厚嘴唇星人名片：`overview` / `cards` / `domains` / `settings`） | 由 `@lwcc/console-assembly` 注入模块与导航上下文；管理代理位于 `others/edge-gateway/src/admin-cards.ts`（单 Worker 装配），保留 `CARDS_SERVICE -> livewith-cards` 线上行为 |

> 历史注记：此前 `media-ops`、`motion-quota`、`moderation-policies` 曾错挂在 `platform` 组，已在 P1 中按 `CONSOLE_STRUCTURE_ADDENDUM` 原则重分类归入 `site` 组。

---

## 二、模块化注册表与网群联邦五件标准接口

Dashboard 采用**编译期声明式注册 + 显式 Factory 注入**（`project-60/dashboard` 默认只有 `console` + Passport；真实站点模块在 `@lwcc/console-assembly` 显式装配，零改 Shell 与 DataProvider）：

1. **模块描述符（`DashboardModuleDefinition`）**：声明 `scope: 'platform' | 'site'`、导航分组、所需 `capabilities`、**自声明读写 `endpoints`**（由注册表统一校验并生成客户端请求白名单，消除中央硬编码）、`createRuntime`（隔离未决命令状态、轮换清理）及懒加载组件。
2. **站点清单（Site Manifest，数据而非代码）**：`{ siteKey, label, modules, settings, requiredCapabilities, status }`。Zero-Code 接入只允许组合已编译获准适配器与配置，绝不加载任意外部 JS 或任意回调 URL。
3. **设置 Schema DSL v1（`SettingsSchema`）**：支持 `string | number | boolean | enum | secret` 有界字段，通用 `SettingsForm` 自动驱动既有 `begin -> 五段 Step-Up -> custom -> transport.final` 与 `expectedRevision` CAS 管线（`secret` 字段永不回显）。
4. **站点线协议 v1（WeakMap 侧信道）**：服务端 `adminAuthorization` 结合 D1 `sites` / `site_membership`（迁移 `0030`）解析当前 principal 获授权站点集，经 WeakMap 侧信道随上下文传递（**不修改冻结快照 DTO，不接受 query/header 自我赋权**）；撤站或未绑定访问返回 `403`（区别于未登录 `401`）。
5. **权限委托模型（P2 目标，待实施）**：在保持全局 `user | volunteer | admin` 角色与全局能力集不变的前提下，增加 site-scoped grants 维度，允许持有该站 `grants:manage` 权限的站点管理员在「不超过自身持有且仅限本站」的委托上限内向普通 Passport 账号授权。

---

## 三、角色治理、Step-Up 与首 Admin Bootstrap

- **三角色锁定**：
  - `user`：普通社区成员；
  - `volunteer`：仅限获授权 `performanceIds` 范围内的 `content:review` 与 `content:flag`（及 `rejected` 申诉复核）；
  - `admin`：跨站点或全局治理，独占 `hide`、`restore`、用户封禁、政策调整、媒体运维、额度发放、身份系统配置与权限审计。
- **控制面闭环**：用户状态变更/封禁采用 D1 `community_user_controls` + `community_user_control_revisions` + `identity_control_receipts` 写入，通过 `ctx.waitUntil` 即时自 reconcile 及 `*/1 * * * *` Cron 补偿对账。
- **首 Admin Bootstrap（无 HTTP 提权路由）**：
  - 严禁暴露任何线上 HTTP 自我提权接口；
  - 新环境初始化由操作者先在 Passport 页注册真实账号，再通过受审计的管理员通道运行 `npm run bootstrap:admin`（`scripts/release/prod-bootstrap-admin.mjs <userId> <commandId> <reason>`），在单事务内抢占 `community_bootstrap_lock` 锁、升级 `role='admin'`、递增 `auth_revision`、删除旧会话强制重登、授予全量全局能力并写入 `identity_admin_audit`。生产环境首 Admin 凭据已采用本机 DPAPI 加密封存。

---

## 四、附属站 `iLwCC`（厚嘴唇星人名片）接入现状

第二个真实站点模块 **`ilwcc`**（`i.livewith.cc`，厚嘴唇星人名片管理）已于阶段 2A（`5ada62a`）完成规范化提交，并于 `f1a445c6` 通过生产 35/35 探针验证；Phase E-0 已从 `project-60` 迁出业务实现：
- **后端代理（`others/edge-gateway/src/admin-cards.ts`）**：单 Worker 组合网关装配 `/api/admin/ilwcc/{overview, cards, cards/:handle, domains, domains/:domain, domains/:domain/review, settings, audit}`，要求 `admin` 角色 + `adminAuthorization`（写操作需 `authenticateWrite`、`If-Match` ETag 与操作理由），通过 Cloudflare Service Binding `CARDS_SERVICE -> livewith-cards`（或 `CARDS_ORIGIN`）携带 `Bearer ${CARDS_ADMIN_TOKEN}` 与操作者追踪头（`X-Admin-Actor-Sub` / `Name` / `X-Admin-Reason`）转发请求，超时 8s。`project-60/api` 只保留通用 `adminProxyPlugins` 显式注入端口，独立 Worker 不内置 iLwCC 路由。
- **前端模块（`others/packages/console-assembly/src/ilwcc/`）**：经 `@lwcc/console-sdk` 与公共契约提供 `ilwccModule`（`number: '12'`、`scope: 'site'`）、传输与视图，并由 `console-assembly` 注入 `ilwccContext`；`project-60/dashboard` 默认注册表只含 `console` + Passport，`console` 站点目录通过模块 `siteSummary` 与 `endpoints`/`endpointQueries` 通用声明渲染。
- **后续在阶段 4（P2 站点委托模型）延续收拢项**：
  1. 梳理 `ilwccModule` 在 `site-scoped grants` 下的专属能力映射（当前兼容沿用既定能力约束，模块与上下文位于组合根）；
  2. 将 `0030` D1 `sites` 注册表与 `console/view.tsx` 站点目录统一为单一权威数据源。
