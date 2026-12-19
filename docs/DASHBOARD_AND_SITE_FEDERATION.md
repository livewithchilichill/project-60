# 控制面板（Dashboard）、网群联邦标准与附属站接入

> 适用项目：`project-60`  
> 核心前端：`dashboard/src/`（`AdminApp.tsx`、`dashboard-registry.ts`、`console-assembly.ts`、`lw/`、`modules/`）
>
> 核心后端：`api/src/`（`admin-sites.ts`、`admin-console.ts`、`admin-control.ts`、`authz.ts`）；外部站点管理代理由装配方通过通用插件端口显式挂载。

---

## 一、三层界面结构与模板体系

Dashboard（展示名 `Lw/CC Dashboard`，包 `@lwcc/admin`，路由 `/admin/`）采用 `lw-` 模板壳与五种标准页面形态（`overview` / `table` / `form` / `timeline` / `queue`），支持日间/夜航双主题切换：

| 上下文分组 | 上下文 ID | 承载模块（对应 `dashboard-registry.ts`） | 特征 |
| --- | --- | --- | --- |
| **平台（总）** | `console` | `console`（概览 / 站点目录 / 管理员 / 平台设置） | 常驻平台自管理 |
| **系统（Passport）** | `passport` | `users`（用户/角色/封禁）、`identity-system`（OAuth 与邮箱策略）、`audit`（管理审计） | **置顶、不可移除**的第一公民伪分站，跨真实站点生效 |
| **站点（分·主站）** | `lwcc` | `moderation`（帖子审核）、`comment-moderation`（评论审核）、`reports`（举报）、`appeals`（申诉）、`moderation-policies`（审核策略）、`performance-policies`（公演政策）、`media-ops`（媒体运维）、`motion-quota`（实况额度） | 按活动站点过滤与门控；由外部组合入口通过 `@lwcc/console-sdk` 注入 |
| **站点（分·附属）** | `ilwcc` | `ilwcc`（厚嘴唇星人名片：`overview` / `cards` / `domains` / `settings`） | 由外部站点模块通过 `@lwcc/console-sdk` 注册模块与导航上下文，管理请求经外部代理转发；`project-60` 独立部署不内置该站点业务 |

---

## 二、模块化注册表与网群联邦五件标准接口

Dashboard 采用**编译期声明式注册 + 显式 Factory 注入**（`dashboard` 默认只有 `console` + Passport；真实站点模块由外部组合入口通过 `@lwcc/console-sdk` 显式装配，零改 Shell 与 DataProvider）：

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
  - 新环境初始化由操作者先在 Passport 页注册真实账号，再通过部署侧受审计的管理员通道执行首 Admin 引导：在单事务内抢占 `community_bootstrap_lock` 锁、升级 `role='admin'`、递增 `auth_revision`、删除旧会话强制重登、授予全量全局能力并写入 `identity_admin_audit`。

---

## 四、附属站点模块的接入边界

附属站点业务不进入 `project-60` 独立仓库；外部站点模块按以下边界接入：

- **前端模块**：通过 `@lwcc/console-sdk` 的声明式注册表注册 `scope: 'site'` 模块，自行声明导航摘要、所需能力、读写 `endpoints` / `endpointQueries`、设置 Schema 与运行上下文。`dashboard` 默认注册表只含 `console` + Passport，`console` 站点目录仅根据模块的通用声明渲染。
- **后端代理**：`api` 只提供通用 `adminProxyPlugins` 显式注入端口，不在独立 Worker 内置具体站点路由。需要额外管理接口的站点由外部组合根或独立网关承接，并遵循 `admin` 角色、`adminAuthorization`、写操作二次验证、`If-Match` 与操作理由审计等原则。
- **演进边界**：站点清单、设置 Schema、站点作用域权限委托与 D1 `sites` 注册表保持通用协议；新增站点无需修改控制台 Shell、DataProvider 或 `dashboard` 默认注册表。
