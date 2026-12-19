# `project-60` 项目总览（60 工程：Passport 与控制面板）

> 定位：Lw/CC 网群中央身份枢纽（Passport，`passport.livewith.cc`）与多站点运维控制台（Lw/CC Dashboard，`dashboard.livewith.cc`）。  
> 典故来源：上海地铁早期验证工程“60 工程”（原衡山公园站从未正式启用），寓意从早期单站实验拆分独立出来的跨站点通用基建平台。

---

## 一、核心定位：网群 CentralAuth + 云厂商风格控制台

1. **中央身份唯一真相（Wikimedia CentralAuth 模式）**：
   - 网群内所有站点共用同一全局账号主键 `users.id`（UUID），禁止任何接入站点自建平行密码库、复制账号表或引入「仅本站」身份字段；
   - `hengshan-park`（Lw/CC 主站与社区）是网群第一站，附属站 `iLwCC`（`i.livewith.cc`）为第二站演示接入，未来可继续承接其他站点（及远期 `707o.cc` 数据迁移后的人格映射）。
2. **「总 - 系统 - 分」控制台结构**：
   - **总（Platform，`console`）**：控制面板自身治理——平台概览、站点目录与接入、管理员权限与平台设置；
   - **系统（System，`passport`）**：置顶且不可移除的第一公民伪分站——全局用户/角色/封禁、OAuth 登录方式与邮箱策略配置、管理员操作审计；
   - **分（Site，`lwcc` / `ilwcc` / …）**：按活动站点上下文切换的业务工作区（内容审核、评论审核、举报、申诉、媒体运营、动态额度、审核策略、公演政策；或由组合根注入的 `ilwcc` 名片/域名/设置）。`project-60` 壳自身只保留 `console` 与 Passport。

---

## 二、当前能力全貌与 P1–P4 演进路线

依据 [DASHBOARD_AND_SITE_FEDERATION](DASHBOARD_AND_SITE_FEDERATION.md) 与当前基线：

| 阶段 | 范围与内容 | 当前状态 |
| --- | --- | --- |
| **核心上线（S6-ID + Passkey + 邮箱验证）** | Better Auth 1.7.15 单写源、`passport.livewith.cc` M3E 界面、账户面板与头像消毒、Passkey 2FA（W1）、Cloudflare `send_email` 注册强制验证/换绑/找回密码/五档安全策略（`0031`）、Admin `passkeyReset` 五段式恢复 UI | **核心已上线生产，Stage 2 收口完成**（`S6-ID-JOINT` 9/9 通过、`a739fd2` 已补齐 `passkeyReset` UI 并校准 `github.pkce = false`） |
| **P1：控制台多站点就绪** | 云厂商风格三层壳、外部 VI 模板直接套用、D1 站点注册表（`0030`）、WeakMap 站点权威侧信道、功能化 scope、声明式端点 seam | **已上线生产并完成 `iLwCC`（`i.livewith.cc`）提交（`5ada62a`）与 35/35 生产探针验证（`f1a445c6`）** |
| **P2：Zero-Code 接入与完整委托** | 声明式站点清单提交注册 + 完整 `site-scoped grants`（基于站点内 `grants:manage` 权限派生与委托上限控制，放宽四道全局专属门） | **未启动**（规划在阶段 4 解耦前后按需启动） |
| **P3：外部 RP / OIDC Provider 出口** | 正式对外签发 OIDC / OAuth2 Token 供独立部署的外部站点（含拆仓后的 `hengshan-park` 或第三方 RP）登录接入 | **未启动**（当前仅保留约束与不阻碍演进的边界） |
| **P4：物理拆仓** | 将 `project-60`（Passport + Dashboard）与 `hengshan-park`（地图 + 社区）拆分为独立仓库与独立部署单元 | **规划于阶段 4 正式解耦执行** |

---

## 三、与 `hengshan-park` 的长期契约界面

在阶段 4 物理拆仓及未来多站点扩展中，`project-60` 与 `hengshan-park` 之间仅通过以下稳定界面协同：
1. **认证与会话连续性**：通过共享顶域 `.livewith.cc` 安全 Cookie 与统一连续性协议（`userId`、`sessionPublicId`、`iamRevision`、`authzRevision`）传递已认证身份与撤销 epoch。
2. **账户生命周期专属权**：登录、注册、找回密码、改密、绑定/换绑邮箱、Passkey 管理、头像上传与昵称修改一律只在 `passport.livewith.cc` 发生，主站社区不承载账户设置表单。
3. **跨站点权限边界**：`siteKey` 仅来自服务端可信站点注册表与 principal 解析结果（`adminAuthorization`），严禁通过 URL query 参数或客户端请求头自我赋权。
4. **平台内务守则**：不允许在 `project-60` 内部建设任意代码执行、通用动态脚本插件引擎或任意 URL 转发代理；一切站点/模块接入只能选择编译期获准的适配器与受限 Settings Schema DSL。
