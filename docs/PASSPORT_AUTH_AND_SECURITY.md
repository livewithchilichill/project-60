# Passport 认证引擎、安全策略与前端规格

> 适用项目：`project-60`  
> 核心后端：`apps/api/src/identity-*.ts`、`passport-*.ts`、`email-delivery.ts`、`worker.ts`  
> 迁移基础：`0024`、`0026`、`0027`、`0028`、`0031`

---

## 一、Better Auth 单写入源与双向可替换性

1. **架构选型与双版本验证**：
   - 采用锁定版 `better-auth@1.7.15` + `@better-auth/kysely-adapter@1.7.15` + `@better-auth/passkey@1.7.15`（与 `1.7.27` 维护版本完成同库 `A → B → A` 往返矩阵验证，确保不依赖私有内部 API 或 fork 引擎）。
   - **唯一认证写入源**：Better Auth 独占管理 `user` / `session` / `account` / `verification` / `passkey` 认证生命周期写入；Worker（`apps/api`）保留脱敏用户投影、角色/封禁/epoch/审计与业务授权，**永久禁止双写**。Node IAM（`server/`）生产路径已退役，仅保留在本地作连续性对照测试。
2. **结构化适配器与摘要隔离**：
   - 通过官方 `@better-auth/kysely-adapter` 的 `customTransformInput` / `customTransformOutput` 在结构化查询层完成令牌摘要转换（`SHA-256(token)`），彻底替代正则 SQL 拦截；
   - 数据库 `session.token` 与响应 JSON 永远不包含原始明文会话令牌，明文仅存于进程内存与签名 Cookie 通道；
   - **续期载荷边界（已裁决）**：引擎 24h 原生续期（`/api/auth/get-session`）在签发窗外以存储摘要作为签名 Cookie 载荷重签（兼容读 `/api/auth/session` 不续期）。仅 D1 泄漏时 HMAC 签名仍提供等价保护；若 D1 与 `IDENTITY_ENGINE_SECRET` 同时泄漏，依赖幂等 Guard 的存储摘要可作为可重放 bearer，这是已知接受的威胁模型边界。

---

## 二、账号连续性、Session、CSRF 与四头协议

### 1. 账号与标识不变量
- 历史用户 UUID、scrypt 密码哈希字节与七平台 provider `subject` 原样保持，禁止任何身份重建或隐式合并。
- **双唯一约束（数据库索引级原子拒绝）**：`ba_account_provider_subject (providerId, accountId)` 与 `ba_account_user_provider (userId, providerId)`。禁止应用层预查询代替数据库唯一约束；同邮箱 OAuth 登录对未显式关联的已有账号一律拒绝（`account_not_linked`），绝不静默关联。
- **`username` 约束**：3–32 位（trim / lowercase / 字符集校验），作为主登录名入口。
- **存量无邮箱账号完全豁免**：历史上无邮箱的存量账号（含 `lwcc-admin`、`lwcc-media`）使用不可投递的 `.placeholder.invalid` 保留域合成邮箱（`emailVerified = 0`），**永久禁止用合成邮箱登录或找回密码**；登录与原有操作照常，面板提供自愿绑定真实邮箱入口。

### 2. Cookie、CSRF 与连续性头
- **Cookie 规范**：生产 HTTPS 严格解析 `__Secure-better-auth.session_token`（`HttpOnly; SameSite=Lax; Secure; Path=/; Domain=.livewith.cc`），7 天 TTL、24h `updateAge`、禁用 Cookie Cache；引擎 `baseURL` 钉死 `PASSPORT_ORIGIN`，防止多域漂移。
- **无状态会话绑定 CSRF 公式**：
  `csrfToken = base64url_unpadded(HMAC-SHA256(IDENTITY_ENGINE_SECRET, 'lwcc.csrf.v1:' + sessionTokenDigest))`（32 字节 / 43 字符，随会话轮换/撤销自动失效）。
- **四头连续性协议**：`X-Expected-UserId`、`X-Expected-Session-Id`（`sha256('session:' + digest)`）、`X-Expected-IAM-Revision`（`user.auth_revision`）与 `X-Expected-Authz-Revision`（`community_authz_epoch`）。
- **`loginMode` 语义**：`engine`（生产与引擎独裁模式）或 `legacy`（本地共存态）；缺失时仅直连 Node IAM 夹具回退 `'legacy'`。

---

## 三、Passport 前端面与头像消毒

- **路由面**：`GET /` & `/login`（已登录渲染账户面板，访客渲染登录页，未启用平台折叠于 `<details>`）、`GET /register`（独立两步注册页）、`GET /reset`（独立找回密码页）。
- **回跳白名单**：`?service=community|dashboard|passport` 映射至对应生产 Origin 根路径；`?next=` 仅允许 Tier-1 白名单 Origin 且路径严格为 `/`（防开放重定向）。
- **安全规范**：共享 Profile B CSP（`frame-ancestors 'none'`、`script-src 'self'`）、全量 **zero-inline**、外置 `login-<sha16>.js/.css`。退出按钮监听挂载在面板数据请求之前，并暴露 `data-panel-ready` 标记消除点击竞态。
- **头像唯一写入面**：HTTP 请求体携带 `image` 字段调用 `/api/auth/update-user` 会被拦截拒绝；用户头像只能经 `/api/account/avatar` 上传（早拒 + 流式限额 `<=2MB` + 魔数嗅探消毒），读取路由 `/api/account/avatar/:userId` 附带 `Cross-Origin-Resource-Policy: cross-origin` 以支持 `apex`/`we`/`dashboard` 跨子域展示。

---

## 四、Passkey 2FA（W1 已上线生产）

- **定位**：**仅作二次验证（2FA），永久禁止免密主登录**。官方 `/passkey/generate-authentication-options` 与 `verify-authentication` 均被钩子封禁（403 `passkey_passwordless_disabled`）。
- **双路径拦截**：覆盖 `/sign-in/username`、`sign-in/social` 与 `/callback/:id`。已启用 Passkey 的用户在首步校验通过后，引擎撤销临时会话、写入 TTL 600s 的 `verification` 待验行并签发加密 `passkey` 挑战 Cookie（不签发正式会话 Cookie，返回 `twoFactorRedirect: true` 或 302 至 Passport 挑战页）；后端经 `readPendingIdentifier` 恒时 HMAC 验签 Cookie 并校验 DB 行后才展示验证按钮。
- **防爆破上限**：单挑战最多 5 次尝试，累计失败 10 次锁定 900s；用户面板支持 Passkey 的注册、列表与撤销（需 fresh session）。
- **管理员恢复**：前后端已完整闭环——后端 `POST /api/admin/identity/system/passkey-reset` 与前端 Dashboard `users` 工作区（`apps/admin/src/UserPasskeyResetPanel.tsx` + `passkey-reset-transport.ts`）均骑行 `identity:system:update` 五段式 Step-Up 清除目标用户全部 Passkey 行并写入审计（不改角色/封禁/既有会话，已于 `a739fd2` 验收提交）。

---

## 五、邮箱验证与五档敏感操作策略（`0031` 已上线生产）

### 1. 发信端口（`apps/api/src/email-delivery.ts`）
- 绑定 Cloudflare Email Service `send_email`（环境变量名 `EMAIL`），固定发件人 `Live with ChiliChill <noreply@livewith.cc>`，作为全系统唯一发信出口；端口缺失或失败时返回具体 `503 email_delivery_not_ready` / `email_send_failed`，绝不伪造成功。
- `GET /api/passport/health` 的 `resetDelivery` 由端口就绪事实动态驱动（现网为 `'ready'`）。

### 2. 注册验证（验完才建号）
- `POST /api/auth/sign-up/email` 在通过既有治理校验后短路拦截：生成 `email-register-*` pending 行（TTL 600s，**密码明文不入库**）、签发签名 Cookie `email_register` 并发送 6 位验证码（限流：IP 12/15min、目标邮箱 3/15min，重发间隔 `>=60s`，5 次输错作废、10 次锁 900s）。
- 仅当 `POST /api/auth/email-register/verify` 验证通过并重传密码完成校验后，才创建 `emailVerified = 1` 的用户、凭据与会话。

### 3. 绑定、换绑与找回密码
- **绑定 / 换绑（`/api/account/email/change/start` & `verify`）**：首次绑定（合成邮箱用户）与更换邮箱走同一入口，**已绑真实邮箱不允许解绑退回合成邮箱**。
- **换绑语义**：强制验证**新邮箱**验证码；校验通过后在单事务 CAS 批内更新邮箱、清除该用户所有未消费的 `reset-password:*` 行（**使换绑前签发的密码重置链接立即失效**），并在响应路径外 via `waitUntil` 向**旧邮箱**发送通知信（告知已迁至脱敏新地址、旧地址不再接收验证码与重置信、非本人操作请联系站点管理员）。
- **找回密码（`/reset`）**：接入真实重置链接投递（返回泛化 200 防邮箱枚举），重置后自动撤销全部既有会话。

### 4. 五档敏感操作策略与 Account Step-Up
- **五档枚举**：`none | email | passkey | email_and_passkey | email_or_passkey`（缺因子时 **fail-closed** 拒绝 `403 step_up_factor_unavailable` 附 `email_not_bound` / `passkey_not_registered`，绝不静默降级）。
- **五个受管操作与默认种子**：
  1. `password.change`：默认 **`email_or_passkey`**（拦截 `/api/auth/change-password`）
  2. `email.change`：默认 **`none`**（保障存量无邮箱用户首次自愿绑定可用；若设为 `email` 档则验证旧邮箱验证码）
  3. `profile.displayName`：默认 **`none`**（拦截 `PATCH /api/account/profile`）
  4. `profile.avatar`：默认 **`none`**（拦截 `POST/DELETE /api/account/avatar`）
  5. `identity.unlink`：默认 **`email_or_passkey`**（保留既有密码 Step-Up 通道或接受新账户 Step-Up 证明）
- **证明机制**：通过 `/api/account/security/*` 获取因子状态与发码/WebAuthn 挑战 → 换取 TTL 300s 的 `X-LWCC-Account-StepUp` 证明（可携带多证明满足 `AND` 档）→ 验证后在 `identity_account_step_up_consumptions` 前置单用消费（注：账户 Step-Up 校验 Passkey 不递增登录 2FA 的 `passkey.counter`）。
- **Admin 配置面**：Dashboard「Passport → 登录方式」页面同步承载邮箱策略配置面板（五动作 × 五档，受 `identity:system:update` Step-Up + `expectedRevision` CAS 保护）。

---

## 六、限流纵深体系
- **D1 固定窗口账本（`identity_rate_limits`）**：`password-ip` (12/15min)、`password-name` (10/15min)、`signup-ip` (12/15min)、`step-up-user` / `step-up-session` (10/15min)、`email-send-ip` (12/15min)、`email-send-target` / `email-send-user` (3/15min)、`account-stepup-ip` / `email-change-verify-ip` (20/15min)；均信赖 Cloudflare `CF-Connecting-IP`，超限返回 429 + `Retry-After: 900`。
- **官方数据库限流（`0027` `rateLimit`）**：作为其余 `/api/auth/*` 通用路由的后备限流保护，与受管账本路径豁免隔离。
