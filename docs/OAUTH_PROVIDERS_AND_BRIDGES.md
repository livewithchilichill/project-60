# 七大 OAuth 平台接入规范与 `bili-auth` 桥

> 适用项目：`project-60`  
> 核心配置表：`identity_provider_config`（`0024` + `0029`）  
> 相关代码：`apps/api/src/passport-plugins.ts`、`provider-assembly.ts`、`identity-runtime.ts`、`server/bili-auth/`

---

## 一、七平台分类、现状与实测结论

生产环境当前全部 7 个平台处于 **`enabled = 0`（诚实 `provider_disabled`）**，待凭据就绪后启用。按接入可行性与协议形态分为四类：

| 平台（冻结顺序） | 适配器类型 | 协议与 PKCE | Subject 锚点 | 当前定位与实测结论 |
| --- | --- | --- | --- | --- |
| **1. Google** | 内置 `official` | OAuth2 + PKCE (`S256`)，`openid profile` | Google `sub` | **个人主体可建（W2 首期候选）**。<100 用户测试豁免；生产需验证同意屏幕与域名。 |
| **2. Microsoft** | 内置 `official` | Entra ID `/common` + PKCE (`S256`)，`openid profile` | Microsoft `sub` | **个人主体可建（W2 首期候选）**。单应用支持登记多条环境回调 URL。 |
| **3. GitHub** | 内置 `official` | OAuth App（**不支持 PKCE**，`pkce: false`），`read:user` | GitHub numeric ID | **个人主体可建（W2 首期候选）**。免审核；单 OAuth App 仅支持单一回调域（多环境须建多 App）；CSRF 完全依赖 `state`（已于 `a739fd2` 将 `PROVIDER_DEFINITIONS.github.pkce` 校准为 `false`）。 |
| **4. 哔哩哔哩** | `generic`（`0029` 修正） | 自托管 `icyux/bili-auth` OAuth 桥，**无 PKCE / 无 scope** | 用户数字 `uid` (`mid`) | **后置路线（用户知情接受非官方风控风险）**。因官方 openhome 暂未开放个人开发者，选定自托管私信鉴权桥（见 §三）。 |
| **5. QQ** | `generic` | QQ 互联 OAuth2 | `openid` | **本轮暂无法落地**。网站与回调域须具备同主体 ICP 备案；取得资质后另卡启用。 |
| **6. 微信** | 内置 `official` | 开放平台网站应用扫码（`qrconnect`） | `unionid \|\| openid` | **本轮暂无法落地**。须企业主体与 300 元认证；注意历史 `openid` 迁移须映射 alias 防冲突。 |
| **7. 小红书** | `custom`（待设备流卡） | `openaccount.xiaohongshu.com` Device Grant (RFC 8628) / App-to-App | per-app `open_id` | **悬置·需独立设备流适配卡**。管理中心已移除 `redirect_uri`，Web 端必须走服务端轮询的设备授权流，不能套用浏览器重定向插件。 |

### 品牌图标规范
七平台图标本地打包于 `public/icons/auth/`（来源记录于 `sources.json`）：Google / Microsoft 采用官方原生规范 SVG（不得改色或裁切）；其余 5 家采用 Simple Icons `16.34.0` 原品牌色 SVG（CC0-1.0 图形许可，商标权归各平台所有）。深色模式下仅用浅色圆形底托承载，不对图标本身施加滤镜。

---

## 二、Redirect URI 与自助运行时启用

### 1. 区分两个概念
- **OAuth `redirect_uri`**（第三方 IdP 回投 Passport）：固定派生为 **`${PASSPORT_ORIGIN}/api/auth/callback/<provider>`**（如 `https://passport.livewith.cc/api/auth/callback/google`）。登录与绑定共用同一回调路径。
- **认证后 `callbackURL`**（Passport 回跳业务站）：由 `?service=` / `?next=` 决定的 Tier-1 白名单站点根路径，与 IdP 后台登记的回调地址无关。
- **一致性约束**：当前 `identity_provider_config.callback_url` 仅作受管注册记录（强制 `https://`）而不覆写引擎派生值，因此后台填写值必须与各家 IdP 控制台登记的 `${PASSPORT_ORIGIN}/api/auth/callback/<provider>` 完全一致。

### 2. 运行时自助配置闭环（无需重新部署）
账号连接能力已完成插件化工程闭环：
1. 管理者向 Google / Microsoft / GitHub 申请 `client_id` 与 `client_secret`，并在对方后台填好 Dashboard 上只读展示的回调 URI；
2. 进入 `dashboard.livewith.cc` → **「Passport → 登录方式」**，填入 `clientId`、`callbackUrl`、`scopes`，通过独立 **Secret 受管通道**写入 `clientSecret`（走 `identity:system:update` Step-Up + CAS，控制面永不回显密钥），勾选启用；
3. `cachedIdentityRuntime` 缓存键包含 provider 配置指纹与 `updated_at_ms`，**下一请求立即重建引擎生效**，无需改动代码或重新部署 Worker。

---

## 三、自托管 `icyux/bili-auth` 桥设计与安全边界

1. **供应链钉死与禁令**：
   - **严禁使用第三方公开实例**（如 `bili-auth.icyu.me`），防止授权流被观测或用户/bot 会话泄漏；
   - 部署产物位于 `server/bili-auth/`（Docker Compose + README），源码精确钉住上游 commit **`c0fe76b094be3d3a5b64b1200eaf72dc774549be`**（`v0.7.3`，Apache-2.0，不拉取浮动 `:latest` 镜像）。
2. **必需本地补丁**：
   - `server/bili-auth/patches/0001-forward-oauth-state.patch`：修复上游 `authorize.js` 丢弃 `state` 查询参数的问题，确保 Better Auth `auth-state:` 单次消费 CSRF 校验通过。每次升级上游必须重验该补丁。
3. **非标准适配与隔离**：
   - Token 端点走 query 参数返回 `{ token, user: { uid, name, avatar } }`，通过 `provider-assembly.ts` 中的 `getToken` / `getUserInfo` 钩子适配；
   - 无邮箱返回时生成专属命名空间占位地址 `<uid>@lwcc-bilibili-oauth.placeholder.invalid`（不与迁移命名空间碰撞，且禁止用于密码登录/找回）；
   - B 站登录用户会话与 DM challenge 态留在 `bili-auth` 内部，不进本站 D1。
4. **健康探针、熔断与运维**：
   - 通过 `ctx.waitUntil` 异步刷新 `{BILI_AUTH_ORIGIN}/api/status`（TTL 30s，不阻塞请求热路径）；一旦返回 `degraded`、超时或不可达，仅自动熔断降级 `bilibili` 为诚实 `provider_disabled`，其余平台不受影响；
   - **自托管部署与配置要点**（详见 [project-60/bili-auth/README.md](../bili-auth/README.md)）：
     - 容器端口 80 仅绑定 loopback（`BILI_AUTH_BIND=127.0.0.1:8080`），由外部反向代理终结 HTTPS（`BILI_AUTH_ORIGIN=https://<实例 host>`）；
     - 挂载只读 `credential.toml`（完整 bot Cookie 串与 `localStorage['ac_time_value']`，提取后**必须清空浏览器侧 B 站 Cookie** 防刷新失效）与 `config.toml`（持久化 SQLite `/app/db/bili-auth.db3`，必须固定 64B base64 `[oauth_service] hmac_key`，首次以镜像内 `/app/schema_sqlite3.sql` 建表）；
     - 在实例 `/oauth/application/new` 注册时，`prefix` 必须设为精确回调 URI `https://passport.livewith.cc/api/auth/callback/bilibili`；
     - **Bot Cookie 轮换流程**：重新登录浏览器验证私信可用 → 提取新 Cookie 与 `ac_time_value` 更新 `credential.toml` → 清空浏览器 Cookie → `docker compose restart bili-auth`（保留 `hmac_key`）→ 等待 `/api/status` 恢复 `up` 且探针 TTL 刷新闭合熔断；
   - **前置条件与风险**：部署需用户单独确认自托管 HTTPS 主机、可收发私信的 bot 账号及单 bot 私信频控容量上限（实测容量须在部署演练时登记）。
