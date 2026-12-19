# Lw/CC Dashboard

`@lwcc/admin` 是 Live with ChiliChill 网群的独立管理控制台包，展示名为 Lw/CC Dashboard，生产构建基址为 `/admin/`，使用 hash 导航。控制台基于 React、Refine 5 Core、Vite 与共享 `@lwcc/*` 包构建，不依赖具体站点的业务源码或地图资产。

## 功能范围

- **控制台壳**：统一品牌与导航、日间/夜航主题、账户菜单、确认对话框与响应式布局。
- **Platform（`console`）**：平台概览、站点目录与接入概况、管理员与平台设置。
- **Passport（`passport`）**：用户、角色与封禁管理，OAuth 登录方式与邮箱策略，管理审计，以及 Passport 图库、B 站登录桥与 Cap 服务管理。
- **扩展边界**：站点业务模块通过 `@lwcc/console-sdk` 的声明式注册表与 `@lwcc/contracts` 在外部组合入口接入；本包默认注册表只装配 `console` 与 Passport，不内置具体站点业务路由。

## 开发与验证

需要 Node.js 24 或更高版本。在独立 `project-60` 仓库根目录安装依赖后运行：

```sh
npm ci
npm run check --workspace @lwcc/admin
npm run build --workspace @lwcc/admin
npm run test --workspace @lwcc/admin
```

- `npm run check --workspace @lwcc/admin`：执行 TypeScript 类型检查（`tsc -p tsconfig.json`）。
- `npm run build --workspace @lwcc/admin`：类型检查后以 Vite 构建 `dashboard/dist/`，静态资源基址为 `/admin/`。
- `npm run test --workspace @lwcc/admin`：通过内置测试宿主运行 `dashboard/test/` 下的单元测试。
- 本地开发可运行 `npm run dev --workspace @lwcc/admin` 启动 Vite 开发服务（默认端口 5174）。

账号、会话、Passkey、邮箱策略与 API 契约分别由 `@lwcc/contracts`、`@lwcc/identity-protocol` 和 `project-60/api` 提供；本包只消费这些公开接口。
