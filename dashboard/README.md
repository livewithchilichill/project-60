# Lw/CC Dashboard

独立 Refine 5 Core + Vite 管理台，构建 base `/admin/`，hash 导航。沿用纸色、深绿、chili token、Manrope / DM Mono 字体和 A1 路由授权边界。

后台正式展示名为 Lw/CC Dashboard，技术包名保持 `@lwcc/admin`；主站继续使用 Live with ChiliChill。现行后台模块架构、网群联邦注册与步进验证规范见 [控制面板与网群联邦](../docs/DASHBOARD_AND_SITE_FEDERATION.md)；阶段 3 清理前的早期微卡交接记录（A2 / A3 / A4）归档于 Git 提交 `a739fd2`。

## A3 用户、政策与审计

A3 已按独立授权接入用户列表/详情、封禁与解封、角色与完整 grants、单场及全局审核政策、权威审计。列表使用 E6 严格查询和 DTO，保留两源 `readAt`、真实 total 与审计 `snapshotAt`；审计行 ID 为 `operationId`。只有 Admin 且拥有对应全局能力才可读取用户/审计/全局政策；scoped Admin 可按明确授权公演 ID 读取单场政策。政策只影响后续新提交。

`private-command-transport.ts` 复用 A2 私有验证生命周期，动作由固定策略表限定。`control-transport.ts` 用新读取的真实角色与 CAS 检查命令，`control-controller.ts` 复用原状态引擎。Refine 写入口仅接受 `control-command` 的 opaque handle，通用 CRUD 继续拒绝。

epoch 更新立即销毁旧 context、proof/reference、CSRF 和表单查询。只有实际 final 派发后才登记 actor 绑定的内存恢复依据，保存原 key/body/CAS 与首次回执；当前同 actor、角色/能力/scope 复核后，使用新 Expected 做只读操作查询。跨 epoch 不重放写入。旧 Expected 的 `identity_changed` 经可信 bootstrap 刷新；临时 503、GET 404 继续保留待确认记录。真实失权/跨号、显式放弃、离开和页面刷新清除记录。首次 pending receipt 原值保留，同步进展单独显示。

真实隔离串联验收（先构建 Admin/site/Worker，根 helper 由 Lead 管理）：

```sh
node --test project-60/dashboard/test/control-runtime.acceptance.mjs
node others/scripts/acceptance/s2-browser-runtime.mjs --start-test-only --admin-control
```

测试账号、故障 fixture 和 service 驱动仅位于测试设施；浏览器 `/internal/**` 保持 404，查询与重放均不触发服务对账（历史交接记录见 `git show a739fd2:apps/admin/A3_HANDOFF.md`）。

## A4 有界批量审核

A4 在原审核页接入当前服务端页最多 20 项的统一 approve/reject/flag。选择顺序、opaque item/target、正文/状态 CAS、理由与动作字段在首个异步读取后冻结；approve 按公演读取真实政策修订。批次经同一私有 command transport 完成密码验证，每次 final 都复用仍有效的原 proof 和原幂等键，不自动重投、换 key、延长 proof 或恢复跨 epoch 写权限。

`AdminClient.requestWithStatus()` 与普通请求共用唯一 fetch 管线，只供 batch final 区分 200 完整逐项 receipt 与 202 running。完整结果按冻结顺序显示 applied/failed/not_attempted；running/unknown 不显示合成前缀、完成数或百分比。原键和 known-id 历史查询均为纯 GET；首次 receipt 不可变，conflict 项的单帖新事实另存并独立处理局部 403。

epoch 变化会封存 batch authority；可信 bootstrap 只在同 actor 且整批 action/capability/scope 仍满足时恢复为只读历史。A4-R1 将 recovery record、bootstrap、历史/事实 GET、解析和 observe/catch 绑定到同一生命周期 token 与 abort lease；clear 会取消旧读取，旧响应不能污染或清除替换后的记录。completed 与首张 receipt 为单调终态，迟到 running 不会令其回退；running/unknown 仅由显式原键 final 或历史 GET 推进为 completed。事实读取先恢复整批权限，再叠加单目标 `content:review` 与 scope 检查。

content:flag-only Volunteer 可查看 flag 批历史，但不会读取 E7.5 单帖事实；服务器 facts 403 只进入当前目标局部错误。单项与批次待处理操作互斥，离开、刷新提醒和卸载清理纳入 AdminApp。批量结果关闭后优先回到仍连接、可见的原焦点，原卡已被刷新移除时回到审核工作区 toolbar。

```sh
npm run test:acceptance:batch
node --test --test-isolation=none project-60/dashboard/test/control-runtime.acceptance.mjs
node --test --test-isolation=none project-60/dashboard/test/batch-runtime.acceptance.mjs
```

详细覆盖范围、模块注册表与步骤规范见 [DASHBOARD_AND_SITE_FEDERATION.md](../docs/DASHBOARD_AND_SITE_FEDERATION.md) 与 `project-60/dashboard/test/`（历史微卡交接记录归档于 `git show a739fd2:apps/admin/A4_HANDOFF.md`）。

## 运行与检查

依赖与锁文件由 Lead 维护。在 Admin worktree 根执行：

```sh
npm run check --workspace @lwcc/admin
npm run build --workspace @lwcc/admin
npm run check --workspace @lwcc/browser-ports
git diff --check
```

开发入口 `http://127.0.0.1:5174/admin/#moderation`；同源 `/api` 代理至 `127.0.0.1:8787`。生产静态挂载、HTTPS、CSP、Cookie、IAM 装配由 Lead / Edge 管理。

## 单项审核

列表使用共享 `parseModerationList(value, query)`，核验分页、total、排序、两轴 revision、筛选、scope 和发布状态。支持全部待核、发布前待审、已公开待核，以及 Admin 的已批准公开列表。四动作均按实际 grant、scope、自审与目标状态检查；Volunteer 在授权审核流程内读取公开公演政策，政策工作区仍受原授权守卫保护。

`moderation-transport.ts` 绑定冻结命令、目标 CAS、政策修订、操作者 context 与一次幂等键；通过冻结 E3 readiness、challenge、密码 verify 和 final，并复用 L3 `admin-csrf-v2` 每次取新 CSRF。四 Expected 字段贯穿私有读写，首次 `/me` bootstrap 例外。路径和 method 使用精确白名单，通用 CRUD 保持拒绝。

`review-controller.ts` 管理仅内存的命令生命周期，另行记录实际业务 final 派发，不将 challenge/verify 的 `writeMayHaveStarted` 当作业务 final。四种到期恢复分别处理：有效绑定同键继续；final 前到期重读后显式新命令；final 未知仅原键确认；已成功命令到期后无新 proof 原键重放。409 保留理由和反馈，读取新事实后再次确认，随后生成新命令/key。

`ReviewWorkspace.tsx` 复用 `useCustomMutation` 和 pessimistic 模式，Refine mutation 变量仅含本地 `{handle}`。只有匹配的持久回执进入成功状态并显式 invalidate 列表和对应政策详情。密码为非受控输入，在提交、取消、卸载时清空；密码、CSRF、opaque reference 只在密码输入/一次调用及私有 transport 中存在。错误仅投影固定 code/status/message 与受限 requestId，原始服务诊断不会进入 UI/Refine。

未决操作离开工作区需要内联确认；显式离开清理内存与请求。工作区卸载或真实身份/授权 epoch 变化清理旧私有状态。相同有效身份的 focus 复核保持 epoch；临时身份读故障保留原命令、提示重新核验，每次提交前仍重新验证。明确拒绝或格式异常清除旧身份。A3 控制恢复与 A4 batch 恢复分别遵循各自的双层生命周期。

## 隔离浏览器 Fixture

```sh
npm run build --workspace @lwcc/admin
node project-60/dashboard/test/browser-fixture.mjs
```

脚本只监听随机 loopback 端口，打印 `http://127.0.0.1:<port>/admin/`。它静态读取 Admin dist，隔离模拟 E3/L3/四动作，不访问账号数据库、真实凭据或外部服务。fixture 只位于 `test/`，生产入口未导入。

- `/__fixture/admin|volunteer|user|legacy|unavailable|noaccess` 切换身份并跳转；`?hash=%23users` 可指定受限深链接。
- `/__fixture/control?mode=admin&reset=1&failure=none&readiness=ready&expiryMs=300000&delayMs=0` 明确复位场景；reset 清队列/令牌/回执/请求记录，其他控制值保留，复现时需明确设置。
- `failure=unknown-once` 首次 final 持久化后返回 503；原键确认取得 replay receipt。其他值为 `conflict`、`bad-receipt`、`forbidden`、`unauthenticated`、`unavailable`、`hang`、`none`。
- `readiness=password_credentials_unavailable|service_not_ready|ready` 设置二次验证依赖状态。
- `expiryMs=20000` 可验证固定到期；`delayMs=6000` 延迟身份与审核列表读取；`switchIdentity=1` 推进隔离身份 revision。
- `/__fixture/status` 仅记录请求 method/path，无密码、token、reference、key 或 Cookie。密码仅使用合成 12..128 UTF-16 输入。

推荐手工场景：四动作及 pre/post；Volunteer 政策读取和 restricted route；409 保留/重读/再次确认；未知 final 到期后的原键确认；重读期间关闭；同页降权；未就绪、坏回执、取消；桌面和 390px 键盘/溢出检查（历史 A2 记录见 `git show a739fd2:apps/admin/A2_HANDOFF.md`）。
