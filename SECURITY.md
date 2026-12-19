# Security policy

Live with ChiliChill 的 `project-60` 仓库包含身份、Passport、会话、Step-Up 签发、站点注册、控制台壳、`cap-service` 与 `bili-auth`。第一站的帖子、评论、审核和媒体属于 `hengshan-park` 仓库。

## 报告漏洞

本仓库仅通过 GitHub Private Vulnerability Reporting 接收漏洞报告：<https://github.com/livewithchilichill/project-60/security/advisories/new>。本仓库不设备用安全邮箱，请勿在公开 Issue 中披露漏洞细节。

报告里写清影响的版本、复现条件和你观察到的结果。请附上最小请求样例。

报告和附件里不要放入：

- Cloudflare account id
- D1 `database_id` 或其他云资源标识
- 密钥、令牌、Cookie、私钥
- 本机绝对路径、用户名或未打码的环境文件

本地配置只使用全零占位的 `database_id`。真实 staging / production 标识留在仓库之外。

## 范围内

- 认证、会话、通行密钥与邮箱验证
- Step-Up 断言的签发与验签材料
- 管理控制台的会话与 CSRF
- `cap-service` 与 `bili-auth` 的默认拒绝行为

## 暂不在本仓库处理

- 第一站内容审核、举报、申诉与媒体桶
- 未公开的产品设想
- 缺少复现步骤的扫描器输出

收到报告后，维护者确认范围，修复默认分支，并在安全通告里说明影响版本。本仓库不设立奖金计划。
