import { createControlController } from '@lwcc/console-sdk';
import type { ControlController } from '@lwcc/console-sdk';
import { createControlTransport } from '@lwcc/console-sdk';
import type { ControlTransport } from '@lwcc/console-sdk';
import type { DashboardDataHandler, DashboardModuleContext, DashboardModuleRuntime } from '../../dashboard-module.ts';

// control 域（用户状态、审计、公演政策、审核策略四个工作区与 moderation/audit 的
// 恢复面板）在当前产品中是单一命令域：recovery/seal 语义依赖同一 controller 实例，
// 因此本运行时按装配上下文（DashboardModuleContext）memoize 共享。跨工作区只传递
// 站点/资源类型/资源 ID，不传递 controller 对象。

export interface ControlSharedRuntime extends DashboardModuleRuntime {
  readonly controller: ControlController;
  readonly transport: ControlTransport;
  readonly ownsHandle: (handle: string) => boolean;
}

const shared = new WeakMap<DashboardModuleContext, ControlSharedRuntime>();

export function sharedControlRuntime(context: DashboardModuleContext): ControlSharedRuntime {
  const existing = shared.get(context);
  if (existing) return existing;
  const transport = createControlTransport(context.client, context.session);
  const controller = createControlController(transport, context.session);
  const runtime: ControlSharedRuntime = {
    controller,
    transport,
    ownsHandle: handle => controller.getSnapshot().operation?.handle === handle,
    dataHandler: {
      executeCommand: (_url, handle) => controller.execute(handle),
    } satisfies DashboardDataHandler,
    hasPending: () => controller.hasPending(),
    clear: () => controller.clear(),
    // 会话 epoch 轮换由 controller 自身订阅处理（transport.seal 保留已派发回执供
    // 恢复读取）；此处不得调用 clear()——那会 discard 恢复记录，改变现有恢复语义。
    clearOnSessionRotation: () => {},
    // control 恢复面在身份复核期间保留当前深链（原 Shell 的 preserveRecoveryLocation）。
    preservesLocationOnRefresh: () => controller.hasPending(),
  };
  shared.set(context, runtime);
  return runtime;
}
