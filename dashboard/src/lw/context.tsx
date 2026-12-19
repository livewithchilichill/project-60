// 壳的历史别名：通用页面/toast/对话框上下文归 @lwcc/console-sdk，dashboard 仅保留
// Lw/CC 命名导出以兼容既有壳内模块与测试。
import {
  ConsoleDialogContext,
  ConsolePageContext,
  ConsoleToastContext,
  useConsoleDialog,
  useConsolePage,
  useConsoleToast,
} from '@lwcc/console-sdk';
import type { ConsoleDialogRequest, ConsolePageInfo } from '@lwcc/console-sdk';

export type LwPageInfo = ConsolePageInfo;
export type LwDialogRequest = ConsoleDialogRequest;

export const LwPageContext = ConsolePageContext;
export const LwToastContext = ConsoleToastContext;
export const LwDialogContext = ConsoleDialogContext;

export const useLwPage = useConsolePage;
export const useLwToast = useConsoleToast;
export const useLwDialog = useConsoleDialog;
