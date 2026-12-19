import { createContext, useContext } from 'react';
import type { ReactNode } from 'react';

// 通用工作区上下文：壳向任意业务模块提供当前页面位置、toast 与确认对话框。
// 具体上下文实现归 SDK 所有，站点模块只消费这些端口，不反向依赖 dashboard 壳源码。
export interface ConsolePageInfo {
  readonly ctx: string;
  readonly mod: string;
  readonly page: string | null;
  readonly kind: string;
}

export interface ConsoleDialogRequest {
  readonly title: string;
  readonly body: ReactNode;
  readonly confirmText?: string;
  // 返回 false 阻止关闭（表单校验失败）；其余值关闭对话框。
  readonly onConfirm?: () => boolean | void;
}

export const ConsolePageContext = createContext<ConsolePageInfo | null>(null);
export const ConsoleToastContext = createContext<(text: string) => void>(() => {});
export const ConsoleDialogContext = createContext<(request: ConsoleDialogRequest) => void>(() => {});

export function useConsolePage(): ConsolePageInfo | null { return useContext(ConsolePageContext); }
export function useConsoleToast(): (text: string) => void { return useContext(ConsoleToastContext); }
export function useConsoleDialog(): (request: ConsoleDialogRequest) => void { return useContext(ConsoleDialogContext); }
