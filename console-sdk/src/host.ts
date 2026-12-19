import type { AdminCapability, AdminIdentity } from '@lwcc/contracts/v2';

// 具体 AdminClient / AdminSession / AdminApiError 仍由 @lwcc/admin 持有。
// 注册表只依赖这条窄缝；后台在创建注册表之前调用 configureConsoleHost。
export interface ConsoleCommandContext {
  epoch: number;
  identity: AdminIdentity;
  signal: AbortSignal;
  assertCurrent(): AdminIdentity;
}

export interface ConsoleApiError extends Error {
  statusCode: number;
  readonly code: string;
  readonly requestId: string | null;
  readonly diagnosticMessage: null;
  privateEpoch?: number;
  readonly error?: { readonly detailCode: string };
}

export interface ConsoleApiErrorClass {
  new (
    statusCode: number,
    code: string,
    message: string,
    requestId?: string | null,
    detailCode?: string,
  ): ConsoleApiError;
}

export interface ConsoleAdminClient {
  request(path: string, init?: RequestInit): Promise<unknown>;
  requestWithStatus(path: string, init?: RequestInit): Promise<{ readonly status: number; readonly body: unknown }>;
  registerEndpointPatterns(patterns: readonly { readonly method: string; readonly pattern: string }[]): void;
  // Optional module-owned query policy for declared GET endpoints. Clients that do not
  // expose this seam keep the shared conservative declared-query grammar.
  registerEndpointQueryPolicies?(policies: readonly {
    readonly method: string;
    readonly pattern: string;
    readonly query: RegExp;
  }[]): void;
}

export type ConsoleSessionSnapshot =
  | { status: 'loading'; identity: null; error: null; epoch: number }
  | { status: 'ready'; identity: AdminIdentity; error: null; epoch: number }
  | { status: 'login' | 'forbidden' | 'unavailable'; identity: null; error: ConsoleApiError; epoch: number };

export interface ConsoleAdminSession {
  readContext(): Promise<ConsoleCommandContext>;
  verifyForCommand(signal?: AbortSignal): Promise<ConsoleCommandContext>;
  invalidate(error: ConsoleApiError): void;
  getSnapshot(): ConsoleSessionSnapshot;
  subscribe(listener: () => void): () => void;
  check(): Promise<AdminIdentity>;
}

export interface ConsoleCapabilityModule {
  readonly id: string;
  readonly capabilities: readonly AdminCapability[];
  readonly disabled?: boolean;
}

export interface ConsoleHost {
  readonly AdminApiError: ConsoleApiErrorClass;
  canAccess(
    value: unknown,
    resource: string | undefined,
    action: string,
    target?: unknown,
    modules?: readonly ConsoleCapabilityModule[],
  ): boolean;
  readonly readCapabilities: { readonly [id: string]: readonly string[] | undefined };
  continuityHeaders(context: ConsoleCommandContext): Record<string, string>;
}

let host: ConsoleHost | null = null;

export function configureConsoleHost(next: ConsoleHost): void {
  host = next;
}

export function consoleHost(): ConsoleHost {
  if (host === null) throw new Error('Console host is not configured.');
  return host;
}
