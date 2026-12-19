export * from '@lwcc/edge-core/core-ports';
import type { CoreDependencies } from '@lwcc/edge-core/core-ports';
import type { PublicReadReadiness } from '@lwcc/edge-core/readiness';
import type { ServiceNotReadyReason } from '@lwcc/edge-core/errors';
import type { AdminConsoleModule } from '@lwcc/contracts/site-federation-v2';
import type { AdminControlReconcileServices, AdminControlServices } from './control-ports.ts';
import type { IdentityRuntime } from './identity-runtime.ts';
import type { BiliCollectorPort } from './passport-bili-collector.ts';
import type { Hono } from 'hono';

// 独立 Worker 可通过显式插件挂载外部站点管理代理；核心 API 不内置任何第三方站点业务。
export type Project60AdminProxyPlugin = (app: Hono<any>, dependencies: Project60Dependencies) => void;

export interface Project60Dependencies extends CoreDependencies {
  /** True only for the legacy single-Worker combined database. */
  combinedDatabase?: boolean;
  /** Community-owned guard SQL fragment supplied by the combined assembly. */
  batchKeyGuardsSql?: string;
  adminControlConfigurationReason?: ServiceNotReadyReason;
  adminControl?: AdminControlServices;
  siteConsoleModules?: readonly AdminConsoleModule[];
  adminControlReconcile?: AdminControlReconcileServices;
  controlReconcileTrigger?: (operationId: string) => Promise<void> | void;
  reconcileSubjectProjection?: (userId: string) => Promise<void> | void;
  identityRuntime?: IdentityRuntime;
  biliCollector?: BiliCollectorPort;
  allowBiliLocalProxy?: boolean;
  identityHostMode?: 'single_host' | 'passport';
  loginMode?: 'legacy' | 'engine';
  stepUpRepository?: import('./db/step-up.ts').SiteAwareStepUpRepository;
  stepUpAssertionSecret?: Uint8Array;
  passportOrigin?: string;
  cardsOrigin?: string;
  adminProxyPlugins?: readonly Project60AdminProxyPlugin[];
  capOrigin?: string;
  capAdminToken?: string;
  capPassportSiteKey?: string;
  capPassportSecret?: string;
  capService?: { fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> };
  passkeyRpId?: string;
  passkeyOrigins?: string[];
  authorizationReadiness?: () => Promise<PublicReadReadiness>;
  db?: D1Database;
}

export type AppDependencies = Project60Dependencies;
