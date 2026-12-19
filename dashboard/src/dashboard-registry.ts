import './console-sdk-host.ts';
import type { AdminClient } from './api.ts';
import type { AdminSession } from './session.ts';
import {
  PASSPORT_SITE, PRODUCTION_SITE, PRODUCTION_SITE_KEY, createConsoleRegistry, moduleMeta,
} from '@lwcc/console-sdk';
import type { DashboardModuleDefinition, DashboardModuleMeta, DashboardRegistry } from '@lwcc/console-sdk';
import { consoleModule } from './modules/console/module.ts';
import { usersModule } from './modules/users/module.ts';
import { auditModule } from './modules/audit/module.ts';
import { identitySystemModule } from './modules/identity-system/module.ts';
import { passportGalleryModule } from './modules/passport-gallery/module.ts';
import { capServiceModule } from './modules/cap-service/module.ts';
import { biliAuthModule } from './modules/bili-auth/module.ts';

export {
  consoleModule, usersModule, auditModule, identitySystemModule,
  passportGalleryModule, capServiceModule, biliAuthModule,
};

type RegistryFactory = (client: AdminClient, session: AdminSession) => DashboardRegistry;
let productionFactory: RegistryFactory | null = null;

export function installProductionRegistry(factory: RegistryFactory): void {
  productionFactory = factory;
}

// 壳注册表只含面板自管理（console）与 Passport。所有真实站点模块（含 ilwcc）
// 由 @lwcc/console-assembly 通过显式装配注入。
export const SHELL_MODULES: readonly DashboardModuleDefinition[] = [
  consoleModule,
  usersModule,
  identitySystemModule,
  biliAuthModule,
  passportGalleryModule,
  capServiceModule,
  auditModule,
];

export const PRODUCTION_MODULES: readonly DashboardModuleDefinition[] = SHELL_MODULES;
export const PRODUCTION_MODULE_META: readonly DashboardModuleMeta[] = SHELL_MODULES.map(moduleMeta);

export const PLATFORM_MODULES: readonly DashboardModuleDefinition[] = [consoleModule];
export const PASSPORT_MODULES: readonly DashboardModuleDefinition[] = [usersModule, identitySystemModule, biliAuthModule, passportGalleryModule, capServiceModule, auditModule];
export const SITE_MODULES: readonly DashboardModuleDefinition[] = [];

// 生产装配＝云厂商风格复合注册表：平台注册表（console）常驻，Passport 伪分站注册表常驻，
// 站点注册表绑定活动站点（切站重建）。对外仍呈现 DashboardRegistry 合并视图，壳/provider
// 既有派生与生命周期不变。站点目录置顶 Passport（不可移除），其后为真实站点 Lw/CC。
export function createShellDashboardRegistry(client: AdminClient, session: AdminSession): DashboardRegistry {
  return createConsoleRegistry({
    client,
    session,
    platformModules: PLATFORM_MODULES,
    passportModules: PASSPORT_MODULES,
    siteModules: SITE_MODULES,
    initialSiteKey: PRODUCTION_SITE_KEY,
    sites: [PASSPORT_SITE, PRODUCTION_SITE],
  });
}

export function createProductionDashboardRegistry(client: AdminClient, session: AdminSession): DashboardRegistry {
  return (productionFactory ?? createShellDashboardRegistry)(client, session);
}
