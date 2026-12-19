import type { DashboardWorkspaceProps } from '../../dashboard-module.ts';
import { IdentitySystemWorkspace } from '../../IdentitySystemWorkspace.tsx';
import type { IdentitySystemModuleRuntime } from './module.ts';

export function IdentitySystemModuleView({ identity, runtime }: DashboardWorkspaceProps) {
  const { controller, policyController, passportTransport } = runtime as IdentitySystemModuleRuntime;
  return <IdentitySystemWorkspace identity={identity} controller={controller} policyController={policyController}
    passportTransport={passportTransport} />;
}
