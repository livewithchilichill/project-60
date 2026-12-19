import type { DashboardWorkspaceProps } from '../../dashboard-module.ts';
import { useDashboardLinkPort } from '../../dashboard-module.ts';
import { UsersWorkspace } from '../../UsersWorkspace.tsx';
import type { UsersModuleRuntime } from './module.ts';

export function UsersModuleView({ identity, runtime }: DashboardWorkspaceProps) {
  const { controller, passkeyResetController, sessionRevocationController } = runtime as UsersModuleRuntime;
  const linkPort = useDashboardLinkPort();
  return <UsersWorkspace
    identity={identity}
    controller={controller}
    passkeyResetController={passkeyResetController}
    sessionRevocationController={sessionRevocationController}
    linkPort={linkPort}
  />;
}
