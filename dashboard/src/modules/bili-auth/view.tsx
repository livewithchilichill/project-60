import type { DashboardWorkspaceProps } from '../../dashboard-module.ts';
import type { PassportAdminTransport } from '../../passport-admin-transport.ts';
import { BiliAuthWorkspace } from '../../BiliAuthWorkspace.tsx';

export function BiliAuthModuleView({ identity, runtime }: DashboardWorkspaceProps) {
  return <BiliAuthWorkspace identity={identity} transport={runtime.controller as PassportAdminTransport} />;
}
