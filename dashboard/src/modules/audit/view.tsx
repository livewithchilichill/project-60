import type { DashboardWorkspaceProps } from '../../dashboard-module.ts';
import { useDashboardLinkPort } from '../../dashboard-module.ts';
import { AuditWorkspace } from '../../AuditWorkspace.tsx';
import type { AuditModuleRuntime } from './module.ts';

export function AuditModuleView({ identity, runtime }: DashboardWorkspaceProps) {
  const { controller } = runtime as AuditModuleRuntime;
  const linkPort = useDashboardLinkPort();
  return <AuditWorkspace identity={identity} controller={controller} linkPort={linkPort} />;
}
