import { useState, type ComponentType, type ReactNode } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  Box,
  Cpu,
  HardDrive,
  LogOut,
  Menu,
  Server,
  Shield,
  Sparkles,
  X,
} from 'lucide-react';
import { api } from '../lib/api';
import { queryKeys, useApiMutation } from '../lib/queryClient';
import { useScope } from '../lib/scope';
import type { SessionResponse } from '../lib/types';
import { ScopeSwitcher } from './ScopeSwitcher';
import { StatusBadge } from './StatusBadge';

export type RouteId =
  | 'apps'
  | 'wizard'
  | 'observability'
  | 'tenancy'
  | 'runtimes'
  | 'nodes';

interface NavItem {
  id: RouteId;
  label: string;
  path: string;
  icon: ComponentType<{ className?: string }>;
}

const WORKLOAD_NAV: NavItem[] = [
  { id: 'apps', label: 'Applications', path: '/apps', icon: Box },
  { id: 'wizard', label: 'Creation Wizard', path: '/wizard', icon: Sparkles },
  { id: 'observability', label: 'Observability', path: '/observability', icon: Activity },
];

const ADMIN_NAV: NavItem[] = [
  { id: 'tenancy', label: 'Zones & RBAC', path: '/admin/tenancy', icon: Shield },
  { id: 'runtimes', label: 'Runtimes', path: '/admin/runtimes', icon: Cpu },
  { id: 'nodes', label: 'Nodes', path: '/admin/nodes', icon: HardDrive },
];

export interface LayoutProps {
  session: SessionResponse;
  activeRoute: RouteId;
  onNavigate: (route: RouteId) => void;
  children: ReactNode;
}

export function Layout({ session, activeRoute, onNavigate, children }: LayoutProps) {
  const { effectiveScope } = useScope();
  const queryClient = useQueryClient();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const logoutMutation = useApiMutation({
    mutationFn: () => api.auth.logout(),
    invalidateKeys: [queryKeys.auth.session],
    onSuccess: () => {
      queryClient.clear();
      void queryClient.invalidateQueries({ queryKey: queryKeys.auth.session });
    },
  });

  const handleSelectRoute = (id: RouteId) => {
    onNavigate(id);
    setMobileMenuOpen(false);
  };

  const renderNavItems = (items: NavItem[]) =>
    items.map((item) => {
      const Icon = item.icon;
      const isActive = activeRoute === item.id;
      return (
        <button
          key={item.id}
          type="button"
          onClick={() => handleSelectRoute(item.id)}
          aria-current={isActive ? 'page' : undefined}
          className={`flex w-full items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
            isActive
              ? 'bg-sky-500/15 text-sky-300 ring-1 ring-inset ring-sky-500/30'
              : 'text-slate-300 hover:bg-slate-800/70 hover:text-slate-100'
          }`}
        >
          <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{item.label}</span>
        </button>
      );
    });

  const sidebarContent = (
    <div className="flex h-full flex-col justify-between">
      <div className="space-y-6">
        <div className="flex items-center gap-3 px-2 pt-1">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-sky-500/30 bg-sky-500/10 text-sky-400">
            <Server className="h-5 w-5" aria-hidden="true" />
          </div>
          <div>
            <div className="text-sm font-semibold tracking-tight text-slate-50">
              Hosting Panel
            </div>
            <div className="font-mono text-[11px] text-slate-400">Control Plane</div>
          </div>
        </div>

        <nav aria-label="Primary" className="space-y-6">
          <div className="space-y-1">
            <div className="px-3 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
              Workloads
            </div>
            {renderNavItems(WORKLOAD_NAV)}
          </div>

          {effectiveScope.canViewAdminTabs && (
            <div className="space-y-1">
              <div className="px-3 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                Administration
              </div>
              {renderNavItems(ADMIN_NAV)}
            </div>
          )}
        </nav>
      </div>

      <div className="space-y-3 border-t border-slate-800/80 pt-4">
        <div className="px-2">
          <div className="truncate text-xs font-medium text-slate-200">{session.email}</div>
          <div className="mt-1 flex items-center gap-1.5">
            <StatusBadge
              status={
                effectiveScope.isGlobalAdmin
                  ? 'global_admin'
                  : effectiveScope.isGlobalAuditor
                    ? 'info'
                    : 'active'
              }
              label={
                effectiveScope.isGlobalAdmin
                  ? 'global_admin'
                  : effectiveScope.isGlobalAuditor
                    ? 'global_auditor'
                    : 'scoped'
              }
            />
          </div>
        </div>

        <button
          type="button"
          onClick={() => logoutMutation.mutate()}
          disabled={logoutMutation.isPending}
          className="flex w-full items-center justify-center gap-2 rounded-lg border border-slate-700/80 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-300 transition-colors hover:border-slate-600 hover:bg-slate-800 hover:text-slate-100 disabled:opacity-50"
        >
          <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
          {logoutMutation.isPending ? 'Signing out…' : 'Sign Out'}
        </button>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-slate-950 text-slate-100">
      {/* Desktop Sidebar */}
      <aside className="hidden w-64 shrink-0 border-r border-slate-800/90 bg-slate-900/60 p-4 lg:block">
        {sidebarContent}
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden">
          <div
            className="fixed inset-0 bg-black/70 backdrop-blur-sm"
            onClick={() => setMobileMenuOpen(false)}
          />
          <aside className="relative z-50 w-64 border-r border-slate-800 bg-slate-900 p-4">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(false)}
              aria-label="Close navigation menu"
              className="absolute right-3 top-3 rounded-md p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
            >
              <X className="h-5 w-5" aria-hidden="true" />
            </button>
            {sidebarContent}
          </aside>
        </div>
      )}

      {/* Main Content Shell */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex flex-wrap items-center justify-between gap-4 border-b border-slate-800/90 bg-slate-950/90 px-4 py-3 backdrop-blur sm:px-6">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="rounded-lg border border-slate-800 bg-slate-900 p-2 text-slate-300 hover:bg-slate-800 lg:hidden"
            >
              <Menu className="h-4 w-4" aria-hidden="true" />
            </button>
            <h1 className="text-base font-semibold tracking-tight text-slate-100">
              {[...WORKLOAD_NAV, ...ADMIN_NAV].find((n) => n.id === activeRoute)?.label ??
                'Hosting Panel'}
            </h1>
          </div>

          <ScopeSwitcher />
        </header>

        <main className="mx-auto w-full max-w-7xl flex-1 p-4 sm:p-6">{children}</main>
      </div>
    </div>
  );
}
