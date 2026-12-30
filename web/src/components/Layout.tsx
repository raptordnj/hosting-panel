import { useEffect, useMemo, useState, type ComponentType, type ReactNode } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  Archive,
  Box,
  ChevronRight,
  Clock,
  Cog,
  Cpu,
  Database,
  FolderOpen,
  Globe,
  HardDrive,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  PanelLeftClose,
  PanelLeftOpen,
  Search,
  Server,
  Shield,
  ShieldCheck,
  Sparkles,
  Terminal,
  X,
} from 'lucide-react';
import { api } from '../lib/api';
import { queryKeys, useApiMutation } from '../lib/queryClient';
import { matchesActiveScope, useScope } from '../lib/scope';
import type { SessionResponse } from '../lib/types';
import { ScopeSwitcher } from './ScopeSwitcher';
import { StatusBadge } from './StatusBadge';
import { CommandPalette, ThemeToggle } from './ui';

export type RouteId =
  | 'dashboard'
  | 'apps'
  | 'wizard'
  | 'files'
  | 'databases'
  | 'domains'
  | 'backups'
  | 'cron'
  | 'observability'
  | 'services'
  | 'access'
  | 'security'
  | 'audit'
  | 'runtimes'
  | 'nodes'
  | 'tenancy';

interface NavItem {
  id: RouteId;
  label: string;
  path: string;
  icon: ComponentType<{ className?: string }>;
}

interface NavGroup {
  id: string;
  label: string;
  adminOnly?: boolean;
  items: ReadonlyArray<NavItem>;
}

export const NAV_GROUPS: ReadonlyArray<NavGroup> = [
  {
    id: 'overview',
    label: 'Overview',
    items: [
      { id: 'dashboard', label: 'Dashboard', path: '/dashboard', icon: LayoutDashboard },
    ],
  },
  {
    id: 'hosting',
    label: 'Hosting',
    items: [
      { id: 'apps', label: 'Sites & Apps', path: '/apps', icon: Box },
      { id: 'wizard', label: 'Creation Wizard', path: '/wizard', icon: Sparkles },
      { id: 'files', label: 'File Manager', path: '/files', icon: FolderOpen },
      { id: 'databases', label: 'Databases', path: '/databases', icon: Database },
      { id: 'domains', label: 'Domains & SSL', path: '/domains', icon: Globe },
      { id: 'backups', label: 'Backups', path: '/backups', icon: Archive },
    ],
  },
  {
    id: 'automation',
    label: 'Automation & Ops',
    items: [
      { id: 'cron', label: 'Cron Jobs', path: '/cron', icon: Clock },
      { id: 'observability', label: 'Observability', path: '/observability', icon: Activity },
      { id: 'services', label: 'Services', path: '/services', icon: Cog },
    ],
  },
  {
    id: 'access',
    label: 'Access & Security',
    items: [
      { id: 'access', label: 'SSH / SFTP / FTP', path: '/access', icon: Terminal },
      { id: 'security', label: 'Security & Firewall', path: '/security', icon: ShieldCheck },
      { id: 'audit', label: 'Audit & API Keys', path: '/audit', icon: KeyRound },
    ],
  },
  {
    id: 'admin',
    label: 'Administration',
    adminOnly: true,
    items: [
      { id: 'runtimes', label: 'Runtimes', path: '/runtimes', icon: Cpu },
      { id: 'nodes', label: 'Nodes', path: '/nodes', icon: HardDrive },
      { id: 'tenancy', label: 'Zones & RBAC', path: '/tenancy', icon: Shield },
    ],
  },
];

const SIDEBAR_COLLAPSE_KEY = 'hosting-panel:sidebar-collapsed';

function readSidebarCollapsed(): boolean {
  try {
    return window.localStorage.getItem(SIDEBAR_COLLAPSE_KEY) === 'true';
  } catch {
    return false;
  }
}

export interface BreadcrumbItem {
  label: string;
  path?: string;
}

export interface LayoutProps {
  session: SessionResponse;
  activeRoute: RouteId;
  breadcrumbs?: ReadonlyArray<BreadcrumbItem>;
  onNavigate: (route: RouteId) => void;
  onNavigatePath?: (path: string) => void;
  children: ReactNode;
}

export function Layout({
  session,
  activeRoute,
  breadcrumbs,
  onNavigate,
  onNavigatePath,
  children,
}: LayoutProps) {
  const { activeScope, effectiveScope } = useScope();
  const queryClient = useQueryClient();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [collapsed, setCollapsed] = useState<boolean>(readSidebarCollapsed);
  const [paletteOpen, setPaletteOpen] = useState(false);

  // Scoped app list for Command Palette fuzzy search (reuses shared TanStack Query cache!)
  const appsQuery = useQuery({
    queryKey: queryKeys.apps.all,
    queryFn: () => api.apps.listApps(),
  });

  const scopedApps = useMemo(
    () => (appsQuery.data ?? []).filter((app) => matchesActiveScope(activeScope, effectiveScope, app)),
    [appsQuery.data, activeScope, effectiveScope],
  );

  // Global ⌘K / Ctrl+K shortcut for Command Palette
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((open) => !open);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const toggleCollapsed = () => {
    setCollapsed((prev) => {
      const next = !prev;
      try {
        window.localStorage.setItem(SIDEBAR_COLLAPSE_KEY, String(next));
      } catch {
        // noop
      }
      return next;
    });
  };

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

  const handleNavigatePath = (path: string) => {
    if (onNavigatePath) {
      onNavigatePath(path);
    } else {
      const matched = NAV_GROUPS.flatMap((g) => g.items).find((i) => i.path === path);
      if (matched) onNavigate(matched.id);
    }
    setMobileMenuOpen(false);
  };

  const visibleGroups = useMemo(
    () => NAV_GROUPS.filter((g) => !g.adminOnly || effectiveScope.canViewAdminTabs),
    [effectiveScope.canViewAdminTabs],
  );

  const activeMeta = useMemo(() => {
    for (const grp of NAV_GROUPS) {
      const found = grp.items.find((i) => i.id === activeRoute);
      if (found) return { groupLabel: grp.label, item: found };
    }
    return { groupLabel: 'Overview', item: NAV_GROUPS[0].items[0] };
  }, [activeRoute]);

  const resolvedBreadcrumbs: ReadonlyArray<BreadcrumbItem> = breadcrumbs ?? [
    { label: activeMeta.groupLabel },
    { label: activeMeta.item.label },
  ];

  const renderSidebar = (isCompact: boolean) => (
    <div className="flex h-full flex-col justify-between">
      <div className="flex min-h-0 flex-1 flex-col">
        {/* Brand Header */}
        <div
          className={`flex items-center ${
            isCompact ? 'justify-center px-1' : 'justify-between px-2'
          } pb-4 pt-1`}
        >
          <button
            type="button"
            onClick={() => handleSelectRoute('dashboard')}
            className="flex items-center gap-2.5 text-left focus-visible:outline-none"
            title="Hosting Panel — Control Plane"
          >
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-sky-500/35 bg-gradient-to-br from-sky-500/20 to-indigo-500/15 text-sky-400 shadow-xs">
              <Server className="h-4 w-4" aria-hidden="true" />
            </div>
            {!isCompact && (
              <div className="min-w-0">
                <div className="truncate text-sm font-semibold tracking-tight text-slate-50">
                  Hosting Panel
                </div>
                <div className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
                  Control Plane
                </div>
              </div>
            )}
          </button>

          {!isCompact && (
            <button
              type="button"
              onClick={toggleCollapsed}
              aria-label="Collapse sidebar"
              title="Collapse sidebar"
              className="hidden rounded-md p-1 text-slate-400 transition-colors hover:bg-slate-800 hover:text-slate-200 lg:inline-flex"
            >
              <PanelLeftClose className="h-4 w-4" aria-hidden="true" />
            </button>
          )}
        </div>

        {isCompact && (
          <div className="mb-3 flex justify-center">
            <button
              type="button"
              onClick={toggleCollapsed}
              aria-label="Expand sidebar"
              title="Expand sidebar"
              className="rounded-md p-1.5 text-slate-400 transition-colors hover:bg-slate-800 hover:text-slate-200"
            >
              <PanelLeftOpen className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        )}

        {/* Grouped Navigation */}
        <nav aria-label="Primary" className="flex-1 space-y-4 overflow-y-auto pr-0.5">
          {visibleGroups.map((group) => (
            <div key={group.id} className="space-y-0.5">
              {!isCompact ? (
                <div className="px-2.5 pb-1 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                  {group.label}
                </div>
              ) : (
                <div className="mx-2 my-1.5 border-t border-slate-800/80" aria-hidden="true" />
              )}

              {group.items.map((item) => {
                const Icon = item.icon;
                const isActive = activeRoute === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => handleSelectRoute(item.id)}
                    aria-current={isActive ? 'page' : undefined}
                    title={isCompact ? item.label : undefined}
                    aria-label={item.label}
                    className={`flex w-full items-center ${
                      isCompact ? 'justify-center px-2' : 'gap-2.5 px-2.5'
                    } rounded-lg py-1.5 text-[13px] font-medium transition-colors ${
                      isActive
                        ? 'bg-sky-500/15 text-sky-300 ring-1 ring-inset ring-sky-500/30'
                        : 'text-slate-300 hover:bg-slate-800/70 hover:text-slate-100'
                    }`}
                  >
                    <Icon
                      className={`h-4 w-4 shrink-0 ${
                        isActive ? 'text-sky-400' : 'text-slate-400'
                      }`}
                      aria-hidden="true"
                    />
                    {!isCompact && <span className="truncate">{item.label}</span>}
                  </button>
                );
              })}
            </div>
          ))}
        </nav>
      </div>

      {/* User & Sign Out Footer */}
      <div className="mt-4 space-y-2.5 border-t border-slate-800/80 pt-3">
        {!isCompact && (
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
        )}

        <button
          type="button"
          onClick={() => logoutMutation.mutate()}
          disabled={logoutMutation.isPending}
          title={isCompact ? 'Sign Out' : undefined}
          aria-label="Sign Out"
          className={`flex w-full items-center justify-center gap-2 rounded-lg border border-slate-700/80 bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-slate-300 transition-colors hover:border-slate-600 hover:bg-slate-800 hover:text-slate-100 disabled:opacity-50`}
        >
          <LogOut className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          {!isCompact && <span>{logoutMutation.isPending ? 'Signing out…' : 'Sign Out'}</span>}
        </button>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-slate-950 text-slate-100">
      {/* Desktop Collapsible Sidebar */}
      <aside
        className={`sticky top-0 hidden h-screen shrink-0 border-r border-slate-800/90 bg-slate-900/75 p-3 transition-[width] duration-200 lg:block ${
          collapsed ? 'w-[68px]' : 'w-60'
        }`}
      >
        {renderSidebar(collapsed)}
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden">
          <div
            className="fixed inset-0 bg-black/70 backdrop-blur-xs"
            onClick={() => setMobileMenuOpen(false)}
          />
          <aside className="relative z-50 h-full w-64 border-r border-slate-800 bg-slate-900 p-4">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(false)}
              aria-label="Close navigation menu"
              className="absolute right-3 top-3 rounded-md p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
            >
              <X className="h-5 w-5" aria-hidden="true" />
            </button>
            {renderSidebar(false)}
          </aside>
        </div>
      )}

      {/* Main Content Shell */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Sticky Executive Top Header */}
        <header className="sticky top-0 z-30 flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/90 bg-slate-950/90 px-4 py-2.5 backdrop-blur sm:px-6">
          <div className="flex min-w-0 items-center gap-2.5">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="rounded-lg border border-slate-800 bg-slate-900 p-1.5 text-slate-300 hover:bg-slate-800 lg:hidden"
            >
              <Menu className="h-4 w-4" aria-hidden="true" />
            </button>

            {/* Dynamic Breadcrumbs */}
            <nav aria-label="Breadcrumb" className="flex min-w-0 items-center gap-1.5 text-xs">
              {resolvedBreadcrumbs.map((crumb, idx) => {
                const isLast = idx === resolvedBreadcrumbs.length - 1;
                return (
                  <span key={`${crumb.label}-${idx}`} className="flex min-w-0 items-center gap-1.5">
                    {idx > 0 && (
                      <ChevronRight
                        className="h-3.5 w-3.5 shrink-0 text-slate-600"
                        aria-hidden="true"
                      />
                    )}
                    {crumb.path && !isLast ? (
                      <button
                        type="button"
                        onClick={() => handleNavigatePath(crumb.path!)}
                        className="truncate text-slate-400 transition-colors hover:text-slate-200"
                      >
                        {crumb.label}
                      </button>
                    ) : isLast ? (
                      <h1 className="truncate text-sm font-semibold tracking-tight text-slate-100">
                        {crumb.label}
                      </h1>
                    ) : (
                      <span className="hidden truncate text-slate-500 sm:inline">
                        {crumb.label}
                      </span>
                    )}
                  </span>
                );
              })}
            </nav>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* ⌘K Command Palette Trigger */}
            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              aria-label="Open command palette"
              className="inline-flex h-8 items-center gap-2 rounded-lg border border-slate-700/80 bg-slate-900/90 px-2.5 text-xs text-slate-400 transition-colors hover:border-slate-600 hover:bg-slate-800 hover:text-slate-200"
            >
              <Search className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
              <span className="hidden md:inline">Search…</span>
              <kbd className="rounded border border-slate-700 bg-slate-950 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                ⌘K
              </kbd>
            </button>

            <ThemeToggle />
            <ScopeSwitcher />
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1440px] flex-1 p-4 sm:p-6">{children}</main>
      </div>

      {/* Global Command Palette Overlay */}
      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        onNavigatePath={handleNavigatePath}
        apps={scopedApps}
        canViewAdminTabs={effectiveScope.canViewAdminTabs}
      />
    </div>
  );
}
