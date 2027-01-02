import { useEffect, useMemo, useState, type ComponentType, type ReactNode } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  Archive,
  Box,
  Building2,
  ChevronDown,
  ChevronRight,
  Cog,
  Cpu,
  Database,
  FolderOpen,
  Globe,
  HardDrive,
  KeyRound,
  Layers,
  LayoutDashboard,
  LogOut,
  Menu,
  Palette,
  PanelLeftClose,
  PanelLeftOpen,
  Plus,
  Puzzle,
  ScrollText,
  Search,
  Server,
  Shield,
  ShieldCheck,
  Sliders,
  Users,
  X,
} from 'lucide-react';
import {
  isSafeInAppPath,
  resolveAddonIcon,
  Slot,
  useSlotContributions,
  type ResolvedSlotContribution,
} from '../core/extensions';
import { api } from '../lib/api';
import { formatRoleLabel } from '../lib/formatters';
import { queryKeys, useApiMutation } from '../lib/queryClient';
import { matchesActiveScope, useScope } from '../lib/scope';
import type { SessionResponse } from '../lib/types';
import { HoistWordmark } from './BrandLogo';
import { ScopeSwitcher } from './ScopeSwitcher';
import { StatusBadge } from './StatusBadge';
import { CommandPalette, ThemeToggle } from './ui';
import { ImpersonationBanner } from '../features/hosting/ImpersonationBanner';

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
  | 'tenancy'
  | 'addons'
  | 'whm_resellers'
  | 'whm_accounts'
  | 'whm_packages'
  | 'whm_features'
  | 'whm_acl_lists'
  | 'reseller_overview'
  | 'reseller_accounts'
  | 'reseller_packages'
  | 'reseller_branding'
  | 'cpanel_home'
  | 'cpanel_domains'
  | 'cpanel_databases'
  | 'cpanel_files'
  | 'cpanel_backups';

interface NavItem {
  id: RouteId;
  label: string;
  path: string;
  icon: ComponentType<{ className?: string }>;
}

const PRIMARY_NAV_ITEMS: ReadonlyArray<NavItem> = [
  { id: 'dashboard', label: 'Overview', path: '/dashboard', icon: LayoutDashboard },
  { id: 'apps', label: 'Sites', path: '/apps', icon: Box },
  { id: 'observability', label: 'Monitoring', path: '/observability', icon: Activity },
  { id: 'audit', label: 'Activity', path: '/audit', icon: ScrollText },
];

const SERVER_NAV_ITEMS: ReadonlyArray<NavItem> = [
  { id: 'nodes', label: 'Nodes', path: '/nodes', icon: HardDrive },
  { id: 'runtimes', label: 'Runtimes', path: '/runtimes', icon: Cpu },
  { id: 'services', label: 'Services', path: '/services', icon: Cog },
  { id: 'security', label: 'Security', path: '/security', icon: ShieldCheck },
  { id: 'tenancy', label: 'Zones & Access', path: '/tenancy', icon: Shield },
  { id: 'addons', label: 'Addons', path: '/addons', icon: Puzzle },
];

const WHM_NAV_ITEMS: ReadonlyArray<NavItem> = [
  { id: 'whm_resellers', label: 'Reseller Center', path: '/whm/resellers', icon: Building2 },
  { id: 'whm_accounts', label: 'All Accounts', path: '/whm/accounts', icon: Users },
  { id: 'whm_packages', label: 'Packages', path: '/whm/packages', icon: Layers },
  { id: 'whm_features', label: 'Feature Lists', path: '/whm/features', icon: Sliders },
  { id: 'whm_acl_lists', label: 'ACL Lists', path: '/whm/acl-lists', icon: KeyRound },
];

const RESELLER_NAV_ITEMS: ReadonlyArray<NavItem> = [
  { id: 'reseller_overview', label: 'Reseller Overview', path: '/reseller/overview', icon: LayoutDashboard },
  { id: 'reseller_accounts', label: 'Hosting Accounts', path: '/reseller/accounts', icon: Users },
  { id: 'reseller_packages', label: 'Packages & Features', path: '/reseller/packages', icon: Layers },
  { id: 'reseller_branding', label: 'Branding', path: '/reseller/branding', icon: Palette },
  { id: 'cpanel_home', label: 'My cPanel', path: '/cpanel', icon: Globe },
];

const CPANEL_NAV_ITEMS: ReadonlyArray<NavItem> = [
  { id: 'cpanel_home', label: 'cPanel Home', path: '/cpanel', icon: LayoutDashboard },
  { id: 'cpanel_domains', label: 'Domains', path: '/cpanel/domains', icon: Globe },
  { id: 'cpanel_databases', label: 'Databases', path: '/cpanel/databases', icon: Database },
  { id: 'cpanel_files', label: 'Files & FTP', path: '/cpanel/files', icon: FolderOpen },
  { id: 'cpanel_backups', label: 'Backups & Cron', path: '/cpanel/backups', icon: Archive },
];

const WHM_ROUTE_IDS = new Set<RouteId>(WHM_NAV_ITEMS.map((item) => item.id));

const SERVER_ROUTE_IDS = new Set<RouteId>(SERVER_NAV_ITEMS.map((item) => item.id));
const SITE_MODULE_ROUTE_IDS = new Set<RouteId>([
  'files',
  'databases',
  'domains',
  'backups',
  'cron',
  'access',
]);

interface RouteMeta {
  groupLabel?: string;
  groupPath?: string;
  label: string;
  path: string;
}

const ROUTE_META: Record<RouteId, RouteMeta> = {
  dashboard: { label: 'Overview', path: '/dashboard' },
  apps: { label: 'Sites', path: '/apps' },
  wizard: { groupLabel: 'Sites', groupPath: '/apps', label: 'New Site', path: '/wizard' },
  files: { groupLabel: 'Sites', groupPath: '/apps', label: 'File Manager', path: '/files' },
  databases: { groupLabel: 'Sites', groupPath: '/apps', label: 'Databases', path: '/databases' },
  domains: { groupLabel: 'Sites', groupPath: '/apps', label: 'Domains & SSL', path: '/domains' },
  backups: { groupLabel: 'Sites', groupPath: '/apps', label: 'Backups', path: '/backups' },
  cron: { groupLabel: 'Sites', groupPath: '/apps', label: 'Cron Jobs', path: '/cron' },
  access: { groupLabel: 'Sites', groupPath: '/apps', label: 'SSH / SFTP / FTP', path: '/access' },
  observability: { label: 'Monitoring', path: '/observability' },
  audit: { label: 'Activity', path: '/audit' },
  nodes: { groupLabel: 'Server', label: 'Nodes', path: '/nodes' },
  runtimes: { groupLabel: 'Server', label: 'Runtimes', path: '/runtimes' },
  services: { groupLabel: 'Server', label: 'Services', path: '/services' },
  security: { groupLabel: 'Server', label: 'Security', path: '/security' },
  tenancy: { groupLabel: 'Server', label: 'Zones & Access', path: '/tenancy' },
  addons: { groupLabel: 'Server', label: 'Addons', path: '/addons' },
  whm_resellers: { groupLabel: 'WHM Root', groupPath: '/whm/resellers', label: 'Reseller Center', path: '/whm/resellers' },
  whm_accounts: { groupLabel: 'WHM Root', groupPath: '/whm/resellers', label: 'All Accounts', path: '/whm/accounts' },
  whm_packages: { groupLabel: 'WHM Root', groupPath: '/whm/resellers', label: 'Packages', path: '/whm/packages' },
  whm_features: { groupLabel: 'WHM Root', groupPath: '/whm/resellers', label: 'Feature Lists', path: '/whm/features' },
  whm_acl_lists: { groupLabel: 'WHM Root', groupPath: '/whm/resellers', label: 'ACL Lists', path: '/whm/acl-lists' },
  reseller_overview: { groupLabel: 'Reseller Portal', groupPath: '/reseller/overview', label: 'Overview', path: '/reseller/overview' },
  reseller_accounts: { groupLabel: 'Reseller Portal', groupPath: '/reseller/overview', label: 'Hosting Accounts', path: '/reseller/accounts' },
  reseller_packages: { groupLabel: 'Reseller Portal', groupPath: '/reseller/overview', label: 'Packages & Features', path: '/reseller/packages' },
  reseller_branding: { groupLabel: 'Reseller Portal', groupPath: '/reseller/overview', label: 'White-Label Branding', path: '/reseller/branding' },
  cpanel_home: { label: 'cPanel Workspace', path: '/cpanel' },
  cpanel_domains: { groupLabel: 'cPanel', groupPath: '/cpanel', label: 'Domains', path: '/cpanel/domains' },
  cpanel_databases: { groupLabel: 'cPanel', groupPath: '/cpanel', label: 'Databases', path: '/cpanel/databases' },
  cpanel_files: { groupLabel: 'cPanel', groupPath: '/cpanel', label: 'Files & FTP', path: '/cpanel/files' },
  cpanel_backups: { groupLabel: 'cPanel', groupPath: '/cpanel', label: 'Backups & Cron', path: '/cpanel/backups' },
};

const PATH_TO_ROUTE = new Map<string, RouteId>(
  (Object.entries(ROUTE_META) as Array<[RouteId, RouteMeta]>).map(([id, meta]) => [meta.path, id]),
);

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
  activeRoute: RouteId | null;
  activePath?: string;
  breadcrumbs?: ReadonlyArray<BreadcrumbItem>;
  onNavigate: (route: RouteId) => void;
  onNavigatePath?: (path: string) => void;
  children: ReactNode;
}

function normalizePathname(raw: string): string {
  const pathOnly = (raw.split('?')[0] ?? raw).replace(/\/+$/, '');
  return pathOnly || '/';
}

function resolveAddonNavPath(contribution: ResolvedSlotContribution): string {
  return typeof contribution.schema?.path === 'string' &&
    isSafeInAppPath(contribution.schema.path)
    ? contribution.schema.path
    : `/addons/${encodeURIComponent(contribution.addon_id ?? 'ext')}/${encodeURIComponent(contribution.id)}`;
}

export function Layout({
  session,
  activeRoute,
  activePath,
  breadcrumbs,
  onNavigate,
  onNavigatePath,
  children,
}: LayoutProps) {
  const { activeScope, effectiveScope } = useScope();
  const queryClient = useQueryClient();
  const serverAddonContribs = useSlotContributions('sidebar.server');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [collapsed, setCollapsed] = useState<boolean>(readSidebarCollapsed);
  const [serverOpen, setServerOpen] = useState<boolean>(true);
  const [whmOpen, setWhmOpen] = useState<boolean>(true);
  const [paletteOpen, setPaletteOpen] = useState(false);

  const isEndUserPersona =
    session.persona === 'end_user' || Boolean(session.impersonated_account_id);
  const isResellerPersona = !isEndUserPersona && session.persona === 'reseller';
  const isHostingPersona = isEndUserPersona || isResellerPersona;

  const normalizedActivePath = useMemo(
    () =>
      activePath !== undefined
        ? normalizePathname(activePath)
        : typeof window !== 'undefined'
          ? normalizePathname(window.location.pathname)
          : '',
    [activePath],
  );

  const isServerAddonActive = useMemo(
    () =>
      activeRoute === null &&
      serverAddonContribs.some(
        (contrib) => normalizePathname(resolveAddonNavPath(contrib)) === normalizedActivePath,
      ),
    [activeRoute, serverAddonContribs, normalizedActivePath],
  );

  const isAnyServerRouteActive = Boolean(
    (activeRoute && SERVER_ROUTE_IDS.has(activeRoute)) || isServerAddonActive,
  );
  const isAnyWhmRouteActive = Boolean(activeRoute && WHM_ROUTE_IDS.has(activeRoute));

  // Automatically expand Server / WHM section when navigating to those routes
  useEffect(() => {
    if (isAnyServerRouteActive) {
      setServerOpen(true);
    }
  }, [isAnyServerRouteActive]);

  useEffect(() => {
    if (isAnyWhmRouteActive) {
      setWhmOpen(true);
    }
  }, [isAnyWhmRouteActive]);

  // Scoped app list for Command Palette fuzzy search (only for enterprise/root sessions)
  const appsQuery = useQuery({
    queryKey: queryKeys.apps.all,
    queryFn: () => api.apps.listApps(),
    enabled: !isHostingPersona,
  });

  const scopedApps = useMemo(
    () => (appsQuery.data ?? []).filter((app) => matchesActiveScope(activeScope, effectiveScope, app)),
    [appsQuery.data, activeScope, effectiveScope],
  );

  // Global ⌘K / Ctrl+K shortcut for Command Palette (enterprise/root personas only)
  useEffect(() => {
    if (isHostingPersona) {
      setPaletteOpen(false);
      return;
    }
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((open) => !open);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isHostingPersona]);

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
      const matched = PATH_TO_ROUTE.get(path.split('?')[0] ?? path);
      if (matched) onNavigate(matched);
    }
    setMobileMenuOpen(false);
  };

  const resolvedBreadcrumbs: ReadonlyArray<BreadcrumbItem> = useMemo(() => {
    if (breadcrumbs) return breadcrumbs;
    const meta = (activeRoute ? ROUTE_META[activeRoute] : undefined) ?? ROUTE_META.dashboard;
    if (meta.groupLabel) {
      return [
        { label: meta.groupLabel, path: meta.groupPath },
        { label: meta.label },
      ];
    }
    return [{ label: meta.label }];
  }, [activeRoute, breadcrumbs]);

  const roleStatus = isEndUserPersona
    ? 'active'
    : isResellerPersona
      ? 'active'
      : effectiveScope.isGlobalAdmin
        ? 'global_admin'
        : effectiveScope.isGlobalAuditor
          ? 'global_auditor'
          : 'active';

  const roleLabel = isEndUserPersona
    ? 'cPanel User'
    : isResellerPersona
      ? 'Reseller'
      : formatRoleLabel(
          effectiveScope.isGlobalAdmin
            ? 'global_admin'
            : effectiveScope.isGlobalAuditor
              ? 'global_auditor'
              : 'scoped',
        );

  const renderNavButton = (
    item: NavItem,
    isCompact: boolean,
    options?: { active?: boolean; indented?: boolean },
  ) => {
    const Icon = item.icon;
    const isExactActive = activeRoute === item.id;
    const isHighlighted = options?.active ?? isExactActive;
    const indented = Boolean(options?.indented) && !isCompact;

    return (
      <button
        key={item.id}
        type="button"
        onClick={() => handleSelectRoute(item.id)}
        aria-current={isExactActive ? 'page' : undefined}
        title={isCompact ? item.label : undefined}
        aria-label={item.label}
        className={`flex w-full items-center ${
          isCompact ? 'justify-center px-2' : indented ? 'gap-2.5 pl-8 pr-3' : 'gap-2.5 px-3'
        } rounded-lg py-2 text-[13px] font-medium transition-colors ${
          isHighlighted
            ? 'bg-[var(--hp-accent-soft)] text-[var(--hp-accent-text)]'
            : 'text-[var(--hp-text-secondary)] hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)]'
        }`}
      >
        <Icon
          className={`h-4 w-4 shrink-0 ${
            isHighlighted ? 'text-[var(--hp-accent)]' : 'text-[var(--hp-text-muted)]'
          }`}
          aria-hidden="true"
        />
        {!isCompact && <span className="truncate">{item.label}</span>}
      </button>
    );
  };

  const renderAddonNavButton = (
    contribution: ResolvedSlotContribution,
    isCompact: boolean,
    options?: { indented?: boolean },
  ) => {
    const Icon = resolveAddonIcon(contribution.icon);
    const rawPath = resolveAddonNavPath(contribution);
    const isActive =
      activeRoute === null &&
      normalizedActivePath === normalizePathname(rawPath);
    const indented = Boolean(options?.indented) && !isCompact;

    return (
      <button
        type="button"
        onClick={() => handleNavigatePath(rawPath)}
        aria-current={isActive ? 'page' : undefined}
        title={isCompact ? contribution.title : undefined}
        aria-label={contribution.title}
        className={`flex w-full items-center ${
          isCompact ? 'justify-center px-2' : indented ? 'gap-2.5 pl-8 pr-3' : 'gap-2.5 px-3'
        } rounded-lg py-2 text-[13px] font-medium transition-colors ${
          isActive
            ? 'bg-[var(--hp-accent-soft)] text-[var(--hp-accent-text)]'
            : 'text-[var(--hp-text-secondary)] hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)]'
        }`}
      >
        <Icon
          className={`h-4 w-4 shrink-0 ${
            isActive ? 'text-[var(--hp-accent)]' : 'text-[var(--hp-text-muted)]'
          }`}
          aria-hidden="true"
        />
        {!isCompact && <span className="truncate">{contribution.title}</span>}
      </button>
    );
  };

  const renderSidebar = (isCompact: boolean) => (
    <div className="flex h-full flex-col justify-between">
      <div className="flex min-h-0 flex-1 flex-col">
        {/* Brand Header */}
        <div
          className={`flex items-center ${
            isCompact ? 'justify-center px-1' : 'justify-between px-2'
          } pb-5 pt-1`}
        >
          <button
            type="button"
            onClick={() =>
              handleSelectRoute(
                isEndUserPersona
                  ? 'cpanel_home'
                  : isResellerPersona
                    ? 'reseller_overview'
                    : 'dashboard',
              )
            }
            className="flex min-w-0 items-center text-left focus-visible:outline-none"
            title="Hoist Panel"
          >
            <HoistWordmark compact={isCompact} />
          </button>

          {!isCompact && (
            <button
              type="button"
              onClick={toggleCollapsed}
              aria-label="Collapse sidebar"
              title="Collapse sidebar"
              className="hidden rounded-md p-1.5 text-[var(--hp-text-secondary)] transition-colors hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)] lg:inline-flex"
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
              className="rounded-md p-1.5 text-[var(--hp-text-secondary)] transition-colors hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)]"
            >
              <PanelLeftOpen className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        )}

        {/* Persona-Aware Primary Navigation */}
        <nav aria-label="Primary" className="flex-1 space-y-1 overflow-y-auto pr-0.5">
          {isEndUserPersona ? (
            CPANEL_NAV_ITEMS.map((item) => renderNavButton(item, isCompact))
          ) : isResellerPersona ? (
            RESELLER_NAV_ITEMS.map((item) => renderNavButton(item, isCompact))
          ) : (
            <>
              {/* 1. Overview */}
              {renderNavButton(PRIMARY_NAV_ITEMS[0], isCompact)}

              {/* 2. Sites + New Site CTA */}
              <div className="space-y-1">
                {renderNavButton(PRIMARY_NAV_ITEMS[1], isCompact, {
                  active:
                    activeRoute === 'apps' ||
                    Boolean(activeRoute && SITE_MODULE_ROUTE_IDS.has(activeRoute)),
                })}

                <button
                  type="button"
                  onClick={() => handleSelectRoute('wizard')}
                  aria-current={activeRoute === 'wizard' ? 'page' : undefined}
                  title={isCompact ? 'New Site' : undefined}
                  aria-label="New Site"
                  className={`flex w-full items-center ${
                    isCompact ? 'justify-center px-2' : 'justify-center gap-1.5 px-3'
                  } rounded-lg border py-1.5 text-xs font-medium transition-colors ${
                    activeRoute === 'wizard'
                      ? 'border-[var(--hp-accent)] bg-[var(--hp-accent)] text-white shadow-[var(--hp-shadow-xs)]'
                      : 'border-[var(--hp-accent-border)] bg-[var(--hp-accent-soft)] text-[var(--hp-accent-text)] hover:bg-[var(--hp-accent)] hover:text-white'
                  }`}
                >
                  <Plus className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  {!isCompact && <span>New Site</span>}
                </button>
              </div>

              {/* 3. Monitoring */}
              {renderNavButton(PRIMARY_NAV_ITEMS[2], isCompact)}

              {/* 4. Activity */}
              {renderNavButton(PRIMARY_NAV_ITEMS[3], isCompact)}

              {/* Extension Slot: sidebar.primary (renders nothing when empty) */}
              <Slot
                id="sidebar.primary"
                compactErrors
                onNavigatePath={handleNavigatePath}
                renderItem={(contrib) => renderAddonNavButton(contrib, isCompact)}
              />

              {/* WHM Hosting (Root Admin only collapsible group) */}
              {effectiveScope.canViewAdminTabs && !session.impersonator_user_id && (
                <div className="pt-3">
                  {!isCompact ? (
                    <>
                      <button
                        type="button"
                        onClick={() => setWhmOpen((open) => !open)}
                        aria-expanded={whmOpen}
                        className={`flex w-full items-center justify-between rounded-lg px-3 py-2 text-[13px] font-medium transition-colors ${
                          isAnyWhmRouteActive && !whmOpen
                            ? 'bg-[var(--hp-accent-soft)] text-[var(--hp-accent-text)]'
                            : 'text-[var(--hp-text-secondary)] hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)]'
                        }`}
                      >
                        <span className="flex items-center gap-2.5">
                          <Building2
                            className={`h-4 w-4 shrink-0 ${
                              isAnyWhmRouteActive
                                ? 'text-[var(--hp-accent)]'
                                : 'text-[var(--hp-text-muted)]'
                            }`}
                            aria-hidden="true"
                          />
                          <span>WHM Hosting</span>
                        </span>
                        {whmOpen ? (
                          <ChevronDown className="h-3.5 w-3.5 text-[var(--hp-text-muted)]" aria-hidden="true" />
                        ) : (
                          <ChevronRight className="h-3.5 w-3.5 text-[var(--hp-text-muted)]" aria-hidden="true" />
                        )}
                      </button>

                      {whmOpen && (
                        <div className="mt-1 space-y-0.5">
                          {WHM_NAV_ITEMS.map((item) =>
                            renderNavButton(item, false, { indented: true }),
                          )}
                        </div>
                      )}
                    </>
                  ) : (
                    <div className="space-y-1 border-t border-[var(--hp-border)] pt-2">
                      {WHM_NAV_ITEMS.map((item) => renderNavButton(item, true))}
                    </div>
                  )}
                </div>
              )}

              {/* 5. Server (Admin only collapsible group) */}
              {effectiveScope.canViewAdminTabs && (
                <div className="pt-3">
                  {!isCompact ? (
                    <>
                      <button
                        type="button"
                        onClick={() => setServerOpen((open) => !open)}
                        aria-expanded={serverOpen}
                        className={`flex w-full items-center justify-between rounded-lg px-3 py-2 text-[13px] font-medium transition-colors ${
                          isAnyServerRouteActive && !serverOpen
                            ? 'bg-[var(--hp-accent-soft)] text-[var(--hp-accent-text)]'
                            : 'text-[var(--hp-text-secondary)] hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)]'
                        }`}
                      >
                        <span className="flex items-center gap-2.5">
                          <Server
                            className={`h-4 w-4 shrink-0 ${
                              isAnyServerRouteActive
                                ? 'text-[var(--hp-accent)]'
                                : 'text-[var(--hp-text-muted)]'
                            }`}
                            aria-hidden="true"
                          />
                          <span>Server</span>
                        </span>
                        {serverOpen ? (
                          <ChevronDown className="h-3.5 w-3.5 text-[var(--hp-text-muted)]" aria-hidden="true" />
                        ) : (
                          <ChevronRight className="h-3.5 w-3.5 text-[var(--hp-text-muted)]" aria-hidden="true" />
                        )}
                      </button>

                      {serverOpen && (
                        <div className="mt-1 space-y-0.5">
                          {SERVER_NAV_ITEMS.map((item) =>
                            renderNavButton(item, false, { indented: true }),
                          )}
                          <Slot
                            id="sidebar.server"
                            compactErrors
                            onNavigatePath={handleNavigatePath}
                            renderItem={(contrib) =>
                              renderAddonNavButton(contrib, false, { indented: true })
                            }
                          />
                        </div>
                      )}
                    </>
                  ) : (
                    <div className="space-y-1 border-t border-[var(--hp-border)] pt-2">
                      {SERVER_NAV_ITEMS.map((item) => renderNavButton(item, true))}
                      <Slot
                        id="sidebar.server"
                        compactErrors
                        onNavigatePath={handleNavigatePath}
                        renderItem={(contrib) => renderAddonNavButton(contrib, true)}
                      />
                    </div>
                  )}
                </div>
              )}
            </>
          )}
        </nav>
      </div>

      {/* Clean User & Sign Out Footer */}
      <div className="mt-4 space-y-2.5 border-t border-[var(--hp-border)] pt-3.5">
        {!isCompact && (
          <div className="px-2">
            <div className="truncate text-xs font-medium text-[var(--hp-text-strong)]">
              {session.email}
            </div>
            <div className="mt-1.5 flex items-center gap-1.5">
              <StatusBadge status={roleStatus} label={roleLabel} />
            </div>
          </div>
        )}

        <button
          type="button"
          onClick={() => logoutMutation.mutate()}
          disabled={logoutMutation.isPending}
          title={isCompact ? 'Sign Out' : undefined}
          aria-label="Sign Out"
          className="flex w-full items-center justify-center gap-2 rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-xs font-medium text-[var(--hp-text-secondary)] shadow-[var(--hp-shadow-xs)] transition-colors hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)] disabled:opacity-50"
        >
          <LogOut className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          {!isCompact && <span>{logoutMutation.isPending ? 'Signing out…' : 'Sign Out'}</span>}
        </button>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-[var(--hp-canvas)] text-[var(--hp-text)]">
      {/* Desktop Collapsible Sidebar */}
      <aside
        className={`sticky top-0 hidden h-screen shrink-0 border-r border-[var(--hp-border)] bg-[var(--hp-sidebar)] p-3.5 transition-[width] duration-200 lg:block ${
          collapsed ? 'w-[70px]' : 'w-60'
        }`}
      >
        {renderSidebar(collapsed)}
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden">
          <div
            className="fixed inset-0 bg-black/40 backdrop-blur-[2px] dark:bg-black/65"
            onClick={() => setMobileMenuOpen(false)}
          />
          <aside className="relative z-50 h-full w-64 border-r border-[var(--hp-border)] bg-[var(--hp-sidebar)] p-4 shadow-[var(--hp-shadow-overlay)]">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(false)}
              aria-label="Close navigation menu"
              className="absolute right-3 top-3 rounded-md p-1.5 text-[var(--hp-text-secondary)] hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)]"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
            {renderSidebar(false)}
          </aside>
        </div>
      )}

      {/* Main Content Shell */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Sticky SSO Impersonation Banner */}
        <ImpersonationBanner session={session} onNavigatePath={handleNavigatePath} />

        {/* Quiet Sticky Top Header */}
        <header className="sticky top-0 z-30 flex flex-wrap items-center justify-between gap-3 border-b border-[var(--hp-border)] bg-[var(--hp-header)] px-4 py-2.5 backdrop-blur-md sm:px-6">
          <div className="flex min-w-0 items-center gap-2.5">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] p-1.5 text-[var(--hp-text-secondary)] hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)] lg:hidden"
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
                        className="h-3.5 w-3.5 shrink-0 text-[var(--hp-text-muted)]"
                        aria-hidden="true"
                      />
                    )}
                    {crumb.path && !isLast ? (
                      <button
                        type="button"
                        onClick={() => handleNavigatePath(crumb.path!)}
                        className="truncate text-[var(--hp-text-secondary)] transition-colors hover:text-[var(--hp-text-strong)]"
                      >
                        {crumb.label}
                      </button>
                    ) : isLast ? (
                      <h1 className="truncate text-sm font-semibold tracking-tight text-[var(--hp-text-strong)]">
                        {crumb.label}
                      </h1>
                    ) : (
                      <span className="hidden truncate text-[var(--hp-text-secondary)] sm:inline">
                        {crumb.label}
                      </span>
                    )}
                  </span>
                );
              })}
            </nav>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* Compact Search ⌘K Pill (enterprise/root personas only) */}
            {!isHostingPersona && (
              <button
                type="button"
                onClick={() => setPaletteOpen(true)}
                aria-label="Open command palette"
                className="inline-flex h-8 items-center gap-2 rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-2.5 text-xs text-[var(--hp-text-secondary)] shadow-[var(--hp-shadow-xs)] transition-colors hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)]"
              >
                <Search className="h-3.5 w-3.5 text-[var(--hp-text-muted)]" aria-hidden="true" />
                <span className="hidden md:inline">Search</span>
                <kbd className="rounded border border-[var(--hp-border-strong)] bg-[var(--hp-subtle)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--hp-text-secondary)]">
                  ⌘K
                </kbd>
              </button>
            )}

            {!isHostingPersona && <ScopeSwitcher />}
            <ThemeToggle />
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1440px] flex-1 p-5 sm:p-7">{children}</main>
      </div>

      {/* Global Command Palette Overlay (enterprise/root personas only) */}
      {!isHostingPersona && (
        <CommandPalette
          open={paletteOpen}
          onClose={() => setPaletteOpen(false)}
          onNavigatePath={handleNavigatePath}
          apps={scopedApps}
          canViewAdminTabs={effectiveScope.canViewAdminTabs}
        />
      )}
    </div>
  );
}
