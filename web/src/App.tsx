import {
  lazy,
  Suspense,
  useCallback,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import { QueryClientProvider, type QueryClient } from '@tanstack/react-query';
import { Shield } from 'lucide-react';
import { createQueryClient, queryKeys } from './lib/queryClient';
import { ScopeProvider, useScope } from './lib/scope';
import { ThemeProvider } from './lib/theme';
import { ExtensionRegistryProvider } from './core/extensions';
import { Layout, type BreadcrumbItem, type RouteId } from './components/Layout';
import { SkeletonCard, ToastProvider } from './components/ui';
import { LoginPage } from './features/auth/LoginPage';
import { SessionGuard } from './features/auth/SessionGuard';
import { DashboardPage } from './features/dashboard/DashboardPage';
import { AppsPage } from './features/apps/AppsPage';
import {
  isAddonSiteTab,
  normalizeSiteTab,
  type SiteDeckTabId,
} from './features/apps/siteTabs';
import type { ModuleRouteKind } from './features/modules/ModuleWorkspacePage';
import type { CPanelDrawerId } from './features/cpanel/CPanelDashboardPage';
import type { WHMPackagesTab } from './features/whm/WHMPackagesAndFeaturesPage';
import type { ResellerPackagesTab } from './features/reseller/ResellerPackagesPage';
import type { LoginResponse, SessionResponse } from './lib/types';

// Lazy-load heavier route workspaces so the initial JS bundle stays lean and fast.
const AppDetailPage = lazy(() =>
  import('./features/apps/AppDetailPage').then((m) => ({ default: m.AppDetailPage })),
);
const WizardPage = lazy(() =>
  import('./features/wizard/WizardPage').then((m) => ({ default: m.WizardPage })),
);
const ObservabilityPage = lazy(() =>
  import('./features/observability/ObservabilityPage').then((m) => ({
    default: m.ObservabilityPage,
  })),
);
const RuntimesPage = lazy(() =>
  import('./features/runtimes/RuntimesPage').then((m) => ({ default: m.RuntimesPage })),
);
const NodesPage = lazy(() =>
  import('./features/nodes/NodesPage').then((m) => ({ default: m.NodesPage })),
);
const TenancyAdminPage = lazy(() =>
  import('./features/tenancy/TenancyAdminPage').then((m) => ({ default: m.TenancyAdminPage })),
);
const AuditAndTokensPage = lazy(() =>
  import('./features/audit/AuditAndTokensPage').then((m) => ({
    default: m.AuditAndTokensPage,
  })),
);
const ModuleWorkspacePage = lazy(() =>
  import('./features/modules/ModuleWorkspacePage').then((m) => ({
    default: m.ModuleWorkspacePage,
  })),
);
const ServerSecurityPage = lazy(() =>
  import('./features/security/ServerSecurityPage').then((m) => ({
    default: m.ServerSecurityPage,
  })),
);
const ServicesPage = lazy(() =>
  import('./features/security/ServicesPage').then((m) => ({
    default: m.ServicesPage,
  })),
);
const AddonsPage = lazy(() =>
  import('./features/addons/AddonsPage').then((m) => ({
    default: m.AddonsPage,
  })),
);
const AddonPageView = lazy(() =>
  import('./features/addons/AddonPageView').then((m) => ({
    default: m.AddonPageView,
  })),
);
const ResellerCenterPage = lazy(() =>
  import('./features/whm/ResellerCenterPage').then((m) => ({
    default: m.ResellerCenterPage,
  })),
);
const WHMAccountsPage = lazy(() =>
  import('./features/whm/WHMAccountsPage').then((m) => ({
    default: m.WHMAccountsPage,
  })),
);
const WHMPackagesAndFeaturesPage = lazy(() =>
  import('./features/whm/WHMPackagesAndFeaturesPage').then((m) => ({
    default: m.WHMPackagesAndFeaturesPage,
  })),
);
const ResellerPortalPage = lazy(() =>
  import('./features/reseller/ResellerPortalPage').then((m) => ({
    default: m.ResellerPortalPage,
  })),
);
const ResellerAccountsPage = lazy(() =>
  import('./features/reseller/ResellerAccountsPage').then((m) => ({
    default: m.ResellerAccountsPage,
  })),
);
const ResellerPackagesPage = lazy(() =>
  import('./features/reseller/ResellerPackagesPage').then((m) => ({
    default: m.ResellerPackagesPage,
  })),
);
const ResellerBrandingPage = lazy(() =>
  import('./features/reseller/ResellerBrandingPage').then((m) => ({
    default: m.ResellerBrandingPage,
  })),
);
const CPanelDashboardPage = lazy(() =>
  import('./features/cpanel/CPanelDashboardPage').then((m) => ({
    default: m.CPanelDashboardPage,
  })),
);

export type AppLocation =
  | { kind: 'dashboard' }
  | { kind: 'apps' }
  | { kind: 'app_detail'; appId: string; tab?: SiteDeckTabId }
  | { kind: 'wizard' }
  | { kind: 'observability' }
  | { kind: 'audit' }
  | { kind: 'security' }
  | { kind: 'services' }
  | { kind: 'runtimes' }
  | { kind: 'nodes' }
  | { kind: 'tenancy' }
  | { kind: 'addons' }
  | { kind: 'addon_view'; addonId: string; subPath?: string; search?: string }
  | { kind: 'module'; moduleKind: ModuleRouteKind; appId?: string }
  | { kind: 'whm_resellers' }
  | { kind: 'whm_accounts' }
  | { kind: 'whm_packages'; tab: WHMPackagesTab }
  | { kind: 'reseller_overview' }
  | { kind: 'reseller_accounts'; createOpen?: boolean }
  | { kind: 'reseller_packages'; tab: ResellerPackagesTab }
  | { kind: 'reseller_branding' }
  | { kind: 'cpanel'; drawer: CPanelDrawerId }
  | { kind: 'login' };

const ROUTE_TO_PATH: Record<RouteId, string> = {
  dashboard: '/dashboard',
  apps: '/apps',
  wizard: '/wizard',
  files: '/files',
  databases: '/databases',
  domains: '/domains',
  backups: '/backups',
  cron: '/cron',
  observability: '/observability',
  services: '/services',
  access: '/access',
  security: '/security',
  audit: '/audit',
  runtimes: '/runtimes',
  nodes: '/nodes',
  tenancy: '/tenancy',
  addons: '/addons',
  whm_resellers: '/whm/resellers',
  whm_accounts: '/whm/accounts',
  whm_packages: '/whm/packages',
  whm_features: '/whm/features',
  whm_acl_lists: '/whm/acl-lists',
  reseller_overview: '/reseller/overview',
  reseller_accounts: '/reseller/accounts',
  reseller_packages: '/reseller/packages',
  reseller_branding: '/reseller/branding',
  cpanel_home: '/cpanel',
  cpanel_domains: '/cpanel/domains',
  cpanel_databases: '/cpanel/databases',
  cpanel_files: '/cpanel/files',
  cpanel_backups: '/cpanel/backups',
};

const APP_MODULE_PATHS: Record<string, ModuleRouteKind> = {
  '/files': 'files',
  '/databases': 'databases',
  '/domains': 'domains',
  '/backups': 'backups',
  '/cron': 'cron',
  '/access': 'access',
};

export function parsePathname(rawPath: string): AppLocation {
  const [pathnamePart, searchPart] = rawPath.split('?');
  const clean = (pathnamePart || '/').replace(/\/+$/, '') || '/';
  const searchParams = new URLSearchParams(searchPart ?? '');

  if (clean === '/login') {
    return { kind: 'login' };
  }
  if (clean === '/' || clean === '/dashboard') {
    return { kind: 'dashboard' };
  }
  if (clean === '/apps') {
    return { kind: 'apps' };
  }
  if (clean.startsWith('/apps/')) {
    const rawId = clean.slice('/apps/'.length);
    if (rawId && !rawId.includes('/')) {
      const rawTab = searchParams.get('tab');
      const trimmedTab = rawTab?.trim();
      const tab: SiteDeckTabId | undefined = isAddonSiteTab(trimmedTab)
        ? trimmedTab
        : normalizeSiteTab(rawTab);
      try {
        return { kind: 'app_detail', appId: decodeURIComponent(rawId), tab };
      } catch {
        return { kind: 'app_detail', appId: rawId, tab };
      }
    }
  }
  if (clean === '/wizard') {
    return { kind: 'wizard' };
  }
  if (clean === '/observability') {
    return { kind: 'observability' };
  }
  if (clean === '/audit') {
    return { kind: 'audit' };
  }
  if (clean === '/security') {
    return { kind: 'security' };
  }
  if (clean === '/services') {
    return { kind: 'services' };
  }
  if (clean === '/runtimes' || clean === '/admin/runtimes') {
    return { kind: 'runtimes' };
  }
  if (clean === '/nodes' || clean === '/admin/nodes') {
    return { kind: 'nodes' };
  }
  if (clean === '/tenancy' || clean === '/admin/tenancy') {
    return { kind: 'tenancy' };
  }
  if (clean === '/addons' || clean === '/admin/addons') {
    return { kind: 'addons' };
  }
  if (clean === '/whm' || clean === '/whm/resellers') {
    return { kind: 'whm_resellers' };
  }
  if (clean === '/whm/accounts') {
    return { kind: 'whm_accounts' };
  }
  if (clean === '/whm/packages') {
    return { kind: 'whm_packages', tab: 'packages' };
  }
  if (clean === '/whm/features') {
    return { kind: 'whm_packages', tab: 'features' };
  }
  if (clean === '/whm/acl-lists') {
    return { kind: 'whm_packages', tab: 'acl-lists' };
  }
  if (clean === '/reseller' || clean === '/reseller/overview') {
    return { kind: 'reseller_overview' };
  }
  if (clean === '/reseller/accounts') {
    return { kind: 'reseller_accounts' };
  }
  if (clean === '/reseller/create-account') {
    return { kind: 'reseller_accounts', createOpen: true };
  }
  if (clean === '/reseller/packages') {
    return { kind: 'reseller_packages', tab: 'packages' };
  }
  if (clean === '/reseller/features') {
    return { kind: 'reseller_packages', tab: 'features' };
  }
  if (clean === '/reseller/branding') {
    return { kind: 'reseller_branding' };
  }
  if (clean === '/cpanel') {
    return { kind: 'cpanel', drawer: null };
  }
  if (clean === '/cpanel/domains') {
    return { kind: 'cpanel', drawer: 'domains' };
  }
  if (clean === '/cpanel/databases') {
    return { kind: 'cpanel', drawer: 'databases' };
  }
  if (clean === '/cpanel/files') {
    return { kind: 'cpanel', drawer: 'files' };
  }
  if (clean === '/cpanel/ftp') {
    return { kind: 'cpanel', drawer: 'ftp' };
  }
  if (clean === '/cpanel/cron') {
    return { kind: 'cpanel', drawer: 'cron' };
  }
  if (clean === '/cpanel/backups') {
    return { kind: 'cpanel', drawer: 'backups' };
  }
  if (clean.startsWith('/addons/')) {
    const rest = clean.slice('/addons/'.length);
    const slashIdx = rest.indexOf('/');
    const rawAddonId = slashIdx >= 0 ? rest.slice(0, slashIdx) : rest;
    const rawSubPath = slashIdx >= 0 ? rest.slice(slashIdx + 1) : undefined;
    const preservedSearch = searchPart ? `?${searchPart}` : undefined;
    if (rawAddonId) {
      try {
        return {
          kind: 'addon_view',
          addonId: decodeURIComponent(rawAddonId),
          subPath: rawSubPath ? decodeURIComponent(rawSubPath) : undefined,
          search: preservedSearch,
        };
      } catch {
        return {
          kind: 'addon_view',
          addonId: rawAddonId,
          subPath: rawSubPath,
          search: preservedSearch,
        };
      }
    }
  }
  if (clean in APP_MODULE_PATHS) {
    const rawAppId = searchParams.get('appId')?.trim() || undefined;
    return { kind: 'module', moduleKind: APP_MODULE_PATHS[clean], appId: rawAppId };
  }
  return { kind: 'dashboard' };
}

function locationToRouteId(loc: AppLocation): RouteId | null {
  switch (loc.kind) {
    case 'dashboard':
    case 'login':
      return 'dashboard';
    case 'apps':
    case 'app_detail':
      return 'apps';
    case 'wizard':
      return 'wizard';
    case 'observability':
      return 'observability';
    case 'audit':
      return 'audit';
    case 'security':
      return 'security';
    case 'services':
      return 'services';
    case 'runtimes':
      return 'runtimes';
    case 'nodes':
      return 'nodes';
    case 'tenancy':
      return 'tenancy';
    case 'addons':
      return 'addons';
    case 'addon_view':
      return null;
    case 'module':
      return loc.moduleKind;
    case 'whm_resellers':
      return 'whm_resellers';
    case 'whm_accounts':
      return 'whm_accounts';
    case 'whm_packages':
      return loc.tab === 'features'
        ? 'whm_features'
        : loc.tab === 'acl-lists'
          ? 'whm_acl_lists'
          : 'whm_packages';
    case 'reseller_overview':
      return 'reseller_overview';
    case 'reseller_accounts':
      return 'reseller_accounts';
    case 'reseller_packages':
      return 'reseller_packages';
    case 'reseller_branding':
      return 'reseller_branding';
    case 'cpanel':
      return loc.drawer === 'domains'
        ? 'cpanel_domains'
        : loc.drawer === 'databases'
          ? 'cpanel_databases'
          : loc.drawer === 'files' || loc.drawer === 'ftp'
            ? 'cpanel_files'
            : loc.drawer === 'backups' || loc.drawer === 'cron'
              ? 'cpanel_backups'
              : 'cpanel_home';
  }
}

function locationToActivePath(loc: AppLocation): string | undefined {
  if (loc.kind === 'addon_view') {
    const base = `/addons/${encodeURIComponent(loc.addonId)}`;
    return loc.subPath ? `${base}/${loc.subPath}` : base;
  }
  return undefined;
}

function locationToBreadcrumbs(loc: AppLocation): BreadcrumbItem[] | undefined {
  if (loc.kind === 'app_detail') {
    return [
      { label: 'Hosting', path: '/apps' },
      { label: 'Sites & Apps', path: '/apps' },
      { label: loc.appId },
    ];
  }
  if (loc.kind === 'addon_view') {
    return [
      { label: 'Server' },
      { label: 'Addons', path: '/addons' },
      { label: loc.addonId },
    ];
  }
  return undefined;
}

function RouteFallback() {
  return (
    <div role="status" aria-live="polite" className="space-y-4">
      <SkeletonCard rows={2} />
      <div className="grid gap-4 lg:grid-cols-2">
        <SkeletonCard rows={4} />
        <SkeletonCard rows={4} />
      </div>
    </div>
  );
}

function AdminRouteGate({ children }: { children: ReactNode }) {
  const { effectiveScope, isLoading, bindings } = useScope();

  if (effectiveScope.isGlobalAdmin) {
    return <>{children}</>;
  }

  if (isLoading && bindings.length === 0) {
    return (
      <div
        role="status"
        aria-live="polite"
        className="rounded-xl border border-slate-800 bg-slate-900/60 p-8 text-center text-sm text-slate-400"
      >
        Verifying administrator permissions…
      </div>
    );
  }

  return (
    <div
      role="alert"
      className="rounded-xl border border-amber-500/40 bg-amber-950/30 p-6 text-amber-100"
    >
      <div className="flex items-center gap-2 font-semibold text-amber-200">
        <Shield className="h-5 w-5 text-amber-400" aria-hidden="true" />
        <span>Administrator Access Required</span>
      </div>
      <p className="mt-2 text-sm text-amber-200/85">
        This administrative view requires the{' '}
        <code className="rounded bg-amber-900/50 px-1.5 py-0.5 font-mono text-xs">
          global_admin
        </code>{' '}
        role.
      </p>
    </div>
  );
}

function SecurityRouteView({
  onSelectApp,
  onNavigatePath,
}: {
  onSelectApp: (appId: string, tab?: string) => void;
  onNavigatePath: (path: string) => void;
}) {
  const { effectiveScope, isLoading, bindings } = useScope();

  if (effectiveScope.isGlobalAdmin) {
    return <ServerSecurityPage />;
  }

  if (isLoading && bindings.length === 0) {
    return <RouteFallback />;
  }

  return (
    <ModuleWorkspacePage
      kind="security"
      onSelectApp={onSelectApp}
      onNavigatePath={onNavigatePath}
    />
  );
}

function PersonaAccessDenied({ title, detail }: { title: string; detail: string }) {
  return (
    <div
      role="alert"
      className="rounded-xl border border-amber-500/40 bg-amber-950/30 p-6 text-amber-100"
    >
      <div className="flex items-center gap-2 font-semibold text-amber-200">
        <Shield className="h-5 w-5 text-amber-400" aria-hidden="true" />
        <span>{title}</span>
      </div>
      <p className="mt-2 text-sm text-amber-200/85">{detail}</p>
    </div>
  );
}

function WHMRootRouteGate({
  session,
  children,
}: {
  session: SessionResponse;
  children: ReactNode;
}) {
  if (session.impersonator_user_id) {
    return (
      <PersonaAccessDenied
        title="WHM Root Access Restricted During SSO"
        detail="Exit the active impersonation session before accessing WHM Root controls."
      />
    );
  }
  if (session.persona && session.persona !== 'root_admin') {
    return (
      <PersonaAccessDenied
        title="WHM Root Access Required"
        detail="This view is restricted to WHM Root Administrators."
      />
    );
  }
  return <AdminRouteGate>{children}</AdminRouteGate>;
}

function ResellerRouteGate({
  session,
  children,
}: {
  session: SessionResponse;
  children: ReactNode;
}) {
  const allowed =
    session.persona === 'reseller' ||
    (Boolean(session.impersonated_reseller_id) && !session.impersonated_account_id);
  if (!allowed) {
    return (
      <PersonaAccessDenied
        title="Reseller Portal Access Required"
        detail="Sign in as a WHM Reseller or launch Reseller SSO from WHM Root to access this portal."
      />
    );
  }
  return <>{children}</>;
}

function CPanelRouteGate({
  session,
  children,
}: {
  session: SessionResponse;
  children: ReactNode;
}) {
  const allowed =
    session.persona === 'end_user' ||
    session.persona === 'reseller' ||
    Boolean(session.impersonated_account_id);
  if (!allowed) {
    return (
      <PersonaAccessDenied
        title="cPanel Account Access Required"
        detail="Sign in as a hosting account user or launch cPanel SSO from WHM / Reseller Portal."
      />
    );
  }
  return <>{children}</>;
}

function isEnterpriseLocation(loc: AppLocation): boolean {
  switch (loc.kind) {
    case 'dashboard':
    case 'apps':
    case 'app_detail':
    case 'wizard':
    case 'observability':
    case 'audit':
    case 'security':
    case 'services':
    case 'module':
    case 'runtimes':
    case 'nodes':
    case 'tenancy':
    case 'addons':
    case 'addon_view':
      return true;
    default:
      return false;
  }
}

function AuthenticatedShell({
  session,
  location,
  navigateToPath,
}: {
  session: SessionResponse;
  location: AppLocation;
  navigateToPath: (path: string) => void;
}) {
  const isEndUserPersona =
    session.persona === 'end_user' || Boolean(session.impersonated_account_id);
  const isResellerPersona = !isEndUserPersona && session.persona === 'reseller';
  const isHostingPersona = isEndUserPersona || isResellerPersona;
  const isEnterpriseRouteBlockedForPersona = isHostingPersona && isEnterpriseLocation(location);

  // Immediately redirect hosting personas away from enterprise/legacy routes onto their persona home
  useEffect(() => {
    if (!isEnterpriseRouteBlockedForPersona) return;
    if (isEndUserPersona) {
      navigateToPath('/cpanel');
    } else if (isResellerPersona) {
      navigateToPath('/reseller');
    }
  }, [isEnterpriseRouteBlockedForPersona, isEndUserPersona, isResellerPersona, navigateToPath]);

  const activeRoute = locationToRouteId(location);
  const activePath = locationToActivePath(location);
  const breadcrumbs = locationToBreadcrumbs(location);

  const handleNavigateRoute = useCallback(
    (next: RouteId) => {
      navigateToPath(ROUTE_TO_PATH[next]);
    },
    [navigateToPath],
  );

  const handleSelectApp = useCallback(
    (appId: string, tab?: string) => {
      const base = `/apps/${encodeURIComponent(appId)}`;
      const normalizedTab = tab ? normalizeSiteTab(tab) ?? tab : undefined;
      const path =
        normalizedTab && normalizedTab !== 'overview'
          ? `${base}?tab=${encodeURIComponent(normalizedTab)}`
          : base;
      navigateToPath(path);
    },
    [navigateToPath],
  );

  return (
    <ScopeProvider
      userId={session.user_id}
      initialBindings={isHostingPersona ? [] : session.role_bindings}
      initialZones={isHostingPersona ? [] : undefined}
      initialSubzones={isHostingPersona ? [] : undefined}
    >
      <ExtensionRegistryProvider>
        <Layout
          session={session}
          activeRoute={activeRoute}
          activePath={activePath}
          breadcrumbs={breadcrumbs}
          onNavigate={handleNavigateRoute}
          onNavigatePath={navigateToPath}
        >
          <Suspense fallback={<RouteFallback />}>
            {!isHostingPersona && location.kind === 'dashboard' && (
              <DashboardPage onSelectApp={handleSelectApp} onNavigatePath={navigateToPath} />
            )}

            {!isHostingPersona && location.kind === 'apps' && (
              <AppsPage
                onSelectApp={handleSelectApp}
                onNavigateToWizard={() => navigateToPath('/wizard')}
              />
            )}

            {!isHostingPersona && location.kind === 'app_detail' && (
              <AppDetailPage
                appId={location.appId}
                initialTab={location.tab ?? 'overview'}
                onTabChange={(nextTab) => {
                  const base = `/apps/${encodeURIComponent(location.appId)}`;
                  const nextUrl =
                    nextTab === 'overview' ? base : `${base}?tab=${encodeURIComponent(nextTab)}`;
                  if (`${window.location.pathname}${window.location.search}` !== nextUrl) {
                    window.history.replaceState(null, '', nextUrl);
                  }
                }}
                onBack={() => navigateToPath('/apps')}
                onSelectApp={(nextId) => handleSelectApp(nextId)}
              />
            )}

            {!isHostingPersona && location.kind === 'wizard' && (
              <WizardPage
                onProvisioned={(app) => handleSelectApp(app.id)}
                onCancel={() => navigateToPath('/apps')}
                onNavigatePath={navigateToPath}
              />
            )}

            {!isHostingPersona && location.kind === 'observability' && <ObservabilityPage />}

            {!isHostingPersona && location.kind === 'audit' && <AuditAndTokensPage />}

            {!isHostingPersona && location.kind === 'security' && (
              <SecurityRouteView
                onSelectApp={handleSelectApp}
                onNavigatePath={navigateToPath}
              />
            )}

            {!isHostingPersona && location.kind === 'services' && (
              <AdminRouteGate>
                <ServicesPage />
              </AdminRouteGate>
            )}

            {!isHostingPersona && location.kind === 'module' && (
              <ModuleWorkspacePage
                kind={location.moduleKind}
                initialAppId={location.appId}
                onSelectedAppChange={(nextAppId) => {
                  const base = ROUTE_TO_PATH[location.moduleKind];
                  const nextUrl = nextAppId
                    ? `${base}?appId=${encodeURIComponent(nextAppId)}`
                    : base;
                  if (`${window.location.pathname}${window.location.search}` !== nextUrl) {
                    window.history.replaceState(null, '', nextUrl);
                  }
                }}
                onSelectApp={handleSelectApp}
                onNavigatePath={navigateToPath}
              />
            )}

            {!isHostingPersona && location.kind === 'runtimes' && (
              <AdminRouteGate>
                <RuntimesPage />
              </AdminRouteGate>
            )}

            {!isHostingPersona && location.kind === 'nodes' && (
              <AdminRouteGate>
                <NodesPage />
              </AdminRouteGate>
            )}

            {!isHostingPersona && location.kind === 'tenancy' && (
              <AdminRouteGate>
                <TenancyAdminPage />
              </AdminRouteGate>
            )}

            {!isHostingPersona && location.kind === 'addons' && (
              <AdminRouteGate>
                <AddonsPage onNavigatePath={navigateToPath} />
              </AdminRouteGate>
            )}

            {!isHostingPersona && location.kind === 'addon_view' && (
              <AddonPageView
                addonId={location.addonId}
                subPath={location.subPath}
                search={location.search}
                onNavigatePath={navigateToPath}
              />
            )}

            {isEnterpriseRouteBlockedForPersona && <RouteFallback />}

            {location.kind === 'whm_resellers' && (
              <WHMRootRouteGate session={session}>
                <ResellerCenterPage onNavigatePath={navigateToPath} />
              </WHMRootRouteGate>
            )}

            {location.kind === 'whm_accounts' && (
              <WHMRootRouteGate session={session}>
                <WHMAccountsPage onNavigatePath={navigateToPath} />
              </WHMRootRouteGate>
            )}

            {location.kind === 'whm_packages' && (
              <WHMRootRouteGate session={session}>
                <WHMPackagesAndFeaturesPage
                  initialTab={location.tab}
                  onTabChange={(nextTab) => {
                    const nextPath =
                      nextTab === 'features'
                        ? '/whm/features'
                        : nextTab === 'acl-lists'
                          ? '/whm/acl-lists'
                          : '/whm/packages';
                    navigateToPath(nextPath);
                  }}
                />
              </WHMRootRouteGate>
            )}

            {location.kind === 'reseller_overview' && (
              <ResellerRouteGate session={session}>
                <ResellerPortalPage onNavigatePath={navigateToPath} />
              </ResellerRouteGate>
            )}

            {location.kind === 'reseller_accounts' && (
              <ResellerRouteGate session={session}>
                <ResellerAccountsPage
                  initialCreateOpen={location.createOpen}
                  onNavigatePath={navigateToPath}
                />
              </ResellerRouteGate>
            )}

            {location.kind === 'reseller_packages' && (
              <ResellerRouteGate session={session}>
                <ResellerPackagesPage
                  initialTab={location.tab}
                  onTabChange={(nextTab) =>
                    navigateToPath(
                      nextTab === 'features' ? '/reseller/features' : '/reseller/packages',
                    )
                  }
                />
              </ResellerRouteGate>
            )}

            {location.kind === 'reseller_branding' && (
              <ResellerRouteGate session={session}>
                <ResellerBrandingPage />
              </ResellerRouteGate>
            )}

            {location.kind === 'cpanel' && (
              <CPanelRouteGate session={session}>
                <CPanelDashboardPage
                  initialDrawer={location.drawer}
                  onNavigatePath={navigateToPath}
                />
              </CPanelRouteGate>
            )}
          </Suspense>
        </Layout>
      </ExtensionRegistryProvider>
    </ScopeProvider>
  );
}

export interface AppProps {
  queryClient?: QueryClient;
  initialRoute?: RouteId;
  initialPath?: string;
}

export function App({ queryClient: providedClient, initialRoute, initialPath }: AppProps) {
  const queryClient = useMemo(() => providedClient ?? createQueryClient(), [providedClient]);

  const [location, setLocation] = useState<AppLocation>(() => {
    if (initialPath) {
      return parsePathname(initialPath);
    }
    if (initialRoute) {
      return parsePathname(ROUTE_TO_PATH[initialRoute]);
    }
    return parsePathname(`${window.location.pathname}${window.location.search}`);
  });

  useEffect(() => {
    const onPopState = () => {
      setLocation(parsePathname(`${window.location.pathname}${window.location.search}`));
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const navigateToPath = useCallback((targetPath: string) => {
    setLocation(parsePathname(targetPath));
    const current = `${window.location.pathname}${window.location.search}`;
    if (current !== targetPath) {
      window.history.pushState(null, '', targetPath);
    }
  }, []);

  return (
    <ThemeProvider>
      <ToastProvider>
        <QueryClientProvider client={queryClient}>
          {location.kind === 'login' ? (
            <LoginPage
              onLoginSuccess={(loginRes: LoginResponse) => {
                const persona = loginRes?.persona ?? loginRes?.user?.persona;
                const landing =
                  persona === 'reseller'
                    ? '/reseller'
                    : persona === 'end_user'
                      ? '/cpanel'
                      : '/dashboard';
                navigateToPath(landing);
                void queryClient.invalidateQueries({ queryKey: queryKeys.auth.session });
              }}
            />
          ) : (
            <SessionGuard>
              {(session) => (
                <AuthenticatedShell
                  session={session}
                  location={location}
                  navigateToPath={navigateToPath}
                />
              )}
            </SessionGuard>
          )}
        </QueryClientProvider>
      </ToastProvider>
    </ThemeProvider>
  );
}

export default App;
