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
import type { SessionResponse } from './lib/types';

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

function AuthenticatedShell({
  session,
  location,
  navigateToPath,
}: {
  session: SessionResponse;
  location: AppLocation;
  navigateToPath: (path: string) => void;
}) {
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
    <ScopeProvider userId={session.user_id} initialBindings={session.role_bindings}>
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
            {location.kind === 'dashboard' && (
              <DashboardPage onSelectApp={handleSelectApp} onNavigatePath={navigateToPath} />
            )}

            {location.kind === 'apps' && (
              <AppsPage
                onSelectApp={handleSelectApp}
                onNavigateToWizard={() => navigateToPath('/wizard')}
              />
            )}

            {location.kind === 'app_detail' && (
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

            {location.kind === 'wizard' && (
              <WizardPage
                onProvisioned={(app) => handleSelectApp(app.id)}
                onCancel={() => navigateToPath('/apps')}
                onNavigatePath={navigateToPath}
              />
            )}

            {location.kind === 'observability' && <ObservabilityPage />}

            {location.kind === 'audit' && <AuditAndTokensPage />}

            {location.kind === 'security' && (
              <SecurityRouteView
                onSelectApp={handleSelectApp}
                onNavigatePath={navigateToPath}
              />
            )}

            {location.kind === 'services' && (
              <AdminRouteGate>
                <ServicesPage />
              </AdminRouteGate>
            )}

            {location.kind === 'module' && (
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

            {location.kind === 'runtimes' && (
              <AdminRouteGate>
                <RuntimesPage />
              </AdminRouteGate>
            )}

            {location.kind === 'nodes' && (
              <AdminRouteGate>
                <NodesPage />
              </AdminRouteGate>
            )}

            {location.kind === 'tenancy' && (
              <AdminRouteGate>
                <TenancyAdminPage />
              </AdminRouteGate>
            )}

            {location.kind === 'addons' && (
              <AdminRouteGate>
                <AddonsPage onNavigatePath={navigateToPath} />
              </AdminRouteGate>
            )}

            {location.kind === 'addon_view' && (
              <AddonPageView
                addonId={location.addonId}
                subPath={location.subPath}
                search={location.search}
                onNavigatePath={navigateToPath}
              />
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
              onLoginSuccess={() => {
                navigateToPath('/dashboard');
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
