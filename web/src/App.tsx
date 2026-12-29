import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';
import { QueryClientProvider, type QueryClient } from '@tanstack/react-query';
import { Shield } from 'lucide-react';
import { createQueryClient, queryKeys } from './lib/queryClient';
import { ScopeProvider, useScope } from './lib/scope';
import { Layout, type RouteId } from './components/Layout';
import { LoginPage } from './features/auth/LoginPage';
import { SessionGuard } from './features/auth/SessionGuard';
import { AppsPage } from './features/apps/AppsPage';
import { AppDetailPage } from './features/apps/AppDetailPage';
import { WizardPage } from './features/wizard/WizardPage';
import { ObservabilityPage } from './features/observability/ObservabilityPage';
import { RuntimesPage } from './features/runtimes/RuntimesPage';
import { NodesPage } from './features/nodes/NodesPage';
import { TenancyAdminPage } from './features/tenancy/TenancyAdminPage';
import type { SessionResponse } from './lib/types';

export type AppLocation =
  | { kind: 'apps' }
  | { kind: 'app_detail'; appId: string }
  | { kind: 'wizard' }
  | { kind: 'observability' }
  | { kind: 'runtimes' }
  | { kind: 'nodes' }
  | { kind: 'tenancy' }
  | { kind: 'login' };

const ROUTE_TO_PATH: Record<RouteId, string> = {
  apps: '/apps',
  wizard: '/wizard',
  observability: '/observability',
  tenancy: '/tenancy',
  runtimes: '/runtimes',
  nodes: '/nodes',
};

export function parsePathname(pathname: string): AppLocation {
  const clean = pathname.replace(/\/+$/, '') || '/';

  if (clean === '/login') {
    return { kind: 'login' };
  }
  if (clean === '/' || clean === '/apps') {
    return { kind: 'apps' };
  }
  if (clean.startsWith('/apps/')) {
    const rawId = clean.slice('/apps/'.length);
    if (rawId && !rawId.includes('/')) {
      try {
        return { kind: 'app_detail', appId: decodeURIComponent(rawId) };
      } catch {
        return { kind: 'app_detail', appId: rawId };
      }
    }
  }
  if (clean === '/wizard') {
    return { kind: 'wizard' };
  }
  if (clean === '/observability') {
    return { kind: 'observability' };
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
  return { kind: 'apps' };
}

function locationToRouteId(loc: AppLocation): RouteId {
  switch (loc.kind) {
    case 'wizard':
      return 'wizard';
    case 'observability':
      return 'observability';
    case 'tenancy':
      return 'tenancy';
    case 'runtimes':
      return 'runtimes';
    case 'nodes':
      return 'nodes';
    case 'app_detail':
    case 'apps':
    case 'login':
    default:
      return 'apps';
  }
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

  const handleNavigateRoute = useCallback(
    (next: RouteId) => {
      navigateToPath(ROUTE_TO_PATH[next]);
    },
    [navigateToPath],
  );

  const handleSelectApp = useCallback(
    (appId: string) => {
      navigateToPath(`/apps/${encodeURIComponent(appId)}`);
    },
    [navigateToPath],
  );

  return (
    <ScopeProvider userId={session.user_id} initialBindings={session.role_bindings}>
      <Layout session={session} activeRoute={activeRoute} onNavigate={handleNavigateRoute}>
        {location.kind === 'apps' && (
          <AppsPage
            onSelectApp={handleSelectApp}
            onNavigateToWizard={() => navigateToPath('/wizard')}
          />
        )}

        {location.kind === 'app_detail' && (
          <AppDetailPage
            appId={location.appId}
            onBack={() => navigateToPath('/apps')}
            onSelectApp={handleSelectApp}
          />
        )}

        {location.kind === 'wizard' && (
          <WizardPage
            onProvisioned={(app) => handleSelectApp(app.id)}
            onCancel={() => navigateToPath('/apps')}
          />
        )}

        {location.kind === 'observability' && <ObservabilityPage />}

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
      </Layout>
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
    return parsePathname(window.location.pathname);
  });

  useEffect(() => {
    const onPopState = () => {
      setLocation(parsePathname(window.location.pathname));
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const navigateToPath = useCallback((targetPath: string) => {
    setLocation(parsePathname(targetPath));
    if (window.location.pathname !== targetPath) {
      window.history.pushState(null, '', targetPath);
    }
  }, []);

  return (
    <QueryClientProvider client={queryClient}>
      {location.kind === 'login' ? (
        <LoginPage
          onLoginSuccess={() => {
            navigateToPath('/apps');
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
  );
}

export default App;
