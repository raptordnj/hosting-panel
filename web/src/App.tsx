import { useEffect, useMemo, useState } from 'react';
import { QueryClientProvider, type QueryClient } from '@tanstack/react-query';
import { Activity, Box, Cpu, HardDrive, Sparkles } from 'lucide-react';
import { createQueryClient } from './lib/queryClient';
import { ScopeProvider, useScope } from './lib/scope';
import { Layout, type RouteId } from './components/Layout';
import { StatusBadge } from './components/StatusBadge';
import { SessionGuard } from './features/auth/SessionGuard';
import { TenancyAdminPage } from './features/tenancy/TenancyAdminPage';
import type { SessionResponse } from './lib/types';

const ROUTE_TO_PATH: Record<RouteId, string> = {
  apps: '/apps',
  wizard: '/wizard',
  observability: '/observability',
  tenancy: '/admin/tenancy',
  runtimes: '/admin/runtimes',
  nodes: '/admin/nodes',
};

function pathToRoute(pathname: string): RouteId {
  const clean = pathname.replace(/\/+$/, '') || '/apps';
  switch (clean) {
    case '/wizard':
      return 'wizard';
    case '/observability':
      return 'observability';
    case '/admin/tenancy':
      return 'tenancy';
    case '/admin/runtimes':
      return 'runtimes';
    case '/admin/nodes':
      return 'nodes';
    case '/apps':
    default:
      return 'apps';
  }
}

function Wave2Placeholder({
  title,
  description,
  icon: Icon,
  adminOnly = false,
}: {
  title: string;
  description: string;
  icon: typeof Box;
  adminOnly?: boolean;
}) {
  const { activeScope, effectiveScope } = useScope();

  if (adminOnly && !effectiveScope.isGlobalAdmin) {
    return (
      <div
        role="alert"
        className="rounded-xl border border-amber-500/40 bg-amber-950/30 p-6 text-sm text-amber-200"
      >
        This administrative view requires <code className="font-mono">global_admin</code> access.
      </div>
    );
  }

  return (
    <section className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-8">
      <div className="flex items-start gap-4">
        <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-sky-500/30 bg-sky-500/10 text-sky-400">
          <Icon className="h-5 w-5" aria-hidden="true" />
        </div>
        <div className="space-y-2">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-lg font-semibold text-slate-100">{title}</h2>
            <StatusBadge status="provisioning" label="Wave 2 Route Slot" />
          </div>
          <p className="max-w-2xl text-sm text-slate-400">{description}</p>
          <div className="pt-2 font-mono text-xs text-slate-400">
            Active scope:{' '}
            <span className="text-sky-300">
              {activeScope ? JSON.stringify(activeScope) : 'none'}
            </span>
          </div>
        </div>
      </div>
    </section>
  );
}

function AuthenticatedShell({
  session,
  initialRoute,
}: {
  session: SessionResponse;
  initialRoute?: RouteId;
}) {
  const [route, setRoute] = useState<RouteId>(
    () => initialRoute ?? pathToRoute(window.location.pathname),
  );

  useEffect(() => {
    const onPopState = () => {
      setRoute(pathToRoute(window.location.pathname));
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const navigate = (next: RouteId) => {
    setRoute(next);
    const targetPath = ROUTE_TO_PATH[next];
    if (window.location.pathname !== targetPath) {
      window.history.pushState(null, '', targetPath);
    }
  };

  return (
    <ScopeProvider userId={session.user_id} initialBindings={session.role_bindings}>
      <Layout session={session} activeRoute={route} onNavigate={navigate}>
        {route === 'apps' && (
          <Wave2Placeholder
            title="Applications"
            description="Scoped multi-runtime application dashboard with blue/green deployments, process controls, masked AES-256-GCM secrets, staging clones, and atomic rollback."
            icon={Box}
          />
        )}
        {route === 'wizard' && (
          <Wave2Placeholder
            title="10-Step Application Creation Wizard"
            description="Dynamic schema-driven provisioning wizard for PHP, Node.js/Bun, Python, Go, ASP.NET Core, Static Websites, and Reverse Proxy workloads with live preflight checks."
            icon={Sparkles}
          />
        )}
        {route === 'observability' && (
          <Wave2Placeholder
            title="Observability & Live Telemetry"
            description="Unified SSE build/journald/Nginx log viewer, cgroups v2 & latency percentile charts, health probes, and active multi-channel alerts."
            icon={Activity}
          />
        )}
        {route === 'tenancy' && <TenancyAdminPage />}
        {route === 'runtimes' && (
          <Wave2Placeholder
            title="Runtimes & 15-Gate Matrix"
            description="Host runtime installation, reference-counted upgrades/uninstalls, and live multi-distro 15-gate compatibility matrix."
            icon={Cpu}
            adminOnly
          />
        )}
        {route === 'nodes' && (
          <Wave2Placeholder
            title="Nodes & Drift Reconciliation"
            description="Managed Linux host inventory, mTLS enrollment status, OS telemetry, and platform-managed asset drift detection."
            icon={HardDrive}
            adminOnly
          />
        )}
      </Layout>
    </ScopeProvider>
  );
}

export interface AppProps {
  queryClient?: QueryClient;
  initialRoute?: RouteId;
}

export function App({ queryClient: providedClient, initialRoute }: AppProps) {
  const queryClient = useMemo(() => providedClient ?? createQueryClient(), [providedClient]);

  return (
    <QueryClientProvider client={queryClient}>
      <SessionGuard>
        {(session) => <AuthenticatedShell session={session} initialRoute={initialRoute} />}
      </SessionGuard>
    </QueryClientProvider>
  );
}

export default App;
