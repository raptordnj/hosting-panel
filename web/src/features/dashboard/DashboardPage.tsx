import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Bell,
  Box,
  CheckCircle2,
  Cpu,
  ExternalLink,
  FolderOpen,
  Globe,
  HardDrive,
  KeyRound,
  LayoutGrid,
  List,
  MemoryStick,
  Search,
  Server,
  ShieldCheck,
  Sparkles,
  Terminal,
} from 'lucide-react';
import { api, ApiError } from '../../lib/api';
import { queryKeys } from '../../lib/queryClient';
import { matchesActiveScope, useScope } from '../../lib/scope';
import type { AppSpec, AuditLog, NodeInfo } from '../../lib/types';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';
import { Button, EmptyState, SkeletonCard } from '../../components/ui';

export interface DashboardPageProps {
  onSelectApp: (appId: string, tab?: string) => void;
  onNavigatePath: (path: string) => void;
}

const RUNTIME_BADGE_TONES: Record<string, string> = {
  php: 'border-indigo-500/30 bg-indigo-500/10 text-indigo-300',
  nodejs: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
  python: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  go: 'border-sky-500/30 bg-sky-500/10 text-sky-300',
  dotnet: 'border-violet-500/30 bg-violet-500/10 text-violet-300',
  static: 'border-teal-500/30 bg-teal-500/10 text-teal-300',
  proxy: 'border-slate-500/30 bg-slate-500/10 text-slate-300',
};

function formatGiB(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 GiB';
  const gib = bytes / 1024 ** 3;
  return `${gib >= 100 ? gib.toFixed(0) : gib.toFixed(1)} GiB`;
}

function formatShortTime(iso?: string): string {
  if (!iso) return '—';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function clampPct(value: number): number {
  if (!Number.isFinite(value)) return 0;
  return Math.max(0, Math.min(100, Math.round(value)));
}

function barTone(pct: number): string {
  if (pct >= 85) return 'bg-rose-500';
  if (pct >= 70) return 'bg-amber-500';
  return 'bg-emerald-500';
}

export function DashboardPage({ onSelectApp, onNavigatePath }: DashboardPageProps) {
  const { activeScope, effectiveScope, zones, subzones } = useScope();
  const [fleetView, setFleetView] = useState<'table' | 'cards'>('table');
  const [fleetFilter, setFleetFilter] = useState('');

  const appsQuery = useQuery({
    queryKey: queryKeys.apps.all,
    queryFn: () => api.apps.listApps(),
  });

  const nodesQuery = useQuery({
    queryKey: queryKeys.nodes.all,
    queryFn: async () => {
      try {
        return await api.nodes.list();
      } catch (err) {
        // Non-admin scoped users may receive 403 on cluster-wide nodes endpoint; degrade cleanly
        if (err instanceof ApiError && err.status === 403) {
          return [] as NodeInfo[];
        }
        throw err;
      }
    },
  });

  const alertsQuery = useQuery({
    queryKey: queryKeys.observability.activeAlerts,
    queryFn: async () => {
      try {
        return await api.observability.listActiveAlerts();
      } catch (err) {
        if (err instanceof ApiError && err.status === 403) {
          return [];
        }
        throw err;
      }
    },
    staleTime: 0,
  });

  const auditQuery = useQuery({
    queryKey: queryKeys.auth.auditFiltered({ limit: 8 }),
    queryFn: async () => {
      try {
        return await api.audit.list({ limit: 8 });
      } catch (err) {
        if (err instanceof ApiError && (err.status === 403 || err.status === 404)) {
          return [] as AuditLog[];
        }
        throw err;
      }
    },
    staleTime: 0,
  });

  const scopedApps = useMemo(() => {
    const all = appsQuery.data ?? [];
    return all.filter((app) => matchesActiveScope(activeScope, effectiveScope, app));
  }, [appsQuery.data, activeScope, effectiveScope]);

  const filteredApps = useMemo(() => {
    const q = fleetFilter.trim().toLowerCase();
    if (!q) return scopedApps;
    return scopedApps.filter(
      (app) =>
        app.name.toLowerCase().includes(q) ||
        app.slug.toLowerCase().includes(q) ||
        app.provider_id.toLowerCase().includes(q) ||
        (app.primary_domain?.toLowerCase().includes(q) ?? false),
    );
  }, [scopedApps, fleetFilter]);

  const nodes = useMemo(() => nodesQuery.data ?? [], [nodesQuery.data]);
  const alerts = useMemo(() => alertsQuery.data ?? [], [alertsQuery.data]);
  const recentAudit = useMemo(() => auditQuery.data ?? [], [auditQuery.data]);

  const zoneNames = useMemo(() => new Map(zones.map((z) => [z.id, z.name])), [zones]);
  const subzoneNames = useMemo(() => new Map(subzones.map((s) => [s.id, s.name])), [subzones]);

  // Aggregate server cluster telemetry
  const clusterStats = useMemo(() => {
    const onlineNodes = nodes.filter((n) => n.status === 'online').length;
    const totalCores = nodes.reduce((sum, n) => sum + (n.os_info?.cpu_cores ?? 0), 0);
    const totalRamBytes = nodes.reduce(
      (sum, n) => sum + (n.os_info?.memory_total_bytes ?? 0),
      0,
    );
    const totalDiskBytes = nodes.reduce(
      (sum, n) => sum + (n.os_info?.disk_total_bytes ?? 0),
      0,
    );
    const freeDiskBytes = nodes.reduce(
      (sum, n) => sum + (n.os_info?.disk_free_bytes ?? 0),
      0,
    );
    const usedDiskBytes = Math.max(0, totalDiskBytes - freeDiskBytes);

    const allocatedRamBytes = scopedApps.reduce(
      (sum, a) => sum + (a.resources?.memory_mb ?? 0) * 1024 * 1024,
      0,
    );
    const allocatedCpuMillis = scopedApps.reduce(
      (sum, a) => sum + (a.resources?.cpu_millicores ?? 0),
      0,
    );

    const ramPct = totalRamBytes > 0 ? clampPct((allocatedRamBytes / totalRamBytes) * 100) : 0;
    const diskPct = totalDiskBytes > 0 ? clampPct((usedDiskBytes / totalDiskBytes) * 100) : 0;

    const activeApps = scopedApps.filter((a) => a.status === 'active').length;
    const stagingApps = scopedApps.filter((a) => Boolean(a.staging_of_app_id)).length;
    const criticalAlerts = alerts.filter((a) => a.severity === 'critical').length;

    return {
      onlineNodes,
      totalNodes: nodes.length,
      totalCores,
      totalRamBytes,
      allocatedRamBytes,
      allocatedCpuMillis,
      ramPct,
      totalDiskBytes,
      freeDiskBytes,
      usedDiskBytes,
      diskPct,
      activeApps,
      totalApps: scopedApps.length,
      stagingApps,
      alertCount: alerts.length,
      criticalAlerts,
    };
  }, [nodes, scopedApps, alerts]);

  const firstApp = scopedApps[0] ?? null;

  const renderDomainLink = (app: AppSpec) => {
    if (!app.primary_domain) {
      return <span className="font-mono text-xs text-slate-500">No domain</span>;
    }
    return (
      <a
        href={`http://${app.primary_domain}`}
        target="_blank"
        rel="noopener noreferrer"
        className="inline-flex max-w-[220px] items-center gap-1 font-mono text-xs text-sky-400 transition-colors hover:text-sky-300 hover:underline"
      >
        <Globe className="h-3 w-3 shrink-0" aria-hidden="true" />
        <span className="truncate">{app.primary_domain}</span>
        <ExternalLink className="h-2.5 w-2.5 shrink-0 opacity-75" aria-hidden="true" />
      </a>
    );
  };

  return (
    <div className="space-y-6">
      {/* Executive Welcome + Quick-Action Bar */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-slate-800/90 bg-slate-900/75 p-5 shadow-sm">
        <div>
          <div className="flex items-center gap-2">
            <span className="inline-flex h-2 w-2 rounded-full bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.7)]" />
            <span className="font-mono text-[11px] font-medium uppercase tracking-wider text-emerald-400">
              Control Plane Operational
            </span>
          </div>
          <h2 className="mt-1 text-xl font-semibold tracking-tight text-slate-50">
            Executive Infrastructure Dashboard
          </h2>
          <p className="mt-0.5 text-sm text-slate-400">
            Live host capacity, hosted site fleet, active incident alerts, and recent security audit
            activity.
          </p>
        </div>

        {/* Quick-Action Bar */}
        <div
          role="toolbar"
          aria-label="Quick Actions"
          className="flex flex-wrap items-center gap-2"
        >
          <Button
            variant="primary"
            size="sm"
            leftIcon={<Sparkles className="h-3.5 w-3.5" aria-hidden="true" />}
            onClick={() => onNavigatePath('/wizard')}
          >
            New Site/App
          </Button>
          <Button
            variant="secondary"
            size="sm"
            leftIcon={<FolderOpen className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />}
            onClick={() =>
              firstApp ? onSelectApp(firstApp.id, 'files') : onNavigatePath('/files')
            }
          >
            Open File Manager
          </Button>
          <Button
            variant="secondary"
            size="sm"
            leftIcon={<Terminal className="h-3.5 w-3.5 text-indigo-400" aria-hidden="true" />}
            onClick={() =>
              firstApp ? onSelectApp(firstApp.id, 'access') : onNavigatePath('/access')
            }
          >
            Manage SSH/FTP
          </Button>
          {effectiveScope.canViewAdminTabs ? (
            <Button
              variant="secondary"
              size="sm"
              leftIcon={<Cpu className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />}
              onClick={() => onNavigatePath('/runtimes')}
            >
              Install Runtime
            </Button>
          ) : (
            <Button
              variant="secondary"
              size="sm"
              leftIcon={<KeyRound className="h-3.5 w-3.5 text-amber-400" aria-hidden="true" />}
              onClick={() => onNavigatePath('/audit')}
            >
              API Keys
            </Button>
          )}
        </div>
      </div>

      <ErrorBanner error={appsQuery.error} />

      {/* Live Server Health Strip */}
      <section aria-label="Server Health Summary" className="grid gap-3.5 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
        {/* Nodes Online */}
        <div className="rounded-xl border border-slate-800/90 bg-slate-900/75 p-4 shadow-sm">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span className="font-medium">Nodes Online</span>
            <Server className="h-4 w-4 text-sky-400" aria-hidden="true" />
          </div>
          <div className="hp-num mt-2 flex items-baseline gap-1.5 font-mono text-2xl font-semibold text-slate-50">
            {clusterStats.totalNodes > 0 ? (
              <>
                <span>{clusterStats.onlineNodes}</span>
                <span className="text-sm font-normal text-slate-500">
                  / {clusterStats.totalNodes}
                </span>
              </>
            ) : (
              <span className="text-base text-slate-300">Scoped</span>
            )}
          </div>
          <div className="mt-2 flex items-center justify-between gap-2 text-[11px] text-slate-500">
            <span className="truncate">
              {clusterStats.totalNodes > 0 ? 'mTLS fleet heartbeats' : 'Tenant scope active'}
            </span>
            {effectiveScope.canViewAdminTabs && (
              <button
                type="button"
                onClick={() => onNavigatePath('/nodes')}
                className="shrink-0 whitespace-nowrap font-medium text-sky-400 hover:text-sky-300"
              >
                Nodes →
              </button>
            )}
          </div>
        </div>

        {/* CPU Cores */}
        <div className="rounded-xl border border-slate-800/90 bg-slate-900/75 p-4 shadow-sm">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span className="font-medium">CPU Cores</span>
            <Cpu className="h-4 w-4 text-indigo-400" aria-hidden="true" />
          </div>
          <div className="hp-num mt-2 font-mono text-2xl font-semibold text-slate-50">
            {clusterStats.totalCores > 0
              ? `${clusterStats.totalCores} vCPU`
              : `${(clusterStats.allocatedCpuMillis / 1000).toFixed(1)} vCPU`}
          </div>
          <div className="hp-num mt-2 font-mono text-[11px] text-slate-500">
            {(clusterStats.allocatedCpuMillis / 1000).toFixed(1)} cores allocated to apps
          </div>
        </div>

        {/* RAM Usage Bar */}
        <div className="rounded-xl border border-slate-800/90 bg-slate-900/75 p-4 shadow-sm">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span className="font-medium">RAM Allocation</span>
            <MemoryStick className="h-4 w-4 text-emerald-400" aria-hidden="true" />
          </div>
          <div className="hp-num mt-2 whitespace-nowrap font-mono text-2xl font-semibold text-slate-50">
            {clusterStats.totalRamBytes > 0
              ? `${clusterStats.ramPct}%`
              : formatGiB(clusterStats.allocatedRamBytes)}
          </div>
          <div className="hp-num mt-1 truncate font-mono text-[11px] text-slate-400">
            {clusterStats.totalRamBytes > 0
              ? `${formatGiB(clusterStats.allocatedRamBytes)} / ${formatGiB(clusterStats.totalRamBytes)}`
              : 'reserved'}
          </div>
          <div
            role="progressbar"
            aria-label="Cluster RAM allocation"
            aria-valuenow={clusterStats.ramPct}
            aria-valuemin={0}
            aria-valuemax={100}
            className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-800"
          >
            <div
              className={`h-full rounded-full transition-all ${barTone(clusterStats.ramPct)}`}
              style={{ width: `${Math.max(clusterStats.ramPct, clusterStats.allocatedRamBytes > 0 ? 4 : 0)}%` }}
            />
          </div>
        </div>

        {/* Disk Free/Total Bar */}
        <div className="rounded-xl border border-slate-800/90 bg-slate-900/75 p-4 shadow-sm">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span className="font-medium">Disk Storage</span>
            <HardDrive className="h-4 w-4 text-amber-400" aria-hidden="true" />
          </div>
          <div className="hp-num mt-2 whitespace-nowrap font-mono text-2xl font-semibold text-slate-50">
            {clusterStats.totalDiskBytes > 0 ? `${formatGiB(clusterStats.freeDiskBytes)}` : '—'}
          </div>
          <div className="hp-num mt-1 truncate font-mono text-[11px] text-slate-400">
            {clusterStats.totalDiskBytes > 0
              ? `free of ${formatGiB(clusterStats.totalDiskBytes)}`
              : 'awaiting node telemetry'}
          </div>
          <div
            role="progressbar"
            aria-label="Cluster disk utilization"
            aria-valuenow={clusterStats.diskPct}
            aria-valuemin={0}
            aria-valuemax={100}
            className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-800"
          >
            <div
              className={`h-full rounded-full transition-all ${barTone(clusterStats.diskPct)}`}
              style={{ width: `${clusterStats.diskPct}%` }}
            />
          </div>
        </div>

        {/* Active Apps Count */}
        <div className="rounded-xl border border-slate-800/90 bg-slate-900/75 p-4 shadow-sm">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span className="font-medium">Active Apps</span>
            <Box className="h-4 w-4 text-sky-400" aria-hidden="true" />
          </div>
          <div className="hp-num mt-2 flex items-baseline gap-1.5 font-mono text-2xl font-semibold text-slate-50">
            <span>{clusterStats.activeApps}</span>
            <span className="text-sm font-normal text-slate-500">/ {clusterStats.totalApps}</span>
          </div>
          <div className="hp-num mt-2 flex items-center justify-between text-[11px] text-slate-500">
            <span>{clusterStats.stagingApps} staging clone{clusterStats.stagingApps === 1 ? '' : 's'}</span>
            <button
              type="button"
              onClick={() => onNavigatePath('/apps')}
              className="font-medium text-sky-400 hover:text-sky-300"
            >
              Fleet →
            </button>
          </div>
        </div>

        {/* Active Alerts Count */}
        <button
          type="button"
          onClick={() => onNavigatePath('/observability')}
          className={`rounded-xl border p-4 text-left shadow-sm transition-colors ${
            clusterStats.criticalAlerts > 0
              ? 'border-rose-500/45 bg-rose-950/25 hover:border-rose-500/70'
              : clusterStats.alertCount > 0
                ? 'border-amber-500/40 bg-amber-950/20 hover:border-amber-500/65'
                : 'border-slate-800/90 bg-slate-900/75 hover:border-slate-700'
          }`}
        >
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span className="font-medium">Active Alerts</span>
            <Bell
              className={`h-4 w-4 ${
                clusterStats.criticalAlerts > 0
                  ? 'text-rose-400'
                  : clusterStats.alertCount > 0
                    ? 'text-amber-400'
                    : 'text-emerald-400'
              }`}
              aria-hidden="true"
            />
          </div>
          <div className="hp-num mt-2 font-mono text-2xl font-semibold text-slate-50">
            {clusterStats.alertCount}
          </div>
          <div className="mt-2 text-[11px]">
            {clusterStats.alertCount === 0 ? (
              <span className="inline-flex items-center gap-1 text-emerald-400">
                <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
                All systems nominal
              </span>
            ) : (
              <span className="inline-flex items-center gap-1 text-amber-300">
                <AlertTriangle className="h-3 w-3" aria-hidden="true" />
                {clusterStats.criticalAlerts} critical firing
              </span>
            )}
          </div>
        </button>
      </section>

      {/* Main Split: Site Fleet (8 cols) + Alerts & Audit Side Panel (4 cols) */}
      <div className="grid gap-6 xl:grid-cols-12">
        {/* Site Fleet Section */}
        <section
          aria-label="Site Fleet"
          className="space-y-4 rounded-2xl border border-slate-800/90 bg-slate-900/75 p-5 shadow-sm xl:col-span-8"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-base font-semibold tracking-tight text-slate-100">
                Hosted Sites &amp; Applications
              </h3>
              <p className="text-xs text-slate-400">
                Instant access to site controls, filesystem, SSH/SFTP, and live telemetry.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div className="relative">
                <Search
                  className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500"
                  aria-hidden="true"
                />
                <input
                  type="search"
                  aria-label="Filter dashboard sites"
                  value={fleetFilter}
                  onChange={(e) => setFleetFilter(e.target.value)}
                  placeholder="Filter sites…"
                  className="h-8 w-44 rounded-lg border border-slate-700/80 bg-slate-950/90 pl-8 pr-2.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none sm:w-52"
                />
              </div>

              <div
                role="group"
                aria-label="Fleet layout"
                className="inline-flex rounded-lg border border-slate-800 bg-slate-950 p-0.5"
              >
                <button
                  type="button"
                  onClick={() => setFleetView('table')}
                  aria-pressed={fleetView === 'table'}
                  aria-label="Table view"
                  className={`rounded-md p-1.5 transition-colors ${
                    fleetView === 'table'
                      ? 'bg-slate-800 text-sky-300'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <List className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  onClick={() => setFleetView('cards')}
                  aria-pressed={fleetView === 'cards'}
                  aria-label="Card view"
                  className={`rounded-md p-1.5 transition-colors ${
                    fleetView === 'cards'
                      ? 'bg-slate-800 text-sky-300'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <LayoutGrid className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            </div>
          </div>

          {appsQuery.isLoading ? (
            <div className="grid gap-3 md:grid-cols-2">
              <SkeletonCard rows={3} />
              <SkeletonCard rows={3} />
            </div>
          ) : filteredApps.length === 0 ? (
            <EmptyState
              icon={<Box className="h-5 w-5" aria-hidden="true" />}
              title="No sites or apps in active scope"
              description="Deploy a PHP, Node.js, Python, Go, ASP.NET Core, Static, or Reverse Proxy site with the 10-step wizard."
              action={
                <Button
                  variant="primary"
                  size="sm"
                  leftIcon={<Sparkles className="h-3.5 w-3.5" aria-hidden="true" />}
                  onClick={() => onNavigatePath('/wizard')}
                >
                  Launch Creation Wizard
                </Button>
              }
            />
          ) : fleetView === 'table' ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                    <th className="pb-2.5 pr-3">Site / Domain</th>
                    <th className="pb-2.5 pr-3">Runtime</th>
                    <th className="pb-2.5 pr-3">Resources</th>
                    <th className="pb-2.5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {filteredApps.map((app) => {
                    const runtimeTone =
                      RUNTIME_BADGE_TONES[app.provider_id] ??
                      'border-slate-700 bg-slate-800 text-slate-300';
                    return (
                      <tr
                        key={app.id}
                        className="group transition-colors hover:bg-slate-800/35"
                      >
                        <td className="py-3 pr-3">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <button
                              type="button"
                              onClick={() => onSelectApp(app.id)}
                              className="text-left text-sm font-semibold text-slate-100 transition-colors hover:text-sky-300"
                            >
                              {app.name}
                            </button>
                            <StatusBadge status={app.status} />
                            {app.staging_of_app_id && (
                              <StatusBadge status="provisioning" label="Staging" />
                            )}
                          </div>
                          <div className="mt-1 flex flex-wrap items-center gap-1.5">
                            {renderDomainLink(app)}
                            {app.port && (
                              <span className="hp-num rounded bg-slate-800/80 px-1.5 py-0.2 font-mono text-[10px] text-slate-400">
                                :{app.port}
                              </span>
                            )}
                          </div>
                        </td>

                        <td className="py-3 pr-3">
                          <span
                            className={`inline-flex items-center whitespace-nowrap rounded-md border px-2 py-0.5 font-mono text-[11px] font-medium ${runtimeTone}`}
                          >
                            {app.provider_id}
                            {app.runtime_version ? ` ${app.runtime_version}` : ''}
                          </span>
                        </td>

                        <td className="hp-num whitespace-nowrap py-3 pr-3 font-mono text-[11px] text-slate-400">
                          <div>
                            {app.resources.cpu_millicores}m · {app.resources.memory_mb} MB
                          </div>
                          <div className="text-slate-500">{app.resources.disk_gb} GB Disk</div>
                        </td>

                        <td className="whitespace-nowrap py-3 text-right">
                          <div className="inline-flex items-center justify-end gap-1">
                            <button
                              type="button"
                              onClick={() => onSelectApp(app.id, 'files')}
                              aria-label={`Files for ${app.name}`}
                              className="rounded-md border border-slate-800 bg-slate-950/70 px-2 py-1 text-[11px] font-medium text-slate-300 transition-colors hover:border-slate-700 hover:bg-slate-800 hover:text-slate-100"
                            >
                              Files
                            </button>
                            <button
                              type="button"
                              onClick={() => onSelectApp(app.id, 'access')}
                              aria-label={`SSH/FTP for ${app.name}`}
                              className="rounded-md border border-slate-800 bg-slate-950/70 px-2 py-1 text-[11px] font-medium text-slate-300 transition-colors hover:border-slate-700 hover:bg-slate-800 hover:text-slate-100"
                            >
                              SSH
                            </button>
                            <button
                              type="button"
                              onClick={() => onSelectApp(app.id, 'telemetry')}
                              aria-label={`Logs for ${app.name}`}
                              className="rounded-md border border-slate-800 bg-slate-950/70 px-2 py-1 text-[11px] font-medium text-slate-300 transition-colors hover:border-slate-700 hover:bg-slate-800 hover:text-slate-100"
                            >
                              Logs
                            </button>
                            <button
                              type="button"
                              onClick={() => onSelectApp(app.id)}
                              className="inline-flex items-center gap-1 rounded-md border border-sky-500/35 bg-sky-500/12 px-2.5 py-1 text-[11px] font-semibold text-sky-300 transition-colors hover:bg-sky-500/20"
                            >
                              Manage
                              <ArrowRight className="h-3 w-3" aria-hidden="true" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="grid gap-3.5 sm:grid-cols-2">
              {filteredApps.map((app) => {
                const zoneLabel = zoneNames.get(app.zone_id) ?? app.zone_id;
                const subLabel = app.subzone_id
                  ? (subzoneNames.get(app.subzone_id) ?? app.subzone_id)
                  : null;
                const runtimeTone =
                  RUNTIME_BADGE_TONES[app.provider_id] ??
                  'border-slate-700 bg-slate-800 text-slate-300';
                return (
                  <article
                    key={app.id}
                    className="flex flex-col justify-between rounded-xl border border-slate-800/90 bg-slate-950/60 p-4 transition-colors hover:border-slate-700"
                  >
                    <div className="space-y-2.5">
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <h4 className="truncate text-sm font-semibold text-slate-100">
                            {app.name}
                          </h4>
                          <div className="truncate font-mono text-[11px] text-slate-500">
                            {subLabel ? `${zoneLabel} / ${subLabel}` : zoneLabel}
                          </div>
                        </div>
                        <StatusBadge status={app.status} />
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5">
                        <span
                          className={`rounded-md border px-2 py-0.5 font-mono text-[11px] ${runtimeTone}`}
                        >
                          {app.provider_id}
                          {app.runtime_version ? ` ${app.runtime_version}` : ''}
                        </span>
                        {app.port && (
                          <span className="hp-num rounded-md border border-slate-800 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                            :{app.port}
                          </span>
                        )}
                      </div>

                      <div>{renderDomainLink(app)}</div>

                      <div className="hp-num font-mono text-[11px] text-slate-500">
                        {app.resources.cpu_millicores}m CPU · {app.resources.memory_mb} MB RAM ·{' '}
                        {app.resources.disk_gb} GB
                      </div>
                    </div>

                    <div className="mt-3.5 flex flex-wrap items-center justify-between gap-1.5 border-t border-slate-800/80 pt-3">
                      <div className="flex items-center gap-1">
                        <button
                          type="button"
                          onClick={() => onSelectApp(app.id, 'files')}
                          className="rounded border border-slate-800 bg-slate-900 px-2 py-1 text-[11px] text-slate-300 hover:bg-slate-800"
                        >
                          Files
                        </button>
                        <button
                          type="button"
                          onClick={() => onSelectApp(app.id, 'access')}
                          className="rounded border border-slate-800 bg-slate-900 px-2 py-1 text-[11px] text-slate-300 hover:bg-slate-800"
                        >
                          SSH/FTP
                        </button>
                        <button
                          type="button"
                          onClick={() => onSelectApp(app.id, 'telemetry')}
                          className="rounded border border-slate-800 bg-slate-900 px-2 py-1 text-[11px] text-slate-300 hover:bg-slate-800"
                        >
                          Logs
                        </button>
                      </div>
                      <button
                        type="button"
                        onClick={() => onSelectApp(app.id)}
                        className="inline-flex items-center gap-1 text-xs font-semibold text-sky-400 hover:text-sky-300"
                      >
                        Manage
                        <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                    </div>
                  </article>
                );
              })}
            </div>
          )}
        </section>

        {/* Right Side Panel: Active Alerts + Recent Audit Activity */}
        <div className="space-y-6 xl:col-span-4">
          {/* Active Alerts Card */}
          <section
            aria-label="Dashboard Active Alerts"
            className="rounded-2xl border border-slate-800/90 bg-slate-900/75 p-5 shadow-sm"
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Activity className="h-4 w-4 text-rose-400" aria-hidden="true" />
                <h3 className="text-sm font-semibold text-slate-100">Active Alerts</h3>
              </div>
              <button
                type="button"
                onClick={() => onNavigatePath('/observability')}
                className="text-xs font-medium text-sky-400 hover:text-sky-300"
              >
                Observability →
              </button>
            </div>

            <div className="mt-3.5 space-y-2.5">
              {alerts.length === 0 ? (
                <div className="flex items-center gap-2.5 rounded-xl border border-emerald-500/25 bg-emerald-500/5 px-3.5 py-3 text-xs text-emerald-300">
                  <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>No active incidents or alert rules firing.</span>
                </div>
              ) : (
                alerts.slice(0, 5).map((alert) => (
                  <div
                    key={alert.id}
                    className="rounded-xl border border-slate-800 bg-slate-950/70 p-3"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <StatusBadge status={alert.severity} />
                      <span className="hp-num font-mono text-[10px] text-slate-500">
                        {formatShortTime(alert.fired_at)}
                      </span>
                    </div>
                    <p className="mt-1.5 text-xs font-medium text-slate-200">{alert.summary}</p>
                    {alert.app_id && (
                      <button
                        type="button"
                        onClick={() => onSelectApp(alert.app_id!, 'telemetry')}
                        className="mt-1.5 font-mono text-[11px] text-sky-400 hover:underline"
                      >
                        Inspect app {alert.app_id} →
                      </button>
                    )}
                  </div>
                ))
              )}
            </div>
          </section>

          {/* Recent Audit Activity Card */}
          <section
            aria-label="Recent Audit Activity"
            className="rounded-2xl border border-slate-800/90 bg-slate-900/75 p-5 shadow-sm"
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-4 w-4 text-sky-400" aria-hidden="true" />
                <h3 className="text-sm font-semibold text-slate-100">Recent Audit Activity</h3>
              </div>
              <button
                type="button"
                onClick={() => onNavigatePath('/audit')}
                className="text-xs font-medium text-sky-400 hover:text-sky-300"
              >
                Full Log →
              </button>
            </div>

            <div className="mt-3.5 space-y-2.5">
              {auditQuery.isLoading ? (
                <div className="text-xs text-slate-500">Loading audit events…</div>
              ) : recentAudit.length === 0 ? (
                <div className="rounded-xl border border-dashed border-slate-800 px-3.5 py-5 text-center text-xs text-slate-500">
                  No recent audit events recorded.
                </div>
              ) : (
                <ul className="space-y-2">
                  {recentAudit.slice(0, 6).map((entry) => (
                    <li
                      key={entry.id}
                      className="rounded-xl border border-slate-800/80 bg-slate-950/60 px-3 py-2.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="truncate font-mono text-[11px] font-semibold text-sky-300">
                          {entry.action}
                        </span>
                        <span className="hp-num shrink-0 font-mono text-[10px] text-slate-500">
                          {formatShortTime(entry.created_at)}
                        </span>
                      </div>
                      <div className="mt-1 flex flex-wrap items-center justify-between gap-1 text-[11px] text-slate-400">
                        <span className="truncate">
                          {entry.actor_email || entry.actor_user_id || 'system'}
                        </span>
                        {entry.resource_type && (
                          <span className="font-mono text-[10px] text-slate-500">
                            {entry.resource_type}
                            {entry.resource_id ? `:${entry.resource_id.slice(0, 8)}` : ''}
                          </span>
                        )}
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
