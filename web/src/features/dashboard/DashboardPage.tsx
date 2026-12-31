import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  AlertTriangle,
  ArrowRight,
  Box,
  ExternalLink,
  FolderOpen,
  Globe,
  LayoutGrid,
  List,
  Plus,
  Search,
  Terminal,
} from 'lucide-react';
import { api, ApiError } from '../../lib/api';
import { formatCPU, formatMemory } from '../../lib/formatters';
import { queryKeys } from '../../lib/queryClient';
import { matchesActiveScope, useScope } from '../../lib/scope';
import type { AppSpec, NodeInfo } from '../../lib/types';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';
import { Button, Card, EmptyState, SkeletonCard } from '../../components/ui';
import { Slot } from '../../core/extensions';
import { formatRuntimeLabel } from '../apps/siteTabs';

export interface DashboardPageProps {
  onSelectApp: (appId: string, tab?: string) => void;
  onNavigatePath: (path: string) => void;
}

function bytesToMb(bytes: number): number {
  if (!Number.isFinite(bytes) || bytes <= 0) return 0;
  return bytes / (1024 * 1024);
}

function clampPct(value: number): number {
  if (!Number.isFinite(value)) return 0;
  return Math.max(0, Math.min(100, Math.round(value)));
}

function barTone(pct: number): string {
  if (pct >= 85) return 'bg-rose-500';
  if (pct >= 70) return 'bg-amber-500';
  return 'bg-[var(--hp-accent)]';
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
        formatRuntimeLabel(app.provider_id, app.runtime_version).toLowerCase().includes(q) ||
        (app.primary_domain?.toLowerCase().includes(q) ?? false),
    );
  }, [scopedApps, fleetFilter]);

  const nodes = useMemo(() => nodesQuery.data ?? [], [nodesQuery.data]);
  const alerts = useMemo(() => alertsQuery.data ?? [], [alertsQuery.data]);

  const zoneNames = useMemo(() => new Map(zones.map((z) => [z.id, z.name])), [zones]);
  const subzoneNames = useMemo(() => new Map(subzones.map((s) => [s.id, s.name])), [subzones]);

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

    const allocatedRamMb = scopedApps.reduce(
      (sum, a) => sum + (a.resources?.memory_mb ?? 0),
      0,
    );
    const allocatedCpuMillis = scopedApps.reduce(
      (sum, a) => sum + (a.resources?.cpu_millicores ?? 0),
      0,
    );

    const totalRamMb = bytesToMb(totalRamBytes);
    const totalDiskMb = bytesToMb(totalDiskBytes);
    const freeDiskMb = bytesToMb(freeDiskBytes);

    const ramPct = totalRamMb > 0 ? clampPct((allocatedRamMb / totalRamMb) * 100) : 0;
    const diskPct = totalDiskBytes > 0 ? clampPct((usedDiskBytes / totalDiskBytes) * 100) : 0;

    const activeApps = scopedApps.filter((a) => a.status === 'active').length;
    const stagingApps = scopedApps.filter((a) => Boolean(a.staging_of_app_id)).length;
    const criticalAlerts = alerts.filter((a) => a.severity === 'critical').length;

    return {
      onlineNodes,
      totalNodes: nodes.length,
      totalCores,
      totalRamMb,
      allocatedRamMb,
      allocatedCpuMillis,
      ramPct,
      totalDiskMb,
      freeDiskMb,
      hasDiskTelemetry: totalDiskBytes > 0,
      hasNodeTelemetry: totalCores > 0 || totalRamBytes > 0,
      diskPct,
      activeApps,
      totalApps: scopedApps.length,
      stagingApps,
      alertCount: alerts.length,
      criticalAlerts,
    };
  }, [nodes, scopedApps, alerts]);

  const renderDomainLink = (app: AppSpec) => {
    if (!app.primary_domain) {
      return <span className="text-xs text-[var(--hp-text-muted)]">No domain assigned</span>;
    }
    return (
      <a
        href={`http://${app.primary_domain}`}
        target="_blank"
        rel="noopener noreferrer"
        className="inline-flex max-w-[260px] items-center gap-1.5 text-xs text-[var(--hp-text-secondary)] transition-colors hover:text-[var(--hp-accent-text)] hover:underline"
      >
        <Globe className="h-3 w-3 shrink-0 opacity-75" aria-hidden="true" />
        <span className="truncate font-mono">{app.primary_domain}</span>
        <ExternalLink className="h-2.5 w-2.5 shrink-0 opacity-60" aria-hidden="true" />
      </a>
    );
  };

  return (
    <div className="space-y-6">
      {/* Quiet Greeting Header + Single Primary CTA */}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="text-xs font-medium text-[var(--hp-text-secondary)]">Welcome back</p>
          <h2 className="mt-1 text-2xl font-semibold tracking-tight text-[var(--hp-text-strong)]">
            Your Infrastructure
          </h2>
        </div>

        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={() => onNavigatePath('/audit')}
            className="inline-flex items-center gap-1 text-xs font-medium text-[var(--hp-text-secondary)] transition-colors hover:text-[var(--hp-text-strong)]"
          >
            View activity
            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </button>

          <Button
            variant="primary"
            size="md"
            leftIcon={<Plus className="h-4 w-4" aria-hidden="true" />}
            onClick={() => onNavigatePath('/wizard')}
          >
            New Site
          </Button>
        </div>
      </div>

      <ErrorBanner error={appsQuery.error} />

      {/* Calm Alert Callout Banner — rendered ONLY when active alerts exist */}
      {alerts.length > 0 && (
        <div
          role="status"
          aria-label="Active infrastructure alerts"
          className={`flex flex-wrap items-center justify-between gap-3 rounded-xl border px-4 py-3.5 ${
            clusterStats.criticalAlerts > 0
              ? 'border-rose-500/30 bg-rose-500/8'
              : 'border-amber-500/30 bg-amber-500/8'
          }`}
        >
          <div className="flex min-w-0 items-start gap-3">
            <AlertTriangle
              className={`mt-0.5 h-4 w-4 shrink-0 ${
                clusterStats.criticalAlerts > 0 ? 'text-rose-500' : 'text-amber-500'
              }`}
              aria-hidden="true"
            />
            <div className="min-w-0">
              <p className="text-sm font-medium text-[var(--hp-text-strong)]">
                {alerts.length === 1
                  ? '1 active alert requires attention'
                  : `${alerts.length} active alerts require attention`}
              </p>
              <p className="mt-0.5 truncate text-xs text-[var(--hp-text-secondary)]">
                {alerts[0].summary}
                {alerts.length > 1 ? ` (+${alerts.length - 1} more)` : ''}
              </p>
            </div>
          </div>

          <Button
            variant="secondary"
            size="xs"
            rightIcon={<ArrowRight className="h-3 w-3" aria-hidden="true" />}
            onClick={() => onNavigatePath('/observability')}
          >
            Review in Monitoring
          </Button>
        </div>
      )}

      {/* One Calm 4-Column Health Strip */}
      <section
        aria-label="Server Health Summary"
        className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4"
      >
        {/* 1. Sites Running */}
        <Card padded={false} className="p-5">
          <div className="text-xs font-medium text-[var(--hp-text-secondary)]">Sites Running</div>
          <div className="hp-num mt-2 flex items-baseline gap-1.5 text-2xl font-semibold tracking-tight text-[var(--hp-text-strong)]">
            <span>{clusterStats.activeApps}</span>
            <span className="text-sm font-normal text-[var(--hp-text-muted)]">
              / {clusterStats.totalApps}
            </span>
          </div>
          <div className="mt-3 flex items-center justify-between gap-2 text-xs text-[var(--hp-text-secondary)]">
            <span>
              {clusterStats.stagingApps > 0
                ? `${clusterStats.stagingApps} staging clone${clusterStats.stagingApps === 1 ? '' : 's'}`
                : 'Active in scope'}
            </span>
            <button
              type="button"
              onClick={() => onNavigatePath('/apps')}
              className="font-medium text-[var(--hp-accent-text)] hover:underline"
            >
              All sites →
            </button>
          </div>
        </Card>

        {/* 2. CPU & RAM */}
        <Card padded={false} className="p-5">
          <div className="text-xs font-medium text-[var(--hp-text-secondary)]">CPU &amp; RAM</div>
          <div className="hp-num mt-2 text-2xl font-semibold tracking-tight text-[var(--hp-text-strong)]">
            {clusterStats.hasNodeTelemetry
              ? `${clusterStats.totalCores} vCPU · ${formatMemory(clusterStats.totalRamMb)}`
              : `${formatCPU(clusterStats.allocatedCpuMillis)} · ${formatMemory(clusterStats.allocatedRamMb)}`}
          </div>
          <div className="hp-num mt-1.5 text-xs text-[var(--hp-text-secondary)]">
            {clusterStats.hasNodeTelemetry
              ? `${formatCPU(clusterStats.allocatedCpuMillis)} & ${formatMemory(clusterStats.allocatedRamMb)} allocated`
              : 'Allocated across hosted sites'}
          </div>
          {clusterStats.hasNodeTelemetry && (
            <div
              role="progressbar"
              aria-label="Cluster RAM allocation"
              aria-valuenow={clusterStats.ramPct}
              aria-valuemin={0}
              aria-valuemax={100}
              className="mt-3 h-1.5 w-full overflow-hidden rounded-full bg-[var(--hp-subtle)]"
            >
              <div
                className={`h-full rounded-full transition-all ${barTone(clusterStats.ramPct)}`}
                style={{
                  width: `${Math.max(clusterStats.ramPct, clusterStats.allocatedRamMb > 0 ? 4 : 0)}%`,
                }}
              />
            </div>
          )}
        </Card>

        {/* 3. Disk Free */}
        <Card padded={false} className="p-5">
          <div className="text-xs font-medium text-[var(--hp-text-secondary)]">Disk Free</div>
          <div className="hp-num mt-2 text-2xl font-semibold tracking-tight text-[var(--hp-text-strong)]">
            {clusterStats.hasDiskTelemetry ? formatMemory(clusterStats.freeDiskMb) : '—'}
          </div>
          <div className="hp-num mt-1.5 text-xs text-[var(--hp-text-secondary)]">
            {clusterStats.hasDiskTelemetry
              ? `free of ${formatMemory(clusterStats.totalDiskMb)}`
              : 'Host telemetry unavailable'}
          </div>
          {clusterStats.hasDiskTelemetry && (
            <div
              role="progressbar"
              aria-label="Cluster disk utilization"
              aria-valuenow={clusterStats.diskPct}
              aria-valuemin={0}
              aria-valuemax={100}
              className="mt-3 h-1.5 w-full overflow-hidden rounded-full bg-[var(--hp-subtle)]"
            >
              <div
                className={`h-full rounded-full transition-all ${barTone(clusterStats.diskPct)}`}
                style={{ width: `${clusterStats.diskPct}%` }}
              />
            </div>
          )}
        </Card>

        {/* 4. System Status */}
        <Card padded={false} className="p-5">
          <div className="text-xs font-medium text-[var(--hp-text-secondary)]">System Status</div>
          <div className="mt-2.5 flex items-center gap-2">
            <span
              className={`h-2.5 w-2.5 shrink-0 rounded-full ${
                clusterStats.criticalAlerts > 0
                  ? 'bg-rose-500'
                  : clusterStats.alertCount > 0
                    ? 'bg-amber-500'
                    : 'bg-emerald-500'
              }`}
              aria-hidden="true"
            />
            <span className="text-lg font-semibold tracking-tight text-[var(--hp-text-strong)]">
              {clusterStats.alertCount === 0
                ? 'All healthy'
                : `${clusterStats.alertCount} alert${clusterStats.alertCount === 1 ? '' : 's'}`}
            </span>
          </div>
          <div className="mt-3 flex items-center justify-between gap-2 text-xs text-[var(--hp-text-secondary)]">
            <span className="truncate">
              {clusterStats.totalNodes > 0
                ? `${clusterStats.onlineNodes} of ${clusterStats.totalNodes} nodes online`
                : 'Monitoring active'}
            </span>
            <button
              type="button"
              onClick={() =>
                onNavigatePath(
                  clusterStats.alertCount > 0 || !effectiveScope.canViewAdminTabs
                    ? '/observability'
                    : '/nodes',
                )
              }
              className="shrink-0 font-medium text-[var(--hp-accent-text)] hover:underline"
            >
              {clusterStats.alertCount > 0 || !effectiveScope.canViewAdminTabs
                ? 'Monitoring →'
                : 'Nodes →'}
            </button>
          </div>
        </Card>

        {/* Extension Slot: dashboard.health_cards (renders nothing when empty) */}
        <Slot
          id="dashboard.health_cards"
          context={{ onNavigatePath }}
          onNavigatePath={onNavigatePath}
        />
      </section>

      {/* Full-Width Spacious Sites List */}
      <Card padded={false}>
        <section aria-label="Site Fleet">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--hp-border)] px-5 py-4 sm:px-6">
            <div className="flex items-center gap-2.5">
              <h3 className="text-[15px] font-semibold tracking-tight text-[var(--hp-text-strong)]">
                Hosted Sites
              </h3>
              <span className="hp-num rounded-full bg-[var(--hp-subtle)] px-2 py-0.5 text-xs font-medium text-[var(--hp-text-secondary)]">
                {scopedApps.length}
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div className="relative">
                <Search
                  className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--hp-text-muted)]"
                  aria-hidden="true"
                />
                <input
                  type="search"
                  aria-label="Filter dashboard sites"
                  value={fleetFilter}
                  onChange={(e) => setFleetFilter(e.target.value)}
                  placeholder="Search sites or domains…"
                  className="h-8 w-48 rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] pl-8 pr-3 text-xs text-[var(--hp-text-strong)] placeholder:text-[var(--hp-text-muted)] focus:border-[var(--hp-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--hp-ring)] sm:w-56"
                />
              </div>

              <div
                role="group"
                aria-label="Fleet layout"
                className="inline-flex rounded-lg border border-[var(--hp-border)] bg-[var(--hp-subtle)] p-0.5"
              >
                <button
                  type="button"
                  onClick={() => setFleetView('table')}
                  aria-pressed={fleetView === 'table'}
                  aria-label="Table view"
                  className={`rounded-md p-1.5 transition-colors ${
                    fleetView === 'table'
                      ? 'bg-[var(--hp-surface)] text-[var(--hp-text-strong)] shadow-[var(--hp-shadow-xs)]'
                      : 'text-[var(--hp-text-secondary)] hover:text-[var(--hp-text-strong)]'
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
                      ? 'bg-[var(--hp-surface)] text-[var(--hp-text-strong)] shadow-[var(--hp-shadow-xs)]'
                      : 'text-[var(--hp-text-secondary)] hover:text-[var(--hp-text-strong)]'
                  }`}
                >
                  <LayoutGrid className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            </div>
          </div>

          {appsQuery.isLoading ? (
            <div className="grid gap-4 p-5 sm:p-6 md:grid-cols-2">
              <SkeletonCard rows={3} />
              <SkeletonCard rows={3} />
            </div>
          ) : filteredApps.length === 0 ? (
            <div className="p-6">
              <EmptyState
                icon={<Box className="h-5 w-5" aria-hidden="true" />}
                title={
                  fleetFilter.trim()
                    ? 'No matching sites found'
                    : 'No sites deployed in active scope'
                }
                description={
                  fleetFilter.trim()
                    ? 'Try clearing your search filter or check another Zone/Subzone.'
                    : 'Create your first PHP, Node.js, Python, Go, ASP.NET Core, Static, or Reverse Proxy site.'
                }
                action={
                  <Button
                    variant="primary"
                    size="sm"
                    leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                    onClick={() => onNavigatePath('/wizard')}
                  >
                    New Site
                  </Button>
                }
              />
            </div>
          ) : fleetView === 'table' ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-[var(--hp-border)] bg-[var(--hp-elevated)] text-xs font-medium text-[var(--hp-text-secondary)]">
                    <th className="py-3 pl-5 pr-4 font-medium sm:pl-6">Site &amp; Domain</th>
                    <th className="py-3 pr-4 font-medium">Runtime</th>
                    <th className="py-3 pr-4 font-medium">Status</th>
                    <th className="hidden py-3 pr-4 font-medium md:table-cell">Resources</th>
                    <th className="py-3 pl-4 pr-5 text-right font-medium sm:pr-6">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--hp-border)]">
                  {filteredApps.map((app) => (
                    <tr
                      key={app.id}
                      className="transition-colors hover:bg-[var(--hp-elevated)]"
                    >
                      <td className="py-3.5 pl-5 pr-4 sm:pl-6">
                        <div className="flex flex-wrap items-center gap-2">
                          <button
                            type="button"
                            onClick={() => onSelectApp(app.id)}
                            className="text-left text-sm font-semibold text-[var(--hp-text-strong)] transition-colors hover:text-[var(--hp-accent-text)]"
                          >
                            {app.name}
                          </button>
                          {app.staging_of_app_id && (
                            <span className="rounded-md border border-[var(--hp-border)] bg-[var(--hp-subtle)] px-1.5 py-0.5 text-[11px] font-medium text-[var(--hp-text-secondary)]">
                              Staging
                            </span>
                          )}
                        </div>
                        <div className="mt-1">{renderDomainLink(app)}</div>
                      </td>

                      <td className="py-3.5 pr-4">
                        <span className="inline-flex items-center whitespace-nowrap rounded-md border border-[var(--hp-border)] bg-[var(--hp-subtle)] px-2 py-0.5 text-xs font-medium text-[var(--hp-text-secondary)]">
                          {formatRuntimeLabel(app.provider_id, app.runtime_version)}
                        </span>
                      </td>

                      <td className="py-3.5 pr-4">
                        <StatusBadge status={app.status} />
                      </td>

                      <td className="hp-num hidden whitespace-nowrap py-3.5 pr-4 text-xs text-[var(--hp-text-secondary)] md:table-cell">
                        {formatCPU(app.resources.cpu_millicores)} ·{' '}
                        {formatMemory(app.resources.memory_mb)}
                      </td>

                      <td className="whitespace-nowrap py-3.5 pl-4 pr-5 text-right sm:pr-6">
                        <div className="inline-flex items-center justify-end gap-1.5">
                          <Button
                            variant="ghost"
                            size="xs"
                            aria-label={`Files for ${app.name}`}
                            leftIcon={<FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />}
                            onClick={() => onSelectApp(app.id, 'files')}
                          >
                            Files
                          </Button>
                          <Button
                            variant="ghost"
                            size="xs"
                            aria-label={`Terminal for ${app.name}`}
                            leftIcon={<Terminal className="h-3.5 w-3.5" aria-hidden="true" />}
                            onClick={() => onSelectApp(app.id, 'access')}
                          >
                            Terminal
                          </Button>
                          <Button
                            variant="secondary"
                            size="xs"
                            rightIcon={<ArrowRight className="h-3 w-3" aria-hidden="true" />}
                            onClick={() => onSelectApp(app.id)}
                          >
                            Manage
                          </Button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="grid gap-4 p-5 sm:p-6 md:grid-cols-2 xl:grid-cols-3">
              {filteredApps.map((app) => {
                const zoneLabel = zoneNames.get(app.zone_id) ?? app.zone_id;
                const subLabel = app.subzone_id
                  ? (subzoneNames.get(app.subzone_id) ?? app.subzone_id)
                  : null;
                return (
                  <article
                    key={app.id}
                    className="flex flex-col justify-between rounded-xl border border-[var(--hp-border)] bg-[var(--hp-surface)] p-5 transition-colors hover:border-[var(--hp-border-strong)]"
                  >
                    <div className="space-y-3">
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <button
                            type="button"
                            onClick={() => onSelectApp(app.id)}
                            className="truncate text-left text-[15px] font-semibold text-[var(--hp-text-strong)] hover:text-[var(--hp-accent-text)]"
                          >
                            {app.name}
                          </button>
                          <div className="mt-0.5 truncate text-xs text-[var(--hp-text-secondary)]">
                            {subLabel ? `${zoneLabel} / ${subLabel}` : zoneLabel}
                          </div>
                        </div>
                        <StatusBadge status={app.status} />
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="rounded-md border border-[var(--hp-border)] bg-[var(--hp-subtle)] px-2 py-0.5 text-xs font-medium text-[var(--hp-text-secondary)]">
                          {formatRuntimeLabel(app.provider_id, app.runtime_version)}
                        </span>
                        {app.staging_of_app_id && (
                          <span className="rounded-md border border-[var(--hp-border)] bg-[var(--hp-subtle)] px-2 py-0.5 text-xs font-medium text-[var(--hp-text-secondary)]">
                            Staging
                          </span>
                        )}
                      </div>

                      <div>{renderDomainLink(app)}</div>

                      <div className="hp-num text-xs text-[var(--hp-text-secondary)]">
                        {formatCPU(app.resources.cpu_millicores)} ·{' '}
                        {formatMemory(app.resources.memory_mb)} · {app.resources.disk_gb} GB disk
                      </div>
                    </div>

                    <div className="mt-4 flex items-center justify-between gap-2 border-t border-[var(--hp-border)] pt-3.5">
                      <div className="flex items-center gap-1">
                        <Button
                          variant="ghost"
                          size="xs"
                          aria-label={`Files for ${app.name}`}
                          onClick={() => onSelectApp(app.id, 'files')}
                        >
                          Files
                        </Button>
                        <Button
                          variant="ghost"
                          size="xs"
                          aria-label={`Terminal for ${app.name}`}
                          onClick={() => onSelectApp(app.id, 'access')}
                        >
                          Terminal
                        </Button>
                      </div>
                      <Button
                        variant="secondary"
                        size="xs"
                        rightIcon={<ArrowRight className="h-3 w-3" aria-hidden="true" />}
                        onClick={() => onSelectApp(app.id)}
                      >
                        Manage
                      </Button>
                    </div>
                  </article>
                );
              })}
            </div>
          )}
        </section>
      </Card>

      {/* Extension Slot: dashboard.widgets (renders nothing when empty) */}
      <Slot
        id="dashboard.widgets"
        context={{ onNavigatePath }}
        onNavigatePath={onNavigatePath}
        className="grid gap-4 lg:grid-cols-2"
      />
    </div>
  );
}
