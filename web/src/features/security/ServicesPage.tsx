import { useEffect, useMemo, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Clock,
  Cpu,
  Play,
  RefreshCw,
  RotateCw,
  Search,
  Server,
  ShieldCheck,
  Square,
  Zap,
} from 'lucide-react';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';
import {
  Button,
  Card,
  CardContent,
  CardFooter,
  CardHeader,
  EmptyState,
  SkeletonCard,
  useToast,
} from '../../components/ui';
import { api } from '../../lib/api';
import { queryKeys } from '../../lib/queryClient';
import {
  securityApi,
  securityQueryKeys,
  type HostService,
  type HostServiceAction,
} from './securityApi';

function formatMemoryBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let val = bytes;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val >= 10 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`;
}

function formatUptime(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds <= 0) return '—';
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = Math.floor(seconds % 60);
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

function isServiceInstalled(svc: HostService): boolean {
  return svc.installed ?? svc.load_state !== 'not-found';
}

function isServiceProtectedStop(svc: HostService): boolean {
  return (
    svc.can_stop === false ||
    svc.protection_tier === 'core' ||
    svc.protection_tier === 'control_plane'
  );
}

function isServiceStarted(svc: HostService): boolean {
  return (
    svc.active_state === 'active' ||
    svc.active_state === 'activating' ||
    svc.active_state === 'reloading'
  );
}

function isServiceRunning(svc: HostService): boolean {
  return svc.active_state === 'active' || svc.active_state === 'reloading';
}

export function ServicesPage() {
  const toast = useToast();
  const queryClient = useQueryClient();

  const [selectedNodeId, setSelectedNodeId] = useState('');
  const [search, setSearch] = useState('');
  const [viewMode, setViewMode] = useState<'installed' | 'all'>('installed');
  const [pendingActions, setPendingActions] = useState<Record<string, HostServiceAction | undefined>>({});
  const [actionError, setActionError] = useState<unknown>(null);

  const nodesQuery = useQuery({
    queryKey: queryKeys.nodes.all,
    queryFn: () => api.nodes.list(),
  });

  const nodes = nodesQuery.data ?? [];

  useEffect(() => {
    if (!selectedNodeId && nodes.length > 0 && nodes[0]) {
      setSelectedNodeId(nodes[0].id);
    }
  }, [selectedNodeId, nodes]);

  // Live systemd services are strictly no-store; poll adaptively while tab is visible
  const servicesQuery = useQuery({
    queryKey: securityQueryKeys.services(selectedNodeId),
    queryFn: () => securityApi.listHostServices(selectedNodeId),
    enabled: Boolean(selectedNodeId),
    staleTime: 0,
    gcTime: 0,
    refetchInterval: 10_000,
    refetchIntervalInBackground: false,
  });

  const triggerServiceAction = async (service: string, action: HostServiceAction) => {
    if (!selectedNodeId) return;
    setActionError(null);
    setPendingActions((prev) => ({ ...prev, [service]: action }));
    try {
      const res = await securityApi.manageHostService(selectedNodeId, service, action);
      setActionError(null);
      toast.success(
        res.service?.deferred ? `Service ${action} scheduled` : `Service ${action} succeeded`,
        res.message || `${service} (${action}) completed`,
      );
      await queryClient.invalidateQueries({ queryKey: securityQueryKeys.services(selectedNodeId) });
    } catch (err) {
      setActionError(err);
    } finally {
      setPendingActions((prev) => {
        const next = { ...prev };
        delete next[service];
        return next;
      });
    }
  };

  const allServices = servicesQuery.data?.services ?? [];

  const installedServices = useMemo(
    () => allServices.filter((svc) => isServiceInstalled(svc)),
    [allServices],
  );

  const filteredServices = useMemo(() => {
    const base =
      viewMode === 'installed' && installedServices.length > 0 ? installedServices : allServices;
    const q = search.trim().toLowerCase();
    if (!q) return base;
    return base.filter(
      (svc) =>
        svc.name.toLowerCase().includes(q) ||
        svc.unit_name.toLowerCase().includes(q) ||
        (svc.description ?? '').toLowerCase().includes(q),
    );
  }, [allServices, installedServices, viewMode, search]);

  const activeCount = installedServices.filter((s) => s.active_state === 'active').length;
  const attentionCount = installedServices.filter(
    (s) => s.active_state === 'failed' || (s.enabled && s.active_state !== 'active'),
  ).length;

  return (
    <div className="space-y-6">
      {/* Page Header & Node Selector */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-[var(--hp-text-strong)]">
            Host Services
          </h1>
          <p className="mt-1 text-sm text-[var(--hp-text-secondary)]">
            Live systemd status, memory usage, uptime, and controls for allowlisted host daemons.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {allServices.length > 0 && (
            <div
              role="group"
              aria-label="Service visibility filter"
              className="inline-flex h-9 items-center rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] p-0.5 text-xs"
            >
              <button
                type="button"
                onClick={() => setViewMode('installed')}
                className={`rounded-md px-2.5 py-1 font-medium transition-colors ${
                  viewMode === 'installed'
                    ? 'bg-[var(--hp-elevated)] text-[var(--hp-text-strong)] shadow-xs'
                    : 'text-[var(--hp-text-secondary)] hover:text-[var(--hp-text-strong)]'
                }`}
              >
                Installed ({installedServices.length})
              </button>
              <button
                type="button"
                onClick={() => setViewMode('all')}
                className={`rounded-md px-2.5 py-1 font-medium transition-colors ${
                  viewMode === 'all'
                    ? 'bg-[var(--hp-elevated)] text-[var(--hp-text-strong)] shadow-xs'
                    : 'text-[var(--hp-text-secondary)] hover:text-[var(--hp-text-strong)]'
                }`}
              >
                All ({allServices.length})
              </button>
            </div>
          )}

          <div className="relative">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--hp-text-muted)]"
              aria-hidden="true"
            />
            <input
              type="search"
              aria-label="Filter services"
              placeholder="Filter services..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="h-9 rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] py-1.5 pl-8 pr-3 text-xs text-[var(--hp-text-strong)] placeholder:text-[var(--hp-text-muted)] focus:border-[var(--hp-accent)] focus:outline-none"
            />
          </div>

          <div className="flex items-center gap-2">
            <Server className="h-4 w-4 text-[var(--hp-text-secondary)]" aria-hidden="true" />
            <label htmlFor="services-node-selector" className="sr-only">
              Target Node
            </label>
            <select
              id="services-node-selector"
              aria-label="Target Node"
              value={selectedNodeId}
              onChange={(e) => {
                setSelectedNodeId(e.target.value);
                setActionError(null);
              }}
              disabled={nodes.length === 0}
              className="h-9 min-w-[210px] rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 text-xs font-medium text-[var(--hp-text-strong)] focus:border-[var(--hp-accent)] focus:outline-none disabled:opacity-50"
            >
              {nodes.length === 0 ? (
                <option value="">No nodes enrolled</option>
              ) : (
                nodes.map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.name} ({n.status})
                  </option>
                ))
              )}
            </select>
          </div>

          <Button
            variant="secondary"
            size="sm"
            disabled={!selectedNodeId}
            leftIcon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
            onClick={() => void servicesQuery.refetch()}
            loading={servicesQuery.isFetching && !servicesQuery.isLoading}
          >
            Refresh
          </Button>
        </div>
      </div>

      {/* Quiet Summary Strip */}
      {allServices.length > 0 && (
        <div className="hp-num grid gap-4 sm:grid-cols-3">
          <Card className="p-4 sm:p-4">
            <div className="text-xs font-medium text-[var(--hp-text-secondary)]">
              Allowlisted Services
            </div>
            <div className="mt-1 font-mono text-xl font-semibold text-[var(--hp-text-strong)]">
              {allServices.length}
            </div>
          </Card>
          <Card className="p-4 sm:p-4">
            <div className="text-xs font-medium text-[var(--hp-text-secondary)]">Running</div>
            <div className="mt-1 font-mono text-xl font-semibold text-emerald-500">
              {activeCount}
            </div>
          </Card>
          <Card className="p-4 sm:p-4">
            <div className="text-xs font-medium text-[var(--hp-text-secondary)]">
              Stopped / Attention
            </div>
            <div className="mt-1 font-mono text-xl font-semibold text-[var(--hp-text-strong)]">
              {attentionCount}
            </div>
          </Card>
        </div>
      )}

      {nodesQuery.error && <ErrorBanner error={nodesQuery.error} title="Failed to load nodes" />}
      {servicesQuery.error && (
        <ErrorBanner error={servicesQuery.error} title="Failed to load host services" />
      )}
      {actionError ? (
        <ErrorBanner error={actionError} onDismiss={() => setActionError(null)} />
      ) : null}

      {/* Airy Services Grid */}
      {!selectedNodeId ? (
        <EmptyState
          icon={<Server className="h-5 w-5" aria-hidden="true" />}
          title="No node selected"
          description="Enroll a node to view and manage host systemd services."
        />
      ) : servicesQuery.isLoading ? (
        <div className="grid gap-5 md:grid-cols-2 xl:grid-cols-3">
          <SkeletonCard rows={3} />
          <SkeletonCard rows={3} />
          <SkeletonCard rows={3} />
        </div>
      ) : filteredServices.length === 0 ? (
        <EmptyState
          icon={<Server className="h-5 w-5" aria-hidden="true" />}
          title={allServices.length === 0 ? 'No host services reported' : 'No matching services'}
          description={
            allServices.length === 0
              ? 'The node-agent returned no allowlisted systemd units.'
              : 'Adjust your search query to see other services.'
          }
        />
      ) : (
        <div className="grid gap-5 md:grid-cols-2 xl:grid-cols-3">
          {filteredServices.map((svc) => {
            const pendingAction = pendingActions[svc.name] ?? null;
            const isMutatingThis = pendingAction !== null;
            const installed = isServiceInstalled(svc);
            const protectedStop = isServiceProtectedStop(svc);
            const started = isServiceStarted(svc);
            const running = isServiceRunning(svc);
            const canStart = installed && !started && svc.active_state !== 'deactivating';
            const canStop = installed && !protectedStop && running;
            const canRestart = installed && running;
            const canReload = installed && svc.active_state === 'active' && (svc.can_reload ?? true);

            return (
              <Card key={svc.name} interactive className="flex flex-col justify-between">
                <div>
                  <CardHeader
                    title={
                      <span className="inline-flex items-center gap-1.5 font-mono">
                        <span>{svc.name}</span>
                        {protectedStop && installed && (
                          <span
                            title="Protected by anti-lockout policy (in-band Stop disabled)"
                            className="inline-flex items-center gap-0.5 rounded-full border border-sky-500/30 bg-sky-500/10 px-1.5 py-0.5 font-sans text-[10px] font-medium text-sky-500"
                          >
                            <ShieldCheck className="h-2.5 w-2.5" aria-hidden="true" />
                            Protected
                          </span>
                        )}
                      </span>
                    }
                    description={svc.description || svc.unit_name}
                    badge={
                      <StatusBadge
                        status={installed ? svc.active_state : 'inactive'}
                        label={
                          !installed
                            ? svc.unit_file_state === 'alias'
                              ? 'alias'
                              : 'not installed'
                            : svc.sub_state && svc.sub_state !== svc.active_state
                              ? `${svc.active_state} (${svc.sub_state})`
                              : svc.active_state
                        }
                      />
                    }
                  />

                  <CardContent className="hp-num grid grid-cols-3 gap-3 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-3.5 text-xs">
                    <div>
                      <div className="flex items-center gap-1 text-xs text-[var(--hp-text-secondary)]">
                        <Cpu className="h-3 w-3" aria-hidden="true" />
                        Memory
                      </div>
                      <div className="mt-1 font-mono font-medium text-[var(--hp-text-strong)]">
                        {formatMemoryBytes(svc.memory_current_bytes)}
                      </div>
                    </div>

                    <div>
                      <div className="flex items-center gap-1 text-xs text-[var(--hp-text-secondary)]">
                        <Clock className="h-3 w-3" aria-hidden="true" />
                        Uptime
                      </div>
                      <div className="mt-1 font-mono font-medium text-[var(--hp-text-strong)]">
                        {formatUptime(svc.uptime_seconds)}
                      </div>
                    </div>

                    <div>
                      <div className="text-xs text-[var(--hp-text-secondary)]">PID / Boot</div>
                      <div className="mt-1 font-mono font-medium text-[var(--hp-text-strong)]">
                        {svc.main_pid > 0 ? svc.main_pid : '—'} ·{' '}
                        <span
                          className={
                            svc.enabled ? 'text-emerald-500' : 'text-[var(--hp-text-secondary)]'
                          }
                        >
                          {svc.enabled ? 'on' : 'off'}
                        </span>
                      </div>
                    </div>
                  </CardContent>
                </div>

                <CardFooter className="gap-1.5">
                  <div className="flex flex-wrap gap-1.5">
                    <Button
                      variant="secondary"
                      size="xs"
                      loading={pendingAction === 'start'}
                      disabled={isMutatingThis || !canStart}
                      title={
                        !installed
                          ? 'Service is not installed'
                          : started
                            ? 'Service is already running'
                            : svc.active_state === 'deactivating'
                              ? 'Service is stopping'
                              : 'Start service'
                      }
                      leftIcon={
                        <Play
                          className={`h-3 w-3 ${
                            canStart && !isMutatingThis
                              ? 'text-emerald-500'
                              : 'text-[var(--hp-text-muted)]'
                          }`}
                          aria-hidden="true"
                        />
                      }
                      aria-label={`Start ${svc.name}`}
                      onClick={() => void triggerServiceAction(svc.name, 'start')}
                    >
                      Start
                    </Button>
                    <Button
                      variant={canStop ? 'danger' : 'secondary'}
                      size="xs"
                      loading={pendingAction === 'stop'}
                      disabled={isMutatingThis || !canStop}
                      title={
                        !installed
                          ? 'Service is not installed'
                          : protectedStop
                            ? 'Protected by anti-lockout policy; use Restart or console'
                            : !running
                              ? 'Service is already stopped'
                              : 'Stop service'
                      }
                      leftIcon={<Square className="h-3 w-3" aria-hidden="true" />}
                      aria-label={`Stop ${svc.name}`}
                      onClick={() => void triggerServiceAction(svc.name, 'stop')}
                    >
                      Stop
                    </Button>
                    <Button
                      variant="secondary"
                      size="xs"
                      loading={pendingAction === 'restart'}
                      disabled={isMutatingThis || !canRestart}
                      title={
                        !installed
                          ? 'Service is not installed'
                          : !running
                            ? 'Service is stopped; use Start'
                            : 'Restart service'
                      }
                      leftIcon={<RotateCw className="h-3 w-3" aria-hidden="true" />}
                      aria-label={`Restart ${svc.name}`}
                      onClick={() => void triggerServiceAction(svc.name, 'restart')}
                    >
                      Restart
                    </Button>
                    <Button
                      variant="outline"
                      size="xs"
                      loading={pendingAction === 'reload'}
                      disabled={isMutatingThis || !canReload}
                      title={
                        !installed
                          ? 'Service is not installed'
                          : !running
                            ? 'Service is stopped; use Start'
                            : !(svc.can_reload ?? true)
                              ? 'Unit does not support live reload; use Restart'
                              : 'Reload service configuration'
                      }
                      leftIcon={<Zap className="h-3 w-3" aria-hidden="true" />}
                      aria-label={`Reload ${svc.name}`}
                      onClick={() => void triggerServiceAction(svc.name, 'reload')}
                    >
                      Reload
                    </Button>
                  </div>
                </CardFooter>
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
}
