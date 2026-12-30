import { useEffect, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  Clock,
  Cpu,
  Play,
  RefreshCw,
  RotateCw,
  Search,
  Server,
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
import { queryKeys, useApiMutation } from '../../lib/queryClient';
import {
  securityApi,
  securityQueryKeys,
  type HostServiceAction,
} from './securityApi';

function formatMemory(bytes: number): string {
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

export function ServicesPage() {
  const toast = useToast();

  const [selectedNodeId, setSelectedNodeId] = useState('');
  const [search, setSearch] = useState('');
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

  // Live systemd services are strictly no-store
  const servicesQuery = useQuery({
    queryKey: securityQueryKeys.services(selectedNodeId),
    queryFn: () => securityApi.listHostServices(selectedNodeId),
    enabled: Boolean(selectedNodeId),
    staleTime: 0,
    gcTime: 0,
  });

  const manageMutation = useApiMutation({
    mutationFn: ({ service, action }: { service: string; action: HostServiceAction }) =>
      securityApi.manageHostService(selectedNodeId, service, action),
    invalidateKeys: () => [securityQueryKeys.services(selectedNodeId)],
    onSuccess: (res, vars) => {
      setActionError(null);
      toast.success(
        `Service ${vars.action} succeeded`,
        res.message || `${vars.service} (${vars.action}) completed`,
      );
    },
    onError: (err) => setActionError(err),
  });

  const allServices = servicesQuery.data?.services ?? [];

  const filteredServices = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return allServices;
    return allServices.filter(
      (svc) =>
        svc.name.toLowerCase().includes(q) ||
        svc.unit_name.toLowerCase().includes(q) ||
        (svc.description ?? '').toLowerCase().includes(q),
    );
  }, [allServices, search]);

  const activeCount = allServices.filter((s) => s.active_state === 'active').length;
  const inactiveCount = allServices.length - activeCount;

  return (
    <div className="space-y-6">
      {/* Page Header & Node Selector */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-100">
            Host Systemd Services
          </h1>
          <p className="mt-0.5 text-xs text-slate-400">
            Live systemd service status, memory usage, uptime, and lifecycle controls for
            allowlisted host daemons.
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
              aria-label="Filter services"
              placeholder="Filter services..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="rounded-lg border border-slate-700/80 bg-slate-900 py-1.5 pl-8 pr-3 text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>

          <div className="flex items-center gap-2">
            <Server className="h-4 w-4 text-slate-400" aria-hidden="true" />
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
              className="min-w-[210px] rounded-lg border border-slate-700/80 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-100 focus:border-sky-500 focus:outline-none disabled:opacity-50"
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

      {/* Summary Strip */}
      {allServices.length > 0 && (
        <div className="grid gap-3 sm:grid-cols-3">
          <Card className="p-3.5">
            <div className="text-[11px] uppercase tracking-wider text-slate-400">
              Allowlisted Services
            </div>
            <div className="mt-1 font-mono text-lg font-semibold text-slate-100">
              {allServices.length}
            </div>
          </Card>
          <Card className="p-3.5">
            <div className="text-[11px] uppercase tracking-wider text-slate-400">Active</div>
            <div className="mt-1 font-mono text-lg font-semibold text-emerald-300">
              {activeCount}
            </div>
          </Card>
          <Card className="p-3.5">
            <div className="text-[11px] uppercase tracking-wider text-slate-400">
              Inactive / Degraded
            </div>
            <div className="mt-1 font-mono text-lg font-semibold text-amber-300">
              {inactiveCount}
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

      {/* Services Grid */}
      {!selectedNodeId ? (
        <EmptyState
          icon={<Server className="h-5 w-5" aria-hidden="true" />}
          title="No node selected"
          description="Enroll a node to view and manage host systemd services."
        />
      ) : servicesQuery.isLoading ? (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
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
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {filteredServices.map((svc) => {
            const isMutatingThis =
              manageMutation.isPending && manageMutation.variables?.service === svc.name;
            const pendingAction = isMutatingThis ? manageMutation.variables?.action : null;

            const triggerAction = (action: HostServiceAction) => {
              setActionError(null);
              manageMutation.mutate({ service: svc.name, action });
            };

            return (
              <Card key={svc.name} interactive className="flex flex-col justify-between">
                <div>
                  <CardHeader
                    title={<span className="font-mono">{svc.name}</span>}
                    description={svc.description || svc.unit_name}
                    badge={
                      <StatusBadge
                        status={svc.active_state}
                        label={
                          svc.sub_state && svc.sub_state !== svc.active_state
                            ? `${svc.active_state} (${svc.sub_state})`
                            : svc.active_state
                        }
                      />
                    }
                  />

                  <CardContent className="grid grid-cols-3 gap-2 rounded-lg border border-slate-800/80 bg-slate-950/60 p-3 text-xs">
                    <div>
                      <div className="flex items-center gap-1 text-[10px] uppercase tracking-wider text-slate-500">
                        <Cpu className="h-3 w-3" aria-hidden="true" />
                        Memory
                      </div>
                      <div className="mt-0.5 font-mono font-medium text-slate-200">
                        {formatMemory(svc.memory_current_bytes)}
                      </div>
                    </div>

                    <div>
                      <div className="flex items-center gap-1 text-[10px] uppercase tracking-wider text-slate-500">
                        <Clock className="h-3 w-3" aria-hidden="true" />
                        Uptime
                      </div>
                      <div className="mt-0.5 font-mono font-medium text-slate-200">
                        {formatUptime(svc.uptime_seconds)}
                      </div>
                    </div>

                    <div>
                      <div className="text-[10px] uppercase tracking-wider text-slate-500">
                        PID / Boot
                      </div>
                      <div className="mt-0.5 font-mono font-medium text-slate-200">
                        {svc.main_pid > 0 ? svc.main_pid : '—'} ·{' '}
                        <span className={svc.enabled ? 'text-emerald-300' : 'text-slate-400'}>
                          {svc.enabled ? 'on' : 'off'}
                        </span>
                      </div>
                    </div>
                  </CardContent>
                </div>

                <CardFooter className="gap-1.5">
                  <div className="flex flex-wrap gap-1.5">
                    <Button
                      variant="success"
                      size="xs"
                      loading={pendingAction === 'start'}
                      disabled={isMutatingThis}
                      leftIcon={<Play className="h-3 w-3" aria-hidden="true" />}
                      aria-label={`Start ${svc.name}`}
                      onClick={() => triggerAction('start')}
                    >
                      Start
                    </Button>
                    <Button
                      variant="danger"
                      size="xs"
                      loading={pendingAction === 'stop'}
                      disabled={isMutatingThis}
                      leftIcon={<Square className="h-3 w-3" aria-hidden="true" />}
                      aria-label={`Stop ${svc.name}`}
                      onClick={() => triggerAction('stop')}
                    >
                      Stop
                    </Button>
                    <Button
                      variant="secondary"
                      size="xs"
                      loading={pendingAction === 'restart'}
                      disabled={isMutatingThis}
                      leftIcon={<RotateCw className="h-3 w-3" aria-hidden="true" />}
                      aria-label={`Restart ${svc.name}`}
                      onClick={() => triggerAction('restart')}
                    >
                      Restart
                    </Button>
                    <Button
                      variant="outline"
                      size="xs"
                      loading={pendingAction === 'reload'}
                      disabled={isMutatingThis}
                      leftIcon={<Zap className="h-3 w-3" aria-hidden="true" />}
                      aria-label={`Reload ${svc.name}`}
                      onClick={() => triggerAction('reload')}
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
