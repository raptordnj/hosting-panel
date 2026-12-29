import { useEffect, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Activity, ArrowLeft, Box, Globe, Server, ShieldCheck, Terminal } from 'lucide-react';
import { api } from '../../lib/api';
import { queryKeys } from '../../lib/queryClient';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';
import { LiveLogViewer } from '../observability/LiveLogViewer';
import { MetricsChartsCard } from '../observability/MetricsChartsCard';
import { DeploymentsPanel } from './DeploymentsPanel';
import { ProcessControlCard } from './ProcessControlCard';
import { SecretsEditorCard } from './SecretsEditorCard';
import { StagingPanel } from './StagingPanel';

export interface AppDetailPageProps {
  appId: string;
  onBack?: () => void;
  onSelectApp?: (appId: string) => void;
}

type TelemetryTab = 'none' | 'logs' | 'metrics';

export function AppDetailPage({ appId, onBack, onSelectApp }: AppDetailPageProps) {
  const [telemetryTab, setTelemetryTab] = useState<TelemetryTab>('none');

  useEffect(() => {
    setTelemetryTab('none');
  }, [appId]);

  const appQuery = useQuery({
    queryKey: queryKeys.apps.detail(appId),
    queryFn: () => api.apps.getApp(appId),
    enabled: Boolean(appId),
  });

  const allAppsQuery = useQuery({
    queryKey: queryKeys.apps.all,
    queryFn: () => api.apps.listApps(),
  });

  const app = appQuery.data;

  const stagingClones = useMemo(() => {
    if (!app || app.staging_of_app_id) return [];
    return (allAppsQuery.data ?? []).filter((candidate) => candidate.staging_of_app_id === app.id);
  }, [allAppsQuery.data, app]);

  if (appQuery.isLoading && !app) {
    return (
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-8 text-center text-sm text-slate-400">
        Loading application details…
      </div>
    );
  }

  if (appQuery.error || !app) {
    return (
      <div className="space-y-4">
        {onBack && (
          <button
            type="button"
            onClick={onBack}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800"
          >
            <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
            Back to Applications
          </button>
        )}
        <ErrorBanner error={appQuery.error ?? 'Application not found.'} />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2.5">
              {onBack && (
                <button
                  type="button"
                  onClick={onBack}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs font-medium text-slate-300 transition-colors hover:bg-slate-800"
                >
                  <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
                  Back
                </button>
              )}
              <Box className="h-5 w-5 text-sky-400" aria-hidden="true" />
              <h2 className="text-xl font-semibold tracking-tight text-slate-50">{app.name}</h2>
              <StatusBadge status={app.status} />
              {app.staging_of_app_id && <StatusBadge status="provisioning" label="Staging" />}
            </div>

            <div className="flex flex-wrap items-center gap-4 font-mono text-xs text-slate-400">
              <span>{app.slug}</span>
              <span>
                Runtime: {app.provider_id}
                {app.runtime_version ? ` ${app.runtime_version}` : ''}
              </span>
              {app.primary_domain && (
                <span className="inline-flex items-center gap-1 text-sky-300">
                  <Globe className="h-3.5 w-3.5" aria-hidden="true" />
                  {app.primary_domain}
                </span>
              )}
              {app.target_node_id && (
                <span className="inline-flex items-center gap-1">
                  <Server className="h-3.5 w-3.5" aria-hidden="true" />
                  Node {app.target_node_id}
                </span>
              )}
              <span className="inline-flex items-center gap-1">
                <ShieldCheck className="h-3.5 w-3.5 text-amber-400" aria-hidden="true" />
                Migrations: {app.migration_policy}
              </span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 font-mono text-xs text-slate-300">
            <span className="rounded-lg border border-slate-800 bg-slate-950 px-2.5 py-1">
              {app.resources.cpu_millicores}m CPU
            </span>
            <span className="rounded-lg border border-slate-800 bg-slate-950 px-2.5 py-1">
              {app.resources.memory_mb} MB RAM
            </span>
            <span className="rounded-lg border border-slate-800 bg-slate-950 px-2.5 py-1">
              {app.resources.disk_gb} GB Disk
            </span>
          </div>
        </div>
      </div>

      {/* Primary Operational Grid */}
      <div className="grid gap-6 lg:grid-cols-12">
        <div className="space-y-6 lg:col-span-6">
          <ProcessControlCard key={`proc-${app.id}`} appId={app.id} />
          <StagingPanel
            key={`staging-${app.id}`}
            app={app}
            stagingClones={stagingClones}
            onStagingCreated={(created) => onSelectApp?.(created.id)}
          />
        </div>

        <div className="space-y-6 lg:col-span-6">
          <SecretsEditorCard key={`secrets-${app.id}`} appId={app.id} />
          <DeploymentsPanel key={`deploys-${app.id}`} app={app} />
        </div>
      </div>

      {/* On-demand Live Logs & Metrics Drawer */}
      <div className="rounded-xl border border-slate-800/90 bg-slate-900/50 p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Live App Telemetry
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setTelemetryTab((prev) => (prev === 'logs' ? 'none' : 'logs'))}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition-colors ${
                telemetryTab === 'logs'
                  ? 'bg-sky-500/20 text-sky-300 ring-1 ring-inset ring-sky-500/40'
                  : 'border border-slate-700 bg-slate-950 text-slate-300 hover:bg-slate-800'
              }`}
            >
              <Terminal className="h-3.5 w-3.5" aria-hidden="true" />
              {telemetryTab === 'logs' ? 'Hide Live Logs' : 'Stream Live Logs'}
            </button>
            <button
              type="button"
              onClick={() => setTelemetryTab((prev) => (prev === 'metrics' ? 'none' : 'metrics'))}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition-colors ${
                telemetryTab === 'metrics'
                  ? 'bg-sky-500/20 text-sky-300 ring-1 ring-inset ring-sky-500/40'
                  : 'border border-slate-700 bg-slate-950 text-slate-300 hover:bg-slate-800'
              }`}
            >
              <Activity className="h-3.5 w-3.5" aria-hidden="true" />
              {telemetryTab === 'metrics' ? 'Hide Metrics' : 'Show Metrics'}
            </button>
          </div>
        </div>

        {telemetryTab === 'logs' && (
          <div className="mt-4">
            <LiveLogViewer key={`logs-${app.id}`} appId={app.id} />
          </div>
        )}

        {telemetryTab === 'metrics' && (
          <div className="mt-4">
            <MetricsChartsCard key={`metrics-${app.id}`} appId={app.id} />
          </div>
        )}
      </div>
    </div>
  );
}
