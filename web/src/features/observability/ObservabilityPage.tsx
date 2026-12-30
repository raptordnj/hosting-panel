import { useEffect, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Activity } from 'lucide-react';
import { api } from '../../lib/api';
import { queryKeys } from '../../lib/queryClient';
import { matchesActiveScope, useScope } from '../../lib/scope';
import { ErrorBanner } from '../../components/ErrorBanner';
import { AlertsPanel } from './AlertsPanel';
import { LiveLogViewer } from './LiveLogViewer';
import { MetricsChartsCard } from './MetricsChartsCard';

export function ObservabilityPage() {
  const { activeScope, effectiveScope } = useScope();

  const appsQuery = useQuery({
    queryKey: queryKeys.apps.all,
    queryFn: () => api.apps.listApps(),
  });

  const scopedApps = useMemo(() => {
    const all = appsQuery.data ?? [];
    return all.filter((app) => matchesActiveScope(activeScope, effectiveScope, app));
  }, [appsQuery.data, activeScope, effectiveScope]);

  const [selectedAppId, setSelectedAppId] = useState<string>('');

  useEffect(() => {
    if (scopedApps.length === 0) {
      setSelectedAppId('');
      return;
    }
    if (!selectedAppId || !scopedApps.some((a) => a.id === selectedAppId)) {
      setSelectedAppId(scopedApps[0].id);
    }
  }, [scopedApps, selectedAppId]);

  const selectedApp = scopedApps.find((a) => a.id === selectedAppId) ?? null;

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-slate-800/90 bg-slate-900/75 p-5 shadow-sm">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-slate-50">
            Observability, Live Logs &amp; Alerting
          </h2>
          <p className="mt-1 text-sm text-slate-400">
            Real-time SSE log streaming, cgroups v2 &amp; Nginx latency telemetry, and multi-channel
            operational alerts.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <label
            htmlFor="observability-app-select"
            className="flex items-center gap-1.5 text-xs font-medium uppercase tracking-wider text-slate-400"
          >
            <Activity className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
            Application
          </label>
          <select
            id="observability-app-select"
            value={selectedAppId}
            onChange={(e) => setSelectedAppId(e.target.value)}
            disabled={scopedApps.length === 0}
            className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-sm text-slate-100 focus:border-sky-500 focus:outline-none disabled:opacity-50"
          >
            {scopedApps.length === 0 ? (
              <option value="">No apps in active scope</option>
            ) : (
              scopedApps.map((app) => (
                <option key={app.id} value={app.id}>
                  {app.name} ({app.slug})
                </option>
              ))
            )}
          </select>
        </div>
      </div>

      <ErrorBanner error={appsQuery.error} />

      {selectedApp ? (
        <div className="space-y-6">
          <MetricsChartsCard appId={selectedApp.id} />
          <LiveLogViewer appId={selectedApp.id} />
        </div>
      ) : (
        <div className="rounded-xl border border-dashed border-slate-800 bg-slate-900/50 p-6 text-center text-sm text-slate-400">
          Select or provision an application in the active Zone/Subzone scope to stream live logs
          and cgroup metrics.
        </div>
      )}

      <AlertsPanel
        appId={selectedApp?.id}
        zoneId={selectedApp?.zone_id ?? null}
        subzoneId={selectedApp?.subzone_id ?? null}
      />
    </div>
  );
}
