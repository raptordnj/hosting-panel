import { useEffect, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Activity } from 'lucide-react';
import { api } from '../../lib/api';
import { queryKeys } from '../../lib/queryClient';
import { matchesActiveScope, useScope } from '../../lib/scope';
import { ErrorBanner } from '../../components/ErrorBanner';
import { EmptyState } from '../../components/ui';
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
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-[var(--hp-text-strong)]">
            Monitoring &amp; Logs
          </h1>
          <p className="mt-1 text-sm text-[var(--hp-text-secondary)]">
            Real-time log streaming, resource &amp; HTTP latency metrics, and alert rules.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <label
            htmlFor="observability-app-select"
            className="flex items-center gap-1.5 text-xs font-medium text-[var(--hp-text-secondary)]"
          >
            <Activity className="h-3.5 w-3.5" aria-hidden="true" />
            Site
          </label>
          <select
            id="observability-app-select"
            value={selectedAppId}
            onChange={(e) => setSelectedAppId(e.target.value)}
            disabled={scopedApps.length === 0}
            className="h-9 min-w-[220px] rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 text-sm text-[var(--hp-text-strong)] focus:border-[var(--hp-accent)] focus:outline-none disabled:opacity-50"
          >
            {scopedApps.length === 0 ? (
              <option value="">No sites in active scope</option>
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
        <EmptyState
          icon={<Activity className="h-5 w-5" aria-hidden="true" />}
          title="No site selected"
          description="Select or create a site in the active scope to view live metrics and log streams."
        />
      )}

      <AlertsPanel
        appId={selectedApp?.id}
        zoneId={selectedApp?.zone_id ?? null}
        subzoneId={selectedApp?.subzone_id ?? null}
      />
    </div>
  );
}
