import { useMemo, useState, type FormEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Bell, BellRing, Plus, Trash2 } from 'lucide-react';
import { api } from '../../lib/api';
import { queryKeys, useApiMutation } from '../../lib/queryClient';
import type { AlertChannelType, AlertRuleType } from '../../lib/types';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';

export interface AlertsPanelProps {
  appId?: string;
  zoneId?: string | null;
  subzoneId?: string | null;
}

const RULE_TYPE_OPTIONS: ReadonlyArray<{
  value: AlertRuleType;
  label: string;
  thresholdKey: string;
  defaultThreshold: string;
  thresholdLabel: string;
}> = [
  {
    value: 'crash_loop',
    label: 'Crash Loop (CRASH_LOOP_BACKOFF)',
    thresholdKey: 'restarts',
    defaultThreshold: '5',
    thresholdLabel: 'Restart Burst Threshold',
  },
  {
    value: 'oom_kill',
    label: 'OOM Kill',
    thresholdKey: 'count',
    defaultThreshold: '1',
    thresholdLabel: 'OOM Kill Count',
  },
  {
    value: 'liveness_failure',
    label: 'Liveness Probe Failure',
    thresholdKey: 'consecutive_failures',
    defaultThreshold: '3',
    thresholdLabel: 'Consecutive Failures',
  },
  {
    value: 'tls_expiry',
    label: 'TLS Certificate Expiry (< 14d)',
    thresholdKey: 'days_remaining',
    defaultThreshold: '14',
    thresholdLabel: 'Days Remaining (<)',
  },
  {
    value: 'error_rate_5xx',
    label: '5xx Error Rate Spike',
    thresholdKey: 'percent',
    defaultThreshold: '5',
    thresholdLabel: '5xx Rate Threshold (%)',
  },
  {
    value: 'disk_quota',
    label: 'Disk Quota (> 85%)',
    thresholdKey: 'percent',
    defaultThreshold: '85',
    thresholdLabel: 'Disk Usage Threshold (%)',
  },
  {
    value: 'drift_detected',
    label: 'Asset Drift Detected',
    thresholdKey: 'items',
    defaultThreshold: '1',
    thresholdLabel: 'Drifted Asset Count',
  },
];

const CHANNEL_OPTIONS: ReadonlyArray<{ value: AlertChannelType; label: string }> = [
  { value: 'webhook', label: 'Webhook' },
  { value: 'slack', label: 'Slack' },
  { value: 'email', label: 'Email (SMTP)' },
  { value: 'pagerduty', label: 'PagerDuty' },
];

export function AlertsPanel({ appId, zoneId, subzoneId }: AlertsPanelProps) {
  const activeAlertsQuery = useQuery({
    queryKey: queryKeys.observability.activeAlerts,
    queryFn: () => api.observability.listActiveAlerts(),
    staleTime: 0,
  });

  const alertRulesQuery = useQuery({
    queryKey: queryKeys.observability.alertRules,
    queryFn: () => api.observability.listAlertRules(),
  });

  const [ruleName, setRuleName] = useState('');
  const [ruleType, setRuleType] = useState<AlertRuleType>('crash_loop');
  const [thresholdValue, setThresholdValue] = useState('5');
  const [channelType, setChannelType] = useState<AlertChannelType>('webhook');
  const [channelTarget, setChannelTarget] = useState('');
  const [enabled, setEnabled] = useState(true);

  const selectedRuleMeta = useMemo(
    () => RULE_TYPE_OPTIONS.find((opt) => opt.value === ruleType) ?? RULE_TYPE_OPTIONS[0],
    [ruleType],
  );

  const handleRuleTypeChange = (nextType: AlertRuleType) => {
    setRuleType(nextType);
    const meta = RULE_TYPE_OPTIONS.find((opt) => opt.value === nextType);
    if (meta) {
      setThresholdValue(meta.defaultThreshold);
    }
  };

  const createRuleMutation = useApiMutation({
    mutationFn: () => {
      const numericThreshold = Number(thresholdValue);
      return api.observability.createAlertRule({
        name: ruleName.trim(),
        rule_type: ruleType,
        app_id: appId ?? null,
        zone_id: zoneId ?? null,
        subzone_id: subzoneId ?? null,
        threshold: {
          [selectedRuleMeta.thresholdKey]: Number.isFinite(numericThreshold)
            ? numericThreshold
            : 1,
        },
        channel_type: channelType,
        channel_config: channelTarget.trim() ? { target: channelTarget.trim() } : undefined,
        enabled,
      });
    },
    invalidateKeys: [queryKeys.observability.alertRules],
    onSuccess: () => {
      setRuleName('');
      setChannelTarget('');
    },
  });

  const deleteRuleMutation = useApiMutation({
    mutationFn: (ruleId: string) => api.observability.deleteAlertRule(ruleId),
    invalidateKeys: [queryKeys.observability.alertRules],
  });

  const handleCreateRule = (e: FormEvent) => {
    e.preventDefault();
    if (!ruleName.trim()) return;
    createRuleMutation.mutate();
  };

  const activeAlerts = useMemo(() => {
    const all = activeAlertsQuery.data ?? [];
    if (!appId) return all;
    return all.filter((a) => !a.app_id || a.app_id === appId);
  }, [activeAlertsQuery.data, appId]);

  const alertRules = useMemo(() => {
    const all = alertRulesQuery.data ?? [];
    if (!appId) return all;
    return all.filter((r) => !r.app_id || r.app_id === appId);
  }, [alertRulesQuery.data, appId]);

  const activeError =
    activeAlertsQuery.error ??
    alertRulesQuery.error ??
    createRuleMutation.error ??
    deleteRuleMutation.error;

  return (
    <div className="space-y-6">
      <ErrorBanner error={activeError} />

      <div className="grid gap-6 lg:grid-cols-12">
        {/* Active Alerts Feed (no-store) */}
        <section
          aria-label="Active Alerts"
          className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-5 lg:col-span-6"
        >
          <div className="mb-4 flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <BellRing className="h-4 w-4 text-rose-400" aria-hidden="true" />
              <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
                Active Alerts Feed
              </h3>
            </div>
            <StatusBadge
              status={activeAlerts.length > 0 ? 'critical' : 'healthy'}
              label={`${activeAlerts.length} active`}
            />
          </div>

          {activeAlerts.length === 0 ? (
            <p className="rounded-lg border border-dashed border-slate-800 p-6 text-center text-sm text-slate-500">
              No active operational alerts firing.
            </p>
          ) : (
            <ul className="space-y-3">
              {activeAlerts.map((alert) => (
                <li
                  key={alert.id}
                  className="rounded-lg border border-slate-800 bg-slate-950/70 p-3.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <StatusBadge status={alert.severity} />
                      <StatusBadge status={alert.status} />
                    </div>
                    <span className="font-mono text-[11px] text-slate-500">
                      {alert.fired_at}
                    </span>
                  </div>
                  <p className="mt-2 text-sm font-medium text-slate-100">{alert.summary}</p>
                  <div className="mt-1.5 flex flex-wrap gap-3 font-mono text-[11px] text-slate-400">
                    {alert.app_id && <span>App: {alert.app_id}</span>}
                    {alert.node_id && <span>Node: {alert.node_id}</span>}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>

        {/* Create Alert Rule Form */}
        <section
          aria-label="Create Alert Rule"
          className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-5 lg:col-span-6"
        >
          <div className="mb-4 flex items-center gap-2">
            <Plus className="h-4 w-4 text-sky-400" aria-hidden="true" />
            <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Create Alert Rule
            </h3>
          </div>

          <form onSubmit={handleCreateRule} className="space-y-3">
            <div>
              <label htmlFor="alert-rule-name" className="block text-xs text-slate-400">
                Rule Name
              </label>
              <input
                id="alert-rule-name"
                type="text"
                required
                value={ruleName}
                onChange={(e) => setRuleName(e.target.value)}
                placeholder="Production 5xx Spike"
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
              />
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor="alert-rule-type" className="block text-xs text-slate-400">
                  Condition Type
                </label>
                <select
                  id="alert-rule-type"
                  value={ruleType}
                  onChange={(e) => handleRuleTypeChange(e.target.value as AlertRuleType)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
                >
                  {RULE_TYPE_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label htmlFor="alert-rule-threshold" className="block text-xs text-slate-400">
                  {selectedRuleMeta.thresholdLabel}
                </label>
                <input
                  id="alert-rule-threshold"
                  type="number"
                  min={0}
                  step="any"
                  value={thresholdValue}
                  onChange={(e) => setThresholdValue(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
                />
              </div>
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor="alert-rule-channel" className="block text-xs text-slate-400">
                  Notification Channel
                </label>
                <select
                  id="alert-rule-channel"
                  value={channelType}
                  onChange={(e) => setChannelType(e.target.value as AlertChannelType)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
                >
                  {CHANNEL_OPTIONS.map((ch) => (
                    <option key={ch.value} value={ch.value}>
                      {ch.label}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label htmlFor="alert-rule-target" className="block text-xs text-slate-400">
                  Channel Endpoint / Recipient
                </label>
                <input
                  id="alert-rule-target"
                  type="text"
                  value={channelTarget}
                  onChange={(e) => setChannelTarget(e.target.value)}
                  placeholder="https://hooks.example.com/alerts"
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
                />
              </div>
            </div>

            <label className="flex items-center gap-2 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={enabled}
                onChange={(e) => setEnabled(e.target.checked)}
                className="rounded border-slate-700 bg-slate-950 text-sky-500 focus:ring-sky-500"
              />
              Rule enabled immediately
            </label>

            <button
              type="submit"
              disabled={createRuleMutation.isPending || !ruleName.trim()}
              className="w-full rounded-lg bg-sky-500 px-4 py-2 text-sm font-semibold text-slate-950 transition-colors hover:bg-sky-400 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {createRuleMutation.isPending ? 'Creating Rule…' : 'Create Alert Rule'}
            </button>
          </form>
        </section>
      </div>

      {/* Configured Alert Rules Table */}
      <section
        aria-label="Alert Rules"
        className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-5"
      >
        <div className="mb-4 flex items-center gap-2">
          <Bell className="h-4 w-4 text-sky-400" aria-hidden="true" />
          <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
            Configured Alert Rules
          </h3>
        </div>

        {alertRules.length === 0 ? (
          <p className="rounded-lg border border-dashed border-slate-800 p-6 text-center text-sm text-slate-500">
            No alert rules configured yet.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-slate-800 text-xs uppercase tracking-wider text-slate-400">
                  <th className="pb-2.5 pr-4">Rule</th>
                  <th className="pb-2.5 pr-4">Condition</th>
                  <th className="pb-2.5 pr-4">Threshold</th>
                  <th className="pb-2.5 pr-4">Channel</th>
                  <th className="pb-2.5 pr-4">Status</th>
                  <th className="pb-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {alertRules.map((rule) => (
                  <tr key={rule.id} className="hover:bg-slate-800/30">
                    <td className="py-3 pr-4 font-medium text-slate-100">{rule.name}</td>
                    <td className="py-3 pr-4 font-mono text-xs text-sky-300">{rule.rule_type}</td>
                    <td className="py-3 pr-4 font-mono text-xs text-slate-300">
                      {JSON.stringify(rule.threshold)}
                    </td>
                    <td className="py-3 pr-4 font-mono text-xs text-slate-300">
                      {rule.channel_type}
                    </td>
                    <td className="py-3 pr-4">
                      <StatusBadge status={rule.enabled ? 'active' : 'disabled'} />
                    </td>
                    <td className="py-3 text-right">
                      <button
                        type="button"
                        onClick={() => deleteRuleMutation.mutate(rule.id)}
                        disabled={deleteRuleMutation.isPending}
                        aria-label={`Delete alert rule ${rule.name}`}
                        className="inline-flex items-center gap-1 rounded-md border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-xs font-medium text-rose-300 transition-colors hover:bg-rose-500/20 disabled:opacity-50"
                      >
                        <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                        Delete
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
