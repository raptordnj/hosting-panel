import { useMemo, useState, type FormEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Bell, BellRing, Plus, Trash2 } from 'lucide-react';
import { api } from '../../lib/api';
import { formatRelativeDate } from '../../lib/formatters';
import { queryKeys, useApiMutation } from '../../lib/queryClient';
import type { AlertChannelType, AlertRuleType } from '../../lib/types';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';
import {
  Button,
  Card,
  CardContent,
  CardHeader,
  Drawer,
  EmptyState,
} from '../../components/ui';

export interface AlertsPanelProps {
  appId?: string;
  zoneId?: string | null;
  subzoneId?: string | null;
}

const INPUT_CLASS =
  'w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-2 text-sm text-[var(--hp-text-strong)] placeholder:text-[var(--hp-text-muted)] focus:border-[var(--hp-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--hp-ring)]';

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

  const [drawerOpen, setDrawerOpen] = useState(false);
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
      setDrawerOpen(false);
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

      {/* Active Alerts Feed (List-First, no-store) */}
      <section aria-label="Active Alerts">
        <Card>
          <CardHeader
            icon={<BellRing className="h-4 w-4 text-[var(--hp-text-secondary)]" aria-hidden="true" />}
            title="Active Alerts"
            description="Live operational incidents currently firing across your infrastructure."
            badge={
              <StatusBadge
                status={activeAlerts.length > 0 ? 'critical' : 'healthy'}
                label={activeAlerts.length > 0 ? `${activeAlerts.length} active` : 'All healthy'}
              />
            }
          />

          <CardContent>
            {activeAlerts.length === 0 ? (
              <EmptyState
                icon={<BellRing className="h-5 w-5" aria-hidden="true" />}
                title="No active operational alerts"
                description="Everything is operating within configured alert thresholds."
              />
            ) : (
              <ul className="space-y-3">
                {activeAlerts.map((alert) => (
                  <li
                    key={alert.id}
                    className="rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-4"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <StatusBadge status={alert.severity} />
                        <StatusBadge status={alert.status} />
                      </div>
                      <span
                        title={alert.fired_at}
                        className="text-xs text-[var(--hp-text-secondary)]"
                      >
                        {formatRelativeDate(alert.fired_at)}
                      </span>
                    </div>
                    <p className="mt-2 text-sm font-medium text-[var(--hp-text-strong)]">
                      {alert.summary}
                    </p>
                    <div className="mt-1.5 flex flex-wrap gap-3 font-mono text-xs text-[var(--hp-text-secondary)]">
                      {alert.app_id && <span>Site: {alert.app_id}</span>}
                      {alert.node_id && <span>Node: {alert.node_id}</span>}
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>
      </section>

      {/* Configured Alert Rules Table (List-First + Drawer) */}
      <section aria-label="Alert Rules">
        <Card>
          <CardHeader
            icon={<Bell className="h-4 w-4 text-[var(--hp-text-secondary)]" aria-hidden="true" />}
            title="Alert Rules"
            description="Automated notification triggers for crash loops, OOM kills, TLS expiry, and 5xx spikes."
            badge={
              <span className="hp-num rounded-full border border-[var(--hp-border)] bg-[var(--hp-subtle)] px-2 py-0.5 text-xs font-medium text-[var(--hp-text-secondary)]">
                {alertRules.length}
              </span>
            }
            actions={
              <Button
                variant="primary"
                size="sm"
                leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                onClick={() => {
                  createRuleMutation.reset();
                  setDrawerOpen(true);
                }}
              >
                Create Alert Rule
              </Button>
            }
          />

          <CardContent>
            {alertRules.length === 0 ? (
              <EmptyState
                icon={<Bell className="h-5 w-5" aria-hidden="true" />}
                title="No alert rules configured"
                description="Add a rule to route critical health alerts to Slack, Webhook, Email, or PagerDuty."
                action={
                  <Button
                    variant="primary"
                    size="sm"
                    leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                    onClick={() => setDrawerOpen(true)}
                  >
                    Create Alert Rule
                  </Button>
                }
              />
            ) : (
              <div className="overflow-x-auto rounded-xl border border-[var(--hp-border)]">
                <table className="w-full text-left text-sm">
                  <thead>
                    <tr className="border-b border-[var(--hp-border)] bg-[var(--hp-elevated)] text-xs font-medium text-[var(--hp-text-secondary)]">
                      <th className="px-4 py-3">Rule</th>
                      <th className="px-4 py-3">Condition</th>
                      <th className="px-4 py-3">Threshold</th>
                      <th className="px-4 py-3">Channel</th>
                      <th className="px-4 py-3">Status</th>
                      <th className="px-4 py-3 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--hp-border)]">
                    {alertRules.map((rule) => (
                      <tr
                        key={rule.id}
                        className="transition-colors hover:bg-[var(--hp-elevated)]/70"
                      >
                        <td className="px-4 py-3.5 font-medium text-[var(--hp-text-strong)]">
                          {rule.name}
                        </td>
                        <td className="px-4 py-3.5">
                          <span className="inline-flex items-center rounded-full border border-[var(--hp-border-strong)] bg-[var(--hp-subtle)] px-2.5 py-0.5 font-mono text-xs text-[var(--hp-text)]">
                            {rule.rule_type}
                          </span>
                        </td>
                        <td className="hp-num px-4 py-3.5 font-mono text-xs text-[var(--hp-text-secondary)]">
                          {JSON.stringify(rule.threshold)}
                        </td>
                        <td className="px-4 py-3.5 text-xs capitalize text-[var(--hp-text)]">
                          {rule.channel_type}
                        </td>
                        <td className="px-4 py-3.5">
                          <StatusBadge status={rule.enabled ? 'active' : 'disabled'} />
                        </td>
                        <td className="px-4 py-3.5 text-right">
                          <Button
                            size="xs"
                            variant="danger"
                            onClick={() => deleteRuleMutation.mutate(rule.id)}
                            disabled={deleteRuleMutation.isPending}
                            aria-label={`Delete alert rule ${rule.name}`}
                            leftIcon={<Trash2 className="h-3.5 w-3.5" aria-hidden="true" />}
                          >
                            Delete
                          </Button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </CardContent>
        </Card>
      </section>

      {/* DRAWER: CREATE ALERT RULE */}
      <Drawer
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        title="Create Alert Rule"
        description="Configure a threshold condition and notification channel for automated alerting."
        footer={
          <>
            <Button variant="ghost" size="sm" onClick={() => setDrawerOpen(false)}>
              Cancel
            </Button>
            <Button
              type="submit"
              form="create-alert-rule-form"
              variant="primary"
              size="sm"
              loading={createRuleMutation.isPending}
              disabled={!ruleName.trim()}
            >
              Create Alert Rule
            </Button>
          </>
        }
      >
        <form id="create-alert-rule-form" onSubmit={handleCreateRule} className="space-y-4">
          {createRuleMutation.error && <ErrorBanner error={createRuleMutation.error} />}

          <div>
            <label
              htmlFor="alert-rule-name"
              className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
            >
              Rule Name
            </label>
            <input
              id="alert-rule-name"
              type="text"
              required
              value={ruleName}
              onChange={(e) => setRuleName(e.target.value)}
              placeholder="Production 5xx Spike"
              className={INPUT_CLASS}
            />
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label
                htmlFor="alert-rule-type"
                className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
              >
                Condition Type
              </label>
              <select
                id="alert-rule-type"
                value={ruleType}
                onChange={(e) => handleRuleTypeChange(e.target.value as AlertRuleType)}
                className={INPUT_CLASS}
              >
                {RULE_TYPE_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label
                htmlFor="alert-rule-threshold"
                className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
              >
                {selectedRuleMeta.thresholdLabel}
              </label>
              <input
                id="alert-rule-threshold"
                type="number"
                min={0}
                step="any"
                value={thresholdValue}
                onChange={(e) => setThresholdValue(e.target.value)}
                className={`${INPUT_CLASS} hp-num font-mono`}
              />
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label
                htmlFor="alert-rule-channel"
                className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
              >
                Notification Channel
              </label>
              <select
                id="alert-rule-channel"
                value={channelType}
                onChange={(e) => setChannelType(e.target.value as AlertChannelType)}
                className={INPUT_CLASS}
              >
                {CHANNEL_OPTIONS.map((ch) => (
                  <option key={ch.value} value={ch.value}>
                    {ch.label}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label
                htmlFor="alert-rule-target"
                className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
              >
                Channel Endpoint / Recipient
              </label>
              <input
                id="alert-rule-target"
                type="text"
                value={channelTarget}
                onChange={(e) => setChannelTarget(e.target.value)}
                placeholder="https://hooks.example.com/alerts"
                className={`${INPUT_CLASS} font-mono text-xs`}
              />
            </div>
          </div>

          <label className="flex items-center gap-2.5 text-xs text-[var(--hp-text)]">
            <input
              type="checkbox"
              checked={enabled}
              onChange={(e) => setEnabled(e.target.checked)}
              className="h-4 w-4 rounded border-[var(--hp-border-strong)] accent-[var(--hp-accent)]"
            />
            Rule enabled immediately
          </label>
        </form>
      </Drawer>
    </div>
  );
}
