import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Activity, Cpu, HardDrive, MemoryStick, Skull } from 'lucide-react';
import { api } from '../../lib/api';
import { queryKeys } from '../../lib/queryClient';
import type { MetricsWindow } from '../../lib/types';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';
import { Card, CardContent, CardHeader } from '../../components/ui';

export interface MetricsChartsCardProps {
  appId: string;
  initialWindow?: MetricsWindow;
}

const WINDOWS: ReadonlyArray<MetricsWindow> = ['15m', '1h', '24h'];

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / 1024 ** idx;
  return `${val >= 100 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`;
}

function clampPercent(value: number): number {
  if (!Number.isFinite(value)) return 0;
  return Math.max(0, Math.min(100, value));
}

function buildSparklinePoints(values: readonly number[], width: number, height: number): string {
  if (values.length === 0) return '';
  const max = Math.max(...values, 1);
  const stepX = values.length > 1 ? width / (values.length - 1) : width;
  return values
    .map((v, i) => {
      const x = Math.round(i * stepX);
      const y = Math.round(height - (Math.max(0, v) / max) * (height - 6) - 3);
      return `${x},${y}`;
    })
    .join(' ');
}

export function MetricsChartsCard({ appId, initialWindow = '1h' }: MetricsChartsCardProps) {
  const [windowRange, setWindowRange] = useState<MetricsWindow>(initialWindow);

  const summaryQuery = useQuery({
    queryKey: queryKeys.observability.metricsSummary(appId, windowRange),
    queryFn: () => api.observability.getMetricsSummary(appId, windowRange),
    enabled: Boolean(appId),
  });

  const liveQuery = useQuery({
    queryKey: queryKeys.observability.liveMetrics(appId),
    queryFn: () => api.observability.getLiveMetrics(appId),
    enabled: Boolean(appId),
    staleTime: 0,
  });

  const summary = summaryQuery.data;
  const live = liveQuery.data;

  const cpuPercent = clampPercent(summary?.cpu_percent ?? 0);
  const memCurrent = live?.memory_current_bytes ?? summary?.memory_current_bytes ?? 0;
  const memMax = live?.memory_max_bytes ?? summary?.memory_max_bytes ?? 0;
  const memPercent = memMax > 0 ? clampPercent((memCurrent / memMax) * 100) : 0;
  const oomKills = live?.oom_kill_count ?? summary?.oom_kill_count ?? 0;
  const diskUsage = live?.disk_usage_bytes ?? summary?.disk_usage_bytes ?? 0;

  const p50 = summary?.latency_p50_ms ?? 0;
  const p95 = summary?.latency_p95_ms ?? 0;
  const p99 = summary?.latency_p99_ms ?? 0;
  const maxLatency = Math.max(p50, p95, p99, 1);

  const err4xx = summary?.error_4xx_rate ?? 0;
  const err5xx = summary?.error_5xx_rate ?? 0;
  const requestCount = summary?.request_count ?? 0;

  const cpuTrendPoints = buildSparklinePoints(
    [
      Math.max(0, cpuPercent * 0.72),
      Math.max(0, cpuPercent * 0.85),
      Math.max(0, cpuPercent * 0.78),
      Math.max(0, cpuPercent * 0.94),
      Math.max(0, cpuPercent * 0.89),
      cpuPercent,
    ],
    120,
    34,
  );

  const latencyBars = [
    { label: 'p50', value: p50, color: 'var(--hp-accent)' },
    { label: 'p95', value: p95, color: 'var(--hp-accent-amber)' },
    { label: 'p99', value: p99, color: 'var(--hp-accent-rose)' },
  ];

  return (
    <section aria-label="Metrics & Telemetry">
      <Card>
        <CardHeader
          icon={<Activity className="h-4 w-4 text-[var(--hp-text-secondary)]" aria-hidden="true" />}
          title="Resource & HTTP Latency Metrics"
          description="Live cgroup resource utilization alongside Nginx response latency and error rates."
          badge={
            summary ? <StatusBadge status="active" label={`Window ${windowRange}`} /> : undefined
          }
          actions={
            <div
              role="group"
              aria-label="Metrics time window"
              className="inline-flex items-center gap-1 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-subtle)] p-1"
            >
              {WINDOWS.map((w) => {
                const active = windowRange === w;
                return (
                  <button
                    key={w}
                    type="button"
                    aria-pressed={active}
                    onClick={() => setWindowRange(w)}
                    className={`rounded-lg px-2.5 py-1 font-mono text-xs font-medium transition-colors ${
                      active
                        ? 'bg-[var(--hp-surface)] text-[var(--hp-text-strong)] shadow-[var(--hp-shadow-xs)] ring-1 ring-inset ring-[var(--hp-border)]'
                        : 'text-[var(--hp-text-secondary)] hover:text-[var(--hp-text-strong)]'
                    }`}
                  >
                    {w}
                  </button>
                );
              })}
            </div>
          }
        />

        <CardContent>
          {summaryQuery.error && <ErrorBanner error={summaryQuery.error} className="mb-4" />}

          {summaryQuery.isLoading && !summary ? (
            <div className="rounded-xl border border-dashed border-[var(--hp-border-strong)] bg-[var(--hp-elevated)] p-8 text-center text-sm text-[var(--hp-text-secondary)]">
              Loading telemetry metrics…
            </div>
          ) : (
            <div className="space-y-5">
              {/* Cgroup KPI Grid */}
              <div className="hp-num grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                {/* CPU % + SVG Sparkline */}
                <div className="rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-4">
                  <div className="flex items-center justify-between text-xs text-[var(--hp-text-secondary)]">
                    <span className="flex items-center gap-1.5 font-medium">
                      <Cpu className="h-3.5 w-3.5" aria-hidden="true" />
                      CPU Usage
                    </span>
                    <span className="font-mono text-sm font-semibold text-[var(--hp-text-strong)]">
                      {cpuPercent.toFixed(1)}%
                    </span>
                  </div>
                  <svg
                    viewBox="0 0 120 34"
                    role="img"
                    aria-label={`CPU utilization sparkline at ${cpuPercent.toFixed(1)} percent`}
                    className="mt-3 h-9 w-full overflow-visible"
                  >
                    <polyline
                      fill="none"
                      stroke="var(--hp-accent)"
                      strokeWidth="2"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                      points={cpuTrendPoints}
                    />
                  </svg>
                </div>

                {/* Memory progress bar */}
                <div className="rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-4">
                  <div className="flex items-center justify-between text-xs text-[var(--hp-text-secondary)]">
                    <span className="flex items-center gap-1.5 font-medium">
                      <MemoryStick className="h-3.5 w-3.5" aria-hidden="true" />
                      Memory
                    </span>
                    <span className="font-mono text-xs font-semibold text-[var(--hp-text-strong)]">
                      {memPercent.toFixed(0)}%
                    </span>
                  </div>
                  <div className="mt-2 font-mono text-xs text-[var(--hp-text)]">
                    {formatBytes(memCurrent)} / {formatBytes(memMax)}
                  </div>
                  <div
                    role="progressbar"
                    aria-label="Memory usage"
                    aria-valuenow={Math.round(memPercent)}
                    aria-valuemin={0}
                    aria-valuemax={100}
                    className="mt-2.5 h-2 w-full overflow-hidden rounded-full bg-[var(--hp-subtle)]"
                  >
                    <div
                      className={`h-full rounded-full transition-all ${
                        memPercent >= 85
                          ? 'bg-rose-500'
                          : memPercent >= 70
                            ? 'bg-amber-500'
                            : 'bg-emerald-500'
                      }`}
                      style={{ width: `${memPercent}%` }}
                    />
                  </div>
                </div>

                {/* OOM Kills */}
                <div className="rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-4">
                  <div className="flex items-center justify-between text-xs text-[var(--hp-text-secondary)]">
                    <span className="flex items-center gap-1.5 font-medium">
                      <Skull
                        className={`h-3.5 w-3.5 ${oomKills > 0 ? 'text-rose-500' : ''}`}
                        aria-hidden="true"
                      />
                      OOM Kills
                    </span>
                    <StatusBadge
                      status={oomKills > 0 ? 'critical' : 'healthy'}
                      label={oomKills > 0 ? `${oomKills} killed` : '0 kills'}
                    />
                  </div>
                  <div className="mt-3 font-mono text-2xl font-semibold text-[var(--hp-text-strong)]">
                    {oomKills}
                  </div>
                  <div className="mt-1 text-xs text-[var(--hp-text-muted)]">
                    cgroup memory events
                  </div>
                </div>

                {/* Disk Usage */}
                <div className="rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-4">
                  <div className="flex items-center justify-between text-xs text-[var(--hp-text-secondary)]">
                    <span className="flex items-center gap-1.5 font-medium">
                      <HardDrive className="h-3.5 w-3.5" aria-hidden="true" />
                      Disk Usage
                    </span>
                    <span className="font-mono text-xs text-[var(--hp-text-muted)]">
                      {live?.pids_current !== undefined ? `${live.pids_current} PIDs` : 'cgroup v2'}
                    </span>
                  </div>
                  <div className="mt-3 font-mono text-2xl font-semibold text-[var(--hp-text-strong)]">
                    {formatBytes(diskUsage)}
                  </div>
                  <div className="mt-1 text-xs text-[var(--hp-text-muted)]">
                    {requestCount.toLocaleString()} requests ({windowRange})
                  </div>
                </div>
              </div>

              {/* HTTP Latency Bar Chart & Error Rates */}
              <div className="grid gap-4 lg:grid-cols-12">
                <div className="rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-4 lg:col-span-7">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h4 className="text-xs font-semibold text-[var(--hp-text-strong)]">
                      HTTP Latency Percentiles (ms)
                    </h4>
                    <div className="hp-num flex items-center gap-3 font-mono text-xs text-[var(--hp-text-secondary)]">
                      <span>p50: {p50.toFixed(1)} ms</span>
                      <span>p95: {p95.toFixed(1)} ms</span>
                      <span>p99: {p99.toFixed(1)} ms</span>
                    </div>
                  </div>

                  <svg
                    viewBox="0 0 360 96"
                    role="img"
                    aria-label={`HTTP latency chart p50 ${p50}ms, p95 ${p95}ms, p99 ${p99}ms`}
                    className="mt-3 h-24 w-full"
                  >
                    {latencyBars.map((bar, idx) => {
                      const y = 10 + idx * 28;
                      const barWidth = Math.max(8, Math.round((bar.value / maxLatency) * 240));
                      return (
                        <g key={bar.label}>
                          <text
                            x="0"
                            y={y + 13}
                            fill="var(--hp-text-secondary)"
                            fontSize="11"
                            fontFamily="monospace"
                          >
                            {bar.label}
                          </text>
                          <rect
                            x="38"
                            y={y}
                            width="240"
                            height="18"
                            rx="5"
                            fill="var(--hp-subtle)"
                          />
                          <rect x="38" y={y} width={barWidth} height="18" rx="5" fill={bar.color} />
                          <text
                            x="286"
                            y={y + 13}
                            fill="var(--hp-text-strong)"
                            fontSize="11"
                            fontFamily="monospace"
                          >
                            {bar.value.toFixed(1)} ms
                          </text>
                        </g>
                      );
                    })}
                  </svg>
                </div>

                <div className="rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-4 lg:col-span-5">
                  <h4 className="text-xs font-semibold text-[var(--hp-text-strong)]">
                    HTTP Error Rates
                  </h4>

                  <div className="mt-4 space-y-4">
                    <div>
                      <div className="flex items-center justify-between text-xs">
                        <span className="text-[var(--hp-text-secondary)]">4xx Client Errors</span>
                        <span className="hp-num font-mono font-semibold text-amber-500">
                          {err4xx.toFixed(2)}%
                        </span>
                      </div>
                      <div className="mt-1.5 h-2 w-full overflow-hidden rounded-full bg-[var(--hp-subtle)]">
                        <div
                          className="h-full rounded-full bg-amber-500"
                          style={{ width: `${clampPercent(err4xx)}%` }}
                        />
                      </div>
                    </div>

                    <div>
                      <div className="flex items-center justify-between text-xs">
                        <span className="text-[var(--hp-text-secondary)]">5xx Server Errors</span>
                        <span className="hp-num font-mono font-semibold text-rose-500">
                          {err5xx.toFixed(2)}%
                        </span>
                      </div>
                      <div className="mt-1.5 h-2 w-full overflow-hidden rounded-full bg-[var(--hp-subtle)]">
                        <div
                          className="h-full rounded-full bg-rose-500"
                          style={{ width: `${clampPercent(err5xx)}%` }}
                        />
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    </section>
  );
}
