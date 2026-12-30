import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClientProvider } from '@tanstack/react-query';
import { LiveLogViewer } from '../LiveLogViewer';
import { MetricsChartsCard } from '../MetricsChartsCard';
import { AlertsPanel } from '../AlertsPanel';
import { ObservabilityPage } from '../ObservabilityPage';
import { ScopeProvider } from '../../../lib/scope';
import { clearCsrfToken, setCsrfToken } from '../../../lib/api';
import { createQueryClient, queryKeys } from '../../../lib/queryClient';
import type {
  ActiveAlert,
  AlertRuleRecord,
  AppSpec,
  MetricsSummary,
  RoleBinding,
  Zone,
} from '../../../lib/types';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

class MockEventSource {
  static instances: MockEventSource[] = [];
  readonly url: string;
  readonly init?: EventSourceInit;
  onopen: ((ev: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent<string>) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  closed = false;
  close = vi.fn(() => {
    this.closed = true;
  });
  private listeners = new Map<string, Array<(ev: MessageEvent<string>) => void>>();

  constructor(url: string, init?: EventSourceInit) {
    this.url = url;
    this.init = init;
    MockEventSource.instances.push(this);
  }

  addEventListener(type: string, cb: (ev: MessageEvent<string>) => void) {
    const existing = this.listeners.get(type) ?? [];
    existing.push(cb);
    this.listeners.set(type, existing);
  }

  emitMessage(data: unknown) {
    const raw = typeof data === 'string' ? data : JSON.stringify(data);
    const ev = { data: raw } as MessageEvent<string>;
    this.onmessage?.(ev);
  }
}

const zoneA: Zone = {
  id: 'zone-a',
  slug: 'acme',
  name: 'Acme Prod',
  status: 'active',
  quota: { max_apps: 10, cpu_millicores: 4000, memory_mb: 8192, disk_gb: 100 },
  created_at: '2026-12-29T00:00:00Z',
  updated_at: '2026-12-29T00:00:00Z',
};

const app1: AppSpec = {
  id: 'app-1',
  name: 'Billing API',
  slug: 'billing-api',
  zone_id: 'zone-a',
  provider_id: 'go',
  runtime_version: '1.23',
  migration_policy: 'MANUAL_ONLY',
  status: 'active',
  primary_domain: 'billing.acme.example',
  resources: { cpu_millicores: 1000, memory_mb: 512, disk_gb: 10, tasks_max: 128 },
  created_at: '2026-12-29T00:00:00Z',
  updated_at: '2026-12-29T00:00:00Z',
};

const adminBinding: RoleBinding = {
  id: 'rb-admin',
  user_id: 'u-admin',
  scope_type: 'global',
  role: 'global_admin',
  created_at: '2026-12-29T00:00:00Z',
};

describe('Observability (LiveLogViewer, MetricsChartsCard, AlertsPanel, ObservabilityPage)', () => {
  beforeEach(() => {
    MockEventSource.instances = [];
    vi.stubGlobal('EventSource', MockEventSource);
    clearCsrfToken();
    setCsrfToken('test-csrf-token');
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('streams SSE logs, switches sources, pauses/resumes, filters, clears, and closes EventSource cleanly on switch & unmount', async () => {
    const user = userEvent.setup();
    const { unmount } = render(<LiveLogViewer appId="app-1" initialSource="journald" />);

    expect(MockEventSource.instances).toHaveLength(1);
    const firstEs = MockEventSource.instances[0];
    expect(firstEs.url).toContain('/api/v1/apps/app-1/logs/stream');
    expect(firstEs.url).toContain('source=journald');

    act(() => {
      firstEs.emitMessage({
        timestamp_unix_ms: 1735490000000,
        source: 'journald',
        stream: 'stdout',
        line: 'server listening on :8080',
      });
      firstEs.emitMessage({
        timestamp_unix_ms: 1735490001000,
        source: 'journald',
        stream: 'stderr',
        line: 'database connection timeout',
      });
    });

    expect(screen.getByText('server listening on :8080')).toBeInTheDocument();
    expect(screen.getByText('database connection timeout')).toBeInTheDocument();

    // Filter logs
    await user.type(screen.getByLabelText(/filter logs/i), 'timeout');
    expect(screen.queryByText('server listening on :8080')).not.toBeInTheDocument();
    expect(screen.getByText('database connection timeout')).toBeInTheDocument();
    await user.clear(screen.getByLabelText(/filter logs/i));

    // Pause stream, emit chunk (buffered), then Resume to flush
    await user.click(screen.getByRole('button', { name: /pause/i }));
    act(() => {
      firstEs.emitMessage({
        timestamp_unix_ms: 1735490002000,
        source: 'journald',
        stream: 'stdout',
        line: 'buffered while paused',
      });
    });
    expect(screen.queryByText('buffered while paused')).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /resume/i }));
    expect(screen.getByText('buffered while paused')).toBeInTheDocument();

    // Clear logs
    await user.click(screen.getByRole('button', { name: /clear/i }));
    expect(screen.queryByText('buffered while paused')).not.toBeInTheDocument();

    // Switch source to Nginx Error -> closes old EventSource and opens new one
    await user.click(screen.getByRole('tab', { name: 'Nginx Error' }));
    expect(firstEs.close).toHaveBeenCalledTimes(1);
    expect(MockEventSource.instances).toHaveLength(2);
    const secondEs = MockEventSource.instances[1];
    expect(secondEs.url).toContain('source=nginx_error');

    // Unmount MUST close active EventSource
    unmount();
    expect(secondEs.close).toHaveBeenCalledTimes(1);
  });

  it('renders MetricsChartsCard with cgroup CPU, memory progress bar, OOM kills, latency p50/p95/p99, error rates, and window switching', async () => {
    const summaryByWindow: Record<string, MetricsSummary> = {
      '1h': {
        app_id: 'app-1',
        window: '1h',
        cpu_percent: 42.5,
        memory_current_bytes: 256 * 1024 * 1024,
        memory_max_bytes: 512 * 1024 * 1024,
        oom_kill_count: 1,
        disk_usage_bytes: 2 * 1024 * 1024 * 1024,
        latency_p50_ms: 12.4,
        latency_p95_ms: 48.9,
        latency_p99_ms: 112.0,
        request_count: 15420,
        error_4xx_rate: 1.25,
        error_5xx_rate: 0.35,
      },
      '24h': {
        app_id: 'app-1',
        window: '24h',
        cpu_percent: 31.0,
        memory_current_bytes: 200 * 1024 * 1024,
        memory_max_bytes: 512 * 1024 * 1024,
        oom_kill_count: 2,
        disk_usage_bytes: 2 * 1024 * 1024 * 1024,
        latency_p50_ms: 15.0,
        latency_p95_ms: 60.0,
        latency_p99_ms: 150.0,
        request_count: 320000,
        error_4xx_rate: 0.9,
        error_5xx_rate: 0.12,
      },
    };

    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.startsWith('/api/v1/apps/app-1/metrics/summary')) {
        const win = new URL(url, 'http://localhost').searchParams.get('window') ?? '1h';
        return jsonResponse(summaryByWindow[win] ?? summaryByWindow['1h']);
      }
      if (url === '/api/v1/apps/app-1/metrics/live') {
        return jsonResponse({
          app_id: 'app-1',
          cpu_usage_usec: 120000,
          memory_current_bytes: 256 * 1024 * 1024,
          memory_max_bytes: 512 * 1024 * 1024,
          oom_kill_count: 1,
          pids_current: 14,
          disk_usage_bytes: 2 * 1024 * 1024 * 1024,
          active_state: 'active',
          sub_state: 'running',
          restart_count: 0,
          collected_at_unix_ms: Date.now(),
        });
      }
      return jsonResponse({ type: 'about:blank', title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    const queryClient = createQueryClient();
    const user = userEvent.setup();

    render(
      <QueryClientProvider client={queryClient}>
        <MetricsChartsCard appId="app-1" />
      </QueryClientProvider>,
    );

    expect(await screen.findByText('42.5%')).toBeInTheDocument();
    expect(screen.getByRole('progressbar', { name: /memory usage/i })).toHaveAttribute(
      'aria-valuenow',
      '50',
    );
    expect(screen.getByText('1 killed')).toBeInTheDocument();
    expect(screen.getByText(/p50: 12\.4 ms/i)).toBeInTheDocument();
    expect(screen.getByText(/p95: 48\.9 ms/i)).toBeInTheDocument();
    expect(screen.getByText(/p99: 112\.0 ms/i)).toBeInTheDocument();
    expect(screen.getByText('1.25%')).toBeInTheDocument();
    expect(screen.getByText('0.35%')).toBeInTheDocument();

    // Switch window to 24h
    await user.click(screen.getByRole('button', { name: '24h' }));
    expect(await screen.findByText('31.0%')).toBeInTheDocument();
    expect(screen.getByText(/p99: 150\.0 ms/i)).toBeInTheDocument();
  });

  it('renders active alerts (no-store) and supports Alert Rules CRUD via Drawer with immediate TanStack Query invalidation', async () => {
    const activeAlerts: ActiveAlert[] = [
      {
        id: 'alert-1',
        app_id: 'app-1',
        severity: 'critical',
        status: 'active',
        summary: 'billing-api entered CRASH_LOOP_BACKOFF',
        fired_at: '2026-12-29T05:00:00Z',
      },
    ];
    let rules: AlertRuleRecord[] = [
      {
        id: 'rule-1',
        app_id: 'app-1',
        name: 'TLS Expiry Guard',
        rule_type: 'tls_expiry',
        threshold: { days_remaining: 14 },
        channel_type: 'slack',
        enabled: true,
        created_at: '2026-12-29T00:00:00Z',
        updated_at: '2026-12-29T00:00:00Z',
      },
    ];

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';

      if (url === '/api/v1/alerts/active' && method === 'GET') {
        expect(init?.cache).toBe('no-store');
        return jsonResponse({ items: activeAlerts });
      }
      if (url === '/api/v1/alert-rules' && method === 'GET') {
        return jsonResponse({ items: rules });
      }
      if (url === '/api/v1/alert-rules' && method === 'POST') {
        const body = JSON.parse(String(init?.body));
        const created: AlertRuleRecord = {
          id: 'rule-2',
          name: body.name,
          rule_type: body.rule_type,
          threshold: body.threshold,
          channel_type: body.channel_type,
          enabled: body.enabled ?? true,
          created_at: '2026-12-29T05:10:00Z',
          updated_at: '2026-12-29T05:10:00Z',
        };
        rules = [...rules, created];
        return jsonResponse(created, 201);
      }
      if (url === '/api/v1/alert-rules/rule-1' && method === 'DELETE') {
        rules = rules.filter((r) => r.id !== 'rule-1');
        return new Response(null, { status: 204 });
      }
      return jsonResponse({ type: 'about:blank', title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    const queryClient = createQueryClient();
    const invalidateSpy = vi.spyOn(queryClient, 'invalidateQueries');
    const user = userEvent.setup();

    render(
      <QueryClientProvider client={queryClient}>
        <AlertsPanel appId="app-1" />
      </QueryClientProvider>,
    );

    expect(await screen.findByText('billing-api entered CRASH_LOOP_BACKOFF')).toBeInTheDocument();
    expect(screen.getByText('TLS Expiry Guard')).toBeInTheDocument();

    // Create a disk > 85% alert rule via Drawer
    await user.click(screen.getByRole('button', { name: /create alert rule/i }));
    const createDrawer = screen.getByRole('dialog', { name: /create alert rule/i });
    await user.type(within(createDrawer).getByLabelText(/rule name/i), 'Disk High Watermark');
    await user.selectOptions(within(createDrawer).getByLabelText(/condition type/i), 'disk_quota');
    await user.selectOptions(
      within(createDrawer).getByLabelText(/notification channel/i),
      'pagerduty',
    );
    await user.click(within(createDrawer).getByRole('button', { name: /create alert rule/i }));

    await waitFor(() => {
      expect(invalidateSpy).toHaveBeenCalledWith({
        queryKey: queryKeys.observability.alertRules,
      });
    });
    expect(await screen.findByText('Disk High Watermark')).toBeInTheDocument();

    // Delete existing rule
    await user.click(screen.getByRole('button', { name: /delete alert rule tls expiry guard/i }));
    await waitFor(() => {
      expect(screen.queryByText('TLS Expiry Guard')).not.toBeInTheDocument();
    });
  });

  it('renders ObservabilityPage scoped to active Zone apps', async () => {
    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url === '/api/v1/apps') return jsonResponse({ items: [app1] });
      if (url.startsWith('/api/v1/apps/app-1/metrics/summary')) {
        return jsonResponse({
          app_id: 'app-1',
          window: '1h',
          cpu_percent: 18.0,
          memory_current_bytes: 128 * 1024 * 1024,
          memory_max_bytes: 512 * 1024 * 1024,
          oom_kill_count: 0,
          disk_usage_bytes: 500 * 1024 * 1024,
          latency_p50_ms: 8.5,
          latency_p95_ms: 21.0,
          latency_p99_ms: 45.0,
          request_count: 1000,
          error_4xx_rate: 0.2,
          error_5xx_rate: 0.0,
        });
      }
      if (url === '/api/v1/apps/app-1/metrics/live') {
        return jsonResponse({
          app_id: 'app-1',
          cpu_usage_usec: 50000,
          memory_current_bytes: 128 * 1024 * 1024,
          memory_max_bytes: 512 * 1024 * 1024,
          oom_kill_count: 0,
          pids_current: 4,
          disk_usage_bytes: 500 * 1024 * 1024,
          active_state: 'active',
          sub_state: 'running',
          restart_count: 0,
          collected_at_unix_ms: Date.now(),
        });
      }
      if (url === '/api/v1/alerts/active') return jsonResponse({ items: [] });
      if (url === '/api/v1/alert-rules') return jsonResponse({ items: [] });
      return jsonResponse({ type: 'about:blank', title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    const queryClient = createQueryClient();
    const { unmount } = render(
      <QueryClientProvider client={queryClient}>
        <ScopeProvider userId="u-admin" initialBindings={[adminBinding]} initialZones={[zoneA]} initialSubzones={[]}>
          <ObservabilityPage />
        </ScopeProvider>
      </QueryClientProvider>,
    );

    expect(await screen.findByText('18.0%')).toBeInTheDocument();
    expect(screen.getByRole('region', { name: /live log viewer/i })).toBeInTheDocument();
    expect(screen.getByRole('region', { name: /active alerts/i })).toBeInTheDocument();

    unmount();
  });
});
