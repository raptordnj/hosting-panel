import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClientProvider } from '@tanstack/react-query';
import { DashboardPage } from '../DashboardPage';
import { ScopeProvider } from '../../../lib/scope';
import { createQueryClient } from '../../../lib/queryClient';
import type { ActiveAlert, AppSpec, NodeInfo, RoleBinding, Zone } from '../../../lib/types';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const zoneA: Zone = {
  id: 'zone-a',
  slug: 'acme',
  name: 'Acme Prod',
  status: 'active',
  quota: { max_apps: 20, cpu_millicores: 8000, memory_mb: 16384, disk_gb: 200 },
  created_at: '2026-12-29T00:00:00Z',
  updated_at: '2026-12-29T00:00:00Z',
};

const sampleApps: AppSpec[] = [
  {
    id: 'app-web',
    name: 'Storefront Web',
    slug: 'storefront-web',
    zone_id: 'zone-a',
    provider_id: 'nodejs',
    runtime_version: '22.14.0',
    migration_policy: 'MANUAL_ONLY',
    status: 'active',
    port: 3000,
    primary_domain: 'shop.acme.example',
    resources: { cpu_millicores: 1000, memory_mb: 1024, disk_gb: 20, tasks_max: 256 },
    active_release_id: 'rel-104',
    created_at: '2026-12-29T00:00:00Z',
    updated_at: '2026-12-29T00:00:00Z',
  },
  {
    id: 'app-api',
    name: 'Laravel Billing',
    slug: 'laravel-billing',
    zone_id: 'zone-a',
    provider_id: 'php',
    runtime_version: '8.4',
    migration_policy: 'MANUAL_ONLY',
    status: 'active',
    primary_domain: 'billing.acme.example',
    resources: { cpu_millicores: 2000, memory_mb: 2048, disk_gb: 30, tasks_max: 256 },
    created_at: '2026-12-29T00:00:00Z',
    updated_at: '2026-12-29T00:00:00Z',
  },
];

const sampleNodes: NodeInfo[] = [
  {
    id: 'node-1',
    name: 'edge-eu-01',
    address: '10.0.1.10:9443',
    role: 'both',
    status: 'online',
    os_info: {
      hostname: 'edge-eu-01',
      os_id: 'ubuntu',
      os_version_id: '24.04',
      os_pretty_name: 'Ubuntu 24.04 LTS',
      arch: 'amd64',
      kernel_version: '6.8.0',
      selinux_mode: 'disabled',
      cgroup_version: 2,
      cpu_cores: 16,
      memory_total_bytes: 32 * 1024 ** 3,
      disk_total_bytes: 500 * 1024 ** 3,
      disk_free_bytes: 350 * 1024 ** 3,
      agent_version: '1.0.0',
    },
    cert_serial: '01',
    cert_fingerprint: 'sha256:aaa',
    cert_expires_at: '2027-12-29T00:00:00Z',
    last_heartbeat_at: '2026-12-30T08:00:00Z',
    created_at: '2026-12-29T00:00:00Z',
    updated_at: '2026-12-30T08:00:00Z',
  },
];

const sampleAlerts: ActiveAlert[] = [
  {
    id: 'alert-1',
    app_id: 'app-web',
    severity: 'warning',
    status: 'active',
    summary: 'shop.acme.example latency p95 above 250ms',
    fired_at: '2026-12-30T07:55:00Z',
  },
];

const adminBinding: RoleBinding = {
  id: 'rb-admin',
  user_id: 'u-admin',
  scope_type: 'global',
  role: 'global_admin',
  created_at: '2026-12-29T00:00:00Z',
};

describe('DashboardPage', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('renders calm greeting header, 4-column health strip with All healthy, full-width sites list, and no raw audit stream', async () => {
    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url === '/api/v1/apps') return jsonResponse({ items: sampleApps });
      if (url === '/api/v1/nodes') return jsonResponse({ nodes: sampleNodes });
      if (url === '/api/v1/alerts/active') return jsonResponse({ items: [] });
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    const onSelectApp = vi.fn();
    const onNavigatePath = vi.fn();
    const user = userEvent.setup();

    render(
      <QueryClientProvider client={createQueryClient()}>
        <ScopeProvider
          userId="u-admin"
          initialBindings={[adminBinding]}
          initialZones={[zoneA]}
          initialSubzones={[]}
        >
          <DashboardPage onSelectApp={onSelectApp} onNavigatePath={onNavigatePath} />
        </ScopeProvider>
      </QueryClientProvider>,
    );

    // Quiet greeting header + single primary CTA
    expect(screen.getByText('Welcome back')).toBeInTheDocument();
    expect(
      screen.getByRole('heading', { name: /your infrastructure/i }),
    ).toBeInTheDocument();

    // 4-column health strip
    const healthStrip = screen.getByRole('region', { name: /server health summary/i });
    expect(await within(healthStrip).findByText('16 vCPU · 32 GB')).toBeInTheDocument();
    expect(within(healthStrip).getByText('350 GB')).toBeInTheDocument();
    expect(within(healthStrip).getByText('All healthy')).toBeInTheDocument();
    expect(
      within(healthStrip).getByRole('progressbar', { name: /cluster ram allocation/i }),
    ).toBeInTheDocument();
    expect(
      within(healthStrip).getByRole('progressbar', { name: /cluster disk utilization/i }),
    ).toBeInTheDocument();

    // No alert callout banner when alerts.length === 0
    expect(
      screen.queryByRole('status', { name: /active infrastructure alerts/i }),
    ).not.toBeInTheDocument();

    // Raw audit log stream is not fetched or rendered on Home
    expect(
      fetchMock.mock.calls.some(([u]) => String(u).startsWith('/api/v1/audit')),
    ).toBe(false);

    // Full-width sites list with clickable domain, calm runtime pill, Running badge, and 3 actions
    const fleetSection = screen.getByRole('region', { name: /site fleet/i });
    const domainLink = within(fleetSection).getByRole('link', { name: /shop\.acme\.example/i });
    expect(domainLink).toHaveAttribute('href', 'http://shop.acme.example');
    expect(within(fleetSection).getByText('Node.js 22.14.0')).toBeInTheDocument();
    expect(within(fleetSection).getByText('PHP 8.4')).toBeInTheDocument();
    expect(within(fleetSection).getAllByText('Running')).toHaveLength(2);

    // Inline actions: Files, Terminal, Manage
    await user.click(screen.getByRole('button', { name: /files for storefront web/i }));
    expect(onSelectApp).toHaveBeenCalledWith('app-web', 'files');

    await user.click(screen.getByRole('button', { name: /terminal for storefront web/i }));
    expect(onSelectApp).toHaveBeenCalledWith('app-web', 'access');

    const manageButtons = within(fleetSection).getAllByRole('button', { name: /^manage$/i });
    await user.click(manageButtons[0]);
    expect(onSelectApp).toHaveBeenCalledWith('app-web');

    // Primary New Site CTA & subtle View activity link
    await user.click(screen.getByRole('button', { name: /^new site$/i }));
    expect(onNavigatePath).toHaveBeenCalledWith('/wizard');

    await user.click(screen.getByRole('button', { name: /view activity/i }));
    expect(onNavigatePath).toHaveBeenCalledWith('/audit');
  });

  it('surfaces a calm alert callout banner only when active alerts exist', async () => {
    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url === '/api/v1/apps') return jsonResponse({ items: sampleApps });
      if (url === '/api/v1/nodes') return jsonResponse({ nodes: sampleNodes });
      if (url === '/api/v1/alerts/active') return jsonResponse({ items: sampleAlerts });
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    const onNavigatePath = vi.fn();
    const user = userEvent.setup();

    render(
      <QueryClientProvider client={createQueryClient()}>
        <ScopeProvider
          userId="u-admin"
          initialBindings={[adminBinding]}
          initialZones={[zoneA]}
          initialSubzones={[]}
        >
          <DashboardPage onSelectApp={vi.fn()} onNavigatePath={onNavigatePath} />
        </ScopeProvider>
      </QueryClientProvider>,
    );

    const alertBanner = await screen.findByRole('status', {
      name: /active infrastructure alerts/i,
    });
    expect(alertBanner).toHaveTextContent(/1 active alert requires attention/i);
    expect(alertBanner).toHaveTextContent(/latency p95 above 250ms/i);

    await user.click(within(alertBanner).getByRole('button', { name: /review in monitoring/i }));
    expect(onNavigatePath).toHaveBeenCalledWith('/observability');
  });

  it('degrades gracefully when /api/v1/nodes returns 403 for scoped non-admin users', async () => {
    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url === '/api/v1/apps') return jsonResponse({ items: [sampleApps[0]] });
      if (url === '/api/v1/nodes') {
        return jsonResponse({ title: 'Forbidden', status: 403 }, 403);
      }
      if (url === '/api/v1/alerts/active') return jsonResponse({ items: [] });
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    const operatorBinding: RoleBinding = {
      id: 'rb-op',
      user_id: 'u-op',
      scope_type: 'zone_only',
      zone_id: 'zone-a',
      role: 'operator',
      created_at: '2026-12-29T00:00:00Z',
    };

    render(
      <QueryClientProvider client={createQueryClient()}>
        <ScopeProvider
          userId="u-op"
          initialBindings={[operatorBinding]}
          initialZones={[zoneA]}
          initialSubzones={[]}
        >
          <DashboardPage onSelectApp={vi.fn()} onNavigatePath={vi.fn()} />
        </ScopeProvider>
      </QueryClientProvider>,
    );

    expect(await screen.findByText('Storefront Web')).toBeInTheDocument();
    const healthStrip = screen.getByRole('region', { name: /server health summary/i });
    expect(within(healthStrip).getByText('1 vCPU · 1 GB')).toBeInTheDocument();
    expect(within(healthStrip).getByText('All healthy')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });
});
