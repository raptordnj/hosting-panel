import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { App } from './App';
import { api, clearCsrfToken, setCsrfToken } from './lib/api';
import { createQueryClient } from './lib/queryClient';
import type {
  AppSpec,
  CompatibilityMatrixSnapshot,
  NodeInfo,
  RoleBinding,
  SessionResponse,
  Zone,
} from './lib/types';

function jsonResponse(body: unknown, status = 200, contentType = 'application/json'): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': contentType },
  });
}

class MockEventSource {
  static instances: MockEventSource[] = [];
  readonly url: string;
  onopen: ((ev: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent<string>) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  close = vi.fn();

  constructor(url: string) {
    this.url = url;
    MockEventSource.instances.push(this);
  }

  addEventListener() {
    // noop
  }

  removeEventListener() {
    // noop
  }
}

const zoneA: Zone = {
  id: 'zone-a',
  slug: 'acme',
  name: 'Acme Prod',
  status: 'active',
  allowed_domains: ['acme.example'],
  quota: { max_apps: 20, cpu_millicores: 8000, memory_mb: 16384, disk_gb: 200 },
  assigned_node_ids: ['node-1'],
  created_at: '2026-12-29T00:00:00Z',
  updated_at: '2026-12-29T00:00:00Z',
};

const app1: AppSpec = {
  id: 'app-1',
  name: 'Billing API',
  slug: 'billing-api',
  zone_id: 'zone-a',
  subzone_id: null,
  target_node_id: 'node-1',
  provider_id: 'go',
  runtime_version: '1.24.1',
  migration_policy: 'MANUAL_ONLY',
  status: 'active',
  primary_domain: 'billing.acme.example',
  resources: { cpu_millicores: 1000, memory_mb: 512, disk_gb: 10, tasks_max: 128 },
  active_release_id: 'rel-1',
  created_at: '2026-12-29T00:00:00Z',
  updated_at: '2026-12-29T00:00:00Z',
};

const app1Staging: AppSpec = {
  ...app1,
  id: 'app-1-staging',
  name: 'Billing API Staging',
  slug: 'billing-api-staging',
  primary_domain: 'staging.billing.acme.example',
  staging_of_app_id: 'app-1',
};

const sampleNode: NodeInfo = {
  id: 'node-1',
  name: 'prod-node-1',
  address: '10.0.1.10:9443',
  role: 'both',
  status: 'online',
  os_info: {
    hostname: 'prod-node-1',
    os_id: 'ubuntu',
    os_version_id: '24.04',
    os_pretty_name: 'Ubuntu 24.04 LTS',
    arch: 'amd64',
    kernel_version: '6.8.0',
    selinux_mode: 'disabled',
    cgroup_version: 2,
    cpu_cores: 8,
    memory_total_bytes: 16 * 1024 ** 3,
    disk_total_bytes: 200 * 1024 ** 3,
    disk_free_bytes: 120 * 1024 ** 3,
    agent_version: '1.0.0',
  },
  cert_serial: '01',
  cert_fingerprint: 'sha256:abc',
  cert_expires_at: '2027-12-29T00:00:00Z',
  last_heartbeat_at: '2026-12-29T05:00:00Z',
  created_at: '2026-12-29T00:00:00Z',
  updated_at: '2026-12-29T00:00:00Z',
};

const matrixSnapshot: CompatibilityMatrixSnapshot = {
  generated_at: '2026-12-29T06:00:00Z',
  entries: [
    {
      provider_id: 'go',
      distro_id: 'ubuntu',
      distro_version: '24.04',
      arch: 'amd64',
      support: 'tier1',
      support_tier: 'verified',
      gates_passed: 15,
      min_version: '1.22',
    },
  ],
};

const adminBinding: RoleBinding = {
  id: 'rb-admin',
  user_id: 'u-admin',
  scope_type: 'global',
  role: 'global_admin',
  created_at: '2026-12-29T00:00:00Z',
};

const operatorBinding: RoleBinding = {
  id: 'rb-op',
  user_id: 'u-ops',
  scope_type: 'zone_only',
  zone_id: 'zone-a',
  role: 'operator',
  created_at: '2026-12-29T00:00:00Z',
};

const adminSession: SessionResponse = {
  user_id: 'u-admin',
  email: 'admin@acme.example',
  auth_method: 'session',
  session_id: 'sess-admin',
  csrf_token: 'csrf-admin',
  expires_at: '2026-12-30T00:00:00Z',
  role_bindings: [adminBinding],
};

const nonAdminSession: SessionResponse = {
  user_id: 'u-ops',
  email: 'ops@acme.example',
  auth_method: 'session',
  session_id: 'sess-ops',
  csrf_token: 'csrf-ops',
  expires_at: '2026-12-30T00:00:00Z',
  role_bindings: [operatorBinding],
};

function createShellFetchMock(session: SessionResponse | null) {
  let apps: AppSpec[] = [app1];

  return vi.fn<typeof fetch>(async (input, init) => {
    const url = typeof input === 'string' ? input : input.toString();
    const method = init?.method ?? 'GET';

    if (url === '/api/v1/auth/session' && method === 'GET') {
      if (!session) {
        return jsonResponse(
          { type: 'about:blank', title: 'Unauthorized', status: 401, detail: 'authentication required' },
          401,
          'application/problem+json',
        );
      }
      return jsonResponse(session);
    }

    if (url === '/api/v1/auth/login' && method === 'POST') {
      return jsonResponse({
        user: {
          id: 'u-admin',
          email: 'admin@acme.example',
          display_name: 'Admin',
          status: 'active',
          created_at: '2026-12-29T00:00:00Z',
          updated_at: '2026-12-29T00:00:00Z',
        },
        session_id: 'sess-admin',
        csrf_token: 'csrf-login',
        expires_at: '2026-12-30T00:00:00Z',
      });
    }

    if (url === '/api/v1/zones' && method === 'GET') {
      return jsonResponse({ items: [zoneA] });
    }
    if (url === '/api/v1/zones/zone-a/subzones' && method === 'GET') {
      return jsonResponse({ items: [] });
    }
    if (url.startsWith('/api/v1/role-bindings') && method === 'GET') {
      return jsonResponse({ items: session?.role_bindings ?? [] });
    }

    if (url === '/api/v1/apps' && method === 'GET') {
      return jsonResponse({ items: apps });
    }
    if (url === '/api/v1/apps/preflight' && method === 'POST') {
      return jsonResponse({
        ready: true,
        checks: [{ name: 'scope_auth', passed: true, message: 'ok' }],
      });
    }
    if (url === '/api/v1/apps' && method === 'POST') {
      const body = JSON.parse(String(init?.body));
      const created: AppSpec = {
        ...app1,
        id: 'app-created-1',
        name: body.name || 'New App',
        slug: body.slug || 'new-app',
        provider_id: body.provider_id || 'nodejs',
        primary_domain: body.primary_domain || 'new.acme.example',
        status: 'provisioning',
      };
      apps = [...apps, created];
      return jsonResponse(created, 201);
    }
    if (url === '/api/v1/apps/app-created-1/deploy' && method === 'POST') {
      return jsonResponse(
        {
          id: 'wf-created-1',
          kind: 'DEPLOY_APP',
          status: 'RUNNING',
          idempotency_key: 'idem-created-1',
          app_id: 'app-created-1',
          submitted_by: session?.user_id ?? 'u-admin',
          created_at: '2026-12-29T06:00:00Z',
          updated_at: '2026-12-29T06:00:00Z',
        },
        202,
      );
    }
    if (url === '/api/v1/db-engines' && method === 'GET') {
      return jsonResponse({ items: [] });
    }
    if (url === '/api/v1/apps/app-1' && method === 'GET') {
      return jsonResponse(app1);
    }
    if (url === '/api/v1/apps/app-1-staging' && method === 'GET') {
      return jsonResponse(app1Staging);
    }
    if (url === '/api/v1/apps/app-created-1' && method === 'GET') {
      const found = apps.find((a) => a.id === 'app-created-1');
      return found
        ? jsonResponse(found)
        : jsonResponse({ type: 'about:blank', title: 'Not Found', status: 404 }, 404);
    }
    if (url === '/api/v1/apps/app-1/staging/clone' && method === 'POST') {
      apps = [...apps, app1Staging];
      return jsonResponse(app1Staging, 201);
    }
    if (url.match(/^\/api\/v1\/apps\/[^/]+\/process\/status$/) && method === 'GET') {
      return jsonResponse({
        app_id: 'app-1',
        unit_name: 'hosting-app-1.service',
        status: 'ACTIVE',
        active_state: 'active',
        sub_state: 'running',
        main_pid: 4242,
        restart_count: 0,
        uptime_seconds: 600,
        last_exit_code: 0,
      });
    }
    if (url.match(/^\/api\/v1\/apps\/[^/]+\/secrets\/masked$/) && method === 'GET') {
      return jsonResponse({ items: [] });
    }
    if (url.match(/^\/api\/v1\/apps\/[^/]+\/workflows$/) && method === 'GET') {
      return jsonResponse({ items: [] });
    }

    // Backend observability shape (error_rate_4xx / error_rate_5xx / total_samples)
    if (url.startsWith('/api/v1/apps/app-1/metrics/summary') && method === 'GET') {
      return jsonResponse({
        app_id: 'app-1',
        window: '1h',
        cpu_percent: 27.5,
        memory_current_bytes: 256 * 1024 * 1024,
        memory_max_bytes: 512 * 1024 * 1024,
        memory_percent: 50,
        oom_kill_count: 0,
        disk_usage_bytes: 512 * 1024 * 1024,
        latency_p50_ms: 11.2,
        latency_p95_ms: 34.5,
        latency_p99_ms: 78.9,
        error_rate_4xx: 1.75,
        error_rate_5xx: 0.45,
        total_samples: 8420,
        generated_at: '2026-12-29T06:00:00Z',
      });
    }
    if (url === '/api/v1/apps/app-1/metrics/live' && method === 'GET') {
      return jsonResponse({
        app_id: 'app-1',
        cpu_usage_usec: 100000,
        memory_current_bytes: 256 * 1024 * 1024,
        memory_max_bytes: 512 * 1024 * 1024,
        oom_kill_count: 0,
        pids_current: 6,
        disk_usage_bytes: 512 * 1024 * 1024,
        active_state: 'active',
        sub_state: 'running',
        restart_count: 0,
        collected_at: '2026-12-29T06:00:00Z',
      });
    }
    if (url === '/api/v1/alerts/active' && method === 'GET') {
      return jsonResponse([]);
    }
    if (url === '/api/v1/alert-rules' && method === 'GET') {
      return jsonResponse([]);
    }
    if (url.startsWith('/api/v1/audit') && method === 'GET') {
      return jsonResponse({ items: [] });
    }
    if (url === '/api/v1/auth/tokens' && method === 'GET') {
      return jsonResponse({ items: [] });
    }
    if (url === '/api/v1/auth/2fa/status' && method === 'GET') {
      return jsonResponse({ enabled: false, verified_at: null, recovery_codes_remaining: 0 });
    }
    if (url.match(/^\/api\/v1\/apps\/[^/]+\/files/) && method === 'GET') {
      return jsonResponse({
        path: '',
        entries: [
          {
            name: 'server.go',
            rel_path: 'server.go',
            is_dir: false,
            is_symlink: false,
            size_bytes: 1024,
            mode_octal: '0644',
            mode: 0o644,
            uid: 1000,
            gid: 1000,
            mod_time: '2026-12-30T08:00:00Z',
            writable: true,
          },
        ],
      });
    }
    if (url.match(/^\/api\/v1\/apps\/[^/]+\/access\/(accounts|ssh-keys|sessions)/) && method === 'GET') {
      return jsonResponse({ items: [] });
    }
    if (url.match(/^\/api\/v1\/apps\/[^/]+\/(certificates|redirects|databases|cron|backups)$/) && method === 'GET') {
      return jsonResponse({ items: [] });
    }
    if (url.match(/^\/api\/v1\/apps\/[^/]+\/nginx$/) && method === 'GET') {
      return jsonResponse({
        app_id: 'app-1',
        http2_enabled: true,
        http3_enabled: false,
        gzip_enabled: true,
        brotli_enabled: false,
        websocket_enabled: true,
        grpc_enabled: false,
        fastcgi_cache_enabled: false,
        cache_ttl_seconds: 60,
        rate_limit_rps: 0,
        client_max_body_mb: 64,
        custom_directives: '',
        updated_at: '2026-12-30T08:00:00Z',
      });
    }
    if (url.match(/^\/api\/v1\/apps\/[^/]+\/backups\/policy$/) && method === 'GET') {
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    }
    if (url === '/api/v1/backup-targets' && method === 'GET') {
      if (session?.role_bindings?.some((b) => b.role === 'global_admin')) {
        return jsonResponse({ items: [] });
      }
      return jsonResponse({ title: 'Forbidden', status: 403 }, 403);
    }
    if (url.match(/^\/api\/v1\/apps\/[^/]+\/security\/rules$/) && method === 'GET') {
      return jsonResponse({ app_id: 'app-1', rules: [] });
    }
    if (url === '/api/v1/nodes/node-1/firewall' && method === 'GET') {
      return jsonResponse({ node_id: 'node-1', rules: [] });
    }
    if (url === '/api/v1/nodes/node-1/fail2ban' && method === 'GET') {
      return jsonResponse({ node_id: 'node-1', available: true, jails: [] });
    }
    if (url === '/api/v1/nodes/node-1/services' && method === 'GET') {
      return jsonResponse({
        node_id: 'node-1',
        services: [
          {
            name: 'nginx',
            unit_name: 'nginx.service',
            load_state: 'loaded',
            active_state: 'active',
            sub_state: 'running',
            main_pid: 1024,
            memory_current_bytes: 32 * 1024 * 1024,
            uptime_seconds: 3600,
            enabled: true,
            description: 'High performance web server',
          },
        ],
      });
    }

    // Backend wizard catalog shape (`runtimes` + `display_name`)
    if (url === '/api/v1/wizard/schemas' && method === 'GET') {
      return jsonResponse({
        version: 'v1',
        generated_at: '2026-12-29T06:00:00Z',
        runtimes: [
          {
            provider_id: 'nodejs',
            display_name: 'Node.js / Bun',
            description: 'Node.js runtime',
            requires_listen_port: true,
            supports_worker_only: true,
            package_managers: ['pnpm', 'npm'],
            process_managers: ['systemd', 'pm2'],
            default_migration_policy: 'MANUAL_ONLY',
            frameworks: [
              {
                id: 'nextjs',
                display_name: 'Next.js',
                supports_migrations: true,
                supports_workers: true,
              },
            ],
            default_probe: {
              type: 'http',
              path: '/healthz',
              expected_status_code: 200,
              timeout_sec: 3,
            },
          },
        ],
      });
    }

    if (url === '/api/v1/nodes' && method === 'GET') {
      return jsonResponse({ nodes: [sampleNode] });
    }
    if (url === '/api/v1/nodes/node-1/drift' && method === 'GET') {
      return jsonResponse({ reports: [] });
    }
    if (url === '/api/v1/runtimes/matrix' && method === 'GET') {
      return jsonResponse(matrixSnapshot);
    }
    if (url === '/api/v1/nodes/node-1/runtimes' && method === 'GET') {
      return jsonResponse({
        node_id: 'node-1',
        versions: [
          {
            provider_id: 'go',
            version: '1.24.1',
            binary_path: '/opt/runtimes/go/1.24.1/bin/go',
            is_default: true,
          },
        ],
        fetched_at: '2026-12-29T06:00:00Z',
      });
    }

    return jsonResponse({ type: 'about:blank', title: 'Not Found', status: 404 }, 404);
  });
}

describe('App Shell Route Wiring & Admin Gating', () => {
  beforeEach(() => {
    clearCsrfToken();
    setCsrfToken('test-csrf');
    MockEventSource.instances = [];
    vi.stubGlobal('EventSource', MockEventSource);
    window.history.replaceState(null, '', '/');
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('allows global_admin to switch across /, /apps, /apps/:id, /wizard, /observability, /audit, /runtimes, /nodes, and /tenancy', async () => {
    vi.stubGlobal('fetch', createShellFetchMock(adminSession));
    const user = userEvent.setup();

    render(<App queryClient={createQueryClient()} />);

    // Default / renders the Calm Dashboard with live server health strip & hosted sites list
    expect(
      await screen.findByRole('heading', { name: /your infrastructure/i }),
    ).toBeInTheDocument();
    expect(screen.getByText(/all healthy/i)).toBeInTheDocument();
    expect(await screen.findByText('Billing API')).toBeInTheDocument();

    // Simplified 5-item sidebar is visible for global_admin (Overview, Sites + New Site, Monitoring, Activity, Server)
    const primaryNav = screen.getByRole('navigation', { name: 'Primary' });
    expect(within(primaryNav).getByRole('button', { name: 'Overview' })).toBeInTheDocument();
    expect(within(primaryNav).getByRole('button', { name: 'Sites' })).toBeInTheDocument();
    expect(within(primaryNav).getByRole('button', { name: 'New Site' })).toBeInTheDocument();
    expect(within(primaryNav).getByRole('button', { name: 'Monitoring' })).toBeInTheDocument();
    expect(within(primaryNav).getByRole('button', { name: 'Activity' })).toBeInTheDocument();
    expect(within(primaryNav).getByRole('button', { name: 'Server' })).toBeInTheDocument();

    // Navigate from Dashboard -> /apps/:id via Manage
    await user.click(screen.getByRole('button', { name: /^manage$/i }));
    expect(window.location.pathname).toBe('/apps/app-1');
    expect(await screen.findByRole('heading', { name: 'Billing API' })).toBeInTheDocument();
    expect(screen.getByRole('region', { name: /process supervision/i })).toBeInTheDocument();

    // Verify uncluttered 7-tab Site Control Deck
    const deckTabs = screen.getByRole('tablist', { name: /site control deck tabs/i });
    for (const label of [
      'Overview',
      'Files',
      'SSH & FTP',
      'Deployments',
      'Domains & Web',
      'Data & Automation',
      'Security & Logs',
    ]) {
      expect(within(deckTabs).getByRole('tab', { name: label })).toBeInTheDocument();
    }

    // Staging clone lives under Deployments -> Staging sub-tab and navigates to cloned /apps/:id
    await user.click(within(deckTabs).getByRole('tab', { name: 'Deployments' }));
    await user.click(screen.getByRole('tab', { name: 'Staging' }));
    await user.click(await screen.findByRole('button', { name: /clone to staging/i }));
    await waitFor(() => {
      expect(window.location.pathname).toBe('/apps/app-1-staging');
    });
    expect(await screen.findByRole('heading', { name: 'Billing API Staging' })).toBeInTheDocument();

    // Calm header Sites back button returns to /apps (Sites directory view)
    const siteHeader = screen.getByRole('region', { name: /site header/i });
    await user.click(within(siteHeader).getByRole('button', { name: /^sites$/i }));
    expect(window.location.pathname).toBe('/apps');
    expect(await screen.findByText('Billing API')).toBeInTheDocument();

    // Primary New Site button in Sites view navigates to /wizard (Quick Create default + 10-Step toggle)
    await user.click(
      within(screen.getByRole('main')).getByRole('button', { name: /new site/i }),
    );
    expect(window.location.pathname).toBe('/wizard');
    expect(
      await screen.findByRole('heading', { name: /create new site/i }),
    ).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: /quick create/i })).toHaveAttribute(
      'aria-selected',
      'true',
    );
    await user.click(screen.getByRole('tab', { name: /full 10-step wizard/i }));
    expect(
      await screen.findByRole('heading', { name: /10-step application creation wizard/i }),
    ).toBeInTheDocument();

    // Sidebar -> /observability (verifies backend metrics summary normalization too!)
    await user.click(within(primaryNav).getByRole('button', { name: 'Monitoring' }));
    expect(window.location.pathname).toBe('/observability');
    expect(
      await screen.findByRole('heading', { name: /monitoring & logs/i }),
    ).toBeInTheDocument();
    expect(await screen.findByText('27.5%')).toBeInTheDocument();
    expect(screen.getByText('1.75%')).toBeInTheDocument();
    expect(screen.getByText('0.45%')).toBeInTheDocument();
    expect(screen.getByText(/8,420 requests/i)).toBeInTheDocument();

    // Sidebar -> /audit (Activity, API Keys & Panel 2FA)
    await user.click(within(primaryNav).getByRole('button', { name: 'Activity' }));
    expect(window.location.pathname).toBe('/audit');
    expect(
      await screen.findByRole('heading', { name: /activity & api keys/i }),
    ).toBeInTheDocument();
    expect(await screen.findByText(/panel two-factor authentication/i)).toBeInTheDocument();

    // Sidebar -> /runtimes (admin-gated under Server)
    await user.click(within(primaryNav).getByRole('button', { name: 'Runtimes' }));
    expect(window.location.pathname).toBe('/runtimes');
    expect(
      await screen.findByRole('heading', { name: /runtimes & compatibility/i }),
    ).toBeInTheDocument();

    // Sidebar -> /nodes (admin-gated under Server)
    await user.click(within(primaryNav).getByRole('button', { name: 'Nodes' }));
    expect(window.location.pathname).toBe('/nodes');
    expect(
      await screen.findByRole('heading', { name: /nodes & drift reconciliation/i }),
    ).toBeInTheDocument();

    // Sidebar -> /tenancy (admin-gated under Server)
    await user.click(within(primaryNav).getByRole('button', { name: 'Zones & Access' }));
    expect(window.location.pathname).toBe('/tenancy');
    expect(
      await screen.findByRole('heading', { name: /zones, subzones & access control/i }),
    ).toBeInTheDocument();

    // Browser popstate back to /apps
    act(() => {
      window.history.pushState(null, '', '/apps');
      window.dispatchEvent(new PopStateEvent('popstate'));
    });
    expect(await screen.findByText('Billing API')).toBeInTheDocument();
  }, 15_000);

  it('blocks non-admin users from /runtimes, /nodes, and /tenancy while allowing workload routes', async () => {
    const fetchMock = createShellFetchMock(nonAdminSession);
    vi.stubGlobal('fetch', fetchMock);
    const user = userEvent.setup();

    for (const adminPath of ['/runtimes', '/nodes', '/tenancy'] as const) {
      const { unmount } = render(
        <App queryClient={createQueryClient()} initialPath={adminPath} />,
      );

      const alert = await screen.findByRole('alert');
      expect(alert).toHaveTextContent(/global_admin/i);

      // Admin navigation buttons MUST NOT be visible to non-admins
      expect(screen.queryByRole('button', { name: 'Server' })).not.toBeInTheDocument();
      expect(screen.queryByRole('button', { name: 'Runtimes' })).not.toBeInTheDocument();
      expect(screen.queryByRole('button', { name: 'Nodes' })).not.toBeInTheDocument();
      expect(screen.queryByRole('button', { name: 'Zones & Access' })).not.toBeInTheDocument();

      // Admin page headings MUST NOT render
      expect(
        screen.queryByRole('heading', { name: /runtimes & compatibility/i }),
      ).not.toBeInTheDocument();
      expect(
        screen.queryByRole('heading', { name: /nodes & drift reconciliation/i }),
      ).not.toBeInTheDocument();
      expect(
        screen.queryByRole('heading', { name: /zones, subzones & access control/i }),
      ).not.toBeInTheDocument();

      unmount();
    }

    // Non-admin CAN still use workload routes (/apps -> /wizard -> /observability)
    render(<App queryClient={createQueryClient()} initialPath="/apps" />);
    expect(await screen.findByText('Billing API')).toBeInTheDocument();

    const primaryNav = screen.getByRole('navigation', { name: 'Primary' });
    await user.click(within(primaryNav).getByRole('button', { name: 'New Site' }));
    expect(window.location.pathname).toBe('/wizard');
    expect(
      await screen.findByRole('heading', { name: /create new site/i }),
    ).toBeInTheDocument();

    await user.click(within(primaryNav).getByRole('button', { name: 'Monitoring' }));
    expect(window.location.pathname).toBe('/observability');
    expect(
      await screen.findByRole('heading', { name: /monitoring & logs/i }),
    ).toBeInTheDocument();
  });

  it('renders LoginPage on /login and transitions to /dashboard after sign in', async () => {
    let authenticated = false;
    const baseFetch = createShellFetchMock(adminSession);
    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url === '/api/v1/auth/login' && init?.method === 'POST') {
        authenticated = true;
      }
      if (url === '/api/v1/auth/session' && !authenticated) {
        return jsonResponse(
          { type: 'about:blank', title: 'Unauthorized', status: 401 },
          401,
          'application/problem+json',
        );
      }
      return baseFetch(input, init);
    });
    vi.stubGlobal('fetch', fetchMock);
    const user = userEvent.setup();

    render(<App queryClient={createQueryClient()} initialPath="/login" />);

    expect(screen.getByRole('button', { name: /sign in/i })).toBeInTheDocument();
    await user.type(screen.getByLabelText(/email/i), 'admin@acme.example');
    await user.type(screen.getByLabelText(/password/i), 'correct-horse-battery');
    await user.click(screen.getByRole('button', { name: /sign in/i }));

    await waitFor(() => {
      expect(window.location.pathname).toBe('/dashboard');
    });
    expect(await screen.findByText('Billing API')).toBeInTheDocument();
  });

  it('normalizes backend observability /metrics/summary and /wizard/schemas shapes in api.ts', async () => {
    vi.stubGlobal('fetch', createShellFetchMock(adminSession));

    const summary = await api.observability.getMetricsSummary('app-1', '1h');
    expect(summary.error_4xx_rate).toBe(1.75);
    expect(summary.error_rate_4xx).toBe(1.75);
    expect(summary.error_5xx_rate).toBe(0.45);
    expect(summary.error_rate_5xx).toBe(0.45);
    expect(summary.request_count).toBe(8420);
    expect(summary.total_samples).toBe(8420);

    const catalog = await api.observability.getWizardSchemas();
    expect(catalog.schemas).toHaveLength(1);
    expect(catalog.runtimes).toHaveLength(1);
    expect(catalog.schemas[0]).toMatchObject({
      provider_id: 'nodejs',
      display_name: 'Node.js / Bun',
      supports_port: true,
      supports_pm2: true,
      supports_workers: true,
    });
    expect(catalog.schemas[0].frameworks[0]).toMatchObject({
      id: 'nextjs',
      name: 'Next.js',
    });
    expect(catalog.schemas[0].default_probe).toMatchObject({
      probe_type: 'http',
      path: '/healthz',
      timeout_ms: 3000,
    });
  });

  it('navigates from /wizard to /apps/:id via Quick Create default and supports Full 10-Step Wizard toggle', async () => {
    vi.stubGlobal('fetch', createShellFetchMock(adminSession));
    const user = userEvent.setup();

    // 1. Default Quick Create 1-page flow
    const quickRender = render(<App queryClient={createQueryClient()} initialPath="/wizard" />);

    expect(
      await screen.findByRole('heading', { name: /create new site/i }),
    ).toBeInTheDocument();
    expect(screen.getByTestId('quick-create-view')).toBeInTheDocument();

    await user.type(screen.getByLabelText(/site name/i), 'Quick Launch');
    const createBtn = screen.getByRole('button', { name: /create site/i });
    await waitFor(() => {
      expect(createBtn).toBeEnabled();
    });
    await user.click(createBtn);

    await waitFor(() => {
      expect(window.location.pathname).toBe('/apps/app-created-1');
    });
    expect(await screen.findByRole('heading', { name: 'Quick Launch' })).toBeInTheDocument();
    quickRender.unmount();

    // 2. Toggle to Full 10-Step Guided Wizard and provision from Step 10
    vi.stubGlobal('fetch', createShellFetchMock(adminSession));
    render(<App queryClient={createQueryClient()} initialPath="/wizard" />);

    expect(
      await screen.findByRole('heading', { name: /create new site/i }),
    ).toBeInTheDocument();
    await user.click(screen.getByRole('tab', { name: /full 10-step wizard/i }));
    expect(
      await screen.findByRole('heading', { name: /10-step application creation wizard/i }),
    ).toBeInTheDocument();

    const stepper = screen.getByRole('navigation', { name: /wizard steps/i });
    await user.click(within(stepper).getByRole('button', { name: /2\s*scope/i }));
    await user.type(screen.getByLabelText(/application name/i), 'Launch App');

    await user.click(within(stepper).getByRole('button', { name: /10\s*review/i }));
    await waitFor(() => {
      expect(screen.getByTestId('preflight-checklist')).toBeInTheDocument();
    });

    await user.click(screen.getByRole('button', { name: /provision application/i }));

    await waitFor(() => {
      expect(window.location.pathname).toBe('/apps/app-created-1');
    });
    expect(await screen.findByRole('heading', { name: 'Launch App' })).toBeInTheDocument();
  });

  it('wires CommandPalette deep module routes and Server sidebar routes to real lazy Wave 3 views with Target Site Selector and role gating', async () => {
    vi.stubGlobal('fetch', createShellFetchMock(adminSession));
    const user = userEvent.setup();

    const { unmount } = render(
      <App queryClient={createQueryClient()} initialPath="/files?appId=app-1" />,
    );

    const jumpViaPalette = async (label: string) => {
      await user.click(screen.getByRole('button', { name: /open command palette/i }));
      const palette = await screen.findByRole('dialog', { name: 'Command Palette' });
      const option = within(palette).getByRole('option', { name: new RegExp(label, 'i') });
      await user.click(option);
    };

    // /files renders sticky Target Site Selector + real FileManagerView
    expect(await screen.findByLabelText(/target site/i)).toHaveValue('app-1');
    expect(await screen.findByText('server.go')).toBeInTheDocument();

    // /access renders real AccessManagerView (via CommandPalette)
    await jumpViaPalette('SSH / SFTP / FTP');
    expect(window.location.pathname).toBe('/access');
    expect(await screen.findByRole('button', { name: /new account/i })).toBeInTheDocument();

    // /domains renders real DomainsAndSSLView + NginxStudioView together
    await jumpViaPalette('Domains & SSL');
    expect(window.location.pathname).toBe('/domains');
    expect(
      (await screen.findAllByRole('button', { name: /issue let's encrypt acme/i })).length,
    ).toBeGreaterThanOrEqual(1);
    expect(
      await screen.findByRole('button', { name: /test config \(nginx -t\)/i }),
    ).toBeInTheDocument();

    // /databases renders real DatabasesView
    await jumpViaPalette('Databases');
    expect(window.location.pathname).toBe('/databases');
    expect(
      (await screen.findAllByRole('button', { name: /provision database/i })).length,
    ).toBeGreaterThanOrEqual(1);

    // /cron renders real CronJobsView
    await jumpViaPalette('Cron Jobs');
    expect(window.location.pathname).toBe('/cron');
    expect(
      (await screen.findAllByRole('button', { name: /new cron job/i })).length,
    ).toBeGreaterThanOrEqual(1);

    // /backups renders real BackupsView + global_admin BackupTargetsCard
    await jumpViaPalette('Backups');
    expect(window.location.pathname).toBe('/backups');
    expect(
      (await screen.findAllByRole('button', { name: /backup now/i })).length,
    ).toBeGreaterThanOrEqual(1);
    expect(await screen.findByText(/backup storage targets/i)).toBeInTheDocument();

    // /security renders full ServerSecurityPage (Firewall + Fail2Ban + 2FA) for global_admin via Server sidebar
    await user.click(screen.getByRole('button', { name: 'Security' }));
    expect(window.location.pathname).toBe('/security');
    expect(await screen.findByRole('heading', { name: /server security/i })).toBeInTheDocument();
    expect(
      await screen.findByRole('heading', { name: /ufw firewall rules/i }),
    ).toBeInTheDocument();
    expect(await screen.findByText(/panel two-factor authentication/i)).toBeInTheDocument();

    // /services renders real ServicesPage for global_admin via Server sidebar
    await user.click(screen.getByRole('button', { name: 'Services' }));
    expect(window.location.pathname).toBe('/services');
    expect(await screen.findByText('nginx')).toBeInTheDocument();

    unmount();

    // Non-admin user: /services gated, /security exposes TwoFactorCard without admin firewall/nodes fetches, /backups hides BackupTargetsCard
    const nonAdminFetch = createShellFetchMock(nonAdminSession);
    vi.stubGlobal('fetch', nonAdminFetch);

    const servicesRender = render(
      <App queryClient={createQueryClient()} initialPath="/services" />,
    );
    expect(await screen.findByRole('alert')).toHaveTextContent(/global_admin/i);
    servicesRender.unmount();

    const securityRender = render(
      <App queryClient={createQueryClient()} initialPath="/security" />,
    );
    expect(await screen.findByText(/panel two-factor authentication/i)).toBeInTheDocument();
    expect(
      screen.queryByRole('heading', { name: /ufw firewall rules/i }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: /add firewall rule/i }),
    ).not.toBeInTheDocument();
    expect(
      nonAdminFetch.mock.calls.some(([u]) => String(u).startsWith('/api/v1/nodes')),
    ).toBe(false);
    securityRender.unmount();

    const backupsRender = render(
      <App queryClient={createQueryClient()} initialPath="/backups" />,
    );
    expect(
      (await screen.findAllByRole('button', { name: /backup now/i })).length,
    ).toBeGreaterThanOrEqual(1);
    expect(screen.queryByText(/backup storage targets/i)).not.toBeInTheDocument();
    backupsRender.unmount();

    // Legacy ?tab= query-param backward compatibility across the 7-tab Site Control Deck
    vi.stubGlobal('fetch', createShellFetchMock(adminSession));
    const legacyTabCases: ReadonlyArray<{
      query: string;
      topTab: string;
      subTab: string;
    }> = [
      { query: 'logs', topTab: 'Security & Logs', subTab: 'Logs & Metrics' },
      { query: 'secrets', topTab: 'Deployments', subTab: 'Env & Secrets' },
      { query: 'staging', topTab: 'Deployments', subTab: 'Staging' },
      { query: 'nginx', topTab: 'Domains & Web', subTab: 'Nginx & Cache' },
      { query: 'databases', topTab: 'Data & Automation', subTab: 'Databases' },
      { query: 'backups', topTab: 'Data & Automation', subTab: 'Backups' },
      { query: 'cron', topTab: 'Data & Automation', subTab: 'Cron Jobs' },
    ];

    for (const tc of legacyTabCases) {
      const aliasRender = render(
        <App queryClient={createQueryClient()} initialPath={`/apps/app-1?tab=${tc.query}`} />,
      );
      const top = await screen.findByRole('tab', { name: tc.topTab });
      expect(top).toHaveAttribute('aria-selected', 'true');
      const sub = await screen.findByRole('tab', { name: tc.subTab });
      expect(sub).toHaveAttribute('aria-selected', 'true');
      aliasRender.unmount();
    }
  }, 15_000);
});
