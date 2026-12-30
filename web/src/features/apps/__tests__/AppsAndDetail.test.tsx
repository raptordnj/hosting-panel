import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClientProvider } from '@tanstack/react-query';
import { AppsPage } from '../AppsPage';
import { AppDetailPage } from '../AppDetailPage';
import { ProcessControlCard } from '../ProcessControlCard';
import { SecretsEditorCard } from '../SecretsEditorCard';
import { DeploymentsPanel } from '../DeploymentsPanel';
import { StagingPanel } from '../StagingPanel';
import { ScopeProvider } from '../../../lib/scope';
import { clearCsrfToken, setCsrfToken } from '../../../lib/api';
import { createQueryClient, queryKeys } from '../../../lib/queryClient';
import type {
  AppSpec,
  ProcessStatusResponse,
  RoleBinding,
  SecretMetadata,
  Subzone,
  Workflow,
  Zone,
} from '../../../lib/types';

function jsonResponse(body: unknown, status = 200, contentType = 'application/json'): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': contentType },
  });
}

const zoneA: Zone = {
  id: 'zone-a',
  slug: 'acme',
  name: 'Acme Prod',
  status: 'active',
  allowed_domains: ['acme.example'],
  quota: { max_apps: 20, cpu_millicores: 8000, memory_mb: 16384, disk_gb: 200 },
  created_at: '2026-12-29T00:00:00Z',
  updated_at: '2026-12-29T00:00:00Z',
};

const subzonePay: Subzone = {
  id: 'sub-pay',
  zone_id: 'zone-a',
  slug: 'payments',
  name: 'Payments',
  status: 'active',
  quota: { max_apps: 5, cpu_millicores: 2000, memory_mb: 4096, disk_gb: 50 },
  created_at: '2026-12-29T00:00:00Z',
  updated_at: '2026-12-29T00:00:00Z',
};

const appZoneDirect: AppSpec = {
  id: 'app-direct',
  name: 'Acme Portal',
  slug: 'acme-portal',
  zone_id: 'zone-a',
  subzone_id: null,
  target_node_id: 'node-1',
  provider_id: 'php',
  runtime_version: '8.3',
  migration_policy: 'MANUAL_ONLY',
  status: 'active',
  primary_domain: 'portal.acme.example',
  resources: { cpu_millicores: 1000, memory_mb: 1024, disk_gb: 10, tasks_max: 256 },
  active_release_id: 'rel-2',
  created_at: '2026-12-29T00:00:00Z',
  updated_at: '2026-12-29T00:00:00Z',
};

const appInSubzone: AppSpec = {
  id: 'app-pay',
  name: 'Checkout API',
  slug: 'checkout-api',
  zone_id: 'zone-a',
  subzone_id: 'sub-pay',
  target_node_id: 'node-1',
  provider_id: 'nodejs',
  runtime_version: '22.14.0',
  migration_policy: 'AUTO_WITH_SNAPSHOT',
  status: 'active',
  primary_domain: 'pay.acme.example',
  resources: { cpu_millicores: 500, memory_mb: 512, disk_gb: 5, tasks_max: 128 },
  active_release_id: 'rel-10',
  created_at: '2026-12-29T00:00:00Z',
  updated_at: '2026-12-29T00:00:00Z',
};

const zoneOnlyBinding: RoleBinding = {
  id: 'rb-zo',
  user_id: 'u-ops',
  scope_type: 'zone_only',
  zone_id: 'zone-a',
  role: 'operator',
  created_at: '2026-12-29T00:00:00Z',
};

const globalAdminBinding: RoleBinding = {
  id: 'rb-admin',
  user_id: 'u-admin',
  scope_type: 'global',
  role: 'global_admin',
  created_at: '2026-12-29T00:00:00Z',
};

describe('AppsPage & AppDetailPage', () => {
  beforeEach(() => {
    clearCsrfToken();
    setCsrfToken('test-csrf-token');
    vi.restoreAllMocks();
  });

  it('filters AppsPage strictly by active Zone/Subzone scope (zone_only excludes child Subzone apps) and links to Wizard & Detail', async () => {
    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url === '/api/v1/apps') {
        return jsonResponse({ items: [appZoneDirect, appInSubzone] });
      }
      return jsonResponse({ type: 'about:blank', title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    const onWizard = vi.fn();
    const onSelectApp = vi.fn();
    const queryClient = createQueryClient();
    const user = userEvent.setup();

    render(
      <QueryClientProvider client={queryClient}>
        <ScopeProvider
          userId="u-ops"
          initialBindings={[zoneOnlyBinding]}
          initialZones={[zoneA]}
          initialSubzones={[subzonePay]}
        >
          <AppsPage onNavigateToWizard={onWizard} onSelectApp={onSelectApp} />
        </ScopeProvider>
      </QueryClientProvider>,
    );

    expect(await screen.findByText('Acme Portal')).toBeInTheDocument();
    // Strict zone_only isolation: child subzone app MUST NOT be displayed
    expect(screen.queryByText('Checkout API')).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /create application/i }));
    expect(onWizard).toHaveBeenCalledTimes(1);

    await user.click(screen.getByRole('button', { name: /manage app/i }));
    expect(onSelectApp).toHaveBeenCalledWith('app-direct');
  });

  it('renders masked secrets by default, reveals decrypted secrets on explicit button click (no-store), and invalidates queries on save', async () => {
    let masked: SecretMetadata[] = [
      { key: 'APP_KEY', masked_value: '********', updated_at: '2026-12-29T01:00:00Z' },
      { key: 'DB_PASSWORD', masked_value: '********', updated_at: '2026-12-29T01:00:00Z' },
    ];
    let decrypted: Record<string, string> = {
      APP_KEY: 'base64:super-secret-app-key',
      DB_PASSWORD: 'pg-secret-password',
    };

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';

      if (url === '/api/v1/apps/app-direct/secrets/masked' && method === 'GET') {
        return jsonResponse({ items: masked });
      }
      if (url === '/api/v1/apps/app-direct/secrets' && method === 'GET') {
        expect(init?.cache).toBe('no-store');
        return jsonResponse(decrypted);
      }
      if (url === '/api/v1/apps/app-direct/secrets' && method === 'PUT') {
        const body = JSON.parse(String(init?.body)) as Record<string, string>;
        decrypted = { ...decrypted, ...body };
        masked = Object.keys(decrypted).map((k) => ({
          key: k,
          masked_value: '********',
          updated_at: '2026-12-29T02:00:00Z',
        }));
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
        <SecretsEditorCard appId="app-direct" />
      </QueryClientProvider>,
    );

    expect(await screen.findByText('APP_KEY')).toBeInTheDocument();
    expect(screen.getAllByText('********').length).toBeGreaterThanOrEqual(2);
    // Decrypted value MUST NOT be fetched or visible before clicking Reveal Secrets
    expect(screen.queryByText('base64:super-secret-app-key')).not.toBeInTheDocument();
    expect(
      fetchMock.mock.calls.some(([u, o]) => u === '/api/v1/apps/app-direct/secrets' && (o?.method ?? 'GET') === 'GET'),
    ).toBe(false);

    // Click explicit Reveal Secrets button
    await user.click(screen.getByRole('button', { name: /reveal secrets/i }));
    expect(await screen.findByText('base64:super-secret-app-key')).toBeInTheDocument();
    expect(screen.getByText('pg-secret-password')).toBeInTheDocument();

    // Add a new secret and save
    await user.click(screen.getByRole('button', { name: /add variable/i }));
    await user.type(screen.getByLabelText('Secret key 3'), 'STRIPE_KEY');
    await user.type(screen.getByLabelText('Secret value 3'), 'sk_live_123');
    await user.click(screen.getByRole('button', { name: /save encrypted secrets/i }));

    await waitFor(() => {
      expect(invalidateSpy).toHaveBeenCalledWith({
        queryKey: queryKeys.apps.secretsMasked('app-direct'),
      });
    });
    expect(await screen.findByText('STRIPE_KEY')).toBeInTheDocument();
  });

  it('clears decrypted secret plaintext from DOM inputs on Hide Secrets and when switching appId', async () => {
    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';

      if (url === '/api/v1/apps/app-direct/secrets/masked' && method === 'GET') {
        return jsonResponse({
          items: [{ key: 'APP_KEY', masked_value: '********', updated_at: '2026-12-29T01:00:00Z' }],
        });
      }
      if (url === '/api/v1/apps/app-direct/secrets' && method === 'GET') {
        return jsonResponse({ APP_KEY: 'plaintext-secret-alpha' });
      }
      if (url === '/api/v1/apps/app-pay/secrets/masked' && method === 'GET') {
        return jsonResponse({
          items: [{ key: 'PAY_TOKEN', masked_value: '********', updated_at: '2026-12-29T01:00:00Z' }],
        });
      }
      return jsonResponse({ type: 'about:blank', title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    const queryClient = createQueryClient();
    const user = userEvent.setup();

    const { rerender } = render(
      <QueryClientProvider client={queryClient}>
        <SecretsEditorCard appId="app-direct" />
      </QueryClientProvider>,
    );

    expect(await screen.findByText('APP_KEY')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /reveal secrets/i }));
    expect(await screen.findByText('plaintext-secret-alpha')).toBeInTheDocument();
    expect(screen.getByLabelText('Secret value 1')).toHaveValue('plaintext-secret-alpha');

    // Clicking Hide Secrets MUST remove plaintext from table AND form inputs
    await user.click(screen.getByRole('button', { name: /hide secrets/i }));
    expect(screen.queryByText('plaintext-secret-alpha')).not.toBeInTheDocument();
    expect(screen.getByLabelText('Secret key 1')).toHaveValue('');
    expect(screen.getByLabelText('Secret value 1')).toHaveValue('');

    // Reveal again, then switch appId directly -> MUST NOT leak App A plaintext into App B inputs
    await user.click(screen.getByRole('button', { name: /reveal secrets/i }));
    expect(await screen.findByText('plaintext-secret-alpha')).toBeInTheDocument();
    expect(screen.getByLabelText('Secret value 1')).toHaveValue('plaintext-secret-alpha');

    rerender(
      <QueryClientProvider client={queryClient}>
        <SecretsEditorCard appId="app-pay" />
      </QueryClientProvider>,
    );

    expect(await screen.findByText('PAY_TOKEN')).toBeInTheDocument();
    expect(screen.queryByText('plaintext-secret-alpha')).not.toBeInTheDocument();
    expect(screen.getByLabelText('Secret key 1')).toHaveValue('');
    expect(screen.getByLabelText('Secret value 1')).toHaveValue('');
  });

  it('displays CRASH_LOOP_BACKOFF alert badge, PID, uptime, exit code, and invokes process lifecycle controls', async () => {
    let statusPayload: ProcessStatusResponse = {
      app_id: 'app-direct',
      unit_name: 'hosting-app-direct.service',
      status: 'CRASH_LOOP_BACKOFF',
      active_state: 'failed',
      sub_state: 'crash-loop-backoff',
      main_pid: 48210,
      restart_count: 5,
      uptime_seconds: 125,
      last_exit_code: 137,
    };

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';

      if (url === '/api/v1/apps/app-direct/process/status' && method === 'GET') {
        expect(init?.cache).toBe('no-store');
        return jsonResponse(statusPayload);
      }
      if (url === '/api/v1/apps/app-direct/process/restart' && method === 'POST') {
        expect(new Headers(init?.headers).get('X-CSRF-Token')).toBe('test-csrf-token');
        statusPayload = {
          ...statusPayload,
          status: 'ACTIVE',
          active_state: 'active',
          sub_state: 'running',
          main_pid: 51001,
          last_exit_code: 0,
        };
        return jsonResponse(statusPayload);
      }
      return jsonResponse({ type: 'about:blank', title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    const queryClient = createQueryClient();
    const invalidateSpy = vi.spyOn(queryClient, 'invalidateQueries');
    const user = userEvent.setup();

    render(
      <QueryClientProvider client={queryClient}>
        <ProcessControlCard appId="app-direct" />
      </QueryClientProvider>,
    );

    const crashAlert = await screen.findByTestId('crash-loop-alert');
    expect(crashAlert).toHaveTextContent('CRASH_LOOP_BACKOFF');
    expect(screen.getByText('48210')).toBeInTheDocument();
    expect(screen.getByText('137')).toBeInTheDocument();
    expect(screen.getByText('2m 5s')).toBeInTheDocument();

    // Verify all 6 controls exist
    for (const label of ['Start', 'Stop', 'Restart', 'Reload', 'Enable', 'Disable']) {
      expect(screen.getByRole('button', { name: label })).toBeInTheDocument();
    }

    await user.click(screen.getByRole('button', { name: 'Restart' }));
    await waitFor(() => {
      expect(invalidateSpy).toHaveBeenCalledWith({
        queryKey: queryKeys.observability.processStatus('app-direct'),
      });
    });
    expect(await screen.findByText('51001')).toBeInTheDocument();
  });

  it('triggers rollback on retained release and displays prominent IrreversibleMigrationWarning banner', async () => {
    const workflows: Workflow[] = [
      {
        id: 'wf-2',
        kind: 'DEPLOY_APP',
        status: 'SUCCEEDED',
        idempotency_key: 'deploy-2',
        app_id: 'app-direct',
        submitted_by: 'u-admin',
        payload: {
          release_id: 'rel-2',
          commit_sha: 'abc2222',
          irreversible_migration_ran: true,
        },
        created_at: '2026-12-29T02:00:00Z',
        updated_at: '2026-12-29T02:01:00Z',
      },
      {
        id: 'wf-1',
        kind: 'DEPLOY_APP',
        status: 'SUCCEEDED',
        idempotency_key: 'deploy-1',
        app_id: 'app-direct',
        submitted_by: 'u-admin',
        payload: {
          release_id: 'rel-1',
          commit_sha: 'abc1111',
          irreversible_migration_ran: false,
        },
        created_at: '2026-12-29T01:00:00Z',
        updated_at: '2026-12-29T01:01:00Z',
      },
    ];

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';

      if (url === '/api/v1/apps/app-direct/workflows' && method === 'GET') {
        return jsonResponse({ items: workflows });
      }
      if (url === '/api/v1/apps/app-direct/rollback' && method === 'POST') {
        const body = JSON.parse(String(init?.body)) as { target_release_id: string };
        expect(body.target_release_id).toBe('rel-1');
        return jsonResponse(
          {
            id: 'wf-rb-1',
            kind: 'ROLLBACK_APP',
            status: 'SUCCEEDED',
            idempotency_key: 'rb-1',
            app_id: 'app-direct',
            submitted_by: 'u-admin',
            payload: {
              target_release_id: 'rel-1',
              irreversible_migration_warning:
                'Rollback crossed irreversible migration executed in rel-2',
            },
            created_at: '2026-12-29T03:00:00Z',
            updated_at: '2026-12-29T03:00:30Z',
          },
          202,
        );
      }
      return jsonResponse({ type: 'about:blank', title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    const queryClient = createQueryClient();
    const user = userEvent.setup();

    render(
      <QueryClientProvider client={queryClient}>
        <DeploymentsPanel app={appZoneDirect} />
      </QueryClientProvider>,
    );

    expect(await screen.findByText('rel-1')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /rollback to rel-1/i }));

    const warning = await screen.findByTestId('irreversible-migration-warning');
    expect(warning).toHaveTextContent(/IrreversibleMigrationWarning/i);
    expect(warning).toHaveTextContent(/rel-2/i);
  });

  it('clones production app to staging and supports one-click promote to production', async () => {
    const stagingApp: AppSpec = {
      ...appZoneDirect,
      id: 'app-direct-staging',
      name: 'Acme Portal Staging',
      slug: 'acme-portal-staging',
      primary_domain: 'staging.portal.acme.example',
      staging_of_app_id: 'app-direct',
      active_release_id: 'rel-stg-9',
    };

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';

      if (url === '/api/v1/apps/app-direct/staging/clone' && method === 'POST') {
        return jsonResponse(stagingApp, 201);
      }
      if (url === '/api/v1/apps/app-direct-staging/staging/promote' && method === 'POST') {
        return jsonResponse(
          {
            id: 'wf-promote-1',
            kind: 'DEPLOY_APP',
            status: 'PENDING',
            idempotency_key: 'promote-1',
            app_id: 'app-direct',
            submitted_by: 'u-admin',
            created_at: '2026-12-29T04:00:00Z',
            updated_at: '2026-12-29T04:00:00Z',
          },
          202,
        );
      }
      return jsonResponse({ type: 'about:blank', title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    const queryClient = createQueryClient();
    const invalidateSpy = vi.spyOn(queryClient, 'invalidateQueries');
    const user = userEvent.setup();

    const { rerender } = render(
      <QueryClientProvider client={queryClient}>
        <StagingPanel app={appZoneDirect} />
      </QueryClientProvider>,
    );

    await user.click(screen.getByRole('button', { name: /clone to staging/i }));
    expect(await screen.findByText(/acme-portal-staging/i)).toBeInTheDocument();
    expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: queryKeys.apps.all });

    // Now render staging app view and execute One-Click Promote
    rerender(
      <QueryClientProvider client={queryClient}>
        <StagingPanel app={stagingApp} />
      </QueryClientProvider>,
    );

    await user.click(screen.getByRole('button', { name: /promote staging to production/i }));
    expect(await screen.findByText(/wf-promote-1/i)).toBeInTheDocument();
  });

  it('renders 12-tab AppDetailPage integrating Overview, Secrets, Deployments, Security, and lazy Wave 3 module tabs', async () => {
    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url === '/api/v1/apps/app-direct') return jsonResponse(appZoneDirect);
      if (url === '/api/v1/apps') return jsonResponse({ items: [appZoneDirect] });
      if (url === '/api/v1/apps/app-direct/process/status') {
        return jsonResponse({
          unit_name: 'hosting-app-direct.service',
          status: 'ACTIVE',
          active_state: 'active',
          sub_state: 'running',
          main_pid: 9012,
          restart_count: 0,
          uptime_seconds: 3600,
          last_exit_code: 0,
        });
      }
      if (url === '/api/v1/apps/app-direct/secrets/masked') {
        return jsonResponse({ items: [] });
      }
      if (url === '/api/v1/apps/app-direct/workflows') {
        return jsonResponse({ items: [] });
      }
      if (url.startsWith('/api/v1/apps/app-direct/files')) {
        return jsonResponse({
          path: '',
          entries: [
            {
              name: 'index.php',
              rel_path: 'index.php',
              is_dir: false,
              is_symlink: false,
              size_bytes: 256,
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
      if (url.startsWith('/api/v1/apps/app-direct/access/accounts')) {
        return jsonResponse({ items: [] });
      }
      if (url.startsWith('/api/v1/apps/app-direct/access/ssh-keys')) {
        return jsonResponse({ items: [] });
      }
      if (url.startsWith('/api/v1/apps/app-direct/access/sessions')) {
        return jsonResponse({ items: [] });
      }
      if (url === '/api/v1/apps/app-direct/certificates') {
        return jsonResponse({ items: [] });
      }
      if (url === '/api/v1/apps/app-direct/redirects') {
        return jsonResponse({ items: [] });
      }
      if (url === '/api/v1/apps/app-direct/nginx') {
        return jsonResponse({
          app_id: 'app-direct',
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
      if (url === '/api/v1/apps/app-direct/databases') {
        return jsonResponse({ items: [] });
      }
      if (url === '/api/v1/apps/app-direct/cron') {
        return jsonResponse({ items: [] });
      }
      if (url === '/api/v1/apps/app-direct/backups/policy') {
        return jsonResponse({ title: 'Not Found', status: 404 }, 404);
      }
      if (url === '/api/v1/apps/app-direct/backups') {
        return jsonResponse({ items: [] });
      }
      if (url === '/api/v1/backup-targets') {
        return jsonResponse({ items: [] });
      }
      if (url === '/api/v1/apps/app-direct/security/rules') {
        return jsonResponse({ app_id: 'app-direct', rules: [] });
      }
      return jsonResponse({ type: 'about:blank', title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    const queryClient = createQueryClient();
    const user = userEvent.setup();
    render(
      <QueryClientProvider client={queryClient}>
        <ScopeProvider
          userId="u-admin"
          initialBindings={[globalAdminBinding]}
          initialZones={[zoneA]}
          initialSubzones={[subzonePay]}
        >
          <AppDetailPage appId="app-direct" />
        </ScopeProvider>
      </QueryClientProvider>,
    );

    expect(await screen.findByRole('heading', { name: 'Acme Portal' })).toBeInTheDocument();

    // Verify all 12 tabs render in the Site Control Deck
    const tabLabels = [
      'Overview',
      'File Manager',
      'SSH & FTP',
      'Deployments',
      'Env & Secrets',
      'Domains & SSL',
      'Nginx & Cache',
      'Databases',
      'Cron & Workers',
      'Backups',
      'Security',
      'Logs & Metrics',
    ];
    for (const label of tabLabels) {
      expect(screen.getByRole('tab', { name: label })).toBeInTheDocument();
    }

    // Overview tab integrates ProcessControlCard + StagingPanel
    expect(
      await within(screen.getByRole('region', { name: /process supervision/i })).findByText('9012'),
    ).toBeInTheDocument();
    expect(screen.getByRole('region', { name: /staging & promotion/i })).toBeInTheDocument();

    // File Manager tab loads real lazy FileManagerView
    await user.click(screen.getByRole('tab', { name: 'File Manager' }));
    expect(await screen.findByText('index.php')).toBeInTheDocument();

    // SSH & FTP tab loads real lazy AccessManagerView
    await user.click(screen.getByRole('tab', { name: 'SSH & FTP' }));
    expect(await screen.findByRole('button', { name: /new account/i })).toBeInTheDocument();

    // Deployments tab integrates DeploymentsPanel + StagingPanel
    await user.click(screen.getByRole('tab', { name: 'Deployments' }));
    expect(
      await screen.findByRole('region', { name: /deployments & rollback/i }),
    ).toBeInTheDocument();
    expect(screen.getByRole('region', { name: /staging & promotion/i })).toBeInTheDocument();

    // Env & Secrets tab integrates SecretsEditorCard
    await user.click(screen.getByRole('tab', { name: 'Env & Secrets' }));
    expect(await screen.findByRole('region', { name: /encrypted secrets/i })).toBeInTheDocument();

    // Domains & SSL tab loads real lazy DomainsAndSSLView
    await user.click(screen.getByRole('tab', { name: 'Domains & SSL' }));
    expect(
      (await screen.findAllByRole('button', { name: /issue let's encrypt acme/i })).length,
    ).toBeGreaterThanOrEqual(1);

    // Nginx & Cache tab loads real lazy NginxStudioView
    await user.click(screen.getByRole('tab', { name: 'Nginx & Cache' }));
    expect(
      await screen.findByRole('button', { name: /test config \(nginx -t\)/i }),
    ).toBeInTheDocument();

    // Databases tab loads real lazy DatabasesView
    await user.click(screen.getByRole('tab', { name: 'Databases' }));
    expect(
      (await screen.findAllByRole('button', { name: /provision database/i })).length,
    ).toBeGreaterThanOrEqual(1);

    // Cron & Workers tab loads real lazy CronJobsView
    await user.click(screen.getByRole('tab', { name: 'Cron & Workers' }));
    expect(
      (await screen.findAllByRole('button', { name: /new cron job/i })).length,
    ).toBeGreaterThanOrEqual(1);

    // Backups tab loads real lazy BackupsView
    await user.click(screen.getByRole('tab', { name: 'Backups' }));
    expect(
      (await screen.findAllByRole('button', { name: /backup now/i })).length,
    ).toBeGreaterThanOrEqual(1);

    // Security tab loads real lazy SiteSecurityView
    await user.click(screen.getByRole('tab', { name: 'Security' }));
    expect(
      (await screen.findAllByRole('button', { name: /add security rule/i })).length,
    ).toBeGreaterThanOrEqual(1);
  });
});
