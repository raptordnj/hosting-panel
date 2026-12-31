import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClientProvider } from '@tanstack/react-query';
import { clearCsrfToken, setCsrfToken } from '../../lib/api';
import { createQueryClient } from '../../lib/queryClient';
import {
  ExtensionRegistryProvider,
  UI_MANIFEST_QUERY_KEY,
  type AddonView,
  type UIManifest,
} from '../../core/extensions';
import { ToastProvider } from '../../components/ui';
import { App } from '../../App';
import type { SessionResponse } from '../../lib/types';
import { AddonsPage } from './AddonsPage';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const sampleAddons: AddonView[] = [
  {
    id: 'core-ssl',
    name: 'ACME Certificates',
    version: '1.4.2',
    tier: 'built_in',
    core: true,
    description: 'Automated Let’s Encrypt certificate issuance and renewal.',
    author: 'Hosting Panel Core',
    status: 'enabled',
    health: { state: 'healthy', message: 'ok', checked_at: '2026-12-31T08:00:00Z' },
    breaker: {
      addon_id: 'core-ssl',
      state: 'HEALTHY',
      consecutive_failures: 0,
      total_requests: 120,
      total_failures: 0,
      total_panics: 0,
      total_rejected: 0,
      total_bulkhead_rejected: 0,
      in_flight: 0,
      bulkhead_capacity: 32,
    },
    capabilities: {
      db_schema: 'addon_core_ssl',
      permissions: ['ssl:read', 'ssl:write'],
      routes: ['GET /certs', 'POST /certs/renew'],
      hooks: ['nginx.before_render'],
      ui_slots: ['site_deck.tabs'],
    },
    installed_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-31T07:00:00Z',
  },
  {
    id: 'mail-gateway',
    name: 'Mail Gateway',
    version: '2.1.0',
    tier: 'out_of_process',
    core: false,
    description: 'Transactional SMTP relay, DKIM signing, and mailbox quotas.',
    author: 'Acme Extensions',
    status: 'isolated',
    health: {
      state: 'isolated',
      message: 'SMTP socket timeout',
      checked_at: '2026-12-31T08:15:00Z',
    },
    breaker: {
      addon_id: 'mail-gateway',
      state: 'ISOLATED',
      consecutive_failures: 5,
      total_requests: 84,
      total_failures: 5,
      total_panics: 1,
      total_rejected: 9,
      total_bulkhead_rejected: 0,
      last_error: 'dial tcp 127.0.0.1:2525: connection refused',
      isolated_until: '2026-12-31T08:30:00Z',
      in_flight: 0,
      bulkhead_capacity: 16,
    },
    capabilities: {
      db_schema: 'addon_mail_gateway',
      permissions: ['mail:read', 'mail:manage'],
      routes: ['GET /queue', 'POST /flush'],
      hooks: ['deploy.before_cutover'],
      events: ['app.created'],
      workflows: ['addon.mail-gateway.sync_dkim'],
      agent_ops: ['mail.reload_postfix'],
      ui_slots: ['sidebar.server', 'dashboard.widgets'],
      cgroup_limits: {
        cpu_quota_percent: 50,
        memory_max_mb: 512,
        tasks_max: 64,
        io_read_bps: 10 * 1024 * 1024,
        io_write_bps: 10 * 1024 * 1024,
      },
    },
    dependencies: ['core-ssl'],
    last_error: 'dial tcp 127.0.0.1:2525: connection refused',
    installed_at: '2026-12-10T00:00:00Z',
    updated_at: '2026-12-31T08:15:00Z',
  },
  {
    id: 'waf-rules-wasm',
    name: 'WASM Edge WAF',
    version: '0.9.3',
    tier: 'wasm',
    core: false,
    description: 'Sandboxed WebAssembly request filtering rules.',
    author: 'Security Labs',
    status: 'disabled',
    health: { state: 'unknown', message: 'disabled' },
    breaker: {
      addon_id: 'waf-rules-wasm',
      state: 'HEALTHY',
      consecutive_failures: 0,
      total_requests: 0,
      total_failures: 0,
      total_panics: 0,
      total_rejected: 0,
      total_bulkhead_rejected: 0,
      in_flight: 0,
      bulkhead_capacity: 16,
    },
    capabilities: {
      permissions: ['waf:manage'],
      routes: ['GET /rules'],
      ui_slots: ['settings.panels'],
    },
    installed_at: '2026-12-15T00:00:00Z',
    updated_at: '2026-12-20T00:00:00Z',
  },
];

describe('AddonsPage & Capabilities / Install Drawers', () => {
  beforeEach(() => {
    clearCsrfToken();
    setCsrfToken('test-csrf-token');
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('renders addon list with tier/health/breaker badges, summary strip, filters, search, and Safe-Mode banner', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn<typeof fetch>(async (input, init) => {
        const url = typeof input === 'string' ? input : input.toString();
        if (url === '/api/v1/addons') {
          expect(init?.cache).toBe('no-store');
          return jsonResponse({ addons: sampleAddons, safe_mode: true });
        }
        return jsonResponse({ title: 'Not Found', status: 404 }, 404);
      }),
    );

    const safeModeManifest: UIManifest = {
      safe_mode: true,
      generated_at: '2026-12-31T08:20:00Z',
      addons: [],
      slots: {},
    };

    const user = userEvent.setup();
    render(
      <ToastProvider>
        <QueryClientProvider client={createQueryClient()}>
          <ExtensionRegistryProvider disableFetch initialManifest={safeModeManifest}>
            <AddonsPage />
          </ExtensionRegistryProvider>
        </QueryClientProvider>
      </ToastProvider>,
    );

    // Safe-mode banner rendered when manifest.safe_mode === true
    const safeBanner = await screen.findByTestId('safe-mode-banner');
    expect(safeBanner).toHaveTextContent(/safe mode active/i);

    // Wait for GET /api/v1/addons to populate rows, then verify summary strip & badges
    const sslRow = await screen.findByTestId('addon-row-core-ssl');

    const summaryRegion = screen.getByRole('region', { name: /addons summary/i });
    expect(within(summaryRegion).getByText('Total Addons')).toBeInTheDocument();
    expect(within(summaryRegion).getByText('3')).toBeInTheDocument();

    // Verify tier, health, and circuit-breaker badges on rows
    expect(within(sslRow).getByText('ACME Certificates')).toBeInTheDocument();
    expect(within(sslRow).getByText('v1.4.2')).toBeInTheDocument();
    expect(within(sslRow).getByText('Built-in')).toBeInTheDocument();
    expect(within(sslRow).getByText('Healthy')).toBeInTheDocument();

    const mailRow = screen.getByTestId('addon-row-mail-gateway');
    expect(within(mailRow).getByText('Out-of-process')).toBeInTheDocument();
    expect(within(mailRow).getByText('Isolated')).toBeInTheDocument();
    expect(within(mailRow).getByText('ISOLATED')).toBeInTheDocument();

    const wasmRow = screen.getByTestId('addon-row-waf-rules-wasm');
    expect(within(wasmRow).getByText('WASM')).toBeInTheDocument();
    expect(within(wasmRow).getByText('Disabled')).toBeInTheDocument();

    // Filter chips: Built-in, External, Degraded
    const filterGroup = screen.getByRole('group', { name: /filter addons/i });
    await user.click(within(filterGroup).getByRole('button', { name: /built-in/i }));
    expect(screen.getByTestId('addon-row-core-ssl')).toBeInTheDocument();
    expect(screen.queryByTestId('addon-row-mail-gateway')).not.toBeInTheDocument();

    await user.click(within(filterGroup).getByRole('button', { name: /external/i }));
    expect(screen.queryByTestId('addon-row-core-ssl')).not.toBeInTheDocument();
    expect(screen.getByTestId('addon-row-mail-gateway')).toBeInTheDocument();
    expect(screen.getByTestId('addon-row-waf-rules-wasm')).toBeInTheDocument();

    await user.click(within(filterGroup).getByRole('button', { name: /degraded/i }));
    expect(screen.getByTestId('addon-row-mail-gateway')).toBeInTheDocument();
    expect(screen.queryByTestId('addon-row-waf-rules-wasm')).not.toBeInTheDocument();

    // Reset to All and filter by search
    await user.click(within(filterGroup).getByRole('button', { name: /^all/i }));
    await user.type(screen.getByLabelText(/search addons/i), 'WebAssembly');
    expect(screen.getByTestId('addon-row-waf-rules-wasm')).toBeInTheDocument();
    expect(screen.queryByTestId('addon-row-core-ssl')).not.toBeInTheDocument();
  });

  it('triggers immediate TanStack Query invalidation for ["addons"] and ["ui-manifest"] on Enable and Disable mutations', async () => {
    let addonsState = sampleAddons.map((a) => ({ ...a }));

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';

      if (url === '/api/v1/addons' && method === 'GET') {
        return jsonResponse({ addons: addonsState, safe_mode: false });
      }
      if (url === '/api/v1/ui/manifest' && method === 'GET') {
        return jsonResponse({
          safe_mode: false,
          generated_at: '2026-12-31T08:25:00Z',
          addons: [],
          slots: {},
        });
      }
      if (url === '/api/v1/addons/waf-rules-wasm/enable' && method === 'POST') {
        expect(new Headers(init?.headers).get('X-CSRF-Token')).toBe('test-csrf-token');
        expect(init?.cache).toBe('no-store');
        addonsState = addonsState.map((a) =>
          a.id === 'waf-rules-wasm'
            ? {
                ...a,
                status: 'enabled',
                health: { state: 'healthy', message: 'ok' },
              }
            : a,
        );
        return jsonResponse(addonsState.find((a) => a.id === 'waf-rules-wasm'));
      }
      if (url === '/api/v1/addons/waf-rules-wasm/disable' && method === 'POST') {
        expect(new Headers(init?.headers).get('X-CSRF-Token')).toBe('test-csrf-token');
        expect(init?.cache).toBe('no-store');
        addonsState = addonsState.map((a) =>
          a.id === 'waf-rules-wasm'
            ? {
                ...a,
                status: 'disabled',
                health: { state: 'unknown', message: 'disabled' },
              }
            : a,
        );
        return jsonResponse(addonsState.find((a) => a.id === 'waf-rules-wasm'));
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    const queryClient = createQueryClient();
    const invalidateSpy = vi.spyOn(queryClient, 'invalidateQueries');
    const user = userEvent.setup();

    render(
      <ToastProvider>
        <QueryClientProvider client={queryClient}>
          <ExtensionRegistryProvider>
            <AddonsPage />
          </ExtensionRegistryProvider>
        </QueryClientProvider>
      </ToastProvider>,
    );

    // Safe-mode banner is hidden when safe_mode === false
    await screen.findByTestId('addon-row-waf-rules-wasm');
    expect(screen.queryByTestId('safe-mode-banner')).not.toBeInTheDocument();

    // 1. Enable disabled addon -> must immediately invalidate ['addons'] and ['ui-manifest']
    await user.click(screen.getByRole('button', { name: 'Enable WASM Edge WAF' }));
    await waitFor(() => {
      expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: ['addons'] });
      expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: UI_MANIFEST_QUERY_KEY });
    });

    // Wait for button to transition to Disable
    const disableBtn = await screen.findByRole('button', { name: 'Disable WASM Edge WAF' });
    invalidateSpy.mockClear();

    // 2. Disable enabled addon -> must immediately invalidate ['addons'] and ['ui-manifest']
    await user.click(disableBtn);
    await waitFor(() => {
      expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: ['addons'] });
      expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: UI_MANIFEST_QUERY_KEY });
    });
  });

  it('opens AddonCapabilitiesDrawer with all declared capabilities, last error, cgroup limits, and safe uninstall confirmation, plus opens AddonInstallDrawer', async () => {
    let addonsState = sampleAddons.map((a) => ({ ...a }));

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';

      if (url === '/api/v1/addons' && method === 'GET') {
        return jsonResponse({ addons: addonsState, safe_mode: false });
      }
      if (url === '/api/v1/addons/mail-gateway' && method === 'GET') {
        return jsonResponse(addonsState.find((a) => a.id === 'mail-gateway'));
      }
      if (url === '/api/v1/addons/core-ssl' && method === 'GET') {
        return jsonResponse(addonsState.find((a) => a.id === 'core-ssl'));
      }
      if (url === '/api/v1/addons/mail-gateway' && method === 'DELETE') {
        expect(new Headers(init?.headers).get('X-CSRF-Token')).toBe('test-csrf-token');
        addonsState = addonsState.filter((a) => a.id !== 'mail-gateway');
        return new Response(null, { status: 204 });
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    const queryClient = createQueryClient();
    const invalidateSpy = vi.spyOn(queryClient, 'invalidateQueries');
    const user = userEvent.setup();

    render(
      <ToastProvider>
        <QueryClientProvider client={queryClient}>
          <ExtensionRegistryProvider disableFetch>
            <AddonsPage />
          </ExtensionRegistryProvider>
        </QueryClientProvider>
      </ToastProvider>,
    );

    await screen.findByTestId('addon-row-mail-gateway');

    // Open Capabilities Drawer for Mail Gateway
    await user.click(screen.getByRole('button', { name: 'Details for Mail Gateway' }));
    const drawer = await screen.findByRole('dialog', { name: 'Mail Gateway' });

    // Verify all declared capability categories & last error render cleanly
    expect(within(drawer).getByTestId('addon-last-error')).toHaveTextContent(
      'dial tcp 127.0.0.1:2525: connection refused',
    );
    expect(within(drawer).getByText('addon_mail_gateway')).toBeInTheDocument();
    expect(within(drawer).getByText('mail:manage')).toBeInTheDocument();
    expect(within(drawer).getByText('POST /flush')).toBeInTheDocument();
    expect(within(drawer).getByText('deploy.before_cutover')).toBeInTheDocument();
    expect(within(drawer).getByText('app.created')).toBeInTheDocument();
    expect(within(drawer).getByText('addon.mail-gateway.sync_dkim')).toBeInTheDocument();
    expect(within(drawer).getByText('mail.reload_postfix')).toBeInTheDocument();
    expect(within(drawer).getByText('sidebar.server')).toBeInTheDocument();
    expect(within(drawer).getByText('50%')).toBeInTheDocument();
    expect(within(drawer).getByText('512 MB')).toBeInTheDocument();
    expect(within(drawer).getByText('64')).toBeInTheDocument();

    // Two-step safe uninstall for non-core addon
    await user.click(within(drawer).getByRole('button', { name: /^uninstall$/i }));
    await user.click(within(drawer).getByRole('button', { name: /confirm uninstall/i }));
    await waitFor(() => {
      expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: ['addons'] });
      expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: UI_MANIFEST_QUERY_KEY });
    });
    await waitFor(() => {
      expect(screen.queryByTestId('addon-row-mail-gateway')).not.toBeInTheDocument();
    });

    // Open Core Built-in addon -> uninstall action is NOT shown
    await user.click(screen.getByRole('button', { name: 'Details for ACME Certificates' }));
    const coreDrawer = await screen.findByRole('dialog', { name: 'ACME Certificates' });
    expect(
      within(coreDrawer).getByText(/cannot be uninstalled/i),
    ).toBeInTheDocument();
    expect(
      within(coreDrawer).queryByRole('button', { name: /^uninstall$/i }),
    ).not.toBeInTheDocument();
    await user.click(within(coreDrawer).getByRole('button', { name: /close drawer/i }));

    // Open Install Addon Drawer -> verify CLI command & Ed25519 verification info
    await user.click(screen.getByRole('button', { name: /install addon/i }));
    const installDrawer = await screen.findByRole('dialog', {
      name: /install signed addon bundle/i,
    });
    expect(within(installDrawer).getByText(/ed25519 \+ sha-256/i)).toBeInTheDocument();
    expect(within(installDrawer).getByText(/panel-addon install/i)).toBeInTheDocument();
    expect(within(installDrawer).getByText(/panel-addon verify/i)).toBeInTheDocument();
  });

  it('wires /addons (admin-gated) and /addons/:addonId/* sidebar page routes inside App shell', async () => {
    const adminSession: SessionResponse = {
      user_id: 'u-admin',
      email: 'admin@acme.example',
      auth_method: 'session',
      csrf_token: 'test-csrf-token',
      role_bindings: [
        {
          id: 'rb-admin',
          user_id: 'u-admin',
          scope_type: 'global',
          role: 'global_admin',
          created_at: '2026-12-30T00:00:00Z',
        },
      ],
    };

    const nonAdminSession: SessionResponse = {
      user_id: 'u-ops',
      email: 'ops@acme.example',
      auth_method: 'session',
      csrf_token: 'test-csrf-token',
      role_bindings: [
        {
          id: 'rb-ops',
          user_id: 'u-ops',
          scope_type: 'zone_only',
          zone_id: 'zone-a',
          role: 'operator',
          created_at: '2026-12-30T00:00:00Z',
        },
      ],
    };

    const makeMock = (session: SessionResponse) =>
      vi.fn<typeof fetch>(async (input) => {
        const url = typeof input === 'string' ? input : input.toString();
        if (url === '/api/v1/auth/session') return jsonResponse(session);
        if (url === '/api/v1/zones') return jsonResponse({ items: [] });
        if (url.startsWith('/api/v1/role-bindings')) {
          return jsonResponse({ items: session.role_bindings ?? [] });
        }
        if (url === '/api/v1/apps') return jsonResponse({ items: [] });
        if (url === '/api/v1/addons') {
          return jsonResponse({ addons: sampleAddons, safe_mode: false });
        }
        if (url === '/api/v1/ui/manifest') {
          return jsonResponse({
            safe_mode: false,
            generated_at: '2026-12-31T08:30:00Z',
            addons: [
              {
                id: 'mail-gateway',
                name: 'Mail Gateway',
                version: '2.1.0',
                tier: 'out_of_process',
                status: 'enabled',
                capabilities: { ui_slots: ['sidebar.server'] },
              },
            ],
            slots: {
              'sidebar.server': [
                {
                  id: 'queue',
                  slot: 'sidebar.server',
                  title: 'Mail Queue',
                  icon: 'mail',
                  order: 5,
                  addon_id: 'mail-gateway',
                  schema: {
                    title: 'SMTP Mail Queue',
                    stats: [{ label: 'Queued Messages', value: 4 }],
                  },
                },
              ],
            },
          });
        }
        return jsonResponse({ title: 'Not Found', status: 404 }, 404);
      });

    // 1. global_admin navigates to /addons and can click addon-contributed sidebar.server page
    vi.stubGlobal('fetch', makeMock(adminSession));
    const user = userEvent.setup();
    const adminRender = render(
      <App queryClient={createQueryClient()} initialPath="/addons" />,
    );

    expect(await screen.findByTestId('addon-row-core-ssl')).toBeInTheDocument();
    const primaryNav = screen.getByRole('navigation', { name: 'Primary' });
    expect(within(primaryNav).getByRole('button', { name: 'Addons' })).toBeInTheDocument();

    const addonSidebarBtn = await within(primaryNav).findByRole('button', {
      name: 'Mail Queue',
    });
    await user.click(addonSidebarBtn);
    expect(window.location.pathname).toBe('/addons/mail-gateway/queue');
    expect(await screen.findByText('SMTP Mail Queue')).toBeInTheDocument();
    expect(screen.getByText('Queued Messages')).toBeInTheDocument();

    // Only the active addon sidebar link has aria-current="page" (NOT Server -> Addons too!)
    expect(within(primaryNav).getByRole('button', { name: 'Mail Queue' })).toHaveAttribute(
      'aria-current',
      'page',
    );
    expect(within(primaryNav).getByRole('button', { name: 'Addons' })).not.toHaveAttribute(
      'aria-current',
      'page',
    );
    expect(primaryNav.querySelectorAll('[aria-current="page"]')).toHaveLength(1);
    adminRender.unmount();

    // 2. Non-admin user is blocked from /addons via AdminRouteGate
    vi.stubGlobal('fetch', makeMock(nonAdminSession));
    const nonAdminRender = render(
      <App queryClient={createQueryClient()} initialPath="/addons" />,
    );
    expect(await screen.findByRole('alert')).toHaveTextContent(/global_admin/i);
    expect(screen.queryByTestId('addon-row-core-ssl')).not.toBeInTheDocument();
    nonAdminRender.unmount();
  });
});
