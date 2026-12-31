import * as React from 'react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClientProvider } from '@tanstack/react-query';
import { clearCsrfToken, setCsrfToken } from '../../lib/api';
import { createQueryClient } from '../../lib/queryClient';
import { ScopeProvider } from '../../lib/scope';
import { ThemeProvider } from '../../lib/theme';
import { CommandPalette } from '../../components/ui/CommandPalette';
import { DashboardPage } from '../../features/dashboard/DashboardPage';
import { AppDetailPage } from '../../features/apps/AppDetailPage';
import { AddonPageView } from '../../features/addons/AddonPageView';
import type { AppSpec, RoleBinding, Zone } from '../../lib/types';
import {
  AddonErrorBoundary,
  AddonModuleLoader,
  ExtensionRegistryProvider,
  isSafeInAppPath,
  SchemaAddonView,
  Slot,
  UI_MANIFEST_QUERY_KEY,
  UI_SLOT_IDS,
  useExtensionRegistry,
  useSlotContributions,
  useUIManifest,
  validateAddonActionEndpoint,
  validateSameOriginAddonUrl,
  validateScopedAddonApiPath,
  type AddonHostRuntime,
  type AddonViewProps,
  type UIManifest,
  type UISlotContribution,
  type UISlotID,
} from './index';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function SlotProbe({ slotId }: { slotId: UISlotID }) {
  const items = useSlotContributions(slotId);
  return (
    <div data-testid={`slot-probe-${slotId}`}>
      {items.map((i) => `${i.addon_id}:${i.id}:${i.order}`).join(',')}
    </div>
  );
}

function ManifestReadout() {
  const { manifest, safeMode, error } = useUIManifest();
  return (
    <div>
      <span data-testid="safe-mode">{String(safeMode)}</span>
      <span data-testid="addon-count">{manifest.addons.length}</span>
      <span data-testid="manifest-error">{error ? 'degraded' : 'ok'}</span>
    </div>
  );
}

function BuiltinRegisterHarness() {
  const { registerBuiltin } = useExtensionRegistry();
  return (
    <button
      type="button"
      onClick={() =>
        registerBuiltin({
          id: 'local-widget',
          slot: 'dashboard.widgets',
          title: 'Local Builtin Widget',
          order: 5,
          addon_id: 'core-local',
          component: ({ addonId }) => (
            <div data-testid="local-builtin-rendered">Rendered {addonId}</div>
          ),
        })
      }
    >
      Register Local
    </button>
  );
}

describe('ExtensionRegistry, Slot, AddonErrorBoundary, AddonModuleLoader & SchemaAddonView', () => {
  beforeEach(() => {
    clearCsrfToken();
    setCsrfToken('test-csrf-token');
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('fetches GET /api/v1/ui/manifest (no-store), exposes all 8 typed UI slots in deterministic priority order, and supports local built-in registration', async () => {
    const manifest: UIManifest = {
      safe_mode: false,
      generated_at: '2026-12-31T10:00:00Z',
      addons: [
        {
          id: 'mail-pro',
          name: 'Mail Pro',
          version: '1.2.0',
          tier: 'out_of_process',
          status: 'enabled',
          capabilities: { ui_slots: [...UI_SLOT_IDS] },
        },
      ],
      slots: {
        'sidebar.primary': [
          { id: 'sp-b', slot: 'sidebar.primary', title: 'Primary B', order: 20, addon_id: 'mail-pro', schema: { path: '/addons/mail-pro/b' } },
          { id: 'sp-a', slot: 'sidebar.primary', title: 'Primary A', order: 10, addon_id: 'mail-pro', schema: { path: '/addons/mail-pro/a' } },
        ],
        'sidebar.server': [
          { id: 'ss-1', slot: 'sidebar.server', title: 'Server Mail', order: 1, addon_id: 'mail-pro', schema: { path: '/addons/mail-pro/server' } },
        ],
        'dashboard.health_cards': [
          { id: 'dh-1', slot: 'dashboard.health_cards', title: 'Mail Queue', order: 10, addon_id: 'mail-pro', schema: { stats: [{ label: 'Queued', value: 0 }] } },
        ],
        'dashboard.widgets': [
          { id: 'dw-2', slot: 'dashboard.widgets', title: 'Widget Late', order: 30, addon_id: 'mail-pro', schema: { title: 'Widget Late' } },
          { id: 'dw-1', slot: 'dashboard.widgets', title: 'Widget Early', order: 10, addon_id: 'mail-pro', schema: { title: 'Widget Early' } },
        ],
        'site_deck.tabs': [
          { id: 'sdt-1', slot: 'site_deck.tabs', title: 'Mailboxes', order: 1, addon_id: 'mail-pro', schema: { title: 'Site Mailboxes' } },
        ],
        'wizard.app_types': [
          { id: 'wat-1', slot: 'wizard.app_types', title: 'Roundcube Webmail', order: 1, addon_id: 'mail-pro', schema: { title: 'Roundcube Webmail' } },
        ],
        'command_palette.actions': [
          { id: 'cpa-1', slot: 'command_palette.actions', title: 'Open Mail Queue', order: 1, addon_id: 'mail-pro', schema: { path: '/addons/mail-pro/queue' } },
        ],
        'settings.panels': [
          { id: 'set-1', slot: 'settings.panels', title: 'SMTP Relay Settings', order: 1, addon_id: 'mail-pro', schema: { title: 'SMTP Relay' } },
        ],
      },
    };

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url === '/api/v1/ui/manifest') {
        expect(init?.cache).toBe('no-store');
        return jsonResponse(manifest);
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    const user = userEvent.setup();
    render(
      <QueryClientProvider client={createQueryClient()}>
        <ExtensionRegistryProvider>
          <ManifestReadout />
          <BuiltinRegisterHarness />
          {UI_SLOT_IDS.map((slotId) => (
            <SlotProbe key={slotId} slotId={slotId} />
          ))}
          <Slot id="dashboard.widgets" />
        </ExtensionRegistryProvider>
      </QueryClientProvider>,
    );

    await waitFor(() => {
      expect(screen.getByTestId('addon-count')).toHaveTextContent('1');
    });

    // Verify all 8 slots populated and priority-ordered
    expect(screen.getByTestId('slot-probe-sidebar.primary')).toHaveTextContent(
      'mail-pro:sp-a:10,mail-pro:sp-b:20',
    );
    expect(screen.getByTestId('slot-probe-sidebar.server')).toHaveTextContent(
      'mail-pro:ss-1:1',
    );
    expect(screen.getByTestId('slot-probe-dashboard.health_cards')).toHaveTextContent(
      'mail-pro:dh-1:10',
    );
    expect(screen.getByTestId('slot-probe-dashboard.widgets')).toHaveTextContent(
      'mail-pro:dw-1:10,mail-pro:dw-2:30',
    );
    expect(screen.getByTestId('slot-probe-site_deck.tabs')).toHaveTextContent(
      'mail-pro:sdt-1:1',
    );
    expect(screen.getByTestId('slot-probe-wizard.app_types')).toHaveTextContent(
      'mail-pro:wat-1:1',
    );
    expect(screen.getByTestId('slot-probe-command_palette.actions')).toHaveTextContent(
      'mail-pro:cpa-1:1',
    );
    expect(screen.getByTestId('slot-probe-settings.panels')).toHaveTextContent(
      'mail-pro:set-1:1',
    );

    // Local builtin registration merges and sorts by order (5 < 10 < 30)
    await user.click(screen.getByRole('button', { name: 'Register Local' }));
    expect(screen.getByTestId('slot-probe-dashboard.widgets')).toHaveTextContent(
      'core-local:local-widget:5,mail-pro:dw-1:10,mail-pro:dw-2:30',
    );
    expect(screen.getByTestId('local-builtin-rendered')).toHaveTextContent('Rendered core-local');
  });

  it('degrades gracefully to empty manifest when GET /api/v1/ui/manifest returns 401 or fails', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn<typeof fetch>(async () =>
        jsonResponse(
          { type: 'about:blank', title: 'Unauthorized', status: 401 },
          401,
        ),
      ),
    );

    render(
      <QueryClientProvider client={createQueryClient()}>
        <ExtensionRegistryProvider>
          <div data-testid="core-host-ui">Hosting Panel Alive</div>
          <ManifestReadout />
          <Slot id="dashboard.widgets" />
        </ExtensionRegistryProvider>
      </QueryClientProvider>,
    );

    expect(screen.getByTestId('core-host-ui')).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByTestId('manifest-error')).toHaveTextContent('degraded');
    });
    expect(screen.getByTestId('addon-count')).toHaveTextContent('0');
    expect(screen.getByTestId('safe-mode')).toHaveTextContent('false');
  });

  it('isolates a throwing addon inside AddonErrorBoundary while sibling slots and host UI keep rendering, and supports Retry recovery', async () => {
    const consoleErrSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    let shouldThrow = true;

    function FlakyAddonWidget(_props: AddonViewProps) {
      if (shouldThrow) {
        throw new Error('Addon crashed during render');
      }
      return <div data-testid="recovered-addon">Recovered OK</div>;
    }

    function HealthySiblingWidget(_props: AddonViewProps) {
      return <div data-testid="healthy-sibling">Sibling Widget Healthy</div>;
    }

    const user = userEvent.setup();

    render(
      <QueryClientProvider client={createQueryClient()}>
        <ExtensionRegistryProvider
          disableFetch
          initialBuiltins={[
            {
              id: 'crasher',
              slot: 'dashboard.widgets',
              title: 'Faulty Addon',
              order: 1,
              addon_id: 'faulty-ext',
              component: FlakyAddonWidget,
            },
            {
              id: 'healthy',
              slot: 'dashboard.widgets',
              title: 'Healthy Addon',
              order: 2,
              addon_id: 'healthy-ext',
              component: HealthySiblingWidget,
            },
          ]}
        >
          <header data-testid="host-shell">Hosting Panel Host UI</header>
          <Slot id="dashboard.widgets" />
        </ExtensionRegistryProvider>
      </QueryClientProvider>,
    );

    // Host UI and healthy sibling slot continue rendering unaffected
    expect(screen.getByTestId('host-shell')).toBeInTheDocument();
    expect(screen.getByTestId('healthy-sibling')).toHaveTextContent('Sibling Widget Healthy');

    // Throwing addon is contained in calm fallback card
    const fallback = screen.getByTestId('addon-error-fallback');
    expect(fallback).toHaveTextContent('Addon unavailable');
    expect(fallback).toHaveTextContent('faulty-ext');
    expect(fallback).toHaveTextContent('Addon crashed during render');

    // Clicking Retry remounts and recovers once error condition clears
    shouldThrow = false;
    await user.click(within(fallback).getByRole('button', { name: /retry/i }));
    expect(await screen.findByTestId('recovered-addon')).toHaveTextContent('Recovered OK');

    consoleErrSpy.mockRestore();
  });

  it('AddonModuleLoader rejects unsafe external, schemed, traversal, and cross-addon URLs fail-closed without calling dynamic import', () => {
    const unsafeUrls = [
      'https://evil.test/payload.js',
      'http://evil.test/payload.js',
      '//evil.test/payload.js',
      'javascript:alert(1)',
      'data:text/javascript,export default () => null',
      'blob:https://panel.local/123',
      '/addons/demo/../../etc/passwd',
      '/addons/demo/%2e%2e/secret.js',
      '/addons/demo/%252e%252e/secret.js',
      '/addons/demo/%2525252e%2525252e/other/pwn.js',
      '/addons/other-addon/widget.js',
      '/static/arbitrary.js',
      '',
    ];

    for (const url of unsafeUrls) {
      const result = validateSameOriginAddonUrl(url, 'demo');
      expect(result.valid, `expected URL to be rejected: ${url}`).toBe(false);
    }

    // Never allow expectedAddonId === 'builtin' or '' to bypass cross-addon namespace enforcement
    expect(validateSameOriginAddonUrl('/addons/other-addon/widget.js', 'builtin').valid).toBe(false);
    expect(validateSameOriginAddonUrl('/addons/other-addon/widget.js', '').valid).toBe(false);
    expect(validateSameOriginAddonUrl('/addons/builtin/widget.js', 'builtin').valid).toBe(true);

    // Multi-encoded action endpoint & case-variant reserved lifecycle endpoints fail closed
    expect(
      validateAddonActionEndpoint('/%2525252e%2525252e/other/secret', 'dns-sync').valid,
    ).toBe(false);
    expect(validateAddonActionEndpoint('/Enable', 'dns-sync').valid).toBe(false);
    expect(validateAddonActionEndpoint('/DISABLE', 'dns-sync').valid).toBe(false);

    // isSafeInAppPath rejects encoded protocol-relative, backslash, control-char, and multi-encoded traversal
    for (const badPath of [
      '/%2f/evil.com',
      '/%5cevil.com',
      '/addons/a/%0afoo',
      '/%252e%252e/x',
      '/%2525252e%2525252e/x',
      '//evil.com/path',
    ]) {
      expect(isSafeInAppPath(badPath), `expected unsafe path rejected: ${badPath}`).toBe(false);
    }
    expect(isSafeInAppPath('/addons/mail-pro/queue')).toBe(true);

    // Valid same-origin paths pass
    expect(validateSameOriginAddonUrl('/addons/demo/widget.js', 'demo')).toEqual({
      valid: true,
      normalizedUrl: '/addons/demo/widget.js',
      addonId: 'demo',
    });
    expect(
      validateSameOriginAddonUrl('/api/v1/addons/demo/assets/panel.mjs', 'demo'),
    ).toEqual({
      valid: true,
      normalizedUrl: '/api/v1/addons/demo/assets/panel.mjs',
      addonId: 'demo',
    });

    // Rendering AddonModuleLoader with unsafe URLs MUST NOT invoke importer
    const importer = vi.fn();
    const baseContrib: UISlotContribution = {
      id: 'evil-widget',
      slot: 'dashboard.widgets',
      title: 'Evil Widget',
      order: 1,
      addon_id: 'demo',
    };

    for (const badUrl of [
      'https://evil.test/widget.js',
      'javascript:alert(1)',
      'data:text/javascript,alert(1)',
    ]) {
      const { unmount } = render(
        <AddonModuleLoader
          addonId="demo"
          entryUrl={badUrl}
          contribution={{ ...baseContrib, entry_url: badUrl }}
          importer={importer}
        />,
      );
      expect(screen.getByTestId('addon-module-blocked')).toHaveTextContent(
        /blocked unsafe addon module/i,
      );
      unmount();
    }

    expect(importer).not.toHaveBeenCalled();
  });

  it('AddonModuleLoader loads valid same-origin ESM modules and isolates load failures inside AddonErrorBoundary', async () => {
    const consoleErrSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    const successImporter = vi.fn(async (url: string) => ({
      default: ({ addonId }: AddonViewProps) => (
        <div data-testid="esm-loaded">
          Loaded {addonId} from {url}
        </div>
      ),
    }));

    const contrib: UISlotContribution = {
      id: 'metrics-widget',
      slot: 'dashboard.widgets',
      title: 'Metrics Widget',
      order: 1,
      addon_id: 'metrics-pro',
      entry_url: '/addons/metrics-pro/widget.mjs',
    };

    const { unmount } = render(
      <AddonModuleLoader
        addonId="metrics-pro"
        entryUrl="/addons/metrics-pro/widget.mjs"
        contribution={contrib}
        importer={successImporter}
      />,
    );

    expect(await screen.findByTestId('esm-loaded')).toHaveTextContent(
      'Loaded metrics-pro from /addons/metrics-pro/widget.mjs',
    );
    expect(successImporter).toHaveBeenCalledWith('/addons/metrics-pro/widget.mjs');
    unmount();

    // Failed ESM import is caught cleanly by AddonErrorBoundary
    const failingImporter = vi.fn(async () => {
      throw new Error('Chunk load failed');
    });

    render(
      <AddonModuleLoader
        addonId="metrics-pro"
        entryUrl="/api/v1/addons/metrics-pro/ui/broken.mjs"
        contribution={{
          ...contrib,
          entry_url: '/api/v1/addons/metrics-pro/ui/broken.mjs',
        }}
        importer={failingImporter}
      />,
    );

    const fallback = await screen.findByTestId('addon-error-fallback');
    expect(fallback).toHaveTextContent('Addon unavailable');
    expect(fallback).toHaveTextContent('Chunk load failed');
    consoleErrSpy.mockRestore();
  });

  it('SchemaAddonView renders declarative stats, key-value fields, tables, badges safely without HTML injection and executes CSRF-protected actions with cache invalidation', async () => {
    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url === '/api/v1/addons/dns-sync/zones/refresh' && init?.method === 'POST') {
        expect(new Headers(init.headers).get('X-CSRF-Token')).toBe('test-csrf-token');
        expect(init.cache).toBe('no-store');
        const body = JSON.parse(String(init.body));
        expect(body).toMatchObject({ force: true, app_id: 'app-42' });
        return jsonResponse({ message: 'DNS zones synchronized.' });
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    const queryClient = createQueryClient();
    const invalidateSpy = vi.spyOn(queryClient, 'invalidateQueries');
    const user = userEvent.setup();

    const xssPayload = '<img src=x onerror="window.__xss=1" />';

    const contrib: UISlotContribution = {
      id: 'dns-summary',
      slot: 'dashboard.widgets',
      title: 'DNS Sync',
      icon: 'globe',
      order: 1,
      addon_id: 'dns-sync',
      schema: {
        title: 'DNS Synchronization',
        description: xssPayload,
        badge: { label: 'Synced', tone: 'success' },
        stats: [
          { label: 'Managed Zones', value: 14, hint: 'All authoritative' },
          { label: 'Pending Changes', value: 0, status: 'healthy', badge: 'Clean' },
        ],
        fields: [
          { label: 'Provider', value: 'Cloudflare', mono: false },
          { label: 'Endpoint', value: 'api.cloudflare.com', mono: true },
        ],
        table: {
          columns: [
            { key: 'zone', label: 'Zone', mono: true },
            { key: 'records', label: 'Records', mono: true },
            { key: 'constructor', label: 'Proto Guard', mono: true },
          ],
          rows: [{ zone: 'acme.example', records: 18 }],
        },
        actions: [
          {
            id: 'sync-now',
            label: 'Sync Zones Now',
            method: 'POST',
            endpoint: '/zones/refresh',
            body: { force: true },
            variant: 'primary',
            invalidate_keys: ['dns-zones'],
          },
          {
            id: 'evil-action',
            label: 'Unsafe External Action',
            method: 'POST',
            endpoint: 'https://evil.test/exfil',
          },
          {
            id: 'reserved-lifecycle',
            label: 'Reserved Disable Action',
            method: 'POST',
            endpoint: '/disable',
          },
        ],
      },
    };

    render(
      <QueryClientProvider client={queryClient}>
        <SchemaAddonView
          addonId="dns-sync"
          contribution={contrib}
          schema={contrib.schema!}
          context={{ appId: 'app-42' }}
        />
      </QueryClientProvider>,
    );

    // Declarative stats, fields, badges, and table rendered safely
    expect(screen.getByText('DNS Synchronization')).toBeInTheDocument();
    expect(screen.getByText('Synced')).toBeInTheDocument();
    expect(screen.getByText('14')).toBeInTheDocument();
    expect(screen.getByText('Cloudflare')).toBeInTheDocument();
    expect(screen.getByText('acme.example')).toBeInTheDocument();
    // Prototype property key ("constructor") must NOT leak Object.prototype values
    expect(screen.queryByText(/function Object/i)).not.toBeInTheDocument();

    // XSS payload rendered strictly as escaped plain text (zero injected <img> elements!)
    expect(screen.getByText(xssPayload)).toBeInTheDocument();
    expect(document.querySelector('img')).toBeNull();

    // Safe action posts to /api/v1/addons/dns-sync/zones/refresh and invalidates caches
    await user.click(screen.getByRole('button', { name: 'Sync Zones Now' }));
    expect(await screen.findByTestId('schema-addon-feedback')).toHaveTextContent(
      'DNS zones synchronized.',
    );
    expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: ['addons'] });
    expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: UI_MANIFEST_QUERY_KEY });
    expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: ['dns-zones'] });

    // Unsafe external action is blocked fail-closed without calling fetch
    const callsBefore = fetchMock.mock.calls.length;
    await user.click(screen.getByRole('button', { name: 'Unsafe External Action' }));
    expect(await screen.findByTestId('schema-addon-feedback')).toHaveTextContent(
      /external or schemed action urls are blocked/i,
    );

    // Reserved lifecycle action (/disable) is also blocked fail-closed
    await user.click(screen.getByRole('button', { name: 'Reserved Disable Action' }));
    expect(await screen.findByTestId('schema-addon-feedback')).toHaveTextContent(
      /reserved addon lifecycle endpoints/i,
    );
    expect(fetchMock.mock.calls.length).toBe(callsBefore);
  });

  it('integrates site_deck.tabs in AppDetailPage, dashboard slots in DashboardPage, and command_palette.actions in CommandPalette cleanly', async () => {
    const sampleZone: Zone = {
      id: 'zone-a',
      slug: 'acme',
      name: 'Acme',
      status: 'active',
      quota: { max_apps: 10, cpu_millicores: 4000, memory_mb: 8192, disk_gb: 100 },
      created_at: '2026-12-30T00:00:00Z',
      updated_at: '2026-12-30T00:00:00Z',
    };
    const sampleApp: AppSpec = {
      id: 'app-1',
      name: 'Storefront',
      slug: 'storefront',
      zone_id: 'zone-a',
      provider_id: 'nodejs',
      runtime_version: '22.14.0',
      migration_policy: 'MANUAL_ONLY',
      status: 'active',
      primary_domain: 'shop.acme.example',
      resources: { cpu_millicores: 1000, memory_mb: 1024, disk_gb: 10, tasks_max: 128 },
      created_at: '2026-12-30T00:00:00Z',
      updated_at: '2026-12-30T00:00:00Z',
    };
    const adminBinding: RoleBinding = {
      id: 'rb-1',
      user_id: 'u-admin',
      scope_type: 'global',
      role: 'global_admin',
      created_at: '2026-12-30T00:00:00Z',
    };

    const manifest: UIManifest = {
      safe_mode: false,
      generated_at: '2026-12-31T10:00:00Z',
      addons: [
        {
          id: 'edge-cdn',
          name: 'Edge CDN',
          version: '1.0.0',
          tier: 'built_in',
          status: 'enabled',
          capabilities: {
            ui_slots: [
              'dashboard.health_cards',
              'dashboard.widgets',
              'site_deck.tabs',
              'command_palette.actions',
            ],
          },
        },
      ],
      slots: {
        'dashboard.health_cards': [
          {
            id: 'cdn-hit-ratio',
            slot: 'dashboard.health_cards',
            title: 'CDN Cache Hit',
            order: 1,
            addon_id: 'edge-cdn',
            schema: {
              stats: [{ label: 'CDN Hit Ratio', value: '98.4%', hint: 'Last 24h' }],
            },
          },
        ],
        'dashboard.widgets': [
          {
            id: 'cdn-edge-widget',
            slot: 'dashboard.widgets',
            title: 'Edge PoP Status',
            order: 1,
            addon_id: 'edge-cdn',
            schema: {
              title: 'Edge PoP Status',
              fields: [{ label: 'Active PoPs', value: 12 }],
            },
          },
        ],
        'site_deck.tabs': [
          {
            id: 'cdn-tab',
            slot: 'site_deck.tabs',
            title: 'Edge CDN',
            icon: 'zap',
            order: 10,
            addon_id: 'edge-cdn',
            schema: {
              title: 'Site CDN Configuration',
              fields: [{ label: 'Cache Mode', value: 'Aggressive' }],
            },
          },
        ],
        'command_palette.actions': [
          {
            id: 'purge-cdn',
            slot: 'command_palette.actions',
            title: 'Purge Global CDN Cache',
            icon: 'zap',
            order: 1,
            addon_id: 'edge-cdn',
            schema: {
              description: 'Invalidate cached edge assets',
              path: '/addons/edge-cdn/purge',
              keywords: 'cdn purge cache edge',
            },
          },
        ],
      },
    };

    vi.stubGlobal(
      'fetch',
      vi.fn<typeof fetch>(async (input) => {
        const url = typeof input === 'string' ? input : input.toString();
        if (url === '/api/v1/apps') return jsonResponse({ items: [sampleApp] });
        if (url === '/api/v1/apps/app-1') return jsonResponse(sampleApp);
        if (url === '/api/v1/apps/app-1/process/status') {
          return jsonResponse({
            app_id: 'app-1',
            unit_name: 'hosting-app-1.service',
            status: 'ACTIVE',
            active_state: 'active',
            sub_state: 'running',
            main_pid: 1234,
            restart_count: 0,
            uptime_seconds: 120,
            last_exit_code: 0,
          });
        }
        if (url === '/api/v1/nodes') return jsonResponse({ nodes: [] });
        if (url === '/api/v1/alerts/active') return jsonResponse({ items: [] });
        return jsonResponse({ title: 'Not Found', status: 404 }, 404);
      }),
    );

    const user = userEvent.setup();
    const onNavigatePath = vi.fn();

    // 1. Dashboard slots render cleanly
    const dashRender = render(
      <QueryClientProvider client={createQueryClient()}>
        <ScopeProvider
          userId="u-admin"
          initialBindings={[adminBinding]}
          initialZones={[sampleZone]}
          initialSubzones={[]}
        >
          <ExtensionRegistryProvider disableFetch initialManifest={manifest}>
            <DashboardPage onSelectApp={vi.fn()} onNavigatePath={onNavigatePath} />
          </ExtensionRegistryProvider>
        </ScopeProvider>
      </QueryClientProvider>,
    );
    expect(await screen.findByText('98.4%')).toBeInTheDocument();
    expect(screen.getByText('Edge PoP Status')).toBeInTheDocument();
    dashRender.unmount();

    // 2. Site Deck appends `site_deck.tabs` after the 7 core tabs
    const detailRender = render(
      <QueryClientProvider client={createQueryClient()}>
        <ScopeProvider
          userId="u-admin"
          initialBindings={[adminBinding]}
          initialZones={[sampleZone]}
          initialSubzones={[]}
        >
          <ExtensionRegistryProvider disableFetch initialManifest={manifest}>
            <AppDetailPage appId="app-1" />
          </ExtensionRegistryProvider>
        </ScopeProvider>
      </QueryClientProvider>,
    );
    const addonTab = await screen.findByRole('tab', { name: 'Edge CDN' });
    await user.click(addonTab);
    expect(await screen.findByText('Site CDN Configuration')).toBeInTheDocument();
    expect(screen.getByText('Aggressive')).toBeInTheDocument();
    detailRender.unmount();

    // 3. Command Palette merges `command_palette.actions`
    const onClose = vi.fn();
    render(
      <ThemeProvider initialTheme="light">
        <QueryClientProvider client={createQueryClient()}>
          <ExtensionRegistryProvider disableFetch initialManifest={manifest}>
            <CommandPalette
              open
              onClose={onClose}
              onNavigatePath={onNavigatePath}
              apps={[sampleApp]}
              canViewAdminTabs
            />
          </ExtensionRegistryProvider>
        </QueryClientProvider>
      </ThemeProvider>,
    );

    const input = screen.getByLabelText(/search apps, routes, and actions/i);
    await user.type(input, 'Purge Global CDN');
    const option = screen.getByRole('option', { name: /purge global cdn cache/i });
    await user.click(option);
    expect(onNavigatePath).toHaveBeenCalledWith('/addons/edge-cdn/purge');
    expect(onClose).toHaveBeenCalled();
  });

  it('AddonErrorBoundary works directly as a standalone wrapper with compact mode', () => {
    const consoleErrSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    function Boom(): never {
      throw new Error('compact boom');
    }

    render(
      <AddonErrorBoundary addonId="mini-addon" title="Mini Nav" compact>
        <Boom />
      </AddonErrorBoundary>,
    );

    const fb = screen.getByTestId('addon-error-fallback');
    expect(fb).toHaveTextContent('Addon unavailable');
    expect(fb).toHaveTextContent('Mini Nav');
    consoleErrSpy.mockRestore();
  });

  it('resets AddonErrorBoundary cleanly when switching from a throwing addon tab/view to a healthy sibling in AppDetailPage and AddonPageView', async () => {
    const consoleErrSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    function BrokenAddonComponent(): never {
      throw new Error('broken addon exploded');
    }
    function HealthyAddonComponent({ addonId }: AddonViewProps) {
      return <div data-testid="healthy-addon-view">Healthy view for {addonId}</div>;
    }

    const sampleZone: Zone = {
      id: 'zone-a',
      slug: 'acme',
      name: 'Acme',
      status: 'active',
      quota: { max_apps: 10, cpu_millicores: 4000, memory_mb: 8192, disk_gb: 100 },
      created_at: '2026-12-30T00:00:00Z',
      updated_at: '2026-12-30T00:00:00Z',
    };
    const sampleApp: AppSpec = {
      id: 'app-1',
      name: 'Storefront',
      slug: 'storefront',
      zone_id: 'zone-a',
      provider_id: 'nodejs',
      runtime_version: '22.14.0',
      migration_policy: 'MANUAL_ONLY',
      status: 'active',
      resources: { cpu_millicores: 1000, memory_mb: 1024, disk_gb: 10, tasks_max: 128 },
      created_at: '2026-12-30T00:00:00Z',
      updated_at: '2026-12-30T00:00:00Z',
    };
    const adminBinding: RoleBinding = {
      id: 'rb-1',
      user_id: 'u-admin',
      scope_type: 'global',
      role: 'global_admin',
      created_at: '2026-12-30T00:00:00Z',
    };

    vi.stubGlobal(
      'fetch',
      vi.fn<typeof fetch>(async (input) => {
        const url = typeof input === 'string' ? input : input.toString();
        if (url === '/api/v1/apps') return jsonResponse({ items: [sampleApp] });
        if (url === '/api/v1/apps/app-1') return jsonResponse(sampleApp);
        if (url === '/api/v1/apps/app-1/process/status') {
          return jsonResponse({
            app_id: 'app-1',
            unit_name: 'hosting-app-1.service',
            status: 'ACTIVE',
            active_state: 'active',
            sub_state: 'running',
            main_pid: 1234,
            restart_count: 0,
            uptime_seconds: 120,
            last_exit_code: 0,
          });
        }
        return jsonResponse({ title: 'Not Found', status: 404 }, 404);
      }),
    );

    const user = userEvent.setup();

    // 1. AppDetailPage site_deck.tabs switch from throwing Tab A -> healthy Tab B
    const detailRender = render(
      <QueryClientProvider client={createQueryClient()}>
        <ScopeProvider
          userId="u-admin"
          initialBindings={[adminBinding]}
          initialZones={[sampleZone]}
          initialSubzones={[]}
        >
          <ExtensionRegistryProvider
            disableFetch
            initialBuiltins={[
              {
                id: 'broken-tab',
                slot: 'site_deck.tabs',
                title: 'Broken Tab',
                order: 1,
                addon_id: 'broken-addon',
                component: BrokenAddonComponent,
              },
              {
                id: 'healthy-tab',
                slot: 'site_deck.tabs',
                title: 'Healthy Tab',
                order: 2,
                addon_id: 'healthy-addon',
                component: HealthyAddonComponent,
              },
            ]}
          >
            <AppDetailPage appId="app-1" />
          </ExtensionRegistryProvider>
        </ScopeProvider>
      </QueryClientProvider>,
    );

    await user.click(await screen.findByRole('tab', { name: 'Broken Tab' }));
    expect(await screen.findByTestId('addon-error-fallback')).toHaveTextContent(
      'broken addon exploded',
    );

    await user.click(screen.getByRole('tab', { name: 'Healthy Tab' }));
    expect(await screen.findByTestId('healthy-addon-view')).toHaveTextContent(
      'Healthy view for healthy-addon',
    );
    expect(screen.queryByTestId('addon-error-fallback')).not.toBeInTheDocument();
    detailRender.unmount();

    // 2. AddonPageView route switch from /addons/broken-addon/view -> /addons/healthy-addon/view
    const builtins = [
      {
        id: 'view',
        slot: 'sidebar.server' as const,
        title: 'Broken Page',
        order: 1,
        addon_id: 'broken-addon',
        component: BrokenAddonComponent,
      },
      {
        id: 'view',
        slot: 'sidebar.server' as const,
        title: 'Healthy Page',
        order: 2,
        addon_id: 'healthy-addon',
        component: HealthyAddonComponent,
      },
    ];

    const pageRender = render(
      <QueryClientProvider client={createQueryClient()}>
        <ExtensionRegistryProvider disableFetch initialBuiltins={builtins}>
          <AddonPageView addonId="broken-addon" subPath="view" onNavigatePath={vi.fn()} />
        </ExtensionRegistryProvider>
      </QueryClientProvider>,
    );
    expect(screen.getByTestId('addon-error-fallback')).toHaveTextContent('broken addon exploded');

    pageRender.rerender(
      <QueryClientProvider client={createQueryClient()}>
        <ExtensionRegistryProvider disableFetch initialBuiltins={builtins}>
          <AddonPageView addonId="healthy-addon" subPath="view" onNavigatePath={vi.fn()} />
        </ExtensionRegistryProvider>
      </QueryClientProvider>,
    );
    expect(screen.getByTestId('healthy-addon-view')).toHaveTextContent(
      'Healthy view for healthy-addon',
    );
    expect(screen.queryByTestId('addon-error-fallback')).not.toBeInTheDocument();
    pageRender.unmount();

    // 3. SchemaAddonView preserves actions in dashboard.health_cards slot
    render(
      <QueryClientProvider client={createQueryClient()}>
        <SchemaAddonView
          addonId="edge-cdn"
          contribution={{
            id: 'cdn-card',
            slot: 'dashboard.health_cards',
            title: 'CDN Cache',
            order: 1,
            addon_id: 'edge-cdn',
          }}
          schema={{
            stats: [{ label: 'Hit Ratio', value: '99.1%' }],
            actions: [{ label: 'Purge Now', method: 'POST', endpoint: '/purge' }],
          }}
        />
      </QueryClientProvider>,
    );
    expect(screen.getByText('99.1%')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Purge Now' })).toBeInTheDocument();

    consoleErrSpy.mockRestore();
  });

  it('AddonModuleLoader injects scoped host runtime (React, fail-closed apiFetch with CSRF+no-store, and safe navigate) and AddonPageView preserves ?create=1', async () => {
    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url === '/api/v1/addons/metrics-pro/ping' && init?.method === 'POST') {
        expect(new Headers(init.headers).get('X-CSRF-Token')).toBe('test-csrf-token');
        expect(init.cache).toBe('no-store');
        return jsonResponse({ ok: true, echo: JSON.parse(String(init.body)) });
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    let capturedHost: AddonHostRuntime | null = null;
    const onNavigatePath = vi.fn();

    const importer = vi.fn(async () => ({
      default: ({ host }: AddonViewProps) => {
        capturedHost = host;
        const [count, setCount] = host.React.useState(0);
        return host.React.createElement(
          'button',
          {
            type: 'button',
            'data-testid': 'host-hook-btn',
            onClick: () => setCount((c) => c + 1),
          },
          `Hook count: ${count}`,
        );
      },
    }));

    render(
      <AddonModuleLoader
        addonId="metrics-pro"
        entryUrl="/api/v1/addons/metrics-pro/ui/entry.js"
        contribution={{
          id: 'metrics-view',
          slot: 'sidebar.primary',
          title: 'Metrics Pro',
          order: 1,
          addon_id: 'metrics-pro',
          entry_url: '/api/v1/addons/metrics-pro/ui/entry.js',
        }}
        onNavigatePath={onNavigatePath}
        importer={importer}
      />,
    );

    const btn = await screen.findByTestId('host-hook-btn');
    expect(btn).toHaveTextContent('Hook count: 0');
    const user = userEvent.setup();
    await user.click(btn);
    expect(btn).toHaveTextContent('Hook count: 1');

    expect(capturedHost).not.toBeNull();
    const host = capturedHost!;
    expect(host.React).toBe(React);

    // Valid scoped mutation succeeds with CSRF token and no-store
    const res = await host.apiFetch<{ ok: boolean; echo: { ping: number } }>(
      '/api/v1/addons/metrics-pro/ping',
      { method: 'POST', body: JSON.stringify({ ping: 1 }) },
    );
    expect(res).toEqual({ ok: true, echo: { ping: 1 } });

    // Cross-addon, core API, traversal, backslash, multi-encoded, external, and reserved lifecycle paths MUST fail closed
    const callsBeforeBlocked = fetchMock.mock.calls.length;
    expect(validateScopedAddonApiPath(null as unknown as string, 'metrics-pro').valid).toBe(false);
    expect(validateScopedAddonApiPath(undefined as unknown as string, 'metrics-pro').valid).toBe(false);

    const forbiddenApiPaths = [
      '/api/v1/addons/other/x',
      '/api/v1/users',
      '/api/v1/addons/metrics-pro/../other/x',
      '/api/v1/addons/metrics-pro/%2e%2e/other/x',
      '/api/v1/addons/metrics-pro/%252e%252e/other/x',
      '/api/v1/addons/metrics-pro/%252525252e%252525252e/other/x',
      '/api/v1/addons/metrics-pro\\..\\other\\x',
      '/api/v1/addons/metrics-pro/%5c../other/x',
      'https://evil.test/api/v1/addons/metrics-pro/ping',
      '//evil.test/api/v1/addons/metrics-pro/ping',
      '/api/v1/addons/metrics-pro/disable',
      '/api/v1/addons/metrics-pro/enable',
      '/api/v1/addons/metrics-pro/DISABLE',
      '/api/v1/addons/metrics-pro/%65nable',
      '/api/v1/addons/metrics-pro/enable/force',
      '/api/v1/addons/metrics-pro/disable/now',
      '/api/v1/addons/metrics-pro/%44ISABLE/now',
      '',
    ];
    for (const badPath of forbiddenApiPaths) {
      expect(validateScopedAddonApiPath(badPath, 'metrics-pro').valid).toBe(false);
      await expect(host.apiFetch(badPath)).rejects.toThrow();
    }
    expect(fetchMock.mock.calls.length).toBe(callsBeforeBlocked);

    // Safe in-app navigation works, unsafe schemes & external URLs fail closed
    host.navigate('/addons/docker-apps/apps?create=1');
    expect(onNavigatePath).toHaveBeenCalledWith('/addons/docker-apps/apps?create=1');
    onNavigatePath.mockClear();

    for (const badNav of [
      'javascript:alert(1)',
      'data:text/html,<script>alert(1)</script>',
      'https://evil.test',
      'http://evil.test/phish',
      '//evil.test/phish',
      '/addons/docker-apps/../../etc/passwd',
    ]) {
      expect(() => host.navigate(badNav)).toThrow(/unsafe/i);
    }
    expect(onNavigatePath).not.toHaveBeenCalled();

    // AddonPageView passes onNavigatePath and preserves ?create=1 query param in context.search
    let capturedSearch: string | undefined;
    let capturedNavProp: ((path: string) => void) | undefined;
    const pageNav = vi.fn();
    render(
      <QueryClientProvider client={createQueryClient()}>
        <ExtensionRegistryProvider
          disableFetch
          initialBuiltins={[
            {
              id: 'docker-apps-nav',
              slot: 'sidebar.primary',
              title: 'Docker Apps',
              order: 25,
              addon_id: 'docker-apps',
              schema: { path: '/addons/docker-apps/apps' },
              component: ({ context, onNavigatePath: navProp, host: h }) => {
                capturedSearch = context?.search;
                capturedNavProp = navProp;
                return h.React.createElement(
                  'div',
                  { 'data-testid': 'addon-page-search-probe' },
                  context?.search ?? 'none',
                );
              },
            },
          ]}
        >
          <AddonPageView
            addonId="docker-apps"
            subPath="apps"
            search="?create=1"
            onNavigatePath={pageNav}
          />
        </ExtensionRegistryProvider>
      </QueryClientProvider>,
    );

    expect(screen.getByTestId('addon-page-search-probe')).toHaveTextContent('?create=1');
    expect(capturedSearch).toBe('?create=1');
    expect(capturedNavProp).toBe(pageNav);
  });
});
