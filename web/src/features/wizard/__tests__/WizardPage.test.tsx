import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClientProvider } from '@tanstack/react-query';
import { WizardPage } from '../WizardPage';
import { FALLBACK_WIZARD_SCHEMAS } from '../wizardSchema';
import { ScopeProvider } from '../../../lib/scope';
import { clearCsrfToken, setCsrfToken } from '../../../lib/api';
import { createQueryClient, queryKeys } from '../../../lib/queryClient';
import type {
  AppSpec,
  DBEngine,
  NodeInfo,
  PreflightReport,
  RoleBinding,
  Subzone,
  Workflow,
  Zone,
} from '../../../lib/types';

function jsonResponse(
  body: unknown,
  status = 200,
  contentType = 'application/json',
): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': contentType },
  });
}

class MockEventSource {
  static instances: MockEventSource[] = [];
  readonly url: string;
  readonly options?: EventSourceInit;
  onopen: ((ev: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  closed = false;
  private listeners = new Map<string, Set<EventListener>>();

  constructor(url: string | URL, options?: EventSourceInit) {
    this.url = String(url);
    this.options = options;
    MockEventSource.instances.push(this);
  }

  addEventListener(type: string, listener: EventListener): void {
    let set = this.listeners.get(type);
    if (!set) {
      set = new Set();
      this.listeners.set(type, set);
    }
    set.add(listener);
  }

  removeEventListener(type: string, listener: EventListener): void {
    this.listeners.get(type)?.delete(listener);
  }

  emitMessage(data: unknown): void {
    const ev = new MessageEvent('message', {
      data: typeof data === 'string' ? data : JSON.stringify(data),
    });
    this.onmessage?.(ev);
  }

  emitNamedEvent(type: string, data: unknown): void {
    const ev = new MessageEvent(type, {
      data: typeof data === 'string' ? data : JSON.stringify(data),
    });
    for (const listener of this.listeners.get(type) ?? []) {
      listener(ev);
    }
  }

  close(): void {
    this.closed = true;
  }
}

const zone1: Zone = {
  id: 'zone-1',
  slug: 'acme',
  name: 'Acme Production',
  status: 'active',
  allowed_domains: ['acme.example'],
  quota: { max_apps: 20, cpu_millicores: 8000, memory_mb: 16384, disk_gb: 200 },
  assigned_node_ids: ['node-runtime-1', 'node-build-1'],
  created_at: '2026-12-29T00:00:00Z',
  updated_at: '2026-12-29T00:00:00Z',
};

const zone2: Zone = {
  id: 'zone-2',
  slug: 'other-org',
  name: 'Other Org Zone',
  status: 'active',
  allowed_domains: ['other.example'],
  quota: { max_apps: 10, cpu_millicores: 4000, memory_mb: 8192, disk_gb: 100 },
  created_at: '2026-12-29T00:00:00Z',
  updated_at: '2026-12-29T00:00:00Z',
};

const sub1: Subzone = {
  id: 'sub-1',
  zone_id: 'zone-1',
  slug: 'checkout',
  name: 'Checkout Team',
  status: 'active',
  allowed_domains: ['pay.acme.example'],
  quota: { max_apps: 5, cpu_millicores: 2000, memory_mb: 4096, disk_gb: 50 },
  created_at: '2026-12-29T00:00:00Z',
  updated_at: '2026-12-29T00:00:00Z',
};

const sub2: Subzone = {
  id: 'sub-2',
  zone_id: 'zone-1',
  slug: 'analytics',
  name: 'Analytics Team',
  status: 'active',
  allowed_domains: ['stats.acme.example'],
  quota: { max_apps: 5, cpu_millicores: 2000, memory_mb: 4096, disk_gb: 50 },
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

const mockNodes: NodeInfo[] = [
  {
    id: 'node-runtime-1',
    name: 'prod-runtime-01',
    address: '10.0.0.10:9443',
    role: 'both',
    status: 'online',
    os_info: {
      hostname: 'prod-runtime-01',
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
      disk_free_bytes: 150 * 1024 ** 3,
      agent_version: '1.0.0',
    },
    cert_serial: '01',
    cert_fingerprint: 'aa:bb',
    cert_expires_at: '2027-12-29T00:00:00Z',
    last_heartbeat_at: '2026-12-29T23:00:00Z',
    created_at: '2026-12-29T00:00:00Z',
    updated_at: '2026-12-29T00:00:00Z',
  },
  {
    id: 'node-build-1',
    name: 'sdk-builder-01',
    address: '10.0.0.11:9443',
    role: 'build',
    status: 'online',
    os_info: {
      hostname: 'sdk-builder-01',
      os_id: 'rocky',
      os_version_id: '9',
      os_pretty_name: 'Rocky Linux 9',
      arch: 'amd64',
      kernel_version: '5.14.0',
      selinux_mode: 'enforcing',
      cgroup_version: 2,
      cpu_cores: 16,
      memory_total_bytes: 32 * 1024 ** 3,
      disk_total_bytes: 500 * 1024 ** 3,
      disk_free_bytes: 400 * 1024 ** 3,
      agent_version: '1.0.0',
    },
    cert_serial: '02',
    cert_fingerprint: 'cc:dd',
    cert_expires_at: '2027-12-29T00:00:00Z',
    last_heartbeat_at: '2026-12-29T23:00:00Z',
    created_at: '2026-12-29T00:00:00Z',
    updated_at: '2026-12-29T00:00:00Z',
  },
];

const mockDBEngines: DBEngine[] = [
  {
    id: 'eng-pg-1',
    name: 'Primary Postgres 18',
    engine_type: 'postgres',
    host: 'pg-internal.acme.example',
    masked_admin_dsn: '********',
    created_by: 'u-admin',
    created_at: '2026-12-29T00:00:00Z',
  },
  {
    id: 'eng-valkey-1',
    name: 'App Valkey Cache',
    engine_type: 'valkey',
    host: 'valkey.acme.example',
    masked_admin_dsn: '********',
    created_by: 'u-admin',
    created_at: '2026-12-29T00:00:00Z',
  },
];

const passingPreflight: PreflightReport = {
  ready: true,
  checks: [
    { name: 'scope_auth', passed: true, message: 'caller is authorized for the requested scope' },
    { name: 'domain_ownership', passed: true, message: 'all domains are valid and authorized for this scope' },
    { name: 'node_assignment', passed: true, message: 'target and build nodes are online and assigned' },
    { name: 'runtime_presence', passed: true, message: 'runtime verified on target node' },
    { name: 'port_validity', passed: true, message: 'port is within managed range 10000-60000' },
    { name: 'quota_headroom', passed: true, message: 'zone/subzone quota headroom verified' },
  ],
};

function createApiFetchMock(overrides?: {
  preflightReport?: PreflightReport;
}) {
  const preflightReport = overrides?.preflightReport ?? passingPreflight;
  const installedVersions = [
    { provider_id: 'nodejs', version: '22.14.0', binary_path: '/opt/runtimes/node/22.14.0/bin/node', is_default: true },
    { provider_id: 'php', version: '8.4', binary_path: '/opt/runtimes/php/8.4/bin/php', is_default: true },
    { provider_id: 'python', version: '3.12.9', binary_path: '/opt/runtimes/python/3.12.9/bin/python3', is_default: true },
    { provider_id: 'go', version: '1.24.1', binary_path: '/opt/runtimes/go/1.24.1/bin/go', is_default: true },
  ];

  return vi.fn<typeof fetch>(async (input, init) => {
    const url = typeof input === 'string' ? input : input.toString();
    const method = init?.method ?? 'GET';

    if (url === '/api/v1/wizard/schemas' && method === 'GET') {
      return jsonResponse({
        schemas: FALLBACK_WIZARD_SCHEMAS,
        generated_at: '2026-12-29T23:00:00Z',
      });
    }
    if (url === '/api/v1/nodes' && method === 'GET') {
      return jsonResponse({ nodes: mockNodes });
    }
    if (url === '/api/v1/apps' && method === 'GET') {
      return jsonResponse({ items: [] });
    }
    if (url.match(/^\/api\/v1\/nodes\/[^/]+\/runtimes$/) && method === 'GET') {
      const nodeId = url.split('/')[4] ?? 'node-runtime-1';
      return jsonResponse({
        node_id: nodeId,
        versions: installedVersions,
        fetched_at: '2026-12-29T23:00:00Z',
      });
    }
    if (url.match(/^\/api\/v1\/nodes\/[^/]+\/runtimes$/) && method === 'POST') {
      const body = JSON.parse(String(init?.body));
      installedVersions.push({
        provider_id: body.provider_id,
        version: body.version,
        binary_path: `/opt/runtimes/${body.provider_id}/${body.version}/bin/${body.provider_id}`,
        is_default: false,
      });
      return jsonResponse({
        provider_id: body.provider_id,
        version: body.version,
        binary_path: `/opt/runtimes/${body.provider_id}/${body.version}/bin/${body.provider_id}`,
        installed_at: '2026-12-29T23:10:00Z',
      });
    }
    if (url === '/api/v1/db-engines' && method === 'GET') {
      return jsonResponse({ items: mockDBEngines });
    }
    if (url === '/api/v1/apps/preflight' && method === 'POST') {
      return jsonResponse(preflightReport);
    }
    if (url === '/api/v1/apps' && method === 'POST') {
      const body = JSON.parse(String(init?.body));
      const created: AppSpec = {
        id: 'app-created-1',
        name: body.name,
        slug: body.slug,
        zone_id: body.zone_id,
        subzone_id: body.subzone_id ?? null,
        build_node_id: body.build_node_id,
        target_node_id: body.target_node_id,
        provider_id: body.provider_id,
        runtime_version: body.runtime_version,
        migration_policy: body.migration_policy ?? 'MANUAL_ONLY',
        status: 'provisioning',
        port: body.port,
        primary_domain: body.primary_domain,
        domains: body.domains,
        resources: body.resources,
        created_at: '2026-12-29T23:15:00Z',
        updated_at: '2026-12-29T23:15:00Z',
      };
      return jsonResponse(created, 201);
    }
    if (url === '/api/v1/apps/app-created-1/secrets' && method === 'PUT') {
      return new Response(null, { status: 204 });
    }
    if (url === '/api/v1/apps/app-created-1/db-attachments' && method === 'POST') {
      const body = JSON.parse(String(init?.body));
      return jsonResponse(
        {
          id: 'dba-1',
          app_id: 'app-created-1',
          engine_id: body.engine_id,
          engine_type: 'postgres',
          logical_db_name: body.logical_db_name,
          db_user: body.db_user,
          env_prefix: body.env_prefix,
          masked_dsn: '********',
          created_at: '2026-12-29T23:15:01Z',
        },
        201,
      );
    }
    if (url === '/api/v1/apps/app-created-1/deploy' && method === 'POST') {
      const wf: Workflow = {
        id: 'wf-deploy-1',
        kind: 'DEPLOY_APP',
        status: 'RUNNING',
        idempotency_key: 'idem-1',
        app_id: 'app-created-1',
        node_id: 'node-runtime-1',
        zone_id: 'zone-1',
        submitted_by: 'u-admin',
        created_at: '2026-12-29T23:15:02Z',
        updated_at: '2026-12-29T23:15:02Z',
      };
      return jsonResponse(wf, 202);
    }

    return jsonResponse({ type: 'about:blank', title: 'Not Found', status: 404 }, 404);
  });
}

function renderWizard(opts?: {
  bindings?: RoleBinding[];
  zones?: Zone[];
  subzones?: Subzone[];
  userId?: string;
}) {
  const queryClient = createQueryClient();
  const invalidateSpy = vi.spyOn(queryClient, 'invalidateQueries');
  const onProvisioned = vi.fn();

  const utils = render(
    <QueryClientProvider client={queryClient}>
      <ScopeProvider
        userId={opts?.userId ?? 'u-admin'}
        initialBindings={opts?.bindings ?? [adminBinding]}
        initialZones={opts?.zones ?? [zone1, zone2]}
        initialSubzones={opts?.subzones ?? [sub1, sub2]}
      >
        <WizardPage onProvisioned={onProvisioned} />
      </ScopeProvider>
    </QueryClientProvider>,
  );

  return { ...utils, queryClient, invalidateSpy, onProvisioned };
}

async function switchToFullWizard(user: ReturnType<typeof userEvent.setup>) {
  await user.click(screen.getByRole('tab', { name: /full 10-step wizard/i }));
}

async function advanceStep(user: ReturnType<typeof userEvent.setup>) {
  await user.click(screen.getByRole('button', { name: /next step/i }));
}

describe('WizardPage — Quick Create (1-Page Default) & Full 10-Step Guided Wizard', () => {
  beforeEach(() => {
    clearCsrfToken();
    setCsrfToken('wizard-csrf-token');
    MockEventSource.instances = [];
    vi.stubGlobal('EventSource', MockEventSource);
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('defaults to serene 1-page Quick Create with all 7 runtimes, smart defaults, collapsible customization, and single Create Site CTA', async () => {
    const fetchMock = createApiFetchMock();
    vi.stubGlobal('fetch', fetchMock);
    const user = userEvent.setup();
    const { invalidateSpy, onProvisioned } = renderWizard();

    // Quick Create is active by default
    expect(screen.getByTestId('quick-create-view')).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: /quick create/i })).toHaveAttribute(
      'aria-selected',
      'true',
    );
    expect(screen.getByRole('tab', { name: /full 10-step wizard/i })).toHaveAttribute(
      'aria-selected',
      'false',
    );

    // All 7 runtime cards render cleanly
    for (const id of ['php', 'nodejs', 'python', 'go', 'dotnet', 'static', 'proxy']) {
      expect(screen.getByTestId(`provider-card-${id}`)).toBeInTheDocument();
    }

    // Smart defaults strip shows pre-populated Zone, Server, Resources & Auto SSL
    const defaultsStrip = screen.getByTestId('quick-smart-defaults');
    await waitFor(() => {
      expect(defaultsStrip).toHaveTextContent('Acme Production');
      expect(defaultsStrip).toHaveTextContent('prod-runtime-01');
    });
    expect(defaultsStrip).toHaveTextContent(/1 vCPU/i);
    expect(defaultsStrip).toHaveTextContent(/512 MB/i);
    expect(defaultsStrip).toHaveTextContent(/Auto SSL/i);

    // Pick PHP, fill Site Name, Primary Domain, and Git URL
    await user.click(screen.getByTestId('provider-card-php'));
    await user.type(screen.getByLabelText(/site name/i), 'Marketing Site');
    await user.type(screen.getByLabelText(/primary domain/i), 'www.acme.example');
    await user.type(
      screen.getByLabelText(/git repository url/i),
      'https://git.acme.example/org/marketing.git',
    );

    // Expand collapsible disclosure panel and verify build/env/resources/database controls
    const customizeToggle = screen.getByTestId('quick-customize-toggle');
    expect(customizeToggle).toHaveAttribute('aria-expanded', 'false');
    await user.click(customizeToggle);
    expect(customizeToggle).toHaveAttribute('aria-expanded', 'true');
    const panel = screen.getByTestId('quick-customize-panel');
    expect(within(panel).getByRole('tab', { name: /build & start/i })).toBeInTheDocument();
    expect(within(panel).getByRole('tab', { name: /environment/i })).toBeInTheDocument();
    expect(within(panel).getByRole('tab', { name: /database/i })).toBeInTheDocument();

    // Add a secret via Environment tab inside Quick Create disclosure panel
    await user.click(within(panel).getByRole('tab', { name: /environment/i }));
    await user.type(within(panel).getByLabelText(/variable key/i), 'APP_KEY');
    await user.type(within(panel).getByLabelText(/variable value/i), 'base64:secret123');
    await user.click(within(panel).getByRole('button', { name: /^add$/i }));
    expect(within(panel).getByTestId('env-masked-APP_KEY')).toHaveTextContent('********');

    // Click single primary Create Site CTA -> runs preflight, creates app, sets secrets, deploys & opens SSE stream
    await user.click(screen.getByRole('button', { name: /create site/i }));

    await waitFor(() => {
      expect(screen.getByTestId('live-provisioning-panel')).toBeInTheDocument();
    });

    const preflightCall = fetchMock.mock.calls.find(
      ([u, o]) => u === '/api/v1/apps/preflight' && o?.method === 'POST',
    );
    expect(preflightCall).toBeDefined();
    expect(JSON.parse(String(preflightCall?.[1]?.body))).toMatchObject({
      provider_id: 'php',
      primary_domain: 'www.acme.example',
      zone_id: 'zone-1',
      target_node_id: 'node-runtime-1',
    });

    const createCall = fetchMock.mock.calls.find(
      ([u, o]) => u === '/api/v1/apps' && o?.method === 'POST',
    );
    expect(createCall).toBeDefined();
    expect(JSON.parse(String(createCall?.[1]?.body))).toMatchObject({
      name: 'Marketing Site',
      slug: 'marketing-site',
      provider_id: 'php',
    });

    const secretsCall = fetchMock.mock.calls.find(
      ([u, o]) => u === '/api/v1/apps/app-created-1/secrets' && o?.method === 'PUT',
    );
    expect(secretsCall).toBeDefined();
    expect(JSON.parse(String(secretsCall?.[1]?.body))).toEqual({
      APP_KEY: 'base64:secret123',
    });

    const deployCall = fetchMock.mock.calls.find(
      ([u, o]) => u === '/api/v1/apps/app-created-1/deploy' && o?.method === 'POST',
    );
    expect(deployCall).toBeDefined();

    expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: queryKeys.apps.all });
    expect(onProvisioned).toHaveBeenCalledTimes(1);
    expect(MockEventSource.instances).toHaveLength(1);
  });

  it('blocks Quick Create when preflight reports failures without creating the app, and preserves draft when switching modes', async () => {
    const failedPreflight: PreflightReport = {
      ready: false,
      checks: [
        { name: 'scope_auth', passed: true, message: 'authorized' },
        {
          name: 'domain_ownership',
          passed: false,
          code: 'DOMAIN_NOT_ALLOWED',
          message: 'domain is outside allowed zone patterns',
        },
      ],
    };
    const fetchMock = createApiFetchMock({ preflightReport: failedPreflight });
    vi.stubGlobal('fetch', fetchMock);
    const user = userEvent.setup();
    renderWizard();

    await waitFor(() => {
      expect(screen.getByTestId('quick-smart-defaults')).toHaveTextContent('prod-runtime-01');
    });

    await user.type(screen.getByLabelText(/site name/i), 'Blocked App');
    await user.type(screen.getByLabelText(/primary domain/i), 'bad.outside.example');
    await user.click(screen.getByRole('button', { name: /create site/i }));

    const issues = await screen.findByTestId('quick-preflight-issues');
    expect(issues).toHaveTextContent('DOMAIN_NOT_ALLOWED');
    expect(
      fetchMock.mock.calls.find(([u, o]) => u === '/api/v1/apps' && o?.method === 'POST'),
    ).toBeUndefined();

    // Switch to Full 10-Step Wizard and verify draft fields are preserved
    await switchToFullWizard(user);
    expect(screen.getByTestId('full-wizard-view')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /2\s*scope & node/i }));
    expect(screen.getByLabelText(/application name/i)).toHaveValue('Blocked App');
    expect(screen.getByLabelText(/primary domain/i)).toHaveValue('bad.outside.example');
  });

  it('walks through all 10 steps for Node.js in Full 10-Step Wizard mode (PM2 option, .env secret masking, WebSocket toggle, split build node, preflight, createApp+setSecrets+attachDB+deploy & SSE stream)', async () => {
    const fetchMock = createApiFetchMock();
    vi.stubGlobal('fetch', fetchMock);
    const user = userEvent.setup();
    const { invalidateSpy, onProvisioned } = renderWizard();

    await switchToFullWizard(user);

    // Step 1: Application Type -> Node.js / Bun
    expect(await screen.findByText(/live api schema/i)).toBeInTheDocument();
    await user.click(screen.getByTestId('provider-card-nodejs'));
    expect(screen.getByTestId('provider-card-nodejs')).toHaveAttribute(
      'aria-checked',
      'true',
    );
    await advanceStep(user);

    // Step 2: Scope, Domain & Target Server (with optional split build node)
    await user.type(screen.getByLabelText(/application name/i), 'Realtime Chat');
    expect(screen.getByLabelText(/application slug/i)).toHaveValue('realtime-chat');
    await user.type(screen.getByLabelText(/primary domain/i), 'chat.acme.example');
    await user.click(screen.getByLabelText(/use separate build node/i));
    expect(screen.getByLabelText(/build node \(stages/i)).toHaveValue('node-build-1');
    await advanceStep(user);

    // Step 3: Runtime Version (Global Admin one-click install visible)
    expect(
      await screen.findByRole('button', { name: /one-click install runtime/i }),
    ).toBeInTheDocument();
    expect(screen.getByLabelText(/enable bun runtime/i)).toBeInTheDocument();
    await advanceStep(user);

    // Step 4: Source (Git repo)
    await user.type(
      screen.getByLabelText(/git repository url/i),
      'https://git.acme.example/org/chat.git',
    );
    await advanceStep(user);

    // Step 5: Build & Startup Configuration
    await user.selectOptions(screen.getByLabelText(/framework preset/i), 'nestjs');
    expect(screen.getByLabelText(/start command/i)).toHaveValue('node dist/main.js');
    await user.type(screen.getByLabelText(/working directory/i), 'apps/chat');
    await advanceStep(user);

    // Step 6: Environment Variables (.env paste import masks secrets as ******** by default!)
    const dotEnvInput = screen.getByLabelText(/paste \.env content/i);
    await user.type(
      dotEnvInput,
      'JWT_SECRET=super_secret_jwt_999\nexport API_TOKEN="tok_live_secret_888"',
    );
    await user.click(screen.getByRole('button', { name: /import \.env/i }));

    expect(screen.getByTestId('env-masked-JWT_SECRET')).toHaveTextContent('********');
    expect(screen.getByTestId('env-masked-API_TOKEN')).toHaveTextContent('********');
    expect(screen.queryByText(/super_secret_jwt_999/)).not.toBeInTheDocument();
    expect(screen.queryByText(/tok_live_secret_888/)).not.toBeInTheDocument();

    // Per-row reveal toggle uncovers ONLY that row, and Mask re-hides plaintext from DOM
    await user.click(screen.getByRole('button', { name: /reveal jwt_secret/i }));
    expect(screen.getByLabelText(/value for jwt_secret/i)).toHaveValue(
      'super_secret_jwt_999',
    );
    expect(screen.getByTestId('env-masked-API_TOKEN')).toHaveTextContent('********');
    await user.click(screen.getByRole('button', { name: /mask jwt_secret/i }));
    expect(screen.getByTestId('env-masked-JWT_SECRET')).toHaveTextContent('********');
    expect(screen.queryByDisplayValue('super_secret_jwt_999')).not.toBeInTheDocument();
    await advanceStep(user);

    // Step 7: Port, Process & Resource Limits -> Isolated PM2 option MUST be visible for Node.js
    const pmSelect = screen.getByLabelText(/process manager/i);
    expect(pmSelect).toHaveValue('systemd');
    expect(
      within(pmSelect).getByRole('option', { name: /isolated pm2/i }),
    ).toBeInTheDocument();
    await user.selectOptions(pmSelect, 'pm2');
    expect(screen.getByText(/PM2_HOME=\/srv\/apps/i)).toBeInTheDocument();
    const portInput = screen.getByLabelText(/internal localhost port/i) as HTMLInputElement;
    expect(Number(portInput.value)).toBeGreaterThanOrEqual(10_000);
    expect(Number(portInput.value)).toBeLessThanOrEqual(60_000);
    await advanceStep(user);

    // Step 8: Database & Cache Association
    await waitFor(() => {
      expect(screen.getByLabelText(/registered engine/i)).toHaveValue('eng-pg-1');
    });
    await user.click(
      screen.getByRole('button', { name: /attach database \/ cache/i }),
    );
    expect(screen.getByText(/DATABASE_URL/)).toBeInTheDocument();
    await advanceStep(user);

    // Step 9: SSL & Nginx Configuration -> WebSocket toggle MUST be visible for Node.js
    const wsCheckbox = screen.getByLabelText(/websocket proxying/i);
    expect(wsCheckbox).toBeInTheDocument();
    expect(wsCheckbox).toBeChecked();
    expect(screen.queryByTestId('static-nginx-options')).not.toBeInTheDocument();
    expect(screen.queryByTestId('proxy-nginx-options')).not.toBeInTheDocument();
    await advanceStep(user);

    // Step 10: Review, Preflight Checklist, Provision & Live SSE stream
    await waitFor(() => {
      expect(screen.getByTestId('preflight-checklist')).toBeInTheDocument();
    });
    expect(screen.getByText(/all checks passed/i)).toBeInTheDocument();
    expect(screen.getByTestId('dry-run-preview')).toHaveTextContent(
      'Upgrade $http_upgrade',
    );

    await user.click(screen.getByRole('button', { name: /provision application/i }));

    await waitFor(() => {
      expect(screen.getByTestId('live-provisioning-panel')).toBeInTheDocument();
    });

    // Verify API call chain: preflight -> createApp -> setSecrets -> attachDB -> deploy
    const preflightCall = fetchMock.mock.calls.find(
      ([u, o]) => u === '/api/v1/apps/preflight' && o?.method === 'POST',
    );
    expect(preflightCall).toBeDefined();
    expect(JSON.parse(String(preflightCall?.[1]?.body))).toMatchObject({
      zone_id: 'zone-1',
      target_node_id: 'node-runtime-1',
      build_node_id: 'node-build-1',
      provider_id: 'nodejs',
      primary_domain: 'chat.acme.example',
    });

    const createCall = fetchMock.mock.calls.find(
      ([u, o]) => u === '/api/v1/apps' && o?.method === 'POST',
    );
    expect(createCall).toBeDefined();
    expect(JSON.parse(String(createCall?.[1]?.body))).toMatchObject({
      name: 'Realtime Chat',
      slug: 'realtime-chat',
      build_node_id: 'node-build-1',
      target_node_id: 'node-runtime-1',
      provider_id: 'nodejs',
    });

    const secretsCall = fetchMock.mock.calls.find(
      ([u, o]) => u === '/api/v1/apps/app-created-1/secrets' && o?.method === 'PUT',
    );
    expect(secretsCall).toBeDefined();
    expect(JSON.parse(String(secretsCall?.[1]?.body))).toEqual({
      JWT_SECRET: 'super_secret_jwt_999',
      API_TOKEN: 'tok_live_secret_888',
    });

    const attachDbCall = fetchMock.mock.calls.find(
      ([u, o]) =>
        u === '/api/v1/apps/app-created-1/db-attachments' && o?.method === 'POST',
    );
    expect(attachDbCall).toBeDefined();

    const deployCall = fetchMock.mock.calls.find(
      ([u, o]) => u === '/api/v1/apps/app-created-1/deploy' && o?.method === 'POST',
    );
    expect(deployCall).toBeDefined();
    expect(new Headers(deployCall?.[1]?.headers).get('X-CSRF-Token')).toBe(
      'wizard-csrf-token',
    );

    // Global Cache Policy §7: immediate TanStack Query invalidation
    expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: queryKeys.apps.all });
    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: queryKeys.apps.detail('app-created-1'),
    });
    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: queryKeys.apps.workflows('app-created-1'),
    });
    expect(onProvisioned).toHaveBeenCalledTimes(1);

    // Live SSE Deployment Stream handles named `progress` events and closes cleanly on terminal status
    expect(MockEventSource.instances).toHaveLength(1);
    const es = MockEventSource.instances[0];
    expect(es.url).toBe('/api/v1/deployments/wf-deploy-1/stream');

    act(() => {
      es.emitNamedEvent('progress', {
        workflow_id: 'wf-deploy-1',
        stage: '4_build',
        status: 'RUNNING',
        message: 'Running pnpm build in isolated cgroup',
      });
    });
    expect(await screen.findByText(/running pnpm build/i)).toBeInTheDocument();
    expect(es.closed).toBe(false);

    act(() => {
      es.emitMessage({
        workflow_id: 'wf-deploy-1',
        stage: '8_atomic_cutover',
        status: 'SUCCEEDED',
        message: 'Swapped current symlink and reloaded Nginx with 0 dropped requests',
        done: true,
      });
    });

    expect(
      await screen.findByText(/swapped current symlink/i),
    ).toBeInTheDocument();
    expect(es.closed).toBe(true);
  });

  it('walks through PHP / Laravel flow asserting MANUAL_ONLY default migration policy, PHP-FPM pool info, no PM2 option, and custom static paths', async () => {
    vi.stubGlobal('fetch', createApiFetchMock());
    const user = userEvent.setup();
    renderWizard();
    await switchToFullWizard(user);

    await user.click(screen.getByTestId('provider-card-php'));
    // Step 2..5
    await advanceStep(user);
    await user.type(screen.getByLabelText(/application name/i), 'Laravel Shop');
    await user.type(screen.getByLabelText(/primary domain/i), 'shop.acme.example');
    await advanceStep(user); // Step 3
    await advanceStep(user); // Step 4
    await advanceStep(user); // Step 5

    // Step 5: Laravel preset, MANUAL_ONLY migration safety default & PHP-FPM pool panel
    expect(screen.getByLabelText(/framework preset/i)).toHaveValue('laravel');
    expect(screen.getByLabelText(/migration policy/i)).toHaveValue('MANUAL_ONLY');
    expect(screen.getByTestId('php-fpm-info')).toHaveTextContent(
      /Dedicated Per-Application PHP-FPM Pool/i,
    );
    expect(screen.getByTestId('php-fpm-info')).toHaveTextContent(
      /pm\.max_children/i,
    );

    await advanceStep(user); // Step 6
    await advanceStep(user); // Step 7

    // Step 7: NO PM2 option for PHP; PHP-FPM Unix socket notice shown
    expect(screen.queryByLabelText(/process manager/i)).not.toBeInTheDocument();
    expect(screen.getByText(/0660/i)).toBeInTheDocument();

    await advanceStep(user); // Step 8
    await advanceStep(user); // Step 9

    // Step 9: Direct Nginx /static/ & /media/ paths visible
    expect(screen.getByTestId('static-media-paths')).toBeInTheDocument();

    await advanceStep(user); // Step 10
    await waitFor(() => {
      expect(screen.getByRole('tab', { name: /php-fpm pool/i })).toBeInTheDocument();
    });
    await user.click(screen.getByRole('tab', { name: /php-fpm pool/i }));
    expect(screen.getByTestId('dry-run-preview')).toHaveTextContent(
      'pm.max_children',
    );
  });

  it('walks through Go flow asserting precompiled zero-toolchain binary source option skips runtime check and hides build commands', async () => {
    const fetchMock = createApiFetchMock();
    vi.stubGlobal('fetch', fetchMock);
    const user = userEvent.setup();
    renderWizard();
    await switchToFullWizard(user);

    await user.click(screen.getByTestId('provider-card-go'));
    await advanceStep(user); // Step 2
    await user.type(screen.getByLabelText(/application name/i), 'Edge API');
    await user.type(screen.getByLabelText(/primary domain/i), 'edge.acme.example');
    await advanceStep(user); // Step 3
    expect(screen.getByLabelText(/zero-toolchain precompiled binary/i)).toBeInTheDocument();
    await advanceStep(user); // Step 4

    // Step 4: Precompiled Native Binary option visible for Go
    const binaryOption = screen.getByTestId('source-option-binary');
    expect(binaryOption).toHaveTextContent(/Precompiled Native Binary \(Zero-Toolchain\)/i);
    await user.click(binaryOption);
    await user.type(screen.getByLabelText(/uploaded binary artifact id/i), 'blob_edge_amd64');

    await advanceStep(user); // Step 5
    // Install & Build commands hidden for precompiled binary
    expect(screen.queryByLabelText(/install command/i)).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/build command/i)).not.toBeInTheDocument();

    // Jump to Step 10 via breathable stepper and confirm skip_runtime_check: true sent in preflight
    await user.click(screen.getByRole('button', { name: /10\s*review/i }));
    await waitFor(() => {
      const pf = fetchMock.mock.calls.find(
        ([u, o]) => u === '/api/v1/apps/preflight' && o?.method === 'POST',
      );
      expect(pf).toBeDefined();
      expect(JSON.parse(String(pf?.[1]?.body))).toMatchObject({
        provider_id: 'go',
        skip_runtime_check: true,
      });
    });
  });

  it('walks through Static Website flow asserting zero background process notice & SPA fallback', async () => {
    vi.stubGlobal('fetch', createApiFetchMock());
    const user = userEvent.setup();
    renderWizard();
    await switchToFullWizard(user);

    await user.click(screen.getByTestId('provider-card-static'));
    await advanceStep(user); // Step 2
    await user.type(screen.getByLabelText(/application name/i), 'Docs Portal');
    await user.type(screen.getByLabelText(/primary domain/i), 'docs.acme.example');

    // Step 3: Zero production runtime notice
    await advanceStep(user);
    expect(screen.getByText(/zero production runtime required/i)).toBeInTheDocument();

    // Step 7: Zero background process footprint notice, no port / PM2 / CPU controls
    await user.click(screen.getByRole('button', { name: /7\s*resources/i }));
    expect(screen.getByTestId('zero-footprint-notice')).toHaveTextContent(
      /Zero Background Process Footprint/i,
    );
    expect(screen.queryByLabelText(/internal localhost port/i)).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/process manager/i)).not.toBeInTheDocument();

    // Step 9: SPA fallback toggle visible, WebSocket toggle hidden
    await user.click(screen.getByRole('button', { name: /9\s*ssl & nginx/i }));
    expect(screen.getByTestId('static-nginx-options')).toBeInTheDocument();
    expect(screen.getByLabelText(/spa fallback/i)).toBeChecked();
    expect(screen.queryByLabelText(/websocket proxying/i)).not.toBeInTheDocument();

    // Step 10: Nginx preview includes SPA try_files and NO systemd unit tab
    await advanceStep(user);
    expect(screen.getByTestId('dry-run-preview')).toHaveTextContent(
      'try_files $uri $uri/ /index.html;',
    );
    expect(screen.queryByRole('tab', { name: /systemd unit/i })).not.toBeInTheDocument();
  });

  it('walks through Reverse Proxy flow asserting zero footprint, upstream pool editor, and rate limiting', async () => {
    vi.stubGlobal('fetch', createApiFetchMock());
    const user = userEvent.setup();
    renderWizard();
    await switchToFullWizard(user);

    await user.click(screen.getByTestId('provider-card-proxy'));
    await advanceStep(user); // Step 2
    await user.type(screen.getByLabelText(/application name/i), 'Gateway Proxy');
    await user.type(screen.getByLabelText(/primary domain/i), 'gw.acme.example');

    // Step 7: Zero background process footprint notice
    await user.click(screen.getByRole('button', { name: /7\s*resources/i }));
    expect(screen.getByTestId('zero-footprint-notice')).toBeInTheDocument();

    // Step 9: Upstream pool & rate limit controls
    await user.click(screen.getByRole('button', { name: /9\s*ssl & nginx/i }));
    expect(screen.getByTestId('proxy-nginx-options')).toBeInTheDocument();
    await user.type(screen.getByLabelText(/upstream server address/i), '10.0.1.12:8080');
    await user.click(screen.getByRole('button', { name: /add upstream/i }));
    expect(screen.getByText('10.0.1.12:8080')).toBeInTheDocument();

    const rpsInput = screen.getByLabelText(/rate limit \(requests \/ sec\)/i);
    await user.clear(rpsInput);
    await user.type(rpsInput, '50');

    // Step 10: Dry-run Nginx config reflects upstream pool & limit_req_zone
    await advanceStep(user);
    const preview = screen.getByTestId('dry-run-preview');
    expect(preview).toHaveTextContent('upstream gateway-proxy_pool');
    expect(preview).toHaveTextContent('server 10.0.1.12:8080');
    expect(preview).toHaveTextContent('rate=50r/s');
  });

  it('enforces strict 4-scope RBAC in Step 2 (subzone_only never sees parent Zone or siblings) and hides admin runtime install in Step 3', async () => {
    vi.stubGlobal('fetch', createApiFetchMock());
    const user = userEvent.setup();

    const subzoneOnlyBinding: RoleBinding = {
      id: 'rb-sub-only',
      user_id: 'u-sub-dev',
      scope_type: 'subzone_only',
      zone_id: 'zone-1',
      subzone_id: 'sub-1',
      role: 'operator',
      created_at: '2026-12-29T00:00:00Z',
    };

    renderWizard({
      userId: 'u-sub-dev',
      bindings: [subzoneOnlyBinding],
      zones: [zone1, zone2],
      subzones: [sub1, sub2],
    });
    await switchToFullWizard(user);

    await advanceStep(user); // Step 2
    const scopeSelect = screen.getByLabelText(/target scope/i);
    const optionTexts = within(scopeSelect)
      .getAllByRole('option')
      .map((opt) => opt.textContent ?? '');

    expect(optionTexts).toHaveLength(1);
    expect(optionTexts[0]).toContain('Checkout Team');
    expect(optionTexts.join(' ')).not.toContain('Acme Production');
    expect(optionTexts.join(' ')).not.toContain('Analytics Team');
    expect(optionTexts.join(' ')).not.toContain('Other Org Zone');

    // Step 3: global_admin one-click install button MUST be hidden for non-admins
    await advanceStep(user);
    expect(
      screen.queryByRole('button', { name: /one-click install runtime/i }),
    ).not.toBeInTheDocument();
  });

  it('enforces zone_only scope strictly excluding child Subzones in Step 2', async () => {
    vi.stubGlobal('fetch', createApiFetchMock());
    const user = userEvent.setup();

    const zoneOnlyBinding: RoleBinding = {
      id: 'rb-zone-only',
      user_id: 'u-zone-ops',
      scope_type: 'zone_only',
      zone_id: 'zone-1',
      role: 'operator',
      created_at: '2026-12-29T00:00:00Z',
    };

    renderWizard({
      userId: 'u-zone-ops',
      bindings: [zoneOnlyBinding],
      zones: [zone1, zone2],
      subzones: [sub1, sub2],
    });
    await switchToFullWizard(user);

    await advanceStep(user); // Step 2
    const scopeSelect = screen.getByLabelText(/target scope/i);
    const optionTexts = within(scopeSelect)
      .getAllByRole('option')
      .map((opt) => opt.textContent ?? '');

    expect(optionTexts).toHaveLength(1);
    expect(optionTexts[0]).toContain('Acme Production');
    expect(optionTexts[0]).toContain('Direct Only');
    expect(optionTexts.join(' ')).not.toContain('Checkout Team');
    expect(optionTexts.join(' ')).not.toContain('Analytics Team');
  });

  it('enforces composable zone_only + subzone_only exact union in Step 2 and runs global_admin one-click runtime install with cache invalidation', async () => {
    const fetchMock = createApiFetchMock();
    vi.stubGlobal('fetch', fetchMock);
    const user = userEvent.setup();

    const composableBindings: RoleBinding[] = [
      {
        id: 'rb-z-only',
        user_id: 'u-combo',
        scope_type: 'zone_only',
        zone_id: 'zone-1',
        role: 'operator',
        created_at: '2026-12-29T00:00:00Z',
      },
      {
        id: 'rb-s-only',
        user_id: 'u-combo',
        scope_type: 'subzone_only',
        zone_id: 'zone-1',
        subzone_id: 'sub-1',
        role: 'operator',
        created_at: '2026-12-29T00:00:00Z',
      },
    ];

    const { unmount } = renderWizard({
      userId: 'u-combo',
      bindings: composableBindings,
      zones: [zone1, zone2],
      subzones: [sub1, sub2],
    });
    await switchToFullWizard(user);

    await advanceStep(user); // Step 2
    const scopeSelect = screen.getByLabelText(/target scope/i);
    const optionTexts = within(scopeSelect)
      .getAllByRole('option')
      .map((opt) => opt.textContent ?? '');

    expect(optionTexts).toHaveLength(2);
    expect(optionTexts[0]).toContain('Acme Production');
    expect(optionTexts[1]).toContain('Checkout Team');
    expect(optionTexts.join(' ')).not.toContain('Analytics Team');
    expect(optionTexts.join(' ')).not.toContain('Other Org Zone');
    unmount();

    // Global admin one-click runtime install in Step 3
    const { invalidateSpy } = renderWizard();
    await switchToFullWizard(user);
    await user.click(screen.getByTestId('provider-card-python'));
    await user.click(screen.getByRole('button', { name: /3\s*runtime/i }));
    const installBtn = await screen.findByRole('button', {
      name: /one-click install runtime/i,
    });
    await user.click(installBtn);

    await waitFor(() => {
      const installCall = fetchMock.mock.calls.find(
        ([u, o]) =>
          u === '/api/v1/nodes/node-runtime-1/runtimes' && o?.method === 'POST',
      );
      expect(installCall).toBeDefined();
      expect(JSON.parse(String(installCall?.[1]?.body))).toMatchObject({
        provider_id: 'python',
        action: 'install',
      });
    });

    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: queryKeys.runtimes.installed('node-runtime-1'),
    });

    // Verify Python/Django Step 5 MANUAL_ONLY migration safety & isolated venv invariant
    await user.click(screen.getByRole('button', { name: /5\s*build & start/i }));
    expect(screen.getByLabelText(/framework preset/i)).toHaveValue('django');
    expect(screen.getByLabelText(/migration policy/i)).toHaveValue('MANUAL_ONLY');
    expect(screen.getByText(/isolated virtualenv invariant/i)).toBeInTheDocument();
  });

  it('blocks provisioning on Step 10 when live preflight reports failing checks', async () => {
    const failedPreflight: PreflightReport = {
      ready: false,
      checks: [
        { name: 'scope_auth', passed: true, message: 'authorized' },
        {
          name: 'quota_headroom',
          passed: false,
          code: 'QUOTA_EXCEEDED',
          message: 'requested memory exceeds subzone quota headroom',
        },
      ],
    };
    vi.stubGlobal('fetch', createApiFetchMock({ preflightReport: failedPreflight }));
    const user = userEvent.setup();
    renderWizard();
    await switchToFullWizard(user);

    await user.click(screen.getByRole('button', { name: /10\s*review/i }));

    await waitFor(() => {
      expect(screen.getByText(/preflight issues found/i)).toBeInTheDocument();
    });
    expect(screen.getByText('QUOTA_EXCEEDED')).toBeInTheDocument();
    expect(
      screen.getByRole('button', { name: /provision application/i }),
    ).toBeDisabled();
  });
});
