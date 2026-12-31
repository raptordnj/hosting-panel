import fs from 'node:fs';
import path from 'node:path';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { clearCsrfToken, setCsrfToken } from '../../lib/api';
import {
  AddonModuleLoader,
  type AddonModuleExports,
  type AddonModuleImporter,
  type UISlotContribution,
} from './index';

const REAL_DOCKER_ENTRY_ABS_PATH = path.resolve(
  __dirname,
  '../../../../addons/docker-apps/ui/entry.js',
);
const REAL_DOCKER_ENTRY_REL_PATH = '../../../../addons/docker-apps/ui/entry.js';

const loadRealDockerAppsEntry: AddonModuleImporter = async () =>
  (await import(/* @vite-ignore */ REAL_DOCKER_ENTRY_REL_PATH)) as AddonModuleExports;

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const SAMPLE_TEMPLATES = [
  {
    id: 'nginx-demo',
    name: 'Nginx Web Server',
    category: 'web',
    description: 'Lightweight hardened Nginx 1.27 Alpine HTTP server.',
    deploy_mode: 'image',
    image: 'nginx:1.27-alpine',
    container_port: 80,
    health_path: '/',
    limits: { cpus: 0.5, memory_mb: 128, pids_limit: 128 },
    rootless_compliant: true,
    tags: ['web', 'alpine'],
  },
  {
    id: 'postgres-17',
    name: 'PostgreSQL 17',
    category: 'database',
    description: 'PostgreSQL 17 Alpine relational database with persistent volume.',
    deploy_mode: 'image',
    image: 'postgres:17-alpine',
    container_port: 5432,
    volumes: [{ name: 'data', target: '/var/lib/postgresql/data' }],
    env_defaults: [
      { key: 'POSTGRES_DB', value: 'app', is_secret: false },
      { key: 'POSTGRES_PASSWORD', value: '', is_secret: true },
    ],
    limits: { cpus: 1.0, memory_mb: 512, pids_limit: 256 },
    rootless_compliant: true,
    tags: ['database', 'postgres'],
  },
];

const SAMPLE_NODES = [
  {
    id: 'local',
    hostname: 'panel-node-1',
    address: '127.0.0.1',
    status: 'online',
    os_info: 'Ubuntu 24.04',
    is_local: true,
  },
];

const SAMPLE_APP_RUNNING = {
  id: 'billing-api',
  name: 'Billing API',
  node_id: 'local',
  deploy_mode: 'image',
  status: 'running',
  image: 'ghcr.io/acme/billing:1.4.2',
  container_port: 8080,
  host_port: 18081,
  domain: 'billing.acme.example',
  tls_enabled: true,
  force_https: true,
  health_path: '/healthz',
  limits: { cpus: 1.5, memory_mb: 512, pids_limit: 256 },
  client_max_body_mb: 64,
  active_release_id: 'r2bbb',
  container_name: 'hp_billing-api_r2bbb',
  nginx_config_path: '/etc/nginx/sites-enabled/docker_billing-api.conf',
  engine: 'docker',
  created_at: '2026-12-30T10:00:00Z',
  updated_at: '2026-12-31T10:00:00Z',
};

const SAMPLE_APP_COMPOSE = {
  id: 'analytics-stack',
  name: 'Analytics Stack',
  node_id: 'local',
  deploy_mode: 'compose',
  status: 'stopped',
  compose_project: 'hp_analytics-stack',
  container_port: 3000,
  host_port: 18082,
  domain: 'analytics.acme.example',
  tls_enabled: false,
  limits: { cpus: 2.0, memory_mb: 1024, pids_limit: 512 },
  created_at: '2026-12-29T10:00:00Z',
  updated_at: '2026-12-30T10:00:00Z',
};

function makeContrib(slot: UISlotContribution['slot']): UISlotContribution {
  return {
    id: `docker-apps-${slot}`,
    slot,
    title: 'Docker Apps',
    icon: 'box',
    order: 20,
    addon_id: 'docker-apps',
    entry_url: '/api/v1/addons/docker-apps/ui/entry.js',
  };
}

describe('Real addons/docker-apps/ui/entry.js via AddonModuleLoader', () => {
  beforeEach(() => {
    clearCsrfToken();
    setCsrfToken('docker-ui-csrf-token');
    vi.restoreAllMocks();
    window.history.replaceState(null, '', '/addons/docker-apps/apps');
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('ships self-contained ESM with zero external imports and zero dangerouslySetInnerHTML', () => {
    const src = fs.readFileSync(REAL_DOCKER_ENTRY_ABS_PATH, 'utf8');
    expect(src).toContain('export default function DockerAppsAddonView');
    expect(src).not.toMatch(/^\s*import\s+/m);
    expect(src).not.toContain('dangerouslySetInnerHTML');
  });

  it('renders sidebar.primary workspace: Engine install banner, summary strip, filters, lifecycle controls, and Registries drawer', async () => {
    let engineInstalled = false;
    let apps = [SAMPLE_APP_RUNNING, SAMPLE_APP_COMPOSE];
    let registries = [
      {
        id: 'reg-1',
        name: 'GHCR',
        server: 'ghcr.io',
        username: 'acme-bot',
        password: '********',
        has_secret: true,
        created_at: '2026-12-30T00:00:00Z',
        updated_at: '2026-12-30T00:00:00Z',
      },
    ];

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();

      if (method !== 'GET') {
        expect(new Headers(init?.headers).get('X-CSRF-Token')).toBe('docker-ui-csrf-token');
      }
      expect(init?.cache).toBe('no-store');

      if (url === '/api/v1/addons/docker-apps/apps' && method === 'GET') {
        return jsonResponse({ apps, count: apps.length });
      }
      if (url === '/api/v1/addons/docker-apps/engine/status' && method === 'GET') {
        return jsonResponse({
          node_id: 'local',
          broker_connected: true,
          engine: engineInstalled
            ? {
                installed: true,
                daemon_running: true,
                engine: 'docker',
                server_version: '27.3.1',
                compose_available: true,
                compose_version: '2.29.7',
                cgroup_version: '2',
                containers_running: 1,
                containers_total: 2,
              }
            : {
                installed: false,
                daemon_running: false,
                engine: '',
                message: 'Docker Engine is not installed on node local.',
              },
        });
      }
      if (url === '/api/v1/addons/docker-apps/engine/install' && method === 'POST') {
        engineInstalled = true;
        return jsonResponse({
          installed: true,
          engine: 'docker',
          server_version: '27.3.1',
          compose_version: '2.29.7',
          daemon_running: true,
          message: 'Docker Engine v27.3.1 installed cleanly.',
        });
      }
      if (url === '/api/v1/addons/docker-apps/templates' && method === 'GET') {
        return jsonResponse({ templates: SAMPLE_TEMPLATES, count: SAMPLE_TEMPLATES.length });
      }
      if (url === '/api/v1/addons/docker-apps/nodes' && method === 'GET') {
        return jsonResponse({ broker_connected: true, nodes: SAMPLE_NODES, count: 1 });
      }
      if (url === '/api/v1/addons/docker-apps/registries' && method === 'GET') {
        return jsonResponse({ registries, count: registries.length });
      }
      if (url === '/api/v1/addons/docker-apps/registries' && method === 'POST') {
        const body = JSON.parse(String(init?.body));
        const created = {
          id: 'reg-2',
          name: body.name,
          server: body.server,
          username: body.username,
          password: '********',
          has_secret: true,
          created_at: '2026-12-31T00:00:00Z',
          updated_at: '2026-12-31T00:00:00Z',
        };
        registries = [...registries, created];
        return jsonResponse({ registry: created }, 201);
      }
      if (url === '/api/v1/addons/docker-apps/registries/reg-1' && method === 'DELETE') {
        registries = registries.filter((r) => r.id !== 'reg-1');
        return jsonResponse({ deleted: true, registry_id: 'reg-1' });
      }
      if (url === '/api/v1/addons/docker-apps/apps/billing-api/stop' && method === 'POST') {
        const updated = { ...SAMPLE_APP_RUNNING, status: 'stopped' };
        apps = apps.map((a) => (a.id === 'billing-api' ? updated : a));
        return jsonResponse({ ok: true, app: updated });
      }
      return jsonResponse({ error: `Unhandled ${method} ${url}` }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    const user = userEvent.setup();
    render(
      <AddonModuleLoader
        addonId="docker-apps"
        entryUrl="/api/v1/addons/docker-apps/ui/entry.js"
        contribution={makeContrib('sidebar.primary')}
        importer={loadRealDockerAppsEntry}
      />,
    );

    // Wait for workspace & engine not-detected banner
    expect(await screen.findByTestId('docker-apps-workspace')).toBeInTheDocument();
    expect(await screen.findByTestId('docker-install-engine-banner')).toBeInTheDocument();
    expect(screen.getByTestId('docker-engine-badge')).toHaveTextContent('Not Detected');

    // 1-Click Install Docker Engine updates badge to Docker Engine v27.3.1
    await user.click(screen.getByRole('button', { name: /install docker engine/i }));
    await waitFor(() => {
      expect(screen.getByTestId('docker-engine-badge')).toHaveTextContent('Docker Engine v27.3.1');
    });

    // App list & filter chips work cleanly
    expect(screen.getByTestId('docker-app-card-billing-api')).toBeInTheDocument();
    expect(screen.getByTestId('docker-app-card-analytics-stack')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Compose' }));
    expect(screen.queryByTestId('docker-app-card-billing-api')).not.toBeInTheDocument();
    expect(screen.getByTestId('docker-app-card-analytics-stack')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'All' }));
    const billingCard = screen.getByTestId('docker-app-card-billing-api');
    await user.click(within(billingCard).getByRole('button', { name: /stop/i }));
    await waitFor(() => {
      expect(within(screen.getByTestId('docker-app-card-billing-api'))).toBeTruthy();
      expect(screen.getByTestId('docker-app-card-billing-api')).toHaveTextContent('Stopped');
    });

    // Registries drawer: view masked secret, add registry, delete registry
    await user.click(screen.getByRole('button', { name: /registries/i }));
    const drawer = await screen.findByTestId('docker-registries-drawer');
    expect(drawer).toHaveTextContent('ghcr.io · acme-bot · ********');

    await user.type(within(drawer).getByLabelText('Label'), 'Docker Hub');
    await user.type(within(drawer).getByLabelText('Registry Server'), 'registry-1.docker.io');
    await user.type(within(drawer).getByLabelText('Username'), 'devops');
    await user.type(within(drawer).getByLabelText('Password / Token'), 'super-secret-pat');
    await user.click(within(drawer).getByRole('button', { name: /add registry/i }));

    expect(await within(drawer).findByText('Docker Hub')).toBeInTheDocument();
    const deleteButtons = within(drawer).getAllByRole('button', { name: /delete/i });
    await user.click(deleteButtons[0]);
    await waitFor(() => {
      expect(within(drawer).queryByText('GHCR')).not.toBeInTheDocument();
    });
  });

  it('auto-opens 3-step Deploy Wizard on ?create=1, displays Compose YAML linter violations, supports 1-Click Template selection, and executes Create & Deploy', async () => {
    const createdApps: Array<Record<string, unknown>> = [];
    let capturedCreateBody: Record<string, unknown> | null = null;
    let deployCalledForId = '';

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();

      if (url === '/api/v1/addons/docker-apps/apps' && method === 'GET') {
        return jsonResponse({ apps: createdApps, count: createdApps.length });
      }
      if (url === '/api/v1/addons/docker-apps/engine/status' && method === 'GET') {
        return jsonResponse({
          node_id: 'local',
          broker_connected: true,
          engine: { installed: true, daemon_running: true, engine: 'docker', server_version: '27.3.1' },
        });
      }
      if (url === '/api/v1/addons/docker-apps/templates' && method === 'GET') {
        return jsonResponse({ templates: SAMPLE_TEMPLATES, count: SAMPLE_TEMPLATES.length });
      }
      if (url === '/api/v1/addons/docker-apps/nodes' && method === 'GET') {
        return jsonResponse({ broker_connected: true, nodes: SAMPLE_NODES, count: 1 });
      }
      if (url === '/api/v1/addons/docker-apps/registries' && method === 'GET') {
        return jsonResponse({ registries: [], count: 0 });
      }
      if (url === '/api/v1/addons/docker-apps/validate/compose' && method === 'POST') {
        const body = JSON.parse(String(init?.body)) as { compose_yaml: string };
        if (body.compose_yaml.includes('privileged: true')) {
          return jsonResponse(
            {
              valid: false,
              violations: [
                'service "web": privileged: true is forbidden',
                'service "web": host mount /var/run/docker.sock is forbidden',
              ],
              message: 'Compose YAML violated security policy.',
            },
            400,
          );
        }
        return jsonResponse({
          valid: true,
          services: ['web'],
          violations: [],
          message: 'Compose YAML passed security validation.',
        });
      }
      if (url === '/api/v1/addons/docker-apps/apps' && method === 'POST') {
        capturedCreateBody = JSON.parse(String(init?.body));
        const app = {
          id: 'main-postgres',
          name: capturedCreateBody?.name,
          node_id: capturedCreateBody?.node_id ?? 'local',
          deploy_mode: capturedCreateBody?.deploy_mode ?? 'image',
          status: 'created',
          image: capturedCreateBody?.image ?? 'postgres:17-alpine',
          container_port: capturedCreateBody?.container_port ?? 5432,
          domain: capturedCreateBody?.domain ?? '',
          tls_enabled: Boolean(capturedCreateBody?.tls_enabled),
          limits: capturedCreateBody?.limits ?? { cpus: 1, memory_mb: 512, pids_limit: 256 },
        };
        createdApps.push(app);
        return jsonResponse({ app }, 201);
      }
      if (url === '/api/v1/addons/docker-apps/apps/main-postgres/deploy' && method === 'POST') {
        deployCalledForId = 'main-postgres';
        const deployed = {
          ...createdApps[0],
          status: 'running',
          host_port: 18432,
          active_release_id: 'r1abc',
          container_name: 'hp_main-postgres_r1abc',
        };
        createdApps[0] = deployed;
        return jsonResponse({
          ok: true,
          app: deployed,
          deployment: { id: 'r1abc', release_number: 1, status: 'succeeded' },
        });
      }
      if (url === '/api/v1/addons/docker-apps/apps/main-postgres/status') {
        return jsonResponse({ app_id: 'main-postgres', engine: 'docker', containers: [] });
      }
      if (url === '/api/v1/addons/docker-apps/apps/main-postgres/stats') {
        return jsonResponse({ app_id: 'main-postgres', engine: 'docker', stats: [] });
      }
      if (url === '/api/v1/addons/docker-apps/apps/main-postgres/volumes') {
        return jsonResponse({ app_id: 'main-postgres', configured: [], live: [] });
      }
      return jsonResponse({ error: `Unhandled ${method} ${url}` }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    const user = userEvent.setup();
    render(
      <AddonModuleLoader
        addonId="docker-apps"
        entryUrl="/api/v1/addons/docker-apps/ui/entry.js"
        contribution={makeContrib('sidebar.primary')}
        context={{ search: '?create=1' }}
        importer={loadRealDockerAppsEntry}
      />,
    );

    // Auto-opened Deploy Wizard because ?create=1 was supplied
    const wizard = await screen.findByTestId('docker-deploy-wizard');

    // 1. Live Compose YAML Linter violation display
    await user.click(within(wizard).getByRole('button', { name: /compose/i }));
    const yamlBox = within(wizard).getByLabelText('Compose YAML');
    fireEvent.change(yamlBox, {
      target: { value: 'services:\n  web:\n    image: nginx:alpine\n    privileged: true' },
    });
    await user.click(within(wizard).getByRole('button', { name: /validate yaml/i }));

    const linterResult = await within(wizard).findByTestId('compose-validation-result');
    expect(linterResult).toHaveTextContent('service "web": privileged: true is forbidden');
    expect(linterResult).toHaveTextContent('service "web": host mount /var/run/docker.sock is forbidden');

    // 2. Switch to 1-Click Template and pick PostgreSQL 17
    await user.click(within(wizard).getByRole('button', { name: /1-click template/i }));
    const pgCard = await within(wizard).findByTestId('template-card-postgres-17');
    await user.click(pgCard);

    // Advance to Step 2 — Networking & Env (also exercise underscore app_id volume prefix rewrite)
    await user.click(within(wizard).getByRole('button', { name: /continue/i }));
    const nameInput = within(wizard).getByLabelText('App Name');
    await user.clear(nameInput);
    await user.type(nameInput, 'Main Postgres');
    const idInput = within(wizard).getByLabelText('App ID (optional slug)');
    await user.type(idInput, 'main_pg_db');
    await user.type(within(wizard).getByLabelText('Primary Domain'), 'db.acme.example');
    await user.click(within(wizard).getByLabelText('Enable TLS / HTTPS'));
    expect(within(wizard).getByLabelText('TLS Cert Path (optional)')).toBeInTheDocument();

    // Advance to Step 3 — Resources & Deploy
    await user.click(within(wizard).getByRole('button', { name: /continue/i }));
    expect(within(wizard).getByTestId('wizard-deploy-summary')).toHaveTextContent('Main Postgres');

    // Click Create & Deploy -> POST /apps then POST /apps/{id}/deploy -> opens App Detail View
    await user.click(within(wizard).getByRole('button', { name: /create & deploy/i }));

    const detail = await screen.findByTestId('docker-app-detail');
    expect(detail).toHaveTextContent('Main Postgres');
    expect(capturedCreateBody).toMatchObject({
      id: 'main_pg_db',
      name: 'Main Postgres',
      template_id: 'postgres-17',
      deploy_mode: 'image',
      image: 'postgres:17-alpine',
      container_port: 5432,
      domain: 'db.acme.example',
      tls_enabled: true,
      volumes: [
        {
          source: 'hp_main_pg_db_data',
          target: '/var/lib/postgresql/data',
          read_only: false,
        },
      ],
    });
    expect(deployCalledForId).toBe('main-postgres');
  });

  it('renders all 5 App Detail tabs: Overview, Logs, Environment & Secrets (masked ********), Deployments + Rollback, and Exec Console', async () => {
    let savedEnvPayload: unknown = null;
    let rollbackPayload: unknown = null;
    let execPayload: unknown = null;

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();

      if (url === '/api/v1/addons/docker-apps/apps') {
        return jsonResponse({ apps: [SAMPLE_APP_RUNNING], count: 1 });
      }
      if (url === '/api/v1/addons/docker-apps/engine/status') {
        return jsonResponse({
          node_id: 'local',
          broker_connected: true,
          engine: { installed: true, daemon_running: true, engine: 'docker', server_version: '27.3.1' },
        });
      }
      if (url === '/api/v1/addons/docker-apps/templates') {
        return jsonResponse({ templates: SAMPLE_TEMPLATES, count: SAMPLE_TEMPLATES.length });
      }
      if (url === '/api/v1/addons/docker-apps/nodes') {
        return jsonResponse({ broker_connected: true, nodes: SAMPLE_NODES, count: 1 });
      }
      if (url === '/api/v1/addons/docker-apps/registries') {
        return jsonResponse({ registries: [], count: 0 });
      }
      if (url === '/api/v1/addons/docker-apps/apps/billing-api/status') {
        return jsonResponse({
          app_id: 'billing-api',
          engine: 'docker',
          containers: [
            {
              id: 'cnt-1',
              name: 'hp_billing-api_r2bbb',
              image: 'ghcr.io/acme/billing:1.4.2',
              state: 'running',
              status: 'Up 3 hours',
              health: 'healthy',
              running: true,
              restart_count: 0,
              ports: ['127.0.0.1:18081->8080/tcp'],
            },
          ],
        });
      }
      if (url === '/api/v1/addons/docker-apps/apps/billing-api/stats') {
        return jsonResponse({
          app_id: 'billing-api',
          engine: 'docker',
          stats: [
            {
              container_id: 'cnt-1',
              name: 'hp_billing-api_r2bbb',
              cpu_percent: 12.4,
              memory_usage_bytes: 134217728,
              memory_limit_bytes: 536870912,
              memory_percent: 25.0,
              net_rx_bytes: 1048576,
              net_tx_bytes: 2097152,
              pids: 19,
            },
          ],
        });
      }
      if (url === '/api/v1/addons/docker-apps/apps/billing-api/volumes') {
        return jsonResponse({
          app_id: 'billing-api',
          configured: [{ id: 'v1', source: 'hp_billing-api_data', target: '/data', read_only: false }],
          live: [],
        });
      }
      if (url.startsWith('/api/v1/addons/docker-apps/apps/billing-api/logs')) {
        return jsonResponse({
          app_id: 'billing-api',
          target: 'hp_billing-api_r2bbb',
          engine: 'docker',
          lines: ['INFO server listening on :8080', 'WARN slow query 412ms'],
        });
      }
      if (url === '/api/v1/addons/docker-apps/apps/billing-api/env' && method === 'GET') {
        return jsonResponse({
          app_id: 'billing-api',
          env: [
            { id: 'e1', key: 'NODE_ENV', value: 'production', is_secret: false, has_value: true },
            { id: 'e2', key: 'STRIPE_SECRET', value: '********', is_secret: true, has_value: true },
          ],
          count: 2,
        });
      }
      if (url === '/api/v1/addons/docker-apps/apps/billing-api/env' && method === 'PUT') {
        savedEnvPayload = JSON.parse(String(init?.body));
        return jsonResponse({
          app_id: 'billing-api',
          env: [
            { id: 'e1', key: 'NODE_ENV', value: 'production', is_secret: false, has_value: true },
            { id: 'e2', key: 'STRIPE_SECRET', value: '********', is_secret: true, has_value: true },
            { id: 'e3', key: 'LOG_LEVEL', value: 'info', is_secret: false, has_value: true },
          ],
          count: 3,
        });
      }
      if (url === '/api/v1/addons/docker-apps/apps/billing-api/deployments') {
        return jsonResponse({
          app_id: 'billing-api',
          deployments: [
            {
              id: 'r2bbb',
              app_id: 'billing-api',
              release_number: 2,
              deploy_mode: 'image',
              action: 'deploy',
              status: 'succeeded',
              image: 'ghcr.io/acme/billing:1.4.2',
              started_at: '2026-12-31T10:00:00Z',
            },
            {
              id: 'r1aaa',
              app_id: 'billing-api',
              release_number: 1,
              deploy_mode: 'image',
              action: 'deploy',
              status: 'succeeded',
              image: 'ghcr.io/acme/billing:1.4.1',
              started_at: '2026-12-30T10:00:00Z',
            },
          ],
          count: 2,
        });
      }
      if (url === '/api/v1/addons/docker-apps/apps/billing-api/rollback' && method === 'POST') {
        rollbackPayload = JSON.parse(String(init?.body));
        return jsonResponse({
          ok: true,
          app: { ...SAMPLE_APP_RUNNING, active_release_id: 'r3ccc', image: 'ghcr.io/acme/billing:1.4.1' },
          message: 'Rolled back to release r1aaa.',
        });
      }
      if (url === '/api/v1/addons/docker-apps/apps/billing-api/exec' && method === 'POST') {
        execPayload = JSON.parse(String(init?.body));
        return jsonResponse({
          app_id: 'billing-api',
          container_name: 'hp_billing-api_r2bbb',
          engine: 'docker',
          exit_code: 0,
          stdout: 'total 12\n-rw-r--r-- 1 app app 420 server.js\n',
          stderr: '',
          duration_ms: 28,
        });
      }
      return jsonResponse({ error: `Unhandled ${method} ${url}` }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    const user = userEvent.setup();
    render(
      <AddonModuleLoader
        addonId="docker-apps"
        entryUrl="/api/v1/addons/docker-apps/ui/entry.js"
        contribution={makeContrib('sidebar.primary')}
        importer={loadRealDockerAppsEntry}
      />,
    );

    const card = await screen.findByTestId('docker-app-card-billing-api');
    await user.click(within(card).getByRole('button', { name: /manage/i }));

    // Tab 1: Overview (live stats + container status + volumes)
    const overview = await screen.findByTestId('docker-tab-overview');
    expect(await within(overview).findByText('12.4%')).toBeInTheDocument();
    expect(within(overview).getByText('128 MB')).toBeInTheDocument();
    expect(within(overview).getByText('19')).toBeInTheDocument();
    expect(within(overview).getByText('Up 3 hours')).toBeInTheDocument();
    expect(within(overview).getByText('hp_billing-api_data → /data')).toBeInTheDocument();

    // Tab 2: Logs (tail + search filter)
    await user.click(screen.getByRole('tab', { name: 'Logs' }));
    const logsPre = await screen.findByTestId('docker-logs-output');
    await waitFor(() => {
      expect(logsPre).toHaveTextContent('INFO server listening on :8080');
    });
    await user.type(screen.getByLabelText('Filter logs'), 'WARN');
    expect(logsPre).not.toHaveTextContent('INFO server listening');
    expect(logsPre).toHaveTextContent('WARN slow query 412ms');

    // Tab 3: Environment & Secrets (masked ******** + save)
    await user.click(screen.getByRole('tab', { name: 'Environment & Secrets' }));
    const envTab = await screen.findByTestId('docker-tab-env');
    await waitFor(() => {
      expect(within(envTab).getByDisplayValue('STRIPE_SECRET')).toBeInTheDocument();
    });
    expect(within(envTab).getByDisplayValue('********')).toBeInTheDocument();
    await user.click(within(envTab).getByRole('button', { name: /add variable/i }));
    await user.type(within(envTab).getByLabelText('Variable key 3'), 'LOG_LEVEL');
    await user.type(within(envTab).getByLabelText('Variable value 3'), 'info');
    await user.click(within(envTab).getByRole('button', { name: /save environment/i }));
    await waitFor(() => {
      expect(savedEnvPayload).toEqual({
        env: [
          { key: 'NODE_ENV', value: 'production', is_secret: false },
          { key: 'STRIPE_SECRET', value: '********', is_secret: true },
          { key: 'LOG_LEVEL', value: 'info', is_secret: false },
        ],
      });
    });

    // Tab 4: Deployments + 1-click Rollback
    await user.click(screen.getByRole('tab', { name: 'Deployments' }));
    const depsTab = await screen.findByTestId('docker-tab-deployments');
    expect(await within(depsTab).findByText('r1aaa')).toBeInTheDocument();
    await user.click(within(depsTab).getByRole('button', { name: 'Rollback' }));
    await waitFor(() => {
      expect(rollbackPayload).toEqual({ deployment_id: 'r1aaa' });
    });

    // Tab 5: Exec Console
    await user.click(screen.getByRole('tab', { name: 'Exec Console' }));
    const execTab = await screen.findByTestId('docker-tab-exec');
    await user.type(within(execTab).getByLabelText('Command (argv)'), 'ls -la "/app data"');
    await user.click(within(execTab).getByRole('button', { name: /run command/i }));

    const execOut = await within(execTab).findByTestId('docker-exec-output');
    expect(execOut).toHaveTextContent('Exit Code: 0');
    expect(execOut).toHaveTextContent('server.js');
    expect(execPayload).toEqual({
      command: ['ls', '-la', '/app data'],
      timeout_seconds: 30,
    });
  });

  it('renders wizard.app_types card and navigates to /addons/docker-apps/apps?create=1 on click', async () => {
    const onNavigatePath = vi.fn();
    const user = userEvent.setup();

    render(
      <AddonModuleLoader
        addonId="docker-apps"
        entryUrl="/api/v1/addons/docker-apps/ui/entry.js"
        contribution={makeContrib('wizard.app_types')}
        onNavigatePath={onNavigatePath}
        importer={loadRealDockerAppsEntry}
      />,
    );

    const card = await screen.findByTestId('docker-apps-wizard-card');
    expect(card).toHaveTextContent('Docker Container / Compose');
    expect(card).toHaveTextContent('OCI Image');
    expect(card).toHaveTextContent('Dockerfile');
    expect(card).toHaveTextContent('Compose');

    await user.click(card);
    expect(onNavigatePath).toHaveBeenCalledWith('/addons/docker-apps/apps?create=1');
  });

  it('renders dashboard.widgets compact summary and navigates to Docker Apps workspace', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn<typeof fetch>(async (input) => {
        const url = typeof input === 'string' ? input : input.toString();
        if (url === '/api/v1/addons/docker-apps/apps') {
          return jsonResponse({ apps: [SAMPLE_APP_RUNNING, SAMPLE_APP_COMPOSE], count: 2 });
        }
        if (url === '/api/v1/addons/docker-apps/engine/status') {
          return jsonResponse({
            node_id: 'local',
            broker_connected: true,
            engine: {
              installed: true,
              daemon_running: true,
              engine: 'docker',
              server_version: '27.3.1',
              compose_available: true,
              compose_version: '2.29.7',
            },
          });
        }
        return jsonResponse({ error: 'Not Found' }, 404);
      }),
    );

    const onNavigatePath = vi.fn();
    const user = userEvent.setup();

    render(
      <AddonModuleLoader
        addonId="docker-apps"
        entryUrl="/api/v1/addons/docker-apps/ui/entry.js"
        contribution={makeContrib('dashboard.widgets')}
        onNavigatePath={onNavigatePath}
        importer={loadRealDockerAppsEntry}
      />,
    );

    const widget = await screen.findByTestId('docker-apps-dashboard-widget');
    await waitFor(() => {
      expect(widget).toHaveTextContent('Docker Engine v27.3.1');
    });
    expect(widget).toHaveTextContent('Total Apps');
    expect(widget).toHaveTextContent('2');
    expect(widget).toHaveTextContent('Running');
    expect(widget).toHaveTextContent('1');

    await user.click(within(widget).getByRole('button', { name: /open docker apps/i }));
    expect(onNavigatePath).toHaveBeenCalledWith('/addons/docker-apps/apps');
  });

  it('contains runtime errors thrown inside an ESM module cleanly with AddonErrorBoundary', async () => {
    const consoleErrSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const crashingImporter: AddonModuleImporter = async () => ({
      default: () => {
        throw new Error('docker-apps UI runtime crash');
      },
    });

    render(
      <div>
        <div data-testid="host-still-alive">Host Shell OK</div>
        <AddonModuleLoader
          addonId="docker-apps"
          entryUrl="/api/v1/addons/docker-apps/ui/entry.js"
          contribution={makeContrib('dashboard.widgets')}
          importer={crashingImporter}
        />
      </div>,
    );

    expect(screen.getByTestId('host-still-alive')).toBeInTheDocument();
    const fallback = await screen.findByTestId('addon-error-fallback');
    expect(fallback).toHaveTextContent('Addon unavailable');
    expect(fallback).toHaveTextContent('docker-apps UI runtime crash');
    consoleErrSpy.mockRestore();
  });

  it('never renders clickable <a> links for unsafe app.domain values and sends container_name for Compose Exec', async () => {
    let composeExecPayload: unknown = null;
    const unsafeDomainApps = [
      { ...SAMPLE_APP_COMPOSE, id: 'bad-js', name: 'Bad JS', domain: 'javascript:alert(1)' },
      { ...SAMPLE_APP_COMPOSE, id: 'bad-auth', name: 'Bad Auth', domain: 'ok.com@evil.test' },
      { ...SAMPLE_APP_COMPOSE, id: 'bad-path', name: 'Bad Path', domain: 'evil.test/phish' },
      { ...SAMPLE_APP_COMPOSE, id: 'compose-exec', name: 'Compose Exec', domain: 'ok.acme.example' },
    ];

    vi.stubGlobal(
      'fetch',
      vi.fn<typeof fetch>(async (input, init) => {
        const url = typeof input === 'string' ? input : input.toString();
        const method = (init?.method ?? 'GET').toUpperCase();
        if (url === '/api/v1/addons/docker-apps/apps') {
          return jsonResponse({ apps: unsafeDomainApps, count: unsafeDomainApps.length });
        }
        if (url === '/api/v1/addons/docker-apps/engine/status') {
          return jsonResponse({
            node_id: 'local',
            broker_connected: true,
            engine: { installed: true, daemon_running: true, engine: 'docker', server_version: '27.3.1' },
          });
        }
        if (url === '/api/v1/addons/docker-apps/templates') {
          return jsonResponse({ templates: [], count: 0 });
        }
        if (url === '/api/v1/addons/docker-apps/nodes') {
          return jsonResponse({ broker_connected: true, nodes: SAMPLE_NODES, count: 1 });
        }
        if (url === '/api/v1/addons/docker-apps/registries') {
          return jsonResponse({ registries: [], count: 0 });
        }
        if (url.endsWith('/status')) {
          return jsonResponse({
            app_id: 'compose-exec',
            engine: 'docker',
            containers: [
              {
                id: 'c1',
                name: 'hp_compose-exec-web-1',
                image: 'nginx:1.27-alpine',
                state: 'running',
                running: true,
              },
              {
                id: 'c2',
                name: 'hp_compose-exec-worker-1',
                image: 'node:22-alpine',
                state: 'running',
                running: true,
              },
            ],
          });
        }
        if (url.endsWith('/stats')) {
          return jsonResponse({ app_id: 'compose-exec', engine: 'docker', stats: [] });
        }
        if (url.endsWith('/volumes')) {
          return jsonResponse({ app_id: 'compose-exec', configured: [], live: [] });
        }
        if (url === '/api/v1/addons/docker-apps/apps/compose-exec/exec' && method === 'POST') {
          composeExecPayload = JSON.parse(String(init?.body));
          return jsonResponse({
            app_id: 'compose-exec',
            container_name: 'hp_compose-exec-worker-1',
            engine: 'docker',
            exit_code: 0,
            stdout: 'worker ok\n',
            stderr: '',
            duration_ms: 14,
          });
        }
        return jsonResponse({ error: `Unhandled ${method} ${url}` }, 404);
      }),
    );

    const user = userEvent.setup();
    render(
      <AddonModuleLoader
        addonId="docker-apps"
        entryUrl="/api/v1/addons/docker-apps/ui/entry.js"
        contribution={makeContrib('sidebar.primary')}
        importer={loadRealDockerAppsEntry}
      />,
    );

    // Unsafe domain apps render plain text and ZERO <a> elements
    for (const [id, rawDomain] of [
      ['bad-js', 'javascript:alert(1)'],
      ['bad-auth', 'ok.com@evil.test'],
      ['bad-path', 'evil.test/phish'],
    ] as const) {
      const card = await screen.findByTestId(`docker-app-card-${id}`);
      expect(card).toHaveTextContent(rawDomain);
      expect(card.querySelector('a')).toBeNull();
    }

    // Open unsafe app detail view and verify header also renders zero <a> tags
    await user.click(
      within(screen.getByTestId('docker-app-card-bad-js')).getByRole('button', { name: /manage/i }),
    );
    const badDetail = await screen.findByTestId('docker-app-detail');
    expect(badDetail).toHaveTextContent('javascript:alert(1)');
    expect(badDetail.querySelector('a')).toBeNull();

    // Return to list and verify valid domain renders safe https/http <a> and Compose Exec sends container_name
    await user.click(within(badDetail).getByRole('button', { name: /back to docker apps/i }));
    const composeCard = await screen.findByTestId('docker-app-card-compose-exec');
    const safeLink = composeCard.querySelector('a');
    expect(safeLink).not.toBeNull();
    expect(safeLink?.getAttribute('href')).toBe('http://ok.acme.example');

    await user.click(within(composeCard).getByRole('button', { name: /manage/i }));
    await screen.findByTestId('docker-tab-overview');
    await user.click(screen.getByRole('tab', { name: 'Exec Console' }));
    const execTab = await screen.findByTestId('docker-tab-exec');

    const containerSelect = await within(execTab).findByLabelText('Target Container');
    await user.selectOptions(containerSelect, 'hp_compose-exec-worker-1');
    await user.type(within(execTab).getByLabelText('Command (argv)'), 'whoami');
    await user.click(within(execTab).getByRole('button', { name: /run command/i }));

    expect(await within(execTab).findByTestId('docker-exec-output')).toHaveTextContent('worker ok');
    expect(composeExecPayload).toEqual({
      command: ['whoami'],
      container_name: 'hp_compose-exec-worker-1',
      timeout_seconds: 30,
    });
  });
});
