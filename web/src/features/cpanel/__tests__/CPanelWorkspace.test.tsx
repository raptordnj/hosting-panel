import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClientProvider } from '@tanstack/react-query';
import { App } from '../../../App';
import { clearCsrfToken, setCsrfToken } from '../../../lib/api';
import { createQueryClient } from '../../../lib/queryClient';
import { ThemeProvider } from '../../../lib/theme';
import { ToastProvider } from '../../../components/ui';
import { CPanelDashboardPage } from '../CPanelDashboardPage';
import type { SessionResponse } from '../../../lib/types';
import type {
  AccountDetail,
  AccountUsageSummary,
  Domain,
  UserDatabase,
  UserDBUser,
} from '../../hosting/hostingApi';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const primaryDomain: Domain = {
  id: 'dom-alice-primary',
  account_id: 'acct-alice',
  domain: 'alicebrand.com',
  etld_plus_one: 'alicebrand.com',
  kind: 'primary',
  docroot_relpath: 'public_html',
  runtime_type: 'php',
  runtime_version: '8.4',
  entry_argv: [],
  socket_path: '/run/hoist-users/alice/php-8.4.sock',
  force_https: true,
  ssl_status: 'active',
  created_at: '2027-01-01T00:00:00Z',
  updated_at: '2027-01-01T00:00:00Z',
};

const aliceDetail: AccountDetail = {
  id: 'acct-alice',
  username: 'alice',
  linux_uid: 2001,
  linux_gid: 2001,
  node_id: 'node-1',
  owner_reseller_id: 'res-acme',
  identity_user_id: 'usr-alice',
  package_id: 'pkg-acme-starter',
  primary_domain: 'alicebrand.com',
  home_dir: '/home/alice',
  contact_email: 'alice@example.com',
  is_reseller_self: false,
  status: 'active',
  suspended_by: '',
  suspend_reason: '',
  created_at: '2027-01-01T00:00:00Z',
  updated_at: '2027-01-01T00:00:00Z',
  package: {
    id: 'pkg-acme-starter',
    owner_reseller_id: 'res-acme',
    name: 'acme_Starter',
    shared_with_resellers: false,
    feature_list_id: 'fl_custom',
    disk_quota_mb: 5120,
    bandwidth_quota_mb: 51200,
    max_inodes: 250000,
    cpu_millicores: 1000,
    memory_mb: 1024,
    io_mbps: 50,
    max_processes: 64,
    max_addon_domains: 3,
    max_subdomains: 10,
    max_parked_domains: 2,
    max_databases: 5,
    max_db_connections: 25,
    max_ftp_accounts: 5,
    max_cron_jobs: 10,
    shell_access: 'disabled',
    allowed_runtimes: ['static', 'php', 'nodejs'],
    created_at: '2027-01-01T00:00:00Z',
    updated_at: '2027-01-01T00:00:00Z',
  },
  usage: {
    account_id: 'acct-alice',
    fs_disk_bytes: 768 * 1024 * 1024,
    db_disk_bytes: 200 * 1024 * 1024,
    backup_disk_bytes: 56 * 1024 * 1024,
    inodes_used: 42500,
    bandwidth_month: '2027-01',
    bandwidth_bytes: 2048 * 1024 * 1024,
    over_disk_quota: false,
    measured_at: '2027-01-01T12:00:00Z',
  },
  domains: [primaryDomain],
  gate: {
    account_id: 'acct-alice',
    username: 'alice',
    linux_uid: 2001,
    node_id: 'node-1',
    owner_reseller_id: 'res-acme',
    package_id: 'pkg-acme-starter',
    is_reseller_self: false,
    status: 'active',
    suspended_by: '',
    limits: {
      disk_quota_mb: 5120,
      bandwidth_quota_mb: 51200,
      max_inodes: 250000,
      cpu_millicores: 1000,
      memory_mb: 1024,
      io_mbps: 50,
      max_processes: 64,
      max_addon_domains: 3,
      max_subdomains: 10,
      max_parked_domains: 2,
      max_databases: 5,
      max_db_connections: 25,
      max_ftp_accounts: 5,
      max_cron_jobs: 10,
      shell_access: 'disabled',
      allowed_runtimes: ['static', 'php', 'nodejs'],
    },
    features: {
      domains: true,
      subdomains: true,
      aliases: true,
      redirects: true,
      autossl: true,
      custom_ssl: true,
      file_manager: true,
      ftp_accounts: true,
      databases_pg: true,
      databases_mysql: true,
      valkey_cache: false,
      runtime_php: true,
      runtime_nodejs: true,
      runtime_python: false,
      runtime_go: false,
      runtime_dotnet: false,
      cron_jobs: true,
      ssh_terminal: false,
      backups: true,
      ip_blocker: true,
      dir_privacy: true,
      metrics: true,
    },
  },
};

const aliceUsageSummary: AccountUsageSummary = {
  account_id: 'acct-alice',
  username: 'alice',
  status: 'active',
  suspended_by: '',
  usage: aliceDetail.usage,
  limits: aliceDetail.gate!.limits,
  addon_domains_used: 1,
  subdomains_used: 2,
  aliases_used: 1,
  databases_used: 2,
  ftp_accounts_used: 1,
  cron_jobs_used: 3,
};

function renderCPanel() {
  const queryClient = createQueryClient();
  return {
    queryClient,
    ...render(
      <ThemeProvider initialTheme="light">
        <ToastProvider>
          <QueryClientProvider client={queryClient}>
            <CPanelDashboardPage />
          </QueryClientProvider>
        </ToastProvider>
      </ThemeProvider>,
    ),
  };
}

describe('End-User cPanel Workspace', () => {
  beforeEach(() => {
    clearCsrfToken();
    setCsrfToken('test-csrf-token');
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('hides disabled feature modules (ssh_terminal=false, valkey_cache=false) and renders Account Information & Statistics sidebar with used/max gauges', async () => {
    let usageFetchInit: RequestInit | undefined;

    vi.stubGlobal(
      'fetch',
      vi.fn<typeof fetch>(async (input, init) => {
        const url = typeof input === 'string' ? input : input.toString();
        if (url === '/api/v1/cpanel/account') {
          return jsonResponse(aliceDetail);
        }
        if (url === '/api/v1/cpanel/usage') {
          usageFetchInit = init;
          return jsonResponse(aliceUsageSummary);
        }
        if (url === '/api/v1/cpanel/domains') {
          return jsonResponse({ items: [primaryDomain] });
        }
        return jsonResponse({ title: 'Not Found', status: 404 }, 404);
      }),
    );

    renderCPanel();

    // Enabled tool cards render
    expect(await screen.findByRole('button', { name: /domains manager/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /database wizard/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /ftp accounts/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /cron jobs/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /backups/i })).toBeInTheDocument();

    // Disabled Feature List modules are strictly hidden
    expect(screen.queryByRole('button', { name: /terminal/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /valkey cache/i })).not.toBeInTheDocument();

    // Usage endpoint uses strict cache: 'no-store'
    await waitFor(() => {
      expect(usageFetchInit?.cache).toBe('no-store');
    });

    // Right-hand Account Information & Statistics sidebar renders accurate used/max
    const sidebar = screen.getByRole('complementary', { name: /account information & statistics/i });
    expect(within(sidebar).getByText('alice')).toBeInTheDocument();
    expect(within(sidebar).getByText('alicebrand.com')).toBeInTheDocument();
    expect(within(sidebar).getByText('/home/alice')).toBeInTheDocument();

    // Disk: 768 + 200 + 56 = 1024 MB / 5120 MB
    expect(within(sidebar).getByTestId('stat-disk')).toHaveTextContent('1,024 MB / 5,120 MB');
    // Inodes: 42,500 / 250,000
    expect(within(sidebar).getByTestId('stat-inodes')).toHaveTextContent('42,500 / 250,000');
    // Bandwidth: 2,048 MB / 51,200 MB
    expect(within(sidebar).getByTestId('stat-bandwidth')).toHaveTextContent('2,048 MB / 51,200 MB');
    // Addon Domains: 1 / 3
    expect(within(sidebar).getByTestId('stat-addon-domains')).toHaveTextContent('1 / 3');
    // Subdomains: 2 / 10
    expect(within(sidebar).getByTestId('stat-subdomains')).toHaveTextContent('2 / 10');
    // Aliases: 1 / 2
    expect(within(sidebar).getByTestId('stat-aliases')).toHaveTextContent('1 / 2');
    // Databases: 2 / 5
    expect(within(sidebar).getByTestId('stat-databases')).toHaveTextContent('2 / 5');
    // LVE limits
    expect(within(sidebar).getByText(/1 vCPU/i)).toBeInTheDocument();
    expect(within(sidebar).getByText(/1 GB/i)).toBeInTheDocument();
  });

  it('displays Primary Domain plus Addon Domain, Subdomain, and Alias controls and creates an Addon Domain', async () => {
    const user = userEvent.setup();
    const domains: Domain[] = [primaryDomain];
    let createdDomainPayload: Record<string, unknown> | null = null;

    vi.stubGlobal(
      'fetch',
      vi.fn<typeof fetch>(async (input, init) => {
        const url = typeof input === 'string' ? input : input.toString();
        const method = init?.method ?? 'GET';

        if (url === '/api/v1/cpanel/account') {
          return jsonResponse({ ...aliceDetail, domains });
        }
        if (url === '/api/v1/cpanel/usage') {
          return jsonResponse(aliceUsageSummary);
        }
        if (url === '/api/v1/cpanel/domains' && method === 'GET') {
          return jsonResponse({ items: domains });
        }
        if (url === '/api/v1/cpanel/domains' && method === 'POST') {
          createdDomainPayload = JSON.parse(String(init?.body)) as Record<string, unknown>;
          const added: Domain = {
            id: 'dom-addon-1',
            account_id: 'acct-alice',
            domain: String(createdDomainPayload.domain),
            etld_plus_one: String(createdDomainPayload.domain),
            kind: createdDomainPayload.kind as Domain['kind'],
            docroot_relpath: String(createdDomainPayload.docroot_relpath),
            runtime_type: String(createdDomainPayload.runtime_type),
            runtime_version: '',
            entry_argv: [],
            socket_path: '',
            force_https: true,
            ssl_status: 'pending',
            created_at: '2027-01-01T00:00:00Z',
            updated_at: '2027-01-01T00:00:00Z',
          };
          domains.push(added);
          return jsonResponse(added, 201);
        }
        return jsonResponse({ title: 'Not Found', status: 404 }, 404);
      }),
    );

    renderCPanel();

    await user.click(await screen.findByRole('button', { name: /domains manager/i }));
    const drawer = await screen.findByRole('dialog', { name: /domains manager/i });

    // Primary domain is visible
    expect(within(drawer).getByText('alicebrand.com')).toBeInTheDocument();
    expect(within(drawer).getByText(/^primary$/i)).toBeInTheDocument();

    // Controls for Addon Domain, Subdomain, and Alias are present
    const kindSelect = within(drawer).getByLabelText(/domain type/i);
    expect(within(kindSelect).getByRole('option', { name: /addon domain/i })).toBeInTheDocument();
    expect(within(kindSelect).getByRole('option', { name: /subdomain/i })).toBeInTheDocument();
    expect(within(kindSelect).getByRole('option', { name: /alias/i })).toBeInTheDocument();

    await user.selectOptions(kindSelect, 'addon');
    await user.type(within(drawer).getByLabelText(/domain name/i), 'aliceshop.com');
    await user.click(within(drawer).getByRole('button', { name: /add domain/i }));

    await waitFor(() => {
      expect(createdDomainPayload).not.toBeNull();
    });
    expect(createdDomainPayload).toMatchObject({
      domain: 'aliceshop.com',
      kind: 'addon',
      docroot_relpath: expect.stringContaining('aliceshop.com'),
    });
    expect(await within(drawer).findByText('aliceshop.com')).toBeInTheDocument();
  });

  it('auto-applies <username>_ prefix in Database Wizard for databases and DB users', async () => {
    const user = userEvent.setup();
    const databases: UserDatabase[] = [];
    const dbUsers: UserDBUser[] = [];
    let createdDbBody: Record<string, unknown> | null = null;
    let createdDbUserBody: Record<string, unknown> | null = null;

    vi.stubGlobal(
      'fetch',
      vi.fn<typeof fetch>(async (input, init) => {
        const url = typeof input === 'string' ? input : input.toString();
        const method = init?.method ?? 'GET';

        if (url === '/api/v1/cpanel/account') {
          return jsonResponse(aliceDetail);
        }
        if (url === '/api/v1/cpanel/usage') {
          return jsonResponse(aliceUsageSummary);
        }
        if (url === '/api/v1/cpanel/domains') {
          return jsonResponse({ items: [primaryDomain] });
        }
        if (url === '/api/v1/cpanel/databases' && method === 'GET') {
          return jsonResponse({ items: databases });
        }
        if (url === '/api/v1/cpanel/databases' && method === 'POST') {
          createdDbBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
          const created: UserDatabase = {
            id: 'db-1',
            account_id: 'acct-alice',
            account_username: 'alice',
            engine: String(createdDbBody.engine),
            db_name: String(createdDbBody.name),
            size_bytes: 0,
            created_at: '2027-01-01T00:00:00Z',
          };
          databases.push(created);
          return jsonResponse(created, 201);
        }
        if (url === '/api/v1/cpanel/db-users' && method === 'GET') {
          return jsonResponse({ items: dbUsers });
        }
        if (url === '/api/v1/cpanel/db-users' && method === 'POST') {
          createdDbUserBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
          const created: UserDBUser = {
            id: 'dbu-1',
            account_id: 'acct-alice',
            account_username: 'alice',
            engine: String(createdDbUserBody.engine),
            db_username: String(createdDbUserBody.username),
            max_connections: 25,
            created_at: '2027-01-01T00:00:00Z',
            updated_at: '2027-01-01T00:00:00Z',
          };
          dbUsers.push(created);
          return jsonResponse(created, 201);
        }
        return jsonResponse({ title: 'Not Found', status: 404 }, 404);
      }),
    );

    renderCPanel();

    await user.click(await screen.findByRole('button', { name: /database wizard/i }));
    const drawer = await screen.findByRole('dialog', { name: /database wizard/i });

    // Prefix badges for alice_ are displayed
    expect(within(drawer).getAllByText('alice_').length).toBeGreaterThanOrEqual(2);

    // Create database with suffix "shop" -> submits "alice_shop"
    await user.type(within(drawer).getByLabelText(/database name/i), 'shop');
    await user.click(within(drawer).getByRole('button', { name: /create database/i }));

    await waitFor(() => {
      expect(createdDbBody).not.toBeNull();
    });
    expect(createdDbBody).toMatchObject({
      engine: 'postgres',
      name: 'alice_shop',
    });
    expect(await within(drawer).findByText('alice_shop')).toBeInTheDocument();

    // Create DB user with suffix "app" -> submits "alice_app"
    await user.type(within(drawer).getByLabelText(/database username/i), 'app');
    await user.type(within(drawer).getByLabelText(/database password/i), 'DbSecret!234');
    await user.click(within(drawer).getByRole('button', { name: /create db user/i }));

    await waitFor(() => {
      expect(createdDbUserBody).not.toBeNull();
    });
    expect(createdDbUserBody).toMatchObject({
      engine: 'postgres',
      username: 'alice_app',
      password: 'DbSecret!234',
    });
    expect((await within(drawer).findAllByText('alice_app')).length).toBeGreaterThanOrEqual(1);
  });

  it('keeps cPanel drawer state and sidebar URLs strictly in sync across /cpanel/domains and /cpanel', async () => {
    const user = userEvent.setup();
    const endUserSession: SessionResponse = {
      user_id: 'usr-alice',
      email: 'alice@alicebrand.com',
      username: 'alice',
      persona: 'end_user',
      auth_method: 'session',
      session_id: 'sess-alice',
      csrf_token: 'csrf-alice',
      expires_at: '2027-01-02T00:00:00Z',
    };

    vi.stubGlobal(
      'fetch',
      vi.fn<typeof fetch>(async (input) => {
        const url = typeof input === 'string' ? input : input.toString();
        if (url === '/api/v1/auth/session') return jsonResponse(endUserSession);
        if (url === '/api/v1/cpanel/account') return jsonResponse(aliceDetail);
        if (url === '/api/v1/cpanel/usage') return jsonResponse(aliceUsageSummary);
        if (url === '/api/v1/cpanel/domains') return jsonResponse({ items: [primaryDomain] });
        if (url === '/api/v1/ui/manifest') return jsonResponse({ addons: [] });
        return jsonResponse({ title: 'Not Found', status: 404 }, 404);
      }),
    );

    render(<App queryClient={createQueryClient()} initialPath="/cpanel/domains" />);

    // Domains drawer opens automatically on /cpanel/domains
    expect(await screen.findByRole('dialog', { name: /domains manager/i })).toBeInTheDocument();

    // Navigating to "cPanel Home" in sidebar closes the drawer and resets URL to /cpanel
    const primaryNav = screen.getByRole('navigation', { name: 'Primary' });
    await user.click(within(primaryNav).getByRole('button', { name: 'cPanel Home' }));
    await waitFor(() => {
      expect(window.location.pathname).toBe('/cpanel');
      expect(screen.queryByRole('dialog', { name: /domains manager/i })).not.toBeInTheDocument();
    });

    // Clicking "Domains" in sidebar opens /cpanel/domains + drawer
    await user.click(within(primaryNav).getByRole('button', { name: 'Domains' }));
    expect(await screen.findByRole('dialog', { name: /domains manager/i })).toBeInTheDocument();
    expect(window.location.pathname).toBe('/cpanel/domains');

    // Closing the drawer resets URL back to /cpanel so subsequent sidebar "Domains" clicks work
    await user.click(screen.getByRole('button', { name: /close drawer/i }));
    await waitFor(() => {
      expect(window.location.pathname).toBe('/cpanel');
      expect(screen.queryByRole('dialog', { name: /domains manager/i })).not.toBeInTheDocument();
    });

    await user.click(within(primaryNav).getByRole('button', { name: 'Domains' }));
    expect(await screen.findByRole('dialog', { name: /domains manager/i })).toBeInTheDocument();
    expect(window.location.pathname).toBe('/cpanel/domains');
  });

  it('derives default select values from enabled features and allowed runtimes instead of submitting disabled defaults', async () => {
    const user = userEvent.setup();
    let createdDomainPayload: Record<string, unknown> | null = null;
    let createdDbPayload: Record<string, unknown> | null = null;
    let createdDbUserPayload: Record<string, unknown> | null = null;

    const restrictedDetail: AccountDetail = {
      ...aliceDetail,
      gate: {
        ...aliceDetail.gate!,
        limits: {
          ...aliceDetail.gate!.limits,
          allowed_runtimes: ['static', 'nodejs'],
        },
        features: {
          ...aliceDetail.gate!.features,
          domains: false,
          subdomains: true,
          aliases: true,
          runtime_php: false,
          runtime_nodejs: true,
          databases_pg: false,
          databases_mysql: true,
        },
      },
    };

    const restrictedUsage: AccountUsageSummary = {
      ...aliceUsageSummary,
      limits: restrictedDetail.gate!.limits,
    };

    vi.stubGlobal(
      'fetch',
      vi.fn<typeof fetch>(async (input, init) => {
        const url = typeof input === 'string' ? input : input.toString();
        const method = init?.method ?? 'GET';
        if (url === '/api/v1/cpanel/account') return jsonResponse(restrictedDetail);
        if (url === '/api/v1/cpanel/usage') return jsonResponse(restrictedUsage);
        if (url === '/api/v1/cpanel/domains' && method === 'GET') {
          return jsonResponse({ items: [primaryDomain] });
        }
        if (url === '/api/v1/cpanel/domains' && method === 'POST') {
          createdDomainPayload = JSON.parse(String(init?.body)) as Record<string, unknown>;
          return jsonResponse(
            {
              ...primaryDomain,
              id: 'dom-sub-1',
              domain: String(createdDomainPayload.domain),
              kind: createdDomainPayload.kind,
              runtime_type: createdDomainPayload.runtime_type,
            },
            201,
          );
        }
        if (url === '/api/v1/cpanel/databases' && method === 'GET') return jsonResponse({ items: [] });
        if (url === '/api/v1/cpanel/databases' && method === 'POST') {
          createdDbPayload = JSON.parse(String(init?.body)) as Record<string, unknown>;
          return jsonResponse(
            {
              id: 'db-mysql-1',
              account_id: 'acct-alice',
              account_username: 'alice',
              engine: String(createdDbPayload.engine),
              db_name: String(createdDbPayload.name),
              size_bytes: 0,
              created_at: '2027-01-01T00:00:00Z',
            },
            201,
          );
        }
        if (url === '/api/v1/cpanel/db-users' && method === 'GET') return jsonResponse({ items: [] });
        if (url === '/api/v1/cpanel/db-users' && method === 'POST') {
          createdDbUserPayload = JSON.parse(String(init?.body)) as Record<string, unknown>;
          return jsonResponse(
            {
              id: 'dbu-mysql-1',
              account_id: 'acct-alice',
              account_username: 'alice',
              engine: String(createdDbUserPayload.engine),
              db_username: String(createdDbUserPayload.username),
              max_connections: 25,
              created_at: '2027-01-01T00:00:00Z',
              updated_at: '2027-01-01T00:00:00Z',
            },
            201,
          );
        }
        return jsonResponse({ title: 'Not Found', status: 404 }, 404);
      }),
    );

    renderCPanel();

    // 1. Open Domains Manager and submit without touching dropdowns -> must submit subdomain + static (NOT addon/php)
    await user.click(await screen.findByRole('button', { name: /domains manager/i }));
    const domDrawer = await screen.findByRole('dialog', { name: /domains manager/i });
    await user.type(within(domDrawer).getByLabelText(/domain name/i), 'blog.alicebrand.com');
    await user.click(within(domDrawer).getByRole('button', { name: /add domain/i }));

    await waitFor(() => {
      expect(createdDomainPayload).not.toBeNull();
    });
    expect(createdDomainPayload).toMatchObject({
      domain: 'blog.alicebrand.com',
      kind: 'subdomain',
      parent_domain_id: primaryDomain.id,
      runtime_type: 'static',
    });

    await user.click(within(domDrawer).getByRole('button', { name: /close drawer/i }));

    // 2. Open Database Wizard and submit without touching engine dropdowns -> must submit mysql (NOT postgres)
    await user.click(screen.getByRole('button', { name: /database wizard/i }));
    const dbDrawer = await screen.findByRole('dialog', { name: /database wizard/i });

    await user.type(within(dbDrawer).getByLabelText(/database name/i), 'store');
    await user.click(within(dbDrawer).getByRole('button', { name: /create database/i }));
    await waitFor(() => {
      expect(createdDbPayload).not.toBeNull();
    });
    expect(createdDbPayload).toMatchObject({ engine: 'mysql', name: 'alice_store' });

    await user.type(within(dbDrawer).getByLabelText(/database username/i), 'storeuser');
    await user.type(within(dbDrawer).getByLabelText(/database password/i), 'MySqlPass!23');
    await user.click(within(dbDrawer).getByRole('button', { name: /create db user/i }));
    await waitFor(() => {
      expect(createdDbUserPayload).not.toBeNull();
    });
    expect(createdDbUserPayload).toMatchObject({ engine: 'mysql', username: 'alice_storeuser' });
  });

  it('disables .env Save while loading or errored and supports deleting a single key without wiping other keys', async () => {
    const user = userEvent.setup();
    let resolveEnvFetch: ((res: Response) => void) | null = null;
    let envState: Record<string, string> = {
      DATABASE_URL: 'postgres://alice@localhost/alice_app',
      CACHE_PREFIX: 'alice:',
    };
    let envMode: 'pending' | 'error' | 'ok' = 'pending';
    const putPayloads: Array<Record<string, unknown>> = [];

    vi.stubGlobal(
      'fetch',
      vi.fn<typeof fetch>(async (input, init) => {
        const url = typeof input === 'string' ? input : input.toString();
        const method = init?.method ?? 'GET';
        if (url === '/api/v1/cpanel/account') return jsonResponse(aliceDetail);
        if (url === '/api/v1/cpanel/usage') return jsonResponse(aliceUsageSummary);
        if (url === '/api/v1/cpanel/domains') return jsonResponse({ items: [primaryDomain] });
        if (url === `/api/v1/cpanel/domains/${primaryDomain.id}/redirects`) {
          return jsonResponse({ items: [] });
        }
        if (url === `/api/v1/cpanel/domains/${primaryDomain.id}/security`) {
          return jsonResponse({ items: [] });
        }
        if (url === `/api/v1/cpanel/domains/${primaryDomain.id}/env` && method === 'GET') {
          if (envMode === 'pending') {
            return new Promise<Response>((resolve) => {
              resolveEnvFetch = resolve;
            });
          }
          if (envMode === 'error') {
            return jsonResponse({ title: 'Internal Server Error', status: 500 }, 500);
          }
          return jsonResponse({ env: envState });
        }
        if (url === `/api/v1/cpanel/domains/${primaryDomain.id}/env` && method === 'PUT') {
          const parsed = JSON.parse(String(init?.body)) as { env: Record<string, string> };
          putPayloads.push(parsed);
          envState = parsed.env;
          return jsonResponse({ env: envState });
        }
        return jsonResponse({ title: 'Not Found', status: 404 }, 404);
      }),
    );

    const { queryClient } = renderCPanel();
    queryClient.setDefaultOptions({ queries: { retry: false } });

    await user.click(await screen.findByRole('button', { name: /domains manager/i }));
    const drawer = await screen.findByRole('dialog', { name: /domains manager/i });
    await user.click(within(drawer).getByRole('button', { name: /configure/i }));

    // 1. While .env query is pending, typing a key MUST keep Save Env disabled.
    const keyInput = within(drawer).getByLabelText(/env variable key/i);
    const valInput = within(drawer).getByLabelText(/env variable value/i);
    const saveBtn = within(drawer).getByRole('button', { name: /save env/i });
    await user.type(keyInput, 'NEW_KEY');
    await user.type(valInput, '123');
    expect(saveBtn).toBeDisabled();

    // 2. If .env query errors, Save Env MUST stay disabled so existing keys are never overwritten.
    envMode = 'error';
    resolveEnvFetch!(jsonResponse({ title: 'Internal Server Error', status: 500 }, 500));
    expect(
      await within(drawer).findByText(/unable to load existing environment variables/i),
    ).toBeInTheDocument();
    expect(saveBtn).toBeDisabled();
    expect(putPayloads).toHaveLength(0);

    // 3. Re-select domain so GET succeeds with existing keys -> Save Env enables & single-key delete removes only that key.
    envMode = 'ok';
    await user.click(within(drawer).getByRole('button', { name: /configure/i }));
    await user.click(within(drawer).getByRole('button', { name: /configure/i }));

    expect(
      await within(drawer).findByText('DATABASE_URL=postgres://alice@localhost/alice_app'),
    ).toBeInTheDocument();
    expect(within(drawer).getByText('CACHE_PREFIX=alice:')).toBeInTheDocument();
    expect(within(drawer).getByRole('button', { name: /save env/i })).toBeEnabled();

    await user.click(within(drawer).getByRole('button', { name: /delete env variable CACHE_PREFIX/i }));
    await waitFor(() => {
      expect(putPayloads).toHaveLength(1);
    });
    expect(putPayloads[0]).toEqual({
      env: {
        DATABASE_URL: 'postgres://alice@localhost/alice_app',
      },
    });
  });
});
