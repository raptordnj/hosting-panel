import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClientProvider } from '@tanstack/react-query';
import { App } from '../../../App';
import { clearCsrfToken, setCsrfToken } from '../../../lib/api';
import { createQueryClient } from '../../../lib/queryClient';
import { ThemeProvider } from '../../../lib/theme';
import { ToastProvider } from '../../../components/ui';
import { ResellerCenterPage } from '../../whm/ResellerCenterPage';
import { ResellerPackagesPage } from '../../reseller/ResellerPackagesPage';
import { ResellerAccountsPage } from '../../reseller/ResellerAccountsPage';
import { ResellerBrandingPage } from '../../reseller/ResellerBrandingPage';
import type { SessionResponse } from '../../../lib/types';
import type {
  Account,
  AccountDetail,
  AccountUsageSummary,
  ACLList,
  FeatureList,
  Package,
  Reseller,
  ResellerOverview,
} from '../hostingApi';

function jsonResponse(body: unknown, status = 200, contentType = 'application/json'): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': contentType },
  });
}

const defaultACLList: ACLList = {
  id: 'acl_standard_reseller',
  name: 'standard_reseller',
  acl: {
    create_acct: true,
    suspend_acct: true,
    kill_acct: true,
    upgrade_acct: true,
    modify_acct: true,
    passwd: true,
    quota: true,
    add_pkg: true,
    edit_pkg: true,
    delete_pkg: true,
    add_pkg_shell: false,
    add_pkg_docker: false,
    list_accts: true,
    show_bandwidth: true,
    manage_features: true,
    ssl_manage: true,
    backup_manage: true,
    custom_branding: true,
  },
  is_default: true,
  created_at: '2027-01-01T00:00:00Z',
  updated_at: '2027-01-01T00:00:00Z',
};

const defaultFeatureList: FeatureList = {
  id: 'fl_root_default',
  name: 'default',
  is_system: true,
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
    valkey_cache: true,
    runtime_php: true,
    runtime_nodejs: true,
    runtime_python: true,
    runtime_go: true,
    runtime_dotnet: true,
    cron_jobs: true,
    ssh_terminal: false,
    backups: true,
    ip_blocker: true,
    dir_privacy: true,
    metrics: true,
  },
  created_at: '2027-01-01T00:00:00Z',
  updated_at: '2027-01-01T00:00:00Z',
};

const rootDisabledFeatureList: FeatureList = {
  id: 'fl_root_disabled',
  name: 'disabled',
  is_system: true,
  features: {
    ...defaultFeatureList.features,
    docker_apps: false,
    git_deploy: false,
  },
  created_at: '2027-01-01T00:00:00Z',
  updated_at: '2027-01-01T00:00:00Z',
};

const acmeReseller: Reseller = {
  id: 'res-acme',
  username: 'acme',
  identity_user_id: 'usr-acme',
  company_name: 'Acme Hosting',
  owns_self_account: false,
  acl_list_id: 'acl_standard_reseller',
  acl: defaultACLList.acl,
  max_accounts: 25,
  disk_quota_mb: 102400,
  bandwidth_quota_mb: 1024000,
  max_inodes: 250000,
  cpu_millicores: 4000,
  memory_mb: 8192,
  max_databases: 100,
  overselling_disk: false,
  overselling_bandwidth: false,
  allowed_node_ids: ['node-1'],
  allowed_runtimes: ['static', 'php', 'nodejs'],
  nameservers: ['ns1.acme.example', 'ns2.acme.example'],
  branding: { company_name: 'Acme Hosting' },
  status: 'active',
  suspended_by: '',
  suspend_reason: '',
  created_at: '2027-01-01T00:00:00Z',
  updated_at: '2027-01-01T00:00:00Z',
};

const starterPackage: Package = {
  id: 'pkg-acme-starter',
  owner_reseller_id: 'res-acme',
  name: 'acme_Starter',
  shared_with_resellers: false,
  feature_list_id: 'fl_root_default',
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
  allowed_runtimes: ['static', 'php'],
  created_at: '2027-01-01T00:00:00Z',
  updated_at: '2027-01-01T00:00:00Z',
};

const aliceAccount: Account = {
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
};

function renderWithProviders(ui: React.ReactElement) {
  const queryClient = createQueryClient();
  return {
    queryClient,
    ...render(
      <ThemeProvider initialTheme="light">
        <ToastProvider>
          <QueryClientProvider client={queryClient}>{ui}</QueryClientProvider>
        </ToastProvider>
      </ThemeProvider>,
    ),
  };
}

describe('WHM Root & Reseller Portals + Sticky SSO Impersonation Flow', () => {
  beforeEach(() => {
    clearCsrfToken();
    setCsrfToken('test-csrf-token');
    window.sessionStorage.clear();
    window.history.replaceState(null, '', '/');
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('WHM Reseller Center creates a standalone WHM-only reseller and a reseller with personal cPanel account & overselling checkboxes', async () => {
    const user = userEvent.setup();
    const resellers: Reseller[] = [];
    const createdPayloads: Record<string, unknown>[] = [];

    vi.stubGlobal(
      'fetch',
      vi.fn<typeof fetch>(async (input, init) => {
        const url = typeof input === 'string' ? input : input.toString();
        const method = init?.method ?? 'GET';

        if (url === '/api/v1/whm/resellers' && method === 'GET') {
          return jsonResponse({ items: resellers });
        }
        if (url === '/api/v1/whm/acl-lists' && method === 'GET') {
          return jsonResponse({ items: [defaultACLList] });
        }
        if (url === '/api/v1/whm/packages' && method === 'GET') {
          return jsonResponse({ items: [starterPackage] });
        }
        if (url === '/api/v1/nodes' && method === 'GET') {
          return jsonResponse({
            nodes: [
              {
                id: 'node-1',
                name: 'runtime-1',
                address: '10.0.0.10:9443',
                role: 'runtime',
                status: 'online',
              },
            ],
          });
        }
        if (url === '/api/v1/whm/resellers' && method === 'POST') {
          const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
          createdPayloads.push(body);
          const created: Reseller = {
            ...acmeReseller,
            id: `res-${resellers.length + 1}`,
            username: String(body.username),
            company_name: String(body.company_name ?? ''),
            owns_self_account: Boolean(body.owns_self_account),
            self_account_id: body.owns_self_account ? `acct-self-${resellers.length + 1}` : undefined,
            overselling_disk: Boolean(body.overselling_disk),
            overselling_bandwidth: Boolean(body.overselling_bandwidth),
          };
          resellers.push(created);
          return jsonResponse(created, 201);
        }

        return jsonResponse({ title: 'Not Found', status: 404 }, 404);
      }),
    );

    renderWithProviders(<ResellerCenterPage onNavigatePath={vi.fn()} />);

    expect(await screen.findByRole('heading', { name: /reseller center/i })).toBeInTheDocument();

    // 1. Create standalone WHM-only reseller (owns_self_account = false, overselling defaults false)
    await user.click(screen.getByRole('button', { name: /create reseller/i }));
    const dialog1 = await screen.findByRole('dialog', { name: /create reseller/i });

    expect(within(dialog1).getByLabelText(/create personal cpanel account/i)).not.toBeChecked();
    expect(within(dialog1).getByLabelText(/allow disk overselling/i)).not.toBeChecked();
    expect(within(dialog1).getByLabelText(/allow bandwidth overselling/i)).not.toBeChecked();

    await user.type(within(dialog1).getByLabelText(/^username/i), 'acme');
    await user.type(within(dialog1).getByLabelText(/^email/i), 'owner@acme.example');
    await user.type(within(dialog1).getByLabelText(/^password/i), 'Str0ngPass!23');
    await user.type(within(dialog1).getByLabelText(/company name/i), 'Acme Hosting');
    await user.click(within(dialog1).getByRole('button', { name: /^create reseller$/i }));

    await waitFor(() => {
      expect(createdPayloads).toHaveLength(1);
    });
    expect(createdPayloads[0]).toMatchObject({
      username: 'acme',
      email: 'owner@acme.example',
      company_name: 'Acme Hosting',
      owns_self_account: false,
      overselling_disk: false,
      overselling_bandwidth: false,
    });
    expect(await screen.findByText('Acme Hosting')).toBeInTheDocument();
    expect(screen.getByText(/whm-only/i)).toBeInTheDocument();

    // 2. Create reseller WITH personal cPanel account + overselling enabled
    await user.click(screen.getByRole('button', { name: /create reseller/i }));
    const dialog2 = await screen.findByRole('dialog', { name: /create reseller/i });

    await user.type(within(dialog2).getByLabelText(/^username/i), 'beta');
    await user.type(within(dialog2).getByLabelText(/^email/i), 'owner@beta.example');
    await user.type(within(dialog2).getByLabelText(/^password/i), 'Str0ngPass!23');
    await user.type(within(dialog2).getByLabelText(/company name/i), 'Beta Cloud');
    await user.click(within(dialog2).getByLabelText(/create personal cpanel account/i));
    await user.type(within(dialog2).getByLabelText(/personal primary domain/i), 'betacloud.io');
    await user.click(within(dialog2).getByLabelText(/allow disk overselling/i));
    await user.click(within(dialog2).getByLabelText(/allow bandwidth overselling/i));
    await user.click(within(dialog2).getByRole('button', { name: /^create reseller$/i }));

    await waitFor(() => {
      expect(createdPayloads).toHaveLength(2);
    });
    expect(createdPayloads[1]).toMatchObject({
      username: 'beta',
      owns_self_account: true,
      self_primary_domain: 'betacloud.io',
      overselling_disk: true,
      overselling_bandwidth: true,
    });
    expect(await screen.findByText('Beta Cloud')).toBeInTheDocument();
    expect(screen.getByText(/personal cpanel/i)).toBeInTheDocument();
  });

  it('Reseller Packages page creates package acme_Starter with nested limits and invalidates queries immediately', async () => {
    const user = userEvent.setup();
    const packages: Package[] = [];
    let createdBody: Record<string, unknown> | null = null;

    vi.stubGlobal(
      'fetch',
      vi.fn<typeof fetch>(async (input, init) => {
        const url = typeof input === 'string' ? input : input.toString();
        const method = init?.method ?? 'GET';

        if (url === '/api/v1/reseller/packages' && method === 'GET') {
          return jsonResponse({ items: packages });
        }
        if (url === '/api/v1/reseller/features' && method === 'GET') {
          return jsonResponse({ items: [rootDisabledFeatureList, defaultFeatureList] });
        }
        if (url === '/api/v1/reseller/packages' && method === 'POST') {
          createdBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
          const created: Package = {
            ...starterPackage,
            name: String(createdBody.name),
          };
          packages.push(created);
          return jsonResponse(created, 201);
        }
        return jsonResponse({ title: 'Not Found', status: 404 }, 404);
      }),
    );

    const { queryClient } = renderWithProviders(<ResellerPackagesPage />);
    const invalidateSpy = vi.spyOn(queryClient, 'invalidateQueries');

    expect(await screen.findByRole('heading', { name: /packages & feature lists/i })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /create package/i }));
    const dialog = await screen.findByRole('dialog', { name: /create hosting package/i });

    await user.type(within(dialog).getByLabelText(/package name/i), 'acme_Starter');
    await user.click(within(dialog).getByRole('button', { name: /^create package$/i }));

    await waitFor(() => {
      expect(createdBody).not.toBeNull();
    });
    expect(createdBody).toMatchObject({
      name: 'acme_Starter',
      feature_list_id: 'fl_root_default',
      limits: expect.objectContaining({
        disk_quota_mb: expect.any(Number),
        bandwidth_quota_mb: expect.any(Number),
        cpu_millicores: expect.any(Number),
        memory_mb: expect.any(Number),
      }),
    });
    expect(invalidateSpy).toHaveBeenCalled();
    expect(await screen.findByText('acme_Starter')).toBeInTheDocument();
  });

  it('Reseller Accounts page creates end user alice (alicebrand.com), enters one-click cPanel SSO with sticky banner, and clicks Return to Reseller Portal', async () => {
    const user = userEvent.setup();
    const accounts: Account[] = [];
    let createdAccountBody: Record<string, unknown> | null = null;
    let ssoEnterInit: RequestInit | undefined;
    let ssoExitInit: RequestInit | undefined;

    const resellerSession: SessionResponse = {
      user_id: 'usr-acme',
      email: 'owner@acme.example',
      username: 'acme',
      persona: 'reseller',
      auth_method: 'session',
      session_id: 'sess-reseller',
      csrf_token: 'csrf-reseller',
      expires_at: '2027-01-02T00:00:00Z',
    };

    const impersonatedAliceSession: SessionResponse = {
      user_id: 'usr-alice',
      email: 'alice@alicebrand.com',
      username: 'alice',
      persona: 'end_user',
      impersonator_user_id: 'usr-acme',
      impersonated_reseller_id: 'res-acme',
      impersonated_account_id: 'acct-alice',
      auth_method: 'session',
      session_id: 'sess-sso-alice',
      csrf_token: 'csrf-sso-alice',
      expires_at: '2027-01-02T00:30:00Z',
    };

    let currentSession: SessionResponse = resellerSession;

    const resellerOverview: ResellerOverview = {
      reseller: acmeReseller,
      allocated: { accounts: 1, disk_mb: 5120, bandwidth_mb: 51200, databases: 5 },
      measured: { accounts: 1, disk_mb: 512, bandwidth_mb: 1024, databases: 1 },
      active_accounts: 1,
      suspended_accounts: 0,
    };

    const aliceDetail: AccountDetail = {
      ...aliceAccount,
      package: starterPackage,
      usage: {
        account_id: 'acct-alice',
        fs_disk_bytes: 200 * 1024 * 1024,
        db_disk_bytes: 50 * 1024 * 1024,
        backup_disk_bytes: 6 * 1024 * 1024,
        inodes_used: 12500,
        bandwidth_month: '2027-01',
        bandwidth_bytes: 1024 * 1024 * 1024,
        over_disk_quota: false,
        measured_at: '2027-01-01T12:00:00Z',
      },
      domains: [
        {
          id: 'dom-primary',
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
        },
      ],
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
          allowed_runtimes: ['static', 'php'],
        },
        features: defaultFeatureList.features,
      },
    };

    const aliceUsage: AccountUsageSummary = {
      account_id: 'acct-alice',
      username: 'alice',
      status: 'active',
      suspended_by: '',
      usage: aliceDetail.usage,
      limits: aliceDetail.gate!.limits,
      addon_domains_used: 0,
      subdomains_used: 0,
      aliases_used: 0,
      databases_used: 0,
      ftp_accounts_used: 0,
      cron_jobs_used: 0,
    };

    vi.stubGlobal(
      'fetch',
      vi.fn<typeof fetch>(async (input, init) => {
        const url = typeof input === 'string' ? input : input.toString();
        const method = init?.method ?? 'GET';

        if (url === '/api/v1/auth/session' && method === 'GET') {
          return jsonResponse(currentSession);
        }
        if (url === '/api/v1/reseller/overview' && method === 'GET') {
          return jsonResponse(resellerOverview);
        }
        if (url === '/api/v1/reseller/accounts' && method === 'GET') {
          return jsonResponse({ items: accounts });
        }
        if (url === '/api/v1/reseller/packages' && method === 'GET') {
          return jsonResponse({ items: [starterPackage] });
        }
        if (url === '/api/v1/reseller/accounts' && method === 'POST') {
          createdAccountBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
          accounts.push(aliceAccount);
          return jsonResponse(aliceAccount, 201);
        }
        if (url === '/api/v1/reseller/accounts/acct-alice/sso' && method === 'POST') {
          ssoEnterInit = init;
          currentSession = impersonatedAliceSession;
          return jsonResponse({
            session_id: 'sess-sso-alice',
            csrf_token: 'csrf-sso-alice',
            expires_at: '2027-01-02T00:30:00Z',
            impersonator_user_id: 'usr-acme',
            impersonated_reseller_id: 'res-acme',
            impersonated_account_id: 'acct-alice',
            target_user_id: 'usr-alice',
            target_username: 'alice',
            persona: 'end_user',
            redirect_url: '/cpanel',
          });
        }
        if (url === '/api/v1/auth/sso/exit' && method === 'POST') {
          ssoExitInit = init;
          currentSession = resellerSession;
          return jsonResponse({
            restored: true,
            session_id: 'sess-reseller',
            csrf_token: 'csrf-reseller-restored',
            persona: 'reseller',
            redirect_url: '/reseller',
          });
        }
        if (url === '/api/v1/cpanel/account' && method === 'GET') {
          return jsonResponse(aliceDetail);
        }
        if (url === '/api/v1/cpanel/usage' && method === 'GET') {
          return jsonResponse(aliceUsage);
        }
        if (url === '/api/v1/cpanel/domains' && method === 'GET') {
          return jsonResponse({ items: aliceDetail.domains });
        }
        if (url === '/api/v1/ui/manifest' && method === 'GET') {
          return jsonResponse({ addons: [] });
        }
        return jsonResponse({ title: 'Not Found', status: 404 }, 404);
      }),
    );

    render(<App queryClient={createQueryClient()} initialPath="/reseller/accounts" />);

    const createAccountBtn = await screen.findByRole('button', { name: /create account/i });

    // Create End User alice + alicebrand.com
    await user.click(createAccountBtn);
    const dialog = await screen.findByRole('dialog', { name: /create hosting account/i });

    await user.type(within(dialog).getByLabelText(/^username/i), 'alice');
    await user.type(within(dialog).getByLabelText(/primary domain/i), 'alicebrand.com');
    await user.type(within(dialog).getByLabelText(/contact email/i), 'alice@example.com');
    await user.type(within(dialog).getByLabelText(/^password/i), 'AlicePass!23');
    await user.click(within(dialog).getByRole('button', { name: /^create account$/i }));

    await waitFor(() => {
      expect(createdAccountBody).not.toBeNull();
    });
    expect(createdAccountBody).toMatchObject({
      username: 'alice',
      primary_domain: 'alicebrand.com',
      contact_email: 'alice@example.com',
      package_id: 'pkg-acme-starter',
    });

    expect(await screen.findByText('alicebrand.com')).toBeInTheDocument();

    // Click one-click "Log in to cPanel" SSO
    await user.click(screen.getByRole('button', { name: /log in to cpanel/i }));

    await waitFor(() => {
      expect(window.location.pathname).toBe('/cpanel');
    });
    expect(ssoEnterInit?.cache).toBe('no-store');

    // Sticky impersonation return banner renders at top of Layout
    const banner = await screen.findByTestId('impersonation-banner');
    expect(banner).toHaveTextContent(/impersonating/i);
    expect(banner).toHaveTextContent(/alice/i);
    const returnBtn = within(banner).getByRole('button', { name: /return to reseller portal/i });
    expect(returnBtn).toBeInTheDocument();

    // Click "Return to Reseller Portal"
    await user.click(returnBtn);

    await waitFor(() => {
      expect(window.location.pathname).toBe('/reseller');
    });
    expect(ssoExitInit?.cache).toBe('no-store');

    await waitFor(() => {
      expect(screen.queryByTestId('impersonation-banner')).not.toBeInTheDocument();
    });
    expect(await screen.findByRole('heading', { name: /reseller portal/i })).toBeInTheDocument();
  });

  it('ResellerAccountsPage exposes search and action controls cleanly in standalone render', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn<typeof fetch>(async (input) => {
        const url = typeof input === 'string' ? input : input.toString();
        if (url === '/api/v1/reseller/accounts') return jsonResponse({ items: [aliceAccount] });
        if (url === '/api/v1/reseller/packages') return jsonResponse({ items: [starterPackage] });
        if (url === '/api/v1/reseller/overview') {
          return jsonResponse({
            reseller: acmeReseller,
            allocated: { accounts: 1, disk_mb: 5120, bandwidth_mb: 51200, databases: 5 },
            measured: { accounts: 1, disk_mb: 256, bandwidth_mb: 1024, databases: 0 },
            active_accounts: 1,
            suspended_accounts: 0,
          });
        }
        return jsonResponse({ title: 'Not Found', status: 404 }, 404);
      }),
    );

    renderWithProviders(<ResellerAccountsPage onNavigatePath={vi.fn()} />);
    expect(await screen.findByText('alice')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /log in to cpanel/i })).toBeInTheDocument();
  });

  it('LoginPage accepts Username or Email and routes end_user logins to /cpanel', async () => {
    const user = userEvent.setup();
    let loginBody: Record<string, unknown> | null = null;

    const aliceSession: SessionResponse = {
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
      vi.fn<typeof fetch>(async (input, init) => {
        const url = typeof input === 'string' ? input : input.toString();
        const method = init?.method ?? 'GET';
        if (url === '/api/v1/auth/login' && method === 'POST') {
          loginBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
          return jsonResponse({
            user: {
              id: 'usr-alice',
              email: 'alice@alicebrand.com',
              username: 'alice',
              persona: 'end_user',
              display_name: 'Alice',
              status: 'active',
              created_at: '2027-01-01T00:00:00Z',
              updated_at: '2027-01-01T00:00:00Z',
            },
            username: 'alice',
            persona: 'end_user',
            session_id: 'sess-alice',
            csrf_token: 'csrf-alice',
            expires_at: '2027-01-02T00:00:00Z',
          });
        }
        if (url === '/api/v1/auth/session') {
          return jsonResponse(aliceSession);
        }
        if (url === '/api/v1/cpanel/account') {
          return jsonResponse({
            ...aliceAccount,
            usage: {
              account_id: 'acct-alice',
              fs_disk_bytes: 0,
              db_disk_bytes: 0,
              backup_disk_bytes: 0,
              inodes_used: 0,
              bandwidth_month: '2027-01',
              bandwidth_bytes: 0,
              over_disk_quota: false,
              measured_at: '2027-01-01T00:00:00Z',
            },
            domains: [],
            gate: {
              account_id: 'acct-alice',
              username: 'alice',
              linux_uid: 2001,
              node_id: 'node-1',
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
                allowed_runtimes: ['static', 'php'],
              },
              features: defaultFeatureList.features,
            },
          });
        }
        if (url === '/api/v1/cpanel/usage') {
          return jsonResponse({
            account_id: 'acct-alice',
            username: 'alice',
            status: 'active',
            suspended_by: '',
            usage: {
              account_id: 'acct-alice',
              fs_disk_bytes: 0,
              db_disk_bytes: 0,
              backup_disk_bytes: 0,
              inodes_used: 0,
              bandwidth_month: '2027-01',
              bandwidth_bytes: 0,
              over_disk_quota: false,
              measured_at: '2027-01-01T00:00:00Z',
            },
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
              allowed_runtimes: ['static', 'php'],
            },
            addon_domains_used: 0,
            subdomains_used: 0,
            aliases_used: 0,
            databases_used: 0,
            ftp_accounts_used: 0,
            cron_jobs_used: 0,
          });
        }
        if (url === '/api/v1/cpanel/domains') {
          return jsonResponse({ items: [] });
        }
        if (url === '/api/v1/ui/manifest') {
          return jsonResponse({ addons: [] });
        }
        return jsonResponse({ title: 'Not Found', status: 404 }, 404);
      }),
    );

    render(<App queryClient={createQueryClient()} initialPath="/login" />);

    await user.type(screen.getByLabelText(/username or email/i), 'alice');
    await user.type(screen.getByLabelText(/password/i), 'AlicePass!23');
    await user.click(screen.getByRole('button', { name: /sign in/i }));

    await waitFor(() => {
      expect(loginBody).toEqual({
        identifier: 'alice',
        password: 'AlicePass!23',
      });
    });
    await waitFor(() => {
      expect(window.location.pathname).toBe('/cpanel');
    });
  });

  it('Editing a reseller preserves allowed_node_ids, nameservers, and white-label branding in PUT payload', async () => {
    const user = userEvent.setup();
    const brandedReseller: Reseller = {
      ...acmeReseller,
      allowed_node_ids: ['node-eu-1', 'node-us-2'],
      nameservers: ['ns1.acme.example', 'ns2.acme.example'],
      branding: {
        company_name: 'Acme Hosting',
        logo_url: 'https://cdn.acme.example/logo.svg',
        support_url: 'https://support.acme.example',
        suspended_html: '<h1>Suspended by Acme</h1>',
        bandwidth_exceeded_html: '<h1>509 Bandwidth</h1>',
        custom_css: '.brand { color: navy; }',
      },
    };
    let putBody: Record<string, unknown> | null = null;

    vi.stubGlobal(
      'fetch',
      vi.fn<typeof fetch>(async (input, init) => {
        const url = typeof input === 'string' ? input : input.toString();
        const method = init?.method ?? 'GET';

        if (url === '/api/v1/whm/resellers' && method === 'GET') {
          return jsonResponse({ items: [brandedReseller] });
        }
        if (url === '/api/v1/whm/acl-lists' && method === 'GET') {
          return jsonResponse({ items: [defaultACLList] });
        }
        if (url === '/api/v1/whm/packages' && method === 'GET') {
          return jsonResponse({ items: [starterPackage] });
        }
        if (url === '/api/v1/nodes' && method === 'GET') {
          return jsonResponse({ nodes: [] });
        }
        if (url === `/api/v1/whm/resellers/${brandedReseller.id}` && method === 'PUT') {
          putBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
          return jsonResponse({ ...brandedReseller, max_accounts: 50 });
        }
        return jsonResponse({ title: 'Not Found', status: 404 }, 404);
      }),
    );

    renderWithProviders(<ResellerCenterPage onNavigatePath={vi.fn()} />);

    expect(await screen.findByText('Acme Hosting')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /^edit$/i }));
    const dialog = await screen.findByRole('dialog', { name: /edit reseller/i });

    const maxAcctsInput = within(dialog).getByLabelText(/max accounts/i);
    await user.clear(maxAcctsInput);
    await user.type(maxAcctsInput, '50');
    await user.click(within(dialog).getByRole('button', { name: /save changes/i }));

    await waitFor(() => {
      expect(putBody).not.toBeNull();
    });
    expect(putBody).toMatchObject({
      max_accounts: 50,
      allowed_node_ids: ['node-eu-1', 'node-us-2'],
      nameservers: ['ns1.acme.example', 'ns2.acme.example'],
      branding: {
        company_name: 'Acme Hosting',
        logo_url: 'https://cdn.acme.example/logo.svg',
        support_url: 'https://support.acme.example',
        suspended_html: '<h1>Suspended by Acme</h1>',
        bandwidth_exceeded_html: '<h1>509 Bandwidth</h1>',
        custom_css: '.brand { color: navy; }',
      },
    });
  });

  it('isolates end_user and reseller personas from legacy enterprise routes, queries, and Command Palette (Ctrl+K)', async () => {
    const requestedUrls: string[] = [];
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

    const resellerSession: SessionResponse = {
      user_id: 'usr-acme',
      email: 'owner@acme.example',
      username: 'acme',
      persona: 'reseller',
      auth_method: 'session',
      session_id: 'sess-acme',
      csrf_token: 'csrf-acme',
      expires_at: '2027-01-02T00:00:00Z',
    };

    let activeSession: SessionResponse = endUserSession;

    vi.stubGlobal(
      'fetch',
      vi.fn<typeof fetch>(async (input) => {
        const url = typeof input === 'string' ? input : input.toString();
        requestedUrls.push(url);
        if (url === '/api/v1/auth/session') return jsonResponse(activeSession);
        if (url === '/api/v1/cpanel/account') {
          return jsonResponse({
            ...aliceAccount,
            usage: {
              account_id: 'acct-alice',
              fs_disk_bytes: 0,
              db_disk_bytes: 0,
              backup_disk_bytes: 0,
              inodes_used: 0,
              bandwidth_month: '2027-01',
              bandwidth_bytes: 0,
              over_disk_quota: false,
              measured_at: '2027-01-01T00:00:00Z',
            },
            domains: [],
            gate: {
              account_id: 'acct-alice',
              username: 'alice',
              linux_uid: 2001,
              node_id: 'node-1',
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
                allowed_runtimes: ['static', 'php'],
              },
              features: defaultFeatureList.features,
            },
          });
        }
        if (url === '/api/v1/cpanel/usage') {
          return jsonResponse({
            account_id: 'acct-alice',
            username: 'alice',
            status: 'active',
            suspended_by: '',
            usage: {
              account_id: 'acct-alice',
              fs_disk_bytes: 0,
              db_disk_bytes: 0,
              backup_disk_bytes: 0,
              inodes_used: 0,
              bandwidth_month: '2027-01',
              bandwidth_bytes: 0,
              over_disk_quota: false,
              measured_at: '2027-01-01T00:00:00Z',
            },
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
              allowed_runtimes: ['static', 'php'],
            },
            addon_domains_used: 0,
            subdomains_used: 0,
            aliases_used: 0,
            databases_used: 0,
            ftp_accounts_used: 0,
            cron_jobs_used: 0,
          });
        }
        if (url === '/api/v1/cpanel/domains') return jsonResponse({ items: [] });
        if (url === '/api/v1/reseller/overview') {
          return jsonResponse({
            reseller: acmeReseller,
            allocated: { accounts: 0, disk_mb: 0, bandwidth_mb: 0, databases: 0 },
            measured: { accounts: 0, disk_mb: 0, bandwidth_mb: 0, databases: 0 },
            active_accounts: 0,
            suspended_accounts: 0,
          });
        }
        if (url === '/api/v1/ui/manifest') return jsonResponse({ addons: [] });
        return jsonResponse({ title: 'Not Found', status: 404 }, 404);
      }),
    );

    // 1. end_user landing on "/" redirects to "/cpanel" without firing enterprise dashboard queries
    const r1 = render(<App queryClient={createQueryClient()} initialPath="/" />);
    await waitFor(() => {
      expect(window.location.pathname).toBe('/cpanel');
    });
    expect(await screen.findByRole('heading', { name: /cpanel workspace/i })).toBeInTheDocument();

    // Command Palette button is hidden and Ctrl+K does NOT open Command Palette
    expect(screen.queryByRole('button', { name: /open command palette/i })).not.toBeInTheDocument();
    fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    expect(screen.queryByRole('dialog', { name: 'Command Palette' })).not.toBeInTheDocument();
    r1.unmount();

    // 2. reseller navigating directly to legacy "/apps" redirects to "/reseller" with no /api/v1/apps calls
    activeSession = resellerSession;
    const r2 = render(<App queryClient={createQueryClient()} initialPath="/apps" />);
    await waitFor(() => {
      expect(window.location.pathname).toBe('/reseller');
    });
    expect(await screen.findByRole('heading', { name: /reseller portal/i })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /open command palette/i })).not.toBeInTheDocument();
    r2.unmount();

    // No legacy enterprise API calls were ever issued for either hosting persona
    const forbiddenEnterpriseCalls = requestedUrls.filter(
      (u) =>
        u.startsWith('/api/v1/apps') ||
        u.startsWith('/api/v1/nodes') ||
        u.startsWith('/api/v1/alerts') ||
        u.startsWith('/api/v1/zones'),
    );
    expect(forbiddenEnterpriseCalls).toEqual([]);
  });

  it('refetches fresh Reseller accounts when exiting cPanel SSO within 15s staleTime without firing stale-persona 403s', async () => {
    const user = userEvent.setup();
    const resellerSession: SessionResponse = {
      user_id: 'usr-acme',
      email: 'acme@example.com',
      username: 'acme',
      persona: 'reseller',
      auth_method: 'session',
      session_id: 'sess-acme',
      csrf_token: 'csrf-acme',
      expires_at: '2027-01-02T00:00:00Z',
    };
    const impersonatedAliceSession: SessionResponse = {
      user_id: 'usr-alice',
      email: 'alice@alicebrand.com',
      username: 'alice',
      persona: 'end_user',
      auth_method: 'session',
      session_id: 'sess-sso-1',
      csrf_token: 'csrf-sso-1',
      expires_at: '2027-01-01T01:00:00Z',
      impersonator_user_id: 'usr-acme',
      impersonated_reseller_id: 'res-acme',
      impersonated_account_id: 'acct-alice',
    };

    let currentSession: SessionResponse = resellerSession;
    let resellerAccountsListCalls = 0;
    let postSSOCookiePersona: 'reseller' | 'end_user' = 'reseller';
    const forbiddenCalls: string[] = [];

    const aliceAfterSSO: Account = {
      ...aliceAccount,
      contact_email: 'updated-during-sso@alicebrand.com',
    };

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = typeof input === 'string' ? input : input.toString();
        const method = (init?.method ?? 'GET').toUpperCase();

        if (url === '/api/v1/auth/session') return jsonResponse(currentSession);
        if (url === '/api/v1/ui/manifest') return jsonResponse({ addons: [] });

        if (url.startsWith('/api/v1/reseller/')) {
          if (postSSOCookiePersona !== 'reseller') {
            forbiddenCalls.push(`${method} ${url} (cookie=${postSSOCookiePersona})`);
            return jsonResponse({ title: 'Forbidden', status: 403 }, 403);
          }
          if (url === '/api/v1/reseller/overview') {
            return jsonResponse({
              reseller: acmeReseller,
              allocated: { accounts: 1, disk_mb: 5120, bandwidth_mb: 51200, databases: 5 },
              measured: { accounts: 1, disk_mb: 100, bandwidth_mb: 200, databases: 1 },
              active_accounts: 1,
              suspended_accounts: 0,
            } satisfies ResellerOverview);
          }
          if (url === '/api/v1/reseller/packages') return jsonResponse({ items: [starterPackage] });
          if (url === '/api/v1/reseller/accounts') {
            resellerAccountsListCalls += 1;
            // First fetch returns pre-SSO email; second fetch (after returning from SSO) returns updated email!
            return jsonResponse({
              items: [resellerAccountsListCalls === 1 ? aliceAccount : aliceAfterSSO],
            });
          }
          if (url === '/api/v1/reseller/accounts/acct-alice/sso' && method === 'POST') {
            postSSOCookiePersona = 'end_user';
            currentSession = impersonatedAliceSession;
            return jsonResponse({
              session_id: 'sess-sso-1',
              csrf_token: 'csrf-sso-1',
              expires_at: '2027-01-01T01:00:00Z',
              impersonator_user_id: 'usr-acme',
              impersonated_reseller_id: 'res-acme',
              impersonated_account_id: 'acct-alice',
              target_user_id: 'usr-alice',
              target_username: 'alice',
              persona: 'end_user',
              redirect_url: '/cpanel',
            });
          }
        }

        if (url.startsWith('/api/v1/cpanel/')) {
          if (postSSOCookiePersona !== 'end_user') {
            forbiddenCalls.push(`${method} ${url} (cookie=${postSSOCookiePersona})`);
            return jsonResponse({ title: 'Forbidden', status: 403 }, 403);
          }
          if (url === '/api/v1/cpanel/account') {
            return jsonResponse({
              ...aliceAccount,
              package: starterPackage,
              domains: [],
              gate: {
                account_id: aliceAccount.id,
                username: aliceAccount.username,
                linux_uid: aliceAccount.linux_uid,
                node_id: aliceAccount.node_id,
                is_reseller_self: false,
                package_id: starterPackage.id,
                status: 'active',
                suspended_by: '',
                features: defaultFeatureList.features,
                limits: starterPackage,
              },
              usage: {
                account_id: aliceAccount.id,
                fs_disk_bytes: 0,
                db_disk_bytes: 0,
                backup_disk_bytes: 0,
                inodes_used: 0,
                bandwidth_month: '2027-01',
                bandwidth_bytes: 0,
                over_disk_quota: false,
                measured_at: '2027-01-01T00:00:00Z',
              },
            } satisfies AccountDetail);
          }
          if (url === '/api/v1/cpanel/usage') {
            return jsonResponse({
              account_id: aliceAccount.id,
              username: aliceAccount.username,
              status: 'active',
              suspended_by: '',
              usage: {
                account_id: aliceAccount.id,
                fs_disk_bytes: 0,
                db_disk_bytes: 0,
                backup_disk_bytes: 0,
                inodes_used: 0,
                bandwidth_month: '2027-01',
                bandwidth_bytes: 0,
                over_disk_quota: false,
                measured_at: '2027-01-01T00:00:00Z',
              },
              limits: starterPackage,
              addon_domains_used: 0,
              subdomains_used: 0,
              aliases_used: 0,
              databases_used: 0,
              ftp_accounts_used: 0,
              cron_jobs_used: 0,
            } satisfies AccountUsageSummary);
          }
          if (url === '/api/v1/cpanel/domains') return jsonResponse({ items: [] });
        }

        if (url === '/api/v1/auth/sso/exit' && method === 'POST') {
          postSSOCookiePersona = 'reseller';
          currentSession = resellerSession;
          return jsonResponse({
            restored: true,
            csrf_token: 'csrf-reseller-2',
            persona: 'reseller',
            redirect_url: '/reseller/accounts',
          });
        }

        return jsonResponse({ title: 'Not Found', status: 404 }, 404);
      }),
    );

    const qc = createQueryClient();
    const view = render(<App queryClient={qc} initialPath="/reseller/accounts" />);

    // 1. Pre-SSO Reseller Accounts view renders initial contact_email
    expect(await screen.findByText('alice@example.com')).toBeInTheDocument();
    expect(resellerAccountsListCalls).toBe(1);

    // 2. Click Log in to cPanel -> switches to alice's cPanel with sticky ImpersonationBanner
    await user.click(screen.getByRole('button', { name: /log in to cpanel/i }));
    expect(await screen.findByRole('heading', { name: /cpanel workspace — alicebrand\.com/i })).toBeInTheDocument();
    expect(screen.getByTestId('impersonation-banner')).toBeInTheDocument();

    // 3. Exit SSO immediately (well within 15s staleTime!) -> returns to /reseller/accounts and MUST refetch fresh server state!
    await user.click(screen.getByRole('button', { name: /return to reseller portal/i }));
    expect(await screen.findByText('updated-during-sso@alicebrand.com')).toBeInTheDocument();
    expect(resellerAccountsListCalls).toBe(2);

    // Zero stale-cookie 403 cross-persona requests were ever issued!
    expect(forbiddenCalls).toEqual([]);
    view.unmount();
  });

  it('ResellerBrandingPage preserves existing branding fields (custom_css, primary_color, support_email) when saving', async () => {
    const user = userEvent.setup();
    let putBody: Record<string, unknown> | null = null;

    vi.stubGlobal(
      'fetch',
      vi.fn<typeof fetch>(async (input, init) => {
        const url = typeof input === 'string' ? input : input.toString();
        const method = init?.method ?? 'GET';

        if (url === '/api/v1/reseller/branding' && method === 'GET') {
          return jsonResponse({
            company_name: 'Acme Hosting',
            nameservers: ['ns1.acme.example', 'ns2.acme.example'],
            branding: {
              company_name: 'Acme Hosting',
              logo_url: 'https://cdn.acme.example/logo.svg',
              support_url: 'https://support.acme.example',
              suspended_html: '<p>Suspended</p>',
              bandwidth_exceeded_html: '<p>Bandwidth</p>',
              custom_css: '.brand-header { background: #102030; }',
              primary_color: '#1d4ed8',
              support_email: 'help@acme.example',
            },
          });
        }
        if (url === '/api/v1/reseller/branding' && method === 'PUT') {
          putBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
          return jsonResponse(putBody);
        }
        return jsonResponse({ title: 'Not Found', status: 404 }, 404);
      }),
    );

    renderWithProviders(<ResellerBrandingPage />);

    const companyInput = await screen.findByLabelText(/company name/i);
    await waitFor(() => {
      expect(companyInput).toHaveValue('Acme Hosting');
    });

    await user.clear(companyInput);
    await user.type(companyInput, 'Acme Cloud Pro');
    await user.click(screen.getByRole('button', { name: /save branding/i }));

    await waitFor(() => {
      expect(putBody).not.toBeNull();
    });
    expect(putBody).toMatchObject({
      company_name: 'Acme Cloud Pro',
      nameservers: ['ns1.acme.example', 'ns2.acme.example'],
      branding: {
        company_name: 'Acme Cloud Pro',
        logo_url: 'https://cdn.acme.example/logo.svg',
        support_url: 'https://support.acme.example',
        suspended_html: '<p>Suspended</p>',
        bandwidth_exceeded_html: '<p>Bandwidth</p>',
        custom_css: '.brand-header { background: #102030; }',
        primary_color: '#1d4ed8',
        support_email: 'help@acme.example',
      },
    });
  });

  it('ResellerAccountsPage selects available_nodes from reseller overview when allowed_node_ids is empty instead of hardcoded node-1', async () => {
    const user = userEvent.setup();
    let createdPayload: Record<string, unknown> | null = null;

    const unrestrictedReseller: Reseller = {
      ...acmeReseller,
      allowed_node_ids: [],
    };
    const overviewWithNodes: ResellerOverview = {
      reseller: unrestrictedReseller,
      allocated: { accounts: 0, disk_mb: 0, bandwidth_mb: 0, databases: 0 },
      measured: { accounts: 0, disk_mb: 0, bandwidth_mb: 0, databases: 0 },
      active_accounts: 0,
      suspended_accounts: 0,
      available_nodes: [
        { id: 'node_9de5e48c9979', name: 'vm-nano', status: 'online' },
        { id: 'node_secondary', name: 'eu-west-2', status: 'online' },
      ],
    } as ResellerOverview;

    vi.stubGlobal(
      'fetch',
      vi.fn<typeof fetch>(async (input, init) => {
        const url = typeof input === 'string' ? input : input.toString();
        const method = init?.method ?? 'GET';

        if (url === '/api/v1/reseller/accounts' && method === 'GET') {
          return jsonResponse({ items: [] });
        }
        if (url === '/api/v1/reseller/packages' && method === 'GET') {
          return jsonResponse({ items: [starterPackage] });
        }
        if (url === '/api/v1/reseller/overview' && method === 'GET') {
          return jsonResponse(overviewWithNodes);
        }
        if (url === '/api/v1/reseller/accounts' && method === 'POST') {
          createdPayload = JSON.parse(String(init?.body)) as Record<string, unknown>;
          return jsonResponse(
            {
              ...aliceAccount,
              username: String(createdPayload.username),
              primary_domain: String(createdPayload.primary_domain),
              node_id: String(createdPayload.node_id),
            },
            201,
          );
        }
        return jsonResponse({ title: 'Not Found', status: 404 }, 404);
      }),
    );

    renderWithProviders(<ResellerAccountsPage />);

    expect(await screen.findByRole('heading', { name: /hosting accounts/i })).toBeInTheDocument();
    await user.click(screen.getAllByRole('button', { name: /create account/i })[0]);
    const dialog = await screen.findByRole('dialog', { name: /create hosting account/i });

    // Target Node MUST be a <select> combobox pre-selected to the real server node (never 'node-1').
    const nodeSelect = within(dialog).getByRole('combobox', { name: /target node/i });
    expect(nodeSelect).toHaveValue('node_9de5e48c9979');
    expect(nodeSelect).not.toHaveValue('node-1');

    await user.type(within(dialog).getByLabelText(/^username$/i), 'waleed');
    await user.type(within(dialog).getByLabelText(/primary domain/i), 'awit.envaysoft.com');
    await user.type(within(dialog).getByLabelText(/contact email/i), 'waleed@awit.envaysoft.com');
    await user.type(within(dialog).getByLabelText(/^password$/i), 'WaleedPass!2027');
    await user.click(within(dialog).getByRole('button', { name: /^create account$/i }));

    await waitFor(() => {
      expect(createdPayload).not.toBeNull();
    });
    expect(createdPayload).toMatchObject({
      username: 'waleed',
      primary_domain: 'awit.envaysoft.com',
      node_id: 'node_9de5e48c9979',
      package_id: starterPackage.id,
    });
  });
});
