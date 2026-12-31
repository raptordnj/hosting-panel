import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClientProvider } from '@tanstack/react-query';
import { SiteSecurityView } from '../SiteSecurityView';
import { TwoFactorCard } from '../TwoFactorCard';
import { ServerSecurityPage } from '../ServerSecurityPage';
import { ServicesPage } from '../ServicesPage';
import { ToastProvider } from '../../../components/ui';
import { clearCsrfToken, setCsrfToken } from '../../../lib/api';
import { createQueryClient } from '../../../lib/queryClient';
import type { NodeInfo } from '../../../lib/types';
import type {
  Fail2BanStatus,
  FirewallRule,
  HostService,
  SiteRule,
  TOTPSetupResponse,
  TOTPStatus,
} from '../securityApi';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const sampleNode: NodeInfo = {
  id: 'node-1',
  name: 'edge-ubuntu-01',
  address: '10.0.0.10:9443',
  role: 'runtime',
  status: 'online',
  os_info: {
    hostname: 'edge-ubuntu-01',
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
    agent_version: '0.1.0',
  },
  cert_serial: '01ab',
  cert_fingerprint: 'sha256:node1',
  cert_expires_at: '2027-12-30T00:00:00Z',
  last_heartbeat_at: '2026-12-30T08:50:00Z',
  created_at: '2026-12-30T00:00:00Z',
  updated_at: '2026-12-30T08:50:00Z',
};

function renderWithProviders(ui: React.ReactElement) {
  const queryClient = createQueryClient();
  return render(
    <QueryClientProvider client={queryClient}>
      <ToastProvider>{ui}</ToastProvider>
    </QueryClientProvider>,
  );
}

describe('Security & Services Views', () => {
  beforeEach(() => {
    clearCsrfToken();
    setCsrfToken('test-csrf-token');
    vi.restoreAllMocks();
  });

  it('SiteSecurityView lists masked rules, adds Basic Auth and IP Deny rules, and deletes a rule', async () => {
    const user = userEvent.setup();
    let rules: SiteRule[] = [
      {
        id: 'sr_1',
        app_id: 'app-1',
        kind: 'ip_allow',
        path_prefix: '/admin',
        label: 'Office VPN',
        cidr: '203.0.113.0/24',
        masked_value: '203.0.113.0/24',
        enabled: true,
        created_at: '2026-12-30T08:00:00Z',
        updated_at: '2026-12-30T08:00:00Z',
      },
    ];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/apps/app-1/security/rules' && method === 'GET') {
        return jsonResponse({ app_id: 'app-1', rules });
      }
      if (url === '/api/v1/apps/app-1/security/rules' && method === 'POST') {
        const body = JSON.parse(String(init?.body));
        expect(init?.cache).toBe('no-store');
        if (body.kind === 'basic_auth') {
          expect(body).toEqual({
            kind: 'basic_auth',
            path_prefix: '/staging',
            username: 'qa_user',
            password: 'StrongPassword!42',
            label: 'QA Gate',
          });
          const created: SiteRule = {
            id: 'sr_2',
            app_id: 'app-1',
            kind: 'basic_auth',
            path_prefix: '/staging',
            username: 'qa_user',
            label: 'QA Gate',
            masked_value: 'qa_user:********',
            enabled: true,
            created_at: '2026-12-30T09:00:00Z',
            updated_at: '2026-12-30T09:00:00Z',
          };
          rules = [...rules, created];
          return jsonResponse(created, 201);
        }
        expect(body).toEqual({
          kind: 'ip_deny',
          path_prefix: '/',
          cidr: '198.51.100.77/32',
        });
        const created: SiteRule = {
          id: 'sr_3',
          app_id: 'app-1',
          kind: 'ip_deny',
          path_prefix: '/',
          cidr: '198.51.100.77/32',
          masked_value: '198.51.100.77/32',
          enabled: true,
          created_at: '2026-12-30T09:01:00Z',
          updated_at: '2026-12-30T09:01:00Z',
        };
        rules = [...rules, created];
        return jsonResponse(created, 201);
      }
      if (url === '/api/v1/apps/app-1/security/rules/sr_1' && method === 'DELETE') {
        rules = rules.filter((r) => r.id !== 'sr_1');
        return new Response(null, { status: 204 });
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    renderWithProviders(<SiteSecurityView appId="app-1" />);
    expect(await screen.findByText('203.0.113.0/24')).toBeInTheDocument();

    // Add Basic Auth rule
    await user.click(screen.getByRole('button', { name: /add security rule/i }));
    let drawer = screen.getByRole('dialog', { name: /add site security rule/i });
    const pathInput = within(drawer).getByLabelText(/path prefix/i);
    await user.clear(pathInput);
    await user.type(pathInput, '/staging');
    await user.type(within(drawer).getByLabelText(/username/i), 'qa_user');
    await user.type(within(drawer).getByLabelText(/password/i), 'StrongPassword!42');
    await user.type(within(drawer).getByLabelText(/label/i), 'QA Gate');
    await user.click(within(drawer).getByRole('button', { name: /add rule/i }));

    expect(await screen.findByText('qa_user:********')).toBeInTheDocument();
    expect(screen.queryByText('StrongPassword!42')).not.toBeInTheDocument();

    // Add IP Deny rule
    await user.click(screen.getByRole('button', { name: /add security rule/i }));
    drawer = screen.getByRole('dialog', { name: /add site security rule/i });
    await user.selectOptions(within(drawer).getByLabelText(/rule type/i), 'ip_deny');
    await user.type(within(drawer).getByLabelText(/ip address or cidr/i), '198.51.100.77/32');
    await user.click(within(drawer).getByRole('button', { name: /add rule/i }));
    expect(await screen.findByText('198.51.100.77/32')).toBeInTheDocument();

    // Delete first rule
    const row = screen.getByText('203.0.113.0/24').closest('tr')!;
    await user.click(within(row).getByRole('button', { name: /delete/i }));
    await waitFor(() => {
      expect(screen.queryByText('203.0.113.0/24')).not.toBeInTheDocument();
    });
  });

  it('TwoFactorCard runs setup wizard, verifies 6-digit TOTP code, and disables 2FA', async () => {
    const user = userEvent.setup();
    let status: TOTPStatus = {
      enabled: false,
      verified_at: null,
      recovery_codes_remaining: 0,
    };

    const setupResp: TOTPSetupResponse = {
      secret: 'JBSWY3DPEHPK3PXP',
      otpauth_uri: 'otpauth://totp/HoistPanel:admin@example.com?secret=JBSWY3DPEHPK3PXP&issuer=HoistPanel',
      recovery_codes: [
        'AAAA-1111',
        'BBBB-2222',
        'CCCC-3333',
        'DDDD-4444',
        'EEEE-5555',
        'FFFF-6666',
        'GGGG-7777',
        'HHHH-8888',
      ],
    };

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/auth/2fa/status' && method === 'GET') {
        expect(init?.cache).toBe('no-store');
        return jsonResponse(status);
      }
      if (url === '/api/v1/auth/2fa/setup' && method === 'POST') {
        expect(init?.cache).toBe('no-store');
        return jsonResponse(setupResp);
      }
      if (url === '/api/v1/auth/2fa/verify' && method === 'POST') {
        expect(JSON.parse(String(init?.body))).toEqual({ code: '654321' });
        status = {
          enabled: true,
          verified_at: '2026-12-30T09:05:00Z',
          recovery_codes_remaining: 8,
        };
        return jsonResponse(status);
      }
      if (url === '/api/v1/auth/2fa/disable' && method === 'POST') {
        expect(JSON.parse(String(init?.body))).toEqual({ code: '112233' });
        status = {
          enabled: false,
          verified_at: null,
          recovery_codes_remaining: 0,
        };
        return jsonResponse(status);
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    renderWithProviders(<TwoFactorCard />);
    expect(await screen.findByText(/currently disabled/i)).toBeInTheDocument();

    // Setup
    await user.click(screen.getByRole('button', { name: /set up 2fa/i }));
    expect(await screen.findByText('JBSWY3DPEHPK3PXP')).toBeInTheDocument();
    expect(screen.getByText(setupResp.otpauth_uri)).toBeInTheDocument();
    expect(screen.getByText('AAAA-1111')).toBeInTheDocument();
    expect(screen.getByText('HHHH-8888')).toBeInTheDocument();

    // Verify
    await user.type(screen.getByLabelText(/6-digit verification code/i), '654321');
    await user.click(screen.getByRole('button', { name: /verify & enable 2fa/i }));
    expect(await screen.findByText(/two-factor authentication is active/i)).toBeInTheDocument();

    // Disable
    await user.click(screen.getByRole('button', { name: /disable 2fa/i }));
    const disableModal = screen.getByRole('dialog', { name: /disable two-factor authentication/i });
    await user.type(within(disableModal).getByLabelText(/authenticator 6-digit code/i), '112233');
    await user.click(within(disableModal).getByRole('button', { name: /disable 2fa/i }));
    expect(await screen.findByText(/currently disabled/i)).toBeInTheDocument();
  });

  it('ServerSecurityPage manages UFW firewall rules, unbans Fail2Ban IPs, and embeds TwoFactorCard', async () => {
    const user = userEvent.setup();
    let fwRules: FirewallRule[] = [
      {
        id: 'fw_1',
        node_id: 'node-1',
        direction: 'in',
        action: 'allow',
        protocol: 'tcp',
        port_range: '443',
        source_cidr: 'Anywhere',
        comment: 'HTTPS',
        enabled: true,
        created_at: '2026-12-30T08:00:00Z',
        updated_at: '2026-12-30T08:00:00Z',
      },
    ];

    let f2b: Fail2BanStatus = {
      node_id: 'node-1',
      available: true,
      jails: [
        {
          name: 'sshd',
          currently_failed: 3,
          total_failed: 19,
          currently_banned: 1,
          total_banned: 5,
          banned_ips: ['203.0.113.99'],
        },
      ],
    };

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/nodes' && method === 'GET') {
        return jsonResponse({ nodes: [sampleNode] });
      }
      if (url === '/api/v1/nodes/node-1/firewall' && method === 'GET') {
        return jsonResponse({ node_id: 'node-1', rules: fwRules });
      }
      if (url === '/api/v1/nodes/node-1/firewall' && method === 'POST') {
        const body = JSON.parse(String(init?.body));
        expect(body).toEqual({
          direction: 'in',
          action: 'limit',
          protocol: 'tcp',
          port_range: '22',
          source_cidr: '10.0.0.0/8',
          comment: 'SSH rate limit',
        });
        const created: FirewallRule = {
          id: 'fw_2',
          node_id: 'node-1',
          ...body,
          enabled: true,
          created_at: '2026-12-30T09:00:00Z',
          updated_at: '2026-12-30T09:00:00Z',
        };
        fwRules = [...fwRules, created];
        return jsonResponse(created, 201);
      }
      if (url === '/api/v1/nodes/node-1/firewall/fw_1' && method === 'DELETE') {
        fwRules = fwRules.filter((r) => r.id !== 'fw_1');
        return new Response(null, { status: 204 });
      }
      if (url === '/api/v1/nodes/node-1/fail2ban' && method === 'GET') {
        expect(init?.cache).toBe('no-store');
        return jsonResponse(f2b);
      }
      if (url === '/api/v1/nodes/node-1/fail2ban/unban' && method === 'POST') {
        expect(JSON.parse(String(init?.body))).toEqual({
          jail: 'sshd',
          ip: '203.0.113.99',
        });
        f2b = {
          ...f2b,
          jails: [{ ...f2b.jails[0]!, currently_banned: 0, banned_ips: [] }],
        };
        return jsonResponse({
          node_id: 'node-1',
          jail: 'sshd',
          ip: '203.0.113.99',
          unbanned: true,
        });
      }
      if (url === '/api/v1/auth/2fa/status' && method === 'GET') {
        return jsonResponse({ enabled: false, verified_at: null, recovery_codes_remaining: 0 });
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    renderWithProviders(<ServerSecurityPage />);

    expect(await screen.findByText('443/tcp')).toBeInTheDocument();
    expect(await screen.findByText('203.0.113.99')).toBeInTheDocument();
    expect(screen.getByText(/panel two-factor authentication/i)).toBeInTheDocument();

    // Add firewall rule
    await user.click(screen.getByRole('button', { name: /add firewall rule/i }));
    const drawer = screen.getByRole('dialog', { name: /add ufw firewall rule/i });
    await user.selectOptions(within(drawer).getByLabelText(/^action$/i), 'limit');
    await user.type(within(drawer).getByLabelText(/port or port range/i), '22');
    const cidrInput = within(drawer).getByLabelText(/source cidr/i);
    await user.clear(cidrInput);
    await user.type(cidrInput, '10.0.0.0/8');
    await user.type(within(drawer).getByLabelText(/comment/i), 'SSH rate limit');
    await user.click(within(drawer).getByRole('button', { name: /apply rule/i }));
    expect(await screen.findByText('22/tcp')).toBeInTheDocument();

    // Unban Fail2Ban IP
    await user.click(screen.getByRole('button', { name: /unban 203\.0\.113\.99 from sshd/i }));
    await waitFor(() => {
      expect(screen.queryByText('203.0.113.99')).not.toBeInTheDocument();
    });

    // Delete fw_1
    const httpsRow = screen.getByText('443/tcp').closest('tr')!;
    await user.click(within(httpsRow).getByRole('button', { name: /delete/i }));
    await waitFor(() => {
      expect(screen.queryByText('443/tcp')).not.toBeInTheDocument();
    });
  });

  it('ServicesPage enforces capability guards, isolates per-service pending state, and filters uninstalled units cleanly', async () => {
    const user = userEvent.setup();
    let services: HostService[] = [
      {
        name: 'nginx',
        unit_name: 'nginx.service',
        load_state: 'loaded',
        unit_file_state: 'enabled',
        active_state: 'active',
        sub_state: 'running',
        main_pid: 1024,
        memory_current_bytes: 64 * 1024 * 1024,
        uptime_seconds: 90061, // 1d 1h 1m
        enabled: true,
        installed: true,
        can_reload: true,
        can_stop: false,
        protection_tier: 'control_plane',
        description: 'A high performance web server',
      },
      {
        name: 'fail2ban',
        unit_name: 'fail2ban.service',
        load_state: 'loaded',
        unit_file_state: 'enabled',
        active_state: 'active',
        sub_state: 'running',
        main_pid: 2048,
        memory_current_bytes: 12 * 1024 * 1024,
        uptime_seconds: 3600,
        enabled: true,
        installed: true,
        can_reload: false,
        can_stop: true,
        protection_tier: 'workload',
        description: 'Fail2Ban Service',
      },
      {
        name: 'valkey-server',
        unit_name: 'valkey-server.service',
        load_state: 'loaded',
        unit_file_state: 'disabled',
        active_state: 'failed',
        sub_state: 'failed',
        main_pid: 0,
        memory_current_bytes: 0,
        uptime_seconds: 0,
        enabled: false,
        installed: true,
        can_reload: true,
        can_stop: true,
        protection_tier: 'workload',
        description: 'Valkey Key-Value Store',
      },
      {
        name: 'php8.2-fpm',
        unit_name: 'php8.2-fpm.service',
        load_state: 'not-found',
        unit_file_state: '',
        active_state: 'inactive',
        sub_state: 'dead',
        main_pid: 0,
        memory_current_bytes: 0,
        uptime_seconds: 0,
        enabled: false,
        installed: false,
        can_reload: false,
        can_stop: false,
        protection_tier: 'workload',
        description: 'PHP 8.2 FastCGI Process Manager',
      },
    ];

    const calls: string[] = [];
    const resolvers: { nginx: (() => void) | null; fail2ban: (() => void) | null } = {
      nginx: null,
      fail2ban: null,
    };

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/nodes' && method === 'GET') {
        return jsonResponse({ nodes: [sampleNode] });
      }
      if (url === '/api/v1/nodes/node-1/services' && method === 'GET') {
        expect(init?.cache).toBe('no-store');
        return jsonResponse({ node_id: 'node-1', services });
      }
      const match = /^\/api\/v1\/nodes\/node-1\/services\/([^/]+)\/(start|stop|restart|reload)$/.exec(
        url,
      );
      if (match && method === 'POST') {
        expect(init?.cache).toBe('no-store');
        const [, svcName, action] = match;
        calls.push(`${svcName}:${action}`);
        if (svcName === 'nginx' && action === 'reload' && resolvers.nginx === null) {
          await new Promise<void>((resolve) => {
            resolvers.nginx = resolve;
          });
        }
        if (svcName === 'fail2ban' && action === 'restart' && resolvers.fail2ban === null) {
          await new Promise<void>((resolve) => {
            resolvers.fail2ban = resolve;
          });
        }
        services = services.map((s) =>
          s.name === svcName
            ? {
                ...s,
                active_state: action === 'stop' ? 'inactive' : 'active',
                sub_state: action === 'stop' ? 'dead' : 'running',
              }
            : s,
        );
        return jsonResponse({
          node_id: 'node-1',
          action,
          service: services.find((s) => s.name === svcName),
        });
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    renderWithProviders(<ServicesPage />);

    expect(await screen.findByText('nginx')).toBeInTheDocument();
    expect(screen.getByText('64 MB')).toBeInTheDocument();
    expect(screen.getByText('1d 1h 1m')).toBeInTheDocument();
    expect(screen.getByText('fail2ban')).toBeInTheDocument();

    // Uninstalled php8.2-fpm is hidden in default Installed view; failed valkey-server counts as 1 Stopped / Attention.
    expect(screen.queryByText('php8.2-fpm')).not.toBeInTheDocument();
    expect(screen.getByText('valkey-server')).toBeInTheDocument();
    expect(screen.getByText('Allowlisted Services').parentElement).toHaveTextContent('4');
    expect(screen.getByText('Stopped / Attention').parentElement).toHaveTextContent('1');

    // Capability guards: nginx Stop is disabled (protected control_plane) & Start is disabled (active).
    expect(screen.getByRole('button', { name: /^stop nginx$/i })).toBeDisabled();
    expect(screen.getByRole('button', { name: /^start nginx$/i })).toBeDisabled();
    expect(screen.getByRole('button', { name: /^restart nginx$/i })).toBeEnabled();
    expect(screen.getByRole('button', { name: /^reload nginx$/i })).toBeEnabled();
    // fail2ban is active: Start disabled, Stop & Restart enabled, Reload disabled (can_reload=false).
    expect(screen.getByRole('button', { name: /^start fail2ban$/i })).toBeDisabled();
    expect(screen.getByRole('button', { name: /^stop fail2ban$/i })).toBeEnabled();
    expect(screen.getByRole('button', { name: /^restart fail2ban$/i })).toBeEnabled();
    expect(screen.getByRole('button', { name: /^reload fail2ban$/i })).toBeDisabled();
    // valkey-server is failed/stopped: Start enabled, Stop/Restart/Reload disabled.
    expect(screen.getByRole('button', { name: /^start valkey-server$/i })).toBeEnabled();
    expect(screen.getByRole('button', { name: /^stop valkey-server$/i })).toBeDisabled();
    expect(screen.getByRole('button', { name: /^restart valkey-server$/i })).toBeDisabled();
    expect(screen.getByRole('button', { name: /^reload valkey-server$/i })).toBeDisabled();

    // Concurrent mutations on nginx + fail2ban must keep BOTH cards locked independently (zero clobbering).
    await user.click(screen.getByRole('button', { name: /^reload nginx$/i }));
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /^restart nginx$/i })).toBeDisabled();
    });
    await user.click(screen.getByRole('button', { name: /^restart fail2ban$/i }));
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /^stop fail2ban$/i })).toBeDisabled();
      expect(screen.getByRole('button', { name: /^restart nginx$/i })).toBeDisabled();
    });
    resolvers.nginx?.();
    resolvers.fail2ban?.();

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /^reload nginx$/i })).toBeEnabled();
      expect(screen.getByRole('button', { name: /^stop fail2ban$/i })).toBeEnabled();
    });

    // Stopping workload service fail2ban disables Stop, Restart & Reload and enables Start.
    await user.click(screen.getByRole('button', { name: /^stop fail2ban$/i }));
    await waitFor(() => {
      expect(calls).toEqual(['nginx:reload', 'fail2ban:restart', 'fail2ban:stop']);
      expect(screen.getByRole('button', { name: /^start fail2ban$/i })).toBeEnabled();
      expect(screen.getByRole('button', { name: /^stop fail2ban$/i })).toBeDisabled();
      expect(screen.getByRole('button', { name: /^restart fail2ban$/i })).toBeDisabled();
      expect(screen.getByRole('button', { name: /^reload fail2ban$/i })).toBeDisabled();
    });

    // Starting fail2ban returns it to active: Start disabled again, Stop & Restart enabled again.
    await user.click(screen.getByRole('button', { name: /^start fail2ban$/i }));
    await waitFor(() => {
      expect(calls).toEqual(['nginx:reload', 'fail2ban:restart', 'fail2ban:stop', 'fail2ban:start']);
      expect(screen.getByRole('button', { name: /^start fail2ban$/i })).toBeDisabled();
      expect(screen.getByRole('button', { name: /^stop fail2ban$/i })).toBeEnabled();
      expect(screen.getByRole('button', { name: /^restart fail2ban$/i })).toBeEnabled();
      expect(screen.getByRole('button', { name: /^reload fail2ban$/i })).toBeDisabled();
    });

    // Switching view filter to All (4) reveals uninstalled php8.2-fpm with all action buttons disabled.
    await user.click(screen.getByRole('button', { name: /^all \(4\)$/i }));
    expect(await screen.findByText('php8.2-fpm')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /^start php8\.2-fpm$/i })).toBeDisabled();
    expect(screen.getByRole('button', { name: /^stop php8\.2-fpm$/i })).toBeDisabled();
    expect(screen.getByRole('button', { name: /^restart php8\.2-fpm$/i })).toBeDisabled();
    expect(screen.getByRole('button', { name: /^reload php8\.2-fpm$/i })).toBeDisabled();
  });
});
