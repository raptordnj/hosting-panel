import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClientProvider } from '@tanstack/react-query';
import { RuntimesPage } from '../RuntimesPage';
import { ScopeProvider } from '../../../lib/scope';
import { clearCsrfToken, setCsrfToken } from '../../../lib/api';
import { createQueryClient, queryKeys } from '../../../lib/queryClient';
import type {
  CompatibilityMatrixSnapshot,
  InstalledVersion,
  NodeInfo,
  RoleBinding,
} from '../../../lib/types';

function jsonResponse(body: unknown, status = 200, contentType = 'application/json'): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': contentType },
  });
}

const adminBinding: RoleBinding = {
  id: 'rb-admin',
  user_id: 'u-admin',
  scope_type: 'global',
  role: 'global_admin',
  created_at: '2026-12-29T00:00:00Z',
};

const operatorBinding: RoleBinding = {
  id: 'rb-op',
  user_id: 'u-op',
  scope_type: 'zone_only',
  zone_id: 'zone-1',
  role: 'operator',
  created_at: '2026-12-29T00:00:00Z',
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
    agent_version: '0.1.0',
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
      provider_id: 'php',
      distro_id: 'ubuntu',
      distro_version: '22.04',
      arch: 'amd64',
      support: 'tier1',
      support_tier: 'verified',
      gates_passed: 15,
      min_version: '8.2',
    },
    {
      provider_id: 'php',
      distro_id: 'ubuntu',
      distro_version: '24.04',
      arch: 'amd64',
      support: 'tier1',
      support_tier: 'verified',
      gates_passed: 15,
      min_version: '8.3',
    },
    {
      provider_id: 'nodejs',
      distro_id: 'debian',
      distro_version: '12',
      arch: 'amd64',
      support: 'tier1',
      support_tier: 'degraded',
      gates_passed: 14,
      min_version: '20.0',
    },
    {
      provider_id: 'dotnet',
      distro_id: 'rocky',
      distro_version: '9',
      arch: 'amd64',
      support: 'tier2',
      support_tier: 'experimental',
      gates_passed: 12,
      min_version: '8.0',
    },
  ],
};

describe('RuntimesPage', () => {
  beforeEach(() => {
    clearCsrfToken();
    setCsrfToken('test-csrf-token');
    vi.restoreAllMocks();
  });

  it('denies access fail-closed for non-global_admin callers', () => {
    const queryClient = createQueryClient();
    render(
      <QueryClientProvider client={queryClient}>
        <ScopeProvider
          userId="u-op"
          initialBindings={[operatorBinding]}
          initialZones={[]}
          initialSubzones={[]}
        >
          <RuntimesPage />
        </ScopeProvider>
      </QueryClientProvider>,
    );

    expect(screen.getByRole('alert')).toHaveTextContent(/global_admin/i);
    expect(screen.queryByRole('button', { name: /install runtime/i })).not.toBeInTheDocument();
  });

  it('renders 15-gate compatibility matrix, installs runtime version via Drawer, and displays actionable 409 Conflict ErrRuntimeInUse blocking-app banner on uninstall', async () => {
    let installed: InstalledVersion[] = [
      {
        provider_id: 'nodejs',
        version: '20.18.0',
        binary_path: '/opt/runtimes/node/20.18.0/bin/node',
        is_default: true,
      },
    ];

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';

      if (url === '/api/v1/nodes' && method === 'GET') {
        return jsonResponse({ nodes: [sampleNode] });
      }
      if (url === '/api/v1/runtimes/matrix' && method === 'GET') {
        return jsonResponse(matrixSnapshot);
      }
      if (url === '/api/v1/nodes/node-1/runtimes' && method === 'GET') {
        return jsonResponse({
          node_id: 'node-1',
          versions: installed,
          fetched_at: '2026-12-29T06:00:00Z',
        });
      }
      if (url === '/api/v1/nodes/node-1/runtimes' && method === 'POST') {
        const body = JSON.parse(String(init?.body));
        installed = [
          ...installed,
          {
            provider_id: body.provider_id,
            version: body.version,
            binary_path: `/opt/runtimes/${body.provider_id}/${body.version}/bin`,
            is_default: Boolean(body.options?.set_default),
          },
        ];
        return jsonResponse(
          {
            provider_id: body.provider_id,
            version: body.version,
            binary_path: `/opt/runtimes/${body.provider_id}/${body.version}/bin`,
            installed_at: '2026-12-29T06:05:00Z',
          },
          201,
        );
      }
      if (url.startsWith('/api/v1/nodes/node-1/runtimes?') && method === 'DELETE') {
        return jsonResponse(
          {
            type: 'about:blank',
            title: 'Conflict',
            status: 409,
            detail:
              'runtimes: runtime version is in use by dependent applications: nodejs 20.18.0 on node-1 blocked by [app-checkout, app-web]',
          },
          409,
          'application/problem+json',
        );
      }
      return jsonResponse({ type: 'about:blank', title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    const queryClient = createQueryClient();
    const invalidateSpy = vi.spyOn(queryClient, 'invalidateQueries');
    const user = userEvent.setup();

    render(
      <QueryClientProvider client={queryClient}>
        <ScopeProvider
          userId="u-admin"
          initialBindings={[adminBinding]}
          initialZones={[]}
          initialSubzones={[]}
        >
          <RuntimesPage />
        </ScopeProvider>
      </QueryClientProvider>,
    );

    // 1. Verify 15-gate matrix headers & statuses
    const matrixSection = await screen.findByRole('region', {
      name: /15-gate distro compatibility matrix/i,
    });
    expect(within(matrixSection).getByText('Ubuntu 22.04 LTS')).toBeInTheDocument();
    expect(within(matrixSection).getByText('Ubuntu 24.04 LTS')).toBeInTheDocument();
    expect(within(matrixSection).getByText('Debian 12')).toBeInTheDocument();
    expect(within(matrixSection).getByText('Rocky Linux 9')).toBeInTheDocument();
    expect((await within(matrixSection).findAllByText('Verified')).length).toBeGreaterThanOrEqual(2);
    expect(within(matrixSection).getByText('Degraded')).toBeInTheDocument();
    expect(within(matrixSection).getAllByText('Experimental').length).toBeGreaterThanOrEqual(1);

    // 2. Install a new runtime version via Drawer
    expect(await screen.findByText('20.18.0')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /install runtime/i }));
    const installDrawer = screen.getByRole('dialog', { name: /install or upgrade runtime/i });
    await user.selectOptions(within(installDrawer).getByLabelText(/runtime provider/i), 'php');
    await user.type(within(installDrawer).getByLabelText(/^version$/i), '8.3.14');
    await user.click(within(installDrawer).getByRole('button', { name: /install runtime version/i }));

    await waitFor(() => {
      expect(invalidateSpy).toHaveBeenCalledWith({
        queryKey: queryKeys.runtimes.installed('node-1'),
      });
    });
    expect(await screen.findByText('8.3.14')).toBeInTheDocument();

    // 3. Attempt uninstall of in-use nodejs 20.18.0 -> displays 409 Conflict ErrRuntimeInUse blocking-app banner
    await user.click(screen.getByRole('button', { name: /uninstall nodejs 20\.18\.0/i }));
    const banner = await screen.findByTestId('runtime-in-use-banner');
    expect(banner).toHaveTextContent(/ErrRuntimeInUse/i);
    expect(banner).toHaveTextContent(/HTTP 409 Conflict/i);
    expect(banner).toHaveTextContent('app-checkout');
    expect(banner).toHaveTextContent('app-web');
  });

  it('supports selecting ASP.NET Core .NET 10.0.16 via quick-pick chip and Include .NET SDK option in Drawer', async () => {
    const user = userEvent.setup();
    let capturedBody: Record<string, unknown> | null = null;

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';

      if (url === '/api/v1/nodes' && method === 'GET') {
        return jsonResponse({ nodes: [sampleNode] });
      }
      if (url === '/api/v1/runtimes/matrix' && method === 'GET') {
        return jsonResponse(matrixSnapshot);
      }
      if (url.startsWith('/api/v1/runtimes/available') && method === 'GET') {
        return jsonResponse({
          versions: [
            { provider_id: 'dotnet', version: '10.0.16', channel: 'lts', lts: true },
            { provider_id: 'dotnet', version: '10.0.405', channel: 'lts', lts: true },
          ],
        });
      }
      if (url === '/api/v1/nodes/node-1/runtimes' && method === 'GET') {
        return jsonResponse({ node_id: 'node-1', versions: [], fetched_at: '2026-12-29T06:00:00Z' });
      }
      if (url === '/api/v1/nodes/node-1/runtimes' && method === 'POST') {
        capturedBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        return jsonResponse(
          {
            provider_id: 'dotnet',
            version: '10.0.16',
            binary_path: '/opt/runtimes/dotnet/10.0.16/sdk/dotnet',
            installed_at: '2026-12-29T06:01:00Z',
          },
          201,
        );
      }
      return jsonResponse({ detail: 'not found' }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    const queryClient = createQueryClient();
    render(
      <QueryClientProvider client={queryClient}>
        <ScopeProvider
          userId="u-admin"
          initialBindings={[adminBinding]}
          initialZones={[]}
          initialSubzones={[]}
        >
          <RuntimesPage />
        </ScopeProvider>
      </QueryClientProvider>,
    );

    const installTrigger = await screen.findAllByRole('button', { name: /install runtime/i });
    await waitFor(() => {
      expect(installTrigger[0]).toBeEnabled();
    });
    await user.click(installTrigger[0]);

    const installDrawer = screen.getByRole('dialog', { name: /install or upgrade runtime/i });
    await user.selectOptions(within(installDrawer).getByLabelText(/runtime provider/i), 'dotnet');
    const chip = await within(installDrawer).findByRole('button', { name: /10\.0\.16/i });
    await user.click(chip);
    await user.click(within(installDrawer).getByLabelText(/include \.net sdk/i));
    await user.click(within(installDrawer).getByRole('button', { name: /install runtime version/i }));

    await waitFor(() => {
      expect(capturedBody).not.toBeNull();
    });
    expect(capturedBody).toMatchObject({
      provider_id: 'dotnet',
      version: '10.0.16',
      options: {
        include_sdk: true,
      },
    });
  });
});
