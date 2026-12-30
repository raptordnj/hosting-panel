import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClientProvider } from '@tanstack/react-query';
import { NodesPage } from '../NodesPage';
import { ScopeProvider } from '../../../lib/scope';
import { clearCsrfToken, setCsrfToken } from '../../../lib/api';
import { createQueryClient, queryKeys } from '../../../lib/queryClient';
import type { DriftReport, NodeInfo, RoleBinding } from '../../../lib/types';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const adminBinding: RoleBinding = {
  id: 'rb-admin',
  user_id: 'u-admin',
  scope_type: 'global',
  role: 'global_admin',
  created_at: '2026-12-29T00:00:00Z',
};

const viewerBinding: RoleBinding = {
  id: 'rb-viewer',
  user_id: 'u-viewer',
  scope_type: 'zone_only',
  zone_id: 'zone-1',
  role: 'viewer',
  created_at: '2026-12-29T00:00:00Z',
};

const rockyNode: NodeInfo = {
  id: 'node-rocky-1',
  name: 'rocky-runtime-01',
  address: '10.0.2.20:9443',
  role: 'runtime',
  status: 'online',
  os_info: {
    hostname: 'rocky-runtime-01',
    os_id: 'rocky',
    os_version_id: '9.4',
    os_pretty_name: 'Rocky Linux 9.4',
    arch: 'amd64',
    kernel_version: '5.14.0',
    selinux_mode: 'enforcing',
    cgroup_version: 2,
    cpu_cores: 16,
    memory_total_bytes: 32 * 1024 ** 3,
    disk_total_bytes: 500 * 1024 ** 3,
    disk_free_bytes: 310 * 1024 ** 3,
    agent_version: '0.1.0',
  },
  cert_serial: '0a1b',
  cert_fingerprint: 'sha256:rocky',
  cert_expires_at: '2027-12-29T00:00:00Z',
  last_heartbeat_at: '2026-12-29T06:00:00Z',
  created_at: '2026-12-29T00:00:00Z',
  updated_at: '2026-12-29T06:00:00Z',
};

const driftReport: DriftReport = {
  id: 'drift-1',
  node_id: 'node-rocky-1',
  app_id: 'app-portal',
  drifted: true,
  checked_at: '2026-12-29T06:05:00Z',
  recorded_at: '2026-12-29T06:05:01Z',
  items: [
    {
      asset_type: 'nginx_config',
      path: '/etc/nginx/conf.d/platform-managed/app-portal.conf',
      drift_kind: 'CHECKSUM_MISMATCH',
      expected_value: 'sha256:aaa111',
      actual_value: 'sha256:bbb222',
    },
    {
      asset_type: 'secret_file',
      path: '/etc/platform/secrets/app-portal.env',
      drift_kind: 'PERMISSION_DRIFT',
      expected_value: '0640',
      actual_value: '0644',
    },
    {
      asset_type: 'systemd_unit',
      path: 'hosting-app-portal.service',
      drift_kind: 'UNIT_STATE_DRIFT',
      expected_value: 'active',
      actual_value: 'inactive',
    },
  ],
};

describe('NodesPage', () => {
  beforeEach(() => {
    clearCsrfToken();
    setCsrfToken('test-csrf-token');
    vi.restoreAllMocks();
  });

  it('denies access fail-closed for non-global_admin users', () => {
    const queryClient = createQueryClient();
    render(
      <QueryClientProvider client={queryClient}>
        <ScopeProvider
          userId="u-viewer"
          initialBindings={[viewerBinding]}
          initialZones={[]}
          initialSubzones={[]}
        >
          <NodesPage />
        </ScopeProvider>
      </QueryClientProvider>,
    );

    expect(screen.getByRole('alert')).toHaveTextContent(/global_admin/i);
    expect(screen.queryByRole('button', { name: /enroll node/i })).not.toBeInTheDocument();
  });

  it('renders node inventory, enrolls a build node via Drawer with immediate invalidation, and displays DRIFT_DETECTED reconciliation items', async () => {
    let nodes: NodeInfo[] = [rockyNode];

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';

      if (url === '/api/v1/nodes' && method === 'GET') {
        return jsonResponse({ nodes });
      }
      if (url === '/api/v1/nodes/node-rocky-1/drift' && method === 'GET') {
        expect(init?.cache).toBe('no-store');
        return jsonResponse({ reports: [driftReport] });
      }
      if (url === '/api/v1/nodes' && method === 'POST') {
        const body = JSON.parse(String(init?.body));
        const newNode: NodeInfo = {
          ...rockyNode,
          id: 'node-build-1',
          name: body.name,
          address: body.address,
          role: body.role,
          status: 'pending',
        };
        nodes = [...nodes, newNode];
        return jsonResponse(
          {
            node: newNode,
            cert_pem: '-----BEGIN CERTIFICATE-----',
            key_pem: '-----BEGIN PRIVATE KEY-----',
            ca_cert_pem: '-----BEGIN CERTIFICATE-----',
            serial_number: '99ff',
            fingerprint: 'sha256:newbuild',
            not_before: '2026-12-29T00:00:00Z',
            not_after: '2027-12-29T00:00:00Z',
          },
          201,
        );
      }
      if (url === '/api/v1/nodes/node-build-1/drift' && method === 'GET') {
        return jsonResponse({ reports: [] });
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
          <NodesPage />
        </ScopeProvider>
      </QueryClientProvider>,
    );

    // 1. Node inventory displays role, OS info, SELinux enforcing, heartbeat
    expect(await screen.findByText('rocky-runtime-01')).toBeInTheDocument();
    expect(screen.getByText('Runtime')).toBeInTheDocument();
    expect(screen.getByText(/Rocky Linux 9\.4/i)).toBeInTheDocument();
    expect(screen.getByText(/SELinux: enforcing/i)).toBeInTheDocument();

    // 2. Drift Reconciliation viewer shows DRIFT_DETECTED and checksum/permission/unit state items
    const driftSection = screen.getByRole('region', { name: /drift reconciliation reports/i });
    expect(await within(driftSection).findByText('DRIFT_DETECTED')).toBeInTheDocument();
    expect(within(driftSection).getByText('CHECKSUM_MISMATCH')).toBeInTheDocument();
    expect(within(driftSection).getByText('PERMISSION_DRIFT')).toBeInTheDocument();
    expect(within(driftSection).getByText('UNIT_STATE_DRIFT')).toBeInTheDocument();
    expect(
      within(driftSection).getByText('/etc/platform/secrets/app-portal.env'),
    ).toBeInTheDocument();

    // 3. Enroll a new build node via Drawer
    await user.click(screen.getByRole('button', { name: /enroll node/i }));
    const enrollDrawer = screen.getByRole('dialog', { name: /enroll linux node/i });
    await user.type(within(enrollDrawer).getByLabelText(/node name/i), 'sdk-builder-01');
    await user.type(within(enrollDrawer).getByLabelText(/grpc address/i), '10.0.2.50:9443');
    await user.selectOptions(within(enrollDrawer).getByLabelText(/node role/i), 'build');
    await user.click(within(enrollDrawer).getByRole('button', { name: /enroll node/i }));

    await waitFor(() => {
      expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: queryKeys.nodes.all });
    });
    expect(await screen.findByText(/mTLS Bootstrap Bundle Issued/i)).toBeInTheDocument();
    expect(screen.getByText('sdk-builder-01')).toBeInTheDocument();
  });
});
