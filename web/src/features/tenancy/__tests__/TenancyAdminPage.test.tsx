import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClientProvider } from '@tanstack/react-query';
import { TenancyAdminPage } from '../TenancyAdminPage';
import { ScopeProvider } from '../../../lib/scope';
import { clearCsrfToken, setCsrfToken } from '../../../lib/api';
import { createQueryClient, queryKeys } from '../../../lib/queryClient';
import type { RoleBinding, Subzone, Zone } from '../../../lib/types';

function jsonResponse(body: unknown, status = 200, contentType = 'application/json'): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': contentType },
  });
}

const initialZone: Zone = {
  id: 'zone-1',
  slug: 'acme',
  name: 'Acme Production',
  status: 'active',
  allowed_domains: ['acme.example'],
  quota: { max_apps: 25, cpu_millicores: 8000, memory_mb: 16384, disk_gb: 200 },
  assigned_node_ids: ['node-1'],
  created_at: '2026-12-29T00:00:00Z',
  updated_at: '2026-12-29T00:00:00Z',
};

const initialSubzone: Subzone = {
  id: 'sub-1',
  zone_id: 'zone-1',
  slug: 'checkout',
  name: 'Checkout Services',
  status: 'active',
  allowed_domains: ['pay.acme.example'],
  quota: { max_apps: 5, cpu_millicores: 2000, memory_mb: 4096, disk_gb: 40 },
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

const subzoneBinding: RoleBinding = {
  id: 'rb-sub-1',
  user_id: 'u-dev',
  scope_type: 'subzone_only',
  zone_id: 'zone-1',
  subzone_id: 'sub-1',
  role: 'operator',
  created_at: '2026-12-29T00:00:00Z',
};

describe('TenancyAdminPage', () => {
  beforeEach(() => {
    clearCsrfToken();
    setCsrfToken('test-csrf-token');
    vi.restoreAllMocks();
  });

  it('denies access fail-closed for non-global_admin users (subzone_only never sees parent Zone settings)', () => {
    const queryClient = createQueryClient();
    render(
      <QueryClientProvider client={queryClient}>
        <ScopeProvider
          userId="u-dev"
          initialBindings={[subzoneBinding]}
          initialZones={[initialZone]}
          initialSubzones={[initialSubzone]}
        >
          <TenancyAdminPage />
        </ScopeProvider>
      </QueryClientProvider>,
    );

    expect(screen.getByRole('alert')).toHaveTextContent(/global_admin/i);
    expect(screen.queryByRole('button', { name: /create zone/i })).not.toBeInTheDocument();
    expect(screen.queryByText('Acme Production')).not.toBeInTheDocument();
  });

  it('creates Zone, creates Subzone with quotas, assigns 4-scope RoleBinding via Drawers, and revokes binding with immediate TanStack Query invalidation', async () => {
    let zonesList: Zone[] = [initialZone];
    let subzonesList: Subzone[] = [initialSubzone];
    let bindingsList: RoleBinding[] = [adminBinding, subzoneBinding];

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';

      if (url === '/api/v1/zones' && method === 'GET') {
        return jsonResponse({ items: zonesList });
      }
      if (url === '/api/v1/zones' && method === 'POST') {
        const body = JSON.parse(String(init?.body));
        const created: Zone = {
          id: 'zone-2',
          slug: body.slug,
          name: body.name,
          status: 'active',
          allowed_domains: body.allowed_domains,
          quota: body.quota,
          assigned_node_ids: body.assigned_node_ids,
          created_at: '2026-12-29T01:00:00Z',
          updated_at: '2026-12-29T01:00:00Z',
        };
        zonesList = [...zonesList, created];
        return jsonResponse(created, 201);
      }
      if (url === '/api/v1/zones/zone-1/subzones' && method === 'GET') {
        return jsonResponse({ items: subzonesList });
      }
      if (url === '/api/v1/zones/zone-1/subzones' && method === 'POST') {
        const body = JSON.parse(String(init?.body));
        const created: Subzone = {
          id: 'sub-2',
          zone_id: 'zone-1',
          slug: body.slug,
          name: body.name,
          status: 'active',
          allowed_domains: body.allowed_domains,
          quota: body.quota,
          created_at: '2026-12-29T01:00:00Z',
          updated_at: '2026-12-29T01:00:00Z',
        };
        subzonesList = [...subzonesList, created];
        return jsonResponse(created, 201);
      }
      if (url.startsWith('/api/v1/role-bindings') && method === 'GET') {
        return jsonResponse({ items: bindingsList });
      }
      if (url === '/api/v1/role-bindings' && method === 'POST') {
        const body = JSON.parse(String(init?.body));
        const created: RoleBinding = {
          id: 'rb-new',
          user_id: body.user_id,
          scope_type: body.scope_type,
          zone_id: body.zone_id ?? null,
          subzone_id: body.subzone_id ?? null,
          role: body.role,
          created_at: '2026-12-29T01:00:00Z',
        };
        bindingsList = [...bindingsList, created];
        return jsonResponse(created, 201);
      }
      if (url === '/api/v1/role-bindings/rb-sub-1' && method === 'DELETE') {
        bindingsList = bindingsList.filter((b) => b.id !== 'rb-sub-1');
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
        <ScopeProvider
          userId="u-admin"
          initialBindings={[adminBinding]}
          initialZones={[initialZone]}
          initialSubzones={[initialSubzone]}
        >
          <TenancyAdminPage />
        </ScopeProvider>
      </QueryClientProvider>,
    );

    expect(await screen.findByText('Acme Production')).toBeInTheDocument();
    expect(screen.getByText(/8 vCPU · 16 GB/i)).toBeInTheDocument();

    // 1. Create a Zone via Drawer
    await user.click(screen.getByRole('button', { name: /create zone/i }));
    const zoneDrawer = screen.getByRole('dialog', { name: /create zone/i });
    await user.type(within(zoneDrawer).getByLabelText(/zone slug/i), 'staging-z');
    await user.type(within(zoneDrawer).getByLabelText(/zone name/i), 'Staging Zone');
    await user.clear(within(zoneDrawer).getByLabelText(/max apps/i));
    await user.type(within(zoneDrawer).getByLabelText(/max apps/i), '12');
    await user.click(within(zoneDrawer).getByRole('button', { name: /create zone/i }));

    await waitFor(() => {
      expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: queryKeys.tenancy.zones });
    });
    expect(await screen.findByText('Staging Zone')).toBeInTheDocument();

    // 2. Create a Subzone via Drawer with hard-reservation quota inputs
    await user.click(screen.getByRole('button', { name: /create subzone/i }));
    const subzoneDrawer = screen.getByRole('dialog', { name: /create subzone/i });
    await user.type(within(subzoneDrawer).getByLabelText(/subzone slug/i), 'billing');
    await user.type(within(subzoneDrawer).getByLabelText(/subzone name/i), 'Billing Team');
    await user.clear(within(subzoneDrawer).getByLabelText(/max apps/i));
    await user.type(within(subzoneDrawer).getByLabelText(/max apps/i), '4');
    await user.clear(within(subzoneDrawer).getByLabelText(/cpu \(millicores\)/i));
    await user.type(within(subzoneDrawer).getByLabelText(/cpu \(millicores\)/i), '1500');
    await user.clear(within(subzoneDrawer).getByLabelText(/memory \(mb\)/i));
    await user.type(within(subzoneDrawer).getByLabelText(/memory \(mb\)/i), '2048');
    await user.clear(within(subzoneDrawer).getByLabelText(/disk \(gb\)/i));
    await user.type(within(subzoneDrawer).getByLabelText(/disk \(gb\)/i), '25');
    await user.click(within(subzoneDrawer).getByRole('button', { name: /create subzone/i }));

    await waitFor(() => {
      expect(invalidateSpy).toHaveBeenCalledWith({
        queryKey: queryKeys.tenancy.subzones('zone-1'),
      });
    });
    expect(await screen.findByText('Billing Team')).toBeInTheDocument();

    // 3. Assign composable 4-scope RoleBinding via Drawer (`zone_only` on zone-1)
    await user.click(screen.getByRole('button', { name: /assign role binding/i }));
    const rbacDrawer = screen.getByRole('dialog', { name: /assign role binding/i });
    await user.type(within(rbacDrawer).getByLabelText(/user id/i), 'u-ops');
    await user.selectOptions(within(rbacDrawer).getByLabelText(/scope type/i), 'zone_only');
    await user.selectOptions(within(rbacDrawer).getByLabelText(/role/i), 'operator');
    await user.click(within(rbacDrawer).getByRole('button', { name: /assign binding/i }));

    await waitFor(() => {
      expect(invalidateSpy).toHaveBeenCalledWith({
        queryKey: queryKeys.tenancy.roleBindings(),
      });
    });
    expect(await screen.findByText('u-ops')).toBeInTheDocument();

    // 4. Revoke an existing binding and verify immediate invalidation + CSRF header sent
    const revokeBtn = screen.getByRole('button', { name: /revoke binding rb-sub-1/i });
    await user.click(revokeBtn);

    await waitFor(() => {
      expect(screen.queryByRole('button', { name: /revoke binding rb-sub-1/i })).not.toBeInTheDocument();
    });

    const deleteCall = fetchMock.mock.calls.find(
      ([u, opts]) => u === '/api/v1/role-bindings/rb-sub-1' && opts?.method === 'DELETE',
    );
    expect(deleteCall).toBeDefined();
    expect(new Headers(deleteCall?.[1]?.headers).get('X-CSRF-Token')).toBe('test-csrf-token');
  });

  it('supports subzone_only role binding with Zone+Subzone selectors and displays RFC 9457 Quota Exceeded errors', async () => {
    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';

      if (url === '/api/v1/zones' && method === 'GET') {
        return jsonResponse({ items: [initialZone] });
      }
      if (url === '/api/v1/zones/zone-1/subzones' && method === 'GET') {
        return jsonResponse({ items: [initialSubzone] });
      }
      if (url === '/api/v1/zones/zone-1/subzones' && method === 'POST') {
        return jsonResponse(
          {
            type: 'about:blank',
            title: 'Quota Exceeded',
            status: 422,
            detail: 'hard-reserved subzone quotas exceed parent zone memory_mb',
          },
          422,
          'application/problem+json',
        );
      }
      if (url.startsWith('/api/v1/role-bindings') && method === 'GET') {
        return jsonResponse({ items: [adminBinding] });
      }
      if (url === '/api/v1/role-bindings' && method === 'POST') {
        const body = JSON.parse(String(init?.body));
        return jsonResponse(
          {
            id: 'rb-sub-assigned',
            user_id: body.user_id,
            scope_type: body.scope_type,
            zone_id: body.zone_id,
            subzone_id: body.subzone_id,
            role: body.role,
            created_at: '2026-12-29T02:00:00Z',
          },
          201,
        );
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
          initialBindings={[adminBinding]}
          initialZones={[initialZone]}
          initialSubzones={[initialSubzone]}
        >
          <TenancyAdminPage />
        </ScopeProvider>
      </QueryClientProvider>,
    );

    expect(await screen.findByText('Acme Production')).toBeInTheDocument();

    // Assign subzone_only binding via Drawer: verifies both zone_id and subzone_id are submitted
    await user.click(screen.getByRole('button', { name: /assign role binding/i }));
    const rbacDrawer = screen.getByRole('dialog', { name: /assign role binding/i });
    await user.type(within(rbacDrawer).getByLabelText(/user id/i), 'u-sub-member');
    await user.selectOptions(within(rbacDrawer).getByLabelText(/scope type/i), 'subzone_only');
    await waitFor(() => {
      expect(within(rbacDrawer).getByLabelText(/target subzone/i)).toHaveValue('sub-1');
    });
    await user.selectOptions(within(rbacDrawer).getByLabelText(/role/i), 'viewer');
    await user.click(within(rbacDrawer).getByRole('button', { name: /assign binding/i }));

    await waitFor(() => {
      const postRb = fetchMock.mock.calls.find(
        ([u, opts]) => u === '/api/v1/role-bindings' && opts?.method === 'POST',
      );
      expect(postRb).toBeDefined();
      expect(JSON.parse(String(postRb?.[1]?.body))).toEqual({
        user_id: 'u-sub-member',
        scope_type: 'subzone_only',
        zone_id: 'zone-1',
        subzone_id: 'sub-1',
        role: 'viewer',
      });
    });

    // Trigger 422 Quota Exceeded on Subzone creation via Drawer and verify ErrorBanner renders it
    await user.click(screen.getByRole('button', { name: /create subzone/i }));
    const subzoneDrawer = screen.getByRole('dialog', { name: /create subzone/i });
    await user.type(within(subzoneDrawer).getByLabelText(/subzone slug/i), 'oversized');
    await user.type(within(subzoneDrawer).getByLabelText(/subzone name/i), 'Oversized');
    await user.click(within(subzoneDrawer).getByRole('button', { name: /create subzone/i }));

    const alert = await within(subzoneDrawer).findByRole('alert');
    expect(alert).toHaveTextContent(/Quota Exceeded/i);
    expect(alert).toHaveTextContent(/exceed parent zone memory_mb/i);
  });
});
