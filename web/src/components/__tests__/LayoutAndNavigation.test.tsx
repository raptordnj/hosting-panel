import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClientProvider } from '@tanstack/react-query';
import { Layout } from '../Layout';
import { ScopeSwitcher } from '../ScopeSwitcher';
import { ErrorBanner } from '../ErrorBanner';
import { StatusBadge } from '../StatusBadge';
import { CommandPalette } from '../ui/CommandPalette';
import { ApiError, clearCsrfToken, setCsrfToken } from '../../lib/api';
import { createQueryClient } from '../../lib/queryClient';
import { ScopeProvider, useScope } from '../../lib/scope';
import { ThemeProvider } from '../../lib/theme';
import type { AppSpec, RoleBinding, SessionResponse, Subzone, Zone } from '../../lib/types';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const zoneAlpha: Zone = {
  id: 'zone-alpha',
  slug: 'alpha',
  name: 'Alpha Prod',
  status: 'active',
  allowed_domains: ['alpha.example'],
  quota: { max_apps: 20, cpu_millicores: 8000, memory_mb: 16384, disk_gb: 200 },
  created_at: '2026-12-29T00:00:00Z',
  updated_at: '2026-12-29T00:00:00Z',
};

const zoneBeta: Zone = {
  id: 'zone-beta',
  slug: 'beta',
  name: 'Beta Staging',
  status: 'active',
  allowed_domains: ['beta.example'],
  quota: { max_apps: 10, cpu_millicores: 4000, memory_mb: 8192, disk_gb: 100 },
  created_at: '2026-12-29T00:00:00Z',
  updated_at: '2026-12-29T00:00:00Z',
};

const subzoneBilling: Subzone = {
  id: 'sub-billing',
  zone_id: 'zone-alpha',
  slug: 'billing',
  name: 'Billing',
  status: 'active',
  quota: { max_apps: 5, cpu_millicores: 2000, memory_mb: 4096, disk_gb: 50 },
  created_at: '2026-12-29T00:00:00Z',
  updated_at: '2026-12-29T00:00:00Z',
};

const sampleApps: AppSpec[] = [
  {
    id: 'app-web',
    name: 'Marketing Web',
    slug: 'marketing-web',
    zone_id: 'zone-alpha',
    subzone_id: null,
    provider_id: 'nodejs',
    runtime_version: '22.14.0',
    migration_policy: 'MANUAL_ONLY',
    status: 'active',
    primary_domain: 'www.alpha.example',
    resources: { cpu_millicores: 500, memory_mb: 512, disk_gb: 10, tasks_max: 128 },
    created_at: '2026-12-29T00:00:00Z',
    updated_at: '2026-12-29T00:00:00Z',
  },
  {
    id: 'app-billing',
    name: 'Billing Worker',
    slug: 'billing-worker',
    zone_id: 'zone-alpha',
    subzone_id: 'sub-billing',
    provider_id: 'python',
    runtime_version: '3.12',
    migration_policy: 'MANUAL_ONLY',
    status: 'active',
    primary_domain: 'billing.alpha.example',
    resources: { cpu_millicores: 500, memory_mb: 512, disk_gb: 10, tasks_max: 128 },
    created_at: '2026-12-29T00:00:00Z',
    updated_at: '2026-12-29T00:00:00Z',
  },
];

const adminSession: SessionResponse = {
  user_id: 'u-admin',
  email: 'admin@alpha.example',
  auth_method: 'session',
  role_bindings: [
    {
      id: 'rb-admin',
      user_id: 'u-admin',
      scope_type: 'global',
      role: 'global_admin',
      created_at: '2026-12-29T00:00:00Z',
    },
  ],
};

const zoneOnlyBinding: RoleBinding = {
  id: 'rb-zo',
  user_id: 'u-ops',
  scope_type: 'zone_only',
  zone_id: 'zone-alpha',
  role: 'operator',
  created_at: '2026-12-29T00:00:00Z',
};

const zoneOnlyBetaBinding: RoleBinding = {
  id: 'rb-zo-beta',
  user_id: 'u-ops',
  scope_type: 'zone_only',
  zone_id: 'zone-beta',
  role: 'operator',
  created_at: '2026-12-29T00:00:00Z',
};

function ScopeReadout() {
  const { activeScope } = useScope();
  return <div data-testid="active-scope-json">{JSON.stringify(activeScope)}</div>;
}

describe('Layout, ScopeSwitcher, CommandPalette, ErrorBanner & StatusBadge', () => {
  beforeEach(() => {
    window.localStorage.clear();
    clearCsrfToken();
    setCsrfToken('test-csrf-token');
    vi.restoreAllMocks();
  });

  it('Layout renders 5-item calm sidebar, collapsible Server sub-nav, breadcrumbs, Ctrl+K CommandPalette, sidebar collapse, human role label, and sign out', async () => {
    const user = userEvent.setup();
    const onNavigate = vi.fn();
    const onNavigatePath = vi.fn();
    let logoutCalled = false;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url === '/api/v1/apps') {
        return jsonResponse({ items: sampleApps });
      }
      if (url === '/api/v1/auth/logout' && init?.method === 'POST') {
        expect(new Headers(init.headers).get('X-CSRF-Token')).toBe('test-csrf-token');
        logoutCalled = true;
        return new Response(null, { status: 204 });
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    const queryClient = createQueryClient();

    render(
      <ThemeProvider initialTheme="light">
        <QueryClientProvider client={queryClient}>
          <ScopeProvider
            userId={adminSession.user_id}
            initialBindings={adminSession.role_bindings}
            initialZones={[zoneAlpha]}
            initialSubzones={[subzoneBilling]}
          >
            <Layout
              session={adminSession}
              activeRoute="apps"
              breadcrumbs={[
                { label: 'Sites', path: '/apps' },
                { label: 'Marketing Web' },
              ]}
              onNavigate={onNavigate}
              onNavigatePath={onNavigatePath}
            >
              <div>Workspace Body</div>
            </Layout>
          </ScopeProvider>
        </QueryClientProvider>
      </ThemeProvider>,
    );

    // 5-item calm sidebar + New Site CTA + collapsible Server sub-nav for admins
    const primaryNav = screen.getByRole('navigation', { name: 'Primary' });
    expect(within(primaryNav).getByRole('button', { name: 'Overview' })).toBeInTheDocument();
    expect(within(primaryNav).getByRole('button', { name: 'Sites' })).toHaveAttribute(
      'aria-current',
      'page',
    );
    expect(within(primaryNav).getByRole('button', { name: 'New Site' })).toBeInTheDocument();
    expect(within(primaryNav).getByRole('button', { name: 'Monitoring' })).toBeInTheDocument();
    expect(within(primaryNav).getByRole('button', { name: 'Activity' })).toBeInTheDocument();
    expect(within(primaryNav).getByRole('button', { name: 'Server' })).toHaveAttribute(
      'aria-expanded',
      'true',
    );
    expect(within(primaryNav).getByRole('button', { name: 'Nodes' })).toBeInTheDocument();
    expect(within(primaryNav).getByRole('button', { name: 'Runtimes' })).toBeInTheDocument();
    expect(within(primaryNav).getByRole('button', { name: 'Services' })).toBeInTheDocument();
    expect(within(primaryNav).getByRole('button', { name: 'Security' })).toBeInTheDocument();
    expect(within(primaryNav).getByRole('button', { name: 'Zones & Access' })).toBeInTheDocument();
    expect(screen.getByText('Workspace Body')).toBeInTheDocument();

    // Human-readable role label in footer
    expect(screen.getByText('Administrator')).toBeInTheDocument();

    // Collapsing & re-expanding Server group
    await user.click(within(primaryNav).getByRole('button', { name: 'Server' }));
    expect(within(primaryNav).queryByRole('button', { name: 'Nodes' })).not.toBeInTheDocument();
    await user.click(within(primaryNav).getByRole('button', { name: 'Server' }));
    expect(within(primaryNav).getByRole('button', { name: 'Nodes' })).toBeInTheDocument();

    // Custom breadcrumbs render and clickable ancestor calls onNavigatePath
    const breadcrumbNav = screen.getByRole('navigation', { name: 'Breadcrumb' });
    expect(within(breadcrumbNav).getByRole('heading', { name: 'Marketing Web' })).toBeInTheDocument();
    await user.click(within(breadcrumbNav).getByRole('button', { name: 'Sites' }));
    expect(onNavigatePath).toHaveBeenCalledWith('/apps');

    // Clicking sidebar items calls onNavigate
    await user.click(within(primaryNav).getByRole('button', { name: 'New Site' }));
    expect(onNavigate).toHaveBeenCalledWith('wizard');
    await user.click(within(primaryNav).getByRole('button', { name: 'Monitoring' }));
    expect(onNavigate).toHaveBeenCalledWith('observability');

    // Collapse & expand sidebar persists in localStorage
    await user.click(screen.getByRole('button', { name: 'Collapse sidebar' }));
    expect(window.localStorage.getItem('hosting-panel:sidebar-collapsed')).toBe('true');
    expect(screen.getByRole('button', { name: 'Expand sidebar' })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Expand sidebar' }));
    expect(window.localStorage.getItem('hosting-panel:sidebar-collapsed')).toBe('false');

    // Global Ctrl+K opens CommandPalette, Escape closes it
    fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    const palette = await screen.findByRole('dialog', { name: 'Command Palette' });
    expect(await within(palette).findByText('Marketing Web')).toBeInTheDocument();

    const searchInput = within(palette).getByLabelText(/search apps, routes, and actions/i);
    fireEvent.keyDown(searchInput, { key: 'Escape' });
    await waitFor(() => {
      expect(screen.queryByRole('dialog', { name: 'Command Palette' })).not.toBeInTheDocument();
    });

    // Sign Out submits logout mutation
    await user.click(screen.getByRole('button', { name: 'Sign Out' }));
    await waitFor(() => {
      expect(logoutCalled).toBe(true);
    });
  });

  it('Layout hides Server admin group for non-admin scoped users and displays Team Member label', () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(jsonResponse({ items: sampleApps }));
    const queryClient = createQueryClient();

    const scopedSession: SessionResponse = {
      user_id: 'u-ops',
      email: 'ops@alpha.example',
      auth_method: 'session',
      role_bindings: [zoneOnlyBinding],
    };

    render(
      <ThemeProvider initialTheme="light">
        <QueryClientProvider client={queryClient}>
          <ScopeProvider
            userId={scopedSession.user_id}
            initialBindings={[zoneOnlyBinding]}
            initialZones={[zoneAlpha]}
            initialSubzones={[subzoneBilling]}
          >
            <Layout session={scopedSession} activeRoute="dashboard" onNavigate={vi.fn()}>
              <div>Scoped View</div>
            </Layout>
          </ScopeProvider>
        </QueryClientProvider>
      </ThemeProvider>,
    );

    const primaryNav = screen.getByRole('navigation', { name: 'Primary' });
    expect(within(primaryNav).getByRole('button', { name: 'Sites' })).toBeInTheDocument();
    expect(within(primaryNav).queryByRole('button', { name: 'Server' })).not.toBeInTheDocument();
    expect(within(primaryNav).queryByRole('button', { name: 'Runtimes' })).not.toBeInTheDocument();
    expect(within(primaryNav).queryByRole('button', { name: 'Nodes' })).not.toBeInTheDocument();
    expect(within(primaryNav).queryByRole('button', { name: 'Zones & Access' })).not.toBeInTheDocument();
    expect(screen.getByText('Team Member')).toBeInTheDocument();
  });

  it('ScopeSwitcher auto-hides for single-zone users without subzones, switches scopes when multiple exist, and enforces zone_only isolation', async () => {
    const user = userEvent.setup();
    const queryClient = createQueryClient();

    // Auto-hidden when user has <= 1 visible zone and 0 visible subzones
    const { rerender } = render(
      <QueryClientProvider client={queryClient}>
        <ScopeProvider
          userId="u-single"
          initialBindings={adminSession.role_bindings}
          initialZones={[zoneAlpha]}
          initialSubzones={[]}
        >
          <ScopeSwitcher />
          <ScopeReadout />
        </ScopeProvider>
      </QueryClientProvider>,
    );

    expect(screen.queryByLabelText('Active Scope')).not.toBeInTheDocument();

    // Visible when subzones exist (admin sees Global, Zone Cascade, Subzone)
    rerender(
      <QueryClientProvider client={queryClient}>
        <ScopeProvider
          userId="u-admin"
          initialBindings={adminSession.role_bindings}
          initialZones={[zoneAlpha]}
          initialSubzones={[subzoneBilling]}
        >
          <ScopeSwitcher />
          <ScopeReadout />
        </ScopeProvider>
      </QueryClientProvider>,
    );

    const select = screen.getByLabelText('Active Scope') as HTMLSelectElement;
    expect(select.value).toBe('all');
    expect(screen.getByRole('option', { name: 'All Scopes (Global)' })).toBeInTheDocument();
    expect(screen.getByRole('option', { name: 'Zone: Alpha Prod (Cascade)' })).toBeInTheDocument();
    expect(screen.getByRole('option', { name: 'Subzone: Billing (billing)' })).toBeInTheDocument();

    await user.selectOptions(select, 'zone:zone-alpha:cascade');
    expect(screen.getByTestId('active-scope-json')).toHaveTextContent(
      JSON.stringify({ kind: 'zone', zoneId: 'zone-alpha', mode: 'cascade' }),
    );

    await user.selectOptions(select, 'subzone:zone-alpha:sub-billing');
    expect(screen.getByTestId('active-scope-json')).toHaveTextContent(
      JSON.stringify({ kind: 'subzone', zoneId: 'zone-alpha', subzoneId: 'sub-billing' }),
    );

    // Rerender with multi-zone zone_only user: visible (2 zones), no All Scopes, Direct Only label, and NO child subzone leaked
    rerender(
      <QueryClientProvider client={queryClient}>
        <ScopeProvider
          userId="u-ops"
          initialBindings={[zoneOnlyBinding, zoneOnlyBetaBinding]}
          initialZones={[zoneAlpha, zoneBeta]}
          initialSubzones={[subzoneBilling]}
        >
          <ScopeSwitcher />
          <ScopeReadout />
        </ScopeProvider>
      </QueryClientProvider>,
    );

    const scopedSelect = screen.getByLabelText('Active Scope') as HTMLSelectElement;
    expect(scopedSelect.value).toBe('zone:zone-alpha:direct_only');
    expect(screen.queryByRole('option', { name: /All Scopes/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('option', { name: /Billing/i })).not.toBeInTheDocument();
    expect(
      screen.getByRole('option', { name: 'Zone: Alpha Prod (Direct Only)' }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole('option', { name: 'Zone: Beta Staging (Direct Only)' }),
    ).toBeInTheDocument();

    // No assigned scopes state
    rerender(
      <QueryClientProvider client={queryClient}>
        <ScopeProvider
          userId="u-empty"
          initialBindings={[]}
          initialZones={[]}
          initialSubzones={[]}
        >
          <ScopeSwitcher />
        </ScopeProvider>
      </QueryClientProvider>,
    );
    expect(screen.getByRole('status')).toHaveTextContent('No assigned scopes');
  });

  it('CommandPalette filters queries, navigates with ArrowDown/ArrowUp/Enter, and closes on Escape', async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();
    const onNavigatePath = vi.fn();

    render(
      <ThemeProvider initialTheme="light">
        <CommandPalette
          open
          onClose={onClose}
          onNavigatePath={onNavigatePath}
          apps={sampleApps}
          canViewAdminTabs={true}
        />
      </ThemeProvider>,
    );

    const input = screen.getByLabelText(/search apps, routes, and actions/i);
    await user.type(input, 'alpha.example');

    const options = screen.getAllByRole('option');
    expect(options).toHaveLength(2);
    expect(options[0]).toHaveAttribute('aria-selected', 'true');
    expect(options[1]).toHaveAttribute('aria-selected', 'false');

    // ArrowDown moves selection to second app, ArrowUp returns to first, ArrowDown selects second
    await user.keyboard('{ArrowDown}');
    expect(options[0]).toHaveAttribute('aria-selected', 'false');
    expect(options[1]).toHaveAttribute('aria-selected', 'true');

    await user.keyboard('{ArrowUp}');
    expect(options[0]).toHaveAttribute('aria-selected', 'true');

    await user.keyboard('{ArrowDown}{Enter}');
    expect(onNavigatePath).toHaveBeenCalledWith('/apps/app-billing');
    expect(onClose).toHaveBeenCalledTimes(1);

    // Unmatched query displays empty message
    await user.clear(input);
    await user.type(input, 'zzz-nonexistent-item');
    expect(screen.getByText(/no matching sites, routes, or actions/i)).toBeInTheDocument();

    // Escape closes palette
    await user.keyboard('{Escape}');
    expect(onClose).toHaveBeenCalledTimes(2);
  });

  it('ErrorBanner renders ApiError with HTTP status, plain Error, string error, and dismiss action', async () => {
    const user = userEvent.setup();
    const onDismiss = vi.fn();

    const apiErr = new ApiError({
      type: 'https://hosting-panel/errors/forbidden',
      title: 'Forbidden',
      status: 403,
      detail: 'Insufficient scope for subzone billing',
    });

    const { rerender } = render(<ErrorBanner error={null} />);
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();

    rerender(<ErrorBanner error={apiErr} onDismiss={onDismiss} />);
    const alert = screen.getByRole('alert');
    expect(alert).toHaveTextContent('Forbidden');
    expect(alert).toHaveTextContent('HTTP 403');
    expect(alert).toHaveTextContent('Insufficient scope for subzone billing');

    await user.click(screen.getByRole('button', { name: 'Dismiss error' }));
    expect(onDismiss).toHaveBeenCalledTimes(1);

    rerender(<ErrorBanner error={new Error('Network timeout')} title="Sync Failed" />);
    expect(screen.getByRole('alert')).toHaveTextContent('Sync Failed');
    expect(screen.getByRole('alert')).toHaveTextContent('Network timeout');

    rerender(<ErrorBanner error="Raw string error" />);
    expect(screen.getByRole('alert')).toHaveTextContent('Raw string error');
  });

  it('StatusBadge renders human-readable labels, semantic styles, custom labels, and fallback styling', () => {
    const { rerender } = render(<StatusBadge status="active" />);
    let badge = screen.getByText('Running').closest('span[title="active"]')!;
    expect(badge.className).toContain('text-emerald-300');

    rerender(<StatusBadge status="stopped" />);
    badge = screen.getByText('Stopped').closest('span[title="stopped"]')!;
    expect(badge.className).toContain('text-slate-300');

    rerender(<StatusBadge status="provisioning" />);
    badge = screen.getByText('Deploying').closest('span[title="provisioning"]')!;
    expect(badge.className).toContain('text-sky-300');

    rerender(<StatusBadge status="degraded" />);
    badge = screen.getByText('Attention').closest('span[title="degraded"]')!;
    expect(badge.className).toContain('text-amber-300');

    rerender(<StatusBadge status="CRASH_LOOP_BACKOFF" label="Crash Loop" />);
    badge = screen.getByText('Crash Loop').parentElement!;
    expect(badge.className).toContain('text-rose-300');

    rerender(<StatusBadge status="custom_unknown_state" />);
    badge = screen.getByText('custom_unknown_state').closest('span[title="custom_unknown_state"]')!;
    expect(badge.className).toContain('text-slate-300');
  });
});
