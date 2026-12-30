import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClientProvider } from '@tanstack/react-query';
import { ScopeProvider } from '../../../lib/scope';
import { createQueryClient } from '../../../lib/queryClient';
import type { AppSpec, RoleBinding, Zone } from '../../../lib/types';

// Lightweight deterministic stubs for the lazy-loaded feature views so we verify
// ModuleWorkspacePage's app-picker routing, prop forwarding, scope isolation, and RBAC gates.
vi.mock('../../files/FileManagerView', () => ({
  FileManagerView: ({ appId, appName }: { appId: string; appName?: string }) => (
    <div data-testid="mock-files-view">
      FilesView:{appId}:{appName}
    </div>
  ),
}));
vi.mock('../../databases/DatabasesView', () => ({
  DatabasesView: ({ appId }: { appId: string }) => (
    <div data-testid="mock-databases-view">DatabasesView:{appId}</div>
  ),
}));
vi.mock('../../domains/DomainsAndSSLView', () => ({
  DomainsAndSSLView: ({ appId, primaryDomain }: { appId: string; primaryDomain?: string }) => (
    <div data-testid="mock-domains-view">
      DomainsView:{appId}:{primaryDomain}
    </div>
  ),
}));
vi.mock('../../domains/NginxStudioView', () => ({
  NginxStudioView: ({ appId }: { appId: string }) => (
    <div data-testid="mock-nginx-view">NginxView:{appId}</div>
  ),
}));
vi.mock('../../backups/BackupsView', () => ({
  BackupsView: ({ appId }: { appId: string }) => (
    <div data-testid="mock-backups-view">BackupsView:{appId}</div>
  ),
}));
vi.mock('../../backups/BackupTargetsCard', () => ({
  BackupTargetsCard: () => <div data-testid="mock-backup-targets">BackupTargetsCard</div>,
}));
vi.mock('../../cron/CronJobsView', () => ({
  CronJobsView: ({ appId }: { appId: string }) => (
    <div data-testid="mock-cron-view">CronView:{appId}</div>
  ),
}));
vi.mock('../../access/AccessManagerView', () => ({
  AccessManagerView: ({ appId, primaryDomain }: { appId: string; primaryDomain?: string }) => (
    <div data-testid="mock-access-view">
      AccessView:{appId}:{primaryDomain}
    </div>
  ),
}));
vi.mock('../../security/ServicesPage', () => ({
  ServicesPage: () => <div data-testid="mock-services-page">ServicesPage</div>,
}));
vi.mock('../../security/ServerSecurityPage', () => ({
  ServerSecurityPage: () => <div data-testid="mock-server-security-page">ServerSecurityPage</div>,
}));
vi.mock('../../security/TwoFactorCard', () => ({
  TwoFactorCard: () => <div data-testid="mock-two-factor-card">TwoFactorCard</div>,
}));

import { ModuleWorkspacePage, type AppScopedModuleKind } from '../ModuleWorkspacePage';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const zoneMain: Zone = {
  id: 'zone-1',
  slug: 'main',
  name: 'Main Zone',
  status: 'active',
  allowed_domains: ['example.com'],
  quota: { max_apps: 20, cpu_millicores: 8000, memory_mb: 16384, disk_gb: 200 },
  created_at: '2026-12-30T00:00:00Z',
  updated_at: '2026-12-30T00:00:00Z',
};

const appAlpha: AppSpec = {
  id: 'app-alpha',
  name: 'Alpha Store',
  slug: 'alpha-store',
  zone_id: 'zone-1',
  provider_id: 'php',
  runtime_version: '8.3',
  migration_policy: 'MANUAL_ONLY',
  status: 'active',
  primary_domain: 'alpha.example.com',
  resources: { cpu_millicores: 1000, memory_mb: 1024, disk_gb: 10, tasks_max: 256 },
  created_at: '2026-12-30T00:00:00Z',
  updated_at: '2026-12-30T00:00:00Z',
};

const appBeta: AppSpec = {
  id: 'app-beta',
  name: 'Beta API',
  slug: 'beta-api',
  zone_id: 'zone-1',
  provider_id: 'nodejs',
  runtime_version: '22.14.0',
  migration_policy: 'MANUAL_ONLY',
  status: 'active',
  primary_domain: 'beta.example.com',
  resources: { cpu_millicores: 500, memory_mb: 512, disk_gb: 5, tasks_max: 128 },
  created_at: '2026-12-30T00:00:00Z',
  updated_at: '2026-12-30T00:00:00Z',
};

const adminBinding: RoleBinding = {
  id: 'rb-admin',
  user_id: 'u-admin',
  scope_type: 'global',
  role: 'global_admin',
  created_at: '2026-12-30T00:00:00Z',
};

const operatorBinding: RoleBinding = {
  id: 'rb-ops',
  user_id: 'u-ops',
  scope_type: 'zone_only',
  zone_id: 'zone-1',
  role: 'operator',
  created_at: '2026-12-30T00:00:00Z',
};

describe('ModuleWorkspacePage', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  const moduleCases: ReadonlyArray<{
    kind: AppScopedModuleKind;
    heading: string;
    testId: string;
    expectedInitial: string;
    expectedSwitched: string;
    expectedTab: string;
  }> = [
    {
      kind: 'files',
      heading: 'File Manager',
      testId: 'mock-files-view',
      expectedInitial: 'FilesView:app-alpha:Alpha Store',
      expectedSwitched: 'FilesView:app-beta:Beta API',
      expectedTab: 'files',
    },
    {
      kind: 'databases',
      heading: 'Databases',
      testId: 'mock-databases-view',
      expectedInitial: 'DatabasesView:app-alpha',
      expectedSwitched: 'DatabasesView:app-beta',
      expectedTab: 'databases',
    },
    {
      kind: 'domains',
      heading: 'Domains, SSL & Nginx',
      testId: 'mock-domains-view',
      expectedInitial: 'DomainsView:app-alpha:alpha.example.com',
      expectedSwitched: 'DomainsView:app-beta:beta.example.com',
      expectedTab: 'domains',
    },
    {
      kind: 'backups',
      heading: 'Backups & Snapshots',
      testId: 'mock-backups-view',
      expectedInitial: 'BackupsView:app-alpha',
      expectedSwitched: 'BackupsView:app-beta',
      expectedTab: 'backups',
    },
    {
      kind: 'cron',
      heading: 'Cron Jobs',
      testId: 'mock-cron-view',
      expectedInitial: 'CronView:app-alpha',
      expectedSwitched: 'CronView:app-beta',
      expectedTab: 'cron',
    },
    {
      kind: 'access',
      heading: 'SSH, SFTP & FTP Access',
      testId: 'mock-access-view',
      expectedInitial: 'AccessView:app-alpha:alpha.example.com',
      expectedSwitched: 'AccessView:app-beta:beta.example.com',
      expectedTab: 'access',
    },
  ];

  it.each(moduleCases)(
    'switches target app across the $kind module workspace and opens Site Control Deck on the matching tab',
    async ({ kind, heading, testId, expectedInitial, expectedSwitched, expectedTab }) => {
      const user = userEvent.setup();
      const onSelectedAppChange = vi.fn();
      const onSelectApp = vi.fn();
      const onNavigatePath = vi.fn();

      vi.spyOn(globalThis, 'fetch').mockResolvedValue(jsonResponse({ items: [appAlpha, appBeta] }));
      const queryClient = createQueryClient();

      render(
        <QueryClientProvider client={queryClient}>
          <ScopeProvider
            userId="u-admin"
            initialBindings={[adminBinding]}
            initialZones={[zoneMain]}
            initialSubzones={[]}
          >
            <ModuleWorkspacePage
              kind={kind}
              onSelectedAppChange={onSelectedAppChange}
              onSelectApp={onSelectApp}
              onNavigatePath={onNavigatePath}
            />
          </ScopeProvider>
        </QueryClientProvider>,
      );

      expect(screen.getByRole('heading', { name: heading })).toBeInTheDocument();
      expect(await screen.findByTestId(testId)).toHaveTextContent(expectedInitial);

      // Domains also renders NginxStudioView; Backups renders BackupTargetsCard for global_admin
      if (kind === 'domains') {
        expect(screen.getByTestId('mock-nginx-view')).toHaveTextContent('NginxView:app-alpha');
      }
      if (kind === 'backups') {
        expect(screen.getByTestId('mock-backup-targets')).toBeInTheDocument();
      }

      // Switch target app in picker
      const picker = screen.getByLabelText('Target site');
      await user.selectOptions(picker, 'app-beta');

      expect(onSelectedAppChange).toHaveBeenCalledWith('app-beta');
      expect(await screen.findByTestId(testId)).toHaveTextContent(expectedSwitched);

      // Open Site Control Deck jumps to app detail with the corresponding tab
      await user.click(screen.getByRole('button', { name: /open site control deck/i }));
      expect(onSelectApp).toHaveBeenCalledWith('app-beta', expectedTab);
    },
  );

  it('respects initialAppId and displays empty state CTA when no apps exist in active scope', async () => {
    const user = userEvent.setup();
    const onNavigatePath = vi.fn();

    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(jsonResponse({ items: [appAlpha, appBeta] }));
    const queryClient = createQueryClient();

    const first = render(
      <QueryClientProvider client={queryClient}>
        <ScopeProvider
          userId="u-admin"
          initialBindings={[adminBinding]}
          initialZones={[zoneMain]}
          initialSubzones={[]}
        >
          <ModuleWorkspacePage
            kind="files"
            initialAppId="app-beta"
            onSelectApp={vi.fn()}
            onNavigatePath={onNavigatePath}
          />
        </ScopeProvider>
      </QueryClientProvider>,
    );

    expect(await screen.findByTestId('mock-files-view')).toHaveTextContent(
      'FilesView:app-beta:Beta API',
    );
    first.unmount();

    // Empty scope renders EmptyState with Wizard CTA
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(jsonResponse({ items: [] }));
    const emptyClient = createQueryClient();

    render(
      <QueryClientProvider client={emptyClient}>
        <ScopeProvider
          userId="u-ops"
          initialBindings={[operatorBinding]}
          initialZones={[zoneMain]}
          initialSubzones={[]}
        >
          <ModuleWorkspacePage
            kind="databases"
            onSelectApp={vi.fn()}
            onNavigatePath={onNavigatePath}
          />
        </ScopeProvider>
      </QueryClientProvider>,
    );

    expect(await screen.findByText(/no sites available in active scope/i)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /launch creation wizard/i }));
    expect(onNavigatePath).toHaveBeenCalledWith('/wizard');
  });

  it('enforces global_admin gating on services and renders 2FA + site security shortcuts for non-admins', async () => {
    const user = userEvent.setup();
    const onSelectApp = vi.fn();

    vi.spyOn(globalThis, 'fetch').mockResolvedValue(jsonResponse({ items: [appAlpha] }));
    const queryClient = createQueryClient();

    const { rerender } = render(
      <QueryClientProvider client={queryClient}>
        <ScopeProvider
          userId="u-ops"
          initialBindings={[operatorBinding]}
          initialZones={[zoneMain]}
          initialSubzones={[]}
        >
          <ModuleWorkspacePage
            kind="services"
            onSelectApp={onSelectApp}
            onNavigatePath={vi.fn()}
          />
        </ScopeProvider>
      </QueryClientProvider>,
    );

    expect(screen.getByRole('alert')).toHaveTextContent('Administrator Access Required');

    // Non-admin on /security sees TwoFactorCard and site security jump buttons
    rerender(
      <QueryClientProvider client={queryClient}>
        <ScopeProvider
          userId="u-ops"
          initialBindings={[operatorBinding]}
          initialZones={[zoneMain]}
          initialSubzones={[]}
        >
          <ModuleWorkspacePage
            kind="security"
            onSelectApp={onSelectApp}
            onNavigatePath={vi.fn()}
          />
        </ScopeProvider>
      </QueryClientProvider>,
    );

    expect(await screen.findByTestId('mock-two-factor-card')).toBeInTheDocument();
    await user.click(await screen.findByRole('button', { name: /alpha store security/i }));
    expect(onSelectApp).toHaveBeenCalledWith('app-alpha', 'security');
  });
});
