import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { ThemeProvider } from '../../../lib/theme';
import {
  formatCPU,
  formatMemory,
  formatMigrationPolicy,
  formatRelativeDate,
  formatRoleLabel,
} from '../../../lib/formatters';
import {
  Button,
  Card,
  CardContent,
  CardFooter,
  CardHeader,
  CommandPalette,
  Drawer,
  EmptyState,
  Modal,
  Tabs,
  ThemeToggle,
  ToastProvider,
  useToast,
} from '../index';
import type { AppSpec } from '../../../lib/types';

const sampleApp: AppSpec = {
  id: 'app-portal',
  name: 'Customer Portal',
  slug: 'customer-portal',
  zone_id: 'zone-1',
  provider_id: 'nodejs',
  runtime_version: '22.14.0',
  migration_policy: 'MANUAL_ONLY',
  status: 'active',
  primary_domain: 'portal.acme.example',
  resources: { cpu_millicores: 500, memory_mb: 512, disk_gb: 10, tasks_max: 128 },
  created_at: '2026-12-29T00:00:00Z',
  updated_at: '2026-12-29T00:00:00Z',
};

function ToastDemo() {
  const toast = useToast();
  return (
    <button type="button" onClick={() => toast.success('Saved config', 'Nginx reloaded cleanly')}>
      Trigger Toast
    </button>
  );
}

describe('Design System Primitives (ThemeToggle, Tabs, CommandPalette, Toast & Formatters)', () => {
  beforeEach(() => {
    window.localStorage.clear();
    document.documentElement.removeAttribute('data-theme');
    document.documentElement.classList.remove('dark');
  });

  it('defaults to light mode and toggles cleanly between light and dark with localStorage persistence', async () => {
    const user = userEvent.setup();
    render(
      <ThemeProvider>
        <ThemeToggle />
      </ThemeProvider>,
    );

    expect(document.documentElement.getAttribute('data-theme')).toBe('light');

    await user.click(screen.getByRole('button', { name: /switch to dark mode/i }));
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');
    expect(window.localStorage.getItem('hosting-panel:theme')).toBe('dark');

    await user.click(screen.getByRole('button', { name: /switch to light mode/i }));
    expect(document.documentElement.getAttribute('data-theme')).toBe('light');
    expect(window.localStorage.getItem('hosting-panel:theme')).toBe('light');
  });

  it('filters apps, routes, and quick actions in CommandPalette while hiding admin routes from non-admins', async () => {
    const onNavigatePath = vi.fn();
    const onClose = vi.fn();
    const user = userEvent.setup();

    const { rerender } = render(
      <ThemeProvider>
        <CommandPalette
          open
          onClose={onClose}
          onNavigatePath={onNavigatePath}
          apps={[sampleApp]}
          canViewAdminTabs={false}
        />
      </ThemeProvider>,
    );

    // Non-admin must NOT see admin routes
    expect(screen.queryByText('Zones & Access')).not.toBeInTheDocument();
    expect(screen.queryByText('Runtimes')).not.toBeInTheDocument();

    // All standard deep routes remain accessible via CommandPalette
    expect(screen.getByText('File Manager')).toBeInTheDocument();
    expect(screen.getByText('Databases')).toBeInTheDocument();
    expect(screen.getByText('Domains & SSL')).toBeInTheDocument();
    expect(screen.getByText('Backups')).toBeInTheDocument();
    expect(screen.getByText('Cron Jobs')).toBeInTheDocument();
    expect(screen.getByText('SSH / SFTP / FTP')).toBeInTheDocument();

    // Fuzzy search for app & press Enter
    const input = screen.getByLabelText(/search apps, routes, and actions/i);
    await user.type(input, 'portal');
    expect(screen.getByText('Customer Portal')).toBeInTheDocument();
    await user.keyboard('{Enter}');

    expect(onNavigatePath).toHaveBeenCalledWith('/apps/app-portal');
    expect(onClose).toHaveBeenCalled();

    // Admin sees admin routes after clearing search query
    await user.clear(input);
    rerender(
      <ThemeProvider>
        <CommandPalette
          open
          onClose={vi.fn()}
          onNavigatePath={vi.fn()}
          apps={[sampleApp]}
          canViewAdminTabs={true}
        />
      </ThemeProvider>,
    );
    expect(screen.getByText('Zones & Access')).toBeInTheDocument();
    expect(screen.getByText('Runtimes')).toBeInTheDocument();
    expect(screen.getByText('Nodes')).toBeInTheDocument();
  });

  it('renders Tabs in underline, pills, and segmented variants with keyboard navigation', async () => {
    const user = userEvent.setup();
    const onChange = vi.fn();
    const items = [
      { id: 'overview', label: 'Overview' },
      { id: 'domains', label: 'Domains', badge: 2 },
      { id: 'ssl', label: 'SSL' },
    ] as const;

    const { rerender } = render(
      <Tabs items={items} activeTab="overview" onChange={onChange} variant="segmented" />,
    );

    const overviewTab = screen.getByRole('tab', { name: 'Overview' });
    expect(overviewTab).toHaveAttribute('aria-selected', 'true');
    overviewTab.focus();
    await user.keyboard('{ArrowRight}');
    expect(onChange).toHaveBeenCalledWith('domains');

    rerender(<Tabs items={items} activeTab="domains" onChange={onChange} variant="underline" />);
    expect(screen.getByRole('tab', { name: /Domains/i })).toHaveAttribute('aria-selected', 'true');
  });

  it('renders Card, Button, Modal, Drawer, and EmptyState primitives cleanly', async () => {
    const user = userEvent.setup();
    const onCloseModal = vi.fn();
    const onCloseDrawer = vi.fn();

    render(
      <div>
        <Card>
          <CardHeader title="Site Settings" description="Manage runtime configuration" />
          <CardContent>Body</CardContent>
          <CardFooter>
            <Button variant="primary">Save Changes</Button>
          </CardFooter>
        </Card>
        <EmptyState title="No items yet" description="Create your first resource." />
        <Modal open onClose={onCloseModal} title="Confirm Action">
          Modal content
        </Modal>
        <Drawer open onClose={onCloseDrawer} title="Details Panel">
          Drawer content
        </Drawer>
      </div>,
    );

    expect(screen.getByText('Site Settings')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Save Changes' })).toBeInTheDocument();
    expect(screen.getByText('No items yet')).toBeInTheDocument();
    expect(screen.getByRole('dialog', { name: 'Confirm Action' })).toBeInTheDocument();
    expect(screen.getByRole('dialog', { name: 'Details Panel' })).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Close modal' }));
    expect(onCloseModal).toHaveBeenCalledTimes(1);

    await user.click(screen.getByRole('button', { name: 'Close drawer' }));
    expect(onCloseDrawer).toHaveBeenCalledTimes(1);
  });

  it('renders and dismisses toast notifications via ToastProvider + useToast', async () => {
    const user = userEvent.setup();
    render(
      <ToastProvider>
        <ToastDemo />
      </ToastProvider>,
    );

    await user.click(screen.getByRole('button', { name: /trigger toast/i }));
    expect(screen.getByText('Saved config')).toBeInTheDocument();
    expect(screen.getByText('Nginx reloaded cleanly')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /dismiss notification/i }));
    expect(screen.queryByText('Saved config')).not.toBeInTheDocument();
  });

  it('formats human copy for CPU, memory, roles, migration policies, and relative dates', () => {
    expect(formatCPU(1000)).toBe('1 vCPU');
    expect(formatCPU(500)).toBe('0.5 vCPU');
    expect(formatCPU(2500)).toBe('2.5 vCPU');
    expect(formatCPU(0)).toBe('0 vCPU');

    expect(formatMemory(256)).toBe('256 MB');
    expect(formatMemory(1024)).toBe('1 GB');
    expect(formatMemory(2048)).toBe('2 GB');
    expect(formatMemory(1536)).toBe('1.5 GB');

    expect(formatRoleLabel('global_admin')).toBe('Administrator');
    expect(formatRoleLabel('global_auditor')).toBe('Auditor');
    expect(formatRoleLabel('scoped')).toBe('Team Member');
    expect(formatRoleLabel('owner')).toBe('Owner');

    expect(formatMigrationPolicy('MANUAL_ONLY')).toBe('Manual');
    expect(formatMigrationPolicy('AUTO_WITH_SNAPSHOT')).toBe('Auto (with snapshot)');
    expect(formatMigrationPolicy('AUTO')).toBe('Automatic');

    expect(formatRelativeDate(undefined)).toBe('—');
    expect(formatRelativeDate('not-a-date')).toBe('—');
    expect(formatRelativeDate(new Date(Date.now() - 10_000).toISOString())).toBe('just now');
    expect(formatRelativeDate(new Date(Date.now() - 5 * 60_000).toISOString())).toBe('5m ago');
    expect(formatRelativeDate(new Date(Date.now() - 3 * 3600_000).toISOString())).toBe('3h ago');
    expect(formatRelativeDate(new Date(Date.now() - 2 * 86400_000).toISOString())).toBe('2d ago');
    expect(formatRelativeDate('2025-01-15T12:00:00Z')).toMatch(/Jan 15, 2025/);
  });
});
