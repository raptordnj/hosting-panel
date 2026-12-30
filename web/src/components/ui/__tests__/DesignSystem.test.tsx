import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { ThemeProvider } from '../../../lib/theme';
import { CommandPalette, ThemeToggle, ToastProvider, useToast } from '../index';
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

describe('Design System Primitives (ThemeToggle, CommandPalette, Toast)', () => {
  beforeEach(() => {
    window.localStorage.clear();
    document.documentElement.setAttribute('data-theme', 'dark');
  });

  it('toggles dark and light mode, updates document data-theme, and persists to localStorage', async () => {
    const user = userEvent.setup();
    render(
      <ThemeProvider>
        <ThemeToggle />
      </ThemeProvider>,
    );

    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');

    await user.click(screen.getByRole('button', { name: /switch to light mode/i }));
    expect(document.documentElement.getAttribute('data-theme')).toBe('light');
    expect(window.localStorage.getItem('hosting-panel:theme')).toBe('light');

    await user.click(screen.getByRole('button', { name: /switch to dark mode/i }));
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');
    expect(window.localStorage.getItem('hosting-panel:theme')).toBe('dark');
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
    expect(screen.queryByText('Zones & RBAC')).not.toBeInTheDocument();
    expect(screen.queryByText('Runtimes')).not.toBeInTheDocument();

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
    expect(screen.getByText('Zones & RBAC')).toBeInTheDocument();
    expect(screen.getByText('Runtimes')).toBeInTheDocument();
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
});
