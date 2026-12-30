import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClientProvider } from '@tanstack/react-query';
import { clearCsrfToken, setCsrfToken } from '../../../lib/api';
import { createQueryClient } from '../../../lib/queryClient';
import { ToastProvider } from '../../../components/ui';
import { CronJobsView } from '../CronJobsView';
import type { CronJob, CronRun } from '../cronApi';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function renderWithProviders(ui: React.ReactNode) {
  const queryClient = createQueryClient();
  return render(
    <QueryClientProvider client={queryClient}>
      <ToastProvider>{ui}</ToastProvider>
    </QueryClientProvider>,
  );
}

const initialJobs: CronJob[] = [
  {
    id: 'job-1',
    app_id: 'app-9',
    name: 'Laravel Scheduler',
    schedule: '*/5 * * * *',
    command_argv: ['/usr/bin/php', 'artisan', 'schedule:run'],
    enabled: true,
    timeout_seconds: 180,
    last_run_at: '2026-12-30T08:55:00Z',
    last_exit_code: 0,
    last_output_tail: 'No scheduled commands are ready to run.',
    created_at: '2026-12-20T00:00:00Z',
    updated_at: '2026-12-30T08:55:00Z',
  },
  {
    id: 'job-2',
    app_id: 'app-9',
    name: 'Nightly Prune',
    schedule: '0 2 * * *',
    command_argv: ['/usr/bin/node', 'scripts/prune.mjs', '--days=30'],
    enabled: false,
    timeout_seconds: 600,
    last_run_at: '2026-12-30T02:00:00Z',
    last_exit_code: 1,
    last_output_tail: 'Error: lock busy',
    created_at: '2026-12-20T00:00:00Z',
    updated_at: '2026-12-30T02:00:00Z',
  },
];

const sampleRuns: CronRun[] = [
  {
    id: 'run-202',
    job_id: 'job-1',
    app_id: 'app-9',
    started_at: '2026-12-30T08:55:00.000Z',
    finished_at: '2026-12-30T08:55:01.400Z',
    exit_code: 0,
    output: 'Running scheduled command: emails:dispatch\nDispatched 42 messages.\n',
    triggered_by: 'timer',
  },
  {
    id: 'run-201',
    job_id: 'job-1',
    app_id: 'app-9',
    started_at: '2026-12-30T08:50:00.000Z',
    finished_at: '2026-12-30T08:50:00.350Z',
    exit_code: 2,
    output: 'STDERR: Redis connection refused\n',
    triggered_by: 'manual:admin',
  },
];

describe('CronJobsView', () => {
  beforeEach(() => {
    clearCsrfToken();
    setCsrfToken('test-csrf-token');
    vi.restoreAllMocks();
  });

  it('lists cron jobs with human schedule descriptions, argv badges, and toggles enabled state', async () => {
    let jobs = [...initialJobs];
    let patchPayload: Record<string, unknown> | null = null;

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';

      if (url === '/api/v1/apps/app-9/cron' && method === 'GET') {
        return jsonResponse(jobs);
      }
      if (url === '/api/v1/apps/app-9/cron/job-1' && method === 'PATCH') {
        patchPayload = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        jobs = jobs.map((j) =>
          j.id === 'job-1' ? { ...j, enabled: Boolean(patchPayload?.enabled) } : j,
        );
        return jsonResponse(jobs[0]);
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    const user = userEvent.setup();
    renderWithProviders(<CronJobsView appId="app-9" />);

    expect(await screen.findByText('Laravel Scheduler')).toBeInTheDocument();
    expect(screen.getByText('*/5 * * * *')).toBeInTheDocument();
    expect(screen.getByText('Runs every 5 minutes')).toBeInTheDocument();
    expect(screen.getByText('/usr/bin/php artisan schedule:run')).toBeInTheDocument();
    expect(screen.getByText('Exit 0')).toBeInTheDocument();

    expect(screen.getByText('Nightly Prune')).toBeInTheDocument();
    expect(screen.getByText('Runs daily at 02:00 UTC')).toBeInTheDocument();
    expect(screen.getByText('Exit 1')).toBeInTheDocument();

    const toggle = screen.getByRole('switch', { name: /toggle laravel scheduler/i });
    expect(toggle).toHaveAttribute('aria-checked', 'true');
    await user.click(toggle);

    await waitFor(() => {
      expect(patchPayload).toEqual({ enabled: false });
    });
    await waitFor(() => {
      expect(screen.getByRole('switch', { name: /toggle laravel scheduler/i })).toHaveAttribute(
        'aria-checked',
        'false',
      );
    });
  });

  it('creates a cron job using schedule presets and argv-only builder (and blocks shell binaries)', async () => {
    let jobs: CronJob[] = [];
    let createdPayload: Record<string, unknown> | null = null;

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';

      if (url === '/api/v1/apps/app-9/cron' && method === 'GET') {
        return jsonResponse(jobs);
      }
      if (url === '/api/v1/apps/app-9/cron' && method === 'POST') {
        createdPayload = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        const created: CronJob = {
          id: 'job-created',
          app_id: 'app-9',
          name: String(createdPayload.name),
          schedule: String(createdPayload.schedule),
          command_argv: createdPayload.command_argv as string[],
          enabled: Boolean(createdPayload.enabled ?? true),
          timeout_seconds: Number(createdPayload.timeout_seconds ?? 300),
          created_at: '2026-12-30T09:00:00Z',
          updated_at: '2026-12-30T09:00:00Z',
        };
        jobs = [created];
        return jsonResponse(created, 201);
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    const user = userEvent.setup();
    renderWithProviders(<CronJobsView appId="app-9" />);

    expect(await screen.findByText(/no scheduled cron jobs/i)).toBeInTheDocument();

    await user.click(screen.getAllByRole('button', { name: /new cron job/i })[0]);

    const dialog = screen.getByRole('dialog', { name: /create cron job/i });
    expect(dialog).toHaveTextContent(/systemd\.timer/i);
    expect(dialog).toHaveTextContent(/app_<short_id>/i);

    await user.type(within(dialog).getByLabelText(/job name/i), 'Daily Backup Sync');

    // Preset selection updates schedule expression & description
    await user.click(within(dialog).getByRole('button', { name: 'Daily 02:00' }));
    expect(within(dialog).getByLabelText(/schedule expression/i)).toHaveValue('0 2 * * *');
    expect(within(dialog).getByText('Runs daily at 02:00 UTC')).toBeInTheDocument();

    // Verify shell binary is blocked client-side
    const binInput = within(dialog).getByLabelText(/executable binary path/i);
    await user.clear(binInput);
    await user.type(binInput, '/bin/bash');
    await user.click(within(dialog).getByRole('button', { name: /create cron job/i }));
    expect(await within(dialog).findByText(/shell binary "bash" is forbidden/i)).toBeInTheDocument();
    expect(createdPayload).toBeNull();

    // Set valid absolute executable and build discrete argv tokens
    await user.clear(binInput);
    await user.type(binInput, '/usr/bin/python3');

    const argInput = within(dialog).getByLabelText(/add argument/i);
    await user.type(argInput, 'manage.py');
    await user.click(within(dialog).getByRole('button', { name: /add arg/i }));
    await user.type(argInput, 'clearsessions');
    await user.click(within(dialog).getByRole('button', { name: /add arg/i }));

    const timeoutInput = within(dialog).getByLabelText(/timeout \(seconds\)/i);
    await user.clear(timeoutInput);
    await user.type(timeoutInput, '450');

    await user.click(within(dialog).getByRole('button', { name: /create cron job/i }));

    await waitFor(() => {
      expect(createdPayload).not.toBeNull();
    });
    expect(createdPayload).toEqual({
      name: 'Daily Backup Sync',
      schedule: '0 2 * * *',
      command_argv: ['/usr/bin/python3', 'manage.py', 'clearsessions'],
      timeout_seconds: 450,
      enabled: true,
    });

    expect(await screen.findByText('Daily Backup Sync')).toBeInTheDocument();
    expect(screen.getByText('/usr/bin/python3 manage.py clearsessions')).toBeInTheDocument();
  });

  it('triggers Run Now (strict no-store) and displays Run History logs drawer', async () => {
    let jobs = [...initialJobs];
    let runs = [...sampleRuns];
    let runNowCalled = false;
    let runNowCacheMode: RequestCache | undefined;
    let listRunsCacheMode: RequestCache | undefined;

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';

      if (url === '/api/v1/apps/app-9/cron' && method === 'GET') {
        return jsonResponse(jobs);
      }
      if (url === '/api/v1/apps/app-9/cron/job-1/run' && method === 'POST') {
        runNowCalled = true;
        runNowCacheMode = init?.cache;
        const freshRun: CronRun = {
          id: 'run-203',
          job_id: 'job-1',
          app_id: 'app-9',
          started_at: '2026-12-30T09:05:00.000Z',
          finished_at: '2026-12-30T09:05:02.200Z',
          exit_code: 0,
          output: 'Manual trigger OK: processed 7 queued items\n',
          triggered_by: 'manual:operator',
        };
        runs = [freshRun, ...runs];
        jobs = jobs.map((j) =>
          j.id === 'job-1'
            ? { ...j, last_run_at: freshRun.started_at, last_exit_code: 0 }
            : j,
        );
        return jsonResponse(freshRun, 200);
      }
      if (url.startsWith('/api/v1/apps/app-9/cron/job-1/runs') && method === 'GET') {
        listRunsCacheMode = init?.cache;
        return jsonResponse(runs);
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    const user = userEvent.setup();
    renderWithProviders(<CronJobsView appId="app-9" />);

    expect(await screen.findByText('Laravel Scheduler')).toBeInTheDocument();

    // Trigger Run Now
    await user.click(screen.getByRole('button', { name: /run laravel scheduler now/i }));
    await waitFor(() => {
      expect(runNowCalled).toBe(true);
    });
    expect(runNowCacheMode).toBe('no-store');

    // Open History / Logs Drawer
    await user.click(screen.getByRole('button', { name: /history for laravel scheduler/i }));

    const dialog = await screen.findByRole('dialog', { name: /run history — laravel scheduler/i });
    expect(await within(dialog).findByText('manual:operator')).toBeInTheDocument();
    expect(within(dialog).getByText('2.2s')).toBeInTheDocument();
    expect(within(dialog).getByText('timer')).toBeInTheDocument();
    expect(within(dialog).getByText('1.4s')).toBeInTheDocument();
    expect(within(dialog).getByText('manual:admin')).toBeInTheDocument();
    expect(within(dialog).getByText('350ms')).toBeInTheDocument();
    expect(listRunsCacheMode).toBe('no-store');

    // Default selected run (latest) stdout shown
    const outputEl = within(dialog).getByTestId('cron-run-output');
    expect(outputEl).toHaveTextContent(/Manual trigger OK: processed 7 queued items/);

    // Click earlier failing run row to inspect its stderr output
    await user.click(within(dialog).getByText('manual:admin'));
    expect(within(dialog).getByTestId('cron-run-output')).toHaveTextContent(
      /STDERR: Redis connection refused/,
    );
  });

  it('edits and deletes an existing cron job', async () => {
    let jobs = [...initialJobs];
    let updatedPayload: Record<string, unknown> | null = null;
    let deletedJobId: string | null = null;

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';

      if (url === '/api/v1/apps/app-9/cron' && method === 'GET') {
        return jsonResponse(jobs);
      }
      if (url === '/api/v1/apps/app-9/cron/job-2' && method === 'PATCH') {
        updatedPayload = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        jobs = jobs.map((j) =>
          j.id === 'job-2' ? { ...j, ...(updatedPayload as Partial<CronJob>) } : j,
        );
        return jsonResponse(jobs.find((j) => j.id === 'job-2'));
      }
      if (url === '/api/v1/apps/app-9/cron/job-2' && method === 'DELETE') {
        deletedJobId = 'job-2';
        jobs = jobs.filter((j) => j.id !== 'job-2');
        return new Response(null, { status: 204 });
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    const user = userEvent.setup();
    renderWithProviders(<CronJobsView appId="app-9" />);

    expect(await screen.findByText('Nightly Prune')).toBeInTheDocument();

    // Edit job-2
    await user.click(screen.getByRole('button', { name: /edit nightly prune/i }));
    const dialog = screen.getByRole('dialog', { name: /edit cron job — nightly prune/i });
    await user.click(within(dialog).getByRole('button', { name: 'Weekly' }));
    await user.click(within(dialog).getByRole('button', { name: /save changes/i }));

    await waitFor(() => {
      expect(updatedPayload).not.toBeNull();
    });
    expect(updatedPayload).toMatchObject({
      name: 'Nightly Prune',
      schedule: '0 3 * * 0',
      command_argv: ['/usr/bin/node', 'scripts/prune.mjs', '--days=30'],
      timeout_seconds: 600,
    });

    // Delete job-2
    await user.click(screen.getByRole('button', { name: /delete nightly prune/i }));
    await waitFor(() => {
      expect(deletedJobId).toBe('job-2');
    });
    await waitFor(() => {
      expect(screen.queryByText('Nightly Prune')).not.toBeInTheDocument();
    });
  });
});
