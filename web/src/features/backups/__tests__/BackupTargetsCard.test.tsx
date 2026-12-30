import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClientProvider } from '@tanstack/react-query';
import { BackupTargetsCard } from '../BackupTargetsCard';
import { ToastProvider } from '../../../components/ui';
import { clearCsrfToken, setCsrfToken } from '../../../lib/api';
import { createQueryClient } from '../../../lib/queryClient';
import type { BackupTarget } from '../backupsApi';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function renderCard() {
  const queryClient = createQueryClient();
  return render(
    <QueryClientProvider client={queryClient}>
      <ToastProvider>
        <BackupTargetsCard />
      </ToastProvider>
    </QueryClientProvider>,
  );
}

const initialLocalTarget: BackupTarget = {
  id: 'bkt_local_1',
  name: 'nvme-local',
  kind: 'local',
  config: { local_path: '/var/backups/hosting-panel' },
  is_default: true,
  created_at: '2026-12-30T08:00:00Z',
  updated_at: '2026-12-30T08:00:00Z',
};

const initialS3Target: BackupTarget = {
  id: 'bkt_s3_1',
  name: 'r2-primary',
  kind: 's3',
  config: {
    endpoint: 'https://account.r2.cloudflarestorage.com',
    region: 'auto',
    bucket: 'panel-offsite',
    prefix: 'prod/apps',
    access_key_id: 'AKIA****99',
    secret_access_key: '********',
    has_credentials: true,
    force_path_style: false,
  },
  is_default: false,
  created_at: '2026-12-30T08:05:00Z',
  updated_at: '2026-12-30T08:05:00Z',
};

describe('BackupTargetsCard', () => {
  beforeEach(() => {
    clearCsrfToken();
    setCsrfToken('csrf-backups-token');
    vi.restoreAllMocks();
  });

  it('renders empty state when no backup targets exist and creates a Local filesystem target', async () => {
    const user = userEvent.setup();
    let targets: BackupTarget[] = [];
    let createdPayload: unknown = null;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';

      if (url === '/api/v1/backup-targets' && method === 'GET') {
        return jsonResponse(targets);
      }
      if (url === '/api/v1/backup-targets' && method === 'POST') {
        expect(init?.cache).toBe('no-store');
        createdPayload = JSON.parse(String(init?.body));
        const created: BackupTarget = {
          id: 'bkt_local_new',
          name: 'local-archive',
          kind: 'local',
          config: { local_path: '/srv/backups' },
          is_default: true,
          created_at: '2026-12-30T09:00:00Z',
          updated_at: '2026-12-30T09:00:00Z',
        };
        targets = [created];
        return jsonResponse(created, 201);
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    renderCard();

    expect(await screen.findByText(/no backup storage targets configured/i)).toBeInTheDocument();

    // Open Add Target drawer from header button
    await user.click(screen.getAllByRole('button', { name: /add target/i })[0]!);
    const drawer = screen.getByRole('dialog', { name: /add backup storage target/i });

    // Local fields visible; S3-only fields absent
    expect(within(drawer).getByLabelText(/local directory path/i)).toBeInTheDocument();
    expect(within(drawer).queryByLabelText(/bucket name/i)).not.toBeInTheDocument();
    expect(within(drawer).getByRole('button', { name: /save target/i })).toBeDisabled();

    await user.type(within(drawer).getByLabelText(/target name/i), 'local-archive');
    const pathInput = within(drawer).getByLabelText(/local directory path/i);
    await user.clear(pathInput);
    await user.type(pathInput, '/srv/backups');
    await user.click(within(drawer).getByLabelText(/set as default backup storage target/i));
    await user.click(within(drawer).getByRole('button', { name: /save target/i }));

    expect(await screen.findByText('local-archive')).toBeInTheDocument();
    expect(screen.getByText('/srv/backups')).toBeInTheDocument();
    expect(screen.getByText('Default')).toBeInTheDocument();
    expect(createdPayload).toEqual({
      name: 'local-archive',
      kind: 'local',
      config: { local_path: '/srv/backups' },
      is_default: true,
    });
  });

  it('displays masked S3 credentials, toggles Local vs S3 form fields, creates S3 target, and confirms deletion', async () => {
    const user = userEvent.setup();
    let targets: BackupTarget[] = [initialLocalTarget, initialS3Target];
    let createdPayload: unknown = null;
    let deletedIds: string[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';

      if (url === '/api/v1/backup-targets' && method === 'GET') {
        return jsonResponse(targets);
      }
      if (url === '/api/v1/backup-targets' && method === 'POST') {
        createdPayload = JSON.parse(String(init?.body));
        const created: BackupTarget = {
          id: 'bkt_b2_2',
          name: 'backblaze-b2',
          kind: 's3',
          config: {
            endpoint: 'https://s3.us-west-004.backblazeb2.com',
            region: 'us-west-004',
            bucket: 'b2-vault',
            prefix: 'nightly',
            access_key_id: '********',
            secret_access_key: '********',
            has_credentials: true,
            force_path_style: true,
          },
          is_default: false,
          created_at: '2026-12-30T09:10:00Z',
          updated_at: '2026-12-30T09:10:00Z',
        };
        targets = [...targets, created];
        return jsonResponse(created, 201);
      }
      if (url === '/api/v1/backup-targets/bkt_s3_1' && method === 'DELETE') {
        expect(init?.cache).toBe('no-store');
        deletedIds.push('bkt_s3_1');
        targets = targets.filter((t) => t.id !== 'bkt_s3_1');
        return new Response(null, { status: 204 });
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    renderCard();

    // Masked S3 credentials and destination rendered cleanly
    expect(await screen.findByText('r2-primary')).toBeInTheDocument();
    expect(screen.getByText('s3://panel-offsite/prod/apps')).toBeInTheDocument();
    expect(screen.getByText('AKIA****99 / ********')).toBeInTheDocument();
    expect(screen.getByText('Host filesystem')).toBeInTheDocument();

    // Open drawer and switch Storage Backend to S3
    await user.click(screen.getByRole('button', { name: /add target/i }));
    const drawer = screen.getByRole('dialog', { name: /add backup storage target/i });
    await user.type(within(drawer).getByLabelText(/target name/i), 'backblaze-b2');
    await user.selectOptions(within(drawer).getByLabelText(/storage backend/i), 's3');

    // Local path input hides; S3 inputs appear and Secret Access Key is password-masked
    expect(within(drawer).queryByLabelText(/local directory path/i)).not.toBeInTheDocument();
    const secretInput = within(drawer).getByLabelText(/secret access key/i);
    expect(secretInput).toHaveAttribute('type', 'password');
    expect(within(drawer).getByRole('button', { name: /save target/i })).toBeDisabled();

    await user.type(
      within(drawer).getByLabelText(/endpoint url/i),
      'https://s3.us-west-004.backblazeb2.com',
    );
    await user.type(within(drawer).getByLabelText(/bucket name/i), 'b2-vault');
    const regionInput = within(drawer).getByLabelText(/region/i);
    await user.clear(regionInput);
    await user.type(regionInput, 'us-west-004');
    await user.type(within(drawer).getByLabelText(/key prefix/i), 'nightly');
    await user.type(within(drawer).getByLabelText(/access key id/i), 'key-b2-id');
    await user.type(secretInput, 'super-secret-b2-key');
    await user.click(within(drawer).getByLabelText(/force path-style/i));
    await user.click(within(drawer).getByRole('button', { name: /save target/i }));

    expect(await screen.findByText('backblaze-b2')).toBeInTheDocument();
    // Plaintext secret MUST NOT appear anywhere in rendered table
    expect(screen.queryByText('super-secret-b2-key')).not.toBeInTheDocument();
    expect(createdPayload).toEqual({
      name: 'backblaze-b2',
      kind: 's3',
      config: {
        endpoint: 'https://s3.us-west-004.backblazeb2.com',
        region: 'us-west-004',
        bucket: 'b2-vault',
        prefix: 'nightly',
        access_key_id: 'key-b2-id',
        secret_access_key: 'super-secret-b2-key',
        force_path_style: true,
      },
      is_default: false,
    });

    // Delete confirmation: Cancel leaves target untouched
    const r2Row = screen.getByText('r2-primary').closest('tr')!;
    await user.click(within(r2Row).getByRole('button', { name: /delete/i }));
    let delModal = screen.getByRole('dialog', { name: /delete backup storage target/i });
    expect(delModal).toHaveTextContent('r2-primary');
    await user.click(within(delModal).getByRole('button', { name: /cancel/i }));
    expect(deletedIds).toEqual([]);
    expect(screen.getByText('r2-primary')).toBeInTheDocument();

    // Confirm deletion removes target
    await user.click(within(r2Row).getByRole('button', { name: /delete/i }));
    delModal = screen.getByRole('dialog', { name: /delete backup storage target/i });
    await user.click(within(delModal).getByRole('button', { name: /delete target/i }));

    await waitFor(() => {
      expect(screen.queryByText('r2-primary')).not.toBeInTheDocument();
    });
    expect(deletedIds).toEqual(['bkt_s3_1']);
  });

  it('surfaces ErrorBanner when deleting a target referenced by an active backup policy fails', async () => {
    const user = userEvent.setup();

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/backup-targets' && method === 'GET') {
        return jsonResponse([initialLocalTarget]);
      }
      if (url === '/api/v1/backup-targets/bkt_local_1' && method === 'DELETE') {
        return jsonResponse(
          {
            type: 'about:blank',
            title: 'Conflict',
            status: 409,
            detail: 'Target is referenced by 2 active backup policies',
          },
          409,
        );
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    renderCard();
    expect(await screen.findByText('nvme-local')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /delete/i }));
    const delModal = screen.getByRole('dialog', { name: /delete backup storage target/i });
    await user.click(within(delModal).getByRole('button', { name: /delete target/i }));

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Conflict');
    expect(alert).toHaveTextContent('HTTP 409');
    expect(alert).toHaveTextContent('Target is referenced by 2 active backup policies');
  });
});
