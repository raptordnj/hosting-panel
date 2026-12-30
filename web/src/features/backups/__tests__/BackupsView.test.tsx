import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClientProvider } from '@tanstack/react-query';
import { BackupTargetsCard } from '../BackupTargetsCard';
import { BackupsView } from '../BackupsView';
import { ToastProvider } from '../../../components/ui';
import { clearCsrfToken, setCsrfToken } from '../../../lib/api';
import { createQueryClient } from '../../../lib/queryClient';
import type {
  BackupPolicy,
  BackupSnapshot,
  BackupTarget,
  RestoreBackupResult,
} from '../backupsApi';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const localTarget: BackupTarget = {
  id: 'bkt_local1',
  name: 'local-disk',
  kind: 'local',
  config: { local_path: '/var/backups/hosting-panel' },
  is_default: true,
  created_at: '2026-12-30T08:00:00Z',
  updated_at: '2026-12-30T08:00:00Z',
};

const s3Target: BackupTarget = {
  id: 'bkt_r2',
  name: 'r2-offsite',
  kind: 's3',
  config: {
    endpoint: 'https://acct.r2.cloudflarestorage.com',
    region: 'auto',
    bucket: 'panel-backups',
    prefix: 'prod',
    access_key_id: '********',
    secret_access_key: '********',
    has_credentials: true,
    force_path_style: false,
  },
  is_default: false,
  created_at: '2026-12-30T08:05:00Z',
  updated_at: '2026-12-30T08:05:00Z',
};

const initialPolicy: BackupPolicy = {
  id: 'bkp_1',
  app_id: 'app-1',
  target_id: 'bkt_local1',
  schedule: '@daily',
  include_files: true,
  include_databases: true,
  retention_count: 7,
  enabled: true,
  created_at: '2026-12-30T08:10:00Z',
  updated_at: '2026-12-30T08:10:00Z',
};

const existingSnapshot: BackupSnapshot = {
  id: 'snap_001',
  app_id: 'app-1',
  policy_id: 'bkp_1',
  target_id: 'bkt_local1',
  status: 'completed',
  kind: 'scheduled',
  storage_path: '/var/backups/hosting-panel/app-1/snap_001.tar.gz.enc',
  size_bytes: 5 * 1024 * 1024,
  sha256: 'b'.repeat(64),
  encrypted: true,
  created_at: '2026-12-30T08:30:00Z',
};

function renderWithProviders(ui: React.ReactElement) {
  const queryClient = createQueryClient();
  return render(
    <QueryClientProvider client={queryClient}>
      <ToastProvider>{ui}</ToastProvider>
    </QueryClientProvider>,
  );
}

describe('BackupTargetsCard & BackupsView', () => {
  beforeEach(() => {
    clearCsrfToken();
    setCsrfToken('test-csrf-token');
    vi.restoreAllMocks();
  });

  it('lists targets with masked credentials, adds an S3/R2 target, and deletes a target', async () => {
    const user = userEvent.setup();
    let targets: BackupTarget[] = [localTarget, s3Target];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/backup-targets' && method === 'GET') {
        return jsonResponse(targets);
      }
      if (url === '/api/v1/backup-targets' && method === 'POST') {
        const body = JSON.parse(String(init?.body));
        expect(body).toEqual({
          name: 'minio-dr',
          kind: 's3',
          config: {
            endpoint: 'https://minio.internal:9000',
            region: 'us-east-1',
            bucket: 'dr-backups',
            prefix: 'apps',
            access_key_id: 'minio-key',
            secret_access_key: 'minio-secret',
            force_path_style: true,
          },
          is_default: false,
        });
        expect(init?.cache).toBe('no-store');
        const created: BackupTarget = {
          id: 'bkt_minio',
          name: 'minio-dr',
          kind: 's3',
          config: {
            endpoint: 'https://minio.internal:9000',
            region: 'us-east-1',
            bucket: 'dr-backups',
            prefix: 'apps',
            access_key_id: '********',
            secret_access_key: '********',
            has_credentials: true,
            force_path_style: true,
          },
          is_default: false,
          created_at: '2026-12-30T09:00:00Z',
          updated_at: '2026-12-30T09:00:00Z',
        };
        targets = [...targets, created];
        return jsonResponse(created, 201);
      }
      if (url === '/api/v1/backup-targets/bkt_r2' && method === 'DELETE') {
        targets = targets.filter((t) => t.id !== 'bkt_r2');
        return new Response(null, { status: 204 });
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    renderWithProviders(<BackupTargetsCard />);

    expect(await screen.findByText('local-disk')).toBeInTheDocument();
    expect(screen.getByText('r2-offsite')).toBeInTheDocument();
    expect(screen.getByText('******** / ********')).toBeInTheDocument();

    // Add S3 target
    await user.click(screen.getByRole('button', { name: /add target/i }));
    const drawer = screen.getByRole('dialog', { name: /add backup storage target/i });
    await user.type(within(drawer).getByLabelText(/target name/i), 'minio-dr');
    await user.selectOptions(within(drawer).getByLabelText(/storage backend/i), 's3');
    await user.type(within(drawer).getByLabelText(/endpoint url/i), 'https://minio.internal:9000');
    await user.type(within(drawer).getByLabelText(/bucket name/i), 'dr-backups');
    const regionInput = within(drawer).getByLabelText(/region/i);
    await user.clear(regionInput);
    await user.type(regionInput, 'us-east-1');
    await user.type(within(drawer).getByLabelText(/key prefix/i), 'apps');
    await user.type(within(drawer).getByLabelText(/access key id/i), 'minio-key');
    await user.type(within(drawer).getByLabelText(/secret access key/i), 'minio-secret');
    await user.click(within(drawer).getByLabelText(/force path-style/i));
    await user.click(within(drawer).getByRole('button', { name: /save target/i }));

    expect(await screen.findByText('minio-dr')).toBeInTheDocument();

    // Delete r2-offsite target
    const r2Row = screen.getByText('r2-offsite').closest('tr')!;
    await user.click(within(r2Row).getByRole('button', { name: /delete/i }));
    const delModal = screen.getByRole('dialog', { name: /delete backup storage target/i });
    await user.click(within(delModal).getByRole('button', { name: /delete target/i }));

    await waitFor(() => {
      expect(screen.queryByText('r2-offsite')).not.toBeInTheDocument();
    });
  });

  it('manages per-app backup policy via Drawer, triggers Backup Now, performs 1-click Restore, and deletes snapshots', async () => {
    const user = userEvent.setup();
    let policy: BackupPolicy = { ...initialPolicy };
    let snapshots: BackupSnapshot[] = [existingSnapshot];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/backup-targets' && method === 'GET') {
        return jsonResponse([localTarget, s3Target]);
      }
      if (url === '/api/v1/apps/app-1/backup-policy' && method === 'GET') {
        return jsonResponse(policy);
      }
      if (url === '/api/v1/apps/app-1/backup-policy' && method === 'PUT') {
        const body = JSON.parse(String(init?.body));
        expect(body).toEqual({
          target_id: 'bkt_r2',
          schedule: '@weekly',
          include_files: true,
          include_databases: true,
          retention_count: 14,
          enabled: true,
        });
        policy = { ...policy, ...body };
        return jsonResponse(policy);
      }
      if (url === '/api/v1/apps/app-1/backups' && method === 'GET') {
        expect(init?.cache).toBe('no-store');
        return jsonResponse(snapshots);
      }
      if (url === '/api/v1/apps/app-1/backups' && method === 'POST') {
        expect(init?.cache).toBe('no-store');
        const createdSnap: BackupSnapshot = {
          id: 'snap_002',
          app_id: 'app-1',
          target_id: 'bkt_r2',
          status: 'completed',
          kind: 'manual',
          storage_path: 's3://panel-backups/prod/app-1/snap_002.tar.gz.enc',
          size_bytes: 6 * 1024 * 1024,
          sha256: 'c'.repeat(64),
          encrypted: true,
          created_at: '2026-12-30T09:15:00Z',
        };
        snapshots = [createdSnap, ...snapshots];
        return jsonResponse(createdSnap, 201);
      }
      if (url === '/api/v1/apps/app-1/backups/snap_001/restore' && method === 'POST') {
        const body = JSON.parse(String(init?.body));
        expect(body).toEqual({ restore_files: true, restore_databases: true });
        expect(init?.cache).toBe('no-store');
        const res: RestoreBackupResult = {
          snapshot_id: 'snap_001',
          app_id: 'app-1',
          restored: true,
          files_restored: 42,
          databases_restored: 1,
          completed_at: '2026-12-30T09:20:00Z',
        };
        return jsonResponse(res);
      }
      if (url === '/api/v1/apps/app-1/backups/snap_001' && method === 'DELETE') {
        snapshots = snapshots.filter((s) => s.id !== 'snap_001');
        return new Response(null, { status: 204 });
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    renderWithProviders(<BackupsView appId="app-1" />);

    expect(await screen.findByText('snap_001')).toBeInTheDocument();
    expect(screen.getByText('5.0 MB')).toBeInTheDocument();
    expect(screen.getByText('Encrypted')).toBeInTheDocument();
    expect(
      screen.getByRole('button', { name: new RegExp(`copy sha-256 ${'b'.repeat(64)}`, 'i') }),
    ).toBeInTheDocument();

    // Update policy via Schedule Policy Drawer
    await user.click(screen.getByRole('button', { name: /schedule policy/i }));
    const policyDrawer = screen.getByRole('dialog', { name: /backup schedule policy/i });
    await user.selectOptions(within(policyDrawer).getByLabelText(/storage target/i), 'bkt_r2');
    await user.selectOptions(within(policyDrawer).getByLabelText(/schedule preset/i), '@weekly');
    const retentionInput = within(policyDrawer).getByLabelText(/retention count/i);
    await user.clear(retentionInput);
    await user.type(retentionInput, '14');
    await user.click(within(policyDrawer).getByRole('button', { name: /save policy/i }));

    await waitFor(() => {
      expect(screen.queryByRole('dialog', { name: /backup schedule policy/i })).not.toBeInTheDocument();
    });

    // Trigger Backup Now
    await user.click(screen.getByRole('button', { name: /backup now/i }));
    expect(await screen.findByText('snap_002')).toBeInTheDocument();

    // 1-Click Restore snap_001
    const snap1Row = screen.getByText('snap_001').closest('tr')!;
    await user.click(within(snap1Row).getByRole('button', { name: /^restore$/i }));
    const restoreModal = screen.getByRole('dialog', { name: /confirm 1-click restore/i });
    await user.click(within(restoreModal).getByRole('button', { name: /restore snapshot/i }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog', { name: /confirm 1-click restore/i })).not.toBeInTheDocument();
    });

    // Delete snap_001
    const snap1RowAgain = screen.getByText('snap_001').closest('tr')!;
    await user.click(within(snap1RowAgain).getByRole('button', { name: /^delete$/i }));
    const delModal = screen.getByRole('dialog', { name: /delete backup snapshot/i });
    await user.click(within(delModal).getByRole('button', { name: /delete snapshot/i }));
    await waitFor(() => {
      expect(screen.queryByText('snap_001')).not.toBeInTheDocument();
    });
  });
});
