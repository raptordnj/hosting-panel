import { ApiError, apiRequest } from '../../lib/api';

export type TargetKind = 'local' | 's3';

export type SnapshotStatus =
  | 'pending'
  | 'running'
  | 'completed'
  | 'succeeded'
  | 'failed'
  | 'restoring'
  | 'deleted';

export interface TargetConfig {
  local_path?: string;
  endpoint?: string;
  region?: string;
  bucket?: string;
  prefix?: string;
  access_key_id?: string;
  secret_access_key?: string;
  force_path_style?: boolean;
}

export interface MaskedTargetConfig extends TargetConfig {
  has_credentials?: boolean;
}

export interface BackupTarget {
  id: string;
  name: string;
  kind: TargetKind;
  config: MaskedTargetConfig;
  is_default: boolean;
  created_at: string;
  updated_at: string;
}

export interface CreateTargetRequest {
  name: string;
  kind: TargetKind;
  config: TargetConfig;
  is_default?: boolean;
}

export interface BackupPolicy {
  id: string;
  app_id: string;
  target_id: string;
  schedule: string;
  include_files: boolean;
  include_databases: boolean;
  retention_count: number;
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface UpsertPolicyRequest {
  target_id: string;
  schedule: string;
  include_files?: boolean;
  include_databases?: boolean;
  retention_count?: number;
  enabled?: boolean;
}

export interface BackupSnapshot {
  id: string;
  app_id: string;
  policy_id?: string | null;
  target_id?: string | null;
  status: SnapshotStatus;
  kind: string;
  storage_path: string;
  size_bytes: number;
  sha256?: string;
  encrypted: boolean;
  error_message?: string;
  started_at?: string | null;
  completed_at?: string | null;
  created_at: string;
}

export interface TriggerBackupRequest {
  target_id?: string;
  include_files?: boolean;
  include_databases?: boolean;
  kind?: string;
  encrypt?: boolean;
}

export interface RestoreBackupRequest {
  restore_files?: boolean;
  restore_databases?: boolean;
}

export interface RestoreBackupResult {
  snapshot_id: string;
  app_id: string;
  restored: boolean;
  files_restored: number;
  databases_restored: number;
  completed_at: string;
  message?: string;
}

interface WrappedList<T> {
  items?: T[];
}

function enc(segment: string): string {
  return encodeURIComponent(segment);
}

export const backupsQueryKeys = {
  targets: ['backups', 'targets'] as const,
  policy: (appId: string) => ['backups', 'policy', appId] as const,
  snapshots: (appId: string) => ['backups', 'snapshots', appId] as const,
} as const;

export const backupsApi = {
  async listTargets(): Promise<BackupTarget[]> {
    const res = await apiRequest<BackupTarget[] | WrappedList<BackupTarget>>(
      '/api/v1/backup-targets',
      { method: 'GET' },
    );
    return Array.isArray(res) ? res : (res?.items ?? []);
  },

  createTarget(req: CreateTargetRequest): Promise<BackupTarget> {
    return apiRequest<BackupTarget>('/api/v1/backup-targets', {
      method: 'POST',
      body: req,
      noStore: true,
    });
  },

  deleteTarget(targetId: string): Promise<void> {
    return apiRequest<void>(`/api/v1/backup-targets/${enc(targetId)}`, {
      method: 'DELETE',
      noStore: true,
    });
  },

  async getPolicy(appId: string): Promise<BackupPolicy | null> {
    try {
      return await apiRequest<BackupPolicy>(`/api/v1/apps/${enc(appId)}/backup-policy`, {
        method: 'GET',
      });
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        return null;
      }
      throw err;
    }
  },

  upsertPolicy(appId: string, req: UpsertPolicyRequest): Promise<BackupPolicy> {
    return apiRequest<BackupPolicy>(`/api/v1/apps/${enc(appId)}/backup-policy`, {
      method: 'PUT',
      body: req,
    });
  },

  async listSnapshots(appId: string): Promise<BackupSnapshot[]> {
    const res = await apiRequest<BackupSnapshot[] | WrappedList<BackupSnapshot>>(
      `/api/v1/apps/${enc(appId)}/backups`,
      {
        method: 'GET',
        noStore: true,
      },
    );
    return Array.isArray(res) ? res : (res?.items ?? []);
  },

  triggerBackup(appId: string, req: TriggerBackupRequest = {}): Promise<BackupSnapshot> {
    return apiRequest<BackupSnapshot>(`/api/v1/apps/${enc(appId)}/backups`, {
      method: 'POST',
      body: req,
      noStore: true,
    });
  },

  restoreSnapshot(
    appId: string,
    snapshotId: string,
    req: RestoreBackupRequest = {},
  ): Promise<RestoreBackupResult> {
    return apiRequest<RestoreBackupResult>(
      `/api/v1/apps/${enc(appId)}/backups/${enc(snapshotId)}/restore`,
      {
        method: 'POST',
        body: req,
        noStore: true,
      },
    );
  },

  deleteSnapshot(appId: string, snapshotId: string): Promise<void> {
    return apiRequest<void>(`/api/v1/apps/${enc(appId)}/backups/${enc(snapshotId)}`, {
      method: 'DELETE',
      noStore: true,
    });
  },
};
