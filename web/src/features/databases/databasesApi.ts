import { apiRequest } from '../../lib/api';

export type DatabaseEngine = 'postgres' | 'mysql' | 'mariadb';

export interface DatabaseAttachment {
  id: string;
  app_id: string;
  engine_id: string;
  engine: DatabaseEngine;
  database_name: string;
  username: string;
  host: string;
  port: number;
  env_var_name: string;
  masked_dsn: string;
  created_at: string;
  updated_at: string;
}

export interface CreateDatabaseRequest {
  engine_id?: string;
  engine: DatabaseEngine;
  database_name: string;
  username: string;
  env_var_name?: string;
}

export interface ProvisionedDatabase extends DatabaseAttachment {
  password: string;
  connection_dsn: string;
}

export interface RotatedDatabaseCredentials {
  id: string;
  app_id: string;
  engine: DatabaseEngine;
  database_name: string;
  username: string;
  password: string;
  connection_dsn: string;
  masked_dsn: string;
  updated_at: string;
}

export interface DumpDatabaseRequest {
  output_path?: string;
  gzip?: boolean;
}

export interface DumpDatabaseResult {
  database_id: string;
  app_id: string;
  engine: DatabaseEngine;
  database_name: string;
  output_path: string;
  size_bytes: number;
  sha256: string;
  duration_ms: number;
  gzip: boolean;
  created_at: string;
}

export interface RestoreDatabaseRequest {
  input_path: string;
  expected_sha256?: string;
}

export interface RestoreDatabaseResult {
  database_id: string;
  app_id: string;
  engine: DatabaseEngine;
  database_name: string;
  restored: boolean;
  duration_ms: number;
  message?: string;
  restored_at: string;
}

interface WrappedList<T> {
  items?: T[];
}

function enc(segment: string): string {
  return encodeURIComponent(segment);
}

export const databasesQueryKeys = {
  byApp: (appId: string) => ['databases', 'app', appId] as const,
} as const;

export const databasesApi = {
  async list(appId: string): Promise<DatabaseAttachment[]> {
    const res = await apiRequest<DatabaseAttachment[] | WrappedList<DatabaseAttachment>>(
      `/api/v1/apps/${enc(appId)}/databases`,
      { method: 'GET' },
    );
    return Array.isArray(res) ? res : (res?.items ?? []);
  },

  create(appId: string, req: CreateDatabaseRequest): Promise<ProvisionedDatabase> {
    return apiRequest<ProvisionedDatabase>(`/api/v1/apps/${enc(appId)}/databases`, {
      method: 'POST',
      body: req,
      noStore: true,
    });
  },

  remove(appId: string, dbId: string): Promise<void> {
    return apiRequest<void>(`/api/v1/apps/${enc(appId)}/databases/${enc(dbId)}`, {
      method: 'DELETE',
    });
  },

  rotatePassword(appId: string, dbId: string): Promise<RotatedDatabaseCredentials> {
    return apiRequest<RotatedDatabaseCredentials>(
      `/api/v1/apps/${enc(appId)}/databases/${enc(dbId)}/rotate-password`,
      {
        method: 'POST',
        noStore: true,
      },
    );
  },

  dump(appId: string, dbId: string, req: DumpDatabaseRequest = {}): Promise<DumpDatabaseResult> {
    return apiRequest<DumpDatabaseResult>(
      `/api/v1/apps/${enc(appId)}/databases/${enc(dbId)}/dump`,
      {
        method: 'POST',
        body: req,
        noStore: true,
      },
    );
  },

  restore(
    appId: string,
    dbId: string,
    req: RestoreDatabaseRequest,
  ): Promise<RestoreDatabaseResult> {
    return apiRequest<RestoreDatabaseResult>(
      `/api/v1/apps/${enc(appId)}/databases/${enc(dbId)}/restore`,
      {
        method: 'POST',
        body: req,
        noStore: true,
      },
    );
  },
};
