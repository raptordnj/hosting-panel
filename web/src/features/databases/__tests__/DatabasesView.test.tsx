import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClientProvider } from '@tanstack/react-query';
import { DatabasesView } from '../DatabasesView';
import { ToastProvider } from '../../../components/ui';
import { clearCsrfToken, setCsrfToken } from '../../../lib/api';
import { createQueryClient } from '../../../lib/queryClient';
import type {
  DatabaseAttachment,
  DumpDatabaseResult,
  ProvisionedDatabase,
  RestoreDatabaseResult,
  RotatedDatabaseCredentials,
} from '../databasesApi';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const existingDb: DatabaseAttachment = {
  id: 'db_001',
  app_id: 'app-1',
  engine_id: 'eng_local_postgres',
  engine: 'postgres',
  database_name: 'shop_prod',
  username: 'shop_user',
  host: '127.0.0.1',
  port: 5432,
  env_var_name: 'DATABASE_URL',
  masked_dsn: 'postgres://shop_user:********@127.0.0.1:5432/shop_prod?sslmode=prefer',
  created_at: '2026-12-30T08:00:00Z',
  updated_at: '2026-12-30T08:00:00Z',
};

function renderView(appId = 'app-1') {
  const queryClient = createQueryClient();
  return render(
    <QueryClientProvider client={queryClient}>
      <ToastProvider>
        <DatabasesView appId={appId} />
      </ToastProvider>
    </QueryClientProvider>,
  );
}

describe('DatabasesView', () => {
  beforeEach(() => {
    clearCsrfToken();
    setCsrfToken('test-csrf-token');
    vi.restoreAllMocks();
  });

  it('lists databases with masked DSN and provisions a new database with one-time credentials reveal', async () => {
    const user = userEvent.setup();
    const listItems: DatabaseAttachment[] = [existingDb];

    const created: ProvisionedDatabase = {
      id: 'db_002',
      app_id: 'app-1',
      engine_id: 'eng_local_mariadb',
      engine: 'mariadb',
      database_name: 'analytics_db',
      username: 'analytics_usr',
      host: '127.0.0.1',
      port: 3306,
      env_var_name: 'ANALYTICS_DB_URL',
      masked_dsn: 'mariadb://analytics_usr:********@127.0.0.1:3306/analytics_db',
      password: 'SuperSecretOneTimePassword123',
      connection_dsn: 'mariadb://analytics_usr:SuperSecretOneTimePassword123@127.0.0.1:3306/analytics_db',
      created_at: '2026-12-30T09:00:00Z',
      updated_at: '2026-12-30T09:00:00Z',
    };

    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/apps/app-1/databases' && method === 'GET') {
        return jsonResponse(listItems);
      }
      if (url === '/api/v1/apps/app-1/databases' && method === 'POST') {
        const body = JSON.parse(String(init?.body));
        expect(body).toEqual({
          engine: 'mariadb',
          database_name: 'analytics_db',
          username: 'analytics_usr',
          env_var_name: 'ANALYTICS_DB_URL',
        });
        expect(init?.cache).toBe('no-store');
        listItems.push(created);
        return jsonResponse(created, 201);
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    renderView();

    expect(await screen.findByText('shop_prod')).toBeInTheDocument();
    expect(
      screen.getByText('postgres://shop_user:********@127.0.0.1:5432/shop_prod?sslmode=prefer'),
    ).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /provision database/i }));

    const dialog = screen.getByRole('dialog', { name: /provision database/i });
    await user.selectOptions(within(dialog).getByLabelText(/database engine/i), 'mariadb');
    await user.type(within(dialog).getByLabelText(/database name/i), 'analytics_db');
    await user.type(within(dialog).getByLabelText(/username/i), 'analytics_usr');
    const envInput = within(dialog).getByLabelText(/environment variable name/i);
    await user.clear(envInput);
    await user.type(envInput, 'ANALYTICS_DB_URL');

    await user.click(within(dialog).getByRole('button', { name: /provision database/i }));

    const revealDialog = await screen.findByRole('dialog', {
      name: /database provisioned — one-time credentials/i,
    });
    expect(within(revealDialog).getByText('127.0.0.1:3306')).toBeInTheDocument();
    expect(within(revealDialog).getByText('analytics_db')).toBeInTheDocument();
    expect(within(revealDialog).getByText('analytics_usr')).toBeInTheDocument();

    // Reveal masked password & DSN CopyFields
    const revealButtons = within(revealDialog).getAllByRole('button', { name: /reveal value/i });
    expect(revealButtons).toHaveLength(2);
    await user.click(revealButtons[0]!);
    await user.click(revealButtons[1]!);
    expect(within(revealDialog).getByText('SuperSecretOneTimePassword123')).toBeInTheDocument();
    expect(within(revealDialog).getByText(created.connection_dsn)).toBeInTheDocument();

    await user.click(within(revealDialog).getByRole('button', { name: /i have saved these credentials/i }));
    await waitFor(() => {
      expect(screen.queryByText('SuperSecretOneTimePassword123')).not.toBeInTheDocument();
    });
    expect(fetchMock).toHaveBeenCalled();
  });

  it('supports password rotation, SQL dump, SQL restore, and typed-name drop confirmation', async () => {
    const user = userEvent.setup();
    let dbs: DatabaseAttachment[] = [existingDb];

    const rotatedResp: RotatedDatabaseCredentials = {
      id: existingDb.id,
      app_id: existingDb.app_id,
      engine: 'postgres',
      database_name: existingDb.database_name,
      username: existingDb.username,
      password: 'RotatedPasswordXYZ999',
      connection_dsn: 'postgres://shop_user:RotatedPasswordXYZ999@127.0.0.1:5432/shop_prod?sslmode=prefer',
      masked_dsn: existingDb.masked_dsn,
      updated_at: '2026-12-30T09:10:00Z',
    };

    const dumpResp: DumpDatabaseResult = {
      database_id: existingDb.id,
      app_id: existingDb.app_id,
      engine: 'postgres',
      database_name: existingDb.database_name,
      output_path: '/var/lib/hosting-panel/dumps/app-1/shop_prod.sql.gz',
      size_bytes: 20480,
      sha256: 'a'.repeat(64),
      duration_ms: 145,
      gzip: true,
      created_at: '2026-12-30T09:11:00Z',
    };

    const restoreResp: RestoreDatabaseResult = {
      database_id: existingDb.id,
      app_id: existingDb.app_id,
      engine: 'postgres',
      database_name: existingDb.database_name,
      restored: true,
      duration_ms: 210,
      message: 'Restored cleanly',
      restored_at: '2026-12-30T09:12:00Z',
    };

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/apps/app-1/databases' && method === 'GET') {
        return jsonResponse(dbs);
      }
      if (url === '/api/v1/apps/app-1/databases/db_001/rotate-password' && method === 'POST') {
        expect(init?.cache).toBe('no-store');
        return jsonResponse(rotatedResp);
      }
      if (url === '/api/v1/apps/app-1/databases/db_001/dump' && method === 'POST') {
        expect(init?.cache).toBe('no-store');
        return jsonResponse(dumpResp);
      }
      if (url === '/api/v1/apps/app-1/databases/db_001/restore' && method === 'POST') {
        const body = JSON.parse(String(init?.body));
        expect(body).toEqual({
          input_path: '/var/lib/hosting-panel/dumps/app-1/shop_prod.sql.gz',
          expected_sha256: 'a'.repeat(64),
        });
        expect(init?.cache).toBe('no-store');
        return jsonResponse(restoreResp);
      }
      if (url === '/api/v1/apps/app-1/databases/db_001' && method === 'DELETE') {
        dbs = [];
        return new Response(null, { status: 204 });
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    renderView();
    expect(await screen.findByText('shop_prod')).toBeInTheDocument();

    // 1. Rotate Password
    await user.click(screen.getByRole('button', { name: /rotate password/i }));
    const rotateModal = await screen.findByRole('dialog', {
      name: /password rotated — one-time credentials/i,
    });
    const revBtn = within(rotateModal).getAllByRole('button', { name: /reveal value/i })[0]!;
    await user.click(revBtn);
    expect(within(rotateModal).getByText('RotatedPasswordXYZ999')).toBeInTheDocument();
    await user.click(within(rotateModal).getByRole('button', { name: /i have saved these credentials/i }));

    // 2. Dump SQL
    await user.click(screen.getByRole('button', { name: /dump sql/i }));
    const dumpModal = screen.getByRole('dialog', { name: /dump sql/i });
    await user.click(within(dumpModal).getByRole('button', { name: /run sql dump/i }));
    expect(
      await within(dumpModal).findByText('/var/lib/hosting-panel/dumps/app-1/shop_prod.sql.gz'),
    ).toBeInTheDocument();
    expect(within(dumpModal).getByText('a'.repeat(64))).toBeInTheDocument();
    await user.click(within(dumpModal).getByRole('button', { name: /^close$/i }));

    // 3. Restore SQL
    await user.click(screen.getByRole('button', { name: /restore sql/i }));
    const restoreModal = screen.getByRole('dialog', { name: /restore sql/i });
    await user.type(
      within(restoreModal).getByLabelText(/dump file path/i),
      '/var/lib/hosting-panel/dumps/app-1/shop_prod.sql.gz',
    );
    await user.type(within(restoreModal).getByLabelText(/expected sha-256/i), 'a'.repeat(64));
    await user.click(within(restoreModal).getByRole('button', { name: /restore database/i }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog', { name: /restore sql/i })).not.toBeInTheDocument();
    });

    // 4. Drop Database with typed-name confirmation
    await user.click(screen.getByRole('button', { name: /^drop$/i }));
    const dropModal = screen.getByRole('dialog', { name: /drop database/i });
    const confirmBtn = within(dropModal).getByRole('button', { name: /drop database/i });
    expect(confirmBtn).toBeDisabled();

    await user.type(within(dropModal).getByLabelText(/type/i), 'wrong_name');
    expect(confirmBtn).toBeDisabled();

    await user.clear(within(dropModal).getByLabelText(/type/i));
    await user.type(within(dropModal).getByLabelText(/type/i), 'shop_prod');
    expect(confirmBtn).toBeEnabled();

    await user.click(confirmBtn);
    await waitFor(() => {
      expect(screen.getByText(/no databases provisioned yet/i)).toBeInTheDocument();
    });
  });
});
