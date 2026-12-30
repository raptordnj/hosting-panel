import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClientProvider } from '@tanstack/react-query';
import { StagingPanel } from '../StagingPanel';
import { ProcessControlCard } from '../ProcessControlCard';
import { DeploymentsPanel } from '../DeploymentsPanel';
import { SecretsEditorCard } from '../SecretsEditorCard';
import { clearCsrfToken, setCsrfToken } from '../../../lib/api';
import { createQueryClient, queryKeys } from '../../../lib/queryClient';
import type {
  AppSpec,
  ProcessAction,
  ProcessStatusResponse,
  SecretMetadata,
  Workflow,
} from '../../../lib/types';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const prodApp: AppSpec = {
  id: 'app-prod-1',
  name: 'Storefront',
  slug: 'storefront',
  zone_id: 'zone-1',
  provider_id: 'nodejs',
  runtime_version: '22.14.0',
  migration_policy: 'AUTO_WITH_SNAPSHOT',
  status: 'active',
  primary_domain: 'shop.example.com',
  resources: { cpu_millicores: 1000, memory_mb: 1024, disk_gb: 20, tasks_max: 256 },
  active_release_id: 'rel-102',
  created_at: '2026-12-29T00:00:00Z',
  updated_at: '2026-12-29T00:00:00Z',
};

const stagingCloneApp: AppSpec = {
  ...prodApp,
  id: 'app-stg-1',
  name: 'Storefront Staging',
  slug: 'storefront-staging',
  primary_domain: 'staging.shop.example.com',
  staging_of_app_id: 'app-prod-1',
  active_release_id: 'rel-stg-7',
};

describe('StagingPanel, ProcessControlCard, DeploymentsPanel & SecretsEditorCard', () => {
  beforeEach(() => {
    clearCsrfToken();
    setCsrfToken('csrf-panels-token');
    vi.restoreAllMocks();
  });

  it('StagingPanel clones to staging with customized fields, promotes linked clones, and promotes from staging view', async () => {
    const user = userEvent.setup();
    const onStagingCreated = vi.fn();
    let cloneBody: unknown = null;
    const promoteCalls: Array<{ url: string; body: Record<string, unknown> }> = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';

      if (url === '/api/v1/apps/app-prod-1/staging/clone' && method === 'POST') {
        expect(init?.cache).toBe('no-store');
        cloneBody = JSON.parse(String(init?.body));
        return jsonResponse(stagingCloneApp, 201);
      }

      if (url === '/api/v1/apps/app-stg-1/staging/promote' && method === 'POST') {
        expect(init?.cache).toBe('no-store');
        promoteCalls.push({ url, body: JSON.parse(String(init?.body)) });
        return jsonResponse(
          {
            id: `wf-promote-${promoteCalls.length}`,
            kind: 'DEPLOY_APP',
            status: 'PENDING',
            idempotency_key: 'idem',
            app_id: 'app-prod-1',
            submitted_by: 'u-admin',
            created_at: '2026-12-30T09:00:00Z',
            updated_at: '2026-12-30T09:00:00Z',
          },
          202,
        );
      }

      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    const queryClient = createQueryClient();

    const { rerender } = render(
      <QueryClientProvider client={queryClient}>
        <StagingPanel
          app={prodApp}
          stagingClones={[stagingCloneApp]}
          onStagingCreated={onStagingCreated}
        />
      </QueryClientProvider>,
    );

    // Prefilled staging inputs & toggle clone_secrets off
    const nameInput = screen.getByLabelText('Staging Name') as HTMLInputElement;
    const slugInput = screen.getByLabelText('Staging Slug') as HTMLInputElement;
    const domainInput = screen.getByLabelText('Staging Primary Domain') as HTMLInputElement;
    expect(nameInput.value).toBe('Storefront Staging');
    expect(slugInput.value).toBe('storefront-staging');
    expect(domainInput.value).toBe('staging.shop.example.com');

    await user.clear(domainInput);
    await user.type(domainInput, 'qa.shop.example.com');
    await user.click(screen.getByLabelText(/clone encrypted secrets/i));
    await user.click(screen.getByRole('button', { name: /clone to staging/i }));

    expect(await screen.findByText(/cloned staging app/i)).toBeInTheDocument();
    expect(cloneBody).toEqual({
      name: 'Storefront Staging',
      slug: 'storefront-staging',
      primary_domain: 'qa.shop.example.com',
      clone_secrets: false,
    });
    expect(onStagingCreated).toHaveBeenCalledWith(stagingCloneApp);

    // One-click promote from Linked Staging Environments list
    await user.click(screen.getByRole('button', { name: /^promote to production$/i }));
    expect(await screen.findByText(/wf-promote-1/i)).toBeInTheDocument();
    expect(promoteCalls[0]?.body.release_id).toBe('rel-stg-7');
    expect(typeof promoteCalls[0]?.body.idempotency_key).toBe('string');

    // Staging app view allows overriding release ID and promoting
    rerender(
      <QueryClientProvider client={queryClient}>
        <StagingPanel app={stagingCloneApp} />
      </QueryClientProvider>,
    );

    expect(screen.getByText('Staging Clone')).toBeInTheDocument();
    const relInput = screen.getByLabelText(/release id to promote/i);
    await user.clear(relInput);
    await user.type(relInput, 'rel-stg-99');
    await user.click(screen.getByRole('button', { name: /promote staging to production/i }));

    expect(await screen.findByText(/wf-promote-2/i)).toBeInTheDocument();
    expect(promoteCalls[1]?.body.release_id).toBe('rel-stg-99');
  });

  it('ProcessControlCard renders systemd telemetry, crash-loop alert, and executes all lifecycle controls', async () => {
    const user = userEvent.setup();
    const invokedActions: ProcessAction[] = [];

    let statusResp: ProcessStatusResponse = {
      app_id: 'app-prod-1',
      unit_name: 'hosting-app-prod-1.service',
      status: 'CRASH_LOOP_BACKOFF',
      active_state: 'failed',
      sub_state: 'crash-loop-backoff',
      main_pid: 0,
      restart_count: 6,
      uptime_seconds: 93784, // 1d 2h 3m 4s
      last_exit_code: 137,
    };

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';

      if (url === '/api/v1/apps/app-prod-1/process/status' && method === 'GET') {
        expect(init?.cache).toBe('no-store');
        return jsonResponse(statusResp);
      }

      const match = /^\/api\/v1\/apps\/app-prod-1\/process\/(start|stop|restart|reload|enable|disable)$/.exec(
        url,
      );
      if (match && method === 'POST') {
        const action = match[1] as ProcessAction;
        expect(new Headers(init?.headers).get('X-CSRF-Token')).toBe('csrf-panels-token');
        invokedActions.push(action);
        statusResp = {
          ...statusResp,
          status: action === 'stop' ? 'INACTIVE' : 'ACTIVE',
          active_state: action === 'stop' ? 'inactive' : 'active',
          sub_state: action === 'stop' ? 'dead' : 'running',
          main_pid: action === 'stop' ? 0 : 7742,
          last_exit_code: 0,
        };
        return jsonResponse(statusResp);
      }

      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    const queryClient = createQueryClient();

    render(
      <QueryClientProvider client={queryClient}>
        <ProcessControlCard appId="app-prod-1" />
      </QueryClientProvider>,
    );

    expect(await screen.findByTestId('crash-loop-alert')).toHaveTextContent(
      'Crash-Loop Protection Triggered',
    );
    expect(screen.getByText('1d 2h 3m 4s')).toBeInTheDocument();
    expect(screen.getByTitle('hosting-app-prod-1.service')).toBeInTheDocument();
    expect(screen.getByText('137')).toBeInTheDocument();

    for (const btnLabel of ['Start', 'Reload', 'Restart', 'Enable', 'Disable', 'Stop']) {
      await user.click(screen.getByRole('button', { name: btnLabel }));
      await waitFor(() => {
        expect(invokedActions).toContain(btnLabel.toLowerCase());
      });
    }

    expect(invokedActions).toEqual(['start', 'reload', 'restart', 'enable', 'disable', 'stop']);
    expect(screen.queryByTestId('crash-loop-alert')).not.toBeInTheDocument();
  });

  it('DeploymentsPanel triggers deploys and rolls back with client-side IrreversibleMigrationWarning detection', async () => {
    const user = userEvent.setup();
    const deployBodies: Array<Record<string, unknown>> = [];
    const rollbackBodies: Array<Record<string, unknown>> = [];

    const workflows: Workflow[] = [
      {
        id: 'wf-102',
        kind: 'DEPLOY_APP',
        status: 'SUCCEEDED',
        idempotency_key: 'dep-102',
        app_id: 'app-prod-1',
        submitted_by: 'u-admin',
        payload: {
          release_id: 'rel-102',
          commit_sha: 'deadbeef102',
          irreversible_migration_ran: true,
        },
        created_at: '2026-12-30T08:00:00Z',
        updated_at: '2026-12-30T08:01:00Z',
      },
      {
        id: 'wf-101',
        kind: 'DEPLOY_APP',
        status: 'SUCCEEDED',
        idempotency_key: 'dep-101',
        app_id: 'app-prod-1',
        submitted_by: 'u-admin',
        payload: {
          release_id: 'rel-101',
          commit_sha: 'cafebabe101',
          irreversible_migration_ran: false,
        },
        created_at: '2026-12-29T08:00:00Z',
        updated_at: '2026-12-29T08:01:00Z',
      },
    ];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';

      if (url === '/api/v1/apps/app-prod-1/workflows' && method === 'GET') {
        return jsonResponse({ items: workflows });
      }
      if (url === '/api/v1/apps/app-prod-1/deploy' && method === 'POST') {
        deployBodies.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
        return jsonResponse(
          {
            id: 'wf-103',
            kind: 'DEPLOY_APP',
            status: 'PENDING',
            idempotency_key: 'dep-103',
            app_id: 'app-prod-1',
            submitted_by: 'u-admin',
            created_at: '2026-12-30T09:00:00Z',
            updated_at: '2026-12-30T09:00:00Z',
          },
          202,
        );
      }
      if (url === '/api/v1/apps/app-prod-1/rollback' && method === 'POST') {
        rollbackBodies.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
        // Server omits explicit warning -> component still synthesizes warning from crossed releases
        return jsonResponse(
          {
            id: 'wf-rb-1',
            kind: 'ROLLBACK_APP',
            status: 'SUCCEEDED',
            idempotency_key: 'rb-1',
            app_id: 'app-prod-1',
            submitted_by: 'u-admin',
            payload: { target_release_id: 'rel-101' },
            created_at: '2026-12-30T09:05:00Z',
            updated_at: '2026-12-30T09:05:10Z',
          },
          202,
        );
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    const queryClient = createQueryClient();

    render(
      <QueryClientProvider client={queryClient}>
        <DeploymentsPanel app={prodApp} />
      </QueryClientProvider>,
    );

    expect(await screen.findByText('rel-102')).toBeInTheDocument();
    expect(screen.getByText('Live')).toBeInTheDocument();
    expect(screen.getByText('Irreversible Migration')).toBeInTheDocument();
    // Active release must not offer rollback; previous release must
    expect(screen.queryByRole('button', { name: /rollback to rel-102/i })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: /rollback to rel-101/i })).toBeInTheDocument();

    // Trigger new deployment with custom ref & SHA
    const refInput = screen.getByLabelText(/git ref/i);
    await user.clear(refInput);
    await user.type(refInput, 'release/v2');
    await user.type(screen.getByLabelText(/commit sha/i), '99887766');
    await user.click(screen.getByRole('button', { name: /trigger deploy/i }));

    await waitFor(() => {
      expect(deployBodies[0]?.git_ref).toBe('release/v2');
      expect(deployBodies[0]?.commit_sha).toBe('99887766');
    });
    expect(screen.getByLabelText(/commit sha/i)).toHaveValue('');

    // Rollback to rel-101 crossing rel-102 irreversible migration
    await user.click(screen.getByRole('button', { name: /rollback to rel-101/i }));

    const warning = await screen.findByTestId('irreversible-migration-warning');
    expect(rollbackBodies[0]?.target_release_id).toBe('rel-101');
    expect(warning).toHaveTextContent(/crosses irreversible database migration/i);
    expect(warning).toHaveTextContent('rel-102');
  });

  it('SecretsEditorCard masks values by default, reveals/hides on demand, and saves new encrypted secrets', async () => {
    const user = userEvent.setup();
    let masked: SecretMetadata[] = [
      { key: 'JWT_SECRET', masked_value: '********', updated_at: '2026-12-30T08:00:00Z' },
    ];
    let decrypted: Record<string, string> = {
      JWT_SECRET: 'super-secret-jwt-value',
    };
    let putPayload: Record<string, string> | null = null;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';

      if (url === '/api/v1/apps/app-prod-1/secrets/masked' && method === 'GET') {
        return jsonResponse({ items: masked });
      }
      if (url === '/api/v1/apps/app-prod-1/secrets' && method === 'GET') {
        expect(init?.cache).toBe('no-store');
        return jsonResponse(decrypted);
      }
      if (url === '/api/v1/apps/app-prod-1/secrets' && method === 'PUT') {
        expect(init?.cache).toBe('no-store');
        putPayload = JSON.parse(String(init?.body)) as Record<string, string>;
        decrypted = { ...decrypted, ...putPayload };
        masked = Object.keys(decrypted).map((k) => ({
          key: k,
          masked_value: '********',
          updated_at: '2026-12-30T09:00:00Z',
        }));
        return new Response(null, { status: 204 });
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    const queryClient = createQueryClient();
    const invalidateSpy = vi.spyOn(queryClient, 'invalidateQueries');

    render(
      <QueryClientProvider client={queryClient}>
        <SecretsEditorCard appId="app-prod-1" />
      </QueryClientProvider>,
    );

    expect(await screen.findByText('JWT_SECRET')).toBeInTheDocument();
    expect(screen.getByText('********')).toBeInTheDocument();
    expect(screen.queryByText('super-secret-jwt-value')).not.toBeInTheDocument();
    expect(screen.getByLabelText('Secret value 1')).toHaveAttribute('type', 'password');

    // Reveal decrypts and switches draft input to visible text
    await user.click(screen.getByRole('button', { name: /reveal secrets/i }));
    expect(await screen.findByText('super-secret-jwt-value')).toBeInTheDocument();
    expect(screen.getByLabelText('Secret value 1')).toHaveAttribute('type', 'text');

    // Hide masks again and clears inputs
    await user.click(screen.getByRole('button', { name: /hide secrets/i }));
    expect(screen.queryByText('super-secret-jwt-value')).not.toBeInTheDocument();
    expect(screen.getByLabelText('Secret value 1')).toHaveAttribute('type', 'password');
    expect(screen.getByLabelText('Secret key 1')).toHaveValue('');

    // Add a new secret and save
    await user.type(screen.getByLabelText('Secret key 1'), 'SMTP_PASS');
    await user.type(screen.getByLabelText('Secret value 1'), 'mail-secret-42');
    await user.click(screen.getByRole('button', { name: /save encrypted secrets/i }));

    expect(await screen.findByRole('status')).toHaveTextContent('Saved 1 encrypted secret(s).');
    expect(putPayload).toEqual({ SMTP_PASS: 'mail-secret-42' });
    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: queryKeys.apps.secretsMasked('app-prod-1'),
    });
    expect(await screen.findByText('SMTP_PASS')).toBeInTheDocument();
  });
});
