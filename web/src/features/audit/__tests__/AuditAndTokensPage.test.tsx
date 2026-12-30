import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClientProvider } from '@tanstack/react-query';
import { AuditAndTokensPage } from '../AuditAndTokensPage';
import { ScopeProvider } from '../../../lib/scope';
import { clearCsrfToken, setCsrfToken } from '../../../lib/api';
import { createQueryClient, queryKeys } from '../../../lib/queryClient';
import type { APIToken, AuditLog, RoleBinding } from '../../../lib/types';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const adminBinding: RoleBinding = {
  id: 'rb-admin',
  user_id: 'u-admin',
  scope_type: 'global',
  role: 'global_admin',
  created_at: '2026-12-29T00:00:00Z',
};

describe('AuditAndTokensPage', () => {
  beforeEach(() => {
    clearCsrfToken();
    setCsrfToken('test-csrf-audit');
    vi.restoreAllMocks();
  });

  it('lists no-store audit logs with filters and creates & revokes API tokens with immediate invalidation', async () => {
    let tokens: APIToken[] = [
      {
        id: 'tok-existing',
        user_id: 'u-admin',
        name: 'terraform-prod',
        prefix: 'hp_tf99',
        scopes: ['apps:read', 'zones:read'],
        created_at: '2026-12-29T10:00:00Z',
      },
    ];

    const auditLogs: AuditLog[] = [
      {
        id: 'aud-1',
        actor_user_id: 'u-admin',
        actor_email: 'admin@acme.example',
        action: 'auth.login',
        resource_type: 'session',
        resource_id: 'sess-1',
        ip_address: '192.168.1.50',
        metadata: { auth_method: 'password' },
        created_at: '2026-12-30T08:00:00Z',
      },
    ];

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';

      if (url.startsWith('/api/v1/audit') && method === 'GET') {
        expect(init?.cache).toBe('no-store');
        return jsonResponse({ items: auditLogs });
      }
      if (url === '/api/v1/auth/tokens' && method === 'GET') {
        expect(init?.cache).toBe('no-store');
        return jsonResponse({ items: tokens });
      }
      if (url === '/api/v1/auth/2fa/status' && method === 'GET') {
        expect(init?.cache).toBe('no-store');
        return jsonResponse({ enabled: false, verified_at: null, recovery_codes_remaining: 0 });
      }
      if (url === '/api/v1/auth/tokens' && method === 'POST') {
        expect(init?.cache).toBe('no-store');
        expect(new Headers(init?.headers).get('X-CSRF-Token')).toBe('test-csrf-audit');
        const body = JSON.parse(String(init?.body)) as {
          name: string;
          scopes: string[];
          ttl_seconds?: number;
        };
        const created: APIToken = {
          id: 'tok-ci-1',
          user_id: 'u-admin',
          name: body.name,
          prefix: 'hp_ci01',
          scopes: body.scopes,
          created_at: '2026-12-30T08:05:00Z',
        };
        tokens = [created, ...tokens];
        return jsonResponse(
          {
            token: created,
            raw_token: 'hp_ci01_super_secret_raw_bearer_token',
          },
          201,
        );
      }
      if (url === '/api/v1/auth/tokens/tok-existing' && method === 'DELETE') {
        expect(new Headers(init?.headers).get('X-CSRF-Token')).toBe('test-csrf-audit');
        tokens = tokens.map((t) =>
          t.id === 'tok-existing' ? { ...t, revoked_at: '2026-12-30T08:06:00Z' } : t,
        );
        return new Response(null, { status: 204 });
      }

      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });
    vi.stubGlobal('fetch', fetchMock);

    const queryClient = createQueryClient();
    const invalidateSpy = vi.spyOn(queryClient, 'invalidateQueries');
    const user = userEvent.setup();

    render(
      <QueryClientProvider client={queryClient}>
        <ScopeProvider
          userId="u-admin"
          initialBindings={[adminBinding]}
          initialZones={[]}
          initialSubzones={[]}
        >
          <AuditAndTokensPage />
        </ScopeProvider>
      </QueryClientProvider>,
    );

    // 1. Audit Trail renders live audit event & Panel 2FA card is embedded on the same page
    expect(await screen.findByText('auth.login')).toBeInTheDocument();
    expect(screen.getByText('admin@acme.example')).toBeInTheDocument();
    expect(screen.getByText('192.168.1.50')).toBeInTheDocument();
    expect(await screen.findByText(/panel two-factor authentication/i)).toBeInTheDocument();

    // 2. Create API Token modal -> reveals one-time raw bearer token & invalidates queries
    await user.click(screen.getByRole('button', { name: /create api token/i }));
    await user.type(screen.getByLabelText(/token name/i), 'github-actions-ci');
    await user.click(screen.getByRole('button', { name: /generate token/i }));

    const rawBanner = await screen.findByTestId('raw-token-banner');
    expect(rawBanner).toHaveTextContent('hp_ci01_super_secret_raw_bearer_token');
    expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: queryKeys.auth.tokens });
    expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: queryKeys.auth.audit });

    // 3. Token table lists both new & existing tokens and supports revoking
    expect(await screen.findByText('github-actions-ci')).toBeInTheDocument();
    expect(screen.getByText('terraform-prod')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /revoke token terraform-prod/i }));
    await waitFor(() => {
      expect(
        screen.queryByRole('button', { name: /revoke token terraform-prod/i }),
      ).not.toBeInTheDocument();
    });
  });
});
