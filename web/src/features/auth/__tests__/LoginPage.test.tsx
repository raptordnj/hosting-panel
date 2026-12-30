import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClientProvider } from '@tanstack/react-query';
import { LoginPage } from '../LoginPage';
import { SessionGuard } from '../SessionGuard';
import { clearCsrfToken, getCsrfToken } from '../../../lib/api';
import { createQueryClient, queryKeys } from '../../../lib/queryClient';

function jsonResponse(body: unknown, status = 200, contentType = 'application/json'): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': contentType },
  });
}

describe('LoginPage & SessionGuard', () => {
  beforeEach(() => {
    clearCsrfToken();
    vi.restoreAllMocks();
  });

  it('submits credentials to /api/v1/auth/login with no-store, primes CSRF, and invalidates session query', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValueOnce(
      jsonResponse({
        user: {
          id: 'u-admin',
          email: 'admin@hosting.local',
          display_name: 'Platform Admin',
          status: 'active',
          created_at: '2026-12-29T00:00:00Z',
          updated_at: '2026-12-29T00:00:00Z',
        },
        session_id: 'sess-1',
        csrf_token: 'csrf-from-login',
        expires_at: '2026-12-30T00:00:00Z',
      }),
    );
    vi.stubGlobal('fetch', fetchMock);

    const queryClient = createQueryClient();
    const invalidateSpy = vi.spyOn(queryClient, 'invalidateQueries');
    const onSuccess = vi.fn();
    const user = userEvent.setup();

    render(
      <QueryClientProvider client={queryClient}>
        <LoginPage onLoginSuccess={onSuccess} />
      </QueryClientProvider>,
    );

    await user.type(screen.getByLabelText(/email/i), 'admin@hosting.local');
    await user.type(screen.getByLabelText(/password/i), 'super-secret-pass');
    await user.click(screen.getByRole('button', { name: /sign in/i }));

    await waitFor(() => {
      expect(onSuccess).toHaveBeenCalledTimes(1);
    });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe('/api/v1/auth/login');
    expect(init?.method).toBe('POST');
    expect(init?.cache).toBe('no-store');
    expect(init?.credentials).toBe('include');
    expect(getCsrfToken()).toBe('csrf-from-login');
    expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: queryKeys.auth.session });
  });

  it('reveals Authenticator / Recovery Code input on 2FA-required 401 and submits totp_code', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse(
          {
            type: 'about:blank',
            title: 'Unauthorized',
            status: 401,
            detail: 'two-factor authentication code required or invalid',
          },
          401,
          'application/problem+json',
        ),
      )
      .mockResolvedValueOnce(
        jsonResponse(
          {
            type: 'about:blank',
            title: 'Unauthorized',
            status: 401,
            detail: 'two-factor authentication code required or invalid',
          },
          401,
          'application/problem+json',
        ),
      )
      .mockResolvedValueOnce(
        jsonResponse({
          user: {
            id: 'u-2fa',
            email: 'totp@hosting.local',
            display_name: 'Secured Admin',
            status: 'active',
            created_at: '2026-12-29T00:00:00Z',
            updated_at: '2026-12-29T00:00:00Z',
          },
          session_id: 'sess-2fa',
          csrf_token: 'csrf-from-2fa',
          expires_at: '2026-12-30T00:00:00Z',
        }),
      );
    vi.stubGlobal('fetch', fetchMock);

    const queryClient = createQueryClient();
    const onSuccess = vi.fn();
    const user = userEvent.setup();

    render(
      <QueryClientProvider client={queryClient}>
        <LoginPage onLoginSuccess={onSuccess} />
      </QueryClientProvider>,
    );

    expect(screen.queryByLabelText(/authenticator or recovery code/i)).not.toBeInTheDocument();

    await user.type(screen.getByLabelText(/email/i), 'totp@hosting.local');
    await user.type(screen.getByLabelText(/password/i), 'super-secret-pass');
    await user.click(screen.getByRole('button', { name: /sign in/i }));

    // Calm 2FA prompt & TOTP input appear automatically
    const totpInput = await screen.findByLabelText(/authenticator or recovery code/i);
    expect(totpInput).toBeInTheDocument();
    expect(screen.getByRole('status')).toHaveTextContent(/two-factor authentication is enabled/i);
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();

    // Submitting an invalid TOTP code surfaces the RFC 9457 error alert
    await user.type(totpInput, '000000');
    await user.click(screen.getByRole('button', { name: /verify & sign in/i }));
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(/two-factor authentication code required or invalid/i);

    // Submitting a valid TOTP code succeeds with { email, password, totp_code }
    await user.clear(totpInput);
    await user.type(totpInput, '482910');
    await user.click(screen.getByRole('button', { name: /verify & sign in/i }));

    await waitFor(() => {
      expect(onSuccess).toHaveBeenCalledTimes(1);
    });

    expect(fetchMock).toHaveBeenCalledTimes(3);
    const [, firstInit] = fetchMock.mock.calls[0];
    expect(JSON.parse(String(firstInit?.body))).toEqual({
      email: 'totp@hosting.local',
      password: 'super-secret-pass',
    });

    const [, thirdInit] = fetchMock.mock.calls[2];
    expect(JSON.parse(String(thirdInit?.body))).toEqual({
      email: 'totp@hosting.local',
      password: 'super-secret-pass',
      totp_code: '482910',
    });
    expect(getCsrfToken()).toBe('csrf-from-2fa');
  });

  it('displays RFC 9457 Unauthorized error when credentials are rejected', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValueOnce(
      jsonResponse(
        {
          type: 'about:blank',
          title: 'Unauthorized',
          status: 401,
          detail: 'invalid email or password',
        },
        401,
        'application/problem+json',
      ),
    );
    vi.stubGlobal('fetch', fetchMock);

    const queryClient = createQueryClient();
    const user = userEvent.setup();

    render(
      <QueryClientProvider client={queryClient}>
        <LoginPage />
      </QueryClientProvider>,
    );

    await user.type(screen.getByLabelText(/email/i), 'bad@hosting.local');
    await user.type(screen.getByLabelText(/password/i), 'wrong');
    await user.click(screen.getByRole('button', { name: /sign in/i }));

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(/invalid email or password/i);
  });

  it('SessionGuard renders LoginPage on 401 and renders protected children when session is valid', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse(
          { type: 'about:blank', title: 'Unauthorized', status: 401, detail: 'authentication required' },
          401,
          'application/problem+json',
        ),
      );
    vi.stubGlobal('fetch', fetchMock);

    const qc1 = createQueryClient();
    render(
      <QueryClientProvider client={qc1}>
        <SessionGuard>{(session) => <div>Protected: {session.email}</div>}</SessionGuard>
      </QueryClientProvider>,
    );

    expect(await screen.findByRole('button', { name: /sign in/i })).toBeInTheDocument();
    expect(screen.queryByText(/Protected:/)).not.toBeInTheDocument();

    // Authenticated case
    const fetchMock2 = vi.fn<typeof fetch>().mockResolvedValueOnce(
      jsonResponse({
        user_id: 'u-1',
        email: 'ops@hosting.local',
        auth_method: 'session',
        session_id: 'sess-2',
        csrf_token: 'csrf-from-session',
        expires_at: '2026-12-30T00:00:00Z',
      }),
    );
    vi.stubGlobal('fetch', fetchMock2);

    const qc2 = createQueryClient();
    render(
      <QueryClientProvider client={qc2}>
        <SessionGuard>{(session) => <div>Protected: {session.email}</div>}</SessionGuard>
      </QueryClientProvider>,
    );

    expect(await screen.findByText('Protected: ops@hosting.local')).toBeInTheDocument();
    expect(getCsrfToken()).toBe('csrf-from-session');
  });
});
