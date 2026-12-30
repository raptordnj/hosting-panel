import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClientProvider } from '@tanstack/react-query';
import { SessionGuard } from '../SessionGuard';
import { clearCsrfToken, getCsrfToken } from '../../../lib/api';
import { createQueryClient } from '../../../lib/queryClient';
import type { SessionResponse } from '../../../lib/types';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const activeSession: SessionResponse = {
  user_id: 'usr-100',
  email: 'operator@acme.example',
  auth_method: 'session',
  csrf_token: 'csrf-session-xyz',
  role_bindings: [
    {
      id: 'rb-1',
      user_id: 'usr-100',
      scope_type: 'global',
      role: 'global_admin',
      created_at: '2026-12-30T00:00:00Z',
    },
  ],
};

describe('SessionGuard', () => {
  beforeEach(() => {
    clearCsrfToken();
    vi.restoreAllMocks();
  });

  it('shows loading indicator while verifying session and renders protected children once authenticated', async () => {
    let resolveSession!: (res: Response) => void;
    const pendingSession = new Promise<Response>((resolve) => {
      resolveSession = resolve;
    });

    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url === '/api/v1/auth/session') {
        expect(init?.cache).toBe('no-store');
        expect(init?.credentials).toBe('include');
        return pendingSession;
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    const queryClient = createQueryClient();

    render(
      <QueryClientProvider client={queryClient}>
        <SessionGuard>
          {(session) => <div data-testid="protected-app">Signed in as {session.email}</div>}
        </SessionGuard>
      </QueryClientProvider>,
    );

    // Loading state displayed immediately
    expect(screen.getByRole('status')).toHaveTextContent('Verifying control-plane session…');
    expect(screen.queryByTestId('protected-app')).not.toBeInTheDocument();

    // Resolve authenticated session
    resolveSession(jsonResponse(activeSession));

    expect(await screen.findByTestId('protected-app')).toHaveTextContent(
      'Signed in as operator@acme.example',
    );
    expect(getCsrfToken()).toBe('csrf-session-xyz');
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('renders LoginPage on 401 expired/unauthenticated session and enters protected view after login', async () => {
    const user = userEvent.setup();
    let authenticated = false;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';

      if (url === '/api/v1/auth/session' && method === 'GET') {
        if (!authenticated) {
          return jsonResponse(
            {
              type: 'about:blank',
              title: 'Unauthorized',
              status: 401,
              detail: 'Session expired',
            },
            401,
          );
        }
        return jsonResponse(activeSession);
      }

      if (url === '/api/v1/auth/login' && method === 'POST') {
        expect(init?.cache).toBe('no-store');
        authenticated = true;
        return jsonResponse({
          user_id: activeSession.user_id,
          email: activeSession.email,
          csrf_token: 'csrf-after-login',
        });
      }

      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    const queryClient = createQueryClient();

    render(
      <QueryClientProvider client={queryClient}>
        <SessionGuard>
          {(session) => <div data-testid="protected-app">Welcome {session.email}</div>}
        </SessionGuard>
      </QueryClientProvider>,
    );

    // 401 renders LoginPage form and blocks protected content
    expect(await screen.findByLabelText(/email/i)).toBeInTheDocument();
    expect(screen.queryByTestId('protected-app')).not.toBeInTheDocument();

    // Sign in transitions cleanly to protected children
    await user.type(screen.getByLabelText(/email/i), 'operator@acme.example');
    await user.type(screen.getByLabelText(/password/i), 'CorrectHorseBatteryStaple!');
    await user.click(screen.getByRole('button', { name: /sign in/i }));

    expect(await screen.findByTestId('protected-app')).toHaveTextContent(
      'Welcome operator@acme.example',
    );
  });

  it('displays error banner and Retry Connection button on non-401 server failures', async () => {
    const user = userEvent.setup();
    let attempts = 0;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url === '/api/v1/auth/session') {
        attempts += 1;
        if (attempts === 1) {
          return jsonResponse(
            {
              type: 'about:blank',
              title: 'Service Unavailable',
              status: 503,
              detail: 'Control plane database temporarily unreachable',
            },
            503,
          );
        }
        return jsonResponse(activeSession);
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    const queryClient = createQueryClient();

    render(
      <QueryClientProvider client={queryClient}>
        <SessionGuard>
          {(session) => <div data-testid="protected-app">Recovered {session.email}</div>}
        </SessionGuard>
      </QueryClientProvider>,
    );

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Session Verification Unavailable');
    expect(alert).toHaveTextContent('HTTP 503');
    expect(alert).toHaveTextContent('Control plane database temporarily unreachable');

    await user.click(screen.getByRole('button', { name: /retry connection/i }));

    await waitFor(() => {
      expect(screen.getByTestId('protected-app')).toHaveTextContent(
        'Recovered operator@acme.example',
      );
    });
    expect(attempts).toBe(2);
  });
});
