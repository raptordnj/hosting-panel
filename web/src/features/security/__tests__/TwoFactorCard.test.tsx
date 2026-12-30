import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClientProvider } from '@tanstack/react-query';
import { TwoFactorCard } from '../TwoFactorCard';
import { ToastProvider } from '../../../components/ui';
import { clearCsrfToken, setCsrfToken } from '../../../lib/api';
import { createQueryClient } from '../../../lib/queryClient';
import type { TOTPSetupResponse, TOTPStatus } from '../securityApi';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const setupFixture: TOTPSetupResponse = {
  secret: 'MFRGGZDFMZTWQ2LK',
  otpauth_uri:
    'otpauth://totp/HostingPanel:ops@acme.example?secret=MFRGGZDFMZTWQ2LK&issuer=HostingPanel',
  recovery_codes: [
    'REC1-AAAA',
    'REC2-BBBB',
    'REC3-CCCC',
    'REC4-DDDD',
    'REC5-EEEE',
    'REC6-FFFF',
    'REC7-GGGG',
    'REC8-HHHH',
  ],
};

function renderTwoFactorCard() {
  const queryClient = createQueryClient();
  return render(
    <QueryClientProvider client={queryClient}>
      <ToastProvider>
        <TwoFactorCard />
      </ToastProvider>
    </QueryClientProvider>,
  );
}

describe('TwoFactorCard', () => {
  beforeEach(() => {
    clearCsrfToken();
    setCsrfToken('csrf-2fa-token');
    vi.restoreAllMocks();
  });

  it('sets up 2FA showing otpauth_uri + 8 recovery codes, validates 6-digit verify code, and disables with TOTP code', async () => {
    const user = userEvent.setup();
    let status: TOTPStatus = {
      enabled: false,
      verified_at: null,
      recovery_codes_remaining: 0,
    };
    const submittedPayloads: Array<{ url: string; body: unknown }> = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';

      if (url === '/api/v1/auth/2fa/status' && method === 'GET') {
        expect(init?.cache).toBe('no-store');
        return jsonResponse(status);
      }
      if (url === '/api/v1/auth/2fa/setup' && method === 'POST') {
        expect(init?.cache).toBe('no-store');
        expect(new Headers(init?.headers).get('X-CSRF-Token')).toBe('csrf-2fa-token');
        return jsonResponse(setupFixture);
      }
      if (url === '/api/v1/auth/2fa/verify' && method === 'POST') {
        expect(init?.cache).toBe('no-store');
        const body = JSON.parse(String(init?.body)) as { code: string };
        submittedPayloads.push({ url, body });
        if (body.code === '000000') {
          return jsonResponse(
            {
              type: 'about:blank',
              title: 'Invalid TOTP Code',
              status: 400,
              detail: 'Verification code is invalid or expired',
            },
            400,
          );
        }
        status = {
          enabled: true,
          verified_at: '2026-12-30T10:00:00Z',
          recovery_codes_remaining: 8,
        };
        return jsonResponse(status);
      }
      if (url === '/api/v1/auth/2fa/disable' && method === 'POST') {
        expect(init?.cache).toBe('no-store');
        const body = JSON.parse(String(init?.body));
        submittedPayloads.push({ url, body });
        status = {
          enabled: false,
          verified_at: null,
          recovery_codes_remaining: 0,
        };
        return jsonResponse(status);
      }

      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    renderTwoFactorCard();

    expect(await screen.findByText(/two-factor authentication is currently disabled/i)).toBeInTheDocument();
    expect(screen.getByText('Not enabled')).toBeInTheDocument();

    // Start 2FA setup -> renders secret, otpauth_uri, and all 8 recovery codes
    await user.click(screen.getByRole('button', { name: /set up 2fa/i }));

    expect(await screen.findByText(setupFixture.secret)).toBeInTheDocument();
    expect(screen.getByText(setupFixture.otpauth_uri)).toBeInTheDocument();
    expect(screen.getByText('Single-Use Recovery Codes (8)')).toBeInTheDocument();
    for (const code of setupFixture.recovery_codes) {
      expect(screen.getByText(code)).toBeInTheDocument();
    }

    // Verify button stays disabled while fewer than 6 digits are entered
    const verifyBtn = screen.getByRole('button', { name: /verify & enable 2fa/i });
    const verifyInput = screen.getByLabelText(/enter 6-digit verification code/i);
    expect(verifyBtn).toBeDisabled();
    await user.type(verifyInput, '12345');
    expect(verifyBtn).toBeDisabled();

    // Invalid 6-digit code surfaces ErrorBanner without leaving setup screen
    await user.clear(verifyInput);
    await user.type(verifyInput, '000000');
    await user.click(verifyBtn);
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Verification code is invalid or expired',
    );

    // Valid 6-digit code activates 2FA
    await user.clear(verifyInput);
    await user.type(verifyInput, '482910');
    await user.click(verifyBtn);

    expect(
      await screen.findByText(/two-factor authentication is active on your account/i),
    ).toBeInTheDocument();
    expect(screen.getByText('Enabled')).toBeInTheDocument();
    expect(screen.getByText(/single-use recovery codes remaining/i)).toBeInTheDocument();

    // Disable 2FA with 6-digit TOTP code
    await user.click(screen.getByRole('button', { name: /disable 2fa/i }));
    const modal = screen.getByRole('dialog', { name: /disable two-factor authentication/i });
    await user.type(within(modal).getByLabelText(/authenticator 6-digit code/i), '918273');
    await user.click(within(modal).getByRole('button', { name: /disable 2fa/i }));

    expect(
      await screen.findByText(/two-factor authentication is currently disabled/i),
    ).toBeInTheDocument();
    expect(submittedPayloads).toEqual([
      { url: '/api/v1/auth/2fa/verify', body: { code: '000000' } },
      { url: '/api/v1/auth/2fa/verify', body: { code: '482910' } },
      { url: '/api/v1/auth/2fa/disable', body: { code: '918273' } },
    ]);
  });

  it('supports disabling active 2FA using a single-use recovery code', async () => {
    const user = userEvent.setup();
    let status: TOTPStatus = {
      enabled: true,
      verified_at: '2026-12-30T10:00:00Z',
      recovery_codes_remaining: 5,
    };
    let disablePayload: unknown = null;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';

      if (url === '/api/v1/auth/2fa/status' && method === 'GET') {
        return jsonResponse(status);
      }
      if (url === '/api/v1/auth/2fa/disable' && method === 'POST') {
        disablePayload = JSON.parse(String(init?.body));
        status = { enabled: false, verified_at: null, recovery_codes_remaining: 0 };
        return jsonResponse(status);
      }
      return jsonResponse({ title: 'Not Found', status: 404 }, 404);
    });

    renderTwoFactorCard();

    expect(
      await screen.findByText(/two-factor authentication is active on your account/i),
    ).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /disable 2fa/i }));
    const modal = screen.getByRole('dialog', { name: /disable two-factor authentication/i });

    await user.click(within(modal).getByRole('button', { name: /^recovery code$/i }));
    await user.type(within(modal).getByLabelText(/single-use recovery code/i), 'REC5-EEEE');
    await user.click(within(modal).getByRole('button', { name: /disable 2fa/i }));

    expect(
      await screen.findByText(/two-factor authentication is currently disabled/i),
    ).toBeInTheDocument();
    expect(disablePayload).toEqual({ recovery_code: 'REC5-EEEE' });
  });
});
