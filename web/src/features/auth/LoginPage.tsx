import { useEffect, useRef, useState, type FormEvent } from 'react';
import { KeyRound, Lock, ShieldCheck, UserRound } from 'lucide-react';
import { ApiError, api } from '../../lib/api';
import { queryKeys, useApiMutation } from '../../lib/queryClient';
import type { LoginRequest, LoginResponse } from '../../lib/types';
import { HoistLogoMark } from '../../components/BrandLogo';
import { ErrorBanner } from '../../components/ErrorBanner';
import { ThemeToggle } from '../../components/ui';

export interface LoginPageProps {
  onLoginSuccess?: (res: LoginResponse) => void;
}

type LoginPayload = LoginRequest & { totp_code?: string };

function isTwoFactorChallengeError(err: unknown): boolean {
  if (!(err instanceof ApiError) || err.status !== 401) {
    return false;
  }
  const combined = `${err.title} ${err.detail} ${err.message}`.toLowerCase();
  return combined.includes('two-factor');
}

export function LoginPage({ onLoginSuccess }: LoginPageProps) {
  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [showTwoFactor, setShowTwoFactor] = useState(false);
  const [twoFactorPrompted, setTwoFactorPrompted] = useState(false);
  const totpInputRef = useRef<HTMLInputElement | null>(null);

  const loginMutation = useApiMutation({
    mutationFn: (payload: LoginPayload) => api.auth.login(payload),
    invalidateKeys: [queryKeys.auth.session],
    onSuccess: (res) => {
      onLoginSuccess?.(res);
    },
    onError: (err, variables) => {
      if (isTwoFactorChallengeError(err)) {
        const hadCode = Boolean(variables.totp_code && variables.totp_code.trim().length > 0);
        setShowTwoFactor(true);
        setTwoFactorPrompted(!hadCode);
      }
    },
  });

  useEffect(() => {
    if (showTwoFactor) {
      totpInputRef.current?.focus();
    }
  }, [showTwoFactor]);

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    const trimmed = identifier.trim();
    if (!trimmed || !password) return;
    if (showTwoFactor && !totpCode.trim()) return;

    const identityField = trimmed.includes('@')
      ? { email: trimmed }
      : { identifier: trimmed };

    const payload: LoginPayload = {
      ...identityField,
      password,
      ...(totpCode.trim() ? { totp_code: totpCode.trim() } : {}),
    };
    loginMutation.mutate(payload);
  };

  const visibleError =
    twoFactorPrompted && isTwoFactorChallengeError(loginMutation.error)
      ? null
      : loginMutation.error;

  const canSubmit =
    !loginMutation.isPending &&
    Boolean(identifier.trim()) &&
    Boolean(password) &&
    (!showTwoFactor || Boolean(totpCode.trim()));

  return (
    <div className="relative flex min-h-screen items-center justify-center bg-[var(--hp-canvas)] px-4 py-12 text-[var(--hp-text)]">
      <div className="absolute right-5 top-5 z-10">
        <ThemeToggle />
      </div>

      <main className="w-full max-w-[420px] space-y-6 rounded-2xl border border-[var(--hp-border)] bg-[var(--hp-surface)] p-8 shadow-[var(--hp-shadow-card)] sm:p-10">
        <div className="space-y-3 text-center">
          <HoistLogoMark size={48} decorative className="mx-auto drop-shadow-sm" />
          <div className="space-y-1">
            <h1 className="text-xl font-semibold tracking-tight text-[var(--hp-text-strong)]">
              Hoist Panel
            </h1>
            <p className="text-sm text-[var(--hp-text-secondary)]">
              Sign in to manage your sites and servers
            </p>
          </div>
        </div>

        <ErrorBanner error={visibleError} title="Authentication Failed" />

        {showTwoFactor && twoFactorPrompted && (
          <div
            role="status"
            className="hp-animate-slide-up flex items-start gap-2.5 rounded-xl border border-[var(--hp-accent-border)] bg-[var(--hp-accent-soft)] px-3.5 py-3 text-xs leading-relaxed text-[var(--hp-accent-text)]"
          >
            <KeyRound className="mt-0.5 h-4 w-4 shrink-0 text-[var(--hp-accent)]" aria-hidden="true" />
            <span>
              Two-factor authentication is enabled on this account. Enter your 6-digit authenticator
              code or a recovery code to continue.
            </span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4" noValidate>
          <div className="space-y-1.5">
            <label
              htmlFor="login-email"
              className="block text-xs font-medium text-[var(--hp-text)]"
            >
              Username or Email
            </label>
            <div className="relative">
              <UserRound
                className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--hp-text-muted)]"
                aria-hidden="true"
              />
              <input
                id="login-email"
                name="identifier"
                type="text"
                autoComplete="username"
                required
                value={identifier}
                onChange={(e) => {
                  setIdentifier(e.target.value);
                  if (showTwoFactor) {
                    setShowTwoFactor(false);
                    setTwoFactorPrompted(false);
                    setTotpCode('');
                  }
                }}
                placeholder="username or admin@example.com"
                className="w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] py-2.5 pl-10 pr-3.5 text-sm text-[var(--hp-text-strong)] placeholder:text-[var(--hp-text-muted)] transition-colors focus:border-[var(--hp-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--hp-ring)]"
              />
            </div>
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="login-password"
              className="block text-xs font-medium text-[var(--hp-text)]"
            >
              Password
            </label>
            <div className="relative">
              <Lock
                className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--hp-text-muted)]"
                aria-hidden="true"
              />
              <input
                id="login-password"
                name="password"
                type="password"
                autoComplete="current-password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••••••"
                className="w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] py-2.5 pl-10 pr-3.5 text-sm text-[var(--hp-text-strong)] placeholder:text-[var(--hp-text-muted)] transition-colors focus:border-[var(--hp-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--hp-ring)]"
              />
            </div>
          </div>

          {showTwoFactor && (
            <div className="hp-animate-slide-up space-y-1.5">
              <label
                htmlFor="login-totp"
                className="block text-xs font-medium text-[var(--hp-text)]"
              >
                Authenticator or Recovery Code
              </label>
              <div className="relative">
                <KeyRound
                  className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--hp-text-muted)]"
                  aria-hidden="true"
                />
                <input
                  ref={totpInputRef}
                  id="login-totp"
                  name="totp_code"
                  type="text"
                  autoComplete="one-time-code"
                  required
                  value={totpCode}
                  onChange={(e) => setTotpCode(e.target.value)}
                  placeholder="123456 or recovery code"
                  className="hp-num w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] py-2.5 pl-10 pr-3.5 font-mono text-sm text-[var(--hp-text-strong)] placeholder:font-sans placeholder:text-[var(--hp-text-muted)] transition-colors focus:border-[var(--hp-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--hp-ring)]"
                />
              </div>
            </div>
          )}

          <button
            type="submit"
            disabled={!canSubmit}
            className="flex w-full items-center justify-center gap-2 rounded-lg bg-[var(--hp-accent)] px-4 py-2.5 text-sm font-medium text-white shadow-[var(--hp-shadow-xs)] transition-colors hover:bg-[var(--hp-accent-hover)] focus:outline-none focus:ring-2 focus:ring-[var(--hp-ring)] disabled:cursor-not-allowed disabled:opacity-50"
          >
            <ShieldCheck className="h-4 w-4" aria-hidden="true" />
            {loginMutation.isPending
              ? 'Signing in…'
              : showTwoFactor
                ? 'Verify & Sign In'
                : 'Sign In'}
          </button>
        </form>

        <div className="flex flex-wrap items-center justify-center gap-x-2.5 gap-y-1 border-t border-[var(--hp-border)] pt-4 text-[11px] text-[var(--hp-text-secondary)]">
          <span>Encrypted sessions</span>
          <span aria-hidden="true">·</span>
          <span>CSRF protected</span>
          <span aria-hidden="true">·</span>
          <span>2FA ready</span>
        </div>
      </main>
    </div>
  );
}
