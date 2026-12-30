import { useState, type FormEvent } from 'react';
import { Lock, Mail, Server, ShieldCheck } from 'lucide-react';
import { api } from '../../lib/api';
import { queryKeys, useApiMutation } from '../../lib/queryClient';
import { ErrorBanner } from '../../components/ErrorBanner';
import { ThemeToggle } from '../../components/ui';

export interface LoginPageProps {
  onLoginSuccess?: () => void;
}

export function LoginPage({ onLoginSuccess }: LoginPageProps) {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');

  const loginMutation = useApiMutation({
    mutationFn: () => api.auth.login({ email: email.trim(), password }),
    invalidateKeys: [queryKeys.auth.session],
    onSuccess: () => {
      onLoginSuccess?.();
    },
  });

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!email.trim() || !password) return;
    loginMutation.mutate();
  };

  return (
    <div className="hp-bg-grid relative flex min-h-screen items-center justify-center overflow-hidden bg-slate-950 px-4 py-12">
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 bg-[radial-gradient(ellipse_at_top,_rgba(14,165,233,0.16),_transparent_55%),radial-gradient(ellipse_at_bottom_right,_rgba(99,102,241,0.12),_transparent_50%)]"
      />

      <div className="absolute right-4 top-4 z-10">
        <ThemeToggle />
      </div>

      <main className="relative w-full max-w-md space-y-6 rounded-2xl border border-slate-800/90 bg-slate-900/90 p-8 shadow-2xl backdrop-blur">
        <div className="space-y-3 text-center">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl border border-sky-500/35 bg-gradient-to-br from-sky-500/20 to-indigo-500/15 text-sky-400 shadow-sm">
            <Server className="h-6 w-6" aria-hidden="true" />
          </div>
          <div>
            <h1 className="text-2xl font-semibold tracking-tight text-slate-50">
              Hosting Panel
            </h1>
            <p className="mt-1 text-sm text-slate-400">
              Multi-Runtime Control Plane Authentication
            </p>
          </div>
        </div>

        <ErrorBanner error={loginMutation.error} title="Authentication Failed" />

        <form onSubmit={handleSubmit} className="space-y-4" noValidate>
          <div className="space-y-1.5">
            <label
              htmlFor="login-email"
              className="block text-xs font-medium uppercase tracking-wider text-slate-300"
            >
              Email Address
            </label>
            <div className="relative">
              <Mail
                className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500"
                aria-hidden="true"
              />
              <input
                id="login-email"
                name="email"
                type="email"
                autoComplete="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="admin@example.com"
                className="w-full rounded-lg border border-slate-700/80 bg-slate-950/90 py-2.5 pl-10 pr-3 text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-500/30"
              />
            </div>
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="login-password"
              className="block text-xs font-medium uppercase tracking-wider text-slate-300"
            >
              Password
            </label>
            <div className="relative">
              <Lock
                className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500"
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
                className="w-full rounded-lg border border-slate-700/80 bg-slate-950/90 py-2.5 pl-10 pr-3 text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-500/30"
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={loginMutation.isPending || !email.trim() || !password}
            className="flex w-full items-center justify-center gap-2 rounded-lg bg-sky-500 px-4 py-2.5 text-sm font-semibold text-slate-950 shadow-sm transition-colors hover:bg-sky-400 focus:outline-none focus:ring-2 focus:ring-sky-400/50 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <ShieldCheck className="h-4 w-4" aria-hidden="true" />
            {loginMutation.isPending ? 'Signing in…' : 'Sign In'}
          </button>
        </form>

        <div className="flex flex-wrap items-center justify-center gap-x-3 gap-y-1 border-t border-slate-800/80 pt-4 font-mono text-[11px] text-slate-500">
          <span>HttpOnly sessions</span>
          <span>·</span>
          <span>CSRF protected</span>
          <span>·</span>
          <span>no-store auth</span>
        </div>
      </main>
    </div>
  );
}
