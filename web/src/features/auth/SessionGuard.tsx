import type { ReactNode } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Loader2, RefreshCw } from 'lucide-react';
import { api, ApiError } from '../../lib/api';
import { queryKeys } from '../../lib/queryClient';
import type { SessionResponse } from '../../lib/types';
import { ErrorBanner } from '../../components/ErrorBanner';
import { LoginPage } from './LoginPage';

export interface SessionGuardProps {
  children: (session: SessionResponse) => ReactNode;
}

export function SessionGuard({ children }: SessionGuardProps) {
  const sessionQuery = useQuery({
    queryKey: queryKeys.auth.session,
    queryFn: () => api.auth.getSession(),
    // Auth session is strictly no-store: always revalidate on mount
    staleTime: 0,
    gcTime: 0,
    retry: false,
  });

  if (sessionQuery.isPending) {
    return (
      <div
        role="status"
        aria-live="polite"
        className="flex min-h-screen flex-col items-center justify-center gap-3 bg-slate-950 text-slate-300"
      >
        <Loader2 className="h-7 w-7 animate-spin text-sky-400" aria-hidden="true" />
        <p className="text-sm font-medium tracking-wide text-slate-400">
          Verifying control-plane session…
        </p>
      </div>
    );
  }

  if (sessionQuery.isError) {
    const err = sessionQuery.error;
    if (err instanceof ApiError && err.status === 401) {
      return <LoginPage onLoginSuccess={() => void sessionQuery.refetch()} />;
    }

    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-950 p-6">
        <div className="w-full max-w-lg space-y-4">
          <ErrorBanner error={err} title="Session Verification Unavailable" />
          <button
            type="button"
            onClick={() => void sessionQuery.refetch()}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-4 py-2 text-sm font-medium text-slate-200 transition-colors hover:border-slate-600 hover:bg-slate-800"
          >
            <RefreshCw className="h-4 w-4" aria-hidden="true" />
            Retry Connection
          </button>
        </div>
      </div>
    );
  }

  return <>{children(sessionQuery.data)}</>;
}
