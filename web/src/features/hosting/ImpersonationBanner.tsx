import { useQueryClient } from '@tanstack/react-query';
import { ArrowLeftCircle, ShieldAlert } from 'lucide-react';
import { queryKeys, useApiMutation } from '../../lib/queryClient';
import type { SessionResponse } from '../../lib/types';
import { Button } from '../../components/ui';
import {
  getSSOReturnTarget,
  hostingApi,
  hostingQueryKeys,
} from './hostingApi';

export interface ImpersonationBannerProps {
  session: SessionResponse;
  onNavigatePath?: (path: string) => void;
}

export function ImpersonationBanner({ session, onNavigatePath }: ImpersonationBannerProps) {
  const queryClient = useQueryClient();

  const exitMutation = useApiMutation({
    mutationFn: () => hostingApi.sso.exit(),
    invalidateKeys: [],
    onSuccess: async (res) => {
      await queryClient.cancelQueries({ queryKey: hostingQueryKeys.all });
      const target = res.redirect_url || '/whm';
      if (onNavigatePath) {
        onNavigatePath(target);
      } else {
        window.history.pushState(null, '', target);
        window.dispatchEvent(new PopStateEvent('popstate'));
      }
      await queryClient.refetchQueries({ queryKey: queryKeys.auth.session });
      queryClient.removeQueries({ queryKey: hostingQueryKeys.all, type: 'inactive' });
    },
  });

  if (!session.impersonator_user_id) {
    return null;
  }

  const targetName = session.username || session.email;
  const roleLabel =
    session.persona === 'reseller'
      ? 'Reseller WHM'
      : session.persona === 'end_user'
        ? 'End-User cPanel'
        : 'Account';

  const storedTarget = getSSOReturnTarget();
  const returnToReseller =
    storedTarget === 'reseller' ||
    (storedTarget === null &&
      Boolean(session.impersonated_account_id) &&
      Boolean(session.impersonated_reseller_id));

  const returnLabel = returnToReseller ? 'Return to Reseller Portal' : 'Return to WHM';

  return (
    <div
      role="status"
      aria-live="polite"
      data-testid="impersonation-banner"
      className="sticky top-0 z-40 flex flex-wrap items-center justify-between gap-3 border-b border-amber-500/40 bg-amber-500/15 px-4 py-2 text-xs text-amber-950 backdrop-blur-md dark:bg-amber-950/85 dark:text-amber-100 sm:px-6"
    >
      <div className="flex min-w-0 items-center gap-2 font-medium">
        <ShieldAlert className="h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" aria-hidden="true" />
        <span className="truncate">
          Impersonating <strong className="font-semibold">{targetName}</strong> ({roleLabel}) — All
          actions are audit-logged under your operator identity.
        </span>
      </div>

      <div className="flex items-center gap-2">
        {exitMutation.isError && (
          <span className="text-rose-700 dark:text-rose-300">
            {exitMutation.error.message}
          </span>
        )}
        <Button
          size="xs"
          variant="primary"
          loading={exitMutation.isPending}
          leftIcon={<ArrowLeftCircle className="h-3.5 w-3.5" aria-hidden="true" />}
          onClick={() => exitMutation.mutate()}
        >
          {returnLabel}
        </Button>
      </div>
    </div>
  );
}
