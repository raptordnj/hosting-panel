import { useState, type FormEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  KeyRound,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Smartphone,
} from 'lucide-react';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';
import {
  Button,
  Card,
  CardContent,
  CardHeader,
  CopyField,
  Modal,
  SkeletonCard,
  useToast,
} from '../../components/ui';
import { formatRelativeDate } from '../../lib/formatters';
import { useApiMutation } from '../../lib/queryClient';
import {
  securityApi,
  securityQueryKeys,
  type TOTPDisableRequest,
  type TOTPSetupResponse,
} from './securityApi';

const INPUT_CLASS =
  'w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-2 font-mono text-sm text-[var(--hp-text-strong)] placeholder:text-[var(--hp-text-muted)] focus:border-[var(--hp-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--hp-ring)]';

export function TwoFactorCard() {
  const toast = useToast();

  const [setupData, setSetupData] = useState<TOTPSetupResponse | null>(null);
  const [verifyCode, setVerifyCode] = useState('');

  const [disableOpen, setDisableOpen] = useState(false);
  const [disableMode, setDisableMode] = useState<'totp' | 'recovery'>('totp');
  const [disableCode, setDisableCode] = useState('');
  const [actionError, setActionError] = useState<unknown>(null);

  // 2FA status is strictly no-store
  const statusQuery = useQuery({
    queryKey: securityQueryKeys.totpStatus,
    queryFn: () => securityApi.get2FAStatus(),
    staleTime: 0,
    gcTime: 0,
  });

  const setupMutation = useApiMutation({
    mutationFn: () => securityApi.setup2FA(),
    invalidateKeys: [],
    onSuccess: (res) => {
      setActionError(null);
      setSetupData(res);
      setVerifyCode('');
      toast.info(
        '2FA enrollment started',
        'Add the secret to your authenticator app and verify with a 6-digit code.',
      );
    },
    onError: (err) => setActionError(err),
  });

  const verifyMutation = useApiMutation({
    mutationFn: (code: string) => securityApi.verify2FA({ code }),
    invalidateKeys: [securityQueryKeys.totpStatus],
    onSuccess: () => {
      setActionError(null);
      setSetupData(null);
      setVerifyCode('');
      toast.success('Two-Factor Authentication enabled');
    },
    onError: (err) => setActionError(err),
  });

  const disableMutation = useApiMutation({
    mutationFn: (req: TOTPDisableRequest) => securityApi.disable2FA(req),
    invalidateKeys: [securityQueryKeys.totpStatus],
    onSuccess: () => {
      setActionError(null);
      setDisableOpen(false);
      setDisableCode('');
      toast.success('Two-Factor Authentication disabled');
    },
    onError: (err) => setActionError(err),
  });

  const handleVerifySubmit = (e: FormEvent) => {
    e.preventDefault();
    const trimmed = verifyCode.trim();
    if (!trimmed) return;
    setActionError(null);
    verifyMutation.mutate(trimmed);
  };

  const handleDisableSubmit = (e: FormEvent) => {
    e.preventDefault();
    const trimmed = disableCode.trim();
    if (!trimmed) return;
    setActionError(null);
    disableMutation.mutate(
      disableMode === 'totp' ? { code: trimmed } : { recovery_code: trimmed },
    );
  };

  const status = statusQuery.data;

  return (
    <Card>
      <CardHeader
        title="Panel Two-Factor Authentication (2FA / TOTP)"
        description="Protect your account with TOTP authenticator codes and single-use recovery codes."
        icon={<Smartphone className="h-4 w-4 text-[var(--hp-text-secondary)]" aria-hidden="true" />}
        badge={
          status ? (
            <StatusBadge
              status={status.enabled ? 'active' : 'disabled'}
              label={status.enabled ? 'Enabled' : 'Not enabled'}
            />
          ) : undefined
        }
      />

      <CardContent className="space-y-4">
        {statusQuery.error && (
          <ErrorBanner error={statusQuery.error} title="Failed to load 2FA status" />
        )}
        {actionError ? (
          <ErrorBanner error={actionError} onDismiss={() => setActionError(null)} />
        ) : null}

        {statusQuery.isLoading ? (
          <SkeletonCard rows={2} />
        ) : status?.enabled ? (
          <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-emerald-500/25 bg-emerald-500/5 p-4">
            <div className="flex items-start gap-3">
              <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-emerald-500" aria-hidden="true" />
              <div className="space-y-1 text-xs">
                <div className="font-semibold text-[var(--hp-text-strong)]">
                  Two-factor authentication is active on your account
                </div>
                <div className="text-[var(--hp-text-secondary)]">
                  {status.verified_at
                    ? `Verified ${formatRelativeDate(status.verified_at)}`
                    : 'Verified'}
                  {' · '}
                  <span className="hp-num font-mono font-medium text-[var(--hp-text-strong)]">
                    {status.recovery_codes_remaining}
                  </span>{' '}
                  single-use recovery code{status.recovery_codes_remaining === 1 ? '' : 's'} remaining
                </div>
              </div>
            </div>

            <Button
              variant="danger"
              size="sm"
              leftIcon={<ShieldOff className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => {
                setActionError(null);
                setDisableMode('totp');
                setDisableCode('');
                setDisableOpen(true);
              }}
            >
              Disable 2FA
            </Button>
          </div>
        ) : setupData ? (
          <div className="space-y-4 rounded-xl border border-[var(--hp-border-strong)] bg-[var(--hp-elevated)] p-5">
            <div className="flex items-start gap-2.5 rounded-lg border border-amber-500/35 bg-amber-500/10 p-3 text-xs text-[var(--hp-text)]">
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-500" aria-hidden="true" />
              <span>
                Store your base32 secret and 8 single-use recovery codes securely now. They are
                returned <strong>once</strong> over a <code>no-store</code> response.
              </span>
            </div>

            <div className="grid gap-3 md:grid-cols-2">
              <CopyField
                label="Base32 Secret Key"
                value={setupData.secret}
                copyLabel="Base32 secret copied"
              />
              <CopyField
                label="Authenticator URI (otpauth://)"
                value={setupData.otpauth_uri}
                copyLabel="otpauth URI copied"
              />
            </div>

            <div className="space-y-2">
              <span className="text-xs font-medium text-[var(--hp-text-secondary)]">
                Single-Use Recovery Codes ({setupData.recovery_codes.length})
              </span>
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                {setupData.recovery_codes.map((code) => (
                  <code
                    key={code}
                    className="rounded-lg border border-[var(--hp-border)] bg-[var(--hp-surface)] px-2.5 py-1.5 text-center font-mono text-xs text-[var(--hp-text-strong)]"
                  >
                    {code}
                  </code>
                ))}
              </div>
              <CopyField
                label="All Recovery Codes"
                value={setupData.recovery_codes.join('\n')}
                copyLabel="All recovery codes copied"
              />
            </div>

            <form
              onSubmit={handleVerifySubmit}
              className="flex flex-wrap items-end gap-3 border-t border-[var(--hp-border)] pt-4"
            >
              <div className="min-w-[200px] flex-1 space-y-1.5">
                <label
                  htmlFor="totp-verify-code"
                  className="block text-xs font-medium text-[var(--hp-text)]"
                >
                  Enter 6-digit verification code from your authenticator app
                </label>
                <input
                  id="totp-verify-code"
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  required
                  maxLength={8}
                  placeholder="123456"
                  value={verifyCode}
                  onChange={(e) => setVerifyCode(e.target.value)}
                  className={`${INPUT_CLASS} max-w-xs tracking-widest`}
                />
              </div>
              <div className="flex items-center gap-2">
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => {
                    setSetupData(null);
                    setVerifyCode('');
                  }}
                >
                  Cancel
                </Button>
                <Button
                  type="submit"
                  variant="primary"
                  size="sm"
                  loading={verifyMutation.isPending}
                  disabled={verifyCode.trim().length < 6}
                  leftIcon={<KeyRound className="h-3.5 w-3.5" aria-hidden="true" />}
                >
                  Verify &amp; Enable 2FA
                </Button>
              </div>
            </form>
          </div>
        ) : (
          <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-4">
            <div className="space-y-1 text-xs">
              <div className="font-semibold text-[var(--hp-text-strong)]">
                Two-factor authentication is currently disabled
              </div>
              <p className="text-[var(--hp-text-secondary)]">
                Generate a TOTP secret and 8 single-use recovery codes compatible with 1Password,
                Google Authenticator, Authy, and Bitwarden.
              </p>
            </div>

            <Button
              variant="primary"
              size="sm"
              loading={setupMutation.isPending}
              leftIcon={<KeyRound className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => {
                setActionError(null);
                setupMutation.mutate();
              }}
            >
              Set Up 2FA
            </Button>
          </div>
        )}
      </CardContent>

      {/* Disable 2FA Modal */}
      <Modal
        open={disableOpen}
        onClose={() => setDisableOpen(false)}
        title="Disable Two-Factor Authentication"
        description="Confirm with a current 6-digit TOTP code or one of your single-use recovery codes."
        maxWidthClassName="max-w-md"
        footer={
          <>
            <Button variant="ghost" size="sm" onClick={() => setDisableOpen(false)}>
              Cancel
            </Button>
            <Button
              type="submit"
              form="disable-2fa-form"
              variant="danger"
              size="sm"
              loading={disableMutation.isPending}
              disabled={!disableCode.trim()}
            >
              Disable 2FA
            </Button>
          </>
        }
      >
        <form id="disable-2fa-form" onSubmit={handleDisableSubmit} className="space-y-4">
          <div className="flex gap-2">
            <Button
              variant={disableMode === 'totp' ? 'primary' : 'secondary'}
              size="xs"
              onClick={() => {
                setDisableMode('totp');
                setDisableCode('');
              }}
            >
              6-Digit Code
            </Button>
            <Button
              variant={disableMode === 'recovery' ? 'primary' : 'secondary'}
              size="xs"
              onClick={() => {
                setDisableMode('recovery');
                setDisableCode('');
              }}
            >
              Recovery Code
            </Button>
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="disable-2fa-input"
              className="block text-xs font-medium text-[var(--hp-text)]"
            >
              {disableMode === 'totp' ? 'Authenticator 6-Digit Code' : 'Single-Use Recovery Code'}
            </label>
            <input
              id="disable-2fa-input"
              type="text"
              required
              autoComplete="one-time-code"
              placeholder={disableMode === 'totp' ? '123456' : 'XXXX-XXXX'}
              value={disableCode}
              onChange={(e) => setDisableCode(e.target.value)}
              className={INPUT_CLASS}
            />
          </div>
        </form>
      </Modal>
    </Card>
  );
}
