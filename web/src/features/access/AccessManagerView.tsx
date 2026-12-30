import { useMemo, useState, type FormEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  Activity,
  Download,
  Eye,
  EyeOff,
  KeyRound,
  PauseCircle,
  PlayCircle,
  Plus,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
  Trash2,
  UserX,
  Users,
  Wifi,
} from 'lucide-react';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';
import {
  Button,
  Card,
  CopyField,
  Drawer,
  EmptyState,
  Modal,
  SkeletonTable,
  Tabs,
  useToast,
  type TabItem,
} from '../../components/ui';
import { formatMemory, formatRelativeDate } from '../../lib/formatters';
import { useApiMutation } from '../../lib/queryClient';
import {
  RESERVED_USERNAMES,
  USERNAME_PATTERN,
  accessQueryKeys,
  addSSHKey,
  createAccount,
  deleteAccount,
  deleteSSHKey,
  downloadFileZillaXML,
  generateStrongPassword,
  isValidProtocol,
  kickSession,
  listAccounts,
  listSSHKeys,
  listSessions,
  rotatePassword,
  updateAccount,
  type AccessAccount,
  type AccessProtocol,
  type ActiveSession,
  type CreateAccountRequest,
  type RotatePasswordResponse,
  type SSHKey,
} from './accessApi';
import { WebTerminalPane } from './WebTerminalPane';

export interface AccessManagerViewProps {
  appId: string;
  appName?: string;
  primaryDomain?: string;
}

type AccessSubTab = 'users' | 'ssh-keys' | 'sessions' | 'terminal';

const INPUT_CLASS =
  'w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-2 text-xs text-[var(--hp-text-strong)] placeholder:text-[var(--hp-text-muted)] focus:border-[var(--hp-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--hp-ring)]';

interface ProtocolMeta {
  id: AccessProtocol;
  label: string;
  portLabel: string;
  requiresPassword: boolean;
  description: string;
}

const PROTOCOL_META: Record<AccessProtocol, ProtocolMeta> = {
  sftp: {
    id: 'sftp',
    label: 'SFTP Chroot',
    portLabel: ':22',
    requiresPassword: false,
    description: 'Chrooted SFTP file access only (no shell).',
  },
  ssh: {
    id: 'ssh',
    label: 'SSH Shell',
    portLabel: ':22',
    requiresPassword: false,
    description: 'Isolated Linux shell bound to this site UID/GID.',
  },
  ftps: {
    id: 'ftps',
    label: 'FTPS TLS',
    portLabel: ':21 TLS',
    requiresPassword: true,
    description: 'Chrooted FTP over explicit TLS; password required.',
  },
  sftp_ftps: {
    id: 'sftp_ftps',
    label: 'SFTP + FTPS',
    portLabel: ':22 / :21',
    requiresPassword: true,
    description: 'Both chrooted SFTP and TLS-enforced FTPS.',
  },
};

const PROTOCOL_LIST: ReadonlyArray<ProtocolMeta> = [
  PROTOCOL_META.sftp,
  PROTOCOL_META.ssh,
  PROTOCOL_META.ftps,
  PROTOCOL_META.sftp_ftps,
];

function ProtocolPill({ protocol }: { protocol: AccessProtocol | '' }) {
  const label = isValidProtocol(protocol) ? PROTOCOL_META[protocol].label : 'PTY Shell';
  return (
    <span className="inline-flex items-center rounded-full border border-[var(--hp-border-strong)] bg-[var(--hp-subtle)] px-2.5 py-0.5 text-[11px] font-medium text-[var(--hp-text)]">
      {label}
    </span>
  );
}

function KeyTypeBadge({ keyType }: { keyType: string }) {
  return (
    <span className="inline-flex items-center rounded-full border border-[var(--hp-border-strong)] bg-[var(--hp-subtle)] px-2.5 py-0.5 font-mono text-[11px] font-medium text-[var(--hp-text)]">
      {keyType}
    </span>
  );
}

function accountStatusTone(status: AccessAccount['status']): string {
  switch (status) {
    case 'expired':
      return 'warning';
    case 'revoked':
      return 'failed';
    default:
      return status;
  }
}

function parseCidrInput(raw: string): string[] {
  return raw
    .split(/[\n,]+/)
    .map((entry) => entry.trim())
    .filter(Boolean);
}

const SSH_KEY_PREFIXES = [
  'ssh-ed25519 ',
  'ssh-rsa ',
  'ecdsa-sha2-nistp256 ',
  'ecdsa-sha2-nistp384 ',
  'ecdsa-sha2-nistp521 ',
];

export function AccessManagerView({
  appId,
  appName,
  primaryDomain,
}: AccessManagerViewProps) {
  const toast = useToast();
  const [activeTab, setActiveTab] = useState<AccessSubTab>('users');

  // --- Users Tab state ---
  const [createDrawerOpen, setCreateDrawerOpen] = useState(false);
  const [newUsername, setNewUsername] = useState('');
  const [newProtocol, setNewProtocol] = useState<AccessProtocol>('sftp');
  const [newPassword, setNewPassword] = useState('');
  const [showNewPassword, setShowNewPassword] = useState(false);
  const [newSubpath, setNewSubpath] = useState('');
  const [newReadOnly, setNewReadOnly] = useState(false);
  const [newQuotaMB, setNewQuotaMB] = useState('0');
  const [newCidrs, setNewCidrs] = useState('');
  const [createFormError, setCreateFormError] = useState<string | null>(null);

  const [rotateTarget, setRotateTarget] = useState<AccessAccount | null>(null);
  const [rotateCustomPassword, setRotateCustomPassword] = useState('');
  const [rotatedResult, setRotatedResult] = useState<RotatePasswordResponse | null>(null);

  const [suspendTarget, setSuspendTarget] = useState<AccessAccount | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<AccessAccount | null>(null);
  const [exportingAccountId, setExportingAccountId] = useState<string | null>(null);

  // --- SSH Keys Tab state ---
  const [keyAccountFilter, setKeyAccountFilter] = useState<string>('');
  const [addKeyDrawerOpen, setAddKeyDrawerOpen] = useState(false);
  const [keyAccountId, setKeyAccountId] = useState('');
  const [keyLabel, setKeyLabel] = useState('');
  const [keyPublicKey, setKeyPublicKey] = useState('');
  const [keyFormError, setKeyFormError] = useState<string | null>(null);
  const [revokeKeyTarget, setRevokeKeyTarget] = useState<SSHKey | null>(null);

  // --- Active Sessions Tab state ---
  const [autoRefreshSessions, setAutoRefreshSessions] = useState(true);
  const [kickingPid, setKickingPid] = useState<number | null>(null);

  // --- Web Terminal Tab state ---
  const [selectedTerminalUser, setSelectedTerminalUser] = useState<string>('');

  // ============================================================================
  // Queries
  // ============================================================================

  const accountsQuery = useQuery({
    queryKey: accessQueryKeys.accounts(appId),
    queryFn: ({ signal }) => listAccounts(appId, signal),
    enabled: Boolean(appId),
    staleTime: 15_000,
  });

  const sshKeysQuery = useQuery({
    queryKey: accessQueryKeys.sshKeys(appId, keyAccountFilter || undefined),
    queryFn: ({ signal }) => listSSHKeys(appId, keyAccountFilter || undefined, signal),
    enabled: Boolean(appId) && activeTab === 'ssh-keys',
    staleTime: 0,
    gcTime: 0,
  });

  const sessionsQuery = useQuery({
    queryKey: accessQueryKeys.sessions(appId),
    queryFn: ({ signal }) => listSessions(appId, undefined, signal),
    enabled: Boolean(appId) && activeTab === 'sessions',
    staleTime: 0,
    gcTime: 0,
    refetchInterval: activeTab === 'sessions' && autoRefreshSessions ? 5_000 : false,
  });

  const accounts = accountsQuery.data ?? [];
  const sshKeys = sshKeysQuery.data ?? [];
  const sessions = sessionsQuery.data ?? [];

  const accountById = useMemo(() => {
    const map = new Map<string, AccessAccount>();
    for (const acc of accounts) {
      map.set(acc.id, acc);
    }
    return map;
  }, [accounts]);

  const activeTerminalAccounts = useMemo(
    () => accounts.filter((a) => a.status === 'active'),
    [accounts],
  );

  // ============================================================================
  // Mutations
  // ============================================================================

  const createAccountMutation = useApiMutation({
    mutationFn: (req: CreateAccountRequest) => createAccount(appId, req),
    invalidateKeys: [accessQueryKeys.accounts(appId)],
    onSuccess: (created) => {
      toast.success(
        `Account ${created.username} created`,
        `${PROTOCOL_META[created.protocol].label} access provisioned.`,
      );
      resetCreateForm();
      setCreateDrawerOpen(false);
    },
    onError: (err) => {
      toast.error('Failed to create account', err.detail || err.message);
    },
  });

  const updateAccountStatusMutation = useApiMutation({
    mutationFn: ({ accountId, status }: { accountId: string; status: AccessAccount['status'] }) =>
      updateAccount(appId, accountId, { status }),
    invalidateKeys: [accessQueryKeys.accounts(appId)],
    onSuccess: (updated) => {
      toast.success(
        updated.status === 'active'
          ? `Account ${updated.username} reactivated`
          : `Account ${updated.username} suspended`,
      );
      setSuspendTarget(null);
    },
    onError: (err) => {
      toast.error('Failed to update account status', err.detail || err.message);
    },
  });

  const deleteAccountMutation = useApiMutation({
    mutationFn: (accountId: string) => deleteAccount(appId, accountId),
    invalidateKeys: [accessQueryKeys.accounts(appId), accessQueryKeys.sshKeys(appId)],
    onSuccess: () => {
      toast.success('Access account deleted');
      setDeleteTarget(null);
    },
    onError: (err) => {
      toast.error('Failed to delete account', err.detail || err.message);
    },
  });

  const rotatePasswordMutation = useApiMutation({
    mutationFn: ({ accountId, password }: { accountId: string; password?: string }) =>
      rotatePassword(appId, accountId, password ? { password } : {}),
    invalidateKeys: [accessQueryKeys.accounts(appId)],
    onSuccess: (res) => {
      setRotatedResult(res);
      setRotateCustomPassword('');
      toast.success(`Password rotated for ${res.username}`, 'Copy the one-time password now.');
    },
    onError: (err) => {
      toast.error('Password rotation failed', err.detail || err.message);
    },
  });

  const addSSHKeyMutation = useApiMutation({
    mutationFn: (req: { account_id: string; label: string; public_key: string }) =>
      addSSHKey(appId, req),
    invalidateKeys: [accessQueryKeys.sshKeys(appId)],
    onSuccess: (added) => {
      toast.success(
        'SSH public key added',
        added.label ? `${added.label} (${added.key_type})` : added.key_type,
      );
      setKeyLabel('');
      setKeyPublicKey('');
      setKeyFormError(null);
      setAddKeyDrawerOpen(false);
    },
    onError: (err) => {
      toast.error('Failed to add SSH key', err.detail || err.message);
    },
  });

  const deleteSSHKeyMutation = useApiMutation({
    mutationFn: (keyId: string) => deleteSSHKey(appId, keyId),
    invalidateKeys: [accessQueryKeys.sshKeys(appId)],
    onSuccess: () => {
      toast.success('SSH public key revoked');
      setRevokeKeyTarget(null);
    },
    onError: (err) => {
      toast.error('Failed to revoke SSH key', err.detail || err.message);
    },
  });

  const kickSessionMutation = useApiMutation({
    mutationFn: (session: ActiveSession) =>
      kickSession(appId, session.pid, {
        session_id: session.session_id || undefined,
        username: session.username || undefined,
        protocol: isValidProtocol(session.protocol) ? session.protocol : undefined,
      }),
    invalidateKeys: [accessQueryKeys.sessions(appId)],
    onSuccess: (res) => {
      setKickingPid(null);
      toast.success(
        `Session PID ${res.pid} terminated`,
        res.message || 'Active connection closed immediately.',
      );
    },
    onError: (err) => {
      setKickingPid(null);
      toast.error('Failed to terminate session', err.detail || err.message);
    },
  });

  // ============================================================================
  // Handlers
  // ============================================================================

  const resetCreateForm = () => {
    setNewUsername('');
    setNewProtocol('sftp');
    setNewPassword('');
    setShowNewPassword(false);
    setNewSubpath('');
    setNewReadOnly(false);
    setNewQuotaMB('0');
    setNewCidrs('');
    setCreateFormError(null);
  };

  const openCreateDrawer = () => {
    resetCreateForm();
    createAccountMutation.reset();
    setCreateDrawerOpen(true);
  };

  const handleGeneratePassword = () => {
    setNewPassword(generateStrongPassword(24));
    setShowNewPassword(true);
    setCreateFormError(null);
  };

  const handleCreateAccountSubmit = (e: FormEvent) => {
    e.preventDefault();
    setCreateFormError(null);

    const username = newUsername.trim();
    if (!USERNAME_PATTERN.test(username)) {
      setCreateFormError(
        'Username must be 3–32 characters, start with a lowercase letter, and contain only lowercase letters, digits, hyphens, or underscores.',
      );
      return;
    }
    if (RESERVED_USERNAMES.has(username)) {
      setCreateFormError(`Username "${username}" is reserved by the host operating system.`);
      return;
    }

    const protoMeta = PROTOCOL_META[newProtocol];
    if (protoMeta.requiresPassword && !newPassword) {
      setCreateFormError(`A password is required for ${protoMeta.label} accounts.`);
      return;
    }
    if (newPassword && (newPassword.length < 8 || newPassword.length > 72)) {
      setCreateFormError('Password must be between 8 and 72 characters.');
      return;
    }

    const trimmedSubpath = newSubpath.trim().replace(/^\/+/, '');
    if (trimmedSubpath.split('/').includes('..')) {
      setCreateFormError('Locked subpath cannot contain path traversal segments (..).');
      return;
    }

    const parsedQuota = Number(newQuotaMB || '0');
    if (!Number.isInteger(parsedQuota) || parsedQuota < 0) {
      setCreateFormError('Quota must be a non-negative integer in MB (0 for unlimited).');
      return;
    }

    const allowlist = parseCidrInput(newCidrs);

    const payload: CreateAccountRequest = {
      username,
      protocol: newProtocol,
      home_subpath: trimmedSubpath || undefined,
      read_only: newReadOnly,
      quota_mb: parsedQuota,
      ip_allowlist: allowlist.length > 0 ? allowlist : undefined,
      ...(newPassword ? { password: newPassword } : {}),
    };

    createAccountMutation.mutate(payload);
  };

  const handleExportFileZilla = async (account: AccessAccount) => {
    setExportingAccountId(account.id);
    try {
      const result = await downloadFileZillaXML(appId, account.id, {
        fallbackFilename: `filezilla-${account.username}.xml`,
      });
      toast.success(
        `Exported ${result.filename}`,
        'Password-less FileZilla 3 Site Manager profile downloaded.',
      );
    } catch (err) {
      const detail = err instanceof Error ? err.message : 'Unable to export FileZilla XML.';
      toast.error('FileZilla export failed', detail);
    } finally {
      setExportingAccountId(null);
    }
  };

  const openRotateModal = (account: AccessAccount) => {
    setRotateTarget(account);
    setRotateCustomPassword('');
    setRotatedResult(null);
    rotatePasswordMutation.reset();
  };

  const closeRotateModal = () => {
    setRotatedResult(null);
    setRotateCustomPassword('');
    setRotateTarget(null);
    rotatePasswordMutation.reset();
  };

  const handleRotateConfirm = () => {
    if (!rotateTarget) return;
    const custom = rotateCustomPassword.trim();
    if (custom && (custom.length < 8 || custom.length > 72)) {
      return;
    }
    rotatePasswordMutation.mutate({
      accountId: rotateTarget.id,
      password: custom || undefined,
    });
  };

  const openAddKeyDrawer = () => {
    setKeyFormError(null);
    setKeyLabel('');
    setKeyPublicKey('');
    setKeyAccountId(keyAccountFilter || accounts[0]?.id || '');
    addSSHKeyMutation.reset();
    setAddKeyDrawerOpen(true);
  };

  const handleAddSSHKeySubmit = (e: FormEvent) => {
    e.preventDefault();
    setKeyFormError(null);

    if (!keyAccountId) {
      setKeyFormError('Select an access account to bind this SSH key to.');
      return;
    }
    const trimmedKey = keyPublicKey.trim();
    if (!trimmedKey) {
      setKeyFormError('Paste an OpenSSH public key (Ed25519, RSA >= 2048-bit, or ECDSA).');
      return;
    }
    if (!SSH_KEY_PREFIXES.some((prefix) => trimmedKey.startsWith(prefix))) {
      setKeyFormError(
        'Public key must start with ssh-ed25519, ssh-rsa, or ecdsa-sha2-nistp256/384/521.',
      );
      return;
    }
    if (/[\r\n]/.test(trimmedKey)) {
      setKeyFormError('Provide a single public key line without embedded newlines.');
      return;
    }

    addSSHKeyMutation.mutate({
      account_id: keyAccountId,
      label: keyLabel.trim(),
      public_key: trimmedKey,
    });
  };

  const handleKickSession = (session: ActiveSession) => {
    setKickingPid(session.pid);
    kickSessionMutation.mutate(session);
  };

  const subTabs: ReadonlyArray<TabItem<AccessSubTab>> = useMemo(
    () => [
      {
        id: 'users',
        label: 'SFTP / SSH / FTPS Users',
        icon: Users,
        badge: accountsQuery.data ? accountsQuery.data.length : undefined,
      },
      {
        id: 'ssh-keys',
        label: 'SSH Keys',
        icon: KeyRound,
        badge: sshKeysQuery.data ? sshKeysQuery.data.length : undefined,
      },
      {
        id: 'sessions',
        label: 'Active Sessions',
        icon: Activity,
        badge: sessionsQuery.data ? sessionsQuery.data.length : undefined,
      },
      {
        id: 'terminal',
        label: 'Web Terminal',
        icon: Terminal,
      },
    ],
    [accountsQuery.data, sshKeysQuery.data, sessionsQuery.data],
  );

  const connectHost =
    primaryDomain?.trim() ||
    (typeof window !== 'undefined' && window.location?.hostname) ||
    'server.local';

  return (
    <div className="space-y-5">
      {/* Calm Segmented Sub-Navigation + Host Context */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Tabs
          items={subTabs}
          activeTab={activeTab}
          onChange={setActiveTab}
          variant="segmented"
          ariaLabel="Access management sections"
        />

        <p className="text-xs text-[var(--hp-text-secondary)]">
          Host <code className="font-mono text-[var(--hp-text-strong)]">{connectHost}</code> ·{' '}
          <code className="font-mono text-[var(--hp-text)]">
            {appName ? `/srv/apps/${appName}` : `/srv/apps/${appId}`}
          </code>
        </p>
      </div>

      {/* ==================================================================== */}
      {/* TAB 1: SFTP / SSH / FTPS USERS                                       */}
      {/* ==================================================================== */}
      {activeTab === 'users' && (
        <div role="tabpanel" aria-label="SFTP / SSH / FTPS Users" className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-[15px] font-semibold text-[var(--hp-text-strong)]">
                Access Accounts
              </h3>
              <p className="mt-0.5 text-xs text-[var(--hp-text-secondary)]">
                Isolated SFTP, SSH, and FTPS credentials scoped to this site.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <Button
                size="sm"
                variant="secondary"
                onClick={() => void accountsQuery.refetch()}
                loading={accountsQuery.isFetching}
                leftIcon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
              >
                Refresh
              </Button>
              <Button
                size="sm"
                variant="primary"
                onClick={openCreateDrawer}
                leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
              >
                New Account
              </Button>
            </div>
          </div>

          {accountsQuery.error && <ErrorBanner error={accountsQuery.error} />}

          {accountsQuery.isLoading ? (
            <SkeletonTable rows={4} columns={7} />
          ) : accounts.length === 0 ? (
            <EmptyState
              icon={<Users className="h-5 w-5" aria-hidden="true" />}
              title="No SFTP, SSH, or FTPS accounts yet"
              description="Create an isolated chrooted account for deployments or file transfers."
              action={
                <Button
                  size="sm"
                  variant="primary"
                  onClick={openCreateDrawer}
                  leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                >
                  Create First Account
                </Button>
              }
            />
          ) : (
            <Card padded={false} className="overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-[var(--hp-border)] bg-[var(--hp-elevated)] font-medium text-[var(--hp-text-secondary)]">
                      <th className="px-4 py-3">Username</th>
                      <th className="px-4 py-3">Protocol</th>
                      <th className="px-4 py-3">Locked Subpath</th>
                      <th className="px-4 py-3">Access</th>
                      <th className="px-4 py-3">Quota</th>
                      <th className="px-4 py-3">IP Allowlist</th>
                      <th className="px-4 py-3">Status</th>
                      <th className="px-4 py-3 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--hp-border)]">
                    {accounts.map((account) => {
                      const cidrCount = account.ip_allowlist?.length ?? 0;
                      const isSuspended = account.status !== 'active';
                      return (
                        <tr
                          key={account.id}
                          className="transition-colors hover:bg-[var(--hp-elevated)]/70"
                        >
                          <td className="px-4 py-3.5">
                            <div className="font-mono font-semibold text-[var(--hp-text-strong)]">
                              {account.username}
                            </div>
                            <div className="mt-0.5 text-[11px] text-[var(--hp-text-secondary)]">
                              {account.has_password ? 'Password + Keys' : 'SSH Key Only'}
                            </div>
                          </td>
                          <td className="px-4 py-3.5">
                            <ProtocolPill protocol={account.protocol} />
                          </td>
                          <td className="px-4 py-3.5 font-mono text-[var(--hp-text)]">
                            {account.home_subpath ? `/${account.home_subpath}` : '/'}
                          </td>
                          <td className="px-4 py-3.5">
                            {account.read_only ? (
                              <span className="inline-flex items-center rounded-full border border-amber-500/25 bg-amber-500/10 px-2.5 py-0.5 text-[11px] font-medium text-amber-500">
                                Read-Only
                              </span>
                            ) : (
                              <span className="inline-flex items-center rounded-full border border-[var(--hp-border-strong)] bg-[var(--hp-subtle)] px-2.5 py-0.5 text-[11px] font-medium text-[var(--hp-text)]">
                                Read-Write
                              </span>
                            )}
                          </td>
                          <td className="hp-num px-4 py-3.5 text-[var(--hp-text)]">
                            {account.quota_mb > 0 ? formatMemory(account.quota_mb) : 'Unlimited'}
                          </td>
                          <td className="hp-num px-4 py-3.5">
                            {cidrCount > 0 ? (
                              <span
                                title={account.ip_allowlist.join(', ')}
                                className="inline-flex items-center rounded-md border border-[var(--hp-border)] bg-[var(--hp-elevated)] px-2 py-0.5 font-mono text-[11px] text-[var(--hp-text)]"
                              >
                                {cidrCount} {cidrCount === 1 ? 'CIDR' : 'CIDRs'}
                              </span>
                            ) : (
                              <span className="text-[var(--hp-text-secondary)]">Any IP</span>
                            )}
                          </td>
                          <td className="px-4 py-3.5">
                            <StatusBadge
                              status={accountStatusTone(account.status)}
                              label={account.status}
                            />
                          </td>
                          <td className="px-4 py-3.5">
                            <div className="flex flex-wrap items-center justify-end gap-1.5">
                              <Button
                                size="xs"
                                variant="secondary"
                                onClick={() => openRotateModal(account)}
                                leftIcon={<RotateCcw className="h-3 w-3" aria-hidden="true" />}
                                aria-label={`Rotate password for ${account.username}`}
                              >
                                Rotate Password
                              </Button>
                              <Button
                                size="xs"
                                variant="secondary"
                                loading={exportingAccountId === account.id}
                                onClick={() => void handleExportFileZilla(account)}
                                leftIcon={<Download className="h-3 w-3" aria-hidden="true" />}
                                aria-label={`Export FileZilla XML for ${account.username}`}
                              >
                                FileZilla XML
                              </Button>
                              <Button
                                size="xs"
                                variant="outline"
                                onClick={() => {
                                  updateAccountStatusMutation.reset();
                                  setSuspendTarget(account);
                                }}
                                leftIcon={
                                  isSuspended ? (
                                    <PlayCircle className="h-3 w-3" aria-hidden="true" />
                                  ) : (
                                    <PauseCircle className="h-3 w-3" aria-hidden="true" />
                                  )
                                }
                                aria-label={
                                  isSuspended
                                    ? `Activate ${account.username}`
                                    : `Suspend ${account.username}`
                                }
                              >
                                {isSuspended ? 'Activate' : 'Suspend'}
                              </Button>
                              <Button
                                size="xs"
                                variant="danger"
                                onClick={() => {
                                  deleteAccountMutation.reset();
                                  setDeleteTarget(account);
                                }}
                                leftIcon={<Trash2 className="h-3 w-3" aria-hidden="true" />}
                                aria-label={`Delete ${account.username}`}
                              >
                                Delete
                              </Button>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </Card>
          )}
        </div>
      )}

      {/* ==================================================================== */}
      {/* TAB 2: SSH KEYS                                                      */}
      {/* ==================================================================== */}
      {activeTab === 'ssh-keys' && (
        <div role="tabpanel" aria-label="SSH Keys" className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-[15px] font-semibold text-[var(--hp-text-strong)]">
                SSH Authorized Keys
              </h3>
              <p className="mt-0.5 text-xs text-[var(--hp-text-secondary)]">
                Ed25519, ECDSA, and RSA public keys synced to <code className="font-mono">authorized_keys</code>.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {accounts.length > 0 && (
                <select
                  aria-label="Filter SSH keys by account"
                  value={keyAccountFilter}
                  onChange={(e) => setKeyAccountFilter(e.target.value)}
                  className="h-8 rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-2.5 text-xs text-[var(--hp-text-strong)] focus:border-[var(--hp-accent)] focus:outline-none"
                >
                  <option value="">All Accounts</option>
                  {accounts.map((acc) => (
                    <option key={acc.id} value={acc.id}>
                      {acc.username}
                    </option>
                  ))}
                </select>
              )}
              <Button
                size="sm"
                variant="secondary"
                onClick={() => void sshKeysQuery.refetch()}
                loading={sshKeysQuery.isFetching}
                leftIcon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
              >
                Refresh
              </Button>
              <Button
                size="sm"
                variant="primary"
                onClick={openAddKeyDrawer}
                leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
              >
                Add SSH Key
              </Button>
            </div>
          </div>

          {sshKeysQuery.error && <ErrorBanner error={sshKeysQuery.error} />}

          {sshKeysQuery.isLoading ? (
            <SkeletonTable rows={3} columns={5} />
          ) : sshKeys.length === 0 ? (
            <EmptyState
              icon={<KeyRound className="h-5 w-5" aria-hidden="true" />}
              title="No SSH public keys authorized"
              description="Add an Ed25519, ECDSA, or RSA public key for passwordless SSH and SFTP login."
              action={
                <Button
                  size="sm"
                  variant="primary"
                  onClick={openAddKeyDrawer}
                  leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                >
                  Add SSH Key
                </Button>
              }
            />
          ) : (
            <Card padded={false} className="overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-[var(--hp-border)] bg-[var(--hp-elevated)] font-medium text-[var(--hp-text-secondary)]">
                      <th className="px-4 py-3">Label &amp; Account</th>
                      <th className="px-4 py-3">Key Type</th>
                      <th className="px-4 py-3">SHA-256 Fingerprint</th>
                      <th className="px-4 py-3">Added</th>
                      <th className="px-4 py-3 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--hp-border)]">
                    {sshKeys.map((key) => {
                      const owner = accountById.get(key.account_id);
                      return (
                        <tr
                          key={key.id}
                          className="transition-colors hover:bg-[var(--hp-elevated)]/70"
                        >
                          <td className="px-4 py-3.5">
                            <div className="font-semibold text-[var(--hp-text-strong)]">
                              {key.label || 'Unnamed Key'}
                            </div>
                            <div className="mt-0.5 font-mono text-[11px] text-[var(--hp-text-secondary)]">
                              {owner ? owner.username : key.account_id}
                            </div>
                          </td>
                          <td className="px-4 py-3.5">
                            <KeyTypeBadge keyType={key.key_type} />
                          </td>
                          <td className="min-w-[260px] px-4 py-3.5">
                            <CopyField
                              value={key.fingerprint_sha256}
                              copyLabel="SSH fingerprint copied"
                            />
                          </td>
                          <td
                            title={key.created_at}
                            className="hp-num px-4 py-3.5 text-[var(--hp-text-secondary)]"
                          >
                            {formatRelativeDate(key.created_at)}
                          </td>
                          <td className="px-4 py-3.5 text-right">
                            <Button
                              size="xs"
                              variant="danger"
                              onClick={() => {
                                deleteSSHKeyMutation.reset();
                                setRevokeKeyTarget(key);
                              }}
                              leftIcon={<Trash2 className="h-3 w-3" aria-hidden="true" />}
                              aria-label={`Revoke SSH key ${key.label || key.id}`}
                            >
                              Revoke
                            </Button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </Card>
          )}
        </div>
      )}

      {/* ==================================================================== */}
      {/* TAB 3: ACTIVE SESSIONS                                               */}
      {/* ==================================================================== */}
      {activeTab === 'sessions' && (
        <div role="tabpanel" aria-label="Active Sessions" className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="flex items-center gap-2">
                <h3 className="text-[15px] font-semibold text-[var(--hp-text-strong)]">
                  Active Sessions
                </h3>
                <StatusBadge
                  status={autoRefreshSessions ? 'active' : 'stopped'}
                  label={autoRefreshSessions ? 'Live 5s' : 'Paused'}
                />
              </div>
              <p className="mt-0.5 text-xs text-[var(--hp-text-secondary)]">
                Live SFTP, SSH, FTPS, and Web Terminal connections with instant disconnect.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <Button
                size="sm"
                variant={autoRefreshSessions ? 'success' : 'secondary'}
                onClick={() => setAutoRefreshSessions((v) => !v)}
                leftIcon={<Wifi className="h-3.5 w-3.5" aria-hidden="true" />}
              >
                {autoRefreshSessions ? 'Auto-Refresh: On' : 'Auto-Refresh: Off'}
              </Button>
              <Button
                size="sm"
                variant="secondary"
                onClick={() => void sessionsQuery.refetch()}
                loading={sessionsQuery.isFetching}
                leftIcon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
              >
                Refresh Now
              </Button>
            </div>
          </div>

          {sessionsQuery.error && <ErrorBanner error={sessionsQuery.error} />}
          {kickSessionMutation.error && <ErrorBanner error={kickSessionMutation.error} />}

          {sessionsQuery.isLoading ? (
            <SkeletonTable rows={3} columns={6} />
          ) : sessions.length === 0 ? (
            <EmptyState
              icon={<Activity className="h-5 w-5" aria-hidden="true" />}
              title="No active sessions right now"
              description="Live SFTP, SSH, FTPS, and Web Terminal sessions for this site will appear here automatically."
            />
          ) : (
            <Card padded={false} className="overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-[var(--hp-border)] bg-[var(--hp-elevated)] font-medium text-[var(--hp-text-secondary)]">
                      <th className="px-4 py-3">PID</th>
                      <th className="px-4 py-3">Username</th>
                      <th className="px-4 py-3">Protocol</th>
                      <th className="px-4 py-3">Remote IP</th>
                      <th className="px-4 py-3">Connected</th>
                      <th className="px-4 py-3 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--hp-border)]">
                    {sessions.map((session) => (
                      <tr
                        key={`${session.pid}-${session.session_id}`}
                        className="transition-colors hover:bg-[var(--hp-elevated)]/70"
                      >
                        <td className="hp-num px-4 py-3.5 font-mono font-semibold text-[var(--hp-text-strong)]">
                          {session.pid}
                        </td>
                        <td className="px-4 py-3.5">
                          <div className="font-mono font-medium text-[var(--hp-text-strong)]">
                            {session.username}
                          </div>
                          {session.current_activity && (
                            <div className="mt-0.5 truncate font-mono text-[11px] text-[var(--hp-text-secondary)]">
                              {session.current_activity}
                            </div>
                          )}
                        </td>
                        <td className="px-4 py-3.5">
                          <ProtocolPill protocol={session.protocol} />
                        </td>
                        <td className="hp-num px-4 py-3.5 font-mono text-[var(--hp-text)]">
                          {session.remote_ip || '127.0.0.1'}
                        </td>
                        <td
                          title={session.connected_since || undefined}
                          className="hp-num px-4 py-3.5 text-[var(--hp-text-secondary)]"
                        >
                          {formatRelativeDate(session.connected_since ?? undefined)}
                        </td>
                        <td className="px-4 py-3.5 text-right">
                          <Button
                            size="xs"
                            variant="danger"
                            loading={kickingPid === session.pid && kickSessionMutation.isPending}
                            onClick={() => handleKickSession(session)}
                            leftIcon={<UserX className="h-3 w-3" aria-hidden="true" />}
                            aria-label={`Kick session PID ${session.pid} (${session.username})`}
                          >
                            Kick Session
                          </Button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          )}
        </div>
      )}

      {/* ==================================================================== */}
      {/* TAB 4: WEB TERMINAL                                                  */}
      {/* ==================================================================== */}
      {activeTab === 'terminal' && (
        <div role="tabpanel" aria-label="Web Terminal" className="space-y-3">
          {activeTerminalAccounts.length > 0 && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-surface)] px-4 py-3 text-xs">
              <div className="flex items-center gap-2 font-medium text-[var(--hp-text)]">
                <ShieldCheck className="h-4 w-4 text-emerald-500" aria-hidden="true" />
                <span>Session Identity</span>
              </div>
              <select
                aria-label="Terminal session user"
                value={selectedTerminalUser}
                onChange={(e) => setSelectedTerminalUser(e.target.value)}
                className="h-8 rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-2.5 font-mono text-xs text-[var(--hp-text-strong)] focus:border-[var(--hp-accent)] focus:outline-none"
              >
                <option value="">Default App User (isolated UID)</option>
                {activeTerminalAccounts.map((acc) => (
                  <option key={acc.id} value={acc.username}>
                    {acc.username} ({PROTOCOL_META[acc.protocol].label})
                  </option>
                ))}
              </select>
            </div>
          )}

          <WebTerminalPane
            appId={appId}
            appName={appName}
            username={selectedTerminalUser || undefined}
          />
        </div>
      )}

      {/* ==================================================================== */}
      {/* DRAWER: CREATE NEW ACCESS ACCOUNT                                    */}
      {/* ==================================================================== */}
      <Drawer
        open={createDrawerOpen}
        onClose={() => setCreateDrawerOpen(false)}
        title="New Isolated Access Account"
        description="Provision a chrooted SFTP, SSH, or TLS-enforced FTPS user confined to this site."
        widthClassName="max-w-xl"
        footer={
          <>
            <Button variant="secondary" size="sm" onClick={() => setCreateDrawerOpen(false)}>
              Cancel
            </Button>
            <Button
              variant="primary"
              size="sm"
              type="submit"
              form="create-access-account-form"
              loading={createAccountMutation.isPending}
              leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              Create Account
            </Button>
          </>
        }
      >
        <form
          id="create-access-account-form"
          onSubmit={handleCreateAccountSubmit}
          className="space-y-4"
        >
          {(createFormError || createAccountMutation.error) && (
            <ErrorBanner error={createFormError ?? createAccountMutation.error} />
          )}

          {/* Username */}
          <div className="space-y-1.5">
            <label
              htmlFor="access-username"
              className="block text-xs font-medium text-[var(--hp-text)]"
            >
              Username <span className="text-rose-500">*</span>
            </label>
            <input
              id="access-username"
              type="text"
              required
              autoComplete="off"
              value={newUsername}
              onChange={(e) => setNewUsername(e.target.value.toLowerCase())}
              placeholder="e.g. deploy_ci"
              className={`${INPUT_CLASS} font-mono`}
            />
            <p className="text-[11px] text-[var(--hp-text-secondary)]">
              3–32 lowercase characters starting with a letter; system names are blocked.
            </p>
          </div>

          {/* Protocol Selector */}
          <fieldset className="space-y-2">
            <legend className="text-xs font-medium text-[var(--hp-text)]">
              Protocol &amp; Isolation Profile <span className="text-rose-500">*</span>
            </legend>
            <div className="grid gap-2 sm:grid-cols-2">
              {PROTOCOL_LIST.map((proto) => {
                const selected = newProtocol === proto.id;
                return (
                  <label
                    key={proto.id}
                    className={`cursor-pointer rounded-xl border p-3 transition-colors ${
                      selected
                        ? 'border-[var(--hp-accent-border)] bg-[var(--hp-accent-soft)]'
                        : 'border-[var(--hp-border)] bg-[var(--hp-elevated)] hover:border-[var(--hp-border-strong)]'
                    }`}
                  >
                    <input
                      type="radio"
                      name="access-protocol"
                      value={proto.id}
                      checked={selected}
                      onChange={() => setNewProtocol(proto.id)}
                      className="sr-only"
                    />
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-[var(--hp-text-strong)]">
                        {proto.label}
                      </span>
                      <span className="font-mono text-[11px] text-[var(--hp-text-secondary)]">
                        {proto.portLabel}
                      </span>
                    </div>
                    <p className="mt-1 text-[11px] text-[var(--hp-text-secondary)]">
                      {proto.description}
                    </p>
                  </label>
                );
              })}
            </div>
          </fieldset>

          {/* Password + Generator */}
          <div className="space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <label
                htmlFor="access-password"
                className="text-xs font-medium text-[var(--hp-text)]"
              >
                Password{' '}
                {PROTOCOL_META[newProtocol].requiresPassword ? (
                  <span className="text-rose-500">*</span>
                ) : (
                  <span className="font-normal text-[var(--hp-text-muted)]">
                    (optional for SSH key auth)
                  </span>
                )}
              </label>
              <Button
                size="xs"
                variant="outline"
                onClick={handleGeneratePassword}
                leftIcon={<Sparkles className="h-3 w-3" aria-hidden="true" />}
              >
                Generate Strong Password
              </Button>
            </div>
            <div className="relative flex items-center">
              <input
                id="access-password"
                type={showNewPassword ? 'text' : 'password'}
                autoComplete="new-password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                placeholder={
                  PROTOCOL_META[newProtocol].requiresPassword
                    ? 'Required (min 8 characters)'
                    : 'Leave blank for SSH key-only login'
                }
                className={`${INPUT_CLASS} pr-9 font-mono`}
              />
              <button
                type="button"
                onClick={() => setShowNewPassword((v) => !v)}
                aria-label={showNewPassword ? 'Hide password' : 'Show password'}
                className="absolute right-2 rounded p-1 text-[var(--hp-text-secondary)] hover:bg-[var(--hp-subtle)] hover:text-[var(--hp-text-strong)]"
              >
                {showNewPassword ? (
                  <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
                ) : (
                  <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                )}
              </button>
            </div>
          </div>

          {/* Locked Home Subpath */}
          <div className="space-y-1.5">
            <label
              htmlFor="access-subpath"
              className="block text-xs font-medium text-[var(--hp-text)]"
            >
              Locked Home Subpath
            </label>
            <div className="flex items-center overflow-hidden rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] focus-within:border-[var(--hp-accent)]">
              <span className="border-r border-[var(--hp-border)] bg-[var(--hp-elevated)] px-2.5 py-2 font-mono text-xs text-[var(--hp-text-secondary)]">
                /
              </span>
              <input
                id="access-subpath"
                type="text"
                value={newSubpath}
                onChange={(e) => setNewSubpath(e.target.value)}
                placeholder="shared/uploads (blank = site root)"
                className="w-full bg-transparent px-3 py-2 font-mono text-xs text-[var(--hp-text-strong)] placeholder:text-[var(--hp-text-muted)] focus:outline-none"
              />
            </div>
          </div>

          {/* Read-Only & Quota */}
          <div className="grid gap-3 sm:grid-cols-2">
            <label
              htmlFor="access-readonly"
              className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-3"
            >
              <input
                id="access-readonly"
                type="checkbox"
                checked={newReadOnly}
                onChange={(e) => setNewReadOnly(e.target.checked)}
                className="mt-0.5 h-4 w-4 rounded border-[var(--hp-border-strong)] accent-[var(--hp-accent)]"
              />
              <div>
                <div className="text-xs font-medium text-[var(--hp-text-strong)]">
                  Read-Only Access
                </div>
                <div className="mt-0.5 text-[11px] text-[var(--hp-text-secondary)]">
                  Downloads &amp; listing only; blocks uploads.
                </div>
              </div>
            </label>

            <div className="space-y-1.5 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-3">
              <label
                htmlFor="access-quota"
                className="block text-xs font-medium text-[var(--hp-text-strong)]"
              >
                Quota (MB)
              </label>
              <input
                id="access-quota"
                type="number"
                min={0}
                step={64}
                value={newQuotaMB}
                onChange={(e) => setNewQuotaMB(e.target.value)}
                className={`${INPUT_CLASS} hp-num py-1.5 font-mono`}
              />
              <p className="text-[11px] text-[var(--hp-text-secondary)]">
                0 = unlimited within site disk quota.
              </p>
            </div>
          </div>

          {/* CIDR Allowlist */}
          <div className="space-y-1.5">
            <label
              htmlFor="access-cidrs"
              className="block text-xs font-medium text-[var(--hp-text)]"
            >
              IP / CIDR Allowlist
            </label>
            <textarea
              id="access-cidrs"
              rows={3}
              value={newCidrs}
              onChange={(e) => setNewCidrs(e.target.value)}
              placeholder={'203.0.113.10/32\n10.20.0.0/16'}
              className={`${INPUT_CLASS} font-mono`}
            />
            <p className="text-[11px] text-[var(--hp-text-secondary)]">
              One IP or CIDR per line (or comma-separated). Leave blank for any IP.
            </p>
          </div>
        </form>
      </Drawer>

      {/* ==================================================================== */}
      {/* MODAL: ROTATE PASSWORD (ONE-TIME REVEAL)                             */}
      {/* ==================================================================== */}
      <Modal
        open={Boolean(rotateTarget)}
        onClose={closeRotateModal}
        title={
          rotatedResult
            ? `New Password for ${rotatedResult.username}`
            : `Rotate Password — ${rotateTarget?.username ?? ''}`
        }
        description={
          rotatedResult
            ? 'One-time credential reveal. Store this securely before closing.'
            : 'Generates a new bcrypt-hashed password and syncs it immediately.'
        }
        footer={
          rotatedResult ? (
            <Button variant="primary" size="sm" onClick={closeRotateModal}>
              Done — I&apos;ve Copied It
            </Button>
          ) : (
            <>
              <Button variant="secondary" size="sm" onClick={closeRotateModal}>
                Cancel
              </Button>
              <Button
                variant="primary"
                size="sm"
                loading={rotatePasswordMutation.isPending}
                disabled={
                  rotateCustomPassword.trim().length > 0 &&
                  (rotateCustomPassword.trim().length < 8 ||
                    rotateCustomPassword.trim().length > 72)
                }
                onClick={handleRotateConfirm}
                leftIcon={<RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />}
              >
                Confirm Rotation
              </Button>
            </>
          )
        }
      >
        {rotatedResult ? (
          <div className="space-y-4">
            <div className="flex items-start gap-2.5 rounded-xl border border-amber-500/35 bg-amber-500/10 p-3 text-xs text-[var(--hp-text)]">
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-500" aria-hidden="true" />
              <div>
                <div className="font-semibold text-[var(--hp-text-strong)]">
                  Shown once — never stored or cached
                </div>
                <p className="mt-0.5 text-[var(--hp-text-secondary)]">
                  This plaintext password cannot be viewed again after you close this modal.
                </p>
              </div>
            </div>

            <CopyField
              label="Username"
              value={rotatedResult.username}
              copyLabel="Username copied"
            />
            <CopyField
              label="One-Time New Password"
              value={rotatedResult.password}
              copyLabel="New password copied"
            />
          </div>
        ) : (
          <div className="space-y-4">
            {rotatePasswordMutation.error && (
              <ErrorBanner error={rotatePasswordMutation.error} />
            )}
            <p className="text-xs leading-relaxed text-[var(--hp-text-secondary)]">
              Rotating the password for{' '}
              <code className="font-mono font-semibold text-[var(--hp-text-strong)]">
                {rotateTarget?.username}
              </code>{' '}
              invalidates its existing password immediately across all enabled protocols.
            </p>
            <div className="space-y-1.5">
              <label
                htmlFor="rotate-custom-password"
                className="block text-xs font-medium text-[var(--hp-text)]"
              >
                Custom Password{' '}
                <span className="font-normal text-[var(--hp-text-muted)]">(optional)</span>
              </label>
              <input
                id="rotate-custom-password"
                type="password"
                autoComplete="new-password"
                value={rotateCustomPassword}
                onChange={(e) => setRotateCustomPassword(e.target.value)}
                placeholder="Leave blank to auto-generate a 24-character password"
                className={`${INPUT_CLASS} font-mono`}
              />
              {rotateCustomPassword.trim().length > 0 &&
                (rotateCustomPassword.trim().length < 8 ||
                  rotateCustomPassword.trim().length > 72) && (
                  <p className="text-[11px] text-rose-500">
                    Custom password must be between 8 and 72 characters.
                  </p>
                )}
            </div>
          </div>
        )}
      </Modal>

      {/* ==================================================================== */}
      {/* MODAL: SUSPEND / REACTIVATE ACCOUNT                                  */}
      {/* ==================================================================== */}
      <Modal
        open={Boolean(suspendTarget)}
        onClose={() => setSuspendTarget(null)}
        title={
          suspendTarget?.status === 'active'
            ? `Suspend ${suspendTarget.username}?`
            : `Activate ${suspendTarget?.username ?? ''}?`
        }
        description="Updates account login state immediately on the target node."
        footer={
          <>
            <Button variant="secondary" size="sm" onClick={() => setSuspendTarget(null)}>
              Cancel
            </Button>
            <Button
              variant={suspendTarget?.status === 'active' ? 'danger' : 'success'}
              size="sm"
              loading={updateAccountStatusMutation.isPending}
              onClick={() => {
                if (!suspendTarget) return;
                updateAccountStatusMutation.mutate({
                  accountId: suspendTarget.id,
                  status: suspendTarget.status === 'active' ? 'suspended' : 'active',
                });
              }}
            >
              {suspendTarget?.status === 'active' ? 'Confirm Suspend' : 'Confirm Activate'}
            </Button>
          </>
        }
      >
        <div className="space-y-3 text-xs text-[var(--hp-text-secondary)]">
          {updateAccountStatusMutation.error && (
            <ErrorBanner error={updateAccountStatusMutation.error} />
          )}
          {suspendTarget?.status === 'active' ? (
            <p>
              Suspending{' '}
              <code className="font-mono font-semibold text-[var(--hp-text-strong)]">
                {suspendTarget.username}
              </code>{' '}
              immediately blocks new SFTP, SSH, and FTPS logins while keeping files and authorized
              SSH keys intact.
            </p>
          ) : (
            <p>
              Reactivating{' '}
              <code className="font-mono font-semibold text-[var(--hp-text-strong)]">
                {suspendTarget?.username}
              </code>{' '}
              restores login access under its configured chroot subpath and CIDR allowlist.
            </p>
          )}
        </div>
      </Modal>

      {/* ==================================================================== */}
      {/* MODAL: DELETE ACCOUNT CONFIRMATION                                   */}
      {/* ==================================================================== */}
      <Modal
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        title={`Delete account ${deleteTarget?.username ?? ''}?`}
        description="Removes the access account and all associated SSH keys."
        footer={
          <>
            <Button variant="secondary" size="sm" onClick={() => setDeleteTarget(null)}>
              Cancel
            </Button>
            <Button
              variant="danger"
              size="sm"
              loading={deleteAccountMutation.isPending}
              onClick={() => {
                if (!deleteTarget) return;
                deleteAccountMutation.mutate(deleteTarget.id);
              }}
              leftIcon={<Trash2 className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              Delete Account
            </Button>
          </>
        }
      >
        <div className="space-y-3 text-xs text-[var(--hp-text-secondary)]">
          {deleteAccountMutation.error && <ErrorBanner error={deleteAccountMutation.error} />}
          <p>
            This permanently deletes{' '}
            <code className="font-mono font-semibold text-rose-500">
              {deleteTarget?.username}
            </code>{' '}
            and removes its authorized SSH keys. Application files under{' '}
            <code className="font-mono text-[var(--hp-text-strong)]">/srv/apps/</code> are not
            deleted.
          </p>
        </div>
      </Modal>

      {/* ==================================================================== */}
      {/* DRAWER: ADD SSH PUBLIC KEY                                           */}
      {/* ==================================================================== */}
      <Drawer
        open={addKeyDrawerOpen}
        onClose={() => setAddKeyDrawerOpen(false)}
        title="Add SSH Public Key"
        description="Authorize an Ed25519, ECDSA, or RSA (≥2048-bit) public key for an access account."
        widthClassName="max-w-lg"
        footer={
          <>
            <Button variant="secondary" size="sm" onClick={() => setAddKeyDrawerOpen(false)}>
              Cancel
            </Button>
            <Button
              variant="primary"
              size="sm"
              type="submit"
              form="add-ssh-key-form"
              disabled={accounts.length === 0}
              loading={addSSHKeyMutation.isPending}
              leftIcon={<KeyRound className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              Authorize Key
            </Button>
          </>
        }
      >
        <form id="add-ssh-key-form" onSubmit={handleAddSSHKeySubmit} className="space-y-4">
          {(keyFormError || addSSHKeyMutation.error) && (
            <ErrorBanner error={keyFormError ?? addSSHKeyMutation.error} />
          )}

          {accounts.length === 0 ? (
            <div className="rounded-xl border border-amber-500/35 bg-amber-500/10 p-3.5 text-xs text-[var(--hp-text)]">
              Create at least one SFTP or SSH account first before attaching SSH public keys.
            </div>
          ) : (
            <>
              <div className="space-y-1.5">
                <label
                  htmlFor="ssh-key-account"
                  className="block text-xs font-medium text-[var(--hp-text)]"
                >
                  Target Account <span className="text-rose-500">*</span>
                </label>
                <select
                  id="ssh-key-account"
                  required
                  value={keyAccountId}
                  onChange={(e) => setKeyAccountId(e.target.value)}
                  className={`${INPUT_CLASS} font-mono`}
                >
                  <option value="">Select an account...</option>
                  {accounts.map((acc) => (
                    <option key={acc.id} value={acc.id}>
                      {acc.username} ({PROTOCOL_META[acc.protocol].label})
                    </option>
                  ))}
                </select>
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor="ssh-key-label"
                  className="block text-xs font-medium text-[var(--hp-text)]"
                >
                  Key Label <span className="text-rose-500">*</span>
                </label>
                <input
                  id="ssh-key-label"
                  type="text"
                  required
                  maxLength={128}
                  value={keyLabel}
                  onChange={(e) => setKeyLabel(e.target.value)}
                  placeholder="e.g. MacBook Pro Ed25519"
                  className={INPUT_CLASS}
                />
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor="ssh-key-public"
                  className="block text-xs font-medium text-[var(--hp-text)]"
                >
                  OpenSSH Public Key <span className="text-rose-500">*</span>
                </label>
                <textarea
                  id="ssh-key-public"
                  required
                  rows={5}
                  value={keyPublicKey}
                  onChange={(e) => setKeyPublicKey(e.target.value)}
                  placeholder="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... user@workstation"
                  className={`${INPUT_CLASS} font-mono`}
                />
                <p className="text-[11px] text-[var(--hp-text-secondary)]">
                  Accepted: <code className="font-mono">ssh-ed25519</code>,{' '}
                  <code className="font-mono">ecdsa-sha2-*</code>,{' '}
                  <code className="font-mono">ssh-rsa</code> (≥2048-bit). Private keys are never
                  accepted.
                </p>
              </div>
            </>
          )}
        </form>
      </Drawer>

      {/* ==================================================================== */}
      {/* MODAL: REVOKE SSH KEY CONFIRMATION                                   */}
      {/* ==================================================================== */}
      <Modal
        open={Boolean(revokeKeyTarget)}
        onClose={() => setRevokeKeyTarget(null)}
        title={`Revoke SSH Key "${revokeKeyTarget?.label || 'Unnamed Key'}"?`}
        description="Immediately removes this public key from authorized_keys on the node."
        footer={
          <>
            <Button variant="secondary" size="sm" onClick={() => setRevokeKeyTarget(null)}>
              Cancel
            </Button>
            <Button
              variant="danger"
              size="sm"
              loading={deleteSSHKeyMutation.isPending}
              onClick={() => {
                if (!revokeKeyTarget) return;
                deleteSSHKeyMutation.mutate(revokeKeyTarget.id);
              }}
              leftIcon={<Trash2 className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              Confirm Revoke
            </Button>
          </>
        }
      >
        <div className="space-y-3 text-xs text-[var(--hp-text-secondary)]">
          {deleteSSHKeyMutation.error && <ErrorBanner error={deleteSSHKeyMutation.error} />}
          <p>
            Clients authenticating with this key will be rejected on future SSH and SFTP
            connections.
          </p>
          {revokeKeyTarget && (
            <div className="rounded-lg border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-2.5 font-mono text-[11px] text-[var(--hp-text)]">
              {revokeKeyTarget.fingerprint_sha256}
            </div>
          )}
        </div>
      </Modal>
    </div>
  );
}

export default AccessManagerView;
