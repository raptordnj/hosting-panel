import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  Activity,
  AlertTriangle,
  Archive,
  Clock,
  Code2,
  Database,
  Download,
  FileCode2,
  FolderOpen,
  Globe,
  HardDrive,
  KeyRound,
  Lock,
  Plus,
  RefreshCw,
  RotateCcw,
  Shield,
  Terminal,
  Trash2,
  UploadCloud,
} from 'lucide-react';
import { useApiMutation } from '../../lib/queryClient';
import { formatCPU, formatMemory } from '../../lib/formatters';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';
import {
  Button,
  Card,
  CardContent,
  CardHeader,
  CopyField,
  Drawer,
  SkeletonCard,
  useToast,
} from '../../components/ui';
import {
  bytesToMBCeil,
  formatLimitCount,
  HOSTING_RUNTIMES,
  hostingApi,
  hostingQueryKeys,
  type CreateDomainRequest,
  type CreateFTPAccountRequest,
  type CreateUserCronJobRequest,
  type CreateUserDatabaseRequest,
  type CreateUserDBUserRequest,
  type Domain,
  type DomainKind,
  type GrantUserDBPrivilegesRequest,
  type ValkeyACLCredentials,
} from '../hosting/hostingApi';

export type CPanelDrawerId =
  | null
  | 'domains'
  | 'databases'
  | 'valkey'
  | 'files'
  | 'ftp'
  | 'cron'
  | 'backups'
  | 'terminal';

export interface CPanelDashboardPageProps {
  initialDrawer?: CPanelDrawerId;
  onNavigatePath?: (path: string) => void;
}

function pct(used: number, max: number): number {
  if (max <= 0) return 0;
  return Math.min(100, Math.round((used / max) * 100));
}

function applyUserPrefix(username: string, rawSuffix: string): string {
  const prefix = `${username}_`;
  const trimmed = rawSuffix.trim();
  if (!trimmed) return '';
  return trimmed.startsWith(prefix) ? trimmed : `${prefix}${trimmed}`;
}

export function CPanelDashboardPage({
  initialDrawer = null,
  onNavigatePath,
}: CPanelDashboardPageProps) {
  const toast = useToast();
  const [activeDrawer, setActiveDrawer] = useState<CPanelDrawerId>(initialDrawer);

  useEffect(() => {
    setActiveDrawer(initialDrawer);
  }, [initialDrawer]);

  const closeDrawer = () => {
    setActiveDrawer(null);
    if (initialDrawer !== null) {
      onNavigatePath?.('/cpanel');
    }
  };

  // Core cPanel Queries
  const accountQuery = useQuery({
    queryKey: hostingQueryKeys.cpanel.account,
    queryFn: () => hostingApi.cpanel.getAccount(),
  });

  const usageQuery = useQuery({
    queryKey: hostingQueryKeys.cpanel.usage,
    queryFn: () => hostingApi.cpanel.getUsage(),
    staleTime: 0,
  });

  const domainsQuery = useQuery({
    queryKey: hostingQueryKeys.cpanel.domains,
    queryFn: () => hostingApi.cpanel.listDomains(),
    enabled: activeDrawer === 'domains' || Boolean(accountQuery.data),
  });

  const databasesQuery = useQuery({
    queryKey: hostingQueryKeys.cpanel.databases,
    queryFn: () => hostingApi.cpanel.listDatabases(),
    enabled: activeDrawer === 'databases',
  });

  const dbUsersQuery = useQuery({
    queryKey: hostingQueryKeys.cpanel.dbUsers,
    queryFn: () => hostingApi.cpanel.listDBUsers(),
    enabled: activeDrawer === 'databases',
  });

  const ftpQuery = useQuery({
    queryKey: hostingQueryKeys.cpanel.ftp,
    queryFn: () => hostingApi.cpanel.listFTP(),
    enabled: activeDrawer === 'ftp',
  });

  const cronQuery = useQuery({
    queryKey: hostingQueryKeys.cpanel.cron,
    queryFn: () => hostingApi.cpanel.listCron(),
    enabled: activeDrawer === 'cron',
  });

  const backupsQuery = useQuery({
    queryKey: hostingQueryKeys.cpanel.backups,
    queryFn: () => hostingApi.cpanel.listBackups(),
    enabled: activeDrawer === 'backups',
  });

  // File manager state
  const [fileDir, setFileDir] = useState('');
  const [editingFilePath, setEditingFilePath] = useState<string | null>(null);
  const [fileContent, setFileContent] = useState('');
  const [newFilePath, setNewFilePath] = useState('');

  const filesQuery = useQuery({
    queryKey: hostingQueryKeys.cpanel.files(fileDir),
    queryFn: () => hostingApi.cpanel.listFiles(fileDir),
    enabled: activeDrawer === 'files',
    staleTime: 0,
  });

  // Domain creation & management state
  const [domKind, setDomKind] = useState<Exclude<DomainKind, 'primary'>>('addon');
  const [domName, setDomName] = useState('');
  const [domParentId, setDomParentId] = useState('');
  const [domDocroot, setDomDocroot] = useState('');
  const [domRuntime, setDomRuntime] = useState('php');
  const [selectedDomainId, setSelectedDomainId] = useState<string | null>(null);
  const [envKey, setEnvKey] = useState('');
  const [envVal, setEnvVal] = useState('');
  const [redirSource, setRedirSource] = useState('/');
  const [redirTarget, setRedirTarget] = useState('');
  const [secKind, setSecKind] = useState<'ip_deny' | 'ip_allow' | 'dir_privacy'>('ip_deny');
  const [secValue, setSecValue] = useState('');

  const domainEnvQuery = useQuery({
    queryKey: hostingQueryKeys.cpanel.domainEnv(selectedDomainId ?? ''),
    queryFn: () => hostingApi.cpanel.getDomainEnv(selectedDomainId!),
    enabled: activeDrawer === 'domains' && Boolean(selectedDomainId),
    staleTime: 0,
  });

  const domainRedirectsQuery = useQuery({
    queryKey: hostingQueryKeys.cpanel.domainRedirects(selectedDomainId ?? ''),
    queryFn: () => hostingApi.cpanel.listRedirects(selectedDomainId!),
    enabled: activeDrawer === 'domains' && Boolean(selectedDomainId),
  });

  const domainSecurityQuery = useQuery({
    queryKey: hostingQueryKeys.cpanel.domainSecurity(selectedDomainId ?? ''),
    queryFn: () => hostingApi.cpanel.listSecurityRules(selectedDomainId!),
    enabled: activeDrawer === 'domains' && Boolean(selectedDomainId),
  });

  // Database Wizard state
  const [dbEngine, setDbEngine] = useState<'postgres' | 'mysql' | 'mariadb'>('postgres');
  const [dbSuffix, setDbSuffix] = useState('');
  const [dbUserEngine, setDbUserEngine] = useState<'postgres' | 'mysql' | 'mariadb'>('postgres');
  const [dbUserSuffix, setDbUserSuffix] = useState('');
  const [dbUserPassword, setDbUserPassword] = useState('');
  const [grantDbId, setGrantDbId] = useState('');
  const [grantUserId, setGrantUserId] = useState('');

  // Valkey state
  const [valkeyCreds, setValkeyCreds] = useState<ValkeyACLCredentials | null>(null);

  // FTP state
  const [ftpSubuser, setFtpSubuser] = useState('');
  const [ftpHomeRelpath, setFtpHomeRelpath] = useState('public_html');
  const [ftpPassword, setFtpPassword] = useState('');
  const [ftpQuotaMB, setFtpQuotaMB] = useState(0);

  // Cron state
  const [cronName, setCronName] = useState('');
  const [cronSchedule, setCronSchedule] = useState('0 * * * *');
  const [cronCommand, setCronCommand] = useState('');

  // Backup state
  const [backupKind, setBackupKind] = useState<'full' | 'home' | 'databases'>('full');

  // Mutations (all immediately invalidate affected TanStack Query keys)
  const createDomainMutation = useApiMutation({
    mutationFn: (req: CreateDomainRequest) => hostingApi.cpanel.createDomain(req),
    invalidateKeys: [
      hostingQueryKeys.cpanel.domains,
      hostingQueryKeys.cpanel.account,
      hostingQueryKeys.cpanel.usage,
    ],
    onSuccess: (created) => {
      toast.success('Domain Added', `${created.domain} configured.`);
      setDomName('');
      setDomDocroot('');
    },
  });

  const deleteDomainMutation = useApiMutation({
    mutationFn: (id: string) => hostingApi.cpanel.deleteDomain(id),
    invalidateKeys: [
      hostingQueryKeys.cpanel.domains,
      hostingQueryKeys.cpanel.account,
      hostingQueryKeys.cpanel.usage,
    ],
    onSuccess: () => toast.success('Domain Removed', 'Domain deleted from account.'),
  });

  const putDomainEnvMutation = useApiMutation({
    mutationFn: ({ id, env }: { id: string; env: Record<string, string> }) =>
      hostingApi.cpanel.putDomainEnv(id, env),
    invalidateKeys: (_, vars) => [hostingQueryKeys.cpanel.domainEnv(vars.id)],
    onSuccess: () => {
      toast.success('Environment Updated', 'Domain .env saved securely.');
      setEnvKey('');
      setEnvVal('');
    },
  });

  const createRedirectMutation = useApiMutation({
    mutationFn: ({
      id,
      sourcePath,
      targetUrl,
    }: {
      id: string;
      sourcePath: string;
      targetUrl: string;
    }) =>
      hostingApi.cpanel.createRedirect(id, {
        source_path: sourcePath,
        target_url: targetUrl,
        status_code: 301,
        preserve_query: true,
      }),
    invalidateKeys: (_, vars) => [hostingQueryKeys.cpanel.domainRedirects(vars.id)],
    onSuccess: () => {
      toast.success('Redirect Saved', 'HTTP redirect rule added.');
      setRedirTarget('');
    },
  });

  const deleteRedirectMutation = useApiMutation({
    mutationFn: ({ domainId, ruleId }: { domainId: string; ruleId: string }) =>
      hostingApi.cpanel.deleteRedirect(domainId, ruleId),
    invalidateKeys: (_, vars) => [hostingQueryKeys.cpanel.domainRedirects(vars.domainId)],
  });

  const createSecurityMutation = useApiMutation({
    mutationFn: ({
      id,
      kind,
      value,
    }: {
      id: string;
      kind: 'ip_deny' | 'ip_allow' | 'dir_privacy';
      value: string;
    }) => hostingApi.cpanel.createSecurityRule(id, { kind, value }),
    invalidateKeys: (_, vars) => [hostingQueryKeys.cpanel.domainSecurity(vars.id)],
    onSuccess: () => {
      toast.success('Security Rule Added', 'Domain access rule applied.');
      setSecValue('');
    },
  });

  const deleteSecurityMutation = useApiMutation({
    mutationFn: ({ domainId, ruleId }: { domainId: string; ruleId: string }) =>
      hostingApi.cpanel.deleteSecurityRule(domainId, ruleId),
    invalidateKeys: (_, vars) => [hostingQueryKeys.cpanel.domainSecurity(vars.domainId)],
  });

  const createDbMutation = useApiMutation({
    mutationFn: (req: CreateUserDatabaseRequest) => hostingApi.cpanel.createDatabase(req),
    invalidateKeys: [hostingQueryKeys.cpanel.databases, hostingQueryKeys.cpanel.usage],
    onSuccess: (created) => {
      toast.success('Database Created', `${created.db_name} is ready.`);
      setDbSuffix('');
    },
  });

  const deleteDbMutation = useApiMutation({
    mutationFn: (id: string) => hostingApi.cpanel.deleteDatabase(id),
    invalidateKeys: [hostingQueryKeys.cpanel.databases, hostingQueryKeys.cpanel.usage],
    onSuccess: () => toast.success('Database Deleted', 'Database removed.'),
  });

  const createDbUserMutation = useApiMutation({
    mutationFn: (req: CreateUserDBUserRequest) => hostingApi.cpanel.createDBUser(req),
    invalidateKeys: [hostingQueryKeys.cpanel.dbUsers],
    onSuccess: (created) => {
      toast.success('Database User Created', `${created.db_username} is ready.`);
      setDbUserSuffix('');
      setDbUserPassword('');
    },
  });

  const deleteDbUserMutation = useApiMutation({
    mutationFn: (id: string) => hostingApi.cpanel.deleteDBUser(id),
    invalidateKeys: [hostingQueryKeys.cpanel.dbUsers],
  });

  const grantPrivsMutation = useApiMutation({
    mutationFn: (req: GrantUserDBPrivilegesRequest) => hostingApi.cpanel.grantDBPrivileges(req),
    invalidateKeys: (_, vars) => [hostingQueryKeys.cpanel.dbPrivileges(vars.database_id)],
    onSuccess: () => toast.success('Privileges Granted', 'Database privileges updated.'),
  });

  const rotateValkeyMutation = useApiMutation({
    mutationFn: () => hostingApi.cpanel.rotateValkey(),
    invalidateKeys: [],
    onSuccess: (creds) => {
      setValkeyCreds(creds);
      toast.success('Valkey ACL Rotated', 'New per-user Valkey credentials generated.');
    },
  });

  const createFtpMutation = useApiMutation({
    mutationFn: (req: CreateFTPAccountRequest) => hostingApi.cpanel.createFTP(req),
    invalidateKeys: [hostingQueryKeys.cpanel.ftp, hostingQueryKeys.cpanel.usage],
    onSuccess: (created) => {
      toast.success('FTP Account Created', `${created.login} provisioned.`);
      setFtpSubuser('');
      setFtpPassword('');
    },
  });

  const deleteFtpMutation = useApiMutation({
    mutationFn: (id: string) => hostingApi.cpanel.deleteFTP(id),
    invalidateKeys: [hostingQueryKeys.cpanel.ftp, hostingQueryKeys.cpanel.usage],
  });

  const createCronMutation = useApiMutation({
    mutationFn: (req: CreateUserCronJobRequest) => hostingApi.cpanel.createCron(req),
    invalidateKeys: [hostingQueryKeys.cpanel.cron, hostingQueryKeys.cpanel.usage],
    onSuccess: (created) => {
      toast.success('Cron Job Created', `${created.name} scheduled.`);
      setCronName('');
      setCronCommand('');
    },
  });

  const deleteCronMutation = useApiMutation({
    mutationFn: (id: string) => hostingApi.cpanel.deleteCron(id),
    invalidateKeys: [hostingQueryKeys.cpanel.cron, hostingQueryKeys.cpanel.usage],
  });

  const createBackupMutation = useApiMutation({
    mutationFn: (kind: 'full' | 'home' | 'databases') => hostingApi.cpanel.createBackup({ kind }),
    invalidateKeys: [hostingQueryKeys.cpanel.backups, hostingQueryKeys.cpanel.usage],
    onSuccess: () => toast.success('Backup Triggered', 'Encrypted account snapshot started.'),
  });

  const restoreBackupMutation = useApiMutation({
    mutationFn: (id: string) => hostingApi.cpanel.restoreBackup(id),
    invalidateKeys: [hostingQueryKeys.cpanel.backups, hostingQueryKeys.cpanel.usage],
    onSuccess: () => toast.success('Backup Restored', 'Account data restored from snapshot.'),
  });

  const deleteBackupMutation = useApiMutation({
    mutationFn: (id: string) => hostingApi.cpanel.deleteBackup(id),
    invalidateKeys: [hostingQueryKeys.cpanel.backups, hostingQueryKeys.cpanel.usage],
  });

  const writeFileMutation = useApiMutation({
    mutationFn: ({ path, content }: { path: string; content: string }) =>
      hostingApi.cpanel.writeFile(path, content),
    invalidateKeys: [hostingQueryKeys.cpanel.files(fileDir)],
    onSuccess: () => {
      toast.success('File Saved', 'File written inside your home directory.');
      setEditingFilePath(null);
      setNewFilePath('');
    },
  });

  const deleteFileMutation = useApiMutation({
    mutationFn: (path: string) => hostingApi.cpanel.deleteFile(path),
    invalidateKeys: [hostingQueryKeys.cpanel.files(fileDir)],
    onSuccess: () => toast.success('File Deleted', 'Removed from home directory.'),
  });

  const account = accountQuery.data;
  const usageSummary = usageQuery.data;
  const features = account?.gate?.features ?? {};
  const limits = usageSummary?.limits ?? account?.gate?.limits ?? account?.package;
  const usage = usageSummary?.usage ?? account?.usage;
  const domains: Domain[] = useMemo(
    () => domainsQuery.data ?? account?.domains ?? [],
    [domainsQuery.data, account?.domains],
  );

  const hasFeature = (key: string): boolean => features[key] === true;
  const hasAnyFeature = (keys: string[]): boolean => keys.some((k) => features[k] === true);

  const availableDomainKinds: Array<Exclude<DomainKind, 'primary'>> = [
    ...(hasFeature('domains') ? (['addon'] as const) : []),
    ...(hasFeature('subdomains') ? (['subdomain'] as const) : []),
    ...(hasFeature('aliases') ? (['alias'] as const) : []),
  ];
  const effectiveDomKind: Exclude<DomainKind, 'primary'> = availableDomainKinds.includes(domKind)
    ? domKind
    : (availableDomainKinds[0] ?? domKind);

  const availableRuntimes = HOSTING_RUNTIMES.filter(
    (rt) =>
      (!limits?.allowed_runtimes || limits.allowed_runtimes.includes(rt.id)) &&
      (rt.id === 'static' || hasFeature(`runtime_${rt.id}`)),
  );
  const effectiveDomRuntime = availableRuntimes.some((rt) => rt.id === domRuntime)
    ? domRuntime
    : (availableRuntimes[0]?.id ?? 'static');

  const availableDbEngines: Array<'postgres' | 'mysql' | 'mariadb'> = [
    ...(hasFeature('databases_pg') ? (['postgres'] as const) : []),
    ...(hasFeature('databases_mysql') ? (['mysql', 'mariadb'] as const) : []),
  ];
  const effectiveDbEngine: 'postgres' | 'mysql' | 'mariadb' = availableDbEngines.includes(dbEngine)
    ? dbEngine
    : (availableDbEngines[0] ?? dbEngine);
  const effectiveDbUserEngine: 'postgres' | 'mysql' | 'mariadb' = availableDbEngines.includes(
    dbUserEngine,
  )
    ? dbUserEngine
    : (availableDbEngines[0] ?? dbUserEngine);

  if (accountQuery.isPending) {
    return (
      <div className="grid gap-6 lg:grid-cols-3">
        <div className="space-y-4 lg:col-span-2">
          <SkeletonCard rows={3} />
          <SkeletonCard rows={3} />
        </div>
        <SkeletonCard rows={6} />
      </div>
    );
  }

  if (accountQuery.isError || !account) {
    return (
      <ErrorBanner
        error={accountQuery.error}
        title="Unable to Load cPanel Workspace"
      />
    );
  }

  const totalDiskBytes = usage
    ? usage.fs_disk_bytes + usage.db_disk_bytes + usage.backup_disk_bytes
    : 0;
  const totalDiskMB = bytesToMBCeil(totalDiskBytes);
  const bandwidthMB = bytesToMBCeil(usage?.bandwidth_bytes ?? 0);

  const handleAddDomain = (e: FormEvent) => {
    e.preventDefault();
    const cleaned = domName.trim().toLowerCase();
    if (!cleaned) return;
    const defaultRelpath =
      effectiveDomKind === 'subdomain'
        ? `subdomains/${cleaned}`
        : effectiveDomKind === 'alias'
          ? 'public_html'
          : `domains/${cleaned}/public_html`;
    const parentId =
      effectiveDomKind === 'subdomain'
        ? domParentId || domains.find((d) => d.kind === 'primary')?.id || undefined
        : undefined;

    createDomainMutation.mutate({
      domain: cleaned,
      kind: effectiveDomKind,
      parent_domain_id: parentId,
      docroot_relpath: domDocroot.trim() || defaultRelpath,
      runtime_type: effectiveDomRuntime,
      force_https: true,
    });
  };

  const handleCreateDB = (e: FormEvent) => {
    e.preventDefault();
    const fullName = applyUserPrefix(account.username, dbSuffix);
    if (!fullName) return;
    createDbMutation.mutate({ engine: effectiveDbEngine, name: fullName });
  };

  const handleCreateDBUser = (e: FormEvent) => {
    e.preventDefault();
    const fullUser = applyUserPrefix(account.username, dbUserSuffix);
    if (!fullUser || !dbUserPassword) return;
    createDbUserMutation.mutate({
      engine: effectiveDbUserEngine,
      username: fullUser,
      password: dbUserPassword,
    });
  };

  const handleCreateFTP = (e: FormEvent) => {
    e.preventDefault();
    if (!ftpSubuser.trim() || !ftpPassword) return;
    createFtpMutation.mutate({
      subuser: ftpSubuser.trim(),
      domain: account.primary_domain,
      home_relpath: ftpHomeRelpath.trim(),
      password: ftpPassword,
      quota_mb: Number(ftpQuotaMB) || 0,
    });
  };

  const handleCreateCron = (e: FormEvent) => {
    e.preventDefault();
    const argv = cronCommand
      .trim()
      .split(/\s+/)
      .filter(Boolean);
    if (!cronName.trim() || !cronSchedule.trim() || argv.length === 0) return;
    createCronMutation.mutate({
      name: cronName.trim(),
      schedule: cronSchedule.trim(),
      command_argv: argv,
      enabled: true,
    });
  };

  const openFileForEdit = async (path: string) => {
    try {
      const data = await hostingApi.cpanel.readFile(path);
      setEditingFilePath(data.path);
      setFileContent(data.content);
    } catch (err) {
      toast.error('Read Failed', err instanceof Error ? err.message : 'Unable to open file');
    }
  };

  const handleDownloadBackup = async (backupId: string) => {
    try {
      const blob = await hostingApi.cpanel.downloadBackup(backupId);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `backup-${backupId}.tar.gz`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      toast.error('Download Failed', err instanceof Error ? err.message : 'Unable to download backup');
    }
  };

  const domainTools = [
    hasAnyFeature(['domains', 'subdomains', 'aliases']) && {
      id: 'domains-mgr',
      label: 'Domains Manager',
      desc: 'Primary, Addon, Subdomains & Aliases',
      icon: Globe,
      onClick: () => setActiveDrawer('domains'),
    },
    hasFeature('redirects') && {
      id: 'redirects',
      label: 'Redirects',
      desc: 'HTTP 301/302 URL redirect rules',
      icon: RotateCcw,
      onClick: () => {
        setSelectedDomainId(domains[0]?.id ?? null);
        setActiveDrawer('domains');
      },
    },
    hasAnyFeature(['autossl', 'custom_ssl']) && {
      id: 'ssl',
      label: 'SSL / TLS Status',
      desc: 'AutoSSL & Force HTTPS routing',
      icon: Lock,
      onClick: () => setActiveDrawer('domains'),
    },
  ].filter(Boolean) as Array<{
    id: string;
    label: string;
    desc: string;
    icon: typeof Globe;
    onClick: () => void;
  }>;

  const fileTools = [
    hasFeature('file_manager') && {
      id: 'file-manager',
      label: 'File Manager',
      desc: 'Browse and edit files in your home directory',
      icon: FolderOpen,
      onClick: () => setActiveDrawer('files'),
    },
    hasFeature('ftp_accounts') && {
      id: 'ftp',
      label: 'FTP Accounts',
      desc: 'Sub-accounts jailed to directory paths',
      icon: UploadCloud,
      onClick: () => setActiveDrawer('ftp'),
    },
    hasFeature('backups') && {
      id: 'backups',
      label: 'Backups',
      desc: 'Encrypted snapshots, restore & portable download',
      icon: Archive,
      onClick: () => setActiveDrawer('backups'),
    },
  ].filter(Boolean) as Array<{
    id: string;
    label: string;
    desc: string;
    icon: typeof Globe;
    onClick: () => void;
  }>;

  const dbTools = [
    hasAnyFeature(['databases_pg', 'databases_mysql']) && {
      id: 'db-wizard',
      label: 'Database Wizard',
      desc: `${account.username}_* PostgreSQL & MySQL/MariaDB`,
      icon: Database,
      onClick: () => setActiveDrawer('databases'),
    },
    hasFeature('valkey_cache') && {
      id: 'valkey',
      label: 'Valkey Cache',
      desc: `Dedicated ${account.username}:* ACL namespace`,
      icon: KeyRound,
      onClick: () => setActiveDrawer('valkey'),
    },
  ].filter(Boolean) as Array<{
    id: string;
    label: string;
    desc: string;
    icon: typeof Globe;
    onClick: () => void;
  }>;

  const softwareTools = [
    hasAnyFeature([
      'runtime_php',
      'runtime_nodejs',
      'runtime_python',
      'runtime_go',
      'runtime_dotnet',
    ]) && {
      id: 'runtimes',
      label: 'App Runtimes & .env',
      desc: 'PHP-FPM, Node.js, Python, Go, .NET per domain',
      icon: Code2,
      onClick: () => {
        setSelectedDomainId(domains[0]?.id ?? null);
        setActiveDrawer('domains');
      },
    },
  ].filter(Boolean) as Array<{
    id: string;
    label: string;
    desc: string;
    icon: typeof Globe;
    onClick: () => void;
  }>;

  const securityTools = [
    hasAnyFeature(['ip_blocker', 'dir_privacy']) && {
      id: 'security',
      label: 'IP Blocker & Privacy',
      desc: 'Restrict IPs or password-protect paths',
      icon: Shield,
      onClick: () => {
        setSelectedDomainId(domains[0]?.id ?? null);
        setActiveDrawer('domains');
      },
    },
  ].filter(Boolean) as Array<{
    id: string;
    label: string;
    desc: string;
    icon: typeof Globe;
    onClick: () => void;
  }>;

  const advancedTools = [
    hasFeature('cron_jobs') && {
      id: 'cron',
      label: 'Cron Jobs',
      desc: 'Scheduled background commands in your cage',
      icon: Clock,
      onClick: () => setActiveDrawer('cron'),
    },
    hasFeature('ssh_terminal') && {
      id: 'terminal',
      label: 'Terminal (Jailed SSH)',
      desc: 'Isolated shell inside hoist-cage',
      icon: Terminal,
      onClick: () => setActiveDrawer('terminal'),
    },
    hasFeature('metrics') && {
      id: 'metrics',
      label: 'Resource Metrics',
      desc: 'Refresh live disk, inode & bandwidth usage',
      icon: Activity,
      onClick: () => void usageQuery.refetch(),
    },
  ].filter(Boolean) as Array<{
    id: string;
    label: string;
    desc: string;
    icon: typeof Globe;
    onClick: () => void;
  }>;

  const categories = [
    { title: 'Domains', tools: domainTools },
    { title: 'Files', tools: fileTools },
    { title: 'Databases', tools: dbTools },
    { title: 'Software & Apps', tools: softwareTools },
    { title: 'Security', tools: securityTools },
    { title: 'Advanced & Metrics', tools: advancedTools },
  ].filter((c) => c.tools.length > 0);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-[var(--hp-text-strong)]">
            cPanel Workspace — {account.primary_domain}
          </h2>
          <p className="mt-0.5 text-sm text-[var(--hp-text-secondary)]">
            Manage domains, databases, files, backups, and runtime applications for{' '}
            <code className="font-mono text-xs">{account.username}</code>.
          </p>
        </div>
        <Button
          size="sm"
          variant="secondary"
          leftIcon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
          onClick={() => {
            void accountQuery.refetch();
            void usageQuery.refetch();
          }}
        >
          Refresh Stats
        </Button>
      </div>

      {account.status === 'suspended' && (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-xl border border-rose-500/40 bg-rose-950/30 p-4 text-sm text-rose-100"
        >
          <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" aria-hidden="true" />
          <div>
            <div className="font-semibold">Account Suspended</div>
            <p className="mt-0.5 text-xs text-rose-200/85">
              {account.suspend_reason ||
                'This hosting account is currently suspended. Contact your hosting provider for assistance.'}
            </p>
          </div>
        </div>
      )}

      <ErrorBanner
        error={
          usageQuery.error ??
          createDomainMutation.error ??
          deleteDomainMutation.error ??
          putDomainEnvMutation.error ??
          createDbMutation.error ??
          createDbUserMutation.error ??
          createFtpMutation.error ??
          createCronMutation.error ??
          createBackupMutation.error
        }
      />

      <div className="grid gap-6 lg:grid-cols-12">
        {/* Categorized cPanel Tool Cards */}
        <div className="space-y-5 lg:col-span-8">
          {categories.map((cat) => (
            <Card key={cat.title}>
              <CardHeader title={cat.title} />
              <CardContent className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
                {cat.tools.map((tool) => {
                  const Icon = tool.icon;
                  return (
                    <button
                      key={tool.id}
                      type="button"
                      onClick={tool.onClick}
                      className="flex items-start gap-3 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-3.5 text-left transition-colors hover:border-[var(--hp-accent)] hover:bg-[var(--hp-accent-soft)]/40"
                    >
                      <span className="rounded-lg bg-[var(--hp-accent-soft)] p-2 text-[var(--hp-accent)]">
                        <Icon className="h-4 w-4" aria-hidden="true" />
                      </span>
                      <span className="min-w-0">
                        <span className="block text-sm font-medium text-[var(--hp-text-strong)]">
                          {tool.label}
                        </span>
                        <span className="mt-0.5 block text-xs text-[var(--hp-text-secondary)]">
                          {tool.desc}
                        </span>
                      </span>
                    </button>
                  );
                })}
              </CardContent>
            </Card>
          ))}
        </div>

        {/* Right-Hand Account Information & LVE/Quota Statistics Sidebar */}
        <aside
          aria-label="Account Information & Statistics"
          className="space-y-4 lg:col-span-4"
        >
          <Card>
            <CardHeader
              title="Account Information"
              badge={
                <StatusBadge
                  status={account.status}
                  label={account.status === 'active' ? 'Active' : account.status}
                />
              }
            />
            <CardContent className="space-y-2 text-xs">
              <div className="flex justify-between gap-2">
                <span className="text-[var(--hp-text-secondary)]">Current User</span>
                <span className="font-mono font-medium text-[var(--hp-text-strong)]">
                  {account.username}
                </span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-[var(--hp-text-secondary)]">Primary Domain</span>
                <span className="font-medium text-[var(--hp-text-strong)]">
                  {account.primary_domain}
                </span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-[var(--hp-text-secondary)]">Home Directory</span>
                <span className="font-mono text-[var(--hp-text-strong)]">{account.home_dir}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-[var(--hp-text-secondary)]">Package</span>
                <span className="font-medium text-[var(--hp-text-strong)]">
                  {account.package?.name ?? account.package_id}
                </span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-[var(--hp-text-secondary)]">Linux UID / Node</span>
                <span className="font-mono text-[var(--hp-text-strong)]">
                  {account.linux_uid} · {account.node_id}
                </span>
              </div>
            </CardContent>
          </Card>

          {limits && usage && (
            <Card>
              <CardHeader
                title="Statistics &amp; Resource Quotas"
                icon={<HardDrive className="h-4 w-4 text-[var(--hp-accent)]" aria-hidden="true" />}
              />
              <CardContent className="space-y-3 text-xs">
                {/* Disk */}
                <div data-testid="stat-disk" className="space-y-1">
                  <div className="flex justify-between">
                    <span className="text-[var(--hp-text-secondary)]">Disk Usage</span>
                    <span className="hp-num font-medium text-[var(--hp-text-strong)]">
                      {totalDiskMB.toLocaleString()} MB / {limits.disk_quota_mb.toLocaleString()} MB
                    </span>
                  </div>
                  <div className="h-1.5 overflow-hidden rounded-full bg-[var(--hp-subtle)]">
                    <div
                      className="h-full rounded-full bg-sky-500"
                      style={{ width: `${pct(totalDiskMB, limits.disk_quota_mb)}%` }}
                    />
                  </div>
                </div>

                {/* Inodes */}
                <div data-testid="stat-inodes" className="space-y-1">
                  <div className="flex justify-between">
                    <span className="text-[var(--hp-text-secondary)]">Inodes (File Usage)</span>
                    <span className="hp-num font-medium text-[var(--hp-text-strong)]">
                      {usage.inodes_used.toLocaleString()} / {limits.max_inodes.toLocaleString()}
                    </span>
                  </div>
                  <div className="h-1.5 overflow-hidden rounded-full bg-[var(--hp-subtle)]">
                    <div
                      className="h-full rounded-full bg-indigo-500"
                      style={{ width: `${pct(usage.inodes_used, limits.max_inodes)}%` }}
                    />
                  </div>
                </div>

                {/* Monthly Bandwidth */}
                <div data-testid="stat-bandwidth" className="space-y-1">
                  <div className="flex justify-between">
                    <span className="text-[var(--hp-text-secondary)]">Monthly Bandwidth</span>
                    <span className="hp-num font-medium text-[var(--hp-text-strong)]">
                      {bandwidthMB.toLocaleString()} MB / {limits.bandwidth_quota_mb.toLocaleString()} MB
                    </span>
                  </div>
                  <div className="h-1.5 overflow-hidden rounded-full bg-[var(--hp-subtle)]">
                    <div
                      className="h-full rounded-full bg-emerald-500"
                      style={{ width: `${pct(bandwidthMB, limits.bandwidth_quota_mb)}%` }}
                    />
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-2 border-t border-[var(--hp-border)] pt-2.5">
                  <div data-testid="stat-addon-domains">
                    <div className="text-[var(--hp-text-secondary)]">Addon Domains</div>
                    <div className="hp-num font-medium text-[var(--hp-text-strong)]">
                      {usageSummary?.addon_domains_used ?? 0} /{' '}
                      {formatLimitCount(limits.max_addon_domains)}
                    </div>
                  </div>
                  <div data-testid="stat-subdomains">
                    <div className="text-[var(--hp-text-secondary)]">Subdomains</div>
                    <div className="hp-num font-medium text-[var(--hp-text-strong)]">
                      {usageSummary?.subdomains_used ?? 0} /{' '}
                      {formatLimitCount(limits.max_subdomains)}
                    </div>
                  </div>
                  <div data-testid="stat-aliases">
                    <div className="text-[var(--hp-text-secondary)]">Aliases</div>
                    <div className="hp-num font-medium text-[var(--hp-text-strong)]">
                      {usageSummary?.aliases_used ?? 0} /{' '}
                      {formatLimitCount(limits.max_parked_domains)}
                    </div>
                  </div>
                  <div data-testid="stat-databases">
                    <div className="text-[var(--hp-text-secondary)]">Databases</div>
                    <div className="hp-num font-medium text-[var(--hp-text-strong)]">
                      {usageSummary?.databases_used ?? 0} /{' '}
                      {formatLimitCount(limits.max_databases)}
                    </div>
                  </div>
                  <div data-testid="stat-ftp">
                    <div className="text-[var(--hp-text-secondary)]">FTP Accounts</div>
                    <div className="hp-num font-medium text-[var(--hp-text-strong)]">
                      {usageSummary?.ftp_accounts_used ?? 0} /{' '}
                      {formatLimitCount(limits.max_ftp_accounts)}
                    </div>
                  </div>
                  <div data-testid="stat-cron">
                    <div className="text-[var(--hp-text-secondary)]">Cron Jobs</div>
                    <div className="hp-num font-medium text-[var(--hp-text-strong)]">
                      {usageSummary?.cron_jobs_used ?? 0} /{' '}
                      {formatLimitCount(limits.max_cron_jobs)}
                    </div>
                  </div>
                </div>

                {/* LVE Limits */}
                <div className="space-y-1 border-t border-[var(--hp-border)] pt-2.5">
                  <div className="font-medium text-[var(--hp-text-strong)]">LVE Resource Limits</div>
                  <div className="flex justify-between text-[var(--hp-text-secondary)]">
                    <span>CPU / RAM</span>
                    <span className="hp-num text-[var(--hp-text-strong)]">
                      {formatCPU(limits.cpu_millicores)} · {formatMemory(limits.memory_mb)}
                    </span>
                  </div>
                  <div className="flex justify-between text-[var(--hp-text-secondary)]">
                    <span>I/O / Entry Processes</span>
                    <span className="hp-num text-[var(--hp-text-strong)]">
                      {limits.io_mbps} MB/s · {limits.max_processes} NPROC
                    </span>
                  </div>
                </div>
              </CardContent>
            </Card>
          )}
        </aside>
      </div>

      {/* Domains Drawer */}
      <Drawer
        open={activeDrawer === 'domains'}
        onClose={closeDrawer}
        title="Domains Manager"
        description="Manage your Primary Domain, Addon Domains, Subdomains, Aliases, .env vars, redirects, and security rules."
        widthClassName="max-w-2xl"
      >
        <div className="space-y-6">
          <form onSubmit={handleAddDomain} className="space-y-3 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-4">
            <h3 className="text-sm font-semibold text-[var(--hp-text-strong)]">Add Domain</h3>
            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor="dom-kind" className="block text-xs font-medium text-[var(--hp-text)]">
                  Domain Type
                </label>
                <select
                  id="dom-kind"
                  value={effectiveDomKind}
                  onChange={(e) => setDomKind(e.target.value as Exclude<DomainKind, 'primary'>)}
                  className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
                >
                  {hasFeature('domains') && <option value="addon">Addon Domain</option>}
                  {hasFeature('subdomains') && <option value="subdomain">Subdomain</option>}
                  {hasFeature('aliases') && <option value="alias">Alias / Parked Domain</option>}
                </select>
              </div>
              <div>
                <label htmlFor="dom-name" className="block text-xs font-medium text-[var(--hp-text)]">
                  Domain Name
                </label>
                <input
                  id="dom-name"
                  type="text"
                  required
                  value={domName}
                  onChange={(e) => setDomName(e.target.value)}
                  placeholder={effectiveDomKind === 'subdomain' ? `blog.${account.primary_domain}` : 'aliceshop.com'}
                  className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
                />
              </div>

              {effectiveDomKind === 'subdomain' && (
                <div>
                  <label htmlFor="dom-parent" className="block text-xs font-medium text-[var(--hp-text)]">
                    Parent Domain
                  </label>
                  <select
                    id="dom-parent"
                    value={domParentId || domains.find((d) => d.kind === 'primary')?.id || ''}
                    onChange={(e) => setDomParentId(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
                  >
                    {domains
                      .filter((d) => d.kind === 'primary' || d.kind === 'addon')
                      .map((d) => (
                        <option key={d.id} value={d.id}>
                          {d.domain}
                        </option>
                      ))}
                  </select>
                </div>
              )}

              <div>
                <label htmlFor="dom-docroot" className="block text-xs font-medium text-[var(--hp-text)]">
                  Document Root (relative to /home/{account.username})
                </label>
                <input
                  id="dom-docroot"
                  type="text"
                  value={domDocroot}
                  onChange={(e) => setDomDocroot(e.target.value)}
                  placeholder="Auto (domains/<domain>/public_html)"
                  className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
                />
              </div>

              <div>
                <label htmlFor="dom-runtime" className="block text-xs font-medium text-[var(--hp-text)]">
                  Runtime
                </label>
                <select
                  id="dom-runtime"
                  value={effectiveDomRuntime}
                  onChange={(e) => setDomRuntime(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
                >
                  {availableRuntimes.map((rt) => (
                    <option key={rt.id} value={rt.id}>
                      {rt.label}
                    </option>
                  ))}
                </select>
              </div>
            </div>
            <div className="flex justify-end">
              <Button
                type="submit"
                size="sm"
                variant="primary"
                loading={createDomainMutation.isPending}
                leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
              >
                Add Domain
              </Button>
            </div>
          </form>

          <div className="space-y-2">
            <h3 className="text-sm font-semibold text-[var(--hp-text-strong)]">Active Domains</h3>
            {domains.map((dom) => (
              <div
                key={dom.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[var(--hp-border)] p-3"
              >
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-medium text-[var(--hp-text-strong)]">{dom.domain}</span>
                    <span className="rounded bg-[var(--hp-subtle)] px-1.5 py-0.5 text-[11px] capitalize text-[var(--hp-text-secondary)]">
                      {dom.kind}
                    </span>
                    <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-[11px] text-emerald-500">
                      SSL: {dom.ssl_status}
                    </span>
                  </div>
                  <div className="mt-0.5 font-mono text-xs text-[var(--hp-text-secondary)]">
                    {dom.docroot_relpath} · {dom.runtime_type}
                    {dom.runtime_version ? ` ${dom.runtime_version}` : ''}
                  </div>
                </div>
                <div className="flex items-center gap-1.5">
                  <Button
                    size="xs"
                    variant={selectedDomainId === dom.id ? 'primary' : 'secondary'}
                    onClick={() =>
                      setSelectedDomainId(selectedDomainId === dom.id ? null : dom.id)
                    }
                  >
                    Configure
                  </Button>
                  {dom.kind !== 'primary' && (
                    <Button
                      size="xs"
                      variant="ghost"
                      aria-label={`Delete domain ${dom.domain}`}
                      onClick={() => deleteDomainMutation.mutate(dom.id)}
                    >
                      <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                    </Button>
                  )}
                </div>
              </div>
            ))}
          </div>

          {/* Per-Domain .env, Redirects & Security Rules */}
          {selectedDomainId && (
            <div className="space-y-4 rounded-xl border border-[var(--hp-border-strong)] bg-[var(--hp-elevated)] p-4">
              <h4 className="text-sm font-semibold text-[var(--hp-text-strong)]">
                Domain Configuration —{' '}
                {domains.find((d) => d.id === selectedDomainId)?.domain}
              </h4>

              {/* Encrypted .env vars (no-store) */}
              <div className="space-y-2">
                <div className="text-xs font-medium text-[var(--hp-text)]">
                  Environment Variables (.env)
                </div>
                {domainEnvQuery.isPending && (
                  <div className="text-xs text-[var(--hp-text-secondary)]">
                    Loading environment variables…
                  </div>
                )}
                {domainEnvQuery.isError && (
                  <div role="alert" className="text-xs text-rose-500">
                    Unable to load existing environment variables. Saving is disabled to prevent data loss.
                  </div>
                )}
                <div className="flex flex-wrap gap-2">
                  <input
                    type="text"
                    placeholder="APP_ENV"
                    aria-label="Env variable key"
                    value={envKey}
                    onChange={(e) => setEnvKey(e.target.value)}
                    className="flex-1 rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-2.5 py-1.5 font-mono text-xs"
                  />
                  <input
                    type="text"
                    placeholder="production"
                    aria-label="Env variable value"
                    value={envVal}
                    onChange={(e) => setEnvVal(e.target.value)}
                    className="flex-1 rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-2.5 py-1.5 font-mono text-xs"
                  />
                  <Button
                    size="xs"
                    variant="primary"
                    disabled={
                      !domainEnvQuery.isSuccess ||
                      !envKey.trim() ||
                      putDomainEnvMutation.isPending
                    }
                    onClick={() =>
                      putDomainEnvMutation.mutate({
                        id: selectedDomainId,
                        env: { ...(domainEnvQuery.data ?? {}), [envKey.trim()]: envVal },
                      })
                    }
                  >
                    Save Env
                  </Button>
                </div>
                <div className="space-y-1 font-mono text-xs text-[var(--hp-text-secondary)]">
                  {Object.entries(domainEnvQuery.data ?? {}).map(([k, v]) => (
                    <div key={k} className="flex items-center justify-between gap-2">
                      <span className="truncate">
                        {k}={v}
                      </span>
                      <Button
                        size="xs"
                        variant="ghost"
                        aria-label={`Delete env variable ${k}`}
                        disabled={!domainEnvQuery.isSuccess || putDomainEnvMutation.isPending}
                        onClick={() => {
                          const nextEnv = { ...(domainEnvQuery.data ?? {}) };
                          delete nextEnv[k];
                          putDomainEnvMutation.mutate({
                            id: selectedDomainId,
                            env: nextEnv,
                          });
                        }}
                      >
                        <Trash2 className="h-3 w-3" aria-hidden="true" />
                      </Button>
                    </div>
                  ))}
                </div>
              </div>

              {/* Redirects */}
              {hasFeature('redirects') && (
                <div className="space-y-2 border-t border-[var(--hp-border)] pt-3">
                  <div className="text-xs font-medium text-[var(--hp-text)]">Redirects</div>
                  <div className="flex flex-wrap gap-2">
                    <input
                      type="text"
                      value={redirSource}
                      onChange={(e) => setRedirSource(e.target.value)}
                      placeholder="/old"
                      className="w-28 rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-2.5 py-1.5 text-xs"
                    />
                    <input
                      type="url"
                      value={redirTarget}
                      onChange={(e) => setRedirTarget(e.target.value)}
                      placeholder="https://example.com/new"
                      className="flex-1 rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-2.5 py-1.5 text-xs"
                    />
                    <Button
                      size="xs"
                      variant="secondary"
                      disabled={!redirTarget.trim()}
                      onClick={() =>
                        createRedirectMutation.mutate({
                          id: selectedDomainId,
                          sourcePath: redirSource.trim() || '/',
                          targetUrl: redirTarget.trim(),
                        })
                      }
                    >
                      Add Redirect
                    </Button>
                  </div>
                  {(domainRedirectsQuery.data ?? []).map((r) => (
                    <div key={r.id} className="flex items-center justify-between text-xs">
                      <span className="font-mono">
                        {r.source_path} → {r.target_url} ({r.status_code})
                      </span>
                      <Button
                        size="xs"
                        variant="ghost"
                        onClick={() =>
                          deleteRedirectMutation.mutate({ domainId: selectedDomainId, ruleId: r.id })
                        }
                      >
                        <Trash2 className="h-3 w-3" aria-hidden="true" />
                      </Button>
                    </div>
                  ))}
                </div>
              )}

              {/* Security Rules */}
              {hasAnyFeature(['ip_blocker', 'dir_privacy']) && (
                <div className="space-y-2 border-t border-[var(--hp-border)] pt-3">
                  <div className="text-xs font-medium text-[var(--hp-text)]">
                    IP Blocker &amp; Directory Privacy
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <select
                      value={secKind}
                      onChange={(e) =>
                        setSecKind(e.target.value as 'ip_deny' | 'ip_allow' | 'dir_privacy')
                      }
                      className="rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-2.5 py-1.5 text-xs"
                    >
                      <option value="ip_deny">Deny IP/CIDR</option>
                      <option value="ip_allow">Allow IP/CIDR</option>
                      <option value="dir_privacy">Directory Privacy</option>
                    </select>
                    <input
                      type="text"
                      value={secValue}
                      onChange={(e) => setSecValue(e.target.value)}
                      placeholder="203.0.113.0/24 or user:pass"
                      className="flex-1 rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-2.5 py-1.5 text-xs"
                    />
                    <Button
                      size="xs"
                      variant="secondary"
                      disabled={!secValue.trim()}
                      onClick={() =>
                        createSecurityMutation.mutate({
                          id: selectedDomainId,
                          kind: secKind,
                          value: secValue.trim(),
                        })
                      }
                    >
                      Add Rule
                    </Button>
                  </div>
                  {(domainSecurityQuery.data ?? []).map((rule) => (
                    <div key={rule.id} className="flex items-center justify-between text-xs">
                      <span className="font-mono">
                        [{rule.kind}] {rule.path_prefix} {rule.value}
                      </span>
                      <Button
                        size="xs"
                        variant="ghost"
                        onClick={() =>
                          deleteSecurityMutation.mutate({
                            domainId: selectedDomainId,
                            ruleId: rule.id,
                          })
                        }
                      >
                        <Trash2 className="h-3 w-3" aria-hidden="true" />
                      </Button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      </Drawer>

      {/* Database Wizard Drawer */}
      <Drawer
        open={activeDrawer === 'databases'}
        onClose={closeDrawer}
        title="Database Wizard"
        description={`All databases and database users are automatically prefixed with ${account.username}_ for strict tenant isolation.`}
        widthClassName="max-w-2xl"
      >
        <div className="space-y-6">
          {/* Step 1: Create Database */}
          <form onSubmit={handleCreateDB} className="space-y-3 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-4">
            <h3 className="text-sm font-semibold text-[var(--hp-text-strong)]">1. Create Database</h3>
            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor="db-engine" className="block text-xs font-medium text-[var(--hp-text)]">
                  Engine
                </label>
                <select
                  id="db-engine"
                  value={effectiveDbEngine}
                  onChange={(e) => setDbEngine(e.target.value as 'postgres' | 'mysql' | 'mariadb')}
                  className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
                >
                  {hasFeature('databases_pg') && <option value="postgres">PostgreSQL</option>}
                  {hasFeature('databases_mysql') && <option value="mysql">MySQL</option>}
                  {hasFeature('databases_mysql') && <option value="mariadb">MariaDB</option>}
                </select>
              </div>
              <div>
                <label htmlFor="db-name" className="block text-xs font-medium text-[var(--hp-text)]">
                  Database Name
                </label>
                <div className="mt-1 flex items-center overflow-hidden rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)]">
                  <span className="border-r border-[var(--hp-border)] bg-[var(--hp-subtle)] px-2.5 py-1.5 font-mono text-xs text-[var(--hp-text-secondary)]">
                    {account.username}_
                  </span>
                  <input
                    id="db-name"
                    type="text"
                    required
                    value={dbSuffix}
                    onChange={(e) => setDbSuffix(e.target.value)}
                    placeholder="shop"
                    className="w-full bg-transparent px-2.5 py-1.5 text-sm focus:outline-none"
                  />
                </div>
              </div>
            </div>
            <div className="flex justify-end">
              <Button type="submit" size="sm" variant="primary" loading={createDbMutation.isPending}>
                Create Database
              </Button>
            </div>
          </form>

          {/* Existing Databases */}
          <div className="space-y-2">
            {(databasesQuery.data ?? []).map((db) => (
              <div
                key={db.id}
                className="flex items-center justify-between rounded-lg border border-[var(--hp-border)] px-3 py-2 text-xs"
              >
                <div>
                  <span className="font-mono font-medium text-[var(--hp-text-strong)]">
                    {db.db_name}
                  </span>{' '}
                  <span className="text-[var(--hp-text-secondary)]">({db.engine})</span>
                </div>
                <Button
                  size="xs"
                  variant="ghost"
                  aria-label={`Delete database ${db.db_name}`}
                  onClick={() => deleteDbMutation.mutate(db.id)}
                >
                  <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                </Button>
              </div>
            ))}
          </div>

          {/* Step 2: Create Database User */}
          <form onSubmit={handleCreateDBUser} className="space-y-3 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-4">
            <h3 className="text-sm font-semibold text-[var(--hp-text-strong)]">2. Create Database User</h3>
            <div className="grid gap-3 sm:grid-cols-3">
              <div>
                <label htmlFor="dbu-engine" className="block text-xs font-medium text-[var(--hp-text)]">
                  Engine
                </label>
                <select
                  id="dbu-engine"
                  value={effectiveDbUserEngine}
                  onChange={(e) =>
                    setDbUserEngine(e.target.value as 'postgres' | 'mysql' | 'mariadb')
                  }
                  className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
                >
                  {hasFeature('databases_pg') && <option value="postgres">PostgreSQL</option>}
                  {hasFeature('databases_mysql') && <option value="mysql">MySQL</option>}
                  {hasFeature('databases_mysql') && <option value="mariadb">MariaDB</option>}
                </select>
              </div>
              <div>
                <label htmlFor="dbu-name" className="block text-xs font-medium text-[var(--hp-text)]">
                  Database Username
                </label>
                <div className="mt-1 flex items-center overflow-hidden rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)]">
                  <span className="border-r border-[var(--hp-border)] bg-[var(--hp-subtle)] px-2.5 py-1.5 font-mono text-xs text-[var(--hp-text-secondary)]">
                    {account.username}_
                  </span>
                  <input
                    id="dbu-name"
                    type="text"
                    required
                    value={dbUserSuffix}
                    onChange={(e) => setDbUserSuffix(e.target.value)}
                    placeholder="app"
                    className="w-full bg-transparent px-2.5 py-1.5 text-sm focus:outline-none"
                  />
                </div>
              </div>
              <div>
                <label htmlFor="dbu-pass" className="block text-xs font-medium text-[var(--hp-text)]">
                  Database Password
                </label>
                <input
                  id="dbu-pass"
                  type="password"
                  required
                  value={dbUserPassword}
                  onChange={(e) => setDbUserPassword(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
                />
              </div>
            </div>
            <div className="flex justify-end">
              <Button
                type="submit"
                size="sm"
                variant="primary"
                loading={createDbUserMutation.isPending}
              >
                Create DB User
              </Button>
            </div>
          </form>

          {/* Existing DB Users */}
          <div className="space-y-2">
            {(dbUsersQuery.data ?? []).map((u) => (
              <div
                key={u.id}
                className="flex items-center justify-between rounded-lg border border-[var(--hp-border)] px-3 py-2 text-xs"
              >
                <div>
                  <span className="font-mono font-medium text-[var(--hp-text-strong)]">
                    {u.db_username}
                  </span>{' '}
                  <span className="text-[var(--hp-text-secondary)]">
                    ({u.engine} · max {u.max_connections} conn)
                  </span>
                </div>
                <Button
                  size="xs"
                  variant="ghost"
                  aria-label={`Delete DB user ${u.db_username}`}
                  onClick={() => deleteDbUserMutation.mutate(u.id)}
                >
                  <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                </Button>
              </div>
            ))}
          </div>

          {/* Step 3: Grant Privileges */}
          {(databasesQuery.data?.length ?? 0) > 0 && (dbUsersQuery.data?.length ?? 0) > 0 && (
            <div className="space-y-3 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-4">
              <h3 className="text-sm font-semibold text-[var(--hp-text-strong)]">
                3. Grant User to Database
              </h3>
              <div className="grid gap-3 sm:grid-cols-2">
                <select
                  aria-label="Select database for grant"
                  value={grantDbId || databasesQuery.data?.[0]?.id || ''}
                  onChange={(e) => setGrantDbId(e.target.value)}
                  className="rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-xs"
                >
                  {(databasesQuery.data ?? []).map((db) => (
                    <option key={db.id} value={db.id}>
                      {db.db_name}
                    </option>
                  ))}
                </select>
                <select
                  aria-label="Select DB user for grant"
                  value={grantUserId || dbUsersQuery.data?.[0]?.id || ''}
                  onChange={(e) => setGrantUserId(e.target.value)}
                  className="rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-xs"
                >
                  {(dbUsersQuery.data ?? []).map((u) => (
                    <option key={u.id} value={u.id}>
                      {u.db_username}
                    </option>
                  ))}
                </select>
              </div>
              <div className="flex justify-end">
                <Button
                  size="sm"
                  variant="secondary"
                  loading={grantPrivsMutation.isPending}
                  onClick={() =>
                    grantPrivsMutation.mutate({
                      database_id: grantDbId || databasesQuery.data?.[0]?.id || '',
                      db_user_id: grantUserId || dbUsersQuery.data?.[0]?.id || '',
                      privileges: ['ALL'],
                    })
                  }
                >
                  Grant ALL Privileges
                </Button>
              </div>
            </div>
          )}
        </div>
      </Drawer>

      {/* Valkey ACL Drawer */}
      <Drawer
        open={activeDrawer === 'valkey'}
        onClose={closeDrawer}
        title="Valkey Cache ACL"
        description={`Dedicated per-user Valkey ACL scoped strictly to ${account.username}:* keys.`}
      >
        <div className="space-y-4">
          <Button
            variant="primary"
            loading={rotateValkeyMutation.isPending}
            onClick={() => rotateValkeyMutation.mutate()}
          >
            Rotate Valkey Credentials
          </Button>

          {valkeyCreds && (
            <div className="space-y-3 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-4">
              <CopyField label="Host & Port" value={`${valkeyCreds.host}:${valkeyCreds.port}`} />
              <CopyField label="ACL Username" value={valkeyCreds.username} />
              <CopyField label="ACL Password" value={valkeyCreds.password} />
              <CopyField label="Key Prefix" value={valkeyCreds.key_prefix} />
            </div>
          )}
        </div>
      </Drawer>

      {/* Jailed File Manager Drawer */}
      <Drawer
        open={activeDrawer === 'files'}
        onClose={closeDrawer}
        title="File Manager"
        description={`Confined strictly to ${account.home_dir}`}
        widthClassName="max-w-2xl"
      >
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              aria-label="Current directory path"
              value={fileDir}
              onChange={(e) => setFileDir(e.target.value)}
              placeholder="public_html"
              className="flex-1 rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 font-mono text-xs"
            />
            <Button size="xs" variant="secondary" onClick={() => void filesQuery.refetch()}>
              List
            </Button>
          </div>

          <div className="space-y-1.5">
            {(filesQuery.data ?? []).map((entry) => (
              <div
                key={entry.path}
                className="flex items-center justify-between rounded-lg border border-[var(--hp-border)] px-3 py-2 text-xs"
              >
                <div className="flex items-center gap-2 font-mono">
                  <FileCode2 className="h-3.5 w-3.5 text-[var(--hp-text-muted)]" aria-hidden="true" />
                  <span>{entry.path}</span>
                </div>
                <div className="flex items-center gap-1.5">
                  {entry.is_dir ? (
                    <Button size="xs" variant="secondary" onClick={() => setFileDir(entry.path)}>
                      Open
                    </Button>
                  ) : (
                    <Button size="xs" variant="secondary" onClick={() => void openFileForEdit(entry.path)}>
                      Edit
                    </Button>
                  )}
                  <Button
                    size="xs"
                    variant="ghost"
                    onClick={() => deleteFileMutation.mutate(entry.path)}
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                  </Button>
                </div>
              </div>
            ))}
          </div>

          <div className="space-y-2 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-4">
            <div className="text-xs font-medium text-[var(--hp-text-strong)]">
              {editingFilePath ? `Editing ${editingFilePath}` : 'Create or Overwrite File'}
            </div>
            {!editingFilePath && (
              <input
                type="text"
                value={newFilePath}
                onChange={(e) => setNewFilePath(e.target.value)}
                placeholder="public_html/index.html"
                className="w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 font-mono text-xs"
              />
            )}
            <textarea
              rows={8}
              value={fileContent}
              onChange={(e) => setFileContent(e.target.value)}
              className="w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] p-2.5 font-mono text-xs"
            />
            <div className="flex justify-end gap-2">
              {editingFilePath && (
                <Button size="xs" variant="secondary" onClick={() => setEditingFilePath(null)}>
                  Cancel
                </Button>
              )}
              <Button
                size="xs"
                variant="primary"
                loading={writeFileMutation.isPending}
                onClick={() => {
                  const target = editingFilePath || newFilePath.trim();
                  if (target) {
                    writeFileMutation.mutate({ path: target, content: fileContent });
                  }
                }}
              >
                Save File
              </Button>
            </div>
          </div>
        </div>
      </Drawer>

      {/* FTP Accounts Drawer */}
      <Drawer
        open={activeDrawer === 'ftp'}
        onClose={closeDrawer}
        title="FTP Accounts"
        description={`Create FTP logins scoped under ${account.home_dir}`}
      >
        <div className="space-y-5">
          <form onSubmit={handleCreateFTP} className="space-y-3 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-4">
            <div>
              <label htmlFor="ftp-subuser" className="block text-xs font-medium text-[var(--hp-text)]">
                FTP Subuser (@{account.primary_domain})
              </label>
              <input
                id="ftp-subuser"
                type="text"
                required
                value={ftpSubuser}
                onChange={(e) => setFtpSubuser(e.target.value)}
                placeholder="deploy"
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              />
            </div>
            <div>
              <label htmlFor="ftp-path" className="block text-xs font-medium text-[var(--hp-text)]">
                Directory (relative to home)
              </label>
              <input
                id="ftp-path"
                type="text"
                value={ftpHomeRelpath}
                onChange={(e) => setFtpHomeRelpath(e.target.value)}
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              />
            </div>
            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor="ftp-pass" className="block text-xs font-medium text-[var(--hp-text)]">
                  Password
                </label>
                <input
                  id="ftp-pass"
                  type="password"
                  required
                  value={ftpPassword}
                  onChange={(e) => setFtpPassword(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
                />
              </div>
              <div>
                <label htmlFor="ftp-quota" className="block text-xs font-medium text-[var(--hp-text)]">
                  Quota MB (0 = account quota)
                </label>
                <input
                  id="ftp-quota"
                  type="number"
                  min={0}
                  value={ftpQuotaMB}
                  onChange={(e) => setFtpQuotaMB(Number(e.target.value))}
                  className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
                />
              </div>
            </div>
            <div className="flex justify-end">
              <Button type="submit" size="sm" variant="primary" loading={createFtpMutation.isPending}>
                Create FTP Account
              </Button>
            </div>
          </form>

          <div className="space-y-2">
            {(ftpQuery.data ?? []).map((ftp) => (
              <div
                key={ftp.id}
                className="flex items-center justify-between rounded-lg border border-[var(--hp-border)] px-3 py-2 text-xs"
              >
                <div>
                  <div className="font-mono font-medium text-[var(--hp-text-strong)]">
                    {ftp.login}
                  </div>
                  <div className="text-[var(--hp-text-secondary)]">
                    /{ftp.home_relpath || ''} · {ftp.status}
                  </div>
                </div>
                <Button size="xs" variant="ghost" onClick={() => deleteFtpMutation.mutate(ftp.id)}>
                  <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                </Button>
              </div>
            ))}
          </div>
        </div>
      </Drawer>

      {/* Cron Jobs Drawer */}
      <Drawer
        open={activeDrawer === 'cron'}
        onClose={closeDrawer}
        title="Cron Jobs"
        description="Scheduled tasks executed strictly inside your hoist-cage namespace."
      >
        <div className="space-y-5">
          <form onSubmit={handleCreateCron} className="space-y-3 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-4">
            <div>
              <label htmlFor="cron-name" className="block text-xs font-medium text-[var(--hp-text)]">
                Job Name
              </label>
              <input
                id="cron-name"
                type="text"
                required
                value={cronName}
                onChange={(e) => setCronName(e.target.value)}
                placeholder="Hourly cache warm"
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              />
            </div>
            <div>
              <label htmlFor="cron-sched" className="block text-xs font-medium text-[var(--hp-text)]">
                Cron Schedule
              </label>
              <input
                id="cron-sched"
                type="text"
                required
                value={cronSchedule}
                onChange={(e) => setCronSchedule(e.target.value)}
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 font-mono text-sm"
              />
            </div>
            <div>
              <label htmlFor="cron-cmd" className="block text-xs font-medium text-[var(--hp-text)]">
                Command
              </label>
              <input
                id="cron-cmd"
                type="text"
                required
                value={cronCommand}
                onChange={(e) => setCronCommand(e.target.value)}
                placeholder="/usr/bin/php /home/alice/public_html/artisan schedule:run"
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 font-mono text-xs"
              />
            </div>
            <div className="flex justify-end">
              <Button type="submit" size="sm" variant="primary" loading={createCronMutation.isPending}>
                Create Cron Job
              </Button>
            </div>
          </form>

          <div className="space-y-2">
            {(cronQuery.data ?? []).map((job) => (
              <div
                key={job.id}
                className="flex items-center justify-between rounded-lg border border-[var(--hp-border)] px-3 py-2 text-xs"
              >
                <div>
                  <div className="font-medium text-[var(--hp-text-strong)]">{job.name}</div>
                  <div className="font-mono text-[var(--hp-text-secondary)]">
                    {job.schedule} · {job.command_argv.join(' ')}
                  </div>
                </div>
                <Button size="xs" variant="ghost" onClick={() => deleteCronMutation.mutate(job.id)}>
                  <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                </Button>
              </div>
            ))}
          </div>
        </div>
      </Drawer>

      {/* Backups Drawer */}
      <Drawer
        open={activeDrawer === 'backups'}
        onClose={closeDrawer}
        title="Account Backups"
        description="HKDF-AAD encrypted account snapshots with portable decrypted downloads."
      >
        <div className="space-y-5">
          <div className="flex items-end gap-2 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-4">
            <div className="flex-1">
              <label htmlFor="bkp-kind" className="block text-xs font-medium text-[var(--hp-text)]">
                Backup Scope
              </label>
              <select
                id="bkp-kind"
                value={backupKind}
                onChange={(e) => setBackupKind(e.target.value as 'full' | 'home' | 'databases')}
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              >
                <option value="full">Full Account (Home + Databases)</option>
                <option value="home">Home Directory Only</option>
                <option value="databases">Databases Only</option>
              </select>
            </div>
            <Button
              size="sm"
              variant="primary"
              loading={createBackupMutation.isPending}
              onClick={() => createBackupMutation.mutate(backupKind)}
            >
              Create Backup
            </Button>
          </div>

          <div className="space-y-2">
            {(backupsQuery.data ?? []).map((b) => (
              <div
                key={b.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[var(--hp-border)] p-3 text-xs"
              >
                <div>
                  <div className="font-medium capitalize text-[var(--hp-text-strong)]">
                    {b.kind} Backup · {b.status}
                  </div>
                  <div className="hp-num text-[var(--hp-text-secondary)]">
                    {bytesToMBCeil(b.size_bytes)} MB
                  </div>
                </div>
                <div className="flex items-center gap-1.5">
                  <Button
                    size="xs"
                    variant="secondary"
                    leftIcon={<Download className="h-3.5 w-3.5" aria-hidden="true" />}
                    onClick={() => void handleDownloadBackup(b.id)}
                  >
                    Download
                  </Button>
                  <Button
                    size="xs"
                    variant="secondary"
                    loading={restoreBackupMutation.isPending && restoreBackupMutation.variables === b.id}
                    onClick={() => restoreBackupMutation.mutate(b.id)}
                  >
                    Restore
                  </Button>
                  <Button size="xs" variant="ghost" onClick={() => deleteBackupMutation.mutate(b.id)}>
                    <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                  </Button>
                </div>
              </div>
            ))}
          </div>
        </div>
      </Drawer>

      {/* Terminal (Jailed SSH) Drawer */}
      <Drawer
        open={activeDrawer === 'terminal'}
        onClose={closeDrawer}
        title="Terminal (Jailed SSH)"
        description="Your shell executes inside hoist-cage with virtualized /etc/passwd and private /tmp."
      >
        <div className="space-y-3 text-xs text-[var(--hp-text-secondary)]">
          <CopyField
            label="SSH Command"
            value={`ssh ${account.username}@${account.primary_domain}`}
          />
          <CopyField label="Home Directory" value={account.home_dir} />
        </div>
      </Drawer>
    </div>
  );
}
