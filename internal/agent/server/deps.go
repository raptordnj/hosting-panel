package server

import (
	"context"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
)

// ExecRunner executes build commands strictly via argv slices (no shell concatenation)
// and streams stdout/stderr chunks to emit in order.
type ExecRunner interface {
	RunBuild(ctx context.Context, req *agentv1.RunBuildRequest, emit func(*agentv1.BuildLogChunk) error) error
}

// HostManager handles host inspection, Linux user/directory isolation, release staging,
// atomic secrets writes, and atomic symlink/cutover operations.
type HostManager interface {
	GetHostInfo(ctx context.Context, req *agentv1.GetHostInfoRequest) (*agentv1.GetHostInfoResponse, error)
	EnsureAppUser(ctx context.Context, req *agentv1.EnsureAppUserRequest) (*agentv1.EnsureAppUserResponse, error)
	StageRelease(ctx context.Context, req *agentv1.StageReleaseRequest) (*agentv1.StageReleaseResponse, error)
	WriteSecretsFile(ctx context.Context, req *agentv1.WriteSecretsFileRequest) (*agentv1.WriteSecretsFileResponse, error)
	AtomicCutover(ctx context.Context, req *agentv1.AtomicCutoverRequest) (*agentv1.AtomicCutoverResponse, error)
}

// SystemdBackend renders, applies, and manages hardened service units and process lifecycles.
type SystemdBackend interface {
	ApplyServiceUnit(ctx context.Context, req *agentv1.ApplyServiceUnitRequest) (*agentv1.ApplyServiceUnitResponse, error)
	ManageProcess(ctx context.Context, req *agentv1.ManageProcessRequest) (*agentv1.ManageProcessResponse, error)
}

// CgroupReader reads cgroups v2 CPU, memory, OOM, PID, and disk usage metrics.
type CgroupReader interface {
	GetMetrics(ctx context.Context, req *agentv1.GetMetricsRequest) (*agentv1.GetMetricsResponse, error)
}

// NginxManager stages, validates, and removes per-app Nginx site configurations.
type NginxManager interface {
	StageAndValidateNginx(ctx context.Context, req *agentv1.StageAndValidateNginxRequest) (*agentv1.StageAndValidateNginxResponse, error)
	RemoveNginxSite(ctx context.Context, req *agentv1.RemoveNginxSiteRequest) (*agentv1.RemoveNginxSiteResponse, error)
}

// DriftDetector verifies managed host files and systemd unit states against expected checksums and modes.
type DriftDetector interface {
	CheckDrift(ctx context.Context, req *agentv1.CheckDriftRequest) (*agentv1.CheckDriftResponse, error)
}

// HealthProber executes HTTP, TCP, or argv command readiness/liveness probes locally on the node.
type HealthProber interface {
	RunHealthProbe(ctx context.Context, req *agentv1.RunHealthProbeRequest) (*agentv1.RunHealthProbeResponse, error)
}

// LogStreamer streams journald, Nginx, or build log lines to emit in order.
type LogStreamer interface {
	StreamLogs(ctx context.Context, req *agentv1.StreamLogsRequest, emit func(*agentv1.LogChunk) error) error
}

// RuntimeHostRunner executes schema-validated, allowlisted host runtime commands
// (strictly via argv slices without shell concatenation).
type RuntimeHostRunner interface {
	RunHostRuntimeCommand(ctx context.Context, req *agentv1.RunHostRuntimeCommandRequest) (*agentv1.RunHostRuntimeCommandResponse, error)
}

// FileManager executes kernel-hardened, per-application jailed filesystem operations.
type FileManager interface {
	ListDirectory(ctx context.Context, req *agentv1.ListDirectoryRequest) (*agentv1.ListDirectoryResponse, error)
	StatEntry(ctx context.Context, req *agentv1.StatEntryRequest) (*agentv1.StatEntryResponse, error)
	ReadFile(ctx context.Context, req *agentv1.ReadFileRequest) (*agentv1.ReadFileResponse, error)
	WriteFileAtomic(ctx context.Context, req *agentv1.WriteFileAtomicRequest) (*agentv1.WriteFileAtomicResponse, error)
	CreateEntry(ctx context.Context, req *agentv1.CreateEntryRequest) (*agentv1.CreateEntryResponse, error)
	MoveEntry(ctx context.Context, req *agentv1.MoveEntryRequest) (*agentv1.MoveEntryResponse, error)
	CopyEntry(ctx context.Context, req *agentv1.CopyEntryRequest) (*agentv1.CopyEntryResponse, error)
	DeleteEntries(ctx context.Context, req *agentv1.DeleteEntriesRequest) (*agentv1.DeleteEntriesResponse, error)
	ChmodEntries(ctx context.Context, req *agentv1.ChmodEntriesRequest) (*agentv1.ChmodEntriesResponse, error)
	CompressEntries(ctx context.Context, req *agentv1.CompressEntriesRequest) (*agentv1.CompressEntriesResponse, error)
	ExtractArchiveFile(ctx context.Context, req *agentv1.ExtractArchiveFileRequest) (*agentv1.ExtractArchiveFileResponse, error)
	SearchFiles(ctx context.Context, req *agentv1.SearchFilesRequest) (*agentv1.SearchFilesResponse, error)
}

// AccessManager manages SFTP/SSH/FTPS access accounts, SSH authorized_keys, and active session lifecycle.
type AccessManager interface {
	SyncAccessAccount(ctx context.Context, req *agentv1.SyncAccessAccountRequest) (*agentv1.SyncAccessAccountResponse, error)
	DeleteAccessAccount(ctx context.Context, req *agentv1.DeleteAccessAccountRequest) (*agentv1.DeleteAccessAccountResponse, error)
	SyncSSHKeys(ctx context.Context, req *agentv1.SyncSSHKeysRequest) (*agentv1.SyncSSHKeysResponse, error)
	ListActiveAccessSessions(ctx context.Context, req *agentv1.ListActiveAccessSessionsRequest) (*agentv1.ListActiveAccessSessionsResponse, error)
	KickAccessSession(ctx context.Context, req *agentv1.KickAccessSessionRequest) (*agentv1.KickAccessSessionResponse, error)
}

// TerminalSession represents an active interactive PTY session bound to an OpenTerminalStream RPC.
type TerminalSession interface {
	ID() string
	Read(p []byte) (int, error)
	Write(p []byte) (int, error)
	Resize(cols, rows uint16) error
	Wait() error
	TerminationReason() error
	Close() error
}

// TerminalManager allocates isolated Linux PTY sessions for OpenTerminalStream.
type TerminalManager interface {
	OpenTerminal(ctx context.Context, init *agentv1.TerminalInit) (TerminalSession, error)
}

// CronManager manages hardened per-application systemd timers and oneshot cron jobs.
type CronManager interface {
	ApplyCronUnit(ctx context.Context, req *agentv1.ApplyCronUnitRequest) (*agentv1.ApplyCronUnitResponse, error)
	RemoveCronUnit(ctx context.Context, req *agentv1.RemoveCronUnitRequest) (*agentv1.RemoveCronUnitResponse, error)
	RunCronNow(ctx context.Context, req *agentv1.RunCronNowRequest) (*agentv1.RunCronNowResponse, error)
}

// DatabaseManager manages PostgreSQL and MySQL/MariaDB database provisioning, dumps, and restores.
type DatabaseManager interface {
	ProvisionDatabase(ctx context.Context, req *agentv1.ProvisionDatabaseRequest) (*agentv1.ProvisionDatabaseResponse, error)
	DropDatabase(ctx context.Context, req *agentv1.DropDatabaseRequest) (*agentv1.DropDatabaseResponse, error)
	DumpDatabase(ctx context.Context, req *agentv1.DumpDatabaseRequest) (*agentv1.DumpDatabaseResponse, error)
	RestoreDatabase(ctx context.Context, req *agentv1.RestoreDatabaseRequest) (*agentv1.RestoreDatabaseResponse, error)
}

// BackupManager manages local and S3-backed application snapshots and restores.
type BackupManager interface {
	CreateAppBackup(ctx context.Context, req *agentv1.CreateAppBackupRequest) (*agentv1.CreateAppBackupResponse, error)
	RestoreAppBackup(ctx context.Context, req *agentv1.RestoreAppBackupRequest) (*agentv1.RestoreAppBackupResponse, error)
}

// SecurityManager manages UFW firewall rules and Fail2Ban jails/bans.
type SecurityManager interface {
	ApplyFirewallRule(ctx context.Context, req *agentv1.ApplyFirewallRuleRequest) (*agentv1.ApplyFirewallRuleResponse, error)
	DeleteFirewallRule(ctx context.Context, req *agentv1.DeleteFirewallRuleRequest) (*agentv1.DeleteFirewallRuleResponse, error)
	ListFail2BanJails(ctx context.Context, req *agentv1.ListFail2BanJailsRequest) (*agentv1.ListFail2BanJailsResponse, error)
	UnbanIP(ctx context.Context, req *agentv1.UnbanIPRequest) (*agentv1.UnbanIPResponse, error)
}

// HostServiceManager inspects and controls strictly allowlisted host systemd services.
type HostServiceManager interface {
	ListHostServices(ctx context.Context, req *agentv1.ListHostServicesRequest) (*agentv1.ListHostServicesResponse, error)
	ManageHostService(ctx context.Context, req *agentv1.ManageHostServiceRequest) (*agentv1.ManageHostServiceResponse, error)
}

// HostingOps manages cPanel/WHM per-user POSIX isolation, usrquota, 2-tier LVE cgroup slices,
// hoist-cage virtualization, multi-domain vhosts, <username>_* databases, Valkey 8 ACLs,
// nftables meta skuid loopback firewall, usage accounting, and HKDF-AAD account backups.
type HostingOps interface {
	ProvisionHostingUser(ctx context.Context, req *agentv1.ProvisionHostingUserRequest) (*agentv1.ProvisionHostingUserResponse, error)
	UpdateHostingUserLimits(ctx context.Context, req *agentv1.UpdateHostingUserLimitsRequest) (*agentv1.UpdateHostingUserLimitsResponse, error)
	SetHostingUserSuspended(ctx context.Context, req *agentv1.SetHostingUserSuspendedRequest) (*agentv1.SetHostingUserSuspendedResponse, error)
	TerminateHostingUser(ctx context.Context, req *agentv1.TerminateHostingUserRequest) (*agentv1.TerminateHostingUserResponse, error)
	ApplyHostingDomainVhost(ctx context.Context, req *agentv1.ApplyHostingDomainVhostRequest) (*agentv1.ApplyHostingDomainVhostResponse, error)
	ProvisionUserDatabase(ctx context.Context, req *agentv1.ProvisionUserDatabaseRequest) (*agentv1.ProvisionUserDatabaseResponse, error)
	ProvisionValkeyACL(ctx context.Context, req *agentv1.ProvisionValkeyACLRequest) (*agentv1.ProvisionValkeyACLResponse, error)
	SyncLoopbackFirewall(ctx context.Context, req *agentv1.SyncLoopbackFirewallRequest) (*agentv1.SyncLoopbackFirewallResponse, error)
	MeasureHostingUsage(ctx context.Context, req *agentv1.MeasureHostingUsageRequest) (*agentv1.MeasureHostingUsageResponse, error)
	RunAccountBackup(ctx context.Context, req *agentv1.RunAccountBackupRequest) (*agentv1.RunAccountBackupResponse, error)
	RestoreAccountBackup(ctx context.Context, req *agentv1.RestoreAccountBackupRequest) (*agentv1.RestoreAccountBackupResponse, error)
	ManageHostingFTPAccount(ctx context.Context, req *agentv1.ManageHostingFTPAccountRequest) (*agentv1.ManageHostingFTPAccountResponse, error)
	ManageHostingCronJob(ctx context.Context, req *agentv1.ManageHostingCronJobRequest) (*agentv1.ManageHostingCronJobResponse, error)
	ManageHostingFiles(ctx context.Context, req *agentv1.ManageHostingFilesRequest) (*agentv1.ManageHostingFilesResponse, error)
	StreamAccountBackup(ctx context.Context, req *agentv1.StreamAccountBackupRequest, emit func(*agentv1.StreamAccountBackupChunk) error) error
}

// Dependencies bundles the narrow host primitive interfaces consumed by AgentServer.
type Dependencies struct {
	Exec        ExecRunner
	Host        HostManager
	Systemd     SystemdBackend
	Cgroup      CgroupReader
	Nginx       NginxManager
	Drift       DriftDetector
	Probe       HealthProber
	Logs        LogStreamer
	RuntimeHost RuntimeHostRunner

	// Optional Wave 2 domain adapters; nil fields return codes.Unimplemented.
	Files    FileManager
	Access   AccessManager
	Terminal TerminalManager
	Cron     CronManager
	Database DatabaseManager
	Backup   BackupManager
	Security SecurityManager
	Services HostServiceManager

	// Optional cPanel/WHM hosting isolation adapter; nil returns codes.Unimplemented.
	Hosting HostingOps
}
