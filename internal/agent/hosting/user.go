package hosting

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/linux"
	"github.com/hosting-panel/hosting-panel/internal/agent/ops"
)

const (
	// MinHostingUID is the lower bound of isolated cPanel/WHM hosting POSIX UIDs.
	MinHostingUID int32 = 2000
	// MaxHostingUID is the upper bound of isolated cPanel/WHM hosting POSIX UIDs.
	MaxHostingUID int32 = 60000

	DefaultHomeRoot          = "/home"
	DefaultSocketRoot        = "/run/hoist-users"
	DefaultCageRoot          = "/var/lib/hosting-panel/cages"
	DefaultBackupRoot        = "/var/lib/hosting-panel/account-backups"
	DefaultSystemdDir        = "/etc/systemd/system"
	DefaultNginxConfDir      = "/etc/nginx/conf.d"
	DefaultNginxStagingDir   = "/var/lib/hosting-panel/nginx-staging"
	DefaultSuspendedPageDir  = "/var/lib/hosting-panel/suspended-pages"
	DefaultPHPFPMRoot        = "/etc/php"
	DefaultPHPFPMBinaryDir   = "/usr/sbin"
	DefaultSecretsRoot       = "/etc/platform/hosting-secrets"
	DefaultHtpasswdRoot      = "/etc/platform/hosting-htpasswd"
	DefaultFirewallRulesPath = "/etc/nftables.d/hoist-user-isolation.nft"
	DefaultPasswdPath        = "/etc/passwd"
	DefaultGroupPath         = "/etc/group"
	DefaultProcMountsPath    = "/proc/mounts"
	DefaultQuotaMount        = "/home"
	DefaultWebGroupName      = "www-data"
	DefaultNginxUID          = 33
	DefaultNologinShell      = "/usr/sbin/nologin"
	DefaultHoistCageBinary   = "/usr/local/bin/hoist-cage"
	DefaultBwrapBinary       = "/usr/bin/bwrap"
)

var (
	// ErrInvalidInput indicates a hosting isolation request failed fail-closed validation.
	ErrInvalidInput = errors.New("hosting: invalid input")
	// ErrUIDConflict indicates a username or POSIX UID/GID collides with an existing OS entry.
	ErrUIDConflict = errors.New("hosting: POSIX user or UID/GID conflict")

	reHostingUsername = regexp.MustCompile(`^[a-z][a-z0-9]{2,15}$`)

	reservedUsernames = map[string]struct{}{
		"root":          {},
		"admin":         {},
		"administrator": {},
		"whm":           {},
		"cpanel":        {},
		"reseller":      {},
		"hoist":         {},
		"hosting-panel": {},
		"daemon":        {},
		"bin":           {},
		"sys":           {},
		"sync":          {},
		"www":           {},
		"www-data":      {},
		"nginx":         {},
		"apache":        {},
		"httpd":         {},
		"postgres":      {},
		"postgresql":    {},
		"mysql":         {},
		"mariadb":       {},
		"valkey":        {},
		"redis":         {},
		"docker":        {},
		"podman":        {},
		"ubuntu":        {},
		"debian":        {},
		"nobody":        {},
		"nogroup":       {},
		"sshd":          {},
		"mail":          {},
		"postfix":       {},
		"dovecot":       {},
		"ftp":           {},
		"sftp":          {},
		"test":          {},
		"system":        {},
		"systemd":       {},
		"wheel":         {},
		"sudo":          {},
		"staff":         {},
		"shadow":        {},
		"adm":           {},
		"operator":      {},
		"backup":        {},
		"proxy":         {},
	}
)

// UserLayout holds the provisioned filesystem directories for a hosting account.
type UserLayout struct {
	HomeDir       string
	PublicHTMLDir string
	DomainsDir    string
	SubdomainsDir string
	AppsDir       string
	SSLDir        string
	LogsDir       string
	TmpDir        string
	SSHDir        string
	SocketDir     string
	BackupDir     string
}

// Manager implements cPanel/WHM per-user OS isolation primitives and HostingOps RPCs.
// Downstream Tasks 6 and 7 attach domain vhost, runtime, database, Valkey ACL,
// FTP, cron, and backup methods onto this same struct.
type Manager struct {
	Runner ops.CommandRunner

	// Configurable root paths (default to production paths; overridden in unit tests).
	HomeRoot          string
	SocketRoot        string
	CageRoot          string
	BackupRoot        string
	SystemdDir        string
	NginxConfDir      string
	NginxStagingDir   string
	SuspendedPageDir  string
	PHPFPMRoot        string
	PHPFPMBinaryDir   string
	SecretsRoot       string
	HtpasswdRoot      string
	ACMEChallengeRoot string
	FirewallRulesPath string
	PasswdPath        string
	GroupPath         string
	ProcMountsPath    string
	QuotaMount        string

	WebGroupName    string
	WebGID          int // < 0 resolves dynamically from GroupPath / os/user
	DefaultNginxUID int32

	// Ownership hooks for rootless unit testing.
	SkipChown bool
	ChownFunc func(path string, uid, gid int) error

	// Fallback disk usage accounting when kernel usrquota is absent.
	SoftQuota *linux.SoftQuotaEnforcer

	// Database, tenant Valkey ACL, and ProFTPD sub-account configuration.
	DBConfig                ops.DatabaseConfig
	ValkeyAdminUser         string
	ValkeyAdminPassword     string
	ValkeyAdminPasswordFile string
	ProFTPDAuthUserFile     string

	ftpMu   sync.Mutex
	nginxMu sync.Mutex

	// Binary overrides (default to standard PATH names).
	UseraddBinary   string
	GroupaddBinary  string
	UsermodBinary   string
	UserdelBinary   string
	GroupdelBinary  string
	ChpasswdBinary  string
	PkillBinary     string
	SetquotaBinary  string
	RepquotaBinary  string
	SystemctlBinary string
	NginxBinary     string
	BwrapBinary     string
	NftBinary       string
	HoistCageBinary string

	// Extension hooks populated by downstream runtime/nginx/db/valkey adapters (Tasks 6-7).
	SuspendVhostsHook    func(ctx context.Context, req *agentv1.SetHostingUserSuspendedRequest) (int32, error)
	RemoveVhostsHook     func(ctx context.Context, username string, domains []string) (int32, error)
	UpdatePHPPoolsHook   func(ctx context.Context, req *agentv1.UpdateHostingUserLimitsRequest) ([]string, error)
	DropValkeyACLHook    func(ctx context.Context, username string) (bool, error)
	MeasureDBUsageHook   func(ctx context.Context, username string) (int64, error)
	MeasureBandwidthHook func(ctx context.Context, username, month string) (int64, error)
}

// NewManager constructs a hosting isolation Manager with production defaults.
func NewManager(runner ops.CommandRunner) *Manager {
	if runner == nil {
		runner = ops.NewOSCommandRunner()
	}
	return &Manager{
		Runner:            runner,
		HomeRoot:          DefaultHomeRoot,
		SocketRoot:        DefaultSocketRoot,
		CageRoot:          DefaultCageRoot,
		BackupRoot:        DefaultBackupRoot,
		SystemdDir:        DefaultSystemdDir,
		NginxConfDir:      DefaultNginxConfDir,
		NginxStagingDir:   DefaultNginxStagingDir,
		SuspendedPageDir:  DefaultSuspendedPageDir,
		PHPFPMRoot:        DefaultPHPFPMRoot,
		PHPFPMBinaryDir:   DefaultPHPFPMBinaryDir,
		SecretsRoot:       DefaultSecretsRoot,
		HtpasswdRoot:      DefaultHtpasswdRoot,
		FirewallRulesPath: DefaultFirewallRulesPath,
		PasswdPath:        DefaultPasswdPath,
		GroupPath:         DefaultGroupPath,
		ProcMountsPath:    DefaultProcMountsPath,
		QuotaMount:        DefaultQuotaMount,
		WebGroupName:      DefaultWebGroupName,
		WebGID:            -1,
		DefaultNginxUID:   DefaultNginxUID,
		SoftQuota:               linux.NewSoftQuotaEnforcer(nil),
		ValkeyAdminUser:         DefaultValkeyAdminUser,
		ValkeyAdminPasswordFile: DefaultValkeyAdminPasswordFile,
		ProFTPDAuthUserFile:     DefaultProFTPDAuthUserFile,
		UseraddBinary:           "useradd",
		GroupaddBinary:    "groupadd",
		UsermodBinary:     "usermod",
		UserdelBinary:     "userdel",
		GroupdelBinary:    "groupdel",
		ChpasswdBinary:    "chpasswd",
		PkillBinary:       "pkill",
		SetquotaBinary:    "setquota",
		RepquotaBinary:    "repquota",
		SystemctlBinary:   "systemctl",
		NginxBinary:       "nginx",
		BwrapBinary:       DefaultBwrapBinary,
		NftBinary:         "nft",
		HoistCageBinary:   DefaultHoistCageBinary,
	}
}

// ValidateUsername enforces strict lowercase hosting usernames without underscores
// and rejects reserved system or panel accounts.
func ValidateUsername(username string) error {
	if !reHostingUsername.MatchString(username) {
		return fmt.Errorf("%w: invalid hosting username %q (must match ^[a-z][a-z0-9]{2,15}$)", ErrInvalidInput, username)
	}
	if _, reserved := reservedUsernames[username]; reserved {
		return fmt.Errorf("%w: reserved username %q", ErrInvalidInput, username)
	}
	return nil
}

// ValidateUID enforces the isolated hosting POSIX UID range [2000, 60000].
func ValidateUID(uid int32) error {
	if uid < MinHostingUID || uid > MaxHostingUID {
		return fmt.Errorf("%w: uid %d must be within [%d, %d]", ErrInvalidInput, uid, MinHostingUID, MaxHostingUID)
	}
	return nil
}

// ValidateUIDGID enforces uid in [2000, 60000] and gid == uid.
func ValidateUIDGID(uid, gid int32) error {
	if err := ValidateUID(uid); err != nil {
		return err
	}
	if gid != uid {
		return fmt.Errorf("%w: gid %d must equal uid %d", ErrInvalidInput, gid, uid)
	}
	return nil
}

// UserHomeDir returns the configured home directory path for username.
func (m *Manager) UserHomeDir(username string) string {
	return filepath.Join(m.homeRoot(), username)
}

// UserSocketDir returns the per-user Unix domain socket directory.
func (m *Manager) UserSocketDir(username string) string {
	return filepath.Join(m.socketRoot(), username)
}

// UserCageDir returns the per-user hoist-cage metadata directory.
func (m *Manager) UserCageDir(username string) string {
	return filepath.Join(m.cageRoot(), username)
}

// UserBackupDir returns the authoritative backup directory strictly outside /home/<username>.
func (m *Manager) UserBackupDir(username string) string {
	return filepath.Join(m.backupRoot(), username)
}

func (m *Manager) runner() ops.CommandRunner {
	if m.Runner != nil {
		return m.Runner
	}
	return ops.NewOSCommandRunner()
}

func (m *Manager) homeRoot() string {
	if strings.TrimSpace(m.HomeRoot) != "" {
		return filepath.Clean(m.HomeRoot)
	}
	return DefaultHomeRoot
}

func (m *Manager) socketRoot() string {
	if strings.TrimSpace(m.SocketRoot) != "" {
		return filepath.Clean(m.SocketRoot)
	}
	return DefaultSocketRoot
}

func (m *Manager) cageRoot() string {
	if strings.TrimSpace(m.CageRoot) != "" {
		return filepath.Clean(m.CageRoot)
	}
	return DefaultCageRoot
}

func (m *Manager) backupRoot() string {
	if strings.TrimSpace(m.BackupRoot) != "" {
		return filepath.Clean(m.BackupRoot)
	}
	return DefaultBackupRoot
}

func (m *Manager) systemdDir() string {
	if strings.TrimSpace(m.SystemdDir) != "" {
		return filepath.Clean(m.SystemdDir)
	}
	return DefaultSystemdDir
}

func (m *Manager) nginxConfDir() string {
	if strings.TrimSpace(m.NginxConfDir) != "" {
		return filepath.Clean(m.NginxConfDir)
	}
	return DefaultNginxConfDir
}

func (m *Manager) nginxStagingDir() string {
	if strings.TrimSpace(m.NginxStagingDir) != "" {
		return filepath.Clean(m.NginxStagingDir)
	}
	return DefaultNginxStagingDir
}

func (m *Manager) suspendedPageDir() string {
	if strings.TrimSpace(m.SuspendedPageDir) != "" {
		return filepath.Clean(m.SuspendedPageDir)
	}
	return DefaultSuspendedPageDir
}

func (m *Manager) phpFPMRoot() string {
	if strings.TrimSpace(m.PHPFPMRoot) != "" {
		return filepath.Clean(m.PHPFPMRoot)
	}
	return DefaultPHPFPMRoot
}

func (m *Manager) phpFPMBinaryDir() string {
	if strings.TrimSpace(m.PHPFPMBinaryDir) != "" {
		return filepath.Clean(m.PHPFPMBinaryDir)
	}
	return DefaultPHPFPMBinaryDir
}

func (m *Manager) secretsRoot() string {
	if strings.TrimSpace(m.SecretsRoot) != "" {
		return filepath.Clean(m.SecretsRoot)
	}
	return DefaultSecretsRoot
}

func (m *Manager) htpasswdRoot() string {
	if strings.TrimSpace(m.HtpasswdRoot) != "" {
		return filepath.Clean(m.HtpasswdRoot)
	}
	return DefaultHtpasswdRoot
}

func (m *Manager) passwdPath() string {
	if strings.TrimSpace(m.PasswdPath) != "" {
		return m.PasswdPath
	}
	return DefaultPasswdPath
}

func (m *Manager) groupPath() string {
	if strings.TrimSpace(m.GroupPath) != "" {
		return m.GroupPath
	}
	return DefaultGroupPath
}

func (m *Manager) procMountsPath() string {
	if strings.TrimSpace(m.ProcMountsPath) != "" {
		return m.ProcMountsPath
	}
	return DefaultProcMountsPath
}

func (m *Manager) quotaMount() string {
	if strings.TrimSpace(m.QuotaMount) != "" {
		return filepath.Clean(m.QuotaMount)
	}
	return DefaultQuotaMount
}

func (m *Manager) hoistCageBinary() string {
	if strings.TrimSpace(m.HoistCageBinary) != "" {
		return m.HoistCageBinary
	}
	return DefaultHoistCageBinary
}

func (m *Manager) shellPathForAccess(access agentv1.HostingShellAccess) (string, error) {
	switch access {
	case agentv1.HostingShellAccess_HOSTING_SHELL_ACCESS_UNSPECIFIED,
		agentv1.HostingShellAccess_HOSTING_SHELL_ACCESS_DISABLED:
		return DefaultNologinShell, nil
	case agentv1.HostingShellAccess_HOSTING_SHELL_ACCESS_JAILED_SHELL:
		return m.hoistCageBinary(), nil
	default:
		return "", fmt.Errorf("%w: unsupported shell_access %v", ErrInvalidInput, access)
	}
}

func (m *Manager) resolveWebGID() int {
	if m.WebGID >= 0 {
		return m.WebGID
	}
	groupName := m.WebGroupName
	if strings.TrimSpace(groupName) == "" {
		groupName = DefaultWebGroupName
	}
	if entries, err := parseGroupFile(m.groupPath()); err == nil {
		for _, e := range entries {
			if e.Name == groupName {
				return e.GID
			}
		}
	}
	if grp, err := user.LookupGroup(groupName); err == nil {
		if gid, convErr := strconv.Atoi(grp.Gid); convErr == nil {
			return gid
		}
	}
	return int(DefaultNginxUID)
}

func (m *Manager) resolveNginxUID(explicit int32) int32 {
	if explicit > 0 {
		return explicit
	}
	webUser := m.WebGroupName
	if strings.TrimSpace(webUser) == "" {
		webUser = DefaultWebGroupName
	}
	if entries, err := parsePasswdFile(m.passwdPath()); err == nil {
		for _, e := range entries {
			if e.Name == webUser && e.UID >= 0 {
				return int32(e.UID)
			}
		}
	}
	if m.DefaultNginxUID > 0 {
		return m.DefaultNginxUID
	}
	return DefaultNginxUID
}

func (m *Manager) chown(path string, uid, gid int) error {
	if m.SkipChown {
		return nil
	}
	if m.ChownFunc != nil {
		return m.ChownFunc(path, uid, gid)
	}
	if os.Geteuid() != 0 {
		return nil
	}
	return os.Chown(path, uid, gid)
}

func (m *Manager) binaryOrDefault(override, def string) string {
	if strings.TrimSpace(override) != "" {
		return override
	}
	return def
}

// EnsureUserHomeLayout creates the hardened /home/<username> directory tree,
// socket directory, and isolated root-owned backup directory strictly outside /home/<username>.
func (m *Manager) EnsureUserHomeLayout(username string, uid, gid int32) (UserLayout, error) {
	if err := ValidateUsername(username); err != nil {
		return UserLayout{}, err
	}
	if err := ValidateUIDGID(uid, gid); err != nil {
		return UserLayout{}, err
	}

	homeDir := m.UserHomeDir(username)
	socketDir := m.UserSocketDir(username)
	backupDir := m.UserBackupDir(username)

	// Enforce structural invariant: backups must NEVER live inside /home/<username>.
	cleanHome := filepath.Clean(homeDir)
	cleanBackup := filepath.Clean(backupDir)
	if cleanBackup == cleanHome || strings.HasPrefix(cleanBackup, cleanHome+string(os.PathSeparator)) {
		return UserLayout{}, fmt.Errorf("%w: backup directory %q must reside outside home directory %q", ErrInvalidInput, cleanBackup, cleanHome)
	}

	layout := UserLayout{
		HomeDir:       homeDir,
		PublicHTMLDir: filepath.Join(homeDir, "public_html"),
		DomainsDir:    filepath.Join(homeDir, "domains"),
		SubdomainsDir: filepath.Join(homeDir, "subdomains"),
		AppsDir:       filepath.Join(homeDir, "apps"),
		SSLDir:        filepath.Join(homeDir, "ssl"),
		LogsDir:       filepath.Join(homeDir, "logs"),
		TmpDir:        filepath.Join(homeDir, "tmp"),
		SSHDir:        filepath.Join(homeDir, ".ssh"),
		SocketDir:     socketDir,
		BackupDir:     backupDir,
	}

	webGID := m.resolveWebGID()
	u := int(uid)
	g := int(gid)

	// Ensure parent roots exist cleanly before per-user directories.
	for _, rootDir := range []string{m.homeRoot(), m.socketRoot(), m.backupRoot()} {
		if err := os.MkdirAll(rootDir, 0o755); err != nil {
			return UserLayout{}, fmt.Errorf("create root dir %s: %w", rootDir, err)
		}
	}

	type dirSpec struct {
		path string
		mode os.FileMode
		uid  int
		gid  int
	}
	specs := []dirSpec{
		{path: layout.HomeDir, mode: 0o711, uid: u, gid: g},
		{path: layout.PublicHTMLDir, mode: 0o750, uid: u, gid: webGID},
		{path: layout.DomainsDir, mode: 0o711, uid: u, gid: g},
		{path: layout.SubdomainsDir, mode: 0o711, uid: u, gid: g},
		{path: layout.AppsDir, mode: 0o700, uid: u, gid: g},
		{path: layout.SSLDir, mode: 0o700, uid: u, gid: g},
		{path: layout.LogsDir, mode: 0o700, uid: u, gid: g},
		{path: layout.TmpDir, mode: 0o700, uid: u, gid: g},
		{path: layout.SSHDir, mode: 0o700, uid: u, gid: g},
		{path: layout.SocketDir, mode: 0o710, uid: u, gid: webGID},
		{path: layout.BackupDir, mode: 0o700, uid: 0, gid: 0},
	}

	for _, ds := range specs {
		if err := ensureDirWithMode(ds.path, ds.mode, m.chown, ds.uid, ds.gid); err != nil {
			return UserLayout{}, err
		}
	}

	return layout, nil
}

func ensureDirWithMode(path string, mode os.FileMode, chownFn func(string, int, int) error, uid, gid int) error {
	if err := validateSafeAbsolutePath(path); err != nil {
		return err
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: path %q is a symlink", ErrInvalidInput, path)
		}
		if !info.IsDir() {
			return fmt.Errorf("%w: path %q exists and is not a directory", ErrInvalidInput, path)
		}
	} else if os.IsNotExist(err) {
		if err := os.MkdirAll(path, mode); err != nil {
			return fmt.Errorf("mkdir %s: %w", path, err)
		}
	} else {
		return fmt.Errorf("lstat %s: %w", path, err)
	}

	// Re-assert exact mode explicitly so process umask cannot alter permissions.
	if err := os.Chmod(path, mode); err != nil {
		return fmt.Errorf("chmod %#o %s: %w", mode, path, err)
	}
	if chownFn != nil {
		if err := chownFn(path, uid, gid); err != nil {
			return fmt.Errorf("chown %d:%d %s: %w", uid, gid, path, err)
		}
	}
	return nil
}

// ProvisionHostingUser provisions an isolated POSIX hosting user (UID/GID 2000-60000),
// hardened home/socket/backup directories, 2-tier LVE cgroup slices, kernel usrquota,
// and optional virtualized hoist-cage passwd/group files.
func (m *Manager) ProvisionHostingUser(ctx context.Context, req *agentv1.ProvisionHostingUserRequest) (*agentv1.ProvisionHostingUserResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: request is nil", ErrInvalidInput)
	}
	username := req.GetUsername()
	uid := req.GetUid()
	gid := req.GetGid()
	if err := ValidateUsername(username); err != nil {
		return nil, err
	}
	if err := ValidateUIDGID(uid, gid); err != nil {
		return nil, err
	}
	shellPath, err := m.shellPathForAccess(req.GetShellAccess())
	if err != nil {
		return nil, err
	}

	if err := m.ensurePOSIXUser(ctx, username, uid, gid, shellPath, req.GetPasswordHash()); err != nil {
		return nil, err
	}

	layout, err := m.EnsureUserHomeLayout(username, uid, gid)
	if err != nil {
		return nil, err
	}

	userSlice, resellerSlice, err := m.ApplyUserSlices(ctx, username, req.GetSliceLimits())
	if err != nil {
		return nil, err
	}

	quotaActive, err := m.ApplyUserQuota(ctx, username, req.GetQuotaLimits())
	if err != nil {
		return nil, err
	}

	var cageDir string
	if req.GetEnableCage() {
		cageDir, err = m.SyncUserCage(username, uid, gid)
		if err != nil {
			return nil, err
		}
	}

	return &agentv1.ProvisionHostingUserResponse{
		Username:             username,
		Uid:                  uid,
		Gid:                  gid,
		HomeDir:              layout.HomeDir,
		PublicHtmlDir:        layout.PublicHTMLDir,
		SocketDir:            layout.SocketDir,
		BackupDir:            layout.BackupDir,
		UserSliceUnit:        userSlice,
		ResellerSliceUnit:    resellerSlice,
		CageDir:              cageDir,
		KernelUsrquotaActive: quotaActive,
	}, nil
}

func (m *Manager) ensurePOSIXUser(ctx context.Context, username string, uid, gid int32, shellPath, passwordHash string) error {
	// Check existing /etc/group entries for idempotency or conflicts.
	groupExists := false
	if groups, err := parseGroupFile(m.groupPath()); err == nil {
		for _, g := range groups {
			if g.Name == username {
				if int32(g.GID) != gid {
					return fmt.Errorf("%w: group %q already exists with gid %d (requested %d)", ErrUIDConflict, username, g.GID, gid)
				}
				groupExists = true
			} else if int32(g.GID) == gid {
				return fmt.Errorf("%w: gid %d is already assigned to group %q", ErrUIDConflict, gid, g.Name)
			}
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read group database %s: %w", m.groupPath(), err)
	}

	// Check existing /etc/passwd entries for idempotency or conflicts.
	userExists := false
	if users, err := parsePasswdFile(m.passwdPath()); err == nil {
		for _, u := range users {
			if u.Name == username {
				if int32(u.UID) != uid || int32(u.GID) != gid {
					return fmt.Errorf("%w: user %q already exists with uid:gid %d:%d (requested %d:%d)", ErrUIDConflict, username, u.UID, u.GID, uid, gid)
				}
				userExists = true
			} else if int32(u.UID) == uid {
				return fmt.Errorf("%w: uid %d is already assigned to user %q", ErrUIDConflict, uid, u.Name)
			}
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read passwd database %s: %w", m.passwdPath(), err)
	}

	if !groupExists {
		if _, err := m.runner().Run(ctx, ops.CommandSpec{
			Binary: m.binaryOrDefault(m.GroupaddBinary, "groupadd"),
			Args:   []string{"-g", strconv.Itoa(int(gid)), "--", username},
		}); err != nil {
			return fmt.Errorf("groupadd %s: %w", username, err)
		}
	}

	homeDir := m.UserHomeDir(username)
	if !userExists {
		if _, err := m.runner().Run(ctx, ops.CommandSpec{
			Binary: m.binaryOrDefault(m.UseraddBinary, "useradd"),
			Args: []string{
				"-M",
				"-d", homeDir,
				"-u", strconv.Itoa(int(uid)),
				"-g", strconv.Itoa(int(gid)),
				"-s", shellPath,
				"-c", "Hoist Account " + username,
				"--", username,
			},
		}); err != nil {
			return fmt.Errorf("useradd %s: %w", username, err)
		}
	} else {
		// Reconcile login shell and home dir on idempotent re-provision.
		if _, err := m.runner().Run(ctx, ops.CommandSpec{
			Binary: m.binaryOrDefault(m.UsermodBinary, "usermod"),
			Args:   []string{"-d", homeDir, "-s", shellPath, "--", username},
		}); err != nil {
			return fmt.Errorf("usermod %s: %w", username, err)
		}
	}

	if passwordHash != "" {
		if strings.ContainsAny(passwordHash, "\x00\n\r") {
			return fmt.Errorf("%w: password hash contains forbidden control characters", ErrInvalidInput)
		}
		if _, err := m.runner().Run(ctx, ops.CommandSpec{
			Binary: m.binaryOrDefault(m.ChpasswdBinary, "chpasswd"),
			Args:   []string{"-e"},
			Stdin:  strings.NewReader(username + ":" + passwordHash + "\n"),
		}); err != nil {
			return fmt.Errorf("chpasswd %s: %w", username, err)
		}
	}

	return nil
}

// UpdateHostingUserLimits updates LVE cgroup slices, kernel usrquota limits,
// login shell access, and optionally PHP-FPM pool concurrency limits.
func (m *Manager) UpdateHostingUserLimits(ctx context.Context, req *agentv1.UpdateHostingUserLimitsRequest) (*agentv1.UpdateHostingUserLimitsResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: request is nil", ErrInvalidInput)
	}
	username := req.GetUsername()
	if err := ValidateUsername(username); err != nil {
		return nil, err
	}
	if err := ValidateUID(req.GetUid()); err != nil {
		return nil, err
	}

	resp := &agentv1.UpdateHostingUserLimitsResponse{
		Username:      username,
		UserSliceUnit: UserSliceUnitName(username),
	}

	if req.GetSliceLimits() != nil {
		userSlice, _, err := m.ApplyUserSlices(ctx, username, req.GetSliceLimits())
		if err != nil {
			return nil, err
		}
		resp.UserSliceUnit = userSlice
		resp.SliceUpdated = true
	}

	if req.GetQuotaLimits() != nil {
		active, err := m.ApplyUserQuota(ctx, username, req.GetQuotaLimits())
		if err != nil {
			return nil, err
		}
		resp.QuotaUpdated = true
		resp.KernelUsrquotaActive = active
	}

	if req.GetShellAccess() != agentv1.HostingShellAccess_HOSTING_SHELL_ACCESS_UNSPECIFIED {
		shellPath, err := m.shellPathForAccess(req.GetShellAccess())
		if err != nil {
			return nil, err
		}
		if _, err := m.runner().Run(ctx, ops.CommandSpec{
			Binary: m.binaryOrDefault(m.UsermodBinary, "usermod"),
			Args:   []string{"-s", shellPath, "--", username},
		}); err != nil {
			return nil, fmt.Errorf("usermod shell %s: %w", username, err)
		}
	}

	cageNeeded := req.GetShellAccess() == agentv1.HostingShellAccess_HOSTING_SHELL_ACCESS_JAILED_SHELL
	if !cageNeeded {
		cageDir := m.UserCageDir(username)
		if info, err := os.Stat(cageDir); err == nil && info.IsDir() {
			cageNeeded = true
		} else if err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("stat cage dir %s: %w", cageDir, err)
		}
	}
	if cageNeeded {
		if _, err := m.SyncUserCage(username, req.GetUid(), req.GetUid()); err != nil {
			return nil, err
		}
	}

	if len(req.GetPhpVersions()) > 0 {
		if m.UpdatePHPPoolsHook != nil {
			pools, err := m.UpdatePHPPoolsHook(ctx, req)
			if err != nil {
				return nil, err
			}
			resp.UpdatedPhpPools = pools
		} else {
			pools, err := m.updateUserPHPPoolsDefault(ctx, req)
			if err != nil {
				return nil, err
			}
			resp.UpdatedPhpPools = pools
		}
	}

	return resp, nil
}

// SetHostingUserSuspended enforces or lifts OS-level account suspension:
// swaps Nginx vhosts (when hook configured), stops/starts hoist-user-<username>.slice,
// and locks/unlocks Linux account credentials via usermod -L / -U.
func (m *Manager) SetHostingUserSuspended(ctx context.Context, req *agentv1.SetHostingUserSuspendedRequest) (*agentv1.SetHostingUserSuspendedResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: request is nil", ErrInvalidInput)
	}
	username := req.GetUsername()
	if err := ValidateUsername(username); err != nil {
		return nil, err
	}
	if err := ValidateUID(req.GetUid()); err != nil {
		return nil, err
	}
	if req.GetSuspended() {
		switch req.GetTemplateKind() {
		case agentv1.HostingSuspendTemplateKind_HOSTING_SUSPEND_TEMPLATE_KIND_ACCOUNT_SUSPENDED_503,
			agentv1.HostingSuspendTemplateKind_HOSTING_SUSPEND_TEMPLATE_KIND_BANDWIDTH_EXCEEDED_509:
		default:
			return nil, fmt.Errorf("%w: template_kind (503 or 509) is required when suspended is true", ErrInvalidInput)
		}
	}

	resp := &agentv1.SetHostingUserSuspendedResponse{
		Username:     username,
		Suspended:    req.GetSuspended(),
		TemplateKind: req.GetTemplateKind(),
	}

	sliceUnit := UserSliceUnitName(username)

	if req.GetSuspended() {
		if m.SuspendVhostsHook != nil {
			updated, err := m.SuspendVhostsHook(ctx, req)
			if err != nil {
				return nil, err
			}
			resp.VhostsUpdated = updated
		} else {
			updated, err := m.suspendUserVhostsDefault(ctx, req)
			if err != nil {
				return nil, err
			}
			resp.VhostsUpdated = updated
		}

		if _, err := m.runner().Run(ctx, ops.CommandSpec{
			Binary: m.binaryOrDefault(m.SystemctlBinary, "systemctl"),
			Args:   []string{"stop", sliceUnit},
		}); err != nil && !isExitCode(err, 5) {
			return nil, fmt.Errorf("systemctl stop %s: %w", sliceUnit, err)
		}
		resp.UnitsAffected = 1

		cronAffected, err := m.setUserCronTimersSuspended(ctx, username, true)
		if err != nil {
			return nil, err
		}
		resp.UnitsAffected += cronAffected

		if req.GetLockShellAndFtp() {
			if _, err := m.runner().Run(ctx, ops.CommandSpec{
				Binary: m.binaryOrDefault(m.UsermodBinary, "usermod"),
				Args:   []string{"-L", "-e", "1", "--", username},
			}); err != nil {
				return nil, fmt.Errorf("usermod -L -e 1 %s: %w", username, err)
			}
			if err := m.SetUserFTPSuspended(ctx, username, true); err != nil {
				return nil, err
			}
			resp.UserLocked = true

			// Best-effort terminate lingering processes belonging to the suspended UID.
			uidArg := strconv.Itoa(int(req.GetUid()))
			if _, err := m.runner().Run(ctx, ops.CommandSpec{
				Binary: m.binaryOrDefault(m.PkillBinary, "pkill"),
				Args:   []string{"-TERM", "-u", uidArg},
			}); err != nil && !isExitCode(err, 1) {
				return nil, fmt.Errorf("pkill -TERM -u %s: %w", uidArg, err)
			}
		}
		return resp, nil
	}

	// Unsuspend flow: unlock shell & FTP, restart slice & cron timers, and restore vhosts.
	if req.GetLockShellAndFtp() {
		usermod := m.binaryOrDefault(m.UsermodBinary, "usermod")
		if _, err := m.runner().Run(ctx, ops.CommandSpec{
			Binary: usermod,
			Args:   []string{"-U", "-e", "", "--", username},
		}); err != nil {
			if !isExitCode(err, 1) {
				return nil, fmt.Errorf("usermod -U -e '' %s: %w", username, err)
			}
			// Passwordless or already-unlocked accounts return exit code 1 from `usermod -U`;
			// clear account expiration cleanly via `usermod -e ""`.
			if _, expErr := m.runner().Run(ctx, ops.CommandSpec{
				Binary: usermod,
				Args:   []string{"-e", "", "--", username},
			}); expErr != nil {
				return nil, fmt.Errorf("usermod -e '' %s: %w", username, expErr)
			}
		}
		if err := m.SetUserFTPSuspended(ctx, username, false); err != nil {
			return nil, err
		}
		resp.UserLocked = false
	}

	if _, err := m.runner().Run(ctx, ops.CommandSpec{
		Binary: m.binaryOrDefault(m.SystemctlBinary, "systemctl"),
		Args:   []string{"start", sliceUnit},
	}); err != nil {
		return nil, fmt.Errorf("systemctl start %s: %w", sliceUnit, err)
	}
	resp.UnitsAffected = 1

	cronAffected, err := m.setUserCronTimersSuspended(ctx, username, false)
	if err != nil {
		return nil, err
	}
	resp.UnitsAffected += cronAffected

	if m.SuspendVhostsHook != nil {
		updated, err := m.SuspendVhostsHook(ctx, req)
		if err != nil {
			return nil, err
		}
		resp.VhostsUpdated = updated
	} else {
		updated, err := m.suspendUserVhostsDefault(ctx, req)
		if err != nil {
			return nil, err
		}
		resp.VhostsUpdated = updated
	}

	return resp, nil
}

// TerminateHostingUser tears down a hosting user's slice unit, running processes,
// POSIX user/group, cage metadata, socket dir, optional home dir, backups, and Valkey ACL.
func (m *Manager) TerminateHostingUser(ctx context.Context, req *agentv1.TerminateHostingUserRequest) (*agentv1.TerminateHostingUserResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: request is nil", ErrInvalidInput)
	}
	username := req.GetUsername()
	if err := ValidateUsername(username); err != nil {
		return nil, err
	}
	if err := ValidateUID(req.GetUid()); err != nil {
		return nil, err
	}

	resp := &agentv1.TerminateHostingUserResponse{
		Username: username,
	}

	if m.RemoveVhostsHook != nil {
		removed, err := m.RemoveVhostsHook(ctx, username, req.GetDomains())
		if err != nil {
			return nil, err
		}
		resp.VhostsRemoved = removed
	} else {
		removedVhosts, removedUnits, err := m.removeUserVhostsAndRuntimesDefault(ctx, username, req.GetDomains())
		if err != nil {
			return nil, err
		}
		resp.VhostsRemoved = removedVhosts
		resp.UnitsRemoved += removedUnits
	}

	// Stop and remove user slice unit.
	sliceUnit := UserSliceUnitName(username)
	if _, err := m.runner().Run(ctx, ops.CommandSpec{
		Binary: m.binaryOrDefault(m.SystemctlBinary, "systemctl"),
		Args:   []string{"stop", sliceUnit},
	}); err != nil && !isExitCode(err, 5) {
		return nil, fmt.Errorf("systemctl stop %s: %w", sliceUnit, err)
	}
	slicePath := filepath.Join(m.systemdDir(), sliceUnit)
	if err := os.Remove(slicePath); err == nil {
		resp.UnitsRemoved++
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("remove slice %s: %w", slicePath, err)
	}
	if _, err := m.runner().Run(ctx, ops.CommandSpec{
		Binary: m.binaryOrDefault(m.SystemctlBinary, "systemctl"),
		Args:   []string{"daemon-reload"},
	}); err != nil {
		return nil, fmt.Errorf("systemctl daemon-reload: %w", err)
	}

	// Terminate any remaining processes owned by the account's numeric UID before userdel.
	// Using numeric UID avoids procps-ng exit status 2 ("invalid user name") on idempotent retries
	// after userdel has already removed the /etc/passwd entry, and still reaps orphaned processes.
	uidArg := strconv.Itoa(int(req.GetUid()))
	if _, err := m.runner().Run(ctx, ops.CommandSpec{
		Binary: m.binaryOrDefault(m.PkillBinary, "pkill"),
		Args:   []string{"-KILL", "-u", uidArg},
	}); err != nil && !isExitCode(err, 1) {
		return nil, fmt.Errorf("pkill -KILL -u %s: %w", uidArg, err)
	}

	// Remove POSIX user (exit code 6 = user does not exist; idempotent).
	if _, err := m.runner().Run(ctx, ops.CommandSpec{
		Binary: m.binaryOrDefault(m.UserdelBinary, "userdel"),
		Args:   []string{"--", username},
	}); err != nil && !isExitCode(err, 6) {
		return nil, fmt.Errorf("userdel %s: %w", username, err)
	}
	// Best-effort remove group if userdel did not already delete it (exit code 6 = not found).
	if _, err := m.runner().Run(ctx, ops.CommandSpec{
		Binary: m.binaryOrDefault(m.GroupdelBinary, "groupdel"),
		Args:   []string{"--", username},
	}); err != nil && !isExitCode(err, 6) {
		return nil, fmt.Errorf("groupdel %s: %w", username, err)
	}

	// Purge virtual FTP sub-accounts for the terminated user.
	if err := m.PurgeUserFTPAccounts(ctx, username); err != nil {
		return nil, fmt.Errorf("purge ftp accounts: %w", err)
	}

	// Remove socket directory.
	if err := os.RemoveAll(m.UserSocketDir(username)); err != nil {
		return nil, fmt.Errorf("remove socket dir: %w", err)
	}

	// Remove virtualized cage directory.
	cageDir := m.UserCageDir(username)
	if _, err := os.Stat(cageDir); err == nil {
		if err := os.RemoveAll(cageDir); err != nil {
			return nil, fmt.Errorf("remove cage dir: %w", err)
		}
		resp.CageRemoved = true
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("stat cage dir: %w", err)
	}

	if req.GetRemoveHomeDir() {
		homeDir := m.UserHomeDir(username)
		if _, err := os.Stat(homeDir); err == nil {
			if err := os.RemoveAll(homeDir); err != nil {
				return nil, fmt.Errorf("remove home dir: %w", err)
			}
			resp.HomeRemoved = true
		} else if !os.IsNotExist(err) {
			return nil, fmt.Errorf("stat home dir: %w", err)
		}
	}

	if req.GetRemoveBackups() {
		if err := os.RemoveAll(m.UserBackupDir(username)); err != nil {
			return nil, fmt.Errorf("remove backup dir: %w", err)
		}
	}

	if req.GetDropValkeyAcl() {
		if m.DropValkeyACLHook != nil {
			removed, err := m.DropValkeyACLHook(ctx, username)
			if err != nil {
				return nil, err
			}
			resp.ValkeyAclRemoved = removed
		} else {
			removed, err := m.dropValkeyACLDefault(ctx, username)
			if err != nil {
				return nil, err
			}
			resp.ValkeyAclRemoved = removed
		}
	}

	resp.Terminated = true
	return resp, nil
}

// --- Shared Atomic Write & Passwd/Group Parsing Helpers ---

type passwdEntry struct {
	Name  string
	UID   int
	GID   int
	Gecos string
	Home  string
	Shell string
	Raw   string
}

type groupEntry struct {
	Name    string
	GID     int
	Members []string
	Raw     string
}

func parsePasswdFile(path string) ([]passwdEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []passwdEntry
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 7 {
			continue
		}
		uid, err1 := strconv.Atoi(parts[2])
		gid, err2 := strconv.Atoi(parts[3])
		if err1 != nil || err2 != nil {
			continue
		}
		out = append(out, passwdEntry{
			Name:  parts[0],
			UID:   uid,
			GID:   gid,
			Gecos: parts[4],
			Home:  parts[5],
			Shell: parts[6],
			Raw:   line,
		})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func parseGroupFile(path string) ([]groupEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []groupEntry
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 4 {
			continue
		}
		gid, err := strconv.Atoi(parts[2])
		if err != nil {
			continue
		}
		var members []string
		if strings.TrimSpace(parts[3]) != "" {
			for _, m := range strings.Split(parts[3], ",") {
				if trimmed := strings.TrimSpace(m); trimmed != "" {
					members = append(members, trimmed)
				}
			}
		}
		out = append(out, groupEntry{
			Name:    parts[0],
			GID:     gid,
			Members: members,
			Raw:     line,
		})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// writeFileAtomic persists data atomically via temp file + chmod + fsync + rename(2).
func writeFileAtomic(path string, data []byte, mode os.FileMode, chownFn func(string, int, int) error, uid, gid int) error {
	if err := validateSafeAbsolutePath(path); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create parent dir %s: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".hoist-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Chmod(tmpPath, mode); err != nil {
		return fmt.Errorf("re-chmod temp file: %w", err)
	}
	if chownFn != nil && (uid >= 0 || gid >= 0) {
		if err := chownFn(tmpPath, uid, gid); err != nil {
			return fmt.Errorf("chown temp file: %w", err)
		}
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("atomic rename to %s: %w", path, err)
	}
	cleanup = false

	if dirFile, err := os.Open(dir); err == nil {
		_ = dirFile.Sync()
		_ = dirFile.Close()
	}
	return nil
}

func validateSafeAbsolutePath(p string) error {
	if strings.TrimSpace(p) == "" || !filepath.IsAbs(p) {
		return fmt.Errorf("%w: path %q must be absolute", ErrInvalidInput, p)
	}
	if strings.ContainsAny(p, "\x00\n\r") {
		return fmt.Errorf("%w: path %q contains control characters", ErrInvalidInput, p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return fmt.Errorf("%w: path %q must not contain traversal", ErrInvalidInput, p)
		}
	}
	return nil
}

func isExitCode(err error, code int) bool {
	var cmdErr *ops.CommandError
	return errors.As(err, &cmdErr) && cmdErr.ExitCode == code
}
