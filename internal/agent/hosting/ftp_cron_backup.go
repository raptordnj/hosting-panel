package hosting

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/ops"
	platformcrypto "github.com/hosting-panel/hosting-panel/internal/platform/crypto"
	"golang.org/x/sys/unix"
)

const (
	// DefaultProFTPDAuthUserFile is the ProFTPD virtual AuthUserFile path for jailed FTP sub-accounts.
	DefaultProFTPDAuthUserFile = "/etc/hosting-panel/proftpd/ftpd.passwd"

	backupKeyInfoPrefix  = "hosting-panel:backup-archive-key:v1:account:"
	backupAADPrefix      = "account:"
	maxBackupEntries     = 100_000
	maxBackupBytes       = int64(4) << 30 // 4 GiB safety cap
	defaultCronTimeout   = 300
	forbiddenPermBits    = fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky
)

var (
	// ErrBackupAuthFailed is returned whenever HKDF-AAD backup decryption fails authentication,
	// including cross-account restore attempts, wrong username AAD, tampering, or truncation.
	ErrBackupAuthFailed = errors.New("hosting: backup authentication failed")

	reFTPSubuser  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
	reBcryptHash  = regexp.MustCompile(`^\$2[aby]\$(0[4-9]|[12][0-9]|3[01])\$[./A-Za-z0-9]{53}$`)
	reSHA512Hash  = regexp.MustCompile(`^\$6\$(rounds=[0-9]+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}$`)
	reSHA256Hex64 = regexp.MustCompile(`^[a-fA-F0-9]{64}$`)
)

// --- HKDF-SHA256 + AES-256-GCM AAD Account Backup Primitives ---

// BackupArchiveKeyInfo returns the canonical HKDF-SHA256 info string for accountID.
func BackupArchiveKeyInfo(accountID string) string {
	return backupKeyInfoPrefix + strings.TrimSpace(accountID)
}

// BackupArchiveAAD returns the canonical AES-256-GCM AAD string binding an encrypted archive
// to a single (accountID, username) pair.
func BackupArchiveAAD(accountID, username string) string {
	return backupAADPrefix + strings.TrimSpace(accountID) + ":" + strings.TrimSpace(username)
}

// DeriveAccountBackupKey derives the per-account 32-byte encryption key via
// HKDF-SHA256(masterKEK, info="hosting-panel:backup-archive-key:v1:account:"+accountID).
func DeriveAccountBackupKey(masterKEK []byte, accountID string) ([]byte, error) {
	id := strings.TrimSpace(accountID)
	if id == "" || hasControlChars(id) || strings.Contains(id, ":") {
		return nil, fmt.Errorf("%w: invalid account_id %q", ErrInvalidInput, accountID)
	}
	key, err := platformcrypto.DeriveHKDFSHA256Key(masterKEK, BackupArchiveKeyInfo(id))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return key, nil
}

// EncryptAccountArchive derives the per-account key from masterKEK and encrypts src into dst
// using streaming chunked AES-256-GCM bound to AAD="account:<accountID>:<username>".
func EncryptAccountArchive(masterKEK []byte, accountID, username string, src io.Reader, dst io.Writer) (int64, error) {
	if err := ValidateUsername(username); err != nil {
		return 0, err
	}
	perAccountKey, err := DeriveAccountBackupKey(masterKEK, accountID)
	if err != nil {
		return 0, err
	}
	return EncryptAccountArchiveWithKey(perAccountKey, accountID, username, src, dst)
}

// DecryptAccountArchive derives the per-account key from masterKEK and decrypts src into dst
// using streaming chunked AES-256-GCM bound to AAD="account:<accountID>:<username>".
// Any key mismatch, cross-account AAD mismatch, tampering, or truncation fails with ErrBackupAuthFailed.
func DecryptAccountArchive(masterKEK []byte, accountID, username string, src io.Reader, dst io.Writer) (int64, error) {
	if err := ValidateUsername(username); err != nil {
		return 0, err
	}
	perAccountKey, err := DeriveAccountBackupKey(masterKEK, accountID)
	if err != nil {
		return 0, err
	}
	return DecryptAccountArchiveWithKey(perAccountKey, accountID, username, src, dst)
}

// EncryptAccountArchiveWithKey encrypts src into dst using a pre-derived 32-byte per-account key
// and AES-256-GCM AAD="account:<accountID>:<username>".
func EncryptAccountArchiveWithKey(perAccountKey []byte, accountID, username string, src io.Reader, dst io.Writer) (int64, error) {
	if err := ValidateUsername(username); err != nil {
		return 0, err
	}
	if strings.TrimSpace(accountID) == "" || hasControlChars(accountID) || strings.Contains(accountID, ":") {
		return 0, fmt.Errorf("%w: invalid account_id %q", ErrInvalidInput, accountID)
	}
	if len(perAccountKey) != 32 {
		return 0, fmt.Errorf("%w: per-account encryption key must be 32 bytes", ErrInvalidInput)
	}
	aad := []byte(BackupArchiveAAD(accountID, username))
	return platformcrypto.EncryptStreamAEAD(perAccountKey, aad, src, dst)
}

// DecryptAccountArchiveWithKey authenticates and decrypts src into dst using a pre-derived
// 32-byte per-account key and AES-256-GCM AAD="account:<accountID>:<username>".
func DecryptAccountArchiveWithKey(perAccountKey []byte, accountID, username string, src io.Reader, dst io.Writer) (int64, error) {
	if err := ValidateUsername(username); err != nil {
		return 0, err
	}
	if strings.TrimSpace(accountID) == "" || hasControlChars(accountID) || strings.Contains(accountID, ":") {
		return 0, fmt.Errorf("%w: invalid account_id %q", ErrInvalidInput, accountID)
	}
	if len(perAccountKey) != 32 {
		return 0, fmt.Errorf("%w: per-account encryption key must be 32 bytes", ErrInvalidInput)
	}
	aad := []byte(BackupArchiveAAD(accountID, username))
	n, err := platformcrypto.DecryptStreamAEAD(perAccountKey, aad, src, dst)
	if err != nil {
		if errors.Is(err, platformcrypto.ErrDecryptionFailed) {
			return n, fmt.Errorf("%w: %v", ErrBackupAuthFailed, err)
		}
		return n, err
	}
	return n, nil
}

// --- Jailed <subuser>@<domain> FTP/SFTP Sub-Accounts ---

// FTPSubAccountSpec describes a virtual FTP/SFTP sub-account jailed beneath /home/<username>.
type FTPSubAccountSpec struct {
	Username     string
	UID          int32
	GID          int32
	Login        string
	HomeRelpath  string
	PasswordHash string
	QuotaMB      int
	ReadOnly     bool
	Suspended    bool
}

// ValidateFTPLogin validates a lowercase `<subuser>@<domain>` FTP sub-account login.
func ValidateFTPLogin(login string) (subuser, domain string, err error) {
	if hasControlChars(login) || strings.ContainsAny(login, " \t:/\\") {
		return "", "", fmt.Errorf("%w: invalid ftp login %q", ErrInvalidInput, login)
	}
	at := strings.IndexByte(login, '@')
	if at <= 0 || at != strings.LastIndexByte(login, '@') {
		return "", "", fmt.Errorf("%w: ftp login %q must be formatted as <subuser>@<domain>", ErrInvalidInput, login)
	}
	subuser = login[:at]
	domain = login[at+1:]
	if !reFTPSubuser.MatchString(subuser) || strings.Contains(subuser, "..") {
		return "", "", fmt.Errorf("%w: invalid ftp subuser %q", ErrInvalidInput, subuser)
	}
	if err := ValidateHostingDomainName(domain); err != nil {
		return "", "", fmt.Errorf("ftp login domain: %w", err)
	}
	return subuser, domain, nil
}

func validateFTPPasswordHash(hash string) error {
	if hash == "" || hasControlChars(hash) || strings.Contains(hash, ":") {
		return fmt.Errorf("%w: invalid ftp password hash", ErrInvalidInput)
	}
	if reBcryptHash.MatchString(hash) || reSHA512Hash.MatchString(hash) {
		return nil
	}
	return fmt.Errorf("%w: ftp password hash must be bcrypt ($2a$/$2b$/$2y$) or SHA-512-crypt ($6$)", ErrInvalidInput)
}

func (m *Manager) proFTPDAuthUserFile() string {
	if strings.TrimSpace(m.ProFTPDAuthUserFile) != "" {
		return filepath.Clean(m.ProFTPDAuthUserFile)
	}
	return DefaultProFTPDAuthUserFile
}

// SyncUserFTPAccount upserts a `<subuser>@<domain>` virtual ProFTPD AuthUserFile entry
// strictly jailed under `/home/<username>/<relpath>` (verifying zero symlink escape)
// mapped to the owning user's exact UID/GID with `/usr/sbin/nologin`.
func (m *Manager) SyncUserFTPAccount(_ context.Context, spec FTPSubAccountSpec) (string, error) {
	if err := ValidateUsername(spec.Username); err != nil {
		return "", err
	}
	if err := ValidateUIDGID(spec.UID, spec.GID); err != nil {
		return "", err
	}
	if _, _, err := ValidateFTPLogin(spec.Login); err != nil {
		return "", err
	}

	pwHash := spec.PasswordHash
	if spec.Suspended {
		pwHash = "!*"
	} else if err := validateFTPPasswordHash(pwHash); err != nil {
		return "", err
	}

	homeDir := filepath.Clean(m.UserHomeDir(spec.Username))
	jailedDir := homeDir
	if strings.TrimSpace(spec.HomeRelpath) != "" {
		if err := ValidateDocrootRelpath(spec.HomeRelpath); err != nil {
			return "", fmt.Errorf("ftp home_relpath: %w", err)
		}
		jailedDir = filepath.Clean(filepath.Join(homeDir, spec.HomeRelpath))
	}
	if err := verifyPathWithinHomeNoSymlinkEscape(homeDir, jailedDir); err != nil {
		return "", err
	}
	if err := ensureDirWithMode(jailedDir, 0o750, m.chown, int(spec.UID), int(spec.GID)); err != nil {
		return "", fmt.Errorf("ensure ftp jail dir %s: %w", jailedDir, err)
	}

	authPath := m.proFTPDAuthUserFile()
	if err := m.withFTPAuthLock(authPath, func() error {
		entries, err := readFTPAuthUserFile(authPath)
		if err != nil {
			return err
		}

		ownerGecos := "hoist-user-" + spec.Username
		if existing, exists := entries[spec.Login]; exists && existing.Gecos != ownerGecos {
			return fmt.Errorf("%w: ftp login %q is owned by another user", ErrInvalidInput, spec.Login)
		}

		entries[spec.Login] = ftpPasswdEntry{
			Login:        spec.Login,
			PasswordHash: pwHash,
			UID:          int(spec.UID),
			GID:          int(spec.GID),
			Gecos:        ownerGecos,
			HomeDir:      jailedDir,
			Shell:        DefaultNologinShell,
		}

		if err := writeFileAtomic(authPath, []byte(renderFTPAuthUserFile(entries)), 0o640, m.chown, 0, 0); err != nil {
			return fmt.Errorf("write ftp auth file %s: %w", authPath, err)
		}
		return nil
	}); err != nil {
		return "", err
	}
	return jailedDir, nil
}

// RemoveUserFTPAccount removes a `<subuser>@<domain>` entry owned by username from the ProFTPD AuthUserFile.
func (m *Manager) RemoveUserFTPAccount(_ context.Context, username, login string) error {
	if err := ValidateUsername(username); err != nil {
		return err
	}
	if _, _, err := ValidateFTPLogin(login); err != nil {
		return err
	}
	authPath := m.proFTPDAuthUserFile()
	return m.withFTPAuthLock(authPath, func() error {
		entries, err := readFTPAuthUserFile(authPath)
		if err != nil {
			return err
		}
		existing, exists := entries[login]
		if !exists {
			return nil
		}
		ownerGecos := "hoist-user-" + username
		if existing.Gecos != ownerGecos {
			return fmt.Errorf("%w: ftp login %q does not belong to user %q", ErrInvalidInput, login, username)
		}
		delete(entries, login)
		return writeFileAtomic(authPath, []byte(renderFTPAuthUserFile(entries)), 0o640, m.chown, 0, 0)
	})
}

// SetUserFTPSuspended locks (prefixing "!") or unlocks all virtual FTP entries owned by username
// in ProFTPDAuthUserFile under both in-process mutex and flock serialization.
func (m *Manager) SetUserFTPSuspended(_ context.Context, username string, suspended bool) error {
	if err := ValidateUsername(username); err != nil {
		return err
	}
	authPath := m.proFTPDAuthUserFile()
	if _, err := os.Stat(authPath); os.IsNotExist(err) {
		return nil
	}
	ownerGecos := "hoist-user-" + username
	return m.withFTPAuthLock(authPath, func() error {
		entries, err := readFTPAuthUserFile(authPath)
		if err != nil {
			return err
		}
		changed := false
		for login, e := range entries {
			if e.Gecos != ownerGecos {
				continue
			}
			if suspended {
				if !strings.HasPrefix(e.PasswordHash, "!") {
					e.PasswordHash = "!" + e.PasswordHash
					entries[login] = e
					changed = true
				}
			} else {
				if strings.HasPrefix(e.PasswordHash, "!") && e.PasswordHash != "!*" {
					e.PasswordHash = strings.TrimPrefix(e.PasswordHash, "!")
					entries[login] = e
					changed = true
				}
			}
		}
		if !changed {
			return nil
		}
		return writeFileAtomic(authPath, []byte(renderFTPAuthUserFile(entries)), 0o640, m.chown, 0, 0)
	})
}

// PurgeUserFTPAccounts removes all virtual FTP entries owned by username from ProFTPDAuthUserFile.
func (m *Manager) PurgeUserFTPAccounts(_ context.Context, username string) error {
	if err := ValidateUsername(username); err != nil {
		return err
	}
	authPath := m.proFTPDAuthUserFile()
	if _, err := os.Stat(authPath); os.IsNotExist(err) {
		return nil
	}
	ownerGecos := "hoist-user-" + username
	return m.withFTPAuthLock(authPath, func() error {
		entries, err := readFTPAuthUserFile(authPath)
		if err != nil {
			return err
		}
		changed := false
		for login, e := range entries {
			if e.Gecos == ownerGecos {
				delete(entries, login)
				changed = true
			}
		}
		if !changed {
			return nil
		}
		return writeFileAtomic(authPath, []byte(renderFTPAuthUserFile(entries)), 0o640, m.chown, 0, 0)
	})
}

func (m *Manager) withFTPAuthLock(authPath string, fn func() error) error {
	m.ftpMu.Lock()
	defer m.ftpMu.Unlock()

	if err := validateSafeAbsolutePath(authPath); err != nil {
		return err
	}
	lockDir := filepath.Dir(authPath)
	if err := os.MkdirAll(lockDir, 0o755); err != nil {
		return fmt.Errorf("create ftp auth parent dir %s: %w", lockDir, err)
	}
	lockPath := authPath + ".lock"
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open ftp auth lock %s: %w", lockPath, err)
	}
	defer func() { _ = lockFile.Close() }()

	if err := unix.Flock(int(lockFile.Fd()), unix.LOCK_EX); err != nil {
		return fmt.Errorf("flock ftp auth lock %s: %w", lockPath, err)
	}
	defer func() { _ = unix.Flock(int(lockFile.Fd()), unix.LOCK_UN) }()

	return fn()
}

func (m *Manager) suspendedCronTimersMarkerPath(username string) string {
	return filepath.Join(m.systemdDir(), ".hoist-suspended-timers-"+username)
}

func (m *Manager) isSystemdUnitEnabled(ctx context.Context, systemctl, unitName string) (bool, error) {
	res, err := m.runner().Run(ctx, ops.CommandSpec{
		Binary: systemctl,
		Args:   []string{"is-enabled", unitName},
	})
	if err != nil {
		// systemctl is-enabled exits 1 for disabled/static/indirect/masked and 4 for missing.
		if isExitCode(err, 1) || isExitCode(err, 4) || isExitCode(err, 5) {
			return false, nil
		}
		return false, err
	}
	state := strings.TrimSpace(res.Stdout)
	switch state {
	case "", "enabled", "enabled-runtime":
		return true, nil
	default:
		return false, nil
	}
}

func readTimerMarkerFile(path, prefix string) ([]string, bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	seen := make(map[string]struct{})
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		name := strings.TrimSpace(line)
		if name == "" || !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ".timer") {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	sort.Strings(out)
	return out, true, nil
}

func (m *Manager) setUserCronTimersSuspended(ctx context.Context, username string, suspended bool) (int32, error) {
	entries, err := os.ReadDir(m.systemdDir())
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, fmt.Errorf("read systemd dir %s: %w", m.systemdDir(), err)
	}
	prefix := "hoist-ucron-" + username + "-"
	systemctl := m.binaryOrDefault(m.SystemctlBinary, "systemctl")
	markerPath := m.suspendedCronTimersMarkerPath(username)

	presentTimers := make(map[string]struct{})
	var sortedTimers []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ".timer") {
			continue
		}
		presentTimers[name] = struct{}{}
		sortedTimers = append(sortedTimers, name)
	}
	sort.Strings(sortedTimers)

	if suspended {
		// Preserve any previously recorded suspended timers on idempotent re-suspend calls.
		prevSuspended, markerExists, err := readTimerMarkerFile(markerPath, prefix)
		if err != nil {
			return 0, fmt.Errorf("read suspended timers marker %s: %w", markerPath, err)
		}
		recorded := make(map[string]struct{}, len(prevSuspended))
		for _, t := range prevSuspended {
			if _, stillExists := presentTimers[t]; stillExists {
				recorded[t] = struct{}{}
			}
		}

		var affected int32
		for _, name := range sortedTimers {
			enabled, err := m.isSystemdUnitEnabled(ctx, systemctl, name)
			if err != nil {
				return affected, fmt.Errorf("systemctl is-enabled %s: %w", name, err)
			}
			if !enabled {
				continue
			}
			if _, err := m.runner().Run(ctx, ops.CommandSpec{
				Binary: systemctl,
				Args:   []string{"disable", "--now", name},
			}); err != nil && !isExitCode(err, 5) {
				return affected, fmt.Errorf("systemctl disable --now %s: %w", name, err)
			}
			recorded[name] = struct{}{}
			affected++
		}

		if len(recorded) > 0 || markerExists {
			names := make([]string, 0, len(recorded))
			for name := range recorded {
				names = append(names, name)
			}
			sort.Strings(names)
			var content string
			if len(names) > 0 {
				content = strings.Join(names, "\n") + "\n"
			}
			if err := writeFileAtomic(markerPath, []byte(content), 0o600, m.chown, 0, 0); err != nil {
				return affected, fmt.Errorf("write suspended timers marker %s: %w", markerPath, err)
			}
		}
		return affected, nil
	}

	// Unsuspend: re-enable ONLY timers that were previously enabled before suspension.
	recorded, markerExists, err := readTimerMarkerFile(markerPath, prefix)
	if err != nil {
		return 0, fmt.Errorf("read suspended timers marker %s: %w", markerPath, err)
	}
	if !markerExists {
		return 0, nil
	}

	var affected int32
	for _, name := range recorded {
		if _, exists := presentTimers[name]; !exists {
			continue
		}
		if _, err := m.runner().Run(ctx, ops.CommandSpec{
			Binary: systemctl,
			Args:   []string{"enable", "--now", name},
		}); err != nil {
			return affected, fmt.Errorf("systemctl enable --now %s: %w", name, err)
		}
		affected++
	}
	if err := os.Remove(markerPath); err != nil && !os.IsNotExist(err) {
		return affected, fmt.Errorf("remove suspended timers marker %s: %w", markerPath, err)
	}
	return affected, nil
}

type ftpPasswdEntry struct {
	Login        string
	PasswordHash string
	UID          int
	GID          int
	Gecos        string
	HomeDir      string
	Shell        string
}

func readFTPAuthUserFile(path string) (map[string]ftpPasswdEntry, error) {
	out := make(map[string]ftpPasswdEntry)
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return out, nil
		}
		return nil, fmt.Errorf("open ftp auth file %s: %w", path, err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) != 7 {
			continue
		}
		uid, err1 := strconv.Atoi(parts[2])
		gid, err2 := strconv.Atoi(parts[3])
		if err1 != nil || err2 != nil {
			continue
		}
		out[parts[0]] = ftpPasswdEntry{
			Login:        parts[0],
			PasswordHash: parts[1],
			UID:          uid,
			GID:          gid,
			Gecos:        parts[4],
			HomeDir:      parts[5],
			Shell:        parts[6],
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("scan ftp auth file %s: %w", path, err)
	}
	return out, nil
}

func renderFTPAuthUserFile(entries map[string]ftpPasswdEntry) string {
	logins := make([]string, 0, len(entries))
	for login := range entries {
		logins = append(logins, login)
	}
	sort.Strings(logins)
	var b strings.Builder
	for _, login := range logins {
		e := entries[login]
		fmt.Fprintf(&b, "%s:%s:%d:%d:%s:%s:%s\n",
			e.Login, e.PasswordHash, e.UID, e.GID, e.Gecos, e.HomeDir, e.Shell)
	}
	return b.String()
}

// --- User Cron Timers inside hoist-user-<username>.slice + hoist-cage ---

// UserCronJobSpec configures a hardened per-user systemd timer and oneshot service
// executing inside hoist-user-<username>.slice and hoist-cage (bwrap).
type UserCronJobSpec struct {
	Username           string
	UID                int32
	GID                int32
	JobID              string
	Name               string
	Schedule           string
	CommandArgv        []string
	WorkDirRelpath     string
	Enabled            bool
	TimeoutStartSec    int
	RandomizedDelaySec int
}

// UserCronUnitBaseName validates username and jobID and returns `hoist-ucron-<username>-<jobID>`.
func UserCronUnitBaseName(username, jobID string) (string, error) {
	if err := ValidateUsername(username); err != nil {
		return "", err
	}
	if err := validateDomainID(jobID); err != nil {
		return "", fmt.Errorf("job_id: %w", err)
	}
	return "hoist-ucron-" + username + "-" + jobID, nil
}

// RenderUserCronUnits renders the `.service` and `.timer` units for a user cron job
// wrapped in `hoist-cage` (bwrap) and confined inside `hoist-user-<username>.slice`.
func (m *Manager) RenderUserCronUnits(spec UserCronJobSpec) (serviceUnit, timerUnit string, err error) {
	baseName, err := UserCronUnitBaseName(spec.Username, spec.JobID)
	if err != nil {
		return "", "", err
	}
	if spec.UID != 0 {
		if err := ValidateUIDGID(spec.UID, spec.GID); err != nil {
			return "", "", err
		}
	}
	onCalendar, err := ops.CronToOnCalendar(spec.Schedule)
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if err := validateUserAppArgv(spec.CommandArgv); err != nil {
		return "", "", err
	}

	homeDir := filepath.Clean(m.UserHomeDir(spec.Username))
	workDir := homeDir
	if strings.TrimSpace(spec.WorkDirRelpath) != "" {
		if err := ValidateDocrootRelpath(spec.WorkDirRelpath); err != nil {
			return "", "", fmt.Errorf("work_dir_relpath: %w", err)
		}
		workDir = filepath.Clean(filepath.Join(homeDir, spec.WorkDirRelpath))
	}

	cageArgv, err := m.BuildHoistCageArgv(spec.Username, workDir, spec.CommandArgv)
	if err != nil {
		return "", "", err
	}
	// Systemd requires an absolute path in ExecStart=.
	if len(cageArgv) == 0 || validateSafeUnitPath("bwrap_binary", cageArgv[0]) != nil {
		return "", "", fmt.Errorf("%w: bwrap binary %q must be an absolute path for systemd ExecStart", ErrInvalidInput, cageArgv[0])
	}

	timeoutSec := spec.TimeoutStartSec
	if timeoutSec <= 0 {
		timeoutSec = defaultCronTimeout
	}
	desc := strings.TrimSpace(spec.Name)
	if desc == "" {
		desc = spec.JobID
	}
	if hasControlChars(desc) {
		return "", "", fmt.Errorf("%w: cron name contains control characters", ErrInvalidInput)
	}

	var svc strings.Builder
	svc.WriteString("[Unit]\n")
	svc.WriteString(fmt.Sprintf("Description=Hoist User Cron (%s/%s): %s\n", spec.Username, spec.JobID, desc))
	svc.WriteString("After=network-online.target\n\n")
	svc.WriteString("[Service]\n")
	svc.WriteString("Type=oneshot\n")
	svc.WriteString("Slice=" + UserSliceUnitName(spec.Username) + "\n")
	svc.WriteString("User=" + spec.Username + "\n")
	svc.WriteString("Group=" + spec.Username + "\n")
	svc.WriteString("WorkingDirectory=" + workDir + "\n")
	svc.WriteString("ExecStart=" + formatSystemdArgv(cageArgv) + "\n")
	svc.WriteString("TimeoutStartSec=" + strconv.Itoa(timeoutSec) + "\n")
	svc.WriteString("NoNewPrivileges=true\n")
	svc.WriteString("PrivateTmp=true\n")
	svc.WriteString("ProtectSystem=strict\n")
	svc.WriteString("ProtectKernelTunables=true\n")
	svc.WriteString("ProtectControlGroups=true\n")
	svc.WriteString("RestrictSUIDSGID=true\n")
	svc.WriteString("CapabilityBoundingSet=\n")
	svc.WriteString("ReadWritePaths=" + homeDir + "\n")

	var tmr strings.Builder
	tmr.WriteString("[Unit]\n")
	tmr.WriteString(fmt.Sprintf("Description=Hoist User Cron Timer (%s/%s): %s\n\n", spec.Username, spec.JobID, desc))
	tmr.WriteString("[Timer]\n")
	tmr.WriteString("OnCalendar=" + onCalendar + "\n")
	tmr.WriteString("Persistent=true\n")
	if spec.RandomizedDelaySec > 0 {
		tmr.WriteString("RandomizedDelaySec=" + strconv.Itoa(spec.RandomizedDelaySec) + "s\n")
	}
	tmr.WriteString("Unit=" + baseName + ".service\n\n")
	tmr.WriteString("[Install]\n")
	tmr.WriteString("WantedBy=timers.target\n")

	return svc.String(), tmr.String(), nil
}

// ApplyUserCronJob writes the hardened user cron `.service` and `.timer` units,
// ensures the user's hoist-cage passwd/group files exist, and activates/deactivates the timer.
func (m *Manager) ApplyUserCronJob(ctx context.Context, spec UserCronJobSpec) (serviceUnitName, timerUnitName string, err error) {
	baseName, err := UserCronUnitBaseName(spec.Username, spec.JobID)
	if err != nil {
		return "", "", err
	}
	if err := ValidateUIDGID(spec.UID, spec.GID); err != nil {
		return "", "", err
	}

	homeDir := filepath.Clean(m.UserHomeDir(spec.Username))
	workDir := homeDir
	if strings.TrimSpace(spec.WorkDirRelpath) != "" {
		if err := ValidateDocrootRelpath(spec.WorkDirRelpath); err != nil {
			return "", "", fmt.Errorf("work_dir_relpath: %w", err)
		}
		workDir = filepath.Clean(filepath.Join(homeDir, spec.WorkDirRelpath))
	}
	if err := verifyPathWithinHomeNoSymlinkEscape(homeDir, workDir); err != nil {
		return "", "", err
	}

	// Ensure hoist-cage virtualized passwd/group exist for this user.
	if _, err := m.SyncUserCage(spec.Username, spec.UID, spec.GID); err != nil {
		return "", "", err
	}

	svcText, tmrText, err := m.RenderUserCronUnits(spec)
	if err != nil {
		return "", "", err
	}

	serviceUnitName = baseName + ".service"
	timerUnitName = baseName + ".timer"
	if err := writeFileAtomic(filepath.Join(m.systemdDir(), serviceUnitName), []byte(svcText), 0o644, m.chown, 0, 0); err != nil {
		return "", "", fmt.Errorf("write cron service unit: %w", err)
	}
	if err := writeFileAtomic(filepath.Join(m.systemdDir(), timerUnitName), []byte(tmrText), 0o644, m.chown, 0, 0); err != nil {
		return "", "", fmt.Errorf("write cron timer unit: %w", err)
	}

	systemctl := m.binaryOrDefault(m.SystemctlBinary, "systemctl")
	if _, err := m.runner().Run(ctx, ops.CommandSpec{
		Binary: systemctl,
		Args:   []string{"daemon-reload"},
	}); err != nil {
		return "", "", fmt.Errorf("systemctl daemon-reload: %w", err)
	}

	action := "disable"
	if spec.Enabled {
		action = "enable"
	}
	if _, err := m.runner().Run(ctx, ops.CommandSpec{
		Binary: systemctl,
		Args:   []string{action, "--now", timerUnitName},
	}); err != nil {
		return "", "", fmt.Errorf("systemctl %s --now %s: %w", action, timerUnitName, err)
	}

	return serviceUnitName, timerUnitName, nil
}

// RemoveUserCronJob disables and deletes a user's cron `.timer` and `.service` units.
func (m *Manager) RemoveUserCronJob(ctx context.Context, username, jobID string) error {
	baseName, err := UserCronUnitBaseName(username, jobID)
	if err != nil {
		return err
	}
	systemctl := m.binaryOrDefault(m.SystemctlBinary, "systemctl")
	timerName := baseName + ".timer"
	serviceName := baseName + ".service"

	if _, err := m.runner().Run(ctx, ops.CommandSpec{
		Binary: systemctl,
		Args:   []string{"disable", "--now", timerName},
	}); err != nil && !isExitCode(err, 5) {
		return fmt.Errorf("systemctl disable --now %s: %w", timerName, err)
	}
	if err := os.Remove(filepath.Join(m.systemdDir(), timerName)); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove %s: %w", timerName, err)
	}
	if err := os.Remove(filepath.Join(m.systemdDir(), serviceName)); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove %s: %w", serviceName, err)
	}
	if _, err := m.runner().Run(ctx, ops.CommandSpec{
		Binary: systemctl,
		Args:   []string{"daemon-reload"},
	}); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %w", err)
	}
	return nil
}

// --- RunAccountBackup & RestoreAccountBackup (HostingOps RPCs) ---

// RunAccountBackup implements the HostingOps RunAccountBackup RPC:
// creates an HKDF-AAD AES-256-GCM encrypted `.tar.gz.enc` archive strictly beneath
// `/var/lib/hosting-panel/account-backups/<username>/` (never inside `/home/<username>`),
// streaming tar+gzip straight into the AEAD writer with zero plaintext archive files on disk.
func (m *Manager) RunAccountBackup(ctx context.Context, req *agentv1.RunAccountBackupRequest) (*agentv1.RunAccountBackupResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: request is nil", ErrInvalidInput)
	}
	accountID := strings.TrimSpace(req.GetAccountId())
	backupID := strings.TrimSpace(req.GetBackupId())
	username := req.GetUsername()
	if accountID == "" || hasControlChars(accountID) || strings.Contains(accountID, ":") {
		return nil, fmt.Errorf("%w: invalid account_id", ErrInvalidInput)
	}
	if err := validateDomainID(backupID); err != nil {
		return nil, fmt.Errorf("backup_id: %w", err)
	}
	if err := ValidateUsername(username); err != nil {
		return nil, err
	}
	if err := ValidateUID(req.GetUid()); err != nil {
		return nil, err
	}
	kind := req.GetKind()
	if kind != agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_FULL &&
		kind != agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_HOME &&
		kind != agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_DATABASES {
		return nil, fmt.Errorf("%w: invalid backup kind %v", ErrInvalidInput, kind)
	}
	if len(req.GetEncryptionKey()) != 32 {
		return nil, fmt.Errorf("%w: encryption_key must be exactly 32 bytes", ErrInvalidInput)
	}

	aad, err := validateBackupAADMetadata(accountID, username, req.GetAadMetadata())
	if err != nil {
		return nil, err
	}

	// Validate all database dump specs belong strictly to <username>_*.
	for i, dbSpec := range req.GetDatabases() {
		if dbSpec == nil {
			return nil, fmt.Errorf("%w: databases[%d] is nil", ErrInvalidInput, i)
		}
		if err := ValidateUserDBIdentifier(username, dbSpec.GetDatabaseName()); err != nil {
			return nil, fmt.Errorf("databases[%d]: %w", i, err)
		}
		if _, err := protoToSQLDBEngine(dbSpec.GetEngine()); err != nil {
			return nil, fmt.Errorf("databases[%d]: %w", i, err)
		}
	}

	userBackupDir := filepath.Clean(m.UserBackupDir(username))
	homeDir := filepath.Clean(m.UserHomeDir(username))
	if userBackupDir == homeDir || isStrictSubpath(homeDir, userBackupDir) {
		return nil, fmt.Errorf("%w: backup directory must reside outside home directory", ErrInvalidInput)
	}

	destPath := strings.TrimSpace(req.GetLocalDestPath())
	reportedDestPath := destPath
	if destPath == "" && req.GetS3Target() == nil {
		return nil, fmt.Errorf("%w: local_dest_path or s3_target is required", ErrInvalidInput)
	}
	if destPath != "" {
		resolved, err := m.resolveBackupFilePath(username, destPath)
		if err != nil {
			return nil, err
		}
		destPath = resolved
	} else {
		destPath = filepath.Join(userBackupDir, backupID+".tar.gz.enc")
		reportedDestPath = destPath
	}

	// Ensure /var/lib/hosting-panel/account-backups/<username>/ exists with 0700 root:root.
	if err := os.MkdirAll(filepath.Dir(userBackupDir), 0o755); err != nil {
		return nil, fmt.Errorf("create backup root: %w", err)
	}
	if err := ensureDirWithMode(userBackupDir, 0o700, m.chown, 0, 0); err != nil {
		return nil, fmt.Errorf("ensure user backup dir: %w", err)
	}
	if err := ensureDirWithMode(filepath.Dir(destPath), 0o700, m.chown, 0, 0); err != nil {
		return nil, fmt.Errorf("ensure backup parent dir: %w", err)
	}

	// Dump databases into a root-only 0700 staging dir (cleaned up immediately on exit).
	var dbDumpFiles []stagedDBDump
	if kind == agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_FULL || kind == agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_DATABASES {
		if len(req.GetDatabases()) > 0 {
			dumpStageDir, err := os.MkdirTemp(userBackupDir, ".dbdump-*")
			if err != nil {
				return nil, fmt.Errorf("create db dump staging dir: %w", err)
			}
			defer func() { _ = os.RemoveAll(dumpStageDir) }()
			_ = os.Chmod(dumpStageDir, 0o700)

			for _, dbSpec := range req.GetDatabases() {
				engine, _ := protoToSQLDBEngine(dbSpec.GetEngine())
				dumpPath := filepath.Join(dumpStageDir, string(engine)+"-"+dbSpec.GetDatabaseName()+".sql.gz")
				f, err := os.OpenFile(dumpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
				if err != nil {
					return nil, fmt.Errorf("create db dump file: %w", err)
				}
				dbMgr := m.databaseManagerForSpec(dbSpec)
				dumpErr := dbMgr.DumpDatabase(ctx, engine, dbSpec.GetDatabaseName(), f)
				closeErr := f.Close()
				if dumpErr != nil {
					return nil, sanitizeSecretError(dumpErr, dbSpec.GetPassword(), m.DBConfig.PostgresPassword, m.DBConfig.MySQLPassword)
				}
				if closeErr != nil {
					return nil, closeErr
				}
				dbDumpFiles = append(dbDumpFiles, stagedDBDump{
					Engine:  string(engine),
					DBName:  dbSpec.GetDatabaseName(),
					SrcPath: dumpPath,
				})
			}
		}
	}

	// Stream tar -> gzip -> chunked AES-256-GCM (with AAD) -> temp file + SHA-256.
	tmpFile, err := os.CreateTemp(filepath.Dir(destPath), ".acct-bkp-*.tmp")
	if err != nil {
		return nil, fmt.Errorf("create temp encrypted backup: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return nil, err
	}

	hasher := sha256.New()
	multiDst := io.MultiWriter(tmpFile, hasher)
	aeadWriter, err := platformcrypto.NewStreamAEADWriter(multiDst, req.GetEncryptionKey(), []byte(aad))
	if err != nil {
		_ = tmpFile.Close()
		return nil, err
	}

	gzw, err := gzip.NewWriterLevel(aeadWriter, gzip.DefaultCompression)
	if err != nil {
		_ = tmpFile.Close()
		return nil, err
	}
	gzw.ModTime = time.Unix(0, 0).UTC()
	gzw.OS = 255

	tw := tar.NewWriter(gzw)
	if kind == agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_FULL || kind == agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_HOME {
		if err := archiveUserHomeToTar(ctx, tw, homeDir); err != nil {
			_ = tw.Close()
			_ = gzw.Close()
			_ = tmpFile.Close()
			return nil, err
		}
	}
	if len(dbDumpFiles) > 0 {
		if err := archiveDBDumpsToTar(ctx, tw, dbDumpFiles); err != nil {
			_ = tw.Close()
			_ = gzw.Close()
			_ = tmpFile.Close()
			return nil, err
		}
	}

	if err := tw.Close(); err != nil {
		_ = gzw.Close()
		_ = tmpFile.Close()
		return nil, fmt.Errorf("close backup tar: %w", err)
	}
	if err := gzw.Close(); err != nil {
		_ = tmpFile.Close()
		return nil, fmt.Errorf("close backup gzip: %w", err)
	}
	if err := aeadWriter.Close(); err != nil {
		_ = tmpFile.Close()
		return nil, fmt.Errorf("finalize backup encryption: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return nil, err
	}
	if err := tmpFile.Close(); err != nil {
		return nil, err
	}
	if err := m.chown(tmpPath, 0, 0); err != nil {
		return nil, err
	}

	sizeBytes := aeadWriter.CiphertextBytes()
	shaHex := hex.EncodeToString(hasher.Sum(nil))
	storagePath := reportedDestPath

	if req.GetS3Target() != nil {
		s3Client, err := ops.NewS3Client(s3ConfigFromProto(req.GetS3Target()))
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		objKey := s3ObjectKeyForAccountBackup(req.GetS3Target().GetPrefix(), username, backupID)
		upFile, err := os.Open(tmpPath)
		if err != nil {
			return nil, fmt.Errorf("open temp backup for s3 upload: %w", err)
		}
		_, putErr := s3Client.PutObject(ctx, objKey, upFile, sizeBytes, "application/octet-stream")
		_ = upFile.Close()
		if putErr != nil {
			return nil, fmt.Errorf("upload backup to s3: %w", putErr)
		}
		if req.GetLocalDestPath() == "" {
			storagePath = objKey
		}
	}

	if req.GetLocalDestPath() != "" {
		if err := os.Rename(tmpPath, destPath); err != nil {
			return nil, fmt.Errorf("promote backup file: %w", err)
		}
		cleanupTmp = false
	}

	return &agentv1.RunAccountBackupResponse{
		BackupId:          backupID,
		StoragePath:       storagePath,
		SizeBytes:         sizeBytes,
		Sha256:            shaHex,
		Encrypted:         true,
		AadUsed:           aad,
		CompletedAtUnixMs: time.Now().UTC().UnixMilli(),
	}, nil
}

// RestoreAccountBackup implements the HostingOps RestoreAccountBackup RPC:
// verifies SHA-256 on the pinned file descriptor, authenticates & decrypts using the
// per-account HKDF key and AAD="account:<accountID>:<username>" (returning ErrBackupAuthFailed
// on any cross-account or tampered archive), and restores home files and/or databases safely.
func (m *Manager) RestoreAccountBackup(ctx context.Context, req *agentv1.RestoreAccountBackupRequest) (*agentv1.RestoreAccountBackupResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: request is nil", ErrInvalidInput)
	}
	accountID := strings.TrimSpace(req.GetAccountId())
	username := req.GetUsername()
	if accountID == "" || hasControlChars(accountID) || strings.Contains(accountID, ":") {
		return nil, fmt.Errorf("%w: invalid account_id", ErrInvalidInput)
	}
	if err := ValidateUsername(username); err != nil {
		return nil, err
	}
	if err := ValidateUIDGID(req.GetUid(), req.GetGid()); err != nil {
		return nil, err
	}
	kind := req.GetKind()
	if kind != agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_FULL &&
		kind != agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_HOME &&
		kind != agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_DATABASES {
		return nil, fmt.Errorf("%w: invalid backup kind %v", ErrInvalidInput, kind)
	}
	if len(req.GetEncryptionKey()) != 32 {
		return nil, fmt.Errorf("%w: encryption_key must be exactly 32 bytes", ErrInvalidInput)
	}
	aad, err := validateBackupAADMetadata(accountID, username, req.GetAadMetadata())
	if err != nil {
		return nil, err
	}

	expectedSHA := strings.ToLower(strings.TrimSpace(req.GetExpectedSha256()))
	if !reSHA256Hex64.MatchString(expectedSHA) {
		return nil, fmt.Errorf("%w: expected_sha256 must be a 64-char hex digest", ErrInvalidInput)
	}

	dbSpecByKey := make(map[string]*agentv1.BackupDatabaseSpec, len(req.GetDatabases()))
	for i, dbSpec := range req.GetDatabases() {
		if dbSpec == nil {
			return nil, fmt.Errorf("%w: databases[%d] is nil", ErrInvalidInput, i)
		}
		if err := ValidateUserDBIdentifier(username, dbSpec.GetDatabaseName()); err != nil {
			return nil, fmt.Errorf("databases[%d]: %w", i, err)
		}
		engine, err := protoToSQLDBEngine(dbSpec.GetEngine())
		if err != nil {
			return nil, fmt.Errorf("databases[%d]: %w", i, err)
		}
		dbSpecByKey[string(engine)+"/"+dbSpec.GetDatabaseName()] = dbSpec
	}

	var localArchivePath string
	if req.GetS3Target() != nil {
		userBackupDir := filepath.Clean(m.UserBackupDir(username))
		if err := ensureDirWithMode(userBackupDir, 0o700, m.chown, 0, 0); err != nil {
			return nil, fmt.Errorf("ensure backup dir for s3 download: %w", err)
		}
		tmpDL, err := os.CreateTemp(userBackupDir, ".restore-s3-*.enc")
		if err != nil {
			return nil, err
		}
		localArchivePath = tmpDL.Name()
		defer func() { _ = os.Remove(localArchivePath) }()

		s3Client, err := ops.NewS3Client(s3ConfigFromProto(req.GetS3Target()))
		if err != nil {
			_ = tmpDL.Close()
			return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		objKey := strings.TrimSpace(req.GetStoragePath())
		if objKey == "" {
			objKey = s3ObjectKeyForAccountBackup(req.GetS3Target().GetPrefix(), username, req.GetBackupId())
		}
		rc, _, err := s3Client.GetObject(ctx, objKey)
		if err != nil {
			_ = tmpDL.Close()
			return nil, fmt.Errorf("download backup from s3: %w", err)
		}
		_, copyErr := io.Copy(tmpDL, rc)
		closeRCErr := rc.Close()
		closeFileErr := tmpDL.Close()
		if copyErr != nil {
			return nil, fmt.Errorf("write downloaded s3 backup: %w", copyErr)
		}
		if closeRCErr != nil {
			return nil, closeRCErr
		}
		if closeFileErr != nil {
			return nil, closeFileErr
		}
	} else {
		resolved, err := m.resolveBackupFilePath(username, req.GetStoragePath())
		if err != nil {
			return nil, err
		}
		localArchivePath = resolved
	}

	// Open once (pinned FD) to prevent TOCTOU swaps between SHA-256 verification and decryption.
	f, err := os.Open(localArchivePath)
	if err != nil {
		return nil, fmt.Errorf("open backup archive: %w", err)
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, fmt.Errorf("hash backup archive: %w", err)
	}
	actualSHA := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(actualSHA), []byte(expectedSHA)) != 1 {
		return nil, fmt.Errorf("%w: expected %s, got %s", ops.ErrChecksumMismatch, expectedSHA, actualSHA)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("rewind backup archive: %w", err)
	}

	aeadReader, err := platformcrypto.NewStreamAEADReader(f, req.GetEncryptionKey(), []byte(aad))
	if err != nil {
		if errors.Is(err, platformcrypto.ErrDecryptionFailed) {
			return nil, fmt.Errorf("%w: %v", ErrBackupAuthFailed, err)
		}
		return nil, err
	}

	gzr, err := gzip.NewReader(aeadReader)
	if err != nil {
		if errors.Is(err, platformcrypto.ErrDecryptionFailed) {
			return nil, fmt.Errorf("%w: %v", ErrBackupAuthFailed, err)
		}
		return nil, fmt.Errorf("open backup gzip stream: %w", err)
	}

	homeDir := filepath.Clean(m.UserHomeDir(username))
	if err := ensureDirWithMode(homeDir, 0o711, m.chown, int(req.GetUid()), int(req.GetGid())); err != nil {
		_ = gzr.Close()
		return nil, fmt.Errorf("ensure home dir for restore: %w", err)
	}

	homeRootFD, err := openPinnedHomeRootFD(homeDir)
	if err != nil {
		_ = gzr.Close()
		return nil, fmt.Errorf("pin home dir for restore: %w", err)
	}
	defer func() { _ = unix.Close(homeRootFD) }()

	tr := tar.NewReader(gzr)
	var entryCount int
	var totalBytes int64
	var filesRestored int32
	var dbsRestored int32

	restoreHome := kind == agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_FULL || kind == agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_HOME
	restoreDBs := kind == agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_FULL || kind == agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_DATABASES
	uid := int(req.GetUid())
	gid := int(req.GetGid())

	for {
		if err := ctx.Err(); err != nil {
			_ = gzr.Close()
			return nil, err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			_ = gzr.Close()
			if errors.Is(err, platformcrypto.ErrDecryptionFailed) {
				return nil, fmt.Errorf("%w: %v", ErrBackupAuthFailed, err)
			}
			return nil, fmt.Errorf("read backup tar entry: %w", err)
		}
		if hdr.Typeflag == tar.TypeXGlobalHeader || hdr.Typeflag == tar.TypeXHeader {
			continue
		}
		entryCount++
		if entryCount > maxBackupEntries {
			_ = gzr.Close()
			return nil, fmt.Errorf("%w: archive exceeded max entries (%d)", ErrInvalidInput, maxBackupEntries)
		}

		cleanName, err := sanitizeTarEntryName(hdr.Name)
		if err != nil {
			_ = gzr.Close()
			return nil, err
		}

		switch {
		case cleanName == "home" || strings.HasPrefix(cleanName, "home/"):
			if !restoreHome || cleanName == "home" {
				continue
			}
			rel := strings.TrimPrefix(cleanName, "home/")
			targetPath := filepath.Clean(filepath.Join(homeDir, rel))
			if !isStrictSubpath(homeDir, targetPath) {
				_ = gzr.Close()
				return nil, fmt.Errorf("%w: archive entry %q escapes home directory", ErrInvalidInput, hdr.Name)
			}

			perm := fs.FileMode(hdr.Mode) & fs.ModePerm
			switch hdr.Typeflag {
			case tar.TypeDir:
				dirFD, mkErr := m.mkdirAllBeneathFD(homeRootFD, homeDir, rel, uint32(perm), uid, gid)
				if mkErr != nil {
					_ = gzr.Close()
					return nil, fmt.Errorf("restore dir %s: %w", rel, mkErr)
				}
				chmodErr := unix.Fchmod(dirFD, uint32(perm))
				chownErr := m.fchownFD(dirFD, targetPath, uid, gid)
				_ = unix.Close(dirFD)
				if chmodErr != nil {
					_ = gzr.Close()
					return nil, fmt.Errorf("fchmod dir %s: %w", rel, chmodErr)
				}
				if chownErr != nil {
					_ = gzr.Close()
					return nil, chownErr
				}
			case tar.TypeReg, tar.TypeRegA:
				if hdr.Size < 0 || totalBytes+hdr.Size > maxBackupBytes {
					_ = gzr.Close()
					return nil, fmt.Errorf("%w: archive exceeded byte cap", ErrInvalidInput)
				}

				parentFD := homeRootFD
				closeParent := false
				parentRel := filepath.ToSlash(filepath.Dir(rel))
				if parentRel != "." && parentRel != "" {
					pfd, mkErr := m.mkdirAllBeneathFD(homeRootFD, homeDir, parentRel, 0o755, uid, gid)
					if mkErr != nil {
						_ = gzr.Close()
						return nil, fmt.Errorf("restore parent dir %s: %w", parentRel, mkErr)
					}
					parentFD = pfd
					closeParent = true
				}

				baseName := filepath.Base(rel)
				fileFD, openErr := openNoFollowBeneathFD(parentFD, baseName, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CREAT|unix.O_TRUNC, uint32(perm))
				if closeParent {
					_ = unix.Close(parentFD)
				}
				if openErr != nil {
					_ = gzr.Close()
					if errors.Is(openErr, unix.ENXIO) {
						return nil, fmt.Errorf("%w: restore target %q is not a regular file", ErrInvalidInput, rel)
					}
					return nil, fmt.Errorf("restore file %s: %w", rel, openErr)
				}

				var fst unix.Stat_t
				if statErr := unix.Fstat(fileFD, &fst); statErr != nil || (fst.Mode&unix.S_IFMT) != unix.S_IFREG {
					_ = unix.Close(fileFD)
					_ = gzr.Close()
					return nil, fmt.Errorf("%w: restore target %q is not a regular file", ErrInvalidInput, rel)
				}

				outFile := os.NewFile(uintptr(fileFD), targetPath)
				written, copyErr := io.Copy(outFile, io.LimitReader(tr, hdr.Size))
				if copyErr != nil {
					_ = outFile.Close()
					_ = gzr.Close()
					if errors.Is(copyErr, platformcrypto.ErrDecryptionFailed) {
						return nil, fmt.Errorf("%w: %v", ErrBackupAuthFailed, copyErr)
					}
					return nil, fmt.Errorf("write restored file %s: %w", rel, copyErr)
				}
				// Apply mode and ownership directly on the open FD to eliminate path TOCTOU races.
				if chmodErr := unix.Fchmod(fileFD, uint32(perm)); chmodErr != nil {
					_ = outFile.Close()
					_ = gzr.Close()
					return nil, fmt.Errorf("fchmod restored file %s: %w", rel, chmodErr)
				}
				if chownErr := m.fchownFD(fileFD, targetPath, uid, gid); chownErr != nil {
					_ = outFile.Close()
					_ = gzr.Close()
					return nil, chownErr
				}
				if closeErr := outFile.Close(); closeErr != nil {
					_ = gzr.Close()
					return nil, closeErr
				}
				totalBytes += written
				filesRestored++
			default:
				// Safely skip disallowed special files or untrusted link entries.
				continue
			}

		case strings.HasPrefix(cleanName, "db/"):
			if !restoreDBs || (hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA) {
				continue
			}
			// Format: db/<engine>/<db_name>.sql.gz
			parts := strings.Split(strings.TrimPrefix(cleanName, "db/"), "/")
			if len(parts) != 2 || !strings.HasSuffix(parts[1], ".sql.gz") {
				continue
			}
			engStr := parts[0]
			dbName := strings.TrimSuffix(parts[1], ".sql.gz")
			if err := ValidateUserDBIdentifier(username, dbName); err != nil {
				_ = gzr.Close()
				return nil, fmt.Errorf("archive db entry %q: %w", cleanName, err)
			}
			dbSpec, ok := dbSpecByKey[engStr+"/"+dbName]
			if !ok && len(dbSpecByKey) > 0 {
				continue
			}
			if dbSpec == nil {
				dbSpec = &agentv1.BackupDatabaseSpec{DatabaseName: dbName}
			}
			engine := ops.DBEngine(engStr)
			if err := ops.ValidateDBEngine(engine); err != nil {
				_ = gzr.Close()
				return nil, fmt.Errorf("%w: invalid db engine %q in archive", ErrInvalidInput, engStr)
			}
			dbMgr := m.databaseManagerForSpec(dbSpec)
			if err := dbMgr.RestoreDatabase(ctx, engine, dbName, io.LimitReader(tr, hdr.Size)); err != nil {
				_ = gzr.Close()
				return nil, sanitizeSecretError(err, dbSpec.GetPassword(), m.DBConfig.PostgresPassword, m.DBConfig.MySQLPassword)
			}
			dbsRestored++
		}
	}

	if err := gzr.Close(); err != nil {
		if errors.Is(err, platformcrypto.ErrDecryptionFailed) {
			return nil, fmt.Errorf("%w: %v", ErrBackupAuthFailed, err)
		}
		return nil, fmt.Errorf("verify backup gzip trailer: %w", err)
	}
	if err := aeadReader.VerifyEOF(); err != nil {
		if errors.Is(err, platformcrypto.ErrDecryptionFailed) {
			return nil, fmt.Errorf("%w: %v", ErrBackupAuthFailed, err)
		}
		return nil, err
	}

	return &agentv1.RestoreAccountBackupResponse{
		Restored:          true,
		FilesRestored:     filesRestored,
		DatabasesRestored: dbsRestored,
		CompletedAtUnixMs: time.Now().UTC().UnixMilli(),
		Message:           "account backup restored successfully",
	}, nil
}

// --- Backup Internal Helpers ---

type stagedDBDump struct {
	Engine  string
	DBName  string
	SrcPath string
}

func validateBackupAADMetadata(accountID, username string, meta *agentv1.HostingBackupAAD) (string, error) {
	expectedAAD := BackupArchiveAAD(accountID, username)
	if meta == nil {
		return expectedAAD, nil
	}
	if meta.GetAccountId() != "" && meta.GetAccountId() != accountID {
		return "", fmt.Errorf("%w: aad_metadata.account_id %q does not match %q", ErrInvalidInput, meta.GetAccountId(), accountID)
	}
	if meta.GetUsername() != "" && meta.GetUsername() != username {
		return "", fmt.Errorf("%w: aad_metadata.username %q does not match %q", ErrInvalidInput, meta.GetUsername(), username)
	}
	if meta.GetAad() != "" && meta.GetAad() != expectedAAD {
		return "", fmt.Errorf("%w: aad_metadata.aad %q must equal %q", ErrInvalidInput, meta.GetAad(), expectedAAD)
	}
	expectedInfo := BackupArchiveKeyInfo(accountID)
	if meta.GetHkdfSalt() != "" && meta.GetHkdfSalt() != expectedInfo {
		return "", fmt.Errorf("%w: aad_metadata.hkdf_salt %q must equal %q", ErrInvalidInput, meta.GetHkdfSalt(), expectedInfo)
	}
	return expectedAAD, nil
}

func (m *Manager) resolveBackupFilePath(username, target string) (string, error) {
	if err := validateSafeAbsolutePath(target); err != nil {
		return "", err
	}
	userBackupDir := filepath.Clean(m.UserBackupDir(username))
	homeDir := filepath.Clean(m.UserHomeDir(username))
	cleanTarget := filepath.Clean(target)
	if cleanTarget != target {
		return "", fmt.Errorf("%w: backup path %q must be a clean absolute path", ErrInvalidInput, target)
	}
	canonicalPrefix := filepath.Clean(DefaultBackupRoot) + "/" + username + "/"
	if m.backupRoot() != filepath.Clean(DefaultBackupRoot) &&
		strings.HasPrefix(cleanTarget, canonicalPrefix) &&
		len(cleanTarget) > len(canonicalPrefix) {
		rel := strings.TrimPrefix(cleanTarget, canonicalPrefix)
		cleanTarget = filepath.Clean(filepath.Join(userBackupDir, rel))
	}
	if cleanTarget == homeDir || isStrictSubpath(homeDir, cleanTarget) {
		return "", fmt.Errorf("%w: backup path %q must never reside inside /home/%s", ErrInvalidInput, target, username)
	}
	if !isStrictSubpath(userBackupDir, cleanTarget) {
		return "", fmt.Errorf("%w: backup path %q must reside strictly beneath %q", ErrInvalidInput, target, userBackupDir)
	}
	if err := verifyPathWithinHomeNoSymlinkEscape(userBackupDir, cleanTarget); err != nil {
		return "", err
	}
	return cleanTarget, nil
}

func (m *Manager) databaseManagerForSpec(spec *agentv1.BackupDatabaseSpec) *ops.DatabaseManager {
	cfg := m.DBConfig
	if spec != nil {
		if spec.GetHost() != "" {
			cfg.PostgresHost = spec.GetHost()
			cfg.MySQLHost = spec.GetHost()
		}
		if spec.GetPort() > 0 {
			cfg.PostgresPort = int(spec.GetPort())
			cfg.MySQLPort = int(spec.GetPort())
		}
		if spec.GetUsername() != "" {
			cfg.PostgresAdmin = spec.GetUsername()
			cfg.MySQLAdmin = spec.GetUsername()
		}
		if spec.GetPassword() != "" {
			cfg.PostgresPassword = spec.GetPassword()
			cfg.MySQLPassword = spec.GetPassword()
		}
	}
	return ops.NewDatabaseManager(m.runner(), cfg)
}

func s3ConfigFromProto(t *agentv1.BackupS3Target) ops.S3Config {
	if t == nil {
		return ops.S3Config{}
	}
	return ops.S3Config{
		Endpoint:        t.GetEndpoint(),
		Bucket:          t.GetBucket(),
		Region:          t.GetRegion(),
		AccessKeyID:     t.GetAccessKeyId(),
		SecretAccessKey: t.GetSecretAccessKey(),
		UsePathStyle:    t.GetForcePathStyle(),
	}
}

func s3ObjectKeyForAccountBackup(prefix, username, backupID string) string {
	p := strings.Trim(strings.TrimSpace(prefix), "/")
	name := username + "/" + backupID + ".tar.gz.enc"
	if p == "" {
		return name
	}
	return p + "/" + name
}

func openPinnedHomeRootFD(homeDir string) (int, error) {
	cleanHome := filepath.Clean(homeDir)
	fd, err := unix.Open(cleanHome, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			return -1, fmt.Errorf("%w: home directory %q must not be a symlink", ErrInvalidInput, cleanHome)
		}
		return -1, err
	}
	return fd, nil
}

// openNoFollowBeneathFD opens a single path component strictly beneath parentFD using
// Linux openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS) with O_NOFOLLOW, falling back to
// openat(O_NOFOLLOW) if openat2 is unavailable.
func openNoFollowBeneathFD(parentFD int, name string, flags int, mode uint32) (int, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
		return -1, fmt.Errorf("%w: invalid path segment %q", ErrInvalidInput, name)
	}
	openFlags := flags | unix.O_NOFOLLOW | unix.O_CLOEXEC
	var howMode uint64
	if openFlags&unix.O_CREAT != 0 {
		howMode = uint64(mode & 0o777)
	}
	how := &unix.OpenHow{
		Flags:   uint64(openFlags),
		Mode:    howMode,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	}
	fd, err := unix.Openat2(parentFD, name, how)
	if err != nil {
		if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) {
			fd, err = unix.Openat(parentFD, name, openFlags, uint32(howMode))
		}
	}
	if err != nil {
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.EXDEV) {
			return -1, fmt.Errorf("%w: symlink traversal forbidden at %q", ErrInvalidInput, name)
		}
		if errors.Is(err, unix.ENOTDIR) {
			var st unix.Stat_t
			if statErr := unix.Fstatat(parentFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); statErr == nil && (st.Mode&unix.S_IFMT) == unix.S_IFLNK {
				return -1, fmt.Errorf("%w: symlink traversal forbidden at %q", ErrInvalidInput, name)
			}
		}
		return -1, err
	}
	return fd, nil
}

func (m *Manager) fchownFD(fd int, logicalPath string, uid, gid int) error {
	if m.SkipChown {
		return nil
	}
	if m.ChownFunc != nil {
		return m.ChownFunc(logicalPath, uid, gid)
	}
	if os.Geteuid() != 0 {
		return nil
	}
	return unix.Fchown(fd, uid, gid)
}

// mkdirAllBeneathFD walks and creates every missing directory segment under rootFD using
// mkdirat + openat2/openat(O_NOFOLLOW|O_DIRECTORY), chowning and chmoding EVERY newly
// created intermediate directory on its open FD without modifying pre-existing directories.
func (m *Manager) mkdirAllBeneathFD(rootFD int, homeDir, relDir string, perm uint32, uid, gid int) (int, error) {
	parts := strings.Split(filepath.ToSlash(relDir), "/")
	curFD := rootFD
	closeCur := false
	curLogical := filepath.Clean(homeDir)

	cleanup := func() {
		if closeCur && curFD >= 0 {
			_ = unix.Close(curFD)
		}
	}

	for _, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			cleanup()
			return -1, fmt.Errorf("%w: path traversal segment in %q", ErrInvalidInput, relDir)
		}
		curLogical = filepath.Join(curLogical, seg)

		created := false
		if err := unix.Mkdirat(curFD, seg, perm&0o777); err == nil {
			created = true
		} else if !errors.Is(err, unix.EEXIST) {
			cleanup()
			return -1, err
		}

		nextFD, err := openNoFollowBeneathFD(curFD, seg, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if err != nil {
			cleanup()
			return -1, err
		}

		if created {
			if err := unix.Fchmod(nextFD, perm&0o777); err != nil {
				_ = unix.Close(nextFD)
				cleanup()
				return -1, err
			}
			if err := m.fchownFD(nextFD, curLogical, uid, gid); err != nil {
				_ = unix.Close(nextFD)
				cleanup()
				return -1, err
			}
		}

		if closeCur {
			_ = unix.Close(curFD)
		}
		curFD = nextFD
		closeCur = true
	}

	if !closeCur {
		dupFD, err := unix.FcntlInt(uintptr(rootFD), unix.F_DUPFD_CLOEXEC, 0)
		if err != nil {
			return -1, err
		}
		return dupFD, nil
	}
	return curFD, nil
}

// archiveUserHomeToTar recursively archives homeDir exclusively through pinned O_DIRECTORY
// file descriptors and O_NOFOLLOW/openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS) opens with
// fstat verification on the open FD, skipping all symlinks safely without dereferencing them.
func archiveUserHomeToTar(ctx context.Context, tw *tar.Writer, homeDir string) error {
	cleanHome := filepath.Clean(homeDir)
	homeRootFD, err := openPinnedHomeRootFD(cleanHome)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("open home dir %s: %w", cleanHome, err)
	}
	defer func() { _ = unix.Close(homeRootFD) }()

	fixedTime := time.Unix(0, 0).UTC()
	if err := tw.WriteHeader(&tar.Header{
		Typeflag: tar.TypeDir,
		Name:     "home/",
		Mode:     0o711,
		ModTime:  fixedTime,
		Format:   tar.FormatUSTAR,
	}); err != nil {
		return err
	}

	return walkPinnedDirToTar(ctx, tw, homeRootFD, "", fixedTime)
}

func walkPinnedDirToTar(ctx context.Context, tw *tar.Writer, dirFD int, relPrefix string, fixedTime time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dupFD, err := unix.FcntlInt(uintptr(dirFD), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("dup dir fd: %w", err)
	}
	dirFile := os.NewFile(uintptr(dupFD), relPrefix)
	names, readErr := dirFile.Readdirnames(-1)
	_ = dirFile.Close()
	if readErr != nil {
		return fmt.Errorf("readdir %q: %w", relPrefix, readErr)
	}
	sort.Strings(names)

	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		if name == "." || name == ".." {
			continue
		}

		var st unix.Stat_t
		if err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return fmt.Errorf("fstatat %q: %w", name, err)
		}

		rel := name
		if relPrefix != "" {
			rel = relPrefix + "/" + name
		}
		tarName := "home/" + rel
		fileType := st.Mode & unix.S_IFMT

		switch fileType {
		case unix.S_IFLNK:
			// Never dereference symlinks; safely skip dangling or external symlinks (e.g. node_modules, venv).
			continue

		case unix.S_IFDIR:
			childFD, openErr := openNoFollowBeneathFD(dirFD, name, unix.O_RDONLY|unix.O_DIRECTORY, 0)
			if openErr != nil {
				if errors.Is(openErr, unix.ENOENT) || errors.Is(openErr, ErrInvalidInput) {
					continue
				}
				return fmt.Errorf("open subdir %q: %w", rel, openErr)
			}
			var dst unix.Stat_t
			if statErr := unix.Fstat(childFD, &dst); statErr != nil || (dst.Mode&unix.S_IFMT) != unix.S_IFDIR {
				_ = unix.Close(childFD)
				continue
			}
			hdrErr := tw.WriteHeader(&tar.Header{
				Typeflag: tar.TypeDir,
				Name:     tarName + "/",
				Mode:     int64(fs.FileMode(dst.Mode) & fs.ModePerm),
				ModTime:  fixedTime,
				Format:   tar.FormatPAX,
			})
			if hdrErr != nil {
				_ = unix.Close(childFD)
				return hdrErr
			}
			walkErr := walkPinnedDirToTar(ctx, tw, childFD, rel, fixedTime)
			_ = unix.Close(childFD)
			if walkErr != nil {
				return walkErr
			}

		case unix.S_IFREG:
			fileFD, openErr := openNoFollowBeneathFD(dirFD, name, unix.O_RDONLY|unix.O_NONBLOCK, 0)
			if openErr != nil {
				if errors.Is(openErr, unix.ENOENT) || errors.Is(openErr, ErrInvalidInput) || errors.Is(openErr, unix.ENXIO) {
					// File disappeared or was raced into a symlink/FIFO: never follow or block on it.
					continue
				}
				return fmt.Errorf("open file %q: %w", rel, openErr)
			}
			var fst unix.Stat_t
			if statErr := unix.Fstat(fileFD, &fst); statErr != nil || (fst.Mode&unix.S_IFMT) != unix.S_IFREG {
				_ = unix.Close(fileFD)
				continue
			}
			f := os.NewFile(uintptr(fileFD), rel)
			if err := tw.WriteHeader(&tar.Header{
				Typeflag: tar.TypeReg,
				Name:     tarName,
				Size:     fst.Size,
				Mode:     int64(fs.FileMode(fst.Mode) & fs.ModePerm),
				ModTime:  fixedTime,
				Format:   tar.FormatPAX,
			}); err != nil {
				_ = f.Close()
				return err
			}
			_, copyErr := io.Copy(tw, io.LimitReader(f, fst.Size))
			closeErr := f.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}

		default:
			// Skip special files (sockets/FIFOs/devices) safely.
			continue
		}
	}
	return nil
}

func archiveDBDumpsToTar(ctx context.Context, tw *tar.Writer, dumps []stagedDBDump) error {
	sort.Slice(dumps, func(i, j int) bool {
		if dumps[i].Engine != dumps[j].Engine {
			return dumps[i].Engine < dumps[j].Engine
		}
		return dumps[i].DBName < dumps[j].DBName
	})
	fixedTime := time.Unix(0, 0).UTC()
	for _, d := range dumps {
		if err := ctx.Err(); err != nil {
			return err
		}
		fi, err := os.Stat(d.SrcPath)
		if err != nil {
			return err
		}
		tarName := "db/" + d.Engine + "/" + d.DBName + ".sql.gz"
		if err := tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeReg,
			Name:     tarName,
			Size:     fi.Size(),
			Mode:     0o600,
			ModTime:  fixedTime,
			Format:   tar.FormatPAX,
		}); err != nil {
			return err
		}
		f, err := os.Open(d.SrcPath)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(tw, io.LimitReader(f, fi.Size()))
		closeErr := f.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}

func sanitizeTarEntryName(raw string) (string, error) {
	if raw == "" || hasControlChars(raw) || strings.Contains(raw, "\\") || strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("%w: unsafe archive entry path %q", ErrInvalidInput, raw)
	}
	trimmed := strings.TrimSuffix(raw, "/")
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: archive entry path traversal %q", ErrInvalidInput, raw)
		}
	}
	cleaned := filepath.ToSlash(filepath.Clean(trimmed))
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("%w: unsafe archive entry path %q", ErrInvalidInput, raw)
	}
	return cleaned, nil
}

// --- HostingOps RPC Implementations for FTP, Cron & Encrypted Backup Streaming ---

const backupStreamChunkBytes = 64 * 1024 // 64 KiB chunks

// ManageHostingFTPAccount implements the HostingOps ManageHostingFTPAccount RPC,
// delegating strictly to SyncUserFTPAccount / RemoveUserFTPAccount.
func (m *Manager) ManageHostingFTPAccount(ctx context.Context, req *agentv1.ManageHostingFTPAccountRequest) (*agentv1.ManageHostingFTPAccountResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: request is nil", ErrInvalidInput)
	}
	if req.GetRemove() {
		if err := m.RemoveUserFTPAccount(ctx, req.GetUsername(), req.GetLogin()); err != nil {
			return nil, err
		}
		return &agentv1.ManageHostingFTPAccountResponse{
			Login:   req.GetLogin(),
			Removed: true,
		}, nil
	}
	jailedDir, err := m.SyncUserFTPAccount(ctx, FTPSubAccountSpec{
		Username:     req.GetUsername(),
		UID:          req.GetUid(),
		GID:          req.GetGid(),
		Login:        req.GetLogin(),
		HomeRelpath:  req.GetHomeRelpath(),
		PasswordHash: req.GetPasswordHash(),
		Suspended:    req.GetSuspended(),
	})
	if err != nil {
		return nil, err
	}
	return &agentv1.ManageHostingFTPAccountResponse{
		Login:         req.GetLogin(),
		JailedHomeDir: jailedDir,
		Applied:       true,
	}, nil
}

// ManageHostingCronJob implements the HostingOps ManageHostingCronJob RPC,
// delegating strictly to ApplyUserCronJob / RemoveUserCronJob.
func (m *Manager) ManageHostingCronJob(ctx context.Context, req *agentv1.ManageHostingCronJobRequest) (*agentv1.ManageHostingCronJobResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: request is nil", ErrInvalidInput)
	}
	if req.GetRemove() {
		if err := m.RemoveUserCronJob(ctx, req.GetUsername(), req.GetJobId()); err != nil {
			return nil, err
		}
		return &agentv1.ManageHostingCronJobResponse{
			Removed: true,
		}, nil
	}
	svcName, tmrName, err := m.ApplyUserCronJob(ctx, UserCronJobSpec{
		Username:    req.GetUsername(),
		UID:         req.GetUid(),
		GID:         req.GetGid(),
		JobID:       req.GetJobId(),
		Name:        req.GetName(),
		Schedule:    req.GetSchedule(),
		CommandArgv: req.GetCommandArgv(),
		Enabled:     req.GetEnabled(),
	})
	if err != nil {
		return nil, err
	}
	return &agentv1.ManageHostingCronJobResponse{
		ServiceUnitName: svcName,
		TimerUnitName:   tmrName,
		Applied:         true,
	}, nil
}

// StreamAccountBackup implements the HostingOps StreamAccountBackup RPC, opening an
// encrypted backup archive strictly beneath the user's backup directory via O_NOFOLLOW
// and symlink-escape verification and streaming 64 KiB chunks to emit.
func (m *Manager) StreamAccountBackup(ctx context.Context, req *agentv1.StreamAccountBackupRequest, emit func(*agentv1.StreamAccountBackupChunk) error) error {
	if req == nil {
		return fmt.Errorf("%w: request is nil", ErrInvalidInput)
	}
	if emit == nil {
		return fmt.Errorf("%w: chunk emitter is required", ErrInvalidInput)
	}
	username := req.GetUsername()
	if err := ValidateUsername(username); err != nil {
		return err
	}

	rawPath := req.GetStoragePath()
	if err := validateSafeAbsolutePath(rawPath); err != nil {
		return err
	}
	cleanTarget := filepath.Clean(rawPath)
	if cleanTarget != rawPath {
		return fmt.Errorf("%w: backup storage_path %q must be a clean absolute path", ErrInvalidInput, rawPath)
	}

	userBackupDir := filepath.Clean(m.UserBackupDir(username))
	canonicalPrefix := filepath.Clean(DefaultBackupRoot) + "/" + username + "/"
	configuredPrefix := userBackupDir + "/"

	var relPath string
	switch {
	case strings.HasPrefix(cleanTarget, configuredPrefix) && len(cleanTarget) > len(configuredPrefix):
		relPath = strings.TrimPrefix(cleanTarget, configuredPrefix)
	case m.backupRoot() != filepath.Clean(DefaultBackupRoot) && strings.HasPrefix(cleanTarget, canonicalPrefix) && len(cleanTarget) > len(canonicalPrefix):
		// Map canonical /var/lib/hosting-panel/account-backups/<username>/<rel> to the
		// node-agent's configured BackupRoot (e.g. custom root or test TempDir) safely.
		relPath = strings.TrimPrefix(cleanTarget, canonicalPrefix)
	default:
		return fmt.Errorf("%w: backup storage_path %q must reside strictly beneath %q", ErrInvalidInput, rawPath, canonicalPrefix)
	}

	resolvedTarget := filepath.Clean(filepath.Join(userBackupDir, relPath))
	if !isStrictSubpath(userBackupDir, resolvedTarget) {
		return fmt.Errorf("%w: backup storage_path %q escapes user backup root", ErrInvalidInput, rawPath)
	}
	if err := verifyPathWithinHomeNoSymlinkEscape(userBackupDir, resolvedTarget); err != nil {
		return err
	}

	rootFD, err := openPinnedHomeRootFD(userBackupDir)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(rootFD) }()

	segs := strings.Split(filepath.ToSlash(relPath), "/")
	parentFD := rootFD
	closeParent := false
	for _, seg := range segs[:len(segs)-1] {
		nextFD, openErr := openNoFollowBeneathFD(parentFD, seg, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if closeParent {
			_ = unix.Close(parentFD)
		}
		if openErr != nil {
			return openErr
		}
		parentFD = nextFD
		closeParent = true
	}

	leaf := segs[len(segs)-1]
	fileFD, openErr := openNoFollowBeneathFD(parentFD, leaf, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if closeParent {
		_ = unix.Close(parentFD)
	}
	if openErr != nil {
		return openErr
	}

	var st unix.Stat_t
	if statErr := unix.Fstat(fileFD, &st); statErr != nil {
		_ = unix.Close(fileFD)
		return statErr
	}
	if (st.Mode & unix.S_IFMT) != unix.S_IFREG {
		_ = unix.Close(fileFD)
		return fmt.Errorf("%w: backup archive %q is not a regular file", ErrInvalidInput, rawPath)
	}

	f := os.NewFile(uintptr(fileFD), resolvedTarget)
	defer func() { _ = f.Close() }()

	buf := make([]byte, backupStreamChunkBytes)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, rerr := f.Read(buf)
		if n > 0 {
			chunkData := make([]byte, n)
			copy(chunkData, buf[:n])
			eof := errors.Is(rerr, io.EOF)
			if sendErr := emit(&agentv1.StreamAccountBackupChunk{
				Data: chunkData,
				Eof:  eof,
			}); sendErr != nil {
				return sendErr
			}
			if eof {
				return nil
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return emit(&agentv1.StreamAccountBackupChunk{Eof: true})
			}
			return rerr
		}
	}
}
