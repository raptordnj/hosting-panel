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
	entries, err := readFTPAuthUserFile(authPath)
	if err != nil {
		return "", err
	}

	ownerGecos := "hoist-user-" + spec.Username
	if existing, exists := entries[spec.Login]; exists && existing.Gecos != ownerGecos {
		return "", fmt.Errorf("%w: ftp login %q is owned by another user", ErrInvalidInput, spec.Login)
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
		return "", fmt.Errorf("write ftp auth file %s: %w", authPath, err)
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
	if destPath == "" && req.GetS3Target() == nil {
		return nil, fmt.Errorf("%w: local_dest_path or s3_target is required", ErrInvalidInput)
	}
	if destPath != "" {
		if err := m.validateBackupFilePath(username, destPath); err != nil {
			return nil, err
		}
		destPath = filepath.Clean(destPath)
	} else {
		destPath = filepath.Join(userBackupDir, backupID+".tar.gz.enc")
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
	storagePath := destPath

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
		if err := m.validateBackupFilePath(username, req.GetStoragePath()); err != nil {
			return nil, err
		}
		localArchivePath = filepath.Clean(req.GetStoragePath())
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

	tr := tar.NewReader(gzr)
	var entryCount int
	var totalBytes int64
	var filesRestored int32
	var dbsRestored int32

	restoreHome := kind == agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_FULL || kind == agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_HOME
	restoreDBs := kind == agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_FULL || kind == agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_DATABASES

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
			if err := verifyPathWithinHomeNoSymlinkEscape(homeDir, filepath.Dir(targetPath)); err != nil {
				_ = gzr.Close()
				return nil, err
			}

			perm := fs.FileMode(hdr.Mode) & fs.ModePerm
			switch hdr.Typeflag {
			case tar.TypeDir:
				if err := os.MkdirAll(targetPath, perm); err != nil {
					_ = gzr.Close()
					return nil, fmt.Errorf("restore dir %s: %w", rel, err)
				}
				_ = os.Chmod(targetPath, perm)
				if err := m.chown(targetPath, int(req.GetUid()), int(req.GetGid())); err != nil {
					_ = gzr.Close()
					return nil, err
				}
			case tar.TypeReg, tar.TypeRegA:
				if hdr.Size < 0 || totalBytes+hdr.Size > maxBackupBytes {
					_ = gzr.Close()
					return nil, fmt.Errorf("%w: archive exceeded byte cap", ErrInvalidInput)
				}
				if err := os.MkdirAll(filepath.Dir(targetPath), 0o755); err != nil {
					_ = gzr.Close()
					return nil, err
				}
				if err := verifyPathWithinHomeNoSymlinkEscape(homeDir, targetPath); err != nil {
					_ = gzr.Close()
					return nil, err
				}
				outFile, err := os.OpenFile(targetPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
				if err != nil {
					_ = gzr.Close()
					return nil, fmt.Errorf("restore file %s: %w", rel, err)
				}
				written, copyErr := io.Copy(outFile, io.LimitReader(tr, hdr.Size))
				closeErr := outFile.Close()
				if copyErr != nil {
					_ = gzr.Close()
					if errors.Is(copyErr, platformcrypto.ErrDecryptionFailed) {
						return nil, fmt.Errorf("%w: %v", ErrBackupAuthFailed, copyErr)
					}
					return nil, fmt.Errorf("write restored file %s: %w", rel, copyErr)
				}
				if closeErr != nil {
					_ = gzr.Close()
					return nil, closeErr
				}
				_ = os.Chmod(targetPath, perm)
				if err := m.chown(targetPath, int(req.GetUid()), int(req.GetGid())); err != nil {
					_ = gzr.Close()
					return nil, err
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

func (m *Manager) validateBackupFilePath(username, target string) error {
	if err := validateSafeAbsolutePath(target); err != nil {
		return err
	}
	userBackupDir := filepath.Clean(m.UserBackupDir(username))
	homeDir := filepath.Clean(m.UserHomeDir(username))
	cleanTarget := filepath.Clean(target)
	if cleanTarget == homeDir || isStrictSubpath(homeDir, cleanTarget) {
		return fmt.Errorf("%w: backup path %q must never reside inside /home/%s", ErrInvalidInput, target, username)
	}
	if !isStrictSubpath(userBackupDir, cleanTarget) {
		return fmt.Errorf("%w: backup path %q must reside strictly beneath %q", ErrInvalidInput, target, userBackupDir)
	}
	return verifyPathWithinHomeNoSymlinkEscape(userBackupDir, cleanTarget)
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

func archiveUserHomeToTar(ctx context.Context, tw *tar.Writer, homeDir string) error {
	cleanHome := filepath.Clean(homeDir)
	info, err := os.Stat(cleanHome)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("stat home dir %s: %w", cleanHome, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: home dir %q is not a directory", ErrInvalidInput, cleanHome)
	}
	realHome, err := filepath.EvalSymlinks(cleanHome)
	if err != nil {
		return fmt.Errorf("eval symlinks home dir: %w", err)
	}

	type item struct {
		rel  string
		full string
	}
	var items []item
	if err := filepath.WalkDir(realHome, func(p string, _ fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if p == realHome {
			return nil
		}
		rel, err := filepath.Rel(realHome, p)
		if err != nil {
			return err
		}
		items = append(items, item{rel: filepath.ToSlash(rel), full: p})
		return nil
	}); err != nil {
		return fmt.Errorf("walk home dir: %w", err)
	}

	sort.Slice(items, func(i, j int) bool { return items[i].rel < items[j].rel })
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

	for _, it := range items {
		fi, err := os.Lstat(it.full)
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			// Verify symlink stays inside realHome before skipping/handling safely.
			resolved, evalErr := filepath.EvalSymlinks(it.full)
			if evalErr != nil || (resolved != realHome && !isStrictSubpath(realHome, resolved)) {
				return fmt.Errorf("%w: symlink %q escapes home directory", ErrInvalidInput, it.rel)
			}
			continue
		}
		tarName := "home/" + it.rel
		mode := int64(fi.Mode().Perm())
		switch {
		case fi.IsDir():
			if err := tw.WriteHeader(&tar.Header{
				Typeflag: tar.TypeDir,
				Name:     tarName + "/",
				Mode:     mode,
				ModTime:  fixedTime,
				Format:   tar.FormatPAX,
			}); err != nil {
				return err
			}
		case fi.Mode().IsRegular():
			if err := tw.WriteHeader(&tar.Header{
				Typeflag: tar.TypeReg,
				Name:     tarName,
				Size:     fi.Size(),
				Mode:     mode,
				ModTime:  fixedTime,
				Format:   tar.FormatPAX,
			}); err != nil {
				return err
			}
			f, err := os.Open(it.full)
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
