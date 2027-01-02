package hosting

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const systemUIDCutoff = 1000

// RenderVirtualizedPasswd filters /etc/passwd lines to keep ONLY system accounts (UID < 1000)
// and the target hosting user, hiding all sibling hosting accounts and regular users.
func RenderVirtualizedPasswd(entries []passwdEntry, username string, uid, gid int32, homeDir, shellPath string) (string, map[string]struct{}, error) {
	if err := ValidateUsername(username); err != nil {
		return "", nil, err
	}
	if err := ValidateUIDGID(uid, gid); err != nil {
		return "", nil, err
	}

	allowedUsers := make(map[string]struct{}, len(entries)+1)
	var b strings.Builder
	foundTarget := false

	for _, e := range entries {
		if e.UID < systemUIDCutoff || e.Name == username {
			b.WriteString(e.Raw)
			b.WriteByte('\n')
			allowedUsers[e.Name] = struct{}{}
			if e.Name == username {
				foundTarget = true
			}
		}
	}

	if !foundTarget {
		if strings.TrimSpace(homeDir) == "" {
			homeDir = filepath.Join(DefaultHomeRoot, username)
		}
		if strings.TrimSpace(shellPath) == "" {
			shellPath = DefaultHoistCageBinary
		}
		b.WriteString(fmt.Sprintf("%s:x:%d:%d:Hoist Account %s:%s:%s\n", username, uid, gid, username, homeDir, shellPath))
		allowedUsers[username] = struct{}{}
	}

	return b.String(), allowedUsers, nil
}

// RenderVirtualizedGroup filters /etc/group lines to keep ONLY system groups (GID < 1000)
// and the target hosting user's primary group, stripping any non-allowed member usernames
// so sibling hosting users cannot be enumerated through group membership lists.
func RenderVirtualizedGroup(entries []groupEntry, username string, gid int32, allowedUsers map[string]struct{}) (string, error) {
	if err := ValidateUsername(username); err != nil {
		return "", err
	}
	if err := ValidateUID(gid); err != nil {
		return "", err
	}

	var b strings.Builder
	foundTarget := false

	for _, e := range entries {
		if e.GID >= systemUIDCutoff && e.Name != username {
			continue
		}
		filteredMembers := make([]string, 0, len(e.Members))
		for _, member := range e.Members {
			if _, ok := allowedUsers[member]; ok {
				filteredMembers = append(filteredMembers, member)
			}
		}
		b.WriteString(fmt.Sprintf("%s:x:%d:%s\n", e.Name, e.GID, strings.Join(filteredMembers, ",")))
		if e.Name == username {
			foundTarget = true
		}
	}

	if !foundTarget {
		b.WriteString(fmt.Sprintf("%s:x:%d:\n", username, gid))
	}

	return b.String(), nil
}

// SyncUserCage generates and atomically writes /var/lib/hosting-panel/cages/<username>/{passwd,group}
// with mode 0644 (root:root) so hoist-cage can bind-mount them read-only over /etc/passwd and /etc/group.
func (m *Manager) SyncUserCage(username string, uid, gid int32) (string, error) {
	if err := ValidateUsername(username); err != nil {
		return "", err
	}
	if err := ValidateUIDGID(uid, gid); err != nil {
		return "", err
	}

	passwdEntries, err := parsePasswdFile(m.passwdPath())
	if err != nil && !os.IsNotExist(err) {
		return "", fmt.Errorf("read passwd %s: %w", m.passwdPath(), err)
	}
	groupEntries, err := parseGroupFile(m.groupPath())
	if err != nil && !os.IsNotExist(err) {
		return "", fmt.Errorf("read group %s: %w", m.groupPath(), err)
	}

	passwdContent, allowedUsers, err := RenderVirtualizedPasswd(
		passwdEntries,
		username,
		uid,
		gid,
		m.UserHomeDir(username),
		m.hoistCageBinary(),
	)
	if err != nil {
		return "", err
	}
	groupContent, err := RenderVirtualizedGroup(groupEntries, username, gid, allowedUsers)
	if err != nil {
		return "", err
	}

	cageDir := m.UserCageDir(username)
	if err := ensureDirWithMode(cageDir, 0o755, m.chown, 0, 0); err != nil {
		return "", fmt.Errorf("ensure cage dir %s: %w", cageDir, err)
	}

	passwdDest := filepath.Join(cageDir, "passwd")
	if err := writeFileAtomic(passwdDest, []byte(passwdContent), 0o644, m.chown, 0, 0); err != nil {
		return "", fmt.Errorf("write virtualized passwd: %w", err)
	}

	groupDest := filepath.Join(cageDir, "group")
	if err := writeFileAtomic(groupDest, []byte(groupContent), 0o644, m.chown, 0, 0); err != nil {
		return "", fmt.Errorf("write virtualized group: %w", err)
	}

	return cageDir, nil
}

// BuildHoistCageArgv builds the strict argv slice for executing command inside Bubblewrap (`bwrap`)
// with mount/PID/IPC/UTS namespaces, virtualized /etc/passwd & /etc/group, isolated /home/<username>,
// and quota-counted private /tmp & /var/tmp.
func (m *Manager) BuildHoistCageArgv(username, workDir string, command []string) ([]string, error) {
	if err := ValidateUsername(username); err != nil {
		return nil, err
	}
	if len(command) == 0 {
		return nil, fmt.Errorf("%w: cage command argv must not be empty", ErrInvalidInput)
	}
	for i, arg := range command {
		if strings.ContainsRune(arg, '\x00') {
			return nil, fmt.Errorf("%w: command[%d] contains NUL byte", ErrInvalidInput, i)
		}
	}

	homeDir := m.UserHomeDir(username)
	tmpDir := filepath.Join(homeDir, "tmp")
	cageDir := m.UserCageDir(username)

	if strings.TrimSpace(workDir) == "" {
		workDir = homeDir
	} else {
		if err := validateSafeAbsolutePath(workDir); err != nil {
			return nil, err
		}
		cleanWork := filepath.Clean(workDir)
		cleanHome := filepath.Clean(homeDir)
		if cleanWork != cleanHome && !strings.HasPrefix(cleanWork, cleanHome+string(os.PathSeparator)) {
			return nil, fmt.Errorf("%w: workDir %q escapes user home %q", ErrInvalidInput, workDir, homeDir)
		}
		workDir = cleanWork
	}

	bwrapBin := m.binaryOrDefault(m.BwrapBinary, DefaultBwrapBinary)
	args := []string{
		bwrapBin,
		"--unshare-user-try",
		"--unshare-pid",
		"--unshare-ipc",
		"--unshare-uts",
		"--die-with-parent",
		"--new-session",
		"--proc", "/proc",
		"--dev", "/dev",
		"--ro-bind", "/usr", "/usr",
		"--ro-bind-try", "/bin", "/bin",
		"--ro-bind-try", "/lib", "/lib",
		"--ro-bind-try", "/lib64", "/lib64",
		"--ro-bind-try", "/opt/runtimes", "/opt/runtimes",
		"--ro-bind-try", "/etc/resolv.conf", "/etc/resolv.conf",
		"--ro-bind-try", "/etc/hosts", "/etc/hosts",
		"--ro-bind-try", "/etc/ssl/certs", "/etc/ssl/certs",
		"--ro-bind-try", "/etc/localtime", "/etc/localtime",
		"--ro-bind-try", "/etc/nsswitch.conf", "/etc/nsswitch.conf",
		"--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache",
		"--ro-bind", filepath.Join(cageDir, "passwd"), "/etc/passwd",
		"--ro-bind", filepath.Join(cageDir, "group"), "/etc/group",
		"--tmpfs", "/home",
		"--bind", homeDir, homeDir,
		"--bind", tmpDir, "/tmp",
		"--bind", tmpDir, "/var/tmp",
		"--chdir", workDir,
		"--setenv", "HOME", homeDir,
		"--setenv", "USER", username,
		"--setenv", "TMPDIR", "/tmp",
		"--",
	}
	args = append(args, command...)
	return args, nil
}
