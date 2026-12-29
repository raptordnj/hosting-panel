package linux

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	agentexec "github.com/hosting-panel/hosting-panel/internal/agent/exec"
)

// SELinuxMode represents the detected kernel SELinux enforcement mode.
type SELinuxMode string

const (
	SELinuxEnforcing  SELinuxMode = "enforcing"
	SELinuxPermissive SELinuxMode = "permissive"
	SELinuxDisabled   SELinuxMode = "disabled"
	SELinuxUnknown    SELinuxMode = "unknown"
)

// SELinuxAdapter detects RHEL/Rocky SELinux state and idempotently applies
// required booleans and fcontext/restorecon labels via argv-only commands.
type SELinuxAdapter struct {
	Runner          agentexec.Runner
	EnforceFilePath string
	OSReleasePath   string
}

// NewSELinuxAdapter returns an SELinuxAdapter using standard Linux sysfs/os-release paths.
func NewSELinuxAdapter(runner agentexec.Runner) *SELinuxAdapter {
	return &SELinuxAdapter{
		Runner:          runner,
		EnforceFilePath: "/sys/fs/selinux/enforce",
		OSReleasePath:   "/etc/os-release",
	}
}

// DetectMode reads /sys/fs/selinux/enforce to determine whether SELinux is enforcing.
func (a *SELinuxAdapter) DetectMode() (SELinuxMode, error) {
	p := a.EnforceFilePath
	if p == "" {
		p = "/sys/fs/selinux/enforce"
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return SELinuxDisabled, nil
		}
		return SELinuxUnknown, fmt.Errorf("read selinux enforce file: %w", err)
	}
	switch strings.TrimSpace(string(raw)) {
	case "1":
		return SELinuxEnforcing, nil
	case "0":
		return SELinuxPermissive, nil
	default:
		return SELinuxUnknown, nil
	}
}

// IsRHELFamily reports whether the host OS belongs to the RHEL/Rocky/Alma/Fedora family.
func (a *SELinuxAdapter) IsRHELFamily() (bool, error) {
	p := a.OSReleasePath
	if p == "" {
		p = "/etc/os-release"
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("read os-release: %w", err)
	}
	lower := strings.ToLower(string(raw))
	for _, token := range []string{"rocky", "rhel", "centos", "almalinux", "fedora"} {
		if strings.Contains(lower, token) {
			return true, nil
		}
	}
	return false, nil
}

// EnsureBooleans applies persistent SELinux booleans required for Nginx proxying
// and reading app content when SELinux is in Enforcing mode.
func (a *SELinuxAdapter) EnsureBooleans(ctx context.Context) error {
	mode, err := a.DetectMode()
	if err != nil {
		return err
	}
	if mode != SELinuxEnforcing {
		return nil
	}
	if a.Runner == nil {
		return errors.New("selinux adapter requires an exec.Runner")
	}

	booleans := []string{
		"httpd_can_network_connect",
		"httpd_read_user_content",
	}
	for _, boolName := range booleans {
		if err := a.Runner.Run(ctx, agentexec.CmdSpec{
			Binary: "setsebool",
			Args:   []string{"-P", boolName, "1"},
		}, nil); err != nil {
			return fmt.Errorf("setsebool %s: %w", boolName, err)
		}
	}
	return nil
}

// ApplyAppLabels configures persistent semanage fcontext rules and runs restorecon
// for managed application, PHP-FPM socket, and Nginx directories when SELinux is Enforcing.
func (a *SELinuxAdapter) ApplyAppLabels(ctx context.Context, appDir, fpmSocketDir, nginxManagedDir string) error {
	mode, err := a.DetectMode()
	if err != nil {
		return err
	}
	if mode != SELinuxEnforcing {
		return nil
	}
	if a.Runner == nil {
		return errors.New("selinux adapter requires an exec.Runner")
	}

	type labelTarget struct {
		path    string
		context string
	}
	targets := []labelTarget{
		{path: appDir, context: "httpd_sys_content_t"},
		{path: fpmSocketDir, context: "httpd_var_run_t"},
		{path: nginxManagedDir, context: "httpd_config_t"},
	}

	for _, t := range targets {
		if t.path == "" {
			continue
		}
		if err := validateSafePath(t.path); err != nil {
			return fmt.Errorf("selinux label path %q: %w", t.path, err)
		}
		pattern := strings.TrimRight(t.path, "/") + "(/.*)?"
		if err := a.Runner.Run(ctx, agentexec.CmdSpec{
			Binary: "semanage",
			Args:   []string{"fcontext", "-a", "-t", t.context, pattern},
		}, nil); err != nil {
			// Idempotently update existing fcontext entry if -a failed because rule already exists.
			if modErr := a.Runner.Run(ctx, agentexec.CmdSpec{
				Binary: "semanage",
				Args:   []string{"fcontext", "-m", "-t", t.context, pattern},
			}, nil); modErr != nil {
				return fmt.Errorf("semanage fcontext %s: %w", t.path, errors.Join(err, modErr))
			}
		}
		if err := a.Runner.Run(ctx, agentexec.CmdSpec{
			Binary: "restorecon",
			Args:   []string{"-RF", t.path},
		}, nil); err != nil {
			return fmt.Errorf("restorecon %s: %w", t.path, err)
		}
	}
	return nil
}
