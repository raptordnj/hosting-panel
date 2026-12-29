package systemd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	agentexec "github.com/hosting-panel/hosting-panel/internal/agent/exec"
)

// ProcessStatus represents the normalized supervision state of an application unit.
type ProcessStatus string

const (
	StatusActive           ProcessStatus = "ACTIVE"
	StatusInactive         ProcessStatus = "INACTIVE"
	StatusActivating       ProcessStatus = "ACTIVATING"
	StatusDeactivating     ProcessStatus = "DEACTIVATING"
	StatusFailed           ProcessStatus = "FAILED"
	StatusCrashLoopBackoff ProcessStatus = "CRASH_LOOP_BACKOFF"
	StatusUnknown          ProcessStatus = "UNKNOWN"
)

var allowedManageActions = map[string]struct{}{
	"start":     {},
	"stop":      {},
	"restart":   {},
	"reload":    {},
	"enable":    {},
	"disable":   {},
	"is-active": {},
}

// IsolationBackend abstracts process isolation and supervision (default: SystemdNativeBackend).
type IsolationBackend interface {
	RenderUnit(spec UnitSpec) (string, error)
	ApplyUnit(ctx context.Context, spec UnitSpec) error
	Manage(ctx context.Context, unitName, action string) error
	ClassifyState(active, sub string, restarts int32, startLimitBurst int32) ProcessStatus
}

// SystemdNativeBackend manages hardened native Linux systemd service units.
type SystemdNativeBackend struct {
	UnitDir string
	Runner  agentexec.Runner
}

// NewNativeBackend creates a SystemdNativeBackend targeting unitDir.
func NewNativeBackend(unitDir string, runner agentexec.Runner) *SystemdNativeBackend {
	if unitDir == "" {
		unitDir = "/etc/systemd/system"
	}
	return &SystemdNativeBackend{
		UnitDir: unitDir,
		Runner:  runner,
	}
}

// RenderUnit validates spec and renders a hardened systemd unit file.
func (b *SystemdNativeBackend) RenderUnit(spec UnitSpec) (string, error) {
	return renderUnit(spec)
}

// ApplyUnit renders spec, writes the unit file atomically to UnitDir, and executes systemctl daemon-reload.
func (b *SystemdNativeBackend) ApplyUnit(ctx context.Context, spec UnitSpec) error {
	content, err := b.RenderUnit(spec)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(b.UnitDir, 0o755); err != nil {
		return fmt.Errorf("create unit dir: %w", err)
	}

	unitFile := spec.UnitName
	if !strings.HasSuffix(unitFile, ".service") {
		unitFile += ".service"
	}
	dstPath := filepath.Join(b.UnitDir, unitFile)

	tmp, err := os.CreateTemp(b.UnitDir, ".unit-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp unit file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp unit file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp unit file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp unit file: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o644); err != nil {
		return fmt.Errorf("chmod unit file: %w", err)
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return fmt.Errorf("rename unit file: %w", err)
	}
	cleanup = false

	if b.Runner != nil {
		if err := b.Runner.Run(ctx, agentexec.CmdSpec{
			Binary: "systemctl",
			Args:   []string{"daemon-reload"},
		}, nil); err != nil {
			return fmt.Errorf("systemctl daemon-reload: %w", err)
		}
	}
	return nil
}

// Manage invokes an allowlisted systemctl lifecycle action on unitName via argv-only exec.
func (b *SystemdNativeBackend) Manage(ctx context.Context, unitName, action string) error {
	if !unitNameRe.MatchString(unitName) || strings.Contains(unitName, "..") {
		return fmt.Errorf("%w: invalid unit name %q", ErrInvalidUnitSpec, unitName)
	}
	if _, ok := allowedManageActions[action]; !ok {
		return fmt.Errorf("%w: unsupported systemctl action %q", ErrInvalidUnitSpec, action)
	}
	if b.Runner == nil {
		return errors.New("systemd backend requires an exec.Runner")
	}
	return b.Runner.Run(ctx, agentexec.CmdSpec{
		Binary: "systemctl",
		Args:   []string{action, unitName},
	}, nil)
}

// ClassifyState maps systemd ActiveState/SubState and restart count into ProcessStatus,
// transitioning to CRASH_LOOP_BACKOFF when restarts >= startLimitBurst and the unit is failed/activating.
func (b *SystemdNativeBackend) ClassifyState(active, sub string, restarts int32, startLimitBurst int32) ProcessStatus {
	act := strings.ToLower(strings.TrimSpace(active))
	subLower := strings.ToLower(strings.TrimSpace(sub))

	if startLimitBurst > 0 && restarts >= startLimitBurst {
		if act == "failed" || act == "activating" || subLower == "auto-restart" || subLower == "start-limit-hit" {
			return StatusCrashLoopBackoff
		}
	}

	switch act {
	case "active":
		return StatusActive
	case "inactive":
		return StatusInactive
	case "activating":
		return StatusActivating
	case "deactivating":
		return StatusDeactivating
	case "failed":
		return StatusFailed
	default:
		return StatusUnknown
	}
}
