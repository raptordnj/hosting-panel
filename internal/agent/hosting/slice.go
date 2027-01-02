package hosting

import (
	"context"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/ops"
)

const (
	// RootHostingSliceUnit is the top-level systemd slice parent for all cPanel/WHM accounts.
	RootHostingSliceUnit = "hoist-hosting.slice"

	minSliceCPUMillicores int32 = 100
	minSliceMemoryMB      int64 = 128
	minSliceIOMBps        int32 = 5
	minSliceMaxProcesses  int32 = 16
)

// ResellerSliceUnitName returns the canonical systemd slice name for a reseller.
func ResellerSliceUnitName(resellerUsername string) string {
	return "hoist-reseller-" + resellerUsername + ".slice"
}

// UserSliceUnitName returns the canonical systemd slice name for a hosting end user.
func UserSliceUnitName(username string) string {
	return "hoist-user-" + username + ".slice"
}

// RenderRootHostingSlice renders the top-level hoist-hosting.slice unit.
func RenderRootHostingSlice() string {
	return strings.Join([]string{
		"[Unit]",
		"Description=Hoist Panel Hosting Accounts Root Slice",
		"Before=slices.target",
		"",
		"[Slice]",
		"CPUAccounting=true",
		"MemoryAccounting=true",
		"IOAccounting=true",
		"TasksAccounting=true",
		"",
	}, "\n")
}

// RenderResellerSlice renders hoist-reseller-<reseller>.slice under hoist-hosting.slice
// with optional aggregate reseller CPU and Memory caps.
func RenderResellerSlice(resellerUsername string, cpuMillicores int32, memoryMB int64) (string, error) {
	if err := ValidateUsername(resellerUsername); err != nil {
		return "", fmt.Errorf("reseller slice: %w", err)
	}
	if cpuMillicores < 0 {
		return "", fmt.Errorf("%w: reseller_cpu_millicores must be >= 0", ErrInvalidInput)
	}
	if memoryMB < 0 {
		return "", fmt.Errorf("%w: reseller_memory_mb must be >= 0", ErrInvalidInput)
	}

	var b strings.Builder
	b.WriteString("[Unit]\n")
	b.WriteString("Description=Hoist Panel Reseller Slice (" + resellerUsername + ")\n")
	b.WriteString("Before=slices.target\n\n")
	b.WriteString("[Slice]\n")
	b.WriteString("Slice=" + RootHostingSliceUnit + "\n")
	b.WriteString("CPUAccounting=true\n")
	b.WriteString("MemoryAccounting=true\n")
	b.WriteString("IOAccounting=true\n")
	b.WriteString("TasksAccounting=true\n")
	if cpuMillicores > 0 {
		cpuPct := cpuMillicores / 10
		if cpuPct < 1 {
			cpuPct = 1
		}
		b.WriteString("CPUQuota=" + strconv.Itoa(int(cpuPct)) + "%\n")
	}
	if memoryMB > 0 {
		memHigh := (memoryMB * 85) / 100
		if memHigh < 1 {
			memHigh = 1
		}
		b.WriteString("MemoryHigh=" + strconv.FormatInt(memHigh, 10) + "M\n")
		b.WriteString("MemoryMax=" + strconv.FormatInt(memoryMB, 10) + "M\n")
	}
	return b.String(), nil
}

// RenderUserSlice renders hoist-user-<username>.slice with CloudLinux LVE-equivalent cgroup v2 limits.
func RenderUserSlice(username string, limits *agentv1.HostingSliceLimits) (string, error) {
	if err := ValidateUsername(username); err != nil {
		return "", fmt.Errorf("user slice: %w", err)
	}
	if limits == nil {
		return "", fmt.Errorf("%w: slice_limits are required", ErrInvalidInput)
	}
	if limits.GetCpuMillicores() < minSliceCPUMillicores {
		return "", fmt.Errorf("%w: cpu_millicores %d must be >= %d", ErrInvalidInput, limits.GetCpuMillicores(), minSliceCPUMillicores)
	}
	if limits.GetMemoryMb() < minSliceMemoryMB {
		return "", fmt.Errorf("%w: memory_mb %d must be >= %d", ErrInvalidInput, limits.GetMemoryMb(), minSliceMemoryMB)
	}
	if limits.GetMemoryHighMb() < 0 || limits.GetMemoryHighMb() > limits.GetMemoryMb() {
		return "", fmt.Errorf("%w: memory_high_mb %d must be in [0, %d]", ErrInvalidInput, limits.GetMemoryHighMb(), limits.GetMemoryMb())
	}
	if limits.GetIoMbps() < minSliceIOMBps {
		return "", fmt.Errorf("%w: io_mbps %d must be >= %d", ErrInvalidInput, limits.GetIoMbps(), minSliceIOMBps)
	}
	if limits.GetMaxProcesses() < minSliceMaxProcesses {
		return "", fmt.Errorf("%w: max_processes %d must be >= %d", ErrInvalidInput, limits.GetMaxProcesses(), minSliceMaxProcesses)
	}

	parentSlice := RootHostingSliceUnit
	if reseller := limits.GetResellerUsername(); reseller != "" {
		if err := ValidateUsername(reseller); err != nil {
			return "", fmt.Errorf("slice reseller_username: %w", err)
		}
		parentSlice = ResellerSliceUnitName(reseller)
	}

	cpuPct := limits.GetCpuMillicores() / 10
	memMax := limits.GetMemoryMb()
	memHigh := limits.GetMemoryHighMb()
	if memHigh == 0 {
		memHigh = (memMax * 85) / 100
	}

	var b strings.Builder
	b.WriteString("[Unit]\n")
	b.WriteString("Description=Hoist Panel Hosting User Slice (" + username + ")\n")
	b.WriteString("Before=slices.target\n\n")
	b.WriteString("[Slice]\n")
	b.WriteString("Slice=" + parentSlice + "\n")
	b.WriteString("CPUAccounting=true\n")
	b.WriteString("MemoryAccounting=true\n")
	b.WriteString("IOAccounting=true\n")
	b.WriteString("TasksAccounting=true\n")
	b.WriteString("CPUQuota=" + strconv.Itoa(int(cpuPct)) + "%\n")
	b.WriteString("MemoryHigh=" + strconv.FormatInt(memHigh, 10) + "M\n")
	b.WriteString("MemoryMax=" + strconv.FormatInt(memMax, 10) + "M\n")
	b.WriteString("IOReadBandwidthMax=/ " + strconv.Itoa(int(limits.GetIoMbps())) + "M\n")
	b.WriteString("IOWriteBandwidthMax=/ " + strconv.Itoa(int(limits.GetIoMbps())) + "M\n")
	b.WriteString("TasksMax=" + strconv.Itoa(int(limits.GetMaxProcesses())) + "\n")
	b.WriteString("OOMPolicy=kill\n")

	return b.String(), nil
}

// ApplyUserSlices atomically writes hoist-hosting.slice, optional hoist-reseller-<r>.slice,
// and hoist-user-<username>.slice, then executes `systemctl daemon-reload`.
func (m *Manager) ApplyUserSlices(ctx context.Context, username string, limits *agentv1.HostingSliceLimits) (userSliceUnit string, resellerSliceUnit string, err error) {
	userContent, err := RenderUserSlice(username, limits)
	if err != nil {
		return "", "", err
	}

	var resellerContent string
	if reseller := limits.GetResellerUsername(); reseller != "" {
		resellerSliceUnit = ResellerSliceUnitName(reseller)
		resellerContent, err = RenderResellerSlice(reseller, limits.GetResellerCpuMillicores(), limits.GetResellerMemoryMb())
		if err != nil {
			return "", "", err
		}
	}

	dir := m.systemdDir()
	rootPath := filepath.Join(dir, RootHostingSliceUnit)
	if err := writeFileAtomic(rootPath, []byte(RenderRootHostingSlice()), 0o644, m.chown, 0, 0); err != nil {
		return "", "", fmt.Errorf("write %s: %w", RootHostingSliceUnit, err)
	}

	if resellerSliceUnit != "" {
		resellerPath := filepath.Join(dir, resellerSliceUnit)
		if err := writeFileAtomic(resellerPath, []byte(resellerContent), 0o644, m.chown, 0, 0); err != nil {
			return "", "", fmt.Errorf("write %s: %w", resellerSliceUnit, err)
		}
	}

	userSliceUnit = UserSliceUnitName(username)
	userPath := filepath.Join(dir, userSliceUnit)
	if err := writeFileAtomic(userPath, []byte(userContent), 0o644, m.chown, 0, 0); err != nil {
		return "", "", fmt.Errorf("write %s: %w", userSliceUnit, err)
	}

	if _, err := m.runner().Run(ctx, ops.CommandSpec{
		Binary: m.binaryOrDefault(m.SystemctlBinary, "systemctl"),
		Args:   []string{"daemon-reload"},
	}); err != nil {
		return "", "", fmt.Errorf("systemctl daemon-reload: %w", err)
	}

	return userSliceUnit, resellerSliceUnit, nil
}
