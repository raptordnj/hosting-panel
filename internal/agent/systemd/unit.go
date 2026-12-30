package systemd

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var (
	// ErrInvalidUnitSpec indicates a UnitSpec failed fail-closed validation.
	ErrInvalidUnitSpec = errors.New("invalid systemd unit specification")

	unitNameRe    = regexp.MustCompile(`^[a-zA-Z0-9._@-]+(\.service)?$`)
	unixIdentRe   = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	cpuQuotaRe    = regexp.MustCompile(`^[0-9]+%$`)
	memLimitRe    = regexp.MustCompile(`^[0-9]+[KMGT]$`)
	restartSecRe  = regexp.MustCompile(`^[0-9]+(ms|s|m)?$`)
	serviceTypeRe = regexp.MustCompile(`^(simple|exec|forking|oneshot|notify|idle)$`)
	restartPolRe  = regexp.MustCompile(`^(on-failure|always|on-abnormal|on-abort|no)$`)
	oomPolicyRe   = regexp.MustCompile(`^(kill|continue|stop)$`)
)

// UnitSpec defines the configuration for a hardened systemd service unit.
type UnitSpec struct {
	UnitName              string
	Description           string
	User                  string
	Group                 string
	WorkingDirectory      string
	EnvironmentFile       string
	Port                  int
	ServiceType           string
	ExecStart             []string
	ExecReload            []string
	CPUQuota              string
	MemoryHigh            string
	MemoryMax             string
	TasksMax              int
	OOMPolicy             string
	ReadWritePaths        []string
	Restart               string
	RestartSec            string
	StartLimitIntervalSec int
	StartLimitBurst       int
	TimeoutStopSec        int
}

func normalizeAndValidateUnitSpec(spec UnitSpec) (UnitSpec, error) {
	if !unitNameRe.MatchString(spec.UnitName) || strings.Contains(spec.UnitName, "..") {
		return spec, fmt.Errorf("%w: invalid unit name %q", ErrInvalidUnitSpec, spec.UnitName)
	}
	if spec.Description == "" {
		spec.Description = "Hosting Panel App " + spec.UnitName
	}
	if hasControlChars(spec.Description) {
		return spec, fmt.Errorf("%w: description contains control characters", ErrInvalidUnitSpec)
	}
	if !unixIdentRe.MatchString(spec.User) {
		return spec, fmt.Errorf("%w: invalid user %q", ErrInvalidUnitSpec, spec.User)
	}
	if !unixIdentRe.MatchString(spec.Group) {
		return spec, fmt.Errorf("%w: invalid group %q", ErrInvalidUnitSpec, spec.Group)
	}
	if err := validateAbsoluteNoControl(spec.WorkingDirectory, "working_directory"); err != nil {
		return spec, err
	}
	if err := validateAbsoluteNoControl(spec.EnvironmentFile, "environment_file"); err != nil {
		return spec, err
	}
	if spec.Port < 0 || spec.Port > 65535 {
		return spec, fmt.Errorf("%w: invalid port %d (must be 0..65535)", ErrInvalidUnitSpec, spec.Port)
	}
	if len(spec.ExecStart) == 0 {
		return spec, fmt.Errorf("%w: exec_start is required", ErrInvalidUnitSpec)
	}
	if err := validateExecSlice(spec.ExecStart, "exec_start"); err != nil {
		return spec, err
	}
	if len(spec.ExecReload) > 0 {
		if err := validateExecSlice(spec.ExecReload, "exec_reload"); err != nil {
			return spec, err
		}
	}

	if spec.ServiceType == "" {
		spec.ServiceType = "simple"
	}
	if !serviceTypeRe.MatchString(spec.ServiceType) {
		return spec, fmt.Errorf("%w: invalid service type %q", ErrInvalidUnitSpec, spec.ServiceType)
	}

	if !cpuQuotaRe.MatchString(spec.CPUQuota) {
		return spec, fmt.Errorf("%w: invalid CPUQuota %q", ErrInvalidUnitSpec, spec.CPUQuota)
	}
	if !memLimitRe.MatchString(spec.MemoryHigh) {
		return spec, fmt.Errorf("%w: invalid MemoryHigh %q", ErrInvalidUnitSpec, spec.MemoryHigh)
	}
	if !memLimitRe.MatchString(spec.MemoryMax) {
		return spec, fmt.Errorf("%w: invalid MemoryMax %q", ErrInvalidUnitSpec, spec.MemoryMax)
	}
	if spec.TasksMax <= 0 {
		return spec, fmt.Errorf("%w: TasksMax must be positive", ErrInvalidUnitSpec)
	}

	if spec.OOMPolicy == "" {
		spec.OOMPolicy = "kill"
	}
	if !oomPolicyRe.MatchString(spec.OOMPolicy) {
		return spec, fmt.Errorf("%w: invalid OOMPolicy %q", ErrInvalidUnitSpec, spec.OOMPolicy)
	}

	if spec.Restart == "" {
		spec.Restart = "on-failure"
	}
	if !restartPolRe.MatchString(spec.Restart) {
		return spec, fmt.Errorf("%w: invalid Restart policy %q", ErrInvalidUnitSpec, spec.Restart)
	}

	if spec.RestartSec == "" {
		spec.RestartSec = "3s"
	}
	if !restartSecRe.MatchString(spec.RestartSec) {
		return spec, fmt.Errorf("%w: invalid RestartSec %q", ErrInvalidUnitSpec, spec.RestartSec)
	}

	if spec.StartLimitIntervalSec <= 0 {
		spec.StartLimitIntervalSec = 60
	}
	if spec.StartLimitBurst <= 0 {
		spec.StartLimitBurst = 5
	}
	if spec.TimeoutStopSec <= 0 {
		spec.TimeoutStopSec = 30
	}

	for i, p := range spec.ReadWritePaths {
		if err := validateAbsoluteNoControl(p, fmt.Sprintf("read_write_paths[%d]", i)); err != nil {
			return spec, err
		}
		if strings.ContainsAny(p, " \t") {
			return spec, fmt.Errorf("%w: read_write_paths[%d] must not contain whitespace", ErrInvalidUnitSpec, i)
		}
	}

	return spec, nil
}

func validateAbsoluteNoControl(p, field string) error {
	if p == "" || !filepath.IsAbs(p) {
		return fmt.Errorf("%w: %s must be an absolute path", ErrInvalidUnitSpec, field)
	}
	if hasControlChars(p) {
		return fmt.Errorf("%w: %s contains control characters", ErrInvalidUnitSpec, field)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return fmt.Errorf("%w: %s must not contain path traversal", ErrInvalidUnitSpec, field)
		}
	}
	return nil
}

func validateExecSlice(argv []string, field string) error {
	if err := validateAbsoluteNoControl(argv[0], field+"[0]"); err != nil {
		return err
	}
	for i, arg := range argv {
		if hasControlChars(arg) {
			return fmt.Errorf("%w: %s[%d] contains control characters", ErrInvalidUnitSpec, field, i)
		}
	}
	return nil
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func formatExecArgs(argv []string) string {
	parts := make([]string, len(argv))
	for i, arg := range argv {
		if strings.ContainsAny(arg, " \t\"\\") {
			parts[i] = strconv.Quote(arg)
		} else {
			parts[i] = arg
		}
	}
	return strings.Join(parts, " ")
}

func renderUnit(spec UnitSpec) (string, error) {
	s, err := normalizeAndValidateUnitSpec(spec)
	if err != nil {
		return "", err
	}

	var b strings.Builder
	b.WriteString("[Unit]\n")
	b.WriteString("Description=" + s.Description + "\n")
	b.WriteString("After=network-online.target\n")
	b.WriteString("Wants=network-online.target\n")
	b.WriteString("StartLimitIntervalSec=" + strconv.Itoa(s.StartLimitIntervalSec) + "\n")
	b.WriteString("StartLimitBurst=" + strconv.Itoa(s.StartLimitBurst) + "\n")
	b.WriteString("\n[Service]\n")
	b.WriteString("Type=" + s.ServiceType + "\n")
	b.WriteString("User=" + s.User + "\n")
	b.WriteString("Group=" + s.Group + "\n")
	b.WriteString("WorkingDirectory=" + s.WorkingDirectory + "\n")
	// Per systemd.exec(5), EnvironmentFile= always overrides Environment= regardless of order;
	// the orchestrator omits PORT from app.env whenever TargetPort > 0 so this release port stays authoritative.
	if s.Port > 0 {
		b.WriteString("Environment=PORT=" + strconv.Itoa(s.Port) + "\n")
	}
	b.WriteString("EnvironmentFile=" + s.EnvironmentFile + "\n")
	b.WriteString("ExecStart=" + formatExecArgs(s.ExecStart) + "\n")
	if len(s.ExecReload) > 0 {
		b.WriteString("ExecReload=" + formatExecArgs(s.ExecReload) + "\n")
	}
	b.WriteString("Restart=" + s.Restart + "\n")
	b.WriteString("RestartSec=" + s.RestartSec + "\n")
	b.WriteString("TimeoutStopSec=" + strconv.Itoa(s.TimeoutStopSec) + "\n")
	b.WriteString("CPUQuota=" + s.CPUQuota + "\n")
	b.WriteString("MemoryHigh=" + s.MemoryHigh + "\n")
	b.WriteString("MemoryMax=" + s.MemoryMax + "\n")
	b.WriteString("TasksMax=" + strconv.Itoa(s.TasksMax) + "\n")
	b.WriteString("OOMPolicy=" + s.OOMPolicy + "\n")
	b.WriteString("NoNewPrivileges=true\n")
	b.WriteString("PrivateTmp=true\n")
	b.WriteString("ProtectSystem=strict\n")
	b.WriteString("ProtectHome=true\n")
	b.WriteString("ProtectKernelTunables=true\n")
	b.WriteString("ProtectControlGroups=true\n")
	b.WriteString("RestrictSUIDSGID=true\n")
	if len(s.ReadWritePaths) > 0 {
		b.WriteString("ReadWritePaths=" + strings.Join(s.ReadWritePaths, " ") + "\n")
	}
	b.WriteString("CapabilityBoundingSet=\n")
	b.WriteString("\n[Install]\n")
	b.WriteString("WantedBy=multi-user.target\n")

	return b.String(), nil
}
