package ops

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	// ErrInvalidCronSpec indicates a CronJobSpec failed fail-closed validation.
	ErrInvalidCronSpec = errors.New("ops: invalid cron specification")
	// ErrInvalidCronSchedule indicates a cron or OnCalendar schedule is invalid.
	ErrInvalidCronSchedule = errors.New("ops: invalid cron schedule")

	cronAppIDRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,31}$`)
	cronJobIDRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	cronShortIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_]{0,23}$`)
	cronMemMaxRe  = regexp.MustCompile(`^[0-9]+[KMGT]$`)

	// Strict native systemd OnCalendar grammar characters (no shell metacharacters or control chars).
	systemdCalendarSafeRe = regexp.MustCompile(`^[A-Za-z0-9*,./:~ +-]+$`)
)

var cronMacros = map[string]string{
	"@yearly":   "*-01-01 00:00:00",
	"@annually": "*-01-01 00:00:00",
	"@monthly":  "*-*-01 00:00:00",
	"@weekly":   "Sun *-*-* 00:00:00",
	"@daily":    "*-*-* 00:00:00",
	"@midnight": "*-*-* 00:00:00",
	"@hourly":   "*-*-* *:00:00",
	"@minutely": "*-*-* *:*:00",
}

var systemdCalendarKeywords = map[string]string{
	"minutely":     "minutely",
	"hourly":       "hourly",
	"daily":        "daily",
	"monthly":      "monthly",
	"weekly":       "weekly",
	"yearly":       "yearly",
	"annually":     "yearly",
	"quarterly":    "quarterly",
	"semiannually": "semiannually",
}

var monthNames = map[string]int{
	"JAN": 1, "FEB": 2, "MAR": 3, "APR": 4,
	"MAY": 5, "JUN": 6, "JUL": 7, "AUG": 8,
	"SEP": 9, "OCT": 10, "NOV": 11, "DEC": 12,
}

var dowNames = map[string]int{
	"SUN": 0, "MON": 1, "TUE": 2, "WED": 3,
	"THU": 4, "FRI": 5, "SAT": 6,
}

var dowCanon = []string{"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"}

// CronJobSpec defines a hardened per-app systemd timer and oneshot service unit.
type CronJobSpec struct {
	AppID              string
	ShortID            string
	JobID              string
	Description        string
	Schedule           string
	WorkingDirectory   string
	EnvironmentFile    string
	ExecStart          []string
	MemoryMax          string
	TimeoutStartSec    int
	ReadWritePaths     []string
	Persistent         *bool
	RandomizedDelaySec int
}

// CronRunResult summarizes an immediate `RunCronNow` execution and captured journal logs.
type CronRunResult struct {
	UnitName  string
	Succeeded bool
	Output    string
	Duration  time.Duration
}

// CronManager manages hardened per-application systemd timers and oneshot cron services.
type CronManager struct {
	UnitDir          string
	Runner           CommandRunner
	SystemctlBinary  string
	JournalctlBinary string
	JournalLines     int
}

// NewCronManager constructs a CronManager targeting unitDir.
func NewCronManager(unitDir string, runner CommandRunner) *CronManager {
	if strings.TrimSpace(unitDir) == "" {
		unitDir = "/etc/systemd/system"
	}
	if runner == nil {
		runner = NewOSCommandRunner()
	}
	return &CronManager{
		UnitDir:          unitDir,
		Runner:           runner,
		SystemctlBinary:  "systemctl",
		JournalctlBinary: "journalctl",
		JournalLines:     200,
	}
}

// CronUnitBaseName validates appID and jobID and returns `app-<app_id>-cron-<job_id>`.
func CronUnitBaseName(appID, jobID string) (string, error) {
	if !cronAppIDRe.MatchString(appID) || strings.Contains(appID, "..") {
		return "", fmt.Errorf("%w: invalid app_id %q", ErrInvalidCronSpec, appID)
	}
	if !cronJobIDRe.MatchString(jobID) || strings.Contains(jobID, "..") {
		return "", fmt.Errorf("%w: invalid job_id %q", ErrInvalidCronSpec, jobID)
	}
	return fmt.Sprintf("app-%s-cron-%s", appID, jobID), nil
}

// CronToOnCalendar converts a 5-field POSIX cron expression, @macro, or native
// systemd OnCalendar expression into a validated systemd OnCalendar string.
func CronToOnCalendar(expr string) (string, error) {
	raw := strings.TrimSpace(expr)
	if raw == "" || hasControlChars(raw) {
		return "", fmt.Errorf("%w: schedule is empty or contains control characters", ErrInvalidCronSchedule)
	}

	lower := strings.ToLower(raw)
	if mapped, ok := cronMacros[lower]; ok {
		return mapped, nil
	}
	if mapped, ok := systemdCalendarKeywords[lower]; ok {
		return mapped, nil
	}

	// Explicit prefix for native systemd OnCalendar expressions.
	if strings.HasPrefix(lower, "calendar:") {
		cal := strings.TrimSpace(raw[len("calendar:"):])
		return validateSystemdOnCalendar(cal)
	}

	fields := strings.Fields(raw)
	if len(fields) == 5 && !isNativeSystemdCalendar(raw) {
		return convertFiveFieldCron(fields)
	}

	if isNativeSystemdCalendar(raw) {
		return validateSystemdOnCalendar(raw)
	}

	return "", fmt.Errorf("%w: unrecognized schedule %q (expected 5-field cron, @macro, or systemd OnCalendar)", ErrInvalidCronSchedule, expr)
}

func isNativeSystemdCalendar(s string) bool {
	return strings.Contains(s, ":") || strings.Contains(s, "..") || strings.Contains(s, "*-")
}

func validateSystemdOnCalendar(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" || hasControlChars(s) {
		return "", fmt.Errorf("%w: empty or unsafe OnCalendar expression", ErrInvalidCronSchedule)
	}
	if mapped, ok := systemdCalendarKeywords[strings.ToLower(s)]; ok {
		return mapped, nil
	}
	if !systemdCalendarSafeRe.MatchString(s) {
		return "", fmt.Errorf("%w: OnCalendar contains disallowed characters: %q", ErrInvalidCronSchedule, s)
	}
	// Must contain a valid date or time component separator.
	if !strings.Contains(s, ":") && !strings.Contains(s, "-") {
		return "", fmt.Errorf("%w: OnCalendar missing date/time syntax: %q", ErrInvalidCronSchedule, s)
	}
	// Prevent suspicious multi-word injection beyond weekday + date + time + timezone (max 4 tokens).
	tokens := strings.Fields(s)
	if len(tokens) == 0 || len(tokens) > 4 {
		return "", fmt.Errorf("%w: invalid OnCalendar token count in %q", ErrInvalidCronSchedule, s)
	}
	// Validate time token if present (HH:MM or HH:MM:SS).
	for _, tok := range tokens {
		if strings.Contains(tok, ":") {
			parts := strings.Split(tok, ":")
			if len(parts) < 2 || len(parts) > 3 {
				return "", fmt.Errorf("%w: malformed time component %q", ErrInvalidCronSchedule, tok)
			}
			for _, p := range parts {
				if p == "" {
					return "", fmt.Errorf("%w: empty time segment in %q", ErrInvalidCronSchedule, tok)
				}
			}
		}
	}
	return strings.Join(tokens, " "), nil
}

func convertFiveFieldCron(fields []string) (string, error) {
	minPart, err := convertCronField(fields[0], 0, 59, nil, true)
	if err != nil {
		return "", fmt.Errorf("%w: minute: %v", ErrInvalidCronSchedule, err)
	}
	hourPart, err := convertCronField(fields[1], 0, 23, nil, true)
	if err != nil {
		return "", fmt.Errorf("%w: hour: %v", ErrInvalidCronSchedule, err)
	}
	domPart, err := convertCronField(fields[2], 1, 31, nil, true)
	if err != nil {
		return "", fmt.Errorf("%w: day-of-month: %v", ErrInvalidCronSchedule, err)
	}
	monthPart, err := convertCronField(fields[3], 1, 12, monthNames, true)
	if err != nil {
		return "", fmt.Errorf("%w: month: %v", ErrInvalidCronSchedule, err)
	}
	dowPart, err := convertCronDOWField(fields[4])
	if err != nil {
		return "", fmt.Errorf("%w: day-of-week: %v", ErrInvalidCronSchedule, err)
	}

	dateExpr := fmt.Sprintf("*-%s-%s", monthPart, domPart)
	timeExpr := fmt.Sprintf("%s:%s:00", hourPart, minPart)

	if dowPart != "" {
		return fmt.Sprintf("%s %s %s", dowPart, dateExpr, timeExpr), nil
	}
	return fmt.Sprintf("%s %s", dateExpr, timeExpr), nil
}

func convertCronField(field string, minVal, maxVal int, names map[string]int, zeroPad bool) (string, error) {
	if field == "" {
		return "", errors.New("empty field")
	}
	if field == "*" {
		return "*", nil
	}

	items := strings.Split(field, ",")
	out := make([]string, 0, len(items))
	for _, item := range items {
		if item == "" {
			return "", fmt.Errorf("empty list element in %q", field)
		}

		var base, stepStr string
		if slashIdx := strings.IndexByte(item, '/'); slashIdx >= 0 {
			if strings.Count(item, "/") > 1 {
				return "", fmt.Errorf("multiple '/' in %q", item)
			}
			base = item[:slashIdx]
			stepStr = item[slashIdx+1:]
		} else {
			base = item
		}

		var step int
		if stepStr != "" {
			s, err := strconv.Atoi(stepStr)
			if err != nil || s <= 0 || s > maxVal {
				return "", fmt.Errorf("invalid step %q", stepStr)
			}
			step = s
		}

		var rendered string
		switch {
		case base == "*":
			if step > 0 {
				rendered = fmt.Sprintf("%d/%d", minVal, step)
			} else {
				rendered = "*"
			}
		case strings.Contains(base, "-"):
			bounds := strings.Split(base, "-")
			if len(bounds) != 2 {
				return "", fmt.Errorf("invalid range %q", base)
			}
			start, err := parseCronAtom(bounds[0], minVal, maxVal, names)
			if err != nil {
				return "", err
			}
			end, err := parseCronAtom(bounds[1], minVal, maxVal, names)
			if err != nil {
				return "", err
			}
			if start > end {
				return "", fmt.Errorf("range start %d > end %d", start, end)
			}
			rendered = formatCronNum(start, zeroPad) + ".." + formatCronNum(end, zeroPad)
			if step > 0 {
				rendered += "/" + strconv.Itoa(step)
			}
		default:
			val, err := parseCronAtom(base, minVal, maxVal, names)
			if err != nil {
				return "", err
			}
			rendered = formatCronNum(val, zeroPad)
			if step > 0 {
				rendered += "/" + strconv.Itoa(step)
			}
		}
		out = append(out, rendered)
	}
	return strings.Join(out, ","), nil
}

func convertCronDOWField(field string) (string, error) {
	if field == "" {
		return "", errors.New("empty day-of-week")
	}
	if field == "*" {
		return "", nil
	}

	items := strings.Split(field, ",")
	out := make([]string, 0, len(items))
	for _, item := range items {
		if item == "" {
			return "", fmt.Errorf("empty list element in %q", field)
		}

		var base, stepStr string
		if slashIdx := strings.IndexByte(item, '/'); slashIdx >= 0 {
			if strings.Count(item, "/") > 1 {
				return "", fmt.Errorf("multiple '/' in %q", item)
			}
			base = item[:slashIdx]
			stepStr = item[slashIdx+1:]
		} else {
			base = item
		}

		var step int
		if stepStr != "" {
			s, err := strconv.Atoi(stepStr)
			if err != nil || s <= 0 || s > 7 {
				return "", fmt.Errorf("invalid weekday step %q", stepStr)
			}
			step = s
		}

		switch {
		case base == "*":
			if step == 0 || step == 1 {
				return "", nil
			}
			for d := 0; d <= 6; d += step {
				out = append(out, dowCanon[d])
			}
		case strings.Contains(base, "-"):
			bounds := strings.Split(base, "-")
			if len(bounds) != 2 {
				return "", fmt.Errorf("invalid weekday range %q", base)
			}
			start, err := parseCronDOWAtom(bounds[0])
			if err != nil {
				return "", err
			}
			end, err := parseCronDOWAtom(bounds[1])
			if err != nil {
				return "", err
			}
			if start > end {
				return "", fmt.Errorf("weekday range start %d > end %d", start, end)
			}
			if step > 0 {
				for d := start; d <= end; d += step {
					out = append(out, dowCanon[d%7])
				}
			} else {
				out = append(out, dowCanon[start%7]+".."+dowCanon[end%7])
			}
		default:
			val, err := parseCronDOWAtom(base)
			if err != nil {
				return "", err
			}
			if step > 0 {
				for d := val; d <= 6; d += step {
					out = append(out, dowCanon[d%7])
				}
			} else {
				out = append(out, dowCanon[val%7])
			}
		}
	}
	return strings.Join(out, ","), nil
}

func parseCronAtom(tok string, minVal, maxVal int, names map[string]int) (int, error) {
	if tok == "" {
		return 0, errors.New("empty value")
	}
	if names != nil {
		if v, ok := names[strings.ToUpper(tok)]; ok {
			return v, nil
		}
	}
	v, err := strconv.Atoi(tok)
	if err != nil {
		return 0, fmt.Errorf("invalid integer %q", tok)
	}
	if v < minVal || v > maxVal {
		return 0, fmt.Errorf("value %d out of range [%d..%d]", v, minVal, maxVal)
	}
	return v, nil
}

func parseCronDOWAtom(tok string) (int, error) {
	if tok == "" {
		return 0, errors.New("empty weekday")
	}
	if v, ok := dowNames[strings.ToUpper(tok)]; ok {
		return v, nil
	}
	v, err := strconv.Atoi(tok)
	if err != nil {
		return 0, fmt.Errorf("invalid weekday %q", tok)
	}
	if v < 0 || v > 7 {
		return 0, fmt.Errorf("weekday %d out of range [0..7]", v)
	}
	return v, nil
}

func formatCronNum(v int, zeroPad bool) string {
	if zeroPad {
		return fmt.Sprintf("%02d", v)
	}
	return strconv.Itoa(v)
}

func deriveShortID(appID string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(appID) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_':
			b.WriteRune(r)
		case r == '-':
			b.WriteByte('_')
		}
		if b.Len() >= 20 {
			break
		}
	}
	return b.String()
}

func normalizeAndValidateCronSpec(spec CronJobSpec) (CronJobSpec, string, string, error) {
	baseName, err := CronUnitBaseName(spec.AppID, spec.JobID)
	if err != nil {
		return spec, "", "", err
	}

	if spec.ShortID == "" {
		spec.ShortID = deriveShortID(spec.AppID)
	}
	if !cronShortIDRe.MatchString(spec.ShortID) {
		return spec, "", "", fmt.Errorf("%w: invalid short_id %q", ErrInvalidCronSpec, spec.ShortID)
	}

	if spec.Description == "" {
		spec.Description = fmt.Sprintf("Hosting Panel Cron %s (%s)", spec.JobID, spec.AppID)
	}
	if hasControlChars(spec.Description) {
		return spec, "", "", fmt.Errorf("%w: description contains control characters", ErrInvalidCronSpec)
	}

	onCalendar, err := CronToOnCalendar(spec.Schedule)
	if err != nil {
		return spec, "", "", err
	}

	if err := validateAbsolutePath(spec.WorkingDirectory); err != nil {
		return spec, "", "", fmt.Errorf("%w: working_directory: %v", ErrInvalidCronSpec, err)
	}
	if spec.EnvironmentFile != "" {
		if err := validateAbsolutePath(spec.EnvironmentFile); err != nil {
			return spec, "", "", fmt.Errorf("%w: environment_file: %v", ErrInvalidCronSpec, err)
		}
	}

	if len(spec.ExecStart) == 0 {
		return spec, "", "", fmt.Errorf("%w: exec_start is required", ErrInvalidCronSpec)
	}
	if err := validateAbsolutePath(spec.ExecStart[0]); err != nil {
		return spec, "", "", fmt.Errorf("%w: exec_start[0]: %v", ErrInvalidCronSpec, err)
	}
	if hasUnsafeBinaryChars(spec.ExecStart[0]) {
		return spec, "", "", fmt.Errorf("%w: exec_start[0] contains unsafe characters", ErrInvalidCronSpec)
	}
	if isForbiddenShell(spec.ExecStart[0]) {
		return spec, "", "", fmt.Errorf("%w: %q", ErrShellForbidden, spec.ExecStart[0])
	}
	for i, arg := range spec.ExecStart {
		if hasControlChars(arg) {
			return spec, "", "", fmt.Errorf("%w: exec_start[%d] contains control characters", ErrInvalidCronSpec, i)
		}
	}

	if spec.MemoryMax == "" {
		spec.MemoryMax = "256M"
	}
	if !cronMemMaxRe.MatchString(spec.MemoryMax) {
		return spec, "", "", fmt.Errorf("%w: invalid MemoryMax %q", ErrInvalidCronSpec, spec.MemoryMax)
	}

	if spec.TimeoutStartSec == 0 {
		spec.TimeoutStartSec = 300
	}
	if spec.TimeoutStartSec < 1 || spec.TimeoutStartSec > 86400 {
		return spec, "", "", fmt.Errorf("%w: TimeoutStartSec must be between 1 and 86400", ErrInvalidCronSpec)
	}

	if spec.RandomizedDelaySec < 0 || spec.RandomizedDelaySec > 86400 {
		return spec, "", "", fmt.Errorf("%w: RandomizedDelaySec must be between 0 and 86400", ErrInvalidCronSpec)
	}

	for i, p := range spec.ReadWritePaths {
		if err := validateAbsolutePath(p); err != nil {
			return spec, "", "", fmt.Errorf("%w: read_write_paths[%d]: %v", ErrInvalidCronSpec, i, err)
		}
		if strings.ContainsAny(p, " \t") {
			return spec, "", "", fmt.Errorf("%w: read_write_paths[%d] must not contain whitespace", ErrInvalidCronSpec, i)
		}
	}

	return spec, baseName, onCalendar, nil
}

func formatSystemdExecArgs(argv []string) string {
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

// RenderCronUnits validates spec and renders the hardened .service and .timer unit contents.
func (m *CronManager) RenderCronUnits(spec CronJobSpec) (serviceUnit string, timerUnit string, err error) {
	s, baseName, onCalendar, err := normalizeAndValidateCronSpec(spec)
	if err != nil {
		return "", "", err
	}

	userGroup := "app_" + s.ShortID

	var svc strings.Builder
	svc.WriteString("[Unit]\n")
	svc.WriteString("Description=" + s.Description + "\n")
	svc.WriteString("After=network-online.target\n")
	svc.WriteString("\n[Service]\n")
	svc.WriteString("Type=oneshot\n")
	svc.WriteString("User=" + userGroup + "\n")
	svc.WriteString("Group=" + userGroup + "\n")
	svc.WriteString("WorkingDirectory=" + s.WorkingDirectory + "\n")
	if s.EnvironmentFile != "" {
		svc.WriteString("EnvironmentFile=" + s.EnvironmentFile + "\n")
	}
	svc.WriteString("ExecStart=" + formatSystemdExecArgs(s.ExecStart) + "\n")
	svc.WriteString("TimeoutStartSec=" + strconv.Itoa(s.TimeoutStartSec) + "\n")
	svc.WriteString("MemoryMax=" + s.MemoryMax + "\n")
	svc.WriteString("NoNewPrivileges=true\n")
	svc.WriteString("PrivateTmp=true\n")
	svc.WriteString("ProtectSystem=strict\n")
	svc.WriteString("ProtectHome=true\n")
	svc.WriteString("ProtectKernelTunables=true\n")
	svc.WriteString("ProtectControlGroups=true\n")
	svc.WriteString("RestrictSUIDSGID=true\n")
	svc.WriteString("CapabilityBoundingSet=\n")
	if len(s.ReadWritePaths) > 0 {
		svc.WriteString("ReadWritePaths=" + strings.Join(s.ReadWritePaths, " ") + "\n")
	}

	persistent := true
	if s.Persistent != nil {
		persistent = *s.Persistent
	}

	var tmr strings.Builder
	tmr.WriteString("[Unit]\n")
	tmr.WriteString("Description=Timer for " + s.Description + "\n")
	tmr.WriteString("\n[Timer]\n")
	tmr.WriteString("OnCalendar=" + onCalendar + "\n")
	if persistent {
		tmr.WriteString("Persistent=true\n")
	} else {
		tmr.WriteString("Persistent=false\n")
	}
	if s.RandomizedDelaySec > 0 {
		tmr.WriteString("RandomizedDelaySec=" + strconv.Itoa(s.RandomizedDelaySec) + "s\n")
	}
	tmr.WriteString("Unit=" + baseName + ".service\n")
	tmr.WriteString("\n[Install]\n")
	tmr.WriteString("WantedBy=timers.target\n")

	return svc.String(), tmr.String(), nil
}

// ApplyCronUnit writes the hardened .service and .timer units atomically,
// reloads systemd, and enables/starts the timer.
func (m *CronManager) ApplyCronUnit(ctx context.Context, spec CronJobSpec) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if m.Runner == nil {
		return ErrMissingRunner
	}

	svcContent, tmrContent, err := m.RenderCronUnits(spec)
	if err != nil {
		return err
	}
	baseName, err := CronUnitBaseName(spec.AppID, spec.JobID)
	if err != nil {
		return err
	}

	svcPath := filepath.Join(m.UnitDir, baseName+".service")
	tmrPath := filepath.Join(m.UnitDir, baseName+".timer")

	if err := writeFileAtomic(svcPath, []byte(svcContent), 0o644); err != nil {
		return fmt.Errorf("write cron service unit: %w", err)
	}
	if err := writeFileAtomic(tmrPath, []byte(tmrContent), 0o644); err != nil {
		return fmt.Errorf("write cron timer unit: %w", err)
	}

	bin := m.systemctlBin()
	if _, err := m.Runner.Run(ctx, CommandSpec{
		Binary: bin,
		Args:   []string{"daemon-reload"},
	}); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %w", err)
	}

	if _, err := m.Runner.Run(ctx, CommandSpec{
		Binary: bin,
		Args:   []string{"enable", "--now", "--", baseName + ".timer"},
	}); err != nil {
		return fmt.Errorf("systemctl enable --now %s.timer: %w", baseName, err)
	}
	return nil
}

// RemoveCronUnit disables/stops the timer and service, removes unit files, and reloads systemd.
func (m *CronManager) RemoveCronUnit(ctx context.Context, appID, jobID string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if m.Runner == nil {
		return ErrMissingRunner
	}

	baseName, err := CronUnitBaseName(appID, jobID)
	if err != nil {
		return err
	}

	bin := m.systemctlBin()
	if _, err := m.Runner.Run(ctx, CommandSpec{
		Binary: bin,
		Args:   []string{"disable", "--now", "--", baseName + ".timer"},
	}); err != nil {
		return fmt.Errorf("systemctl disable --now %s.timer: %w", baseName, err)
	}

	for _, suffix := range []string{".timer", ".service"} {
		p := filepath.Join(m.UnitDir, baseName+suffix)
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove unit file %s: %w", p, err)
		}
	}

	if _, err := m.Runner.Run(ctx, CommandSpec{
		Binary: bin,
		Args:   []string{"daemon-reload"},
	}); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %w", err)
	}
	return nil
}

// RunCronNow triggers an immediate run of the cron job via `systemctl start` and
// captures recent journal output for the service unit.
func (m *CronManager) RunCronNow(ctx context.Context, appID, jobID string) (CronRunResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if m.Runner == nil {
		return CronRunResult{}, ErrMissingRunner
	}

	baseName, err := CronUnitBaseName(appID, jobID)
	if err != nil {
		return CronRunResult{}, err
	}
	serviceUnit := baseName + ".service"

	start := time.Now()
	_, startErr := m.Runner.Run(ctx, CommandSpec{
		Binary: m.systemctlBin(),
		Args:   []string{"start", "--", serviceUnit},
	})
	elapsed := time.Since(start)

	lines := m.JournalLines
	if lines <= 0 {
		lines = 200
	}
	jRes, jErr := m.Runner.Run(ctx, CommandSpec{
		Binary: m.journalctlBin(),
		Args:   []string{"-u", serviceUnit, "-n", strconv.Itoa(lines), "--no-pager", "--output=short-iso"},
	})

	result := CronRunResult{
		UnitName:  serviceUnit,
		Succeeded: startErr == nil,
		Output:    jRes.Stdout,
		Duration:  elapsed,
	}

	if startErr != nil {
		return result, fmt.Errorf("run cron unit %s: %w", serviceUnit, startErr)
	}
	if jErr != nil {
		return result, fmt.Errorf("capture journal for %s: %w", serviceUnit, jErr)
	}
	return result, nil
}

func (m *CronManager) systemctlBin() string {
	if m.SystemctlBinary != "" {
		return m.SystemctlBinary
	}
	return "systemctl"
}

func (m *CronManager) journalctlBin() string {
	if m.JournalctlBinary != "" {
		return m.JournalctlBinary
	}
	return "journalctl"
}
