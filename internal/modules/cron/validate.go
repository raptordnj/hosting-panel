package cron

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var (
	systemdCalendarSafeRe = regexp.MustCompile(`^[A-Za-z0-9*,./:~ +-]+$`)

	forbiddenShellBinaries = map[string]struct{}{
		"sh":         {},
		"bash":       {},
		"rbash":      {},
		"dash":       {},
		"ash":        {},
		"zsh":        {},
		"ksh":        {},
		"mksh":       {},
		"csh":        {},
		"tcsh":       {},
		"fish":       {},
		"cmd":        {},
		"cmd.exe":    {},
		"powershell": {},
		"pwsh":       {},
	}

	cronMacros = map[string]struct{}{
		"@yearly":   {},
		"@annually": {},
		"@monthly":  {},
		"@weekly":   {},
		"@daily":    {},
		"@midnight": {},
		"@hourly":   {},
		"@minutely": {},
	}

	systemdCalendarKeywords = map[string]struct{}{
		"minutely":     {},
		"hourly":       {},
		"daily":        {},
		"monthly":      {},
		"weekly":       {},
		"yearly":       {},
		"annually":     {},
		"quarterly":    {},
		"semiannually": {},
	}

	monthNames = map[string]int{
		"JAN": 1, "FEB": 2, "MAR": 3, "APR": 4,
		"MAY": 5, "JUN": 6, "JUL": 7, "AUG": 8,
		"SEP": 9, "OCT": 10, "NOV": 11, "DEC": 12,
	}

	dowNames = map[string]int{
		"SUN": 0, "MON": 1, "TUE": 2, "WED": 3,
		"THU": 4, "FRI": 5, "SAT": 6,
	}
)

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func isForbiddenShell(bin string) bool {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(bin)))
	_, forbidden := forbiddenShellBinaries[base]
	return forbidden
}

func hasPathTraversal(p string) bool {
	if strings.ContainsRune(p, '\\') {
		return true
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// ValidateJobName validates a cron job display name.
func ValidateJobName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", fmt.Errorf("%w: name is required", ErrInvalidInput)
	}
	if len(name) > MaxJobNameLen {
		return "", fmt.Errorf("%w: name exceeds %d characters", ErrInvalidInput, MaxJobNameLen)
	}
	if hasControlChars(name) {
		return "", fmt.Errorf("%w: name must not contain control characters", ErrInvalidInput)
	}
	return name, nil
}

// ValidateTimeoutSeconds validates and defaults a job timeout in seconds.
func ValidateTimeoutSeconds(timeout int) (int, error) {
	if timeout == 0 {
		return DefaultTimeoutSeconds, nil
	}
	if timeout < 1 || timeout > MaxTimeoutSeconds {
		return 0, fmt.Errorf("%w: timeout_seconds must be between 1 and %d", ErrInvalidInput, MaxTimeoutSeconds)
	}
	return timeout, nil
}

// ValidateCommandArgv enforces strict argv-only execution, requiring an absolute binary
// path and forbidding shell interpreters, env-wrapped shell escapes, path traversal, and
// control characters across all arguments.
func ValidateCommandArgv(argv []string) ([]string, error) {
	if len(argv) == 0 {
		return nil, fmt.Errorf("%w: command_argv must not be empty", ErrInvalidInput)
	}
	if len(argv) > MaxArgvCount {
		return nil, fmt.Errorf("%w: command_argv exceeds maximum of %d arguments", ErrInvalidInput, MaxArgvCount)
	}

	bin := argv[0]
	if bin == "" || strings.TrimSpace(bin) != bin {
		return nil, fmt.Errorf("%w: command_argv[0] must be a non-empty binary path without surrounding whitespace", ErrInvalidInput)
	}
	if hasControlChars(bin) || strings.ContainsAny(bin, " \t;|&$`\"'<>()") || hasPathTraversal(bin) {
		return nil, fmt.Errorf("%w: command_argv[0] contains unsafe characters: %q", ErrInvalidInput, bin)
	}
	if !strings.HasPrefix(bin, "/") {
		return nil, fmt.Errorf("%w: command_argv[0] must be an absolute executable path: %q", ErrInvalidInput, bin)
	}
	if isForbiddenShell(bin) {
		return nil, fmt.Errorf("%w: shell binary execution is forbidden: %q", ErrInvalidInput, bin)
	}

	totalBytes := 0
	out := make([]string, len(argv))
	for i, arg := range argv {
		if hasControlChars(arg) {
			return nil, fmt.Errorf("%w: command_argv[%d] contains forbidden control characters", ErrInvalidInput, i)
		}
		totalBytes += len(arg)
		if totalBytes > MaxArgvTotalBytes {
			return nil, fmt.Errorf("%w: command_argv exceeds maximum total length of %d bytes", ErrInvalidInput, MaxArgvTotalBytes)
		}
		out[i] = arg
	}

	// Prevent bypasses via `/usr/bin/env bash ...` or `/usr/bin/env -S ...`.
	if strings.EqualFold(filepath.Base(bin), "env") {
		if err := validateEnvWrapperArgs(out[1:]); err != nil {
			return nil, err
		}
	}

	return out, nil
}

func validateEnvWrapperArgs(args []string) error {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "-S" || strings.HasPrefix(arg, "-S") || arg == "--split-string" || strings.HasPrefix(arg, "--split-string=") {
			return fmt.Errorf("%w: env split-string execution is forbidden", ErrInvalidInput)
		}
		if arg == "--" {
			if i+1 >= len(args) {
				return fmt.Errorf("%w: env invocation missing target command", ErrInvalidInput)
			}
			return validateEnvTargetBinary(args[i+1])
		}
		// Flags that consume the next argv token as their argument (-u NAME, -C DIR).
		if arg == "-u" || arg == "--unset" || arg == "-C" || arg == "--chdir" {
			i++
			continue
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		if strings.ContainsRune(arg, '=') {
			continue
		}
		return validateEnvTargetBinary(arg)
	}
	return fmt.Errorf("%w: env invocation missing target command", ErrInvalidInput)
}

func validateEnvTargetBinary(target string) error {
	if target == "" || hasControlChars(target) || strings.ContainsAny(target, " \t;|&$`\"'<>()") || hasPathTraversal(target) {
		return fmt.Errorf("%w: env target binary contains unsafe characters: %q", ErrInvalidInput, target)
	}
	if isForbiddenShell(target) || strings.EqualFold(filepath.Base(target), "env") {
		return fmt.Errorf("%w: shell or nested env execution via env is forbidden: %q", ErrInvalidInput, target)
	}
	return nil
}

// ValidateSchedule enforces valid 5-field POSIX cron syntax, @macros, or safe
// systemd OnCalendar expressions (rejecting shell/systemd unit injection).
func ValidateSchedule(expr string) (string, error) {
	raw := strings.TrimSpace(expr)
	if raw == "" {
		return "", fmt.Errorf("%w: schedule is required", ErrInvalidInput)
	}
	if len(raw) > MaxScheduleLen {
		return "", fmt.Errorf("%w: schedule exceeds %d characters", ErrInvalidInput, MaxScheduleLen)
	}
	if hasControlChars(raw) || strings.ContainsAny(raw, ";|&$`\"'\\<>()") {
		return "", fmt.Errorf("%w: schedule contains forbidden characters", ErrInvalidInput)
	}

	lower := strings.ToLower(raw)
	if _, ok := cronMacros[lower]; ok {
		return lower, nil
	}
	if _, ok := systemdCalendarKeywords[lower]; ok {
		return lower, nil
	}
	if strings.HasPrefix(lower, "calendar:") {
		cal := strings.TrimSpace(raw[len("calendar:"):])
		validated, err := validateSystemdOnCalendar(cal)
		if err != nil {
			return "", err
		}
		return "calendar:" + validated, nil
	}

	fields := strings.Fields(raw)
	if len(fields) == 5 && !isNativeSystemdCalendar(raw) {
		if err := validateFiveFieldCron(fields); err != nil {
			return "", err
		}
		return strings.Join(fields, " "), nil
	}

	if isNativeSystemdCalendar(raw) {
		return validateSystemdOnCalendar(raw)
	}

	return "", fmt.Errorf("%w: invalid cron schedule %q (expected 5-field cron, @macro, or systemd OnCalendar)", ErrInvalidInput, expr)
}

func isNativeSystemdCalendar(s string) bool {
	return strings.Contains(s, ":") || strings.Contains(s, "..") || strings.Contains(s, "*-")
}

func validateSystemdOnCalendar(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" || hasControlChars(s) {
		return "", fmt.Errorf("%w: empty or unsafe OnCalendar expression", ErrInvalidInput)
	}
	if _, ok := systemdCalendarKeywords[strings.ToLower(s)]; ok {
		return strings.ToLower(s), nil
	}
	if !systemdCalendarSafeRe.MatchString(s) {
		return "", fmt.Errorf("%w: OnCalendar contains disallowed characters: %q", ErrInvalidInput, s)
	}
	if !strings.Contains(s, ":") && !strings.Contains(s, "-") {
		return "", fmt.Errorf("%w: OnCalendar missing date/time syntax: %q", ErrInvalidInput, s)
	}
	tokens := strings.Fields(s)
	if len(tokens) == 0 || len(tokens) > 4 {
		return "", fmt.Errorf("%w: invalid OnCalendar token count in %q", ErrInvalidInput, s)
	}
	for _, tok := range tokens {
		if strings.Contains(tok, ":") {
			parts := strings.Split(tok, ":")
			if len(parts) < 2 || len(parts) > 3 {
				return "", fmt.Errorf("%w: malformed time component %q", ErrInvalidInput, tok)
			}
			for _, p := range parts {
				if p == "" {
					return "", fmt.Errorf("%w: empty time segment in %q", ErrInvalidInput, tok)
				}
			}
		}
	}
	return strings.Join(tokens, " "), nil
}

func validateFiveFieldCron(fields []string) error {
	if err := validateCronField(fields[0], 0, 59, nil); err != nil {
		return fmt.Errorf("%w: minute: %v", ErrInvalidInput, err)
	}
	if err := validateCronField(fields[1], 0, 23, nil); err != nil {
		return fmt.Errorf("%w: hour: %v", ErrInvalidInput, err)
	}
	if err := validateCronField(fields[2], 1, 31, nil); err != nil {
		return fmt.Errorf("%w: day-of-month: %v", ErrInvalidInput, err)
	}
	if err := validateCronField(fields[3], 1, 12, monthNames); err != nil {
		return fmt.Errorf("%w: month: %v", ErrInvalidInput, err)
	}
	if err := validateCronField(fields[4], 0, 7, dowNames); err != nil {
		return fmt.Errorf("%w: day-of-week: %v", ErrInvalidInput, err)
	}
	return nil
}

func validateCronField(field string, minVal, maxVal int, names map[string]int) error {
	if field == "" {
		return errors.New("empty field")
	}
	if field == "*" {
		return nil
	}
	for _, item := range strings.Split(field, ",") {
		if item == "" {
			return fmt.Errorf("empty list element in %q", field)
		}
		var base, stepStr string
		if slashIdx := strings.IndexByte(item, '/'); slashIdx >= 0 {
			if strings.Count(item, "/") > 1 {
				return fmt.Errorf("multiple '/' in %q", item)
			}
			base = item[:slashIdx]
			stepStr = item[slashIdx+1:]
			step, err := strconv.Atoi(stepStr)
			if err != nil || step <= 0 || step > maxVal {
				return fmt.Errorf("invalid step %q", stepStr)
			}
		} else {
			base = item
		}

		switch {
		case base == "*":
		case strings.Contains(base, "-"):
			bounds := strings.Split(base, "-")
			if len(bounds) != 2 {
				return fmt.Errorf("invalid range %q", base)
			}
			start, err := parseCronAtom(bounds[0], minVal, maxVal, names)
			if err != nil {
				return err
			}
			end, err := parseCronAtom(bounds[1], minVal, maxVal, names)
			if err != nil {
				return err
			}
			if start > end {
				return fmt.Errorf("range start %d > end %d", start, end)
			}
		default:
			if _, err := parseCronAtom(base, minVal, maxVal, names); err != nil {
				return err
			}
		}
	}
	return nil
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
