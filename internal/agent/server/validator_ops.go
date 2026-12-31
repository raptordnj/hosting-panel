package server

import (
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/access"
	"github.com/hosting-panel/hosting-panel/internal/agent/ops"
)

const maxTerminalIdleSec = 86400

var (
	reCronShortID   = regexp.MustCompile(`^[a-z0-9][a-z0-9_]{0,23}$`)
	reSessionIDSafe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:@-]{0,127}$`)

	forbiddenShellNames = map[string]struct{}{
		"sh":         {},
		"bash":       {},
		"dash":       {},
		"ash":        {},
		"zsh":        {},
		"ksh":        {},
		"csh":        {},
		"tcsh":       {},
		"fish":       {},
		"cmd":        {},
		"cmd.exe":    {},
		"powershell": {},
		"pwsh":       {},
	}

	forbiddenTerminalEnvKeys = map[string]struct{}{
		"LD_PRELOAD":      {},
		"LD_LIBRARY_PATH": {},
		"LD_AUDIT":        {},
		"BASH_ENV":        {},
		"ENV":             {},
		"PROMPT_COMMAND":  {},
		"IFS":             {},
		"PATH":            {},
		"SHELL":           {},
		"HOME":            {},
		"USER":            {},
		"LOGNAME":         {},
		"TERM":            {},
	}
)

func validateAccessProtocol(proto agentv1.AccessProtocol, allowUnspecified bool) error {
	switch proto {
	case agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP,
		agentv1.AccessProtocol_ACCESS_PROTOCOL_SSH,
		agentv1.AccessProtocol_ACCESS_PROTOCOL_FTPS,
		agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP_FTPS:
		return nil
	case agentv1.AccessProtocol_ACCESS_PROTOCOL_UNSPECIFIED:
		if allowUnspecified {
			return nil
		}
		return invalidArg("protocol is required")
	default:
		return invalidArg("invalid access protocol %v", proto)
	}
}

// --- Access & Terminal RPC Validators (27-32) ---

func ValidateSyncAccessAccountRequest(req *agentv1.SyncAccessAccountRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := validateSafeID("account_id", req.GetAccountId(), false); err != nil {
		return err
	}
	if err := access.ValidateUsername(req.GetUsername()); err != nil {
		return invalidArg("invalid username: %v", err)
	}
	if err := validateAccessProtocol(req.GetProtocol(), false); err != nil {
		return err
	}
	if _, err := access.ValidateSubpath(req.GetHomeSubpath()); err != nil {
		return invalidArg("invalid home_subpath: %v", err)
	}
	if _, err := access.ValidateCIDRs(req.GetIpAllowlist()); err != nil {
		return invalidArg("invalid ip_allowlist: %v", err)
	}
	if req.GetQuotaMb() < 0 {
		return invalidArg("quota_mb must be non-negative")
	}
	if req.GetUid() < 0 || req.GetGid() < 0 {
		return invalidArg("uid and gid must be non-negative")
	}
	if req.GetShortId() != "" {
		if err := ValidateShortID(req.GetShortId()); err != nil {
			return err
		}
	}
	if req.GetPasswordHash() != "" {
		if err := access.ValidatePasswordHash(req.GetPasswordHash()); err != nil {
			return invalidArg("invalid password_hash: %v", err)
		}
	} else if req.GetEnabled() && (req.GetProtocol() == agentv1.AccessProtocol_ACCESS_PROTOCOL_FTPS || req.GetProtocol() == agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP_FTPS) {
		return invalidArg("password_hash is required for enabled FTPS accounts")
	}
	return nil
}

func ValidateDeleteAccessAccountRequest(req *agentv1.DeleteAccessAccountRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := validateSafeID("account_id", req.GetAccountId(), false); err != nil {
		return err
	}
	if err := access.ValidateUsername(req.GetUsername()); err != nil {
		return invalidArg("invalid username: %v", err)
	}
	return validateAccessProtocol(req.GetProtocol(), true)
}

func ValidateSyncSSHKeysRequest(req *agentv1.SyncSSHKeysRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := validateSafeID("account_id", req.GetAccountId(), false); err != nil {
		return err
	}
	if err := access.ValidateUsername(req.GetUsername()); err != nil {
		return invalidArg("invalid username: %v", err)
	}
	if req.GetHomeDir() != "" {
		if err := ValidatePath(req.GetHomeDir(), true); err != nil {
			return err
		}
	}
	if req.GetUid() < 0 || req.GetGid() < 0 {
		return invalidArg("uid and gid must be non-negative")
	}
	for i, k := range req.GetKeys() {
		if k == nil {
			return invalidArg("keys[%d] must not be nil", i)
		}
		parsed, err := access.ParseAndValidateSSHPublicKey(k.GetPublicKey())
		if err != nil {
			return invalidArg("keys[%d]: %v", i, err)
		}
		if fp := strings.TrimSpace(k.GetFingerprintSha256()); fp != "" {
			if hasControlChars(fp) || fp != parsed.Fingerprint {
				return invalidArg("keys[%d].fingerprint_sha256 does not match public key", i)
			}
		}
	}
	return nil
}

func ValidateListActiveAccessSessionsRequest(req *agentv1.ListActiveAccessSessionsRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if req.GetAppId() != "" {
		if err := ValidateAppID(req.GetAppId()); err != nil {
			return err
		}
	}
	if req.GetUsername() != "" {
		if err := access.ValidateUsername(req.GetUsername()); err != nil {
			return invalidArg("invalid username: %v", err)
		}
	}
	return nil
}

func ValidateKickAccessSessionRequest(req *agentv1.KickAccessSessionRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if req.GetAppId() != "" {
		if err := ValidateAppID(req.GetAppId()); err != nil {
			return err
		}
	}
	if req.GetUsername() != "" {
		if err := access.ValidateUsername(req.GetUsername()); err != nil {
			return invalidArg("invalid username: %v", err)
		}
	}
	if err := validateAccessProtocol(req.GetProtocol(), true); err != nil {
		return err
	}
	sid := req.GetSessionId()
	pid := req.GetPid()
	if sid == "" && pid == 0 {
		return invalidArg("session_id or pid is required")
	}
	if sid != "" && !reSessionIDSafe.MatchString(sid) {
		return invalidArg("invalid session_id %q", sid)
	}
	if pid < 0 || pid == 1 {
		return invalidArg("invalid pid %d", pid)
	}
	return nil
}

// ValidateTerminalInit validates the initial frame of OpenTerminalStream fail-closed.
func ValidateTerminalInit(init *agentv1.TerminalInit) error {
	if init == nil {
		return invalidArg("first terminal frame must contain init")
	}
	if err := ValidateAppID(init.GetAppId()); err != nil {
		return err
	}
	if init.GetUsername() != "" {
		if err := access.ValidateUsername(init.GetUsername()); err != nil {
			return invalidArg("invalid username: %v", err)
		}
	}
	if init.GetUid() < 0 || init.GetGid() < 0 {
		return invalidArg("uid and gid must be non-negative")
	}
	if wd := init.GetWorkingDir(); wd != "" {
		if err := ValidatePath(wd, false); err != nil {
			return err
		}
		if isForbiddenSecretsRef(wd) {
			return invalidArg("working_dir must not reference %s", forbiddenSecretsPref)
		}
	}
	if init.GetCols() > uint32(access.MaxPTYDimension) || init.GetRows() > uint32(access.MaxPTYDimension) {
		return invalidArg("terminal dimensions %dx%d exceed maximum %dx%d", init.GetCols(), init.GetRows(), access.MaxPTYDimension, access.MaxPTYDimension)
	}
	if init.GetIdleTimeoutSeconds() < 0 || init.GetIdleTimeoutSeconds() > maxTerminalIdleSec {
		return invalidArg("idle_timeout_seconds must be in [0, %d]", maxTerminalIdleSec)
	}
	if err := ValidateEnvMap(init.GetEnv()); err != nil {
		return err
	}
	for k := range init.GetEnv() {
		if _, forbidden := forbiddenTerminalEnvKeys[k]; forbidden {
			return invalidArg("terminal env key %q cannot be overridden", k)
		}
	}
	return nil
}

// ValidateTerminalResize validates a PTY window resize frame fail-closed.
func ValidateTerminalResize(resize *agentv1.TerminalResize) error {
	if resize == nil {
		return invalidArg("resize payload must not be nil")
	}
	if resize.GetCols() == 0 || resize.GetRows() == 0 ||
		resize.GetCols() > uint32(access.MaxPTYDimension) ||
		resize.GetRows() > uint32(access.MaxPTYDimension) {
		return invalidArg("invalid terminal resize dimensions %dx%d (allowed 1..%d)", resize.GetCols(), resize.GetRows(), access.MaxPTYDimension)
	}
	return nil
}

// --- Cron RPC Validators (33-35) ---

func validateCronEnvWrapper(args []string) error {
	inOptions := true
	targetIdx := -1
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if inOptions {
			if arg == "--" {
				inOptions = false
				continue
			}
			if arg == "-S" || strings.HasPrefix(arg, "-S") ||
				arg == "--split-string" || strings.HasPrefix(arg, "--split-string=") {
				return invalidArg("env split-string flag %q is forbidden in cron command_argv", arg)
			}
			if arg == "-u" || arg == "--unset" || arg == "-C" || arg == "--chdir" {
				if i+1 >= len(args) {
					return invalidArg("env %s requires an argument in cron command_argv", arg)
				}
				i++
				continue
			}
			if strings.HasPrefix(arg, "-u") || strings.HasPrefix(arg, "--unset=") ||
				strings.HasPrefix(arg, "-C") || strings.HasPrefix(arg, "--chdir=") ||
				arg == "-i" || arg == "--ignore-environment" || arg == "-" {
				continue
			}
			if strings.HasPrefix(arg, "-") {
				return invalidArg("disallowed env flag %q in cron command_argv", arg)
			}
			inOptions = false
		}
		if strings.Contains(arg, "=") && !strings.HasPrefix(arg, "=") && !strings.HasPrefix(arg, "/") {
			continue
		}
		targetIdx = i
		break
	}
	if targetIdx < 0 {
		return invalidArg("env wrapper in cron command_argv must specify a target executable")
	}
	targetBin := strings.ToLower(filepath.Base(args[targetIdx]))
	if targetBin == "env" {
		return invalidArg("nested env wrapper is forbidden in cron command_argv")
	}
	if _, isShell := forbiddenShellNames[targetBin]; isShell {
		return invalidArg("shell binary %q via env wrapper is forbidden in cron command_argv", args[targetIdx])
	}
	return nil
}

func ValidateApplyCronUnitRequest(req *agentv1.ApplyCronUnitRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if _, err := ops.CronUnitBaseName(req.GetAppId(), req.GetJobId()); err != nil {
		return invalidArg("invalid cron job_id: %v", err)
	}
	if req.GetShortId() != "" && !reCronShortID.MatchString(req.GetShortId()) {
		return invalidArg("invalid short_id %q: must match ^[a-z0-9][a-z0-9_]{0,23}$", req.GetShortId())
	}
	if hasControlChars(req.GetName()) {
		return invalidArg("name contains forbidden control characters")
	}
	if _, err := ops.CronToOnCalendar(req.GetSchedule()); err != nil {
		return invalidArg("invalid cron schedule: %v", err)
	}
	argv := req.GetCommandArgv()
	if err := validateCommandArgv(argv); err != nil {
		return err
	}
	if !strings.HasPrefix(argv[0], "/") {
		return invalidArg("command_argv[0] %q must be an absolute path", argv[0])
	}
	if _, isShell := forbiddenShellNames[strings.ToLower(filepath.Base(argv[0]))]; isShell {
		return invalidArg("shell binary %q is forbidden in cron command_argv", argv[0])
	}
	if strings.ToLower(filepath.Base(argv[0])) == "env" {
		if err := validateCronEnvWrapper(argv[1:]); err != nil {
			return err
		}
	}
	for i, arg := range argv {
		if hasControlChars(arg) {
			return invalidArg("command_argv[%d] contains forbidden control characters", i)
		}
	}
	if req.GetWorkingDir() != "" {
		if err := ValidatePath(req.GetWorkingDir(), true); err != nil {
			return err
		}
	}
	if req.GetUsername() != "" && !reUnixName.MatchString(req.GetUsername()) {
		return invalidArg("invalid username %q", req.GetUsername())
	}
	if req.GetGroupName() != "" && !reUnixName.MatchString(req.GetGroupName()) {
		return invalidArg("invalid group_name %q", req.GetGroupName())
	}
	if req.GetEnvironmentFile() != "" {
		if err := ValidatePath(req.GetEnvironmentFile(), true); err != nil {
			return err
		}
	}
	if req.GetTimeoutSeconds() < 0 || req.GetTimeoutSeconds() > 86400 {
		return invalidArg("timeout_seconds must be in [0, 86400]")
	}
	if req.GetMemoryMaxMb() < 0 {
		return invalidArg("memory_max_mb must be non-negative")
	}
	return nil
}

func ValidateRemoveCronUnitRequest(req *agentv1.RemoveCronUnitRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if _, err := ops.CronUnitBaseName(req.GetAppId(), req.GetJobId()); err != nil {
		return invalidArg("invalid cron job_id: %v", err)
	}
	return nil
}

func ValidateRunCronNowRequest(req *agentv1.RunCronNowRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if _, err := ops.CronUnitBaseName(req.GetAppId(), req.GetJobId()); err != nil {
		return invalidArg("invalid cron job_id: %v", err)
	}
	if req.GetTimeoutSeconds() < 0 || req.GetTimeoutSeconds() > 86400 {
		return invalidArg("timeout_seconds must be in [0, 86400]")
	}
	return nil
}

// --- Security & Host Services RPC Validators (42-47) ---

func ValidateApplyFirewallRuleRequest(req *agentv1.ApplyFirewallRuleRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := validateSafeID("rule_id", req.GetRuleId(), false); err != nil {
		return err
	}
	if _, err := ops.ValidateFirewallRuleForApply(ops.FirewallRule{
		Action:    req.GetAction(),
		Direction: req.GetDirection(),
		Protocol:  req.GetProtocol(),
		Port:      req.GetPortRange(),
		Source:    req.GetSourceCidr(),
		Comment:   req.GetComment(),
	}); err != nil {
		return invalidArg("invalid firewall rule: %v", err)
	}
	return nil
}

func ValidateDeleteFirewallRuleRequest(req *agentv1.DeleteFirewallRuleRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := validateSafeID("rule_id", req.GetRuleId(), false); err != nil {
		return err
	}
	if _, err := ops.ValidateFirewallRule(ops.FirewallRule{
		Action:    req.GetAction(),
		Direction: req.GetDirection(),
		Protocol:  req.GetProtocol(),
		Port:      req.GetPortRange(),
		Source:    req.GetSourceCidr(),
	}); err != nil {
		return invalidArg("invalid firewall rule: %v", err)
	}
	return nil
}

func ValidateListFail2BanJailsRequest(req *agentv1.ListFail2BanJailsRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	return nil
}

func ValidateUnbanIPRequest(req *agentv1.UnbanIPRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ops.ValidateFail2BanJail(req.GetJail()); err != nil {
		return invalidArg("invalid jail: %v", err)
	}
	rawIP := req.GetIpAddress()
	if rawIP == "" || rawIP != strings.TrimSpace(rawIP) || hasControlChars(rawIP) {
		return invalidArg("invalid ip_address %q", rawIP)
	}
	addr, err := netip.ParseAddr(rawIP)
	if err != nil || addr.Zone() != "" {
		return invalidArg("invalid ip_address %q", rawIP)
	}
	return nil
}

func ValidateListHostServicesRequest(req *agentv1.ListHostServicesRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	return nil
}

func ValidateManageHostServiceRequest(req *agentv1.ManageHostServiceRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ops.ValidateServiceName(req.GetName()); err != nil {
		return invalidArg("invalid host service %q: %v", req.GetName(), err)
	}
	switch req.GetAction() {
	case agentv1.ProcessAction_PROCESS_ACTION_START,
		agentv1.ProcessAction_PROCESS_ACTION_STOP,
		agentv1.ProcessAction_PROCESS_ACTION_RESTART,
		agentv1.ProcessAction_PROCESS_ACTION_RELOAD,
		agentv1.ProcessAction_PROCESS_ACTION_STATUS:
		return nil
	default:
		return invalidArg("invalid host service action %v (allowed: START, STOP, RESTART, RELOAD, STATUS)", req.GetAction())
	}
}
