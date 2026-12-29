package php

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes/providers/common"
)

// MigrationPolicy controls whether Laravel database migrations run during deployment.
type MigrationPolicy string

const (
	// MigrationPolicyManualOnly is the mandatory safe default: artisan migrate
	// is NEVER executed automatically during deployment.
	MigrationPolicyManualOnly MigrationPolicy = "MANUAL_ONLY"
	// MigrationPolicyAutoWithSnapshot captures a pre-migration database snapshot
	// before executing artisan migrate --force.
	MigrationPolicyAutoWithSnapshot MigrationPolicy = "AUTO_WITH_SNAPSHOT"
	// MigrationPolicyAuto runs artisan migrate --force automatically without snapshot.
	MigrationPolicyAuto MigrationPolicy = "AUTO"

	// MigrationsSkippedAuditMessage is recorded in BuildArtifact.Metadata["migration_audit"]
	// whenever migrations are skipped under MANUAL_ONLY policy.
	MigrationsSkippedAuditMessage = "migrations skipped by policy"
)

var (
	queueNamesRe        = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9,._-]{0,127}$`)
	embeddedURLCredsRe  = regexp.MustCompile(`://[^/\s@]+:[^/\s@]+@`)
	composerAuthArgKeys = []string{
		"composer_auth",
		"http-basic",
		"github-oauth",
		"gitlab-oauth",
		"gitlab-token",
		"gitlab-domains",
		"bitbucket-oauth",
		"bearer.",
		"custom-headers",
		"--auth",
		"--password",
	}
	validOctaneServers = map[string]struct{}{
		"swoole":     {},
		"frankenphp": {},
		"roadrunner": {},
	}
	forbiddenManualMigrationCmds = map[string]struct{}{
		"migrate":          {},
		"migrate:fresh":    {},
		"migrate:refresh":  {},
		"migrate:reset":    {},
		"migrate:rollback": {},
		"migrate:install":  {},
		"db:wipe":          {},
	}
)

// TimerUnitSpec holds validated systemd.timer configuration for Laravel's
// `artisan schedule:run` (or generic scheduled PHP tasks).
type TimerUnitSpec struct {
	UnitName           string `json:"unit_name"`
	ServiceUnit        string `json:"service_unit"`
	Description        string `json:"description"`
	OnCalendar         string `json:"on_calendar"`
	Persistent         bool   `json:"persistent"`
	RandomizedDelaySec int    `json:"randomized_delay_sec,omitempty"`
}

// LaravelCompanions collects all optional Laravel companion unit and Nginx specs
// enabled on an application.
type LaravelCompanions struct {
	QueueWorker      *runtimes.ServiceUnitSpec `json:"queue_worker,omitempty"`
	Reverb           *runtimes.ServiceUnitSpec `json:"reverb,omitempty"`
	ReverbNginx      *runtimes.NginxSiteSpec   `json:"reverb_nginx,omitempty"`
	Octane           *runtimes.ServiceUnitSpec `json:"octane,omitempty"`
	SchedulerTimer   *TimerUnitSpec            `json:"scheduler_timer,omitempty"`
	SchedulerService *runtimes.ServiceUnitSpec `json:"scheduler_service,omitempty"`
}

// ParseMigrationPolicy parses and validates options["migration_policy"],
// defaulting strictly to MANUAL_ONLY when empty.
func ParseMigrationPolicy(raw string) (MigrationPolicy, error) {
	if err := common.ValidateNoInjection("migration_policy", raw); err != nil {
		return "", err
	}
	norm := strings.ToUpper(strings.TrimSpace(raw))
	switch norm {
	case "", string(MigrationPolicyManualOnly):
		return MigrationPolicyManualOnly, nil
	case string(MigrationPolicyAutoWithSnapshot):
		return MigrationPolicyAutoWithSnapshot, nil
	case string(MigrationPolicyAuto):
		return MigrationPolicyAuto, nil
	default:
		return "", fmt.Errorf("%w: unsupported migration_policy %q (expected MANUAL_ONLY, AUTO_WITH_SNAPSHOT, or AUTO)", runtimes.ErrInvalidInput, raw)
	}
}

// ValidateComposerArgv enforces common.ValidateArgv AND rejects any attempt to
// pass Composer credentials or auth tokens via CLI argv.
func ValidateComposerArgv(field string, argv []string) error {
	if err := common.ValidateArgv(field, argv); err != nil {
		return err
	}
	for _, arg := range argv {
		lower := strings.ToLower(arg)
		for _, bad := range composerAuthArgKeys {
			if strings.Contains(lower, bad) {
				return fmt.Errorf("%w: %s must never pass Composer auth tokens in CLI argv (use COMPOSER_AUTH env or 0640 auth.json)", runtimes.ErrInvalidInput, field)
			}
		}
		if embeddedURLCredsRe.MatchString(arg) {
			return fmt.Errorf("%w: %s must never pass embedded credentials in CLI argv", runtimes.ErrInvalidInput, field)
		}
	}
	return nil
}

// ValidateNoMigrationBypass prevents custom build/install commands from executing
// `artisan migrate` while the app's migration policy is MANUAL_ONLY.
func ValidateNoMigrationBypass(field string, argv []string, policy MigrationPolicy) error {
	if policy != MigrationPolicyManualOnly {
		return nil
	}
	seenArtisan := false
	expectInlineCode := false
	expectFileArg := false

	checkInline := func(code string) error {
		lc := strings.ToLower(code)
		if strings.Contains(lc, "migrate") || strings.Contains(lc, "db:wipe") || strings.Contains(lc, "schema:load") {
			return fmt.Errorf("%w: %s cannot invoke migrations via inline PHP when migration_policy is MANUAL_ONLY", runtimes.ErrInvalidInput, field)
		}
		return nil
	}

	for _, arg := range argv {
		trimmed := strings.TrimSpace(arg)
		lower := strings.ToLower(trimmed)

		if expectInlineCode {
			expectInlineCode = false
			if err := checkInline(trimmed); err != nil {
				return err
			}
			continue
		}
		if expectFileArg {
			expectFileArg = false
			if strings.ToLower(filepath.Base(trimmed)) == "artisan" {
				seenArtisan = true
			}
			continue
		}

		// File execution flags: -f <file>, -f<file>, --file <file>, --file=<file>.
		switch {
		case trimmed == "-f" || lower == "--file":
			expectFileArg = true
			continue
		case strings.HasPrefix(trimmed, "-f") && len(trimmed) > 2:
			if strings.ToLower(filepath.Base(trimmed[2:])) == "artisan" {
				seenArtisan = true
			}
			continue
		case strings.HasPrefix(lower, "--file="):
			if strings.ToLower(filepath.Base(trimmed[len("--file="):])) == "artisan" {
				seenArtisan = true
			}
			continue
		}

		// Inline PHP execution flags: -r/-R/-B/-E and --run/--process-code/--process-begin/--process-end.
		switch trimmed {
		case "-r", "-R", "-B", "-E", "--run", "--process-code", "--process-begin", "--process-end":
			expectInlineCode = true
			continue
		}
		if !strings.HasPrefix(trimmed, "--") && len(trimmed) > 2 &&
			(strings.HasPrefix(trimmed, "-r") || strings.HasPrefix(trimmed, "-R") ||
				strings.HasPrefix(trimmed, "-B") || strings.HasPrefix(trimmed, "-E")) {
			if err := checkInline(trimmed[2:]); err != nil {
				return err
			}
			continue
		}
		matchedInlineLong := false
		for _, prefix := range []string{"--run=", "--process-code=", "--process-begin=", "--process-end="} {
			if strings.HasPrefix(lower, prefix) {
				if err := checkInline(trimmed[len(prefix):]); err != nil {
					return err
				}
				matchedInlineLong = true
				break
			}
		}
		if matchedInlineLong {
			continue
		}

		base := strings.ToLower(filepath.Base(trimmed))
		if base == "artisan" {
			seenArtisan = true
			continue
		}
		if seenArtisan {
			if _, forbidden := forbiddenManualMigrationCmds[lower]; forbidden ||
				(strings.HasPrefix(lower, "migrat") && lower != "migrate:status") ||
				lower == "schema:load" {
				return fmt.Errorf("%w: %s cannot invoke %q when migration_policy is MANUAL_ONLY", runtimes.ErrInvalidInput, field, arg)
			}
		}
	}
	return nil
}

// ComposerAuthEnv constructs isolated Composer v2 environment variables,
// passing auth strictly via COMPOSER_AUTH env or a 0640 auth.json directory
// (COMPOSER_HOME) and NEVER via CLI argv.
func ComposerAuthEnv(opts map[string]string, sharedDir string) (map[string]string, string, error) {
	env := map[string]string{
		"COMPOSER_CACHE_DIR":       filepath.Join(sharedDir, "composer-cache"),
		"COMPOSER_NO_INTERACTION":  "1",
		"COMPOSER_ALLOW_SUPERUSER": "0",
	}

	if rawAuth, ok := opts["composer_auth"]; ok && rawAuth != "" {
		if strings.ContainsRune(rawAuth, '\x00') {
			return nil, "", fmt.Errorf("%w: composer_auth contains NUL byte", runtimes.ErrInvalidInput)
		}
		trimmed := strings.TrimSpace(rawAuth)
		if !json.Valid([]byte(trimmed)) {
			return nil, "", fmt.Errorf("%w: composer_auth must be valid JSON", runtimes.ErrInvalidInput)
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(trimmed), &obj); err != nil || obj == nil {
			return nil, "", fmt.Errorf("%w: composer_auth must be a JSON object", runtimes.ErrInvalidInput)
		}
		env["COMPOSER_AUTH"] = trimmed
		return env, "env", nil
	}

	authFile := opts["composer_auth_json_path"]
	if authFile == "" {
		authFile = opts["composer_auth_file"]
	}
	if authFile != "" {
		if err := common.ValidateAbsolutePath("composer_auth_json_path", authFile); err != nil {
			return nil, "", err
		}
		if filepath.Base(authFile) != "auth.json" {
			return nil, "", fmt.Errorf("%w: composer_auth_json_path must point to a 0640 auth.json file", runtimes.ErrInvalidInput)
		}
		env["COMPOSER_HOME"] = filepath.Dir(authFile)
		return env, "auth_json_0640", nil
	}

	return env, "none", nil
}

func resolveComposerBinary(opts map[string]string) (string, error) {
	bin := opts["composer_bin"]
	if bin == "" {
		return "composer", nil
	}
	if err := common.ValidateAbsolutePath("composer_bin", bin); err != nil {
		return "", err
	}
	if err := common.ValidateArgv("composer_bin", []string{bin}); err != nil {
		return "", err
	}
	return bin, nil
}

func verifyAuthJSONFile(ctx context.Context, node runtimes.NodeClient, authFile string) error {
	exists, err := node.FileExists(ctx, authFile)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("%w: composer auth.json not found at %s", runtimes.ErrNotFound, authFile)
	}
	res, err := node.RunCommand(ctx, runtimes.CommandRequest{
		Command:        []string{"stat", "-c", "%a", authFile},
		TimeoutSeconds: 10,
	})
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("verify permissions of %s failed (exit %d): %s", authFile, res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	mode := strings.TrimSpace(res.Stdout)
	if mode != "640" && mode != "600" && mode != "0640" && mode != "0600" {
		return fmt.Errorf("%w: composer auth.json %s must have mode 0640 or 0600 (got %q)", runtimes.ErrInvalidInput, authFile, mode)
	}
	return nil
}

func runComposerInstall(ctx context.Context, node runtimes.NodeClient, workDir, phpBin, sharedDir string, opts map[string]string, logs runtimes.LogSink) (string, error) {
	composerBin, err := resolveComposerBinary(opts)
	if err != nil {
		return "", err
	}
	env, authMode, err := ComposerAuthEnv(opts, sharedDir)
	if err != nil {
		return "", err
	}
	if authMode == "auth_json_0640" {
		authFile := opts["composer_auth_json_path"]
		if authFile == "" {
			authFile = opts["composer_auth_file"]
		}
		if err := verifyAuthJSONFile(ctx, node, authFile); err != nil {
			return "", err
		}
	}
	env["PHP_BINARY"] = phpBin
	if binDir := filepath.Dir(phpBin); binDir != "" && binDir != "." {
		env["PATH"] = binDir + ":/usr/local/bin:/usr/bin:/bin"
	}

	cmd := []string{composerBin, "install", "--no-dev", "--optimize-autoloader", "--no-interaction"}
	if err := ValidateComposerArgv("composer_install", cmd); err != nil {
		return "", err
	}
	if err := runPHPCommand(ctx, node, workDir, cmd, env, logs); err != nil {
		return "", err
	}
	return authMode, nil
}

func runLaravelBuild(ctx context.Context, app runtimes.AppContext, workDir, phpBin, sharedDir string, metadata map[string]string, logs runtimes.LogSink) error {
	policy, err := ParseMigrationPolicy(app.Spec.Options["migration_policy"])
	if err != nil {
		return err
	}
	metadata["migration_policy"] = string(policy)

	// Guard custom InstallCommand / BuildCommand against MANUAL_ONLY bypass and secret leakage.
	if len(app.Spec.InstallCommand) > 0 {
		if err := ValidateComposerArgv("install_command", app.Spec.InstallCommand); err != nil {
			return err
		}
		if err := ValidateNoMigrationBypass("install_command", app.Spec.InstallCommand, policy); err != nil {
			return err
		}
	}
	if len(app.Spec.BuildCommand) > 0 {
		if err := ValidateComposerArgv("build_command", app.Spec.BuildCommand); err != nil {
			return err
		}
		if err := ValidateNoMigrationBypass("build_command", app.Spec.BuildCommand, policy); err != nil {
			return err
		}
	}

	skipComposer, err := common.ParseOptionalBool(app.Spec.Options, "skip_composer", false)
	if err != nil {
		return err
	}
	if !skipComposer {
		authMode, err := runComposerInstall(ctx, app.Node, workDir, phpBin, sharedDir, app.Spec.Options, logs)
		if err != nil {
			return err
		}
		metadata["composer_auth_mode"] = authMode
	}

	// Execute custom install/build commands if provided.
	baseEnv := map[string]string{
		"APP_ENV":   "production",
		"APP_DEBUG": "false",
	}
	if len(app.Spec.InstallCommand) > 0 {
		if err := runPHPCommand(ctx, app.Node, workDir, app.Spec.InstallCommand, baseEnv, logs); err != nil {
			return err
		}
	}
	if len(app.Spec.BuildCommand) > 0 {
		if err := runPHPCommand(ctx, app.Node, workDir, app.Spec.BuildCommand, baseEnv, logs); err != nil {
			return err
		}
	}

	// Laravel artisan automation: storage:link, config:cache, route:cache, view:cache.
	storageLink, err := common.ParseOptionalBool(app.Spec.Options, "laravel_storage_link", true)
	if err != nil {
		return err
	}
	if storageLink {
		if err := runPHPCommand(ctx, app.Node, workDir, []string{phpBin, "artisan", "storage:link"}, baseEnv, logs); err != nil {
			return err
		}
	}

	for _, artisanStep := range []string{"config:cache", "route:cache", "view:cache"} {
		if err := runPHPCommand(ctx, app.Node, workDir, []string{phpBin, "artisan", artisanStep}, baseEnv, logs); err != nil {
			return err
		}
	}

	// Strict Migration Safety Policy (Review Focus #3).
	switch policy {
	case MigrationPolicyManualOnly:
		// NEVER execute `artisan migrate` under MANUAL_ONLY.
		metadata["migration_audit"] = MigrationsSkippedAuditMessage
		metadata["irreversible_migration_ran"] = "false"
		if logs != nil {
			_ = logs.WriteLog("stdout", []byte(MigrationsSkippedAuditMessage+"\n"))
		}
	case MigrationPolicyAutoWithSnapshot:
		snapshotPath, snapCmd, err := buildPreMigrationSnapshotCommand(app, sharedDir)
		if err != nil {
			return err
		}
		if err := runPHPCommand(ctx, app.Node, workDir, snapCmd, baseEnv, logs); err != nil {
			return fmt.Errorf("pre-migration DB snapshot failed (aborting migrate): %w", err)
		}
		metadata["pre_migration_snapshot"] = snapshotPath
		metadata["migration_snapshot_taken"] = "true"
		if logs != nil {
			_ = logs.WriteLog("stdout", []byte("pre-migration DB snapshot captured: "+snapshotPath+"\n"))
		}

		if err := runPHPCommand(ctx, app.Node, workDir, []string{phpBin, "artisan", "migrate", "--force"}, baseEnv, logs); err != nil {
			return err
		}
		metadata["irreversible_migration_ran"] = "true"
		metadata["migration_audit"] = "migrations executed with pre-migration snapshot"
	case MigrationPolicyAuto:
		if err := runPHPCommand(ctx, app.Node, workDir, []string{phpBin, "artisan", "migrate", "--force"}, baseEnv, logs); err != nil {
			return err
		}
		metadata["irreversible_migration_ran"] = "true"
		metadata["migration_audit"] = "migrations executed automatically"
	}

	return nil
}

func buildPreMigrationSnapshotCommand(app runtimes.AppContext, sharedDir string) (string, []string, error) {
	shortID := strings.TrimSpace(app.Spec.ShortID)
	if shortID == "" {
		shortID = deriveShortID(app.Spec.AppID)
	}
	if err := validateShortID(shortID); err != nil {
		return "", nil, err
	}
	snapshotPath := filepath.Join(sharedDir, "snapshots", "pre-migrate-"+shortID+".dump")
	if err := common.ValidateAbsolutePath("pre_migration_snapshot", snapshotPath); err != nil {
		return "", nil, err
	}

	dbEngine := strings.ToLower(strings.TrimSpace(app.Spec.Options["db_engine"]))
	switch dbEngine {
	case "", "postgres", "postgresql", "pgsql":
		// Credentials are supplied strictly via PG* environment variables, never CLI argv.
		return snapshotPath, []string{"pg_dump", "--format=custom", "--file=" + snapshotPath}, nil
	case "mysql", "mariadb":
		// Credentials are supplied strictly via MYSQL_PWD / defaults file, never CLI argv.
		return snapshotPath, []string{"mysqldump", "--single-transaction", "--result-file=" + snapshotPath}, nil
	default:
		return "", nil, fmt.Errorf("%w: unsupported db_engine %q for pre-migration snapshot", runtimes.ErrInvalidInput, dbEngine)
	}
}

// BuildQueueWorkerUnit constructs a hardened systemd unit for Laravel queue workers
// (`artisan queue:work` by default, or `artisan horizon` when laravel_queue_mode=horizon).
func BuildQueueWorkerUnit(app runtimes.AppContext, release runtimes.ReleaseContext) (runtimes.ServiceUnitSpec, error) {
	shortID, poolName, workDir, phpBin, err := resolveCompanionContext(app, release)
	if err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}

	mode := strings.ToLower(strings.TrimSpace(app.Spec.Options["laravel_queue_mode"]))
	var unitName string
	var desc string
	var execStart []string
	var execReload []string
	timeoutStop := 60

	switch mode {
	case "horizon":
		unitName = "app-" + shortID + "-horizon.service"
		desc = fmt.Sprintf("Hosting Panel Laravel Horizon %s", app.Spec.AppID)
		execStart = []string{phpBin, "artisan", "horizon"}
		execReload = []string{phpBin, "artisan", "horizon:terminate"}
	case "", "queue", "database", "redis", "sqs":
		unitName = "app-" + shortID + "-queue.service"
		desc = fmt.Sprintf("Hosting Panel Laravel Queue Worker %s", app.Spec.AppID)
		execStart = []string{phpBin, "artisan", "queue:work", "--sleep=3", "--tries=3", "--max-time=3600"}
		if queues := app.Spec.Options["laravel_queue_names"]; queues != "" {
			if err := common.ValidateNoInjection("laravel_queue_names", queues); err != nil {
				return runtimes.ServiceUnitSpec{}, err
			}
			if !queueNamesRe.MatchString(queues) {
				return runtimes.ServiceUnitSpec{}, fmt.Errorf("%w: invalid laravel_queue_names %q", runtimes.ErrInvalidInput, queues)
			}
			execStart = append(execStart, "--queue="+queues)
		}
		execReload = []string{phpBin, "artisan", "queue:restart"}
	default:
		return runtimes.ServiceUnitSpec{}, fmt.Errorf("%w: unsupported laravel_queue_mode %q", runtimes.ErrInvalidInput, mode)
	}

	if err := common.ValidateArgv("queue_exec_start", execStart); err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}
	memHigh, memMax, cpuQuota := resolveResourceLimits(app.Spec)
	user, group := resolveUnitIdentity(app, poolName)

	return runtimes.ServiceUnitSpec{
		UnitName:              unitName,
		Description:           desc,
		ServiceType:           "simple",
		WorkingDir:            workDir,
		ExecStart:             execStart,
		ExecReload:            execReload,
		EnvironmentFile:       app.SecretsPath,
		Username:              user,
		GroupName:             group,
		Port:                  0,
		CPUQuotaPercent:       cpuQuota,
		MemoryHighMB:          memHigh,
		MemoryMaxMB:           memMax,
		TasksMax:              128,
		RestartPolicy:         "on-failure",
		RestartSec:            3,
		StartLimitIntervalSec: 60,
		StartLimitBurst:       5,
		TimeoutStopSec:        timeoutStop,
	}, nil
}

// BuildReverbUnit constructs a hardened systemd unit for the Laravel Reverb
// WebSocket server bound strictly to 127.0.0.1 for Nginx reverse proxying.
func BuildReverbUnit(app runtimes.AppContext, release runtimes.ReleaseContext) (runtimes.ServiceUnitSpec, error) {
	shortID, poolName, workDir, phpBin, err := resolveCompanionContext(app, release)
	if err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}

	port, err := common.ParseOptionalInt(app.Spec.Options, "reverb_port", 8080, 1, 65535)
	if err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}
	timeoutStop, err := common.ParseOptionalInt(app.Spec.Options, "timeout_stop_sec", 30, 5, 300)
	if err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}

	execStart := []string{phpBin, "artisan", "reverb:start", "--host=127.0.0.1", "--port=" + strconv.Itoa(port)}
	if err := common.ValidateArgv("reverb_exec_start", execStart); err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}
	memHigh, memMax, cpuQuota := resolveResourceLimits(app.Spec)
	user, group := resolveUnitIdentity(app, poolName)

	return runtimes.ServiceUnitSpec{
		UnitName:              "app-" + shortID + "-reverb.service",
		Description:           fmt.Sprintf("Hosting Panel Laravel Reverb WebSocket Server %s", app.Spec.AppID),
		ServiceType:           "simple",
		WorkingDir:            workDir,
		ExecStart:             execStart,
		EnvironmentFile:       app.SecretsPath,
		Username:              user,
		GroupName:             group,
		Port:                  port,
		CPUQuotaPercent:       cpuQuota,
		MemoryHighMB:          memHigh,
		MemoryMaxMB:           memMax,
		TasksMax:              256,
		RestartPolicy:         "on-failure",
		RestartSec:            3,
		StartLimitIntervalSec: 60,
		StartLimitBurst:       5,
		TimeoutStopSec:        timeoutStop,
	}, nil
}

// BuildReverbNginxConfig generates the Nginx WebSocket proxy specification for
// Laravel Reverb.
func BuildReverbNginxConfig(app runtimes.AppContext) (runtimes.NginxSiteSpec, error) {
	if err := common.ValidateNoInjection("app_id", app.Spec.AppID); err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	port, err := common.ParseOptionalInt(app.Spec.Options, "reverb_port", 8080, 1, 65535)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	readTimeout, err := common.ParseOptionalInt(app.Spec.Options, "reverb_proxy_read_timeout_sec", 3600, 10, 86400)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	tlsEnabled, err := common.ParseOptionalBool(app.Spec.Options, "tls_enabled", false)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	forceHTTPS, err := common.ParseOptionalBool(app.Spec.Options, "force_https", tlsEnabled)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	extraHeaders, err := common.ParseExtraHeaders(app.Spec.Options)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}

	var serverNames []string
	if domain := app.Spec.Options["reverb_domain"]; domain != "" {
		if err := common.ValidateServerName(domain); err != nil {
			return runtimes.NginxSiteSpec{}, err
		}
		serverNames = []string{domain}
	} else {
		if err := common.ValidateServerNames(app.Spec.Domains); err != nil {
			return runtimes.NginxSiteSpec{}, err
		}
		serverNames = append([]string(nil), app.Spec.Domains...)
	}

	return runtimes.NginxSiteSpec{
		AppID:       app.Spec.AppID + "_reverb",
		ServerNames: serverNames,
		Upstream: runtimes.UpstreamTarget{
			Kind: runtimes.UpstreamHTTP,
			Host: "127.0.0.1",
			Port: port,
		},
		TLSEnabled:          tlsEnabled,
		ForceHTTPS:          forceHTTPS,
		WebSocketEnabled:    true,
		ExtraHeaders:        extraHeaders,
		ProxyReadTimeoutSec: readTimeout,
		ClientMaxBodySizeMB: 10,
	}, nil
}

// BuildOctaneUnit constructs a hardened systemd unit for Laravel Octane using
// Swoole, FrankenPHP, or RoadRunner.
func BuildOctaneUnit(app runtimes.AppContext, release runtimes.ReleaseContext) (runtimes.ServiceUnitSpec, error) {
	shortID, poolName, workDir, phpBin, err := resolveCompanionContext(app, release)
	if err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}

	server, err := parseOctaneServer(app.Spec.Options["octane_server"])
	if err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}

	// Prefer app.Spec.Port when set so Blue/Green alternate-port cutovers always bind the active port.
	port := app.Spec.Port
	if port <= 0 {
		port, err = common.ParseOptionalInt(app.Spec.Options, "octane_port", 8000, 1, 65535)
		if err != nil {
			return runtimes.ServiceUnitSpec{}, err
		}
	}
	if port < 1 || port > 65535 {
		return runtimes.ServiceUnitSpec{}, fmt.Errorf("%w: invalid octane port %d", runtimes.ErrInvalidInput, port)
	}

	workersArg := "auto"
	if rawWorkers := strings.TrimSpace(app.Spec.Options["octane_workers"]); rawWorkers != "" && !strings.EqualFold(rawWorkers, "auto") {
		w, err := common.ParseOptionalInt(app.Spec.Options, "octane_workers", 4, 1, 256)
		if err != nil {
			return runtimes.ServiceUnitSpec{}, err
		}
		workersArg = strconv.Itoa(w)
	}

	maxRequests, err := common.ParseOptionalInt(app.Spec.Options, "octane_max_requests", defaultMaxRequests, 1, 100000)
	if err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}
	timeoutStop, err := common.ParseOptionalInt(app.Spec.Options, "timeout_stop_sec", 30, 5, 300)
	if err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}

	execStart := []string{
		phpBin, "artisan", "octane:start",
		"--server=" + server,
		"--host=127.0.0.1",
		"--port=" + strconv.Itoa(port),
		"--workers=" + workersArg,
		"--max-requests=" + strconv.Itoa(maxRequests),
	}
	execReload := []string{phpBin, "artisan", "octane:reload"}
	if err := common.ValidateArgv("octane_exec_start", execStart); err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}

	memHigh, memMax, cpuQuota := resolveResourceLimits(app.Spec)
	user, group := resolveUnitIdentity(app, poolName)

	return runtimes.ServiceUnitSpec{
		UnitName:              "app-" + shortID + "-octane.service",
		Description:           fmt.Sprintf("Hosting Panel Laravel Octane (%s) %s", server, app.Spec.AppID),
		ServiceType:           "simple",
		WorkingDir:            workDir,
		ExecStart:             execStart,
		ExecReload:            execReload,
		EnvironmentFile:       app.SecretsPath,
		Username:              user,
		GroupName:             group,
		Port:                  port,
		CPUQuotaPercent:       cpuQuota,
		MemoryHighMB:          memHigh,
		MemoryMaxMB:           memMax,
		TasksMax:              256,
		RestartPolicy:         "on-failure",
		RestartSec:            3,
		StartLimitIntervalSec: 60,
		StartLimitBurst:       5,
		TimeoutStopSec:        timeoutStop,
	}, nil
}

// BuildSchedulerTimer constructs a systemd.timer and matching oneshot systemd.service
// unit to execute `php artisan schedule:run` every minute (or per scheduler_calendar).
func BuildSchedulerTimer(app runtimes.AppContext, release runtimes.ReleaseContext) (TimerUnitSpec, runtimes.ServiceUnitSpec, error) {
	shortID, poolName, workDir, phpBin, err := resolveCompanionContext(app, release)
	if err != nil {
		return TimerUnitSpec{}, runtimes.ServiceUnitSpec{}, err
	}

	if raw := app.Spec.Options["scheduler_calendar"]; raw != "" {
		if err := validateTimerField("scheduler_calendar", raw); err != nil {
			return TimerUnitSpec{}, runtimes.ServiceUnitSpec{}, err
		}
	}
	onCalendar := app.Spec.Options["scheduler_calendar"]
	if onCalendar == "" {
		onCalendar = "*-*-* *:*:00"
	}
	if err := validateTimerField("scheduler_calendar", onCalendar); err != nil {
		return TimerUnitSpec{}, runtimes.ServiceUnitSpec{}, err
	}
	persistent, err := common.ParseOptionalBool(app.Spec.Options, "scheduler_persistent", true)
	if err != nil {
		return TimerUnitSpec{}, runtimes.ServiceUnitSpec{}, err
	}
	randDelay, err := common.ParseOptionalInt(app.Spec.Options, "scheduler_randomized_delay_sec", 0, 0, 300)
	if err != nil {
		return TimerUnitSpec{}, runtimes.ServiceUnitSpec{}, err
	}

	serviceUnitName := "app-" + shortID + "-scheduler.service"
	timerUnitName := "app-" + shortID + "-scheduler.timer"
	execStart := []string{phpBin, "artisan", "schedule:run"}
	if err := common.ValidateArgv("scheduler_exec_start", execStart); err != nil {
		return TimerUnitSpec{}, runtimes.ServiceUnitSpec{}, err
	}

	memHigh, memMax, cpuQuota := resolveResourceLimits(app.Spec)
	user, group := resolveUnitIdentity(app, poolName)

	timerSpec := TimerUnitSpec{
		UnitName:           timerUnitName,
		ServiceUnit:        serviceUnitName,
		Description:        fmt.Sprintf("Hosting Panel Laravel Scheduler Timer %s", app.Spec.AppID),
		OnCalendar:         onCalendar,
		Persistent:         persistent,
		RandomizedDelaySec: randDelay,
	}
	svcSpec := runtimes.ServiceUnitSpec{
		UnitName:              serviceUnitName,
		Description:           fmt.Sprintf("Hosting Panel Laravel Scheduler %s", app.Spec.AppID),
		ServiceType:           "oneshot",
		WorkingDir:            workDir,
		ExecStart:             execStart,
		EnvironmentFile:       app.SecretsPath,
		Username:              user,
		GroupName:             group,
		Port:                  0,
		CPUQuotaPercent:       cpuQuota,
		MemoryHighMB:          memHigh,
		MemoryMaxMB:           memMax,
		TasksMax:              64,
		RestartPolicy:         "no",
		StartLimitIntervalSec: 60,
		StartLimitBurst:       5,
		TimeoutStopSec:        60,
	}
	return timerSpec, svcSpec, nil
}

// RenderTimerUnit validates every field of spec fail-closed and renders a
// deterministic systemd `.timer` unit file.
func RenderTimerUnit(spec TimerUnitSpec) (string, error) {
	if err := validateTimerUnitName("unit_name", spec.UnitName, ".timer"); err != nil {
		return "", err
	}
	if err := validateTimerUnitName("service_unit", spec.ServiceUnit, ".service"); err != nil {
		return "", err
	}
	if err := validateTimerField("description", spec.Description); err != nil {
		return "", err
	}
	if err := validateTimerField("on_calendar", spec.OnCalendar); err != nil {
		return "", err
	}
	if spec.RandomizedDelaySec < 0 || spec.RandomizedDelaySec > 86400 {
		return "", fmt.Errorf("%w: invalid randomized_delay_sec %d", runtimes.ErrInvalidInput, spec.RandomizedDelaySec)
	}

	var b strings.Builder
	b.WriteString("[Unit]\n")
	b.WriteString("Description=" + spec.Description + "\n\n")
	b.WriteString("[Timer]\n")
	b.WriteString("OnCalendar=" + spec.OnCalendar + "\n")
	if spec.Persistent {
		b.WriteString("Persistent=true\n")
	} else {
		b.WriteString("Persistent=false\n")
	}
	if spec.RandomizedDelaySec > 0 {
		b.WriteString("RandomizedDelaySec=" + strconv.Itoa(spec.RandomizedDelaySec) + "s\n")
	}
	b.WriteString("Unit=" + spec.ServiceUnit + "\n\n")
	b.WriteString("[Install]\n")
	b.WriteString("WantedBy=timers.target\n")
	return b.String(), nil
}

// BuildCompanionUnits builds all enabled Laravel companion systemd units, timers,
// and Nginx WebSocket proxy specs from app.Spec.Options.
func BuildCompanionUnits(app runtimes.AppContext, release runtimes.ReleaseContext) (LaravelCompanions, error) {
	var out LaravelCompanions

	queueEnabled, err := common.ParseOptionalBool(app.Spec.Options, "queue_enabled", false)
	if err != nil {
		return LaravelCompanions{}, err
	}
	if queueEnabled || strings.TrimSpace(app.Spec.Options["laravel_queue_mode"]) != "" {
		u, err := BuildQueueWorkerUnit(app, release)
		if err != nil {
			return LaravelCompanions{}, err
		}
		out.QueueWorker = &u
	}

	reverbEnabled, err := common.ParseOptionalBool(app.Spec.Options, "reverb_enabled", false)
	if err != nil {
		return LaravelCompanions{}, err
	}
	if reverbEnabled {
		u, err := BuildReverbUnit(app, release)
		if err != nil {
			return LaravelCompanions{}, err
		}
		site, err := BuildReverbNginxConfig(app)
		if err != nil {
			return LaravelCompanions{}, err
		}
		out.Reverb = &u
		out.ReverbNginx = &site
	}

	octaneEnabled, err := isOctaneEnabled(app.Spec.Options)
	if err != nil {
		return LaravelCompanions{}, err
	}
	if octaneEnabled {
		u, err := BuildOctaneUnit(app, release)
		if err != nil {
			return LaravelCompanions{}, err
		}
		out.Octane = &u
	}

	schedEnabled, err := common.ParseOptionalBool(app.Spec.Options, "scheduler_enabled", false)
	if err != nil {
		return LaravelCompanions{}, err
	}
	if schedEnabled || strings.TrimSpace(app.Spec.Options["scheduler_calendar"]) != "" {
		timer, svc, err := BuildSchedulerTimer(app, release)
		if err != nil {
			return LaravelCompanions{}, err
		}
		out.SchedulerTimer = &timer
		out.SchedulerService = &svc
	}

	return out, nil
}

func isOctaneEnabled(opts map[string]string) (bool, error) {
	enabled, err := common.ParseOptionalBool(opts, "octane_enabled", false)
	if err != nil {
		return false, err
	}
	if enabled {
		return true, nil
	}
	return strings.TrimSpace(opts["octane_server"]) != "", nil
}

func parseOctaneServer(raw string) (string, error) {
	if err := common.ValidateNoInjection("octane_server", raw); err != nil {
		return "", err
	}
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "frankenphp", nil
	}
	if _, ok := validOctaneServers[s]; !ok {
		return "", fmt.Errorf("%w: unsupported octane_server %q (expected swoole, frankenphp, or roadrunner)", runtimes.ErrInvalidInput, raw)
	}
	return s, nil
}

func resolveCompanionContext(app runtimes.AppContext, release runtimes.ReleaseContext) (shortID, poolName, workDir, phpBin string, err error) {
	if err := common.ValidateNoInjection("app_id", app.Spec.AppID); err != nil {
		return "", "", "", "", err
	}
	unitToken, err := resolveShortToken(app.Spec)
	if err != nil {
		return "", "", "", "", err
	}
	poolName = "app_" + unitToken
	if release.ReleaseDir != "" {
		if err := common.ValidateAbsolutePath("release_dir", release.ReleaseDir); err != nil {
			return "", "", "", "", err
		}
	}
	workDir, err = resolveAppWorkDir(app, release.ReleaseDir, poolName)
	if err != nil {
		return "", "", "", "", err
	}

	ver := app.Spec.RuntimeVersion
	if ver == "" {
		ver = recommendedVersion
	}
	if err := common.ValidateSafeVersion(ver); err != nil {
		return "", "", "", "", err
	}
	minor := NormalizePHPMinor(ver)
	phpBin = "/usr/bin/php" + minor
	if app.Node != nil {
		osInfo, osErr := app.Node.OSInfo(context.Background())
		if osErr == nil {
			if resolved, binErr := resolvePHPBinaryOnNode(context.Background(), app.Node, osInfo, ver); binErr == nil && resolved != "" {
				phpBin = resolved
			}
		}
	}
	return unitToken, poolName, workDir, phpBin, nil
}

func validateTimerField(field, val string) error {
	if strings.TrimSpace(val) == "" {
		return fmt.Errorf("%w: %s is required", runtimes.ErrInvalidInput, field)
	}
	if err := common.ValidateNoInjection(field, val); err != nil {
		return err
	}
	if strings.ContainsAny(val, "[]=#") {
		return fmt.Errorf("%w: %s contains forbidden unit characters", runtimes.ErrInvalidInput, field)
	}
	return nil
}

func validateTimerUnitName(field, name, suffix string) error {
	if err := validateTimerField(field, name); err != nil {
		return err
	}
	if strings.ContainsAny(name, " \t/\\") || !strings.HasSuffix(name, suffix) {
		return fmt.Errorf("%w: invalid %s %q", runtimes.ErrInvalidInput, field, name)
	}
	return nil
}
