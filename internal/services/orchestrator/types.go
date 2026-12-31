package orchestrator

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
)

// WorkflowType identifies the durable operational workflow kind.
type WorkflowType string

const (
	WorkflowDeployApp          WorkflowType = "DEPLOY_APP"
	WorkflowRollbackApp        WorkflowType = "ROLLBACK_APP"
	WorkflowInstallRuntime     WorkflowType = "INSTALL_RUNTIME"
	WorkflowUpgradeRuntime     WorkflowType = "UPGRADE_RUNTIME"
	WorkflowUninstallRuntime   WorkflowType = "UNINSTALL_RUNTIME"
	WorkflowReconcileNodeDrift WorkflowType = "RECONCILE_NODE_DRIFT"
)

// WorkflowStatus represents the durable lifecycle state of a workflow.
type WorkflowStatus string

const (
	StatusPending      WorkflowStatus = "PENDING"
	StatusRunning      WorkflowStatus = "RUNNING"
	StatusSucceeded    WorkflowStatus = "SUCCEEDED"
	StatusFailed       WorkflowStatus = "FAILED"
	StatusRolledBack   WorkflowStatus = "ROLLED_BACK"
	StatusDeadLettered WorkflowStatus = "DEAD_LETTERED"
)

// IsTerminal reports whether the workflow has reached a final state.
func (s WorkflowStatus) IsTerminal() bool {
	switch s {
	case StatusSucceeded, StatusFailed, StatusRolledBack, StatusDeadLettered:
		return true
	default:
		return false
	}
}

// StageName identifies a checkpointed saga stage.
type StageName string

const (
	// 9-Stage Transactional Deployment Saga stages (Design Doc §8.1).
	StageLockValidate    StageName = "LOCK_VALIDATE"
	StagePrepareRelease  StageName = "PREPARE_RELEASE"
	StageAcquireArtifact StageName = "ACQUIRE_ARTIFACT"
	StageBuild           StageName = "BUILD"
	StageStageSecrets    StageName = "STAGE_SECRETS"
	StageProvisionStage  StageName = "PROVISION_STAGE"
	StageBootProbe       StageName = "BOOT_PROBE"
	StageAtomicCutover   StageName = "ATOMIC_CUTOVER"
	StagePostDeployPrune StageName = "POST_DEPLOY_PRUNE"

	// Manual ROLLBACK_APP workflow stages.
	StageRollbackValidate  StageName = "ROLLBACK_VALIDATE"
	StageRollbackSecrets   StageName = "ROLLBACK_SECRETS"
	StageRollbackProvision StageName = "ROLLBACK_PROVISION"
	StageRollbackCutover   StageName = "ROLLBACK_CUTOVER"
	StageRollbackFinalize  StageName = "ROLLBACK_FINALIZE"

	// Extensible addon workflow execution stage.
	StageAddonExecute StageName = "ADDON_EXECUTE"
)

// DeploymentStages defines the canonical execution order of the 9-stage deployment saga.
var DeploymentStages = []StageName{
	StageLockValidate,
	StagePrepareRelease,
	StageAcquireArtifact,
	StageBuild,
	StageStageSecrets,
	StageProvisionStage,
	StageBootProbe,
	StageAtomicCutover,
	StagePostDeployPrune,
}

// RollbackStages defines the canonical execution order of a manual rollback workflow.
var RollbackStages = []StageName{
	StageRollbackValidate,
	StageRollbackSecrets,
	StageRollbackProvision,
	StageRollbackCutover,
	StageRollbackFinalize,
}

// StageIndex returns the 0-based index of a deployment stage, or -1 if unknown.
func StageIndex(stage StageName) int {
	for i, s := range DeploymentStages {
		if s == stage {
			return i
		}
	}
	return -1
}

// StepStatus represents the durable state of a single checkpointed workflow step.
type StepStatus string

const (
	StepPending    StepStatus = "PENDING"
	StepRunning    StepStatus = "RUNNING"
	StepSucceeded  StepStatus = "SUCCEEDED"
	StepFailed     StepStatus = "FAILED"
	StepRolledBack StepStatus = "ROLLED_BACK"
)

// Sentinel errors returned by the orchestrator.
var (
	ErrWorkflowNotFound        = errors.New("orchestrator: workflow not found")
	ErrLeaseConflict           = errors.New("orchestrator: workflow lease owned by another orchestrator")
	ErrLockHeld                = errors.New("orchestrator: distributed lock already held")
	ErrCircuitOpen             = errors.New("orchestrator: node circuit breaker open")
	ErrValidation              = errors.New("orchestrator: validation failed")
	ErrReleaseNotFound         = errors.New("orchestrator: release not found")
	ErrWorkflowExhausted       = errors.New("orchestrator: workflow attempts exhausted")
	ErrPanicRecovered          = errors.New("orchestrator: panic recovered during workflow execution")
	ErrDuplicateIdempotencyKey = errors.New("orchestrator: duplicate idempotency key")
	ErrWorkflowHandlerExists   = errors.New("orchestrator: workflow handler already registered")
	ErrWorkflowHandlerNotFound = errors.New("orchestrator: workflow handler not registered")
	ErrWorkflowTimeout         = errors.New("orchestrator: addon workflow timed out")
	ErrHookAborted             = errors.New("orchestrator: deployment aborted by lifecycle hook")
	ErrHookTimeout             = errors.New("orchestrator: deployment lifecycle hook timed out")
	ErrHookFailClosed          = errors.New("orchestrator: fail-closed lifecycle hook failed")
)

// MigrationPolicy controls whether pending DB migrations execute during Stage 4.
type MigrationPolicy string

const (
	MigrationPolicyManualOnly       MigrationPolicy = "MANUAL_ONLY"
	MigrationPolicyAutoWithSnapshot MigrationPolicy = "AUTO_WITH_SNAPSHOT"
	MigrationPolicyAuto             MigrationPolicy = "AUTO"

	MigrationAuditSkippedDetail = "migrations skipped by policy"
)

// NormalizeMigrationPolicy canonicalizes a migration policy string.
// Empty defaults to MANUAL_ONLY; AUTO_UNSAFE maps to AUTO.
func NormalizeMigrationPolicy(raw MigrationPolicy) (MigrationPolicy, error) {
	switch strings.ToUpper(strings.TrimSpace(string(raw))) {
	case "", "MANUAL_ONLY":
		return MigrationPolicyManualOnly, nil
	case "AUTO_WITH_SNAPSHOT":
		return MigrationPolicyAutoWithSnapshot, nil
	case "AUTO", "AUTO_UNSAFE":
		return MigrationPolicyAuto, nil
	default:
		return "", fmt.Errorf("%w: unsupported migration_policy %q", ErrValidation, raw)
	}
}

// MigrationPolicyStrictness returns a strictness rank where higher is safer
// (MANUAL_ONLY > AUTO_WITH_SNAPSHOT > AUTO).
func MigrationPolicyStrictness(p MigrationPolicy) int {
	switch p {
	case MigrationPolicyManualOnly:
		return 3
	case MigrationPolicyAutoWithSnapshot:
		return 2
	case MigrationPolicyAuto:
		return 1
	default:
		return 0
	}
}

var forbiddenShellBinaries = map[string]struct{}{
	"sh":      {},
	"bash":    {},
	"zsh":     {},
	"dash":    {},
	"ash":     {},
	"ksh":     {},
	"mksh":    {},
	"pdksh":   {},
	"csh":     {},
	"tcsh":    {},
	"fish":    {},
	"rbash":   {},
	"busybox": {},
}

func isForbiddenShellBinary(bin string) bool {
	base := strings.ToLower(filepath.Base(bin))
	_, forbidden := forbiddenShellBinaries[base]
	return forbidden
}

func validateEnvWrapperTarget(field string, args []string) error {
	skipNext := false
	seenDoubleDash := false
	for i, arg := range args {
		if skipNext {
			skipNext = false
			continue
		}
		if !seenDoubleDash {
			if arg == "--" {
				seenDoubleDash = true
				continue
			}
			// Allowlist only explicitly handled safe env options; fail closed on -S and unknown flags.
			switch {
			case arg == "-", arg == "-i", arg == "--ignore-environment":
				continue
			case arg == "-u", arg == "--unset", arg == "-C", arg == "--chdir":
				if i+1 >= len(args) {
					return fmt.Errorf("%w: %s env option %q missing required argument", ErrValidation, field, arg)
				}
				skipNext = true
				continue
			case strings.HasPrefix(arg, "--unset="), strings.HasPrefix(arg, "--chdir="):
				continue
			case strings.HasPrefix(arg, "-"):
				return fmt.Errorf("%w: %s uses unsupported env flag %q", ErrValidation, field, arg)
			}
		}

		// GNU/POSIX env still parses NAME=VALUE assignments even after "--".
		if strings.Contains(arg, "=") {
			continue
		}

		// First non-option, non-assignment argument is the wrapped command binary.
		if arg == "" || strings.TrimSpace(arg) != arg {
			return fmt.Errorf("%w: %s env target binary must be non-empty without surrounding whitespace", ErrValidation, field)
		}
		if isForbiddenShellBinary(arg) {
			return fmt.Errorf("%w: %s must not wrap shell binary %q via env", ErrValidation, field, filepath.Base(arg))
		}
		if strings.EqualFold(filepath.Base(arg), "env") {
			return validateEnvWrapperTarget(field, args[i+1:])
		}
		return nil
	}
	return fmt.Errorf("%w: %s env invocation missing target command", ErrValidation, field)
}

// ValidateArgvCommand enforces strict argv-only semantics (matching providers/common.ValidateArgv):
// rejects control characters (< 0x20 || == 0x7f), empty or whitespace-padded binaries,
// forbidden shell binaries unconditionally, and unsafe/nested env wrappers.
// Empty argv slices are permitted (callers requiring a command check len > 0).
func ValidateArgvCommand(field string, argv []string) error {
	if len(argv) == 0 {
		return nil
	}
	for i, arg := range argv {
		for _, r := range arg {
			if r < 0x20 || r == 0x7f {
				return fmt.Errorf("%w: %s[%d] contains forbidden control character", ErrValidation, field, i)
			}
		}
	}
	bin := argv[0]
	if bin == "" || strings.TrimSpace(bin) != bin {
		return fmt.Errorf("%w: %s binary must be non-empty without surrounding whitespace", ErrValidation, field)
	}
	if isForbiddenShellBinary(bin) {
		return fmt.Errorf("%w: %s must use direct argv commands, not shell binary %q", ErrValidation, field, filepath.Base(bin))
	}
	if strings.EqualFold(filepath.Base(bin), "env") {
		if err := validateEnvWrapperTarget(field, argv[1:]); err != nil {
			return err
		}
	}
	return nil
}

// ValidateMigrationCommand validates that an argv-only migration command contains
// no control characters, whitespace-padded binaries, shell binaries, or unsafe env wrappers.
func ValidateMigrationCommand(argv []string) error {
	return ValidateArgvCommand("migration_command", argv)
}

// Workflow models a durable record in orchestrator_workflows.
type Workflow struct {
	ID                           string         `json:"id"`
	WorkflowType                 WorkflowType   `json:"workflow_type"`
	AppID                        string         `json:"app_id"`
	NodeID                       string         `json:"node_id"`
	BuildNodeID                  string         `json:"build_node_id"`
	IdempotencyKey               string         `json:"idempotency_key"`
	Status                       WorkflowStatus `json:"status"`
	CurrentStage                 StageName      `json:"current_stage"`
	Attempt                      int            `json:"attempt"`
	MaxAttempts                  int            `json:"max_attempts"`
	LeaseOwner                   string         `json:"lease_owner"`
	LeaseExpiresAt               time.Time      `json:"lease_expires_at"`
	PayloadJSON                  []byte         `json:"payload_json"`
	LastError                    string         `json:"last_error"`
	IrreversibleMigrationWarning string         `json:"irreversible_migration_warning,omitempty"`
	ResultMetadata               map[string]any `json:"result_metadata,omitempty"`
	CreatedAt                    time.Time      `json:"created_at"`
	UpdatedAt                    time.Time      `json:"updated_at"`
}

// Clone returns a defensive deep copy of Workflow.
func (w Workflow) Clone() Workflow {
	if w.PayloadJSON != nil {
		cp := make([]byte, len(w.PayloadJSON))
		copy(cp, w.PayloadJSON)
		w.PayloadJSON = cp
	}
	if w.ResultMetadata != nil {
		if raw, err := json.Marshal(w.ResultMetadata); err == nil {
			var cp map[string]any
			if json.Unmarshal(raw, &cp) == nil {
				w.ResultMetadata = cp
			}
		}
	}
	return w
}

// HydrateWorkflowResultMetadata projects durable step output metadata (such as
// rollback IrreversibleMigrationWarning and Stage 4 migration audit notes) onto wf.
func HydrateWorkflowResultMetadata(wf *Workflow, steps []WorkflowStep) {
	if wf == nil || len(steps) == 0 {
		return
	}
	var meta map[string]any
	ensureMeta := func() map[string]any {
		if meta == nil {
			if wf.ResultMetadata != nil {
				meta = wf.ResultMetadata
			} else {
				meta = make(map[string]any)
			}
		}
		return meta
	}

	for _, st := range steps {
		if st.Status != StepSucceeded || len(st.OutputJSON) == 0 {
			continue
		}
		switch st.StageName {
		case StageRollbackFinalize, StageRollbackValidate:
			var out map[string]any
			if json.Unmarshal(st.OutputJSON, &out) != nil {
				continue
			}
			if warn, ok := out["irreversible_migration_warning"].(string); ok && warn != "" {
				wf.IrreversibleMigrationWarning = warn
				m := ensureMeta()
				m["irreversible_migration_warning"] = warn
				if relIDs, ok := out["migration_release_ids"]; ok {
					m["migration_release_ids"] = relIDs
				}
			}
			if st.StageName == StageRollbackFinalize {
				if activeRel, ok := out["active_release_id"].(string); ok && activeRel != "" {
					ensureMeta()["active_release_id"] = activeRel
				}
			}
		case StageBuild:
			var out map[string]any
			if json.Unmarshal(st.OutputJSON, &out) != nil {
				continue
			}
			if audit, ok := out["migration_audit"].(string); ok && audit != "" {
				m := ensureMeta()
				m["migration_audit"] = audit
				if pol, ok := out["migration_policy"].(string); ok && pol != "" {
					m["migration_policy"] = pol
				}
				if skipped, ok := out["migration_skipped"].(bool); ok {
					m["migration_skipped"] = skipped
				}
				if ran, ok := out["irreversible_migration_ran"].(bool); ok && ran {
					m["irreversible_migration_ran"] = true
				}
			}
		case StageProvisionStage:
			var out map[string]any
			if json.Unmarshal(st.OutputJSON, &out) != nil {
				continue
			}
			if anns, ok := out["hook_annotations"].(map[string]any); ok && len(anns) > 0 {
				ensureMeta()["nginx_hook_annotations"] = anns
			}
		case StageAddonExecute:
			var out map[string]any
			if json.Unmarshal(st.OutputJSON, &out) != nil {
				continue
			}
			if md, ok := out["metadata"].(map[string]any); ok && len(md) > 0 {
				m := ensureMeta()
				for k, v := range md {
					m[k] = v
				}
			}
			if rawOut, ok := out["output"]; ok {
				ensureMeta()["addon_output"] = rawOut
			} else if len(out) > 0 {
				if _, onlyMeta := out["metadata"]; !onlyMeta || len(out) > 1 {
					ensureMeta()["addon_output"] = out
				}
			}
		}
	}
	if meta != nil {
		wf.ResultMetadata = meta
	}
}

// WorkflowStep models a durable per-stage checkpoint in orchestrator_workflow_steps.
type WorkflowStep struct {
	WorkflowID   string     `json:"workflow_id"`
	StageName    StageName  `json:"stage_name"`
	Status       StepStatus `json:"status"`
	Attempt      int        `json:"attempt"`
	OutputJSON   []byte     `json:"output_json"`
	ErrorMessage string     `json:"error_message"`
	StartedAt    time.Time  `json:"started_at"`
	FinishedAt   time.Time  `json:"finished_at"`
}

// Clone returns a defensive deep copy of WorkflowStep.
func (s WorkflowStep) Clone() WorkflowStep {
	if s.OutputJSON != nil {
		cp := make([]byte, len(s.OutputJSON))
		copy(cp, s.OutputJSON)
		s.OutputJSON = cp
	}
	return s
}

// DeadLetterRecord models a durable record in orchestrator_dead_letters.
type DeadLetterRecord struct {
	ID             string       `json:"id"`
	WorkflowID     string       `json:"workflow_id"`
	WorkflowType   WorkflowType `json:"workflow_type"`
	AppID          string       `json:"app_id"`
	LastStage      StageName    `json:"last_stage"`
	Attempt        int          `json:"attempt"`
	Reason         string       `json:"reason"`
	PayloadJSON    []byte       `json:"payload_json"`
	DeadLetteredAt time.Time    `json:"dead_lettered_at"`
}

// Clone returns a defensive deep copy of DeadLetterRecord.
func (d DeadLetterRecord) Clone() DeadLetterRecord {
	if d.PayloadJSON != nil {
		cp := make([]byte, len(d.PayloadJSON))
		copy(cp, d.PayloadJSON)
		d.PayloadJSON = cp
	}
	return d
}

// ReleaseRecord stores immutable metadata and the pinned environment snapshot for a release.
type ReleaseRecord struct {
	ReleaseID                string            `json:"release_id"`
	AppID                    string            `json:"app_id"`
	NodeID                   string            `json:"node_id"`
	ReleaseDir               string            `json:"release_dir"`
	UnitName                 string            `json:"unit_name"`
	NginxConfigPath          string            `json:"nginx_config_path"`
	Port                     int32             `json:"port"`
	CommitSHA                string            `json:"commit_sha"`
	ArtifactSHA256           string            `json:"artifact_sha256"`
	BlobKey                  string            `json:"blob_key"`
	EnvSnapshot              map[string]string `json:"env_snapshot"`
	ExecStart                []string          `json:"exec_start,omitempty"`
	ExecReload               []string          `json:"exec_reload,omitempty"`
	ServiceType              string            `json:"service_type,omitempty"`
	ReadinessProbe           *ProbeConfig      `json:"readiness_probe,omitempty"`
	IrreversibleMigrationRan bool              `json:"irreversible_migration_ran,omitempty"`
	Active                   bool              `json:"active"`
	CreatedAt                time.Time         `json:"created_at"`
}

// Clone returns a defensive deep copy of ReleaseRecord.
func (r ReleaseRecord) Clone() ReleaseRecord {
	if r.EnvSnapshot != nil {
		envCopy := make(map[string]string, len(r.EnvSnapshot))
		for k, v := range r.EnvSnapshot {
			envCopy[k] = v
		}
		r.EnvSnapshot = envCopy
	}
	if len(r.ExecStart) > 0 {
		r.ExecStart = append([]string(nil), r.ExecStart...)
	}
	if len(r.ExecReload) > 0 {
		r.ExecReload = append([]string(nil), r.ExecReload...)
	}
	if r.ReadinessProbe != nil {
		cp := r.ReadinessProbe.Clone()
		r.ReadinessProbe = &cp
	}
	return r
}

// CgroupConfig defines cgroups v2 limits applied to build and runtime units.
type CgroupConfig struct {
	CPUQuotaPercent int32  `json:"cpu_quota_percent"`
	MemoryHighMB    int64  `json:"memory_high_mb"`
	MemoryMaxMB     int64  `json:"memory_max_mb"`
	TasksMax        int32  `json:"tasks_max"`
	OOMPolicy       string `json:"oom_policy"`
}

func (c CgroupConfig) toProto() *agentv1.CgroupLimits {
	cpu := c.CPUQuotaPercent
	if cpu <= 0 {
		cpu = 100
	}
	memMax := c.MemoryMaxMB
	if memMax <= 0 {
		memMax = 512
	}
	memHigh := c.MemoryHighMB
	if memHigh <= 0 || memHigh > memMax {
		memHigh = (memMax * 85) / 100
		if memHigh <= 0 {
			memHigh = memMax
		}
	}
	tasks := c.TasksMax
	if tasks <= 0 {
		tasks = 128
	}
	oom := c.OOMPolicy
	if oom == "" {
		oom = "kill"
	}
	return &agentv1.CgroupLimits{
		CpuQuotaPercent: cpu,
		MemoryHighMb:    memHigh,
		MemoryMaxMb:     memMax,
		TasksMax:        tasks,
		OomPolicy:       oom,
	}
}

// ProbeConfig defines the readiness probe parameters for Stage 7 / rollback cutover.
type ProbeConfig struct {
	ProbeType             agentv1.ProbeType `json:"probe_type"`
	URL                   string            `json:"url"`
	Host                  string            `json:"host"`
	Port                  int32             `json:"port"`
	Path                  string            `json:"path"`
	ExpectedStatusCode    int32             `json:"expected_status_code"`
	ExpectedBodySubstring string            `json:"expected_body_substring"`
	Command               []string          `json:"command"`
	TimeoutMS             int32             `json:"timeout_ms"`
	Headers               map[string]string `json:"headers"`
}

// Clone returns a deep defensive copy of ProbeConfig.
func (p ProbeConfig) Clone() ProbeConfig {
	out := p
	if len(p.Command) > 0 {
		out.Command = append([]string(nil), p.Command...)
	}
	if p.Headers != nil {
		out.Headers = cloneStringMap(p.Headers)
	}
	return out
}

// IsZero reports whether ProbeConfig has no configured probe fields.
func (p ProbeConfig) IsZero() bool {
	return p.ProbeType == agentv1.ProbeType_PROBE_TYPE_UNSPECIFIED &&
		p.URL == "" &&
		p.Host == "" &&
		p.Port == 0 &&
		p.Path == "" &&
		p.ExpectedStatusCode == 0 &&
		p.ExpectedBodySubstring == "" &&
		len(p.Command) == 0 &&
		p.TimeoutMS == 0 &&
		len(p.Headers) == 0
}

// UnmarshalJSON accepts both integer (agentv1.ProbeType) and string ("http", "tcp",
// "command", "PROBE_TYPE_HTTP", etc.) encodings for probe_type (or alias "type").
func (p *ProbeConfig) UnmarshalJSON(data []byte) error {
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		return nil
	}
	type probeAlias struct {
		ProbeType             json.RawMessage   `json:"probe_type"`
		Type                  json.RawMessage   `json:"type"`
		URL                   string            `json:"url"`
		Host                  string            `json:"host"`
		Port                  int32             `json:"port"`
		Path                  string            `json:"path"`
		ExpectedStatusCode    int32             `json:"expected_status_code"`
		ExpectedBodySubstring string            `json:"expected_body_substring"`
		Command               []string          `json:"command"`
		TimeoutMS             int32             `json:"timeout_ms"`
		Headers               map[string]string `json:"headers"`
	}
	var aux probeAlias
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	p.URL = aux.URL
	p.Host = aux.Host
	p.Port = aux.Port
	p.Path = aux.Path
	p.ExpectedStatusCode = aux.ExpectedStatusCode
	p.ExpectedBodySubstring = aux.ExpectedBodySubstring
	p.Command = aux.Command
	p.TimeoutMS = aux.TimeoutMS
	p.Headers = aux.Headers

	rawType := aux.ProbeType
	if len(rawType) == 0 || bytes.Equal(bytes.TrimSpace(rawType), []byte("null")) {
		rawType = aux.Type
	}
	if len(rawType) > 0 && !bytes.Equal(bytes.TrimSpace(rawType), []byte("null")) {
		var num int32
		if err := json.Unmarshal(rawType, &num); err == nil {
			p.ProbeType = agentv1.ProbeType(num)
			return nil
		}
		var str string
		if err := json.Unmarshal(rawType, &str); err != nil {
			return fmt.Errorf("invalid probe_type: %w", err)
		}
		switch strings.ToLower(strings.TrimSpace(str)) {
		case "", "unspecified", "probe_type_unspecified":
			p.ProbeType = agentv1.ProbeType_PROBE_TYPE_UNSPECIFIED
		case "http", "probe_type_http":
			p.ProbeType = agentv1.ProbeType_PROBE_TYPE_HTTP
		case "tcp", "probe_type_tcp":
			p.ProbeType = agentv1.ProbeType_PROBE_TYPE_TCP
		case "command", "cmd", "probe_type_command":
			p.ProbeType = agentv1.ProbeType_PROBE_TYPE_COMMAND
		default:
			return fmt.Errorf("unsupported probe_type %q", str)
		}
	}
	return nil
}

// DeployPayload is the serialized command payload for DEPLOY_APP workflows.
type DeployPayload struct {
	AppID                 string                    `json:"app_id"`
	ShortID               string                    `json:"short_id"`
	ReleaseID             string                    `json:"release_id"`
	TargetNodeID          string                    `json:"target_node_id"`
	BuildNodeID           string                    `json:"build_node_id"`
	ProviderID            string                    `json:"provider_id"`
	RuntimeVersion        string                    `json:"runtime_version"`
	SourceType            agentv1.ReleaseSourceType `json:"source_type"`
	GitURL                string                    `json:"git_url"`
	GitRef                string                    `json:"git_ref"`
	GitCommitSHA          string                    `json:"git_commit_sha"`
	ArtifactPath          string                    `json:"artifact_path"`
	BinaryName            string                    `json:"binary_name,omitempty"`
	ExpectedSHA256        string                    `json:"expected_sha256"`
	InlineArtifact        []byte                    `json:"inline_artifact,omitempty"`
	BlobKey               string                    `json:"blob_key"`
	SkipBuild             bool                      `json:"skip_build"`
	BuildCommand          []string                  `json:"build_command"`
	BuildEnv              map[string]string         `json:"build_env"`
	BuildTimeoutSec       int32                     `json:"build_timeout_sec"`
	WorkingDir            string                    `json:"working_dir"`
	Env                   map[string]string         `json:"env"`
	ExecStart             []string                  `json:"exec_start"`
	ExecReload            []string                  `json:"exec_reload"`
	ServiceType           string                    `json:"service_type"`
	Port                  int32                     `json:"port"`
	AlternatePort         int32                     `json:"alternate_port"`
	CgroupLimits          CgroupConfig              `json:"cgroup_limits"`
	Domains               []string                  `json:"domains"`
	UpstreamKind          agentv1.UpstreamKind      `json:"upstream_kind"`
	UnixSocketPath        string                    `json:"unix_socket_path"`
	TLSEnabled            bool                      `json:"tls_enabled"`
	TLSCertPath           string                    `json:"tls_cert_path"`
	TLSKeyPath            string                    `json:"tls_key_path"`
	ForceHTTPS            bool                      `json:"force_https"`
	HSTSEnabled           bool                      `json:"hsts_enabled"`
	WebSocketEnabled      bool                      `json:"websocket_enabled"`
	GRPCEnabled           bool                      `json:"grpc_enabled"`
	StaticRoot            string                    `json:"static_root"`
	SPAFallback           bool                      `json:"spa_fallback"`
	ReadinessProbe        ProbeConfig     `json:"readiness_probe"`
	DrainTimeoutSec       int32           `json:"drain_timeout_sec"`
	RetentionCount        int             `json:"retention_count"`
	QuotaDiskFreeMinBytes int64           `json:"quota_disk_free_min_bytes"`
	MigrationPolicy       MigrationPolicy `json:"migration_policy,omitempty"`
	HasPendingMigrations  bool            `json:"has_pending_migrations,omitempty"`
	MigrationCommand      []string        `json:"migration_command,omitempty"`
	PromotedFromAppID     string          `json:"promoted_from_app_id,omitempty"`
	PromotedFromReleaseID string          `json:"promoted_from_release_id,omitempty"`
}

// RollbackPayload is the serialized command payload for ROLLBACK_APP workflows.
type RollbackPayload struct {
	AppID           string               `json:"app_id"`
	ShortID         string               `json:"short_id"`
	TargetNodeID    string               `json:"target_node_id"`
	TargetReleaseID string               `json:"target_release_id"`
	Domains         []string             `json:"domains"`
	UpstreamKind    agentv1.UpstreamKind `json:"upstream_kind"`
	ExecStart       []string             `json:"exec_start"`
	ExecReload      []string             `json:"exec_reload"`
	ServiceType     string               `json:"service_type"`
	CgroupLimits    CgroupConfig         `json:"cgroup_limits"`
	ReadinessProbe  ProbeConfig          `json:"readiness_probe"`
	DrainTimeoutSec int32                `json:"drain_timeout_sec"`
	TLSEnabled      bool                 `json:"tls_enabled"`
	TLSCertPath     string               `json:"tls_cert_path"`
	TLSKeyPath      string               `json:"tls_key_path"`
	ForceHTTPS      bool                 `json:"force_https"`
	HSTSEnabled     bool                 `json:"hsts_enabled"`
}

var (
	validIDPattern        = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,63}$`)
	validShortIDPattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,23}$`)
	validReleaseIDPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	validEnvKeyPattern    = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)
	validDomainPattern    = regexp.MustCompile(`^(\*\.)?[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$`)
)

// DeriveShortID returns a deterministic, POSIX-safe short identifier derived from appID
// matching node-agent's ^[a-z0-9][a-z0-9_-]{1,23}$ constraint for app_<short_id> accounts.
func DeriveShortID(appID string) string {
	trimmed := strings.ToLower(strings.TrimSpace(appID))
	if trimmed == "" {
		return ""
	}
	candidate := strings.TrimPrefix(trimmed, "app_")
	if candidate == trimmed {
		candidate = strings.TrimPrefix(trimmed, "app-")
	}
	if validShortIDPattern.MatchString(candidate) && !strings.Contains(candidate, "..") && len(candidate) <= 20 {
		return candidate
	}
	sum := sha256.Sum256([]byte(trimmed))
	return hex.EncodeToString(sum[:8])
}

func validateSafeIdentifier(field, val string) error {
	if !validIDPattern.MatchString(val) || strings.Contains(val, "..") {
		return fmt.Errorf("%w: invalid %s %q", ErrValidation, field, val)
	}
	return nil
}

func validateReleaseIdentifier(field, val string) error {
	if val == "" || strings.Contains(val, "..") || !validReleaseIDPattern.MatchString(val) {
		return fmt.Errorf("%w: invalid %s %q", ErrValidation, field, val)
	}
	return nil
}

func validateEnvMap(env map[string]string) error {
	for k, v := range env {
		if !validEnvKeyPattern.MatchString(k) {
			return fmt.Errorf("%w: invalid env key %q", ErrValidation, k)
		}
		if strings.ContainsAny(v, "\n\r\x00") {
			return fmt.Errorf("%w: invalid control char in env value for %q", ErrValidation, k)
		}
	}
	return nil
}

func validateDomains(domains []string) error {
	for _, d := range domains {
		if strings.ContainsAny(d, "\n\r;\x00 \"'") || strings.Contains(d, "..") || !validDomainPattern.MatchString(d) {
			return fmt.Errorf("%w: invalid domain %q", ErrValidation, d)
		}
	}
	return nil
}

// Validate enforces fail-closed validation on DeployPayload before host RPCs execute.
func (p DeployPayload) Validate() error {
	if err := validateSafeIdentifier("app_id", p.AppID); err != nil {
		return err
	}
	if err := validateSafeIdentifier("short_id", p.ShortID); err != nil {
		return err
	}
	if err := validateReleaseIdentifier("release_id", p.ReleaseID); err != nil {
		return err
	}
	if strings.TrimSpace(p.TargetNodeID) == "" {
		return fmt.Errorf("%w: target_node_id is required", ErrValidation)
	}
	if p.CgroupLimits.MemoryMaxMB < 0 {
		return fmt.Errorf("%w: memory_max_mb must be non-negative", ErrValidation)
	}
	if err := validateEnvMap(p.Env); err != nil {
		return err
	}
	if err := validateEnvMap(p.BuildEnv); err != nil {
		return err
	}
	if err := validateDomains(p.Domains); err != nil {
		return err
	}
	kind := p.UpstreamKind
	if kind == agentv1.UpstreamKind_UPSTREAM_KIND_UNSPECIFIED {
		kind = agentv1.UpstreamKind_UPSTREAM_KIND_HTTP
	}
	if kind == agentv1.UpstreamKind_UPSTREAM_KIND_HTTP {
		if p.Port < 10000 || p.Port > 60000 {
			return fmt.Errorf("%w: managed port %d out of allowed range [10000, 60000]", ErrValidation, p.Port)
		}
		if p.AlternatePort != 0 && (p.AlternatePort < 10000 || p.AlternatePort > 60000) {
			return fmt.Errorf("%w: alternate port %d out of allowed range [10000, 60000]", ErrValidation, p.AlternatePort)
		}
		if len(p.Domains) == 0 {
			return fmt.Errorf("%w: at least one domain is required for HTTP deployments", ErrValidation)
		}
	}
	if strings.Contains(p.WorkingDir, "..") || strings.ContainsAny(p.WorkingDir, "\n\r\x00") {
		return fmt.Errorf("%w: invalid working_dir %q", ErrValidation, p.WorkingDir)
	}
	if p.MigrationPolicy != "" {
		if _, err := NormalizeMigrationPolicy(p.MigrationPolicy); err != nil {
			return err
		}
	}
	if err := ValidateMigrationCommand(p.MigrationCommand); err != nil {
		return err
	}
	if err := ValidateArgvCommand("build_command", p.BuildCommand); err != nil {
		return err
	}
	if err := ValidateArgvCommand("exec_start", p.ExecStart); err != nil {
		return err
	}
	return nil
}

// Validate enforces fail-closed validation on RollbackPayload.
func (p RollbackPayload) Validate() error {
	if err := validateSafeIdentifier("app_id", p.AppID); err != nil {
		return err
	}
	if err := validateSafeIdentifier("short_id", p.ShortID); err != nil {
		return err
	}
	if err := validateReleaseIdentifier("target_release_id", p.TargetReleaseID); err != nil {
		return err
	}
	if strings.TrimSpace(p.TargetNodeID) == "" {
		return fmt.Errorf("%w: target_node_id is required", ErrValidation)
	}
	if err := validateDomains(p.Domains); err != nil {
		return err
	}
	if err := ValidateArgvCommand("exec_start", p.ExecStart); err != nil {
		return err
	}
	return nil
}

func cloneStringMap(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func defaultHardeningOptions(appID, appDir, sharedDir, logsDir string) *agentv1.HardeningOptions {
	baseAppDir := strings.TrimSpace(appDir)
	if baseAppDir == "" {
		baseAppDir = filepath.Join("/srv/apps", appID)
	}
	shared := strings.TrimSpace(sharedDir)
	if shared == "" {
		shared = filepath.Join(baseAppDir, "shared")
	}
	logs := strings.TrimSpace(logsDir)
	if logs == "" {
		logs = filepath.Join(baseAppDir, "logs")
	}
	return &agentv1.HardeningOptions{
		NoNewPrivileges:       true,
		PrivateTmp:            true,
		ProtectSystem:         "strict",
		ProtectHome:           true,
		ProtectKernelTunables: true,
		ProtectControlGroups:  true,
		RestrictSuidSgid:      true,
		CapabilityBoundingSet: "",
		ReadWritePaths: []string{
			shared,
			logs,
		},
	}
}
