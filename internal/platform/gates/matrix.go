package gates

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// SchemaVersion is the wire schema version of docs/compatibility-matrix.json.
	SchemaVersion = "1.0"

	// TotalGates is the exact number of mandatory Section H production-readiness gates.
	TotalGates = 15

	// TotalMatrixCells is the exact number of (runtime group x Tier-1 distro) compatibility cells.
	TotalMatrixCells = 24
)

// Sentinel errors returned by the 15-gate engine and manifest loader/validator.
var (
	ErrInvalidGateID       = errors.New("gates: invalid gate id")
	ErrInvalidGateSlug     = errors.New("gates: invalid gate slug")
	ErrDuplicateGateResult = errors.New("gates: duplicate gate result")
	ErrInvalidRuntime      = errors.New("gates: invalid runtime group")
	ErrInvalidDistro       = errors.New("gates: invalid tier-1 distro")
	ErrInvalidStatus       = errors.New("gates: invalid cell status")
	ErrInvalidInput        = errors.New("gates: invalid input")
	ErrInvalidManifest     = errors.New("gates: invalid manifest")
	ErrDuplicateCell       = errors.New("gates: duplicate matrix cell")
	ErrMissingCell         = errors.New("gates: missing required matrix cell")
	ErrEmptyRunReport      = errors.New("gates: run report contains no cell results")
)

// GateID uniquely identifies one of the 15 Section H production-readiness gates (1..15).
type GateID int

const (
	GateAutomatedRuntimeInstall        GateID = 1
	GateMultiVersionCoexistence        GateID = 2
	GateProvisioningAPIAndWizard       GateID = 3
	GateNginxRoutingAndWebSocket       GateID = 4
	GateAutomatedTLSAndHTTPS           GateID = 5
	GateSecrets0640AndLogRedaction     GateID = 6
	GateRebootPersistenceSLA           GateID = 7
	GateLifecycleAndGracefulDrain      GateID = 8
	GateLiveLogStreaming               GateID = 9
	GateReadinessAndLivenessProbes     GateID = 10
	GateZeroDowntimeDeployAndRollback  GateID = 11
	GateCrossTenantIsolation           GateID = 12
	GateCgroupsV2ResourceLimits        GateID = 13
	GateRuntimeUpgradeAndSafeUninstall GateID = 14
	GateFullSuiteZeroFlakePass         GateID = 15
)

// Valid reports whether id is within the canonical 1..15 gate range.
func (id GateID) Valid() bool {
	return id >= 1 && id <= TotalGates
}

// GateDefinition describes a single canonical production-readiness gate.
type GateDefinition struct {
	ID          GateID `json:"id"`
	Slug        string `json:"slug"`
	Description string `json:"description"`
}

var canonicalGates = []GateDefinition{
	{
		ID:          GateAutomatedRuntimeInstall,
		Slug:        "automated-runtime-install",
		Description: "Fresh-OS automated runtime installation with SHA-256/GPG verification and flock serialization.",
	},
	{
		ID:          GateMultiVersionCoexistence,
		Slug:        "multi-version-coexistence",
		Description: "Dual-version runtime coexistence serving concurrent traffic without PATH or library collisions.",
	},
	{
		ID:          GateProvisioningAPIAndWizard,
		Slug:        "provisioning-api-and-wizard",
		Description: "End-to-end application provisioning via Control Plane REST API and 10-step Creation Wizard.",
	},
	{
		ID:          GateNginxRoutingAndWebSocket,
		Slug:        "nginx-routing-and-websocket",
		Description: "Nginx reverse proxy, FastCGI, or static routing with WebSocket upgrades and atomic config reload.",
	},
	{
		ID:          GateAutomatedTLSAndHTTPS,
		Slug:        "automated-tls-and-https",
		Description: "Automated ACME TLS certificate issuance (HTTP-01/DNS-01) and HTTPS redirect enforcement.",
	},
	{
		ID:          GateSecrets0640AndLogRedaction,
		Slug:        "secrets-0640-and-log-redaction",
		Description: "Secrets persisted with strict 0640 permissions and excluded from process argv and log streams.",
	},
	{
		ID:          GateRebootPersistenceSLA,
		Slug:        "reboot-persistence-sla",
		Description: "Full OS reboot survival with automated systemd service recovery within the boot SLA.",
	},
	{
		ID:          GateLifecycleAndGracefulDrain,
		Slug:        "lifecycle-and-graceful-drain",
		Description: "Start, Stop, Restart, and Graceful Drain lifecycle controls with zero orphaned processes.",
	},
	{
		ID:          GateLiveLogStreaming,
		Slug:        "live-log-streaming",
		Description: "Accurate live streaming of build, journald, and Nginx access/error logs.",
	},
	{
		ID:          GateReadinessAndLivenessProbes,
		Slug:        "readiness-and-liveness-probes",
		Description: "Accurate readiness and liveness probe detection of healthy and degraded application states.",
	},
	{
		ID:          GateZeroDowntimeDeployAndRollback,
		Slug:        "zero-downtime-deploy-and-rollback",
		Description: "Zero-downtime blue/green deployment and auto/manual rollback under continuous HTTP load with zero 5xx.",
	},
	{
		ID:          GateCrossTenantIsolation,
		Slug:        "cross-tenant-isolation",
		Description: "Cross-tenant filesystem (0750/0640), secret, PrivateTmp, and UID/GID process isolation (EACCES/ENOENT).",
	},
	{
		ID:          GateCgroupsV2ResourceLimits,
		Slug:        "cgroups-v2-resource-limits",
		Description: "cgroups v2 enforcement (CPUQuota, MemoryHigh, MemoryMax, TasksMax) with isolated OOM containment.",
	},
	{
		ID:          GateRuntimeUpgradeAndSafeUninstall,
		Slug:        "runtime-upgrade-and-safe-uninstall",
		Description: "Runtime upgrade, reference-counted uninstall blocking while apps depend on a version, and failure recovery.",
	},
	{
		ID:          GateFullSuiteZeroFlakePass,
		Slug:        "full-suite-zero-flake-pass",
		Description: "100% pass rate across Unit, Real-OS Integration, Gherkin BDD, and Playwright E2E suites with zero retries.",
	},
}

// AllGates returns a freshly allocated defensive copy of all 15 canonical gate definitions in ID order (1..15).
func AllGates() []GateDefinition {
	out := make([]GateDefinition, len(canonicalGates))
	copy(out, canonicalGates)
	return out
}

// GateByID looks up a canonical gate definition by its 1-based GateID.
func GateByID(id GateID) (GateDefinition, bool) {
	if !id.Valid() {
		return GateDefinition{}, false
	}
	return canonicalGates[id-1], true
}

// GateBySlug looks up a canonical gate definition by its exact slug.
func GateBySlug(slug string) (GateDefinition, bool) {
	for _, g := range canonicalGates {
		if g.Slug == slug {
			return g, true
		}
	}
	return GateDefinition{}, false
}

// RuntimeGroup identifies one of the 6 Section H compatibility matrix runtime groups.
type RuntimeGroup string

const (
	RuntimePHP         RuntimeGroup = "php"
	RuntimeNodeJS      RuntimeGroup = "nodejs"
	RuntimePython      RuntimeGroup = "python"
	RuntimeGo          RuntimeGroup = "go"
	RuntimeDotNet      RuntimeGroup = "dotnet"
	RuntimeStaticProxy RuntimeGroup = "static-proxy"
)

type runtimeMeta struct {
	group       RuntimeGroup
	displayName string
	providers   []string
}

var canonicalRuntimes = []runtimeMeta{
	{group: RuntimePHP, displayName: "PHP", providers: []string{"php"}},
	{group: RuntimeNodeJS, displayName: "Node.js", providers: []string{"nodejs"}},
	{group: RuntimePython, displayName: "Python", providers: []string{"python"}},
	{group: RuntimeGo, displayName: "Go", providers: []string{"go"}},
	{group: RuntimeDotNet, displayName: ".NET", providers: []string{"dotnet"}},
	{group: RuntimeStaticProxy, displayName: "Static / Proxy", providers: []string{"static", "proxy"}},
}

// AllRuntimeGroups returns a freshly allocated slice of all 6 canonical runtime groups.
func AllRuntimeGroups() []RuntimeGroup {
	out := make([]RuntimeGroup, len(canonicalRuntimes))
	for i, rm := range canonicalRuntimes {
		out[i] = rm.group
	}
	return out
}

// Valid reports whether r is one of the 6 canonical runtime groups.
func (r RuntimeGroup) Valid() bool {
	return runtimeIndex(r) >= 0
}

// DisplayName returns the human-readable table label for r.
func (r RuntimeGroup) DisplayName() string {
	if idx := runtimeIndex(r); idx >= 0 {
		return canonicalRuntimes[idx].displayName
	}
	return string(r)
}

// ProviderIDs returns a defensive copy of the underlying RuntimeProvider IDs covered by r.
func (r RuntimeGroup) ProviderIDs() []string {
	idx := runtimeIndex(r)
	if idx < 0 {
		return nil
	}
	src := canonicalRuntimes[idx].providers
	out := make([]string, len(src))
	copy(out, src)
	return out
}

func runtimeIndex(r RuntimeGroup) int {
	for i, rm := range canonicalRuntimes {
		if rm.group == r {
			return i
		}
	}
	return -1
}

// DistroID identifies one of the 4 Tier-1 Linux distributions in the compatibility matrix.
type DistroID string

const (
	DistroUbuntu2204 DistroID = "ubuntu-22.04"
	DistroUbuntu2404 DistroID = "ubuntu-24.04"
	DistroDebian12   DistroID = "debian-12"
	DistroRocky9     DistroID = "rocky-9"
)

type distroMeta struct {
	id          DistroID
	displayName string
}

var canonicalDistros = []distroMeta{
	{id: DistroUbuntu2204, displayName: "Ubuntu 22.04 LTS"},
	{id: DistroUbuntu2404, displayName: "Ubuntu 24.04 LTS"},
	{id: DistroDebian12, displayName: "Debian 12"},
	{id: DistroRocky9, displayName: "Rocky Linux 9"},
}

// AllDistros returns a freshly allocated slice of all 4 canonical Tier-1 distros.
func AllDistros() []DistroID {
	out := make([]DistroID, len(canonicalDistros))
	for i, dm := range canonicalDistros {
		out[i] = dm.id
	}
	return out
}

// Valid reports whether d is one of the 4 canonical Tier-1 distros.
func (d DistroID) Valid() bool {
	return distroIndex(d) >= 0
}

// DisplayName returns the human-readable column header for d.
func (d DistroID) DisplayName() string {
	if idx := distroIndex(d); idx >= 0 {
		return canonicalDistros[idx].displayName
	}
	return string(d)
}

func distroIndex(d DistroID) int {
	for i, dm := range canonicalDistros {
		if dm.id == d {
			return i
		}
	}
	return -1
}

// CellStatus classifies the automated verification state of a (runtime, distro) matrix cell.
type CellStatus string

const (
	StatusExperimental CellStatus = "Experimental"
	StatusVerified     CellStatus = "Verified"
	StatusDegraded     CellStatus = "Degraded"
)

// Valid reports whether s is one of Experimental, Verified, or Degraded.
func (s CellStatus) Valid() bool {
	switch s {
	case StatusExperimental, StatusVerified, StatusDegraded:
		return true
	default:
		return false
	}
}

// GateResult records the outcome of executing a single production-readiness gate.
type GateResult struct {
	GateID       GateID `json:"gate_id"`
	Slug         string `json:"slug,omitempty"`
	Passed       bool   `json:"passed"`
	FlakyRetries int    `json:"flaky_retries"`
	DurationMS   int64  `json:"duration_ms,omitempty"`
	Message      string `json:"message,omitempty"`
}

// CellRunResult captures the full verification report for one (runtime, distro) cell.
type CellRunResult struct {
	Runtime     RuntimeGroup `json:"runtime"`
	Distro      DistroID     `json:"distro"`
	RunID       string       `json:"run_id,omitempty"`
	CommitSHA   string       `json:"commit_sha,omitempty"`
	Environment string       `json:"environment,omitempty"`
	ExecutedAt  time.Time    `json:"executed_at,omitempty"`
	Gates       []GateResult `json:"gates"`
}

// EvaluationResult summarizes the strict 15-gate evaluation decision for a single cell.
type EvaluationResult struct {
	PreviousStatus   CellStatus `json:"previous_status"`
	NextStatus       CellStatus `json:"next_status"`
	Promoted         bool       `json:"promoted"`
	Downgraded       bool       `json:"downgraded"`
	Recovered        bool       `json:"recovered"`
	AllGatesPassed   bool       `json:"all_gates_passed"`
	PassedCount      int        `json:"passed_count"`
	CleanPassedCount int        `json:"clean_passed_count"`
	TotalRetries     int        `json:"total_retries"`
	MissingGates     []GateID   `json:"missing_gates,omitempty"`
	FailedGates      []GateID   `json:"failed_gates,omitempty"`
	FlakyGates       []GateID   `json:"flaky_gates,omitempty"`
	Reason           string     `json:"reason"`
}

// EvaluateCell enforces the Section H 15-gate promotion and auto-downgrade rules:
//   - Promotion to Verified requires all 15 gates (1..15) present, every gate Passed == true,
//     and FlakyRetries == 0 across every gate.
//   - If prevStatus == Verified and ANY gate fails, is missing, OR FlakyRetries > 0,
//     the cell automatically downgrades to Degraded with an actionable reason.
//   - If prevStatus == Experimental and any gate fails, is missing, or has retries,
//     the cell remains Experimental (never promotes).
//   - If prevStatus == Degraded and a fresh run passes 15/15 with 0 retries,
//     the cell recovers back to Verified; otherwise it remains Degraded.
func EvaluateCell(prevStatus CellStatus, runResult CellRunResult) (EvaluationResult, error) {
	if !prevStatus.Valid() {
		return EvaluationResult{}, fmt.Errorf("%w: %q", ErrInvalidStatus, prevStatus)
	}
	if runResult.Runtime != "" && !runResult.Runtime.Valid() {
		return EvaluationResult{}, fmt.Errorf("%w: %q", ErrInvalidRuntime, runResult.Runtime)
	}
	if runResult.Distro != "" && !runResult.Distro.Valid() {
		return EvaluationResult{}, fmt.Errorf("%w: %q", ErrInvalidDistro, runResult.Distro)
	}

	byID, err := indexAndValidateGateResults(runResult.Gates)
	if err != nil {
		return EvaluationResult{}, err
	}

	var (
		passedCount      int
		cleanPassedCount int
		totalRetries     int
		missing          []GateID
		failed           []GateID
		flaky            []GateID
	)

	for id := GateID(1); id <= TotalGates; id++ {
		gr, ok := byID[id]
		if !ok {
			missing = append(missing, id)
			continue
		}
		totalRetries += gr.FlakyRetries
		if gr.Passed {
			passedCount++
		} else {
			failed = append(failed, id)
		}
		if gr.FlakyRetries > 0 {
			flaky = append(flaky, id)
		}
		if gr.Passed && gr.FlakyRetries == 0 {
			cleanPassedCount++
		}
	}

	perfect := len(missing) == 0 && len(failed) == 0 && len(flaky) == 0 && totalRetries == 0 && passedCount == TotalGates

	res := EvaluationResult{
		PreviousStatus:   prevStatus,
		AllGatesPassed:   perfect,
		PassedCount:      passedCount,
		CleanPassedCount: cleanPassedCount,
		TotalRetries:     totalRetries,
		MissingGates:     missing,
		FailedGates:      failed,
		FlakyGates:       flaky,
	}

	if perfect {
		res.NextStatus = StatusVerified
		switch prevStatus {
		case StatusExperimental:
			res.Promoted = true
			res.Reason = "all 15/15 production-readiness gates passed with 0 flaky retries; promoted Experimental -> Verified"
		case StatusDegraded:
			res.Recovered = true
			res.Reason = "all 15/15 production-readiness gates passed with 0 flaky retries; recovered Degraded -> Verified"
		case StatusVerified:
			res.Reason = "all 15/15 production-readiness gates passed with 0 flaky retries; remains Verified"
		}
		return res, nil
	}

	detail := buildFailureDetail(byID, failed, missing, flaky, totalRetries)
	switch prevStatus {
	case StatusVerified:
		res.NextStatus = StatusDegraded
		res.Downgraded = true
		res.Reason = "auto-downgraded Verified -> Degraded: " + detail
	case StatusExperimental:
		res.NextStatus = StatusExperimental
		res.Reason = "remains Experimental (promotion requires 15/15 gates passing with 0 retries): " + detail
	case StatusDegraded:
		res.NextStatus = StatusDegraded
		res.Reason = "remains Degraded (recovery requires 15/15 gates passing with 0 retries): " + detail
	}
	return res, nil
}

func indexAndValidateGateResults(results []GateResult) (map[GateID]GateResult, error) {
	byID := make(map[GateID]GateResult, len(results))
	for _, gr := range results {
		def, ok := GateByID(gr.GateID)
		if !ok {
			return nil, fmt.Errorf("%w: %d (must be 1..%d)", ErrInvalidGateID, gr.GateID, TotalGates)
		}
		if gr.Slug != "" && gr.Slug != def.Slug {
			return nil, fmt.Errorf("%w: gate %d has slug %q, want %q", ErrInvalidGateSlug, gr.GateID, gr.Slug, def.Slug)
		}
		if gr.FlakyRetries < 0 {
			return nil, fmt.Errorf("%w: gate %d flaky_retries must be >= 0 (got %d)", ErrInvalidInput, gr.GateID, gr.FlakyRetries)
		}
		if gr.DurationMS < 0 {
			return nil, fmt.Errorf("%w: gate %d duration_ms must be >= 0 (got %d)", ErrInvalidInput, gr.GateID, gr.DurationMS)
		}
		if _, dup := byID[gr.GateID]; dup {
			return nil, fmt.Errorf("%w: gate %d (%s)", ErrDuplicateGateResult, gr.GateID, def.Slug)
		}
		gr.Slug = def.Slug
		byID[gr.GateID] = gr
	}
	return byID, nil
}

func buildFailureDetail(byID map[GateID]GateResult, failed, missing, flaky []GateID, totalRetries int) string {
	var parts []string
	if len(failed) > 0 {
		items := make([]string, 0, len(failed))
		for _, id := range failed {
			def, _ := GateByID(id)
			gr := byID[id]
			if msg := strings.TrimSpace(gr.Message); msg != "" {
				items = append(items, fmt.Sprintf("#%d %s (%s)", id, def.Slug, msg))
			} else {
				items = append(items, fmt.Sprintf("#%d %s", id, def.Slug))
			}
		}
		parts = append(parts, "failed gates: ["+strings.Join(items, ", ")+"]")
	}
	if len(missing) > 0 {
		items := make([]string, 0, len(missing))
		for _, id := range missing {
			def, _ := GateByID(id)
			items = append(items, fmt.Sprintf("#%d %s", id, def.Slug))
		}
		parts = append(parts, "missing gates: ["+strings.Join(items, ", ")+"]")
	}
	if len(flaky) > 0 {
		items := make([]string, 0, len(flaky))
		for _, id := range flaky {
			def, _ := GateByID(id)
			gr := byID[id]
			items = append(items, fmt.Sprintf("#%d %s (retries=%d)", id, def.Slug, gr.FlakyRetries))
		}
		parts = append(parts, fmt.Sprintf("flaky retries detected (total=%d): [%s]", totalRetries, strings.Join(items, ", ")))
	}
	return strings.Join(parts, "; ")
}
