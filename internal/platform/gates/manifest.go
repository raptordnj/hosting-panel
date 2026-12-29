package gates

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// VerificationScope documents the verification boundary between fast host-level PR CI
// and multi-distro nightly VM/systemd 15-gate promotion.
type VerificationScope struct {
	HostVerifiedSuites     []string `json:"host_verified_suites"`
	PromotionRequirement   string   `json:"promotion_requirement"`
	DowngradePolicy        string   `json:"downgrade_policy"`
	InitialStatusRationale string   `json:"initial_status_rationale"`
}

// MatrixCell records the persisted release compatibility state of a single (runtime, distro) pair.
type MatrixCell struct {
	Runtime            RuntimeGroup `json:"runtime"`
	Providers          []string     `json:"providers"`
	Distro             DistroID     `json:"distro"`
	Status             CellStatus   `json:"status"`
	GatesPassed        int          `json:"gates_passed"`
	TotalGates         int          `json:"total_gates"`
	FlakyRetries       int          `json:"flaky_retries"`
	StatusReason       string       `json:"status_reason"`
	LastRunID          string       `json:"last_run_id,omitempty"`
	LastCommitSHA      string       `json:"last_commit_sha,omitempty"`
	LastEnvironment    string       `json:"last_environment,omitempty"`
	LastEvaluatedAt    *time.Time   `json:"last_evaluated_at,omitempty"`
	LastVerifiedAt     *time.Time   `json:"last_verified_at,omitempty"`
	LastVerifiedCommit string       `json:"last_verified_commit,omitempty"`
	DegradedAt         *time.Time   `json:"degraded_at,omitempty"`
	LastGateResults    []GateResult `json:"last_gate_results,omitempty"`
}

// Manifest is the canonical JSON release compatibility manifest stored at docs/compatibility-matrix.json.
type Manifest struct {
	SchemaVersion string            `json:"schema_version"`
	UpdatedAt     time.Time         `json:"updated_at"`
	Policy        VerificationScope `json:"policy"`
	Gates         []GateDefinition  `json:"gates"`
	Cells         []MatrixCell      `json:"cells"`
}

// StatusCounts breaks down the 24 matrix cells by CellStatus.
type StatusCounts struct {
	Verified     int `json:"verified"`
	Experimental int `json:"experimental"`
	Degraded     int `json:"degraded"`
	Total        int `json:"total"`
}

// RunReport is the JSON payload consumed by ApplyRunReport and `gate-runner evaluate`.
type RunReport struct {
	RunID       string          `json:"run_id,omitempty"`
	CommitSHA   string          `json:"commit_sha,omitempty"`
	Environment string          `json:"environment,omitempty"`
	ExecutedAt  time.Time       `json:"executed_at,omitempty"`
	Cells       []CellRunResult `json:"cells"`
}

// CellUpdate records the state transition produced for a single cell in ApplyRunReport.
type CellUpdate struct {
	Runtime    RuntimeGroup     `json:"runtime"`
	Distro     DistroID         `json:"distro"`
	Evaluation EvaluationResult `json:"evaluation"`
}

// ReportSummary aggregates all cell evaluations applied from a RunReport.
type ReportSummary struct {
	RunID           string       `json:"run_id,omitempty"`
	CommitSHA       string       `json:"commit_sha,omitempty"`
	EvaluatedAt     time.Time    `json:"evaluated_at"`
	Updates         []CellUpdate `json:"updates"`
	PromotedCount   int          `json:"promoted_count"`
	RecoveredCount  int          `json:"recovered_count"`
	DowngradedCount int          `json:"downgraded_count"`
	FailedCount     int          `json:"failed_count"`
}

// DowngradeResult records the outcome of ForceDowngrade for a single cell.
type DowngradeResult struct {
	Runtime        RuntimeGroup `json:"runtime"`
	Distro         DistroID     `json:"distro"`
	PreviousStatus CellStatus   `json:"previous_status"`
	NextStatus     CellStatus   `json:"next_status"`
	Downgraded     bool         `json:"downgraded"`
	Reason         string       `json:"reason"`
	Timestamp      time.Time    `json:"timestamp"`
}

type cellKey struct {
	runtime RuntimeGroup
	distro  DistroID
}

// NewInitialManifest builds an honest initial release manifest covering all 24
// (runtime, distro) cells in Experimental status pending real nightly 15-gate runs.
func NewInitialManifest(now time.Time) *Manifest {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	cells := make([]MatrixCell, 0, TotalMatrixCells)
	for _, rt := range AllRuntimeGroups() {
		for _, distro := range AllDistros() {
			reason := fmt.Sprintf(
				"Initial release state: host Unit/Integration/BDD/Playwright suites verified; awaiting first clean 15/15 zero-retry nightly VM/systemd run on %s for Verified promotion.",
				distro.DisplayName(),
			)
			if distro == DistroRocky9 {
				reason = fmt.Sprintf(
					"Initial release state: host Unit/Integration/BDD/Playwright suites verified; awaiting first clean 15/15 zero-retry nightly VM/systemd run on %s (SELinux Enforcing) for Verified promotion.",
					distro.DisplayName(),
				)
			}
			cells = append(cells, MatrixCell{
				Runtime:      rt,
				Providers:    rt.ProviderIDs(),
				Distro:       distro,
				Status:       StatusExperimental,
				GatesPassed:  0,
				TotalGates:   TotalGates,
				FlakyRetries: 0,
				StatusReason: reason,
			})
		}
	}

	return &Manifest{
		SchemaVersion: SchemaVersion,
		UpdatedAt:     now,
		Policy: VerificationScope{
			HostVerifiedSuites: []string{
				"unit",
				"architecture-boundaries",
				"provider-conformance",
				"golden-snapshots",
				"real-os-host-integration",
				"godog-bdd",
				"playwright-e2e",
			},
			PromotionRequirement:   "All 15 production-readiness gates (1..15) must pass with 0 flaky retries in real multi-distro systemd/Incus VM testbed runs before promoting a cell from Experimental to Verified.",
			DowngradePolicy:        "Any nightly failure, missing gate, or flaky retry (> 0) automatically downgrades a Verified cell to Degraded until a subsequent clean 15/15 zero-retry run recovers it to Verified.",
			InitialStatusRationale: "All 24 (runtime, distro) cells begin honestly as Experimental. Host-level Unit, Integration, Godog BDD, and Playwright E2E suites verify platform correctness on PR CI, while Verified promotion is reserved exclusively for real multi-distro nightly VM/systemd 15-gate executions.",
		},
		Gates: AllGates(),
		Cells: cells,
	}
}

// Validate strictly validates schema version, all 15 canonical gate definitions,
// all 24 canonical (runtime, distro) cells, absence of duplicates or unknown values,
// and status/gate integrity invariants.
func (m *Manifest) Validate() error {
	if m == nil {
		return fmt.Errorf("%w: manifest is nil", ErrInvalidManifest)
	}
	if m.SchemaVersion != SchemaVersion {
		return fmt.Errorf("%w: unsupported schema_version %q (want %q)", ErrInvalidManifest, m.SchemaVersion, SchemaVersion)
	}

	if err := validateGateCatalog(m.Gates); err != nil {
		return err
	}

	seen := make(map[cellKey]struct{}, len(m.Cells))
	for i, cell := range m.Cells {
		if !cell.Runtime.Valid() {
			return fmt.Errorf("%w: cell[%d] has unknown runtime %q", ErrInvalidRuntime, i, cell.Runtime)
		}
		if !cell.Distro.Valid() {
			return fmt.Errorf("%w: cell[%d] has unknown distro %q", ErrInvalidDistro, i, cell.Distro)
		}
		if !cell.Status.Valid() {
			return fmt.Errorf("%w: cell (%s, %s) has unknown status %q", ErrInvalidStatus, cell.Runtime, cell.Distro, cell.Status)
		}
		k := cellKey{runtime: cell.Runtime, distro: cell.Distro}
		if _, dup := seen[k]; dup {
			return fmt.Errorf("%w: (%s, %s)", ErrDuplicateCell, cell.Runtime, cell.Distro)
		}
		seen[k] = struct{}{}

		if cell.TotalGates != TotalGates {
			return fmt.Errorf("%w: cell (%s, %s) total_gates=%d (want %d)", ErrInvalidManifest, cell.Runtime, cell.Distro, cell.TotalGates, TotalGates)
		}
		if cell.GatesPassed < 0 || cell.GatesPassed > TotalGates {
			return fmt.Errorf("%w: cell (%s, %s) gates_passed=%d out of range [0,%d]", ErrInvalidManifest, cell.Runtime, cell.Distro, cell.GatesPassed, TotalGates)
		}
		if cell.FlakyRetries < 0 {
			return fmt.Errorf("%w: cell (%s, %s) flaky_retries=%d must be >= 0", ErrInvalidManifest, cell.Runtime, cell.Distro, cell.FlakyRetries)
		}

		if len(cell.LastGateResults) > 0 {
			byID, err := indexAndValidateGateResults(cell.LastGateResults)
			if err != nil {
				return fmt.Errorf("cell (%s, %s): %w", cell.Runtime, cell.Distro, err)
			}
			passed := 0
			retries := 0
			for _, gr := range byID {
				if gr.Passed {
					passed++
				}
				retries += gr.FlakyRetries
			}
			if cell.GatesPassed != passed {
				return fmt.Errorf("%w: cell (%s, %s) gates_passed=%d does not match last_gate_results passed=%d",
					ErrInvalidManifest, cell.Runtime, cell.Distro, cell.GatesPassed, passed)
			}
			if cell.FlakyRetries != retries {
				return fmt.Errorf("%w: cell (%s, %s) flaky_retries=%d does not match last_gate_results retries=%d",
					ErrInvalidManifest, cell.Runtime, cell.Distro, cell.FlakyRetries, retries)
			}
			if cell.Status == StatusVerified {
				if len(byID) != TotalGates || passed != TotalGates || retries != 0 {
					return fmt.Errorf("%w: cell (%s, %s) has status Verified without 15/15 passing zero-retry gate results",
						ErrInvalidManifest, cell.Runtime, cell.Distro)
				}
			}
		}

		if cell.Status == StatusVerified {
			if cell.GatesPassed != TotalGates || cell.FlakyRetries != 0 {
				return fmt.Errorf("%w: cell (%s, %s) has status Verified but gates_passed=%d flaky_retries=%d (requires 15/15 with 0 retries)",
					ErrInvalidManifest, cell.Runtime, cell.Distro, cell.GatesPassed, cell.FlakyRetries)
			}
		}
	}

	var missing []string
	for _, rt := range AllRuntimeGroups() {
		for _, distro := range AllDistros() {
			if _, ok := seen[cellKey{runtime: rt, distro: distro}]; !ok {
				missing = append(missing, fmt.Sprintf("(%s, %s)", rt, distro))
			}
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w: %s", ErrMissingCell, strings.Join(missing, ", "))
	}
	return nil
}

func validateGateCatalog(defs []GateDefinition) error {
	if len(defs) != TotalGates {
		return fmt.Errorf("%w: gates catalog has %d entries (want %d)", ErrInvalidManifest, len(defs), TotalGates)
	}
	seen := make(map[GateID]struct{}, TotalGates)
	for _, g := range defs {
		canonical, ok := GateByID(g.ID)
		if !ok {
			return fmt.Errorf("%w: catalog gate id %d", ErrInvalidGateID, g.ID)
		}
		if _, dup := seen[g.ID]; dup {
			return fmt.Errorf("%w: duplicate catalog gate id %d", ErrDuplicateGateResult, g.ID)
		}
		seen[g.ID] = struct{}{}
		if g.Slug != canonical.Slug {
			return fmt.Errorf("%w: catalog gate %d has slug %q (want %q)", ErrInvalidGateSlug, g.ID, g.Slug, canonical.Slug)
		}
		if strings.TrimSpace(g.Description) == "" {
			return fmt.Errorf("%w: catalog gate %d (%s) missing description", ErrInvalidManifest, g.ID, g.Slug)
		}
	}
	return nil
}

// Canonicalize deterministically sorts gates (1..15), matrix cells (canonical runtime then distro order),
// and each cell's LastGateResults (1..15), normalizing timestamps to UTC and backfilling Providers/Slugs.
func (m *Manifest) Canonicalize() {
	if m == nil {
		return
	}
	if !m.UpdatedAt.IsZero() {
		m.UpdatedAt = m.UpdatedAt.UTC()
	}
	sort.Slice(m.Gates, func(i, j int) bool {
		return m.Gates[i].ID < m.Gates[j].ID
	})
	sort.Slice(m.Cells, func(i, j int) bool {
		ri, rj := runtimeIndex(m.Cells[i].Runtime), runtimeIndex(m.Cells[j].Runtime)
		if ri != rj {
			return ri < rj
		}
		return distroIndex(m.Cells[i].Distro) < distroIndex(m.Cells[j].Distro)
	})
	for i := range m.Cells {
		c := &m.Cells[i]
		if len(c.Providers) == 0 && c.Runtime.Valid() {
			c.Providers = c.Runtime.ProviderIDs()
		}
		if c.LastEvaluatedAt != nil {
			t := c.LastEvaluatedAt.UTC()
			c.LastEvaluatedAt = &t
		}
		if c.LastVerifiedAt != nil {
			t := c.LastVerifiedAt.UTC()
			c.LastVerifiedAt = &t
		}
		if c.DegradedAt != nil {
			t := c.DegradedAt.UTC()
			c.DegradedAt = &t
		}
		if len(c.LastGateResults) > 0 {
			sort.Slice(c.LastGateResults, func(a, b int) bool {
				return c.LastGateResults[a].GateID < c.LastGateResults[b].GateID
			})
			for j := range c.LastGateResults {
				if def, ok := GateByID(c.LastGateResults[j].GateID); ok && c.LastGateResults[j].Slug == "" {
					c.LastGateResults[j].Slug = def.Slug
				}
			}
		}
	}
}

// Cell returns a defensive deep copy of the cell for (runtime, distro), if present.
func (m *Manifest) Cell(runtime RuntimeGroup, distro DistroID) (MatrixCell, bool) {
	if m == nil {
		return MatrixCell{}, false
	}
	for _, c := range m.Cells {
		if c.Runtime == runtime && c.Distro == distro {
			return cloneCell(c), true
		}
	}
	return MatrixCell{}, false
}

// Counts summarizes how many cells are currently Verified, Experimental, and Degraded.
func (m *Manifest) Counts() StatusCounts {
	var counts StatusCounts
	if m == nil {
		return counts
	}
	for _, c := range m.Cells {
		counts.Total++
		switch c.Status {
		case StatusVerified:
			counts.Verified++
		case StatusExperimental:
			counts.Experimental++
		case StatusDegraded:
			counts.Degraded++
		}
	}
	return counts
}

// MarshalJSONDeterministic validates the manifest, canonicalizes a copy, and serializes
// deterministic two-space-indented JSON (without HTML escaping) with a trailing newline.
func (m *Manifest) MarshalJSONDeterministic() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	cp := m.clone()
	cp.Canonicalize()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(cp); err != nil {
		return nil, fmt.Errorf("gates: marshal manifest: %w", err)
	}
	return buf.Bytes(), nil
}

// ParseManifest parses, validates, and canonicalizes a JSON manifest payload.
func ParseManifest(data []byte) (*Manifest, error) {
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("%w: parse json: %v", ErrInvalidManifest, err)
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	m.Canonicalize()
	return &m, nil
}

// LoadManifest reads, parses, validates, and canonicalizes a manifest file from disk.
func LoadManifest(path string) (*Manifest, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("gates: read manifest %q: %w", path, err)
	}
	return ParseManifest(raw)
}

// SaveManifestAtomic validates m, serializes deterministic JSON, and persists it atomically
// via temp file + fsync + chmod 0644 + rename(2) in the destination directory.
func SaveManifestAtomic(path string, m *Manifest) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("%w: manifest path must not be empty", ErrInvalidInput)
	}
	data, err := m.MarshalJSONDeterministic()
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data, 0o644)
}

// WriteFileAtomic writes data to path atomically via a temporary file in the destination directory + rename(2).
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("gates: create parent dir %q: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".gate-manifest-*.tmp")
	if err != nil {
		return fmt.Errorf("gates: create temp file in %q: %w", dir, err)
	}
	tmpPath := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("gates: write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("gates: sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("gates: close temp file: %w", err)
	}
	if err := os.Chmod(tmpPath, perm); err != nil {
		return fmt.Errorf("gates: chmod temp file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("gates: atomic rename to %q: %w", path, err)
	}
	committed = true
	return nil
}

// ParseRunReport parses either a multi-cell RunReport JSON object (`{"cells": [...]}`)
// or a single-cell CellRunResult JSON object (`{"runtime": ..., "distro": ..., "gates": [...]}`).
func ParseRunReport(data []byte) (RunReport, error) {
	var probe struct {
		Cells   json.RawMessage `json:"cells"`
		Runtime RuntimeGroup    `json:"runtime"`
		Distro  DistroID        `json:"distro"`
		Gates   json.RawMessage `json:"gates"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return RunReport{}, fmt.Errorf("%w: parse run report json: %v", ErrInvalidInput, err)
	}

	if len(probe.Cells) > 0 && string(probe.Cells) != "null" {
		var rep RunReport
		if err := json.Unmarshal(data, &rep); err != nil {
			return RunReport{}, fmt.Errorf("%w: parse run report: %v", ErrInvalidInput, err)
		}
		if len(rep.Cells) == 0 {
			return RunReport{}, ErrEmptyRunReport
		}
		return rep, nil
	}

	if probe.Runtime != "" || probe.Distro != "" || len(probe.Gates) > 0 {
		var single CellRunResult
		if err := json.Unmarshal(data, &single); err != nil {
			return RunReport{}, fmt.Errorf("%w: parse single-cell run report: %v", ErrInvalidInput, err)
		}
		return RunReport{
			RunID:       single.RunID,
			CommitSHA:   single.CommitSHA,
			Environment: single.Environment,
			ExecutedAt:  single.ExecutedAt,
			Cells:       []CellRunResult{single},
		}, nil
	}

	return RunReport{}, ErrEmptyRunReport
}

// LoadRunReport reads and parses a JSON run report from disk.
func LoadRunReport(path string) (RunReport, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return RunReport{}, fmt.Errorf("gates: read run report %q: %w", path, err)
	}
	return ParseRunReport(raw)
}

// ApplyRunReport evaluates every cell in report against m's current status and atomically
// updates m in memory (if any cell in report is invalid, m is left unmodified).
func (m *Manifest) ApplyRunReport(report RunReport) (ReportSummary, error) {
	if err := m.Validate(); err != nil {
		return ReportSummary{}, err
	}
	if len(report.Cells) == 0 {
		return ReportSummary{}, ErrEmptyRunReport
	}

	idxByKey := make(map[cellKey]int, len(m.Cells))
	for i, c := range m.Cells {
		idxByKey[cellKey{runtime: c.Runtime, distro: c.Distro}] = i
	}

	type stagedUpdate struct {
		cellIdx int
		run     CellRunResult
		eval    EvaluationResult
		gates   []GateResult
		execAt  time.Time
	}

	now := report.ExecutedAt.UTC()
	if report.ExecutedAt.IsZero() {
		now = time.Now().UTC()
	}

	seenReport := make(map[cellKey]struct{}, len(report.Cells))
	staged := make([]stagedUpdate, 0, len(report.Cells))

	for i, cr := range report.Cells {
		if !cr.Runtime.Valid() {
			return ReportSummary{}, fmt.Errorf("%w: report.cells[%d] runtime %q", ErrInvalidRuntime, i, cr.Runtime)
		}
		if !cr.Distro.Valid() {
			return ReportSummary{}, fmt.Errorf("%w: report.cells[%d] distro %q", ErrInvalidDistro, i, cr.Distro)
		}
		k := cellKey{runtime: cr.Runtime, distro: cr.Distro}
		if _, dup := seenReport[k]; dup {
			return ReportSummary{}, fmt.Errorf("%w: duplicate cell (%s, %s) in run report", ErrDuplicateCell, cr.Runtime, cr.Distro)
		}
		seenReport[k] = struct{}{}

		cellIdx, exists := idxByKey[k]
		if !exists {
			return ReportSummary{}, fmt.Errorf("%w: (%s, %s)", ErrMissingCell, cr.Runtime, cr.Distro)
		}

		// Inherit top-level metadata if omitted on the cell.
		if cr.RunID == "" {
			cr.RunID = report.RunID
		}
		if cr.CommitSHA == "" {
			cr.CommitSHA = report.CommitSHA
		}
		if cr.Environment == "" {
			cr.Environment = report.Environment
		}
		execAt := cr.ExecutedAt.UTC()
		if cr.ExecutedAt.IsZero() {
			execAt = now
		}

		eval, err := EvaluateCell(m.Cells[cellIdx].Status, cr)
		if err != nil {
			return ReportSummary{}, fmt.Errorf("evaluate (%s, %s): %w", cr.Runtime, cr.Distro, err)
		}

		normGates := normalizeGateResults(cr.Gates)
		staged = append(staged, stagedUpdate{
			cellIdx: cellIdx,
			run:     cr,
			eval:    eval,
			gates:   normGates,
			execAt:  execAt,
		})
	}

	// Sort staged updates canonically so ReportSummary output is deterministic.
	sort.Slice(staged, func(i, j int) bool {
		ri, rj := runtimeIndex(staged[i].run.Runtime), runtimeIndex(staged[j].run.Runtime)
		if ri != rj {
			return ri < rj
		}
		return distroIndex(staged[i].run.Distro) < distroIndex(staged[j].run.Distro)
	})

	summary := ReportSummary{
		RunID:       report.RunID,
		CommitSHA:   report.CommitSHA,
		EvaluatedAt: now,
		Updates:     make([]CellUpdate, 0, len(staged)),
	}

	latestTime := m.UpdatedAt
	for _, st := range staged {
		cell := &m.Cells[st.cellIdx]
		ts := st.execAt
		cell.Status = st.eval.NextStatus
		cell.GatesPassed = st.eval.PassedCount
		cell.TotalGates = TotalGates
		cell.FlakyRetries = st.eval.TotalRetries
		cell.StatusReason = st.eval.Reason
		cell.LastRunID = st.run.RunID
		cell.LastCommitSHA = st.run.CommitSHA
		cell.LastEnvironment = st.run.Environment
		cell.LastEvaluatedAt = &ts
		cell.LastGateResults = st.gates

		if st.eval.NextStatus == StatusVerified {
			vt := ts
			cell.LastVerifiedAt = &vt
			if st.run.CommitSHA != "" {
				cell.LastVerifiedCommit = st.run.CommitSHA
			}
			cell.DegradedAt = nil
		} else if st.eval.Downgraded {
			dt := ts
			cell.DegradedAt = &dt
		}

		if ts.After(latestTime) {
			latestTime = ts
		}

		if st.eval.Promoted {
			summary.PromotedCount++
		}
		if st.eval.Recovered {
			summary.RecoveredCount++
		}
		if st.eval.Downgraded {
			summary.DowngradedCount++
		}
		if !st.eval.AllGatesPassed {
			summary.FailedCount++
		}

		summary.Updates = append(summary.Updates, CellUpdate{
			Runtime:    st.run.Runtime,
			Distro:     st.run.Distro,
			Evaluation: st.eval,
		})
	}

	if latestTime.IsZero() {
		latestTime = now
	}
	m.UpdatedAt = latestTime.UTC()
	m.Canonicalize()
	return summary, nil
}

// ForceDowngrade implements the nightly CI failure hook: if the target (runtime, distro)
// cell is currently Verified, it transitions atomically to Degraded with an actionable reason.
// Experimental and already-Degraded cells preserve their status while recording the failure reason.
func (m *Manifest) ForceDowngrade(runtime RuntimeGroup, distro DistroID, reason string) (DowngradeResult, error) {
	return m.ForceDowngradeAt(runtime, distro, reason, time.Now().UTC())
}

// ForceDowngradeAt performs ForceDowngrade using an explicit timestamp (UTC).
func (m *Manifest) ForceDowngradeAt(runtime RuntimeGroup, distro DistroID, reason string, at time.Time) (DowngradeResult, error) {
	if err := m.Validate(); err != nil {
		return DowngradeResult{}, err
	}
	if !runtime.Valid() {
		return DowngradeResult{}, fmt.Errorf("%w: %q", ErrInvalidRuntime, runtime)
	}
	if !distro.Valid() {
		return DowngradeResult{}, fmt.Errorf("%w: %q", ErrInvalidDistro, distro)
	}
	trimmed := strings.TrimSpace(reason)
	if trimmed == "" {
		return DowngradeResult{}, fmt.Errorf("%w: downgrade reason must not be empty", ErrInvalidInput)
	}
	if at.IsZero() {
		at = time.Now().UTC()
	} else {
		at = at.UTC()
	}

	for i := range m.Cells {
		cell := &m.Cells[i]
		if cell.Runtime != runtime || cell.Distro != distro {
			continue
		}

		prev := cell.Status
		res := DowngradeResult{
			Runtime:        runtime,
			Distro:         distro,
			PreviousStatus: prev,
			NextStatus:     prev,
			Timestamp:      at,
		}

		ts := at
		cell.LastEvaluatedAt = &ts
		cell.GatesPassed = 0
		cell.FlakyRetries = 0
		cell.LastGateResults = nil
		switch prev {
		case StatusVerified:
			cell.Status = StatusDegraded
			cell.StatusReason = "auto-downgraded Verified -> Degraded (nightly CI hook): " + trimmed
			dt := at
			cell.DegradedAt = &dt
			res.NextStatus = StatusDegraded
			res.Downgraded = true
			res.Reason = cell.StatusReason
		case StatusDegraded:
			cell.StatusReason = "remains Degraded (nightly CI hook): " + trimmed
			res.Reason = cell.StatusReason
		case StatusExperimental:
			cell.StatusReason = "remains Experimental (nightly CI failure): " + trimmed
			res.Reason = cell.StatusReason
		}

		m.UpdatedAt = at
		m.Canonicalize()
		return res, nil
	}

	return DowngradeResult{}, fmt.Errorf("%w: (%s, %s)", ErrMissingCell, runtime, distro)
}

// RenderMarkdownTable renders the Section H compatibility matrix as a deterministic
// GitHub-Flavored Markdown table with status summary and any degraded cell diagnostics.
func (m *Manifest) RenderMarkdownTable() string {
	if m == nil {
		return ""
	}
	cp := m.clone()
	cp.Canonicalize()

	cellMap := make(map[cellKey]MatrixCell, len(cp.Cells))
	for _, c := range cp.Cells {
		cellMap[cellKey{runtime: c.Runtime, distro: c.Distro}] = c
	}

	distros := AllDistros()
	runtimes := AllRuntimeGroups()

	var b strings.Builder
	b.WriteString("# Compatibility Matrix\n\n")
	updatedStr := "unspecified"
	if !cp.UpdatedAt.IsZero() {
		updatedStr = cp.UpdatedAt.UTC().Format(time.RFC3339)
	}
	fmt.Fprintf(&b, "> Schema: `%s` | Updated: `%s` | Promotion Rule: `15/15 gates passing, 0 flaky retries`\n\n", cp.SchemaVersion, updatedStr)

	b.WriteString("| Runtime |")
	for _, d := range distros {
		fmt.Fprintf(&b, " %s |", d.DisplayName())
	}
	b.WriteString("\n| --- |")
	for range distros {
		b.WriteString(" --- |")
	}
	b.WriteString("\n")

	var degraded []MatrixCell
	for _, rt := range runtimes {
		fmt.Fprintf(&b, "| %s (`%s`) |", rt.DisplayName(), rt)
		for _, d := range distros {
			c, ok := cellMap[cellKey{runtime: rt, distro: d}]
			if !ok {
				b.WriteString(" Missing |")
				continue
			}
			fmt.Fprintf(&b, " %s |", formatCellBadge(c))
			if c.Status == StatusDegraded {
				degraded = append(degraded, c)
			}
		}
		b.WriteString("\n")
	}

	counts := cp.Counts()
	fmt.Fprintf(&b, "\n**Summary:** %d Verified, %d Experimental, %d Degraded (%d total cells)\n",
		counts.Verified, counts.Experimental, counts.Degraded, counts.Total)

	if len(degraded) > 0 {
		b.WriteString("\n## Degraded Cells\n\n")
		for _, c := range degraded {
			fmt.Fprintf(&b, "- **%s on %s (`%s` / `%s`)**: %s\n",
				c.Runtime.DisplayName(), c.Distro.DisplayName(), c.Runtime, c.Distro, c.StatusReason)
		}
	}

	return b.String()
}

func formatCellBadge(c MatrixCell) string {
	total := c.TotalGates
	if total <= 0 {
		total = TotalGates
	}
	if c.FlakyRetries > 0 {
		retryWord := "retries"
		if c.FlakyRetries == 1 {
			retryWord = "retry"
		}
		return fmt.Sprintf("%s (%d/%d, %d %s)", c.Status, c.GatesPassed, total, c.FlakyRetries, retryWord)
	}
	return fmt.Sprintf("%s (%d/%d)", c.Status, c.GatesPassed, total)
}

func normalizeGateResults(in []GateResult) []GateResult {
	out := make([]GateResult, len(in))
	copy(out, in)
	for i := range out {
		if def, ok := GateByID(out[i].GateID); ok {
			out[i].Slug = def.Slug
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].GateID < out[j].GateID
	})
	return out
}

func cloneCell(c MatrixCell) MatrixCell {
	out := c
	if c.Providers != nil {
		out.Providers = make([]string, len(c.Providers))
		copy(out.Providers, c.Providers)
	}
	if c.LastGateResults != nil {
		out.LastGateResults = make([]GateResult, len(c.LastGateResults))
		copy(out.LastGateResults, c.LastGateResults)
	}
	if c.LastEvaluatedAt != nil {
		t := *c.LastEvaluatedAt
		out.LastEvaluatedAt = &t
	}
	if c.LastVerifiedAt != nil {
		t := *c.LastVerifiedAt
		out.LastVerifiedAt = &t
	}
	if c.DegradedAt != nil {
		t := *c.DegradedAt
		out.DegradedAt = &t
	}
	return out
}

func (m *Manifest) clone() *Manifest {
	if m == nil {
		return nil
	}
	cp := *m
	if m.Policy.HostVerifiedSuites != nil {
		cp.Policy.HostVerifiedSuites = make([]string, len(m.Policy.HostVerifiedSuites))
		copy(cp.Policy.HostVerifiedSuites, m.Policy.HostVerifiedSuites)
	}
	if m.Gates != nil {
		cp.Gates = make([]GateDefinition, len(m.Gates))
		copy(cp.Gates, m.Gates)
	}
	if m.Cells != nil {
		cp.Cells = make([]MatrixCell, len(m.Cells))
		for i, c := range m.Cells {
			cp.Cells[i] = cloneCell(c)
		}
	}
	return &cp
}
