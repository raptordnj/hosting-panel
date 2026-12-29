package gates_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/platform/gates"
)

func allPassingGates() []gates.GateResult {
	defs := gates.AllGates()
	out := make([]gates.GateResult, len(defs))
	for i, d := range defs {
		out[i] = gates.GateResult{
			GateID:       d.ID,
			Slug:         d.Slug,
			Passed:       true,
			FlakyRetries: 0,
			DurationMS:   int64(100 + i*10),
		}
	}
	return out
}

func TestCanonicalGatesDefinition(t *testing.T) {
	expectedSlugs := []string{
		"automated-runtime-install",
		"multi-version-coexistence",
		"provisioning-api-and-wizard",
		"nginx-routing-and-websocket",
		"automated-tls-and-https",
		"secrets-0640-and-log-redaction",
		"reboot-persistence-sla",
		"lifecycle-and-graceful-drain",
		"live-log-streaming",
		"readiness-and-liveness-probes",
		"zero-downtime-deploy-and-rollback",
		"cross-tenant-isolation",
		"cgroups-v2-resource-limits",
		"runtime-upgrade-and-safe-uninstall",
		"full-suite-zero-flake-pass",
	}

	all := gates.AllGates()
	if gates.TotalGates != 15 {
		t.Fatalf("gates.TotalGates = %d, want 15", gates.TotalGates)
	}
	if len(all) != gates.TotalGates {
		t.Fatalf("AllGates() length = %d, want %d", len(all), gates.TotalGates)
	}

	for i, wantSlug := range expectedSlugs {
		wantID := gates.GateID(i + 1)
		if !wantID.Valid() {
			t.Fatalf("GateID(%d).Valid() = false, want true", wantID)
		}
		g := all[i]
		if g.ID != wantID {
			t.Errorf("gate[%d].ID = %d, want %d", i, g.ID, wantID)
		}
		if g.Slug != wantSlug {
			t.Errorf("gate[%d].Slug = %q, want %q", i, g.Slug, wantSlug)
		}
		if strings.TrimSpace(g.Description) == "" {
			t.Errorf("gate[%d] (%s) missing description", i, g.Slug)
		}

		byID, ok := gates.GateByID(wantID)
		if !ok || byID.Slug != wantSlug {
			t.Errorf("GateByID(%d) = (%+v, %t), want slug %q", wantID, byID, ok, wantSlug)
		}
		bySlug, ok := gates.GateBySlug(wantSlug)
		if !ok || bySlug.ID != wantID {
			t.Errorf("GateBySlug(%q) = (%+v, %t), want id %d", wantSlug, bySlug, ok, wantID)
		}
	}

	// Verify defensive copy semantics.
	all[0].Slug = "mutated"
	if g, _ := gates.GateByID(1); g.Slug != "automated-runtime-install" {
		t.Fatalf("AllGates() did not return defensive copy: got %q", g.Slug)
	}

	for _, badID := range []gates.GateID{-1, 0, 16, 99} {
		if badID.Valid() {
			t.Errorf("GateID(%d).Valid() = true, want false", badID)
		}
		if _, ok := gates.GateByID(badID); ok {
			t.Errorf("GateByID(%d) unexpectedly succeeded", badID)
		}
	}
	if _, ok := gates.GateBySlug("does-not-exist"); ok {
		t.Error("GateBySlug(does-not-exist) unexpectedly succeeded")
	}
}

func TestCanonicalMatrixDimensions(t *testing.T) {
	runtimes := gates.AllRuntimeGroups()
	wantRuntimes := []gates.RuntimeGroup{
		gates.RuntimePHP,
		gates.RuntimeNodeJS,
		gates.RuntimePython,
		gates.RuntimeGo,
		gates.RuntimeDotNet,
		gates.RuntimeStaticProxy,
	}
	if len(runtimes) != len(wantRuntimes) {
		t.Fatalf("AllRuntimeGroups() length = %d, want %d", len(runtimes), len(wantRuntimes))
	}
	for i, w := range wantRuntimes {
		if runtimes[i] != w || !w.Valid() {
			t.Errorf("runtime[%d] = %q (valid=%t), want %q", i, runtimes[i], w.Valid(), w)
		}
		if strings.TrimSpace(w.DisplayName()) == "" {
			t.Errorf("runtime %q has empty DisplayName", w)
		}
		if len(w.ProviderIDs()) == 0 {
			t.Errorf("runtime %q has empty ProviderIDs", w)
		}
	}
	if got := gates.RuntimeStaticProxy.ProviderIDs(); len(got) != 2 || got[0] != "static" || got[1] != "proxy" {
		t.Errorf("static-proxy ProviderIDs = %v, want [static proxy]", got)
	}
	if gates.RuntimeGroup("ruby").Valid() {
		t.Error("unknown runtime ruby reported Valid() = true")
	}

	distros := gates.AllDistros()
	wantDistros := []gates.DistroID{
		gates.DistroUbuntu2204,
		gates.DistroUbuntu2404,
		gates.DistroDebian12,
		gates.DistroRocky9,
	}
	if len(distros) != len(wantDistros) {
		t.Fatalf("AllDistros() length = %d, want %d", len(distros), len(wantDistros))
	}
	for i, w := range wantDistros {
		if distros[i] != w || !w.Valid() {
			t.Errorf("distro[%d] = %q (valid=%t), want %q", i, distros[i], w.Valid(), w)
		}
		if strings.TrimSpace(w.DisplayName()) == "" {
			t.Errorf("distro %q has empty DisplayName", w)
		}
	}
	if gates.DistroID("alpine-3.20").Valid() {
		t.Error("unknown distro alpine-3.20 reported Valid() = true")
	}

	if gates.TotalMatrixCells != 24 {
		t.Fatalf("gates.TotalMatrixCells = %d, want 24", gates.TotalMatrixCells)
	}
	if len(runtimes)*len(distros) != gates.TotalMatrixCells {
		t.Fatalf("matrix dimensions %d x %d != %d", len(runtimes), len(distros), gates.TotalMatrixCells)
	}
}

func TestEvaluateCellStateTransitions(t *testing.T) {
	t.Run("Experimental promotes to Verified on 15/15 with 0 retries", func(t *testing.T) {
		res, err := gates.EvaluateCell(gates.StatusExperimental, gates.CellRunResult{
			Runtime: gates.RuntimeGo,
			Distro:  gates.DistroUbuntu2404,
			Gates:   allPassingGates(),
		})
		if err != nil {
			t.Fatalf("EvaluateCell error: %v", err)
		}
		if res.NextStatus != gates.StatusVerified || !res.Promoted || res.Downgraded || res.Recovered {
			t.Fatalf("unexpected transition: %+v", res)
		}
		if !res.AllGatesPassed || res.PassedCount != 15 || res.CleanPassedCount != 15 || res.TotalRetries != 0 {
			t.Fatalf("unexpected counts: %+v", res)
		}
	})

	t.Run("Experimental does NOT promote when any gate has FlakyRetries > 0", func(t *testing.T) {
		gs := allPassingGates()
		gs[14].FlakyRetries = 1 // gate #15 passed after retry
		res, err := gates.EvaluateCell(gates.StatusExperimental, gates.CellRunResult{
			Runtime: gates.RuntimeNodeJS,
			Distro:  gates.DistroDebian12,
			Gates:   gs,
		})
		if err != nil {
			t.Fatalf("EvaluateCell error: %v", err)
		}
		if res.NextStatus != gates.StatusExperimental || res.Promoted || res.AllGatesPassed {
			t.Fatalf("expected Experimental promotion blocked on flaky retry, got %+v", res)
		}
		if res.PassedCount != 15 || res.CleanPassedCount != 14 || res.TotalRetries != 1 {
			t.Fatalf("unexpected counts: %+v", res)
		}
		if len(res.FlakyGates) != 1 || res.FlakyGates[0] != gates.GateFullSuiteZeroFlakePass {
			t.Fatalf("expected flaky gate #15, got %v", res.FlakyGates)
		}
		if !strings.Contains(res.Reason, "full-suite-zero-flake-pass") {
			t.Fatalf("reason missing actionable gate slug: %q", res.Reason)
		}
	})

	t.Run("Experimental does NOT promote when a gate is missing", func(t *testing.T) {
		gs := allPassingGates()
		gs = append(gs[:6], gs[7:]...) // remove gate #7 reboot-persistence-sla
		res, err := gates.EvaluateCell(gates.StatusExperimental, gates.CellRunResult{
			Runtime: gates.RuntimePHP,
			Distro:  gates.DistroRocky9,
			Gates:   gs,
		})
		if err != nil {
			t.Fatalf("EvaluateCell error: %v", err)
		}
		if res.NextStatus != gates.StatusExperimental || res.Promoted || res.AllGatesPassed {
			t.Fatalf("expected Experimental when gate missing, got %+v", res)
		}
		if len(res.MissingGates) != 1 || res.MissingGates[0] != gates.GateRebootPersistenceSLA {
			t.Fatalf("expected missing gate #7, got %v", res.MissingGates)
		}
		if !strings.Contains(res.Reason, "reboot-persistence-sla") {
			t.Fatalf("reason missing gate #7 slug: %q", res.Reason)
		}
	})

	t.Run("Experimental does NOT promote when a gate fails", func(t *testing.T) {
		gs := allPassingGates()
		gs[11].Passed = false
		gs[11].Message = "app_a read peer secret"
		res, err := gates.EvaluateCell(gates.StatusExperimental, gates.CellRunResult{
			Runtime: gates.RuntimePython,
			Distro:  gates.DistroUbuntu2204,
			Gates:   gs,
		})
		if err != nil {
			t.Fatalf("EvaluateCell error: %v", err)
		}
		if res.NextStatus != gates.StatusExperimental || res.Promoted || res.AllGatesPassed {
			t.Fatalf("expected Experimental when gate failed, got %+v", res)
		}
		if len(res.FailedGates) != 1 || res.FailedGates[0] != gates.GateCrossTenantIsolation {
			t.Fatalf("expected failed gate #12, got %v", res.FailedGates)
		}
		if !strings.Contains(res.Reason, "cross-tenant-isolation") || !strings.Contains(res.Reason, "app_a read peer secret") {
			t.Fatalf("reason missing actionable details: %q", res.Reason)
		}
	})

	t.Run("Verified stays Verified on clean 15/15 0-retry run", func(t *testing.T) {
		res, err := gates.EvaluateCell(gates.StatusVerified, gates.CellRunResult{
			Gates: allPassingGates(),
		})
		if err != nil {
			t.Fatalf("EvaluateCell error: %v", err)
		}
		if res.NextStatus != gates.StatusVerified || res.Promoted || res.Downgraded || res.Recovered || !res.AllGatesPassed {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("Verified auto-downgrades to Degraded on any single failing gate", func(t *testing.T) {
		gs := allPassingGates()
		gs[12].Passed = false
		gs[12].Message = "OOM killed neighbor unit"
		res, err := gates.EvaluateCell(gates.StatusVerified, gates.CellRunResult{
			Runtime: gates.RuntimeDotNet,
			Distro:  gates.DistroRocky9,
			Gates:   gs,
		})
		if err != nil {
			t.Fatalf("EvaluateCell error: %v", err)
		}
		if res.NextStatus != gates.StatusDegraded || !res.Downgraded || res.AllGatesPassed {
			t.Fatalf("expected Verified -> Degraded, got %+v", res)
		}
		if len(res.FailedGates) != 1 || res.FailedGates[0] != gates.GateCgroupsV2ResourceLimits {
			t.Fatalf("expected failed gate #13, got %v", res.FailedGates)
		}
		if !strings.Contains(res.Reason, "Verified -> Degraded") || !strings.Contains(res.Reason, "cgroups-v2-resource-limits") {
			t.Fatalf("reason missing actionable downgrade info: %q", res.Reason)
		}
	})

	t.Run("Verified auto-downgrades to Degraded on missing gate", func(t *testing.T) {
		gs := allPassingGates()[:14] // missing gate #15
		res, err := gates.EvaluateCell(gates.StatusVerified, gates.CellRunResult{Gates: gs})
		if err != nil {
			t.Fatalf("EvaluateCell error: %v", err)
		}
		if res.NextStatus != gates.StatusDegraded || !res.Downgraded {
			t.Fatalf("expected Verified -> Degraded on missing gate, got %+v", res)
		}
		if len(res.MissingGates) != 1 || res.MissingGates[0] != gates.GateFullSuiteZeroFlakePass {
			t.Fatalf("expected missing gate #15, got %v", res.MissingGates)
		}
	})

	t.Run("Verified auto-downgrades to Degraded on FlakyRetries > 0 even if all Passed == true", func(t *testing.T) {
		gs := allPassingGates()
		gs[3].FlakyRetries = 2
		res, err := gates.EvaluateCell(gates.StatusVerified, gates.CellRunResult{Gates: gs})
		if err != nil {
			t.Fatalf("EvaluateCell error: %v", err)
		}
		if res.NextStatus != gates.StatusDegraded || !res.Downgraded || res.AllGatesPassed {
			t.Fatalf("expected Verified -> Degraded on flaky retries, got %+v", res)
		}
		if res.TotalRetries != 2 || len(res.FlakyGates) != 1 || res.FlakyGates[0] != gates.GateNginxRoutingAndWebSocket {
			t.Fatalf("unexpected flaky gate tracking: %+v", res)
		}
	})

	t.Run("Degraded recovers to Verified on fresh clean 15/15 0-retry run", func(t *testing.T) {
		res, err := gates.EvaluateCell(gates.StatusDegraded, gates.CellRunResult{
			Runtime: gates.RuntimeStaticProxy,
			Distro:  gates.DistroUbuntu2404,
			Gates:   allPassingGates(),
		})
		if err != nil {
			t.Fatalf("EvaluateCell error: %v", err)
		}
		if res.NextStatus != gates.StatusVerified || !res.Recovered || res.Promoted || res.Downgraded || !res.AllGatesPassed {
			t.Fatalf("expected Degraded -> Verified recovery, got %+v", res)
		}
	})

	t.Run("Degraded remains Degraded when fresh run still fails or retries", func(t *testing.T) {
		gs := allPassingGates()
		gs[4].FlakyRetries = 1
		res, err := gates.EvaluateCell(gates.StatusDegraded, gates.CellRunResult{Gates: gs})
		if err != nil {
			t.Fatalf("EvaluateCell error: %v", err)
		}
		if res.NextStatus != gates.StatusDegraded || res.Recovered || res.Downgraded || res.Promoted {
			t.Fatalf("expected Degraded to remain Degraded, got %+v", res)
		}
	})
}

func TestEvaluateCellValidationErrors(t *testing.T) {
	tests := []struct {
		name    string
		prev    gates.CellStatus
		run     gates.CellRunResult
		wantErr error
	}{
		{
			name:    "invalid previous status",
			prev:    gates.CellStatus("Production"),
			run:     gates.CellRunResult{Gates: allPassingGates()},
			wantErr: gates.ErrInvalidStatus,
		},
		{
			name:    "invalid runtime",
			prev:    gates.StatusExperimental,
			run:     gates.CellRunResult{Runtime: "rust", Distro: gates.DistroUbuntu2404, Gates: allPassingGates()},
			wantErr: gates.ErrInvalidRuntime,
		},
		{
			name:    "invalid distro",
			prev:    gates.StatusExperimental,
			run:     gates.CellRunResult{Runtime: gates.RuntimeGo, Distro: "arch-rolling", Gates: allPassingGates()},
			wantErr: gates.ErrInvalidDistro,
		},
		{
			name: "invalid gate id 0",
			prev: gates.StatusExperimental,
			run: gates.CellRunResult{
				Gates: []gates.GateResult{{GateID: 0, Passed: true}},
			},
			wantErr: gates.ErrInvalidGateID,
		},
		{
			name: "invalid gate id 16",
			prev: gates.StatusExperimental,
			run: gates.CellRunResult{
				Gates: []gates.GateResult{{GateID: 16, Passed: true}},
			},
			wantErr: gates.ErrInvalidGateID,
		},
		{
			name: "mismatched slug",
			prev: gates.StatusExperimental,
			run: gates.CellRunResult{
				Gates: []gates.GateResult{{GateID: 1, Slug: "multi-version-coexistence", Passed: true}},
			},
			wantErr: gates.ErrInvalidGateSlug,
		},
		{
			name: "duplicate gate id",
			prev: gates.StatusExperimental,
			run: gates.CellRunResult{
				Gates: []gates.GateResult{
					{GateID: 1, Passed: true},
					{GateID: 1, Passed: true},
				},
			},
			wantErr: gates.ErrDuplicateGateResult,
		},
		{
			name: "negative flaky retries",
			prev: gates.StatusExperimental,
			run: gates.CellRunResult{
				Gates: []gates.GateResult{{GateID: 1, Passed: true, FlakyRetries: -1}},
			},
			wantErr: gates.ErrInvalidInput,
		},
		{
			name: "negative duration",
			prev: gates.StatusExperimental,
			run: gates.CellRunResult{
				Gates: []gates.GateResult{{GateID: 1, Passed: true, DurationMS: -10}},
			},
			wantErr: gates.ErrInvalidInput,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := gates.EvaluateCell(tc.prev, tc.run)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("EvaluateCell err = %v, want errors.Is(_, %v)", err, tc.wantErr)
			}
		})
	}
}

func TestManifestValidation(t *testing.T) {
	now := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)

	t.Run("initial manifest is valid with 24 Experimental cells", func(t *testing.T) {
		m := gates.NewInitialManifest(now)
		if err := m.Validate(); err != nil {
			t.Fatalf("Validate() unexpected error: %v", err)
		}
		counts := m.Counts()
		if counts.Total != 24 || counts.Experimental != 24 || counts.Verified != 0 || counts.Degraded != 0 {
			t.Fatalf("unexpected counts: %+v", counts)
		}
	})

	t.Run("rejects duplicate cell", func(t *testing.T) {
		m := gates.NewInitialManifest(now)
		m.Cells = append(m.Cells, m.Cells[0])
		if err := m.Validate(); !errors.Is(err, gates.ErrDuplicateCell) {
			t.Fatalf("Validate() err = %v, want ErrDuplicateCell", err)
		}
	})

	t.Run("rejects missing cell", func(t *testing.T) {
		m := gates.NewInitialManifest(now)
		m.Cells = m.Cells[:23]
		if err := m.Validate(); !errors.Is(err, gates.ErrMissingCell) {
			t.Fatalf("Validate() err = %v, want ErrMissingCell", err)
		}
	})

	t.Run("rejects unknown runtime", func(t *testing.T) {
		m := gates.NewInitialManifest(now)
		m.Cells[0].Runtime = "elixir"
		if err := m.Validate(); !errors.Is(err, gates.ErrInvalidRuntime) {
			t.Fatalf("Validate() err = %v, want ErrInvalidRuntime", err)
		}
	})

	t.Run("rejects unknown distro", func(t *testing.T) {
		m := gates.NewInitialManifest(now)
		m.Cells[0].Distro = "fedora-41"
		if err := m.Validate(); !errors.Is(err, gates.ErrInvalidDistro) {
			t.Fatalf("Validate() err = %v, want ErrInvalidDistro", err)
		}
	})

	t.Run("rejects invalid gate ID in cell results", func(t *testing.T) {
		m := gates.NewInitialManifest(now)
		m.Cells[0].LastGateResults = []gates.GateResult{{GateID: 99, Passed: true}}
		m.Cells[0].GatesPassed = 1
		if err := m.Validate(); !errors.Is(err, gates.ErrInvalidGateID) {
			t.Fatalf("Validate() err = %v, want ErrInvalidGateID", err)
		}
	})

	t.Run("rejects fabricated Verified cell with < 15 gates or flaky retries", func(t *testing.T) {
		m := gates.NewInitialManifest(now)
		m.Cells[0].Status = gates.StatusVerified
		m.Cells[0].GatesPassed = 0
		if err := m.Validate(); !errors.Is(err, gates.ErrInvalidManifest) {
			t.Fatalf("expected fake Verified with 0 passed rejected, got %v", err)
		}

		m2 := gates.NewInitialManifest(now)
		m2.Cells[0].Status = gates.StatusVerified
		m2.Cells[0].GatesPassed = 15
		m2.Cells[0].FlakyRetries = 1
		if err := m2.Validate(); !errors.Is(err, gates.ErrInvalidManifest) {
			t.Fatalf("expected fake Verified with flaky retry rejected, got %v", err)
		}
	})

	t.Run("rejects invalid gate catalog", func(t *testing.T) {
		m := gates.NewInitialManifest(now)
		m.Gates = m.Gates[:14]
		if err := m.Validate(); !errors.Is(err, gates.ErrInvalidManifest) {
			t.Fatalf("expected invalid gate catalog error, got %v", err)
		}
	})
}

func TestApplyRunReportAndForceDowngradeLifecycle(t *testing.T) {
	t0 := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)
	t1 := t0.Add(2 * time.Hour)
	t2 := t0.Add(26 * time.Hour)
	t3 := t0.Add(50 * time.Hour)

	m := gates.NewInitialManifest(t0)

	// Step 1: Promote (php, ubuntu-24.04) and (go, rocky-9) via clean 15/15 zero-retry run.
	sum1, err := m.ApplyRunReport(gates.RunReport{
		RunID:       "nightly-101",
		CommitSHA:   "aaa1111",
		Environment: "nightly-incus-vm",
		ExecutedAt:  t1,
		Cells: []gates.CellRunResult{
			{Runtime: gates.RuntimeGo, Distro: gates.DistroRocky9, Gates: allPassingGates()},
			{Runtime: gates.RuntimePHP, Distro: gates.DistroUbuntu2404, Gates: allPassingGates()},
		},
	})
	if err != nil {
		t.Fatalf("ApplyRunReport step 1: %v", err)
	}
	if sum1.PromotedCount != 2 || sum1.DowngradedCount != 0 || sum1.FailedCount != 0 {
		t.Fatalf("unexpected step 1 summary: %+v", sum1)
	}
	// Updates should be canonically sorted (php before go).
	if sum1.Updates[0].Runtime != gates.RuntimePHP || sum1.Updates[1].Runtime != gates.RuntimeGo {
		t.Fatalf("expected canonical sort order in updates, got %+v", sum1.Updates)
	}

	phpCell, ok := m.Cell(gates.RuntimePHP, gates.DistroUbuntu2404)
	if !ok || phpCell.Status != gates.StatusVerified || phpCell.LastVerifiedCommit != "aaa1111" || phpCell.LastVerifiedAt == nil {
		t.Fatalf("expected verified php cell, got %+v", phpCell)
	}

	// Step 2: Nightly failure on (php, ubuntu-24.04) gate #11 and flaky retry on (go, rocky-9) gate #9.
	failedPHP := allPassingGates()
	failedPHP[10].Passed = false
	failedPHP[10].Message = "502 observed during blue/green reload"

	flakyGo := allPassingGates()
	flakyGo[8].FlakyRetries = 1

	sum2, err := m.ApplyRunReport(gates.RunReport{
		RunID:       "nightly-102",
		CommitSHA:   "bbb2222",
		Environment: "nightly-incus-vm",
		ExecutedAt:  t2,
		Cells: []gates.CellRunResult{
			{Runtime: gates.RuntimePHP, Distro: gates.DistroUbuntu2404, Gates: failedPHP},
			{Runtime: gates.RuntimeGo, Distro: gates.DistroRocky9, Gates: flakyGo},
		},
	})
	if err != nil {
		t.Fatalf("ApplyRunReport step 2: %v", err)
	}
	if sum2.DowngradedCount != 2 || sum2.FailedCount != 2 || sum2.PromotedCount != 0 {
		t.Fatalf("unexpected step 2 summary: %+v", sum2)
	}

	phpCell, _ = m.Cell(gates.RuntimePHP, gates.DistroUbuntu2404)
	if phpCell.Status != gates.StatusDegraded || phpCell.DegradedAt == nil || phpCell.GatesPassed != 14 {
		t.Fatalf("expected degraded php cell, got %+v", phpCell)
	}
	goCell, _ := m.Cell(gates.RuntimeGo, gates.DistroRocky9)
	if goCell.Status != gates.StatusDegraded || goCell.FlakyRetries != 1 {
		t.Fatalf("expected degraded go cell on retry, got %+v", goCell)
	}

	// Step 3: Recover (php, ubuntu-24.04) back to Verified via fresh 15/15 zero-retry run.
	sum3, err := m.ApplyRunReport(gates.RunReport{
		RunID:       "nightly-103",
		CommitSHA:   "ccc3333",
		Environment: "nightly-incus-vm",
		ExecutedAt:  t3,
		Cells: []gates.CellRunResult{
			{Runtime: gates.RuntimePHP, Distro: gates.DistroUbuntu2404, Gates: allPassingGates()},
		},
	})
	if err != nil {
		t.Fatalf("ApplyRunReport step 3: %v", err)
	}
	if sum3.RecoveredCount != 1 || sum3.DowngradedCount != 0 || sum3.FailedCount != 0 {
		t.Fatalf("unexpected step 3 summary: %+v", sum3)
	}
	phpCell, _ = m.Cell(gates.RuntimePHP, gates.DistroUbuntu2404)
	if phpCell.Status != gates.StatusVerified || phpCell.DegradedAt != nil || phpCell.LastVerifiedCommit != "ccc3333" {
		t.Fatalf("expected recovered Verified php cell, got %+v", phpCell)
	}

	// Step 4: ForceDowngrade nightly hook on Verified cell -> Degraded.
	dg, err := m.ForceDowngradeAt(gates.RuntimePHP, gates.DistroUbuntu2404, "Incus VM kernel panic during reboot SLA", t3.Add(time.Hour))
	if err != nil {
		t.Fatalf("ForceDowngradeAt verified: %v", err)
	}
	if !dg.Downgraded || dg.PreviousStatus != gates.StatusVerified || dg.NextStatus != gates.StatusDegraded {
		t.Fatalf("unexpected ForceDowngrade result: %+v", dg)
	}
	phpCell, _ = m.Cell(gates.RuntimePHP, gates.DistroUbuntu2404)
	if phpCell.Status != gates.StatusDegraded || phpCell.GatesPassed != 0 || len(phpCell.LastGateResults) != 0 || phpCell.LastVerifiedCommit != "ccc3333" || phpCell.DegradedAt == nil {
		t.Fatalf("expected ForceDowngrade to reset stale gate counts while preserving LastVerifiedCommit, got %+v", phpCell)
	}

	// ForceDowngrade on Experimental cell stays Experimental (does not falsely become Degraded).
	dgExp, err := m.ForceDowngradeAt(gates.RuntimePython, gates.DistroDebian12, "image build failed", t3.Add(time.Hour))
	if err != nil {
		t.Fatalf("ForceDowngradeAt experimental: %v", err)
	}
	if dgExp.Downgraded || dgExp.NextStatus != gates.StatusExperimental {
		t.Fatalf("expected Experimental to stay Experimental on ForceDowngrade, got %+v", dgExp)
	}

	// Atomic in-memory rollback: report with 1 valid cell + 1 invalid cell must not mutate manifest.
	beforeJSON, err := m.MarshalJSONDeterministic()
	if err != nil {
		t.Fatalf("MarshalJSONDeterministic before: %v", err)
	}
	_, err = m.ApplyRunReport(gates.RunReport{
		Cells: []gates.CellRunResult{
			{Runtime: gates.RuntimeNodeJS, Distro: gates.DistroUbuntu2204, Gates: allPassingGates()},
			{Runtime: gates.RuntimeNodeJS, Distro: "unknown-distro", Gates: allPassingGates()},
		},
	})
	if !errors.Is(err, gates.ErrInvalidDistro) {
		t.Fatalf("expected ErrInvalidDistro, got %v", err)
	}
	afterJSON, err := m.MarshalJSONDeterministic()
	if err != nil {
		t.Fatalf("MarshalJSONDeterministic after: %v", err)
	}
	if !bytes.Equal(beforeJSON, afterJSON) {
		t.Fatal("ApplyRunReport mutated manifest despite returning validation error")
	}
}

func TestParseRunReportSingleAndMultiCell(t *testing.T) {
	singleJSON, err := json.Marshal(gates.CellRunResult{
		Runtime: gates.RuntimeGo,
		Distro:  gates.DistroDebian12,
		RunID:   "single-1",
		Gates:   allPassingGates(),
	})
	if err != nil {
		t.Fatalf("marshal single cell: %v", err)
	}
	rep, err := gates.ParseRunReport(singleJSON)
	if err != nil {
		t.Fatalf("ParseRunReport single: %v", err)
	}
	if len(rep.Cells) != 1 || rep.Cells[0].Runtime != gates.RuntimeGo || rep.Cells[0].Distro != gates.DistroDebian12 {
		t.Fatalf("unexpected parsed single-cell report: %+v", rep)
	}

	if _, err := gates.ParseRunReport([]byte(`{}`)); !errors.Is(err, gates.ErrEmptyRunReport) {
		t.Fatalf("expected ErrEmptyRunReport for {}, got %v", err)
	}
}

func TestSaveAndLoadManifestAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "compatibility-matrix.json")
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)

	m := gates.NewInitialManifest(now)
	// Reverse cells & gates to verify deterministic canonicalization on save.
	for i, j := 0, len(m.Cells)-1; i < j; i, j = i+1, j-1 {
		m.Cells[i], m.Cells[j] = m.Cells[j], m.Cells[i]
	}
	for i, j := 0, len(m.Gates)-1; i < j; i, j = i+1, j-1 {
		m.Gates[i], m.Gates[j] = m.Gates[j], m.Gates[i]
	}

	if err := gates.SaveManifestAtomic(path, m); err != nil {
		t.Fatalf("SaveManifestAtomic: %v", err)
	}

	// Ensure no leftover temp files exist in dir.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "compatibility-matrix.json" {
		t.Fatalf("unexpected files in dir after atomic save: %v", entries)
	}

	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("file mode = %04o, want 0644", fi.Mode().Perm())
	}

	loaded, err := gates.LoadManifest(path)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	if loaded.Cells[0].Runtime != gates.RuntimePHP || loaded.Cells[0].Distro != gates.DistroUbuntu2204 {
		t.Fatalf("loaded cells not canonically sorted: first=%+v", loaded.Cells[0])
	}
	if loaded.Gates[0].ID != 1 || loaded.Gates[14].ID != 15 {
		t.Fatalf("loaded gates not canonically sorted: first=%d last=%d", loaded.Gates[0].ID, loaded.Gates[14].ID)
	}

	// Attempting to save an invalid manifest must fail and leave existing file untouched.
	beforeBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile before: %v", err)
	}
	broken := gates.NewInitialManifest(now)
	broken.Cells = broken.Cells[:5]
	if err := gates.SaveManifestAtomic(path, broken); !errors.Is(err, gates.ErrMissingCell) {
		t.Fatalf("expected ErrMissingCell on invalid save, got %v", err)
	}
	afterBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile after: %v", err)
	}
	if !bytes.Equal(beforeBytes, afterBytes) {
		t.Fatal("failed SaveManifestAtomic overwrote existing manifest")
	}
}

func TestRepositoryCompatibilityMatrixJSON(t *testing.T) {
	manifestPath := filepath.Join("..", "..", "..", "docs", "compatibility-matrix.json")
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read %s: %v", manifestPath, err)
	}

	m, err := gates.ParseManifest(raw)
	if err != nil {
		t.Fatalf("docs/compatibility-matrix.json failed validation: %v", err)
	}

	if len(m.Gates) != 15 {
		t.Fatalf("docs/compatibility-matrix.json gates = %d, want 15", len(m.Gates))
	}
	counts := m.Counts()
	if counts.Total != 24 {
		t.Fatalf("docs/compatibility-matrix.json total cells = %d, want 24", counts.Total)
	}
	// Release honesty invariant: initial manifest must NOT fabricate Verified cells!
	if counts.Verified != 0 || counts.Degraded != 0 || counts.Experimental != 24 {
		t.Fatalf("initial docs/compatibility-matrix.json must start honestly as 24 Experimental (got %+v)", counts)
	}
	if len(m.Policy.HostVerifiedSuites) == 0 || strings.TrimSpace(m.Policy.PromotionRequirement) == "" || strings.TrimSpace(m.Policy.InitialStatusRationale) == "" {
		t.Fatalf("docs/compatibility-matrix.json missing honest policy metadata: %+v", m.Policy)
	}

	// File must match deterministic canonical JSON byte-for-byte.
	canonical, err := m.MarshalJSONDeterministic()
	if err != nil {
		t.Fatalf("MarshalJSONDeterministic: %v", err)
	}
	if !bytes.Equal(raw, canonical) {
		t.Fatalf("docs/compatibility-matrix.json is not in canonical deterministic JSON format")
	}
}

func TestRenderMarkdownTable(t *testing.T) {
	t0 := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)
	m := gates.NewInitialManifest(t0)

	initialMD := m.RenderMarkdownTable()
	for _, mustContain := range []string{
		"# Compatibility Matrix",
		"| Runtime | Ubuntu 22.04 LTS | Ubuntu 24.04 LTS | Debian 12 | Rocky Linux 9 |",
		"| PHP (`php`) |",
		"| Node.js (`nodejs`) |",
		"| Python (`python`) |",
		"| Go (`go`) |",
		"| .NET (`dotnet`) |",
		"| Static / Proxy (`static-proxy`) |",
		"Experimental (0/15)",
		"**Summary:** 0 Verified, 24 Experimental, 0 Degraded (24 total cells)",
	} {
		if !strings.Contains(initialMD, mustContain) {
			t.Errorf("initial Markdown missing %q\nrendered:\n%s", mustContain, initialMD)
		}
	}
	if strings.Contains(initialMD, "## Degraded Cells") {
		t.Errorf("initial Markdown should not include Degraded Cells section:\n%s", initialMD)
	}

	// Promote one cell and degrade another to verify badges and Degraded Cells diagnostics section.
	if _, err := m.ApplyRunReport(gates.RunReport{
		ExecutedAt: t0.Add(time.Hour),
		Cells: []gates.CellRunResult{
			{Runtime: gates.RuntimeGo, Distro: gates.DistroUbuntu2404, Gates: allPassingGates()},
			{Runtime: gates.RuntimePHP, Distro: gates.DistroRocky9, Gates: allPassingGates()},
		},
	}); err != nil {
		t.Fatalf("promote cells: %v", err)
	}
	flaky := allPassingGates()
	flaky[12].FlakyRetries = 1
	if _, err := m.ApplyRunReport(gates.RunReport{
		ExecutedAt: t0.Add(2 * time.Hour),
		Cells: []gates.CellRunResult{
			{Runtime: gates.RuntimePHP, Distro: gates.DistroRocky9, Gates: flaky},
		},
	}); err != nil {
		t.Fatalf("degrade php rocky-9: %v", err)
	}

	updatedMD := m.RenderMarkdownTable()
	for _, mustContain := range []string{
		"Verified (15/15)",
		"Degraded (15/15, 1 retry)",
		"**Summary:** 1 Verified, 22 Experimental, 1 Degraded (24 total cells)",
		"## Degraded Cells",
		"PHP on Rocky Linux 9 (`php` / `rocky-9`)",
		"cgroups-v2-resource-limits",
	} {
		if !strings.Contains(updatedMD, mustContain) {
			t.Errorf("updated Markdown missing %q\nrendered:\n%s", mustContain, updatedMD)
		}
	}
}
