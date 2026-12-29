package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/platform/gates"
)

func makePassingGates() []gates.GateResult {
	defs := gates.AllGates()
	out := make([]gates.GateResult, len(defs))
	for i, d := range defs {
		out[i] = gates.GateResult{
			GateID:       d.ID,
			Slug:         d.Slug,
			Passed:       true,
			FlakyRetries: 0,
			DurationMS:   50,
		}
	}
	return out
}

func writeTempManifest(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "compatibility-matrix.json")
	m := gates.NewInitialManifest(time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC))
	if err := gates.SaveManifestAtomic(path, m); err != nil {
		t.Fatalf("SaveManifestAtomic: %v", err)
	}
	return path
}

func writeTempReport(t *testing.T, report any) string {
	t.Helper()
	raw, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	path := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatalf("write report: %v", err)
	}
	return path
}

func TestHelpAndUnknownSubcommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run(nil, &stdout, &stderr); code != 2 {
		t.Fatalf("run(nil) exit = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "Usage: gate-runner") {
		t.Fatalf("expected usage on stderr, got %q", stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"--help"}, &stdout, &stderr); code != 0 {
		t.Fatalf("run(--help) exit = %d, want 0", code)
	}
	if !strings.Contains(stdout.String(), "Subcommands:") {
		t.Fatalf("expected usage on stdout, got %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"bogus"}, &stdout, &stderr); code != 2 {
		t.Fatalf("run(bogus) exit = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), `unknown subcommand "bogus"`) {
		t.Fatalf("expected unknown subcommand error, got %q", stderr.String())
	}
}

func TestValidateSubcommand(t *testing.T) {
	repoManifest := filepath.Join("..", "..", "docs", "compatibility-matrix.json")

	var stdout, stderr bytes.Buffer
	if code := run([]string{"validate", "--manifest", repoManifest}, &stdout, &stderr); code != 0 {
		t.Fatalf("validate repo manifest exit = %d, stderr = %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "cells=24/24") || !strings.Contains(stdout.String(), "experimental=24") {
		t.Fatalf("unexpected validate output: %s", stdout.String())
	}

	// JSON mode.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"validate", "--manifest", repoManifest, "--json"}, &stdout, &stderr); code != 0 {
		t.Fatalf("validate --json exit = %d, stderr = %s", code, stderr.String())
	}
	var parsed struct {
		Valid  bool               `json:"valid"`
		Gates  int                `json:"gates"`
		Counts gates.StatusCounts `json:"counts"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("parse validate --json output: %v\nraw: %s", err, stdout.String())
	}
	if !parsed.Valid || parsed.Gates != 15 || parsed.Counts.Total != 24 || parsed.Counts.Experimental != 24 {
		t.Fatalf("unexpected validate --json payload: %+v", parsed)
	}

	// Invalid manifest fails with exit 1.
	badPath := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(badPath, []byte(`{"schema_version":"1.0","gates":[],"cells":[]}`), 0o644); err != nil {
		t.Fatalf("write bad manifest: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"validate", "--manifest", badPath}, &stdout, &stderr); code != 1 {
		t.Fatalf("validate bad manifest exit = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "gates catalog") {
		t.Fatalf("expected catalog error on stderr, got %q", stderr.String())
	}

	// Unexpected positional argument fails with exit 2.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"validate", "--manifest", repoManifest, "extra"}, &stdout, &stderr); code != 2 {
		t.Fatalf("validate with extra arg exit = %d, want 2", code)
	}
}

func TestEvaluateSubcommand(t *testing.T) {
	manifestPath := writeTempManifest(t)
	origBytes, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read original manifest: %v", err)
	}

	// 1. Dry-run evaluate (without --write) promotes in output but leaves file unchanged.
	passReport := writeTempReport(t, gates.RunReport{
		RunID:       "run-200",
		CommitSHA:   "deadbeef",
		Environment: "nightly-incus-vm",
		ExecutedAt:  time.Date(2026, 12, 30, 2, 0, 0, 0, time.UTC),
		Cells: []gates.CellRunResult{
			{Runtime: gates.RuntimeGo, Distro: gates.DistroUbuntu2404, Gates: makePassingGates()},
		},
	})

	var stdout, stderr bytes.Buffer
	if code := run([]string{"evaluate", "--manifest", manifestPath, "--report", passReport}, &stdout, &stderr); code != 0 {
		t.Fatalf("evaluate dry-run exit = %d, stderr = %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Experimental -> Verified") || !strings.Contains(stdout.String(), "written=false") {
		t.Fatalf("unexpected dry-run stdout: %s", stdout.String())
	}
	afterDryRun, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read after dry-run: %v", err)
	}
	if !bytes.Equal(origBytes, afterDryRun) {
		t.Fatal("evaluate without --write modified manifest file")
	}

	// 2. Evaluate with --write --strict promotes atomically and exits 0.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"evaluate", "--manifest", manifestPath, "--report", passReport, "--write", "--strict"}, &stdout, &stderr); code != 0 {
		t.Fatalf("evaluate --write --strict pass exit = %d, stderr = %s", code, stderr.String())
	}
	entries, err := os.ReadDir(filepath.Dir(manifestPath))
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected zero leftover temp files after atomic --write, found %d entries", len(entries))
	}
	m, err := gates.LoadManifest(manifestPath)
	if err != nil {
		t.Fatalf("LoadManifest after promote: %v", err)
	}
	cell, _ := m.Cell(gates.RuntimeGo, gates.DistroUbuntu2404)
	if cell.Status != gates.StatusVerified {
		t.Fatalf("expected Verified after --write, got %s", cell.Status)
	}

	// 3. Evaluate with --write --strict on flaky retry downgrades Verified -> Degraded, persists to disk, AND exits 1!
	flakyGates := makePassingGates()
	flakyGates[10].FlakyRetries = 1
	flakyReport := writeTempReport(t, gates.CellRunResult{
		Runtime:     gates.RuntimeGo,
		Distro:      gates.DistroUbuntu2404,
		RunID:       "run-201",
		CommitSHA:   "cafebabe",
		Environment: "nightly-incus-vm",
		ExecutedAt:  time.Date(2026, 12, 31, 2, 0, 0, 0, time.UTC),
		Gates:       flakyGates,
	})

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"evaluate", "--manifest", manifestPath, "--report", flakyReport, "--write", "--strict", "--json"}, &stdout, &stderr); code != 1 {
		t.Fatalf("evaluate --strict on flaky retry exit = %d, want 1 (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
	}
	var summary gates.ReportSummary
	if err := json.Unmarshal(stdout.Bytes(), &summary); err != nil {
		t.Fatalf("decode --json summary: %v\nraw: %s", err, stdout.String())
	}
	if summary.DowngradedCount != 1 || summary.FailedCount != 1 {
		t.Fatalf("unexpected strict failure summary: %+v", summary)
	}

	// Verify atomic downgrade was persisted even though --strict returned exit 1.
	m, err = gates.LoadManifest(manifestPath)
	if err != nil {
		t.Fatalf("LoadManifest after downgrade: %v", err)
	}
	cell, _ = m.Cell(gates.RuntimeGo, gates.DistroUbuntu2404)
	if cell.Status != gates.StatusDegraded || cell.FlakyRetries != 1 {
		t.Fatalf("expected persisted Degraded cell with 1 retry, got %+v", cell)
	}

	// 4. Evaluate without --strict on failing report still returns exit 0.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"evaluate", "--manifest", manifestPath, "--report", flakyReport}, &stdout, &stderr); code != 0 {
		t.Fatalf("evaluate non-strict exit = %d, want 0", code)
	}

	// 5. Missing --report returns exit 2.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"evaluate", "--manifest", manifestPath}, &stdout, &stderr); code != 2 {
		t.Fatalf("evaluate missing --report exit = %d, want 2", code)
	}
}

func TestDowngradeSubcommand(t *testing.T) {
	manifestPath := writeTempManifest(t)

	// First promote (php, rocky-9) to Verified.
	passReport := writeTempReport(t, gates.CellRunResult{
		Runtime: gates.RuntimePHP,
		Distro:  gates.DistroRocky9,
		Gates:   makePassingGates(),
	})
	var stdout, stderr bytes.Buffer
	if code := run([]string{"evaluate", "--manifest", manifestPath, "--report", passReport, "--write"}, &stdout, &stderr); code != 0 {
		t.Fatalf("setup promote failed: code=%d stderr=%s", code, stderr.String())
	}

	// Dry-run downgrade (no --write) does not mutate disk.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{
		"downgrade",
		"--manifest", manifestPath,
		"--runtime", "php",
		"--distro", "rocky-9",
		"--reason", "SELinux Enforcing denial in nightly VM",
	}, &stdout, &stderr); code != 0 {
		t.Fatalf("downgrade dry-run exit = %d, stderr = %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Verified -> Degraded") || !strings.Contains(stdout.String(), "written=false") {
		t.Fatalf("unexpected downgrade dry-run stdout: %s", stdout.String())
	}
	m, err := gates.LoadManifest(manifestPath)
	if err != nil {
		t.Fatalf("LoadManifest after dry-run: %v", err)
	}
	if c, _ := m.Cell(gates.RuntimePHP, gates.DistroRocky9); c.Status != gates.StatusVerified {
		t.Fatalf("dry-run downgrade modified manifest on disk: got %s", c.Status)
	}

	// Atomic downgrade with --write and --json persists Verified -> Degraded.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{
		"downgrade",
		"--manifest", manifestPath,
		"--runtime", "php",
		"--distro", "rocky-9",
		"--reason", "SELinux Enforcing denial in nightly VM",
		"--write",
		"--json",
	}, &stdout, &stderr); code != 0 {
		t.Fatalf("downgrade --write exit = %d, stderr = %s", code, stderr.String())
	}
	var dg gates.DowngradeResult
	if err := json.Unmarshal(stdout.Bytes(), &dg); err != nil {
		t.Fatalf("decode downgrade JSON: %v\nraw: %s", err, stdout.String())
	}
	if !dg.Downgraded || dg.PreviousStatus != gates.StatusVerified || dg.NextStatus != gates.StatusDegraded {
		t.Fatalf("unexpected downgrade JSON: %+v", dg)
	}

	m, err = gates.LoadManifest(manifestPath)
	if err != nil {
		t.Fatalf("LoadManifest after --write: %v", err)
	}
	c, _ := m.Cell(gates.RuntimePHP, gates.DistroRocky9)
	if c.Status != gates.StatusDegraded || !strings.Contains(c.StatusReason, "SELinux Enforcing denial") {
		t.Fatalf("expected persisted Degraded cell, got %+v", c)
	}

	// Missing required flag -> exit 2.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"downgrade", "--manifest", manifestPath, "--runtime", "php"}, &stdout, &stderr); code != 2 {
		t.Fatalf("downgrade missing args exit = %d, want 2", code)
	}

	// Unknown runtime -> exit 1.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{
		"downgrade",
		"--manifest", manifestPath,
		"--runtime", "cobol",
		"--distro", "rocky-9",
		"--reason", "invalid runtime",
	}, &stdout, &stderr); code != 1 {
		t.Fatalf("downgrade unknown runtime exit = %d, want 1", code)
	}
}

func TestRenderSubcommand(t *testing.T) {
	manifestPath := writeTempManifest(t)

	// Render to stdout.
	var stdout, stderr bytes.Buffer
	if code := run([]string{"render", "--manifest", manifestPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("render stdout exit = %d, stderr = %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "| Runtime | Ubuntu 22.04 LTS | Ubuntu 24.04 LTS | Debian 12 | Rocky Linux 9 |") {
		t.Fatalf("render stdout missing header table:\n%s", stdout.String())
	}

	// Render to file via --out atomically.
	outDir := t.TempDir()
	outPath := filepath.Join(outDir, "MATRIX.md")
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"render", "--manifest", manifestPath, "--out", outPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("render --out exit = %d, stderr = %s", code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("expected empty stdout with --out, got %q", stdout.String())
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read rendered file: %v", err)
	}
	if !strings.Contains(string(data), "**Summary:** 0 Verified, 24 Experimental, 0 Degraded (24 total cells)") {
		t.Fatalf("rendered file missing summary:\n%s", string(data))
	}
	entries, err := os.ReadDir(outDir)
	if err != nil {
		t.Fatalf("ReadDir outDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "MATRIX.md" {
		t.Fatalf("unexpected files in outDir after atomic render: %v", entries)
	}
}
