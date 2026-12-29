package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/hosting-panel/hosting-panel/internal/platform/gates"
)

const defaultManifestPath = "docs/compatibility-matrix.json"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	case "validate":
		return runValidate(args[1:], stdout, stderr)
	case "evaluate":
		return runEvaluate(args[1:], stdout, stderr)
	case "downgrade":
		return runDowngrade(args[1:], stdout, stderr)
	case "render":
		return runRender(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "gate-runner: unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage: gate-runner <subcommand> [flags]

Subcommands:
  validate   Validate manifest schema, 15 canonical gates, and all 24 cells
             Flags: --manifest <path> [--json]

  evaluate   Apply a 15-gate run report against a compatibility manifest
             Flags: --manifest <path> --report <json-path> [--write] [--strict] [--json]

  downgrade  Downgrade a Verified (runtime, distro) cell to Degraded on CI failure
             Flags: --manifest <path> --runtime <r> --distro <d> --reason <msg> [--write] [--json]

  render     Render the compatibility manifest as a Markdown table
             Flags: --manifest <path> [--out <path>]`)
}

func runValidate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(stderr)

	manifestPath := fs.String("manifest", defaultManifestPath, "Path to compatibility-matrix.json")
	asJSON := fs.Bool("json", false, "Emit structured JSON output")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "gate-runner validate: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	if strings.TrimSpace(*manifestPath) == "" {
		fmt.Fprintln(stderr, "gate-runner validate: --manifest is required")
		return 2
	}

	m, err := gates.LoadManifest(*manifestPath)
	if err != nil {
		fmt.Fprintf(stderr, "gate-runner validate: %v\n", err)
		return 1
	}

	counts := m.Counts()
	if *asJSON {
		payload := struct {
			Valid         bool               `json:"valid"`
			Manifest      string             `json:"manifest"`
			SchemaVersion string             `json:"schema_version"`
			Gates         int                `json:"gates"`
			Counts        gates.StatusCounts `json:"counts"`
		}{
			Valid:         true,
			Manifest:      *manifestPath,
			SchemaVersion: m.SchemaVersion,
			Gates:         len(m.Gates),
			Counts:        counts,
		}
		if err := writeJSON(stdout, payload); err != nil {
			fmt.Fprintf(stderr, "gate-runner validate: encode output: %v\n", err)
			return 1
		}
		return 0
	}

	fmt.Fprintf(stdout, "valid: %s (schema=%s gates=%d/%d cells=%d/%d verified=%d experimental=%d degraded=%d)\n",
		*manifestPath, m.SchemaVersion, len(m.Gates), gates.TotalGates,
		counts.Total, gates.TotalMatrixCells,
		counts.Verified, counts.Experimental, counts.Degraded)
	return 0
}

func runEvaluate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("evaluate", flag.ContinueOnError)
	fs.SetOutput(stderr)

	manifestPath := fs.String("manifest", defaultManifestPath, "Path to compatibility-matrix.json")
	reportPath := fs.String("report", "", "Path to JSON run report")
	writeOut := fs.Bool("write", false, "Atomically write updated manifest back to --manifest")
	strict := fs.Bool("strict", false, "Exit non-zero if any evaluated cell failed, had flaky retries, or downgraded")
	asJSON := fs.Bool("json", false, "Emit structured JSON summary")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "gate-runner evaluate: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	if strings.TrimSpace(*manifestPath) == "" {
		fmt.Fprintln(stderr, "gate-runner evaluate: --manifest is required")
		return 2
	}
	if strings.TrimSpace(*reportPath) == "" {
		fmt.Fprintln(stderr, "gate-runner evaluate: --report is required")
		return 2
	}

	m, err := gates.LoadManifest(*manifestPath)
	if err != nil {
		fmt.Fprintf(stderr, "gate-runner evaluate: %v\n", err)
		return 1
	}

	report, err := gates.LoadRunReport(*reportPath)
	if err != nil {
		fmt.Fprintf(stderr, "gate-runner evaluate: %v\n", err)
		return 1
	}

	summary, err := m.ApplyRunReport(report)
	if err != nil {
		fmt.Fprintf(stderr, "gate-runner evaluate: %v\n", err)
		return 1
	}

	if *writeOut {
		if err := gates.SaveManifestAtomic(*manifestPath, m); err != nil {
			fmt.Fprintf(stderr, "gate-runner evaluate: save manifest: %v\n", err)
			return 1
		}
	}

	if *asJSON {
		if err := writeJSON(stdout, summary); err != nil {
			fmt.Fprintf(stderr, "gate-runner evaluate: encode summary: %v\n", err)
			return 1
		}
	} else {
		for _, u := range summary.Updates {
			fmt.Fprintf(stdout, "(%s, %s): %s -> %s (%d/%d passed, retries=%d) — %s\n",
				u.Runtime, u.Distro,
				u.Evaluation.PreviousStatus, u.Evaluation.NextStatus,
				u.Evaluation.PassedCount, gates.TotalGates, u.Evaluation.TotalRetries,
				u.Evaluation.Reason)
		}
		fmt.Fprintf(stdout, "evaluated %d cell(s): promoted=%d recovered=%d downgraded=%d failed=%d written=%t\n",
			len(summary.Updates), summary.PromotedCount, summary.RecoveredCount,
			summary.DowngradedCount, summary.FailedCount, *writeOut)
	}

	if *strict && (summary.FailedCount > 0 || summary.DowngradedCount > 0) {
		return 1
	}
	return 0
}

func runDowngrade(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("downgrade", flag.ContinueOnError)
	fs.SetOutput(stderr)

	manifestPath := fs.String("manifest", defaultManifestPath, "Path to compatibility-matrix.json")
	runtimeArg := fs.String("runtime", "", "Runtime group (php, nodejs, python, go, dotnet, static-proxy)")
	distroArg := fs.String("distro", "", "Tier-1 distro (ubuntu-22.04, ubuntu-24.04, debian-12, rocky-9)")
	reasonArg := fs.String("reason", "", "Actionable downgrade reason")
	writeOut := fs.Bool("write", false, "Atomically write updated manifest back to --manifest")
	asJSON := fs.Bool("json", false, "Emit structured JSON output")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "gate-runner downgrade: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	if strings.TrimSpace(*manifestPath) == "" {
		fmt.Fprintln(stderr, "gate-runner downgrade: --manifest is required")
		return 2
	}
	if strings.TrimSpace(*runtimeArg) == "" || strings.TrimSpace(*distroArg) == "" || strings.TrimSpace(*reasonArg) == "" {
		fmt.Fprintln(stderr, "gate-runner downgrade: --runtime, --distro, and --reason are required")
		return 2
	}

	m, err := gates.LoadManifest(*manifestPath)
	if err != nil {
		fmt.Fprintf(stderr, "gate-runner downgrade: %v\n", err)
		return 1
	}

	res, err := m.ForceDowngrade(gates.RuntimeGroup(*runtimeArg), gates.DistroID(*distroArg), *reasonArg)
	if err != nil {
		fmt.Fprintf(stderr, "gate-runner downgrade: %v\n", err)
		return 1
	}

	if *writeOut {
		if err := gates.SaveManifestAtomic(*manifestPath, m); err != nil {
			fmt.Fprintf(stderr, "gate-runner downgrade: save manifest: %v\n", err)
			return 1
		}
	}

	if *asJSON {
		if err := writeJSON(stdout, res); err != nil {
			fmt.Fprintf(stderr, "gate-runner downgrade: encode output: %v\n", err)
			return 1
		}
		return 0
	}

	action := "updated"
	if res.Downgraded {
		action = "downgraded"
	}
	fmt.Fprintf(stdout, "%s (%s, %s): %s -> %s (written=%t) — %s\n",
		action, res.Runtime, res.Distro, res.PreviousStatus, res.NextStatus, *writeOut, res.Reason)
	return 0
}

func runRender(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("render", flag.ContinueOnError)
	fs.SetOutput(stderr)

	manifestPath := fs.String("manifest", defaultManifestPath, "Path to compatibility-matrix.json")
	outPath := fs.String("out", "", "Optional output file path (defaults to stdout)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "gate-runner render: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	if strings.TrimSpace(*manifestPath) == "" {
		fmt.Fprintln(stderr, "gate-runner render: --manifest is required")
		return 2
	}

	m, err := gates.LoadManifest(*manifestPath)
	if err != nil {
		fmt.Fprintf(stderr, "gate-runner render: %v\n", err)
		return 1
	}

	rendered := m.RenderMarkdownTable()
	if strings.TrimSpace(*outPath) != "" {
		if err := writeTextFileAtomic(*outPath, []byte(rendered)); err != nil {
			fmt.Fprintf(stderr, "gate-runner render: write %q: %v\n", *outPath, err)
			return 1
		}
		return 0
	}

	if _, err := io.WriteString(stdout, rendered); err != nil {
		fmt.Fprintf(stderr, "gate-runner render: write stdout: %v\n", err)
		return 1
	}
	return 0
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func writeTextFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".gate-render-*.tmp")
	if err != nil {
		return err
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
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	committed = true
	return nil
}
