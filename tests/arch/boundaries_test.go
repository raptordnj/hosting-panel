package arch_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const modulePrefix = "github.com/hosting-panel/hosting-panel/"

type goListPackage struct {
	ImportPath   string   `json:"ImportPath"`
	Imports      []string `json:"Imports"`
	TestImports  []string `json:"TestImports"`
	XTestImports []string `json:"XTestImports"`
}

func findRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("could not locate go.mod walking up from working directory")
		}
		dir = parent
	}
}

// checkImportViolation enforces the Modular Monolith & Service boundary laws:
//  1. Any package in internal/modules/<A> must NOT import:
//     - internal/modules/<B>/repo or internal/modules/<B>/http (for B != A)
//     - internal/agent/...
//     - internal/services/...
//  2. Any package in internal/platform/... must NOT import:
//     - internal/modules/...
//     - internal/services/...
//     - internal/agent/...
func checkImportViolation(pkgPath, impPath string) string {
	relPkg, okPkg := strings.CutPrefix(pkgPath, modulePrefix)
	relImp, okImp := strings.CutPrefix(impPath, modulePrefix)
	if !okPkg || !okImp {
		return ""
	}

	// Rule 1: internal/platform/... must never import domain modules, services, or agent.
	if relPkg == "internal/platform" || strings.HasPrefix(relPkg, "internal/platform/") {
		for _, forbidden := range []string{"internal/modules", "internal/services", "internal/agent"} {
			if relImp == forbidden || strings.HasPrefix(relImp, forbidden+"/") {
				return fmt.Sprintf("platform package %s must not import %s", relPkg, relImp)
			}
		}
		return ""
	}

	// Rule 2: internal/modules/<A> boundary checks.
	if modRest, ok := strings.CutPrefix(relPkg, "internal/modules/"); ok {
		srcModule := strings.SplitN(modRest, "/", 2)[0]

		if relImp == "internal/agent" || strings.HasPrefix(relImp, "internal/agent/") {
			return fmt.Sprintf("module package %s must not import agent package %s", relPkg, relImp)
		}
		if relImp == "internal/services" || strings.HasPrefix(relImp, "internal/services/") {
			return fmt.Sprintf("module package %s must not import service package %s", relPkg, relImp)
		}
		if impModRest, ok := strings.CutPrefix(relImp, "internal/modules/"); ok {
			parts := strings.Split(impModRest, "/")
			dstModule := parts[0]
			if dstModule != srcModule && len(parts) >= 2 && (parts[1] == "repo" || parts[1] == "http") {
				return fmt.Sprintf("module %s (%s) must not import private package %s of module %s", srcModule, relPkg, relImp, dstModule)
			}
		}
	}

	return ""
}

func TestBoundaryRulesUnit(t *testing.T) {
	forbidden := [][2]string{
		{modulePrefix + "internal/modules/tenancy", modulePrefix + "internal/modules/identity/repo"},
		{modulePrefix + "internal/modules/tenancy/http", modulePrefix + "internal/modules/identity/http"},
		{modulePrefix + "internal/modules/applications", modulePrefix + "internal/agent/linux"},
		{modulePrefix + "internal/modules/workflows", modulePrefix + "internal/services/orchestrator"},
		{modulePrefix + "internal/platform/cache", modulePrefix + "internal/modules/tenancy"},
		{modulePrefix + "internal/platform/db", modulePrefix + "internal/services/orchestrator"},
		{modulePrefix + "internal/platform/config", modulePrefix + "internal/agent/server"},
	}
	for _, pair := range forbidden {
		if msg := checkImportViolation(pair[0], pair[1]); msg == "" {
			t.Fatalf("expected violation for %s -> %s, got none", pair[0], pair[1])
		}
	}

	allowed := [][2]string{
		{modulePrefix + "internal/modules/tenancy", modulePrefix + "internal/modules/tenancy/repo"},
		{modulePrefix + "internal/modules/tenancy/http", modulePrefix + "internal/modules/tenancy"},
		{modulePrefix + "internal/modules/applications", modulePrefix + "internal/modules/tenancy"},
		{modulePrefix + "internal/modules/tenancy", modulePrefix + "internal/platform/cache"},
		{modulePrefix + "internal/services/orchestrator", modulePrefix + "internal/platform/queue"},
		{modulePrefix + "internal/services/orchestrator", modulePrefix + "internal/modules/applications"},
	}
	for _, pair := range allowed {
		if msg := checkImportViolation(pair[0], pair[1]); msg != "" {
			t.Fatalf("expected %s -> %s to be allowed, got violation: %s", pair[0], pair[1], msg)
		}
	}
}

func TestModularMonolithImportBoundaries(t *testing.T) {
	root := findRepoRoot(t)
	cmd := exec.Command("go", "list", "-json", "./internal/...")
	cmd.Dir = root
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("go list -json ./internal/... failed: %v\nstderr: %s", err, stderr.String())
	}

	dec := json.NewDecoder(&stdout)
	pkgCount := 0
	var violations []string

	for {
		var pkg goListPackage
		if err := dec.Decode(&pkg); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			t.Fatalf("decode go list output: %v", err)
		}
		pkgCount++

		allImports := make([]string, 0, len(pkg.Imports)+len(pkg.TestImports)+len(pkg.XTestImports))
		allImports = append(allImports, pkg.Imports...)
		allImports = append(allImports, pkg.TestImports...)
		allImports = append(allImports, pkg.XTestImports...)

		for _, imp := range allImports {
			if msg := checkImportViolation(pkg.ImportPath, imp); msg != "" {
				violations = append(violations, msg)
			}
		}
	}

	if pkgCount == 0 {
		t.Fatal("expected at least one package under ./internal/...")
	}
	if len(violations) > 0 {
		t.Fatalf("modular monolith import boundary violations:\n- %s", strings.Join(violations, "\n- "))
	}
}
