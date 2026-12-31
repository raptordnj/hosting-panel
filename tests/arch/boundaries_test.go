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

// checkImportViolation enforces the Modular Monolith, Microkernel Core, Addon & Public SDK boundary laws:
//  1. Any package in pkg/sdk/... must NOT import:
//     - internal/...
//  2. Any package in internal/platform/... must NOT import:
//     - internal/modules/...
//     - internal/services/...
//     - internal/agent/...
//  3. Any package in internal/core/... must NOT import:
//     - internal/modules/*/repo or internal/modules/*/http
//     - internal/services/...
//     - internal/agent/...
//  4. Any package in internal/addons/... must NOT import:
//     - internal/modules/*/repo or internal/modules/*/http
//     - internal/services/...
//     - internal/agent/...
//  5. Any package in internal/modules/<A> must NOT import:
//     - internal/modules/<B>/repo or internal/modules/<B>/http (for B != A)
//     - internal/agent/...
//     - internal/services/...
func checkImportViolation(pkgPath, impPath string) string {
	relPkg, okPkg := strings.CutPrefix(pkgPath, modulePrefix)
	relImp, okImp := strings.CutPrefix(impPath, modulePrefix)
	if !okPkg || !okImp {
		return ""
	}

	// Rule 1: pkg/sdk/... must never import any internal/... package.
	if relPkg == "pkg/sdk" || strings.HasPrefix(relPkg, "pkg/sdk/") {
		if relImp == "internal" || strings.HasPrefix(relImp, "internal/") {
			return fmt.Sprintf("sdk package %s must not import internal package %s", relPkg, relImp)
		}
		return ""
	}

	// Rule 2: internal/platform/... must never import domain modules, services, or agent.
	if relPkg == "internal/platform" || strings.HasPrefix(relPkg, "internal/platform/") {
		for _, forbidden := range []string{"internal/modules", "internal/services", "internal/agent"} {
			if relImp == forbidden || strings.HasPrefix(relImp, forbidden+"/") {
				return fmt.Sprintf("platform package %s must not import %s", relPkg, relImp)
			}
		}
		return ""
	}

	// Rule 3: internal/core/... must never import module repo/http private packages, services, or agent.
	if relPkg == "internal/core" || strings.HasPrefix(relPkg, "internal/core/") {
		if relImp == "internal/agent" || strings.HasPrefix(relImp, "internal/agent/") {
			return fmt.Sprintf("core package %s must not import agent package %s", relPkg, relImp)
		}
		if relImp == "internal/services" || strings.HasPrefix(relImp, "internal/services/") {
			return fmt.Sprintf("core package %s must not import service package %s", relPkg, relImp)
		}
		if impModRest, ok := strings.CutPrefix(relImp, "internal/modules/"); ok {
			parts := strings.Split(impModRest, "/")
			if len(parts) >= 2 && (parts[1] == "repo" || parts[1] == "http") {
				return fmt.Sprintf("core package %s must not import module private package %s", relPkg, relImp)
			}
		}
		return ""
	}

	// Rule 4: internal/addons/... must never import module repo/http private packages, services, or agent.
	if relPkg == "internal/addons" || strings.HasPrefix(relPkg, "internal/addons/") {
		if relImp == "internal/agent" || strings.HasPrefix(relImp, "internal/agent/") {
			return fmt.Sprintf("addon package %s must not import agent package %s", relPkg, relImp)
		}
		if relImp == "internal/services" || strings.HasPrefix(relImp, "internal/services/") {
			return fmt.Sprintf("addon package %s must not import service package %s", relPkg, relImp)
		}
		if impModRest, ok := strings.CutPrefix(relImp, "internal/modules/"); ok {
			parts := strings.Split(impModRest, "/")
			if len(parts) >= 2 && (parts[1] == "repo" || parts[1] == "http") {
				return fmt.Sprintf("addon package %s must not import module private package %s", relPkg, relImp)
			}
		}
		return ""
	}

	// Rule 5: internal/modules/<A> boundary checks.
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
		// Existing module & platform rules.
		{modulePrefix + "internal/modules/tenancy", modulePrefix + "internal/modules/identity/repo"},
		{modulePrefix + "internal/modules/tenancy/http", modulePrefix + "internal/modules/identity/http"},
		{modulePrefix + "internal/modules/applications", modulePrefix + "internal/agent/linux"},
		{modulePrefix + "internal/modules/workflows", modulePrefix + "internal/services/orchestrator"},
		{modulePrefix + "internal/platform/cache", modulePrefix + "internal/modules/tenancy"},
		{modulePrefix + "internal/platform/db", modulePrefix + "internal/services/orchestrator"},
		{modulePrefix + "internal/platform/config", modulePrefix + "internal/agent/server"},
		// Public SDK zero-internal-import rules.
		{modulePrefix + "pkg/sdk", modulePrefix + "internal/platform/config"},
		{modulePrefix + "pkg/sdk", modulePrefix + "internal/core/addons"},
		{modulePrefix + "pkg/sdk/conformance", modulePrefix + "internal/core/kernel"},
		{modulePrefix + "pkg/sdk/conformance", modulePrefix + "internal/modules/tenancy"},
		// Microkernel core boundary rules.
		{modulePrefix + "internal/core/addons", modulePrefix + "internal/modules/tenancy/repo"},
		{modulePrefix + "internal/core/addons", modulePrefix + "internal/modules/tenancy/http"},
		{modulePrefix + "internal/core/kernel", modulePrefix + "internal/modules/identity/repo"},
		{modulePrefix + "internal/core/kernel", modulePrefix + "internal/modules/identity/http"},
		{modulePrefix + "internal/core/kernel", modulePrefix + "internal/services/orchestrator"},
		{modulePrefix + "internal/core/addons", modulePrefix + "internal/agent/linux"},
		// Addon AST boundary rules.
		{modulePrefix + "internal/addons/builtin/runtimes", modulePrefix + "internal/modules/runtimes/repo"},
		{modulePrefix + "internal/addons/builtin/runtimes", modulePrefix + "internal/modules/runtimes/http"},
		{modulePrefix + "internal/addons/builtin/ops", modulePrefix + "internal/modules/backups/repo"},
		{modulePrefix + "internal/addons/builtin/ops", modulePrefix + "internal/modules/files/http"},
		{modulePrefix + "internal/addons/builtin/runtimes", modulePrefix + "internal/services/orchestrator"},
		{modulePrefix + "internal/addons/builtin/ops", modulePrefix + "internal/agent/linux"},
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
		// Allowed SDK, core & addon dependencies.
		{modulePrefix + "pkg/sdk/conformance", modulePrefix + "pkg/sdk"},
		{modulePrefix + "internal/core/addons", modulePrefix + "pkg/sdk"},
		{modulePrefix + "internal/core/addons", modulePrefix + "internal/platform/cache"},
		{modulePrefix + "internal/core/kernel", modulePrefix + "internal/core/addons"},
		{modulePrefix + "internal/core/kernel", modulePrefix + "internal/platform/outbox"},
		{modulePrefix + "internal/core/kernel", modulePrefix + "internal/modules/tenancy"},
		{modulePrefix + "internal/addons/builtin/runtimes", modulePrefix + "pkg/sdk"},
		{modulePrefix + "internal/addons/builtin/runtimes", modulePrefix + "internal/core/addons"},
		{modulePrefix + "internal/addons/builtin/runtimes", modulePrefix + "internal/modules/runtimes"},
		{modulePrefix + "internal/addons/builtin/runtimes", modulePrefix + "internal/modules/runtimes/providers"},
		{modulePrefix + "internal/addons/builtin/ops", modulePrefix + "pkg/sdk"},
		{modulePrefix + "internal/addons/builtin/ops", modulePrefix + "internal/core/addons"},
		{modulePrefix + "internal/addons/builtin/ops", modulePrefix + "internal/modules/files"},
	}
	for _, pair := range allowed {
		if msg := checkImportViolation(pair[0], pair[1]); msg != "" {
			t.Fatalf("expected %s -> %s to be allowed, got violation: %s", pair[0], pair[1], msg)
		}
	}
}

func TestModularMonolithImportBoundaries(t *testing.T) {
	root := findRepoRoot(t)
	cmd := exec.Command("go", "list", "-json", "./internal/...", "./pkg/...")
	cmd.Dir = root
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("go list -json ./internal/... ./pkg/... failed: %v\nstderr: %s", err, stderr.String())
	}

	dec := json.NewDecoder(&stdout)
	pkgCount := 0
	sdkCount := 0
	coreCount := 0
	addonsCount := 0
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
		if rel, ok := strings.CutPrefix(pkg.ImportPath, modulePrefix); ok {
			if rel == "pkg/sdk" || strings.HasPrefix(rel, "pkg/sdk/") {
				sdkCount++
			}
			if rel == "internal/core" || strings.HasPrefix(rel, "internal/core/") {
				coreCount++
			}
			if rel == "internal/addons" || strings.HasPrefix(rel, "internal/addons/") {
				addonsCount++
			}
		}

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
		t.Fatal("expected at least one package under ./internal/... ./pkg/...")
	}
	if sdkCount == 0 {
		t.Fatal("expected at least one package under ./pkg/sdk/...")
	}
	if coreCount == 0 {
		t.Fatal("expected at least one package under ./internal/core/...")
	}
	if addonsCount == 0 {
		t.Fatal("expected at least one package under ./internal/addons/...")
	}
	if len(violations) > 0 {
		t.Fatalf("modular monolith import boundary violations:\n- %s", strings.Join(violations, "\n- "))
	}
}
