package reconcile_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/hosting-panel/hosting-panel/internal/agent/reconcile"
)

type fakeUnitQuerier struct {
	states map[string]string
}

func (f *fakeUnitQuerier) GetActiveState(_ context.Context, unitName string) (string, error) {
	if st, ok := f.states[unitName]; ok {
		return st, nil
	}
	return "inactive", nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestDriftDetectorFlagsChecksumAndModeTampering(t *testing.T) {
	dir := t.TempDir()
	secretPath := filepath.Join(dir, "app.env")
	original := []byte("APP_ENV=production\n")
	if err := os.WriteFile(secretPath, original, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(secretPath, 0o640); err != nil {
		t.Fatal(err)
	}

	desired := []reconcile.ManagedAsset{
		{
			AssetType:      "secrets_env",
			Path:           secretPath,
			ExpectedSHA256: sha256Hex(original),
			ExpectedMode:   0o640,
		},
	}

	detector := reconcile.NewDriftDetector(&fakeUnitQuerier{})
	items, err := detector.Check(context.Background(), desired)
	if err != nil {
		t.Fatalf("Check clean failed: %v", err)
	}
	if len(items) != 0 {
		t.Fatalf("expected 0 drift items for clean asset, got %+v", items)
	}

	// Tamper content and permissions.
	if err := os.WriteFile(secretPath, []byte("APP_ENV=tampered\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(secretPath, 0o644); err != nil {
		t.Fatal(err)
	}

	items, err = detector.Check(context.Background(), desired)
	if err != nil {
		t.Fatalf("Check tampered failed: %v", err)
	}
	seen := map[reconcile.DriftKind]bool{}
	for _, it := range items {
		seen[it.Kind] = true
	}
	if !seen[reconcile.DriftChecksumMismatch] || !seen[reconcile.DriftPermissionDrift] {
		t.Fatalf("expected both CHECKSUM_MISMATCH and PERMISSION_DRIFT, got %+v", items)
	}
}

func TestDriftDetectorFlagsMissingFileAndUnitStateDrift(t *testing.T) {
	dir := t.TempDir()
	missingPath := filepath.Join(dir, "missing.conf")

	detector := reconcile.NewDriftDetector(&fakeUnitQuerier{
		states: map[string]string{
			"hosting-app1.service": "failed",
		},
	})

	items, err := detector.Check(context.Background(), []reconcile.ManagedAsset{
		{
			AssetType:      "nginx_site",
			Path:           missingPath,
			ExpectedSHA256: "abc",
			ExpectedMode:   0o644,
		},
		{
			AssetType:           "systemd_unit",
			ExpectedUnitName:    "hosting-app1.service",
			ExpectedActiveState: "active",
		},
	})
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}

	seen := map[reconcile.DriftKind]bool{}
	for _, it := range items {
		seen[it.Kind] = true
	}
	if !seen[reconcile.DriftMissing] {
		t.Fatalf("expected MISSING drift item, got %+v", items)
	}
	if !seen[reconcile.DriftUnitStateDrift] {
		t.Fatalf("expected UNIT_STATE_DRIFT item, got %+v", items)
	}
}
