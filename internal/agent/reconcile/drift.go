package reconcile

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	agentexec "github.com/hosting-panel/hosting-panel/internal/agent/exec"
)

// DriftKind classifies the detected discrepancy between desired and actual host state.
type DriftKind string

const (
	DriftMissing          DriftKind = "MISSING"
	DriftChecksumMismatch DriftKind = "CHECKSUM_MISMATCH"
	DriftPermissionDrift  DriftKind = "PERMISSION_DRIFT"
	DriftUnitStateDrift   DriftKind = "UNIT_STATE_DRIFT"
)

// ManagedAsset declares the expected on-disk and/or systemd state of a platform-managed asset.
type ManagedAsset struct {
	AssetType           string
	Path                string
	ExpectedSHA256      string
	ExpectedMode        os.FileMode
	ExpectedUnitName    string
	ExpectedActiveState string
}

// DriftItem describes a single detected drift finding.
type DriftItem struct {
	AssetType     string
	Path          string
	UnitName      string
	Kind          DriftKind
	ExpectedValue string
	ActualValue   string
	Detail        string
}

// UnitStateQuerier queries the live active state of a systemd unit.
type UnitStateQuerier interface {
	GetActiveState(ctx context.Context, unitName string) (string, error)
}

// SystemctlUnitQuerier queries systemd unit active state via argv-only `systemctl is-active`.
type SystemctlUnitQuerier struct {
	Runner agentexec.Runner
}

// GetActiveState returns the trimmed stdout of `systemctl is-active <unitName>`.
func (q *SystemctlUnitQuerier) GetActiveState(ctx context.Context, unitName string) (string, error) {
	if q.Runner == nil {
		return "", errors.New("systemctl unit querier requires an exec.Runner")
	}
	var mu sync.Mutex
	var out bytes.Buffer
	sink := agentexec.LogSinkFunc(func(stream string, data []byte) {
		if stream == "stdout" {
			mu.Lock()
			out.Write(data)
			mu.Unlock()
		}
	})
	err := q.Runner.Run(ctx, agentexec.CmdSpec{
		Binary: "systemctl",
		Args:   []string{"is-active", unitName},
	}, sink)
	state := strings.TrimSpace(out.String())
	if state != "" {
		// `systemctl is-active` returns non-zero exit codes for "inactive"/"failed" while still printing state.
		return state, nil
	}
	if err != nil {
		return "unknown", err
	}
	return "unknown", nil
}

// DriftDetector compares desired platform-managed assets against live filesystem and unit state.
type DriftDetector struct {
	querier UnitStateQuerier
}

// NewDriftDetector creates a DriftDetector with an optional UnitStateQuerier.
func NewDriftDetector(querier UnitStateQuerier) *DriftDetector {
	return &DriftDetector{querier: querier}
}

// Check inspects every desired ManagedAsset and returns all detected DriftItems.
func (d *DriftDetector) Check(ctx context.Context, desired []ManagedAsset) ([]DriftItem, error) {
	var items []DriftItem

	for _, asset := range desired {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if asset.Path != "" {
			info, err := os.Stat(asset.Path)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					items = append(items, DriftItem{
						AssetType:     asset.AssetType,
						Path:          asset.Path,
						Kind:          DriftMissing,
						ExpectedValue: "present",
						ActualValue:   "missing",
						Detail:        fmt.Sprintf("managed asset %s is missing", asset.Path),
					})
				} else {
					return nil, fmt.Errorf("stat managed asset %s: %w", asset.Path, err)
				}
			} else {
				if asset.ExpectedMode != 0 {
					actualPerm := info.Mode().Perm()
					expectedPerm := asset.ExpectedMode.Perm()
					if actualPerm != expectedPerm {
						items = append(items, DriftItem{
							AssetType:     asset.AssetType,
							Path:          asset.Path,
							Kind:          DriftPermissionDrift,
							ExpectedValue: fmt.Sprintf("%04o", expectedPerm),
							ActualValue:   fmt.Sprintf("%04o", actualPerm),
							Detail:        fmt.Sprintf("file mode %04o does not match expected %04o", actualPerm, expectedPerm),
						})
					}
				}

				if asset.ExpectedSHA256 != "" && !info.IsDir() {
					actualHash, herr := fileSHA256(asset.Path)
					if herr != nil {
						return nil, fmt.Errorf("hash managed asset %s: %w", asset.Path, herr)
					}
					expectedHash := strings.ToLower(strings.TrimSpace(asset.ExpectedSHA256))
					if actualHash != expectedHash {
						items = append(items, DriftItem{
							AssetType:     asset.AssetType,
							Path:          asset.Path,
							Kind:          DriftChecksumMismatch,
							ExpectedValue: expectedHash,
							ActualValue:   actualHash,
							Detail:        fmt.Sprintf("checksum mismatch for %s", asset.Path),
						})
					}
				}
			}
		}

		if asset.ExpectedUnitName != "" && asset.ExpectedActiveState != "" {
			if d.querier == nil {
				return nil, fmt.Errorf("unit state querier not configured for unit %s", asset.ExpectedUnitName)
			}
			actualState, err := d.querier.GetActiveState(ctx, asset.ExpectedUnitName)
			if err != nil {
				items = append(items, DriftItem{
					AssetType:     asset.AssetType,
					Path:          asset.Path,
					UnitName:      asset.ExpectedUnitName,
					Kind:          DriftUnitStateDrift,
					ExpectedValue: asset.ExpectedActiveState,
					ActualValue:   actualState,
					Detail:        fmt.Sprintf("failed to query unit %s: %v", asset.ExpectedUnitName, err),
				})
				continue
			}
			if !strings.EqualFold(strings.TrimSpace(actualState), strings.TrimSpace(asset.ExpectedActiveState)) {
				items = append(items, DriftItem{
					AssetType:     asset.AssetType,
					Path:          asset.Path,
					UnitName:      asset.ExpectedUnitName,
					Kind:          DriftUnitStateDrift,
					ExpectedValue: asset.ExpectedActiveState,
					ActualValue:   actualState,
					Detail:        fmt.Sprintf("unit %s state %q != expected %q", asset.ExpectedUnitName, actualState, asset.ExpectedActiveState),
				})
			}
		}
	}

	return items, nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
