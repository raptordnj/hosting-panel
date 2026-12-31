package conformance_test

import (
	"context"
	"encoding/json"
	"go/parser"
	"go/token"
	"io/fs"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/pkg/sdk"
	"github.com/hosting-panel/hosting-panel/pkg/sdk/conformance"
)

type referenceAddon struct {
	mu      sync.Mutex
	started bool
	host    sdk.HostServices
}

func newReferenceAddon() sdk.Addon {
	return &referenceAddon{}
}

func (a *referenceAddon) Manifest() sdk.AddonManifest {
	return sdk.AddonManifest{
		ID:             "sample-metrics",
		Name:           "Sample Metrics Addon",
		Version:        "1.0.0",
		Tier:           sdk.TierBuiltIn,
		Description:    "Reference addon satisfying the Hosting Panel Addon SDK contract.",
		Author:         "Hosting Panel Team",
		MinCoreVersion: "1.0.0",
		Capabilities: sdk.CapabilitySpec{
			DBSchema:    "addon_sample_metrics",
			Permissions: []string{"addon:sample-metrics:read", "addon:sample-metrics:write"},
			Routes:      []string{"GET /summary", "POST /trigger"},
			Hooks:       []string{"site.post_deploy"},
			Events:      []string{"addon.sample-metrics.refreshed"},
			Workflows:   []string{"sample_metrics.sync"},
			UISlots:     []sdk.UISlotID{sdk.SlotDashboardWidgets, sdk.SlotSettingsPanels},
		},
	}
}

func (a *referenceAddon) Init(_ context.Context, host sdk.HostServices) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.host = host
	return nil
}

func (a *referenceAddon) Start(_ context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.started = true
	return nil
}

func (a *referenceAddon) Stop(_ context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.started = false
	return nil
}

func (a *referenceAddon) Health(_ context.Context) sdk.HealthStatus {
	a.mu.Lock()
	started := a.started
	a.mu.Unlock()
	if !started {
		return sdk.HealthStatus{State: sdk.HealthUnknown, Message: "stopped"}
	}
	return sdk.HealthStatus{State: sdk.HealthHealthy, Message: "ok", CheckedAt: time.Now().UTC()}
}

func (a *referenceAddon) Routes() []sdk.RouteSpec {
	return []sdk.RouteSpec{
		{
			Method:             http.MethodGet,
			Path:               "/summary",
			RequiredPermission: "addon:sample-metrics:read",
			CachePolicy: sdk.CachePolicy{
				Mode:              sdk.CachePolicyTwoTier,
				ImmutableSnapshot: true,
				KeyPrefix:         "addon:sample-metrics:summary:v1:",
				L1TTL:             15 * time.Second,
				HitTTL:            5 * time.Minute,
				MissTTL:           30 * time.Second,
				InvalidationTags:  []string{"addon:sample-metrics:summary"},
			},
			Handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"ok":true}`))
			},
		},
		{
			Method:             http.MethodPost,
			Path:               "/trigger",
			RequiredPermission: "addon:sample-metrics:write",
			// Zero CachePolicy must fail-closed to CachePolicyNoStore.
			Handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusAccepted)
			},
		},
	}
}

func (a *referenceAddon) SyncHooks() []sdk.SyncHookSpec {
	return []sdk.SyncHookSpec{
		{
			Name:          "site.post_deploy",
			Priority:      10,
			Timeout:       200 * time.Millisecond,
			FailurePolicy: sdk.HookFailOpen,
			Handler: func(_ context.Context, evt sdk.HookEvent) (sdk.HookResult, error) {
				return sdk.HookResult{Metadata: map[string]string{"seen": evt.Name}}, nil
			},
		},
	}
}

func (a *referenceAddon) AsyncEvents() []sdk.AsyncEventSpec {
	return []sdk.AsyncEventSpec{
		{
			EventName: "addon.sample-metrics.refreshed",
			Group:     "sample-metrics",
			Handler:   func(context.Context, sdk.OutboxEvent) error { return nil },
		},
	}
}

func (a *referenceAddon) WorkflowHandlers() []sdk.WorkflowHandlerSpec {
	return []sdk.WorkflowHandlerSpec{
		{
			Name:     "sync-metrics",
			StepType: "sample_metrics.sync",
			Timeout:  5 * time.Second,
			Execute: func(_ context.Context, _ sdk.WorkflowStepInput) (sdk.WorkflowStepOutput, error) {
				return sdk.WorkflowStepOutput{Payload: json.RawMessage(`{"synced":true}`)}, nil
			},
		},
	}
}

func (a *referenceAddon) UISlots() []sdk.UISlotContribution {
	return []sdk.UISlotContribution{
		{
			ID:                 "sample-metrics-widget",
			Slot:               sdk.SlotDashboardWidgets,
			Title:              "Sample Metrics",
			Icon:               "activity",
			Order:              10,
			RequiredPermission: "addon:sample-metrics:read",
			Schema:             map[string]any{"type": "metric_card", "endpoint": "/api/v1/addons/sample-metrics/summary"},
		},
		{
			ID:                 "sample-metrics-settings",
			Slot:               sdk.SlotSettingsPanels,
			Title:              "Sample Metrics Settings",
			Icon:               "sliders",
			Order:              20,
			RequiredPermission: "addon:sample-metrics:write",
			EntryURL:           "/addons/sample-metrics/settings",
		},
	}
}

func TestReferenceAddonConformance(t *testing.T) {
	t.Parallel()
	conformance.RunAddonConformanceSuite(t, newReferenceAddon)
}

func TestSDKHasZeroInternalImports(t *testing.T) {
	t.Parallel()

	sdkRoot := filepath.Clean("..")
	fset := token.NewFileSet()
	err := filepath.WalkDir(sdkRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		file, parseErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if parseErr != nil {
			return parseErr
		}
		for _, imp := range file.Imports {
			unquoted := strings.Trim(imp.Path.Value, `"`)
			if strings.Contains(unquoted, "/internal/") || strings.HasSuffix(unquoted, "/internal") {
				t.Errorf("pkg/sdk file %s must not import internal package %q", path, unquoted)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk pkg/sdk: %v", err)
	}
}
