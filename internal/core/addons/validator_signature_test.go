package addons_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net/http"
	"testing"

	"github.com/hosting-panel/hosting-panel/internal/core/addons"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
)

type stubAddon struct {
	manifest   sdk.AddonManifest
	routes     []sdk.RouteSpec
	hooks      []sdk.SyncHookSpec
	events     []sdk.AsyncEventSpec
	workflows  []sdk.WorkflowHandlerSpec
	uiSlots    []sdk.UISlotContribution
	migrations []sdk.MigrationSpec

	initFn   func(context.Context, sdk.HostServices) error
	startFn  func(context.Context) error
	stopFn   func(context.Context) error
	healthFn func(context.Context) sdk.HealthStatus
}

func (a *stubAddon) Manifest() sdk.AddonManifest { return a.manifest }
func (a *stubAddon) Init(ctx context.Context, host sdk.HostServices) error {
	if a.initFn != nil {
		return a.initFn(ctx, host)
	}
	return nil
}
func (a *stubAddon) Start(ctx context.Context) error {
	if a.startFn != nil {
		return a.startFn(ctx)
	}
	return nil
}
func (a *stubAddon) Stop(ctx context.Context) error {
	if a.stopFn != nil {
		return a.stopFn(ctx)
	}
	return nil
}
func (a *stubAddon) Health(ctx context.Context) sdk.HealthStatus {
	if a.healthFn != nil {
		return a.healthFn(ctx)
	}
	return sdk.HealthStatus{State: sdk.HealthHealthy, Message: "ok"}
}
func (a *stubAddon) Routes() []sdk.RouteSpec                 { return a.routes }
func (a *stubAddon) SyncHooks() []sdk.SyncHookSpec           { return a.hooks }
func (a *stubAddon) AsyncEvents() []sdk.AsyncEventSpec       { return a.events }
func (a *stubAddon) WorkflowHandlers() []sdk.WorkflowHandlerSpec { return a.workflows }
func (a *stubAddon) UISlots() []sdk.UISlotContribution       { return a.uiSlots }
func (a *stubAddon) Migrations() []sdk.MigrationSpec         { return a.migrations }

func TestValidateAddonCapabilityEnforcement(t *testing.T) {
	t.Parallel()

	okHandler := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }

	base := func() *stubAddon {
		return &stubAddon{
			manifest: sdk.AddonManifest{
				ID:      "cap-check",
				Name:    "Capability Check",
				Version: "1.0.0",
				Tier:    sdk.TierBuiltIn,
				Capabilities: sdk.CapabilitySpec{
					DBSchema:  "addon_cap_check",
					Routes:    []string{"GET /items/*", "POST /items"},
					Hooks:     []string{"site.pre_deploy"},
					Events:    []string{"addon.cap-check.done"},
					Workflows: []string{"cap.step"},
					UISlots:   []sdk.UISlotID{sdk.SlotSiteDeckTabs},
				},
			},
			routes: []sdk.RouteSpec{
				{Method: http.MethodGet, Path: "/items/{id}", Handler: okHandler},
				{Method: http.MethodPost, Path: "/items", Handler: okHandler},
			},
			hooks: []sdk.SyncHookSpec{
				{Name: "site.pre_deploy", Handler: func(context.Context, sdk.HookEvent) (sdk.HookResult, error) { return sdk.HookResult{}, nil }},
			},
			events: []sdk.AsyncEventSpec{
				{EventName: "addon.cap-check.done", Handler: func(context.Context, sdk.OutboxEvent) error { return nil }},
			},
			workflows: []sdk.WorkflowHandlerSpec{
				{Name: "cap-step", StepType: "cap.step", Execute: func(context.Context, sdk.WorkflowStepInput) (sdk.WorkflowStepOutput, error) {
					return sdk.WorkflowStepOutput{}, nil
				}},
			},
			uiSlots: []sdk.UISlotContribution{
				{ID: "tab1", Slot: sdk.SlotSiteDeckTabs, Title: "Tab 1", EntryURL: "/addons/cap-check/tab"},
			},
		}
	}

	if err := addons.ValidateAddon(base()); err != nil {
		t.Fatalf("expected valid addon, got: %v", err)
	}

	t.Run("undeclared_route_rejected", func(t *testing.T) {
		a := base()
		a.routes = append(a.routes, sdk.RouteSpec{Method: http.MethodDelete, Path: "/secret", Handler: okHandler})
		if err := addons.ValidateAddon(a); !errors.Is(err, addons.ErrInvalidManifest) {
			t.Fatalf("expected ErrInvalidManifest, got %v", err)
		}
	})

	t.Run("undeclared_hook_rejected", func(t *testing.T) {
		a := base()
		a.hooks = append(a.hooks, sdk.SyncHookSpec{
			Name:    "auth.login",
			Handler: func(context.Context, sdk.HookEvent) (sdk.HookResult, error) { return sdk.HookResult{}, nil },
		})
		if err := addons.ValidateAddon(a); !errors.Is(err, addons.ErrInvalidManifest) {
			t.Fatalf("expected ErrInvalidManifest, got %v", err)
		}
	})

	t.Run("undeclared_ui_slot_rejected", func(t *testing.T) {
		a := base()
		a.uiSlots = append(a.uiSlots, sdk.UISlotContribution{
			ID: "sneaky", Slot: sdk.SlotSidebarPrimary, Title: "Sneaky", EntryURL: "/sneaky",
		})
		if err := addons.ValidateAddon(a); !errors.Is(err, addons.ErrInvalidManifest) {
			t.Fatalf("expected ErrInvalidManifest, got %v", err)
		}
	})

	t.Run("migrations_without_db_schema_rejected", func(t *testing.T) {
		a := base()
		a.manifest.Capabilities.DBSchema = ""
		a.migrations = []sdk.MigrationSpec{{Version: "0001", SQL: "CREATE TABLE t (id INT);"}}
		if err := addons.ValidateAddon(a); !errors.Is(err, addons.ErrInvalidManifest) {
			t.Fatalf("expected ErrInvalidManifest, got %v", err)
		}
	})
}

func TestEd25519SignatureVerification(t *testing.T) {
	t.Parallel()

	pub1, priv1, err := addons.GenerateTestKeyPair()
	if err != nil {
		t.Fatalf("GenerateTestKeyPair: %v", err)
	}
	_, privUntrusted, err := addons.GenerateTestKeyPair()
	if err != nil {
		t.Fatalf("GenerateTestKeyPair untrusted: %v", err)
	}

	verifier, err := addons.NewSignatureVerifier(map[string]ed25519.PublicKey{"key-1": pub1})
	if err != nil {
		t.Fatalf("NewSignatureVerifier: %v", err)
	}

	manifest := sdk.AddonManifest{
		ID:      "signed-addon",
		Name:    "Signed Addon",
		Version: "2.1.0",
		Tier:    sdk.TierWASM,
		Capabilities: sdk.CapabilitySpec{
			Permissions: []string{"addon:signed-addon:read"},
		},
	}

	signed, err := addons.SignManifest(priv1, "key-1", manifest)
	if err != nil {
		t.Fatalf("SignManifest: %v", err)
	}

	if err := verifier.VerifyManifest(signed); err != nil {
		t.Fatalf("valid signed manifest failed verification: %v", err)
	}

	t.Run("tampered_manifest_field_rejected", func(t *testing.T) {
		tampered := signed
		tampered.Version = "2.1.1"
		if err := verifier.VerifyManifest(tampered); !errors.Is(err, addons.ErrInvalidSignature) {
			t.Fatalf("expected ErrInvalidSignature for tampered manifest, got %v", err)
		}
	})

	t.Run("tampered_capabilities_rejected", func(t *testing.T) {
		tampered := signed
		tampered.Capabilities.Permissions = []string{"addon:signed-addon:read", "addon:signed-addon:root"}
		if err := verifier.VerifyManifest(tampered); !errors.Is(err, addons.ErrInvalidSignature) {
			t.Fatalf("expected ErrInvalidSignature for tampered capabilities, got %v", err)
		}
	})

	t.Run("tampered_signature_bytes_rejected", func(t *testing.T) {
		tampered := signed
		sigCopy := *signed.Signature
		raw, _ := base64.StdEncoding.DecodeString(sigCopy.SignatureBase64)
		raw[0] ^= 0xff
		sigCopy.SignatureBase64 = base64.StdEncoding.EncodeToString(raw)
		tampered.Signature = &sigCopy
		if err := verifier.VerifyManifest(tampered); !errors.Is(err, addons.ErrInvalidSignature) {
			t.Fatalf("expected ErrInvalidSignature for corrupted signature bytes, got %v", err)
		}
	})

	t.Run("untrusted_key_id_rejected", func(t *testing.T) {
		untrustedSigned, err := addons.SignManifest(privUntrusted, "rogue-key", manifest)
		if err != nil {
			t.Fatalf("SignManifest rogue: %v", err)
		}
		if err := verifier.VerifyManifest(untrustedSigned); !errors.Is(err, addons.ErrInvalidSignature) {
			t.Fatalf("expected ErrInvalidSignature for untrusted key, got %v", err)
		}
	})

	t.Run("wrong_private_key_under_trusted_key_id_rejected", func(t *testing.T) {
		forged, err := addons.SignManifest(privUntrusted, "key-1", manifest)
		if err != nil {
			t.Fatalf("SignManifest forged: %v", err)
		}
		if err := verifier.VerifyManifest(forged); !errors.Is(err, addons.ErrInvalidSignature) {
			t.Fatalf("expected ErrInvalidSignature for forged signature, got %v", err)
		}
	})

	t.Run("registry_enforces_external_signature_policy", func(t *testing.T) {
		reg := addons.NewRegistry(addons.RegistryConfig{
			Verifier:                    verifier,
			RequireSignatureForExternal: true,
		})
		unsignedExternal := &stubAddon{manifest: manifest}
		if err := reg.Register(unsignedExternal); !errors.Is(err, addons.ErrInvalidSignature) {
			t.Fatalf("expected unsigned external addon rejected with ErrInvalidSignature, got %v", err)
		}
		signedExternal := &stubAddon{manifest: signed}
		if err := reg.Register(signedExternal); err != nil {
			t.Fatalf("expected signed external addon accepted, got %v", err)
		}
	})
}
