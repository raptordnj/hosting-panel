package sdk_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/pkg/sdk"
)

func TestValidateManifest(t *testing.T) {
	t.Parallel()

	valid := func() sdk.AddonManifest {
		return sdk.AddonManifest{
			ID:             "dns-sync",
			Name:           "DNS Sync",
			Version:        "1.2.3-beta.1+build.42",
			Tier:           sdk.TierBuiltIn,
			MinCoreVersion: "1.0.0",
			Dependencies:   []string{"core-net"},
			Capabilities: sdk.CapabilitySpec{
				DBSchema:    "addon_dns_sync",
				Permissions: []string{"addon:dns-sync:read", "addon:dns-sync:write"},
				Routes:      []string{"GET /records", "/health"},
				Hooks:       []string{"domain.created"},
				Events:      []string{"addon.dns-sync.updated"},
				Workflows:   []string{"dns.sync"},
				AgentOps:    []string{"dns.reload"},
				UISlots:     sdk.ValidUISlots(),
				CgroupLimits: &sdk.CgroupLimits{
					CPUQuotaPercent: 50,
					MemoryMaxMB:     256,
					TasksMax:        64,
				},
			},
		}
	}

	if err := sdk.ValidateManifest(valid()); err != nil {
		t.Fatalf("expected valid manifest, got error: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*sdk.AddonManifest)
	}{
		{"empty_id", func(m *sdk.AddonManifest) { m.ID = "" }},
		{"single_char_id", func(m *sdk.AddonManifest) { m.ID = "a" }},
		{"too_long_id", func(m *sdk.AddonManifest) { m.ID = strings.Repeat("a", 49) }},
		{"uppercase_id", func(m *sdk.AddonManifest) { m.ID = "Dns-Sync" }},
		{"leading_hyphen_id", func(m *sdk.AddonManifest) { m.ID = "-dns-sync" }},
		{"underscore_id", func(m *sdk.AddonManifest) { m.ID = "dns_sync" }},
		{"empty_name", func(m *sdk.AddonManifest) { m.Name = "   " }},
		{"bad_semver_v_prefix", func(m *sdk.AddonManifest) { m.Version = "v1.0.0" }},
		{"bad_semver_two_parts", func(m *sdk.AddonManifest) { m.Version = "1.0" }},
		{"bad_semver_leading_zero", func(m *sdk.AddonManifest) { m.Version = "01.0.0" }},
		{"invalid_tier", func(m *sdk.AddonManifest) { m.Tier = "docker" }},
		{"core_on_wasm", func(m *sdk.AddonManifest) { m.Tier = sdk.TierWASM; m.Core = true }},
		{"bad_min_core_version", func(m *sdk.AddonManifest) { m.MinCoreVersion = "latest" }},
		{"self_dependency", func(m *sdk.AddonManifest) { m.Dependencies = []string{"dns-sync"} }},
		{"duplicate_dependency", func(m *sdk.AddonManifest) { m.Dependencies = []string{"core-net", "core-net"} }},
		{"wrong_db_schema", func(m *sdk.AddonManifest) { m.Capabilities.DBSchema = "public" }},
		{"sibling_db_schema", func(m *sdk.AddonManifest) { m.Capabilities.DBSchema = "addon_other" }},
		{"bad_permission", func(m *sdk.AddonManifest) { m.Capabilities.Permissions = []string{"nocolon"} }},
		{"invalid_ui_slot", func(m *sdk.AddonManifest) { m.Capabilities.UISlots = []sdk.UISlotID{"footer.evil"} }},
		{"duplicate_ui_slot", func(m *sdk.AddonManifest) {
			m.Capabilities.UISlots = []sdk.UISlotID{sdk.SlotSidebarPrimary, sdk.SlotSidebarPrimary}
		}},
		{"negative_cgroup", func(m *sdk.AddonManifest) { m.Capabilities.CgroupLimits = &sdk.CgroupLimits{MemoryMaxMB: -1} }},
		{"bad_checksum", func(m *sdk.AddonManifest) { m.Checksum = "not-a-sha256" }},
		{"traversal_capability_route", func(m *sdk.AddonManifest) { m.Capabilities.Routes = []string{"/../etc/passwd"} }},
		{"reserved_enable_route", func(m *sdk.AddonManifest) { m.Capabilities.Routes = []string{"/enable"} }},
		{"reserved_disable_route", func(m *sdk.AddonManifest) { m.Capabilities.Routes = []string{"/disable"} }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := valid()
			tc.mutate(&m)
			if err := sdk.ValidateManifest(m); err == nil {
				t.Fatalf("expected ValidateManifest to fail for case %q", tc.name)
			}
		})
	}
}

func TestValidateCachePolicyGuardrails(t *testing.T) {
	t.Parallel()

	// Zero-value CachePolicy defaults fail-closed to CachePolicyNoStore.
	var zero sdk.CachePolicy
	if zero.EffectiveMode() != sdk.CachePolicyNoStore {
		t.Fatalf("zero CachePolicy EffectiveMode = %q, want %q", zero.EffectiveMode(), sdk.CachePolicyNoStore)
	}
	if err := sdk.ValidateCachePolicy("billing", http.MethodPost, zero); err != nil {
		t.Fatalf("zero CachePolicy should be valid on POST: %v", err)
	}

	validTwoTier := func() sdk.CachePolicy {
		return sdk.CachePolicy{
			Mode:              sdk.CachePolicyTwoTier,
			ImmutableSnapshot: true,
			KeyPrefix:         "addon:billing:plans:v1:",
			L1TTL:             30 * time.Second,
			HitTTL:            10 * time.Minute,
			MissTTL:           30 * time.Second,
			InvalidationTags:  []string{"addon:billing:plans"},
		}
	}
	if err := sdk.ValidateCachePolicy("billing", http.MethodGet, validTwoTier()); err != nil {
		t.Fatalf("expected valid two-tier cache policy, got error: %v", err)
	}

	// Reject two_tier on mutating HTTP methods.
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		if err := sdk.ValidateCachePolicy("billing", m, validTwoTier()); err == nil {
			t.Fatalf("expected two_tier rejected on %s", m)
		}
	}

	badPolicies := []struct {
		name   string
		mutate func(*sdk.CachePolicy)
	}{
		{"unknown_mode", func(p *sdk.CachePolicy) { p.Mode = "public_cdn" }},
		{"not_immutable", func(p *sdk.CachePolicy) { p.ImmutableSnapshot = false }},
		{"wrong_addon_prefix", func(p *sdk.CachePolicy) { p.KeyPrefix = "addon:other:plans:v1:" }},
		{"unversioned_prefix", func(p *sdk.CachePolicy) { p.KeyPrefix = "addon:billing:plans:" }},
		{"v0_version_rejected", func(p *sdk.CachePolicy) { p.KeyPrefix = "addon:billing:plans:v0:" }},
		{"zero_hit_ttl", func(p *sdk.CachePolicy) { p.HitTTL = 0 }},
		{"zero_miss_ttl", func(p *sdk.CachePolicy) { p.MissTTL = 0 }},
		{"miss_gt_hit", func(p *sdk.CachePolicy) { p.MissTTL = 20 * time.Minute }},
		{"l1_gt_hit", func(p *sdk.CachePolicy) { p.L1TTL = 20 * time.Minute }},
		{"no_tags", func(p *sdk.CachePolicy) { p.InvalidationTags = nil }},
		{"cross_addon_tag", func(p *sdk.CachePolicy) { p.InvalidationTags = []string{"addon:other:plans"} }},
		{"core_tag", func(p *sdk.CachePolicy) { p.InvalidationTags = []string{"tenancy:zone:1"} }},
	}

	for _, tc := range badPolicies {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := validTwoTier()
			tc.mutate(&p)
			if err := sdk.ValidateCachePolicy("billing", http.MethodGet, p); err == nil {
				t.Fatalf("expected ValidateCachePolicy to fail for %q", tc.name)
			}
		})
	}
}

func TestValidateUISlotContributionAndMapConfig(t *testing.T) {
	t.Parallel()

	if len(sdk.ValidUISlots()) != 8 {
		t.Fatalf("expected exactly 8 UI slots, got %d", len(sdk.ValidUISlots()))
	}

	badSlots := []sdk.UISlotContribution{
		{ID: "x", Slot: "unknown.slot", Title: "Bad", EntryURL: "/ok"},
		{ID: "", Slot: sdk.SlotSidebarPrimary, Title: "Bad", EntryURL: "/ok"},
		{ID: "x", Slot: sdk.SlotSidebarPrimary, Title: "", EntryURL: "/ok"},
		{ID: "x", Slot: sdk.SlotSidebarPrimary, Title: "No Target"},
		{ID: "x", Slot: sdk.SlotSidebarPrimary, Title: "XSS", EntryURL: "javascript:alert(1)"},
		{ID: "x", Slot: sdk.SlotSidebarPrimary, Title: "DataURI", EntryURL: "data:text/html,<h1>hi</h1>"},
		{ID: "x", Slot: sdk.SlotSidebarPrimary, Title: "InsecureHTTP", EntryURL: "http://example.com/app"},
		{ID: "x", Slot: sdk.SlotSidebarPrimary, Title: "ProtocolRelative", EntryURL: "//evil.com/app"},
		{ID: "x", Slot: sdk.SlotSidebarPrimary, Title: "Traversal", EntryURL: "/addons/../secret"},
	}
	for i, c := range badSlots {
		if err := sdk.ValidateUISlotContribution(c); err == nil {
			t.Errorf("badSlots[%d] (%s) unexpectedly succeeded", i, c.Title)
		}
	}

	// Valid relative path and https URL.
	for _, url := range []string{"/addons/dns/panel", "https://addons.example.com/panel"} {
		c := sdk.UISlotContribution{
			ID:       "ok",
			Slot:     sdk.SlotCommandPaletteActions,
			Title:    "OK",
			EntryURL: url,
		}
		if err := sdk.ValidateUISlotContribution(c); err != nil {
			t.Fatalf("expected valid slot with EntryURL %q: %v", url, err)
		}
	}

	// MapConfig defensive copy / immutability.
	src := map[string]string{"mode": "strict"}
	cfg := sdk.NewMapConfig(src)
	src["mode"] = "mutated"
	if got := cfg.GetString("mode", "fallback"); got != "strict" {
		t.Fatalf("MapConfig was mutated through input map: got %q", got)
	}
	all := cfg.All()
	all["mode"] = "mutated2"
	if got := cfg.GetString("mode", "fallback"); got != "strict" {
		t.Fatalf("MapConfig was mutated through All() map: got %q", got)
	}
}
