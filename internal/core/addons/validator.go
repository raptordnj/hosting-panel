package addons

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/hosting-panel/hosting-panel/pkg/sdk"
)

// ExpectedSchemaName returns the canonical isolated PostgreSQL schema (`addon_<slug>`)
// for addonID, or ErrInvalidSchemaName if addonID is invalid.
func ExpectedSchemaName(addonID string) (string, error) {
	schema, err := sdk.ExpectedDBSchemaName(addonID)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidSchemaName, err)
	}
	return schema, nil
}

// ValidateManifest enforces strict structural and capability validation on an AddonManifest.
func ValidateManifest(m sdk.AddonManifest) error {
	if err := sdk.ValidateManifest(m); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidManifest, err)
	}
	return nil
}

// ValidateRouteSpec validates a single addon HTTP RouteSpec (method, path safety, permission, cache policy).
func ValidateRouteSpec(addonID string, r sdk.RouteSpec) error {
	if err := sdk.ValidateRouteSpec(addonID, r); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidManifest, err)
	}
	return nil
}

// ValidateCachePolicy enforces fail-closed CachePolicyNoStore defaults and two-tier guardrails.
func ValidateCachePolicy(addonID, method string, p sdk.CachePolicy) error {
	if err := sdk.ValidateCachePolicy(addonID, method, p); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidManifest, err)
	}
	return nil
}

// ValidateUISlot validates a UISlotContribution against the 8 fixed slots and safe URL/schema rules.
func ValidateUISlot(slot sdk.UISlotContribution) error {
	if err := sdk.ValidateUISlotContribution(slot); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidManifest, err)
	}
	return nil
}

// ValidateSyncHook validates a SyncHookSpec.
func ValidateSyncHook(h sdk.SyncHookSpec) error {
	if err := sdk.ValidateSyncHookSpec(h); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidManifest, err)
	}
	return nil
}

// ValidateAddon validates the addon manifest and verifies that every route, hook, event,
// workflow handler, and UI slot exposed by addon conforms to its declared Capabilities.
func ValidateAddon(a sdk.Addon) error {
	if a == nil {
		return fmt.Errorf("%w: addon must not be nil", ErrInvalidManifest)
	}
	m := a.Manifest()
	if err := ValidateManifest(m); err != nil {
		return err
	}

	// Validate Routes and check capability declarations.
	routes := a.Routes()
	seenRoutes := make(map[string]struct{}, len(routes))
	for _, r := range routes {
		if err := ValidateRouteSpec(m.ID, r); err != nil {
			return err
		}
		method := strings.ToUpper(strings.TrimSpace(r.Method))
		key := method + " " + r.Path
		if _, dup := seenRoutes[key]; dup {
			return fmt.Errorf("%w: duplicate route %q", ErrInvalidManifest, key)
		}
		seenRoutes[key] = struct{}{}

		if !routeAllowedByCapabilities(method, r.Path, m.Capabilities.Routes) {
			return fmt.Errorf("%w: route %s %s is not declared in capabilities.routes", ErrInvalidManifest, method, r.Path)
		}
	}

	// Validate SyncHooks and check capability declarations.
	declaredHooks := toStringSet(m.Capabilities.Hooks)
	for _, h := range a.SyncHooks() {
		if err := ValidateSyncHook(h); err != nil {
			return err
		}
		if _, ok := declaredHooks[h.Name]; !ok {
			return fmt.Errorf("%w: sync hook %q is not declared in capabilities.hooks", ErrInvalidManifest, h.Name)
		}
	}

	// Validate AsyncEvents and check capability declarations.
	declaredEvents := toStringSet(m.Capabilities.Events)
	for _, evt := range a.AsyncEvents() {
		if strings.TrimSpace(evt.EventName) == "" {
			return fmt.Errorf("%w: async event name must not be empty", ErrInvalidManifest)
		}
		if evt.Handler == nil {
			return fmt.Errorf("%w: async event %q has nil handler", ErrInvalidManifest, evt.EventName)
		}
		if _, ok := declaredEvents[evt.EventName]; !ok {
			return fmt.Errorf("%w: async event %q is not declared in capabilities.events", ErrInvalidManifest, evt.EventName)
		}
	}

	// Validate WorkflowHandlers and check capability declarations.
	declaredWorkflows := toStringSet(m.Capabilities.Workflows)
	for _, wf := range a.WorkflowHandlers() {
		if strings.TrimSpace(wf.Name) == "" || strings.TrimSpace(wf.StepType) == "" {
			return fmt.Errorf("%w: workflow handler name and step_type are required", ErrInvalidManifest)
		}
		if wf.Execute == nil {
			return fmt.Errorf("%w: workflow handler %q has nil Execute func", ErrInvalidManifest, wf.Name)
		}
		_, byStep := declaredWorkflows[wf.StepType]
		_, byName := declaredWorkflows[wf.Name]
		if !byStep && !byName {
			return fmt.Errorf("%w: workflow handler %q (%s) is not declared in capabilities.workflows", ErrInvalidManifest, wf.Name, wf.StepType)
		}
	}

	// Validate UISlots and check capability declarations.
	declaredSlots := make(map[sdk.UISlotID]struct{}, len(m.Capabilities.UISlots))
	for _, s := range m.Capabilities.UISlots {
		declaredSlots[s] = struct{}{}
	}
	seenSlotIDs := make(map[string]struct{})
	for _, ui := range a.UISlots() {
		if err := ValidateUISlot(ui); err != nil {
			return err
		}
		if _, ok := declaredSlots[ui.Slot]; !ok {
			return fmt.Errorf("%w: ui slot contribution %q targets undeclared slot %q", ErrInvalidManifest, ui.ID, ui.Slot)
		}
		dupKey := string(ui.Slot) + ":" + ui.ID
		if _, dup := seenSlotIDs[dupKey]; dup {
			return fmt.Errorf("%w: duplicate ui slot contribution %q in slot %q", ErrInvalidManifest, ui.ID, ui.Slot)
		}
		seenSlotIDs[dupKey] = struct{}{}
	}

	// If addon ships schema migrations, it must declare its isolated db_schema capability.
	if mp, ok := a.(sdk.MigrationProvider); ok && len(mp.Migrations()) > 0 {
		if m.Capabilities.DBSchema == "" {
			return fmt.Errorf("%w: addon provides migrations without declaring capabilities.db_schema", ErrInvalidManifest)
		}
	}

	return nil
}

// routeAllowedByCapabilities checks whether (method, path) is authorized by any pattern
// in declaredRoutes (supporting exact "/path", "METHOD /path", or prefix wildcard "/prefix/*" / "METHOD /prefix/*").
func routeAllowedByCapabilities(method, path string, declaredRoutes []string) bool {
	if len(declaredRoutes) == 0 {
		return false
	}
	upperMethod := strings.ToUpper(strings.TrimSpace(method))
	for _, raw := range declaredRoutes {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		entryMethod := ""
		entryPath := entry
		if m, rest, hasSpace := strings.Cut(entry, " "); hasSpace {
			entryMethod = strings.ToUpper(strings.TrimSpace(m))
			entryPath = strings.TrimSpace(rest)
		}
		if entryMethod != "" && entryMethod != upperMethod {
			continue
		}
		if entryPath == path || entryPath == "/*" {
			return true
		}
		if prefix, isWild := strings.CutSuffix(entryPath, "/*"); isWild {
			if path == prefix || strings.HasPrefix(path, prefix+"/") {
				return true
			}
		}
	}
	return false
}

func toStringSet(items []string) map[string]struct{} {
	set := make(map[string]struct{}, len(items))
	for _, item := range items {
		set[item] = struct{}{}
	}
	return set
}

// isSafeCacheableHTTPMethod reports whether method is safe for two-tier response caching.
func isSafeCacheableHTTPMethod(method string) bool {
	m := strings.ToUpper(strings.TrimSpace(method))
	return m == http.MethodGet || m == http.MethodHead
}
