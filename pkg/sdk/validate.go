package sdk

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

var (
	addonIDRegexp      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,47}$`)
	schemaNameRegexp   = regexp.MustCompile(`^addon_[a-z0-9][a-z0-9_]{1,47}$`)
	semverRegexp       = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*)?(?:\+[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*)?$`)
	permissionRegexp   = regexp.MustCompile(`^[a-z][a-z0-9_.-]*(?::[a-z0-9][a-z0-9_.-]*)+$`)
	versionedSegRegexp = regexp.MustCompile(`^v[1-9][0-9]*$`)
	entitySegRegexp    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
	sha256HexRegexp    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// IsValidAddonID reports whether id matches `^[a-z0-9][a-z0-9-]{1,47}$`.
func IsValidAddonID(id string) bool {
	return addonIDRegexp.MatchString(id)
}

// IsValidSemver reports whether v is a valid Semantic Versioning 2.0.0 string.
func IsValidSemver(v string) bool {
	return semverRegexp.MatchString(v)
}

// IsValidPermission reports whether perm matches the scoped permission grammar.
func IsValidPermission(perm string) bool {
	return len(perm) <= 128 && permissionRegexp.MatchString(perm)
}

// ExpectedDBSchemaName derives the canonical isolated PostgreSQL schema name (`addon_<slug>`)
// for addonID after validating addonID.
func ExpectedDBSchemaName(addonID string) (string, error) {
	if !IsValidAddonID(addonID) {
		return "", fmt.Errorf("sdk: invalid addon id %q", addonID)
	}
	schema := "addon_" + strings.ReplaceAll(addonID, "-", "_")
	if !schemaNameRegexp.MatchString(schema) {
		return "", fmt.Errorf("sdk: derived schema name %q is invalid", schema)
	}
	return schema, nil
}

// ValidateManifest validates structural and capability invariants of an AddonManifest.
func ValidateManifest(m AddonManifest) error {
	if !IsValidAddonID(m.ID) {
		return fmt.Errorf("sdk: manifest id %q must match ^[a-z0-9][a-z0-9-]{1,47}$", m.ID)
	}
	name := strings.TrimSpace(m.Name)
	if name == "" || len(name) > 128 {
		return fmt.Errorf("sdk: manifest name must be 1..128 characters")
	}
	if !IsValidSemver(m.Version) {
		return fmt.Errorf("sdk: manifest version %q is not valid semver", m.Version)
	}
	if !m.Tier.IsValid() {
		return fmt.Errorf("sdk: manifest tier %q must be built_in, out_of_process, or wasm", m.Tier)
	}
	if m.Core && m.Tier != TierBuiltIn {
		return fmt.Errorf("sdk: only built_in addons may declare core=true")
	}
	if m.MinCoreVersion != "" && !IsValidSemver(m.MinCoreVersion) {
		return fmt.Errorf("sdk: min_core_version %q is not valid semver", m.MinCoreVersion)
	}
	if m.Checksum != "" && !sha256HexRegexp.MatchString(strings.ToLower(m.Checksum)) {
		return fmt.Errorf("sdk: checksum %q must be 64 lowercase hex characters", m.Checksum)
	}

	seenDeps := make(map[string]struct{}, len(m.Dependencies))
	for _, dep := range m.Dependencies {
		if !IsValidAddonID(dep) {
			return fmt.Errorf("sdk: invalid dependency id %q", dep)
		}
		if dep == m.ID {
			return fmt.Errorf("sdk: addon %q cannot depend on itself", m.ID)
		}
		if _, dup := seenDeps[dep]; dup {
			return fmt.Errorf("sdk: duplicate dependency %q", dep)
		}
		seenDeps[dep] = struct{}{}
	}

	if err := validateCapabilitySpec(m.ID, m.Capabilities); err != nil {
		return err
	}

	return nil
}

func validateCapabilitySpec(addonID string, cap CapabilitySpec) error {
	if cap.DBSchema != "" {
		expected, err := ExpectedDBSchemaName(addonID)
		if err != nil {
			return err
		}
		if cap.DBSchema != expected {
			return fmt.Errorf("sdk: db_schema %q must match isolated schema %q", cap.DBSchema, expected)
		}
	}

	for _, perm := range cap.Permissions {
		if !IsValidPermission(perm) {
			return fmt.Errorf("sdk: invalid capability permission %q", perm)
		}
	}

	for _, route := range cap.Routes {
		if err := ValidateCapabilityRoutePattern(route); err != nil {
			return err
		}
	}

	seenSlots := make(map[UISlotID]struct{}, len(cap.UISlots))
	for _, slot := range cap.UISlots {
		if !slot.IsValid() {
			return fmt.Errorf("sdk: unsupported ui slot capability %q", slot)
		}
		if _, dup := seenSlots[slot]; dup {
			return fmt.Errorf("sdk: duplicate ui slot capability %q", slot)
		}
		seenSlots[slot] = struct{}{}
	}

	for _, hook := range cap.Hooks {
		if strings.TrimSpace(hook) == "" {
			return fmt.Errorf("sdk: capability hook name must not be empty")
		}
	}
	for _, evt := range cap.Events {
		if strings.TrimSpace(evt) == "" {
			return fmt.Errorf("sdk: capability event name must not be empty")
		}
	}
	for _, wf := range cap.Workflows {
		if strings.TrimSpace(wf) == "" {
			return fmt.Errorf("sdk: capability workflow name must not be empty")
		}
	}
	for _, op := range cap.AgentOps {
		if strings.TrimSpace(op) == "" {
			return fmt.Errorf("sdk: capability agent_op name must not be empty")
		}
	}

	if cap.CgroupLimits != nil {
		cl := cap.CgroupLimits
		if cl.CPUQuotaPercent < 0 || cl.MemoryMaxMB < 0 || cl.TasksMax < 0 || cl.IOReadBPS < 0 || cl.IOWriteBPS < 0 {
			return fmt.Errorf("sdk: cgroup limits must be non-negative")
		}
	}
	return nil
}

// ValidateCapabilityRoutePattern checks a route entry in CapabilitySpec.Routes ("/path" or "METHOD /path").
func ValidateCapabilityRoutePattern(entry string) error {
	trimmed := strings.TrimSpace(entry)
	if trimmed == "" {
		return fmt.Errorf("sdk: capability route pattern must not be empty")
	}
	pathPart := trimmed
	if method, rest, hasSpace := strings.Cut(trimmed, " "); hasSpace {
		if !isValidHTTPMethod(method) {
			return fmt.Errorf("sdk: invalid capability route HTTP method %q", method)
		}
		pathPart = strings.TrimSpace(rest)
	}
	return ValidateRoutePath(pathPart)
}

// ValidateRoutePath checks that an addon-relative route path is safe and free of traversal.
func ValidateRoutePath(p string) error {
	if p == "" || !strings.HasPrefix(p, "/") {
		return fmt.Errorf("sdk: route path %q must start with '/'", p)
	}
	if strings.ContainsAny(p, "?#\\\r\n\t ") {
		return fmt.Errorf("sdk: route path %q contains forbidden characters", p)
	}
	if strings.Contains(p, "//") {
		return fmt.Errorf("sdk: route path %q must not contain '//'", p)
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] == 0x7f {
			return fmt.Errorf("sdk: route path %q contains control characters", p)
		}
	}
	segments := strings.Split(p[1:], "/")
	for _, seg := range segments {
		if seg == "." || seg == ".." {
			return fmt.Errorf("sdk: route path %q must not contain dot traversal segments", p)
		}
	}
	// Reserved lifecycle endpoints under /api/v1/addons/{id}/{enable,disable}.
	if p == "/enable" || p == "/disable" {
		return fmt.Errorf("sdk: route path %q is reserved by addon lifecycle API", p)
	}
	return nil
}

// ValidateCachePolicy enforces fail-closed no-store defaults and strict two-tier caching invariants.
func ValidateCachePolicy(addonID, method string, p CachePolicy) error {
	mode := p.EffectiveMode()
	switch mode {
	case CachePolicyNoStore:
		return nil
	case CachePolicyTwoTier:
		upperMethod := strings.ToUpper(strings.TrimSpace(method))
		if upperMethod != http.MethodGet && upperMethod != http.MethodHead {
			return fmt.Errorf("sdk: cache_policy two_tier is only permitted on GET/HEAD routes, got %q", method)
		}
		if !p.ImmutableSnapshot {
			return fmt.Errorf("sdk: cache_policy two_tier requires immutable_snapshot=true")
		}
		if err := validateVersionedCacheKeyPrefix(addonID, p.KeyPrefix); err != nil {
			return err
		}
		if p.HitTTL <= 0 {
			return fmt.Errorf("sdk: cache_policy two_tier requires positive hit_ttl")
		}
		if p.MissTTL <= 0 {
			return fmt.Errorf("sdk: cache_policy two_tier requires positive miss_ttl")
		}
		if p.MissTTL > p.HitTTL {
			return fmt.Errorf("sdk: cache_policy miss_ttl (%s) must not exceed hit_ttl (%s)", p.MissTTL, p.HitTTL)
		}
		if p.L1TTL < 0 {
			return fmt.Errorf("sdk: cache_policy l1_ttl must not be negative")
		}
		if p.L1TTL > 0 && p.L1TTL > p.HitTTL {
			return fmt.Errorf("sdk: cache_policy l1_ttl (%s) must not exceed hit_ttl (%s)", p.L1TTL, p.HitTTL)
		}
		if p.HTTPMaxAgeSeconds < 0 {
			return fmt.Errorf("sdk: cache_policy http_max_age_seconds must not be negative")
		}
		if len(p.InvalidationTags) == 0 {
			return fmt.Errorf("sdk: cache_policy two_tier requires at least one invalidation tag")
		}
		requiredTagPrefix := "addon:" + addonID + ":"
		for _, tag := range p.InvalidationTags {
			if !strings.HasPrefix(tag, requiredTagPrefix) || len(tag) == len(requiredTagPrefix) {
				return fmt.Errorf("sdk: cache_policy invalidation tag %q must be scoped under %q", tag, requiredTagPrefix)
			}
			if strings.ContainsAny(tag, " \t\r\n") {
				return fmt.Errorf("sdk: cache_policy invalidation tag %q must not contain whitespace", tag)
			}
		}
		return nil
	default:
		return fmt.Errorf("sdk: unsupported cache_policy mode %q", p.Mode)
	}
}

func validateVersionedCacheKeyPrefix(addonID, keyPrefix string) error {
	expectedStart := "addon:" + addonID + ":"
	if !strings.HasPrefix(keyPrefix, expectedStart) {
		return fmt.Errorf("sdk: cache_policy key_prefix %q must start with %q", keyPrefix, expectedStart)
	}
	if strings.ContainsAny(keyPrefix, " \t\r\n") {
		return fmt.Errorf("sdk: cache_policy key_prefix %q must not contain whitespace", keyPrefix)
	}
	rest := strings.TrimPrefix(keyPrefix, expectedStart)
	// Must have <entity>:v<N>:... (at least entity + version + trailing colon)
	parts := strings.Split(rest, ":")
	if len(parts) < 3 {
		return fmt.Errorf("sdk: cache_policy key_prefix %q must match addon:%s:<entity>:v<N>:", keyPrefix, addonID)
	}
	if !entitySegRegexp.MatchString(parts[0]) {
		return fmt.Errorf("sdk: cache_policy key_prefix %q has invalid entity segment %q", keyPrefix, parts[0])
	}
	if !versionedSegRegexp.MatchString(parts[1]) {
		return fmt.Errorf("sdk: cache_policy key_prefix %q must include a version segment v<N> (got %q)", keyPrefix, parts[1])
	}
	return nil
}

// ValidateRouteSpec validates a single addon HTTP RouteSpec.
func ValidateRouteSpec(addonID string, r RouteSpec) error {
	method := strings.ToUpper(strings.TrimSpace(r.Method))
	if !isValidHTTPMethod(method) {
		return fmt.Errorf("sdk: invalid route method %q", r.Method)
	}
	if err := ValidateRoutePath(r.Path); err != nil {
		return err
	}
	if r.RequiredPermission != "" && !IsValidPermission(r.RequiredPermission) {
		return fmt.Errorf("sdk: invalid route required_permission %q", r.RequiredPermission)
	}
	if r.Handler == nil {
		return fmt.Errorf("sdk: route %s %s has nil handler", method, r.Path)
	}
	return ValidateCachePolicy(addonID, method, r.CachePolicy)
}

// ValidateUISlotContribution validates a UI extension slot entry and rejects unsafe URL schemes.
func ValidateUISlotContribution(c UISlotContribution) error {
	if !c.Slot.IsValid() {
		return fmt.Errorf("sdk: ui slot %q is not one of the 8 supported slots", c.Slot)
	}
	if strings.TrimSpace(c.ID) == "" {
		return fmt.Errorf("sdk: ui slot contribution id must not be empty")
	}
	if strings.TrimSpace(c.Title) == "" {
		return fmt.Errorf("sdk: ui slot contribution %q title must not be empty", c.ID)
	}
	if c.RequiredPermission != "" && !IsValidPermission(c.RequiredPermission) {
		return fmt.Errorf("sdk: ui slot contribution %q has invalid required_permission %q", c.ID, c.RequiredPermission)
	}
	hasURL := strings.TrimSpace(c.EntryURL) != ""
	hasSchema := len(c.Schema) > 0
	if !hasURL && !hasSchema {
		return fmt.Errorf("sdk: ui slot contribution %q must specify entry_url or declarative schema", c.ID)
	}
	if hasURL {
		if err := validateSafeEntryURL(c.EntryURL); err != nil {
			return fmt.Errorf("sdk: ui slot contribution %q: %w", c.ID, err)
		}
	}
	if hasSchema {
		if _, err := json.Marshal(c.Schema); err != nil {
			return fmt.Errorf("sdk: ui slot contribution %q schema is not JSON-serializable: %w", c.ID, err)
		}
	}
	return nil
}

func validateSafeEntryURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "/") && !strings.HasPrefix(trimmed, "//") {
		if strings.Contains(trimmed, "..") {
			return fmt.Errorf("entry_url %q must not contain '..'", raw)
		}
		return nil
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("invalid entry_url %q: %w", raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" {
		return fmt.Errorf("entry_url %q must be a relative path starting with '/' or an https:// URL", raw)
	}
	if strings.TrimSpace(u.Host) == "" {
		return fmt.Errorf("entry_url %q missing host", raw)
	}
	return nil
}

// ValidateSyncHookSpec validates a synchronous lifecycle hook registration.
func ValidateSyncHookSpec(h SyncHookSpec) error {
	if strings.TrimSpace(h.Name) == "" {
		return fmt.Errorf("sdk: sync hook name must not be empty")
	}
	if h.Timeout < 0 {
		return fmt.Errorf("sdk: sync hook %q timeout must not be negative", h.Name)
	}
	if !h.FailurePolicy.IsValid() {
		return fmt.Errorf("sdk: sync hook %q has invalid failure_policy %q", h.Name, h.FailurePolicy)
	}
	if h.Handler == nil {
		return fmt.Errorf("sdk: sync hook %q has nil handler", h.Name)
	}
	return nil
}

func isValidHTTPMethod(m string) bool {
	switch strings.ToUpper(strings.TrimSpace(m)) {
	case http.MethodGet,
		http.MethodHead,
		http.MethodPost,
		http.MethodPut,
		http.MethodPatch,
		http.MethodDelete,
		http.MethodOptions:
		return true
	default:
		return false
	}
}
