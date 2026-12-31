package tenancy

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
)

// ScopeType defines one of the four explicit hierarchical tenancy RBAC scopes.
type ScopeType string

const (
	ScopeGlobal      ScopeType = "global"
	ScopeZoneCascade ScopeType = "zone_cascade"
	ScopeZoneOnly    ScopeType = "zone_only"
	ScopeSubzoneOnly ScopeType = "subzone_only"
)

// IsValid reports whether s is a recognized ScopeType.
func (s ScopeType) IsValid() bool {
	switch s {
	case ScopeGlobal, ScopeZoneCascade, ScopeZoneOnly, ScopeSubzoneOnly:
		return true
	default:
		return false
	}
}

// Role defines a platform or scoped tenant RBAC role.
type Role string

const (
	RoleGlobalAdmin   Role = "global_admin"
	RoleGlobalAuditor Role = "global_auditor"
	RoleOwner         Role = "owner"
	RoleOperator      Role = "operator"
	RoleViewer        Role = "viewer"
)

// IsValid reports whether r is a recognized Role.
func (r Role) IsValid() bool {
	switch r {
	case RoleGlobalAdmin, RoleGlobalAuditor, RoleOwner, RoleOperator, RoleViewer:
		return true
	default:
		return false
	}
}

// IsGlobal reports whether r is a global-only role.
func (r Role) IsGlobal() bool {
	return r == RoleGlobalAdmin || r == RoleGlobalAuditor
}

// IsScoped reports whether r is a Zone/Subzone scoped role.
func (r Role) IsScoped() bool {
	return r == RoleOwner || r == RoleOperator || r == RoleViewer
}

// Permission represents an atomic authorization capability evaluated by Authorizer.
type Permission string

const (
	PermAppsRead       Permission = "apps:read"
	PermAppsWrite      Permission = "apps:write"
	PermAppsDeploy     Permission = "apps:deploy"
	PermAppsLifecycle  Permission = "apps:lifecycle"
	PermSecretsRead    Permission = "secrets:read"
	PermSecretsWrite   Permission = "secrets:write"
	PermLogsRead       Permission = "logs:read"
	PermSubzonesManage Permission = "subzones:manage"
	PermMembersManage  Permission = "members:manage"
	PermNodesManage    Permission = "nodes:manage"
	PermRuntimesManage Permission = "runtimes:manage"
	PermZonesManage    Permission = "zones:manage"
	PermAddonsManage   Permission = "addons:manage"
)

// isBuiltIn reports whether p is one of the core built-in permissions.
func (p Permission) isBuiltIn() bool {
	switch p {
	case PermAppsRead,
		PermAppsWrite,
		PermAppsDeploy,
		PermAppsLifecycle,
		PermSecretsRead,
		PermSecretsWrite,
		PermLogsRead,
		PermSubzonesManage,
		PermMembersManage,
		PermNodesManage,
		PermRuntimesManage,
		PermZonesManage,
		PermAddonsManage:
		return true
	default:
		return false
	}
}

// IsValid reports whether p is a recognized built-in or dynamically registered Permission.
func (p Permission) IsValid() bool {
	if p.isBuiltIn() {
		return true
	}
	return isDynamicPermission(p)
}

// Status represents the operational lifecycle status of a Zone or Subzone.
type Status string

const (
	StatusActive    Status = "active"
	StatusSuspended Status = "suspended"
)

// IsValid reports whether s is a recognized Zone/Subzone status.
func (s Status) IsValid() bool {
	return s == StatusActive || s == StatusSuspended
}

// Sentinel domain errors returned by the tenancy module.
var (
	ErrNotFound         = errors.New("tenancy: resource not found")
	ErrForbidden        = errors.New("tenancy: forbidden")
	ErrUnauthorized     = errors.New("tenancy: unauthorized")
	ErrConflict         = errors.New("tenancy: resource conflict")
	ErrInvalidInput     = errors.New("tenancy: invalid input")
	ErrQuotaExceeded    = errors.New("tenancy: quota exceeded")
	ErrDomainOutOfScope = errors.New("tenancy: domain out of scope")
)

// Deterministic versioned cache keys & tags (Design Spec §6.3).
func GrantsCacheKey(userID string) string     { return "tenancy:grants:v1:user:" + userID }
func ZoneCacheKey(zoneID string) string       { return "tenancy:zone:v1:" + zoneID }
func SubzoneCacheKey(subzoneID string) string { return "tenancy:subzone:v1:" + subzoneID }

func GrantsTagUser(userID string) string { return "tenancy:grants:user:" + userID }
func ZoneTag(zoneID string) string       { return "tenancy:zone:" + zoneID }
func SubzoneTag(subzoneID string) string { return "tenancy:subzone:" + subzoneID }

// Quota defines compute, storage, and application capacity limits for a Zone or Subzone.
type Quota struct {
	MaxApps       int64 `json:"max_apps"`
	CPUMillicores int64 `json:"cpu_millicores"`
	MemoryMB      int64 `json:"memory_mb"`
	DiskGB        int64 `json:"disk_gb"`
}

// Validate rejects any negative quota dimension.
func (q Quota) Validate() error {
	if q.MaxApps < 0 || q.CPUMillicores < 0 || q.MemoryMB < 0 || q.DiskGB < 0 {
		return fmt.Errorf("%w: quota dimensions must be non-negative", ErrInvalidInput)
	}
	return nil
}

func addInt64Checked(a, b int64) (int64, bool) {
	if b > 0 && a > math.MaxInt64-b {
		return 0, false
	}
	if b < 0 && a < math.MinInt64-b {
		return 0, false
	}
	return a + b, true
}

// AddChecked returns q + other, reporting false if any dimension overflows int64.
func (q Quota) AddChecked(other Quota) (Quota, bool) {
	maxApps, ok1 := addInt64Checked(q.MaxApps, other.MaxApps)
	cpu, ok2 := addInt64Checked(q.CPUMillicores, other.CPUMillicores)
	mem, ok3 := addInt64Checked(q.MemoryMB, other.MemoryMB)
	disk, ok4 := addInt64Checked(q.DiskGB, other.DiskGB)
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return Quota{}, false
	}
	return Quota{
		MaxApps:       maxApps,
		CPUMillicores: cpu,
		MemoryMB:      mem,
		DiskGB:        disk,
	}, true
}

// SubClamped subtracts other from q, clamping each dimension at zero.
func (q Quota) SubClamped(other Quota) Quota {
	clamp := func(v int64) int64 {
		if v < 0 {
			return 0
		}
		return v
	}
	return Quota{
		MaxApps:       clamp(q.MaxApps - other.MaxApps),
		CPUMillicores: clamp(q.CPUMillicores - other.CPUMillicores),
		MemoryMB:      clamp(q.MemoryMB - other.MemoryMB),
		DiskGB:        clamp(q.DiskGB - other.DiskGB),
	}
}

// FitsWithin reports whether every dimension of q is <= the corresponding dimension of limit.
func (q Quota) FitsWithin(limit Quota) bool {
	return q.MaxApps <= limit.MaxApps &&
		q.CPUMillicores <= limit.CPUMillicores &&
		q.MemoryMB <= limit.MemoryMB &&
		q.DiskGB <= limit.DiskGB
}

// Zone is a top-level tenancy boundary owning allowed domains, quotas, and node assignments.
type Zone struct {
	ID              string    `json:"id"`
	Slug            string    `json:"slug"`
	Name            string    `json:"name"`
	Status          Status    `json:"status"`
	AllowedDomains  []string  `json:"allowed_domains,omitempty"`
	Quota           Quota     `json:"quota"`
	AssignedNodeIDs []string  `json:"assigned_node_ids,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// Clone returns a deep copy of z so cached or stored Zone objects cannot be mutated externally.
func (z Zone) Clone() Zone {
	out := z
	if len(z.AllowedDomains) > 0 {
		out.AllowedDomains = slices.Clone(z.AllowedDomains)
	} else {
		out.AllowedDomains = nil
	}
	if len(z.AssignedNodeIDs) > 0 {
		out.AssignedNodeIDs = slices.Clone(z.AssignedNodeIDs)
	} else {
		out.AssignedNodeIDs = nil
	}
	return out
}

// Subzone is a child tenancy partition nested strictly under one parent Zone with hard-reserved quota.
type Subzone struct {
	ID             string    `json:"id"`
	ZoneID         string    `json:"zone_id"`
	Slug           string    `json:"slug"`
	Name           string    `json:"name"`
	Status         Status    `json:"status"`
	AllowedDomains []string  `json:"allowed_domains,omitempty"`
	Quota          Quota     `json:"quota"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// Clone returns a deep copy of s.
func (s Subzone) Clone() Subzone {
	out := s
	if len(s.AllowedDomains) > 0 {
		out.AllowedDomains = slices.Clone(s.AllowedDomains)
	} else {
		out.AllowedDomains = nil
	}
	return out
}

// RoleBinding grants a user a specific Role within one of the four explicit RBAC scopes.
type RoleBinding struct {
	ID        string    `json:"id"`
	UserID    string    `json:"user_id"`
	ScopeType ScopeType `json:"scope_type"`
	ZoneID    *string   `json:"zone_id,omitempty"`
	SubzoneID *string   `json:"subzone_id,omitempty"`
	Role      Role      `json:"role"`
	CreatedAt time.Time `json:"created_at"`
}

func cloneStringPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// Clone returns a deep copy of b with freshly allocated string pointers.
func (b RoleBinding) Clone() RoleBinding {
	out := b
	out.ZoneID = cloneStringPtr(b.ZoneID)
	out.SubzoneID = cloneStringPtr(b.SubzoneID)
	return out
}

// ValidateRoleBinding enforces the exact 4-scope & role invariants (mirroring the SQL CHECK constraint).
func ValidateRoleBinding(b RoleBinding) error {
	if strings.TrimSpace(b.UserID) == "" {
		return fmt.Errorf("%w: user_id is required", ErrInvalidInput)
	}
	if !b.ScopeType.IsValid() {
		return fmt.Errorf("%w: invalid scope_type %q", ErrInvalidInput, b.ScopeType)
	}
	if !b.Role.IsValid() {
		return fmt.Errorf("%w: invalid role %q", ErrInvalidInput, b.Role)
	}

	hasZone := b.ZoneID != nil && strings.TrimSpace(*b.ZoneID) != ""
	hasSubzone := b.SubzoneID != nil && strings.TrimSpace(*b.SubzoneID) != ""
	if b.ZoneID != nil && !hasZone {
		return fmt.Errorf("%w: zone_id must not be empty when provided", ErrInvalidInput)
	}
	if b.SubzoneID != nil && !hasSubzone {
		return fmt.Errorf("%w: subzone_id must not be empty when provided", ErrInvalidInput)
	}

	switch b.ScopeType {
	case ScopeGlobal:
		if hasZone || hasSubzone {
			return fmt.Errorf("%w: global binding must have null zone_id and subzone_id", ErrInvalidInput)
		}
		if !b.Role.IsGlobal() {
			return fmt.Errorf("%w: global scope requires a global role (global_admin or global_auditor)", ErrInvalidInput)
		}
	case ScopeZoneCascade, ScopeZoneOnly:
		if !hasZone || hasSubzone {
			return fmt.Errorf("%w: %s binding requires non-empty zone_id and null subzone_id", ErrInvalidInput, b.ScopeType)
		}
		if !b.Role.IsScoped() {
			return fmt.Errorf("%w: %s scope requires a scoped role (owner, operator, or viewer)", ErrInvalidInput, b.ScopeType)
		}
	case ScopeSubzoneOnly:
		if !hasZone || !hasSubzone {
			return fmt.Errorf("%w: subzone_only binding requires non-empty zone_id and subzone_id", ErrInvalidInput)
		}
		if !b.Role.IsScoped() {
			return fmt.Errorf("%w: subzone_only scope requires a scoped role (owner, operator, or viewer)", ErrInvalidInput)
		}
	default:
		return fmt.Errorf("%w: unsupported scope_type %q", ErrInvalidInput, b.ScopeType)
	}
	return nil
}

// authzBinding is an internal, pointer-free value representation stored inside AuthzSnapshot.
type authzBinding struct {
	id        string
	scopeType ScopeType
	zoneID    string
	subzoneID string
	role      Role
	createdAt time.Time
}

func (b authzBinding) toRoleBinding(userID string) RoleBinding {
	rb := RoleBinding{
		ID:        b.id,
		UserID:    userID,
		ScopeType: b.scopeType,
		Role:      b.role,
		CreatedAt: b.createdAt,
	}
	if b.zoneID != "" {
		z := b.zoneID
		rb.ZoneID = &z
	}
	if b.subzoneID != "" {
		s := b.subzoneID
		rb.SubzoneID = &s
	}
	return rb
}

// AuthzSnapshot is a deeply immutable, zero-copy L1-safe snapshot of a user's effective RBAC grants.
// All fields are unexported and defensively copied at construction time; read-only accessors never
// expose internal backing storage.
type AuthzSnapshot struct {
	userID          string
	isGlobalAdmin   bool
	isGlobalAuditor bool
	bindings        []authzBinding
}

// NewAuthzSnapshot constructs an immutable AuthzSnapshot by defensively copying valid bindings.
// Structurally invalid bindings are dropped fail-closed so corrupted data can never grant access.
func NewAuthzSnapshot(userID string, bindings []RoleBinding) AuthzSnapshot {
	snap := AuthzSnapshot{
		userID: userID,
	}
	if len(bindings) == 0 {
		return snap
	}

	copied := make([]authzBinding, 0, len(bindings))
	for _, b := range bindings {
		check := b
		if check.UserID == "" {
			check.UserID = userID
		}
		if err := ValidateRoleBinding(check); err != nil {
			// Fail closed: silently drop malformed/corrupted bindings rather than trusting them.
			continue
		}
		var zid, sid string
		if b.ZoneID != nil {
			zid = *b.ZoneID
		}
		if b.SubzoneID != nil {
			sid = *b.SubzoneID
		}
		ab := authzBinding{
			id:        b.ID,
			scopeType: b.ScopeType,
			zoneID:    zid,
			subzoneID: sid,
			role:      b.Role,
			createdAt: b.CreatedAt,
		}
		if ab.scopeType == ScopeGlobal && ab.role == RoleGlobalAdmin {
			snap.isGlobalAdmin = true
		}
		if ab.scopeType == ScopeGlobal && ab.role == RoleGlobalAuditor {
			snap.isGlobalAuditor = true
		}
		copied = append(copied, ab)
	}
	if len(copied) > 0 {
		snap.bindings = copied
	}
	return snap
}

// UserID returns the user ID represented by this snapshot.
func (s AuthzSnapshot) UserID() string { return s.userID }

// IsGlobalAdmin reports whether the snapshot contains a valid global_admin binding.
func (s AuthzSnapshot) IsGlobalAdmin() bool { return s.isGlobalAdmin }

// IsGlobalAuditor reports whether the snapshot contains a valid global_auditor binding.
func (s AuthzSnapshot) IsGlobalAuditor() bool { return s.isGlobalAuditor }

// Len returns the number of valid bindings in this snapshot.
func (s AuthzSnapshot) Len() int { return len(s.bindings) }

// BindingAt returns a defensive copy of the i-th binding.
func (s AuthzSnapshot) BindingAt(i int) RoleBinding {
	return s.bindings[i].toRoleBinding(s.userID)
}

// Bindings returns a fresh defensive copy of all bindings in this snapshot.
func (s AuthzSnapshot) Bindings() []RoleBinding {
	if len(s.bindings) == 0 {
		return nil
	}
	out := make([]RoleBinding, len(s.bindings))
	for i, b := range s.bindings {
		out[i] = b.toRoleBinding(s.userID)
	}
	return out
}

func (s AuthzSnapshot) forEachBinding(fn func(authzBinding) bool) {
	for _, b := range s.bindings {
		if !fn(b) {
			return
		}
	}
}

type authzSnapshotWire struct {
	UserID   string        `json:"user_id"`
	Bindings []RoleBinding `json:"bindings,omitempty"`
}

// MarshalJSON encodes AuthzSnapshot for L2 distributed cache serialization without exposing mutable fields.
func (s AuthzSnapshot) MarshalJSON() ([]byte, error) {
	wire := authzSnapshotWire{
		UserID:   s.userID,
		Bindings: s.Bindings(),
	}
	return json.Marshal(wire)
}

// UnmarshalJSON decodes an AuthzSnapshot wire representation and re-validates all bindings fail-closed.
func (s *AuthzSnapshot) UnmarshalJSON(data []byte) error {
	var wire authzSnapshotWire
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	*s = NewAuthzSnapshot(wire.UserID, wire.Bindings)
	return nil
}

// ScopeFilter expresses fail-closed visibility predicates suitable for SQL WHERE clauses.
type ScopeFilter struct {
	AllAccess      bool
	ZoneCascadeIDs []string
	ZoneOnlyIDs    []string
	SubzoneOnlyIDs []string
}

// IsEmpty reports whether the filter denies visibility to all resources.
func (f ScopeFilter) IsEmpty() bool {
	return !f.AllAccess && len(f.ZoneCascadeIDs) == 0 && len(f.ZoneOnlyIDs) == 0 && len(f.SubzoneOnlyIDs) == 0
}

// MatchesZone reports whether a Zone (direct zone-level visibility) is visible under f.
// Note: subzone_only grants do NOT confer visibility into parent Zone settings.
func (f ScopeFilter) MatchesZone(zoneID string) bool {
	if zoneID == "" {
		return false
	}
	if f.AllAccess {
		return true
	}
	return slices.Contains(f.ZoneCascadeIDs, zoneID) || slices.Contains(f.ZoneOnlyIDs, zoneID)
}

// MatchesSubzone reports whether a specific Subzone belonging to zoneID is visible under f.
// Note: zone_only grants do NOT confer visibility into child Subzones.
func (f ScopeFilter) MatchesSubzone(zoneID, subzoneID string) bool {
	if zoneID == "" || subzoneID == "" {
		return false
	}
	if f.AllAccess {
		return true
	}
	return slices.Contains(f.ZoneCascadeIDs, zoneID) || slices.Contains(f.SubzoneOnlyIDs, subzoneID)
}

// MatchesResource reports whether a resource scoped to (zoneID, subzoneID) is visible under f.
func (f ScopeFilter) MatchesResource(zoneID string, subzoneID *string) bool {
	if zoneID == "" {
		return false
	}
	if subzoneID != nil && strings.TrimSpace(*subzoneID) == "" {
		return false
	}
	if f.AllAccess {
		return true
	}
	if slices.Contains(f.ZoneCascadeIDs, zoneID) {
		return true
	}
	if subzoneID == nil {
		return slices.Contains(f.ZoneOnlyIDs, zoneID)
	}
	return slices.Contains(f.SubzoneOnlyIDs, *subzoneID)
}

// RoleBindingFilter constrains ListRoleBindings queries.
type RoleBindingFilter struct {
	UserID    string
	ZoneID    string
	SubzoneID string
}
