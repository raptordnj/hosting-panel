package nodes

import (
	"errors"
	"fmt"
	"time"
)

// PermissionNodesManage is the platform permission required to enroll, remove,
// or view cross-tenant host drift for cluster nodes (held by global_admin).
const PermissionNodesManage = "nodes:manage"

var (
	ErrForbidden      = errors.New("nodes: forbidden")
	ErrNotFound       = errors.New("nodes: node not found")
	ErrAlreadyExists  = errors.New("nodes: node already exists")
	ErrInvalidRole    = errors.New("nodes: invalid node role")
	ErrInvalidInput   = errors.New("nodes: invalid input")
	ErrInvalidAddress = errors.New("nodes: invalid node address")
	ErrInvalidCA      = errors.New("nodes: invalid certificate authority")
)

// NodeRole defines what workload stages a managed Linux node is permitted to execute.
type NodeRole string

const (
	RoleBuild   NodeRole = "build"
	RoleRuntime NodeRole = "runtime"
	RoleBoth    NodeRole = "both"
)

// Valid reports whether r is one of the recognized NodeRole values.
func (r NodeRole) Valid() bool {
	switch r {
	case RoleBuild, RoleRuntime, RoleBoth:
		return true
	default:
		return false
	}
}

// ValidateRole validates that r is an explicit supported NodeRole.
func ValidateRole(r NodeRole) error {
	if !r.Valid() {
		return fmt.Errorf("%w: %q", ErrInvalidRole, r)
	}
	return nil
}

// NodeStatus represents the operational health state of an enrolled node.
type NodeStatus string

const (
	StatusPending  NodeStatus = "pending"
	StatusOnline   NodeStatus = "online"
	StatusOffline  NodeStatus = "offline"
	StatusDegraded NodeStatus = "degraded"
)

// Valid reports whether s is a recognized NodeStatus value.
func (s NodeStatus) Valid() bool {
	switch s {
	case StatusPending, StatusOnline, StatusOffline, StatusDegraded:
		return true
	default:
		return false
	}
}

// OSInfo is an immutable snapshot of host OS, kernel, and hardware telemetry.
type OSInfo struct {
	Hostname         string `json:"hostname"`
	OSID             string `json:"os_id"`
	OSVersionID      string `json:"os_version_id"`
	OSPrettyName     string `json:"os_pretty_name"`
	Arch             string `json:"arch"`
	KernelVersion    string `json:"kernel_version"`
	SELinuxMode      string `json:"selinux_mode"`
	CgroupVersion    int32  `json:"cgroup_version"`
	CPUCores         int32  `json:"cpu_cores"`
	MemoryTotalBytes int64  `json:"memory_total_bytes"`
	DiskTotalBytes   int64  `json:"disk_total_bytes"`
	DiskFreeBytes    int64  `json:"disk_free_bytes"`
	AgentVersion     string `json:"agent_version"`
}

// NodeInfo is an immutable snapshot describing an enrolled hosting node.
// All fields are pure Go value types so cached snapshots are safe for zero-copy L1 reads.
type NodeInfo struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	Address         string     `json:"address"`
	Role            NodeRole   `json:"role"`
	Status          NodeStatus `json:"status"`
	OSInfo          OSInfo     `json:"os_info"`
	CertSerial      string     `json:"cert_serial"`
	CertFingerprint string     `json:"cert_fingerprint"`
	CertExpiresAt   time.Time  `json:"cert_expires_at"`
	LastHeartbeatAt time.Time  `json:"last_heartbeat_at"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// EnrollmentBundle is returned once on node enrollment and carries the minted
// mTLS leaf certificate, private key, and platform CA certificate in PEM format.
type EnrollmentBundle struct {
	Node         NodeInfo  `json:"node"`
	CertPEM      string    `json:"cert_pem"`
	KeyPEM       string    `json:"key_pem"`
	CACertPEM    string    `json:"ca_cert_pem"`
	SerialNumber string    `json:"serial_number"`
	Fingerprint  string    `json:"fingerprint"`
	NotBefore    time.Time `json:"not_before"`
	NotAfter     time.Time `json:"not_after"`
}

// DriftKind classifies a configuration or filesystem drift observation.
type DriftKind string

const (
	DriftKindChecksumMismatch DriftKind = "CHECKSUM_MISMATCH"
	DriftKindPermissionDrift  DriftKind = "PERMISSION_DRIFT"
	DriftKindMissingFile      DriftKind = "MISSING_FILE"
	DriftKindUnitStateDrift   DriftKind = "UNIT_STATE_DRIFT"
)

// Valid reports whether k is a recognized DriftKind.
func (k DriftKind) Valid() bool {
	switch k {
	case DriftKindChecksumMismatch, DriftKindPermissionDrift, DriftKindMissingFile, DriftKindUnitStateDrift:
		return true
	default:
		return false
	}
}

// DriftItem describes a single tampered or diverged platform-managed host asset.
type DriftItem struct {
	AssetType     string    `json:"asset_type"`
	Path          string    `json:"path"`
	DriftKind     DriftKind `json:"drift_kind"`
	ExpectedValue string    `json:"expected_value"`
	ActualValue   string    `json:"actual_value"`
	Detail        string    `json:"detail,omitempty"`
}

// DriftReport records the outcome of a drift reconciliation check on a node.
type DriftReport struct {
	ID         string      `json:"id"`
	NodeID     string      `json:"node_id"`
	AppID      string      `json:"app_id,omitempty"`
	Drifted    bool        `json:"drifted"`
	Items      []DriftItem `json:"items"`
	CheckedAt  time.Time   `json:"checked_at"`
	RecordedAt time.Time   `json:"recorded_at"`
}

// Clone returns a deep copy of DriftReport so callers cannot mutate backing slices.
func (r DriftReport) Clone() DriftReport {
	out := r
	if len(r.Items) > 0 {
		out.Items = make([]DriftItem, len(r.Items))
		copy(out.Items, r.Items)
	} else {
		out.Items = nil
	}
	return out
}

// EnrollNodeRequest carries the parameters required to register a new node and mint its mTLS certificate.
type EnrollNodeRequest struct {
	Name         string        `json:"name"`
	Address      string        `json:"address"`
	Role         NodeRole      `json:"role"`
	DNSNames     []string      `json:"dns_names,omitempty"`
	IPAddresses  []string      `json:"ip_addresses,omitempty"`
	OSInfo       OSInfo        `json:"os_info,omitempty"`
	CertValidity time.Duration `json:"cert_validity,omitempty"`
}

// HeartbeatRequest carries periodic health and host telemetry reported by a node agent.
type HeartbeatRequest struct {
	OSInfo    OSInfo     `json:"os_info"`
	Status    NodeStatus `json:"status,omitempty"`
	Timestamp time.Time  `json:"timestamp,omitempty"`
}

// RecordDriftRequest carries the result of a managed-asset drift check from a node agent.
type RecordDriftRequest struct {
	AppID     string      `json:"app_id,omitempty"`
	Drifted   bool        `json:"drifted"`
	Items     []DriftItem `json:"items,omitempty"`
	CheckedAt time.Time   `json:"checked_at,omitempty"`
}
