package workflows

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Domain errors returned by the workflows facade module.
var (
	ErrNotFound      = errors.New("workflows: not found")
	ErrForbidden     = errors.New("workflows: forbidden")
	ErrInvalidInput  = errors.New("workflows: invalid input")
	ErrConflict      = errors.New("workflows: conflict")
	ErrEnqueueFailed = errors.New("workflows: post-commit enqueue failed")
)

// Durable Valkey Stream name on QUEUE_REDIS_URL consumed by cmd/orchestrator.
const WorkflowStreamName = "panel:workflows:v1"

// Permission constants checked against the narrow Authorizer interface.
const (
	PermWorkflowsRead  = "workflows:read"
	PermWorkflowsWrite = "workflows:write"
	PermWorkflowsAdmin = "workflows:admin"
)

// WorkflowKind identifies the operational workflow executed asynchronously by cmd/orchestrator.
type WorkflowKind string

const (
	KindDeployApp          WorkflowKind = "DEPLOY_APP"
	KindRollbackApp        WorkflowKind = "ROLLBACK_APP"
	KindInstallRuntime     WorkflowKind = "INSTALL_RUNTIME"
	KindUpgradeRuntime     WorkflowKind = "UPGRADE_RUNTIME"
	KindUninstallRuntime   WorkflowKind = "UNINSTALL_RUNTIME"
	KindReconcileNodeDrift WorkflowKind = "RECONCILE_NODE_DRIFT"
)

// WorkflowStatus tracks the lifecycle state of a durable workflow record.
type WorkflowStatus string

const (
	StatusPending      WorkflowStatus = "PENDING"
	StatusRunning      WorkflowStatus = "RUNNING"
	StatusSucceeded    WorkflowStatus = "SUCCEEDED"
	StatusFailed       WorkflowStatus = "FAILED"
	StatusRolledBack   WorkflowStatus = "ROLLED_BACK"
	StatusDeadLettered WorkflowStatus = "DEAD_LETTERED"
)

// Workflow is a durable operational command stored in PostgreSQL and dispatched post-commit
// to QUEUE_REDIS_URL (panel:workflows:v1).
type Workflow struct {
	ID             string          `json:"id"`
	Kind           WorkflowKind    `json:"kind"`
	Status         WorkflowStatus  `json:"status"`
	IdempotencyKey string          `json:"idempotency_key"`
	AppID          string          `json:"app_id,omitempty"`
	NodeID         string          `json:"node_id,omitempty"`
	ZoneID         string          `json:"zone_id,omitempty"`
	SubzoneID      *string         `json:"subzone_id,omitempty"`
	SubmittedBy    string          `json:"submitted_by"`
	Payload        json.RawMessage `json:"payload,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
}

// Clone returns a deep copy of Workflow.
func (w Workflow) Clone() Workflow {
	out := w
	if w.SubzoneID != nil {
		s := *w.SubzoneID
		out.SubzoneID = &s
	}
	if len(w.Payload) > 0 {
		out.Payload = make(json.RawMessage, len(w.Payload))
		copy(out.Payload, w.Payload)
	}
	return out
}

// WorkflowEnvelope is the JSON message published to panel:workflows:v1 post-commit.
type WorkflowEnvelope struct {
	WorkflowID     string       `json:"workflow_id"`
	Kind           WorkflowKind `json:"kind"`
	IdempotencyKey string       `json:"idempotency_key"`
	AppID          string       `json:"app_id,omitempty"`
	NodeID         string       `json:"node_id,omitempty"`
	ZoneID         string       `json:"zone_id,omitempty"`
	SubzoneID      *string      `json:"subzone_id,omitempty"`
	SubmittedBy    string       `json:"submitted_by"`
	CreatedAt      time.Time    `json:"created_at"`
}

// ReadinessProbe optionally configures Stage 7 readiness probing for a deployment.
type ReadinessProbe struct {
	ProbeType             string            `json:"probe_type,omitempty"`
	URL                   string            `json:"url,omitempty"`
	Host                  string            `json:"host,omitempty"`
	Port                  int32             `json:"port,omitempty"`
	Path                  string            `json:"path,omitempty"`
	ExpectedStatusCode    int32             `json:"expected_status_code,omitempty"`
	ExpectedBodySubstring string            `json:"expected_body_substring,omitempty"`
	Command               []string          `json:"command,omitempty"`
	TimeoutMS             int32             `json:"timeout_ms,omitempty"`
	Headers               map[string]string `json:"headers,omitempty"`
}

// UnmarshalJSON accepts both string ("http", "tcp", "command", "PROBE_TYPE_TCP") and
// integer (agentv1.ProbeType enum) encodings for probe_type (or alias "type").
func (p *ReadinessProbe) UnmarshalJSON(data []byte) error {
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		return nil
	}
	type probeAlias struct {
		ProbeType             json.RawMessage   `json:"probe_type,omitempty"`
		Type                  json.RawMessage   `json:"type,omitempty"`
		URL                   string            `json:"url,omitempty"`
		Host                  string            `json:"host,omitempty"`
		Port                  int32             `json:"port,omitempty"`
		Path                  string            `json:"path,omitempty"`
		ExpectedStatusCode    int32             `json:"expected_status_code,omitempty"`
		ExpectedBodySubstring string            `json:"expected_body_substring,omitempty"`
		Command               []string          `json:"command,omitempty"`
		TimeoutMS             int32             `json:"timeout_ms,omitempty"`
		Headers               map[string]string `json:"headers,omitempty"`
	}
	var aux probeAlias
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	p.URL = aux.URL
	p.Host = aux.Host
	p.Port = aux.Port
	p.Path = aux.Path
	p.ExpectedStatusCode = aux.ExpectedStatusCode
	p.ExpectedBodySubstring = aux.ExpectedBodySubstring
	p.Command = aux.Command
	p.TimeoutMS = aux.TimeoutMS
	p.Headers = aux.Headers

	rawType := aux.ProbeType
	if len(rawType) == 0 || string(bytes.TrimSpace(rawType)) == "null" {
		rawType = aux.Type
	}
	if len(rawType) > 0 && string(bytes.TrimSpace(rawType)) != "null" {
		var s string
		if err := json.Unmarshal(rawType, &s); err == nil {
			p.ProbeType = strings.TrimSpace(s)
		} else {
			var n int32
			if err := json.Unmarshal(rawType, &n); err != nil {
				return fmt.Errorf("workflows: invalid readiness_probe.probe_type: %w", err)
			}
			switch n {
			case 0:
				p.ProbeType = ""
			case 1:
				p.ProbeType = "http"
			case 2:
				p.ProbeType = "tcp"
			case 3:
				p.ProbeType = "command"
			default:
				return fmt.Errorf("workflows: unknown readiness_probe.probe_type %d", n)
			}
		}
	}
	return nil
}

// DeployRequest submits an asynchronous DEPLOY_APP workflow.
type DeployRequest struct {
	IdempotencyKey        string          `json:"idempotency_key"`
	GitURL                string          `json:"git_url,omitempty"`
	GitRef                string          `json:"git_ref,omitempty"`
	CommitSHA             string          `json:"commit_sha,omitempty"`
	ArtifactBlobID        string          `json:"artifact_blob_id,omitempty"`
	ReleaseID             string          `json:"release_id,omitempty"`
	ExecStart             []string        `json:"exec_start,omitempty"`
	ReadinessProbe        *ReadinessProbe `json:"readiness_probe,omitempty"`
	SkipBuild             bool            `json:"skip_build,omitempty"`
	BuildCommand          []string        `json:"build_command,omitempty"`
	Port                  int32           `json:"port,omitempty"`
	AlternatePort         int32           `json:"alternate_port,omitempty"`
	ArtifactType          string          `json:"artifact_type,omitempty"`
	ArtifactSHA256        string          `json:"artifact_sha256,omitempty"`
	BinaryName            string          `json:"binary_name,omitempty"`
	MigrationPolicy       string          `json:"migration_policy,omitempty"`
	HasPendingMigrations  bool            `json:"has_pending_migrations,omitempty"`
	MigrationCommand      []string        `json:"migration_command,omitempty"`
	PromotedFromAppID     string          `json:"promoted_from_app_id,omitempty"`
	PromotedFromReleaseID string          `json:"promoted_from_release_id,omitempty"`
}

// StagingPromoteRequest submits a durable DEPLOY_APP workflow promoting a verified
// staging release artifact/commit SHA into the staging app's parent production app.
type StagingPromoteRequest struct {
	IdempotencyKey       string          `json:"idempotency_key"`
	ReleaseID            string          `json:"release_id,omitempty"`
	CommitSHA            string          `json:"commit_sha,omitempty"`
	ArtifactBlobID       string          `json:"artifact_blob_id,omitempty"`
	ArtifactSHA256       string          `json:"artifact_sha256,omitempty"`
	ArtifactType         string          `json:"artifact_type,omitempty"`
	BinaryName           string          `json:"binary_name,omitempty"`
	GitURL               string          `json:"git_url,omitempty"`
	GitRef               string          `json:"git_ref,omitempty"`
	ExecStart            []string        `json:"exec_start,omitempty"`
	ReadinessProbe       *ReadinessProbe `json:"readiness_probe,omitempty"`
	HasPendingMigrations bool            `json:"has_pending_migrations,omitempty"`
	MigrationCommand     []string        `json:"migration_command,omitempty"`
}

// RollbackRequest submits an asynchronous ROLLBACK_APP workflow.
type RollbackRequest struct {
	IdempotencyKey  string          `json:"idempotency_key"`
	TargetReleaseID string          `json:"target_release_id"`
	ExecStart       []string        `json:"exec_start,omitempty"`
	ReadinessProbe  *ReadinessProbe `json:"readiness_probe,omitempty"`
}

// NodeWorkflowRequest submits a global_admin host/runtime workflow
// (INSTALL_RUNTIME, UPGRADE_RUNTIME, UNINSTALL_RUNTIME, RECONCILE_NODE_DRIFT).
type NodeWorkflowRequest struct {
	Kind           WorkflowKind   `json:"kind"`
	NodeID         string         `json:"node_id"`
	IdempotencyKey string         `json:"idempotency_key"`
	Payload        map[string]any `json:"payload,omitempty"`
}

// AppScope is the narrow application scope metadata returned by AppLookup.
type AppScope struct {
	AppID           string
	ZoneID          string
	SubzoneID       *string
	TargetNodeID    string
	StagingOfAppID  *string
	ActiveReleaseID string
	MigrationPolicy string
}

// ReleaseInfo captures the verified active release metadata of an application
// used during one-click staging promotion.
type ReleaseInfo struct {
	ReleaseID      string
	CommitSHA      string
	ArtifactBlobID string
	ArtifactSHA256 string
}

// ReleaseLookup optionally resolves an application's active verified release.
type ReleaseLookup interface {
	GetActiveRelease(ctx context.Context, appID string) (ReleaseInfo, bool, error)
}

// SubzoneRef uniquely identifies a Subzone within its parent Zone.
type SubzoneRef struct {
	ZoneID    string
	SubzoneID string
}

// ScopeFilter describes the caller's authorized 4-scope RBAC visibility.
type ScopeFilter struct {
	All            bool
	ZoneCascadeIDs []string
	ZoneOnlyIDs    []string
	SubzoneOnly    []SubzoneRef
}

// Clone returns a deep copy of ScopeFilter.
func (f ScopeFilter) Clone() ScopeFilter {
	out := ScopeFilter{All: f.All}
	if len(f.ZoneCascadeIDs) > 0 {
		out.ZoneCascadeIDs = make([]string, len(f.ZoneCascadeIDs))
		copy(out.ZoneCascadeIDs, f.ZoneCascadeIDs)
	}
	if len(f.ZoneOnlyIDs) > 0 {
		out.ZoneOnlyIDs = make([]string, len(f.ZoneOnlyIDs))
		copy(out.ZoneOnlyIDs, f.ZoneOnlyIDs)
	}
	if len(f.SubzoneOnly) > 0 {
		out.SubzoneOnly = make([]SubzoneRef, len(f.SubzoneOnly))
		copy(out.SubzoneOnly, f.SubzoneOnly)
	}
	return out
}

// Allows reports whether the caller's scope grants visibility to (zoneID, subzoneID).
func (f ScopeFilter) Allows(zoneID string, subzoneID *string) bool {
	if f.All {
		return true
	}
	if zoneID == "" {
		return false
	}
	for _, z := range f.ZoneCascadeIDs {
		if z == zoneID {
			return true
		}
	}
	if subzoneID == nil || *subzoneID == "" {
		for _, z := range f.ZoneOnlyIDs {
			if z == zoneID {
				return true
			}
		}
		return false
	}
	for _, ref := range f.SubzoneOnly {
		if ref.ZoneID == zoneID && ref.SubzoneID == *subzoneID {
			return true
		}
	}
	return false
}

// --- Narrow Consumer Interfaces ---

// WorkflowStore persists durable workflow records inside the active transaction.
type WorkflowStore interface {
	CreateOrGetByIdempotencyKey(ctx context.Context, wf Workflow) (existing Workflow, created bool, err error)
	GetByID(ctx context.Context, id string) (Workflow, error)
	ListByAppID(ctx context.Context, appID string) ([]Workflow, error)
}

// WorkflowEnqueuer publishes durable workflow commands onto QUEUE_REDIS_URL (panel:workflows:v1).
type WorkflowEnqueuer interface {
	Enqueue(ctx context.Context, stream string, payload []byte) (string, error)
}

// TxHooks registers callbacks that execute strictly AFTER the DB transaction commits.
type TxHooks interface {
	AfterCommit(fn func(ctx context.Context) error)
}

// TxRunner executes fn atomically inside a DB transaction, invoking AfterCommit hooks
// only after Commit succeeds and discarding them on error or panic.
type TxRunner interface {
	RunInTx(ctx context.Context, fn func(ctx context.Context, tx TxHooks) error) error
}

// AppLookup resolves an app's tenancy scope for fail-closed workflow authorization.
type AppLookup interface {
	GetAppScope(ctx context.Context, appID string) (AppScope, error)
}

// Authorizer enforces fail-closed 4-scope RBAC for workflow submission and queries.
type Authorizer interface {
	CanAccess(ctx context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error)
	AllowedScope(ctx context.Context, userID string) (ScopeFilter, error)
}
