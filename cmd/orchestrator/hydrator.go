package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/applications"
	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
	"github.com/hosting-panel/hosting-panel/internal/modules/nodes"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
	"github.com/hosting-panel/hosting-panel/internal/services/orchestrator"
	orchrepo "github.com/hosting-panel/hosting-panel/internal/services/orchestrator/repo"
)

// Compile-time checks verifying composition-root adapters satisfy orchestrator ports.
var (
	_ orchestrator.AppHydrator      = (*pgAppHydrator)(nil)
	_ orchestrator.RollbackHydrator = (*pgAppHydrator)(nil)
	_ orchestrator.AuditSink        = (*identityAuditSinkAdapter)(nil)
)

// appHydratorStore is the narrow read-only subset of applications.AppStore
// required to hydrate AppSpec, bound domains, and encrypted secrets on demand.
type appHydratorStore interface {
	GetApp(ctx context.Context, appID string) (applications.AppSpec, error)
	ListSecretRecords(ctx context.Context, appID string) ([]applications.SecretRecord, error)
}

// nodeAddressLookup is the narrow read-only subset of nodes.Repository used
// for dynamic PostgreSQL node address resolution.
type nodeAddressLookup interface {
	GetNode(ctx context.Context, nodeID string) (nodes.NodeInfo, error)
}

// pgAppHydrator loads AppSpec, bound domains, and AES-256-GCM encrypted secrets
// on demand from PostgreSQL so plaintext secrets are never stored in
// orchestrator_workflows.payload_json.
type pgAppHydrator struct {
	apps      appHydratorStore
	encryptor *crypto.Encryptor
}

func newPostgresAppHydrator(apps appHydratorStore, encryptor *crypto.Encryptor) *pgAppHydrator {
	return &pgAppHydrator{
		apps:      apps,
		encryptor: encryptor,
	}
}

func (h *pgAppHydrator) HydrateDeployPayload(
	ctx context.Context,
	wf orchestrator.Workflow,
	p orchestrator.DeployPayload,
) (orchestrator.DeployPayload, error) {
	if p.AppID == "" {
		p.AppID = strings.TrimSpace(wf.AppID)
	}
	if p.TargetNodeID == "" {
		p.TargetNodeID = strings.TrimSpace(wf.NodeID)
	}
	if p.BuildNodeID == "" {
		p.BuildNodeID = strings.TrimSpace(wf.BuildNodeID)
	}
	if p.ReleaseID == "" && strings.TrimSpace(wf.ID) != "" {
		p.ReleaseID = strings.TrimSpace(wf.ID)
	}
	if p.AppID == "" {
		return p, fmt.Errorf("%w: app_id is required", orchestrator.ErrValidation)
	}

	app, err := h.apps.GetApp(ctx, p.AppID)
	if err != nil {
		if errors.Is(err, applications.ErrNotFound) {
			// Permit self-contained flat DeployPayloads (e.g. direct workflow tests
			// without an apps_applications row) while failing closed on incomplete requests.
			if p.ShortID == "" {
				p.ShortID = orchestrator.DeriveShortID(p.AppID)
			}
			if p.BuildNodeID == "" {
				p.BuildNodeID = p.TargetNodeID
			}
			if p.MigrationPolicy == "" {
				p.MigrationPolicy = orchestrator.MigrationPolicyManualOnly
			} else {
				norm, normErr := orchestrator.NormalizeMigrationPolicy(p.MigrationPolicy)
				if normErr != nil {
					return p, normErr
				}
				p.MigrationPolicy = norm
			}
			if p.Validate() == nil {
				return p, nil
			}
			return p, fmt.Errorf("%w: application %q not found", orchestrator.ErrValidation, p.AppID)
		}
		return p, fmt.Errorf("hydrator: load app %q: %w", p.AppID, err)
	}

	if p.ShortID == "" {
		p.ShortID = orchestrator.DeriveShortID(p.AppID)
	}
	if p.TargetNodeID == "" {
		p.TargetNodeID = strings.TrimSpace(app.TargetNodeID)
	}
	if p.BuildNodeID == "" {
		if bn := strings.TrimSpace(app.BuildNodeID); bn != "" {
			p.BuildNodeID = bn
		} else {
			p.BuildNodeID = p.TargetNodeID
		}
	}
	if p.ProviderID == "" {
		p.ProviderID = strings.TrimSpace(app.ProviderID)
	}
	if p.RuntimeVersion == "" {
		p.RuntimeVersion = strings.TrimSpace(app.RuntimeVersion)
	}
	// Hydrate authoritative MigrationPolicy (default MANUAL_ONLY) and NEVER allow a
	// deploy request to weaken the application's configured migration safety policy.
	appPolicy, err := orchestrator.NormalizeMigrationPolicy(orchestrator.MigrationPolicy(app.MigrationPolicy))
	if err != nil {
		appPolicy = orchestrator.MigrationPolicyManualOnly
	}
	if p.MigrationPolicy == "" {
		p.MigrationPolicy = appPolicy
	} else {
		reqPolicy, normErr := orchestrator.NormalizeMigrationPolicy(p.MigrationPolicy)
		if normErr != nil {
			return p, normErr
		}
		if orchestrator.MigrationPolicyStrictness(reqPolicy) < orchestrator.MigrationPolicyStrictness(appPolicy) {
			p.MigrationPolicy = appPolicy
		} else {
			p.MigrationPolicy = reqPolicy
		}
	}
	if p.Port == 0 && app.Port > 0 {
		p.Port = int32(app.Port)
	}
	if len(p.Domains) == 0 {
		p.Domains = app.AllDomains()
	}

	applyResourceLimitDefaults(&p.CgroupLimits, app.Resources)

	if len(p.ExecStart) == 0 {
		p.ExecStart = defaultExecStart(p.ProviderID, p.BinaryName, p.Port)
	}
	if len(p.BuildCommand) == 0 {
		p.SkipBuild = true
	}

	// Default source to a minimal release marker only when the caller specified no source at all.
	if p.SourceType == agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_UNSPECIFIED &&
		strings.TrimSpace(p.GitURL) == "" &&
		strings.TrimSpace(p.BlobKey) == "" &&
		strings.TrimSpace(p.ArtifactPath) == "" &&
		len(p.InlineArtifact) == 0 {
		p.SourceType = agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_BLOB
		p.InlineArtifact = []byte(fmt.Sprintf("app=%s release=%s\n", p.AppID, p.ReleaseID))
	}

	// Decrypt apps_secrets strictly on demand (never persisted in orchestrator_workflows.payload_json).
	secretRecords, err := h.apps.ListSecretRecords(ctx, p.AppID)
	if err != nil {
		return p, fmt.Errorf("hydrator: list secrets for app %q: %w", p.AppID, err)
	}
	if len(secretRecords) > 0 {
		if h.encryptor == nil {
			return p, fmt.Errorf("%w: MASTER_KEK encryptor is required to decrypt %d secret(s) for app %q",
				orchestrator.ErrValidation, len(secretRecords), p.AppID)
		}
		merged := make(map[string]string, len(secretRecords)+len(p.Env))
		for _, rec := range secretRecords {
			plain, decErr := h.encryptor.Decrypt(rec.Ciphertext)
			if decErr != nil {
				return p, fmt.Errorf("hydrator: decrypt secret %q for app %q: %w", rec.Key, p.AppID, decErr)
			}
			merged[rec.Key] = string(plain)
		}
		for k, v := range p.Env {
			merged[k] = v
		}
		p.Env = merged
	}

	return p, nil
}

func (h *pgAppHydrator) HydrateRollbackPayload(
	ctx context.Context,
	wf orchestrator.Workflow,
	p orchestrator.RollbackPayload,
) (orchestrator.RollbackPayload, error) {
	if p.AppID == "" {
		p.AppID = strings.TrimSpace(wf.AppID)
	}
	if p.TargetNodeID == "" {
		p.TargetNodeID = strings.TrimSpace(wf.NodeID)
	}
	if p.AppID == "" {
		return p, fmt.Errorf("%w: app_id is required", orchestrator.ErrValidation)
	}
	if p.ShortID == "" {
		p.ShortID = orchestrator.DeriveShortID(p.AppID)
	}

	app, err := h.apps.GetApp(ctx, p.AppID)
	if err != nil {
		if errors.Is(err, applications.ErrNotFound) {
			if p.Validate() == nil {
				return p, nil
			}
			return p, fmt.Errorf("%w: application %q not found", orchestrator.ErrValidation, p.AppID)
		}
		return p, fmt.Errorf("hydrator: load app %q for rollback: %w", p.AppID, err)
	}

	if p.TargetNodeID == "" {
		p.TargetNodeID = strings.TrimSpace(app.TargetNodeID)
	}
	if len(p.Domains) == 0 {
		p.Domains = app.AllDomains()
	}
	applyResourceLimitDefaults(&p.CgroupLimits, app.Resources)

	return p, nil
}

func applyResourceLimitDefaults(cfg *orchestrator.CgroupConfig, res applications.ResourceLimits) {
	if cfg.CPUQuotaPercent <= 0 && res.CPUMillicores > 0 {
		pct := int32(res.CPUMillicores / 10)
		if pct <= 0 {
			pct = 1
		}
		cfg.CPUQuotaPercent = pct
	}
	if cfg.MemoryMaxMB <= 0 && res.MemoryMB > 0 {
		cfg.MemoryMaxMB = int64(res.MemoryMB)
	}
	if cfg.MemoryHighMB <= 0 && cfg.MemoryMaxMB > 0 {
		high := (cfg.MemoryMaxMB * 85) / 100
		if high <= 0 {
			high = cfg.MemoryMaxMB
		}
		cfg.MemoryHighMB = high
	}
	if cfg.TasksMax <= 0 && res.TasksMax > 0 {
		cfg.TasksMax = int32(res.TasksMax)
	}
	if cfg.OOMPolicy == "" {
		cfg.OOMPolicy = "kill"
	}
}

func defaultExecStart(providerID, binaryName string, port int32) []string {
	if bin := strings.TrimSpace(binaryName); bin != "" {
		return []string{"/usr/bin/env", "./" + filepath.Base(bin)}
	}
	switch strings.ToLower(strings.TrimSpace(providerID)) {
	case "nodejs", "node":
		return []string{"/usr/bin/node", "server.js"}
	case "python":
		return []string{"/usr/bin/python3", "app.py"}
	case "php":
		if port > 0 {
			return []string{"/usr/bin/php", "-S", fmt.Sprintf("127.0.0.1:%d", port)}
		}
		return []string{"/usr/bin/php", "index.php"}
	case "ruby":
		return []string{"/usr/bin/ruby", "app.rb"}
	case "java":
		return []string{"/usr/bin/java", "-jar", "app.jar"}
	case "dotnet":
		return []string{"/usr/bin/dotnet", "app.dll"}
	default:
		return []string{"/usr/bin/env", "./app"}
	}
}

// newDynamicNodeAddressResolver resolves node addresses with precedence:
//  1. Explicit static NODE_ADDRS overrides
//  2. Dynamic PostgreSQL lookup in nodes_hosts (nodes enrolled via panel-server POST /api/v1/nodes)
//  3. Optional default local Unix socket fallback (AGENT_SOCKET_PATH)
func newDynamicNodeAddressResolver(
	lookup nodeAddressLookup,
	staticAddrs map[string]string,
	defaultAddr string,
) orchrepo.NodeAddressResolver {
	overrides := make(map[string]string, len(staticAddrs))
	for k, v := range staticAddrs {
		kTrim := strings.TrimSpace(k)
		vTrim := strings.TrimSpace(v)
		if kTrim != "" && vTrim != "" {
			overrides[kTrim] = vTrim
		}
	}
	def := strings.TrimSpace(defaultAddr)

	return func(ctx context.Context, nodeID string) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		id := strings.TrimSpace(nodeID)
		if id == "" {
			return "", fmt.Errorf("%w: node_id is required", orchestrator.ErrValidation)
		}
		if addr, ok := overrides[id]; ok {
			return addr, nil
		}
		if lookup != nil {
			node, err := lookup.GetNode(ctx, id)
			if err == nil {
				if addr := strings.TrimSpace(node.Address); addr != "" {
					return addr, nil
				}
			} else if !errors.Is(err, nodes.ErrNotFound) {
				return "", fmt.Errorf("lookup node %q in postgres: %w", id, err)
			}
		}
		if def != "" {
			return def, nil
		}
		return "", fmt.Errorf("%w: node %q", nodes.ErrNotFound, id)
	}
}

type identityAuditWriter interface {
	InsertAuditLog(ctx context.Context, entry identity.AuditLog) error
}

// identityAuditSinkAdapter bridges orchestrator.AuditSink to identity/repo.PostgresRepository
// strictly at the cmd/orchestrator composition root so orchestrator/repo stays scoped to
// orchestrator_* and deployments_releases tables.
type identityAuditSinkAdapter struct {
	writer identityAuditWriter
}

func newIdentityAuditSinkAdapter(writer identityAuditWriter) *identityAuditSinkAdapter {
	return &identityAuditSinkAdapter{writer: writer}
}

func (a *identityAuditSinkAdapter) RecordAudit(ctx context.Context, ev orchestrator.AuditEvent) error {
	if a == nil || a.writer == nil {
		return nil
	}
	meta := make(map[string]string, len(ev.Metadata)+4)
	for k, v := range ev.Metadata {
		meta[k] = v
	}
	if ev.Detail != "" {
		meta["detail"] = ev.Detail
	}
	if ev.WorkflowID != "" {
		meta["workflow_id"] = ev.WorkflowID
	}
	if ev.AppID != "" {
		meta["app_id"] = ev.AppID
	}
	if ev.ReleaseID != "" {
		meta["release_id"] = ev.ReleaseID
	}

	resType := strings.TrimSpace(ev.ResourceType)
	if resType == "" {
		resType = "application"
	}
	resID := strings.TrimSpace(ev.ResourceID)
	if resID == "" {
		resID = strings.TrimSpace(ev.AppID)
	}
	ts := ev.OccurredAt.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	var randBuf [8]byte
	if _, err := rand.Read(randBuf[:]); err != nil {
		return fmt.Errorf("audit sink: generate audit id: %w", err)
	}
	return a.writer.InsertAuditLog(ctx, identity.AuditLog{
		ID:           "aud_" + hex.EncodeToString(randBuf[:]),
		ActorUserID:  strings.TrimSpace(ev.ActorUserID),
		Action:       strings.TrimSpace(ev.Action),
		ResourceType: resType,
		ResourceID:   resID,
		Metadata:     meta,
		CreatedAt:    ts,
	})
}
