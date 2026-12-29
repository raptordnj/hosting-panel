package workflows

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/platform/storage"
)

// Dependencies wires the narrow consumer interfaces required by the workflows facade.
type Dependencies struct {
	Store      WorkflowStore
	TxRunner   TxRunner
	Enqueuer   WorkflowEnqueuer
	AppLookup  AppLookup
	Authorizer Authorizer
}

// Service is the thin Modular Monolith facade for durable workflow submission and status queries.
// It never executes deployments or host operations inline; it writes durable workflow records
// inside a DB transaction and enqueues commands onto panel:workflows:v1 strictly post-commit.
type Service struct {
	store     WorkflowStore
	txRunner  TxRunner
	enqueuer  WorkflowEnqueuer
	appLookup AppLookup
	authz     Authorizer
}

// NewService creates a workflows Service.
func NewService(deps Dependencies) *Service {
	txRunner := deps.TxRunner
	if txRunner == nil {
		txRunner = directTxRunner{}
	}
	return &Service{
		store:     deps.Store,
		txRunner:  txRunner,
		enqueuer:  deps.Enqueuer,
		appLookup: deps.AppLookup,
		authz:     deps.Authorizer,
	}
}

type directTxRunner struct{}

func (directTxRunner) RunInTx(ctx context.Context, fn func(ctx context.Context, tx TxHooks) error) error {
	hooks := &memoryTxHooks{}
	if err := fn(ctx, hooks); err != nil {
		return err
	}
	for _, h := range hooks.hooks {
		if err := h(ctx); err != nil {
			return err
		}
	}
	return nil
}

func newWorkflowID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "wf_" + hex.EncodeToString(b)
}

func isNodeWorkflowKind(kind WorkflowKind) bool {
	switch kind {
	case KindInstallRuntime, KindUpgradeRuntime, KindUninstallRuntime, KindReconcileNodeDrift:
		return true
	default:
		return false
	}
}

func (s *Service) resolveAuthorizedApp(ctx context.Context, userID, appID, perm string) (AppScope, error) {
	if strings.TrimSpace(appID) == "" {
		return AppScope{}, fmt.Errorf("%w: app_id is required", ErrInvalidInput)
	}
	if s.appLookup == nil || s.authz == nil {
		return AppScope{}, ErrForbidden
	}
	appScope, err := s.appLookup.GetAppScope(ctx, appID)
	if err != nil {
		return AppScope{}, err
	}
	// Fail-closed IDOR: out-of-scope callers receive ErrNotFound (404), never leaking existence.
	callerScope, err := s.authz.AllowedScope(ctx, userID)
	if err != nil {
		return AppScope{}, err
	}
	if !callerScope.Allows(appScope.ZoneID, appScope.SubzoneID) {
		return AppScope{}, ErrNotFound
	}
	allowed, err := s.authz.CanAccess(ctx, userID, perm, appScope.ZoneID, appScope.SubzoneID)
	if err != nil {
		return AppScope{}, err
	}
	if !allowed {
		return AppScope{}, ErrForbidden
	}
	return appScope, nil
}

func sameSubzone(a, b *string) bool {
	var sa, sb string
	if a != nil {
		sa = *a
	}
	if b != nil {
		sb = *b
	}
	return sa == sb
}

func workflowMatchesTarget(saved, req Workflow) bool {
	return saved.Kind == req.Kind &&
		saved.AppID == req.AppID &&
		saved.NodeID == req.NodeID &&
		saved.ZoneID == req.ZoneID &&
		sameSubzone(saved.SubzoneID, req.SubzoneID)
}

func (s *Service) submitTx(ctx context.Context, wf Workflow) (Workflow, error) {
	var result Workflow
	err := s.txRunner.RunInTx(ctx, func(ctx context.Context, tx TxHooks) error {
		saved, created, err := s.store.CreateOrGetByIdempotencyKey(ctx, wf)
		if err != nil {
			return err
		}
		if !created {
			// Fail closed against cross-tenant or cross-target idempotency key collisions
			// (e.g. a globally-unique Postgres idempotency_key index): never leak another scope's workflow.
			if !workflowMatchesTarget(saved, wf) {
				return ErrConflict
			}
			result = saved.Clone()
			// Idempotent replay: already persisted & scheduled; do not re-enqueue.
			return nil
		}
		result = saved.Clone()
		if s.enqueuer == nil {
			return nil
		}
		env := WorkflowEnvelope{
			WorkflowID:     saved.ID,
			Kind:           saved.Kind,
			IdempotencyKey: saved.IdempotencyKey,
			AppID:          saved.AppID,
			NodeID:         saved.NodeID,
			ZoneID:         saved.ZoneID,
			SubzoneID:      saved.SubzoneID,
			SubmittedBy:    saved.SubmittedBy,
			CreatedAt:      saved.CreatedAt,
		}
		payload, err := json.Marshal(env)
		if err != nil {
			return fmt.Errorf("workflows: marshal envelope: %w", err)
		}
		tx.AfterCommit(func(ctx context.Context) error {
			if _, err := s.enqueuer.Enqueue(ctx, WorkflowStreamName, payload); err != nil {
				return fmt.Errorf("%w: %v", ErrEnqueueFailed, err)
			}
			return nil
		})
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrEnqueueFailed) {
			return result, err
		}
		return Workflow{}, err
	}
	return result, nil
}

// SubmitDeploy creates a durable DEPLOY_APP workflow inside a transaction and enqueues it post-commit.
func (s *Service) SubmitDeploy(ctx context.Context, userID, appID string, req DeployRequest) (Workflow, error) {
	idemKey := strings.TrimSpace(req.IdempotencyKey)
	if idemKey == "" {
		return Workflow{}, fmt.Errorf("%w: idempotency_key is required", ErrInvalidInput)
	}
	if req.ArtifactBlobID != "" {
		if err := storage.ValidateKey(req.ArtifactBlobID); err != nil {
			return Workflow{}, fmt.Errorf("%w: invalid artifact_blob_id %q: %v", ErrInvalidInput, req.ArtifactBlobID, err)
		}
	}
	appScope, err := s.resolveAuthorizedApp(ctx, userID, appID, PermWorkflowsWrite)
	if err != nil {
		return Workflow{}, err
	}
	rawPayload, err := json.Marshal(req)
	if err != nil {
		return Workflow{}, fmt.Errorf("%w: marshal deploy payload: %v", ErrInvalidInput, err)
	}
	now := time.Now().UTC()
	wf := Workflow{
		ID:             newWorkflowID(),
		Kind:           KindDeployApp,
		Status:         StatusPending,
		IdempotencyKey: idemKey,
		AppID:          appScope.AppID,
		NodeID:         appScope.TargetNodeID,
		ZoneID:         appScope.ZoneID,
		SubzoneID:      appScope.SubzoneID,
		SubmittedBy:    userID,
		Payload:        rawPayload,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	return s.submitTx(ctx, wf)
}

// SubmitRollback creates a durable ROLLBACK_APP workflow inside a transaction and enqueues it post-commit.
func (s *Service) SubmitRollback(ctx context.Context, userID, appID string, req RollbackRequest) (Workflow, error) {
	idemKey := strings.TrimSpace(req.IdempotencyKey)
	if idemKey == "" || strings.TrimSpace(req.TargetReleaseID) == "" {
		return Workflow{}, fmt.Errorf("%w: idempotency_key and target_release_id are required", ErrInvalidInput)
	}
	appScope, err := s.resolveAuthorizedApp(ctx, userID, appID, PermWorkflowsWrite)
	if err != nil {
		return Workflow{}, err
	}
	rawPayload, err := json.Marshal(req)
	if err != nil {
		return Workflow{}, fmt.Errorf("%w: marshal rollback payload: %v", ErrInvalidInput, err)
	}
	now := time.Now().UTC()
	wf := Workflow{
		ID:             newWorkflowID(),
		Kind:           KindRollbackApp,
		Status:         StatusPending,
		IdempotencyKey: idemKey,
		AppID:          appScope.AppID,
		NodeID:         appScope.TargetNodeID,
		ZoneID:         appScope.ZoneID,
		SubzoneID:      appScope.SubzoneID,
		SubmittedBy:    userID,
		Payload:        rawPayload,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	return s.submitTx(ctx, wf)
}

// SubmitNodeWorkflow creates a durable global_admin host/runtime workflow
// (INSTALL_RUNTIME, UPGRADE_RUNTIME, UNINSTALL_RUNTIME, RECONCILE_NODE_DRIFT)
// inside a transaction and enqueues it onto panel:workflows:v1 post-commit.
func (s *Service) SubmitNodeWorkflow(ctx context.Context, userID string, req NodeWorkflowRequest) (Workflow, error) {
	if !isNodeWorkflowKind(req.Kind) {
		return Workflow{}, fmt.Errorf("%w: unsupported node workflow kind %q", ErrInvalidInput, req.Kind)
	}
	idemKey := strings.TrimSpace(req.IdempotencyKey)
	nodeID := strings.TrimSpace(req.NodeID)
	if idemKey == "" || nodeID == "" {
		return Workflow{}, fmt.Errorf("%w: idempotency_key and node_id are required", ErrInvalidInput)
	}
	if s.authz == nil {
		return Workflow{}, ErrForbidden
	}
	scope, err := s.authz.AllowedScope(ctx, userID)
	if err != nil {
		return Workflow{}, err
	}
	if !scope.All {
		return Workflow{}, ErrForbidden
	}
	allowed, err := s.authz.CanAccess(ctx, userID, PermWorkflowsAdmin, "", nil)
	if err != nil {
		return Workflow{}, err
	}
	if !allowed {
		return Workflow{}, ErrForbidden
	}

	var rawPayload json.RawMessage
	if req.Payload != nil {
		b, err := json.Marshal(req.Payload)
		if err != nil {
			return Workflow{}, fmt.Errorf("%w: marshal payload: %v", ErrInvalidInput, err)
		}
		rawPayload = b
	}
	now := time.Now().UTC()
	wf := Workflow{
		ID:             newWorkflowID(),
		Kind:           req.Kind,
		Status:         StatusPending,
		IdempotencyKey: idemKey,
		NodeID:         nodeID,
		SubmittedBy:    userID,
		Payload:        rawPayload,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	return s.submitTx(ctx, wf)
}

// GetWorkflow retrieves a durable workflow record enforcing fail-closed 404 scope checks.
func (s *Service) GetWorkflow(ctx context.Context, userID, workflowID string) (Workflow, error) {
	if strings.TrimSpace(workflowID) == "" {
		return Workflow{}, ErrNotFound
	}
	if s.authz == nil {
		return Workflow{}, ErrForbidden
	}
	wf, err := s.store.GetByID(ctx, workflowID)
	if err != nil {
		return Workflow{}, err
	}
	callerScope, err := s.authz.AllowedScope(ctx, userID)
	if err != nil {
		return Workflow{}, err
	}
	if wf.ZoneID == "" {
		// Cluster/node-level workflow: hidden (404) from non-global callers.
		if !callerScope.All {
			return Workflow{}, ErrNotFound
		}
		ok, err := s.authz.CanAccess(ctx, userID, PermWorkflowsRead, "", nil)
		if err != nil {
			return Workflow{}, err
		}
		if !ok {
			return Workflow{}, ErrForbidden
		}
		return wf.Clone(), nil
	}
	if !callerScope.Allows(wf.ZoneID, wf.SubzoneID) {
		return Workflow{}, ErrNotFound
	}
	ok, err := s.authz.CanAccess(ctx, userID, PermWorkflowsRead, wf.ZoneID, wf.SubzoneID)
	if err != nil {
		return Workflow{}, err
	}
	if !ok {
		return Workflow{}, ErrForbidden
	}
	return wf.Clone(), nil
}

// ListAppWorkflows returns durable workflows for an application, enforcing fail-closed 404 IDOR checks.
func (s *Service) ListAppWorkflows(ctx context.Context, userID, appID string) ([]Workflow, error) {
	if _, err := s.resolveAuthorizedApp(ctx, userID, appID, PermWorkflowsRead); err != nil {
		return nil, err
	}
	return s.store.ListByAppID(ctx, appID)
}
