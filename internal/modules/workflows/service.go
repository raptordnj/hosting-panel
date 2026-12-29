package workflows

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/platform/storage"
)

// Dependencies wires the narrow consumer interfaces required by the workflows facade.
type Dependencies struct {
	Store         WorkflowStore
	TxRunner      TxRunner
	Enqueuer      WorkflowEnqueuer
	AppLookup     AppLookup
	Authorizer    Authorizer
	ReleaseLookup ReleaseLookup
}

// Service is the thin Modular Monolith facade for durable workflow submission and status queries.
// It never executes deployments or host operations inline; it writes durable workflow records
// inside a DB transaction and enqueues commands onto panel:workflows:v1 strictly post-commit.
type Service struct {
	store         WorkflowStore
	txRunner      TxRunner
	enqueuer      WorkflowEnqueuer
	appLookup     AppLookup
	authz         Authorizer
	releaseLookup ReleaseLookup
}

// NewService creates a workflows Service.
func NewService(deps Dependencies) *Service {
	txRunner := deps.TxRunner
	if txRunner == nil {
		txRunner = directTxRunner{}
	}
	return &Service{
		store:         deps.Store,
		txRunner:      txRunner,
		enqueuer:      deps.Enqueuer,
		appLookup:     deps.AppLookup,
		authz:         deps.Authorizer,
		releaseLookup: deps.ReleaseLookup,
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

func normalizeMigrationPolicyValue(raw string) (string, error) {
	p := strings.ToUpper(strings.TrimSpace(raw))
	switch p {
	case "":
		return "", nil
	case "MANUAL_ONLY":
		return "MANUAL_ONLY", nil
	case "AUTO_WITH_SNAPSHOT":
		return "AUTO_WITH_SNAPSHOT", nil
	case "AUTO", "AUTO_UNSAFE":
		return "AUTO", nil
	default:
		return "", fmt.Errorf("%w: unsupported migration_policy %q", ErrInvalidInput, raw)
	}
}

func migrationPolicyStrictness(policy string) int {
	switch policy {
	case "MANUAL_ONLY":
		return 3
	case "AUTO_WITH_SNAPSHOT":
		return 2
	case "AUTO":
		return 1
	default:
		return 0
	}
}

var forbiddenShellBinaries = map[string]struct{}{
	"sh":      {},
	"bash":    {},
	"zsh":     {},
	"dash":    {},
	"ash":     {},
	"ksh":     {},
	"mksh":    {},
	"pdksh":   {},
	"csh":     {},
	"tcsh":    {},
	"fish":    {},
	"rbash":   {},
	"busybox": {},
}

func isForbiddenShellBinary(bin string) bool {
	base := strings.ToLower(filepath.Base(bin))
	_, forbidden := forbiddenShellBinaries[base]
	return forbidden
}

func validateEnvWrapperTarget(field string, args []string) error {
	skipNext := false
	seenDoubleDash := false
	for i, arg := range args {
		if skipNext {
			skipNext = false
			continue
		}
		if !seenDoubleDash {
			if arg == "--" {
				seenDoubleDash = true
				continue
			}
			// Allowlist only explicitly handled safe env options; fail closed on -S and unknown flags.
			switch {
			case arg == "-", arg == "-i", arg == "--ignore-environment":
				continue
			case arg == "-u", arg == "--unset", arg == "-C", arg == "--chdir":
				if i+1 >= len(args) {
					return fmt.Errorf("%w: %s env option %q missing required argument", ErrInvalidInput, field, arg)
				}
				skipNext = true
				continue
			case strings.HasPrefix(arg, "--unset="), strings.HasPrefix(arg, "--chdir="):
				continue
			case strings.HasPrefix(arg, "-"):
				return fmt.Errorf("%w: %s uses unsupported env flag %q", ErrInvalidInput, field, arg)
			}
		}

		// GNU/POSIX env still parses NAME=VALUE assignments even after "--".
		if strings.Contains(arg, "=") {
			continue
		}

		// First non-option, non-assignment argument is the wrapped command binary.
		if arg == "" || strings.TrimSpace(arg) != arg {
			return fmt.Errorf("%w: %s env target binary must be non-empty without surrounding whitespace", ErrInvalidInput, field)
		}
		if isForbiddenShellBinary(arg) {
			return fmt.Errorf("%w: %s must not wrap shell binary %q via env", ErrInvalidInput, field, filepath.Base(arg))
		}
		if strings.EqualFold(filepath.Base(arg), "env") {
			return validateEnvWrapperTarget(field, args[i+1:])
		}
		return nil
	}
	return fmt.Errorf("%w: %s env invocation missing target command", ErrInvalidInput, field)
}

func validateArgvCommand(field string, argv []string) error {
	if len(argv) == 0 {
		return nil
	}
	for i, arg := range argv {
		for _, r := range arg {
			if r < 0x20 || r == 0x7f {
				return fmt.Errorf("%w: %s[%d] contains forbidden control character", ErrInvalidInput, field, i)
			}
		}
	}
	bin := argv[0]
	if bin == "" || strings.TrimSpace(bin) != bin {
		return fmt.Errorf("%w: %s binary must be non-empty without surrounding whitespace", ErrInvalidInput, field)
	}
	if isForbiddenShellBinary(bin) {
		return fmt.Errorf("%w: %s must use direct argv commands, not shell binary %q", ErrInvalidInput, field, filepath.Base(bin))
	}
	if strings.EqualFold(filepath.Base(bin), "env") {
		if err := validateEnvWrapperTarget(field, argv[1:]); err != nil {
			return err
		}
	}
	return nil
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
	reqPolicy, err := normalizeMigrationPolicyValue(req.MigrationPolicy)
	if err != nil {
		return Workflow{}, err
	}
	if err := validateArgvCommand("migration_command", req.MigrationCommand); err != nil {
		return Workflow{}, err
	}
	if err := validateArgvCommand("build_command", req.BuildCommand); err != nil {
		return Workflow{}, err
	}
	if err := validateArgvCommand("exec_start", req.ExecStart); err != nil {
		return Workflow{}, err
	}
	appScope, err := s.resolveAuthorizedApp(ctx, userID, appID, PermWorkflowsWrite)
	if err != nil {
		return Workflow{}, err
	}
	appPolicy, pErr := normalizeMigrationPolicyValue(appScope.MigrationPolicy)
	if pErr != nil || appPolicy == "" {
		appPolicy = "MANUAL_ONLY"
	}
	if reqPolicy == "" || migrationPolicyStrictness(reqPolicy) < migrationPolicyStrictness(appPolicy) {
		reqPolicy = appPolicy
	}
	req.MigrationPolicy = reqPolicy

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

// SubmitStagingPromote validates caller deploy access to BOTH the staging application and
// its StagingOfAppID production target (fail-closed 404 if unauthorized or not a staging app),
// then enqueues a durable DEPLOY_APP workflow for the production target carrying the verified
// staging release artifact/commit SHA.
func (s *Service) SubmitStagingPromote(ctx context.Context, userID, stagingAppID string, req StagingPromoteRequest) (Workflow, error) {
	idemKey := strings.TrimSpace(req.IdempotencyKey)
	if idemKey == "" {
		return Workflow{}, fmt.Errorf("%w: idempotency_key is required", ErrInvalidInput)
	}
	if err := validateArgvCommand("migration_command", req.MigrationCommand); err != nil {
		return Workflow{}, err
	}
	if err := validateArgvCommand("exec_start", req.ExecStart); err != nil {
		return Workflow{}, err
	}

	// 1. Validate caller has deploy access to the staging app (fail-closed 404 if out-of-scope).
	stagingScope, err := s.resolveAuthorizedApp(ctx, userID, stagingAppID, PermWorkflowsWrite)
	if err != nil {
		return Workflow{}, err
	}
	if stagingScope.StagingOfAppID == nil || strings.TrimSpace(*stagingScope.StagingOfAppID) == "" {
		return Workflow{}, ErrNotFound
	}
	prodAppID := strings.TrimSpace(*stagingScope.StagingOfAppID)
	if prodAppID == stagingScope.AppID {
		return Workflow{}, fmt.Errorf("%w: staging app cannot reference itself as production parent", ErrInvalidInput)
	}

	// 2. Validate caller ALSO has deploy access to the production target (fail-closed 404 if out-of-scope).
	prodScope, err := s.resolveAuthorizedApp(ctx, userID, prodAppID, PermWorkflowsWrite)
	if err != nil {
		return Workflow{}, err
	}

	commitSHA := strings.TrimSpace(req.CommitSHA)
	artifactBlobID := strings.TrimSpace(req.ArtifactBlobID)
	artifactSHA256 := strings.TrimSpace(req.ArtifactSHA256)
	promotedFromReleaseID := strings.TrimSpace(stagingScope.ActiveReleaseID)

	// 3. Resolve and strictly verify the active staging release artifact / commit SHA when ReleaseLookup is wired.
	if s.releaseLookup != nil {
		rel, ok, err := s.releaseLookup.GetActiveRelease(ctx, stagingScope.AppID)
		if err != nil {
			return Workflow{}, err
		}
		if !ok {
			return Workflow{}, fmt.Errorf("%w: staging app %q has no active verified release to promote", ErrInvalidInput, stagingScope.AppID)
		}
		relCommit := strings.TrimSpace(rel.CommitSHA)
		relBlob := strings.TrimSpace(rel.ArtifactBlobID)
		relSHA256 := strings.TrimSpace(rel.ArtifactSHA256)

		if commitSHA != "" && commitSHA != relCommit {
			return Workflow{}, fmt.Errorf("%w: commit_sha does not match verified active staging release", ErrInvalidInput)
		}
		if artifactBlobID != "" && artifactBlobID != relBlob {
			return Workflow{}, fmt.Errorf("%w: artifact_blob_id does not match verified active staging release", ErrInvalidInput)
		}
		if artifactSHA256 != "" && artifactSHA256 != relSHA256 {
			return Workflow{}, fmt.Errorf("%w: artifact_sha256 does not match verified active staging release", ErrInvalidInput)
		}

		commitSHA = relCommit
		artifactBlobID = relBlob
		artifactSHA256 = relSHA256
		if rel.ReleaseID != "" {
			promotedFromReleaseID = rel.ReleaseID
		}
	}

	if commitSHA == "" && artifactBlobID == "" {
		return Workflow{}, fmt.Errorf("%w: staging app has no verified release artifact or commit_sha to promote", ErrInvalidInput)
	}
	if artifactBlobID != "" {
		if err := storage.ValidateKey(artifactBlobID); err != nil {
			return Workflow{}, fmt.Errorf("%w: invalid artifact_blob_id %q: %v", ErrInvalidInput, artifactBlobID, err)
		}
	}

	prodPolicy, err := normalizeMigrationPolicyValue(prodScope.MigrationPolicy)
	if err != nil {
		return Workflow{}, err
	}
	if prodPolicy == "" {
		prodPolicy = "MANUAL_ONLY"
	}

	deployReq := DeployRequest{
		IdempotencyKey:        idemKey,
		GitURL:                strings.TrimSpace(req.GitURL),
		GitRef:                strings.TrimSpace(req.GitRef),
		CommitSHA:             commitSHA,
		ArtifactBlobID:        artifactBlobID,
		ReleaseID:             strings.TrimSpace(req.ReleaseID),
		ExecStart:             append([]string(nil), req.ExecStart...),
		ReadinessProbe:        req.ReadinessProbe,
		ArtifactType:          strings.TrimSpace(req.ArtifactType),
		ArtifactSHA256:        artifactSHA256,
		BinaryName:            strings.TrimSpace(req.BinaryName),
		MigrationPolicy:       prodPolicy,
		HasPendingMigrations:  req.HasPendingMigrations,
		MigrationCommand:      append([]string(nil), req.MigrationCommand...),
		PromotedFromAppID:     stagingScope.AppID,
		PromotedFromReleaseID: promotedFromReleaseID,
	}

	rawPayload, err := json.Marshal(deployReq)
	if err != nil {
		return Workflow{}, fmt.Errorf("%w: marshal promote deploy payload: %v", ErrInvalidInput, err)
	}
	now := time.Now().UTC()
	wf := Workflow{
		ID:             newWorkflowID(),
		Kind:           KindDeployApp,
		Status:         StatusPending,
		IdempotencyKey: idemKey,
		AppID:          prodScope.AppID,
		NodeID:         prodScope.TargetNodeID,
		ZoneID:         prodScope.ZoneID,
		SubzoneID:      prodScope.SubzoneID,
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
	if err := validateArgvCommand("exec_start", req.ExecStart); err != nil {
		return Workflow{}, err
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
