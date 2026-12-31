package repo

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
	"github.com/hosting-panel/hosting-panel/internal/services/orchestrator"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// DefaultWorkflowStream is the durable Valkey stream where control-plane workflow commands arrive.
	DefaultWorkflowStream = "panel:workflows:v1"
	// DefaultWorkflowDLQStream is the durable Valkey dead-letter stream for exhausted/poison workflows.
	DefaultWorkflowDLQStream = "panel:workflows:dlq:v1"
	// DefaultConsumerGroup is the Valkey Streams consumer group shared by cmd/orchestrator replicas.
	DefaultConsumerGroup = "orchestrator"

	autoIdempotencyPrefix   = "__auto__:"
	encryptedSnapshotPrefix = "ENC1"
	pgCodeUniqueViolation   = "23505"
	pgCodeForeignKey        = "23503"
)

// Compile-time contract check.
var _ orchestrator.WorkflowStore = (*PostgresWorkflowStore)(nil)

// PostgresStoreOption configures optional behavior on PostgresWorkflowStore.
type PostgresStoreOption func(*PostgresWorkflowStore)

// WithEncryptor configures AES-256-GCM encryption for release environment snapshots
// stored in deployments_releases.env_snapshot_ciphertext.
func WithEncryptor(enc *crypto.Encryptor) PostgresStoreOption {
	return func(s *PostgresWorkflowStore) {
		s.encryptor = enc
	}
}

// PostgresWorkflowStore implements orchestrator.WorkflowStore strictly over the
// orchestrator_workflows, orchestrator_workflow_steps, orchestrator_dead_letters,
// and deployments_releases tables.
type PostgresWorkflowStore struct {
	pool      *pgxpool.Pool
	encryptor *crypto.Encryptor
}

// NewPostgresWorkflowStore constructs a PostgreSQL-backed orchestrator.WorkflowStore.
func NewPostgresWorkflowStore(pool *pgxpool.Pool, opts ...PostgresStoreOption) (*PostgresWorkflowStore, error) {
	if pool == nil {
		return nil, fmt.Errorf("%w: postgres pool is required", orchestrator.ErrValidation)
	}
	s := &PostgresWorkflowStore{pool: pool}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s, nil
}

// CreateWorkflow persists a new durable workflow record into orchestrator_workflows.
func (s *PostgresWorkflowStore) CreateWorkflow(ctx context.Context, wf orchestrator.Workflow) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.TrimSpace(wf.ID) == "" {
		return fmt.Errorf("%w: workflow id is required", orchestrator.ErrValidation)
	}
	if strings.TrimSpace(string(wf.WorkflowType)) == "" {
		return fmt.Errorf("%w: workflow_type is required", orchestrator.ErrValidation)
	}
	if wf.Attempt < 0 {
		return fmt.Errorf("%w: attempt must be non-negative", orchestrator.ErrValidation)
	}

	dbStatus, err := toDBWorkflowStatus(wf.Status)
	if err != nil {
		return err
	}
	maxAttempts := wf.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = 3
	}

	payloadJSON := wf.PayloadJSON
	if len(payloadJSON) == 0 {
		payloadJSON = []byte("{}")
	} else if !json.Valid(payloadJSON) {
		return fmt.Errorf("%w: payload_json must be valid JSON", orchestrator.ErrValidation)
	}

	createdAt := wf.CreatedAt.UTC()
	if wf.CreatedAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	updatedAt := wf.UpdatedAt.UTC()
	if wf.UpdatedAt.IsZero() {
		updatedAt = createdAt
	}

	idemKey := wf.IdempotencyKey
	if idemKey == "" {
		idemKey = autoIdempotencyPrefix + wf.ID
	}

	const q = `
		INSERT INTO orchestrator_workflows (
			id, workflow_type, app_id, node_id, build_node_id,
			idempotency_key, status, current_stage, attempt, max_attempts,
			lease_owner, lease_expires_at, payload_json, last_error,
			created_at, updated_at
		) VALUES (
			$1, $2, $3, $4, $5,
			$6, $7, $8, $9, $10,
			$11, $12, $13::jsonb, $14,
			$15, $16
		)
	`

	_, err = s.pool.Exec(ctx, q,
		wf.ID,
		string(wf.WorkflowType),
		nullString(wf.AppID),
		nullString(wf.NodeID),
		nullString(wf.BuildNodeID),
		idemKey,
		dbStatus,
		string(wf.CurrentStage),
		wf.Attempt,
		maxAttempts,
		nullString(wf.LeaseOwner),
		nullTime(wf.LeaseExpiresAt),
		payloadJSON,
		wf.LastError,
		createdAt,
		updatedAt,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == pgCodeUniqueViolation {
			if strings.Contains(pgErr.ConstraintName, "idempotency_key") {
				return fmt.Errorf("%w: %s", orchestrator.ErrDuplicateIdempotencyKey, wf.IdempotencyKey)
			}
			return fmt.Errorf("%w: workflow %s already exists", orchestrator.ErrValidation, wf.ID)
		}
		return fmt.Errorf("orchestrator/repo: insert workflow %q: %w", wf.ID, err)
	}
	return nil
}

// GetWorkflow retrieves a workflow record by ID from orchestrator_workflows.
func (s *PostgresWorkflowStore) GetWorkflow(ctx context.Context, id string) (orchestrator.Workflow, error) {
	if err := ctx.Err(); err != nil {
		return orchestrator.Workflow{}, err
	}
	const q = `
		SELECT
			id, workflow_type, COALESCE(app_id, ''), COALESCE(node_id, ''), COALESCE(build_node_id, ''),
			idempotency_key, status, current_stage, attempt, max_attempts,
			COALESCE(lease_owner, ''), lease_expires_at, payload_json, last_error,
			created_at, updated_at
		FROM orchestrator_workflows
		WHERE id = $1
	`
	wf, err := scanWorkflow(s.pool.QueryRow(ctx, q, id))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return orchestrator.Workflow{}, orchestrator.ErrWorkflowNotFound
		}
		return orchestrator.Workflow{}, fmt.Errorf("orchestrator/repo: get workflow %q: %w", id, err)
	}
	if err := s.hydrateWorkflowMetadata(ctx, &wf); err != nil {
		return orchestrator.Workflow{}, err
	}
	return wf, nil
}

func (s *PostgresWorkflowStore) hydrateWorkflowMetadata(ctx context.Context, wf *orchestrator.Workflow) error {
	if wf == nil || wf.ID == "" {
		return nil
	}
	if wf.WorkflowType != orchestrator.WorkflowRollbackApp &&
		wf.WorkflowType != orchestrator.WorkflowDeployApp &&
		!orchestrator.IsAddonWorkflowKind(wf.WorkflowType) {
		return nil
	}
	const q = `
		WITH ranked AS (
			SELECT
				stage_name,
				output_json,
				ROW_NUMBER() OVER (
					PARTITION BY stage_name
					ORDER BY attempt DESC, finished_at DESC NULLS LAST, started_at DESC, id DESC
				) AS rn
			FROM orchestrator_workflow_steps
			WHERE workflow_id = $1
			  AND status = 'succeeded'
			  AND stage_name IN ('ROLLBACK_VALIDATE', 'ROLLBACK_FINALIZE', 'BUILD', 'PROVISION_STAGE', 'ADDON_EXECUTE')
		)
		SELECT stage_name, output_json
		FROM ranked
		WHERE rn = 1
	`
	rows, err := s.pool.Query(ctx, q, wf.ID)
	if err != nil {
		return fmt.Errorf("orchestrator/repo: hydrate workflow metadata %q: %w", wf.ID, err)
	}
	defer rows.Close()

	var steps []orchestrator.WorkflowStep
	for rows.Next() {
		var (
			stageName  string
			outputJSON []byte
		)
		if err := rows.Scan(&stageName, &outputJSON); err != nil {
			return fmt.Errorf("orchestrator/repo: scan metadata step %q: %w", wf.ID, err)
		}
		steps = append(steps, orchestrator.WorkflowStep{
			WorkflowID: wf.ID,
			StageName:  orchestrator.StageName(stageName),
			Status:     orchestrator.StepSucceeded,
			OutputJSON: cloneBytes(outputJSON),
		})
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("orchestrator/repo: iterate metadata steps %q: %w", wf.ID, err)
	}
	orchestrator.HydrateWorkflowResultMetadata(wf, steps)
	return nil
}

// ListWorkflowsByApp returns all workflows for appID ordered chronologically.
func (s *PostgresWorkflowStore) ListWorkflowsByApp(ctx context.Context, appID string) ([]orchestrator.Workflow, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	const q = `
		SELECT
			id, workflow_type, COALESCE(app_id, ''), COALESCE(node_id, ''), COALESCE(build_node_id, ''),
			idempotency_key, status, current_stage, attempt, max_attempts,
			COALESCE(lease_owner, ''), lease_expires_at, payload_json, last_error,
			created_at, updated_at
		FROM orchestrator_workflows
		WHERE app_id = $1
		ORDER BY created_at ASC, id ASC
	`
	rows, err := s.pool.Query(ctx, q, appID)
	if err != nil {
		return nil, fmt.Errorf("orchestrator/repo: list workflows for app %q: %w", appID, err)
	}
	defer rows.Close()

	out, err := scanWorkflowRows(rows)
	if err != nil {
		return nil, err
	}
	for i := range out {
		if err := s.hydrateWorkflowMetadata(ctx, &out[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// ClaimLease atomically claims or reclaims the execution lease for workflowID using
// a conditional fenced UPDATE so concurrent orchestrators can never split-brain.
func (s *PostgresWorkflowStore) ClaimLease(
	ctx context.Context,
	workflowID, ownerID string,
	ttl time.Duration,
	now time.Time,
) (orchestrator.Workflow, bool, error) {
	if err := ctx.Err(); err != nil {
		return orchestrator.Workflow{}, false, err
	}
	if strings.TrimSpace(ownerID) == "" {
		return orchestrator.Workflow{}, false, fmt.Errorf("%w: owner_id is required", orchestrator.ErrValidation)
	}

	nowUTC := now.UTC()
	expiresAt := nowUTC.Add(ttl)

	const q = `
		UPDATE orchestrator_workflows
		SET
			status = 'running',
			attempt = CASE
				WHEN status = 'pending'
				  OR COALESCE(lease_owner, '') <> $3
				  OR (lease_expires_at IS NOT NULL AND lease_expires_at <= $2)
				THEN attempt + 1
				ELSE attempt
			END,
			lease_owner = $3,
			lease_expires_at = $4,
			updated_at = $2
		WHERE id = $1
		  AND status NOT IN ('succeeded', 'failed', 'rolled_back', 'dead_lettered', 'cancelled')
		  AND (
			  status = 'pending'
			  OR lease_owner IS NULL
			  OR lease_owner = ''
			  OR lease_expires_at IS NULL
			  OR lease_expires_at <= $2
			  OR lease_owner = $3
		  )
		RETURNING
			id, workflow_type, COALESCE(app_id, ''), COALESCE(node_id, ''), COALESCE(build_node_id, ''),
			idempotency_key, status, current_stage, attempt, max_attempts,
			COALESCE(lease_owner, ''), lease_expires_at, payload_json, last_error,
			created_at, updated_at
	`

	wf, err := scanWorkflow(s.pool.QueryRow(ctx, q, workflowID, nowUTC, ownerID, expiresAt))
	if err == nil {
		return wf, true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return orchestrator.Workflow{}, false, fmt.Errorf("orchestrator/repo: claim lease %q: %w", workflowID, err)
	}

	existing, getErr := s.GetWorkflow(ctx, workflowID)
	if getErr != nil {
		return orchestrator.Workflow{}, false, getErr
	}
	if existing.Status.IsTerminal() || existing.Status == "CANCELLED" {
		return existing, false, nil
	}
	return existing, false, orchestrator.ErrLeaseConflict
}

// RenewLease extends lease_expires_at strictly if the workflow is running and still owned by ownerID.
func (s *PostgresWorkflowStore) RenewLease(
	ctx context.Context,
	workflowID, ownerID string,
	ttl time.Duration,
	now time.Time,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.TrimSpace(ownerID) == "" {
		return fmt.Errorf("%w: owner_id is required", orchestrator.ErrValidation)
	}

	nowUTC := now.UTC()
	expiresAt := nowUTC.Add(ttl)

	const q = `
		UPDATE orchestrator_workflows
		SET lease_expires_at = $3,
		    updated_at = $4
		WHERE id = $1
		  AND status = 'running'
		  AND lease_owner = $2
	`
	tag, err := s.pool.Exec(ctx, q, workflowID, ownerID, expiresAt, nowUTC)
	if err != nil {
		return fmt.Errorf("orchestrator/repo: renew lease %q: %w", workflowID, err)
	}
	if tag.RowsAffected() == 1 {
		return nil
	}

	exists, exErr := s.workflowExists(ctx, workflowID)
	if exErr != nil {
		return exErr
	}
	if !exists {
		return orchestrator.ErrWorkflowNotFound
	}
	return orchestrator.ErrLeaseConflict
}

// FindExpiredLeases returns RUNNING workflows whose lease has expired at or before now.
func (s *PostgresWorkflowStore) FindExpiredLeases(
	ctx context.Context,
	now time.Time,
	limit int,
) ([]orchestrator.Workflow, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	nowUTC := now.UTC()

	var (
		rows pgx.Rows
		err  error
	)
	if limit > 0 {
		const q = `
			SELECT
				id, workflow_type, COALESCE(app_id, ''), COALESCE(node_id, ''), COALESCE(build_node_id, ''),
				idempotency_key, status, current_stage, attempt, max_attempts,
				COALESCE(lease_owner, ''), lease_expires_at, payload_json, last_error,
				created_at, updated_at
			FROM orchestrator_workflows
			WHERE status = 'running'
			  AND (lease_expires_at IS NULL OR lease_expires_at <= $1)
			ORDER BY updated_at ASC, id ASC
			LIMIT $2
		`
		rows, err = s.pool.Query(ctx, q, nowUTC, limit)
	} else {
		const q = `
			SELECT
				id, workflow_type, COALESCE(app_id, ''), COALESCE(node_id, ''), COALESCE(build_node_id, ''),
				idempotency_key, status, current_stage, attempt, max_attempts,
				COALESCE(lease_owner, ''), lease_expires_at, payload_json, last_error,
				created_at, updated_at
			FROM orchestrator_workflows
			WHERE status = 'running'
			  AND (lease_expires_at IS NULL OR lease_expires_at <= $1)
			ORDER BY updated_at ASC, id ASC
		`
		rows, err = s.pool.Query(ctx, q, nowUTC)
	}
	if err != nil {
		return nil, fmt.Errorf("orchestrator/repo: find expired leases: %w", err)
	}
	defer rows.Close()

	out, err := scanWorkflowRows(rows)
	if err != nil {
		return nil, err
	}
	for i := range out {
		if err := s.hydrateWorkflowMetadata(ctx, &out[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// FindPendingWorkflows returns PENDING workflows ordered by creation time.
func (s *PostgresWorkflowStore) FindPendingWorkflows(ctx context.Context, limit int) ([]orchestrator.Workflow, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	var (
		rows pgx.Rows
		err  error
	)
	if limit > 0 {
		const q = `
			SELECT
				id, workflow_type, COALESCE(app_id, ''), COALESCE(node_id, ''), COALESCE(build_node_id, ''),
				idempotency_key, status, current_stage, attempt, max_attempts,
				COALESCE(lease_owner, ''), lease_expires_at, payload_json, last_error,
				created_at, updated_at
			FROM orchestrator_workflows
			WHERE status = 'pending'
			ORDER BY created_at ASC, id ASC
			LIMIT $1
		`
		rows, err = s.pool.Query(ctx, q, limit)
	} else {
		const q = `
			SELECT
				id, workflow_type, COALESCE(app_id, ''), COALESCE(node_id, ''), COALESCE(build_node_id, ''),
				idempotency_key, status, current_stage, attempt, max_attempts,
				COALESCE(lease_owner, ''), lease_expires_at, payload_json, last_error,
				created_at, updated_at
			FROM orchestrator_workflows
			WHERE status = 'pending'
			ORDER BY created_at ASC, id ASC
		`
		rows, err = s.pool.Query(ctx, q)
	}
	if err != nil {
		return nil, fmt.Errorf("orchestrator/repo: find pending workflows: %w", err)
	}
	defer rows.Close()

	out, err := scanWorkflowRows(rows)
	if err != nil {
		return nil, err
	}
	for i := range out {
		if err := s.hydrateWorkflowMetadata(ctx, &out[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// UpdateWorkflowState fences state mutations on lease_owner = ownerID so a fenced
// orchestrator cannot overwrite progress made by a new lease owner.
func (s *PostgresWorkflowStore) UpdateWorkflowState(
	ctx context.Context,
	workflowID, ownerID string,
	status orchestrator.WorkflowStatus,
	currentStage orchestrator.StageName,
	attempt int,
	lastErr string,
	now time.Time,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dbStatus, err := toDBWorkflowStatus(status)
	if err != nil {
		return err
	}

	nowUTC := now.UTC()
	isTerminal := status.IsTerminal()

	const q = `
		UPDATE orchestrator_workflows
		SET
			status = $3,
			current_stage = CASE WHEN $4 <> '' THEN $4 ELSE current_stage END,
			attempt = CASE WHEN $5 > 0 THEN $5 ELSE attempt END,
			last_error = $6,
			updated_at = $7,
			lease_expires_at = CASE WHEN $8 THEN NULL ELSE lease_expires_at END
		WHERE id = $1
		  AND lease_owner = $2
	`
	tag, err := s.pool.Exec(ctx, q,
		workflowID,
		ownerID,
		dbStatus,
		string(currentStage),
		attempt,
		lastErr,
		nowUTC,
		isTerminal,
	)
	if err != nil {
		return fmt.Errorf("orchestrator/repo: update workflow state %q: %w", workflowID, err)
	}
	if tag.RowsAffected() == 1 {
		return nil
	}

	exists, exErr := s.workflowExists(ctx, workflowID)
	if exErr != nil {
		return exErr
	}
	if !exists {
		return orchestrator.ErrWorkflowNotFound
	}
	return orchestrator.ErrLeaseConflict
}

// RecordStep durably checkpoints a workflow stage attempt in orchestrator_workflow_steps.
func (s *PostgresWorkflowStore) RecordStep(ctx context.Context, step orchestrator.WorkflowStep) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.TrimSpace(step.WorkflowID) == "" || strings.TrimSpace(string(step.StageName)) == "" {
		return fmt.Errorf("%w: workflow_id and stage_name are required", orchestrator.ErrValidation)
	}
	dbStatus, err := toDBStepStatus(step.Status)
	if err != nil {
		return err
	}

	attempt := step.Attempt
	if attempt <= 0 {
		attempt = 1
	}

	outputJSON := step.OutputJSON
	if len(outputJSON) == 0 {
		outputJSON = []byte("{}")
	} else if !json.Valid(outputJSON) {
		return fmt.Errorf("%w: step output_json must be valid JSON", orchestrator.ErrValidation)
	}

	startedAt := step.StartedAt.UTC()
	if step.StartedAt.IsZero() {
		startedAt = time.Now().UTC()
	}

	stepID := fmt.Sprintf("%s:%s:%d", step.WorkflowID, step.StageName, attempt)

	const q = `
		INSERT INTO orchestrator_workflow_steps (
			id, workflow_id, stage_name, status, attempt,
			output_json, error_message, started_at, finished_at
		) VALUES (
			$1, $2, $3, $4, $5,
			$6::jsonb, $7, $8, $9
		)
		ON CONFLICT (workflow_id, stage_name, attempt) DO UPDATE SET
			status = EXCLUDED.status,
			output_json = CASE
				WHEN EXCLUDED.output_json <> '{}'::jsonb THEN EXCLUDED.output_json
				ELSE orchestrator_workflow_steps.output_json
			END,
			error_message = EXCLUDED.error_message,
			finished_at = COALESCE(EXCLUDED.finished_at, orchestrator_workflow_steps.finished_at)
	`

	_, err = s.pool.Exec(ctx, q,
		stepID,
		step.WorkflowID,
		string(step.StageName),
		dbStatus,
		attempt,
		outputJSON,
		step.ErrorMessage,
		startedAt,
		nullTime(step.FinishedAt),
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == pgCodeForeignKey {
			return orchestrator.ErrWorkflowNotFound
		}
		return fmt.Errorf("orchestrator/repo: record step %q/%s: %w", step.WorkflowID, step.StageName, err)
	}
	return nil
}

// ListSteps returns the latest checkpoint per stage for workflowID in execution order.
func (s *PostgresWorkflowStore) ListSteps(ctx context.Context, workflowID string) ([]orchestrator.WorkflowStep, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	const q = `
		WITH ranked AS (
			SELECT
				workflow_id,
				stage_name,
				status,
				attempt,
				output_json,
				error_message,
				started_at,
				finished_at,
				MIN(started_at) OVER (PARTITION BY stage_name) AS first_started_at,
				ROW_NUMBER() OVER (
					PARTITION BY stage_name
					ORDER BY attempt DESC, finished_at DESC NULLS LAST, started_at DESC, id DESC
				) AS rn
			FROM orchestrator_workflow_steps
			WHERE workflow_id = $1
		)
		SELECT
			workflow_id, stage_name, status, attempt,
			output_json, error_message, started_at, finished_at
		FROM ranked
		WHERE rn = 1
		ORDER BY
			first_started_at ASC,
			CASE stage_name
				WHEN 'LOCK_VALIDATE'      THEN 1
				WHEN 'PREPARE_RELEASE'    THEN 2
				WHEN 'ACQUIRE_ARTIFACT'   THEN 3
				WHEN 'BUILD'              THEN 4
				WHEN 'STAGE_SECRETS'      THEN 5
				WHEN 'PROVISION_STAGE'    THEN 6
				WHEN 'BOOT_PROBE'         THEN 7
				WHEN 'ATOMIC_CUTOVER'     THEN 8
				WHEN 'POST_DEPLOY_PRUNE'  THEN 9
				WHEN 'ROLLBACK_VALIDATE'  THEN 11
				WHEN 'ROLLBACK_SECRETS'   THEN 12
				WHEN 'ROLLBACK_PROVISION' THEN 13
				WHEN 'ROLLBACK_CUTOVER'   THEN 14
				WHEN 'ROLLBACK_FINALIZE'  THEN 15
				ELSE 100
			END ASC,
			stage_name ASC
	`

	rows, err := s.pool.Query(ctx, q, workflowID)
	if err != nil {
		return nil, fmt.Errorf("orchestrator/repo: list steps %q: %w", workflowID, err)
	}
	defer rows.Close()

	var out []orchestrator.WorkflowStep
	for rows.Next() {
		var (
			wfID       string
			stageName  string
			statusStr  string
			attempt    int
			outputJSON []byte
			errMsg     string
			startedAt  time.Time
			finishedAt *time.Time
		)
		if err := rows.Scan(
			&wfID, &stageName, &statusStr, &attempt,
			&outputJSON, &errMsg, &startedAt, &finishedAt,
		); err != nil {
			return nil, fmt.Errorf("orchestrator/repo: scan step: %w", err)
		}
		st := orchestrator.WorkflowStep{
			WorkflowID:   wfID,
			StageName:    orchestrator.StageName(stageName),
			Status:       fromDBStepStatus(statusStr),
			Attempt:      attempt,
			OutputJSON:   cloneBytes(outputJSON),
			ErrorMessage: errMsg,
			StartedAt:    startedAt.UTC(),
		}
		if finishedAt != nil {
			st.FinishedAt = finishedAt.UTC()
		}
		out = append(out, st)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("orchestrator/repo: iterate steps: %w", err)
	}
	return out, nil
}

type releaseMetadataBlob struct {
	NodeID                   string                    `json:"node_id,omitempty"`
	ReleaseDir               string                    `json:"release_dir,omitempty"`
	UnitName                 string                    `json:"unit_name,omitempty"`
	NginxConfigPath          string                    `json:"nginx_config_path,omitempty"`
	Port                     int32                     `json:"port,omitempty"`
	EnvSnapshot              map[string]string         `json:"env_snapshot,omitempty"`
	ExecStart                []string                  `json:"exec_start,omitempty"`
	ExecReload               []string                  `json:"exec_reload,omitempty"`
	ServiceType              string                    `json:"service_type,omitempty"`
	ReadinessProbe           *orchestrator.ProbeConfig `json:"readiness_probe,omitempty"`
	IrreversibleMigrationRan bool                      `json:"irreversible_migration_ran,omitempty"`
}

func (s *PostgresWorkflowStore) encodeReleaseMetadata(rec orchestrator.ReleaseRecord) ([]byte, error) {
	blob := releaseMetadataBlob{
		NodeID:                   rec.NodeID,
		ReleaseDir:               rec.ReleaseDir,
		UnitName:                 rec.UnitName,
		NginxConfigPath:          rec.NginxConfigPath,
		Port:                     rec.Port,
		EnvSnapshot:              rec.EnvSnapshot,
		ExecStart:                rec.ExecStart,
		ExecReload:               rec.ExecReload,
		ServiceType:              rec.ServiceType,
		ReadinessProbe:           rec.ReadinessProbe,
		IrreversibleMigrationRan: rec.IrreversibleMigrationRan,
	}
	raw, err := json.Marshal(blob)
	if err != nil {
		return nil, fmt.Errorf("orchestrator/repo: marshal release metadata: %w", err)
	}
	if s.encryptor == nil {
		return raw, nil
	}
	ciphertext, err := s.encryptor.Encrypt(raw)
	if err != nil {
		return nil, fmt.Errorf("orchestrator/repo: encrypt release snapshot: %w", err)
	}
	out := make([]byte, len(encryptedSnapshotPrefix)+len(ciphertext))
	copy(out, encryptedSnapshotPrefix)
	copy(out[len(encryptedSnapshotPrefix):], ciphertext)
	return out, nil
}

func (s *PostgresWorkflowStore) decodeReleaseMetadata(raw []byte) (releaseMetadataBlob, error) {
	if len(raw) == 0 {
		return releaseMetadataBlob{}, nil
	}
	plain := raw
	if bytes.HasPrefix(raw, []byte(encryptedSnapshotPrefix)) {
		if s.encryptor == nil {
			return releaseMetadataBlob{}, errors.New("orchestrator/repo: encrypted release snapshot requires encryptor")
		}
		var err error
		plain, err = s.encryptor.Decrypt(raw[len(encryptedSnapshotPrefix):])
		if err != nil {
			return releaseMetadataBlob{}, fmt.Errorf("orchestrator/repo: decrypt release snapshot: %w", err)
		}
	}
	var blob releaseMetadataBlob
	if err := json.Unmarshal(plain, &blob); err != nil {
		return releaseMetadataBlob{}, fmt.Errorf("orchestrator/repo: decode release metadata: %w", err)
	}
	return blob, nil
}

// SaveRelease atomically persists or updates a release record in deployments_releases,
// ensuring at most one active release per application and sequential version_seq numbering.
func (s *PostgresWorkflowStore) SaveRelease(ctx context.Context, rec orchestrator.ReleaseRecord) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.TrimSpace(rec.ReleaseID) == "" || strings.TrimSpace(rec.AppID) == "" {
		return fmt.Errorf("%w: release_id and app_id are required", orchestrator.ErrValidation)
	}

	metaBytes, err := s.encodeReleaseMetadata(rec)
	if err != nil {
		return err
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("orchestrator/repo: begin save release tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Serialize release mutations per application so version_seq and is_active stay atomic.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('deployments_releases:' || $1))`, rec.AppID); err != nil {
		return fmt.Errorf("orchestrator/repo: lock release app scope: %w", err)
	}

	if rec.Active {
		const deactivateQ = `
			UPDATE deployments_releases
			SET is_active = FALSE,
			    status = CASE WHEN status = 'active' THEN 'retained' ELSE status END
			WHERE app_id = $1 AND is_active = TRUE
		`
		if _, err := tx.Exec(ctx, deactivateQ, rec.AppID); err != nil {
			return fmt.Errorf("orchestrator/repo: deactivate prior releases: %w", err)
		}
	}

	relStatus := "retained"
	if rec.Active {
		relStatus = "active"
	}

	nowUTC := time.Now().UTC()
	createdAt := rec.CreatedAt.UTC()
	if rec.CreatedAt.IsZero() {
		createdAt = nowUTC
	}
	var activatedAt *time.Time
	if rec.Active {
		t := nowUTC
		activatedAt = &t
	}

	const updateQ = `
		UPDATE deployments_releases
		SET
			source_ref = $3,
			artifact_key = $4,
			artifact_sha256 = $5,
			env_snapshot_ciphertext = $6,
			status = $7,
			is_active = $8,
			irreversible_migration = $9,
			activated_at = CASE WHEN $8 THEN COALESCE($10, NOW()) ELSE activated_at END
		WHERE app_id = $1 AND id = $2
	`
	tag, err := tx.Exec(ctx, updateQ,
		rec.AppID,
		rec.ReleaseID,
		rec.CommitSHA,
		rec.BlobKey,
		rec.ArtifactSHA256,
		metaBytes,
		relStatus,
		rec.Active,
		rec.IrreversibleMigrationRan,
		activatedAt,
	)
	if err != nil {
		return fmt.Errorf("orchestrator/repo: update release %q: %w", rec.ReleaseID, err)
	}

	if tag.RowsAffected() == 0 {
		var nextSeq int
		if err := tx.QueryRow(ctx,
			`SELECT COALESCE(MAX(version_seq), 0) + 1 FROM deployments_releases WHERE app_id = $1`,
			rec.AppID,
		).Scan(&nextSeq); err != nil {
			return fmt.Errorf("orchestrator/repo: compute version_seq for %q: %w", rec.AppID, err)
		}

		const insertQ = `
			INSERT INTO deployments_releases (
				id, app_id, workflow_id, version_seq, source_type,
				source_ref, artifact_key, artifact_sha256, env_snapshot_ciphertext,
				status, is_active, irreversible_migration, created_by, created_at, activated_at
			) VALUES (
				$1, $2, NULL, $3, 'orchestrator',
				$4, $5, $6, $7,
				$8, $9, $10, '', $11, $12
			)
		`
		if _, err := tx.Exec(ctx, insertQ,
			rec.ReleaseID,
			rec.AppID,
			nextSeq,
			rec.CommitSHA,
			rec.BlobKey,
			rec.ArtifactSHA256,
			metaBytes,
			relStatus,
			rec.Active,
			rec.IrreversibleMigrationRan,
			createdAt,
			activatedAt,
		); err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == pgCodeUniqueViolation {
				return fmt.Errorf("%w: release %q conflicts with existing record", orchestrator.ErrValidation, rec.ReleaseID)
			}
			return fmt.Errorf("orchestrator/repo: insert release %q: %w", rec.ReleaseID, err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("orchestrator/repo: commit release %q: %w", rec.ReleaseID, err)
	}
	return nil
}

// GetActiveRelease returns the currently active release for appID, if any.
func (s *PostgresWorkflowStore) GetActiveRelease(ctx context.Context, appID string) (orchestrator.ReleaseRecord, bool, error) {
	if err := ctx.Err(); err != nil {
		return orchestrator.ReleaseRecord{}, false, err
	}
	const q = `
		SELECT
			id, app_id, source_ref, artifact_key, artifact_sha256,
			env_snapshot_ciphertext, is_active, irreversible_migration, created_at
		FROM deployments_releases
		WHERE app_id = $1 AND is_active = TRUE
		ORDER BY version_seq DESC, created_at DESC
		LIMIT 1
	`
	rec, err := s.scanRelease(s.pool.QueryRow(ctx, q, appID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return orchestrator.ReleaseRecord{}, false, nil
		}
		return orchestrator.ReleaseRecord{}, false, fmt.Errorf("orchestrator/repo: get active release %q: %w", appID, err)
	}
	return rec, true, nil
}

// GetRelease retrieves a specific release scoped to appID.
func (s *PostgresWorkflowStore) GetRelease(ctx context.Context, appID, releaseID string) (orchestrator.ReleaseRecord, bool, error) {
	if err := ctx.Err(); err != nil {
		return orchestrator.ReleaseRecord{}, false, err
	}
	const q = `
		SELECT
			id, app_id, source_ref, artifact_key, artifact_sha256,
			env_snapshot_ciphertext, is_active, irreversible_migration, created_at
		FROM deployments_releases
		WHERE app_id = $1 AND id = $2
	`
	rec, err := s.scanRelease(s.pool.QueryRow(ctx, q, appID, releaseID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return orchestrator.ReleaseRecord{}, false, nil
		}
		return orchestrator.ReleaseRecord{}, false, fmt.Errorf("orchestrator/repo: get release %q/%q: %w", appID, releaseID, err)
	}
	return rec, true, nil
}

// ListReleases returns all retained releases for appID ordered oldest-to-newest.
func (s *PostgresWorkflowStore) ListReleases(ctx context.Context, appID string) ([]orchestrator.ReleaseRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	const q = `
		SELECT
			id, app_id, source_ref, artifact_key, artifact_sha256,
			env_snapshot_ciphertext, is_active, irreversible_migration, created_at
		FROM deployments_releases
		WHERE app_id = $1
		ORDER BY version_seq ASC, created_at ASC, id ASC
	`
	rows, err := s.pool.Query(ctx, q, appID)
	if err != nil {
		return nil, fmt.Errorf("orchestrator/repo: list releases %q: %w", appID, err)
	}
	defer rows.Close()

	return s.scanReleaseRows(rows)
}

// PruneReleases deletes oldest non-active releases for appID, retaining at most the exact
// last `keep` releases while guaranteeing an active release is never deleted.
func (s *PostgresWorkflowStore) PruneReleases(ctx context.Context, appID string, keep int) ([]orchestrator.ReleaseRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if keep <= 0 {
		keep = 5
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("orchestrator/repo: begin prune releases tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('deployments_releases:' || $1))`, appID); err != nil {
		return nil, fmt.Errorf("orchestrator/repo: lock prune app scope: %w", err)
	}

	const q = `
		SELECT
			id, app_id, source_ref, artifact_key, artifact_sha256,
			env_snapshot_ciphertext, is_active, irreversible_migration, created_at
		FROM deployments_releases
		WHERE app_id = $1
		ORDER BY version_seq ASC, created_at ASC, id ASC
	`
	rows, err := tx.Query(ctx, q, appID)
	if err != nil {
		return nil, fmt.Errorf("orchestrator/repo: load releases for prune %q: %w", appID, err)
	}
	list, scanErr := s.scanReleaseRows(rows)
	rows.Close()
	if scanErr != nil {
		return nil, scanErr
	}

	if len(list) <= keep {
		if err := tx.Commit(ctx); err != nil {
			return nil, fmt.Errorf("orchestrator/repo: commit noop prune: %w", err)
		}
		return nil, nil
	}

	cut := len(list) - keep
	pruned := make([]orchestrator.ReleaseRecord, 0, cut)
	kept := make([]orchestrator.ReleaseRecord, 0, len(list))

	for i, rec := range list {
		if i < cut && !rec.Active {
			pruned = append(pruned, rec)
		} else {
			kept = append(kept, rec)
		}
	}
	for len(kept) > keep {
		removed := false
		for i, rec := range kept {
			if !rec.Active {
				pruned = append(pruned, rec)
				kept = append(kept[:i], kept[i+1:]...)
				removed = true
				break
			}
		}
		if !removed {
			break
		}
	}

	if len(pruned) > 0 {
		ids := make([]string, len(pruned))
		for i, rec := range pruned {
			ids[i] = rec.ReleaseID
		}
		if _, err := tx.Exec(ctx,
			`DELETE FROM deployments_releases WHERE app_id = $1 AND id = ANY($2)`,
			appID, ids,
		); err != nil {
			return nil, fmt.Errorf("orchestrator/repo: delete pruned releases for %q: %w", appID, err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("orchestrator/repo: commit prune releases: %w", err)
	}
	return pruned, nil
}

type deadLetterPayloadEnvelope struct {
	WorkflowType orchestrator.WorkflowType `json:"workflow_type,omitempty"`
	AppID        string                    `json:"app_id,omitempty"`
	LastStage    orchestrator.StageName    `json:"last_stage,omitempty"`
	Payload      json.RawMessage           `json:"payload,omitempty"`
	PayloadB64   string                    `json:"payload_b64,omitempty"`
}

// SaveDeadLetter persists a dead-lettered workflow record into orchestrator_dead_letters.
func (s *PostgresWorkflowStore) SaveDeadLetter(ctx context.Context, rec orchestrator.DeadLetterRecord) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	id := strings.TrimSpace(rec.ID)
	if id == "" {
		if strings.TrimSpace(rec.WorkflowID) != "" {
			id = "dlq-" + rec.WorkflowID
		} else {
			id = "dlq-" + randomHex(8)
		}
	}
	msgID := rec.WorkflowID
	if msgID == "" {
		msgID = id
	}
	attempts := rec.Attempt
	if attempts <= 0 {
		attempts = 1
	}
	createdAt := rec.DeadLetteredAt.UTC()
	if rec.DeadLetteredAt.IsZero() {
		createdAt = time.Now().UTC()
	}

	env := deadLetterPayloadEnvelope{
		WorkflowType: rec.WorkflowType,
		AppID:        rec.AppID,
		LastStage:    rec.LastStage,
	}
	if len(rec.PayloadJSON) > 0 {
		if json.Valid(rec.PayloadJSON) {
			env.Payload = cloneBytes(rec.PayloadJSON)
		} else {
			env.PayloadB64 = base64.StdEncoding.EncodeToString(rec.PayloadJSON)
		}
	}
	envBytes, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("orchestrator/repo: marshal dead letter payload: %w", err)
	}

	const q = `
		INSERT INTO orchestrator_dead_letters (
			id, workflow_id, stream_name, message_id,
			payload_json, reason, attempts, created_at
		) VALUES (
			$1, $2, $3, $4,
			$5::jsonb, $6, $7, $8
		)
		ON CONFLICT (id) DO UPDATE SET
			workflow_id = EXCLUDED.workflow_id,
			stream_name = EXCLUDED.stream_name,
			message_id = EXCLUDED.message_id,
			payload_json = EXCLUDED.payload_json,
			reason = EXCLUDED.reason,
			attempts = EXCLUDED.attempts,
			created_at = EXCLUDED.created_at
	`
	_, err = s.pool.Exec(ctx, q,
		id,
		nullString(rec.WorkflowID),
		DefaultWorkflowDLQStream,
		msgID,
		envBytes,
		rec.Reason,
		attempts,
		createdAt,
	)
	if err != nil {
		return fmt.Errorf("orchestrator/repo: save dead letter %q: %w", id, err)
	}
	return nil
}

// ListDeadLetters returns all dead-letter records from orchestrator_dead_letters ordered chronologically.
func (s *PostgresWorkflowStore) ListDeadLetters(ctx context.Context) ([]orchestrator.DeadLetterRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	const q = `
		SELECT
			id, COALESCE(workflow_id, ''), payload_json, reason, attempts, created_at
		FROM orchestrator_dead_letters
		ORDER BY created_at ASC, id ASC
	`
	rows, err := s.pool.Query(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("orchestrator/repo: list dead letters: %w", err)
	}
	defer rows.Close()

	var out []orchestrator.DeadLetterRecord
	for rows.Next() {
		var (
			id        string
			wfID      string
			rawJSON   []byte
			reason    string
			attempts  int
			createdAt time.Time
		)
		if err := rows.Scan(&id, &wfID, &rawJSON, &reason, &attempts, &createdAt); err != nil {
			return nil, fmt.Errorf("orchestrator/repo: scan dead letter: %w", err)
		}

		rec := orchestrator.DeadLetterRecord{
			ID:             id,
			WorkflowID:     wfID,
			Attempt:        attempts,
			Reason:         reason,
			DeadLetteredAt: createdAt.UTC(),
		}

		var env deadLetterPayloadEnvelope
		if err := json.Unmarshal(rawJSON, &env); err == nil &&
			(env.WorkflowType != "" || env.AppID != "" || env.LastStage != "" || len(env.Payload) > 0 || env.PayloadB64 != "") {
			rec.WorkflowType = env.WorkflowType
			rec.AppID = env.AppID
			rec.LastStage = env.LastStage
			if env.PayloadB64 != "" {
				if decoded, decErr := base64.StdEncoding.DecodeString(env.PayloadB64); decErr == nil {
					rec.PayloadJSON = decoded
				}
			} else if len(env.Payload) > 0 {
				rec.PayloadJSON = cloneBytes(env.Payload)
			}
		} else {
			rec.PayloadJSON = cloneBytes(rawJSON)
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("orchestrator/repo: iterate dead letters: %w", err)
	}
	return out, nil
}

func (s *PostgresWorkflowStore) workflowExists(ctx context.Context, id string) (bool, error) {
	var exists bool
	if err := s.pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM orchestrator_workflows WHERE id = $1)`, id,
	).Scan(&exists); err != nil {
		return false, fmt.Errorf("orchestrator/repo: check workflow existence %q: %w", id, err)
	}
	return exists, nil
}

func scanWorkflow(row pgx.Row) (orchestrator.Workflow, error) {
	var (
		id             string
		wfType         string
		appID          string
		nodeID         string
		buildNodeID    string
		idemKey        string
		statusStr      string
		currentStage   string
		attempt        int
		maxAttempts    int
		leaseOwner     string
		leaseExpiresAt *time.Time
		payloadJSON    []byte
		lastErr        string
		createdAt      time.Time
		updatedAt      time.Time
	)
	if err := row.Scan(
		&id, &wfType, &appID, &nodeID, &buildNodeID,
		&idemKey, &statusStr, &currentStage, &attempt, &maxAttempts,
		&leaseOwner, &leaseExpiresAt, &payloadJSON, &lastErr,
		&createdAt, &updatedAt,
	); err != nil {
		return orchestrator.Workflow{}, err
	}

	if idemKey == autoIdempotencyPrefix+id {
		idemKey = ""
	}
	wf := orchestrator.Workflow{
		ID:             id,
		WorkflowType:   orchestrator.WorkflowType(wfType),
		AppID:          appID,
		NodeID:         nodeID,
		BuildNodeID:    buildNodeID,
		IdempotencyKey: idemKey,
		Status:         fromDBWorkflowStatus(statusStr),
		CurrentStage:   orchestrator.StageName(currentStage),
		Attempt:        attempt,
		MaxAttempts:    maxAttempts,
		LeaseOwner:     leaseOwner,
		PayloadJSON:    cloneBytes(payloadJSON),
		LastError:      lastErr,
		CreatedAt:      createdAt.UTC(),
		UpdatedAt:      updatedAt.UTC(),
	}
	if leaseExpiresAt != nil {
		wf.LeaseExpiresAt = leaseExpiresAt.UTC()
	}
	return wf, nil
}

func scanWorkflowRows(rows pgx.Rows) ([]orchestrator.Workflow, error) {
	var out []orchestrator.Workflow
	for rows.Next() {
		wf, err := scanWorkflow(rows)
		if err != nil {
			return nil, fmt.Errorf("orchestrator/repo: scan workflow row: %w", err)
		}
		out = append(out, wf)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("orchestrator/repo: iterate workflow rows: %w", err)
	}
	return out, nil
}

func (s *PostgresWorkflowStore) scanRelease(row pgx.Row) (orchestrator.ReleaseRecord, error) {
	var (
		id                    string
		appID                 string
		commitSHA             string
		blobKey               string
		artifactSHA256        string
		metaRaw               []byte
		isActive              bool
		irreversibleMigration bool
		createdAt             time.Time
	)
	if err := row.Scan(
		&id, &appID, &commitSHA, &blobKey, &artifactSHA256,
		&metaRaw, &isActive, &irreversibleMigration, &createdAt,
	); err != nil {
		return orchestrator.ReleaseRecord{}, err
	}
	meta, err := s.decodeReleaseMetadata(metaRaw)
	if err != nil {
		return orchestrator.ReleaseRecord{}, err
	}
	return orchestrator.ReleaseRecord{
		ReleaseID:                id,
		AppID:                    appID,
		NodeID:                   meta.NodeID,
		ReleaseDir:               meta.ReleaseDir,
		UnitName:                 meta.UnitName,
		NginxConfigPath:          meta.NginxConfigPath,
		Port:                     meta.Port,
		CommitSHA:                commitSHA,
		ArtifactSHA256:           artifactSHA256,
		BlobKey:                  blobKey,
		EnvSnapshot:              meta.EnvSnapshot,
		ExecStart:                meta.ExecStart,
		ExecReload:               meta.ExecReload,
		ServiceType:              meta.ServiceType,
		ReadinessProbe:           meta.ReadinessProbe,
		IrreversibleMigrationRan: irreversibleMigration || meta.IrreversibleMigrationRan,
		Active:                   isActive,
		CreatedAt:                createdAt.UTC(),
	}, nil
}

func (s *PostgresWorkflowStore) scanReleaseRows(rows pgx.Rows) ([]orchestrator.ReleaseRecord, error) {
	var out []orchestrator.ReleaseRecord
	for rows.Next() {
		rec, err := s.scanRelease(rows)
		if err != nil {
			return nil, fmt.Errorf("orchestrator/repo: scan release row: %w", err)
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("orchestrator/repo: iterate release rows: %w", err)
	}
	return out, nil
}

func toDBWorkflowStatus(s orchestrator.WorkflowStatus) (string, error) {
	switch strings.ToLower(strings.TrimSpace(string(s))) {
	case "", "pending":
		return "pending", nil
	case "running":
		return "running", nil
	case "succeeded":
		return "succeeded", nil
	case "failed":
		return "failed", nil
	case "rolled_back":
		return "rolled_back", nil
	case "dead_lettered":
		return "dead_lettered", nil
	case "cancelled":
		return "cancelled", nil
	default:
		return "", fmt.Errorf("%w: invalid workflow status %q", orchestrator.ErrValidation, s)
	}
}

func fromDBWorkflowStatus(s string) orchestrator.WorkflowStatus {
	return orchestrator.WorkflowStatus(strings.ToUpper(strings.TrimSpace(s)))
}

func toDBStepStatus(s orchestrator.StepStatus) (string, error) {
	switch strings.ToLower(strings.TrimSpace(string(s))) {
	case "", "pending":
		return "pending", nil
	case "running":
		return "running", nil
	case "succeeded":
		return "succeeded", nil
	case "failed":
		return "failed", nil
	case "skipped":
		return "skipped", nil
	case "rolled_back":
		return "rolled_back", nil
	default:
		return "", fmt.Errorf("%w: invalid step status %q", orchestrator.ErrValidation, s)
	}
}

func fromDBStepStatus(s string) orchestrator.StepStatus {
	return orchestrator.StepStatus(strings.ToUpper(strings.TrimSpace(s)))
}

func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func nullTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UTC()
}

func cloneBytes(in []byte) []byte {
	if in == nil {
		return nil
	}
	out := make([]byte, len(in))
	copy(out, in)
	return out
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}
