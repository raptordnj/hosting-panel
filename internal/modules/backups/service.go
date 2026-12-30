package backups

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
)

var (
	targetNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)
	s3BucketRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	cronFieldRe  = regexp.MustCompile(`^[0-9*/,?-]+$`)
)

var allowedCronMacros = map[string]struct{}{
	"@hourly":  {},
	"@daily":   {},
	"@weekly":  {},
	"@monthly": {},
	"@yearly":  {},
}

// Dependencies wires all narrow consumer interfaces required by Service.
type Dependencies struct {
	Store               BackupStore
	Authorizer          Authorizer
	Apps                AppScopeLookup
	Databases           DatabaseSpecLookup
	NodeAgent           NodeAgentPort
	Cache               BackupCache
	TxRunner            TxRunner
	Encryptor           *crypto.Encryptor
	BackupEncryptionKey []byte // Optional 32-byte AES-256 key used to encrypt/decrypt backup archives.
	Now                 func() time.Time
}

// Service manages backup storage targets (local and S3/R2/MinIO/B2), per-app backup policies,
// and on-demand backup/restore operations delegated to node-agent over gRPC.
type Service struct {
	store     BackupStore
	authz     Authorizer
	apps      AppScopeLookup
	databases DatabaseSpecLookup
	nodeAgent NodeAgentPort
	cache     BackupCache
	txRunner  TxRunner
	encryptor *crypto.Encryptor
	encKey    []byte
	now       func() time.Time
}

// NewService constructs a backups Service.
func NewService(deps Dependencies) *Service {
	txRunner := deps.TxRunner
	if txRunner == nil {
		txRunner = directTxRunner{evictor: deps.Cache}
	}
	nowFn := deps.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	var encKey []byte
	if len(deps.BackupEncryptionKey) > 0 {
		encKey = make([]byte, len(deps.BackupEncryptionKey))
		copy(encKey, deps.BackupEncryptionKey)
	}
	return &Service{
		store:     deps.Store,
		authz:     deps.Authorizer,
		apps:      deps.Apps,
		databases: deps.Databases,
		nodeAgent: deps.NodeAgent,
		cache:     deps.Cache,
		txRunner:  txRunner,
		encryptor: deps.Encryptor,
		encKey:    encKey,
		now:       nowFn,
	}
}

type directTxRunner struct {
	evictor BackupCache
}

func (d directTxRunner) RunInTx(ctx context.Context, fn func(ctx context.Context, tx TxContext) error) error {
	tx := &memoryTxContext{}
	if err := fn(ctx, tx); err != nil {
		return err
	}
	if d.evictor != nil && (len(tx.keys) > 0 || len(tx.tags) > 0) {
		return d.evictor.Evict(ctx, tx.keys, tx.tags)
	}
	return nil
}

func newID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return prefix + "_" + hex.EncodeToString(b)
}

func validateSafeAbsPath(p string) error {
	if strings.TrimSpace(p) == "" || strings.TrimSpace(p) != p {
		return fmt.Errorf("%w: path must not be empty or have surrounding whitespace", ErrInvalidInput)
	}
	if strings.ContainsAny(p, "\x00\n\r;") {
		return fmt.Errorf("%w: path contains forbidden control characters", ErrInvalidInput)
	}
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("%w: path must be absolute", ErrInvalidInput)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return fmt.Errorf("%w: path must not contain traversal", ErrInvalidInput)
		}
	}
	if path.Clean(p) != p {
		return fmt.Errorf("%w: path must be clean", ErrInvalidInput)
	}
	return nil
}

func validateCronSchedule(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 128 {
		return "", fmt.Errorf("%w: schedule is required", ErrInvalidInput)
	}
	if strings.ContainsAny(s, "\x00\n\r;`$()|&<>\"'") {
		return "", fmt.Errorf("%w: schedule contains disallowed characters", ErrInvalidInput)
	}
	if _, ok := allowedCronMacros[strings.ToLower(s)]; ok {
		return strings.ToLower(s), nil
	}
	fields := strings.Fields(s)
	if len(fields) != 5 {
		return "", fmt.Errorf("%w: schedule must be a 5-field cron expression or @hourly/@daily/@weekly/@monthly", ErrInvalidInput)
	}
	for _, f := range fields {
		if !cronFieldRe.MatchString(f) {
			return "", fmt.Errorf("%w: invalid cron field %q", ErrInvalidInput, f)
		}
	}
	return strings.Join(fields, " "), nil
}

func validateTargetConfig(kind TargetKind, cfg TargetConfig) (TargetConfig, error) {
	switch kind {
	case TargetKindLocal:
		lp := strings.TrimSpace(cfg.LocalPath)
		if err := validateSafeAbsPath(lp); err != nil {
			return TargetConfig{}, fmt.Errorf("config.local_path: %w", err)
		}
		return TargetConfig{LocalPath: lp}, nil

	case TargetKindS3:
		bucket := strings.TrimSpace(cfg.Bucket)
		if !s3BucketRe.MatchString(bucket) {
			return TargetConfig{}, fmt.Errorf("%w: invalid S3 bucket %q", ErrInvalidInput, bucket)
		}
		ak := strings.TrimSpace(cfg.AccessKeyID)
		sk := strings.TrimSpace(cfg.SecretAccessKey)
		if ak == "" || sk == "" {
			return TargetConfig{}, fmt.Errorf("%w: S3 access_key_id and secret_access_key are required", ErrInvalidInput)
		}
		if strings.ContainsAny(ak+sk, "\x00\n\r") {
			return TargetConfig{}, fmt.Errorf("%w: S3 credentials contain control characters", ErrInvalidInput)
		}
		endpoint := strings.TrimSpace(cfg.Endpoint)
		if endpoint != "" {
			u, err := url.Parse(endpoint)
			if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
				return TargetConfig{}, fmt.Errorf("%w: invalid S3 endpoint URL %q", ErrInvalidInput, endpoint)
			}
		}
		region := strings.TrimSpace(cfg.Region)
		if region == "" {
			region = "auto"
		}
		if strings.ContainsAny(region, "\x00\n\r \t") {
			return TargetConfig{}, fmt.Errorf("%w: invalid S3 region %q", ErrInvalidInput, region)
		}
		prefix := strings.Trim(strings.TrimSpace(cfg.Prefix), "/")
		if prefix != "" {
			if strings.ContainsAny(prefix, "\x00\n\r") || strings.Contains(prefix, "..") {
				return TargetConfig{}, fmt.Errorf("%w: invalid S3 prefix %q", ErrInvalidInput, prefix)
			}
		}
		return TargetConfig{
			Endpoint:        endpoint,
			Region:          region,
			Bucket:          bucket,
			Prefix:          prefix,
			AccessKeyID:     ak,
			SecretAccessKey: sk,
			ForcePathStyle:  cfg.ForcePathStyle,
		}, nil

	default:
		return TargetConfig{}, fmt.Errorf("%w: kind must be 'local' or 's3'", ErrInvalidInput)
	}
}

func (s *Service) requireGlobalAdmin(ctx context.Context, userID string) error {
	if s.authz == nil || strings.TrimSpace(userID) == "" {
		return ErrForbidden
	}
	scope, err := s.authz.AllowedScope(ctx, userID)
	if err != nil {
		return err
	}
	if !scope.All {
		return ErrForbidden
	}
	ok, err := s.authz.CanAccess(ctx, userID, PermBackupTargetsManage, "", nil)
	if err != nil {
		return err
	}
	if !ok {
		return ErrForbidden
	}
	return nil
}

func (s *Service) resolveAuthorizedApp(ctx context.Context, userID, appID, perm string) (AppScope, error) {
	if s.authz == nil || strings.TrimSpace(userID) == "" {
		return AppScope{}, ErrForbidden
	}
	if strings.TrimSpace(appID) == "" {
		return AppScope{}, ErrNotFound
	}
	scope, err := s.authz.AllowedScope(ctx, userID)
	if err != nil {
		return AppScope{}, err
	}
	if scope.IsEmpty() {
		return AppScope{}, ErrNotFound
	}
	if s.apps == nil {
		return AppScope{}, ErrUnavailable
	}
	app, err := s.apps.GetAppScope(ctx, appID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return AppScope{}, ErrNotFound
		}
		return AppScope{}, err
	}
	// Fail-closed 404 IDOR check: out-of-scope callers MUST receive ErrNotFound (404).
	if !scope.Allows(app.ZoneID, app.SubzoneID) {
		return AppScope{}, ErrNotFound
	}
	ok, err := s.authz.CanAccess(ctx, userID, perm, app.ZoneID, app.SubzoneID)
	if err != nil {
		return AppScope{}, err
	}
	if !ok {
		return AppScope{}, ErrForbidden
	}
	return app.Clone(), nil
}

func (s *Service) decryptTargetConfig(rec BackupTargetRecord) (TargetConfig, error) {
	if s.encryptor == nil {
		return TargetConfig{}, ErrUnavailable
	}
	pt, err := s.encryptor.Decrypt(rec.ConfigCiphertext)
	if err != nil {
		return TargetConfig{}, fmt.Errorf("backups: decrypt target %s config: %w", rec.ID, err)
	}
	var cfg TargetConfig
	if err := json.Unmarshal(pt, &cfg); err != nil {
		return TargetConfig{}, fmt.Errorf("backups: decode target %s config: %w", rec.ID, err)
	}
	return cfg, nil
}

func (s *Service) maskTargetRecord(rec BackupTargetRecord) (BackupTarget, error) {
	cfg, err := s.decryptTargetConfig(rec)
	if err != nil {
		return BackupTarget{}, err
	}
	return BackupTarget{
		ID:        rec.ID,
		Name:      rec.Name,
		Kind:      rec.Kind,
		Config:    cfg.Mask(),
		IsDefault: rec.IsDefault,
		CreatedAt: rec.CreatedAt,
		UpdatedAt: rec.UpdatedAt,
	}, nil
}

// --- Storage Targets ---

// ListTargets returns all configured backup targets with credentials masked (global_admin only),
// served from the two-tier immutable cache (`backups:targets:v1:all`, tag `backups:targets`, L1 30s / L2 10m).
func (s *Service) ListTargets(ctx context.Context, userID string) ([]BackupTarget, error) {
	if err := s.requireGlobalAdmin(ctx, userID); err != nil {
		return nil, err
	}
	if s.store == nil || s.encryptor == nil {
		return nil, ErrUnavailable
	}

	loadAll := func(ctx context.Context) (TargetListSnapshot, bool, error) {
		records, err := s.store.ListTargetRecords(ctx)
		if err != nil {
			return TargetListSnapshot{}, false, err
		}
		items := make([]BackupTarget, 0, len(records))
		for _, rec := range records {
			masked, mErr := s.maskTargetRecord(rec)
			if mErr != nil {
				return TargetListSnapshot{}, false, mErr
			}
			items = append(items, masked)
		}
		return TargetListSnapshot{Items: items}.Clone(), true, nil
	}

	if s.cache != nil {
		snap, found, err := s.cache.GetOrLoadTargets(ctx, CacheKeyTargets, loadAll)
		if err != nil {
			return nil, err
		}
		if !found {
			return []BackupTarget{}, nil
		}
		return snap.Clone().Items, nil
	}

	snap, _, err := loadAll(ctx)
	if err != nil {
		return nil, err
	}
	return snap.Items, nil
}

// CreateTarget creates a new local or S3/R2/MinIO/B2 backup target (global_admin only),
// encrypting credentials at rest via AES-256-GCM and evicting `backups:targets:v1:all` strictly post-commit.
func (s *Service) CreateTarget(ctx context.Context, userID string, req CreateTargetRequest) (BackupTarget, error) {
	if err := s.requireGlobalAdmin(ctx, userID); err != nil {
		return BackupTarget{}, err
	}
	if s.store == nil || s.encryptor == nil {
		return BackupTarget{}, ErrUnavailable
	}
	name := strings.TrimSpace(req.Name)
	if !targetNameRe.MatchString(name) {
		return BackupTarget{}, fmt.Errorf("%w: invalid target name %q", ErrInvalidInput, req.Name)
	}
	cfg, err := validateTargetConfig(req.Kind, req.Config)
	if err != nil {
		return BackupTarget{}, err
	}

	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		return BackupTarget{}, fmt.Errorf("backups: marshal target config: %w", err)
	}
	ciphertext, err := s.encryptor.Encrypt(cfgBytes)
	if err != nil {
		return BackupTarget{}, fmt.Errorf("backups: encrypt target config: %w", err)
	}

	now := s.now()
	rec := BackupTargetRecord{
		ID:               newID("bkt"),
		Name:             name,
		Kind:             req.Kind,
		ConfigCiphertext: ciphertext,
		IsDefault:        req.IsDefault,
		CreatedAt:        now,
		UpdatedAt:        now,
	}

	err = s.txRunner.RunInTx(ctx, func(ctx context.Context, tx TxContext) error {
		if err := s.store.CreateTarget(ctx, rec); err != nil {
			return err
		}
		tx.DeferEvict([]string{CacheKeyTargets}, []string{CacheTagTargets})
		return nil
	})
	if err != nil {
		return BackupTarget{}, err
	}

	return BackupTarget{
		ID:        rec.ID,
		Name:      rec.Name,
		Kind:      rec.Kind,
		Config:    cfg.Mask(),
		IsDefault: rec.IsDefault,
		CreatedAt: rec.CreatedAt,
		UpdatedAt: rec.UpdatedAt,
	}, nil
}

// DeleteTarget removes a backup target (global_admin only) and evicts `backups:targets:v1:all` strictly post-commit.
// Returns ErrConflict if any backup policy still references the target.
func (s *Service) DeleteTarget(ctx context.Context, userID, targetID string) error {
	if err := s.requireGlobalAdmin(ctx, userID); err != nil {
		return err
	}
	if s.store == nil {
		return ErrUnavailable
	}
	if strings.TrimSpace(targetID) == "" {
		return ErrNotFound
	}
	return s.txRunner.RunInTx(ctx, func(ctx context.Context, tx TxContext) error {
		if err := s.store.DeleteTarget(ctx, targetID); err != nil {
			return err
		}
		tx.DeferEvict([]string{CacheKeyTargets}, []string{CacheTagTargets})
		return nil
	})
}

// --- Per-App Backup Policy ---

func (s *Service) loadPolicyCached(ctx context.Context, appID string) (BackupPolicy, error) {
	if s.cache != nil {
		pol, found, err := s.cache.GetOrLoadPolicy(ctx, CacheKeyPolicy(appID), func(ctx context.Context) (BackupPolicy, bool, error) {
			p, err := s.store.GetPolicy(ctx, appID)
			if errors.Is(err, ErrNotFound) {
				return BackupPolicy{}, false, nil
			}
			if err != nil {
				return BackupPolicy{}, false, err
			}
			return p.Clone(), true, nil
		})
		if err != nil {
			return BackupPolicy{}, err
		}
		if !found {
			return BackupPolicy{}, ErrNotFound
		}
		return pol.Clone(), nil
	}
	return s.store.GetPolicy(ctx, appID)
}

// GetPolicy returns an application's backup policy from the two-tier immutable cache
// (`backups:policy:v1:{appId}`, tag `backups:app:{appId}`, L1 30s / L2 10m, negative-cached on miss).
func (s *Service) GetPolicy(ctx context.Context, userID, appID string) (BackupPolicy, error) {
	if _, err := s.resolveAuthorizedApp(ctx, userID, appID, PermAppsRead); err != nil {
		return BackupPolicy{}, err
	}
	if s.store == nil {
		return BackupPolicy{}, ErrUnavailable
	}
	return s.loadPolicyCached(ctx, appID)
}

// UpsertPolicy validates and persists an application's backup policy inside a transaction
// with strictly post-commit eviction of `backups:policy:v1:{appId}` and tag `backups:app:{appId}`.
func (s *Service) UpsertPolicy(ctx context.Context, userID, appID string, req UpsertPolicyRequest) (BackupPolicy, error) {
	if _, err := s.resolveAuthorizedApp(ctx, userID, appID, PermAppsWrite); err != nil {
		return BackupPolicy{}, err
	}
	if s.store == nil {
		return BackupPolicy{}, ErrUnavailable
	}

	targetID := strings.TrimSpace(req.TargetID)
	if targetID == "" {
		def, err := s.store.GetDefaultTarget(ctx)
		if err != nil {
			return BackupPolicy{}, fmt.Errorf("%w: target_id is required when no default backup target exists", ErrInvalidInput)
		}
		targetID = def.ID
	} else {
		if _, err := s.store.GetTarget(ctx, targetID); err != nil {
			return BackupPolicy{}, err
		}
	}

	schedule, err := validateCronSchedule(req.Schedule)
	if err != nil {
		return BackupPolicy{}, err
	}

	includeFiles := true
	if req.IncludeFiles != nil {
		includeFiles = *req.IncludeFiles
	}
	includeDBs := true
	if req.IncludeDatabases != nil {
		includeDBs = *req.IncludeDatabases
	}
	if !includeFiles && !includeDBs {
		return BackupPolicy{}, fmt.Errorf("%w: at least one of include_files or include_databases must be true", ErrInvalidInput)
	}

	retention := req.RetentionCount
	if retention == 0 {
		retention = DefaultRetentionCount
	}
	if retention < 1 || retention > MaxRetentionCount {
		return BackupPolicy{}, fmt.Errorf("%w: retention_count must be between 1 and %d", ErrInvalidInput, MaxRetentionCount)
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	now := s.now()
	pol := BackupPolicy{
		ID:               newID("bkp"),
		AppID:            appID,
		TargetID:         targetID,
		Schedule:         schedule,
		IncludeFiles:     includeFiles,
		IncludeDatabases: includeDBs,
		RetentionCount:   retention,
		Enabled:          enabled,
		CreatedAt:        now,
		UpdatedAt:        now,
	}

	var saved BackupPolicy
	err = s.txRunner.RunInTx(ctx, func(ctx context.Context, tx TxContext) error {
		var upsertErr error
		saved, upsertErr = s.store.UpsertPolicy(ctx, pol)
		if upsertErr != nil {
			return upsertErr
		}
		tx.DeferEvict([]string{CacheKeyPolicy(appID)}, []string{CacheTagApp(appID)})
		return nil
	})
	if err != nil {
		return BackupPolicy{}, err
	}
	return saved.Clone(), nil
}

// --- Backup Snapshots (Strict no-store — NEVER cached) ---

// ListSnapshots returns all backup snapshots for an app directly from PostgreSQL (strict no-store).
func (s *Service) ListSnapshots(ctx context.Context, userID, appID string) ([]BackupSnapshot, error) {
	if _, err := s.resolveAuthorizedApp(ctx, userID, appID, PermAppsRead); err != nil {
		return nil, err
	}
	if s.store == nil {
		return nil, ErrUnavailable
	}
	snaps, err := s.store.ListSnapshots(ctx, appID)
	if err != nil {
		return nil, err
	}
	if snaps == nil {
		return []BackupSnapshot{}, nil
	}
	return snaps, nil
}

func targetToRPC(kind TargetKind, cfg TargetConfig, appID, snapshotID string, encrypted bool) (localDest string, s3Target *agentv1.BackupS3Target) {
	ext := ".tar.gz"
	if encrypted {
		ext = ".tar.gz.enc"
	}
	switch kind {
	case TargetKindLocal:
		return path.Join(cfg.LocalPath, appID, snapshotID+ext), nil
	case TargetKindS3:
		prefix := cfg.Prefix
		if prefix != "" {
			prefix = prefix + "/" + appID
		} else {
			prefix = appID
		}
		return "", &agentv1.BackupS3Target{
			Endpoint:        cfg.Endpoint,
			Region:          cfg.Region,
			Bucket:          cfg.Bucket,
			Prefix:          prefix,
			AccessKeyId:     cfg.AccessKeyID,
			SecretAccessKey: cfg.SecretAccessKey,
			ForcePathStyle:  cfg.ForcePathStyle,
		}
	default:
		return "", nil
	}
}

// CreateSnapshot triggers an on-demand application backup on the target node-agent via CreateAppBackup
// and records its lifecycle in backup_snapshots (strict no-store).
func (s *Service) CreateSnapshot(ctx context.Context, userID, appID string, req TriggerBackupRequest) (BackupSnapshot, error) {
	app, err := s.resolveAuthorizedApp(ctx, userID, appID, PermAppsWrite)
	if err != nil {
		return BackupSnapshot{}, err
	}
	if s.store == nil || s.nodeAgent == nil || s.encryptor == nil {
		return BackupSnapshot{}, ErrUnavailable
	}
	if strings.TrimSpace(app.NodeID) == "" {
		return BackupSnapshot{}, fmt.Errorf("%w: application has no assigned target node", ErrInvalidInput)
	}

	// Load optional policy to inherit defaults for target/include flags.
	var policyPtr *BackupPolicy
	if pol, pErr := s.loadPolicyCached(ctx, appID); pErr == nil {
		policyPtr = &pol
	}

	var targetRec BackupTargetRecord
	if tid := strings.TrimSpace(req.TargetID); tid != "" {
		targetRec, err = s.store.GetTarget(ctx, tid)
		if err != nil {
			return BackupSnapshot{}, err
		}
	} else if policyPtr != nil && policyPtr.TargetID != "" {
		targetRec, err = s.store.GetTarget(ctx, policyPtr.TargetID)
		if err != nil {
			return BackupSnapshot{}, err
		}
	} else {
		targetRec, err = s.store.GetDefaultTarget(ctx)
		if err != nil {
			return BackupSnapshot{}, fmt.Errorf("%w: no backup target configured for application", ErrInvalidInput)
		}
	}

	includeFiles := true
	includeDBs := true
	if policyPtr != nil {
		includeFiles = policyPtr.IncludeFiles
		includeDBs = policyPtr.IncludeDatabases
	}
	if req.IncludeFiles != nil {
		includeFiles = *req.IncludeFiles
	}
	if req.IncludeDatabases != nil {
		includeDBs = *req.IncludeDatabases
	}
	if !includeFiles && !includeDBs {
		return BackupSnapshot{}, fmt.Errorf("%w: at least one of include_files or include_databases must be true", ErrInvalidInput)
	}

	kind := strings.TrimSpace(req.Kind)
	if kind == "" {
		switch {
		case includeFiles && includeDBs:
			kind = "full"
		case includeFiles:
			kind = "files"
		default:
			kind = "database"
		}
	}

	var encKey []byte
	wantEncrypt := len(s.encKey) == 32
	if req.Encrypt != nil {
		wantEncrypt = *req.Encrypt
	}
	if wantEncrypt {
		if len(s.encKey) != 32 {
			return BackupSnapshot{}, fmt.Errorf("%w: backup encryption key (32 bytes) is not configured", ErrUnavailable)
		}
		encKey = make([]byte, 32)
		copy(encKey, s.encKey)
	}

	targetCfg, err := s.decryptTargetConfig(targetRec)
	if err != nil {
		return BackupSnapshot{}, err
	}

	var dbSpecs []*agentv1.BackupDatabaseSpec
	if includeDBs && s.databases != nil {
		dbSpecs, err = s.databases.ListBackupDatabaseSpecs(ctx, appID)
		if err != nil {
			return BackupSnapshot{}, fmt.Errorf("backups: resolve app databases: %w", err)
		}
	}

	now := s.now()
	snapID := newID("bks")
	targetIDCopy := targetRec.ID
	var policyIDPtr *string
	if policyPtr != nil {
		pid := policyPtr.ID
		policyIDPtr = &pid
	}

	localDest, s3Target := targetToRPC(targetRec.Kind, targetCfg, appID, snapID, wantEncrypt)
	initial := BackupSnapshot{
		ID:        snapID,
		AppID:     appID,
		PolicyID:  policyIDPtr,
		TargetID:  &targetIDCopy,
		Status:    SnapshotStatusRunning,
		Kind:      kind,
		Encrypted: wantEncrypt,
		StartedAt: &now,
		CreatedAt: now,
	}

	if err := s.txRunner.RunInTx(ctx, func(ctx context.Context, _ TxContext) error {
		return s.store.CreateSnapshot(ctx, initial)
	}); err != nil {
		return BackupSnapshot{}, err
	}

	resp, rpcErr := s.nodeAgent.CreateAppBackup(ctx, app.NodeID, &agentv1.CreateAppBackupRequest{
		AppId:            appID,
		SnapshotId:       snapID,
		AppDir:           app.EffectiveAppDir(),
		IncludeFiles:     includeFiles,
		IncludeDatabases: includeDBs,
		Databases:        dbSpecs,
		LocalDestPath:    localDest,
		S3Target:         s3Target,
		EncryptionKey:    encKey,
	})

	finishedAt := s.now()
	if rpcErr != nil {
		failed := initial.Clone()
		failed.Status = SnapshotStatusFailed
		failed.ErrorMessage = rpcErr.Error()
		failed.CompletedAt = &finishedAt
		_ = s.txRunner.RunInTx(ctx, func(ctx context.Context, _ TxContext) error {
			return s.store.UpdateSnapshot(ctx, failed)
		})
		return BackupSnapshot{}, fmt.Errorf("backups: create snapshot on node %s: %w", app.NodeID, rpcErr)
	}

	completed := initial.Clone()
	completed.Status = SnapshotStatusCompleted
	completed.StoragePath = resp.GetStoragePath()
	if completed.StoragePath == "" {
		completed.StoragePath = localDest
	}
	completed.SizeBytes = resp.GetSizeBytes()
	completed.SHA256 = resp.GetSha256()
	completed.Encrypted = resp.GetEncrypted() || wantEncrypt
	if resp.GetCompletedAtUnixMs() > 0 {
		ts := time.UnixMilli(resp.GetCompletedAtUnixMs()).UTC()
		completed.CompletedAt = &ts
	} else {
		completed.CompletedAt = &finishedAt
	}

	if err := s.txRunner.RunInTx(ctx, func(ctx context.Context, _ TxContext) error {
		return s.store.UpdateSnapshot(ctx, completed)
	}); err != nil {
		return BackupSnapshot{}, err
	}
	return completed.Clone(), nil
}

// RestoreSnapshot restores a completed snapshot onto the application's target node via RestoreAppBackup.
func (s *Service) RestoreSnapshot(ctx context.Context, userID, appID, snapshotID string, req RestoreBackupRequest) (RestoreBackupResult, error) {
	app, err := s.resolveAuthorizedApp(ctx, userID, appID, PermAppsWrite)
	if err != nil {
		return RestoreBackupResult{}, err
	}
	if s.store == nil || s.nodeAgent == nil || s.encryptor == nil {
		return RestoreBackupResult{}, ErrUnavailable
	}
	if strings.TrimSpace(snapshotID) == "" {
		return RestoreBackupResult{}, ErrNotFound
	}

	snap, err := s.store.GetSnapshot(ctx, appID, snapshotID)
	if err != nil {
		return RestoreBackupResult{}, err
	}
	if snap.Status != SnapshotStatusCompleted && snap.Status != SnapshotStatusSucceeded {
		return RestoreBackupResult{}, fmt.Errorf("%w: snapshot %q is in status %q and cannot be restored", ErrConflict, snap.ID, snap.Status)
	}

	restoreFiles := true
	if req.RestoreFiles != nil {
		restoreFiles = *req.RestoreFiles
	}
	restoreDBs := true
	if req.RestoreDatabases != nil {
		restoreDBs = *req.RestoreDatabases
	}
	if !restoreFiles && !restoreDBs {
		return RestoreBackupResult{}, fmt.Errorf("%w: at least one of restore_files or restore_databases must be true", ErrInvalidInput)
	}

	var s3Target *agentv1.BackupS3Target
	if snap.TargetID != nil && *snap.TargetID != "" {
		targetRec, tErr := s.store.GetTarget(ctx, *snap.TargetID)
		if tErr != nil && !errors.Is(tErr, ErrNotFound) {
			return RestoreBackupResult{}, tErr
		}
		if tErr == nil && targetRec.Kind == TargetKindS3 {
			cfg, dErr := s.decryptTargetConfig(targetRec)
			if dErr != nil {
				return RestoreBackupResult{}, dErr
			}
			_, s3Target = targetToRPC(targetRec.Kind, cfg, appID, snap.ID, snap.Encrypted)
		}
	}

	var encKey []byte
	if snap.Encrypted {
		if len(s.encKey) != 32 {
			return RestoreBackupResult{}, fmt.Errorf("%w: backup encryption key (32 bytes) required to restore encrypted snapshot", ErrUnavailable)
		}
		encKey = make([]byte, 32)
		copy(encKey, s.encKey)
	}

	var dbSpecs []*agentv1.BackupDatabaseSpec
	if restoreDBs && s.databases != nil {
		dbSpecs, err = s.databases.ListBackupDatabaseSpecs(ctx, appID)
		if err != nil {
			return RestoreBackupResult{}, fmt.Errorf("backups: resolve app databases for restore: %w", err)
		}
	}

	resp, err := s.nodeAgent.RestoreAppBackup(ctx, app.NodeID, &agentv1.RestoreAppBackupRequest{
		AppId:            appID,
		SnapshotId:       snap.ID,
		StoragePath:      snap.StoragePath,
		S3Target:         s3Target,
		TargetAppDir:     app.EffectiveAppDir(),
		RestoreFiles:     restoreFiles,
		RestoreDatabases: restoreDBs,
		Databases:        dbSpecs,
		EncryptionKey:    encKey,
		ExpectedSha256:   snap.SHA256,
		Uid:              app.UID,
		Gid:              app.GID,
	})
	if err != nil {
		return RestoreBackupResult{}, fmt.Errorf("backups: restore snapshot on node %s: %w", app.NodeID, err)
	}

	completedAt := s.now()
	if resp.GetCompletedAtUnixMs() > 0 {
		completedAt = time.UnixMilli(resp.GetCompletedAtUnixMs()).UTC()
	}
	return RestoreBackupResult{
		SnapshotID:        snap.ID,
		AppID:             appID,
		Restored:          resp.GetRestored(),
		FilesRestored:     resp.GetFilesRestored(),
		DatabasesRestored: resp.GetDatabasesRestored(),
		CompletedAt:       completedAt,
		Message:           resp.GetMessage(),
	}, nil
}

// DeleteSnapshot deletes a snapshot record scoped strictly to appID (strict no-store).
func (s *Service) DeleteSnapshot(ctx context.Context, userID, appID, snapshotID string) error {
	if _, err := s.resolveAuthorizedApp(ctx, userID, appID, PermAppsWrite); err != nil {
		return err
	}
	if s.store == nil {
		return ErrUnavailable
	}
	if strings.TrimSpace(snapshotID) == "" {
		return ErrNotFound
	}
	return s.txRunner.RunInTx(ctx, func(ctx context.Context, _ TxContext) error {
		return s.store.DeleteSnapshot(ctx, appID, snapshotID)
	})
}
