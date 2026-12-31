package server

import (
	"net/url"
	"regexp"
	"strings"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/ops"
)

var (
	reDBLoginUser  = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,64}$`)
	reS3BucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
)

func validateSQLDatabaseEngine(engine agentv1.DatabaseEngine) error {
	switch engine {
	case agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL,
		agentv1.DatabaseEngine_DATABASE_ENGINE_MYSQL,
		agentv1.DatabaseEngine_DATABASE_ENGINE_MARIADB:
		return nil
	default:
		return invalidArg("unsupported database engine %v (supported: POSTGRESQL, MYSQL, MARIADB)", engine)
	}
}

func validateS3Target(target *agentv1.BackupS3Target) error {
	if target == nil {
		return invalidArg("s3_target must not be nil")
	}
	ep := strings.TrimSpace(target.GetEndpoint())
	if ep == "" || hasControlChars(ep) {
		return invalidArg("s3_target.endpoint is required")
	}
	u, err := url.Parse(ep)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return invalidArg("invalid s3_target.endpoint %q", ep)
	}
	bucket := target.GetBucket()
	if !reS3BucketName.MatchString(bucket) || strings.Contains(bucket, "..") {
		return invalidArg("invalid s3_target.bucket %q", bucket)
	}
	if strings.TrimSpace(target.GetAccessKeyId()) == "" || strings.TrimSpace(target.GetSecretAccessKey()) == "" {
		return invalidArg("s3_target.access_key_id and secret_access_key are required")
	}
	if hasControlChars(target.GetAccessKeyId()) || hasControlChars(target.GetSecretAccessKey()) {
		return invalidArg("s3_target credentials contain forbidden control characters")
	}
	if region := strings.TrimSpace(target.GetRegion()); region != "" {
		if hasControlChars(region) || strings.ContainsAny(region, " /\t") {
			return invalidArg("invalid s3_target.region %q", region)
		}
	}
	if prefix := target.GetPrefix(); prefix != "" {
		if hasControlChars(prefix) || strings.Contains(prefix, "\\") || strings.Contains(prefix, "..") {
			return invalidArg("invalid s3_target.prefix %q", prefix)
		}
	}
	return nil
}

func validateBackupDatabaseSpec(idx int, spec *agentv1.BackupDatabaseSpec) error {
	if spec == nil {
		return invalidArg("databases[%d] must not be nil", idx)
	}
	if err := validateSQLDatabaseEngine(spec.GetEngine()); err != nil {
		return invalidArg("databases[%d]: %v", idx, err)
	}
	if err := ops.ValidateDBIdentifier(spec.GetDatabaseName()); err != nil {
		return invalidArg("databases[%d].database_name: %v", idx, err)
	}
	if u := spec.GetUsername(); u != "" && !reDBLoginUser.MatchString(u) {
		return invalidArg("databases[%d].username %q is invalid", idx, u)
	}
	if strings.ContainsAny(spec.GetPassword(), "\x00\n\r") {
		return invalidArg("databases[%d].password contains forbidden control characters", idx)
	}
	if err := validateHostOrIP(spec.GetHost()); err != nil {
		return invalidArg("databases[%d].host: %v", idx, err)
	}
	if err := validateAnyPort(spec.GetPort()); err != nil {
		return invalidArg("databases[%d].port: %v", idx, err)
	}
	return nil
}

// --- Database RPC Validators (36-39) ---

func ValidateProvisionDatabaseRequest(req *agentv1.ProvisionDatabaseRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := validateSQLDatabaseEngine(req.GetEngine()); err != nil {
		return err
	}
	if err := ops.ValidateDBIdentifier(req.GetDatabaseName()); err != nil {
		return invalidArg("invalid database_name: %v", err)
	}
	if err := ops.ValidateDBIdentifier(req.GetUsername()); err != nil {
		return invalidArg("invalid username: %v", err)
	}
	if err := ops.ValidateDBPassword(req.GetPassword()); err != nil {
		return invalidArg("invalid password: %v", err)
	}
	if err := validateHostOrIP(req.GetHost()); err != nil {
		return err
	}
	if err := validateAnyPort(req.GetPort()); err != nil {
		return err
	}
	if hasControlChars(req.GetAdminDsn()) {
		return invalidArg("admin_dsn contains forbidden control characters")
	}
	return nil
}

func ValidateDropDatabaseRequest(req *agentv1.DropDatabaseRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := validateSQLDatabaseEngine(req.GetEngine()); err != nil {
		return err
	}
	if err := ops.ValidateDBIdentifier(req.GetDatabaseName()); err != nil {
		return invalidArg("invalid database_name: %v", err)
	}
	if req.GetDropUser() || req.GetUsername() != "" {
		if err := ops.ValidateDBIdentifier(req.GetUsername()); err != nil {
			return invalidArg("invalid username: %v", err)
		}
	}
	if hasControlChars(req.GetAdminDsn()) {
		return invalidArg("admin_dsn contains forbidden control characters")
	}
	return nil
}

func ValidateDumpDatabaseRequest(req *agentv1.DumpDatabaseRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := validateSQLDatabaseEngine(req.GetEngine()); err != nil {
		return err
	}
	if err := ops.ValidateDBIdentifier(req.GetDatabaseName()); err != nil {
		return invalidArg("invalid database_name: %v", err)
	}
	if u := req.GetUsername(); u != "" && !reDBLoginUser.MatchString(u) {
		return invalidArg("invalid username %q", u)
	}
	if strings.ContainsAny(req.GetPassword(), "\x00\n\r") {
		return invalidArg("password contains forbidden control characters")
	}
	if err := validateHostOrIP(req.GetHost()); err != nil {
		return err
	}
	if err := validateAnyPort(req.GetPort()); err != nil {
		return err
	}
	if req.GetOutputPath() != "" {
		if err := ValidatePath(req.GetOutputPath(), true); err != nil {
			return err
		}
		if isForbiddenSecretsRef(req.GetOutputPath()) {
			return invalidArg("output_path must not target %s", forbiddenSecretsPref)
		}
	}
	return nil
}

func ValidateRestoreDatabaseRequest(req *agentv1.RestoreDatabaseRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := validateSQLDatabaseEngine(req.GetEngine()); err != nil {
		return err
	}
	if err := ops.ValidateDBIdentifier(req.GetDatabaseName()); err != nil {
		return invalidArg("invalid database_name: %v", err)
	}
	if u := req.GetUsername(); u != "" && !reDBLoginUser.MatchString(u) {
		return invalidArg("invalid username %q", u)
	}
	if strings.ContainsAny(req.GetPassword(), "\x00\n\r") {
		return invalidArg("password contains forbidden control characters")
	}
	if err := validateHostOrIP(req.GetHost()); err != nil {
		return err
	}
	if err := validateAnyPort(req.GetPort()); err != nil {
		return err
	}
	if err := ValidatePath(req.GetInputPath(), true); err != nil {
		return err
	}
	if req.GetExpectedSha256() != "" && !reSHA256Hex.MatchString(req.GetExpectedSha256()) {
		return invalidArg("invalid expected_sha256")
	}
	return nil
}

// --- Backup RPC Validators (40-41) ---

func ValidateCreateAppBackupRequest(req *agentv1.CreateAppBackupRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := validateSafeID("snapshot_id", req.GetSnapshotId(), true); err != nil {
		return err
	}
	if req.GetAppDir() != "" {
		if err := ValidatePath(req.GetAppDir(), true); err != nil {
			return err
		}
	}
	if !req.GetIncludeFiles() && !req.GetIncludeDatabases() {
		return invalidArg("at least one of include_files or include_databases must be true")
	}
	if req.GetLocalDestPath() == "" && req.GetS3Target() == nil {
		return invalidArg("local_dest_path or s3_target is required")
	}
	if req.GetLocalDestPath() != "" {
		if err := ValidatePath(req.GetLocalDestPath(), true); err != nil {
			return err
		}
		if isForbiddenSecretsRef(req.GetLocalDestPath()) {
			return invalidArg("local_dest_path must not target %s", forbiddenSecretsPref)
		}
	}
	if req.GetS3Target() != nil {
		if err := validateS3Target(req.GetS3Target()); err != nil {
			return err
		}
	}
	if n := len(req.GetEncryptionKey()); n != 0 && n != 32 {
		return invalidArg("encryption_key must be 0 or 32 bytes (AES-256), got %d", n)
	}
	for i, db := range req.GetDatabases() {
		if err := validateBackupDatabaseSpec(i, db); err != nil {
			return err
		}
	}
	return nil
}

func ValidateRestoreAppBackupRequest(req *agentv1.RestoreAppBackupRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := validateSafeID("snapshot_id", req.GetSnapshotId(), false); err != nil {
		return err
	}
	if !req.GetRestoreFiles() && !req.GetRestoreDatabases() {
		return invalidArg("at least one of restore_files or restore_databases must be true")
	}
	if req.GetS3Target() != nil {
		if err := validateS3Target(req.GetS3Target()); err != nil {
			return err
		}
		sp := strings.TrimSpace(req.GetStoragePath())
		if sp == "" || hasControlChars(sp) || strings.Contains(sp, "..") || strings.Contains(sp, "\\") {
			return invalidArg("invalid s3 storage_path %q", req.GetStoragePath())
		}
	} else {
		if err := ValidatePath(req.GetStoragePath(), true); err != nil {
			return err
		}
	}
	if req.GetTargetAppDir() != "" {
		if err := ValidatePath(req.GetTargetAppDir(), true); err != nil {
			return err
		}
	}
	if n := len(req.GetEncryptionKey()); n != 0 && n != 32 {
		return invalidArg("encryption_key must be 0 or 32 bytes (AES-256), got %d", n)
	}
	if !reSHA256Hex.MatchString(strings.TrimSpace(req.GetExpectedSha256())) {
		return invalidArg("expected_sha256 must be a 64-character hex digest")
	}
	if req.GetUid() < 0 || req.GetGid() < 0 {
		return invalidArg("uid and gid must be non-negative")
	}
	for i, db := range req.GetDatabases() {
		if err := validateBackupDatabaseSpec(i, db); err != nil {
			return err
		}
	}
	return nil
}
