package main

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/ops"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// --- Database Adapter ---

type databaseAdapter struct {
	cfg   AgentRuntimeConfig
	dbMgr *ops.DatabaseManager
}

func protoToOpsDBEngine(e agentv1.DatabaseEngine) (ops.DBEngine, error) {
	switch e {
	case agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL:
		return ops.DBEnginePostgres, nil
	case agentv1.DatabaseEngine_DATABASE_ENGINE_MYSQL:
		return ops.DBEngineMySQL, nil
	case agentv1.DatabaseEngine_DATABASE_ENGINE_MARIADB:
		return ops.DBEngineMariaDB, nil
	default:
		return "", fmt.Errorf("%w: %v", ops.ErrInvalidDBEngine, e)
	}
}

func dbManagerWithConn(base *ops.DatabaseManager, engine ops.DBEngine, host string, port int32, connUser, connPass, adminDSN string) *ops.DatabaseManager {
	cfg := base.Config
	if adminDSN != "" {
		if u, err := url.Parse(adminDSN); err == nil {
			dsnHost := u.Hostname()
			dsnPort, _ := strconv.Atoi(u.Port())
			var dsnUser, dsnPass string
			if u.User != nil {
				dsnUser = u.User.Username()
				dsnPass, _ = u.User.Password()
			}
			switch engine {
			case ops.DBEnginePostgres:
				if dsnHost != "" {
					cfg.PostgresHost = dsnHost
				}
				if dsnPort > 0 {
					cfg.PostgresPort = dsnPort
				}
				if dsnUser != "" {
					cfg.PostgresAdmin = dsnUser
				}
				if dsnPass != "" {
					cfg.PostgresPassword = dsnPass
				}
			case ops.DBEngineMySQL, ops.DBEngineMariaDB:
				if dsnHost != "" {
					cfg.MySQLHost = dsnHost
				}
				if dsnPort > 0 {
					cfg.MySQLPort = dsnPort
				}
				if dsnUser != "" {
					cfg.MySQLAdmin = dsnUser
				}
				if dsnPass != "" {
					cfg.MySQLPassword = dsnPass
				}
			}
		}
	}

	switch engine {
	case ops.DBEnginePostgres:
		if host != "" {
			cfg.PostgresHost = host
		}
		if port > 0 {
			cfg.PostgresPort = int(port)
		}
		if connUser != "" {
			cfg.PostgresAdmin = connUser
		}
		if connPass != "" {
			cfg.PostgresPassword = connPass
		}
	case ops.DBEngineMySQL, ops.DBEngineMariaDB:
		if host != "" {
			cfg.MySQLHost = host
		}
		if port > 0 {
			cfg.MySQLPort = int(port)
		}
		if connUser != "" {
			cfg.MySQLAdmin = connUser
		}
		if connPass != "" {
			cfg.MySQLPassword = connPass
		}
	}
	return ops.NewDatabaseManager(base.Runner, cfg)
}

func (a *databaseAdapter) ProvisionDatabase(ctx context.Context, req *agentv1.ProvisionDatabaseRequest) (*agentv1.ProvisionDatabaseResponse, error) {
	engine, err := protoToOpsDBEngine(req.GetEngine())
	if err != nil {
		return nil, err
	}
	mgr := dbManagerWithConn(a.dbMgr, engine, req.GetHost(), req.GetPort(), "", "", req.GetAdminDsn())
	created := true
	if err := mgr.ProvisionDatabase(ctx, engine, req.GetDatabaseName(), req.GetUsername(), req.GetPassword()); err != nil {
		if engine == ops.DBEnginePostgres && strings.Contains(strings.ToLower(err.Error()), "already exists") {
			if rerr := mgr.RotatePassword(ctx, engine, req.GetUsername(), req.GetPassword()); rerr != nil {
				return nil, rerr
			}
			created = false
		} else {
			return nil, err
		}
	}

	host := req.GetHost()
	if host == "" {
		host = "127.0.0.1"
	}
	port := req.GetPort()
	if port == 0 {
		if engine == ops.DBEnginePostgres {
			port = 5432
		} else {
			port = 3306
		}
	}
	return &agentv1.ProvisionDatabaseResponse{
		DatabaseName: req.GetDatabaseName(),
		Username:     req.GetUsername(),
		Host:         host,
		Port:         port,
		Created:      created,
	}, nil
}

func (a *databaseAdapter) DropDatabase(ctx context.Context, req *agentv1.DropDatabaseRequest) (*agentv1.DropDatabaseResponse, error) {
	engine, err := protoToOpsDBEngine(req.GetEngine())
	if err != nil {
		return nil, err
	}
	mgr := dbManagerWithConn(a.dbMgr, engine, "", 0, "", "", req.GetAdminDsn())
	dbUser := ""
	if req.GetDropUser() {
		dbUser = req.GetUsername()
	}
	if err := mgr.DropDatabase(ctx, engine, req.GetDatabaseName(), dbUser); err != nil {
		return nil, err
	}
	return &agentv1.DropDatabaseResponse{Dropped: true}, nil
}

func (a *databaseAdapter) ensureAllowedAppDumpPath(appID, candidate string) error {
	allowedRoots := []string{
		filepath.Join(a.cfg.DumpsDir, appID),
		filepath.Join(a.cfg.BackupsDir, appID),
		filepath.Join(a.cfg.AppsRoot, appID),
	}
	for _, root := range allowedRoots {
		if ensureContainedStrict(root, candidate) == nil {
			if err := verifyNoSymlinkEscapeExisting(root, candidate); err != nil {
				return status.Errorf(codes.PermissionDenied, "path %q escapes allowed app root: %v", candidate, err)
			}
			return nil
		}
	}
	return status.Errorf(codes.PermissionDenied, "path %q is outside app %q allowed dump directories", candidate, appID)
}

func (a *databaseAdapter) DumpDatabase(ctx context.Context, req *agentv1.DumpDatabaseRequest) (*agentv1.DumpDatabaseResponse, error) {
	outPath := strings.TrimSpace(req.GetOutputPath())
	if outPath == "" {
		ext := ".sql.gz"
		if !req.GetGzip() {
			ext = ".sql"
		}
		outPath = filepath.Join(a.cfg.DumpsDir, req.GetAppId(), fmt.Sprintf("%s-%s%s", req.GetDatabaseName(), time.Now().UTC().Format("20060102T150405Z"), ext))
	}
	if err := a.ensureAllowedAppDumpPath(req.GetAppId(), outPath); err != nil {
		return nil, err
	}
	engine, err := protoToOpsDBEngine(req.GetEngine())
	if err != nil {
		return nil, err
	}
	mgr := dbManagerWithConn(a.dbMgr, engine, req.GetHost(), req.GetPort(), req.GetUsername(), req.GetPassword(), "")

	outDir := filepath.Dir(outPath)
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return nil, fmt.Errorf("create dump output dir: %w", err)
	}
	tmp, err := os.CreateTemp(outDir, ".db-dump-*.tmp")
	if err != nil {
		return nil, fmt.Errorf("create temp dump file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return nil, err
	}

	start := time.Now()
	hasher := sha256.New()
	var written int64

	if req.GetGzip() {
		cw := &byteCountWriter{w: io.MultiWriter(tmp, hasher)}
		if err := mgr.DumpDatabase(ctx, engine, req.GetDatabaseName(), cw); err != nil {
			_ = tmp.Close()
			return nil, err
		}
		written = cw.n
	} else {
		// DumpDatabase emits gzip; stream-decompress into plain SQL file when gzip=false.
		pr, pw := io.Pipe()
		dumpErrCh := make(chan error, 1)
		go func() {
			err := mgr.DumpDatabase(ctx, engine, req.GetDatabaseName(), pw)
			_ = pw.CloseWithError(err)
			dumpErrCh <- err
		}()
		gzr, gerr := gzip.NewReader(pr)
		if gerr != nil {
			_ = pr.Close()
			<-dumpErrCh
			_ = tmp.Close()
			return nil, fmt.Errorf("decompress dump stream: %w", gerr)
		}
		n, copyErr := io.Copy(io.MultiWriter(tmp, hasher), gzr)
		closeGzrErr := gzr.Close()
		_ = pr.Close()
		dumpErr := <-dumpErrCh
		if dumpErr != nil {
			_ = tmp.Close()
			return nil, dumpErr
		}
		if copyErr != nil {
			_ = tmp.Close()
			return nil, copyErr
		}
		if closeGzrErr != nil {
			_ = tmp.Close()
			return nil, closeGzrErr
		}
		written = n
	}

	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	if err := os.Rename(tmpPath, outPath); err != nil {
		return nil, err
	}
	cleanup = false

	return &agentv1.DumpDatabaseResponse{
		OutputPath: outPath,
		SizeBytes:  written,
		Sha256:     hex.EncodeToString(hasher.Sum(nil)),
		DurationMs: time.Since(start).Milliseconds(),
	}, nil
}

type byteCountWriter struct {
	w io.Writer
	n int64
}

func (c *byteCountWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func (a *databaseAdapter) RestoreDatabase(ctx context.Context, req *agentv1.RestoreDatabaseRequest) (*agentv1.RestoreDatabaseResponse, error) {
	if err := a.ensureAllowedAppDumpPath(req.GetAppId(), req.GetInputPath()); err != nil {
		return nil, err
	}
	engine, err := protoToOpsDBEngine(req.GetEngine())
	if err != nil {
		return nil, err
	}
	mgr := dbManagerWithConn(a.dbMgr, engine, req.GetHost(), req.GetPort(), req.GetUsername(), req.GetPassword(), "")

	f, err := os.Open(req.GetInputPath())
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	if expected := strings.ToLower(strings.TrimSpace(req.GetExpectedSha256())); expected != "" {
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return nil, fmt.Errorf("hash dump file: %w", err)
		}
		actual := hex.EncodeToString(h.Sum(nil))
		if subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) != 1 {
			return nil, fmt.Errorf("%w: expected %s, got %s", ops.ErrChecksumMismatch, expected, actual)
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return nil, fmt.Errorf("rewind dump file: %w", err)
		}
	}

	start := time.Now()
	if err := mgr.RestoreDatabase(ctx, engine, req.GetDatabaseName(), f); err != nil {
		return nil, err
	}
	return &agentv1.RestoreDatabaseResponse{
		Restored:   true,
		DurationMs: time.Since(start).Milliseconds(),
		Message:    "database restored",
	}, nil
}

// --- Backup Adapter ---

type backupAdapter struct {
	cfg       AgentRuntimeConfig
	backupMgr *ops.BackupManager
	dbMgr     *ops.DatabaseManager
}

func newS3ClientFromProto(t *agentv1.BackupS3Target) (*ops.S3Client, error) {
	return ops.NewS3Client(ops.S3Config{
		Endpoint:        t.GetEndpoint(),
		Region:          t.GetRegion(),
		Bucket:          t.GetBucket(),
		AccessKeyID:     t.GetAccessKeyId(),
		SecretAccessKey: t.GetSecretAccessKey(),
		UsePathStyle:    t.GetForcePathStyle(),
	})
}

func (a *backupAdapter) ensureAllowedAppBackupPath(appID, candidate string) error {
	allowedRoot := filepath.Join(a.cfg.BackupsDir, appID)
	if err := ensureContainedStrict(allowedRoot, candidate); err != nil {
		return status.Errorf(codes.PermissionDenied, "backup path %q must reside inside %s", candidate, allowedRoot)
	}
	if err := verifyNoSymlinkEscapeExisting(allowedRoot, candidate); err != nil {
		return status.Errorf(codes.PermissionDenied, "backup path %q escapes %s: %v", candidate, allowedRoot, err)
	}
	return nil
}

func (a *backupAdapter) CreateAppBackup(ctx context.Context, req *agentv1.CreateAppBackupRequest) (*agentv1.CreateAppBackupResponse, error) {
	appRoot := filepath.Join(a.cfg.AppsRoot, req.GetAppId())
	srcAppDir := appRoot
	if req.GetAppDir() != "" {
		if err := ensureContained(appRoot, req.GetAppDir()); err != nil {
			return nil, status.Errorf(codes.PermissionDenied, "app_dir escapes app root: %v", err)
		}
		srcAppDir = req.GetAppDir()
	}
	if req.GetLocalDestPath() != "" {
		if err := a.ensureAllowedAppBackupPath(req.GetAppId(), req.GetLocalDestPath()); err != nil {
			return nil, err
		}
	}

	tmpDir, err := os.MkdirTemp("", "hp-backup-*")
	if err != nil {
		return nil, fmt.Errorf("create temp backup dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	if !req.GetIncludeFiles() {
		emptyDir := filepath.Join(tmpDir, "empty-app")
		if err := os.MkdirAll(emptyDir, 0o700); err != nil {
			return nil, err
		}
		srcAppDir = emptyDir
	}

	var dumpPaths []string
	if req.GetIncludeDatabases() && len(req.GetDatabases()) > 0 {
		dumpsDir := filepath.Join(tmpDir, "dumps")
		if err := os.MkdirAll(dumpsDir, 0o700); err != nil {
			return nil, err
		}
		for _, db := range req.GetDatabases() {
			engine, err := protoToOpsDBEngine(db.GetEngine())
			if err != nil {
				return nil, err
			}
			mgr := dbManagerWithConn(a.dbMgr, engine, db.GetHost(), db.GetPort(), db.GetUsername(), db.GetPassword(), "")
			dumpPath := filepath.Join(dumpsDir, fmt.Sprintf("%s_%s.sql.gz", engine, db.GetDatabaseName()))
			df, err := os.OpenFile(dumpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
			if err != nil {
				return nil, err
			}
			derr := mgr.DumpDatabase(ctx, engine, db.GetDatabaseName(), df)
			cerr := df.Close()
			if derr != nil {
				return nil, derr
			}
			if cerr != nil {
				return nil, cerr
			}
			dumpPaths = append(dumpPaths, dumpPath)
		}
	}

	ext := ".tar.gz"
	if len(req.GetEncryptionKey()) == 32 {
		ext = ".tar.gz.enc"
	}

	localDest := req.GetLocalDestPath()
	if localDest == "" {
		localDest = filepath.Join(tmpDir, req.GetSnapshotId()+ext)
	}

	snapRes, err := a.backupMgr.CreateSnapshot(ctx, srcAppDir, dumpPaths, localDest, req.GetEncryptionKey())
	if err != nil {
		return nil, err
	}

	storagePath := snapRes.Path
	if s3Target := req.GetS3Target(); s3Target != nil {
		s3Client, err := newS3ClientFromProto(s3Target)
		if err != nil {
			return nil, err
		}
		prefix := strings.Trim(s3Target.GetPrefix(), "/")
		var key string
		if prefix == req.GetAppId() || strings.HasSuffix(prefix, "/"+req.GetAppId()) {
			key = path.Join(prefix, req.GetSnapshotId()+ext)
		} else {
			key = path.Join(prefix, req.GetAppId(), req.GetSnapshotId()+ext)
		}
		f, err := os.Open(snapRes.Path)
		if err != nil {
			return nil, err
		}
		_, putErr := s3Client.PutObject(ctx, key, f, snapRes.SizeBytes, "application/octet-stream")
		_ = f.Close()
		if putErr != nil {
			return nil, putErr
		}
		storagePath = fmt.Sprintf("s3://%s/%s", s3Target.GetBucket(), key)
	}

	return &agentv1.CreateAppBackupResponse{
		SnapshotId:        req.GetSnapshotId(),
		StoragePath:       storagePath,
		SizeBytes:         snapRes.SizeBytes,
		Sha256:            snapRes.SHA256,
		Encrypted:         snapRes.Encrypted,
		CompletedAtUnixMs: time.Now().UnixMilli(),
	}, nil
}

func (a *backupAdapter) RestoreAppBackup(ctx context.Context, req *agentv1.RestoreAppBackupRequest) (*agentv1.RestoreAppBackupResponse, error) {
	appRoot := filepath.Join(a.cfg.AppsRoot, req.GetAppId())
	targetAppDir := appRoot
	if req.GetTargetAppDir() != "" {
		if err := ensureContained(appRoot, req.GetTargetAppDir()); err != nil {
			return nil, status.Errorf(codes.PermissionDenied, "target_app_dir escapes app root: %v", err)
		}
		targetAppDir = req.GetTargetAppDir()
	}

	if req.GetS3Target() == nil {
		if err := a.ensureAllowedAppBackupPath(req.GetAppId(), req.GetStoragePath()); err != nil {
			return nil, err
		}
	}

	workTmp, err := os.MkdirTemp("", "hp-restore-*")
	if err != nil {
		return nil, fmt.Errorf("create restore work dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(workTmp) }()

	snapshotPath := req.GetStoragePath()
	if s3Target := req.GetS3Target(); s3Target != nil {
		s3Client, err := newS3ClientFromProto(s3Target)
		if err != nil {
			return nil, err
		}
		key := strings.TrimSpace(req.GetStoragePath())
		s3Prefix := fmt.Sprintf("s3://%s/", s3Target.GetBucket())
		key = strings.TrimPrefix(key, s3Prefix)
		key = strings.TrimPrefix(key, "/")
		rc, _, err := s3Client.GetObject(ctx, key)
		if err != nil {
			return nil, err
		}
		dlPath := filepath.Join(workTmp, "downloaded.snapshot")
		df, err := os.OpenFile(dlPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			_ = rc.Close()
			return nil, err
		}
		_, copyErr := io.Copy(df, rc)
		closeErr := errors.Join(rc.Close(), df.Close())
		if copyErr != nil {
			return nil, copyErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		snapshotPath = dlPath
	}

	extractStageDir := filepath.Join(workTmp, "extracted")
	restoreRes, err := a.backupMgr.RestoreSnapshot(ctx, snapshotPath, extractStageDir, req.GetEncryptionKey(), req.GetExpectedSha256())
	if err != nil {
		return nil, err
	}

	var filesRestored int32
	if req.GetRestoreFiles() {
		if fi, statErr := os.Stat(restoreRes.AppDir); statErr == nil && fi.IsDir() {
			if err := os.MkdirAll(filepath.Dir(targetAppDir), 0o750); err != nil {
				return nil, err
			}
			// Copy extracted app dir into a sibling stage dir under target's parent for atomic replace.
			siblingStage, err := os.MkdirTemp(filepath.Dir(targetAppDir), ".restore-app-*")
			if err != nil {
				return nil, err
			}
			cleanupSibling := true
			defer func() {
				if cleanupSibling {
					_ = os.RemoveAll(siblingStage)
				}
			}()
			if err := copyDirPreserve(restoreRes.AppDir, siblingStage); err != nil {
				return nil, err
			}
			if err := os.Chmod(siblingStage, 0o750); err != nil {
				return nil, err
			}
			if os.Geteuid() == 0 && (req.GetUid() > 0 || req.GetGid() > 0) {
				_ = chownRecursive(siblingStage, int(req.GetUid()), int(req.GetGid()))
			}
			if err := replaceDirAtomic(siblingStage, targetAppDir); err != nil {
				return nil, err
			}
			cleanupSibling = false
			filesRestored = int32(restoreRes.ExtractedFiles)
		}
	}

	var dbsRestored int32
	if req.GetRestoreDatabases() && len(req.GetDatabases()) > 0 {
		for _, db := range req.GetDatabases() {
			engine, err := protoToOpsDBEngine(db.GetEngine())
			if err != nil {
				return nil, err
			}
			candidates := []string{
				filepath.Join(restoreRes.DBDumpsDir, fmt.Sprintf("%s_%s.sql.gz", engine, db.GetDatabaseName())),
				filepath.Join(restoreRes.DBDumpsDir, db.GetDatabaseName()+".sql.gz"),
				filepath.Join(restoreRes.DBDumpsDir, db.GetDatabaseName()+".sql"),
			}
			var dumpFile string
			for _, c := range candidates {
				if fi, serr := os.Stat(c); serr == nil && fi.Mode().IsRegular() {
					dumpFile = c
					break
				}
			}
			if dumpFile == "" {
				return nil, status.Errorf(codes.NotFound, "database dump for %s (%s) not found in snapshot", db.GetDatabaseName(), engine)
			}
			f, err := os.Open(dumpFile)
			if err != nil {
				return nil, err
			}
			mgr := dbManagerWithConn(a.dbMgr, engine, db.GetHost(), db.GetPort(), db.GetUsername(), db.GetPassword(), "")
			rerr := mgr.RestoreDatabase(ctx, engine, db.GetDatabaseName(), f)
			_ = f.Close()
			if rerr != nil {
				return nil, rerr
			}
			dbsRestored++
		}
	}

	return &agentv1.RestoreAppBackupResponse{
		Restored:          true,
		FilesRestored:     filesRestored,
		DatabasesRestored: dbsRestored,
		CompletedAtUnixMs: time.Now().UnixMilli(),
		Message:           "backup restored",
	}, nil
}

func ensureContainedStrict(root, target string) error {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(absRoot, absTarget)
	if err != nil {
		return err
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("path %q must be strictly beneath %q", target, root)
	}
	return nil
}

// verifyNoSymlinkEscapeExisting walks existing path components of target starting from root
// and fails closed if any existing ancestor or target resolves via symlink outside root.
func verifyNoSymlinkEscapeExisting(root, target string) error {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return err
	}
	// Resolve root if it exists.
	evalRoot := absRoot
	if r, err := filepath.EvalSymlinks(absRoot); err == nil {
		evalRoot = filepath.Clean(r)
	}

	// Walk up from target until an existing path is found, then verify its EvalSymlinks containment.
	cur := absTarget
	for {
		if _, err := os.Lstat(cur); err == nil {
			resolved, rerr := filepath.EvalSymlinks(cur)
			if rerr != nil {
				return fmt.Errorf("resolve symlink %q: %w", cur, rerr)
			}
			if ensureContained(evalRoot, resolved) != nil {
				return fmt.Errorf("resolved %q escapes root %q", resolved, evalRoot)
			}
			return nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if cur == absRoot {
			return nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return nil
		}
		cur = parent
	}
}

func copyDirPreserve(srcRoot, dstRoot string) error {
	return filepath.WalkDir(srcRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(srcRoot, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		dst := filepath.Join(dstRoot, rel)
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		switch {
		case info.IsDir():
			return os.MkdirAll(dst, info.Mode().Perm()|0o700)
		case info.Mode()&os.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			return os.Symlink(target, dst)
		case info.Mode().IsRegular():
			if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
				return err
			}
			in, err := os.Open(p)
			if err != nil {
				return err
			}
			out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
			if err != nil {
				_ = in.Close()
				return err
			}
			_, copyErr := io.Copy(out, in)
			closeErr := errors.Join(in.Close(), out.Close())
			if copyErr != nil {
				return copyErr
			}
			return closeErr
		default:
			return nil
		}
	})
}

func replaceDirAtomic(stageDir, dstDir string) error {
	if _, err := os.Lstat(dstDir); errors.Is(err, os.ErrNotExist) {
		return os.Rename(stageDir, dstDir)
	} else if err != nil {
		return err
	}
	oldBackup, err := os.MkdirTemp(filepath.Dir(dstDir), ".restore-prev-*")
	if err != nil {
		return err
	}
	if err := os.Remove(oldBackup); err != nil {
		return err
	}
	if err := os.Rename(dstDir, oldBackup); err != nil {
		return err
	}
	if err := os.Rename(stageDir, dstDir); err != nil {
		_ = os.Rename(oldBackup, dstDir)
		return err
	}
	_ = os.RemoveAll(oldBackup)
	return nil
}
