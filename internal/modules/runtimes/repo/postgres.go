package repo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	_ runtimes.Store    = (*PostgresStore)(nil)
	_ runtimes.TxRunner = (*TxRunner)(nil)
)

type txCtxKey struct{}

func withTx(ctx context.Context, tx pgx.Tx) context.Context {
	return context.WithValue(ctx, txCtxKey{}, tx)
}

func txFromContext(ctx context.Context) pgx.Tx {
	if ctx == nil {
		return nil
	}
	tx, _ := ctx.Value(txCtxKey{}).(pgx.Tx)
	return tx
}

type querier interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

type txContextAdapter struct {
	uow *db.UnitOfWork
}

func (a txContextAdapter) DeferEvict(keys []string, tags []string) {
	if a.uow != nil {
		a.uow.DeferEvict(keys, tags)
	}
}

// TxRunner adapts platform db.TxManager to runtimes.TxRunner, propagating the active
// pgx.Tx through ctx and forwarding deferred cache evictions strictly post-commit.
type TxRunner struct {
	txManager db.TxManager
}

// NewTxRunner creates a runtimes.TxRunner backed by a PostgreSQL db.TxManager.
func NewTxRunner(txManager db.TxManager) *TxRunner {
	return &TxRunner{txManager: txManager}
}

// RunInTx executes fn inside a PostgreSQL transaction whose deferred cache evictions
// fire strictly after Commit succeeds and are discarded on error or panic.
func (r *TxRunner) RunInTx(ctx context.Context, fn func(ctx context.Context, tx runtimes.TxContext) error) error {
	if r == nil || r.txManager == nil {
		return errors.New("runtimes/repo: tx manager is nil")
	}
	if fn == nil {
		return errors.New("runtimes/repo: transaction callback is nil")
	}
	return r.txManager.RunInTx(ctx, func(ctx context.Context, uow *db.UnitOfWork) error {
		return fn(withTx(ctx, uow.Tx()), txContextAdapter{uow: uow})
	})
}

// PostgresStore implements runtimes.Store strictly over runtimes_installed and
// runtimes_compatibility_matrix tables.
type PostgresStore struct {
	pool *pgxpool.Pool
}

// NewPostgresStore constructs a PostgreSQL-backed runtimes.Store.
func NewPostgresStore(pool *pgxpool.Pool) *PostgresStore {
	return &PostgresStore{pool: pool}
}

func (s *PostgresStore) querier(ctx context.Context) (querier, error) {
	if tx := txFromContext(ctx); tx != nil {
		return tx, nil
	}
	if s == nil || s.pool == nil {
		return nil, errors.New("runtimes/repo: pool is nil")
	}
	return s.pool, nil
}

type installedMetadata struct {
	BinaryPath string `json:"binary_path,omitempty"`
	InstallDir string `json:"install_dir,omitempty"`
	IsDefault  bool   `json:"is_default,omitempty"`
}

type matrixManifest struct {
	Support    runtimes.SupportLevel `json:"support,omitempty"`
	MinVersion string                `json:"min_version,omitempty"`
	MaxVersion string                `json:"max_version,omitempty"`
	Notes      string                `json:"notes,omitempty"`
}

// ListInstalled returns all installed runtime versions recorded for nodeID.
func (s *PostgresStore) ListInstalled(ctx context.Context, nodeID string) ([]runtimes.InstalledVersion, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return nil, err
	}

	rows, err := q.Query(ctx, `
		SELECT provider_id, version, install_path, metadata_json, installed_at
		FROM runtimes_installed
		WHERE node_id = $1
		ORDER BY provider_id ASC, version ASC
	`, nodeID)
	if err != nil {
		return nil, fmt.Errorf("runtimes/repo: list installed: %w", err)
	}
	defer rows.Close()

	var out []runtimes.InstalledVersion
	for rows.Next() {
		var (
			providerID  string
			version     string
			installPath string
			metaBytes   []byte
			installedAt time.Time
		)
		if err := rows.Scan(&providerID, &version, &installPath, &metaBytes, &installedAt); err != nil {
			return nil, fmt.Errorf("runtimes/repo: scan installed: %w", err)
		}

		var meta installedMetadata
		if len(metaBytes) > 0 {
			if err := json.Unmarshal(metaBytes, &meta); err != nil {
				return nil, fmt.Errorf("runtimes/repo: unmarshal installed metadata: %w", err)
			}
		}
		installDir := meta.InstallDir
		if installDir == "" {
			installDir = installPath
		}
		out = append(out, runtimes.InstalledVersion{
			ProviderID:  runtimes.ProviderID(providerID),
			Version:     version,
			BinaryPath:  meta.BinaryPath,
			InstallDir:  installDir,
			IsDefault:   meta.IsDefault,
			InstalledAt: installedAt.UTC(),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("runtimes/repo: iterate installed: %w", err)
	}
	return out, nil
}

// UpsertInstalled inserts or updates a runtime version record in runtimes_installed.
func (s *PostgresStore) UpsertInstalled(ctx context.Context, nodeID string, ver runtimes.InstalledVersion) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	nodeID = strings.TrimSpace(nodeID)
	version := strings.TrimSpace(ver.Version)
	if nodeID == "" || strings.TrimSpace(string(ver.ProviderID)) == "" || version == "" {
		return fmt.Errorf("%w: node_id, provider_id, and version are required", runtimes.ErrInvalidInput)
	}

	metaBytes, err := json.Marshal(installedMetadata{
		BinaryPath: ver.BinaryPath,
		InstallDir: ver.InstallDir,
		IsDefault:  ver.IsDefault,
	})
	if err != nil {
		return fmt.Errorf("runtimes/repo: marshal installed metadata: %w", err)
	}

	installedAt := ver.InstalledAt.UTC()
	if installedAt.IsZero() {
		installedAt = time.Now().UTC()
	}
	installPath := ver.InstallDir
	if installPath == "" {
		installPath = ver.BinaryPath
	}
	id := fmt.Sprintf("rti:%s:%s:%s", nodeID, ver.ProviderID, version)

	_, err = q.Exec(ctx, `
		INSERT INTO runtimes_installed (
			id, node_id, provider_id, version, install_path, status, metadata_json, installed_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, 'installed', $6, $7, NOW())
		ON CONFLICT (node_id, provider_id, version) DO UPDATE SET
			install_path  = EXCLUDED.install_path,
			status        = 'installed',
			metadata_json = EXCLUDED.metadata_json,
			installed_at  = EXCLUDED.installed_at,
			updated_at    = NOW()
	`, id, nodeID, string(ver.ProviderID), version, installPath, metaBytes, installedAt)
	if err != nil {
		return fmt.Errorf("runtimes/repo: upsert installed: %w", err)
	}
	return nil
}

// DeleteInstalled removes a runtime version record from runtimes_installed.
func (s *PostgresStore) DeleteInstalled(ctx context.Context, nodeID string, providerID runtimes.ProviderID, version string) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	_, err = q.Exec(ctx, `
		DELETE FROM runtimes_installed
		WHERE node_id = $1 AND provider_id = $2 AND version = $3
	`, nodeID, string(providerID), version)
	if err != nil {
		return fmt.Errorf("runtimes/repo: delete installed: %w", err)
	}
	return nil
}

// ListMatrixOverrides returns all stored compatibility matrix override entries.
func (s *PostgresStore) ListMatrixOverrides(ctx context.Context) ([]runtimes.DistroCompatibilityMatrix, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return nil, err
	}

	rows, err := q.Query(ctx, `
		SELECT provider_id, distro, distro_version, arch, support_tier, manifest_json
		FROM runtimes_compatibility_matrix
		ORDER BY provider_id ASC, distro ASC, distro_version ASC, arch ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("runtimes/repo: list matrix overrides: %w", err)
	}
	defer rows.Close()

	var out []runtimes.DistroCompatibilityMatrix
	for rows.Next() {
		var (
			providerID    string
			distro        string
			distroVersion string
			arch          string
			supportTier   string
			manifestBytes []byte
		)
		if err := rows.Scan(&providerID, &distro, &distroVersion, &arch, &supportTier, &manifestBytes); err != nil {
			return nil, fmt.Errorf("runtimes/repo: scan matrix override: %w", err)
		}

		var mf matrixManifest
		if len(manifestBytes) > 0 {
			if err := json.Unmarshal(manifestBytes, &mf); err != nil {
				return nil, fmt.Errorf("runtimes/repo: unmarshal matrix manifest: %w", err)
			}
		}
		support := mf.Support
		if !support.Valid() {
			support = dbTierToSupportLevel(supportTier)
		}
		out = append(out, runtimes.DistroCompatibilityMatrix{
			ProviderID:    runtimes.ProviderID(providerID),
			DistroID:      distro,
			DistroVersion: distroVersion,
			Arch:          arch,
			Support:       support,
			MinVersion:    mf.MinVersion,
			MaxVersion:    mf.MaxVersion,
			Notes:         mf.Notes,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("runtimes/repo: iterate matrix overrides: %w", err)
	}
	return out, nil
}

// UpsertMatrixOverride inserts or updates an entry in runtimes_compatibility_matrix.
func (s *PostgresStore) UpsertMatrixOverride(ctx context.Context, entry runtimes.DistroCompatibilityMatrix) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(entry.ProviderID)) == "" ||
		strings.TrimSpace(entry.DistroID) == "" ||
		strings.TrimSpace(entry.DistroVersion) == "" ||
		strings.TrimSpace(entry.Arch) == "" ||
		!entry.Support.Valid() {
		return fmt.Errorf("%w: provider_id, distro_id, distro_version, arch, and valid support are required", runtimes.ErrInvalidInput)
	}

	mfBytes, err := json.Marshal(matrixManifest{
		Support:    entry.Support,
		MinVersion: entry.MinVersion,
		MaxVersion: entry.MaxVersion,
		Notes:      entry.Notes,
	})
	if err != nil {
		return fmt.Errorf("runtimes/repo: marshal matrix manifest: %w", err)
	}

	id := fmt.Sprintf("rcm:%s:%s:%s:%s", entry.ProviderID, entry.DistroID, entry.DistroVersion, entry.Arch)
	tier := supportLevelToDBTier(entry.Support)

	_, err = q.Exec(ctx, `
		INSERT INTO runtimes_compatibility_matrix (
			id, provider_id, distro, distro_version, arch, support_tier, manifest_json, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
		ON CONFLICT (provider_id, distro, distro_version, arch) DO UPDATE SET
			support_tier  = EXCLUDED.support_tier,
			manifest_json = EXCLUDED.manifest_json,
			updated_at    = NOW()
	`, id, string(entry.ProviderID), entry.DistroID, entry.DistroVersion, entry.Arch, tier, mfBytes)
	if err != nil {
		return fmt.Errorf("runtimes/repo: upsert matrix override: %w", err)
	}
	return nil
}

func supportLevelToDBTier(level runtimes.SupportLevel) string {
	switch level {
	case runtimes.SupportTier1:
		return "verified"
	case runtimes.SupportTier2:
		return "experimental"
	case runtimes.SupportUnsupported:
		return "unsupported"
	default:
		return "experimental"
	}
}

func dbTierToSupportLevel(tier string) runtimes.SupportLevel {
	switch tier {
	case "verified":
		return runtimes.SupportTier1
	case "experimental", "degraded":
		return runtimes.SupportTier2
	case "unsupported":
		return runtimes.SupportUnsupported
	default:
		return runtimes.SupportUnsupported
	}
}
