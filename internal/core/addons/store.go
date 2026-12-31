package addons

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hosting-panel/hosting-panel/pkg/sdk"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// DBExecutor is the minimal PostgreSQL query interface required by PostgresStore
// (satisfied by *pgxpool.Pool and *pgx.Conn).
type DBExecutor interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// AddonRecord maps directly to a row in the PostgreSQL core_addons table.
type AddonRecord struct {
	ID               string          `json:"id"`
	Name             string          `json:"name"`
	Version          string          `json:"version"`
	Tier             sdk.AddonTier   `json:"tier"`
	Status           sdk.AddonStatus `json:"status"`
	ManifestJSON     json.RawMessage `json:"manifest_json"`
	CapabilitiesJSON json.RawMessage `json:"capabilities_json"`
	HealthStatus     sdk.HealthState `json:"health_status"`
	LastError        string          `json:"last_error"`
	InstalledAt      time.Time       `json:"installed_at"`
	UpdatedAt        time.Time       `json:"updated_at"`
}

func cloneAddonRecord(r AddonRecord) AddonRecord {
	out := r
	if r.ManifestJSON != nil {
		out.ManifestJSON = append(json.RawMessage(nil), r.ManifestJSON...)
	}
	if r.CapabilitiesJSON != nil {
		out.CapabilitiesJSON = append(json.RawMessage(nil), r.CapabilitiesJSON...)
	}
	return out
}

// Store persists addon registration metadata, lifecycle status, and last-known health.
type Store interface {
	Upsert(ctx context.Context, rec AddonRecord) (AddonRecord, error)
	Get(ctx context.Context, id string) (AddonRecord, error)
	List(ctx context.Context) ([]AddonRecord, error)
	UpdateStatus(ctx context.Context, id string, status sdk.AddonStatus, health sdk.HealthState, lastErr string) error
	Delete(ctx context.Context, id string) error
}

// PostgresStore implements Store against the PostgreSQL core_addons table from 0003_enterprise_core.sql.
type PostgresStore struct {
	db DBExecutor
}

// NewPostgresStore creates a PostgreSQL-backed Store for core_addons.
func NewPostgresStore(db DBExecutor) (*PostgresStore, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	return &PostgresStore{db: db}, nil
}

// Upsert inserts or updates an addon record in core_addons.
func (s *PostgresStore) Upsert(ctx context.Context, rec AddonRecord) (AddonRecord, error) {
	manifest := rec.ManifestJSON
	if len(manifest) == 0 {
		manifest = json.RawMessage(`{}`)
	}
	caps := rec.CapabilitiesJSON
	if len(caps) == 0 {
		caps = json.RawMessage(`{}`)
	}
	health := rec.HealthStatus
	if health == "" {
		health = sdk.HealthUnknown
	}
	now := time.Now().UTC()
	installedAt := rec.InstalledAt.UTC()
	if rec.InstalledAt.IsZero() {
		installedAt = now
	}
	updatedAt := rec.UpdatedAt.UTC()
	if rec.UpdatedAt.IsZero() {
		updatedAt = now
	}

	const q = `
		INSERT INTO core_addons (
			id, name, version, tier, status,
			manifest_json, capabilities_json, health_status, last_error,
			installed_at, updated_at
		)
		VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, $8, $9, $10, $11)
		ON CONFLICT (id) DO UPDATE SET
			name              = EXCLUDED.name,
			version           = EXCLUDED.version,
			tier              = EXCLUDED.tier,
			status            = EXCLUDED.status,
			manifest_json     = EXCLUDED.manifest_json,
			capabilities_json = EXCLUDED.capabilities_json,
			health_status     = EXCLUDED.health_status,
			last_error        = EXCLUDED.last_error,
			updated_at        = EXCLUDED.updated_at
		RETURNING
			id, name, version, tier, status,
			manifest_json, capabilities_json, health_status, last_error,
			installed_at, updated_at
	`

	var out AddonRecord
	var tierStr, statusStr, healthStr string
	err := s.db.QueryRow(
		ctx, q,
		rec.ID,
		rec.Name,
		rec.Version,
		string(rec.Tier),
		string(rec.Status),
		string(manifest),
		string(caps),
		string(health),
		rec.LastError,
		installedAt,
		updatedAt,
	).Scan(
		&out.ID,
		&out.Name,
		&out.Version,
		&tierStr,
		&statusStr,
		&out.ManifestJSON,
		&out.CapabilitiesJSON,
		&healthStr,
		&out.LastError,
		&out.InstalledAt,
		&out.UpdatedAt,
	)
	if err != nil {
		return AddonRecord{}, fmt.Errorf("addons: upsert core_addons %q: %w", rec.ID, err)
	}
	out.Tier = sdk.AddonTier(tierStr)
	out.Status = sdk.AddonStatus(statusStr)
	out.HealthStatus = sdk.HealthState(healthStr)
	return out, nil
}

// Get retrieves a single addon record from core_addons by ID.
func (s *PostgresStore) Get(ctx context.Context, id string) (AddonRecord, error) {
	const q = `
		SELECT
			id, name, version, tier, status,
			manifest_json, capabilities_json, health_status, last_error,
			installed_at, updated_at
		FROM core_addons
		WHERE id = $1
	`
	var out AddonRecord
	var tierStr, statusStr, healthStr string
	err := s.db.QueryRow(ctx, q, id).Scan(
		&out.ID,
		&out.Name,
		&out.Version,
		&tierStr,
		&statusStr,
		&out.ManifestJSON,
		&out.CapabilitiesJSON,
		&healthStr,
		&out.LastError,
		&out.InstalledAt,
		&out.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return AddonRecord{}, fmt.Errorf("%w: %s", ErrAddonNotFound, id)
		}
		return AddonRecord{}, fmt.Errorf("addons: get core_addons %q: %w", id, err)
	}
	out.Tier = sdk.AddonTier(tierStr)
	out.Status = sdk.AddonStatus(statusStr)
	out.HealthStatus = sdk.HealthState(healthStr)
	return out, nil
}

// List returns all rows from core_addons ordered deterministically by id ASC.
func (s *PostgresStore) List(ctx context.Context) ([]AddonRecord, error) {
	const q = `
		SELECT
			id, name, version, tier, status,
			manifest_json, capabilities_json, health_status, last_error,
			installed_at, updated_at
		FROM core_addons
		ORDER BY id ASC
	`
	rows, err := s.db.Query(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("addons: list core_addons: %w", err)
	}
	defer rows.Close()

	var out []AddonRecord
	for rows.Next() {
		var rec AddonRecord
		var tierStr, statusStr, healthStr string
		if err := rows.Scan(
			&rec.ID,
			&rec.Name,
			&rec.Version,
			&tierStr,
			&statusStr,
			&rec.ManifestJSON,
			&rec.CapabilitiesJSON,
			&healthStr,
			&rec.LastError,
			&rec.InstalledAt,
			&rec.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("addons: scan core_addons row: %w", err)
		}
		rec.Tier = sdk.AddonTier(tierStr)
		rec.Status = sdk.AddonStatus(statusStr)
		rec.HealthStatus = sdk.HealthState(healthStr)
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("addons: iterate core_addons: %w", err)
	}
	return out, nil
}

// UpdateStatus transitions status, health_status, last_error, and updated_at for an existing addon.
func (s *PostgresStore) UpdateStatus(ctx context.Context, id string, status sdk.AddonStatus, health sdk.HealthState, lastErr string) error {
	if health == "" {
		health = sdk.HealthUnknown
	}
	const q = `
		UPDATE core_addons
		SET status        = $2,
		    health_status = $3,
		    last_error    = $4,
		    updated_at    = $5
		WHERE id = $1
	`
	tag, err := s.db.Exec(ctx, q, id, string(status), string(health), lastErr, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("addons: update status %q: %w", id, err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: %s", ErrAddonNotFound, id)
	}
	return nil
}

// Delete removes an addon row from core_addons.
func (s *PostgresStore) Delete(ctx context.Context, id string) error {
	tag, err := s.db.Exec(ctx, `DELETE FROM core_addons WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("addons: delete core_addons %q: %w", id, err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: %s", ErrAddonNotFound, id)
	}
	return nil
}

// MemoryStore is a thread-safe in-memory Store fallback intended for unit tests and ephemeral runs.
type MemoryStore struct {
	mu      sync.RWMutex
	records map[string]AddonRecord
}

// NewMemoryStore initializes an empty thread-safe MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		records: make(map[string]AddonRecord),
	}
}

func (m *MemoryStore) Upsert(_ context.Context, rec AddonRecord) (AddonRecord, error) {
	if strings.TrimSpace(rec.ID) == "" {
		return AddonRecord{}, fmt.Errorf("%w: addon id is required", ErrInvalidManifest)
	}
	now := time.Now().UTC()

	m.mu.Lock()
	defer m.mu.Unlock()

	cp := cloneAddonRecord(rec)
	if existing, ok := m.records[rec.ID]; ok {
		if cp.InstalledAt.IsZero() {
			cp.InstalledAt = existing.InstalledAt
		}
	} else if cp.InstalledAt.IsZero() {
		cp.InstalledAt = now
	}
	if cp.UpdatedAt.IsZero() {
		cp.UpdatedAt = now
	}
	if cp.HealthStatus == "" {
		cp.HealthStatus = sdk.HealthUnknown
	}
	m.records[rec.ID] = cp
	return cloneAddonRecord(cp), nil
}

func (m *MemoryStore) Get(_ context.Context, id string) (AddonRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.records[id]
	if !ok {
		return AddonRecord{}, fmt.Errorf("%w: %s", ErrAddonNotFound, id)
	}
	return cloneAddonRecord(rec), nil
}

func (m *MemoryStore) List(_ context.Context) ([]AddonRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]AddonRecord, 0, len(m.records))
	for _, rec := range m.records {
		out = append(out, cloneAddonRecord(rec))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *MemoryStore) UpdateStatus(_ context.Context, id string, status sdk.AddonStatus, health sdk.HealthState, lastErr string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.records[id]
	if !ok {
		return fmt.Errorf("%w: %s", ErrAddonNotFound, id)
	}
	rec.Status = status
	if health != "" {
		rec.HealthStatus = health
	}
	rec.LastError = lastErr
	rec.UpdatedAt = time.Now().UTC()
	m.records[id] = rec
	return nil
}

func (m *MemoryStore) Delete(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.records[id]; !ok {
		return fmt.Errorf("%w: %s", ErrAddonNotFound, id)
	}
	delete(m.records, id)
	return nil
}
