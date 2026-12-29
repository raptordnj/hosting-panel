package repo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/nodes"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Compile-time check ensuring PostgresRepository satisfies nodes.Repository.
var _ nodes.Repository = (*PostgresRepository)(nil)

// PostgresRepository implements nodes.Repository strictly over
// nodes_hosts and nodes_drift_reports.
type PostgresRepository struct {
	pool *pgxpool.Pool
}

// NewPostgresRepository constructs a PostgreSQL-backed nodes repository.
func NewPostgresRepository(pool *pgxpool.Pool) *PostgresRepository {
	if pool == nil {
		panic("nodes/repo: nil pgxpool.Pool")
	}
	return &PostgresRepository{pool: pool}
}

type nodeCapabilitiesWire struct {
	Hostname         string `json:"hostname,omitempty"`
	OSPrettyName     string `json:"os_pretty_name,omitempty"`
	CgroupVersion    int32  `json:"cgroup_version,omitempty"`
	CPUCores         int32  `json:"cpu_cores,omitempty"`
	MemoryTotalBytes int64  `json:"memory_total_bytes,omitempty"`
	DiskTotalBytes   int64  `json:"disk_total_bytes,omitempty"`
	DiskFreeBytes    int64  `json:"disk_free_bytes,omitempty"`
	AgentVersion     string `json:"agent_version,omitempty"`
	CertSerial       string `json:"cert_serial,omitempty"`
}

type driftReportEnvelope struct {
	Drifted    bool              `json:"drifted"`
	Items      []nodes.DriftItem `json:"items,omitempty"`
	RecordedAt time.Time         `json:"recorded_at"`
}

func transportForAddress(address string) string {
	if strings.HasPrefix(address, "unix://") {
		return "unix"
	}
	return "mtls"
}

func nullableUTC(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

func mapNodesPGError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return nodes.ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505": // unique_violation
			return fmt.Errorf("%w: %s", nodes.ErrAlreadyExists, pgErr.ConstraintName)
		case "23503": // foreign_key_violation
			return fmt.Errorf("%w: %s", nodes.ErrNotFound, pgErr.ConstraintName)
		case "23514", "23502": // check_violation, not_null_violation
			return fmt.Errorf("%w: %s", nodes.ErrInvalidInput, pgErr.Message)
		}
	}
	return err
}

func encodeNodeCapabilities(node nodes.NodeInfo) ([]byte, error) {
	wire := nodeCapabilitiesWire{
		Hostname:         node.OSInfo.Hostname,
		OSPrettyName:     node.OSInfo.OSPrettyName,
		CgroupVersion:    node.OSInfo.CgroupVersion,
		CPUCores:         node.OSInfo.CPUCores,
		MemoryTotalBytes: node.OSInfo.MemoryTotalBytes,
		DiskTotalBytes:   node.OSInfo.DiskTotalBytes,
		DiskFreeBytes:    node.OSInfo.DiskFreeBytes,
		AgentVersion:     node.OSInfo.AgentVersion,
		CertSerial:       node.CertSerial,
	}
	data, err := json.Marshal(wire)
	if err != nil {
		return nil, fmt.Errorf("nodes/repo: marshal capabilities: %w", err)
	}
	return data, nil
}

func scanNode(row pgx.Row) (nodes.NodeInfo, error) {
	var (
		n             nodes.NodeInfo
		role          string
		status        string
		certExpiresAt *time.Time
		lastHBAt      *time.Time
		capsBytes     []byte
	)
	err := row.Scan(
		&n.ID,
		&n.Name,
		&n.Address,
		&role,
		&status,
		&n.OSInfo.OSID,
		&n.OSInfo.OSVersionID,
		&n.OSInfo.Arch,
		&n.OSInfo.KernelVersion,
		&n.OSInfo.SELinuxMode,
		&n.CertFingerprint,
		&certExpiresAt,
		&capsBytes,
		&lastHBAt,
		&n.CreatedAt,
		&n.UpdatedAt,
	)
	if err != nil {
		return nodes.NodeInfo{}, mapNodesPGError(err)
	}
	n.Role = nodes.NodeRole(role)
	n.Status = nodes.NodeStatus(status)
	n.CreatedAt = n.CreatedAt.UTC()
	n.UpdatedAt = n.UpdatedAt.UTC()
	if certExpiresAt != nil {
		n.CertExpiresAt = certExpiresAt.UTC()
	}
	if lastHBAt != nil {
		n.LastHeartbeatAt = lastHBAt.UTC()
	}
	if len(capsBytes) > 0 {
		var wire nodeCapabilitiesWire
		if err := json.Unmarshal(capsBytes, &wire); err == nil {
			n.OSInfo.Hostname = wire.Hostname
			n.OSInfo.OSPrettyName = wire.OSPrettyName
			n.OSInfo.CgroupVersion = wire.CgroupVersion
			n.OSInfo.CPUCores = wire.CPUCores
			n.OSInfo.MemoryTotalBytes = wire.MemoryTotalBytes
			n.OSInfo.DiskTotalBytes = wire.DiskTotalBytes
			n.OSInfo.DiskFreeBytes = wire.DiskFreeBytes
			n.OSInfo.AgentVersion = wire.AgentVersion
			n.CertSerial = wire.CertSerial
		}
	}
	return n, nil
}

// CreateNode persists a new host record into nodes_hosts.
func (r *PostgresRepository) CreateNode(ctx context.Context, node nodes.NodeInfo) error {
	role := node.Role
	if role == "" {
		role = nodes.RoleBoth
	}
	status := node.Status
	if status == "" {
		status = nodes.StatusPending
	}
	createdAt := node.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	updatedAt := node.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = createdAt
	}
	capsJSON, err := encodeNodeCapabilities(node)
	if err != nil {
		return err
	}

	const q = `
		INSERT INTO nodes_hosts (
			id, name, address, transport, role, status,
			os_distro, os_version, arch, kernel_version, selinux_mode,
			cert_fingerprint, cert_expires_at, capabilities_json,
			last_heartbeat_at, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
	`
	_, err = r.pool.Exec(ctx, q,
		node.ID,
		node.Name,
		node.Address,
		transportForAddress(node.Address),
		string(role),
		string(status),
		node.OSInfo.OSID,
		node.OSInfo.OSVersionID,
		node.OSInfo.Arch,
		node.OSInfo.KernelVersion,
		node.OSInfo.SELinuxMode,
		node.CertFingerprint,
		nullableUTC(node.CertExpiresAt),
		capsJSON,
		nullableUTC(node.LastHeartbeatAt),
		createdAt,
		updatedAt,
	)
	return mapNodesPGError(err)
}

// GetNode fetches a node by ID from nodes_hosts.
func (r *PostgresRepository) GetNode(ctx context.Context, nodeID string) (nodes.NodeInfo, error) {
	const q = `
		SELECT id, name, address, role, status,
		       os_distro, os_version, arch, kernel_version, selinux_mode,
		       cert_fingerprint, cert_expires_at, capabilities_json,
		       last_heartbeat_at, created_at, updated_at
		FROM nodes_hosts
		WHERE id = $1
	`
	return scanNode(r.pool.QueryRow(ctx, q, nodeID))
}

// GetNodeByName fetches a node by unique name from nodes_hosts.
func (r *PostgresRepository) GetNodeByName(ctx context.Context, name string) (nodes.NodeInfo, error) {
	const q = `
		SELECT id, name, address, role, status,
		       os_distro, os_version, arch, kernel_version, selinux_mode,
		       cert_fingerprint, cert_expires_at, capabilities_json,
		       last_heartbeat_at, created_at, updated_at
		FROM nodes_hosts
		WHERE name = $1
	`
	return scanNode(r.pool.QueryRow(ctx, q, name))
}

// ListNodes returns all enrolled nodes from nodes_hosts ordered by created_at ASC, id ASC.
func (r *PostgresRepository) ListNodes(ctx context.Context) ([]nodes.NodeInfo, error) {
	const q = `
		SELECT id, name, address, role, status,
		       os_distro, os_version, arch, kernel_version, selinux_mode,
		       cert_fingerprint, cert_expires_at, capabilities_json,
		       last_heartbeat_at, created_at, updated_at
		FROM nodes_hosts
		ORDER BY created_at ASC, id ASC
	`
	rows, err := r.pool.Query(ctx, q)
	if err != nil {
		return nil, mapNodesPGError(err)
	}
	defer rows.Close()

	out := make([]nodes.NodeInfo, 0)
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		return nil, mapNodesPGError(err)
	}
	return out, nil
}

// UpdateNode updates an existing node row in nodes_hosts.
func (r *PostgresRepository) UpdateNode(ctx context.Context, node nodes.NodeInfo) error {
	role := node.Role
	if role == "" {
		role = nodes.RoleBoth
	}
	status := node.Status
	if status == "" {
		status = nodes.StatusOnline
	}
	updatedAt := node.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	capsJSON, err := encodeNodeCapabilities(node)
	if err != nil {
		return err
	}

	const q = `
		UPDATE nodes_hosts
		SET name = $2,
		    address = $3,
		    transport = $4,
		    role = $5,
		    status = $6,
		    os_distro = $7,
		    os_version = $8,
		    arch = $9,
		    kernel_version = $10,
		    selinux_mode = $11,
		    cert_fingerprint = $12,
		    cert_expires_at = $13,
		    capabilities_json = $14,
		    last_heartbeat_at = $15,
		    updated_at = $16
		WHERE id = $1
	`
	tag, err := r.pool.Exec(ctx, q,
		node.ID,
		node.Name,
		node.Address,
		transportForAddress(node.Address),
		string(role),
		string(status),
		node.OSInfo.OSID,
		node.OSInfo.OSVersionID,
		node.OSInfo.Arch,
		node.OSInfo.KernelVersion,
		node.OSInfo.SELinuxMode,
		node.CertFingerprint,
		nullableUTC(node.CertExpiresAt),
		capsJSON,
		nullableUTC(node.LastHeartbeatAt),
		updatedAt,
	)
	if err != nil {
		return mapNodesPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return nodes.ErrNotFound
	}
	return nil
}

// DeleteNode deletes a node from nodes_hosts (cascading to nodes_drift_reports).
func (r *PostgresRepository) DeleteNode(ctx context.Context, nodeID string) error {
	const q = `DELETE FROM nodes_hosts WHERE id = $1`
	tag, err := r.pool.Exec(ctx, q, nodeID)
	if err != nil {
		return mapNodesPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return nodes.ErrNotFound
	}
	return nil
}

// SaveDriftReport persists a drift report into nodes_drift_reports.
func (r *PostgresRepository) SaveDriftReport(ctx context.Context, report nodes.DriftReport) error {
	checkedAt := report.CheckedAt.UTC()
	if checkedAt.IsZero() {
		checkedAt = time.Now().UTC()
	}
	recordedAt := report.RecordedAt.UTC()
	if recordedAt.IsZero() {
		recordedAt = checkedAt
	}

	var appID *string
	if report.AppID != "" {
		v := report.AppID
		appID = &v
	}

	assetPath := ""
	driftType := "CLEAN"
	expectedState := ""
	if len(report.Items) > 0 {
		assetPath = report.Items[0].Path
		driftType = string(report.Items[0].DriftKind)
		expectedState = report.Items[0].ExpectedValue
	} else if report.Drifted {
		driftType = "DRIFTED"
	}

	envBytes, err := json.Marshal(driftReportEnvelope{
		Drifted:    report.Drifted,
		Items:      report.Items,
		RecordedAt: recordedAt,
	})
	if err != nil {
		return fmt.Errorf("nodes/repo: marshal drift report: %w", err)
	}

	resolved := !report.Drifted
	var resolvedAt *time.Time
	if resolved {
		t := recordedAt
		resolvedAt = &t
	}

	const q = `
		INSERT INTO nodes_drift_reports (
			id, node_id, app_id, asset_path, drift_type,
			expected_state, actual_state, resolved, detected_at, resolved_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
	`
	_, err = r.pool.Exec(ctx, q,
		report.ID,
		report.NodeID,
		appID,
		assetPath,
		driftType,
		expectedState,
		string(envBytes),
		resolved,
		checkedAt,
		resolvedAt,
	)
	return mapNodesPGError(err)
}

// ListDriftReports returns drift reports for nodeID ordered newest-first (checked_at DESC, id DESC).
func (r *PostgresRepository) ListDriftReports(ctx context.Context, nodeID string) ([]nodes.DriftReport, error) {
	var exists bool
	if err := r.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM nodes_hosts WHERE id = $1)`, nodeID).Scan(&exists); err != nil {
		return nil, mapNodesPGError(err)
	}
	if !exists {
		return nil, nodes.ErrNotFound
	}

	const q = `
		SELECT id, node_id, app_id, asset_path, drift_type, expected_state, actual_state, resolved, detected_at
		FROM nodes_drift_reports
		WHERE node_id = $1
		ORDER BY detected_at DESC, id DESC
	`
	rows, err := r.pool.Query(ctx, q, nodeID)
	if err != nil {
		return nil, mapNodesPGError(err)
	}
	defer rows.Close()

	out := make([]nodes.DriftReport, 0)
	for rows.Next() {
		var (
			rep           nodes.DriftReport
			appID         *string
			assetPath     string
			driftType     string
			expectedState string
			actualState   string
			resolved      bool
			detectedAt    time.Time
		)
		if err := rows.Scan(
			&rep.ID,
			&rep.NodeID,
			&appID,
			&assetPath,
			&driftType,
			&expectedState,
			&actualState,
			&resolved,
			&detectedAt,
		); err != nil {
			return nil, mapNodesPGError(err)
		}
		if appID != nil {
			rep.AppID = *appID
		}
		rep.CheckedAt = detectedAt.UTC()

		var env driftReportEnvelope
		if err := json.Unmarshal([]byte(actualState), &env); err == nil && !env.RecordedAt.IsZero() {
			rep.Drifted = env.Drifted
			rep.Items = env.Items
			rep.RecordedAt = env.RecordedAt.UTC()
		} else {
			rep.Drifted = !resolved
			rep.RecordedAt = rep.CheckedAt
			if assetPath != "" || (driftType != "" && driftType != "CLEAN") {
				rep.Items = []nodes.DriftItem{
					{
						Path:          assetPath,
						DriftKind:     nodes.DriftKind(driftType),
						ExpectedValue: expectedState,
						ActualValue:   actualState,
					},
				}
			}
		}
		out = append(out, rep.Clone())
	}
	if err := rows.Err(); err != nil {
		return nil, mapNodesPGError(err)
	}
	return out, nil
}
