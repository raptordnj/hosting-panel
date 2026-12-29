package repo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/observability"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	_ observability.Store    = (*PostgresStore)(nil)
	_ observability.TxRunner = (*TxRunner)(nil)
)

const pgCodeUniqueViolation = "23505"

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

// TxRunner adapts platform db.TxManager to observability.TxRunner, propagating the active
// pgx.Tx through ctx and flushing DeferEvict strictly after Commit succeeds.
type TxRunner struct {
	txManager db.TxManager
}

// NewTxRunner creates an observability.TxRunner backed by a PostgreSQL db.TxManager.
func NewTxRunner(txManager db.TxManager) *TxRunner {
	return &TxRunner{txManager: txManager}
}

// RunInTx executes fn inside a PostgreSQL transaction and flushes deferred cache
// evictions strictly post-commit (discarding them on error, commit failure, or panic).
func (r *TxRunner) RunInTx(ctx context.Context, fn func(ctx context.Context, tx observability.TxContext) error) error {
	if r == nil || r.txManager == nil {
		return errors.New("observability/repo: tx manager is nil")
	}
	if fn == nil {
		return errors.New("observability/repo: transaction callback is nil")
	}
	return r.txManager.RunInTx(ctx, func(ctx context.Context, uow *db.UnitOfWork) error {
		return fn(withTx(ctx, uow.Tx()), txContextAdapter{uow: uow})
	})
}

// PostgresStore implements observability.Store strictly over telemetry_probe_results,
// telemetry_alert_rules, and telemetry_alerts ONLY.
type PostgresStore struct {
	pool *pgxpool.Pool
}

// NewPostgresStore constructs a PostgreSQL-backed observability.Store.
func NewPostgresStore(pool *pgxpool.Pool) *PostgresStore {
	return &PostgresStore{pool: pool}
}

func (s *PostgresStore) querier(ctx context.Context) (querier, error) {
	if tx := txFromContext(ctx); tx != nil {
		return tx, nil
	}
	if s == nil || s.pool == nil {
		return nil, errors.New("observability/repo: pool is nil")
	}
	return s.pool, nil
}

func isPGCode(err error, code string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == code
}

func optionalStringArg(p *string) any {
	if p == nil || strings.TrimSpace(*p) == "" {
		return nil
	}
	return strings.TrimSpace(*p)
}

func optionalIntArg(p *int) any {
	if p == nil {
		return nil
	}
	return *p
}

func optionalTimeArg(p *time.Time) any {
	if p == nil || p.IsZero() {
		return nil
	}
	return p.UTC()
}

func normalizeJSONObject(raw json.RawMessage) []byte {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return []byte("{}")
	}
	return []byte(trimmed)
}

// RecordProbeResult inserts a probe observation into telemetry_probe_results.
func (s *PostgresStore) RecordProbeResult(ctx context.Context, rec observability.ProbeResultRecord) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	checkedAt := rec.CheckedAt.UTC()
	if checkedAt.IsZero() {
		checkedAt = time.Now().UTC()
	}

	_, err = q.Exec(ctx, `
		INSERT INTO telemetry_probe_results (
			id, app_id, node_id, probe_type, healthy, status_code, latency_ms, message, checked_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`,
		rec.ID,
		rec.AppID,
		rec.NodeID,
		string(rec.ProbeType),
		rec.Healthy,
		optionalIntArg(rec.StatusCode),
		rec.LatencyMS,
		rec.Message,
		checkedAt,
	)
	if err != nil {
		if isPGCode(err, pgCodeUniqueViolation) {
			return observability.ErrConflict
		}
		return fmt.Errorf("observability/repo: insert probe result: %w", err)
	}
	return nil
}

// ComputeMetricsSummary aggregates latency percentiles (p50/p95/p99), 4xx/5xx error rates,
// sample health counts, and OOM alerts strictly from telemetry_probe_results,
// telemetry_alerts, and telemetry_alert_rules.
func (s *PostgresStore) ComputeMetricsSummary(
	ctx context.Context,
	appID string,
	window observability.MetricsWindow,
	since time.Time,
) (observability.MetricsSummary, bool, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return observability.MetricsSummary{}, false, err
	}

	var (
		totalSamples   int64
		healthySamples int64
		count4xx       int64
		count5xx       int64
		p50            float64
		p95            float64
		p99            float64
	)

	err = q.QueryRow(ctx, `
		SELECT
			COUNT(*) AS total_samples,
			COUNT(*) FILTER (WHERE healthy) AS healthy_samples,
			COUNT(*) FILTER (WHERE status_code >= 400 AND status_code < 500) AS count_4xx,
			COUNT(*) FILTER (WHERE status_code >= 500 AND status_code < 600) AS count_5xx,
			COALESCE(percentile_cont(0.50) WITHIN GROUP (ORDER BY latency_ms), 0)::double precision AS p50,
			COALESCE(percentile_cont(0.95) WITHIN GROUP (ORDER BY latency_ms), 0)::double precision AS p95,
			COALESCE(percentile_cont(0.99) WITHIN GROUP (ORDER BY latency_ms), 0)::double precision AS p99
		FROM telemetry_probe_results
		WHERE app_id = $1 AND checked_at >= $2
	`, appID, since.UTC()).Scan(
		&totalSamples,
		&healthySamples,
		&count4xx,
		&count5xx,
		&p50,
		&p95,
		&p99,
	)
	if err != nil {
		return observability.MetricsSummary{}, false, fmt.Errorf("observability/repo: compute probe metrics summary: %w", err)
	}

	var oomAlerts int64
	err = q.QueryRow(ctx, `
		SELECT COUNT(*)
		FROM telemetry_alerts a
		LEFT JOIN telemetry_alert_rules r ON r.id = a.rule_id
		WHERE a.app_id = $1
		  AND a.fired_at >= $2
		  AND (r.rule_type = 'oom_kill' OR a.details_json->>'condition' = 'OOM_KILL')
	`, appID, since.UTC()).Scan(&oomAlerts)
	if err != nil {
		return observability.MetricsSummary{}, false, fmt.Errorf("observability/repo: count oom alerts: %w", err)
	}

	if totalSamples == 0 && oomAlerts == 0 {
		return observability.MetricsSummary{}, false, nil
	}

	var err4xx, err5xx float64
	if totalSamples > 0 {
		err4xx = float64(count4xx) * 100.0 / float64(totalSamples)
		err5xx = float64(count5xx) * 100.0 / float64(totalSamples)
	}

	return observability.MetricsSummary{
		AppID:          appID,
		Window:         window,
		OOMKillCount:   uint64(max(0, oomAlerts)),
		LatencyP50MS:   p50,
		LatencyP95MS:   p95,
		LatencyP99MS:   p99,
		ErrorRate4xx:   err4xx,
		ErrorRate5xx:   err5xx,
		TotalSamples:   totalSamples,
		HealthySamples: healthySamples,
		Status4xxCount: count4xx,
		Status5xxCount: count5xx,
		GeneratedAt:    time.Now().UTC(),
	}, true, nil
}

// CreateAlertRule inserts an alert rule strictly into telemetry_alert_rules.
func (s *PostgresStore) CreateAlertRule(ctx context.Context, rec observability.AlertRuleRecord) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	createdAt := rec.Rule.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	updatedAt := rec.Rule.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = createdAt
	}

	var ct any
	if len(rec.ChannelConfigCiphertext) > 0 {
		cp := make([]byte, len(rec.ChannelConfigCiphertext))
		copy(cp, rec.ChannelConfigCiphertext)
		ct = cp
	}

	_, err = q.Exec(ctx, `
		INSERT INTO telemetry_alert_rules (
			id, zone_id, subzone_id, app_id, name, rule_type, threshold_json,
			channel_type, channel_config_ciphertext, enabled, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
	`,
		rec.Rule.ID,
		optionalStringArg(rec.Rule.ZoneID),
		optionalStringArg(rec.Rule.SubzoneID),
		optionalStringArg(rec.Rule.AppID),
		rec.Rule.Name,
		string(rec.Rule.RuleType),
		normalizeJSONObject(rec.Rule.Threshold),
		string(rec.Rule.ChannelType),
		ct,
		rec.Rule.Enabled,
		createdAt,
		updatedAt,
	)
	if err != nil {
		if isPGCode(err, pgCodeUniqueViolation) {
			return observability.ErrConflict
		}
		return fmt.Errorf("observability/repo: insert alert rule: %w", err)
	}
	return nil
}

// GetAlertRule retrieves a single alert rule (including encrypted channel config bytes) from telemetry_alert_rules.
func (s *PostgresStore) GetAlertRule(ctx context.Context, ruleID string) (observability.AlertRuleRecord, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return observability.AlertRuleRecord{}, err
	}

	var (
		rec        observability.AlertRuleRecord
		ruleType   string
		chanType   string
		threshRaw  []byte
		createdAt  time.Time
		updatedAt  time.Time
	)
	err = q.QueryRow(ctx, `
		SELECT
			id, zone_id, subzone_id, app_id, name, rule_type, threshold_json,
			channel_type, channel_config_ciphertext, enabled, created_at, updated_at
		FROM telemetry_alert_rules
		WHERE id = $1
	`, ruleID).Scan(
		&rec.Rule.ID,
		&rec.Rule.ZoneID,
		&rec.Rule.SubzoneID,
		&rec.Rule.AppID,
		&rec.Rule.Name,
		&ruleType,
		&threshRaw,
		&chanType,
		&rec.ChannelConfigCiphertext,
		&rec.Rule.Enabled,
		&createdAt,
		&updatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return observability.AlertRuleRecord{}, observability.ErrNotFound
		}
		return observability.AlertRuleRecord{}, fmt.Errorf("observability/repo: get alert rule: %w", err)
	}

	rec.Rule.RuleType = observability.AlertRuleType(ruleType)
	rec.Rule.ChannelType = observability.AlertChannelType(chanType)
	rec.Rule.Threshold = append(json.RawMessage(nil), threshRaw...)
	rec.Rule.HasChannelConfig = len(rec.ChannelConfigCiphertext) > 0
	rec.Rule.CreatedAt = createdAt.UTC()
	rec.Rule.UpdatedAt = updatedAt.UTC()
	return rec, nil
}

// buildScopePredicate builds a fail-closed SQL predicate matching (zoneCol, subzoneCol) against scope.
func buildScopePredicate(zoneCol, subzoneCol string, scope observability.ScopeFilter, args *[]any, argIdx *int) string {
	var parts []string
	if len(scope.ZoneCascadeIDs) > 0 {
		parts = append(parts, fmt.Sprintf("%s = ANY($%d)", zoneCol, *argIdx))
		*args = append(*args, scope.ZoneCascadeIDs)
		*argIdx++
	}
	if len(scope.ZoneOnlyIDs) > 0 {
		parts = append(parts, fmt.Sprintf("(%s = ANY($%d) AND (%s IS NULL OR %s = ''))", zoneCol, *argIdx, subzoneCol, subzoneCol))
		*args = append(*args, scope.ZoneOnlyIDs)
		*argIdx++
	}
	if len(scope.SubzoneOnly) > 0 {
		subParts := make([]string, 0, len(scope.SubzoneOnly))
		for _, ref := range scope.SubzoneOnly {
			subParts = append(subParts, fmt.Sprintf("(%s = $%d AND %s = $%d)", zoneCol, *argIdx, subzoneCol, *argIdx+1))
			*args = append(*args, ref.ZoneID, ref.SubzoneID)
			*argIdx += 2
		}
		parts = append(parts, "("+strings.Join(subParts, " OR ")+")")
	}
	if len(parts) == 0 {
		return ""
	}
	return "(" + strings.Join(parts, " OR ") + ")"
}

// ListAlertRules lists rules from telemetry_alert_rules strictly enforcing 4-scope visibility.
func (s *PostgresStore) ListAlertRules(ctx context.Context, filter observability.AlertRuleFilter) ([]observability.AlertRule, error) {
	if !filter.All && filter.AppID == "" && filter.Scope.IsEmpty() && len(filter.AppIDs) == 0 {
		return []observability.AlertRule{}, nil
	}
	q, err := s.querier(ctx)
	if err != nil {
		return nil, err
	}

	var (
		where  []string
		args   []any
		argIdx = 1
	)

	switch {
	case filter.AppID != "":
		where = append(where, fmt.Sprintf("app_id = $%d", argIdx))
		args = append(args, filter.AppID)
		argIdx++
	case !filter.All:
		var orParts []string
		if pred := buildScopePredicate("zone_id", "subzone_id", filter.Scope, &args, &argIdx); pred != "" {
			orParts = append(orParts, pred)
		}
		if len(filter.AppIDs) > 0 {
			orParts = append(orParts, fmt.Sprintf("(zone_id IS NULL AND app_id = ANY($%d))", argIdx))
			args = append(args, filter.AppIDs)
			argIdx++
		}
		if len(orParts) == 0 {
			return []observability.AlertRule{}, nil
		}
		where = append(where, "("+strings.Join(orParts, " OR ")+")")
	}

	query := `
		SELECT
			id, zone_id, subzone_id, app_id, name, rule_type, threshold_json,
			channel_type, (channel_config_ciphertext IS NOT NULL AND octet_length(channel_config_ciphertext) > 0) AS has_cfg,
			enabled, created_at, updated_at
		FROM telemetry_alert_rules
	`
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY created_at DESC, id ASC"

	rows, err := q.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("observability/repo: list alert rules: %w", err)
	}
	defer rows.Close()

	out := make([]observability.AlertRule, 0)
	for rows.Next() {
		var (
			r         observability.AlertRule
			ruleType  string
			chanType  string
			threshRaw []byte
			createdAt time.Time
			updatedAt time.Time
		)
		if err := rows.Scan(
			&r.ID,
			&r.ZoneID,
			&r.SubzoneID,
			&r.AppID,
			&r.Name,
			&ruleType,
			&threshRaw,
			&chanType,
			&r.HasChannelConfig,
			&r.Enabled,
			&createdAt,
			&updatedAt,
		); err != nil {
			return nil, fmt.Errorf("observability/repo: scan alert rule: %w", err)
		}
		r.RuleType = observability.AlertRuleType(ruleType)
		r.ChannelType = observability.AlertChannelType(chanType)
		r.Threshold = append(json.RawMessage(nil), threshRaw...)
		r.CreatedAt = createdAt.UTC()
		r.UpdatedAt = updatedAt.UTC()
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("observability/repo: iterate alert rules: %w", err)
	}
	return out, nil
}

// DeleteAlertRule deletes a rule strictly from telemetry_alert_rules.
func (s *PostgresStore) DeleteAlertRule(ctx context.Context, ruleID string) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	tag, err := q.Exec(ctx, `DELETE FROM telemetry_alert_rules WHERE id = $1`, ruleID)
	if err != nil {
		return fmt.Errorf("observability/repo: delete alert rule: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return observability.ErrNotFound
	}
	return nil
}

// CreateAlert inserts an alert row strictly into telemetry_alerts.
func (s *PostgresStore) CreateAlert(ctx context.Context, alert observability.Alert) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	firedAt := alert.FiredAt.UTC()
	if firedAt.IsZero() {
		firedAt = time.Now().UTC()
	}

	_, err = q.Exec(ctx, `
		INSERT INTO telemetry_alerts (
			id, rule_id, app_id, node_id, severity, status, summary, details_json,
			fired_at, resolved_at, last_dispatched_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
	`,
		alert.ID,
		optionalStringArg(alert.RuleID),
		optionalStringArg(alert.AppID),
		optionalStringArg(alert.NodeID),
		string(alert.Severity),
		string(alert.Status),
		alert.Summary,
		normalizeJSONObject(alert.Details),
		firedAt,
		optionalTimeArg(alert.ResolvedAt),
		optionalTimeArg(alert.LastDispatchedAt),
	)
	if err != nil {
		if isPGCode(err, pgCodeUniqueViolation) {
			return observability.ErrConflict
		}
		return fmt.Errorf("observability/repo: insert alert: %w", err)
	}
	return nil
}

// ListActiveAlerts returns active alerts strictly from telemetry_alerts (left-joined only with
// telemetry_alert_rules for scope-level rule alerts), enforcing fail-closed 4-scope isolation.
func (s *PostgresStore) ListActiveAlerts(ctx context.Context, filter observability.ActiveAlertFilter) ([]observability.Alert, error) {
	if !filter.All && filter.AppID == "" && filter.Scope.IsEmpty() && len(filter.AppIDs) == 0 {
		return []observability.Alert{}, nil
	}
	q, err := s.querier(ctx)
	if err != nil {
		return nil, err
	}

	var (
		where  = []string{"a.status = 'active'"}
		args   []any
		argIdx = 1
	)

	switch {
	case filter.AppID != "":
		where = append(where, fmt.Sprintf("a.app_id = $%d", argIdx))
		args = append(args, filter.AppID)
		argIdx++
	case !filter.All:
		var orParts []string
		if len(filter.AppIDs) > 0 {
			orParts = append(orParts, fmt.Sprintf("a.app_id = ANY($%d)", argIdx))
			args = append(args, filter.AppIDs)
			argIdx++
		}
		if pred := buildScopePredicate("r.zone_id", "r.subzone_id", filter.Scope, &args, &argIdx); pred != "" {
			orParts = append(orParts, "(a.app_id IS NULL AND "+pred+")")
		}
		if len(orParts) == 0 {
			return []observability.Alert{}, nil
		}
		where = append(where, "("+strings.Join(orParts, " OR ")+")")
	}

	query := `
		SELECT
			a.id, a.rule_id, a.app_id, a.node_id, a.severity, a.status,
			a.summary, a.details_json, a.fired_at, a.resolved_at, a.last_dispatched_at
		FROM telemetry_alerts a
		LEFT JOIN telemetry_alert_rules r ON r.id = a.rule_id
		WHERE ` + strings.Join(where, " AND ") + `
		ORDER BY a.fired_at DESC, a.id ASC
	`

	rows, err := q.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("observability/repo: list active alerts: %w", err)
	}
	defer rows.Close()

	out := make([]observability.Alert, 0)
	for rows.Next() {
		var (
			al               observability.Alert
			severity         string
			status           string
			detailsRaw       []byte
			firedAt          time.Time
			resolvedAt       *time.Time
			lastDispatchedAt *time.Time
		)
		if err := rows.Scan(
			&al.ID,
			&al.RuleID,
			&al.AppID,
			&al.NodeID,
			&severity,
			&status,
			&al.Summary,
			&detailsRaw,
			&firedAt,
			&resolvedAt,
			&lastDispatchedAt,
		); err != nil {
			return nil, fmt.Errorf("observability/repo: scan alert: %w", err)
		}
		al.Severity = observability.AlertSeverity(severity)
		al.Status = observability.AlertStatus(status)
		al.Details = append(json.RawMessage(nil), detailsRaw...)
		al.FiredAt = firedAt.UTC()
		if resolvedAt != nil {
			t := resolvedAt.UTC()
			al.ResolvedAt = &t
		}
		if lastDispatchedAt != nil {
			t := lastDispatchedAt.UTC()
			al.LastDispatchedAt = &t
		}
		out = append(out, al)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("observability/repo: iterate alerts: %w", err)
	}
	return out, nil
}
