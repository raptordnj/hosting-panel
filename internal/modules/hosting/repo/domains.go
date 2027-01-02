package repo

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/hosting"
	"github.com/jackc/pgx/v5"
)

const domainColumns = `
	id, account_id, domain, etld_plus_one, kind, parent_domain_id,
	docroot_relpath, runtime_type, runtime_version, entry_argv, socket_path,
	listen_port, force_https, ssl_status, ssl_expires_at, created_at, updated_at
`

func scanDomain(row pgx.Row) (hosting.Domain, error) {
	var (
		d            hosting.Domain
		kind         string
		sslStatus    string
		entryArgvRaw []byte
	)
	if err := row.Scan(
		&d.ID,
		&d.AccountID,
		&d.Domain,
		&d.ETLDPlusOne,
		&kind,
		&d.ParentDomainID,
		&d.DocrootRelpath,
		&d.RuntimeType,
		&d.RuntimeVersion,
		&entryArgvRaw,
		&d.SocketPath,
		&d.ListenPort,
		&d.ForceHTTPS,
		&sslStatus,
		&d.SSLExpiresAt,
		&d.CreatedAt,
		&d.UpdatedAt,
	); err != nil {
		return hosting.Domain{}, mapHostingPGError(err)
	}
	d.Kind = hosting.DomainKind(kind)
	d.SSLStatus = hosting.SSLStatus(sslStatus)
	if len(entryArgvRaw) > 0 {
		var argv []string
		if err := json.Unmarshal(entryArgvRaw, &argv); err != nil {
			return hosting.Domain{}, fmt.Errorf("hosting/repo: decode entry_argv: %w", err)
		}
		if len(argv) > 0 {
			d.EntryArgv = argv
		}
	}
	d.SSLExpiresAt = utcTimePtr(d.SSLExpiresAt)
	d.CreatedAt = d.CreatedAt.UTC()
	d.UpdatedAt = d.UpdatedAt.UTC()
	return d.Clone(), nil
}

func (r *PostgresRepository) CreateDomain(ctx context.Context, d hosting.Domain) error {
	entryArgvJSON, err := marshalJSONStringArray(d.EntryArgv)
	if err != nil {
		return err
	}
	runtimeType := strings.ToLower(strings.TrimSpace(d.RuntimeType))
	if runtimeType == "" {
		runtimeType = hosting.RuntimeStatic
	}
	sslStatus := d.SSLStatus
	if sslStatus == "" {
		sslStatus = hosting.SSLStatusPending
	}
	createdAt, updatedAt := normalizeTimestamps(d.CreatedAt, d.UpdatedAt)

	const q = `
		INSERT INTO hosting_domains (
			id, account_id, domain, etld_plus_one, kind, parent_domain_id,
			docroot_relpath, runtime_type, runtime_version, entry_argv, socket_path,
			listen_port, force_https, ssl_status, ssl_expires_at, created_at, updated_at
		) VALUES (
			$1, $2, $3, $4, $5, $6,
			$7, $8, $9, $10::jsonb, $11,
			$12, $13, $14, $15, $16, $17
		)
	`
	_, err = r.querier(ctx).Exec(ctx, q,
		d.ID,
		d.AccountID,
		strings.ToLower(strings.TrimSpace(d.Domain)),
		strings.ToLower(strings.TrimSpace(d.ETLDPlusOne)),
		string(d.Kind),
		normalizeOptionalString(d.ParentDomainID),
		d.DocrootRelpath,
		runtimeType,
		d.RuntimeVersion,
		string(entryArgvJSON),
		d.SocketPath,
		d.ListenPort,
		d.ForceHTTPS,
		string(sslStatus),
		utcTimePtr(d.SSLExpiresAt),
		createdAt,
		updatedAt,
	)
	return mapHostingPGError(err)
}

func (r *PostgresRepository) GetDomain(ctx context.Context, id string) (hosting.Domain, error) {
	const q = `SELECT ` + domainColumns + ` FROM hosting_domains WHERE id = $1`
	return scanDomain(r.querier(ctx).QueryRow(ctx, q, id))
}

// GetDomainByAccount enforces account_id scoping so cross-account lookups return ErrNotFound.
func (r *PostgresRepository) GetDomainByAccount(ctx context.Context, accountID, id string) (hosting.Domain, error) {
	const q = `SELECT ` + domainColumns + ` FROM hosting_domains WHERE id = $1 AND account_id = $2`
	return scanDomain(r.querier(ctx).QueryRow(ctx, q, id, accountID))
}

func (r *PostgresRepository) ListDomainsByAccount(ctx context.Context, accountID string) ([]hosting.Domain, error) {
	const q = `
		SELECT ` + domainColumns + `
		FROM hosting_domains
		WHERE account_id = $1
		ORDER BY CASE kind WHEN 'primary' THEN 0 WHEN 'addon' THEN 1 WHEN 'subdomain' THEN 2 ELSE 3 END,
		         domain ASC, id ASC
	`
	rows, err := r.querier(ctx).Query(ctx, q, accountID)
	if err != nil {
		return nil, mapHostingPGError(err)
	}
	defer rows.Close()

	out := make([]hosting.Domain, 0)
	for rows.Next() {
		item, err := scanDomain(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, mapHostingPGError(err)
	}
	return out, nil
}

func (r *PostgresRepository) UpdateDomain(ctx context.Context, d hosting.Domain) error {
	entryArgvJSON, err := marshalJSONStringArray(d.EntryArgv)
	if err != nil {
		return err
	}
	runtimeType := strings.ToLower(strings.TrimSpace(d.RuntimeType))
	if runtimeType == "" {
		runtimeType = hosting.RuntimeStatic
	}
	sslStatus := d.SSLStatus
	if sslStatus == "" {
		sslStatus = hosting.SSLStatusPending
	}
	_, updatedAt := normalizeTimestamps(d.CreatedAt, d.UpdatedAt)

	const q = `
		UPDATE hosting_domains
		SET docroot_relpath = $3,
		    runtime_type = $4,
		    runtime_version = $5,
		    entry_argv = $6::jsonb,
		    socket_path = $7,
		    listen_port = $8,
		    force_https = $9,
		    ssl_status = $10,
		    ssl_expires_at = $11,
		    updated_at = $12
		WHERE id = $1 AND account_id = $2
	`
	tag, err := r.querier(ctx).Exec(ctx, q,
		d.ID,
		d.AccountID,
		d.DocrootRelpath,
		runtimeType,
		d.RuntimeVersion,
		string(entryArgvJSON),
		d.SocketPath,
		d.ListenPort,
		d.ForceHTTPS,
		string(sslStatus),
		utcTimePtr(d.SSLExpiresAt),
		updatedAt,
	)
	if err != nil {
		return mapHostingPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return hosting.ErrNotFound
	}
	return nil
}

func (r *PostgresRepository) DeleteDomain(ctx context.Context, id string) error {
	const q = `DELETE FROM hosting_domains WHERE id = $1`
	tag, err := r.querier(ctx).Exec(ctx, q, id)
	if err != nil {
		return mapHostingDeletePGError(err)
	}
	if tag.RowsAffected() == 0 {
		return hosting.ErrNotFound
	}
	return nil
}

// ClaimRootDomain atomically claims global eTLD+1 ownership in hosting_claimed_root_domains.
// If etld_plus_one is already owned by the same account, it succeeds and locks the row;
// if owned by a different account (including under concurrent races), it returns ErrDomainConflict.
func (r *PostgresRepository) ClaimRootDomain(ctx context.Context, claim hosting.ClaimedRootDomain) error {
	etld := strings.ToLower(strings.TrimSpace(claim.ETLDPlusOne))
	claimedAt := claim.ClaimedAt.UTC()
	if claimedAt.IsZero() {
		claimedAt = time.Now().UTC()
	}

	const q = `
		INSERT INTO hosting_claimed_root_domains (etld_plus_one, account_id, claimed_at)
		VALUES ($1, $2, $3)
		ON CONFLICT (etld_plus_one) DO UPDATE
			SET etld_plus_one = hosting_claimed_root_domains.etld_plus_one
		RETURNING account_id
	`
	var ownerAccountID string
	if err := r.querier(ctx).QueryRow(ctx, q, etld, claim.AccountID, claimedAt).Scan(&ownerAccountID); err != nil {
		return mapHostingPGError(err)
	}
	if ownerAccountID != claim.AccountID {
		return hosting.ErrDomainConflict
	}
	return nil
}

func (r *PostgresRepository) GetClaimedRootDomain(ctx context.Context, etldPlusOne string) (hosting.ClaimedRootDomain, error) {
	etld := strings.ToLower(strings.TrimSpace(etldPlusOne))
	const q = `
		SELECT etld_plus_one, account_id, claimed_at
		FROM hosting_claimed_root_domains
		WHERE etld_plus_one = $1
	`
	var c hosting.ClaimedRootDomain
	if err := r.querier(ctx).QueryRow(ctx, q, etld).Scan(&c.ETLDPlusOne, &c.AccountID, &c.ClaimedAt); err != nil {
		return hosting.ClaimedRootDomain{}, mapHostingPGError(err)
	}
	c.ClaimedAt = c.ClaimedAt.UTC()
	return c, nil
}

// ReleaseRootDomainIfUnused releases the global eTLD+1 claim for accountID strictly when
// no remaining hosting_domains rows belong to accountID under etldPlusOne.
func (r *PostgresRepository) ReleaseRootDomainIfUnused(ctx context.Context, etldPlusOne, accountID string) (bool, error) {
	etld := strings.ToLower(strings.TrimSpace(etldPlusOne))
	const q = `
		DELETE FROM hosting_claimed_root_domains c
		WHERE c.etld_plus_one = $1
		  AND c.account_id = $2
		  AND NOT EXISTS (
			  SELECT 1
			  FROM hosting_domains d
			  WHERE d.account_id = $2
			    AND d.etld_plus_one = $1
		  )
	`
	tag, err := r.querier(ctx).Exec(ctx, q, etld, accountID)
	if err != nil {
		return false, mapHostingPGError(err)
	}
	return tag.RowsAffected() > 0, nil
}

// LockDomainTree acquires a transaction-scoped advisory lock keyed by the registrable root
// so concurrent account and domain claims under the same eTLD+1 serialize cleanly.
func (r *PostgresRepository) LockDomainTree(ctx context.Context, etldPlusOne string) error {
	root := strings.ToLower(strings.TrimSpace(etldPlusOne))
	if root == "" {
		return nil
	}
	const q = `SELECT pg_advisory_xact_lock(hashtext('hosting_domain_tree:' || $1))`
	var ignored struct{}
	_ = ignored
	_, err := r.querier(ctx).Exec(ctx, q, root)
	return mapHostingPGError(err)
}

// GetDomainByFQDN looks up any existing hosting_domains row by exact normalized FQDN.
func (r *PostgresRepository) GetDomainByFQDN(ctx context.Context, fqdn string) (hosting.Domain, error) {
	norm := strings.ToLower(strings.TrimSpace(fqdn))
	const q = `SELECT ` + domainColumns + ` FROM hosting_domains WHERE domain = $1`
	return scanDomain(r.querier(ctx).QueryRow(ctx, q, norm))
}

// ListClaimedDomainsUnderTree returns all claimed zones equal to treeRoot or beneath *.treeRoot,
// ordered from most-specific (longest) to least-specific.
func (r *PostgresRepository) ListClaimedDomainsUnderTree(ctx context.Context, treeRoot string) ([]hosting.ClaimedRootDomain, error) {
	root := strings.ToLower(strings.TrimSpace(treeRoot))
	if root == "" {
		return nil, nil
	}
	suffix := "." + root
	const q = `
		SELECT etld_plus_one, account_id, claimed_at
		FROM hosting_claimed_root_domains
		WHERE etld_plus_one = $1
		   OR RIGHT(etld_plus_one, CHAR_LENGTH($2)) = $2
		ORDER BY CHAR_LENGTH(etld_plus_one) DESC, etld_plus_one ASC
	`
	rows, err := r.querier(ctx).Query(ctx, q, root, suffix)
	if err != nil {
		return nil, mapHostingPGError(err)
	}
	defer rows.Close()

	out := make([]hosting.ClaimedRootDomain, 0)
	for rows.Next() {
		var c hosting.ClaimedRootDomain
		if err := rows.Scan(&c.ETLDPlusOne, &c.AccountID, &c.ClaimedAt); err != nil {
			return nil, mapHostingPGError(err)
		}
		c.ClaimedAt = c.ClaimedAt.UTC()
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, mapHostingPGError(err)
	}
	return out, nil
}

// ListClaimedDomainsByAccount returns all claimed domain zones owned by accountID.
func (r *PostgresRepository) ListClaimedDomainsByAccount(ctx context.Context, accountID string) ([]hosting.ClaimedRootDomain, error) {
	const q = `
		SELECT etld_plus_one, account_id, claimed_at
		FROM hosting_claimed_root_domains
		WHERE account_id = $1
		ORDER BY etld_plus_one ASC
	`
	rows, err := r.querier(ctx).Query(ctx, q, accountID)
	if err != nil {
		return nil, mapHostingPGError(err)
	}
	defer rows.Close()

	out := make([]hosting.ClaimedRootDomain, 0)
	for rows.Next() {
		var c hosting.ClaimedRootDomain
		if err := rows.Scan(&c.ETLDPlusOne, &c.AccountID, &c.ClaimedAt); err != nil {
			return nil, mapHostingPGError(err)
		}
		c.ClaimedAt = c.ClaimedAt.UTC()
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, mapHostingPGError(err)
	}
	return out, nil
}

// --- Domain Sub-Resources (Env Vars, Redirects, Security Rules) ---

// HostingDomainEnvVar represents an encrypted per-domain environment variable (hosting_domain_env_vars).
type HostingDomainEnvVar = hosting.DomainEnvVar

// HostingDomainRedirect represents a per-domain HTTP redirect rule (hosting_domain_redirects).
type HostingDomainRedirect = hosting.DomainRedirect

// HostingDomainSecurityRule represents an IP allow/deny or directory privacy rule (hosting_domain_security_rules).
type HostingDomainSecurityRule = hosting.DomainSecurityRule

func (r *PostgresRepository) ensureDomainOwnedByAccount(ctx context.Context, accountID, domainID string) error {
	var exists bool
	const q = `SELECT EXISTS (SELECT 1 FROM hosting_domains WHERE id = $1 AND account_id = $2)`
	if err := r.querier(ctx).QueryRow(ctx, q, domainID, accountID).Scan(&exists); err != nil {
		return mapHostingPGError(err)
	}
	if !exists {
		return hosting.ErrNotFound
	}
	return nil
}

func (r *PostgresRepository) UpsertDomainEnvVar(ctx context.Context, accountID string, v HostingDomainEnvVar) error {
	if err := r.ensureDomainOwnedByAccount(ctx, accountID, v.DomainID); err != nil {
		return err
	}
	_, updatedAt := normalizeTimestamps(v.UpdatedAt, v.UpdatedAt)
	const q = `
		INSERT INTO hosting_domain_env_vars (domain_id, env_key, value_ciphertext, updated_at)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (domain_id, env_key) DO UPDATE
		SET value_ciphertext = EXCLUDED.value_ciphertext,
		    updated_at = EXCLUDED.updated_at
	`
	_, err := r.querier(ctx).Exec(ctx, q, v.DomainID, v.EnvKey, v.ValueCiphertext, updatedAt)
	return mapHostingPGError(err)
}

func (r *PostgresRepository) ListDomainEnvVars(ctx context.Context, accountID, domainID string) ([]HostingDomainEnvVar, error) {
	if err := r.ensureDomainOwnedByAccount(ctx, accountID, domainID); err != nil {
		return nil, err
	}
	const q = `
		SELECT e.domain_id, e.env_key, e.value_ciphertext, e.updated_at
		FROM hosting_domain_env_vars e
		JOIN hosting_domains d ON d.id = e.domain_id
		WHERE e.domain_id = $1 AND d.account_id = $2
		ORDER BY e.env_key ASC
	`
	rows, err := r.querier(ctx).Query(ctx, q, domainID, accountID)
	if err != nil {
		return nil, mapHostingPGError(err)
	}
	defer rows.Close()

	out := make([]HostingDomainEnvVar, 0)
	for rows.Next() {
		var item HostingDomainEnvVar
		if err := rows.Scan(&item.DomainID, &item.EnvKey, &item.ValueCiphertext, &item.UpdatedAt); err != nil {
			return nil, mapHostingPGError(err)
		}
		item.UpdatedAt = item.UpdatedAt.UTC()
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, mapHostingPGError(err)
	}
	return out, nil
}

func (r *PostgresRepository) DeleteDomainEnvVar(ctx context.Context, accountID, domainID, envKey string) error {
	const q = `
		DELETE FROM hosting_domain_env_vars e
		USING hosting_domains d
		WHERE e.domain_id = d.id
		  AND e.domain_id = $1
		  AND d.account_id = $2
		  AND e.env_key = $3
	`
	tag, err := r.querier(ctx).Exec(ctx, q, domainID, accountID, envKey)
	if err != nil {
		return mapHostingDeletePGError(err)
	}
	if tag.RowsAffected() == 0 {
		return hosting.ErrNotFound
	}
	return nil
}

func (r *PostgresRepository) CreateDomainRedirect(ctx context.Context, accountID string, red HostingDomainRedirect) error {
	if err := r.ensureDomainOwnedByAccount(ctx, accountID, red.DomainID); err != nil {
		return err
	}
	createdAt, _ := normalizeTimestamps(red.CreatedAt, red.CreatedAt)
	statusCode := red.StatusCode
	if statusCode == 0 {
		statusCode = 301
	}
	sourcePath := red.SourcePath
	if sourcePath == "" {
		sourcePath = "/"
	}
	const q = `
		INSERT INTO hosting_domain_redirects (id, domain_id, source_path, target_url, status_code, preserve_query, enabled, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`
	_, err := r.querier(ctx).Exec(ctx, q,
		red.ID,
		red.DomainID,
		sourcePath,
		red.TargetURL,
		statusCode,
		red.PreserveQuery,
		red.Enabled,
		createdAt,
	)
	return mapHostingPGError(err)
}

func (r *PostgresRepository) ListDomainRedirects(ctx context.Context, accountID, domainID string) ([]HostingDomainRedirect, error) {
	if err := r.ensureDomainOwnedByAccount(ctx, accountID, domainID); err != nil {
		return nil, err
	}
	const q = `
		SELECT r.id, r.domain_id, r.source_path, r.target_url, r.status_code, r.preserve_query, r.enabled, r.created_at
		FROM hosting_domain_redirects r
		JOIN hosting_domains d ON d.id = r.domain_id
		WHERE r.domain_id = $1 AND d.account_id = $2
		ORDER BY r.source_path ASC, r.id ASC
	`
	rows, err := r.querier(ctx).Query(ctx, q, domainID, accountID)
	if err != nil {
		return nil, mapHostingPGError(err)
	}
	defer rows.Close()

	out := make([]HostingDomainRedirect, 0)
	for rows.Next() {
		var item HostingDomainRedirect
		if err := rows.Scan(
			&item.ID,
			&item.DomainID,
			&item.SourcePath,
			&item.TargetURL,
			&item.StatusCode,
			&item.PreserveQuery,
			&item.Enabled,
			&item.CreatedAt,
		); err != nil {
			return nil, mapHostingPGError(err)
		}
		item.CreatedAt = item.CreatedAt.UTC()
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, mapHostingPGError(err)
	}
	return out, nil
}

func (r *PostgresRepository) DeleteDomainRedirect(ctx context.Context, accountID, domainID, redirectID string) error {
	const q = `
		DELETE FROM hosting_domain_redirects r
		USING hosting_domains d
		WHERE r.domain_id = d.id
		  AND r.id = $1
		  AND r.domain_id = $2
		  AND d.account_id = $3
	`
	tag, err := r.querier(ctx).Exec(ctx, q, redirectID, domainID, accountID)
	if err != nil {
		return mapHostingDeletePGError(err)
	}
	if tag.RowsAffected() == 0 {
		return hosting.ErrNotFound
	}
	return nil
}

func (r *PostgresRepository) CreateDomainSecurityRule(ctx context.Context, accountID string, rule HostingDomainSecurityRule) error {
	if err := r.ensureDomainOwnedByAccount(ctx, accountID, rule.DomainID); err != nil {
		return err
	}
	createdAt, _ := normalizeTimestamps(rule.CreatedAt, rule.CreatedAt)
	pathPrefix := rule.PathPrefix
	if pathPrefix == "" {
		pathPrefix = "/"
	}
	const q = `
		INSERT INTO hosting_domain_security_rules (id, domain_id, kind, path_prefix, value_ciphertext, enabled, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
	`
	_, err := r.querier(ctx).Exec(ctx, q,
		rule.ID,
		rule.DomainID,
		rule.Kind,
		pathPrefix,
		rule.ValueCiphertext,
		rule.Enabled,
		createdAt,
	)
	return mapHostingPGError(err)
}

func (r *PostgresRepository) ListDomainSecurityRules(ctx context.Context, accountID, domainID string) ([]HostingDomainSecurityRule, error) {
	if err := r.ensureDomainOwnedByAccount(ctx, accountID, domainID); err != nil {
		return nil, err
	}
	const q = `
		SELECT s.id, s.domain_id, s.kind, s.path_prefix, s.value_ciphertext, s.enabled, s.created_at
		FROM hosting_domain_security_rules s
		JOIN hosting_domains d ON d.id = s.domain_id
		WHERE s.domain_id = $1 AND d.account_id = $2
		ORDER BY s.created_at ASC, s.id ASC
	`
	rows, err := r.querier(ctx).Query(ctx, q, domainID, accountID)
	if err != nil {
		return nil, mapHostingPGError(err)
	}
	defer rows.Close()

	out := make([]HostingDomainSecurityRule, 0)
	for rows.Next() {
		var item HostingDomainSecurityRule
		if err := rows.Scan(
			&item.ID,
			&item.DomainID,
			&item.Kind,
			&item.PathPrefix,
			&item.ValueCiphertext,
			&item.Enabled,
			&item.CreatedAt,
		); err != nil {
			return nil, mapHostingPGError(err)
		}
		item.CreatedAt = item.CreatedAt.UTC()
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, mapHostingPGError(err)
	}
	return out, nil
}

func (r *PostgresRepository) DeleteDomainSecurityRule(ctx context.Context, accountID, domainID, ruleID string) error {
	const q = `
		DELETE FROM hosting_domain_security_rules s
		USING hosting_domains d
		WHERE s.domain_id = d.id
		  AND s.id = $1
		  AND s.domain_id = $2
		  AND d.account_id = $3
	`
	tag, err := r.querier(ctx).Exec(ctx, q, ruleID, domainID, accountID)
	if err != nil {
		return mapHostingDeletePGError(err)
	}
	if tag.RowsAffected() == 0 {
		return hosting.ErrNotFound
	}
	return nil
}
