package addons

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"hash/fnv"
	"regexp"
	"sort"
	"strings"

	"github.com/hosting-panel/hosting-panel/pkg/sdk"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// TxDBExecutor is the minimal PostgreSQL pool/connection interface needed by SchemaMigrator.
type TxDBExecutor interface {
	Begin(ctx context.Context) (pgx.Tx, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

var strictSchemaRegex = regexp.MustCompile(`^addon_[a-z0-9][a-z0-9_]{1,47}$`)

type sqlTokenKind int

const (
	tokIdent sqlTokenKind = iota
	tokString
	tokPunct
)

type sqlToken struct {
	kind   sqlTokenKind
	raw    string
	quoted bool
}

// AppliedMigration represents a recorded row in public.addon_schema_migrations.
type AppliedMigration struct {
	AddonID  string
	Version  string
	Checksum string
}

// MigrationReport summarizes the result of a SchemaMigrator.Migrate invocation.
type MigrationReport struct {
	AddonID        string
	SchemaName     string
	Applied        []string
	AlreadyApplied []string
}

// SchemaMigrator applies isolated, checksum-verified per-addon PostgreSQL schema migrations.
type SchemaMigrator struct {
	db TxDBExecutor
}

// NewSchemaMigrator creates a PostgreSQL-backed per-addon SchemaMigrator.
func NewSchemaMigrator(db TxDBExecutor) (*SchemaMigrator, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	return &SchemaMigrator{db: db}, nil
}

// ValidateSchemaName strictly verifies that schemaName is valid (`^addon_[a-z0-9][a-z0-9_]{1,47}$`)
// and matches the canonical isolated schema derived from addonID.
func ValidateSchemaName(addonID, schemaName string) error {
	expected, err := ExpectedSchemaName(addonID)
	if err != nil {
		return err
	}
	if !strictSchemaRegex.MatchString(schemaName) {
		return fmt.Errorf("%w: schema %q failed strict addon_<slug> regex", ErrInvalidSchemaName, schemaName)
	}
	if schemaName != expected {
		return fmt.Errorf("%w: schema %q does not match addon %q expected schema %q", ErrInvalidSchemaName, schemaName, addonID, expected)
	}
	return nil
}

// ValidateMigrationSQL tokenizes migration SQL with PostgreSQL lexical rules and rejects
// transaction-control statements, parser-differential literals (E'...', U&'...', U&"...", $tag$...$tag$),
// search_path / role / schema mutations, dynamic execution (DO / EXECUTE / functions),
// cross-schema qualifiers, and core control-plane table references.
func ValidateMigrationSQL(allowedSchema, rawSQL string) error {
	if !strictSchemaRegex.MatchString(allowedSchema) {
		return fmt.Errorf("%w: invalid allowed schema %q", ErrInvalidSchemaName, allowedSchema)
	}
	if strings.TrimSpace(rawSQL) == "" {
		return fmt.Errorf("%w: migration SQL must not be empty", ErrInvalidManifest)
	}

	tokens, err := tokenizeMigrationSQL(rawSQL)
	if err != nil {
		return err
	}

	caseDepth := 0
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if tok.kind != tokIdent {
			continue
		}
		lower := strings.ToLower(tok.raw)

		// Unconditionally forbidden transaction-control, session-reset, dynamic-SQL, and copy tokens.
		switch lower {
		case "begin", "commit", "rollback", "savepoint", "discard", "reset", "do", "execute", "prepare", "copy":
			return fmt.Errorf("%w: forbidden SQL keyword %q", ErrSchemaEscapeAttempt, lower)
		case "case":
			caseDepth++
		case "end":
			if caseDepth > 0 {
				caseDepth--
			} else {
				return fmt.Errorf("%w: forbidden transaction-control keyword %q", ErrSchemaEscapeAttempt, lower)
			}
		case "core_addons", "core_outbox_events", "core_leader_leases", "addon_schema_migrations", "schema_migrations":
			return fmt.Errorf("%w: migration SQL references forbidden core table %q", ErrSchemaEscapeAttempt, lower)
		}

		// Forbidden function calls (identifier followed by '(').
		if nextIsPunct(tokens, i+1, "(") {
			switch lower {
			case "set_config", "pg_read_file", "pg_read_binary_file", "pg_ls_dir", "pg_stat_file",
				"lo_import", "lo_export", "dblink", "dblink_exec", "dblink_connect":
				return fmt.Errorf("%w: forbidden function call %q", ErrSchemaEscapeAttempt, lower)
			}
		}

		// Multi-token directives (works identically for quoted and unquoted identifiers).
		switch lower {
		case "start":
			if nextIdentLower(tokens, i+1) == "transaction" {
				return fmt.Errorf("%w: forbidden START TRANSACTION directive", ErrSchemaEscapeAttempt)
			}
		case "security":
			if nextIdentLower(tokens, i+1) == "definer" {
				return fmt.Errorf("%w: forbidden SECURITY DEFINER directive", ErrSchemaEscapeAttempt)
			}
		case "set":
			n1 := nextIdentLower(tokens, i+1)
			n2 := nextIdentLower(tokens, i+2)
			if n1 == "schema" {
				return fmt.Errorf("%w: forbidden SET SCHEMA directive", ErrSchemaEscapeAttempt)
			}
			target := n1
			targetIdx := i + 1
			if n1 == "local" || n1 == "session" {
				target = n2
				targetIdx = i + 2
			}
			if target == "search_path" || target == "role" {
				return fmt.Errorf("%w: forbidden SET %s directive", ErrSchemaEscapeAttempt, target)
			}
			if target == "session" && nextIdentLower(tokens, targetIdx+1) == "authorization" {
				return fmt.Errorf("%w: forbidden SET SESSION AUTHORIZATION directive", ErrSchemaEscapeAttempt)
			}
		case "alter":
			switch nextIdentLower(tokens, i+1) {
			case "system", "role", "user", "database", "extension", "schema", "tablespace":
				return fmt.Errorf("%w: forbidden ALTER %s directive", ErrSchemaEscapeAttempt, nextIdentLower(tokens, i+1))
			}
		case "create":
			idx := i + 1
			if nextIdentLower(tokens, idx) == "or" && nextIdentLower(tokens, idx+1) == "replace" {
				idx += 2
			}
			switch nextIdentLower(tokens, idx) {
			case "role", "user", "database", "extension", "schema", "tablespace",
				"function", "procedure", "trigger", "publication", "subscription", "server":
				return fmt.Errorf("%w: forbidden CREATE %s directive", ErrSchemaEscapeAttempt, nextIdentLower(tokens, idx))
			case "event":
				if nextIdentLower(tokens, idx+1) == "trigger" {
					return fmt.Errorf("%w: forbidden CREATE EVENT TRIGGER directive", ErrSchemaEscapeAttempt)
				}
			case "foreign":
				if nextIdentLower(tokens, idx+1) == "data" {
					return fmt.Errorf("%w: forbidden CREATE FOREIGN DATA WRAPPER directive", ErrSchemaEscapeAttempt)
				}
			}
		case "drop":
			idx := i + 1
			switch nextIdentLower(tokens, idx) {
			case "role", "user", "database", "extension", "schema", "tablespace",
				"function", "procedure", "trigger", "publication", "subscription", "server":
				return fmt.Errorf("%w: forbidden DROP %s directive", ErrSchemaEscapeAttempt, nextIdentLower(tokens, idx))
			case "event":
				if nextIdentLower(tokens, idx+1) == "trigger" {
					return fmt.Errorf("%w: forbidden DROP EVENT TRIGGER directive", ErrSchemaEscapeAttempt)
				}
			case "foreign":
				if nextIdentLower(tokens, idx+1) == "data" {
					return fmt.Errorf("%w: forbidden DROP FOREIGN DATA WRAPPER directive", ErrSchemaEscapeAttempt)
				}
			}
		}

		// Schema-qualified identifier check (`qualifier.object`).
		if nextIsPunct(tokens, i+1, ".") {
			switch {
			case lower == "public",
				lower == "pg_catalog",
				lower == "information_schema",
				lower == "pg_toast",
				lower == "pg_temp",
				strings.HasPrefix(lower, "pg_temp_"),
				strings.HasPrefix(lower, "pg_toast_temp_"):
				return fmt.Errorf("%w: migration SQL must not reference schema %q", ErrSchemaEscapeAttempt, lower)
			case strings.HasPrefix(lower, "addon_") && lower != allowedSchema:
				return fmt.Errorf("%w: migration SQL for %q must not reference sibling schema %q", ErrSchemaEscapeAttempt, allowedSchema, lower)
			}
		}
	}

	return nil
}

// Migrate creates the addon's isolated PostgreSQL schema if absent and executes each pending
// migration inside a transaction with `SET LOCAL search_path TO <addon_schema>` (excluding `public`),
// recording applied versions and SHA-256 checksums in `public.addon_schema_migrations`.
func (m *SchemaMigrator) Migrate(ctx context.Context, addonID, schemaName string, specs []sdk.MigrationSpec) (MigrationReport, error) {
	if err := ValidateSchemaName(addonID, schemaName); err != nil {
		return MigrationReport{}, err
	}

	report := MigrationReport{
		AddonID:    addonID,
		SchemaName: schemaName,
	}
	if len(specs) == 0 {
		return report, nil
	}

	// Validate all migration specs upfront before opening any DB transaction.
	ordered := make([]sdk.MigrationSpec, len(specs))
	copy(ordered, specs)
	sort.Slice(ordered, func(i, j int) bool {
		return ordered[i].Version < ordered[j].Version
	})

	seenVersions := make(map[string]struct{}, len(ordered))
	for _, spec := range ordered {
		ver := strings.TrimSpace(spec.Version)
		if ver == "" {
			return MigrationReport{}, fmt.Errorf("%w: migration version must not be empty", ErrInvalidManifest)
		}
		if _, dup := seenVersions[ver]; dup {
			return MigrationReport{}, fmt.Errorf("%w: duplicate migration version %q", ErrInvalidManifest, ver)
		}
		seenVersions[ver] = struct{}{}
		if err := ValidateMigrationSQL(schemaName, spec.SQL); err != nil {
			return MigrationReport{}, fmt.Errorf("migration %q: %w", ver, err)
		}
	}

	tx, err := m.db.Begin(ctx)
	if err != nil {
		return MigrationReport{}, fmt.Errorf("addons: begin migration tx for %q: %w", addonID, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Serialize concurrent migrations for the same addon across replicas.
	lockKey := addonMigrationLockKey(addonID)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockKey); err != nil {
		return MigrationReport{}, fmt.Errorf("addons: acquire migration advisory lock for %q: %w", addonID, err)
	}

	// Sanitized identifier is safe because ValidateSchemaName enforced strict ^addon_[a-z0-9][a-z0-9_]{1,47}$.
	quotedSchema := pgx.Identifier{schemaName}.Sanitize()
	if _, err := tx.Exec(ctx, "CREATE SCHEMA IF NOT EXISTS "+quotedSchema); err != nil {
		return MigrationReport{}, fmt.Errorf("addons: create schema %q: %w", schemaName, err)
	}

	for _, spec := range ordered {
		ver := strings.TrimSpace(spec.Version)
		checksum := ComputeChecksum([]byte(spec.SQL))

		var existingChecksum string
		err := tx.QueryRow(
			ctx,
			`SELECT checksum FROM public.addon_schema_migrations WHERE addon_id = $1 AND version = $2`,
			addonID, ver,
		).Scan(&existingChecksum)
		if err == nil {
			if subtle.ConstantTimeCompare([]byte(strings.ToLower(existingChecksum)), []byte(checksum)) != 1 {
				return MigrationReport{}, fmt.Errorf(
					"%w: addon %q version %q recorded checksum %s != current %s",
					ErrMigrationChecksumMismatch, addonID, ver, existingChecksum, checksum,
				)
			}
			report.AlreadyApplied = append(report.AlreadyApplied, ver)
			continue
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return MigrationReport{}, fmt.Errorf("addons: query migration state %q/%q: %w", addonID, ver, err)
		}

		// Isolate search_path strictly to the addon's own schema (NO public schema!).
		if _, err := tx.Exec(ctx, "SET LOCAL search_path TO "+quotedSchema); err != nil {
			return MigrationReport{}, fmt.Errorf("addons: set local search_path %q: %w", schemaName, err)
		}

		if _, err := tx.Exec(ctx, spec.SQL); err != nil {
			return MigrationReport{}, fmt.Errorf("addons: execute migration %q/%q: %w", addonID, ver, err)
		}

		// Defense-in-depth runtime verification: confirm search_path was not tampered with.
		var activePath string
		if err := tx.QueryRow(ctx, `SELECT current_setting('search_path')`).Scan(&activePath); err != nil {
			return MigrationReport{}, fmt.Errorf("addons: verify search_path after %q/%q: %w", addonID, ver, err)
		}
		trimmedPath := strings.Trim(strings.TrimSpace(activePath), `"`)
		if trimmedPath != schemaName {
			return MigrationReport{}, fmt.Errorf(
				"%w: search_path altered during migration %q/%q (got %q, want %q)",
				ErrSchemaEscapeAttempt, addonID, ver, activePath, schemaName,
			)
		}

		// Restore search_path to public only for recording the migration history row.
		if _, err := tx.Exec(ctx, `SET LOCAL search_path TO public`); err != nil {
			return MigrationReport{}, fmt.Errorf("addons: restore search_path after %q/%q: %w", addonID, ver, err)
		}

		if _, err := tx.Exec(
			ctx,
			`INSERT INTO public.addon_schema_migrations (addon_id, version, checksum) VALUES ($1, $2, $3)`,
			addonID, ver, checksum,
		); err != nil {
			return MigrationReport{}, fmt.Errorf("addons: record migration %q/%q: %w", addonID, ver, err)
		}
		report.Applied = append(report.Applied, ver)
	}

	if err := tx.Commit(ctx); err != nil {
		return MigrationReport{}, fmt.Errorf("addons: commit migrations for %q: %w", addonID, err)
	}
	return report, nil
}

// ListApplied returns all applied migration records for addonID ordered by version ascending.
func (m *SchemaMigrator) ListApplied(ctx context.Context, addonID string) ([]AppliedMigration, error) {
	rows, err := m.db.Query(
		ctx,
		`SELECT addon_id, version, checksum FROM public.addon_schema_migrations WHERE addon_id = $1 ORDER BY version ASC`,
		addonID,
	)
	if err != nil {
		return nil, fmt.Errorf("addons: list applied migrations for %q: %w", addonID, err)
	}
	defer rows.Close()

	var out []AppliedMigration
	for rows.Next() {
		var rec AppliedMigration
		if err := rows.Scan(&rec.AddonID, &rec.Version, &rec.Checksum); err != nil {
			return nil, fmt.Errorf("addons: scan applied migration: %w", err)
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("addons: iterate applied migrations: %w", err)
	}
	return out, nil
}

func addonMigrationLockKey(addonID string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte("hosting-panel:addon-migration:"))
	_, _ = h.Write([]byte(addonID))
	return int64(h.Sum64() & 0x7fffffffffffffff)
}

func nextIdentLower(tokens []sqlToken, idx int) string {
	if idx < 0 || idx >= len(tokens) || tokens[idx].kind != tokIdent {
		return ""
	}
	return strings.ToLower(tokens[idx].raw)
}

func nextIsPunct(tokens []sqlToken, idx int, p string) bool {
	if idx < 0 || idx >= len(tokens) || tokens[idx].kind != tokPunct {
		return false
	}
	return tokens[idx].raw == p
}

// tokenizeMigrationSQL lexes PostgreSQL SQL into identifiers, string placeholders, and punctuation.
// It rejects parser-differential escape syntax (`E'...'`, `U&'...'`, `U&"..."`, dollar-quoted `$$`/`$tag$`)
// and unterminated strings/comments fail-closed with ErrSchemaEscapeAttempt.
func tokenizeMigrationSQL(sql string) ([]sqlToken, error) {
	var tokens []sqlToken
	n := len(sql)
	for i := 0; i < n; {
		ch := sql[i]

		// Skip ASCII whitespace.
		if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\f' || ch == '\v' {
			i++
			continue
		}

		// Line comment: -- ... \n
		if ch == '-' && i+1 < n && sql[i+1] == '-' {
			i += 2
			for i < n && sql[i] != '\n' {
				i++
			}
			continue
		}

		// Nested block comment: /* ... */
		if ch == '/' && i+1 < n && sql[i+1] == '*' {
			depth := 1
			i += 2
			for i < n && depth > 0 {
				if sql[i] == '/' && i+1 < n && sql[i+1] == '*' {
					depth++
					i += 2
					continue
				}
				if sql[i] == '*' && i+1 < n && sql[i+1] == '/' {
					depth--
					i += 2
					continue
				}
				i++
			}
			if depth != 0 {
				return nil, fmt.Errorf("%w: unterminated block comment in migration SQL", ErrSchemaEscapeAttempt)
			}
			continue
		}

		// Reject PostgreSQL dollar-quoted strings (`$$...$$`, `$tag$...$tag$`).
		if ch == '$' {
			if _, ok := matchDollarQuoteTag(sql, i); ok {
				return nil, fmt.Errorf("%w: dollar-quoted strings are forbidden in addon migrations", ErrSchemaEscapeAttempt)
			}
			tokens = append(tokens, sqlToken{kind: tokPunct, raw: "$"})
			i++
			continue
		}

		// Standard single-quoted string literal `'...'` (with `''` escapes).
		if ch == '\'' {
			i++
			closed := false
			for i < n {
				if sql[i] == '\'' {
					i++
					if i < n && sql[i] == '\'' {
						i++
						continue
					}
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, fmt.Errorf("%w: unterminated string literal in migration SQL", ErrSchemaEscapeAttempt)
			}
			tokens = append(tokens, sqlToken{kind: tokString})
			continue
		}

		// Double-quoted identifier `"..."` (with `""` escapes).
		if ch == '"' {
			i++
			var ident strings.Builder
			closed := false
			for i < n {
				if sql[i] == '"' {
					i++
					if i < n && sql[i] == '"' {
						ident.WriteByte('"')
						i++
						continue
					}
					closed = true
					break
				}
				ident.WriteByte(sql[i])
				i++
			}
			if !closed {
				return nil, fmt.Errorf("%w: unterminated quoted identifier in migration SQL", ErrSchemaEscapeAttempt)
			}
			tokens = append(tokens, sqlToken{kind: tokIdent, raw: ident.String(), quoted: true})
			continue
		}

		// Unquoted identifier / keyword, plus detection of `E'...'` and `U&'...'`/`U&"..."` prefixes.
		if isIdentStart(ch) {
			start := i
			i++
			for i < n && isIdentCont(sql[i]) {
				i++
			}
			word := sql[start:i]

			// Reject PostgreSQL C-style escape strings `E'...'` / `e'...'`.
			if (word == "E" || word == "e") && i < n && sql[i] == '\'' {
				return nil, fmt.Errorf("%w: PostgreSQL escape string literal E'...' is forbidden in addon migrations", ErrSchemaEscapeAttempt)
			}
			// Reject PostgreSQL Unicode escape literals/identifiers `U&'...'` / `U&"..."`.
			if (word == "U" || word == "u") && i+1 < n && sql[i] == '&' && (sql[i+1] == '\'' || sql[i+1] == '"') {
				return nil, fmt.Errorf("%w: PostgreSQL Unicode escape literal/identifier U& is forbidden in addon migrations", ErrSchemaEscapeAttempt)
			}

			tokens = append(tokens, sqlToken{kind: tokIdent, raw: word})
			continue
		}

		// Single-character punctuation / operators.
		tokens = append(tokens, sqlToken{kind: tokPunct, raw: string(ch)})
		i++
	}
	return tokens, nil
}

func matchDollarQuoteTag(sql string, pos int) (string, bool) {
	if pos >= len(sql) || sql[pos] != '$' {
		return "", false
	}
	if pos+1 < len(sql) && sql[pos+1] == '$' {
		return "$$", true
	}
	if pos+1 >= len(sql) || !isIdentStart(sql[pos+1]) {
		return "", false
	}
	j := pos + 2
	for j < len(sql) && isIdentCont(sql[j]) {
		j++
	}
	if j < len(sql) && sql[j] == '$' {
		return sql[pos : j+1], true
	}
	return "", false
}

func isIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func isIdentCont(b byte) bool {
	return isIdentStart(b) || (b >= '0' && b <= '9')
}
