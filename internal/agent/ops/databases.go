package ops

import (
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// DBEngine identifies a supported relational database engine.
type DBEngine string

const (
	DBEnginePostgres DBEngine = "postgres"
	DBEngineMySQL    DBEngine = "mysql"
	DBEngineMariaDB  DBEngine = "mariadb"
)

var (
	// ErrInvalidDBEngine indicates an unsupported database engine was requested.
	ErrInvalidDBEngine = errors.New("ops: unsupported database engine")
	// ErrInvalidDBIdentifier indicates a database or username failed fail-closed identifier validation.
	ErrInvalidDBIdentifier = errors.New("ops: invalid database identifier")
	// ErrInvalidDBPassword indicates a database password failed validation.
	ErrInvalidDBPassword = errors.New("ops: invalid database password")
	// ErrInvalidValkeyPrefix indicates a Valkey/Redis flush prefix failed fail-closed validation.
	ErrInvalidValkeyPrefix = errors.New("ops: invalid valkey key prefix")

	dbIdentRe      = regexp.MustCompile(`^[a-z][a-z0-9_]{1,47}$`)
	valkeyPrefixRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9:._-]{1,63}:$`)
	mysqlHostRe    = regexp.MustCompile(`^[a-zA-Z0-9._%-]{1,64}$`)
)

var reservedDBIdentifiers = map[string]struct{}{
	"postgres":           {},
	"template0":          {},
	"template1":          {},
	"mysql":              {},
	"mariadb":            {},
	"information_schema": {},
	"performance_schema": {},
	"sys":                {},
	"root":               {},
	"admin":              {},
	"public":             {},
}

// DatabaseConfig holds connection settings and binary names for local DB admin adapters.
type DatabaseConfig struct {
	PostgresHost     string
	PostgresPort     int
	PostgresAdmin    string
	PostgresPassword string

	MySQLHost     string
	MySQLPort     int
	MySQLAdmin    string
	MySQLPassword string
	MySQLUserHost string // Defaults to "localhost"

	ValkeyHost     string
	ValkeyPort     int
	ValkeyPassword string
	ValkeyDB       int

	PsqlBinary      string
	PgDumpBinary    string
	MySQLBinary     string
	MySQLDumpBinary string
	ValkeyCLIBinary string
}

// DatabaseManager manages host PostgreSQL, MySQL/MariaDB, and Valkey/Redis operations
// strictly via argv-only CommandRunner invocations.
type DatabaseManager struct {
	Runner CommandRunner
	Config DatabaseConfig
}

// NewDatabaseManager constructs a DatabaseManager with safe defaults.
func NewDatabaseManager(runner CommandRunner, cfg DatabaseConfig) *DatabaseManager {
	if runner == nil {
		runner = NewOSCommandRunner()
	}
	if cfg.PostgresAdmin == "" {
		cfg.PostgresAdmin = "postgres"
	}
	if cfg.MySQLUserHost == "" {
		cfg.MySQLUserHost = "localhost"
	}
	if cfg.PsqlBinary == "" {
		cfg.PsqlBinary = "psql"
	}
	if cfg.PgDumpBinary == "" {
		cfg.PgDumpBinary = "pg_dump"
	}
	if cfg.MySQLBinary == "" {
		cfg.MySQLBinary = "mysql"
	}
	if cfg.MySQLDumpBinary == "" {
		cfg.MySQLDumpBinary = "mysqldump"
	}
	if cfg.ValkeyCLIBinary == "" {
		cfg.ValkeyCLIBinary = "valkey-cli"
	}
	return &DatabaseManager{
		Runner: runner,
		Config: cfg,
	}
}

// ValidateDBEngine validates the database engine against the strict allowlist.
func ValidateDBEngine(engine DBEngine) error {
	switch engine {
	case DBEnginePostgres, DBEngineMySQL, DBEngineMariaDB:
		return nil
	default:
		return fmt.Errorf("%w: %q", ErrInvalidDBEngine, engine)
	}
}

// ValidateDBIdentifier enforces `^[a-z][a-z0-9_]{1,47}$` and blocks reserved system identifiers.
func ValidateDBIdentifier(ident string) error {
	if !dbIdentRe.MatchString(ident) {
		return fmt.Errorf("%w: %q must match ^[a-z][a-z0-9_]{1,47}$", ErrInvalidDBIdentifier, ident)
	}
	if _, reserved := reservedDBIdentifiers[ident]; reserved {
		return fmt.Errorf("%w: %q is a reserved identifier", ErrInvalidDBIdentifier, ident)
	}
	return nil
}

// ValidateDBPassword enforces minimum length and forbids NUL/newline control characters.
func ValidateDBPassword(password string) error {
	if len(password) < 8 || len(password) > 256 {
		return fmt.Errorf("%w: password length must be between 8 and 256 characters", ErrInvalidDBPassword)
	}
	if strings.ContainsAny(password, "\x00\n\r") {
		return fmt.Errorf("%w: password contains forbidden control characters", ErrInvalidDBPassword)
	}
	return nil
}

// ValidateValkeyPrefix enforces a strict namespace prefix ending in ':' with no wildcards.
func ValidateValkeyPrefix(prefix string) error {
	if !valkeyPrefixRe.MatchString(prefix) {
		return fmt.Errorf("%w: %q must match ^[a-zA-Z0-9][a-zA-Z0-9:._-]{1,63}:$ without wildcards", ErrInvalidValkeyPrefix, prefix)
	}
	return nil
}

func validateMySQLUserHost(host string) error {
	if host == "localhost" || host == "%" {
		return nil
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	if !mysqlHostRe.MatchString(host) || strings.ContainsAny(host, "'\"\\;`") {
		return fmt.Errorf("%w: invalid mysql user host %q", ErrInvalidDBIdentifier, host)
	}
	return nil
}

// escapeSQLSingleQuoted escapes single quotes for SQL string literals when backslash escaping is disabled.
func escapeSQLSingleQuoted(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// ProvisionDatabase creates a database and least-privilege user with safe SQL escaping
// and stdin SQL execution (never exposing passwords in argv).
func (m *DatabaseManager) ProvisionDatabase(ctx context.Context, engine DBEngine, dbName, dbUser, password string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if m.Runner == nil {
		return ErrMissingRunner
	}
	if err := ValidateDBEngine(engine); err != nil {
		return err
	}
	if err := ValidateDBIdentifier(dbName); err != nil {
		return fmt.Errorf("dbName: %w", err)
	}
	if err := ValidateDBIdentifier(dbUser); err != nil {
		return fmt.Errorf("dbUser: %w", err)
	}
	if err := ValidateDBPassword(password); err != nil {
		return err
	}

	switch engine {
	case DBEnginePostgres:
		return m.provisionPostgres(ctx, dbName, dbUser, password)
	case DBEngineMySQL, DBEngineMariaDB:
		return m.provisionMySQL(ctx, dbName, dbUser, password)
	default:
		return fmt.Errorf("%w: %q", ErrInvalidDBEngine, engine)
	}
}

func (m *DatabaseManager) provisionPostgres(ctx context.Context, dbName, dbUser, password string) error {
	pwLit := escapeSQLSingleQuoted(password)
	// Step 1: Create role if missing inside DO $$ using ONLY the regex-validated dbUser
	// (never interpolating password inside a dollar-quoted block where "$$" would close DO $$),
	// then set/update the password in a separate top-level ALTER ROLE statement with
	// standard_conforming_strings=on so backslashes and "$$" remain strictly literal.
	roleSQL := fmt.Sprintf(
		"SET standard_conforming_strings = on;\n"+
			"DO $$ BEGIN "+
			"IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = %s) THEN "+
			"CREATE ROLE %q LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT; "+
			"END IF; "+
			"END $$;\n"+
			"ALTER ROLE %q WITH LOGIN PASSWORD %s;\n",
		escapeSQLSingleQuoted(dbUser), dbUser, dbUser, pwLit,
	)
	if err := m.runPsql(ctx, "postgres", strings.NewReader(roleSQL)); err != nil {
		return fmt.Errorf("postgres provision role %s: %w", dbUser, err)
	}

	// Step 2: Create database owned by dbUser (CREATE DATABASE cannot run inside DO $$).
	dbSQL := fmt.Sprintf(
		"CREATE DATABASE %q OWNER %q ENCODING 'UTF8';\n"+
			"REVOKE ALL ON DATABASE %q FROM PUBLIC;\n"+
			"GRANT ALL PRIVILEGES ON DATABASE %q TO %q;\n",
		dbName, dbUser, dbName, dbName, dbUser,
	)
	if err := m.runPsql(ctx, "postgres", strings.NewReader(dbSQL)); err != nil {
		return fmt.Errorf("postgres create database %s: %w", dbName, err)
	}
	return nil
}

func (m *DatabaseManager) provisionMySQL(ctx context.Context, dbName, dbUser, password string) error {
	userHost := m.Config.MySQLUserHost
	if err := validateMySQLUserHost(userHost); err != nil {
		return err
	}
	pwLit := escapeSQLSingleQuoted(password)
	userSpec := fmt.Sprintf("'%s'@'%s'", dbUser, userHost)

	sql := fmt.Sprintf(
		"SET SESSION sql_mode = CONCAT_WS(',', NULLIF(@@sql_mode, ''), 'NO_BACKSLASH_ESCAPES');\n"+
			"CREATE DATABASE IF NOT EXISTS `%s` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;\n"+
			"CREATE USER IF NOT EXISTS %s IDENTIFIED BY %s;\n"+
			"ALTER USER %s IDENTIFIED BY %s;\n"+
			"GRANT ALL PRIVILEGES ON `%s`.* TO %s;\n"+
			"FLUSH PRIVILEGES;\n",
		dbName, userSpec, pwLit, userSpec, pwLit, dbName, userSpec,
	)
	if err := m.runMySQL(ctx, "", strings.NewReader(sql)); err != nil {
		return fmt.Errorf("mysql provision database %s: %w", dbName, err)
	}
	return nil
}

// DropDatabase drops the target database and optionally its dedicated user.
func (m *DatabaseManager) DropDatabase(ctx context.Context, engine DBEngine, dbName, dbUser string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if m.Runner == nil {
		return ErrMissingRunner
	}
	if err := ValidateDBEngine(engine); err != nil {
		return err
	}
	if err := ValidateDBIdentifier(dbName); err != nil {
		return fmt.Errorf("dbName: %w", err)
	}
	if dbUser != "" {
		if err := ValidateDBIdentifier(dbUser); err != nil {
			return fmt.Errorf("dbUser: %w", err)
		}
	}

	switch engine {
	case DBEnginePostgres:
		var b strings.Builder
		fmt.Fprintf(&b, "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s AND pid <> pg_backend_pid();\n", escapeSQLSingleQuoted(dbName))
		fmt.Fprintf(&b, "DROP DATABASE IF EXISTS %q;\n", dbName)
		if dbUser != "" {
			fmt.Fprintf(&b, "DROP ROLE IF EXISTS %q;\n", dbUser)
		}
		if err := m.runPsql(ctx, "postgres", strings.NewReader(b.String())); err != nil {
			return fmt.Errorf("postgres drop database %s: %w", dbName, err)
		}
		return nil

	case DBEngineMySQL, DBEngineMariaDB:
		userHost := m.Config.MySQLUserHost
		if err := validateMySQLUserHost(userHost); err != nil {
			return err
		}
		var b strings.Builder
		fmt.Fprintf(&b, "DROP DATABASE IF EXISTS `%s`;\n", dbName)
		if dbUser != "" {
			fmt.Fprintf(&b, "DROP USER IF EXISTS '%s'@'%s';\nFLUSH PRIVILEGES;\n", dbUser, userHost)
		}
		if err := m.runMySQL(ctx, "", strings.NewReader(b.String())); err != nil {
			return fmt.Errorf("mysql drop database %s: %w", dbName, err)
		}
		return nil

	default:
		return fmt.Errorf("%w: %q", ErrInvalidDBEngine, engine)
	}
}

// RotatePassword rotates a database user's password via stdin SQL without exposing credentials in argv.
func (m *DatabaseManager) RotatePassword(ctx context.Context, engine DBEngine, dbUser, newPassword string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if m.Runner == nil {
		return ErrMissingRunner
	}
	if err := ValidateDBEngine(engine); err != nil {
		return err
	}
	if err := ValidateDBIdentifier(dbUser); err != nil {
		return fmt.Errorf("dbUser: %w", err)
	}
	if err := ValidateDBPassword(newPassword); err != nil {
		return err
	}

	pwLit := escapeSQLSingleQuoted(newPassword)
	switch engine {
	case DBEnginePostgres:
		sql := fmt.Sprintf("SET standard_conforming_strings = on;\nALTER ROLE %q WITH PASSWORD %s;\n", dbUser, pwLit)
		if err := m.runPsql(ctx, "postgres", strings.NewReader(sql)); err != nil {
			return fmt.Errorf("postgres rotate password for %s: %w", dbUser, err)
		}
		return nil

	case DBEngineMySQL, DBEngineMariaDB:
		userHost := m.Config.MySQLUserHost
		if err := validateMySQLUserHost(userHost); err != nil {
			return err
		}
		sql := fmt.Sprintf(
			"SET SESSION sql_mode = CONCAT_WS(',', NULLIF(@@sql_mode, ''), 'NO_BACKSLASH_ESCAPES');\n"+
				"ALTER USER '%s'@'%s' IDENTIFIED BY %s;\n"+
				"FLUSH PRIVILEGES;\n",
			dbUser, userHost, pwLit,
		)
		if err := m.runMySQL(ctx, "", strings.NewReader(sql)); err != nil {
			return fmt.Errorf("mysql rotate password for %s: %w", dbUser, err)
		}
		return nil

	default:
		return fmt.Errorf("%w: %q", ErrInvalidDBEngine, engine)
	}
}

// DumpDatabase streams a gzip-compressed logical dump of dbName into dst.
func (m *DatabaseManager) DumpDatabase(ctx context.Context, engine DBEngine, dbName string, dst io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if m.Runner == nil {
		return ErrMissingRunner
	}
	if dst == nil {
		return errors.New("ops: dump destination writer is required")
	}
	if err := ValidateDBEngine(engine); err != nil {
		return err
	}
	if err := ValidateDBIdentifier(dbName); err != nil {
		return fmt.Errorf("dbName: %w", err)
	}

	gz := gzip.NewWriter(dst)
	var spec CommandSpec

	switch engine {
	case DBEnginePostgres:
		args := []string{"--no-owner", "--no-privileges", "--format=plain"}
		args = append(args, m.postgresConnArgs()...)
		args = append(args, dbName)
		spec = CommandSpec{
			Binary: m.Config.PgDumpBinary,
			Args:   args,
			Env:    m.postgresEnv(),
			Stdout: gz,
		}
	case DBEngineMySQL, DBEngineMariaDB:
		args := []string{"--single-transaction", "--quick", "--routines", "--triggers"}
		args = append(args, m.mysqlConnArgs()...)
		args = append(args, dbName)
		spec = CommandSpec{
			Binary: m.Config.MySQLDumpBinary,
			Args:   args,
			Env:    m.mysqlEnv(),
			Stdout: gz,
		}
	default:
		_ = gz.Close()
		return fmt.Errorf("%w: %q", ErrInvalidDBEngine, engine)
	}

	if _, err := m.Runner.Run(ctx, spec); err != nil {
		_ = gz.Close()
		return fmt.Errorf("dump %s database %s: %w", engine, dbName, err)
	}
	if err := gz.Close(); err != nil {
		return fmt.Errorf("finalize gzip dump for %s: %w", dbName, err)
	}
	return nil
}

// RestoreDatabase restores a logical dump (auto-detecting gzip or plain SQL) into dbName.
func (m *DatabaseManager) RestoreDatabase(ctx context.Context, engine DBEngine, dbName string, src io.Reader) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if m.Runner == nil {
		return ErrMissingRunner
	}
	if src == nil {
		return errors.New("ops: restore source reader is required")
	}
	if err := ValidateDBEngine(engine); err != nil {
		return err
	}
	if err := ValidateDBIdentifier(dbName); err != nil {
		return fmt.Errorf("dbName: %w", err)
	}

	br := bufio.NewReader(src)
	var input io.Reader = br
	var gzr *gzip.Reader

	magic, peekErr := br.Peek(2)
	if peekErr == nil && len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		var err error
		gzr, err = gzip.NewReader(br)
		if err != nil {
			return fmt.Errorf("open gzip restore stream: %w", err)
		}
		defer func() { _ = gzr.Close() }()
		input = gzr
	}

	var runErr error
	switch engine {
	case DBEnginePostgres:
		runErr = m.runPsql(ctx, dbName, input)
	case DBEngineMySQL, DBEngineMariaDB:
		runErr = m.runMySQL(ctx, dbName, input)
	default:
		return fmt.Errorf("%w: %q", ErrInvalidDBEngine, engine)
	}
	if runErr != nil {
		return fmt.Errorf("restore %s database %s: %w", engine, dbName, runErr)
	}
	if gzr != nil {
		if err := gzr.Close(); err != nil {
			return fmt.Errorf("verify gzip restore stream: %w", err)
		}
	}
	return nil
}

func (m *DatabaseManager) runPsql(ctx context.Context, dbName string, stdin io.Reader) error {
	args := []string{"-v", "ON_ERROR_STOP=1", "--no-psqlrc", "-X"}
	args = append(args, m.postgresConnArgs()...)
	if dbName != "" {
		args = append(args, "-d", dbName)
	}
	_, err := m.Runner.Run(ctx, CommandSpec{
		Binary: m.Config.PsqlBinary,
		Args:   args,
		Env:    m.postgresEnv(),
		Stdin:  stdin,
	})
	return err
}

func (m *DatabaseManager) runMySQL(ctx context.Context, dbName string, stdin io.Reader) error {
	args := []string{"--batch", "--raw"}
	args = append(args, m.mysqlConnArgs()...)
	if dbName != "" {
		args = append(args, dbName)
	}
	_, err := m.Runner.Run(ctx, CommandSpec{
		Binary: m.Config.MySQLBinary,
		Args:   args,
		Env:    m.mysqlEnv(),
		Stdin:  stdin,
	})
	return err
}

func (m *DatabaseManager) postgresConnArgs() []string {
	var args []string
	if m.Config.PostgresHost != "" {
		args = append(args, "-h", m.Config.PostgresHost)
	}
	if m.Config.PostgresPort > 0 {
		args = append(args, "-p", strconv.Itoa(m.Config.PostgresPort))
	}
	if m.Config.PostgresAdmin != "" {
		args = append(args, "-U", m.Config.PostgresAdmin)
	}
	return args
}

func (m *DatabaseManager) postgresEnv() []string {
	if m.Config.PostgresPassword != "" {
		return []string{"PGPASSWORD=" + m.Config.PostgresPassword}
	}
	return nil
}

func (m *DatabaseManager) mysqlConnArgs() []string {
	var args []string
	if m.Config.MySQLHost != "" {
		args = append(args, "-h", m.Config.MySQLHost)
	}
	if m.Config.MySQLPort > 0 {
		args = append(args, "-P", strconv.Itoa(m.Config.MySQLPort))
	}
	if m.Config.MySQLAdmin != "" {
		args = append(args, "-u", m.Config.MySQLAdmin)
	}
	return args
}

func (m *DatabaseManager) mysqlEnv() []string {
	if m.Config.MySQLPassword != "" {
		return []string{"MYSQL_PWD=" + m.Config.MySQLPassword}
	}
	return nil
}

// ValkeyDBStats holds parsed keyspace statistics for a single Valkey/Redis logical DB.
type ValkeyDBStats struct {
	Keys    int64
	Expires int64
	AvgTTL  int64
}

// ValkeyInfo holds structured metrics parsed from Valkey/Redis `INFO` output.
type ValkeyInfo struct {
	Version                string
	Mode                   string
	UptimeSeconds          int64
	ConnectedClients       int64
	UsedMemoryBytes        int64
	UsedMemoryHuman        string
	MaxMemoryBytes         int64
	TotalCommandsProcessed int64
	KeyspaceHits           int64
	KeyspaceMisses         int64
	TotalKeys              int64
	Keyspace               map[string]ValkeyDBStats
	Raw                    map[string]string
}

// ParseValkeyInfo parses raw `INFO` output from Valkey or Redis.
func ParseValkeyInfo(raw string) ValkeyInfo {
	info := ValkeyInfo{
		Keyspace: make(map[string]ValkeyDBStats),
		Raw:      make(map[string]string),
	}
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	for _, line := range strings.Split(normalized, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		k := strings.TrimSpace(line[:colon])
		v := strings.TrimSpace(line[colon+1:])
		info.Raw[k] = v

		switch k {
		case "valkey_version":
			info.Version = v
		case "redis_version":
			if info.Version == "" {
				info.Version = v
			}
		case "redis_mode", "server_mode":
			if info.Mode == "" {
				info.Mode = v
			}
		case "uptime_in_seconds":
			info.UptimeSeconds, _ = strconv.ParseInt(v, 10, 64)
		case "connected_clients":
			info.ConnectedClients, _ = strconv.ParseInt(v, 10, 64)
		case "used_memory":
			info.UsedMemoryBytes, _ = strconv.ParseInt(v, 10, 64)
		case "used_memory_human":
			info.UsedMemoryHuman = v
		case "maxmemory":
			info.MaxMemoryBytes, _ = strconv.ParseInt(v, 10, 64)
		case "total_commands_processed":
			info.TotalCommandsProcessed, _ = strconv.ParseInt(v, 10, 64)
		case "keyspace_hits":
			info.KeyspaceHits, _ = strconv.ParseInt(v, 10, 64)
		case "keyspace_misses":
			info.KeyspaceMisses, _ = strconv.ParseInt(v, 10, 64)
		default:
			if strings.HasPrefix(k, "db") && len(k) > 2 {
				if _, err := strconv.Atoi(k[2:]); err == nil {
					stats := parseValkeyKeyspaceLine(v)
					info.Keyspace[k] = stats
					info.TotalKeys += stats.Keys
				}
			}
		}
	}
	return info
}

func parseValkeyKeyspaceLine(v string) ValkeyDBStats {
	var st ValkeyDBStats
	for _, part := range strings.Split(v, ",") {
		eq := strings.IndexByte(part, '=')
		if eq <= 0 {
			continue
		}
		fk := strings.TrimSpace(part[:eq])
		fv := strings.TrimSpace(part[eq+1:])
		switch fk {
		case "keys":
			st.Keys, _ = strconv.ParseInt(fv, 10, 64)
		case "expires":
			st.Expires, _ = strconv.ParseInt(fv, 10, 64)
		case "avg_ttl":
			st.AvgTTL, _ = strconv.ParseInt(fv, 10, 64)
		}
	}
	return st
}

// ValkeyStats fetches and parses live Valkey/Redis INFO statistics via argv-only CLI.
func (m *DatabaseManager) ValkeyStats(ctx context.Context) (ValkeyInfo, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if m.Runner == nil {
		return ValkeyInfo{}, ErrMissingRunner
	}

	args := append(m.valkeyBaseArgs(), "INFO")
	res, err := m.Runner.Run(ctx, CommandSpec{
		Binary: m.Config.ValkeyCLIBinary,
		Args:   args,
		Env:    m.valkeyEnv(),
	})
	if err != nil {
		return ValkeyInfo{}, fmt.Errorf("valkey INFO: %w", err)
	}
	return ParseValkeyInfo(res.Stdout), nil
}

// FlushValkeyPrefix safely deletes keys matching a validated namespace prefix using
// non-blocking SCAN + batched UNLINK (never FLUSHDB/FLUSHALL or KEYS *).
func (m *DatabaseManager) FlushValkeyPrefix(ctx context.Context, prefix string) (int64, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if m.Runner == nil {
		return 0, ErrMissingRunner
	}
	if err := ValidateValkeyPrefix(prefix); err != nil {
		return 0, err
	}

	cursor := "0"
	var totalDeleted int64
	const maxScanIterations = 100_000
	const unlinkBatchSize = 200

	for iter := 0; iter < maxScanIterations; iter++ {
		if err := ctx.Err(); err != nil {
			return totalDeleted, err
		}
		scanArgs := append(m.valkeyBaseArgs(), "--raw", "SCAN", cursor, "MATCH", prefix+"*", "COUNT", "500")
		res, err := m.Runner.Run(ctx, CommandSpec{
			Binary: m.Config.ValkeyCLIBinary,
			Args:   scanArgs,
			Env:    m.valkeyEnv(),
		})
		if err != nil {
			return totalDeleted, fmt.Errorf("valkey SCAN cursor=%s: %w", cursor, err)
		}

		nextCursor, keys, err := parseValkeyScanRaw(res.Stdout)
		if err != nil {
			return totalDeleted, fmt.Errorf("parse valkey SCAN output: %w", err)
		}

		// Defense-in-depth: strictly verify every key begins with the validated prefix.
		matched := make([]string, 0, len(keys))
		for _, k := range keys {
			if strings.HasPrefix(k, prefix) {
				matched = append(matched, k)
			}
		}

		for start := 0; start < len(matched); start += unlinkBatchSize {
			end := start + unlinkBatchSize
			if end > len(matched) {
				end = len(matched)
			}
			batch := matched[start:end]
			unlinkArgs := make([]string, 0, len(m.valkeyBaseArgs())+2+len(batch))
			unlinkArgs = append(unlinkArgs, m.valkeyBaseArgs()...)
			unlinkArgs = append(unlinkArgs, "--raw", "UNLINK")
			unlinkArgs = append(unlinkArgs, batch...)

			uRes, err := m.Runner.Run(ctx, CommandSpec{
				Binary: m.Config.ValkeyCLIBinary,
				Args:   unlinkArgs,
				Env:    m.valkeyEnv(),
			})
			if err != nil {
				return totalDeleted, fmt.Errorf("valkey UNLINK batch: %w", err)
			}
			if n, parseErr := strconv.ParseInt(strings.TrimSpace(uRes.Stdout), 10, 64); parseErr == nil && n > 0 {
				totalDeleted += n
			} else {
				totalDeleted += int64(len(batch))
			}
		}

		cursor = nextCursor
		if cursor == "0" {
			return totalDeleted, nil
		}
	}

	return totalDeleted, errors.New("ops: valkey SCAN exceeded safety iteration cap")
}

func parseValkeyScanRaw(out string) (string, []string, error) {
	normalized := strings.ReplaceAll(out, "\r\n", "\n")
	trimmed := strings.TrimRight(normalized, "\n")
	if trimmed == "" {
		return "", nil, errors.New("empty SCAN response")
	}
	lines := strings.Split(trimmed, "\n")
	cursor := strings.TrimSpace(lines[0])
	if _, err := strconv.ParseUint(cursor, 10, 64); err != nil {
		return "", nil, fmt.Errorf("invalid SCAN cursor %q", cursor)
	}
	var keys []string
	for _, k := range lines[1:] {
		if k != "" {
			keys = append(keys, k)
		}
	}
	return cursor, keys, nil
}

func (m *DatabaseManager) valkeyBaseArgs() []string {
	var args []string
	if m.Config.ValkeyPassword != "" {
		args = append(args, "--no-auth-warning")
	}
	if m.Config.ValkeyHost != "" {
		args = append(args, "-h", m.Config.ValkeyHost)
	}
	if m.Config.ValkeyPort > 0 {
		args = append(args, "-p", strconv.Itoa(m.Config.ValkeyPort))
	}
	if m.Config.ValkeyDB > 0 {
		args = append(args, "-n", strconv.Itoa(m.Config.ValkeyDB))
	}
	return args
}

func (m *DatabaseManager) valkeyEnv() []string {
	if m.Config.ValkeyPassword != "" {
		return []string{"REDISCLI_AUTH=" + m.Config.ValkeyPassword}
	}
	return nil
}
