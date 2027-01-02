package hosting

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/ops"
)

const (
	// DefaultTenantValkeyHost is the tenant Valkey loopback bind address.
	DefaultTenantValkeyHost = "127.0.0.1"
	// DefaultTenantValkeyPort is the dedicated tenant Valkey port (strictly separate from 16379/16380).
	DefaultTenantValkeyPort int32 = 6379
	// DefaultValkeyAdminUser is the dedicated admin ACL user provisioned by install.sh
	// on tenant Valkey (:6379) after disabling the anonymous `default` user.
	DefaultValkeyAdminUser = "hoist_admin"
	// DefaultValkeyAdminPasswordFile is the root-only credential file for the tenant Valkey admin ACL user.
	DefaultValkeyAdminPasswordFile = "/etc/hosting-panel/valkey-tenant-admin.pass"

	DefaultPostgresHost           = "127.0.0.1"
	DefaultPostgresPort     int32 = 5432
	DefaultMySQLHost              = "127.0.0.1"
	DefaultMySQLPort        int32 = 3306
	DefaultMaxDBConnections int32 = 25
	MaxAllowedDBConnections int32 = 1000
)

var (
	reHostingDBIdent  = regexp.MustCompile(`^[a-z][a-z0-9_]{2,47}$`)
	reValkeyKeyPrefix = regexp.MustCompile(`^[a-z][a-z0-9_:-]{2,63}$`)
	reSafeHost        = regexp.MustCompile(`^[a-zA-Z0-9.-]{1,253}$`)

	allowedHostingSQLPrivileges = map[string]struct{}{
		"ALL":                     {},
		"SELECT":                  {},
		"INSERT":                  {},
		"UPDATE":                  {},
		"DELETE":                  {},
		"CREATE":                  {},
		"DROP":                    {},
		"ALTER":                   {},
		"INDEX":                   {},
		"REFERENCES":              {},
		"CREATE TEMPORARY TABLES": {},
		"LOCK TABLES":             {},
		"EXECUTE":                 {},
		"TRIGGER":                 {},
		"SHOW VIEW":               {},
		"CREATE VIEW":             {},
		"CREATE ROUTINE":          {},
		"ALTER ROUTINE":           {},
		"EVENT":                   {},
		"TRUNCATE":                {},
		"USAGE":                   {},
		"CONNECT":                 {},
		"TEMPORARY":               {},
	}

	pgDatabaseLevelPrivileges = map[string]struct{}{
		"CONNECT":   {},
		"CREATE":    {},
		"TEMPORARY": {},
	}

	pgTableLevelPrivileges = map[string]struct{}{
		"SELECT":     {},
		"INSERT":     {},
		"UPDATE":     {},
		"DELETE":     {},
		"TRUNCATE":   {},
		"REFERENCES": {},
		"TRIGGER":    {},
	}
)

// ValidateUserDBIdentifier enforces `<username>_<suffix>` naming and SQL identifier safety.
func ValidateUserDBIdentifier(username, ident string) error {
	if err := ValidateUsername(username); err != nil {
		return err
	}
	if !reHostingDBIdent.MatchString(ident) {
		return fmt.Errorf("%w: invalid database identifier %q (must match ^[a-z][a-z0-9_]{2,47}$)", ErrInvalidInput, ident)
	}
	if err := ops.ValidateDBIdentifier(ident); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	prefix := username + "_"
	if !strings.HasPrefix(ident, prefix) || len(ident) <= len(prefix) {
		return fmt.Errorf("%w: database identifier %q must start with %q followed by a non-empty suffix", ErrInvalidInput, ident, prefix)
	}
	return nil
}

// ProvisionUserDatabase implements the HostingOps ProvisionUserDatabase RPC:
// enforces `<username>_*` prefixes, least-privilege roles (`REVOKE PUBLIC`, `CONNECTION LIMIT` / `MAX_USER_CONNECTIONS`),
// stdin-only credential delivery (never in argv), and secret redaction on errors.
func (m *Manager) ProvisionUserDatabase(ctx context.Context, req *agentv1.ProvisionUserDatabaseRequest) (*agentv1.ProvisionUserDatabaseResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: request is nil", ErrInvalidInput)
	}
	username := req.GetUsername()
	if err := ValidateUsername(username); err != nil {
		return nil, err
	}
	engine, err := protoToSQLDBEngine(req.GetEngine())
	if err != nil {
		return nil, err
	}

	host := strings.TrimSpace(req.GetHost())
	port := req.GetPort()
	if host != "" {
		if err := validateSafeHostString(host); err != nil {
			return nil, err
		}
	}
	if port < 0 || port > 65535 {
		return nil, fmt.Errorf("%w: invalid port %d", ErrInvalidInput, port)
	}
	resolvedHost, resolvedPort := m.resolveDBHostPort(engine, host, port)

	// Mode 1: Drop database user/role only (drop_user == true && database_name == "").
	if req.GetDropUser() && strings.TrimSpace(req.GetDatabaseName()) == "" {
		if req.GetDrop() || req.GetRevokePrivileges() {
			return nil, fmt.Errorf("%w: drop_user without database_name cannot be combined with drop or revoke_privileges", ErrInvalidInput)
		}
		dbUser := req.GetDbUsername()
		if err := ValidateUserDBIdentifier(username, dbUser); err != nil {
			return nil, fmt.Errorf("db_username: %w", err)
		}
		if err := m.dropUserDatabaseUserOn(ctx, engine, resolvedHost, resolvedPort, username, dbUser); err != nil {
			return nil, err
		}
		return &agentv1.ProvisionUserDatabaseResponse{
			DbUsername: dbUser,
			Engine:     req.GetEngine(),
			Host:       resolvedHost,
			Port:       resolvedPort,
			Dropped:    true,
		}, nil
	}

	// Mode 2: Revoke privileges held by db_username on database_name.
	if req.GetRevokePrivileges() {
		if req.GetDrop() || req.GetDropUser() {
			return nil, fmt.Errorf("%w: revoke_privileges cannot be combined with drop or drop_user", ErrInvalidInput)
		}
		dbName := req.GetDatabaseName()
		if err := ValidateUserDBIdentifier(username, dbName); err != nil {
			return nil, fmt.Errorf("database_name: %w", err)
		}
		dbUser := req.GetDbUsername()
		if err := ValidateUserDBIdentifier(username, dbUser); err != nil {
			return nil, fmt.Errorf("db_username: %w", err)
		}
		if err := m.revokeUserDatabasePrivilegesOn(ctx, engine, resolvedHost, resolvedPort, username, dbName, dbUser); err != nil {
			return nil, err
		}
		return &agentv1.ProvisionUserDatabaseResponse{
			DatabaseName: dbName,
			DbUsername:   dbUser,
			Engine:       req.GetEngine(),
			Host:         resolvedHost,
			Port:         resolvedPort,
		}, nil
	}

	dbName := req.GetDatabaseName()
	if err := ValidateUserDBIdentifier(username, dbName); err != nil {
		return nil, fmt.Errorf("database_name: %w", err)
	}

	dbUser := req.GetDbUsername()
	if !req.GetDrop() || req.GetDropUser() || dbUser != "" {
		if err := ValidateUserDBIdentifier(username, dbUser); err != nil {
			return nil, fmt.Errorf("db_username: %w", err)
		}
	}

	dbPass := req.GetDbPassword()
	if !req.GetDrop() {
		if err := ops.ValidateDBPassword(dbPass); err != nil {
			return nil, fmt.Errorf("%w: invalid db_password", ErrInvalidInput)
		}
	} else if strings.ContainsAny(dbPass, "\x00\n\r") {
		return nil, fmt.Errorf("%w: db_password contains forbidden control characters", ErrInvalidInput)
	}

	maxConns := req.GetMaxConnections()
	if maxConns < 0 || maxConns > MaxAllowedDBConnections {
		return nil, fmt.Errorf("%w: max_connections %d must be in [0, %d]", ErrInvalidInput, maxConns, MaxAllowedDBConnections)
	}
	if maxConns == 0 {
		maxConns = DefaultMaxDBConnections
	}

	privs, err := normalizeHostingSQLPrivileges(req.GetPrivileges())
	if err != nil {
		return nil, err
	}

	host = resolvedHost
	port = resolvedPort

	switch engine {
	case ops.DBEnginePostgres:
		if req.GetDrop() {
			if err := m.dropUserPostgresDB(ctx, host, port, dbName, dbUser, req.GetDropUser()); err != nil {
				return nil, sanitizeSecretError(err, dbPass, m.DBConfig.PostgresPassword)
			}
			return &agentv1.ProvisionUserDatabaseResponse{
				DatabaseName:   dbName,
				DbUsername:     dbUser,
				Engine:         req.GetEngine(),
				Host:           host,
				Port:           port,
				MaxConnections: maxConns,
				Dropped:        true,
			}, nil
		}
		if err := m.provisionUserPostgresDB(ctx, host, port, dbName, dbUser, dbPass, maxConns, privs); err != nil {
			return nil, sanitizeSecretError(err, dbPass, m.DBConfig.PostgresPassword)
		}

	case ops.DBEngineMySQL, ops.DBEngineMariaDB:
		if req.GetDrop() {
			if err := m.dropUserMySQLDB(ctx, host, port, dbName, dbUser, req.GetDropUser()); err != nil {
				return nil, sanitizeSecretError(err, dbPass, m.DBConfig.MySQLPassword)
			}
			return &agentv1.ProvisionUserDatabaseResponse{
				DatabaseName:   dbName,
				DbUsername:     dbUser,
				Engine:         req.GetEngine(),
				Host:           host,
				Port:           port,
				MaxConnections: maxConns,
				Dropped:        true,
			}, nil
		}
		if err := m.provisionUserMySQLDB(ctx, host, port, dbName, dbUser, dbPass, maxConns, privs); err != nil {
			return nil, sanitizeSecretError(err, dbPass, m.DBConfig.MySQLPassword)
		}
	}

	return &agentv1.ProvisionUserDatabaseResponse{
		DatabaseName:   dbName,
		DbUsername:     dbUser,
		Engine:         req.GetEngine(),
		Host:           host,
		Port:           port,
		MaxConnections: maxConns,
		Created:        true,
	}, nil
}

func (m *Manager) resolveDBHostPort(engine ops.DBEngine, host string, port int32) (string, int32) {
	switch engine {
	case ops.DBEnginePostgres:
		if host == "" {
			host = m.DBConfig.PostgresHost
			if host == "" {
				host = DefaultPostgresHost
			}
		}
		if port == 0 {
			if m.DBConfig.PostgresPort > 0 {
				port = int32(m.DBConfig.PostgresPort)
			} else {
				port = DefaultPostgresPort
			}
		}
	case ops.DBEngineMySQL, ops.DBEngineMariaDB:
		if host == "" {
			host = m.DBConfig.MySQLHost
			if host == "" {
				host = DefaultMySQLHost
			}
		}
		if port == 0 {
			if m.DBConfig.MySQLPort > 0 {
				port = int32(m.DBConfig.MySQLPort)
			} else {
				port = DefaultMySQLPort
			}
		}
	}
	return host, port
}

func (m *Manager) provisionUserPostgresDB(ctx context.Context, host string, port int32, dbName, dbUser, password string, maxConns int32, privs []string) error {
	pwLit := escapeSQLSingleQuote(password)
	// Step 1: Ensure least-privilege role with CONNECTION LIMIT and password set outside DO $$ block.
	roleSQL := fmt.Sprintf(
		"SET standard_conforming_strings = on;\n"+
			"DO $$ BEGIN "+
			"IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = %s) THEN "+
			"CREATE ROLE %q LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT CONNECTION LIMIT %d; "+
			"END IF; "+
			"END $$;\n"+
			"ALTER ROLE %q WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT CONNECTION LIMIT %d PASSWORD %s;\n",
		escapeSQLSingleQuote(dbUser), dbUser, maxConns, dbUser, maxConns, pwLit,
	)
	if err := m.runPsql(ctx, host, port, "postgres", roleSQL); err != nil {
		return fmt.Errorf("postgres provision user role %s: %w", dbUser, err)
	}

	// Step 2: Ensure database exists (owned by admin/postgres, NEVER assigning tenant dbUser as OWNER
	// so least-privilege GRANTs cannot be bypassed), revoke PUBLIC and any prior dbUser grants,
	// and apply exact database-level grants.
	hasAll := len(privs) == 0
	var dbLevel []string
	var tableLevel []string
	for _, p := range privs {
		if p == "ALL" {
			hasAll = true
			break
		}
		if _, ok := pgDatabaseLevelPrivileges[p]; ok {
			dbLevel = append(dbLevel, p)
		}
		if _, ok := pgTableLevelPrivileges[p]; ok {
			tableLevel = append(tableLevel, p)
		}
	}

	var dbSQL strings.Builder
	fmt.Fprintf(&dbSQL, "SELECT 'CREATE DATABASE %q ENCODING ''UTF8''' WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = %s)\\gexec\n",
		dbName, escapeSQLSingleQuote(dbName))
	fmt.Fprintf(&dbSQL, "REVOKE ALL ON DATABASE %q FROM PUBLIC;\n", dbName)
	fmt.Fprintf(&dbSQL, "REVOKE ALL ON DATABASE %q FROM %q;\n", dbName, dbUser)
	if hasAll {
		fmt.Fprintf(&dbSQL, "GRANT ALL PRIVILEGES ON DATABASE %q TO %q;\n", dbName, dbUser)
	} else {
		if len(dbLevel) == 0 {
			dbLevel = []string{"CONNECT"}
		}
		fmt.Fprintf(&dbSQL, "GRANT %s ON DATABASE %q TO %q;\n", strings.Join(dbLevel, ", "), dbName, dbUser)
	}
	if err := m.runPsql(ctx, host, port, "postgres", dbSQL.String()); err != nil {
		return fmt.Errorf("postgres provision database %s: %w", dbName, err)
	}

	// Step 3: Always revoke prior schema/table/sequence/default grants inside dbName before
	// applying the requested grants (including for every ALL user so multiple ALL users can
	// access existing and newly created tables/sequences).
	var schemaSQL strings.Builder
	fmt.Fprintf(&schemaSQL, "REVOKE ALL ON SCHEMA public FROM %q;\n", dbUser)
	fmt.Fprintf(&schemaSQL, "REVOKE ALL ON ALL TABLES IN SCHEMA public FROM %q;\n", dbUser)
	fmt.Fprintf(&schemaSQL, "REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM %q;\n", dbUser)
	fmt.Fprintf(&schemaSQL, "ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM %q;\n", dbUser)
	fmt.Fprintf(&schemaSQL, "ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON SEQUENCES FROM %q;\n", dbUser)
	if hasAll {
		fmt.Fprintf(&schemaSQL, "GRANT ALL ON SCHEMA public TO %q;\n", dbUser)
		fmt.Fprintf(&schemaSQL, "GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO %q;\n", dbUser)
		fmt.Fprintf(&schemaSQL, "GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO %q;\n", dbUser)
		fmt.Fprintf(&schemaSQL, "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL PRIVILEGES ON TABLES TO %q;\n", dbUser)
		fmt.Fprintf(&schemaSQL, "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL PRIVILEGES ON SEQUENCES TO %q;\n", dbUser)
	} else if len(tableLevel) > 0 {
		tblPrivExpr := strings.Join(tableLevel, ", ")
		fmt.Fprintf(&schemaSQL, "GRANT USAGE ON SCHEMA public TO %q;\n", dbUser)
		fmt.Fprintf(&schemaSQL, "GRANT %s ON ALL TABLES IN SCHEMA public TO %q;\n", tblPrivExpr, dbUser)
		fmt.Fprintf(&schemaSQL, "GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO %q;\n", dbUser)
		fmt.Fprintf(&schemaSQL, "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT %s ON TABLES TO %q;\n", tblPrivExpr, dbUser)
	}
	if err := m.runPsql(ctx, host, port, dbName, schemaSQL.String()); err != nil {
		return fmt.Errorf("postgres grant schema privileges on %s: %w", dbName, err)
	}
	return nil
}

func (m *Manager) dropUserPostgresDB(ctx context.Context, host string, port int32, dbName, dbUser string, dropUser bool) error {
	var b strings.Builder
	fmt.Fprintf(&b, "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s AND pid <> pg_backend_pid();\n", escapeSQLSingleQuote(dbName))
	fmt.Fprintf(&b, "DROP DATABASE IF EXISTS %q;\n", dbName)
	if dropUser && dbUser != "" {
		fmt.Fprintf(&b, "DROP ROLE IF EXISTS %q;\n", dbUser)
	}
	if err := m.runPsql(ctx, host, port, "postgres", b.String()); err != nil {
		return fmt.Errorf("postgres drop database %s: %w", dbName, err)
	}
	return nil
}

func (m *Manager) provisionUserMySQLDB(ctx context.Context, host string, port int32, dbName, dbUser, password string, maxConns int32, privs []string) error {
	userHost := strings.TrimSpace(m.DBConfig.MySQLUserHost)
	if userHost == "" {
		userHost = "localhost"
	}
	if err := validateMySQLHost(userHost); err != nil {
		return err
	}

	grantExpr := "ALL PRIVILEGES"
	if len(privs) > 0 {
		hasAll := false
		filtered := make([]string, 0, len(privs))
		for _, p := range privs {
			if p == "ALL" {
				hasAll = true
				break
			}
			// Skip PG-only keywords if any.
			if p == "CONNECT" || p == "TEMPORARY" || p == "TRUNCATE" {
				continue
			}
			filtered = append(filtered, p)
		}
		if !hasAll && len(filtered) > 0 {
			grantExpr = strings.Join(filtered, ", ")
		}
	}

	pwLit := escapeSQLSingleQuote(password)
	userSpec := fmt.Sprintf("'%s'@'%s'", dbUser, userHost)

	// Step 1: Ensure database and user exist with updated password and MAX_USER_CONNECTIONS.
	setupSQL := fmt.Sprintf(
		"SET SESSION sql_mode = CONCAT_WS(',', NULLIF(@@sql_mode, ''), 'NO_BACKSLASH_ESCAPES');\n"+
			"CREATE DATABASE IF NOT EXISTS `%s` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;\n"+
			"CREATE USER IF NOT EXISTS %s IDENTIFIED BY %s WITH MAX_USER_CONNECTIONS %d;\n"+
			"ALTER USER %s IDENTIFIED BY %s WITH MAX_USER_CONNECTIONS %d;\n",
		dbName,
		userSpec, pwLit, maxConns,
		userSpec, pwLit, maxConns,
	)
	if err := m.runMySQL(ctx, host, port, "", setupSQL); err != nil {
		return fmt.Errorf("mysql provision database %s: %w", dbName, err)
	}

	// Step 2: Revoke any prior database-level grants in an isolated call that explicitly tolerates
	// MySQL/MariaDB ERROR 1141 (There is no such grant defined) on first-time provisioning.
	revokeSQL := fmt.Sprintf("REVOKE ALL PRIVILEGES ON `%s`.* FROM %s;\n", dbName, userSpec)
	if err := m.runMySQL(ctx, host, port, "", revokeSQL); err != nil && !isMySQLNoSuchGrantError(err) {
		return fmt.Errorf("mysql revoke prior privileges on %s: %w", dbName, err)
	}

	// Step 3: Apply the requested privileges and flush privilege tables.
	grantSQL := fmt.Sprintf("GRANT %s ON `%s`.* TO %s;\nFLUSH PRIVILEGES;\n", grantExpr, dbName, userSpec)
	if err := m.runMySQL(ctx, host, port, "", grantSQL); err != nil {
		return fmt.Errorf("mysql grant privileges on %s: %w", dbName, err)
	}
	return nil
}

func (m *Manager) dropUserMySQLDB(ctx context.Context, host string, port int32, dbName, dbUser string, dropUser bool) error {
	userHost := strings.TrimSpace(m.DBConfig.MySQLUserHost)
	if userHost == "" {
		userHost = "localhost"
	}
	if err := validateMySQLHost(userHost); err != nil {
		return err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "DROP DATABASE IF EXISTS `%s`;\n", dbName)
	if dropUser && dbUser != "" {
		fmt.Fprintf(&b, "DROP USER IF EXISTS '%s'@'%s';\nFLUSH PRIVILEGES;\n", dbUser, userHost)
	}
	if err := m.runMySQL(ctx, host, port, "", b.String()); err != nil {
		return fmt.Errorf("mysql drop database %s: %w", dbName, err)
	}
	return nil
}

// RevokeUserDatabasePrivileges revokes all privileges held by `<username>_*` dbUser on `<username>_*` dbName.
func (m *Manager) RevokeUserDatabasePrivileges(ctx context.Context, engine ops.DBEngine, username, dbName, dbUser string) error {
	host, port := m.resolveDBHostPort(engine, "", 0)
	return m.revokeUserDatabasePrivilegesOn(ctx, engine, host, port, username, dbName, dbUser)
}

func (m *Manager) revokeUserDatabasePrivilegesOn(ctx context.Context, engine ops.DBEngine, host string, port int32, username, dbName, dbUser string) error {
	if err := ValidateUsername(username); err != nil {
		return err
	}
	if err := ops.ValidateDBEngine(engine); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if err := ValidateUserDBIdentifier(username, dbName); err != nil {
		return fmt.Errorf("database_name: %w", err)
	}
	if err := ValidateUserDBIdentifier(username, dbUser); err != nil {
		return fmt.Errorf("db_username: %w", err)
	}

	switch engine {
	case ops.DBEnginePostgres:
		dbSQL := fmt.Sprintf("REVOKE ALL ON DATABASE %q FROM %q;\n", dbName, dbUser)
		if err := m.runPsql(ctx, host, port, "postgres", dbSQL); err != nil {
			return sanitizeSecretError(fmt.Errorf("postgres revoke database privileges: %w", err), m.DBConfig.PostgresPassword)
		}
		schemaSQL := fmt.Sprintf(
			"REVOKE ALL ON SCHEMA public FROM %q;\n"+
				"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM %q;\n"+
				"REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM %q;\n"+
				"ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM %q;\n"+
				"ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON SEQUENCES FROM %q;\n",
			dbUser, dbUser, dbUser, dbUser, dbUser,
		)
		if err := m.runPsql(ctx, host, port, dbName, schemaSQL); err != nil {
			return sanitizeSecretError(fmt.Errorf("postgres revoke schema privileges: %w", err), m.DBConfig.PostgresPassword)
		}
		return nil

	case ops.DBEngineMySQL, ops.DBEngineMariaDB:
		userHost := strings.TrimSpace(m.DBConfig.MySQLUserHost)
		if userHost == "" {
			userHost = "localhost"
		}
		if err := validateMySQLHost(userHost); err != nil {
			return err
		}
		revokeSQL := fmt.Sprintf("REVOKE ALL PRIVILEGES ON `%s`.* FROM '%s'@'%s';\n", dbName, dbUser, userHost)
		if err := m.runMySQL(ctx, host, port, "", revokeSQL); err != nil {
			if isMySQLNoSuchGrantError(err) {
				return nil
			}
			return sanitizeSecretError(fmt.Errorf("mysql revoke privileges: %w", err), m.DBConfig.MySQLPassword)
		}
		if err := m.runMySQL(ctx, host, port, "", "FLUSH PRIVILEGES;\n"); err != nil {
			return sanitizeSecretError(fmt.Errorf("mysql flush privileges: %w", err), m.DBConfig.MySQLPassword)
		}
		return nil
	default:
		return fmt.Errorf("%w: unsupported SQL engine %q", ErrInvalidInput, engine)
	}
}

// DropUserDatabaseUser drops a `<username>_*` database role/user on the host database server.
func (m *Manager) DropUserDatabaseUser(ctx context.Context, engine ops.DBEngine, username, dbUser string) error {
	host, port := m.resolveDBHostPort(engine, "", 0)
	return m.dropUserDatabaseUserOn(ctx, engine, host, port, username, dbUser)
}

func (m *Manager) dropUserDatabaseUserOn(ctx context.Context, engine ops.DBEngine, host string, port int32, username, dbUser string) error {
	if err := ValidateUsername(username); err != nil {
		return err
	}
	if err := ops.ValidateDBEngine(engine); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if err := ValidateUserDBIdentifier(username, dbUser); err != nil {
		return fmt.Errorf("db_username: %w", err)
	}

	switch engine {
	case ops.DBEnginePostgres:
		// Step 1: Discover all <username>_% databases so we can reassign/drop owned objects
		// and revoke database grants before DROP ROLE (preventing PG dependency errors).
		discoverSQL := fmt.Sprintf(
			"SELECT datname FROM pg_database WHERE datistemplate = false AND datname LIKE '%s\\_%%' ESCAPE '\\' ORDER BY datname;\n",
			username,
		)
		out, err := m.runPsqlQuery(ctx, host, port, "postgres", discoverSQL)
		if err != nil {
			return sanitizeSecretError(fmt.Errorf("postgres list databases for %s: %w", username, err), m.DBConfig.PostgresPassword)
		}

		var userDBs []string
		for _, line := range strings.Split(out, "\n") {
			dbName := strings.TrimSpace(line)
			if dbName == "" {
				continue
			}
			if ValidateUserDBIdentifier(username, dbName) == nil {
				userDBs = append(userDBs, dbName)
			}
		}

		// Step 2: Reassign & drop owned objects in every <username>_* database (plus postgres)
		// and revoke database-level privileges, guarded by role existence for idempotency.
		roleLit := escapeSQLSingleQuote(dbUser)
		cleanupOwnedSQL := fmt.Sprintf(
			"DO $$ BEGIN "+
				"IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = %s) THEN "+
				"REASSIGN OWNED BY %q TO CURRENT_USER; "+
				"DROP OWNED BY %q; "+
				"END IF; "+
				"END $$;\n",
			roleLit, dbUser, dbUser,
		)
		targetDBs := make([]string, 0, len(userDBs)+1)
		targetDBs = append(targetDBs, userDBs...)
		targetDBs = append(targetDBs, "postgres")
		for _, targetDB := range targetDBs {
			if err := m.runPsql(ctx, host, port, targetDB, cleanupOwnedSQL); err != nil {
				return sanitizeSecretError(fmt.Errorf("postgres cleanup owned objects for %s in %s: %w", dbUser, targetDB, err), m.DBConfig.PostgresPassword)
			}
		}

		if len(userDBs) > 0 {
			var revokeDBs strings.Builder
			for _, dbName := range userDBs {
				fmt.Fprintf(&revokeDBs,
					"DO $$ BEGIN "+
						"IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = %s) THEN "+
						"REVOKE ALL PRIVILEGES ON DATABASE %q FROM %q; "+
						"END IF; "+
						"END $$;\n",
					roleLit, dbName, dbUser,
				)
			}
			if err := m.runPsql(ctx, host, port, "postgres", revokeDBs.String()); err != nil {
				return sanitizeSecretError(fmt.Errorf("postgres revoke database grants for %s: %w", dbUser, err), m.DBConfig.PostgresPassword)
			}
		}

		// Step 3: Terminate active role sessions and drop the role.
		sql := fmt.Sprintf(
			"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = %s AND pid <> pg_backend_pid();\n"+
				"DROP ROLE IF EXISTS %q;\n",
			roleLit, dbUser,
		)
		if err := m.runPsql(ctx, host, port, "postgres", sql); err != nil {
			return sanitizeSecretError(fmt.Errorf("postgres drop role %s: %w", dbUser, err), m.DBConfig.PostgresPassword)
		}
		return nil

	case ops.DBEngineMySQL, ops.DBEngineMariaDB:
		userHost := strings.TrimSpace(m.DBConfig.MySQLUserHost)
		if userHost == "" {
			userHost = "localhost"
		}
		if err := validateMySQLHost(userHost); err != nil {
			return err
		}
		sql := fmt.Sprintf("DROP USER IF EXISTS '%s'@'%s';\nFLUSH PRIVILEGES;\n", dbUser, userHost)
		if err := m.runMySQL(ctx, host, port, "", sql); err != nil {
			return sanitizeSecretError(fmt.Errorf("mysql drop user %s: %w", dbUser, err), m.DBConfig.MySQLPassword)
		}
		return nil
	default:
		return fmt.Errorf("%w: unsupported SQL engine %q", ErrInvalidInput, engine)
	}
}

// ProvisionValkeyACL implements the HostingOps ProvisionValkeyACL RPC:
// strictly targets tenant Valkey (default 127.0.0.1:6379), rejects control-plane ports
// (16379/16380), executes `ACL SETUSER <username> on ><pass> ~<prefix>* &<prefix>* +@all -@admin -@dangerous -keys -flushdb -flushall`
// followed by `ACL SAVE`, and redacts all credentials from errors.
func (m *Manager) ProvisionValkeyACL(ctx context.Context, req *agentv1.ProvisionValkeyACLRequest) (*agentv1.ProvisionValkeyACLResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: request is nil", ErrInvalidInput)
	}
	username := req.GetUsername()
	if err := ValidateUsername(username); err != nil {
		return nil, err
	}

	keyPrefix := strings.TrimSpace(req.GetKeyPrefix())
	if keyPrefix == "" {
		keyPrefix = username + ":"
	} else {
		if !reValkeyKeyPrefix.MatchString(keyPrefix) {
			return nil, fmt.Errorf("%w: invalid key_prefix %q", ErrInvalidInput, keyPrefix)
		}
		if !strings.HasPrefix(keyPrefix, username+":") {
			return nil, fmt.Errorf("%w: key_prefix %q must start with %q", ErrInvalidInput, keyPrefix, username+":")
		}
	}

	host := strings.TrimSpace(req.GetHost())
	if host == "" {
		host = m.DBConfig.ValkeyHost
		if host == "" {
			host = DefaultTenantValkeyHost
		}
	} else if err := validateSafeHostString(host); err != nil {
		return nil, err
	}

	port := req.GetPort()
	if port == 0 {
		if m.DBConfig.ValkeyPort > 0 {
			port = int32(m.DBConfig.ValkeyPort)
		} else {
			port = DefaultTenantValkeyPort
		}
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("%w: invalid valkey port %d", ErrInvalidInput, port)
	}
	if port == controlPlaneValkeyCachePort || port == controlPlaneValkeyQueuePort {
		return nil, fmt.Errorf("%w: control-plane Valkey port %d is forbidden for tenant ACLs", ErrInvalidInput, port)
	}

	password := req.GetPassword()
	if !req.GetRemove() && req.GetEnabled() {
		if len(password) < 12 || hasControlChars(password) || strings.ContainsAny(password, " \t\"'`\\") {
			return nil, fmt.Errorf("%w: invalid valkey ACL password", ErrInvalidInput)
		}
	} else if password != "" && (hasControlChars(password) || strings.ContainsAny(password, " \t\"'`\\")) {
		return nil, fmt.Errorf("%w: invalid valkey ACL password", ErrInvalidInput)
	}

	adminPass := m.resolveValkeyAdminPassword()
	baseArgs, env := m.valkeyCLIArgsAndEnv(host, port, adminPass)
	valkeyBin := m.binaryOrDefault(m.DBConfig.ValkeyCLIBinary, "valkey-cli")

	if req.GetRemove() {
		delArgs := append(append([]string(nil), baseArgs...), "ACL", "DELUSER", username)
		if _, err := m.runner().Run(ctx, ops.CommandSpec{
			Binary: valkeyBin,
			Args:   delArgs,
			Env:    env,
		}); err != nil {
			return nil, sanitizeSecretError(fmt.Errorf("valkey ACL DELUSER %s: %w", username, err), password, adminPass)
		}

		saveArgs := append(append([]string(nil), baseArgs...), "ACL", "SAVE")
		if _, err := m.runner().Run(ctx, ops.CommandSpec{
			Binary: valkeyBin,
			Args:   saveArgs,
			Env:    env,
		}); err != nil {
			return nil, sanitizeSecretError(fmt.Errorf("valkey ACL SAVE: %w", err), password, adminPass)
		}

		return &agentv1.ProvisionValkeyACLResponse{
			Username:  username,
			KeyPrefix: keyPrefix,
			Host:      host,
			Port:      port,
			Enabled:   false,
			Removed:   true,
			AclSaved:  true,
		}, nil
	}

	var aclArgs []string
	if req.GetEnabled() {
		aclArgs = append(append([]string(nil), baseArgs...),
			"ACL", "SETUSER", username,
			"resetpass", "resetkeys", "resetchannels",
			"on", ">"+password,
			"~"+keyPrefix+"*", "&"+keyPrefix+"*",
			"+@all", "-@admin", "-@dangerous", "-keys", "-flushdb", "-flushall",
		)
	} else {
		aclArgs = append(append([]string(nil), baseArgs...), "ACL", "SETUSER", username, "off")
	}

	if _, err := m.runner().Run(ctx, ops.CommandSpec{
		Binary: valkeyBin,
		Args:   aclArgs,
		Env:    env,
	}); err != nil {
		return nil, sanitizeSecretError(fmt.Errorf("valkey ACL SETUSER %s: %w", username, err), password, adminPass)
	}

	saveArgs := append(append([]string(nil), baseArgs...), "ACL", "SAVE")
	if _, err := m.runner().Run(ctx, ops.CommandSpec{
		Binary: valkeyBin,
		Args:   saveArgs,
		Env:    env,
	}); err != nil {
		return nil, sanitizeSecretError(fmt.Errorf("valkey ACL SAVE: %w", err), password, adminPass)
	}

	return &agentv1.ProvisionValkeyACLResponse{
		Username:  username,
		KeyPrefix: keyPrefix,
		Host:      host,
		Port:      port,
		Enabled:   req.GetEnabled(),
		Removed:   false,
		AclSaved:  true,
	}, nil
}

func (m *Manager) dropValkeyACLDefault(ctx context.Context, username string) (bool, error) {
	resp, err := m.ProvisionValkeyACL(ctx, &agentv1.ProvisionValkeyACLRequest{
		Username: username,
		Remove:   true,
	})
	if err != nil {
		return false, err
	}
	return resp.GetRemoved(), nil
}

func (m *Manager) measureUserDatabaseUsageDefault(ctx context.Context, username string) (int64, error) {
	if err := ValidateUsername(username); err != nil {
		return 0, err
	}
	var total int64

	// PostgreSQL <username>_% total database size (best-effort when psql is configured/available).
	pgHost := m.DBConfig.PostgresHost
	if pgHost == "" {
		pgHost = DefaultPostgresHost
	}
	pgPort := int32(m.DBConfig.PostgresPort)
	if pgPort <= 0 {
		pgPort = DefaultPostgresPort
	}
	pgSQL := fmt.Sprintf("SELECT COALESCE(SUM(pg_database_size(datname)), 0) FROM pg_database WHERE datname LIKE '%s\\_%%' ESCAPE '\\';\n", username)
	pgArgs := []string{"-t", "-A", "-v", "ON_ERROR_STOP=1", "--no-psqlrc", "-X", "-h", pgHost, "-p", strconv.Itoa(int(pgPort))}
	pgAdmin := m.DBConfig.PostgresAdmin
	if pgAdmin == "" {
		pgAdmin = "postgres"
	}
	pgArgs = append(pgArgs, "-U", pgAdmin, "-d", "postgres")
	var pgEnv []string
	if m.DBConfig.PostgresPassword != "" {
		pgEnv = []string{"PGPASSWORD=" + m.DBConfig.PostgresPassword}
	}
	if res, err := m.runner().Run(ctx, ops.CommandSpec{
		Binary: m.binaryOrDefault(m.DBConfig.PsqlBinary, "psql"),
		Args:   pgArgs,
		Env:    pgEnv,
		Stdin:  strings.NewReader(pgSQL),
	}); err == nil {
		if n, convErr := strconv.ParseInt(strings.TrimSpace(res.Stdout), 10, 64); convErr == nil && n > 0 {
			total += n
		}
	}

	// MySQL/MariaDB <username>_% total table size when MySQL is configured.
	if m.DBConfig.MySQLHost != "" || m.DBConfig.MySQLAdmin != "" || m.DBConfig.MySQLPort > 0 {
		myHost := m.DBConfig.MySQLHost
		if myHost == "" {
			myHost = DefaultMySQLHost
		}
		myPort := int32(m.DBConfig.MySQLPort)
		if myPort <= 0 {
			myPort = DefaultMySQLPort
		}
		mySQL := fmt.Sprintf(
			"SELECT COALESCE(SUM(data_length + index_length), 0) FROM information_schema.TABLES WHERE table_schema LIKE '%s\\_%%';\n",
			username,
		)
		myArgs := []string{"--batch", "--raw", "--skip-column-names", "-h", myHost, "-P", strconv.Itoa(int(myPort))}
		if m.DBConfig.MySQLAdmin != "" {
			myArgs = append(myArgs, "-u", m.DBConfig.MySQLAdmin)
		}
		var myEnv []string
		if m.DBConfig.MySQLPassword != "" {
			myEnv = []string{"MYSQL_PWD=" + m.DBConfig.MySQLPassword}
		}
		if res, err := m.runner().Run(ctx, ops.CommandSpec{
			Binary: m.binaryOrDefault(m.DBConfig.MySQLBinary, "mysql"),
			Args:   myArgs,
			Env:    myEnv,
			Stdin:  strings.NewReader(mySQL),
		}); err == nil {
			if n, convErr := strconv.ParseInt(strings.TrimSpace(res.Stdout), 10, 64); convErr == nil && n > 0 {
				total += n
			}
		}
	}

	return total, nil
}

// --- DB & Valkey Command Helpers ---

func (m *Manager) runPsql(ctx context.Context, host string, port int32, dbName, sqlText string) error {
	args := []string{"-v", "ON_ERROR_STOP=1", "--no-psqlrc", "-X"}
	if host != "" {
		args = append(args, "-h", host)
	}
	if port > 0 {
		args = append(args, "-p", strconv.Itoa(int(port)))
	}
	admin := m.DBConfig.PostgresAdmin
	if admin == "" {
		admin = "postgres"
	}
	args = append(args, "-U", admin)
	if dbName != "" {
		args = append(args, "-d", dbName)
	}
	var env []string
	if m.DBConfig.PostgresPassword != "" {
		env = []string{"PGPASSWORD=" + m.DBConfig.PostgresPassword}
	}
	_, err := m.runner().Run(ctx, ops.CommandSpec{
		Binary: m.binaryOrDefault(m.DBConfig.PsqlBinary, "psql"),
		Args:   args,
		Env:    env,
		Stdin:  strings.NewReader(sqlText),
	})
	return err
}

func (m *Manager) runPsqlQuery(ctx context.Context, host string, port int32, dbName, sqlText string) (string, error) {
	args := []string{"-t", "-A", "-v", "ON_ERROR_STOP=1", "--no-psqlrc", "-X"}
	if host != "" {
		args = append(args, "-h", host)
	}
	if port > 0 {
		args = append(args, "-p", strconv.Itoa(int(port)))
	}
	admin := m.DBConfig.PostgresAdmin
	if admin == "" {
		admin = "postgres"
	}
	args = append(args, "-U", admin)
	if dbName != "" {
		args = append(args, "-d", dbName)
	}
	var env []string
	if m.DBConfig.PostgresPassword != "" {
		env = []string{"PGPASSWORD=" + m.DBConfig.PostgresPassword}
	}
	res, err := m.runner().Run(ctx, ops.CommandSpec{
		Binary: m.binaryOrDefault(m.DBConfig.PsqlBinary, "psql"),
		Args:   args,
		Env:    env,
		Stdin:  strings.NewReader(sqlText),
	})
	if err != nil {
		return "", err
	}
	return res.Stdout, nil
}

func isMySQLNoSuchGrantError(err error) bool {
	if err == nil {
		return false
	}
	var cmdErr *ops.CommandError
	if errors.As(err, &cmdErr) {
		low := strings.ToLower(cmdErr.Stderr)
		if strings.Contains(low, "error 1141") || strings.Contains(low, "there is no such grant defined") {
			return true
		}
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "error 1141") || strings.Contains(low, "there is no such grant defined")
}

func (m *Manager) runMySQL(ctx context.Context, host string, port int32, dbName, sqlText string) error {
	args := []string{"--batch", "--raw"}
	if host != "" {
		args = append(args, "-h", host)
	}
	if port > 0 {
		args = append(args, "-P", strconv.Itoa(int(port)))
	}
	if m.DBConfig.MySQLAdmin != "" {
		args = append(args, "-u", m.DBConfig.MySQLAdmin)
	}
	if dbName != "" {
		args = append(args, dbName)
	}
	var env []string
	if m.DBConfig.MySQLPassword != "" {
		env = []string{"MYSQL_PWD=" + m.DBConfig.MySQLPassword}
	}
	_, err := m.runner().Run(ctx, ops.CommandSpec{
		Binary: m.binaryOrDefault(m.DBConfig.MySQLBinary, "mysql"),
		Args:   args,
		Env:    env,
		Stdin:  strings.NewReader(sqlText),
	})
	return err
}

func (m *Manager) resolveValkeyAdminPassword() string {
	if m.ValkeyAdminPassword != "" {
		return m.ValkeyAdminPassword
	}
	if m.DBConfig.ValkeyPassword != "" {
		return m.DBConfig.ValkeyPassword
	}
	passFile := strings.TrimSpace(m.ValkeyAdminPasswordFile)
	if passFile == "" {
		return ""
	}
	raw, err := os.ReadFile(passFile)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func (m *Manager) valkeyCLIArgsAndEnv(host string, port int32, adminPass string) ([]string, []string) {
	var args []string
	var env []string
	if adminPass != "" {
		args = append(args, "--no-auth-warning")
		env = append(env, "REDISCLI_AUTH="+adminPass)
		if user := strings.TrimSpace(m.ValkeyAdminUser); user != "" {
			args = append(args, "--user", user)
		}
	}
	args = append(args, "-h", host, "-p", strconv.Itoa(int(port)))
	return args, env
}

func protoToSQLDBEngine(e agentv1.DatabaseEngine) (ops.DBEngine, error) {
	switch e {
	case agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL:
		return ops.DBEnginePostgres, nil
	case agentv1.DatabaseEngine_DATABASE_ENGINE_MYSQL:
		return ops.DBEngineMySQL, nil
	case agentv1.DatabaseEngine_DATABASE_ENGINE_MARIADB:
		return ops.DBEngineMariaDB, nil
	default:
		return "", fmt.Errorf("%w: unsupported SQL database engine %v", ErrInvalidInput, e)
	}
}

func normalizeHostingSQLPrivileges(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return []string{"ALL"}, nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, p := range raw {
		norm := strings.ToUpper(strings.TrimSpace(p))
		if _, ok := allowedHostingSQLPrivileges[norm]; !ok {
			return nil, fmt.Errorf("%w: disallowed SQL privilege %q", ErrInvalidInput, p)
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out, nil
}

func validateSafeHostString(host string) error {
	if hasControlChars(host) || strings.ContainsAny(host, " \t/'\"\\;`") {
		return fmt.Errorf("%w: invalid host %q", ErrInvalidInput, host)
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	if !reSafeHost.MatchString(host) {
		return fmt.Errorf("%w: invalid host %q", ErrInvalidInput, host)
	}
	return nil
}

func validateMySQLHost(host string) error {
	if host == "localhost" || host == "%" {
		return nil
	}
	return validateSafeHostString(host)
}

func escapeSQLSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// sanitizeSecretError strips any secret substrings from error text so credentials
// are never exposed in logs, RPC status messages, or caller error chains.
func sanitizeSecretError(err error, secrets ...string) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	for _, sec := range secrets {
		if sec == "" {
			continue
		}
		msg = strings.ReplaceAll(msg, ">"+sec, ">[REDACTED]")
		msg = strings.ReplaceAll(msg, sec, "[REDACTED]")
	}
	return fmt.Errorf("%s", msg)
}
