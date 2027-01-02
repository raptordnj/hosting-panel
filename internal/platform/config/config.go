package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	defaultListenAddr                    = ":8080"
	defaultBlobStoreDir                  = "/var/lib/hosting-panel/blobs"
	defaultAgentSocketPath               = "/run/hosting-panel/agent.sock"
	defaultEnvironment                   = "production"
	defaultOrchestratorConcurrency       = 8
	defaultTelemetryProbeIntervalSeconds = 30
	defaultDBMaxConns                    = 25
	defaultDBMinConns                    = 2
	defaultDBMaxConnLifetimeSeconds      = 1800
	defaultDBMaxConnIdleSeconds          = 300
	defaultDBStatementTimeoutMS          = 30000
	defaultServiceName                   = "hosting-panel"
	masterKEKBytes                       = 32
)

// Config holds the runtime configuration for control plane and operational services.
type Config struct {
	ListenAddr                    string
	DatabaseURL                   string
	CacheRedisURL                 string
	QueueRedisURL                 string
	MasterKEK                     []byte
	BlobStoreDir                  string
	AgentSocketPath               string
	Environment                   string
	SessionCookieSecure           bool
	OrchestratorConcurrency       int
	TelemetryProbeIntervalSeconds int

	// Explicit PostgreSQL pool budgets & statement timeout.
	DBMaxConns           int32
	DBMinConns           int32
	DBMaxConnLifetime    time.Duration
	DBMaxConnIdleTime    time.Duration
	DBStatementTimeoutMS int

	// Operational controls & telemetry settings.
	SafeMode       bool
	MetricsEnabled bool
	ServiceName    string
	ReservedHosts  []string

	// Optional Tier-2 external addon runtime configuration (empty = disabled).
	AddonsDir            string
	AddonTrustedKeys     string
	AddonRuntimeDir      string
	AddonBreakerCooldown time.Duration
	AddonRestartBackoff  time.Duration
}

// Load reads and validates configuration from process environment variables.
func Load() (Config, error) {
	return LoadFromEnv(os.Getenv)
}

// LoadFromEnv reads and validates configuration using the supplied lookup function.
func LoadFromEnv(getenv func(string) string) (Config, error) {
	dbURL := strings.TrimSpace(getenv("DATABASE_URL"))
	if dbURL == "" {
		return Config{}, errors.New("DATABASE_URL is required")
	}

	cacheURL := strings.TrimSpace(getenv("CACHE_REDIS_URL"))
	if cacheURL == "" {
		return Config{}, errors.New("CACHE_REDIS_URL is required")
	}

	queueURL := strings.TrimSpace(getenv("QUEUE_REDIS_URL"))
	if queueURL == "" {
		return Config{}, errors.New("QUEUE_REDIS_URL is required")
	}

	cacheEndpoint, err := normalizeRedisEndpoint(cacheURL)
	if err != nil {
		return Config{}, fmt.Errorf("invalid CACHE_REDIS_URL: %w", err)
	}
	queueEndpoint, err := normalizeRedisEndpoint(queueURL)
	if err != nil {
		return Config{}, fmt.Errorf("invalid QUEUE_REDIS_URL: %w", err)
	}
	if cacheEndpoint == queueEndpoint {
		return Config{}, errors.New("CACHE_REDIS_URL and QUEUE_REDIS_URL must be distinct")
	}

	rawKEK := strings.TrimSpace(getenv("MASTER_KEK"))
	if rawKEK == "" {
		rawKEK = strings.TrimSpace(getenv("MASTER_KEK_B64"))
	}
	if rawKEK == "" {
		return Config{}, errors.New("MASTER_KEK is required")
	}
	kek, err := decodeMasterKEK(rawKEK)
	if err != nil {
		return Config{}, err
	}

	listenAddr := strings.TrimSpace(getenv("PANEL_LISTEN_ADDR"))
	if listenAddr == "" {
		listenAddr = defaultListenAddr
	}

	blobDir := strings.TrimSpace(getenv("BLOB_STORE_DIR"))
	if blobDir == "" {
		blobDir = defaultBlobStoreDir
	}

	agentSock := strings.TrimSpace(getenv("AGENT_SOCKET_PATH"))
	if agentSock == "" {
		agentSock = defaultAgentSocketPath
	}

	env := strings.TrimSpace(getenv("PANEL_ENV"))
	if env == "" {
		env = defaultEnvironment
	}

	cookieSecure := true
	if v := strings.TrimSpace(getenv("SESSION_COOKIE_SECURE")); v != "" {
		parsed, parseErr := strconv.ParseBool(v)
		if parseErr != nil {
			return Config{}, fmt.Errorf("invalid SESSION_COOKIE_SECURE: %w", parseErr)
		}
		cookieSecure = parsed
	}

	orchConc := defaultOrchestratorConcurrency
	if v := strings.TrimSpace(getenv("ORCHESTRATOR_CONCURRENCY")); v != "" {
		parsed, parseErr := strconv.Atoi(v)
		if parseErr != nil || parsed < 1 {
			return Config{}, errors.New("ORCHESTRATOR_CONCURRENCY must be a positive integer")
		}
		orchConc = parsed
	}

	probeInterval := defaultTelemetryProbeIntervalSeconds
	if v := strings.TrimSpace(getenv("TELEMETRY_PROBE_INTERVAL_SECONDS")); v != "" {
		parsed, parseErr := strconv.Atoi(v)
		if parseErr != nil || parsed < 1 {
			return Config{}, errors.New("TELEMETRY_PROBE_INTERVAL_SECONDS must be a positive integer")
		}
		probeInterval = parsed
	}

	dbMaxConns := int32(defaultDBMaxConns)
	if v := strings.TrimSpace(getenv("DB_MAX_CONNS")); v != "" {
		parsed, parseErr := strconv.ParseInt(v, 10, 32)
		if parseErr != nil || parsed < 1 {
			return Config{}, errors.New("DB_MAX_CONNS must be a positive integer")
		}
		dbMaxConns = int32(parsed)
	}

	dbMinConns := int32(defaultDBMinConns)
	explicitMinConns := false
	if v := strings.TrimSpace(getenv("DB_MIN_CONNS")); v != "" {
		parsed, parseErr := strconv.ParseInt(v, 10, 32)
		if parseErr != nil || parsed < 0 {
			return Config{}, errors.New("DB_MIN_CONNS must be a non-negative integer")
		}
		dbMinConns = int32(parsed)
		explicitMinConns = true
	}
	if dbMinConns > dbMaxConns {
		if explicitMinConns {
			return Config{}, errors.New("DB_MIN_CONNS must not exceed DB_MAX_CONNS")
		}
		dbMinConns = dbMaxConns
	}

	dbMaxConnLifetimeSecs := defaultDBMaxConnLifetimeSeconds
	if v := strings.TrimSpace(getenv("DB_MAX_CONN_LIFETIME_SECONDS")); v != "" {
		parsed, parseErr := strconv.Atoi(v)
		if parseErr != nil || parsed < 1 {
			return Config{}, errors.New("DB_MAX_CONN_LIFETIME_SECONDS must be a positive integer")
		}
		dbMaxConnLifetimeSecs = parsed
	}

	dbMaxConnIdleSecs := defaultDBMaxConnIdleSeconds
	if v := strings.TrimSpace(getenv("DB_MAX_CONN_IDLE_SECONDS")); v != "" {
		parsed, parseErr := strconv.Atoi(v)
		if parseErr != nil || parsed < 1 {
			return Config{}, errors.New("DB_MAX_CONN_IDLE_SECONDS must be a positive integer")
		}
		dbMaxConnIdleSecs = parsed
	}

	dbStatementTimeoutMS := defaultDBStatementTimeoutMS
	if v := strings.TrimSpace(getenv("DB_STATEMENT_TIMEOUT_MS")); v != "" {
		parsed, parseErr := strconv.Atoi(v)
		if parseErr != nil || parsed < 1 {
			return Config{}, errors.New("DB_STATEMENT_TIMEOUT_MS must be a positive integer")
		}
		dbStatementTimeoutMS = parsed
	}

	safeMode := false
	if v := strings.TrimSpace(getenv("PANEL_SAFE_MODE")); v != "" {
		parsed, parseErr := strconv.ParseBool(v)
		if parseErr != nil {
			return Config{}, fmt.Errorf("invalid PANEL_SAFE_MODE: %w", parseErr)
		}
		safeMode = parsed
	}

	metricsEnabled := true
	if v := strings.TrimSpace(getenv("METRICS_ENABLED")); v != "" {
		parsed, parseErr := strconv.ParseBool(v)
		if parseErr != nil {
			return Config{}, fmt.Errorf("invalid METRICS_ENABLED: %w", parseErr)
		}
		metricsEnabled = parsed
	}

	serviceName := strings.TrimSpace(getenv("OTEL_SERVICE_NAME"))
	if serviceName == "" {
		serviceName = defaultServiceName
	}

	reservedHosts := parseReservedHosts(getenv("PANEL_DOMAIN"), getenv("PANEL_RESERVED_HOSTS"))

	addonsDir := strings.TrimSpace(getenv("PANEL_ADDONS_DIR"))
	addonTrustedKeys := strings.TrimSpace(getenv("PANEL_ADDON_TRUSTED_KEYS"))
	addonRuntimeDir := strings.TrimSpace(getenv("PANEL_ADDON_RUNTIME_DIR"))

	var addonBreakerCooldown time.Duration
	if v := strings.TrimSpace(getenv("PANEL_ADDON_BREAKER_COOLDOWN_MS")); v != "" {
		parsed, parseErr := strconv.Atoi(v)
		if parseErr != nil || parsed < 1 {
			return Config{}, errors.New("PANEL_ADDON_BREAKER_COOLDOWN_MS must be a positive integer")
		}
		addonBreakerCooldown = time.Duration(parsed) * time.Millisecond
	}

	var addonRestartBackoff time.Duration
	if v := strings.TrimSpace(getenv("PANEL_ADDON_RESTART_BACKOFF_MS")); v != "" {
		parsed, parseErr := strconv.Atoi(v)
		if parseErr != nil || parsed < 1 {
			return Config{}, errors.New("PANEL_ADDON_RESTART_BACKOFF_MS must be a positive integer")
		}
		addonRestartBackoff = time.Duration(parsed) * time.Millisecond
	}

	return Config{
		ListenAddr:                    listenAddr,
		DatabaseURL:                   dbURL,
		CacheRedisURL:                 cacheURL,
		QueueRedisURL:                 queueURL,
		MasterKEK:                     kek,
		BlobStoreDir:                  blobDir,
		AgentSocketPath:               agentSock,
		Environment:                   env,
		SessionCookieSecure:           cookieSecure,
		OrchestratorConcurrency:       orchConc,
		TelemetryProbeIntervalSeconds: probeInterval,
		DBMaxConns:                    dbMaxConns,
		DBMinConns:                    dbMinConns,
		DBMaxConnLifetime:             time.Duration(dbMaxConnLifetimeSecs) * time.Second,
		DBMaxConnIdleTime:             time.Duration(dbMaxConnIdleSecs) * time.Second,
		DBStatementTimeoutMS:          dbStatementTimeoutMS,
		SafeMode:                      safeMode,
		MetricsEnabled:                metricsEnabled,
		ServiceName:                   serviceName,
		ReservedHosts:                 reservedHosts,
		AddonsDir:                     addonsDir,
		AddonTrustedKeys:              addonTrustedKeys,
		AddonRuntimeDir:               addonRuntimeDir,
		AddonBreakerCooldown:          addonBreakerCooldown,
		AddonRestartBackoff:           addonRestartBackoff,
	}, nil
}

func decodeMasterKEK(raw string) ([]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		if !strings.Contains(raw, "=") {
			decoded, err = base64.RawStdEncoding.DecodeString(raw)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("MASTER_KEK must be valid base64: %w", err)
	}
	if len(decoded) != masterKEKBytes {
		return nil, fmt.Errorf("MASTER_KEK must decode to %d bytes, got %d", masterKEKBytes, len(decoded))
	}
	return decoded, nil
}

// normalizeRedisEndpoint canonicalizes a Redis/Valkey URL to its underlying server
// endpoint (host:port or unix socket path), normalizing loopback aliases
// (localhost / 127.0.0.1 / ::1) and ignoring logical DB numbers because
// maxmemory-policy and AOF persistence are server-wide invariants.
func normalizeRedisEndpoint(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}

	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "unix":
		sockPath := u.Path
		if sockPath == "" {
			sockPath = u.Opaque
		}
		if sockPath == "" {
			return "", errors.New("unix redis URL missing socket path")
		}
		return "unix:" + filepath.Clean(sockPath), nil

	case "redis", "rediss", "valkey", "valkeys":
		host := strings.ToLower(strings.TrimSpace(u.Hostname()))
		if host == "" {
			return "", errors.New("redis URL missing host")
		}
		switch host {
		case "localhost", "localhost.", "127.0.0.1", "::1", "0:0:0:0:0:0:0:1":
			host = "127.0.0.1"
		}

		port := u.Port()
		if port == "" {
			port = "6379"
		}
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return "", fmt.Errorf("invalid port %q", port)
		}
		return fmt.Sprintf("%s:%d", host, p), nil

	default:
		return "", fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
}

func parseReservedHosts(panelDomain, extraCSV string) []string {
	var raw []string
	if strings.TrimSpace(panelDomain) != "" {
		raw = append(raw, panelDomain)
	}
	if strings.TrimSpace(extraCSV) != "" {
		raw = append(raw, strings.Split(extraCSV, ",")...)
	}
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		host := normalizeReservedHost(item)
		if host == "" {
			continue
		}
		if _, dup := seen[host]; dup {
			continue
		}
		seen[host] = struct{}{}
		out = append(out, host)
	}
	return out
}

func normalizeReservedHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			s = u.Hostname()
		}
	} else {
		if idx := strings.IndexByte(s, '/'); idx >= 0 {
			s = s[:idx]
		}
		if colon := strings.LastIndexByte(s, ':'); colon > 0 && !strings.Contains(s, "]") {
			s = s[:colon]
		}
	}
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	return s
}
