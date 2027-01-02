package config_test

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/platform/config"
)

func validBase64KEK(length int) string {
	raw := make([]byte, length)
	for i := range raw {
		raw[i] = byte(i + 1)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func setValidBaseEnv(t *testing.T) {
	t.Helper()
	t.Setenv("DATABASE_URL", "postgres://hosting_panel:secret@127.0.0.1:5432/hosting_panel?sslmode=disable")
	t.Setenv("CACHE_REDIS_URL", "redis://127.0.0.1:6379/0")
	t.Setenv("QUEUE_REDIS_URL", "redis://127.0.0.1:6380/0")
	t.Setenv("MASTER_KEK", validBase64KEK(32))
}

func TestLoadRejectsIdenticalCacheAndQueueRedisURL(t *testing.T) {
	tests := []struct {
		name     string
		cacheURL string
		queueURL string
	}{
		{
			name:     "exact identical URL",
			cacheURL: "redis://127.0.0.1:6379/0",
			queueURL: "redis://127.0.0.1:6379/0",
		},
		{
			name:     "localhost versus 127.0.0.1",
			cacheURL: "redis://localhost:6379/0",
			queueURL: "redis://127.0.0.1:6379/0",
		},
		{
			name:     "implicit default port versus explicit 6379",
			cacheURL: "redis://localhost/0",
			queueURL: "redis://127.0.0.1:6379/0",
		},
		{
			name:     "same server different logical DB index",
			cacheURL: "redis://127.0.0.1:6379/0",
			queueURL: "redis://localhost:6379/1",
		},
		{
			name:     "ipv6 loopback versus ipv4 loopback",
			cacheURL: "redis://[::1]:6379/0",
			queueURL: "redis://127.0.0.1:6379/0",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			setValidBaseEnv(t)
			t.Setenv("CACHE_REDIS_URL", tc.cacheURL)
			t.Setenv("QUEUE_REDIS_URL", tc.queueURL)

			_, err := config.Load()
			if err == nil {
				t.Fatalf("expected error for cache=%q queue=%q, got nil", tc.cacheURL, tc.queueURL)
			}
			if !strings.Contains(err.Error(), "CACHE_REDIS_URL and QUEUE_REDIS_URL must be distinct") {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestLoadValidatesMasterKEKLength(t *testing.T) {
	t.Run("valid 32-byte base64 key succeeds", func(t *testing.T) {
		setValidBaseEnv(t)

		cfg, err := config.Load()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(cfg.MasterKEK) != 32 {
			t.Fatalf("expected 32-byte MasterKEK, got %d", len(cfg.MasterKEK))
		}
		if cfg.CacheRedisURL != "redis://127.0.0.1:6379/0" {
			t.Fatalf("unexpected CacheRedisURL: %q", cfg.CacheRedisURL)
		}
		if cfg.QueueRedisURL != "redis://127.0.0.1:6380/0" {
			t.Fatalf("unexpected QueueRedisURL: %q", cfg.QueueRedisURL)
		}
	})

	t.Run("shorter key fails", func(t *testing.T) {
		setValidBaseEnv(t)
		t.Setenv("MASTER_KEK", validBase64KEK(16))

		if _, err := config.Load(); err == nil {
			t.Fatal("expected error for 16-byte MASTER_KEK, got nil")
		}
	})

	t.Run("empty key fails", func(t *testing.T) {
		setValidBaseEnv(t)
		t.Setenv("MASTER_KEK", "")
		t.Setenv("MASTER_KEK_B64", "")

		if _, err := config.Load(); err == nil {
			t.Fatal("expected error for empty MASTER_KEK, got nil")
		}
	})

	t.Run("invalid base64 fails", func(t *testing.T) {
		setValidBaseEnv(t)
		t.Setenv("MASTER_KEK", "!!!not-base64!!!")

		if _, err := config.Load(); err == nil {
			t.Fatal("expected error for invalid base64 MASTER_KEK, got nil")
		}
	})
}

func TestLoadRequiresEssentialEnvVars(t *testing.T) {
	t.Run("missing DATABASE_URL", func(t *testing.T) {
		setValidBaseEnv(t)
		t.Setenv("DATABASE_URL", "")
		if _, err := config.Load(); err == nil {
			t.Fatal("expected error when DATABASE_URL is empty")
		}
	})

	t.Run("missing CACHE_REDIS_URL", func(t *testing.T) {
		setValidBaseEnv(t)
		t.Setenv("CACHE_REDIS_URL", "")
		if _, err := config.Load(); err == nil {
			t.Fatal("expected error when CACHE_REDIS_URL is empty")
		}
	})

	t.Run("missing QUEUE_REDIS_URL", func(t *testing.T) {
		setValidBaseEnv(t)
		t.Setenv("QUEUE_REDIS_URL", "")
		if _, err := config.Load(); err == nil {
			t.Fatal("expected error when QUEUE_REDIS_URL is empty")
		}
	})
}

func TestLoadDBPoolAndOperationalDefaults(t *testing.T) {
	setValidBaseEnv(t)

	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.DBMaxConns != 25 {
		t.Fatalf("expected default DBMaxConns=25, got %d", cfg.DBMaxConns)
	}
	if cfg.DBMinConns != 2 {
		t.Fatalf("expected default DBMinConns=2, got %d", cfg.DBMinConns)
	}
	if cfg.DBMaxConnLifetime != 1800*time.Second {
		t.Fatalf("expected default DBMaxConnLifetime=1800s, got %v", cfg.DBMaxConnLifetime)
	}
	if cfg.DBMaxConnIdleTime != 300*time.Second {
		t.Fatalf("expected default DBMaxConnIdleTime=300s, got %v", cfg.DBMaxConnIdleTime)
	}
	if cfg.DBStatementTimeoutMS != 30000 {
		t.Fatalf("expected default DBStatementTimeoutMS=30000, got %d", cfg.DBStatementTimeoutMS)
	}
	if cfg.SafeMode {
		t.Fatalf("expected default SafeMode=false, got true")
	}
	if !cfg.MetricsEnabled {
		t.Fatalf("expected default MetricsEnabled=true, got false")
	}
	if cfg.ServiceName != "hosting-panel" {
		t.Fatalf("expected default ServiceName='hosting-panel', got %q", cfg.ServiceName)
	}
	if cfg.AddonsDir != "" || cfg.AddonTrustedKeys != "" || cfg.AddonRuntimeDir != "" {
		t.Fatalf("expected empty default addon runtime config, got dir=%q keys=%q rt=%q", cfg.AddonsDir, cfg.AddonTrustedKeys, cfg.AddonRuntimeDir)
	}
	if cfg.AddonBreakerCooldown != 0 || cfg.AddonRestartBackoff != 0 {
		t.Fatalf("expected zero default addon timing overrides, got cooldown=%v backoff=%v", cfg.AddonBreakerCooldown, cfg.AddonRestartBackoff)
	}
}

func TestLoadDBPoolAndOperationalOverrides(t *testing.T) {
	setValidBaseEnv(t)
	t.Setenv("DB_MAX_CONNS", "50")
	t.Setenv("DB_MIN_CONNS", "5")
	t.Setenv("DB_MAX_CONN_LIFETIME_SECONDS", "900")
	t.Setenv("DB_MAX_CONN_IDLE_SECONDS", "120")
	t.Setenv("DB_STATEMENT_TIMEOUT_MS", "15000")
	t.Setenv("PANEL_SAFE_MODE", "true")
	t.Setenv("METRICS_ENABLED", "false")
	t.Setenv("OTEL_SERVICE_NAME", "panel-control-plane")
	t.Setenv("PANEL_ADDONS_DIR", "/var/lib/hosting-panel/addons")
	t.Setenv("PANEL_ADDON_TRUSTED_KEYS", "rel-2026:AAAA")
	t.Setenv("PANEL_ADDON_RUNTIME_DIR", "/run/hosting-panel/addons")
	t.Setenv("PANEL_ADDON_BREAKER_COOLDOWN_MS", "2500")
	t.Setenv("PANEL_ADDON_RESTART_BACKOFF_MS", "750")

	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.DBMaxConns != 50 || cfg.DBMinConns != 5 {
		t.Fatalf("unexpected pool conns: max=%d min=%d", cfg.DBMaxConns, cfg.DBMinConns)
	}
	if cfg.DBMaxConnLifetime != 900*time.Second || cfg.DBMaxConnIdleTime != 120*time.Second {
		t.Fatalf("unexpected pool lifetimes: max=%v idle=%v", cfg.DBMaxConnLifetime, cfg.DBMaxConnIdleTime)
	}
	if cfg.DBStatementTimeoutMS != 15000 {
		t.Fatalf("expected DBStatementTimeoutMS=15000, got %d", cfg.DBStatementTimeoutMS)
	}
	if !cfg.SafeMode {
		t.Fatalf("expected SafeMode=true")
	}
	if cfg.MetricsEnabled {
		t.Fatalf("expected MetricsEnabled=false")
	}
	if cfg.ServiceName != "panel-control-plane" {
		t.Fatalf("expected ServiceName='panel-control-plane', got %q", cfg.ServiceName)
	}
	if cfg.AddonsDir != "/var/lib/hosting-panel/addons" || cfg.AddonTrustedKeys != "rel-2026:AAAA" || cfg.AddonRuntimeDir != "/run/hosting-panel/addons" {
		t.Fatalf("unexpected addon runtime overrides: dir=%q keys=%q rt=%q", cfg.AddonsDir, cfg.AddonTrustedKeys, cfg.AddonRuntimeDir)
	}
	if cfg.AddonBreakerCooldown != 2500*time.Millisecond || cfg.AddonRestartBackoff != 750*time.Millisecond {
		t.Fatalf("unexpected addon timing overrides: cooldown=%v backoff=%v", cfg.AddonBreakerCooldown, cfg.AddonRestartBackoff)
	}
}

func TestLoadDBPoolAndOperationalValidation(t *testing.T) {
	t.Run("clamps default DB_MIN_CONNS when DB_MAX_CONNS is 1", func(t *testing.T) {
		setValidBaseEnv(t)
		t.Setenv("DB_MAX_CONNS", "1")
		cfg, err := config.Load()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.DBMaxConns != 1 || cfg.DBMinConns != 1 {
			t.Fatalf("expected max=1 min=1, got max=%d min=%d", cfg.DBMaxConns, cfg.DBMinConns)
		}
	})

	cases := []struct {
		name string
		key  string
		val  string
	}{
		{"invalid DB_MAX_CONNS", "DB_MAX_CONNS", "0"},
		{"negative DB_MIN_CONNS", "DB_MIN_CONNS", "-1"},
		{"DB_MIN_CONNS exceeds DB_MAX_CONNS", "DB_MIN_CONNS", "99"},
		{"invalid DB_MAX_CONN_LIFETIME_SECONDS", "DB_MAX_CONN_LIFETIME_SECONDS", "0"},
		{"invalid DB_MAX_CONN_IDLE_SECONDS", "DB_MAX_CONN_IDLE_SECONDS", "-5"},
		{"invalid DB_STATEMENT_TIMEOUT_MS", "DB_STATEMENT_TIMEOUT_MS", "abc"},
		{"invalid PANEL_SAFE_MODE", "PANEL_SAFE_MODE", "notabool"},
		{"invalid METRICS_ENABLED", "METRICS_ENABLED", "notabool"},
		{"invalid PANEL_ADDON_BREAKER_COOLDOWN_MS", "PANEL_ADDON_BREAKER_COOLDOWN_MS", "0"},
		{"invalid PANEL_ADDON_RESTART_BACKOFF_MS", "PANEL_ADDON_RESTART_BACKOFF_MS", "-5"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setValidBaseEnv(t)
			t.Setenv(tc.key, tc.val)
			if _, err := config.Load(); err == nil {
				t.Fatalf("expected error for %s=%q, got nil", tc.key, tc.val)
			}
		})
	}
}

func TestLoadReservedHostsFromPanelDomainAndEnv(t *testing.T) {
	t.Run("empty when unset", func(t *testing.T) {
		setValidBaseEnv(t)
		t.Setenv("PANEL_DOMAIN", "")
		t.Setenv("PANEL_RESERVED_HOSTS", "")

		cfg, err := config.Load()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(cfg.ReservedHosts) != 0 {
			t.Fatalf("expected empty ReservedHosts, got %v", cfg.ReservedHosts)
		}
	})

	t.Run("normalizes and deduplicates PANEL_DOMAIN and PANEL_RESERVED_HOSTS", func(t *testing.T) {
		setValidBaseEnv(t)
		t.Setenv("PANEL_DOMAIN", " HPanel.EnvaySoft.com:8443. ")
		t.Setenv("PANEL_RESERVED_HOSTS", "hoist.envaysoft.com., HPANEL.ENVAYSOFT.COM , https://admin.example.org:9443/path")

		cfg, err := config.Load()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []string{"hpanel.envaysoft.com", "hoist.envaysoft.com", "admin.example.org"}
		if len(cfg.ReservedHosts) != len(want) {
			t.Fatalf("ReservedHosts = %v, want %v", cfg.ReservedHosts, want)
		}
		for i := range want {
			if cfg.ReservedHosts[i] != want[i] {
				t.Fatalf("ReservedHosts[%d] = %q, want %q (all=%v)", i, cfg.ReservedHosts[i], want[i], cfg.ReservedHosts)
			}
		}
	})
}
