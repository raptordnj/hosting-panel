package config_test

import (
	"encoding/base64"
	"strings"
	"testing"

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
