package db_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/platform/db"
)

const sampleDSN = "postgres://hosting_panel:secret@127.0.0.1:5432/hosting_panel?sslmode=disable"

func TestBuildPoolConfigDefaults(t *testing.T) {
	cfg, err := db.BuildPoolConfig(sampleDSN, db.PoolOptions{})
	if err != nil {
		t.Fatalf("BuildPoolConfig failed: %v", err)
	}

	if cfg.MaxConns != db.DefaultMaxConns {
		t.Fatalf("expected MaxConns=%d, got %d", db.DefaultMaxConns, cfg.MaxConns)
	}
	if cfg.MinConns != db.DefaultMinConns {
		t.Fatalf("expected MinConns=%d, got %d", db.DefaultMinConns, cfg.MinConns)
	}
	if cfg.MaxConnLifetime != db.DefaultMaxConnLifetime {
		t.Fatalf("expected MaxConnLifetime=%v, got %v", db.DefaultMaxConnLifetime, cfg.MaxConnLifetime)
	}
	if cfg.MaxConnIdleTime != db.DefaultMaxConnIdleTime {
		t.Fatalf("expected MaxConnIdleTime=%v, got %v", db.DefaultMaxConnIdleTime, cfg.MaxConnIdleTime)
	}
	if cfg.HealthCheckPeriod != db.DefaultHealthCheckPeriod {
		t.Fatalf("expected HealthCheckPeriod=%v, got %v", db.DefaultHealthCheckPeriod, cfg.HealthCheckPeriod)
	}
	if got := cfg.ConnConfig.RuntimeParams["statement_timeout"]; got != "30000" {
		t.Fatalf("expected statement_timeout=30000, got %q", got)
	}
}

func TestBuildPoolConfigCustomOptions(t *testing.T) {
	opts := db.PoolOptions{
		MaxConns:          40,
		MinConns:          5,
		MaxConnLifetime:   45 * time.Minute,
		MaxConnIdleTime:   10 * time.Minute,
		HealthCheckPeriod: 15 * time.Second,
		StatementTimeout:  12 * time.Second,
	}
	cfg, err := db.BuildPoolConfig(sampleDSN, opts)
	if err != nil {
		t.Fatalf("BuildPoolConfig failed: %v", err)
	}

	if cfg.MaxConns != 40 {
		t.Fatalf("expected MaxConns=40, got %d", cfg.MaxConns)
	}
	if cfg.MinConns != 5 {
		t.Fatalf("expected MinConns=5, got %d", cfg.MinConns)
	}
	if cfg.MaxConnLifetime != 45*time.Minute {
		t.Fatalf("expected MaxConnLifetime=45m, got %v", cfg.MaxConnLifetime)
	}
	if cfg.MaxConnIdleTime != 10*time.Minute {
		t.Fatalf("expected MaxConnIdleTime=10m, got %v", cfg.MaxConnIdleTime)
	}
	if cfg.HealthCheckPeriod != 15*time.Second {
		t.Fatalf("expected HealthCheckPeriod=15s, got %v", cfg.HealthCheckPeriod)
	}
	if got := cfg.ConnConfig.RuntimeParams["statement_timeout"]; got != "12000" {
		t.Fatalf("expected statement_timeout=12000, got %q", got)
	}
}

func TestBuildPoolConfigClampsDefaultMinWhenMaxIsOne(t *testing.T) {
	cfg, err := db.BuildPoolConfig(sampleDSN, db.PoolOptions{MaxConns: 1})
	if err != nil {
		t.Fatalf("BuildPoolConfig failed: %v", err)
	}
	if cfg.MaxConns != 1 || cfg.MinConns != 1 {
		t.Fatalf("expected MaxConns=1 MinConns=1, got MaxConns=%d MinConns=%d", cfg.MaxConns, cfg.MinConns)
	}
}

func TestBuildPoolConfigValidation(t *testing.T) {
	tests := []struct {
		name    string
		dsn     string
		opts    db.PoolOptions
		wantErr string
	}{
		{
			name:    "empty dsn",
			dsn:     "   ",
			wantErr: "dsn must not be empty",
		},
		{
			name:    "negative max conns",
			dsn:     sampleDSN,
			opts:    db.PoolOptions{MaxConns: -1},
			wantErr: "max conns",
		},
		{
			name:    "negative min conns",
			dsn:     sampleDSN,
			opts:    db.PoolOptions{MinConns: -1},
			wantErr: "min conns",
		},
		{
			name:    "min conns exceeds max conns",
			dsn:     sampleDSN,
			opts:    db.PoolOptions{MaxConns: 4, MinConns: 8},
			wantErr: "must not exceed max conns",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := db.BuildPoolConfig(tc.dsn, tc.opts)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestOpenPoolWithOptionsRejectsEmptyDSN(t *testing.T) {
	_, err := db.OpenPoolWithOptions(context.Background(), "", db.DefaultPoolOptions())
	if err == nil || !strings.Contains(err.Error(), "dsn must not be empty") {
		t.Fatalf("expected empty dsn error, got %v", err)
	}
}
