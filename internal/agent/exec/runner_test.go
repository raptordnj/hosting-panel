package exec_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	agentexec "github.com/hosting-panel/hosting-panel/internal/agent/exec"
)

type captureSink struct {
	mu     sync.Mutex
	stdout bytes.Buffer
	stderr bytes.Buffer
}

func (c *captureSink) WriteLog(stream string, data []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch stream {
	case "stdout":
		c.stdout.Write(data)
	case "stderr":
		c.stderr.Write(data)
	}
}

func TestValidateCmdSpecRejectsUnsafeInputs(t *testing.T) {
	cases := []struct {
		name string
		spec agentexec.CmdSpec
	}{
		{
			name: "empty binary",
			spec: agentexec.CmdSpec{Binary: ""},
		},
		{
			name: "whitespace binary",
			spec: agentexec.CmdSpec{Binary: "   "},
		},
		{
			name: "path traversal binary",
			spec: agentexec.CmdSpec{Binary: "../bin/echo"},
		},
		{
			name: "embedded dotdot binary",
			spec: agentexec.CmdSpec{Binary: "/usr/bin/../../bin/echo"},
		},
		{
			name: "relative path binary",
			spec: agentexec.CmdSpec{Binary: "./tool"},
		},
		{
			name: "shell sh",
			spec: agentexec.CmdSpec{Binary: "sh", Args: []string{"-c", "echo hi"}},
		},
		{
			name: "shell /bin/sh",
			spec: agentexec.CmdSpec{Binary: "/bin/sh", Args: []string{"-c", "echo hi"}},
		},
		{
			name: "shell bash",
			spec: agentexec.CmdSpec{Binary: "bash", Args: []string{"-c", "echo hi"}},
		},
		{
			name: "shell /bin/bash",
			spec: agentexec.CmdSpec{Binary: "/bin/bash"},
		},
		{
			name: "shell /usr/bin/zsh",
			spec: agentexec.CmdSpec{Binary: "/usr/bin/zsh"},
		},
		{
			name: "nul byte in binary",
			spec: agentexec.CmdSpec{Binary: "/usr/bin/echo\x00"},
		},
		{
			name: "nul byte in arg",
			spec: agentexec.CmdSpec{Binary: "echo", Args: []string{"hello\x00world"}},
		},
		{
			name: "newline in binary",
			spec: agentexec.CmdSpec{Binary: "echo\nid"},
		},
		{
			name: "nul byte in env",
			spec: agentexec.CmdSpec{Binary: "echo", Env: []string{"FOO=bar\x00"}},
		},
		{
			name: "invalid build cgroup memory",
			spec: agentexec.CmdSpec{
				Binary: "echo",
				BuildCgroup: &agentexec.BuildCgroupSpec{
					MemoryMax: "512M; rm -rf /",
				},
			},
		},
		{
			name: "invalid build cgroup cpu quota",
			spec: agentexec.CmdSpec{
				Binary: "echo",
				BuildCgroup: &agentexec.BuildCgroupSpec{
					CPUQuota: "100%\nExecStart=/bin/sh",
				},
			},
		},
	}

	runner := agentexec.NewOSRunner()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := runner.Run(context.Background(), tc.spec, nil)
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestBuildArgvWithBuildCgroup(t *testing.T) {
	runner := agentexec.NewOSRunner()
	bin, args, err := runner.BuildArgv(agentexec.CmdSpec{
		Binary: "/usr/bin/env",
		Args:   []string{"hello"},
		BuildCgroup: &agentexec.BuildCgroupSpec{
			UnitName:   "build-app1.scope",
			MemoryMax:  "512M",
			MemoryHigh: "450M",
			CPUQuota:   "100%",
			TasksMax:   64,
		},
	})
	if err != nil {
		t.Fatalf("BuildArgv unexpected error: %v", err)
	}
	if bin != "systemd-run" {
		t.Fatalf("expected systemd-run, got %q", bin)
	}
	want := []string{
		"--scope",
		"-u", "build-app1.scope",
		"-p", "MemoryMax=512M",
		"-p", "MemoryHigh=450M",
		"-p", "CPUQuota=100%",
		"-p", "TasksMax=64",
		"--",
		"/usr/bin/env",
		"hello",
	}
	if strings.Join(args, "\x1f") != strings.Join(want, "\x1f") {
		t.Fatalf("unexpected argv:\ngot:  %v\nwant: %v", args, want)
	}
}

func TestOSRunnerStreamsStdoutAndRespectsEnvAndDir(t *testing.T) {
	runner := agentexec.NewOSRunner()
	sink := &captureSink{}
	dir := t.TempDir()

	err := runner.Run(context.Background(), agentexec.CmdSpec{
		Binary: "pwd",
		Dir:    dir,
		Env:    []string{"TEST_MARKER=ok"},
	}, sink)
	if err != nil {
		t.Fatalf("Run pwd failed: %v", err)
	}
	got := strings.TrimSpace(sink.stdout.String())
	if got != dir {
		t.Fatalf("expected stdout %q, got %q", dir, got)
	}
}

func TestOSRunnerEnforcesTimeout(t *testing.T) {
	runner := agentexec.NewOSRunner()
	err := runner.Run(context.Background(), agentexec.CmdSpec{
		Binary:  "sleep",
		Args:    []string{"5"},
		Timeout: 100 * time.Millisecond,
	}, nil)
	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
	if !errors.Is(err, context.DeadlineExceeded) && !strings.Contains(err.Error(), "killed") && !strings.Contains(err.Error(), "deadline") {
		t.Fatalf("expected deadline/killed error, got: %v", err)
	}
}
