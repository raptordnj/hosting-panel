package cgroups_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hosting-panel/hosting-panel/internal/agent/cgroups"
)

func TestReadStatsParsesCgroupsV2Files(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"cpu.stat":       "usage_usec 9876543\nuser_usec 7000000\nsystem_usec 2876543\nnr_periods 100\n",
		"memory.current": "134217728\n",
		"memory.max":     "536870912\n",
		"memory.events":  "low 0\nhigh 1\nmax 3\noom 2\noom_kill 2\n",
		"pids.current":   "14\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	reader := cgroups.NewReader()
	stats, err := reader.ReadStats(dir)
	if err != nil {
		t.Fatalf("ReadStats failed: %v", err)
	}
	if stats.CPUUsageUsec != 9876543 {
		t.Fatalf("CPUUsageUsec = %d, want 9876543", stats.CPUUsageUsec)
	}
	if stats.CPUUserUsec != 7000000 {
		t.Fatalf("CPUUserUsec = %d, want 7000000", stats.CPUUserUsec)
	}
	if stats.CPUSystemUsec != 2876543 {
		t.Fatalf("CPUSystemUsec = %d, want 2876543", stats.CPUSystemUsec)
	}
	if stats.MemoryCurrentBytes != 134217728 {
		t.Fatalf("MemoryCurrentBytes = %d, want 134217728", stats.MemoryCurrentBytes)
	}
	if stats.MemoryMaxBytes != 536870912 || stats.MemoryUnlimited {
		t.Fatalf("MemoryMaxBytes = %d (unlimited=%v), want 536870912", stats.MemoryMaxBytes, stats.MemoryUnlimited)
	}
	if stats.OOMKillCount != 2 {
		t.Fatalf("OOMKillCount = %d, want 2", stats.OOMKillCount)
	}
	if stats.PidsCurrent != 14 {
		t.Fatalf("PidsCurrent = %d, want 14", stats.PidsCurrent)
	}
}

func TestReadStatsHandlesUnlimitedMemoryMax(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"cpu.stat":       "usage_usec 42\n",
		"memory.current": "4096\n",
		"memory.max":     "max\n",
		"memory.events":  "oom_kill 0\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	reader := cgroups.NewReader()
	stats, err := reader.ReadStats(dir)
	if err != nil {
		t.Fatalf("ReadStats failed: %v", err)
	}
	if !stats.MemoryUnlimited || stats.MemoryMaxBytes != 0 {
		t.Fatalf("expected MemoryUnlimited=true MemoryMaxBytes=0, got %+v", stats)
	}
}

func TestReadStatsRejectsTraversal(t *testing.T) {
	reader := cgroups.NewReader()
	if _, err := reader.ReadStats("/sys/fs/cgroup/../../etc"); err == nil {
		t.Fatal("expected error for traversal path")
	}
}
