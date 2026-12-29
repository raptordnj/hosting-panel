package cgroups

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ErrInvalidCgroupDir indicates an empty or unsafe cgroup directory path.
var ErrInvalidCgroupDir = errors.New("invalid cgroup directory")

// CgroupStats contains parsed cgroups v2 CPU, memory, OOM, and PID metrics.
type CgroupStats struct {
	CPUUsageUsec       uint64
	CPUUserUsec        uint64
	CPUSystemUsec      uint64
	MemoryCurrentBytes uint64
	MemoryMaxBytes     uint64
	MemoryUnlimited    bool
	OOMCount           uint64
	OOMKillCount       uint64
	PidsCurrent        uint64
}

// Reader parses Linux cgroups v2 interface files for a unit's cgroup directory.
type Reader struct{}

// NewReader creates a cgroups v2 Reader.
func NewReader() *Reader {
	return &Reader{}
}

// ReadStats parses cpu.stat, memory.current, memory.max, memory.events, and optional pids.current.
func (r *Reader) ReadStats(cgroupDir string) (CgroupStats, error) {
	if strings.TrimSpace(cgroupDir) == "" || strings.ContainsAny(cgroupDir, "\x00\n\r") {
		return CgroupStats{}, fmt.Errorf("%w: empty or unsafe path", ErrInvalidCgroupDir)
	}
	for _, seg := range strings.Split(cgroupDir, "/") {
		if seg == ".." {
			return CgroupStats{}, fmt.Errorf("%w: path traversal not allowed", ErrInvalidCgroupDir)
		}
	}

	var stats CgroupStats

	cpuKV, err := parseKeyValueFile(filepath.Join(cgroupDir, "cpu.stat"))
	if err != nil {
		return CgroupStats{}, fmt.Errorf("read cpu.stat: %w", err)
	}
	stats.CPUUsageUsec = cpuKV["usage_usec"]
	stats.CPUUserUsec = cpuKV["user_usec"]
	stats.CPUSystemUsec = cpuKV["system_usec"]

	memCurrent, err := parseUintFile(filepath.Join(cgroupDir, "memory.current"))
	if err != nil {
		return CgroupStats{}, fmt.Errorf("read memory.current: %w", err)
	}
	stats.MemoryCurrentBytes = memCurrent

	memMaxRaw, err := os.ReadFile(filepath.Join(cgroupDir, "memory.max"))
	if err != nil {
		return CgroupStats{}, fmt.Errorf("read memory.max: %w", err)
	}
	memMaxStr := strings.TrimSpace(string(memMaxRaw))
	if memMaxStr == "max" {
		stats.MemoryUnlimited = true
		stats.MemoryMaxBytes = 0
	} else {
		v, err := strconv.ParseUint(memMaxStr, 10, 64)
		if err != nil {
			return CgroupStats{}, fmt.Errorf("parse memory.max %q: %w", memMaxStr, err)
		}
		stats.MemoryMaxBytes = v
	}

	eventsKV, err := parseKeyValueFile(filepath.Join(cgroupDir, "memory.events"))
	if err != nil {
		return CgroupStats{}, fmt.Errorf("read memory.events: %w", err)
	}
	stats.OOMCount = eventsKV["oom"]
	stats.OOMKillCount = eventsKV["oom_kill"]

	// pids.current is optional if the pids controller isn't enabled in the hierarchy.
	if pids, err := parseUintFile(filepath.Join(cgroupDir, "pids.current")); err == nil {
		stats.PidsCurrent = pids
	} else if !errors.Is(err, os.ErrNotExist) {
		return CgroupStats{}, fmt.Errorf("read pids.current: %w", err)
	}

	return stats, nil
}

func parseUintFile(path string) (uint64, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	s := strings.TrimSpace(string(raw))
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse uint %q: %w", s, err)
	}
	return v, nil
}

func parseKeyValueFile(path string) (map[string]uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	res := make(map[string]uint64)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return nil, fmt.Errorf("malformed line %q", line)
		}
		val, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid value for %q: %w", fields[0], err)
		}
		res[fields[0]] = val
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return res, nil
}
