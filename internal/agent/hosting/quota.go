package hosting

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	osexec "os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/linux"
	"github.com/hosting-panel/hosting-panel/internal/agent/ops"
)

// QuotaMeasurement represents disk bytes and inode counts reported for one user.
type QuotaMeasurement struct {
	Username   string
	DiskBytes  int64
	InodesUsed int64
}

// BuildSetQuotaArgs computes exact 1-KiB block and inode limits (90% soft / 100% hard defaults)
// and returns the argv slice for `setquota -u`.
func BuildSetQuotaArgs(username string, limits *agentv1.HostingQuotaLimits, defaultMount string) ([]string, string, error) {
	if err := ValidateUsername(username); err != nil {
		return nil, "", err
	}
	if limits == nil {
		return nil, "", fmt.Errorf("%w: quota_limits are required", ErrInvalidInput)
	}
	if limits.GetDiskQuotaBytes() <= 0 {
		return nil, "", fmt.Errorf("%w: disk_quota_bytes must be > 0", ErrInvalidInput)
	}
	if limits.GetMaxInodes() <= 0 {
		return nil, "", fmt.Errorf("%w: max_inodes must be > 0", ErrInvalidInput)
	}

	mount := strings.TrimSpace(limits.GetQuotaMount())
	if mount == "" {
		mount = strings.TrimSpace(defaultMount)
	}
	if mount == "" {
		mount = DefaultQuotaMount
	}
	if err := validateSafeAbsolutePath(mount); err != nil {
		return nil, "", err
	}
	mount = filepath.Clean(mount)

	// Linux setquota block units are 1 KiB (1024-byte blocks).
	bhardKB := (limits.GetDiskQuotaBytes() + 1023) / 1024
	if bhardKB < 1 {
		bhardKB = 1
	}

	var bsoftKB int64
	if limits.GetDiskSoftBytes() > 0 {
		bsoftKB = (limits.GetDiskSoftBytes() + 1023) / 1024
		if bsoftKB > bhardKB {
			bsoftKB = bhardKB
		}
	} else {
		bsoftKB = (bhardKB * 90) / 100
	}

	ihard := limits.GetMaxInodes()
	var isoft int64
	if limits.GetInodeSoftLimit() > 0 {
		isoft = limits.GetInodeSoftLimit()
		if isoft > ihard {
			isoft = ihard
		}
	} else {
		isoft = (ihard * 90) / 100
	}

	args := []string{
		"-u",
		username,
		strconv.FormatInt(bsoftKB, 10),
		strconv.FormatInt(bhardKB, 10),
		strconv.FormatInt(isoft, 10),
		strconv.FormatInt(ihard, 10),
		mount,
	}
	return args, mount, nil
}

// ProbeUsrQuota inspects /proc/mounts (or configured ProcMountsPath) to determine whether
// the filesystem backing mount has ext4/XFS kernel usrquota enabled.
func (m *Manager) ProbeUsrQuota(mount string) (bool, error) {
	if strings.TrimSpace(mount) == "" {
		mount = m.quotaMount()
	}
	if err := validateSafeAbsolutePath(mount); err != nil {
		return false, err
	}
	target := filepath.Clean(mount)

	f, err := os.Open(m.procMountsPath())
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, fmt.Errorf("open mounts %s: %w", m.procMountsPath(), err)
	}
	defer f.Close()

	bestMatchLen := -1
	bestOpts := ""

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		cleanMP := filepath.Clean(unescapeMountPath(fields[1]))
		opts := fields[3]
		if mountMatchesTarget(cleanMP, target) && len(cleanMP) >= bestMatchLen {
			bestMatchLen = len(cleanMP)
			bestOpts = opts
		}
	}
	if err := sc.Err(); err != nil {
		return false, fmt.Errorf("scan mounts %s: %w", m.procMountsPath(), err)
	}
	if bestMatchLen < 0 {
		return false, nil
	}

	return mountOptionsHaveUsrQuota(bestOpts), nil
}

// ApplyUserQuota applies synchronous kernel byte & inode quotas via `setquota -u`
// when usrquota is enabled on the target mount, or degrades gracefully to soft accounting
// returning (false, nil) when kernel usrquota is absent.
func (m *Manager) ApplyUserQuota(ctx context.Context, username string, limits *agentv1.HostingQuotaLimits) (bool, error) {
	args, mount, err := BuildSetQuotaArgs(username, limits, m.quotaMount())
	if err != nil {
		return false, err
	}

	active, err := m.ProbeUsrQuota(mount)
	if err != nil {
		return false, err
	}
	if !active {
		return false, nil
	}

	_, err = m.runner().Run(ctx, ops.CommandSpec{
		Binary: m.binaryOrDefault(m.SetquotaBinary, "setquota"),
		Args:   args,
	})
	if err != nil {
		if isQuotaUnsupportedError(err) {
			return false, nil
		}
		return false, fmt.Errorf("setquota %s: %w", username, err)
	}
	return true, nil
}

// ParseRepquotaOutput parses `repquota -u -p <mount>` output into per-user disk bytes and inode counts.
func ParseRepquotaOutput(output string) map[string]QuotaMeasurement {
	res := make(map[string]QuotaMeasurement)
	sc := bufio.NewScanner(strings.NewReader(output))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "***") || strings.HasPrefix(line, "-") ||
			strings.HasPrefix(line, "Block grace") || strings.HasPrefix(line, "User ") ||
			strings.HasPrefix(line, "Space limits") {
			continue
		}
		fields := strings.Fields(line)
		// Expected `repquota -u -p` row:
		// user  flags  bused  bsoft  bhard  bgrace  iused  isoft  ihard  igrace
		if len(fields) < 10 {
			continue
		}
		flags := fields[1]
		if len(flags) != 2 || (flags[0] != '-' && flags[0] != '+') || (flags[1] != '-' && flags[1] != '+') {
			continue
		}
		usedKB, err1 := strconv.ParseInt(fields[2], 10, 64)
		usedInodes, err2 := strconv.ParseInt(fields[6], 10, 64)
		if err1 != nil || err2 != nil || usedKB < 0 || usedInodes < 0 {
			continue
		}
		res[fields[0]] = QuotaMeasurement{
			Username:   fields[0],
			DiskBytes:  usedKB * 1024,
			InodesUsed: usedInodes,
		}
	}
	return res
}

// MeasureHostingUsage collects per-account filesystem disk bytes, inode counts
// (via `repquota -u -p` or SoftQuotaEnforcer directory walk fallback),
// backup directory bytes outside /home, and optional database/bandwidth hook totals.
func (m *Manager) MeasureHostingUsage(ctx context.Context, req *agentv1.MeasureHostingUsageRequest) (*agentv1.MeasureHostingUsageResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: request is nil", ErrInvalidInput)
	}

	userSet := make(map[string]struct{})
	if u := req.GetUsername(); u != "" {
		if err := ValidateUsername(u); err != nil {
			return nil, err
		}
		userSet[u] = struct{}{}
	}
	for _, u := range req.GetUsernames() {
		if err := ValidateUsername(u); err != nil {
			return nil, err
		}
		userSet[u] = struct{}{}
	}

	uidByUser := make(map[string]int32)
	if passwdEntries, err := parsePasswdFile(m.passwdPath()); err == nil {
		for _, e := range passwdEntries {
			uidByUser[e.Name] = int32(e.UID)
			if req.GetMeasureAll() && int32(e.UID) >= MinHostingUID && int32(e.UID) <= MaxHostingUID {
				if ValidateUsername(e.Name) == nil {
					userSet[e.Name] = struct{}{}
				}
			}
		}
	}

	if len(userSet) == 0 && !req.GetMeasureAll() {
		return nil, fmt.Errorf("%w: at least one username or measure_all is required", ErrInvalidInput)
	}

	usernames := make([]string, 0, len(userSet))
	for u := range userSet {
		usernames = append(usernames, u)
	}
	sort.Strings(usernames)

	month := strings.TrimSpace(req.GetBandwidthMonth())
	if month == "" {
		month = time.Now().UTC().Format("2006-01")
	}

	mount := m.quotaMount()
	quotaActive, err := m.ProbeUsrQuota(mount)
	if err != nil {
		return nil, err
	}

	var repquotaMap map[string]QuotaMeasurement
	if quotaActive {
		res, runErr := m.runner().Run(ctx, ops.CommandSpec{
			Binary: m.binaryOrDefault(m.RepquotaBinary, "repquota"),
			Args:   []string{"-u", "-p", mount},
		})
		if runErr != nil {
			if isQuotaUnsupportedError(runErr) {
				quotaActive = false
			} else {
				return nil, fmt.Errorf("repquota %s: %w", mount, runErr)
			}
		} else {
			repquotaMap = ParseRepquotaOutput(res.Stdout)
		}
	}

	soft := m.SoftQuota
	if soft == nil {
		soft = linux.NewSoftQuotaEnforcer(nil)
	}

	nowMs := time.Now().UTC().UnixMilli()
	reports := make([]*agentv1.HostingAccountUsageReport, 0, len(usernames))

	for _, username := range usernames {
		var fsBytes, inodesUsed int64
		if quotaActive {
			if qm, ok := repquotaMap[username]; ok {
				fsBytes = qm.DiskBytes
				inodesUsed = qm.InodesUsed
			}
		} else {
			homeDir := m.UserHomeDir(username)
			if _, statErr := os.Stat(homeDir); statErr == nil {
				measuredBytes, measuredInodes, walkErr := measureDirBytesAndInodes(ctx, homeDir)
				if walkErr != nil {
					return nil, walkErr
				}
				fsBytes = measuredBytes
				inodesUsed = measuredInodes
			} else if !os.IsNotExist(statErr) {
				return nil, fmt.Errorf("stat home dir %s: %w", homeDir, statErr)
			}
		}

		var backupBytes int64
		if req.GetIncludeBackups() {
			backupDir := m.UserBackupDir(username)
			if _, statErr := os.Stat(backupDir); statErr == nil {
				b, bErr := soft.MeasureUsage(ctx, backupDir)
				if bErr != nil {
					return nil, bErr
				}
				backupBytes = b
			} else if !os.IsNotExist(statErr) {
				return nil, fmt.Errorf("stat backup dir %s: %w", backupDir, statErr)
			}
		}

		var dbBytes int64
		if req.GetIncludeDatabases() {
			if m.MeasureDBUsageHook != nil {
				b, dbErr := m.MeasureDBUsageHook(ctx, username)
				if dbErr != nil {
					return nil, dbErr
				}
				dbBytes = b
			} else {
				b, dbErr := m.measureUserDatabaseUsageDefault(ctx, username)
				if dbErr != nil {
					return nil, dbErr
				}
				dbBytes = b
			}
		}

		var bwBytes int64
		if req.GetIncludeBandwidth() && m.MeasureBandwidthHook != nil {
			b, bwErr := m.MeasureBandwidthHook(ctx, username, month)
			if bwErr != nil {
				return nil, bwErr
			}
			bwBytes = b
		}

		accountID := ""
		if username == req.GetUsername() {
			accountID = req.GetAccountId()
		}

		reports = append(reports, &agentv1.HostingAccountUsageReport{
			AccountId:            accountID,
			Username:             username,
			Uid:                  uidByUser[username],
			FsDiskBytes:          fsBytes,
			DbDiskBytes:          dbBytes,
			BackupDiskBytes:      backupBytes,
			InodesUsed:           inodesUsed,
			BandwidthMonth:       month,
			BandwidthBytes:       bwBytes,
			KernelUsrquotaActive: quotaActive,
			MeasuredAtUnixMs:     nowMs,
		})
	}

	return &agentv1.MeasureHostingUsageResponse{
		Reports:           reports,
		CollectedAtUnixMs: nowMs,
	}, nil
}

func measureDirBytesAndInodes(ctx context.Context, dir string) (int64, int64, error) {
	if err := validateSafeAbsolutePath(dir); err != nil {
		return 0, 0, err
	}
	var bytesTotal int64
	var inodesTotal int64
	err := filepath.WalkDir(dir, func(_ string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		inodesTotal++
		if d.Type()&os.ModeSymlink != 0 || d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		bytesTotal += info.Size()
		return nil
	})
	if err != nil {
		return 0, 0, fmt.Errorf("walk dir %s: %w", dir, err)
	}
	return bytesTotal, inodesTotal, nil
}

func mountMatchesTarget(mountPoint, target string) bool {
	mp := filepath.Clean(mountPoint)
	if mp == "/" {
		return strings.HasPrefix(target, "/")
	}
	return target == mp || strings.HasPrefix(target, mp+"/")
}

func mountOptionsHaveUsrQuota(opts string) bool {
	hasQuota := false
	for _, opt := range strings.Split(opts, ",") {
		o := strings.TrimSpace(opt)
		switch {
		case o == "noquota" || o == "nouquota":
			return false
		case o == "usrquota" || o == "uquota" || o == "quota" || strings.HasPrefix(o, "usrjquota="):
			hasQuota = true
		}
	}
	return hasQuota
}

func unescapeMountPath(s string) string {
	r := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	return r.Replace(s)
}

func isQuotaUnsupportedError(err error) bool {
	if errors.Is(err, osexec.ErrNotFound) {
		return true
	}
	var cmdErr *ops.CommandError
	if errors.As(err, &cmdErr) {
		msg := strings.ToLower(cmdErr.Stderr)
		for _, marker := range []string{
			"no quota enabled",
			"quotas not enabled",
			"quota not enabled",
			"operation not supported",
			"not found or has no quota",
			"cannot find mountpoint",
		} {
			if strings.Contains(msg, marker) {
				return true
			}
		}
	}
	return false
}
