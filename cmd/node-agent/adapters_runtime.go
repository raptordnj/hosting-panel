package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	osexec "os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/cgroups"
	agentexec "github.com/hosting-panel/hosting-panel/internal/agent/exec"
	"github.com/hosting-panel/hosting-panel/internal/agent/linux"
	"github.com/hosting-panel/hosting-panel/internal/agent/nginx"
	"github.com/hosting-panel/hosting-panel/internal/agent/reconcile"
	"github.com/hosting-panel/hosting-panel/internal/agent/systemd"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// --- 2. ExecRunner Adapter ---

type execAdapter struct {
	cfg    AgentRuntimeConfig
	runner *agentexec.OSRunner
}

func (a *execAdapter) RunBuild(ctx context.Context, req *agentv1.RunBuildRequest, emit func(*agentv1.BuildLogChunk) error) error {
	appRoot := filepath.Join(a.cfg.AppsRoot, req.GetAppId())
	if err := ensureContained(appRoot, req.GetReleaseDir()); err != nil {
		return status.Errorf(codes.InvalidArgument, "release_dir escapes app root: %v", err)
	}

	workDir := req.GetReleaseDir()
	if req.GetWorkingDir() != "" {
		workDir = filepath.Join(req.GetReleaseDir(), req.GetWorkingDir())
		if err := ensureContained(req.GetReleaseDir(), workDir); err != nil {
			return status.Errorf(codes.InvalidArgument, "working_dir escapes release_dir: %v", err)
		}
	}

	envMap := make(map[string]string, len(req.GetEnv()))
	if req.GetEnvFilePath() != "" {
		expectedEnvFile := filepath.Join(a.cfg.SecretsDir, req.GetAppId()+".env")
		if !sameCleanPath(req.GetEnvFilePath(), expectedEnvFile) {
			return status.Errorf(codes.InvalidArgument, "env_file_path %q does not match app secrets file", req.GetEnvFilePath())
		}
		loaded, err := parseEnvFile(expectedEnvFile)
		if err != nil {
			return mapPrimitiveErr(err)
		}
		for k, v := range loaded {
			envMap[k] = v
		}
	}
	for k, v := range req.GetEnv() {
		envMap[k] = v
	}

	envKeys := make([]string, 0, len(envMap))
	for k := range envMap {
		envKeys = append(envKeys, k)
	}
	sort.Strings(envKeys)
	envSlice := make([]string, 0, len(envKeys))
	for _, k := range envKeys {
		envSlice = append(envSlice, k+"="+envMap[k])
	}

	var buildCgroup *agentexec.BuildCgroupSpec
	if limits := req.GetLimits(); limits != nil && os.Geteuid() == 0 && !a.cfg.DryRunOS {
		if _, err := osexec.LookPath("systemd-run"); err == nil {
			memHigh := ""
			if limits.GetMemoryHighMb() > 0 {
				memHigh = fmt.Sprintf("%dM", limits.GetMemoryHighMb())
			}
			buildCgroup = &agentexec.BuildCgroupSpec{
				UnitName:   fmt.Sprintf("hp-build-%s-%s.scope", req.GetAppId(), req.GetReleaseId()),
				MemoryMax:  fmt.Sprintf("%dM", limits.GetMemoryMaxMb()),
				MemoryHigh: memHigh,
				CPUQuota:   fmt.Sprintf("%d%%", limits.GetCpuQuotaPercent()),
				TasksMax:   int(limits.GetTasksMax()),
			}
		}
	}

	argv := req.GetCommand()
	spec := agentexec.CmdSpec{
		Binary:      argv[0],
		Args:        argv[1:],
		Dir:         workDir,
		Env:         envSlice,
		Timeout:     time.Duration(req.GetTimeoutSeconds()) * time.Second,
		BuildCgroup: buildCgroup,
	}

	if err := agentexec.ValidateCmdSpec(spec); err != nil {
		return mapPrimitiveErr(err)
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		mu      sync.Mutex
		emitErr error
	)
	sink := agentexec.LogSinkFunc(func(stream string, data []byte) {
		mu.Lock()
		defer mu.Unlock()
		if emitErr != nil {
			return
		}
		if err := emit(&agentv1.BuildLogChunk{
			Stream:          stream,
			Data:            data,
			TimestampUnixMs: time.Now().UnixMilli(),
		}); err != nil {
			emitErr = err
			cancel()
		}
	})

	runErr := a.runner.Run(runCtx, spec, sink)
	mu.Lock()
	streamErr := emitErr
	mu.Unlock()
	if streamErr != nil {
		return streamErr
	}

	if runErr == nil {
		return emit(&agentv1.BuildLogChunk{
			Done:            true,
			ExitCode:        0,
			TimestampUnixMs: time.Now().UnixMilli(),
		})
	}

	var exitErr *agentexec.ExitError
	if errors.As(runErr, &exitErr) {
		return emit(&agentv1.BuildLogChunk{
			Done:            true,
			ExitCode:        int32(exitErr.ExitCode),
			ErrorMessage:    exitErr.Error(),
			TimestampUnixMs: time.Now().UnixMilli(),
		})
	}

	return mapPrimitiveErr(runErr)
}

// --- 3. SystemdBackend Adapter ---

type systemdAdapter struct {
	cfg     AgentRuntimeConfig
	backend *systemd.SystemdNativeBackend
	runner  agentexec.Runner
}

func (a *systemdAdapter) ApplyServiceUnit(ctx context.Context, req *agentv1.ApplyServiceUnitRequest) (*agentv1.ApplyServiceUnitResponse, error) {
	appRoot := filepath.Join(a.cfg.AppsRoot, req.GetAppId())
	if err := ensureContained(appRoot, req.GetWorkingDir()); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "working_dir escapes app root: %v", err)
	}

	expectedEnvFile := filepath.Join(a.cfg.SecretsDir, req.GetAppId()+".env")
	envFile := req.GetEnvironmentFile()
	if envFile == "" {
		envFile = expectedEnvFile
	} else if !sameCleanPath(envFile, expectedEnvFile) {
		return nil, status.Errorf(codes.InvalidArgument, "environment_file %q does not match app secrets file", envFile)
	}

	limits := req.GetLimits()
	memHighMB := limits.GetMemoryHighMb()
	if memHighMB <= 0 {
		memHighMB = limits.GetMemoryMaxMb()
	}

	var rwPaths []string
	if h := req.GetHardening(); h != nil {
		for _, p := range h.GetReadWritePaths() {
			if err := ensureContained(appRoot, p); err != nil {
				return nil, status.Errorf(codes.InvalidArgument, "read_write_path %q escapes app root: %v", p, err)
			}
		}
		rwPaths = h.GetReadWritePaths()
	}

	restartSec := ""
	if req.GetRestartSec() > 0 {
		restartSec = fmt.Sprintf("%ds", req.GetRestartSec())
	}

	spec := systemd.UnitSpec{
		UnitName:              req.GetUnitName(),
		Description:           req.GetDescription(),
		User:                  req.GetUsername(),
		Group:                 req.GetGroupName(),
		WorkingDirectory:      req.GetWorkingDir(),
		EnvironmentFile:       envFile,
		Port:                  int(req.GetPort()),
		ServiceType:           req.GetServiceType(),
		ExecStart:             req.GetExecStart(),
		ExecReload:            req.GetExecReload(),
		CPUQuota:              fmt.Sprintf("%d%%", limits.GetCpuQuotaPercent()),
		MemoryHigh:            fmt.Sprintf("%dM", memHighMB),
		MemoryMax:             fmt.Sprintf("%dM", limits.GetMemoryMaxMb()),
		TasksMax:              int(limits.GetTasksMax()),
		OOMPolicy:             limits.GetOomPolicy(),
		ReadWritePaths:        rwPaths,
		Restart:               req.GetRestartPolicy(),
		RestartSec:            restartSec,
		StartLimitIntervalSec: int(req.GetStartLimitIntervalSec()),
		StartLimitBurst:       int(req.GetStartLimitBurst()),
		TimeoutStopSec:        int(req.GetTimeoutStopSec()),
	}

	if err := a.backend.ApplyUnit(ctx, spec); err != nil {
		return nil, mapPrimitiveErr(err)
	}

	unitFile := req.GetUnitName()
	if !strings.HasSuffix(unitFile, ".service") {
		unitFile += ".service"
	}
	unitPath := filepath.Join(a.cfg.SystemdUnitsDir, unitFile)
	unitSHA, err := fileSHA256(unitPath)
	if err != nil {
		return nil, fmt.Errorf("hash systemd unit: %w", err)
	}

	activeState := "inactive"
	subState := "dead"
	if !a.cfg.DryRunOS {
		if req.GetEnableOnBoot() {
			if err := a.backend.Manage(ctx, unitFile, "enable"); err != nil {
				return nil, mapPrimitiveErr(err)
			}
		}
		if req.GetStartNow() {
			if err := a.backend.Manage(ctx, unitFile, "restart"); err != nil {
				return nil, mapPrimitiveErr(err)
			}
		}
		if props, err := querySystemdUnitProps(ctx, a.runner, unitFile); err == nil {
			if v := props["ActiveState"]; v != "" {
				activeState = v
			}
			if v := props["SubState"]; v != "" {
				subState = v
			}
		}
	}

	return &agentv1.ApplyServiceUnitResponse{
		UnitName:    unitFile,
		UnitPath:    unitPath,
		UnitSha256:  unitSHA,
		ActiveState: activeState,
		SubState:    subState,
	}, nil
}

func (a *systemdAdapter) ManageProcess(ctx context.Context, req *agentv1.ManageProcessRequest) (*agentv1.ManageProcessResponse, error) {
	unitName := req.GetUnitName()

	var verb string
	switch req.GetAction() {
	case agentv1.ProcessAction_PROCESS_ACTION_START:
		verb = "start"
	case agentv1.ProcessAction_PROCESS_ACTION_STOP:
		verb = "stop"
	case agentv1.ProcessAction_PROCESS_ACTION_RESTART:
		verb = "restart"
	case agentv1.ProcessAction_PROCESS_ACTION_RELOAD:
		verb = "reload"
	case agentv1.ProcessAction_PROCESS_ACTION_ENABLE:
		verb = "enable"
	case agentv1.ProcessAction_PROCESS_ACTION_DISABLE:
		verb = "disable"
	case agentv1.ProcessAction_PROCESS_ACTION_STATUS:
		verb = ""
	default:
		return nil, status.Errorf(codes.InvalidArgument, "unsupported process action %v", req.GetAction())
	}

	if a.cfg.DryRunOS {
		unitFile := unitName
		if !strings.HasSuffix(unitFile, ".service") {
			unitFile += ".service"
		}
		if _, err := os.Stat(filepath.Join(a.cfg.SystemdUnitsDir, unitFile)); err != nil {
			return nil, mapPrimitiveErr(err)
		}
		st := agentv1.ProcessStatus_PROCESS_STATUS_INACTIVE
		activeState := "inactive"
		subState := "dead"
		if verb == "start" || verb == "restart" || verb == "reload" {
			st = agentv1.ProcessStatus_PROCESS_STATUS_ACTIVE
			activeState = "active"
			subState = "running"
		}
		return &agentv1.ManageProcessResponse{
			UnitName:    unitName,
			Status:      st,
			ActiveState: activeState,
			SubState:    subState,
		}, nil
	}

	if verb != "" {
		if err := a.backend.Manage(ctx, unitName, verb); err != nil {
			return nil, mapPrimitiveErr(err)
		}
	}

	props, err := querySystemdUnitProps(ctx, a.runner, unitName)
	if err != nil {
		return nil, mapPrimitiveErr(err)
	}

	activeState := props["ActiveState"]
	subState := props["SubState"]
	mainPID, _ := strconv.Atoi(props["MainPID"])
	restarts, _ := strconv.Atoi(props["NRestarts"])
	startBurst, _ := strconv.Atoi(props["StartLimitBurst"])
	lastExit, _ := strconv.Atoi(props["ExecMainStatus"])

	var uptimeSec int64
	if tsUSec, perr := strconv.ParseInt(props["ActiveEnterTimestampMonotonic"], 10, 64); perr == nil && tsUSec > 0 && activeState == "active" {
		if monoNow, err := readMonotonicUsec(); err == nil && monoNow >= tsUSec {
			uptimeSec = (monoNow - tsUSec) / 1_000_000
		}
	}

	classified := a.backend.ClassifyState(activeState, subState, int32(restarts), int32(startBurst))
	return &agentv1.ManageProcessResponse{
		UnitName:      unitName,
		Status:        mapProcessStatus(classified),
		ActiveState:   activeState,
		SubState:      subState,
		MainPid:       int32(mainPID),
		RestartCount:  int32(restarts),
		UptimeSeconds: uptimeSec,
		LastExitCode:  int32(lastExit),
	}, nil
}

func mapProcessStatus(s systemd.ProcessStatus) agentv1.ProcessStatus {
	switch s {
	case systemd.StatusActive:
		return agentv1.ProcessStatus_PROCESS_STATUS_ACTIVE
	case systemd.StatusInactive:
		return agentv1.ProcessStatus_PROCESS_STATUS_INACTIVE
	case systemd.StatusActivating:
		return agentv1.ProcessStatus_PROCESS_STATUS_ACTIVATING
	case systemd.StatusDeactivating:
		return agentv1.ProcessStatus_PROCESS_STATUS_DEACTIVATING
	case systemd.StatusFailed:
		return agentv1.ProcessStatus_PROCESS_STATUS_FAILED
	case systemd.StatusCrashLoopBackoff:
		return agentv1.ProcessStatus_PROCESS_STATUS_CRASH_LOOP_BACKOFF
	default:
		return agentv1.ProcessStatus_PROCESS_STATUS_UNSPECIFIED
	}
}

func querySystemdUnitProps(ctx context.Context, runner agentexec.Runner, unitName string) (map[string]string, error) {
	if runner == nil {
		return nil, errors.New("systemd runner not configured")
	}
	var out bytes.Buffer
	err := runner.Run(ctx, agentexec.CmdSpec{
		Binary: "systemctl",
		Args: []string{
			"show",
			"--no-pager",
			"--property=ActiveState,SubState,MainPID,NRestarts,StartLimitBurst,ExecMainStatus,ActiveEnterTimestampMonotonic",
			unitName,
		},
	}, agentexec.LogSinkFunc(func(stream string, data []byte) {
		if stream == "stdout" {
			out.Write(data)
		}
	}))
	if err != nil {
		return nil, err
	}
	props := make(map[string]string)
	scanner := bufio.NewScanner(&out)
	for scanner.Scan() {
		k, v, ok := strings.Cut(scanner.Text(), "=")
		if ok {
			props[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return props, nil
}

// --- 4. NginxManager Adapter ---

type nginxAdapter struct {
	cfg   AgentRuntimeConfig
	mgr   *nginx.Manager
	flock *linux.FlockManager
}

func (a *nginxAdapter) StageAndValidateNginx(ctx context.Context, req *agentv1.StageAndValidateNginxRequest) (*agentv1.StageAndValidateNginxResponse, error) {
	unlock, err := a.flock.Lock(ctx, a.cfg.LockDir, "nginx")
	if err != nil {
		return nil, mapPrimitiveErr(err)
	}
	defer func() { _ = unlock() }()

	spec := nginx.SiteSpec{
		AppID:            req.GetAppId(),
		ServerNames:      req.GetServerNames(),
		StaticRoot:       req.GetStaticRoot(),
		SPAFallback:      req.GetSpaFallback(),
		TLSEnabled:       req.GetTlsEnabled(),
		TLSCertPath:      req.GetTlsCertPath(),
		TLSKeyPath:       req.GetTlsKeyPath(),
		ForceHTTPS:       req.GetForceHttps(),
		HSTSEnabled:      req.GetHstsEnabled(),
		WebSocketEnabled: req.GetWebsocketEnabled(),
		ProxyReadTimeout: int(req.GetProxyReadTimeoutSec()),
		ClientMaxBodyMB:  int(req.GetClientMaxBodySizeMb()),
		ExtraHeaders:     req.GetExtraHeaders(),
		StaticLocations:  req.GetStaticLocations(),
	}

	up := req.GetUpstream()
	switch up.GetKind() {
	case agentv1.UpstreamKind_UPSTREAM_KIND_HTTP:
		spec.UpstreamKind = nginx.UpstreamHTTP
		host := up.GetHost()
		if host == "" {
			host = "127.0.0.1"
		}
		spec.UpstreamHost = host
		spec.UpstreamPort = int(up.GetPort())
	case agentv1.UpstreamKind_UPSTREAM_KIND_FASTCGI:
		spec.UpstreamKind = nginx.UpstreamFastCGI
		spec.UpstreamSocketPath = up.GetUnixSocketPath()
	case agentv1.UpstreamKind_UPSTREAM_KIND_STATIC:
		spec.UpstreamKind = nginx.UpstreamStatic
	case agentv1.UpstreamKind_UPSTREAM_KIND_UNIX_SOCKET:
		spec.UpstreamKind = nginx.UpstreamUnixSocket
		spec.UpstreamSocketPath = up.GetUnixSocketPath()
	case agentv1.UpstreamKind_UPSTREAM_KIND_PROXY_POOL:
		addrs := up.GetPoolAddresses()
		if len(addrs) != 1 {
			return nil, status.Errorf(codes.Unimplemented, "multi-target PROXY_POOL upstreams are not supported yet")
		}
		h, pStr, err := net.SplitHostPort(addrs[0])
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "invalid pool address %q: %v", addrs[0], err)
		}
		portNum, err := strconv.Atoi(pStr)
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "invalid pool port %q", pStr)
		}
		spec.UpstreamKind = nginx.UpstreamHTTP
		spec.UpstreamHost = h
		spec.UpstreamPort = portNum
	default:
		return nil, status.Errorf(codes.InvalidArgument, "unsupported upstream kind %v", up.GetKind())
	}

	logsDir := filepath.Join(a.cfg.AppsRoot, req.GetAppId(), "logs")
	if fi, statErr := os.Stat(logsDir); statErr == nil && fi.IsDir() {
		spec.AccessLogPath = filepath.Join(logsDir, "nginx-access.log")
		spec.ErrorLogPath = filepath.Join(logsDir, "nginx-error.log")
	}

	rendered, err := a.mgr.RenderSite(spec)
	if err != nil {
		return nil, mapPrimitiveErr(err)
	}

	stagedPath, err := a.mgr.StageAndValidate(ctx, req.GetAppId(), rendered)
	if err != nil {
		return nil, status.Errorf(codes.FailedPrecondition, "nginx staging/validation failed: %v", err)
	}

	sum, err := fileSHA256(stagedPath)
	if err != nil {
		return nil, fmt.Errorf("hash staged nginx config: %w", err)
	}

	validationOut := "syntax is ok"
	if a.cfg.DryRunOS {
		validationOut = "dry-run: nginx -t skipped"
	}

	return &agentv1.StageAndValidateNginxResponse{
		StagedPath:       stagedPath,
		ConfigSha256:     sum,
		Valid:            true,
		ValidationOutput: validationOut,
	}, nil
}

func (a *nginxAdapter) RemoveNginxSite(ctx context.Context, req *agentv1.RemoveNginxSiteRequest) (*agentv1.RemoveNginxSiteResponse, error) {
	unlock, err := a.flock.Lock(ctx, a.cfg.LockDir, "nginx")
	if err != nil {
		return nil, mapPrimitiveErr(err)
	}
	defer func() { _ = unlock() }()

	configPath, removed, err := a.mgr.RemoveAndReload(ctx, req.GetAppId())
	if err != nil {
		return nil, status.Errorf(codes.FailedPrecondition, "nginx site removal failed: %v", err)
	}
	return &agentv1.RemoveNginxSiteResponse{
		Removed:    removed,
		ConfigPath: configPath,
	}, nil
}

// --- 5. CgroupReader Adapter ---

type cgroupAdapter struct {
	cfg    AgentRuntimeConfig
	reader *cgroups.Reader
	quota  *linux.SoftQuotaEnforcer
	runner agentexec.Runner
}

func (a *cgroupAdapter) GetMetrics(ctx context.Context, req *agentv1.GetMetricsRequest) (*agentv1.GetMetricsResponse, error) {
	cgPath := req.GetCgroupPath()
	if cgPath != "" {
		if err := ensureContained(a.cfg.CgroupRoot, cgPath); err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "cgroup_path escapes cgroup root: %v", err)
		}
	} else {
		unit := req.GetUnitName()
		if !strings.HasSuffix(unit, ".service") {
			unit += ".service"
		}
		cgPath = filepath.Join(a.cfg.CgroupRoot, "system.slice", unit)
	}

	stats, err := a.reader.ReadStats(cgPath)
	if err != nil {
		return nil, mapPrimitiveErr(err)
	}

	var diskBytes uint64
	appDir := filepath.Join(a.cfg.AppsRoot, req.GetAppId())
	if fi, statErr := os.Stat(appDir); statErr == nil && fi.IsDir() {
		if used, merr := a.quota.MeasureUsage(ctx, appDir); merr == nil && used > 0 {
			diskBytes = uint64(used)
		}
	}

	var activeState, subState string
	var restartCount int32
	if req.GetUnitName() != "" && !a.cfg.DryRunOS && a.runner != nil {
		if props, perr := querySystemdUnitProps(ctx, a.runner, req.GetUnitName()); perr == nil {
			activeState = props["ActiveState"]
			subState = props["SubState"]
			if n, nerr := strconv.Atoi(props["NRestarts"]); nerr == nil {
				restartCount = int32(n)
			}
		}
	}

	return &agentv1.GetMetricsResponse{
		CpuUsageUsec:       stats.CPUUsageUsec,
		CpuUserUsec:        stats.CPUUserUsec,
		CpuSystemUsec:      stats.CPUSystemUsec,
		MemoryCurrentBytes: stats.MemoryCurrentBytes,
		MemoryMaxBytes:     stats.MemoryMaxBytes,
		OomKillCount:       stats.OOMKillCount,
		PidsCurrent:        stats.PidsCurrent,
		DiskUsageBytes:     diskBytes,
		ActiveState:        activeState,
		SubState:           subState,
		RestartCount:       restartCount,
		CollectedAtUnixMs:  time.Now().UnixMilli(),
	}, nil
}

// --- 6. DriftDetector Adapter ---

type driftAdapter struct {
	detector *reconcile.DriftDetector
}

func (a *driftAdapter) CheckDrift(ctx context.Context, req *agentv1.CheckDriftRequest) (*agentv1.CheckDriftResponse, error) {
	desired := make([]reconcile.ManagedAsset, 0, len(req.GetAssets()))
	for _, asset := range req.GetAssets() {
		desired = append(desired, reconcile.ManagedAsset{
			AssetType:           asset.GetAssetType(),
			Path:                asset.GetPath(),
			ExpectedSHA256:      asset.GetExpectedSha256(),
			ExpectedMode:        os.FileMode(asset.GetExpectedMode()),
			ExpectedUnitName:    asset.GetExpectedUnitName(),
			ExpectedActiveState: asset.GetExpectedActiveState(),
		})
	}

	findings, err := a.detector.Check(ctx, desired)
	if err != nil {
		return nil, mapPrimitiveErr(err)
	}

	items := make([]*agentv1.DriftItem, 0, len(findings))
	for _, f := range findings {
		items = append(items, &agentv1.DriftItem{
			AssetType:     f.AssetType,
			Path:          f.Path,
			DriftKind:     mapDriftKind(f.Kind),
			ExpectedValue: f.ExpectedValue,
			ActualValue:   f.ActualValue,
			Detail:        f.Detail,
		})
	}

	return &agentv1.CheckDriftResponse{
		Drifted:         len(items) > 0,
		Items:           items,
		CheckedAtUnixMs: time.Now().UnixMilli(),
	}, nil
}

func mapDriftKind(k reconcile.DriftKind) agentv1.DriftKind {
	switch k {
	case reconcile.DriftChecksumMismatch:
		return agentv1.DriftKind_DRIFT_KIND_CHECKSUM_MISMATCH
	case reconcile.DriftPermissionDrift:
		return agentv1.DriftKind_DRIFT_KIND_PERMISSION_DRIFT
	case reconcile.DriftMissing:
		return agentv1.DriftKind_DRIFT_KIND_MISSING_FILE
	case reconcile.DriftUnitStateDrift:
		return agentv1.DriftKind_DRIFT_KIND_UNIT_STATE_DRIFT
	default:
		return agentv1.DriftKind_DRIFT_KIND_UNSPECIFIED
	}
}

type dryRunUnitQuerier struct {
	unitsDir string
}

func (q dryRunUnitQuerier) GetActiveState(_ context.Context, unitName string) (string, error) {
	unitFile := unitName
	if !strings.HasSuffix(unitFile, ".service") {
		unitFile += ".service"
	}
	if _, err := os.Stat(filepath.Join(q.unitsDir, unitFile)); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "not-found", nil
		}
		return "unknown", err
	}
	return "inactive", nil
}

// --- 7. HealthProber ---

type healthProber struct {
	runner *agentexec.OSRunner
	client *http.Client
}

func (p *healthProber) RunHealthProbe(ctx context.Context, req *agentv1.RunHealthProbeRequest) (*agentv1.RunHealthProbeResponse, error) {
	timeout := 5 * time.Second
	if req.GetTimeoutMs() > 0 {
		timeout = time.Duration(req.GetTimeoutMs()) * time.Millisecond
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	switch req.GetProbeType() {
	case agentv1.ProbeType_PROBE_TYPE_HTTP:
		return p.runHTTPProbe(probeCtx, req, start)
	case agentv1.ProbeType_PROBE_TYPE_TCP:
		return p.runTCPProbe(probeCtx, req, start)
	case agentv1.ProbeType_PROBE_TYPE_COMMAND:
		return p.runCommandProbe(probeCtx, req, timeout, start)
	default:
		return nil, status.Errorf(codes.InvalidArgument, "unsupported probe_type %v", req.GetProbeType())
	}
}

func (p *healthProber) runHTTPProbe(ctx context.Context, req *agentv1.RunHealthProbeRequest, start time.Time) (*agentv1.RunHealthProbeResponse, error) {
	targetURL := req.GetUrl()
	if targetURL == "" {
		host := req.GetHost()
		if host == "" {
			host = "127.0.0.1"
		}
		path := req.GetPath()
		if path == "" {
			path = "/"
		}
		targetURL = fmt.Sprintf("http://%s:%d%s", host, req.GetPort(), path)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "build probe request: %v", err)
	}
	for k, v := range req.GetHeaders() {
		httpReq.Header.Set(k, v)
	}

	resp, err := p.client.Do(httpReq)
	latencyMs := time.Since(start).Milliseconds()
	nowMs := time.Now().UnixMilli()
	if err != nil {
		return &agentv1.RunHealthProbeResponse{
			Healthy:         false,
			LatencyMs:       latencyMs,
			Message:         err.Error(),
			CheckedAtUnixMs: nowMs,
		}, nil
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxProbeBodyBytes))
	expectedCode := int(req.GetExpectedStatusCode())
	statusOK := resp.StatusCode >= 200 && resp.StatusCode < 400
	if expectedCode > 0 {
		statusOK = resp.StatusCode == expectedCode
	}
	bodyOK := true
	if sub := req.GetExpectedBodySubstring(); sub != "" {
		bodyOK = strings.Contains(string(body), sub)
	}

	healthy := statusOK && bodyOK
	msg := "ok"
	if !statusOK {
		msg = fmt.Sprintf("unexpected status code %d", resp.StatusCode)
	} else if !bodyOK {
		msg = "response body did not contain expected substring"
	}

	return &agentv1.RunHealthProbeResponse{
		Healthy:         healthy,
		StatusCode:      int32(resp.StatusCode),
		LatencyMs:       latencyMs,
		Message:         msg,
		CheckedAtUnixMs: nowMs,
	}, nil
}

func (p *healthProber) runTCPProbe(ctx context.Context, req *agentv1.RunHealthProbeRequest, start time.Time) (*agentv1.RunHealthProbeResponse, error) {
	host := req.GetHost()
	if host == "" {
		host = "127.0.0.1"
	}
	addr := net.JoinHostPort(host, strconv.Itoa(int(req.GetPort())))
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	latencyMs := time.Since(start).Milliseconds()
	nowMs := time.Now().UnixMilli()
	if err != nil {
		return &agentv1.RunHealthProbeResponse{
			Healthy:         false,
			LatencyMs:       latencyMs,
			Message:         err.Error(),
			CheckedAtUnixMs: nowMs,
		}, nil
	}
	_ = conn.Close()
	return &agentv1.RunHealthProbeResponse{
		Healthy:         true,
		LatencyMs:       latencyMs,
		Message:         "tcp connection succeeded",
		CheckedAtUnixMs: nowMs,
	}, nil
}

func (p *healthProber) runCommandProbe(ctx context.Context, req *agentv1.RunHealthProbeRequest, timeout time.Duration, start time.Time) (*agentv1.RunHealthProbeResponse, error) {
	argv := req.GetCommand()
	spec := agentexec.CmdSpec{
		Binary:  argv[0],
		Args:    argv[1:],
		Timeout: timeout,
	}
	if err := agentexec.ValidateCmdSpec(spec); err != nil {
		return nil, mapPrimitiveErr(err)
	}

	var out bytes.Buffer
	err := p.runner.Run(ctx, spec, agentexec.LogSinkFunc(func(_ string, data []byte) {
		if out.Len() < 4096 {
			out.Write(data)
		}
	}))
	latencyMs := time.Since(start).Milliseconds()
	nowMs := time.Now().UnixMilli()

	if err == nil {
		msg := strings.TrimSpace(out.String())
		if msg == "" {
			msg = "command succeeded"
		}
		return &agentv1.RunHealthProbeResponse{
			Healthy:         true,
			StatusCode:      0,
			LatencyMs:       latencyMs,
			Message:         msg,
			CheckedAtUnixMs: nowMs,
		}, nil
	}

	exitCode := int32(1)
	var exitErr *agentexec.ExitError
	if errors.As(err, &exitErr) {
		exitCode = int32(exitErr.ExitCode)
	}
	msg := strings.TrimSpace(out.String())
	if msg == "" {
		msg = err.Error()
	}
	return &agentv1.RunHealthProbeResponse{
		Healthy:         false,
		StatusCode:      exitCode,
		LatencyMs:       latencyMs,
		Message:         msg,
		CheckedAtUnixMs: nowMs,
	}, nil
}

// --- 8. LogStreamer ---

type logStreamer struct {
	cfg    AgentRuntimeConfig
	runner agentexec.Runner
}

func (s *logStreamer) StreamLogs(ctx context.Context, req *agentv1.StreamLogsRequest, emit func(*agentv1.LogChunk) error) error {
	tailLines := int(req.GetTailLines())
	if tailLines <= 0 {
		tailLines = 100
	}

	switch req.GetSource() {
	case agentv1.LogSource_LOG_SOURCE_JOURNALD:
		if !s.cfg.DryRunOS && s.runner != nil {
			return s.streamJournald(ctx, req, tailLines, emit)
		}
		logPath := filepath.Join(s.cfg.AppsRoot, req.GetAppId(), "logs", req.GetUnitName()+".log")
		return s.streamLogFile(ctx, req, logPath, tailLines, emit)

	case agentv1.LogSource_LOG_SOURCE_NGINX_ACCESS:
		logPath := filepath.Join(s.cfg.AppsRoot, req.GetAppId(), "logs", "nginx-access.log")
		return s.streamLogFile(ctx, req, logPath, tailLines, emit)

	case agentv1.LogSource_LOG_SOURCE_NGINX_ERROR:
		logPath := filepath.Join(s.cfg.AppsRoot, req.GetAppId(), "logs", "nginx-error.log")
		return s.streamLogFile(ctx, req, logPath, tailLines, emit)

	case agentv1.LogSource_LOG_SOURCE_BUILD:
		logPath := filepath.Join(s.cfg.AppsRoot, req.GetAppId(), "logs", "build.log")
		return s.streamLogFile(ctx, req, logPath, tailLines, emit)

	default:
		return status.Errorf(codes.InvalidArgument, "unsupported log source %v", req.GetSource())
	}
}

func (s *logStreamer) streamJournald(ctx context.Context, req *agentv1.StreamLogsRequest, tailLines int, emit func(*agentv1.LogChunk) error) error {
	args := []string{
		"--no-pager",
		"-u", req.GetUnitName(),
		"-n", strconv.Itoa(tailLines),
		"-o", "cat",
	}
	if req.GetSinceUnixMs() > 0 {
		args = append(args, "--since", fmt.Sprintf("@%d", req.GetSinceUnixMs()/1000))
	}
	if req.GetFollow() {
		args = append(args, "-f")
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		mu      sync.Mutex
		partial string
		emitErr error
	)
	sink := agentexec.LogSinkFunc(func(stream string, data []byte) {
		mu.Lock()
		defer mu.Unlock()
		if emitErr != nil {
			return
		}
		combined := partial + string(data)
		lines := strings.Split(combined, "\n")
		partial = lines[len(lines)-1]
		for _, line := range lines[:len(lines)-1] {
			if err := emit(&agentv1.LogChunk{
				TimestampUnixMs: time.Now().UnixMilli(),
				Source:          req.GetSource(),
				Stream:          stream,
				Line:            strings.TrimRight(line, "\r"),
				UnitName:        req.GetUnitName(),
			}); err != nil {
				emitErr = err
				cancel()
				return
			}
		}
	})

	err := s.runner.Run(runCtx, agentexec.CmdSpec{
		Binary: "journalctl",
		Args:   args,
	}, sink)

	mu.Lock()
	if emitErr == nil && partial != "" {
		emitErr = emit(&agentv1.LogChunk{
			TimestampUnixMs: time.Now().UnixMilli(),
			Source:          req.GetSource(),
			Stream:          "stdout",
			Line:            strings.TrimRight(partial, "\r"),
			UnitName:        req.GetUnitName(),
		})
	}
	streamErr := emitErr
	mu.Unlock()

	if streamErr != nil {
		return streamErr
	}
	if err != nil && errors.Is(ctx.Err(), context.Canceled) {
		return nil
	}
	return mapPrimitiveErr(err)
}

func (s *logStreamer) streamLogFile(ctx context.Context, req *agentv1.StreamLogsRequest, path string, tailLines int, emit func(*agentv1.LogChunk) error) error {
	logsRoot := filepath.Join(s.cfg.AppsRoot, req.GetAppId(), "logs")
	if err := ensureContained(logsRoot, path); err != nil {
		return status.Errorf(codes.InvalidArgument, "log path escape: %v", err)
	}

	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !req.GetFollow() {
			return nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("open log file %s: %w", path, err)
		}
		// Wait for file to appear when follow=true.
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-ticker.C:
				f, err = os.Open(path)
				if err == nil {
					goto opened
				}
			}
		}
	}

opened:
	defer f.Close()

	// Collect last tailLines lines via ring buffer.
	ring := make([]string, 0, tailLines)
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		if len(ring) < tailLines {
			ring = append(ring, scanner.Text())
		} else {
			copy(ring, ring[1:])
			ring[tailLines-1] = scanner.Text()
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("scan log file %s: %w", path, err)
	}

	for _, line := range ring {
		if err := emit(&agentv1.LogChunk{
			TimestampUnixMs: time.Now().UnixMilli(),
			Source:          req.GetSource(),
			Stream:          "stdout",
			Line:            line,
			UnitName:        req.GetUnitName(),
		}); err != nil {
			return err
		}
	}

	if !req.GetFollow() {
		return nil
	}

	reader := bufio.NewReader(f)
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	var pending string
	for {
		chunk, rerr := reader.ReadString('\n')
		if len(chunk) > 0 {
			pending += chunk
		}
		if rerr == nil {
			line := strings.TrimRight(pending, "\r\n")
			pending = ""
			if err := emit(&agentv1.LogChunk{
				TimestampUnixMs: time.Now().UnixMilli(),
				Source:          req.GetSource(),
				Stream:          "stdout",
				Line:            line,
				UnitName:        req.GetUnitName(),
			}); err != nil {
				return err
			}
			continue
		}
		if !errors.Is(rerr, io.EOF) {
			return rerr
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

type runtimeHostAdapter struct {
	cfg AgentRuntimeConfig
}

func (a *runtimeHostAdapter) RunHostRuntimeCommand(ctx context.Context, req *agentv1.RunHostRuntimeCommandRequest) (*agentv1.RunHostRuntimeCommandResponse, error) {
	argv := req.GetCommand()
	if len(argv) == 0 {
		return nil, status.Error(codes.InvalidArgument, "command is required")
	}

	if a.cfg.DryRunOS {
		return &agentv1.RunHostRuntimeCommandResponse{
			ExitCode: 0,
			Stdout:   "dry-run ok\n",
		}, nil
	}

	timeout := time.Duration(req.GetTimeoutSeconds()) * time.Second
	if timeout <= 0 {
		timeout = 300 * time.Second
	}
	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := osexec.CommandContext(execCtx, argv[0], argv[1:]...)
	if wd := strings.TrimSpace(req.GetWorkingDir()); wd != "" {
		cmd.Dir = wd
	}
	if len(req.GetEnv()) > 0 {
		env := append([]string{}, os.Environ()...)
		keys := make([]string, 0, len(req.GetEnv()))
		for k := range req.GetEnv() {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			env = append(env, k+"="+req.GetEnv()[k])
		}
		cmd.Env = env
	}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	exitCode := int32(0)
	if err != nil {
		var exitErr *osexec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = int32(exitErr.ExitCode())
		} else {
			return &agentv1.RunHostRuntimeCommandResponse{
				ExitCode: 127,
				Stdout:   stdout.String(),
				Stderr:   strings.TrimSpace(stderr.String() + "\n" + err.Error()),
			}, nil
		}
	}

	return &agentv1.RunHostRuntimeCommandResponse{
		ExitCode: exitCode,
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
	}, nil
}
