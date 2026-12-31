package docker

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
)

const maxUnaryLogsBytes = 512 * 1024

// LogsUnary fetches bounded tail logs (1..2000 lines) for a container or compose stack.
func (p *Provider) LogsUnary(ctx context.Context, req LogsRequest) (LogsResponse, error) {
	tail, err := validateLogsRequest(req)
	if err != nil {
		return LogsResponse{}, err
	}

	eng, err := p.resolveEngine(ctx)
	if err != nil {
		return LogsResponse{}, err
	}

	target, args, workDir, err := p.buildLogsArgs(ctx, eng, req, tail, false)
	if err != nil {
		return LogsResponse{}, err
	}

	if eng.dryRun {
		return LogsResponse{
			AppID:  req.AppID,
			Target: target,
			Engine: eng.name,
			Lines: []string{
				fmt.Sprintf("[dry-run] %s started", target),
				fmt.Sprintf("[dry-run] %s listening", target),
			},
			DryRun: true,
		}, nil
	}

	res, err := p.cfg.Runner.Run(ctx, CommandSpec{
		Binary:   eng.binary,
		Args:     args,
		Dir:      workDir,
		MaxBytes: maxUnaryLogsBytes,
	})
	if err != nil {
		return LogsResponse{}, formatCmdErr("logs "+target, res, err)
	}

	combined := res.Stdout
	if res.Stderr != "" {
		if combined != "" && !strings.HasSuffix(combined, "\n") {
			combined += "\n"
		}
		combined += res.Stderr
	}
	lines := splitLogLines(combined)
	truncated := res.Truncated
	if len(lines) > tail {
		lines = lines[len(lines)-tail:]
		truncated = true
	}

	return LogsResponse{
		AppID:     req.AppID,
		Target:    target,
		Engine:    eng.name,
		Lines:     lines,
		Truncated: truncated,
	}, nil
}

// LogsStream streams live container or compose logs in bounded chunks with clean cancellation.
func (p *Provider) LogsStream(ctx context.Context, req LogsRequest, emit func(*agentv1.StreamAddonOpChunk) error) error {
	tail, err := validateLogsRequest(req)
	if err != nil {
		return err
	}
	if emit == nil {
		return validationErr("stream emit callback must not be nil")
	}

	eng, err := p.resolveEngine(ctx)
	if err != nil {
		return err
	}

	target, args, workDir, err := p.buildLogsArgs(ctx, eng, req, tail, req.Follow)
	if err != nil {
		return err
	}

	if eng.dryRun {
		dryLines := []string{
			fmt.Sprintf("[dry-run] %s log stream connected\n", target),
			fmt.Sprintf("[dry-run] %s healthy\n", target),
		}
		for _, line := range dryLines {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := emit(&agentv1.StreamAddonOpChunk{
				Data:        []byte(line),
				ContentType: "text/plain",
				Metadata: map[string]string{
					"stream": "stdout",
					"target": target,
				},
			}); err != nil {
				return err
			}
		}
		return emit(&agentv1.StreamAddonOpChunk{
			ContentType: "text/plain",
			Metadata:    map[string]string{"stream": "status", "target": target},
			Done:        true,
			ExitCode:    0,
		})
	}

	exitCode, streamErr := p.cfg.Runner.Stream(ctx, CommandSpec{
		Binary: eng.binary,
		Args:   args,
		Dir:    workDir,
	}, func(stream string, data []byte) error {
		return emit(&agentv1.StreamAddonOpChunk{
			Data:        data,
			ContentType: "text/plain",
			Metadata: map[string]string{
				"stream": stream,
				"target": target,
			},
		})
	})
	if streamErr != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		_ = emit(&agentv1.StreamAddonOpChunk{
			ContentType:  "text/plain",
			Metadata:     map[string]string{"stream": "status", "target": target},
			Done:         true,
			ExitCode:     int32(exitCode),
			ErrorMessage: streamErr.Error(),
		})
		return streamErr
	}

	return emit(&agentv1.StreamAddonOpChunk{
		ContentType: "text/plain",
		Metadata:    map[string]string{"stream": "status", "target": target},
		Done:        true,
		ExitCode:    int32(exitCode),
	})
}

// ExecOnce executes a non-interactive, bounded-timeout `docker exec` command using a strict
// argv slice (NEVER a shell string) and caps combined output at 64 KiB.
func (p *Provider) ExecOnce(ctx context.Context, req ExecOnceRequest) (ExecOnceResponse, error) {
	if err := ValidateAppID(req.AppID); err != nil {
		return ExecOnceResponse{}, err
	}
	if err := ValidateContainerName(req.AppID, req.ContainerName); err != nil {
		return ExecOnceResponse{}, err
	}
	if err := ValidateExecArgs(req.Command); err != nil {
		return ExecOnceResponse{}, err
	}
	if req.WorkDir != "" {
		if !strings.HasPrefix(req.WorkDir, "/") || hasControlChars(req.WorkDir) || hasPathTraversal(req.WorkDir) || strings.ContainsAny(req.WorkDir, "\x00\n\r") {
			return ExecOnceResponse{}, validationErr("invalid work_dir %q", req.WorkDir)
		}
	}
	if req.User != "" {
		if strings.HasPrefix(req.User, "-") || !reExecUser.MatchString(req.User) {
			return ExecOnceResponse{}, validationErr("invalid user %q", req.User)
		}
	}
	if err := ValidateEnvMap(req.Env); err != nil {
		return ExecOnceResponse{}, err
	}

	timeoutSec := req.TimeoutSeconds
	if timeoutSec == 0 {
		timeoutSec = DefaultExecTimeout
	}
	if timeoutSec < 1 || timeoutSec > MaxExecTimeoutSec {
		return ExecOnceResponse{}, validationErr("invalid timeout_seconds %d: must be within 1..%d", timeoutSec, MaxExecTimeoutSec)
	}

	eng, err := p.resolveEngine(ctx)
	if err != nil {
		return ExecOnceResponse{}, err
	}

	if !eng.dryRun {
		if err := p.verifyContainerOwnership(ctx, eng, req.AppID, req.ContainerName); err != nil {
			return ExecOnceResponse{}, err
		}
	}

	start := time.Now()
	if eng.dryRun {
		return ExecOnceResponse{
			AppID:         req.AppID,
			ContainerName: req.ContainerName,
			Engine:        eng.name,
			ExitCode:      0,
			Stdout:        fmt.Sprintf("[dry-run] exec %s ok\n", req.Command[0]),
			DurationMs:    time.Since(start).Milliseconds(),
			DryRun:        true,
		}, nil
	}

	execCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	args := []string{"exec"}
	if req.WorkDir != "" {
		args = append(args, "-w", req.WorkDir)
	}
	if req.User != "" {
		args = append(args, "-u", req.User)
	}
	if len(req.Env) > 0 {
		keys := make([]string, 0, len(req.Env))
		for k := range req.Env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			args = append(args, "-e", k+"="+req.Env[k])
		}
	}
	args = append(args, req.ContainerName)
	args = append(args, req.Command...)

	res, runErr := p.cfg.Runner.Run(execCtx, CommandSpec{
		Binary:   eng.binary,
		Args:     args,
		MaxBytes: MaxExecOutputBytes,
	})
	if runErr != nil && execCtx.Err() != nil {
		return ExecOnceResponse{}, execCtx.Err()
	}
	if runErr != nil && res.ExitCode < 0 {
		return ExecOnceResponse{}, fmt.Errorf("docker exec failed: %w", runErr)
	}

	// Enforce 64 KiB cap even if an injected mock runner returned oversized output.
	stdout, stderr, truncated := capExecOutput(res.Stdout, res.Stderr, res.Truncated, MaxExecOutputBytes)

	return ExecOnceResponse{
		AppID:         req.AppID,
		ContainerName: req.ContainerName,
		Engine:        eng.name,
		ExitCode:      res.ExitCode,
		Stdout:        stdout,
		Stderr:        stderr,
		Truncated:     truncated,
		DurationMs:    time.Since(start).Milliseconds(),
	}, nil
}

func validateLogsRequest(req LogsRequest) (int, error) {
	if err := ValidateAppID(req.AppID); err != nil {
		return 0, err
	}
	if req.ContainerName != "" {
		if err := ValidateContainerName(req.AppID, req.ContainerName); err != nil {
			return 0, err
		}
	}
	expectedProject := "hp_" + req.AppID
	if req.ComposeProject != "" && req.ComposeProject != expectedProject {
		return 0, validationErr("compose_project %q does not match app project %q", req.ComposeProject, expectedProject)
	}
	if req.Service != "" {
		if strings.HasPrefix(req.Service, "-") || !reServiceName.MatchString(req.Service) {
			return 0, validationErr("invalid service name %q", req.Service)
		}
	}
	if req.Since != "" {
		if strings.HasPrefix(req.Since, "-") || !reSafeSince.MatchString(req.Since) {
			return 0, validationErr("invalid since parameter %q", req.Since)
		}
	}
	tail := req.Tail
	if tail == 0 {
		tail = DefaultLogTailLines
	}
	if tail < 1 || tail > MaxLogTailLines {
		return 0, validationErr("invalid tail %d: must be within 1..%d", tail, MaxLogTailLines)
	}
	return tail, nil
}

func (p *Provider) buildLogsArgs(
	ctx context.Context,
	eng engineHandle,
	req LogsRequest,
	tail int,
	follow bool,
) (target string, args []string, workDir string, err error) {
	expectedProject := "hp_" + req.AppID
	composeDir := filepath.Join(p.cfg.AppsRoot, "docker_"+req.AppID, "compose")
	composeFile := filepath.Join(composeDir, "compose.yml")

	useCompose := req.ComposeProject != "" || req.Service != ""
	if !useCompose && req.ContainerName == "" {
		if _, statErr := os.Stat(composeFile); statErr == nil {
			useCompose = true
		}
	}

	if useCompose {
		args = []string{"compose", "-p", expectedProject, "-f", composeFile}
		secFile := filepath.Join(composeDir, "compose.security.yml")
		if _, statErr := os.Stat(secFile); statErr == nil {
			args = append(args, "-f", secFile)
		}
		args = append(args, "logs", "--no-color", "--tail", strconv.Itoa(tail))
		if req.Timestamps {
			args = append(args, "--timestamps")
		}
		if req.Since != "" {
			args = append(args, "--since", req.Since)
		}
		if follow {
			args = append(args, "--follow")
		}
		target = expectedProject
		if req.Service != "" {
			args = append(args, req.Service)
			target = expectedProject + "/" + req.Service
		}
		return target, args, composeDir, nil
	}

	container := req.ContainerName
	if container != "" && !eng.dryRun {
		if err := p.verifyContainerOwnership(ctx, eng, req.AppID, container); err != nil {
			return "", nil, "", err
		}
	}
	if container == "" {
		if eng.dryRun {
			container = "hp_" + req.AppID + "_dryrun"
		} else {
			names, lerr := p.listAppContainerNames(ctx, eng, req.AppID)
			if lerr != nil {
				return "", nil, "", lerr
			}
			if len(names) == 0 {
				return "", nil, "", fmt.Errorf("no managed containers found for app %q", req.AppID)
			}
			container = names[0]
		}
	}

	args = []string{"logs", "--tail", strconv.Itoa(tail)}
	if req.Timestamps {
		args = append(args, "--timestamps")
	}
	if req.Since != "" {
		args = append(args, "--since", req.Since)
	}
	if follow {
		args = append(args, "--follow")
	}
	args = append(args, container)
	return container, args, "", nil
}

func splitLogLines(raw string) []string {
	if raw == "" {
		return []string{}
	}
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	normalized = strings.TrimSuffix(normalized, "\n")
	if normalized == "" {
		return []string{}
	}
	return strings.Split(normalized, "\n")
}

func capExecOutput(stdout, stderr string, alreadyTruncated bool, limit int) (string, string, bool) {
	if len(stdout)+len(stderr) <= limit {
		return stdout, stderr, alreadyTruncated
	}
	if len(stdout) >= limit {
		return stdout[:limit], "", true
	}
	rem := limit - len(stdout)
	if len(stderr) > rem {
		return stdout, stderr[:rem], true
	}
	return stdout, stderr, true
}
