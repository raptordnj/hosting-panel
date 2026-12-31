package docker

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

type engineHandle struct {
	name   string // "docker", "podman", or "dry_run"
	binary string
	dryRun bool
}

// Detect inspects the host for Docker Engine (+ Docker Compose v2) with rootless Podman fallback.
// In DryRunOS mode it returns a deterministic dry_run status without invoking any host binaries.
func (p *Provider) Detect(ctx context.Context, req DetectRequest) (DetectResponse, error) {
	pref := strings.ToLower(strings.TrimSpace(req.PreferredEngine))
	if pref != "" && pref != "docker" && pref != "podman" {
		return DetectResponse{}, validationErr("unsupported preferred_engine %q (allowed: docker, podman)", req.PreferredEngine)
	}

	if p.cfg.DryRunOS {
		return DetectResponse{
			Installed:         true,
			DaemonRunning:     true,
			Engine:            "dry_run",
			BinaryPath:        "/usr/bin/docker",
			ServerVersion:     "27.0.0-dryrun",
			ComposeAvailable:  true,
			ComposeVersion:    "2.29.0-dryrun",
			Rootless:          false,
			CgroupVersion:     "2",
			ContainersRunning: 0,
			ContainersTotal:   0,
			DryRun:            true,
			Message:           "dry-run mode: simulated Docker Engine + Compose v2 ready",
		}, nil
	}

	order := []string{"docker", "podman"}
	if pref == "podman" {
		order = []string{"podman", "docker"}
	}

	var firstInstalled *DetectResponse
	for _, eng := range order {
		resp := p.probeEngine(ctx, eng)
		if resp.Installed && resp.DaemonRunning {
			return resp, nil
		}
		if resp.Installed && firstInstalled == nil {
			cp := resp
			firstInstalled = &cp
		}
	}

	if firstInstalled != nil {
		return *firstInstalled, nil
	}
	return DetectResponse{
		Installed:     false,
		DaemonRunning: false,
		Engine:        "none",
		Message:       "neither docker nor podman was found on PATH",
	}, nil
}

func (p *Provider) resolveEngine(ctx context.Context) (engineHandle, error) {
	if p.cfg.DryRunOS {
		return engineHandle{
			name:   "dry_run",
			binary: "docker",
			dryRun: true,
		}, nil
	}
	det, err := p.Detect(ctx, DetectRequest{})
	if err != nil {
		return engineHandle{}, err
	}
	if !det.Installed || !det.DaemonRunning {
		return engineHandle{}, fmt.Errorf("%w: %s", ErrEngineUnavailable, det.Message)
	}
	bin := det.BinaryPath
	if bin == "" {
		bin = det.Engine
	}
	return engineHandle{
		name:   det.Engine,
		binary: bin,
		dryRun: false,
	}, nil
}

func (p *Provider) probeEngine(ctx context.Context, engine string) DetectResponse {
	binPath, err := p.cfg.Runner.LookPath(engine)
	if err != nil || binPath == "" {
		return DetectResponse{Installed: false, Engine: "none"}
	}

	resp := DetectResponse{
		Installed:  true,
		Engine:     engine,
		BinaryPath: binPath,
	}

	// Probe compose v2 availability.
	if ver, ok := p.probeComposeVersion(ctx, binPath); ok {
		resp.ComposeAvailable = true
		resp.ComposeVersion = ver
	}

	// Probe daemon reachability and runtime details.
	var infoArgs []string
	if engine == "podman" {
		infoArgs = []string{"info", "--format", "json"}
	} else {
		infoArgs = []string{"info", "--format", "{{json .}}"}
	}

	infoRes, infoErr := p.cfg.Runner.Run(ctx, CommandSpec{
		Binary: binPath,
		Args:   infoArgs,
	})
	if infoErr != nil {
		resp.DaemonRunning = false
		detail := strings.TrimSpace(infoRes.Stderr)
		if detail == "" {
			detail = infoErr.Error()
		}
		resp.Message = fmt.Sprintf("%s binary found at %s, but daemon is unreachable: %s", engine, binPath, detail)
		return resp
	}

	resp.DaemonRunning = true
	if engine == "podman" {
		parsePodmanInfoJSON(infoRes.Stdout, &resp)
	} else {
		parseDockerInfoJSON(infoRes.Stdout, &resp)
	}
	if resp.Message == "" {
		resp.Message = fmt.Sprintf("%s %s daemon reachable", engine, resp.ServerVersion)
	}
	return resp
}

func (p *Provider) probeComposeVersion(ctx context.Context, binPath string) (string, bool) {
	res, err := p.cfg.Runner.Run(ctx, CommandSpec{
		Binary: binPath,
		Args:   []string{"compose", "version", "--short"},
	})
	if err == nil {
		ver := strings.TrimSpace(res.Stdout)
		if ver != "" {
			return strings.TrimPrefix(ver, "v"), true
		}
	}
	res, err = p.cfg.Runner.Run(ctx, CommandSpec{
		Binary: binPath,
		Args:   []string{"compose", "version"},
	})
	if err == nil {
		out := strings.TrimSpace(res.Stdout)
		if out != "" {
			fields := strings.Fields(out)
			last := fields[len(fields)-1]
			return strings.TrimPrefix(last, "v"), true
		}
	}
	return "", false
}

type dockerInfoPayload struct {
	ServerVersion     string   `json:"ServerVersion"`
	CgroupVersion     string   `json:"CgroupVersion"`
	ContainersRunning int      `json:"ContainersRunning"`
	Containers        int      `json:"Containers"`
	SecurityOptions   []string `json:"SecurityOptions"`
	Rootless          bool     `json:"Rootless"`
}

func parseDockerInfoJSON(raw string, out *DetectResponse) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return
	}
	var payload dockerInfoPayload
	if err := json.Unmarshal([]byte(trimmed), &payload); err != nil {
		return
	}
	out.ServerVersion = payload.ServerVersion
	out.CgroupVersion = payload.CgroupVersion
	out.ContainersRunning = payload.ContainersRunning
	out.ContainersTotal = payload.Containers
	out.Rootless = payload.Rootless
	if !out.Rootless {
		for _, opt := range payload.SecurityOptions {
			if strings.Contains(strings.ToLower(opt), "rootless") {
				out.Rootless = true
				break
			}
		}
	}
}

type podmanInfoPayload struct {
	Version struct {
		Version string `json:"Version"`
	} `json:"version"`
	Host struct {
		CgroupVersion string `json:"cgroupVersion"`
		Security      struct {
			Rootless bool `json:"rootless"`
		} `json:"security"`
	} `json:"host"`
	Store struct {
		ContainerStore struct {
			Number  int `json:"number"`
			Running int `json:"running"`
		} `json:"containerStore"`
	} `json:"store"`
	// Flat fallback fields in case podman emits Docker-compatible shape.
	ServerVersion     string `json:"ServerVersion"`
	CgroupVersion     string `json:"CgroupVersion"`
	ContainersRunning int    `json:"ContainersRunning"`
	Containers        int    `json:"Containers"`
}

func parsePodmanInfoJSON(raw string, out *DetectResponse) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return
	}
	var payload podmanInfoPayload
	if err := json.Unmarshal([]byte(trimmed), &payload); err != nil {
		return
	}
	out.ServerVersion = payload.Version.Version
	if out.ServerVersion == "" {
		out.ServerVersion = payload.ServerVersion
	}
	out.CgroupVersion = strings.TrimPrefix(strings.ToLower(payload.Host.CgroupVersion), "v")
	if out.CgroupVersion == "" {
		out.CgroupVersion = payload.CgroupVersion
	}
	out.Rootless = payload.Host.Security.Rootless
	out.ContainersRunning = payload.Store.ContainerStore.Running
	out.ContainersTotal = payload.Store.ContainerStore.Number
	if out.ContainersTotal == 0 && payload.Containers > 0 {
		out.ContainersTotal = payload.Containers
	}
	if out.ContainersRunning == 0 && payload.ContainersRunning > 0 {
		out.ContainersRunning = payload.ContainersRunning
	}
}
