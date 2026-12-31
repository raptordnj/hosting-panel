package docker

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Lifecycle executes start, stop, restart, or remove for an app's container or compose stack.
// For `remove`, it tears down the workload, removes the isolated bridge network `hp_net_<app_id>`,
// and removes + reloads the managed Nginx vhost.
func (p *Provider) Lifecycle(ctx context.Context, req LifecycleRequest) (LifecycleResponse, error) {
	if err := ValidateAppID(req.AppID); err != nil {
		return LifecycleResponse{}, err
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	switch action {
	case "start", "stop", "restart", "remove":
	default:
		return LifecycleResponse{}, validationErr("unsupported lifecycle action %q (allowed: start, stop, restart, remove)", req.Action)
	}
	if req.ContainerName != "" {
		if err := ValidateContainerName(req.AppID, req.ContainerName); err != nil {
			return LifecycleResponse{}, err
		}
	}
	expectedProject := "hp_" + req.AppID
	if req.ComposeProject != "" && req.ComposeProject != expectedProject {
		return LifecycleResponse{}, validationErr("compose_project %q does not match app project %q", req.ComposeProject, expectedProject)
	}

	unlock, err := p.flock.Lock(ctx, p.cfg.LockDir, "docker-app-"+req.AppID)
	if err != nil {
		return LifecycleResponse{}, fmt.Errorf("acquire app lock: %w", err)
	}
	defer func() { _ = unlock() }()

	eng, err := p.resolveEngine(ctx)
	if err != nil {
		return LifecycleResponse{}, err
	}

	composeDir := filepath.Join(p.cfg.AppsRoot, "docker_"+req.AppID, "compose")
	composeFile := filepath.Join(composeDir, "compose.yml")
	useCompose := req.IsCompose || req.ComposeProject != ""
	if !useCompose && req.ContainerName == "" {
		if _, statErr := os.Stat(composeFile); statErr == nil {
			useCompose = true
		}
	}

	resp := LifecycleResponse{
		AppID:  req.AppID,
		Action: action,
		Engine: eng.name,
		DryRun: eng.dryRun,
	}

	if useCompose {
		resp.Target = expectedProject
		if !eng.dryRun {
			baseArgs := []string{"compose", "-p", expectedProject, "-f", composeFile}
			secFile := filepath.Join(composeDir, "compose.security.yml")
			if _, statErr := os.Stat(secFile); statErr == nil {
				baseArgs = append(baseArgs, "-f", secFile)
			}
			var args []string
			switch action {
			case "start":
				args = append(baseArgs, "start")
			case "stop":
				args = append(baseArgs, "stop")
			case "restart":
				args = append(baseArgs, "restart")
			case "remove":
				args = append(baseArgs, "down", "--remove-orphans")
				if req.RemoveVolumes {
					args = append(args, "-v")
				}
			}
			res, runErr := p.cfg.Runner.Run(ctx, CommandSpec{
				Binary: eng.binary,
				Args:   args,
				Dir:    composeDir,
			})
			if runErr != nil {
				detail := strings.TrimSpace(res.Stderr)
				if detail != "" {
					return resp, fmt.Errorf("compose %s failed (%s): %w", action, detail, runErr)
				}
				return resp, fmt.Errorf("compose %s failed: %w", action, runErr)
			}
		}
	} else {
		targets := []string{}
		if req.ContainerName != "" {
			if !eng.dryRun {
				if err := p.verifyContainerOwnership(ctx, eng, req.AppID, req.ContainerName); err != nil {
					return resp, err
				}
			}
			targets = append(targets, req.ContainerName)
		} else if !eng.dryRun {
			found, ferr := p.listAppContainerNames(ctx, eng, req.AppID)
			if ferr != nil {
				return resp, ferr
			}
			targets = found
		} else {
			targets = append(targets, "hp_"+req.AppID+"_dryrun")
		}
		if len(targets) == 0 && action != "remove" {
			return resp, fmt.Errorf("no managed containers found for app %q", req.AppID)
		}
		resp.Target = strings.Join(targets, ",")
		if !eng.dryRun {
			for _, name := range targets {
				switch action {
				case "start":
					if res, err := p.cfg.Runner.Run(ctx, CommandSpec{Binary: eng.binary, Args: []string{"start", name}}); err != nil {
						return resp, formatCmdErr("start "+name, res, err)
					}
				case "stop":
					if res, err := p.cfg.Runner.Run(ctx, CommandSpec{Binary: eng.binary, Args: []string{"stop", "-t", "10", name}}); err != nil {
						return resp, formatCmdErr("stop "+name, res, err)
					}
				case "restart":
					if res, err := p.cfg.Runner.Run(ctx, CommandSpec{Binary: eng.binary, Args: []string{"restart", "-t", "10", name}}); err != nil {
						return resp, formatCmdErr("restart "+name, res, err)
					}
				case "remove":
					_, _ = p.cfg.Runner.Run(ctx, CommandSpec{Binary: eng.binary, Args: []string{"stop", "-t", "10", name}})
					if res, err := p.cfg.Runner.Run(ctx, CommandSpec{Binary: eng.binary, Args: []string{"rm", "-f", name}}); err != nil {
						return resp, formatCmdErr("rm "+name, res, err)
					}
				}
			}
		}
	}

	switch action {
	case "start", "restart":
		resp.State = "running"
	case "stop":
		resp.State = "stopped"
	case "remove":
		resp.State = "removed"
		netName := "hp_net_" + req.AppID
		if eng.dryRun {
			resp.NetworkRemoved = true
		} else {
			if _, nerr := p.cfg.Runner.Run(ctx, CommandSpec{
				Binary: eng.binary,
				Args:   []string{"network", "rm", netName},
			}); nerr == nil {
				resp.NetworkRemoved = true
			}
		}
		_, removed, nerr := RemoveDockerNginxVhost(ctx, p.cfg, req.AppID)
		if nerr != nil {
			return resp, nerr
		}
		resp.NginxRemoved = removed
	}

	resp.Message = fmt.Sprintf("lifecycle %s completed for %s", action, req.AppID)
	return resp, nil
}

// Inspect returns state, health, restart count, ports, and image digest for an app's containers.
func (p *Provider) Inspect(ctx context.Context, req InspectRequest) (InspectResponse, error) {
	if err := ValidateAppID(req.AppID); err != nil {
		return InspectResponse{}, err
	}
	if req.ContainerName != "" {
		if err := ValidateContainerName(req.AppID, req.ContainerName); err != nil {
			return InspectResponse{}, err
		}
	}
	expectedProject := "hp_" + req.AppID
	if req.ComposeProject != "" && req.ComposeProject != expectedProject {
		return InspectResponse{}, validationErr("compose_project %q does not match app project %q", req.ComposeProject, expectedProject)
	}

	eng, err := p.resolveEngine(ctx)
	if err != nil {
		return InspectResponse{}, err
	}

	if eng.dryRun {
		name := req.ContainerName
		if name == "" {
			name = "hp_" + req.AppID + "_dryrun"
		}
		return InspectResponse{
			AppID:  req.AppID,
			Engine: eng.name,
			DryRun: true,
			Containers: []ContainerInfo{{
				ID:           "dryrun-" + name,
				Name:         name,
				Image:        "dryrun:latest",
				State:        "running",
				Status:       "Up (dry-run)",
				Health:       "healthy",
				Running:      true,
				RestartCount: 0,
				Labels:       map[string]string{"hp.managed": "true", "hp.app_id": req.AppID},
			}},
		}, nil
	}

	targets, err := p.resolveTargetContainers(ctx, eng, req.AppID, req.ContainerName, req.ComposeProject)
	if err != nil {
		return InspectResponse{}, err
	}
	if len(targets) == 0 {
		return InspectResponse{
			AppID:      req.AppID,
			Engine:     eng.name,
			Containers: []ContainerInfo{},
		}, nil
	}

	args := append([]string{"inspect"}, targets...)
	res, err := p.cfg.Runner.Run(ctx, CommandSpec{Binary: eng.binary, Args: args})
	if err != nil {
		return InspectResponse{}, formatCmdErr("inspect", res, err)
	}

	containers, err := parseInspectJSON(res.Stdout)
	if err != nil {
		return InspectResponse{}, err
	}
	owned := make([]ContainerInfo, 0, len(containers))
	for _, c := range containers {
		if !isOwnedByApp(c.Labels, req.AppID) {
			if req.ContainerName != "" {
				return InspectResponse{}, fmt.Errorf("%w: container %q is not owned by app %q", ErrOwnershipDenied, req.ContainerName, req.AppID)
			}
			continue
		}
		owned = append(owned, c)
	}
	if req.ContainerName != "" && len(owned) == 0 {
		return InspectResponse{}, fmt.Errorf("%w: container %q is not owned by app %q", ErrOwnershipDenied, req.ContainerName, req.AppID)
	}
	return InspectResponse{
		AppID:      req.AppID,
		Engine:     eng.name,
		Containers: owned,
	}, nil
}

// Stats fetches real-time CPU %, memory usage/limit bytes, network IO, and PIDs via `stats --no-stream --format json`.
func (p *Provider) Stats(ctx context.Context, req StatsRequest) (StatsResponse, error) {
	if err := ValidateAppID(req.AppID); err != nil {
		return StatsResponse{}, err
	}
	if req.ContainerName != "" {
		if err := ValidateContainerName(req.AppID, req.ContainerName); err != nil {
			return StatsResponse{}, err
		}
	}
	expectedProject := "hp_" + req.AppID
	if req.ComposeProject != "" && req.ComposeProject != expectedProject {
		return StatsResponse{}, validationErr("compose_project %q does not match app project %q", req.ComposeProject, expectedProject)
	}

	eng, err := p.resolveEngine(ctx)
	if err != nil {
		return StatsResponse{}, err
	}

	if eng.dryRun {
		name := req.ContainerName
		if name == "" {
			name = "hp_" + req.AppID + "_dryrun"
		}
		return StatsResponse{
			AppID:  req.AppID,
			Engine: eng.name,
			DryRun: true,
			Stats: []ContainerStats{{
				ContainerID:      "dryrun-" + name,
				Name:             name,
				CPUPercent:       0.5,
				MemoryUsageBytes: 32 * 1024 * 1024,
				MemoryLimitBytes: 512 * 1024 * 1024,
				MemoryPercent:    6.25,
				PIDs:             8,
			}},
		}, nil
	}

	if req.ContainerName != "" {
		if err := p.verifyContainerOwnership(ctx, eng, req.AppID, req.ContainerName); err != nil {
			return StatsResponse{}, err
		}
	}
	targets, err := p.resolveTargetContainers(ctx, eng, req.AppID, req.ContainerName, req.ComposeProject)
	if err != nil {
		return StatsResponse{}, err
	}
	if len(targets) == 0 {
		return StatsResponse{
			AppID:  req.AppID,
			Engine: eng.name,
			Stats:  []ContainerStats{},
		}, nil
	}

	args := append([]string{"stats", "--no-stream", "--format", "json"}, targets...)
	res, err := p.cfg.Runner.Run(ctx, CommandSpec{Binary: eng.binary, Args: args})
	if err != nil {
		return StatsResponse{}, formatCmdErr("stats", res, err)
	}

	stats, err := parseStatsOutput(res.Stdout)
	if err != nil {
		return StatsResponse{}, err
	}
	return StatsResponse{
		AppID:  req.AppID,
		Engine: eng.name,
		Stats:  stats,
	}, nil
}

// Volumes lists, prunes, or removes Docker volumes strictly scoped to `hp_<app_id>_*`.
func (p *Provider) Volumes(ctx context.Context, req VolumesRequest) (VolumesResponse, error) {
	if err := ValidateAppID(req.AppID); err != nil {
		return VolumesResponse{}, err
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = "list"
	}
	switch action {
	case "list", "prune", "remove":
	default:
		return VolumesResponse{}, validationErr("unsupported volumes action %q (allowed: list, prune, remove)", req.Action)
	}

	if action == "remove" {
		if err := validateScopedVolumeName(req.AppID, req.VolumeName); err != nil {
			return VolumesResponse{}, err
		}
	}

	eng, err := p.resolveEngine(ctx)
	if err != nil {
		return VolumesResponse{}, err
	}

	resp := VolumesResponse{
		AppID:  req.AppID,
		Action: action,
		Engine: eng.name,
		DryRun: eng.dryRun,
	}

	if eng.dryRun {
		switch action {
		case "list":
			resp.Volumes = []VolumeInfo{}
		case "prune":
			resp.Removed = []string{}
		case "remove":
			resp.Removed = []string{req.VolumeName}
		}
		return resp, nil
	}

	switch action {
	case "list":
		vols, err := p.listScopedVolumes(ctx, eng, req.AppID)
		if err != nil {
			return resp, err
		}
		resp.Volumes = vols
		return resp, nil

	case "remove":
		res, err := p.cfg.Runner.Run(ctx, CommandSpec{
			Binary: eng.binary,
			Args:   []string{"volume", "rm", req.VolumeName},
		})
		if err != nil {
			return resp, formatCmdErr("volume rm "+req.VolumeName, res, err)
		}
		resp.Removed = []string{req.VolumeName}
		return resp, nil

	case "prune":
		// NEVER execute unscoped `docker volume prune` across tenants:
		// list strictly matching `hp_<app_id>_<suffix>` volumes and remove only unused ones.
		vols, err := p.listScopedVolumes(ctx, eng, req.AppID)
		if err != nil {
			return resp, err
		}
		removed := make([]string, 0)
		for _, v := range vols {
			if err := validateScopedVolumeName(req.AppID, v.Name); err != nil {
				continue
			}
			// `docker volume rm` safely fails if the volume is currently mounted by a container.
			if _, rmErr := p.cfg.Runner.Run(ctx, CommandSpec{
				Binary: eng.binary,
				Args:   []string{"volume", "rm", v.Name},
			}); rmErr == nil {
				removed = append(removed, v.Name)
			}
		}
		resp.Removed = removed
		return resp, nil
	}

	return resp, nil
}

func validateScopedVolumeName(appID, volName string) error {
	prefix := "hp_" + appID + "_"
	if volName == "" || strings.HasPrefix(volName, "-") || !strings.HasPrefix(volName, prefix) {
		return validationErr("volume_name %q must strictly match prefix %q", volName, prefix)
	}
	suffix := strings.TrimPrefix(volName, prefix)
	if !reVolumeSuffix.MatchString(suffix) {
		return validationErr("invalid volume_name %q: suffix %q must match ^[a-z0-9][a-z0-9-]{0,47}$ (no underscores)", volName, suffix)
	}
	return nil
}

func (p *Provider) listScopedVolumes(ctx context.Context, eng engineHandle, appID string) ([]VolumeInfo, error) {
	prefix := "hp_" + appID + "_"
	res, err := p.cfg.Runner.Run(ctx, CommandSpec{
		Binary: eng.binary,
		Args:   []string{"volume", "ls", "--filter", "name=^" + prefix, "--format", "json"},
	})
	if err != nil {
		return nil, formatCmdErr("volume ls", res, err)
	}
	raw := strings.TrimSpace(res.Stdout)
	if raw == "" {
		return []VolumeInfo{}, nil
	}

	type rawVol struct {
		Name       string `json:"Name"`
		Driver     string `json:"Driver"`
		Mountpoint string `json:"Mountpoint"`
		Labels     any    `json:"Labels"`
	}

	var parsed []rawVol
	if strings.HasPrefix(raw, "[") {
		if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
			return nil, fmt.Errorf("parse volume list JSON array: %w", err)
		}
	} else {
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var item rawVol
			if err := json.Unmarshal([]byte(line), &item); err != nil {
				return nil, fmt.Errorf("parse volume list NDJSON: %w", err)
			}
			parsed = append(parsed, item)
		}
	}

	out := make([]VolumeInfo, 0, len(parsed))
	for _, item := range parsed {
		// Defense-in-depth collision-free suffix validation in Go regardless of engine regex semantics.
		if err := validateScopedVolumeName(appID, item.Name); err != nil {
			continue
		}
		out = append(out, VolumeInfo{
			Name:       item.Name,
			Driver:     item.Driver,
			Mountpoint: item.Mountpoint,
			Labels:     parseLabelsAny(item.Labels),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func isOwnedByApp(labels map[string]string, appID string) bool {
	if len(labels) == 0 {
		return false
	}
	if labels["hp.managed"] == "true" && labels["hp.app_id"] == appID {
		return true
	}
	if labels["com.docker.compose.project"] == "hp_"+appID {
		return true
	}
	return false
}

// verifyContainerOwnership inspects containerName fail-closed and verifies that its Docker
// labels prove ownership by appID (either managed single-container labels or compose project label).
func (p *Provider) verifyContainerOwnership(ctx context.Context, eng engineHandle, appID, containerName string) error {
	if eng.dryRun {
		return nil
	}
	res, err := p.cfg.Runner.Run(ctx, CommandSpec{
		Binary: eng.binary,
		Args:   []string{"inspect", containerName},
	})
	if err != nil {
		return fmt.Errorf("%w: container %q could not be verified for app %q (%v)", ErrOwnershipDenied, containerName, appID, err)
	}
	containers, perr := parseInspectJSON(res.Stdout)
	if perr != nil || len(containers) != 1 || !isOwnedByApp(containers[0].Labels, appID) {
		return fmt.Errorf("%w: container %q does not have verified ownership labels for app %q", ErrOwnershipDenied, containerName, appID)
	}
	return nil
}

func (p *Provider) resolveTargetContainers(ctx context.Context, eng engineHandle, appID, containerName, composeProject string) ([]string, error) {
	if containerName != "" {
		return []string{containerName}, nil
	}
	if composeProject != "" {
		res, err := p.cfg.Runner.Run(ctx, CommandSpec{
			Binary: eng.binary,
			Args:   []string{"ps", "-a", "--filter", "label=com.docker.compose.project=" + composeProject, "--format", "{{.Names}}"},
		})
		if err != nil {
			return nil, formatCmdErr("ps compose project", res, err)
		}
		return splitNonEmptyLines(res.Stdout), nil
	}
	return p.listAppContainerNames(ctx, eng, appID)
}

func (p *Provider) listAppContainerNames(ctx context.Context, eng engineHandle, appID string) ([]string, error) {
	res, err := p.cfg.Runner.Run(ctx, CommandSpec{
		Binary: eng.binary,
		Args:   []string{"ps", "-a", "--filter", "label=hp.app_id=" + appID, "--format", "{{.Names}}"},
	})
	if err != nil {
		return nil, formatCmdErr("ps app containers", res, err)
	}
	names := splitNonEmptyLines(res.Stdout)
	if len(names) > 0 {
		return names, nil
	}
	// Also check compose project containers for this app.
	res2, err2 := p.cfg.Runner.Run(ctx, CommandSpec{
		Binary: eng.binary,
		Args:   []string{"ps", "-a", "--filter", "label=com.docker.compose.project=hp_" + appID, "--format", "{{.Names}}"},
	})
	if err2 != nil {
		return nil, nil
	}
	return splitNonEmptyLines(res2.Stdout), nil
}

func parseInspectJSON(raw string) ([]ContainerInfo, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []ContainerInfo{}, nil
	}
	var items []struct {
		ID           string `json:"Id"`
		Name         string `json:"Name"`
		Image        string `json:"Image"`
		RestartCount int    `json:"RestartCount"`
		State        struct {
			Status    string `json:"Status"`
			Running   bool   `json:"Running"`
			StartedAt string `json:"StartedAt"`
			Health    *struct {
				Status string `json:"Status"`
			} `json:"Health"`
		} `json:"State"`
		Config struct {
			Image  string            `json:"Image"`
			Labels map[string]string `json:"Labels"`
		} `json:"Config"`
		NetworkSettings struct {
			Ports map[string][]struct {
				HostIP   string `json:"HostIp"`
				HostPort string `json:"HostPort"`
			} `json:"Ports"`
		} `json:"NetworkSettings"`
	}
	if err := json.Unmarshal([]byte(trimmed), &items); err != nil {
		return nil, fmt.Errorf("parse inspect JSON: %w", err)
	}

	out := make([]ContainerInfo, 0, len(items))
	for _, it := range items {
		ports := make([]string, 0)
		for cport, bindings := range it.NetworkSettings.Ports {
			if len(bindings) == 0 {
				ports = append(ports, cport)
				continue
			}
			for _, b := range bindings {
				host := b.HostIP
				if host == "" {
					host = "0.0.0.0"
				}
				ports = append(ports, fmt.Sprintf("%s:%s->%s", host, b.HostPort, cport))
			}
		}
		sort.Strings(ports)

		health := ""
		if it.State.Health != nil {
			health = it.State.Health.Status
		}
		out = append(out, ContainerInfo{
			ID:           it.ID,
			Name:         strings.TrimPrefix(it.Name, "/"),
			Image:        it.Config.Image,
			ImageDigest:  it.Image,
			State:        it.State.Status,
			Status:       it.State.Status,
			Health:       health,
			Running:      it.State.Running,
			RestartCount: it.RestartCount,
			StartedAt:    it.State.StartedAt,
			Ports:        ports,
			Labels:       it.Config.Labels,
		})
	}
	return out, nil
}

func parseStatsOutput(raw string) ([]ContainerStats, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []ContainerStats{}, nil
	}
	type rawStat struct {
		ID       string `json:"ID"`
		Container string `json:"Container"`
		Name     string `json:"Name"`
		CPUPerc  string `json:"CPUPerc"`
		MemUsage string `json:"MemUsage"`
		MemPerc  string `json:"MemPerc"`
		NetIO    string `json:"NetIO"`
		BlockIO  string `json:"BlockIO"`
		PIDs     string `json:"PIDs"`
	}

	var records []rawStat
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal([]byte(trimmed), &records); err != nil {
			return nil, fmt.Errorf("parse stats JSON array: %w", err)
		}
	} else {
		for _, line := range strings.Split(trimmed, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var r rawStat
			if err := json.Unmarshal([]byte(line), &r); err != nil {
				return nil, fmt.Errorf("parse stats NDJSON: %w", err)
			}
			records = append(records, r)
		}
	}

	out := make([]ContainerStats, 0, len(records))
	for _, r := range records {
		id := r.ID
		if id == "" {
			id = r.Container
		}
		memUsed, memLimit := parsePairBytes(r.MemUsage)
		netRx, netTx := parsePairBytes(r.NetIO)
		blkRead, blkWrite := parsePairBytes(r.BlockIO)
		pids, _ := strconv.Atoi(strings.TrimSpace(r.PIDs))
		out = append(out, ContainerStats{
			ContainerID:      id,
			Name:             strings.TrimPrefix(r.Name, "/"),
			CPUPercent:       parsePercent(r.CPUPerc),
			MemoryUsageBytes: memUsed,
			MemoryLimitBytes: memLimit,
			MemoryPercent:    parsePercent(r.MemPerc),
			NetRxBytes:       netRx,
			NetTxBytes:       netTx,
			BlockReadBytes:   blkRead,
			BlockWriteBytes:  blkWrite,
			PIDs:             pids,
		})
	}
	return out, nil
}

func parsePercent(s string) float64 {
	v := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), "%"))
	if v == "" || v == "--" {
		return 0
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return 0
	}
	return f
}

func parsePairBytes(s string) (uint64, uint64) {
	parts := strings.SplitN(s, "/", 2)
	if len(parts) != 2 {
		return parseHumanBytes(s), 0
	}
	return parseHumanBytes(parts[0]), parseHumanBytes(parts[1])
}

func parseHumanBytes(raw string) uint64 {
	s := strings.TrimSpace(raw)
	if s == "" || s == "--" {
		return 0
	}
	// Separate leading numeric prefix from unit suffix.
	i := 0
	for i < len(s) && ((s[i] >= '0' && s[i] <= '9') || s[i] == '.') {
		i++
	}
	if i == 0 {
		return 0
	}
	val, err := strconv.ParseFloat(s[:i], 64)
	if err != nil || val < 0 {
		return 0
	}
	unit := strings.TrimSpace(s[i:])
	var mult float64 = 1
	switch unit {
	case "", "B", "b":
		mult = 1
	case "kB", "KB":
		mult = 1000
	case "KiB":
		mult = 1024
	case "MB":
		mult = 1000 * 1000
	case "MiB":
		mult = 1024 * 1024
	case "GB":
		mult = 1000 * 1000 * 1000
	case "GiB":
		mult = 1024 * 1024 * 1024
	case "TB":
		mult = 1000 * 1000 * 1000 * 1000
	case "TiB":
		mult = 1024 * 1024 * 1024 * 1024
	default:
		switch strings.ToLower(unit) {
		case "k", "kb":
			mult = 1000
		case "kib":
			mult = 1024
		case "m", "mb":
			mult = 1000 * 1000
		case "mib":
			mult = 1024 * 1024
		case "g", "gb":
			mult = 1000 * 1000 * 1000
		case "gib":
			mult = 1024 * 1024 * 1024
		}
	}
	return uint64(val * mult)
}

func parseLabelsAny(v any) map[string]string {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]string, len(t))
		for k, val := range t {
			out[k] = fmt.Sprint(val)
		}
		return out
	case string:
		if strings.TrimSpace(t) == "" {
			return nil
		}
		out := make(map[string]string)
		for _, pair := range strings.Split(t, ",") {
			if k, val, ok := strings.Cut(pair, "="); ok {
				out[strings.TrimSpace(k)] = strings.TrimSpace(val)
			}
		}
		return out
	default:
		return nil
	}
}

func splitNonEmptyLines(s string) []string {
	rawLines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	out := make([]string, 0, len(rawLines))
	for _, line := range rawLines {
		t := strings.TrimSpace(line)
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}

func formatCmdErr(op string, res CommandResult, err error) error {
	detail := strings.TrimSpace(res.Stderr)
	if detail != "" {
		return fmt.Errorf("%s failed (%s): %w", op, detail, err)
	}
	return fmt.Errorf("%s failed: %w", op, err)
}
