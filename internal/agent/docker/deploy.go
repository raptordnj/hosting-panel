package docker

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// DeployImage pulls (using ephemeral 0700 DOCKER_CONFIG when RegistryAuth is supplied),
// creates an isolated bridge network, runs a hardened blue/green candidate container,
// probes readiness, stages & reloads Nginx, and cleanly retires the previous container.
// On readiness failure, the candidate is removed and the previous container + Nginx stay untouched.
func (p *Provider) DeployImage(ctx context.Context, req DeployImageRequest) (DeployResponse, error) {
	if err := ValidateAppID(req.AppID); err != nil {
		return DeployResponse{}, err
	}
	if err := ValidateReleaseID(req.ReleaseID); err != nil {
		return DeployResponse{}, err
	}
	if err := ValidateImageRef(req.Image); err != nil {
		return DeployResponse{}, err
	}

	unlock, err := p.flock.Lock(ctx, p.cfg.LockDir, "docker-app-"+req.AppID)
	if err != nil {
		return DeployResponse{}, fmt.Errorf("acquire app lock: %w", err)
	}
	defer func() { _ = unlock() }()

	return p.deployImageLocked(ctx, req, false)
}

// DeployDockerfile shallow-clones a validated Git repository, builds a resource-capped
// container image, and deploys it through the exact same hardened blue/green pipeline.
func (p *Provider) DeployDockerfile(ctx context.Context, req DeployDockerfileRequest) (DeployResponse, error) {
	if err := ValidateAppID(req.AppID); err != nil {
		return DeployResponse{}, err
	}
	if err := ValidateReleaseID(req.ReleaseID); err != nil {
		return DeployResponse{}, err
	}
	if err := ValidateGitURL(req.GitURL); err != nil {
		return DeployResponse{}, err
	}
	if err := ValidateGitRef(req.GitRef); err != nil {
		return DeployResponse{}, err
	}
	dockerfileRel := strings.TrimSpace(req.DockerfilePath)
	if dockerfileRel == "" {
		dockerfileRel = "Dockerfile"
	}
	if err := ValidateRelativeBuildPath(dockerfileRel, "dockerfile_path"); err != nil {
		return DeployResponse{}, err
	}
	contextRel := strings.TrimSpace(req.ContextDir)
	if contextRel == "" {
		contextRel = "."
	}
	if err := ValidateRelativeBuildPath(contextRel, "context_dir"); err != nil {
		return DeployResponse{}, err
	}
	if err := ValidateEnvMap(req.BuildArgs); err != nil {
		return DeployResponse{}, err
	}
	limits, err := NormalizeResourceLimits(req.Limits)
	if err != nil {
		return DeployResponse{}, err
	}
	if err := ValidateRegistryAuth(req.RegistryAuth); err != nil {
		return DeployResponse{}, err
	}

	unlock, err := p.flock.Lock(ctx, p.cfg.LockDir, "docker-app-"+req.AppID)
	if err != nil {
		return DeployResponse{}, fmt.Errorf("acquire app lock: %w", err)
	}
	defer func() { _ = unlock() }()

	eng, err := p.resolveEngine(ctx)
	if err != nil {
		return DeployResponse{}, err
	}

	buildParent := filepath.Join(p.cfg.AppsRoot, "docker_"+req.AppID, "build")
	buildDir := filepath.Join(buildParent, req.ReleaseID)
	if !pathWithinRoot(filepath.Clean(buildDir), filepath.Clean(buildParent)) {
		return DeployResponse{}, validationErr("build_dir escapes app build root")
	}
	if err := os.MkdirAll(buildParent, 0o750); err != nil {
		return DeployResponse{}, fmt.Errorf("create build parent dir: %w", err)
	}
	_ = os.RemoveAll(buildDir)

	imageTag := fmt.Sprintf("hp_img_%s:%s", req.AppID, ShortReleaseID(req.ReleaseID))
	if err := ValidateImageRef(imageTag); err != nil {
		return DeployResponse{}, err
	}

	if eng.dryRun {
		if err := os.MkdirAll(buildDir, 0o750); err != nil {
			return DeployResponse{}, fmt.Errorf("create dry-run build dir: %w", err)
		}
	} else {
		cloneArgs := []string{"clone", "--depth", "1"}
		if req.GitRef != "" {
			cloneArgs = append(cloneArgs, "--branch", req.GitRef)
		}
		cloneArgs = append(cloneArgs, "--", req.GitURL, buildDir)

		res, runErr := p.cfg.Runner.Run(ctx, CommandSpec{
			Binary: "git",
			Args:   cloneArgs,
			Env: []string{
				"GIT_TERMINAL_PROMPT=0",
				"GIT_ALLOW_PROTOCOL=https:ssh",
			},
		})
		if runErr != nil {
			gitSecrets := extractGitURLSecrets(req.GitURL)
			detail := redactSecrets(strings.TrimSpace(res.Stderr), gitSecrets...)
			errMsg := redactSecrets(runErr.Error(), gitSecrets...)
			if detail != "" {
				return DeployResponse{}, fmt.Errorf("git clone failed (%s): %s", detail, errMsg)
			}
			return DeployResponse{}, fmt.Errorf("git clone failed: %s", errMsg)
		}

		resolvedBuildDir, err := resolvePathFailClosed(filepath.Clean(buildDir))
		if err != nil {
			return DeployResponse{}, fmt.Errorf("resolve build dir: %w", err)
		}
		dockerfileFull := filepath.Clean(filepath.Join(buildDir, dockerfileRel))
		contextFull := filepath.Clean(filepath.Join(buildDir, contextRel))

		resolvedDockerfile, err := resolvePathFailClosed(dockerfileFull)
		if err != nil || !pathWithinRoot(resolvedDockerfile, resolvedBuildDir) {
			return DeployResponse{}, validationErr("dockerfile_path %q escapes cloned build directory", dockerfileRel)
		}
		resolvedContext, err := resolvePathFailClosed(contextFull)
		if err != nil || !pathWithinRoot(resolvedContext, resolvedBuildDir) {
			return DeployResponse{}, validationErr("context_dir %q escapes cloned build directory", contextRel)
		}

		const buildCPUPeriod = 100000
		buildCPUQuota := int(math.Round(limits.CPUs * float64(buildCPUPeriod)))
		if buildCPUQuota < 10000 {
			buildCPUQuota = 10000
		}
		buildArgs := []string{
			"build",
			fmt.Sprintf("--memory=%dm", limits.MemoryMB),
			fmt.Sprintf("--cpu-period=%d", buildCPUPeriod),
			fmt.Sprintf("--cpu-quota=%d", buildCPUQuota),
			"-t", imageTag,
			"-f", dockerfileFull,
		}
		if len(req.BuildArgs) > 0 {
			keys := make([]string, 0, len(req.BuildArgs))
			for k := range req.BuildArgs {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				buildArgs = append(buildArgs, "--build-arg", k+"="+req.BuildArgs[k])
			}
		}
		buildArgs = append(buildArgs, contextFull)

		authSecrets := extractRegistryAuthSecrets(req.RegistryAuth)
		var buildErr error
		if req.RegistryAuth != nil {
			buildErr = withEphemeralDockerConfig(req.RegistryAuth, func(cfgDir string) error {
				res, err := p.cfg.Runner.Run(ctx, CommandSpec{
					Binary: eng.binary,
					Args:   buildArgs,
					Env:    []string{"DOCKER_CONFIG=" + cfgDir},
				})
				if err != nil {
					detail := redactSecrets(strings.TrimSpace(res.Stderr), authSecrets...)
					errMsg := redactSecrets(err.Error(), authSecrets...)
					if detail != "" {
						return fmt.Errorf("docker build failed (%s): %s", detail, errMsg)
					}
					return fmt.Errorf("docker build failed: %s", errMsg)
				}
				return nil
			})
		} else {
			res, err := p.cfg.Runner.Run(ctx, CommandSpec{
				Binary: eng.binary,
				Args:   buildArgs,
			})
			if err != nil {
				detail := strings.TrimSpace(res.Stderr)
				if detail != "" {
					buildErr = fmt.Errorf("docker build failed (%s): %w", detail, err)
				} else {
					buildErr = fmt.Errorf("docker build failed: %w", err)
				}
			}
		}
		if buildErr != nil {
			return DeployResponse{}, buildErr
		}
	}

	resp, err := p.deployImageLocked(ctx, DeployImageRequest{
		AppID:                 req.AppID,
		ReleaseID:             req.ReleaseID,
		Image:                 imageTag,
		ContainerPort:         req.ContainerPort,
		HostPort:              req.HostPort,
		Domain:                req.Domain,
		TLS:                   req.TLS,
		Env:                   req.Env,
		Volumes:               req.Volumes,
		Limits:                limits,
		Command:               req.Command,
		HealthPath:            req.HealthPath,
		Probe:                 req.Probe,
		PreviousContainerName: req.PreviousContainerName,
		ClientMaxBodyMB:       req.ClientMaxBodyMB,
	}, true)
	resp.BuildDir = buildDir
	return resp, err
}

// DeployCompose validates Compose YAML fail-closed, writes compose.yml + 0640 .env,
// starts the scoped project `hp_<app_id>`, verifies primary port readiness, and updates Nginx.
func (p *Provider) DeployCompose(ctx context.Context, req DeployComposeRequest) (DeployResponse, error) {
	if err := ValidateAppID(req.AppID); err != nil {
		return DeployResponse{}, err
	}
	if err := ValidateReleaseID(req.ReleaseID); err != nil {
		return DeployResponse{}, err
	}
	if err := ValidateEnvMap(req.Env); err != nil {
		return DeployResponse{}, err
	}
	if err := ValidateRegistryAuth(req.RegistryAuth); err != nil {
		return DeployResponse{}, err
	}
	if req.PrimaryHostPort != 0 {
		if err := ValidatePort(req.PrimaryHostPort, true); err != nil {
			return DeployResponse{}, err
		}
	}
	if req.Domain != "" {
		if err := ValidateDomain(req.Domain); err != nil {
			return DeployResponse{}, err
		}
	}
	if err := ValidateHealthPath(req.HealthPath); err != nil {
		return DeployResponse{}, err
	}
	if req.Probe != nil {
		if err := ValidateHealthPath(req.Probe.Path); err != nil {
			return DeployResponse{}, err
		}
		if err := ValidateLoopbackProbeURL(req.Probe.ProbeURL); err != nil {
			return DeployResponse{}, err
		}
	}

	validation := ValidateComposeYAML(req.ComposeYAML)
	if !validation.Valid {
		return DeployResponse{}, validationErr("compose security validation failed: %s", strings.Join(validation.Violations, "; "))
	}

	// Pre-validate Nginx vhost & TLS configuration fail-closed BEFORE running `docker compose up`.
	var renderedVhost string
	if req.Domain != "" && req.PrimaryHostPort > 0 {
		var verr error
		renderedVhost, verr = RenderDockerNginxVhost(NginxVhostSpec{
			AppID:           req.AppID,
			Domain:          req.Domain,
			HostPort:        req.PrimaryHostPort,
			ClientMaxBodyMB: req.ClientMaxBodyMB,
			TLS:             req.TLS,
		})
		if verr != nil {
			return DeployResponse{}, verr
		}
	} else if req.TLS != nil && req.TLS.Enabled {
		if err := validateNginxTLSPath(req.TLS.CertPath, "tls.cert_path"); err != nil {
			return DeployResponse{}, err
		}
		if err := validateNginxTLSPath(req.TLS.KeyPath, "tls.key_path"); err != nil {
			return DeployResponse{}, err
		}
	}

	unlock, err := p.flock.Lock(ctx, p.cfg.LockDir, "docker-app-"+req.AppID)
	if err != nil {
		return DeployResponse{}, fmt.Errorf("acquire app lock: %w", err)
	}
	defer func() { _ = unlock() }()

	eng, err := p.resolveEngine(ctx)
	if err != nil {
		return DeployResponse{}, err
	}

	composeDir := filepath.Join(p.cfg.AppsRoot, "docker_"+req.AppID, "compose")
	if err := os.MkdirAll(composeDir, 0o750); err != nil {
		return DeployResponse{}, fmt.Errorf("create compose dir: %w", err)
	}
	composePath := filepath.Join(composeDir, "compose.yml")
	if err := writeFileAtomic(composePath, []byte(req.ComposeYAML), 0o640); err != nil {
		return DeployResponse{}, fmt.Errorf("write compose.yml: %w", err)
	}
	securityOverridePath := filepath.Join(composeDir, "compose.security.yml")
	securityOverrideYAML := renderComposeSecurityOverride(validation.Services)
	if err := writeFileAtomic(securityOverridePath, []byte(securityOverrideYAML), 0o640); err != nil {
		return DeployResponse{}, fmt.Errorf("write compose.security.yml: %w", err)
	}
	envPath := filepath.Join(composeDir, ".env")
	if err := writeEnvFileAtomic(envPath, req.Env); err != nil {
		return DeployResponse{}, fmt.Errorf("write compose .env: %w", err)
	}

	project := "hp_" + req.AppID
	if !eng.dryRun {
		upArgs := []string{"compose", "-p", project, "-f", composePath, "-f", securityOverridePath, "up", "-d", "--remove-orphans"}
		authSecrets := extractRegistryAuthSecrets(req.RegistryAuth)
		var upErr error
		if req.RegistryAuth != nil {
			upErr = withEphemeralDockerConfig(req.RegistryAuth, func(cfgDir string) error {
				res, err := p.cfg.Runner.Run(ctx, CommandSpec{
					Binary: eng.binary,
					Args:   upArgs,
					Dir:    composeDir,
					Env:    []string{"DOCKER_CONFIG=" + cfgDir},
				})
				if err != nil {
					detail := redactSecrets(strings.TrimSpace(res.Stderr), authSecrets...)
					errMsg := redactSecrets(err.Error(), authSecrets...)
					if detail != "" {
						return fmt.Errorf("docker compose up failed (%s): %s", detail, errMsg)
					}
					return fmt.Errorf("docker compose up failed: %s", errMsg)
				}
				return nil
			})
		} else {
			res, err := p.cfg.Runner.Run(ctx, CommandSpec{
				Binary: eng.binary,
				Args:   upArgs,
				Dir:    composeDir,
			})
			if err != nil {
				detail := strings.TrimSpace(res.Stderr)
				if detail != "" {
					upErr = fmt.Errorf("docker compose up failed (%s): %w", detail, err)
				} else {
					upErr = fmt.Errorf("docker compose up failed: %w", err)
				}
			}
		}
		if upErr != nil {
			return DeployResponse{}, upErr
		}
	}

	resp := DeployResponse{
		AppID:          req.AppID,
		ReleaseID:      req.ReleaseID,
		Engine:         eng.name,
		ComposeProject: project,
		Services:       validation.Services,
		HostPort:       req.PrimaryHostPort,
		Domain:         req.Domain,
		DryRun:         eng.dryRun,
	}

	// Verify primary port readiness when configured.
	if req.PrimaryHostPort > 0 || (req.Probe != nil && req.Probe.ProbeURL != "") {
		if probeErr := p.runReadinessProbe(ctx, eng.dryRun, req.PrimaryHostPort, req.HealthPath, req.Probe); probeErr != nil {
			if !eng.dryRun {
				_, _ = p.cfg.Runner.Run(ctx, CommandSpec{
					Binary: eng.binary,
					Args:   []string{"compose", "-p", project, "-f", composePath, "-f", securityOverridePath, "down", "--remove-orphans"},
					Dir:    composeDir,
				})
			}
			resp.Success = false
			resp.RolledBack = true
			resp.RollbackReason = probeErr.Error()
			resp.Message = fmt.Sprintf("compose stack %s failed readiness probe and was rolled back: %v", project, probeErr)
			return resp, nil
		}
	}

	if renderedVhost != "" {
		livePath, err := StageAndReloadNginx(ctx, p.cfg, req.AppID, renderedVhost)
		if err != nil {
			return DeployResponse{}, err
		}
		resp.NginxConfigPath = livePath
	}

	resp.Success = true
	resp.Message = fmt.Sprintf("deployed compose project %s (%d service(s))", project, len(validation.Services))
	return resp, nil
}

func (p *Provider) deployImageLocked(ctx context.Context, req DeployImageRequest, skipPull bool) (DeployResponse, error) {
	if err := ValidatePort(req.ContainerPort, false); err != nil {
		return DeployResponse{}, err
	}
	if req.HostPort != 0 {
		if err := ValidatePort(req.HostPort, true); err != nil {
			return DeployResponse{}, err
		}
	}
	if req.Domain != "" {
		if err := ValidateDomain(req.Domain); err != nil {
			return DeployResponse{}, err
		}
	}
	limits, err := NormalizeResourceLimits(req.Limits)
	if err != nil {
		return DeployResponse{}, err
	}
	if err := ValidateEnvMap(req.Env); err != nil {
		return DeployResponse{}, err
	}
	if err := ValidateVolumeMounts(req.AppID, p.cfg.AppsRoot, req.Volumes); err != nil {
		return DeployResponse{}, err
	}
	if err := ValidateRegistryAuth(req.RegistryAuth); err != nil {
		return DeployResponse{}, err
	}
	if len(req.Command) > 0 {
		if err := ValidateExecArgs(req.Command); err != nil {
			return DeployResponse{}, err
		}
	}
	if err := ValidateHealthPath(req.HealthPath); err != nil {
		return DeployResponse{}, err
	}
	if req.Probe != nil {
		if err := ValidateHealthPath(req.Probe.Path); err != nil {
			return DeployResponse{}, err
		}
		if err := ValidateLoopbackProbeURL(req.Probe.ProbeURL); err != nil {
			return DeployResponse{}, err
		}
	}
	if req.PreviousContainerName != "" {
		if err := ValidateSingleContainerName(req.AppID, req.PreviousContainerName); err != nil {
			return DeployResponse{}, err
		}
	}

	eng, err := p.resolveEngine(ctx)
	if err != nil {
		return DeployResponse{}, err
	}

	// Fail closed on PreviousContainerName ownership BEFORE deploying or retiring.
	if req.PreviousContainerName != "" && !eng.dryRun {
		if err := p.verifyContainerOwnership(ctx, eng, req.AppID, req.PreviousContainerName); err != nil {
			return DeployResponse{}, err
		}
	}

	// Pull image using ephemeral 0700 DOCKER_CONFIG when private registry credentials are supplied.
	if !skipPull {
		if err := p.pullImageWithEphemeralAuth(ctx, eng, req.Image, req.RegistryAuth); err != nil {
			return DeployResponse{}, err
		}
	}

	networkName := "hp_net_" + req.AppID
	if !eng.dryRun {
		if err := p.ensureAppNetwork(ctx, eng, req.AppID, networkName); err != nil {
			return DeployResponse{}, err
		}
	}

	hostPort := req.HostPort
	if hostPort == 0 {
		allocated, allocErr := allocateFreeLocalhostPort()
		if allocErr != nil {
			return DeployResponse{}, allocErr
		}
		hostPort = allocated
	}

	// Ensure app directories & write 0640 staged env file.
	appBaseDir := filepath.Join(p.cfg.AppsRoot, "docker_"+req.AppID)
	volDir := filepath.Join(appBaseDir, "volumes")
	envDir := filepath.Join(appBaseDir, "env")
	if err := os.MkdirAll(volDir, 0o750); err != nil {
		return DeployResponse{}, fmt.Errorf("create volumes dir: %w", err)
	}
	if err := os.MkdirAll(envDir, 0o750); err != nil {
		return DeployResponse{}, fmt.Errorf("create env dir: %w", err)
	}
	envFilePath := filepath.Join(envDir, req.ReleaseID+".env")
	if err := writeEnvFileAtomic(envFilePath, req.Env); err != nil {
		return DeployResponse{}, fmt.Errorf("write staged env file: %w", err)
	}

	candidateName := fmt.Sprintf("hp_%s_%s", req.AppID, ShortReleaseID(req.ReleaseID))
	runArgs := buildHardenedRunArgs(candidateName, networkName, req, limits, hostPort, envFilePath)

	containerID := "dryrun-" + candidateName
	if !eng.dryRun {
		res, runErr := p.cfg.Runner.Run(ctx, CommandSpec{
			Binary: eng.binary,
			Args:   runArgs,
		})
		if runErr != nil {
			// Best-effort cleanup of any Created-state container left behind by a failed `docker run`
			// (for example, exit status 125 on port allocation failure).
			p.stopAndRemoveContainerBestEffort(ctx, eng, candidateName, 5)
			detail := strings.TrimSpace(res.Stderr)
			if detail != "" {
				return DeployResponse{}, fmt.Errorf("container run failed (%s): %w", detail, runErr)
			}
			return DeployResponse{}, fmt.Errorf("container run failed: %w", runErr)
		}
		if id := strings.TrimSpace(res.Stdout); id != "" {
			containerID = id
		}
	}

	resp := DeployResponse{
		AppID:         req.AppID,
		ReleaseID:     req.ReleaseID,
		Engine:        eng.name,
		Image:         req.Image,
		ContainerName: candidateName,
		ContainerID:   containerID,
		NetworkName:   networkName,
		HostPort:      hostPort,
		ContainerPort: req.ContainerPort,
		Domain:        req.Domain,
		DryRun:        eng.dryRun,
	}

	// Run HTTP/TCP readiness probe against candidate container.
	if probeErr := p.runReadinessProbe(ctx, eng.dryRun, hostPort, req.HealthPath, req.Probe); probeErr != nil {
		// Automatic rollback: stop & remove candidate, leave previous container & Nginx untouched!
		p.stopAndRemoveContainerBestEffort(ctx, eng, candidateName, 5)
		resp.Success = false
		resp.RolledBack = true
		resp.RollbackReason = probeErr.Error()
		resp.PreviousContainerRemoved = false
		resp.Message = fmt.Sprintf("candidate %s failed readiness probe and was rolled back; previous live deployment untouched", candidateName)
		return resp, nil
	}

	// Stage, test, promote & reload Nginx vhost when domain is configured.
	if req.Domain != "" {
		vhost, err := RenderDockerNginxVhost(NginxVhostSpec{
			AppID:           req.AppID,
			Domain:          req.Domain,
			HostPort:        hostPort,
			ClientMaxBodyMB: req.ClientMaxBodyMB,
			TLS:             req.TLS,
		})
		if err != nil {
			p.stopAndRemoveContainerBestEffort(ctx, eng, candidateName, 5)
			return DeployResponse{}, err
		}
		livePath, err := StageAndReloadNginx(ctx, p.cfg, req.AppID, vhost)
		if err != nil {
			p.stopAndRemoveContainerBestEffort(ctx, eng, candidateName, 5)
			return DeployResponse{}, err
		}
		resp.NginxConfigPath = livePath
	}

	// Retire previous live container cleanly after cutover succeeds (re-verifying label ownership).
	if req.PreviousContainerName != "" && req.PreviousContainerName != candidateName {
		if !eng.dryRun {
			if err := p.verifyContainerOwnership(ctx, eng, req.AppID, req.PreviousContainerName); err != nil {
				return resp, err
			}
		}
		p.stopAndRemoveContainerBestEffort(ctx, eng, req.PreviousContainerName, 10)
		resp.PreviousContainerRemoved = true
	}

	resp.Success = true
	resp.Message = fmt.Sprintf("deployed %s as %s on 127.0.0.1:%d", req.Image, candidateName, hostPort)
	return resp, nil
}

func buildHardenedRunArgs(
	candidateName string,
	networkName string,
	req DeployImageRequest,
	limits ResourceLimits,
	hostPort int,
	envFilePath string,
) []string {
	args := []string{
		"run",
		"--detach",
		"--name", candidateName,
		"--restart=unless-stopped",
		"--network", networkName,
		"--security-opt=no-new-privileges:true",
		"--cap-drop=ALL",
	}
	if req.ContainerPort < 1024 {
		args = append(args, "--cap-add=NET_BIND_SERVICE")
	}
	args = append(args,
		fmt.Sprintf("--memory=%dm", limits.MemoryMB),
		fmt.Sprintf("--cpus=%s", formatCPUs(limits.CPUs)),
		fmt.Sprintf("--pids-limit=%d", limits.PIDsLimit),
		"-p", fmt.Sprintf("127.0.0.1:%d:%d", hostPort, req.ContainerPort),
		"--env-file", envFilePath,
		"--label", "hp.managed=true",
		"--label", "hp.app_id="+req.AppID,
		"--label", "hp.release_id="+req.ReleaseID,
	)
	for _, v := range req.Volumes {
		mountSpec := v.Source + ":" + v.Target
		if v.ReadOnly {
			mountSpec += ":ro"
		}
		args = append(args, "-v", mountSpec)
	}
	args = append(args, req.Image)
	if len(req.Command) > 0 {
		args = append(args, req.Command...)
	}
	return args
}

func (p *Provider) pullImageWithEphemeralAuth(ctx context.Context, eng engineHandle, image string, auth *RegistryAuth) error {
	if auth == nil {
		if eng.dryRun {
			return nil
		}
		res, err := p.cfg.Runner.Run(ctx, CommandSpec{
			Binary: eng.binary,
			Args:   []string{"pull", image},
		})
		if err != nil {
			detail := strings.TrimSpace(res.Stderr)
			if detail != "" {
				return fmt.Errorf("pull image %q failed (%s): %w", image, detail, err)
			}
			return fmt.Errorf("pull image %q failed: %w", image, err)
		}
		return nil
	}

	authSecrets := extractRegistryAuthSecrets(auth)
	return withEphemeralDockerConfig(auth, func(cfgDir string) error {
		if eng.dryRun {
			return nil
		}
		res, err := p.cfg.Runner.Run(ctx, CommandSpec{
			Binary: eng.binary,
			Args:   []string{"pull", image},
			Env:    []string{"DOCKER_CONFIG=" + cfgDir},
		})
		if err != nil {
			detail := redactSecrets(strings.TrimSpace(res.Stderr), authSecrets...)
			errMsg := redactSecrets(err.Error(), authSecrets...)
			if detail != "" {
				return fmt.Errorf("pull private image %q failed (%s): %s", image, detail, errMsg)
			}
			return fmt.Errorf("pull private image %q failed: %s", image, errMsg)
		}
		return nil
	})
}

func renderComposeSecurityOverride(services []string) string {
	var b strings.Builder
	b.WriteString("# Managed by hosting-panel docker-apps - enforced container confinement\n")
	b.WriteString("services:\n")
	for _, svc := range services {
		b.WriteString("  " + svc + ":\n")
		b.WriteString("    privileged: false\n")
		b.WriteString("    security_opt:\n")
		b.WriteString("      - no-new-privileges:true\n")
		b.WriteString("    cap_drop:\n")
		b.WriteString("      - ALL\n")
	}
	return b.String()
}

func extractRegistryAuthSecrets(auth *RegistryAuth) []string {
	if auth == nil {
		return nil
	}
	var secrets []string
	if auth.Password != "" {
		secrets = append(secrets, auth.Password)
	}
	if auth.Username != "" || auth.Password != "" {
		pair := auth.Username + ":" + auth.Password
		if auth.Password != "" {
			secrets = append(secrets, pair)
		}
		secrets = append(secrets, base64.StdEncoding.EncodeToString([]byte(pair)))
	}
	return secrets
}

func extractGitURLSecrets(raw string) []string {
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return nil
	}
	var secrets []string
	if pwd, hasPwd := u.User.Password(); hasPwd && pwd != "" {
		secrets = append(secrets, pwd, url.QueryEscape(pwd), url.PathEscape(pwd))
	}
	if userInfo := u.User.String(); userInfo != "" {
		secrets = append(secrets, userInfo)
	}
	if user := u.User.Username(); user != "" {
		// Also redact single-token userinfo such as https://<token>@github.com/org/repo.git
		if _, hasPwd := u.User.Password(); !hasPwd {
			secrets = append(secrets, user)
		}
	}
	return secrets
}

func redactSecrets(text string, secrets ...string) string {
	if text == "" || len(secrets) == 0 {
		return text
	}
	filtered := make([]string, 0, len(secrets))
	for _, s := range secrets {
		if s != "" {
			filtered = append(filtered, s)
		}
	}
	// Replace longer secrets first to avoid leaving fragments from overlapping encodings.
	sort.Slice(filtered, func(i, j int) bool { return len(filtered[i]) > len(filtered[j]) })
	out := text
	for _, s := range filtered {
		out = strings.ReplaceAll(out, s, "[REDACTED]")
	}
	return out
}

func withEphemeralDockerConfig(auth *RegistryAuth, fn func(cfgDir string) error) error {
	if err := ValidateRegistryAuth(auth); err != nil {
		return err
	}
	tmpDir, err := os.MkdirTemp("", "hp-docker-cfg-*")
	if err != nil {
		return fmt.Errorf("create ephemeral DOCKER_CONFIG dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	if err := os.Chmod(tmpDir, 0o700); err != nil {
		return fmt.Errorf("chmod ephemeral DOCKER_CONFIG dir: %w", err)
	}

	encoded := base64.StdEncoding.EncodeToString([]byte(auth.Username + ":" + auth.Password))
	cfgPayload := struct {
		Auths map[string]struct {
			Auth string `json:"auth"`
		} `json:"auths"`
	}{
		Auths: map[string]struct {
			Auth string `json:"auth"`
		}{
			strings.TrimSpace(auth.Server): {Auth: encoded},
		},
	}
	raw, err := json.Marshal(cfgPayload)
	if err != nil {
		return fmt.Errorf("marshal ephemeral docker config: %w", err)
	}
	cfgFile := filepath.Join(tmpDir, "config.json")
	if err := os.WriteFile(cfgFile, raw, 0o600); err != nil {
		return fmt.Errorf("write ephemeral docker config.json: %w", err)
	}
	if err := os.Chmod(cfgFile, 0o600); err != nil {
		return fmt.Errorf("chmod ephemeral docker config.json: %w", err)
	}

	return fn(tmpDir)
}

func (p *Provider) ensureAppNetwork(ctx context.Context, eng engineHandle, appID, networkName string) error {
	if _, err := p.cfg.Runner.Run(ctx, CommandSpec{
		Binary: eng.binary,
		Args:   []string{"network", "inspect", networkName},
	}); err == nil {
		return nil
	}
	res, err := p.cfg.Runner.Run(ctx, CommandSpec{
		Binary: eng.binary,
		Args: []string{
			"network", "create",
			"--driver", "bridge",
			"--label", "hp.managed=true",
			"--label", "hp.app_id=" + appID,
			networkName,
		},
	})
	if err != nil {
		// Re-check in case of concurrent creation.
		if _, ierr := p.cfg.Runner.Run(ctx, CommandSpec{
			Binary: eng.binary,
			Args:   []string{"network", "inspect", networkName},
		}); ierr == nil {
			return nil
		}
		detail := strings.TrimSpace(res.Stderr)
		if detail != "" {
			return fmt.Errorf("create network %s failed (%s): %w", networkName, detail, err)
		}
		return fmt.Errorf("create network %s failed: %w", networkName, err)
	}
	return nil
}

func (p *Provider) stopAndRemoveContainerBestEffort(ctx context.Context, eng engineHandle, containerName string, stopSec int) {
	if eng.dryRun || containerName == "" {
		return
	}
	_, _ = p.cfg.Runner.Run(ctx, CommandSpec{
		Binary: eng.binary,
		Args:   []string{"stop", "-t", strconv.Itoa(stopSec), containerName},
	})
	_, _ = p.cfg.Runner.Run(ctx, CommandSpec{
		Binary: eng.binary,
		Args:   []string{"rm", "-f", containerName},
	})
}

func (p *Provider) runReadinessProbe(
	ctx context.Context,
	dryRun bool,
	hostPort int,
	healthPath string,
	probe *ReadinessProbe,
) error {
	var probeURL string
	scheme := ""
	path := healthPath
	timeout := 15 * time.Second
	interval := 200 * time.Millisecond
	expectedStatus := 0

	if probe != nil {
		probeURL = strings.TrimSpace(probe.ProbeURL)
		if probe.Path != "" {
			path = probe.Path
		}
		scheme = strings.ToLower(strings.TrimSpace(probe.Scheme))
		if probe.TimeoutSeconds > 0 {
			sec := probe.TimeoutSeconds
			if sec > 120 {
				sec = 120
			}
			timeout = time.Duration(sec) * time.Second
		}
		if probe.IntervalMs > 0 {
			ms := probe.IntervalMs
			if ms < 25 {
				ms = 25
			}
			if ms > 5000 {
				ms = 5000
			}
			interval = time.Duration(ms) * time.Millisecond
		}
		expectedStatus = probe.ExpectedStatus
	}

	// In DryRunOS, skip probe unless caller explicitly supplied a testable loopback probe_url.
	if dryRun && probeURL == "" {
		return nil
	}

	useHTTP := probeURL != "" || scheme == "http" || (scheme == "" && path != "")
	targetURL := probeURL
	if useHTTP && targetURL == "" {
		if path == "" {
			path = "/"
		}
		targetURL = fmt.Sprintf("http://127.0.0.1:%d%s", hostPort, path)
	}
	tcpAddr := fmt.Sprintf("127.0.0.1:%d", hostPort)

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var lastErr error
	for {
		if useHTTP {
			req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, targetURL, nil)
			if err != nil {
				return fmt.Errorf("build readiness probe request: %w", err)
			}
			resp, err := p.cfg.HTTPClient.Do(req)
			if err == nil {
				_ = resp.Body.Close()
				if expectedStatus > 0 {
					if resp.StatusCode == expectedStatus {
						return nil
					}
					lastErr = fmt.Errorf("probe %s returned status %d (expected %d)", targetURL, resp.StatusCode, expectedStatus)
				} else if resp.StatusCode >= 200 && resp.StatusCode < 400 {
					return nil
				} else {
					lastErr = fmt.Errorf("probe %s returned unhealthy status %d", targetURL, resp.StatusCode)
				}
			} else {
				lastErr = fmt.Errorf("probe %s failed: %w", targetURL, err)
			}
		} else {
			d := net.Dialer{Timeout: 1 * time.Second}
			conn, err := d.DialContext(probeCtx, "tcp", tcpAddr)
			if err == nil {
				_ = conn.Close()
				return nil
			}
			lastErr = fmt.Errorf("tcp readiness probe %s failed: %w", tcpAddr, err)
		}

		timer := time.NewTimer(interval)
		select {
		case <-probeCtx.Done():
			timer.Stop()
			if lastErr != nil {
				return lastErr
			}
			return probeCtx.Err()
		case <-timer.C:
		}
	}
}

func allocateFreeLocalhostPort() (int, error) {
	span := HostPortMax - HostPortMin + 1
	start := HostPortMin + rand.Intn(span)
	for i := 0; i < span; i++ {
		port := HostPortMin + ((start - HostPortMin + i) % span)
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			_ = ln.Close()
			return port, nil
		}
	}
	return 0, fmt.Errorf("no free localhost port available in range %d..%d", HostPortMin, HostPortMax)
}

func writeEnvFileAtomic(dst string, env map[string]string) error {
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(env[k])
		b.WriteByte('\n')
	}
	return writeFileAtomic(dst, []byte(b.String()), 0o640)
}

func formatCPUs(cpus float64) string {
	return strconv.FormatFloat(cpus, 'f', -1, 64)
}
