package docker

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

type osReleaseInfo struct {
	ID              string
	VersionID       string
	VersionCodename string
	PrettyName      string
}

// InstallEngine performs an idempotent, distro-aware installation of Docker Engine + Compose v2
// serialized under a host kernel flock (<LockDir>/docker-install.lock).
// Supports Debian 12 (bookworm), Debian 13 (trixie, with native docker.io fallback if Docker CE
// upstream lacks trixie packages), Ubuntu 22.04 (jammy) / 24.04 (noble), and Rocky Linux 9.
func (p *Provider) InstallEngine(ctx context.Context, req InstallEngineRequest) (InstallEngineResponse, error) {
	pref := strings.ToLower(strings.TrimSpace(req.PreferredEngine))
	if pref == "" {
		pref = "docker"
	}
	if pref != "docker" && pref != "podman" {
		return InstallEngineResponse{}, validationErr("unsupported preferred_engine %q (allowed: docker, podman)", req.PreferredEngine)
	}

	unlock, err := p.flock.Lock(ctx, p.cfg.LockDir, "docker-install")
	if err != nil {
		return InstallEngineResponse{}, fmt.Errorf("acquire docker-install lock: %w", err)
	}
	defer func() { _ = unlock() }()

	distro := parseOSReleaseFile(p.cfg.OSReleasePath)
	resp := InstallEngineResponse{
		Engine:          pref,
		DistroID:        distro.ID,
		DistroVersionID: distro.VersionID,
		DistroCodename:  distro.VersionCodename,
	}

	if p.cfg.DryRunOS {
		resp.Installed = true
		resp.DaemonRunning = true
		resp.Engine = "dry_run"
		resp.PackageSource = "dry_run"
		resp.ServerVersion = "27.0.0-dryrun"
		resp.ComposeVersion = "2.29.0-dryrun"
		resp.DryRun = true
		resp.Steps = []string{"flock:docker-install", "dry-run:install-skipped", "dry-run:verify-skipped"}
		resp.Message = "dry-run mode: simulated Docker Engine + Compose v2 installation complete"
		return resp, nil
	}

	if !req.ForceReinstall {
		det, derr := p.Detect(ctx, DetectRequest{PreferredEngine: pref})
		if derr == nil && det.Installed && det.DaemonRunning && det.ComposeAvailable {
			resp.Installed = true
			resp.AlreadyInstalled = true
			resp.DaemonRunning = true
			resp.Engine = det.Engine
			resp.PackageSource = "existing"
			resp.ServerVersion = det.ServerVersion
			resp.ComposeVersion = det.ComposeVersion
			resp.Steps = []string{"detect:already-installed"}
			resp.Message = fmt.Sprintf("%s %s with compose %s is already installed and running", det.Engine, det.ServerVersion, det.ComposeVersion)
			return resp, nil
		}
	}

	if pref == "podman" {
		if err := p.installPodman(ctx, distro, &resp); err != nil {
			return resp, err
		}
	} else {
		switch distro.ID {
		case "debian":
			if err := p.installDockerDebian(ctx, distro, &resp); err != nil {
				return resp, err
			}
		case "ubuntu":
			if err := p.installDockerUbuntu(ctx, distro, &resp); err != nil {
				return resp, err
			}
		case "rocky":
			if err := p.installDockerRocky(ctx, distro, &resp); err != nil {
				return resp, err
			}
		default:
			return resp, fmt.Errorf("%w: unsupported Linux distribution %q (version %q); supported: Debian 12/13, Ubuntu 22.04/24.04, Rocky Linux 9",
				ErrEngineUnavailable, distro.ID, distro.VersionID)
		}
	}

	enableSvc := true
	if req.EnableService != nil {
		enableSvc = *req.EnableService
	}
	if enableSvc && pref == "docker" {
		if _, err := p.runInstallCmd(ctx, &resp, "systemctl", "enable", "--now", "docker.service"); err != nil {
			return resp, fmt.Errorf("enable and start docker.service: %w", err)
		}
	}

	det, err := p.Detect(ctx, DetectRequest{PreferredEngine: pref})
	if err != nil {
		return resp, fmt.Errorf("verify engine after install: %w", err)
	}
	if !det.Installed || !det.DaemonRunning {
		return resp, fmt.Errorf("%w: installation completed but daemon verification failed (%s)", ErrEngineUnavailable, det.Message)
	}

	resp.Installed = true
	resp.DaemonRunning = true
	resp.Engine = det.Engine
	resp.ServerVersion = det.ServerVersion
	resp.ComposeVersion = det.ComposeVersion
	resp.Message = fmt.Sprintf("installed %s %s (compose %s) via %s", det.Engine, det.ServerVersion, det.ComposeVersion, resp.PackageSource)
	return resp, nil
}

func (p *Provider) installDockerDebian(ctx context.Context, distro osReleaseInfo, resp *InstallEngineResponse) error {
	codename := distro.VersionCodename
	if codename == "" {
		switch distro.VersionID {
		case "12":
			codename = "bookworm"
		case "13":
			codename = "trixie"
		}
	}
	if distro.VersionID != "12" && distro.VersionID != "13" && codename != "bookworm" && codename != "trixie" {
		return fmt.Errorf("%w: unsupported Debian version %q (%q); supported: 12 (bookworm), 13 (trixie)",
			ErrEngineUnavailable, distro.VersionID, codename)
	}
	resp.DistroCodename = codename

	if err := p.aptSetupDockerRepo(ctx, "debian", codename, resp); err != nil {
		if codename == "trixie" || distro.VersionID == "13" {
			return p.installDebianNativeFallback(ctx, resp, err)
		}
		return err
	}

	_, err := p.runInstallCmd(ctx, resp, "apt-get", "install", "-y",
		"docker-ce", "docker-ce-cli", "containerd.io", "docker-buildx-plugin", "docker-compose-plugin")
	if err != nil {
		if codename == "trixie" || distro.VersionID == "13" {
			return p.installDebianNativeFallback(ctx, resp, err)
		}
		return fmt.Errorf("install Docker CE packages on Debian %s: %w", codename, err)
	}
	resp.PackageSource = "docker-ce-repo"
	return nil
}

func (p *Provider) installDebianNativeFallback(ctx context.Context, resp *InstallEngineResponse, cause error) error {
	resp.Steps = append(resp.Steps, fmt.Sprintf("trixie-docker-ce-fallback:%v", cause))
	// Remove broken third-party repo entry so apt-get update succeeds cleanly.
	_ = os.Remove(filepath.Join(p.cfg.AptSourcesDir, "docker.list"))
	if _, err := p.runInstallCmd(ctx, resp, "apt-get", "update", "-y"); err != nil {
		return fmt.Errorf("apt-get update for Debian native fallback: %w", err)
	}
	if _, err := p.runInstallCmd(ctx, resp, "apt-get", "install", "-y", "docker.io", "docker-compose"); err != nil {
		// Some Debian 13 snapshots ship docker-compose-v2 instead of docker-compose.
		if _, err2 := p.runInstallCmd(ctx, resp, "apt-get", "install", "-y", "docker.io", "docker-compose-v2"); err2 != nil {
			return fmt.Errorf("install Debian native docker.io + docker-compose: %w (fallback: %v)", err, err2)
		}
	}
	resp.PackageSource = "debian-native"
	return nil
}

func (p *Provider) installDockerUbuntu(ctx context.Context, distro osReleaseInfo, resp *InstallEngineResponse) error {
	codename := distro.VersionCodename
	if codename == "" {
		switch distro.VersionID {
		case "22.04":
			codename = "jammy"
		case "24.04":
			codename = "noble"
		}
	}
	if distro.VersionID != "22.04" && distro.VersionID != "24.04" && codename != "jammy" && codename != "noble" {
		return fmt.Errorf("%w: unsupported Ubuntu version %q (%q); supported: 22.04 (jammy), 24.04 (noble)",
			ErrEngineUnavailable, distro.VersionID, codename)
	}
	resp.DistroCodename = codename

	if err := p.aptSetupDockerRepo(ctx, "ubuntu", codename, resp); err != nil {
		return err
	}
	if _, err := p.runInstallCmd(ctx, resp, "apt-get", "install", "-y",
		"docker-ce", "docker-ce-cli", "containerd.io", "docker-buildx-plugin", "docker-compose-plugin"); err != nil {
		return fmt.Errorf("install Docker CE packages on Ubuntu %s: %w", codename, err)
	}
	resp.PackageSource = "ubuntu-docker-ce"
	return nil
}

func (p *Provider) aptSetupDockerRepo(ctx context.Context, osName, codename string, resp *InstallEngineResponse) error {
	if _, err := p.runInstallCmd(ctx, resp, "apt-get", "update", "-y"); err != nil {
		return fmt.Errorf("apt-get update: %w", err)
	}
	if _, err := p.runInstallCmd(ctx, resp, "apt-get", "install", "-y", "ca-certificates", "curl", "gnupg"); err != nil {
		return fmt.Errorf("install apt prerequisites: %w", err)
	}

	if err := os.MkdirAll(p.cfg.AptKeyringsDir, 0o755); err != nil {
		return fmt.Errorf("create apt keyrings dir: %w", err)
	}
	if err := os.MkdirAll(p.cfg.AptSourcesDir, 0o755); err != nil {
		return fmt.Errorf("create apt sources dir: %w", err)
	}

	keyringPath := filepath.Join(p.cfg.AptKeyringsDir, "docker.asc")
	gpgURL := fmt.Sprintf("https://download.docker.com/linux/%s/gpg", osName)
	if _, err := p.runInstallCmd(ctx, resp, "curl", "-fsSL", gpgURL, "-o", keyringPath); err != nil {
		return fmt.Errorf("download Docker GPG key: %w", err)
	}
	_ = os.Chmod(keyringPath, 0o644)

	sourceLine := fmt.Sprintf(
		"deb [arch=%s signed-by=%s] https://download.docker.com/linux/%s %s stable\n",
		debianArch(), keyringPath, osName, codename,
	)
	listPath := filepath.Join(p.cfg.AptSourcesDir, "docker.list")
	if err := writeFileAtomic(listPath, []byte(sourceLine), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", listPath, err)
	}
	resp.Steps = append(resp.Steps, "write:"+listPath)

	if _, err := p.runInstallCmd(ctx, resp, "apt-get", "update", "-y"); err != nil {
		return fmt.Errorf("apt-get update after adding Docker repo: %w", err)
	}
	return nil
}

func (p *Provider) installDockerRocky(ctx context.Context, distro osReleaseInfo, resp *InstallEngineResponse) error {
	if !strings.HasPrefix(distro.VersionID, "9") {
		return fmt.Errorf("%w: unsupported Rocky Linux version %q; supported: 9.x", ErrEngineUnavailable, distro.VersionID)
	}
	if _, err := p.runInstallCmd(ctx, resp, "dnf", "install", "-y", "dnf-plugins-core"); err != nil {
		return fmt.Errorf("install dnf-plugins-core: %w", err)
	}
	if _, err := p.runInstallCmd(ctx, resp, "dnf", "config-manager", "--add-repo", "https://download.docker.com/linux/rhel/docker-ce.repo"); err != nil {
		return fmt.Errorf("add Docker CE RHEL repo: %w", err)
	}
	if _, err := p.runInstallCmd(ctx, resp, "dnf", "install", "-y",
		"docker-ce", "docker-ce-cli", "containerd.io", "docker-buildx-plugin", "docker-compose-plugin"); err != nil {
		return fmt.Errorf("install Docker CE packages on Rocky Linux 9: %w", err)
	}
	resp.PackageSource = "rocky-docker-ce"
	return nil
}

func (p *Provider) installPodman(ctx context.Context, distro osReleaseInfo, resp *InstallEngineResponse) error {
	switch distro.ID {
	case "debian", "ubuntu":
		if _, err := p.runInstallCmd(ctx, resp, "apt-get", "update", "-y"); err != nil {
			return fmt.Errorf("apt-get update for podman: %w", err)
		}
		if _, err := p.runInstallCmd(ctx, resp, "apt-get", "install", "-y", "podman", "podman-compose"); err != nil {
			return fmt.Errorf("install podman: %w", err)
		}
		resp.PackageSource = distro.ID + "-native-podman"
	case "rocky":
		if _, err := p.runInstallCmd(ctx, resp, "dnf", "install", "-y", "podman", "podman-compose"); err != nil {
			return fmt.Errorf("install podman on rocky: %w", err)
		}
		resp.PackageSource = "rocky-native-podman"
	default:
		return fmt.Errorf("%w: unsupported Linux distribution %q for podman", ErrEngineUnavailable, distro.ID)
	}
	return nil
}

func (p *Provider) runInstallCmd(ctx context.Context, resp *InstallEngineResponse, bin string, args ...string) (CommandResult, error) {
	resp.Steps = append(resp.Steps, bin+" "+strings.Join(args, " "))
	res, err := p.cfg.Runner.Run(ctx, CommandSpec{
		Binary: bin,
		Args:   args,
		Env:    []string{"DEBIAN_FRONTEND=noninteractive"},
	})
	if err != nil {
		detail := strings.TrimSpace(res.Stderr)
		if detail != "" {
			return res, fmt.Errorf("%s %s: %s (%w)", bin, strings.Join(args, " "), detail, err)
		}
		return res, fmt.Errorf("%s %s: %w", bin, strings.Join(args, " "), err)
	}
	return res, nil
}

func parseOSReleaseFile(path string) osReleaseInfo {
	f, err := os.Open(path)
	if err != nil {
		return osReleaseInfo{}
	}
	defer func() { _ = f.Close() }()

	var info osReleaseInfo
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch k {
		case "ID":
			info.ID = strings.ToLower(v)
		case "VERSION_ID":
			info.VersionID = v
		case "VERSION_CODENAME":
			info.VersionCodename = strings.ToLower(v)
		case "PRETTY_NAME":
			info.PrettyName = v
		}
	}
	return info
}

func debianArch() string {
	switch runtime.GOARCH {
	case "amd64":
		return "amd64"
	case "arm64":
		return "arm64"
	case "arm":
		return "armhf"
	default:
		return runtime.GOARCH
	}
}
