package conformance

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
)

// Tier1Distros defines the 4 CI-gated Linux distributions required by Design Doc §10.
var Tier1Distros = []runtimes.OSReleaseInfo{
	{ID: "ubuntu", VersionID: "22.04", PrettyName: "Ubuntu 22.04 LTS", Arch: "amd64", CgroupVer: 2},
	{ID: "ubuntu", VersionID: "24.04", PrettyName: "Ubuntu 24.04 LTS", Arch: "amd64", CgroupVer: 2},
	{ID: "debian", VersionID: "12", PrettyName: "Debian GNU/Linux 12 (bookworm)", Arch: "amd64", CgroupVer: 2},
	{ID: "rocky", VersionID: "9", PrettyName: "Rocky Linux 9", Arch: "amd64", SELinux: "enforcing", CgroupVer: 2},
}

type bufferLogSink struct {
	buf bytes.Buffer
}

func (b *bufferLogSink) WriteLog(_ string, data []byte) error {
	_, err := b.buf.Write(data)
	return err
}

// RunProviderContractSuite executes the parameterized RuntimeProvider contract
// conformance suite against any provider implementation.
func RunProviderContractSuite(t *testing.T, p runtimes.RuntimeProvider, node runtimes.NodeClient) {
	t.Helper()
	if p == nil {
		t.Fatal("conformance: RuntimeProvider must not be nil")
	}
	if node == nil {
		t.Fatal("conformance: NodeClient must not be nil")
	}

	ctx := context.Background()

	t.Run("ValidProviderID", func(t *testing.T) {
		id := p.ID()
		if id == "" {
			t.Fatal("ID() returned empty ProviderID")
		}
		if !id.Valid() {
			t.Fatalf("ID() returned unknown ProviderID %q", id)
		}
	})

	t.Run("SupportedDistrosNonEmpty", func(t *testing.T) {
		distros := p.SupportedDistros()
		if len(distros) == 0 {
			t.Fatal("SupportedDistros() must return at least one entry")
		}
		for i, d := range distros {
			if d.ProviderID != p.ID() {
				t.Errorf("SupportedDistros()[%d].ProviderID = %q, want %q", i, d.ProviderID, p.ID())
			}
			if strings.TrimSpace(d.DistroID) == "" {
				t.Errorf("SupportedDistros()[%d].DistroID is empty", i)
			}
			if strings.TrimSpace(d.DistroVersion) == "" {
				t.Errorf("SupportedDistros()[%d].DistroVersion is empty", i)
			}
			if strings.TrimSpace(d.Arch) == "" {
				t.Errorf("SupportedDistros()[%d].Arch is empty", i)
			}
			if !d.Support.Valid() {
				t.Errorf("SupportedDistros()[%d].Support = %q is invalid", i, d.Support)
			}
		}
	})

	t.Run("DiscoverAvailableVersionsSemverOrdering", func(t *testing.T) {
		versions, err := p.DiscoverAvailableVersions(ctx, runtimes.ChannelAll)
		if err != nil {
			t.Fatalf("DiscoverAvailableVersions(ChannelAll) error: %v", err)
		}
		if len(versions) == 0 {
			t.Fatal("DiscoverAvailableVersions(ChannelAll) returned 0 versions")
		}

		seen := make(map[string]struct{}, len(versions))
		var prev semver
		for i, v := range versions {
			if v.ProviderID != p.ID() {
				t.Errorf("version[%d].ProviderID = %q, want %q", i, v.ProviderID, p.ID())
			}
			parsed, err := parseSemver(v.Version)
			if err != nil {
				t.Fatalf("version[%d] %q is not valid semver: %v", i, v.Version, err)
			}
			if _, dup := seen[v.Version]; dup {
				t.Errorf("duplicate version %q in DiscoverAvailableVersions", v.Version)
			}
			seen[v.Version] = struct{}{}
			if i > 0 && compareSemver(prev, parsed) <= 0 {
				t.Errorf("versions not strictly ordered descending by semver: %q came before %q", versions[i-1].Version, v.Version)
			}
			prev = parsed
		}
	})

	t.Run("ReportCompatibilityTier1Distros", func(t *testing.T) {
		for _, osInfo := range Tier1Distros {
			rep := p.ReportCompatibility(osInfo)
			if rep.ProviderID != p.ID() {
				t.Errorf("ReportCompatibility(%s %s).ProviderID = %q, want %q", osInfo.ID, osInfo.VersionID, rep.ProviderID, p.ID())
			}
			if !rep.Supported {
				t.Errorf("ReportCompatibility(%s %s).Supported = false, want true (blockers=%v)", osInfo.ID, osInfo.VersionID, rep.Blockers)
			}
			if !rep.Support.Valid() || rep.Support == runtimes.SupportUnsupported {
				t.Errorf("ReportCompatibility(%s %s).Support = %q, want tier1 or tier2", osInfo.ID, osInfo.VersionID, rep.Support)
			}
		}

		unknownOS := runtimes.OSReleaseInfo{
			ID:         "unknownos",
			VersionID:  "0.0",
			PrettyName: "Unknown OS 0.0",
			Arch:       "amd64",
		}
		rep := p.ReportCompatibility(unknownOS)
		if rep.Supported {
			t.Errorf("ReportCompatibility(unknownos) Supported = true, want false")
		}
		if rep.Support != runtimes.SupportUnsupported {
			t.Errorf("ReportCompatibility(unknownos) Support = %q, want %q", rep.Support, runtimes.SupportUnsupported)
		}
		if len(rep.Blockers) == 0 {
			t.Errorf("ReportCompatibility(unknownos) expected non-empty Blockers")
		}
	})

	t.Run("TypedErrors", func(t *testing.T) {
		if _, err := p.DetectInstalledVersions(ctx, nil); !errors.Is(err, runtimes.ErrInvalidInput) {
			t.Errorf("DetectInstalledVersions(nil) error = %v, want ErrInvalidInput", err)
		}
		if _, err := p.DetectInstalledVersions(ctx, node); err != nil {
			t.Errorf("DetectInstalledVersions(valid node) error = %v, want nil", err)
		}

		if _, err := p.InstallVersion(ctx, node, "", runtimes.InstallOptions{}); !errors.Is(err, runtimes.ErrInvalidInput) {
			t.Errorf("InstallVersion(empty) error = %v, want ErrInvalidInput", err)
		}
		if _, err := p.InstallVersion(ctx, node, "999.999.999-nonexistent", runtimes.InstallOptions{}); !errors.Is(err, runtimes.ErrUnsupportedVersion) && !errors.Is(err, runtimes.ErrInvalidInput) {
			t.Errorf("InstallVersion(unsupported) error = %v, want ErrUnsupportedVersion or ErrInvalidInput", err)
		}

		if err := p.UninstallVersion(ctx, node, "", runtimes.UninstallOptions{}); !errors.Is(err, runtimes.ErrInvalidInput) {
			t.Errorf("UninstallVersion(empty) error = %v, want ErrInvalidInput", err)
		}
		if err := p.UninstallVersion(ctx, node, "0.0.1-missing", runtimes.UninstallOptions{}); !errors.Is(err, runtimes.ErrVersionNotInstalled) {
			t.Errorf("UninstallVersion(missing) error = %v, want ErrVersionNotInstalled", err)
		}

		if _, err := p.UpgradeVersion(ctx, node, "", "", runtimes.UpgradeOptions{}); !errors.Is(err, runtimes.ErrInvalidInput) {
			t.Errorf("UpgradeVersion(empty) error = %v, want ErrInvalidInput", err)
		}

		sampleApp := makeSampleAppContext(p.ID(), node)
		if err := p.ManageLifecycle(ctx, sampleApp, runtimes.LifecycleAction("invalid_action")); !errors.Is(err, runtimes.ErrInvalidLifecycleAction) && !errors.Is(err, runtimes.ErrInvalidInput) {
			t.Errorf("ManageLifecycle(invalid) error = %v, want ErrInvalidLifecycleAction or ErrInvalidInput", err)
		}
	})

	t.Run("HealthProbeDefaults", func(t *testing.T) {
		sampleApp := makeSampleAppContext(p.ID(), node)
		probe := p.GetHealthProbeDefaults(sampleApp)

		switch probe.Type {
		case runtimes.ProbeHTTP:
			if strings.TrimSpace(probe.Path) == "" {
				t.Error("HTTP health probe default Path must not be empty")
			}
			if probe.ExpectedStatusCode < 200 || probe.ExpectedStatusCode >= 400 {
				t.Errorf("HTTP health probe ExpectedStatusCode = %d, want 200..399", probe.ExpectedStatusCode)
			}
		case runtimes.ProbeTCP:
			if probe.Port <= 0 {
				t.Errorf("TCP health probe Port = %d, want > 0", probe.Port)
			}
		case runtimes.ProbeCommand:
			if len(probe.Command) == 0 {
				t.Error("Command health probe Command slice must not be empty")
			}
		default:
			t.Fatalf("GetHealthProbeDefaults returned invalid ProbeType %q", probe.Type)
		}

		if probe.Interval <= 0 {
			t.Errorf("HealthProbeConfig.Interval = %v, want > 0", probe.Interval)
		}
		if probe.Timeout <= 0 {
			t.Errorf("HealthProbeConfig.Timeout = %v, want > 0", probe.Timeout)
		}
		if probe.FailureThreshold <= 0 {
			t.Errorf("HealthProbeConfig.FailureThreshold = %d, want > 0", probe.FailureThreshold)
		}
	})

	t.Run("ProvisioningAndObservabilityContracts", func(t *testing.T) {
		sampleApp := makeSampleAppContext(p.ID(), node)
		hostState := runtimes.HostState{
			NodeID:       node.NodeID(),
			OS:           Tier1Distros[1],
			FreeMemoryMB: 4096,
			FreeDiskMB:   20480,
			CPUCores:     4,
		}

		// Mismatched provider ID should fail validation.
		wrongSpec := sampleApp.Spec
		wrongSpec.ProviderID = mismatchedProviderID(p.ID())
		wrongRep, err := p.ValidateRequirements(ctx, wrongSpec, hostState)
		if err != nil {
			t.Fatalf("ValidateRequirements(mismatched) returned unexpected error: %v", err)
		}
		if wrongRep.Valid {
			t.Errorf("ValidateRequirements(mismatched provider %s) returned Valid=true, want false", wrongSpec.ProviderID)
		}

		validRep, err := p.ValidateRequirements(ctx, sampleApp.Spec, hostState)
		if err != nil {
			t.Fatalf("ValidateRequirements(valid) error: %v", err)
		}
		if !validRep.Valid {
			t.Errorf("ValidateRequirements(valid) returned Valid=false (issues=%+v)", validRep.Issues)
		}

		if _, err := p.ConfigureEnvironment(ctx, sampleApp); err != nil {
			t.Fatalf("ConfigureEnvironment error: %v", err)
		}

		sink := &bufferLogSink{}
		artifact, err := p.BuildApplication(ctx, sampleApp, "/srv/apps/app_conf/releases/rel-1", sink)
		if err != nil {
			t.Fatalf("BuildApplication error: %v", err)
		}
		if artifact.ReleaseDir == "" {
			t.Error("BuildApplication returned empty ReleaseDir")
		}

		rel := runtimes.ReleaseContext{
			ReleaseID:  "rel-1",
			ReleaseDir: artifact.ReleaseDir,
			Artifact:   artifact,
		}
		unit, err := p.ProvisionService(ctx, sampleApp, rel)
		if err != nil {
			t.Fatalf("ProvisionService error: %v", err)
		}
		if p.ID() != runtimes.ProviderStatic && p.ID() != runtimes.ProviderProxy && unit.UnitName == "" {
			t.Error("ProvisionService returned empty UnitName for process-backed runtime")
		}

		site, err := p.GenerateNginxConfig(ctx, sampleApp, runtimes.UpstreamTarget{
			Kind: runtimes.UpstreamHTTP,
			Host: "127.0.0.1",
			Port: sampleApp.Spec.Port,
		})
		if err != nil {
			t.Fatalf("GenerateNginxConfig error: %v", err)
		}
		if site.AppID != sampleApp.Spec.AppID {
			t.Errorf("GenerateNginxConfig.AppID = %q, want %q", site.AppID, sampleApp.Spec.AppID)
		}

		metrics, err := p.GetRuntimeMetrics(ctx, sampleApp)
		if err != nil {
			t.Fatalf("GetRuntimeMetrics error: %v", err)
		}
		if metrics.ProviderID != p.ID() {
			t.Errorf("GetRuntimeMetrics.ProviderID = %q, want %q", metrics.ProviderID, p.ID())
		}

		if err := p.PrepareRollback(ctx, sampleApp, rel); err != nil {
			t.Fatalf("PrepareRollback error: %v", err)
		}
	})
}

func makeSampleAppContext(id runtimes.ProviderID, node runtimes.NodeClient) runtimes.AppContext {
	return runtimes.AppContext{
		Spec: runtimes.AppSpec{
			AppID:          "app_conformance_1",
			ShortID:        "conf1",
			Name:           "conformance-app",
			ProviderID:     id,
			RuntimeVersion: "22.14.0",
			Domains:        []string{"conformance.example.com"},
			Port:           18080,
			MemoryMaxMB:    512,
			CPUQuotaPct:    100,
		},
		Node:        node,
		AppDir:      "/srv/apps/app_conformance_1",
		SharedDir:   "/srv/apps/app_conformance_1/shared",
		LogsDir:     "/srv/apps/app_conformance_1/logs",
		SecretsPath: "/etc/platform/secrets/app_conformance_1.env",
		Username:    "app_conf1",
		GroupName:   "app_conf1",
		UID:         20001,
		GID:         20001,
	}
}

func mismatchedProviderID(id runtimes.ProviderID) runtimes.ProviderID {
	if id == runtimes.ProviderGo {
		return runtimes.ProviderNodeJS
	}
	return runtimes.ProviderGo
}

type semver struct {
	major int
	minor int
	patch int
	pre   string
}

func parseSemver(raw string) (semver, error) {
	s := strings.TrimPrefix(strings.TrimSpace(raw), "v")
	if s == "" {
		return semver{}, fmt.Errorf("empty version")
	}
	// Strip build metadata (+...)
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	var pre string
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		pre = s[idx+1:]
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return semver{}, fmt.Errorf("expected MAJOR.MINOR[.PATCH], got %q", raw)
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil || major < 0 {
		return semver{}, fmt.Errorf("invalid major %q", parts[0])
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil || minor < 0 {
		return semver{}, fmt.Errorf("invalid minor %q", parts[1])
	}
	patch := 0
	if len(parts) == 3 {
		patch, err = strconv.Atoi(parts[2])
		if err != nil || patch < 0 {
			return semver{}, fmt.Errorf("invalid patch %q", parts[2])
		}
	}
	return semver{major: major, minor: minor, patch: patch, pre: pre}, nil
}

func compareSemver(a, b semver) int {
	if a.major != b.major {
		if a.major < b.major {
			return -1
		}
		return 1
	}
	if a.minor != b.minor {
		if a.minor < b.minor {
			return -1
		}
		return 1
	}
	if a.patch != b.patch {
		if a.patch < b.patch {
			return -1
		}
		return 1
	}
	// Release version > prerelease version.
	if a.pre == "" && b.pre != "" {
		return 1
	}
	if a.pre != "" && b.pre == "" {
		return -1
	}
	return strings.Compare(a.pre, b.pre)
}
