package common_test

import (
	"errors"
	"testing"

	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes/providers/common"
)

func TestValidateArgvRejectsShellsEnvWrappersAndWhitespace(t *testing.T) {
	rejected := []struct {
		name string
		argv []string
	}{
		{"empty slice", nil},
		{"empty binary", []string{""}},
		{"leading and trailing whitespace", []string{" npm ", "ci"}},
		{"leading whitespace", []string{" npm", "ci"}},
		{"trailing whitespace", []string{"npm ", "ci"}},
		{"sh -c", []string{"sh", "-c", "echo hi"}},
		{"sh -ec combined flag", []string{"sh", "-ec", "echo hi"}},
		{"bash -e -c split flags", []string{"bash", "-e", "-c", "echo hi"}},
		{"path-qualified /bin/ash -c", []string{"/bin/ash", "-c", "id"}},
		{"bare zsh without -c", []string{"zsh", "build.sh"}},
		{"path-qualified /usr/bin/fish", []string{"/usr/bin/fish", "-c", "id"}},
		{"ksh", []string{"ksh", "-c", "id"}},
		{"csh", []string{"csh", "-c", "id"}},
		{"tcsh", []string{"tcsh", "-c", "id"}},
		{"dash", []string{"/bin/dash", "-c", "id"}},
		{"env wrapping sh", []string{"env", "sh", "-c", "id"}},
		{"env bare dash wrapping sh", []string{"env", "-", "sh", "-c", "id"}},
		{"env double-dash with assignment wrapping sh", []string{"env", "--", "FOO=1", "sh", "-c", "id"}},
		{"env combined -iu wrapping sh", []string{"env", "-iu", "FOO", "sh", "-c", "id"}},
		{"env combined -iC wrapping sh", []string{"env", "-iC", "/tmp", "sh", "-c", "id"}},
		{"env -a fake wrapping sh", []string{"env", "-a", "fake", "sh", "-c", "id"}},
		{"env --argv0 fake wrapping sh", []string{"env", "--argv0", "fake", "sh", "-c", "id"}},
		{"env --env0-from wrapping sh", []string{"env", "--env0-from", "/path", "sh", "-c", "id"}},
		{"env --unset=FOO wrapping sh", []string{"env", "--unset=FOO", "sh", "-c", "id"}},
		{"env --chdir=/tmp wrapping sh", []string{"env", "--chdir=/tmp", "sh", "-c", "id"}},
		{"path-qualified env with var wrapping bash", []string{"/usr/bin/env", "FOO=1", "/bin/bash", "-c", "id"}},
		{"env with double-dash wrapping sh", []string{"env", "--", "sh", "-c", "id"}},
		{"env nested wrapping sh", []string{"env", "env", "sh", "-c", "id"}},
		{"env -S split-string", []string{"env", "-S", "sh -c id"}},
		{"env --split-string", []string{"env", "--split-string=sh -c id"}},
		{"env missing target", []string{"env", "FOO=1"}},
		{"env dangling -u missing target", []string{"env", "-u", "FOO"}},
		{"env target with whitespace", []string{"env", " npm ", "ci"}},
		{"control char in arg", []string{"npm", "run\nbuild"}},
		{"null byte in arg", []string{"npm", "run\x00build"}},
	}

	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			err := common.ValidateArgv("build_command", tc.argv)
			if !errors.Is(err, runtimes.ErrInvalidInput) {
				t.Errorf("ValidateArgv(%q) = %v, want ErrInvalidInput", tc.argv, err)
			}
		})
	}

	allowed := []struct {
		name string
		argv []string
	}{
		{"npm ci", []string{"npm", "ci"}},
		{"npm run build", []string{"npm", "run", "build"}},
		{"hugo minify", []string{"/usr/local/bin/hugo", "--minify"}},
		{"env setting var for npm", []string{"env", "NODE_ENV=production", "npm", "run", "build"}},
		{"env with -u flag for node", []string{"/usr/bin/env", "-u", "DEBUG", "node", "build.mjs"}},
		{"env with bare dash for npm", []string{"env", "-", "npm", "ci"}},
		{"env with --unset= and --chdir= for npm", []string{"env", "--ignore-environment", "--unset=DEBUG", "--chdir=/srv/app", "--", "NODE_ENV=production", "npm", "run", "build"}},
	}

	for _, tc := range allowed {
		t.Run(tc.name, func(t *testing.T) {
			if err := common.ValidateArgv("build_command", tc.argv); err != nil {
				t.Errorf("ValidateArgv(%q) returned unexpected error: %v", tc.argv, err)
			}
		})
	}
}

func TestReportTier1CompatibilityIncludesUbuntu2604(t *testing.T) {
	supported := []runtimes.OSReleaseInfo{
		{ID: "ubuntu", VersionID: "22.04", Arch: "amd64", CgroupVer: 2},
		{ID: "ubuntu", VersionID: "24.04", Arch: "amd64", CgroupVer: 2},
		{ID: "ubuntu", VersionID: "26.04", Arch: "amd64", CgroupVer: 2},
		{ID: "ubuntu", VersionID: "26.04.1", Arch: "arm64", CgroupVer: 2},
		{ID: "debian", VersionID: "12", Arch: "amd64", CgroupVer: 2},
		{ID: "debian", VersionID: "13", Arch: "amd64", CgroupVer: 2},
		{ID: "rocky", VersionID: "9.4", Arch: "amd64", CgroupVer: 2},
		{ID: "rocky", VersionID: "10.0", Arch: "arm64", CgroupVer: 2},
	}
	for _, osInfo := range supported {
		rep := common.ReportTier1Compatibility(runtimes.ProviderDotNet, osInfo, "10.0.16")
		if !rep.Supported || rep.Support != runtimes.SupportTier1 {
			t.Errorf("expected %s %s (%s) to be supported, got %+v", osInfo.ID, osInfo.VersionID, osInfo.Arch, rep)
		}
	}

	unsupported := []runtimes.OSReleaseInfo{
		{ID: "ubuntu", VersionID: "18.04", Arch: "amd64"},
		{ID: "alpine", VersionID: "3.20", Arch: "amd64"},
	}
	for _, osInfo := range unsupported {
		rep := common.ReportTier1Compatibility(runtimes.ProviderDotNet, osInfo, "10.0.16")
		if rep.Supported || rep.Support != runtimes.SupportUnsupported {
			t.Errorf("expected %s %s to be unsupported, got %+v", osInfo.ID, osInfo.VersionID, rep)
		}
	}
}
