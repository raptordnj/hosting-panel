package providers_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes/providers"
	"github.com/hosting-panel/hosting-panel/tests/conformance"
)

type allProvidersFakeNode struct {
	id     string
	osInfo runtimes.OSReleaseInfo
}

func newAllProvidersFakeNode(osInfo runtimes.OSReleaseInfo) *allProvidersFakeNode {
	return &allProvidersFakeNode{
		id:     "node-all-providers-1",
		osInfo: osInfo,
	}
}

func (n *allProvidersFakeNode) NodeID() string { return n.id }

func (n *allProvidersFakeNode) OSInfo(context.Context) (runtimes.OSReleaseInfo, error) {
	return n.osInfo, nil
}

func (n *allProvidersFakeNode) FileExists(_ context.Context, path string) (bool, error) {
	if strings.Contains(path, "0.0.1-missing") {
		return false, nil
	}
	if strings.HasPrefix(path, "/usr/bin/php") {
		switch path {
		case "/usr/bin/php8.4", "/usr/bin/php8.3", "/usr/bin/php8.2":
			return true, nil
		default:
			return false, nil
		}
	}
	return true, nil
}

func (n *allProvidersFakeNode) RunCommand(_ context.Context, req runtimes.CommandRequest) (runtimes.CommandResult, error) {
	if len(req.Command) == 0 {
		return runtimes.CommandResult{ExitCode: 1, Stderr: "empty command"}, nil
	}
	cmd0 := req.Command[0]
	switch {
	case cmd0 == "nginx" && len(req.Command) >= 2 && req.Command[1] == "-v":
		return runtimes.CommandResult{ExitCode: 0, Stderr: "nginx version: nginx/1.26.3\n"}, nil
	case cmd0 == "ls" && len(req.Command) >= 3 && req.Command[2] == "/opt/runtimes/go":
		return runtimes.CommandResult{ExitCode: 0, Stdout: "1.24.2\n1.23.8\n"}, nil
	case cmd0 == "ls" && len(req.Command) >= 3 && req.Command[2] == "/opt/runtimes/dotnet":
		return runtimes.CommandResult{ExitCode: 0, Stdout: "8.0.14\n9.0.4\n"}, nil
	case cmd0 == "ls" && len(req.Command) >= 3 && req.Command[2] == "/opt/runtimes/node":
		return runtimes.CommandResult{ExitCode: 0, Stdout: "22.14.0\n20.19.0\n"}, nil
	case cmd0 == "ls" && len(req.Command) >= 3 && req.Command[2] == "/opt/runtimes/bun":
		return runtimes.CommandResult{ExitCode: 0, Stdout: "1.2.4\n"}, nil
	case cmd0 == "ls" && len(req.Command) >= 3 && req.Command[2] == "/opt/runtimes/python":
		return runtimes.CommandResult{ExitCode: 0, Stdout: "3.13.2\n3.12.9\n"}, nil
	case cmd0 == "ls" && len(req.Command) >= 3 && req.Command[2] == "/opt/runtimes/php":
		return runtimes.CommandResult{ExitCode: 0, Stdout: "8.3.20\n"}, nil
	case cmd0 == "go" && len(req.Command) >= 2 && req.Command[1] == "version":
		return runtimes.CommandResult{ExitCode: 0, Stdout: "go version go1.24.2 linux/amd64\n"}, nil
	case cmd0 == "dotnet" && len(req.Command) >= 2 && req.Command[1] == "--list-runtimes":
		return runtimes.CommandResult{ExitCode: 0, Stdout: "Microsoft.AspNetCore.App 8.0.14 [/opt/runtimes/dotnet/8.0.14/runtime/shared/Microsoft.AspNetCore.App]\n"}, nil
	case cmd0 == "dotnet" && len(req.Command) >= 2 && req.Command[1] == "--list-sdks":
		return runtimes.CommandResult{ExitCode: 0, Stdout: "9.0.4 [/opt/runtimes/dotnet/9.0.4/sdk/sdk]\n"}, nil
	case cmd0 == "node" && len(req.Command) >= 2 && req.Command[1] == "--version":
		return runtimes.CommandResult{ExitCode: 0, Stdout: "v22.14.0\n"}, nil
	case cmd0 == "bun" && len(req.Command) >= 2 && req.Command[1] == "--version":
		return runtimes.CommandResult{ExitCode: 0, Stdout: "1.2.4\n"}, nil
	case cmd0 == "/usr/bin/php8.4" && len(req.Command) == 2 && req.Command[1] == "-v":
		return runtimes.CommandResult{ExitCode: 0, Stdout: "PHP 8.4.6 (cli) (NTS)\n"}, nil
	case cmd0 == "/usr/bin/php8.3" && len(req.Command) == 2 && req.Command[1] == "-v":
		return runtimes.CommandResult{ExitCode: 0, Stdout: "PHP 8.3.20 (cli) (NTS)\n"}, nil
	case cmd0 == "/usr/bin/php8.2" && len(req.Command) == 2 && req.Command[1] == "-v":
		return runtimes.CommandResult{ExitCode: 0, Stdout: "PHP 8.2.28 (cli) (NTS)\n"}, nil
	case cmd0 == "stat" && len(req.Command) == 4 && req.Command[1] == "-c" && req.Command[2] == "%a":
		return runtimes.CommandResult{ExitCode: 0, Stdout: "640\n"}, nil
	case cmd0 == "od":
		return runtimes.CommandResult{ExitCode: 0, Stdout: " 7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00 03 00 3e 00\n"}, nil
	case cmd0 == "sha256sum":
		return runtimes.CommandResult{ExitCode: 0, Stdout: strings.Repeat("a", 64) + "  /srv/apps/app_conformance_1/releases/rel-1/conformance-app\n"}, nil
	default:
		return runtimes.CommandResult{ExitCode: 0, Stdout: "ok\n"}, nil
	}
}

func TestRegisterAllPassesConformanceSuiteForAll7Providers(t *testing.T) {
	if err := providers.RegisterAll(nil); !errors.Is(err, runtimes.ErrInvalidInput) {
		t.Fatalf("RegisterAll(nil) error = %v, want ErrInvalidInput", err)
	}

	reg := runtimes.NewRegistry()
	if err := providers.RegisterAll(reg); err != nil {
		t.Fatalf("RegisterAll failed: %v", err)
	}

	// Duplicate registration fails closed.
	if err := providers.RegisterAll(reg); !errors.Is(err, runtimes.ErrDuplicateProvider) {
		t.Fatalf("second RegisterAll error = %v, want ErrDuplicateProvider", err)
	}

	all := reg.All()
	if len(all) != 7 {
		t.Fatalf("expected exactly 7 registered providers, got %d", len(all))
	}

	wantIDs := map[runtimes.ProviderID]bool{
		runtimes.ProviderStatic: true,
		runtimes.ProviderProxy:  true,
		runtimes.ProviderGo:     true,
		runtimes.ProviderDotNet: true,
		runtimes.ProviderNodeJS: true,
		runtimes.ProviderPython: true,
		runtimes.ProviderPHP:    true,
	}
	for _, p := range all {
		if !wantIDs[p.ID()] {
			t.Fatalf("unexpected registered provider ID %q", p.ID())
		}
		delete(wantIDs, p.ID())
	}
	if len(wantIDs) != 0 {
		t.Fatalf("missing expected providers: %v", wantIDs)
	}

	for _, p := range all {
		p := p
		t.Run(string(p.ID()), func(t *testing.T) {
			for _, distro := range conformance.Tier1Distros {
				distro := distro
				t.Run(distro.ID+"-"+distro.VersionID, func(t *testing.T) {
					conformance.RunProviderContractSuite(t, p, newAllProvidersFakeNode(distro))
				})
			}
		})
	}
}
