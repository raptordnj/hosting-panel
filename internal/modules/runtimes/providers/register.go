package providers

import (
	"fmt"

	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes/providers/dotnet"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes/providers/golang"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes/providers/nodejs"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes/providers/php"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes/providers/proxy"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes/providers/python"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes/providers/static"
)

// RegisterAll registers all 7 built-in runtime providers (static, proxy, go,
// dotnet, nodejs, python, php) into reg. It fails fast if reg is nil or any
// registration fails.
func RegisterAll(reg *runtimes.Registry) error {
	if reg == nil {
		return fmt.Errorf("%w: runtime registry must not be nil", runtimes.ErrInvalidInput)
	}

	all := []runtimes.RuntimeProvider{
		static.NewProvider(),
		proxy.NewProvider(),
		golang.NewProvider(),
		dotnet.NewProvider(),
		nodejs.NewProvider(),
		python.NewProvider(),
		php.NewProvider(),
	}
	for _, p := range all {
		if err := reg.Register(p); err != nil {
			return fmt.Errorf("register runtime provider %q: %w", p.ID(), err)
		}
	}
	return nil
}
