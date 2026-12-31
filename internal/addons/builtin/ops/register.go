package ops

import (
	"errors"
	"fmt"

	"github.com/hosting-panel/hosting-panel/internal/core/addons"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
)

// Deps carries optional domain service references and readiness health probes for
// all 8 built-in operational domain addons.
//
// All fields are optional:
//   - Service references mark service_wired=true in health/status metadata when non-nil.
//   - Domain-specific *Probe callbacks override DefaultProbe for that domain.
//   - When no probe is set, the addon defaults to sdk.HealthHealthy once started.
//   - When a probe returns a non-nil error, the addon reports sdk.HealthDegraded.
type Deps struct {
	Files         any
	Access        any
	Domains       any
	Cron          any
	Databases     any
	Backups       any
	Security      any
	Observability any

	FilesProbe         HealthProbe
	AccessProbe        HealthProbe
	DomainsProbe       HealthProbe
	CronProbe          HealthProbe
	DatabasesProbe     HealthProbe
	BackupsProbe       HealthProbe
	SecurityProbe      HealthProbe
	ObservabilityProbe HealthProbe

	// DefaultProbe is an optional fallback readiness check used for any domain
	// without a domain-specific probe.
	DefaultProbe HealthProbe
}

func resolveProbe(domainProbe, defaultProbe HealthProbe) HealthProbe {
	if domainProbe != nil {
		return domainProbe
	}
	return defaultProbe
}

// All returns all 8 built-in Tier-1 operational domain addons in deterministic order.
func All(deps Deps) []sdk.Addon {
	return []sdk.Addon{
		NewFilesAddon(deps.Files, resolveProbe(deps.FilesProbe, deps.DefaultProbe)),
		NewAccessAddon(deps.Access, resolveProbe(deps.AccessProbe, deps.DefaultProbe)),
		NewDomainsAddon(deps.Domains, resolveProbe(deps.DomainsProbe, deps.DefaultProbe)),
		NewCronAddon(deps.Cron, resolveProbe(deps.CronProbe, deps.DefaultProbe)),
		NewDatabasesAddon(deps.Databases, resolveProbe(deps.DatabasesProbe, deps.DefaultProbe)),
		NewBackupsAddon(deps.Backups, resolveProbe(deps.BackupsProbe, deps.DefaultProbe)),
		NewSecurityAddon(deps.Security, resolveProbe(deps.SecurityProbe, deps.DefaultProbe)),
		NewObservabilityAddon(deps.Observability, resolveProbe(deps.ObservabilityProbe, deps.DefaultProbe)),
	}
}

// RegisterAll registers all 8 built-in Tier-1 operational domain addons into reg.
func RegisterAll(reg *addons.Registry, deps Deps) error {
	if reg == nil {
		return errors.New("ops: addon registry must not be nil")
	}
	for _, addon := range All(deps) {
		if err := reg.Register(addon); err != nil {
			return fmt.Errorf("ops: register %q: %w", addon.Manifest().ID, err)
		}
	}
	return nil
}
