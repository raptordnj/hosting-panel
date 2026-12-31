package addons

import (
	"errors"
	"fmt"
)

var (
	// ErrInvalidManifest is returned when an addon manifest or capability spec fails validation.
	ErrInvalidManifest = errors.New("addons: invalid manifest")
	// ErrInvalidSignature is returned when Ed25519 signature or SHA-256 checksum verification fails.
	ErrInvalidSignature = errors.New("addons: invalid signature")
	// ErrAddonAlreadyRegistered is returned when registering a duplicate addon ID.
	ErrAddonAlreadyRegistered = errors.New("addons: already registered")
	// ErrAddonNotFound is returned when an addon ID does not exist in the registry or store.
	ErrAddonNotFound = errors.New("addons: not found")
	// ErrAddonDisabled is returned when invoking a route or capability of a disabled addon.
	ErrAddonDisabled = errors.New("addons: addon is disabled")
	// ErrAddonIsolated is returned fast-fail when an addon's circuit breaker is ISOLATED.
	ErrAddonIsolated = errors.New("addons: addon circuit breaker is isolated")
	// ErrBulkheadSaturated is returned when an addon's concurrency bulkhead semaphore is full.
	ErrBulkheadSaturated = errors.New("addons: addon concurrency bulkhead saturated")
	// ErrDependencyMissing is returned when a required dependency is not installed or enabled.
	ErrDependencyMissing = errors.New("addons: missing required dependency")
	// ErrDependencyConflict is returned when uninstalling/disabling an addon depended on by an enabled addon.
	ErrDependencyConflict = errors.New("addons: dependency conflict")
	// ErrDependencyCycle is returned when addon dependencies form a cycle.
	ErrDependencyCycle = errors.New("addons: dependency cycle detected")
	// ErrInvalidSchemaName is returned when an addon schema name violates strict `addon_<slug>` rules.
	ErrInvalidSchemaName = errors.New("addons: invalid schema name")
	// ErrSchemaEscapeAttempt is returned when addon migration SQL attempts to access outside its isolated schema.
	ErrSchemaEscapeAttempt = errors.New("addons: migration SQL schema escape rejected")
	// ErrMigrationChecksumMismatch is returned when an already-applied migration version has altered SQL.
	ErrMigrationChecksumMismatch = errors.New("addons: migration checksum mismatch")
	// ErrScopeViolation is returned when an addon attempts to access cache keys, tags, or events outside its declared scope.
	ErrScopeViolation = errors.New("addons: capability scope violation")
	// ErrHookTimeout is returned when a sync lifecycle hook exceeds its bounded timeout.
	ErrHookTimeout = errors.New("addons: sync hook timed out")
	// ErrNilDB is returned when a PostgreSQL store or migrator is initialized with a nil DB executor.
	ErrNilDB = errors.New("addons: database executor must not be nil")
)

// PanicError wraps a recovered panic from an addon lifecycle method, route handler, or hook.
type PanicError struct {
	AddonID string
	Value   any
	Stack   string
}

func (e *PanicError) Error() string {
	return fmt.Sprintf("addons: panic recovered in addon %q: %v", e.AddonID, e.Value)
}
