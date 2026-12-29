package observability

import (
	"encoding/json"
	"slices"
	"time"
)

// WizardStepDefinition describes one of the 10 steps in the Application Creation Wizard.
type WizardStepDefinition struct {
	Step        int    `json:"step"`
	ID          string `json:"id"`
	Title       string `json:"title"`
	Description string `json:"description"`
}

// WizardProbeDefault describes default readiness/liveness probe parameters for a runtime or framework.
type WizardProbeDefault struct {
	Type               string `json:"type"` // "http", "tcp", "command"
	Path               string `json:"path,omitempty"`
	ExpectedStatusCode int    `json:"expected_status_code,omitempty"`
	IntervalSec        int    `json:"interval_sec"`
	TimeoutSec         int    `json:"timeout_sec"`
	FailureThreshold   int    `json:"failure_threshold"`
}

// WizardResourceDefaults defines default cgroup v2 and disk resource suggestions for a runtime.
type WizardResourceDefaults struct {
	CPUMillicores int `json:"cpu_millicores"`
	MemoryMB      int `json:"memory_mb"`
	DiskGB        int `json:"disk_gb"`
	TasksMax      int `json:"tasks_max"`
}

// FrameworkPreset defines an overridable framework preset for a runtime provider.
type FrameworkPreset struct {
	ID                 string             `json:"id"`
	DisplayName        string             `json:"display_name"`
	InstallCommand     []string           `json:"install_command,omitempty"`
	BuildCommand       []string           `json:"build_command,omitempty"`
	StartCommand       []string           `json:"start_command,omitempty"`
	DocumentRoot       string             `json:"document_root,omitempty"`
	OutputDir          string             `json:"output_dir,omitempty"`
	SPAFallback        bool               `json:"spa_fallback,omitempty"`
	DefaultProbe       WizardProbeDefault `json:"default_probe"`
	SupportsMigrations bool               `json:"supports_migrations"`
	SupportsWorkers    bool               `json:"supports_workers"`
	SupportsTimers     bool               `json:"supports_timers"`
}

// Clone returns a deep defensive copy of FrameworkPreset.
func (f FrameworkPreset) Clone() FrameworkPreset {
	out := f
	if len(f.InstallCommand) > 0 {
		out.InstallCommand = slices.Clone(f.InstallCommand)
	}
	if len(f.BuildCommand) > 0 {
		out.BuildCommand = slices.Clone(f.BuildCommand)
	}
	if len(f.StartCommand) > 0 {
		out.StartCommand = slices.Clone(f.StartCommand)
	}
	return out
}

// StepVisibilityRule drives dynamic step and field visibility in the 10-step Wizard UI.
type StepVisibilityRule struct {
	Visible  bool     `json:"visible"`
	Required bool     `json:"required"`
	Fields   []string `json:"fields,omitempty"`
	Note     string   `json:"note,omitempty"`
}

// Clone returns a deep defensive copy of StepVisibilityRule.
func (r StepVisibilityRule) Clone() StepVisibilityRule {
	out := r
	if len(r.Fields) > 0 {
		out.Fields = slices.Clone(r.Fields)
	}
	return out
}

// WizardFieldSchema describes a runtime-specific wizard form field.
type WizardFieldSchema struct {
	Name        string   `json:"name"`
	StepID      string   `json:"step_id"`
	Label       string   `json:"label"`
	Type        string   `json:"type"` // "string", "number", "boolean", "select", "string_list"
	Required    bool     `json:"required"`
	Default     string   `json:"default,omitempty"`
	Options     []string `json:"options,omitempty"`
	Description string   `json:"description,omitempty"`
}

// Clone returns a deep defensive copy of WizardFieldSchema.
func (f WizardFieldSchema) Clone() WizardFieldSchema {
	out := f
	if len(f.Options) > 0 {
		out.Options = slices.Clone(f.Options)
	}
	return out
}

// RuntimeWizardSchema defines the complete wizard metadata for one of the 7 runtime providers.
type RuntimeWizardSchema struct {
	ProviderID             string                        `json:"provider_id"`
	DisplayName            string                        `json:"display_name"`
	Description            string                        `json:"description"`
	Category               string                        `json:"category"` // "dynamic", "static", "proxy"
	DefaultVersion         string                        `json:"default_version,omitempty"`
	RequiresRuntimeVersion bool                          `json:"requires_runtime_version"`
	RequiresProcessUnit    bool                          `json:"requires_process_unit"`
	RequiresListenPort     bool                          `json:"requires_listen_port"`
	SupportsWorkerOnly     bool                          `json:"supports_worker_only"`
	SourceTypes            []string                      `json:"source_types"`
	PackageManagers        []string                      `json:"package_managers"`
	ProcessManagers        []string                      `json:"process_managers"`
	MigrationPolicies      []string                      `json:"migration_policies,omitempty"`
	DefaultMigrationPolicy string                        `json:"default_migration_policy,omitempty"`
	Frameworks             []FrameworkPreset             `json:"frameworks"`
	DefaultProbe           WizardProbeDefault            `json:"default_probe"`
	DefaultResources       WizardResourceDefaults        `json:"default_resources"`
	StepVisibility         map[string]StepVisibilityRule `json:"step_visibility"`
	ExtraFields            []WizardFieldSchema           `json:"extra_fields,omitempty"`
}

// Clone returns a deeply isolated copy of RuntimeWizardSchema so cached L1 snapshots are immutable.
func (r RuntimeWizardSchema) Clone() RuntimeWizardSchema {
	out := r
	if len(r.SourceTypes) > 0 {
		out.SourceTypes = slices.Clone(r.SourceTypes)
	}
	if len(r.PackageManagers) > 0 {
		out.PackageManagers = slices.Clone(r.PackageManagers)
	}
	if len(r.ProcessManagers) > 0 {
		out.ProcessManagers = slices.Clone(r.ProcessManagers)
	}
	if len(r.MigrationPolicies) > 0 {
		out.MigrationPolicies = slices.Clone(r.MigrationPolicies)
	}
	if len(r.Frameworks) > 0 {
		out.Frameworks = make([]FrameworkPreset, len(r.Frameworks))
		for i, fw := range r.Frameworks {
			out.Frameworks[i] = fw.Clone()
		}
	}
	if len(r.StepVisibility) > 0 {
		out.StepVisibility = make(map[string]StepVisibilityRule, len(r.StepVisibility))
		for k, v := range r.StepVisibility {
			out.StepVisibility[k] = v.Clone()
		}
	}
	if len(r.ExtraFields) > 0 {
		out.ExtraFields = make([]WizardFieldSchema, len(r.ExtraFields))
		for i, ef := range r.ExtraFields {
			out.ExtraFields[i] = ef.Clone()
		}
	}
	return out
}

// WizardSchemaCatalogSnapshot is a deeply immutable, zero-copy L1-only snapshot
// cached under observability:wizard:v1:schemas (DisableL2=true, L1=5m, Miss=30s).
// All backing slices and maps are unexported and defensively cloned on construction and read.
type WizardSchemaCatalogSnapshot struct {
	version     string
	generatedAt time.Time
	steps       []WizardStepDefinition
	runtimes    []RuntimeWizardSchema
}

// NewWizardSchemaCatalogSnapshot constructs an immutable WizardSchemaCatalogSnapshot.
func NewWizardSchemaCatalogSnapshot(
	version string,
	steps []WizardStepDefinition,
	runtimes []RuntimeWizardSchema,
	generatedAt time.Time,
) *WizardSchemaCatalogSnapshot {
	if version == "" {
		version = "v1"
	}
	stepsCopy := make([]WizardStepDefinition, len(steps))
	copy(stepsCopy, steps)

	rtCopy := make([]RuntimeWizardSchema, len(runtimes))
	for i, rt := range runtimes {
		rtCopy[i] = rt.Clone()
	}

	return &WizardSchemaCatalogSnapshot{
		version:     version,
		generatedAt: generatedAt.UTC(),
		steps:       stepsCopy,
		runtimes:    rtCopy,
	}
}

// Version returns the schema catalog version string.
func (s *WizardSchemaCatalogSnapshot) Version() string {
	if s == nil {
		return ""
	}
	return s.version
}

// GeneratedAt returns the snapshot generation timestamp.
func (s *WizardSchemaCatalogSnapshot) GeneratedAt() time.Time {
	if s == nil {
		return time.Time{}
	}
	return s.generatedAt
}

// Steps returns a defensive copy of all 10 wizard step definitions.
func (s *WizardSchemaCatalogSnapshot) Steps() []WizardStepDefinition {
	if s == nil || len(s.steps) == 0 {
		return []WizardStepDefinition{}
	}
	out := make([]WizardStepDefinition, len(s.steps))
	copy(out, s.steps)
	return out
}

// Runtimes returns a deeply isolated defensive copy of all 7 runtime wizard schemas.
func (s *WizardSchemaCatalogSnapshot) Runtimes() []RuntimeWizardSchema {
	if s == nil || len(s.runtimes) == 0 {
		return []RuntimeWizardSchema{}
	}
	out := make([]RuntimeWizardSchema, len(s.runtimes))
	for i, rt := range s.runtimes {
		out[i] = rt.Clone()
	}
	return out
}

// Runtime returns a deeply isolated copy of a single runtime schema by provider ID.
func (s *WizardSchemaCatalogSnapshot) Runtime(providerID string) (RuntimeWizardSchema, bool) {
	if s == nil {
		return RuntimeWizardSchema{}, false
	}
	for _, rt := range s.runtimes {
		if rt.ProviderID == providerID {
			return rt.Clone(), true
		}
	}
	return RuntimeWizardSchema{}, false
}

type wizardCatalogWire struct {
	Version     string                 `json:"version"`
	GeneratedAt time.Time              `json:"generated_at"`
	Steps       []WizardStepDefinition `json:"steps"`
	Runtimes    []RuntimeWizardSchema  `json:"runtimes"`
}

// MarshalJSON encodes the immutable snapshot cleanly for HTTP responses.
func (s *WizardSchemaCatalogSnapshot) MarshalJSON() ([]byte, error) {
	return json.Marshal(wizardCatalogWire{
		Version:     s.Version(),
		GeneratedAt: s.GeneratedAt(),
		Steps:       s.Steps(),
		Runtimes:    s.Runtimes(),
	})
}

// UnmarshalJSON reconstructs a deeply isolated WizardSchemaCatalogSnapshot.
func (s *WizardSchemaCatalogSnapshot) UnmarshalJSON(data []byte) error {
	var wire wizardCatalogWire
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	*s = *NewWizardSchemaCatalogSnapshot(wire.Version, wire.Steps, wire.Runtimes, wire.GeneratedAt)
	return nil
}

// BuildDefaultWizardSchemaCatalog builds the canonical 10-step wizard catalog covering
// all 7 supported runtime providers (php, nodejs, python, go, dotnet, static, proxy).
func BuildDefaultWizardSchemaCatalog(generatedAt time.Time) *WizardSchemaCatalogSnapshot {
	if generatedAt.IsZero() {
		generatedAt = time.Now().UTC()
	}

	steps := []WizardStepDefinition{
		{Step: 1, ID: "application_type", Title: "Application Type", Description: "Select one of the 7 supported runtime providers."},
		{Step: 2, ID: "scope_domain_node", Title: "Scope, Domain & Target Server", Description: "Choose authorized Zone/Subzone scope, domains, and assigned Linux host node."},
		{Step: 3, ID: "runtime_version", Title: "Runtime Version", Description: "Select an installed compatible runtime version on the target node."},
		{Step: 4, ID: "source", Title: "Source", Description: "Configure Git repository, archive upload, or precompiled binary source."},
		{Step: 5, ID: "build_startup", Title: "Build & Startup Configuration", Description: "Choose framework preset, package manager, build/start commands, workers, and migration policy."},
		{Step: 6, ID: "environment", Title: "Environment Variables", Description: "Configure encrypted environment variables and secrets (0640 on disk, masked in UI)."},
		{Step: 7, ID: "port_process_resources", Title: "Port, Process & Resource Limits", Description: "Configure managed localhost port, systemd/PM2 supervision, and cgroups v2 quotas."},
		{Step: 8, ID: "database_cache", Title: "Database & Cache Association", Description: "Attach managed PostgreSQL, MySQL, Redis, or Valkey databases."},
		{Step: 9, ID: "ssl_nginx", Title: "SSL & Nginx Configuration", Description: "Configure automated ACME TLS, HTTPS redirect, HSTS, WebSocket/gRPC, and routing options."},
		{Step: 10, ID: "review_provision", Title: "Review & Provision", Description: "Run pre-flight validation checks, inspect generated configs, and launch streaming deployment."},
	}

	standardMigrationPolicies := []string{"MANUAL_ONLY", "AUTO_WITH_SNAPSHOT", "AUTO"}

	runtimes := []RuntimeWizardSchema{
		{
			ProviderID:             "php",
			DisplayName:            "PHP",
			Description:            "Coexisting PHP 8.2/8.3/8.4 with dedicated per-application PHP-FPM pools, Composer v2, and Laravel/Symfony/WordPress support.",
			Category:               "dynamic",
			DefaultVersion:         "8.3.20",
			RequiresRuntimeVersion: true,
			RequiresProcessUnit:    true,
			RequiresListenPort:     false,
			SupportsWorkerOnly:     true,
			SourceTypes:            []string{"git", "archive"},
			PackageManagers:        []string{"composer"},
			ProcessManagers:        []string{"php-fpm", "systemd"},
			MigrationPolicies:      standardMigrationPolicies,
			DefaultMigrationPolicy: "MANUAL_ONLY",
			Frameworks: []FrameworkPreset{
				{
					ID:                 "laravel",
					DisplayName:        "Laravel",
					InstallCommand:     []string{"composer", "install", "--no-dev", "--optimize-autoloader"},
					BuildCommand:       []string{"php", "artisan", "optimize"},
					DocumentRoot:       "public",
					DefaultProbe:       WizardProbeDefault{Type: "http", Path: "/up", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
					SupportsMigrations: true,
					SupportsWorkers:    true,
					SupportsTimers:     true,
				},
				{
					ID:                 "symfony",
					DisplayName:        "Symfony",
					InstallCommand:     []string{"composer", "install", "--no-dev", "--optimize-autoloader"},
					BuildCommand:       []string{"php", "bin/console", "cache:warmup", "--env=prod"},
					DocumentRoot:       "public",
					DefaultProbe:       WizardProbeDefault{Type: "http", Path: "/", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
					SupportsMigrations: true,
					SupportsWorkers:    true,
					SupportsTimers:     true,
				},
				{
					ID:                 "wordpress",
					DisplayName:        "WordPress",
					DocumentRoot:       ".",
					DefaultProbe:       WizardProbeDefault{Type: "http", Path: "/", ExpectedStatusCode: 200, IntervalSec: 30, TimeoutSec: 5, FailureThreshold: 3},
					SupportsMigrations: false,
					SupportsWorkers:    false,
					SupportsTimers:     true,
				},
				{
					ID:                 "codeigniter",
					DisplayName:        "CodeIgniter",
					InstallCommand:     []string{"composer", "install", "--no-dev", "--optimize-autoloader"},
					DocumentRoot:       "public",
					DefaultProbe:       WizardProbeDefault{Type: "http", Path: "/", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
					SupportsMigrations: true,
					SupportsWorkers:    false,
					SupportsTimers:     false,
				},
				{
					ID:                 "generic",
					DisplayName:        "Generic PHP",
					DocumentRoot:       "public",
					DefaultProbe:       WizardProbeDefault{Type: "http", Path: "/", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
					SupportsMigrations: false,
					SupportsWorkers:    false,
					SupportsTimers:     false,
				},
			},
			DefaultProbe:     WizardProbeDefault{Type: "http", Path: "/", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
			DefaultResources: WizardResourceDefaults{CPUMillicores: 500, MemoryMB: 256, DiskGB: 2, TasksMax: 128},
			StepVisibility: map[string]StepVisibilityRule{
				"application_type":       {Visible: true, Required: true, Fields: []string{"provider_id"}},
				"scope_domain_node":      {Visible: true, Required: true, Fields: []string{"zone_id", "subzone_id", "name", "slug", "primary_domain", "domains", "target_node_id"}},
				"runtime_version":        {Visible: true, Required: true, Fields: []string{"runtime_version", "extensions"}},
				"source":                 {Visible: true, Required: true, Fields: []string{"source_type", "git_url", "git_ref", "archive"}},
				"build_startup":          {Visible: true, Required: true, Fields: []string{"framework", "package_manager", "document_root", "install_command", "build_command", "migration_policy", "laravel_queue_names", "scheduler_calendar"}},
				"environment":            {Visible: true, Required: false, Fields: []string{"env_vars", "env_import"}},
				"port_process_resources": {Visible: true, Required: true, Fields: []string{"process_manager", "fpm_max_children", "octane_enabled", "cpu_millicores", "memory_mb", "disk_gb", "tasks_max"}},
				"database_cache":         {Visible: true, Required: false, Fields: []string{"db_attachments"}},
				"ssl_nginx":              {Visible: true, Required: true, Fields: []string{"tls_enabled", "tls_challenge", "force_https", "hsts_enabled", "client_max_body_size_mb", "reverb_domain"}},
				"review_provision":       {Visible: true, Required: true, Fields: []string{"preflight", "config_preview"}},
			},
			ExtraFields: []WizardFieldSchema{
				{Name: "document_root", StepID: "build_startup", Label: "Document Root", Type: "string", Default: "public", Description: "Relative public directory served by Nginx FastCGI."},
				{Name: "extensions", StepID: "runtime_version", Label: "PHP Extensions", Type: "string_list", Description: "Comma-separated PHP extensions (e.g. pdo_pgsql,redis,intl,mbstring)."},
				{Name: "octane_enabled", StepID: "port_process_resources", Label: "Enable Laravel Octane", Type: "boolean", Default: "false", Description: "Serve Laravel via Swoole/FrankenPHP/RoadRunner under systemd."},
			},
		},
		{
			ProviderID:             "nodejs",
			DisplayName:            "Node.js / Bun",
			Description:            "Coexisting Node.js LTS/Current and optional Bun runtimes with npm/pnpm/yarn/corepack, monorepo support, WebSocket proxying, and systemd or isolated PM2.",
			Category:               "dynamic",
			DefaultVersion:         "22.14.0",
			RequiresRuntimeVersion: true,
			RequiresProcessUnit:    true,
			RequiresListenPort:     true,
			SupportsWorkerOnly:     true,
			SourceTypes:            []string{"git", "archive"},
			PackageManagers:        []string{"npm", "pnpm", "yarn", "corepack", "bun"},
			ProcessManagers:        []string{"systemd", "pm2"},
			MigrationPolicies:      standardMigrationPolicies,
			DefaultMigrationPolicy: "MANUAL_ONLY",
			Frameworks: []FrameworkPreset{
				{
					ID:                 "nextjs",
					DisplayName:        "Next.js (SSR / Standalone)",
					InstallCommand:     []string{"npm", "ci"},
					BuildCommand:       []string{"npm", "run", "build"},
					StartCommand:       []string{"npm", "run", "start"},
					DefaultProbe:       WizardProbeDefault{Type: "http", Path: "/", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
					SupportsMigrations: true,
					SupportsWorkers:    false,
					SupportsTimers:     false,
				},
				{
					ID:                 "nestjs",
					DisplayName:        "NestJS",
					InstallCommand:     []string{"npm", "ci"},
					BuildCommand:       []string{"npm", "run", "build"},
					StartCommand:       []string{"node", "dist/main.js"},
					DefaultProbe:       WizardProbeDefault{Type: "http", Path: "/health", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
					SupportsMigrations: true,
					SupportsWorkers:    true,
					SupportsTimers:     false,
				},
				{
					ID:                 "express",
					DisplayName:        "Express",
					InstallCommand:     []string{"npm", "ci"},
					StartCommand:       []string{"npm", "run", "start"},
					DefaultProbe:       WizardProbeDefault{Type: "http", Path: "/health", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
					SupportsMigrations: true,
					SupportsWorkers:    false,
					SupportsTimers:     false,
				},
				{
					ID:                 "fastify",
					DisplayName:        "Fastify",
					InstallCommand:     []string{"npm", "ci"},
					StartCommand:       []string{"npm", "run", "start"},
					DefaultProbe:       WizardProbeDefault{Type: "http", Path: "/health", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
					SupportsMigrations: true,
					SupportsWorkers:    false,
					SupportsTimers:     false,
				},
				{
					ID:                 "nuxt",
					DisplayName:        "Nuxt",
					InstallCommand:     []string{"npm", "ci"},
					BuildCommand:       []string{"npm", "run", "build"},
					StartCommand:       []string{"node", ".output/server/index.mjs"},
					DefaultProbe:       WizardProbeDefault{Type: "http", Path: "/", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
					SupportsMigrations: false,
					SupportsWorkers:    false,
					SupportsTimers:     false,
				},
				{
					ID:                 "remix",
					DisplayName:        "Remix",
					InstallCommand:     []string{"npm", "ci"},
					BuildCommand:       []string{"npm", "run", "build"},
					StartCommand:       []string{"npm", "run", "start"},
					DefaultProbe:       WizardProbeDefault{Type: "http", Path: "/", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
					SupportsMigrations: true,
					SupportsWorkers:    false,
					SupportsTimers:     false,
				},
				{
					ID:                 "sveltekit",
					DisplayName:        "SvelteKit",
					InstallCommand:     []string{"npm", "ci"},
					BuildCommand:       []string{"npm", "run", "build"},
					StartCommand:       []string{"node", "build/index.js"},
					DefaultProbe:       WizardProbeDefault{Type: "http", Path: "/", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
					SupportsMigrations: false,
					SupportsWorkers:    false,
					SupportsTimers:     false,
				},
				{
					ID:                 "astro",
					DisplayName:        "Astro (SSR)",
					InstallCommand:     []string{"npm", "ci"},
					BuildCommand:       []string{"npm", "run", "build"},
					StartCommand:       []string{"node", "dist/server/entry.mjs"},
					DefaultProbe:       WizardProbeDefault{Type: "http", Path: "/", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
					SupportsMigrations: false,
					SupportsWorkers:    false,
					SupportsTimers:     false,
				},
				{
					ID:                 "worker",
					DisplayName:        "Background Worker (BullMQ / Agenda)",
					InstallCommand:     []string{"npm", "ci"},
					StartCommand:       []string{"node", "dist/worker.js"},
					DefaultProbe:       WizardProbeDefault{Type: "command", IntervalSec: 30, TimeoutSec: 5, FailureThreshold: 3},
					SupportsMigrations: false,
					SupportsWorkers:    true,
					SupportsTimers:     false,
				},
				{
					ID:                 "generic",
					DisplayName:        "Generic Node.js HTTP",
					InstallCommand:     []string{"npm", "ci"},
					StartCommand:       []string{"npm", "run", "start"},
					DefaultProbe:       WizardProbeDefault{Type: "http", Path: "/health", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
					SupportsMigrations: true,
					SupportsWorkers:    true,
					SupportsTimers:     false,
				},
			},
			DefaultProbe:     WizardProbeDefault{Type: "http", Path: "/health", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
			DefaultResources: WizardResourceDefaults{CPUMillicores: 500, MemoryMB: 512, DiskGB: 2, TasksMax: 128},
			StepVisibility: map[string]StepVisibilityRule{
				"application_type":       {Visible: true, Required: true, Fields: []string{"provider_id"}},
				"scope_domain_node":      {Visible: true, Required: true, Fields: []string{"zone_id", "subzone_id", "name", "slug", "primary_domain", "domains", "target_node_id", "build_node_id"}},
				"runtime_version":        {Visible: true, Required: true, Fields: []string{"runtime_version", "runtime_engine"}},
				"source":                 {Visible: true, Required: true, Fields: []string{"source_type", "git_url", "git_ref", "archive"}},
				"build_startup":          {Visible: true, Required: true, Fields: []string{"framework", "package_manager", "working_dir", "install_command", "build_command", "start_command", "migration_policy"}},
				"environment":            {Visible: true, Required: false, Fields: []string{"env_vars", "env_import"}},
				"port_process_resources": {Visible: true, Required: true, Fields: []string{"port", "worker_only", "process_manager", "pm2_instances", "timeout_stop_sec", "cpu_millicores", "memory_mb", "disk_gb", "tasks_max"}},
				"database_cache":         {Visible: true, Required: false, Fields: []string{"db_attachments"}},
				"ssl_nginx":              {Visible: true, Required: true, Fields: []string{"tls_enabled", "tls_challenge", "force_https", "hsts_enabled", "websocket_enabled", "grpc_enabled", "proxy_read_timeout_sec"}},
				"review_provision":       {Visible: true, Required: true, Fields: []string{"preflight", "config_preview"}},
			},
			ExtraFields: []WizardFieldSchema{
				{Name: "runtime_engine", StepID: "runtime_version", Label: "JS Engine", Type: "select", Default: "node", Options: []string{"node", "bun"}, Description: "Run with Node.js or Bun runtime."},
				{Name: "working_dir", StepID: "build_startup", Label: "Working Directory (Monorepo)", Type: "string", Description: "Optional subdirectory for Turborepo/Nx monorepos."},
				{Name: "pm2_instances", StepID: "port_process_resources", Label: "PM2 Cluster Instances", Type: "number", Default: "1", Description: "Only applies when process_manager=pm2 (supervised inside single systemd unit)."},
			},
		},
		{
			ProviderID:             "python",
			DisplayName:            "Python",
			Description:            "Isolated per-application virtualenvs with Gunicorn/Uvicorn/Hypercorn/Waitress, Django/Flask/FastAPI presets, and Celery/Dramatiq/RQ workers.",
			Category:               "dynamic",
			DefaultVersion:         "3.12.9",
			RequiresRuntimeVersion: true,
			RequiresProcessUnit:    true,
			RequiresListenPort:     true,
			SupportsWorkerOnly:     true,
			SourceTypes:            []string{"git", "archive"},
			PackageManagers:        []string{"venv", "uv", "poetry", "pdm", "pip-tools", "pip"},
			ProcessManagers:        []string{"systemd"},
			MigrationPolicies:      standardMigrationPolicies,
			DefaultMigrationPolicy: "MANUAL_ONLY",
			Frameworks: []FrameworkPreset{
				{
					ID:                 "django",
					DisplayName:        "Django",
					InstallCommand:     []string{"pip", "install", "-r", "requirements.txt"},
					BuildCommand:       []string{"python", "manage.py", "collectstatic", "--noinput"},
					StartCommand:       []string{"gunicorn", "config.wsgi:application"},
					DefaultProbe:       WizardProbeDefault{Type: "http", Path: "/healthz", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
					SupportsMigrations: true,
					SupportsWorkers:    true,
					SupportsTimers:     true,
				},
				{
					ID:                 "fastapi",
					DisplayName:        "FastAPI",
					InstallCommand:     []string{"pip", "install", "-r", "requirements.txt"},
					StartCommand:       []string{"uvicorn", "app.main:app"},
					DefaultProbe:       WizardProbeDefault{Type: "http", Path: "/health", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
					SupportsMigrations: true,
					SupportsWorkers:    true,
					SupportsTimers:     false,
				},
				{
					ID:                 "flask",
					DisplayName:        "Flask",
					InstallCommand:     []string{"pip", "install", "-r", "requirements.txt"},
					StartCommand:       []string{"gunicorn", "app:app"},
					DefaultProbe:       WizardProbeDefault{Type: "http", Path: "/health", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
					SupportsMigrations: true,
					SupportsWorkers:    true,
					SupportsTimers:     false,
				},
				{
					ID:                 "starlette",
					DisplayName:        "Starlette",
					InstallCommand:     []string{"pip", "install", "-r", "requirements.txt"},
					StartCommand:       []string{"uvicorn", "main:app"},
					DefaultProbe:       WizardProbeDefault{Type: "http", Path: "/health", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
					SupportsMigrations: false,
					SupportsWorkers:    false,
					SupportsTimers:     false,
				},
				{
					ID:                 "sanic",
					DisplayName:        "Sanic",
					InstallCommand:     []string{"pip", "install", "-r", "requirements.txt"},
					StartCommand:       []string{"uvicorn", "server:app"},
					DefaultProbe:       WizardProbeDefault{Type: "http", Path: "/health", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
					SupportsMigrations: false,
					SupportsWorkers:    false,
					SupportsTimers:     false,
				},
				{
					ID:                 "pyramid",
					DisplayName:        "Pyramid",
					InstallCommand:     []string{"pip", "install", "-r", "requirements.txt"},
					StartCommand:       []string{"waitress-serve", "--call", "app:main"},
					DefaultProbe:       WizardProbeDefault{Type: "http", Path: "/", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
					SupportsMigrations: true,
					SupportsWorkers:    false,
					SupportsTimers:     false,
				},
				{
					ID:                 "celery",
					DisplayName:        "Celery / Dramatiq / RQ Worker",
					InstallCommand:     []string{"pip", "install", "-r", "requirements.txt"},
					StartCommand:       []string{"celery", "-A", "config", "worker"},
					DefaultProbe:       WizardProbeDefault{Type: "command", IntervalSec: 30, TimeoutSec: 5, FailureThreshold: 3},
					SupportsMigrations: false,
					SupportsWorkers:    true,
					SupportsTimers:     true,
				},
				{
					ID:                 "generic",
					DisplayName:        "Generic WSGI/ASGI",
					InstallCommand:     []string{"pip", "install", "-r", "requirements.txt"},
					StartCommand:       []string{"gunicorn", "wsgi:application"},
					DefaultProbe:       WizardProbeDefault{Type: "http", Path: "/health", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
					SupportsMigrations: true,
					SupportsWorkers:    true,
					SupportsTimers:     true,
				},
			},
			DefaultProbe:     WizardProbeDefault{Type: "http", Path: "/health", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
			DefaultResources: WizardResourceDefaults{CPUMillicores: 500, MemoryMB: 512, DiskGB: 2, TasksMax: 128},
			StepVisibility: map[string]StepVisibilityRule{
				"application_type":       {Visible: true, Required: true, Fields: []string{"provider_id"}},
				"scope_domain_node":      {Visible: true, Required: true, Fields: []string{"zone_id", "subzone_id", "name", "slug", "primary_domain", "domains", "target_node_id"}},
				"runtime_version":        {Visible: true, Required: true, Fields: []string{"runtime_version"}},
				"source":                 {Visible: true, Required: true, Fields: []string{"source_type", "git_url", "git_ref", "archive"}},
				"build_startup":          {Visible: true, Required: true, Fields: []string{"framework", "package_manager", "server", "app_module", "install_command", "build_command", "start_command", "migration_policy", "worker_type"}},
				"environment":            {Visible: true, Required: false, Fields: []string{"env_vars", "env_import"}},
				"port_process_resources": {Visible: true, Required: true, Fields: []string{"port", "worker_only", "workers", "max_requests", "cpu_millicores", "memory_mb", "disk_gb", "tasks_max"}},
				"database_cache":         {Visible: true, Required: false, Fields: []string{"db_attachments"}},
				"ssl_nginx":              {Visible: true, Required: true, Fields: []string{"tls_enabled", "tls_challenge", "force_https", "hsts_enabled", "websocket_enabled", "static_dir", "media_dir"}},
				"review_provision":       {Visible: true, Required: true, Fields: []string{"preflight", "config_preview"}},
			},
			ExtraFields: []WizardFieldSchema{
				{Name: "server", StepID: "build_startup", Label: "WSGI/ASGI Server", Type: "select", Default: "gunicorn", Options: []string{"gunicorn", "uvicorn", "hypercorn", "waitress"}},
				{Name: "app_module", StepID: "build_startup", Label: "Application Callable", Type: "string", Description: "e.g. config.wsgi:application or app.main:app"},
				{Name: "worker_type", StepID: "build_startup", Label: "Background Worker Engine", Type: "select", Options: []string{"celery", "dramatiq", "rq"}},
			},
		},
		{
			ProviderID:             "go",
			DisplayName:            "Go",
			Description:            "Source builds with coexisting Go toolchains or zero-toolchain precompiled Linux ELF binary deployments.",
			Category:               "dynamic",
			DefaultVersion:         "1.24.2",
			RequiresRuntimeVersion: false,
			RequiresProcessUnit:    true,
			RequiresListenPort:     true,
			SupportsWorkerOnly:     true,
			SourceTypes:            []string{"git", "archive", "binary"},
			PackageManagers:        []string{"go-mod"},
			ProcessManagers:        []string{"systemd"},
			MigrationPolicies:      standardMigrationPolicies,
			DefaultMigrationPolicy: "MANUAL_ONLY",
			Frameworks: []FrameworkPreset{
				{
					ID:                 "net/http",
					DisplayName:        "Standard net/http",
					BuildCommand:       []string{"go", "build", "-ldflags=-s -w", "-o", "app", "."},
					DefaultProbe:       WizardProbeDefault{Type: "http", Path: "/healthz", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
					SupportsMigrations: true,
					SupportsWorkers:    true,
					SupportsTimers:     true,
				},
				{
					ID:                 "gin",
					DisplayName:        "Gin",
					BuildCommand:       []string{"go", "build", "-ldflags=-s -w", "-o", "app", "."},
					DefaultProbe:       WizardProbeDefault{Type: "http", Path: "/healthz", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
					SupportsMigrations: true,
					SupportsWorkers:    true,
					SupportsTimers:     true,
				},
				{
					ID:                 "fiber",
					DisplayName:        "Fiber",
					BuildCommand:       []string{"go", "build", "-ldflags=-s -w", "-o", "app", "."},
					DefaultProbe:       WizardProbeDefault{Type: "http", Path: "/healthz", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
					SupportsMigrations: true,
					SupportsWorkers:    true,
					SupportsTimers:     true,
				},
				{
					ID:                 "echo",
					DisplayName:        "Echo",
					BuildCommand:       []string{"go", "build", "-ldflags=-s -w", "-o", "app", "."},
					DefaultProbe:       WizardProbeDefault{Type: "http", Path: "/healthz", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
					SupportsMigrations: true,
					SupportsWorkers:    true,
					SupportsTimers:     true,
				},
				{
					ID:                 "chi",
					DisplayName:        "Chi",
					BuildCommand:       []string{"go", "build", "-ldflags=-s -w", "-o", "app", "."},
					DefaultProbe:       WizardProbeDefault{Type: "http", Path: "/healthz", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
					SupportsMigrations: true,
					SupportsWorkers:    true,
					SupportsTimers:     true,
				},
				{
					ID:                 "beego",
					DisplayName:        "Beego",
					BuildCommand:       []string{"go", "build", "-ldflags=-s -w", "-o", "app", "."},
					DefaultProbe:       WizardProbeDefault{Type: "http", Path: "/healthz", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
					SupportsMigrations: true,
					SupportsWorkers:    true,
					SupportsTimers:     true,
				},
				{
					ID:                 "worker",
					DisplayName:        "Worker / Daemon Binary",
					BuildCommand:       []string{"go", "build", "-ldflags=-s -w", "-o", "worker", "."},
					DefaultProbe:       WizardProbeDefault{Type: "command", IntervalSec: 30, TimeoutSec: 5, FailureThreshold: 3},
					SupportsMigrations: false,
					SupportsWorkers:    true,
					SupportsTimers:     true,
				},
			},
			DefaultProbe:     WizardProbeDefault{Type: "http", Path: "/healthz", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
			DefaultResources: WizardResourceDefaults{CPUMillicores: 500, MemoryMB: 256, DiskGB: 1, TasksMax: 128},
			StepVisibility: map[string]StepVisibilityRule{
				"application_type":       {Visible: true, Required: true, Fields: []string{"provider_id"}},
				"scope_domain_node":      {Visible: true, Required: true, Fields: []string{"zone_id", "subzone_id", "name", "slug", "primary_domain", "domains", "target_node_id", "build_node_id"}},
				"runtime_version":        {Visible: true, Required: false, Fields: []string{"runtime_version"}, Note: "Not required when deploying a precompiled Linux ELF binary."},
				"source":                 {Visible: true, Required: true, Fields: []string{"source_type", "git_url", "git_ref", "archive", "binary_upload", "artifact_sha256"}},
				"build_startup":          {Visible: true, Required: true, Fields: []string{"framework", "artifact_mode", "main_package", "binary_name", "cgo_enabled", "build_command", "timer_schedule", "migration_policy"}},
				"environment":            {Visible: true, Required: false, Fields: []string{"env_vars", "env_import"}},
				"port_process_resources": {Visible: true, Required: true, Fields: []string{"port", "worker_only", "cpu_millicores", "memory_mb", "disk_gb", "tasks_max"}},
				"database_cache":         {Visible: true, Required: false, Fields: []string{"db_attachments"}},
				"ssl_nginx":              {Visible: true, Required: true, Fields: []string{"tls_enabled", "tls_challenge", "force_https", "hsts_enabled", "websocket_enabled", "grpc_enabled"}},
				"review_provision":       {Visible: true, Required: true, Fields: []string{"preflight", "config_preview"}},
			},
			ExtraFields: []WizardFieldSchema{
				{Name: "artifact_mode", StepID: "build_startup", Label: "Artifact Mode", Type: "select", Default: "source", Options: []string{"source", "prebuilt_binary"}},
				{Name: "main_package", StepID: "build_startup", Label: "Main Package", Type: "string", Default: ".", Description: "Package path passed to go build (e.g. ./cmd/api)."},
				{Name: "binary_name", StepID: "build_startup", Label: "Binary Name", Type: "string", Default: "app"},
				{Name: "cgo_enabled", StepID: "build_startup", Label: "CGO Enabled", Type: "select", Default: "0", Options: []string{"0", "1"}},
			},
		},
		{
			ProviderID:             "dotnet",
			DisplayName:            "ASP.NET Core / .NET",
			Description:            "Strict Runtime vs SDK separation supporting Framework-Dependent (FDD), Self-Contained (SCD), source builds, Kestrel Unix sockets, and Type=notify Worker Services.",
			Category:               "dynamic",
			DefaultVersion:         "8.0.14",
			RequiresRuntimeVersion: false,
			RequiresProcessUnit:    true,
			RequiresListenPort:     true,
			SupportsWorkerOnly:     true,
			SourceTypes:            []string{"git", "archive", "binary"},
			PackageManagers:        []string{"nuget"},
			ProcessManagers:        []string{"systemd"},
			MigrationPolicies:      standardMigrationPolicies,
			DefaultMigrationPolicy: "MANUAL_ONLY",
			Frameworks: []FrameworkPreset{
				{
					ID:                 "aspnet-core",
					DisplayName:        "ASP.NET Core Web / API",
					BuildCommand:       []string{"dotnet", "publish", "-c", "Release", "-o", "publish"},
					DefaultProbe:       WizardProbeDefault{Type: "http", Path: "/health", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
					SupportsMigrations: true,
					SupportsWorkers:    true,
					SupportsTimers:     false,
				},
				{
					ID:                 "minimal-api",
					DisplayName:        "Minimal API",
					BuildCommand:       []string{"dotnet", "publish", "-c", "Release", "-o", "publish"},
					DefaultProbe:       WizardProbeDefault{Type: "http", Path: "/health", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
					SupportsMigrations: true,
					SupportsWorkers:    false,
					SupportsTimers:     false,
				},
				{
					ID:                 "blazor",
					DisplayName:        "Blazor Server / Web App",
					BuildCommand:       []string{"dotnet", "publish", "-c", "Release", "-o", "publish"},
					DefaultProbe:       WizardProbeDefault{Type: "http", Path: "/", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
					SupportsMigrations: true,
					SupportsWorkers:    false,
					SupportsTimers:     false,
				},
				{
					ID:                 "worker-service",
					DisplayName:        ".NET Worker Service (IHostedService)",
					BuildCommand:       []string{"dotnet", "publish", "-c", "Release", "-o", "publish"},
					DefaultProbe:       WizardProbeDefault{Type: "command", IntervalSec: 30, TimeoutSec: 5, FailureThreshold: 3},
					SupportsMigrations: false,
					SupportsWorkers:    true,
					SupportsTimers:     false,
				},
			},
			DefaultProbe:     WizardProbeDefault{Type: "http", Path: "/health", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
			DefaultResources: WizardResourceDefaults{CPUMillicores: 1000, MemoryMB: 512, DiskGB: 2, TasksMax: 256},
			StepVisibility: map[string]StepVisibilityRule{
				"application_type":       {Visible: true, Required: true, Fields: []string{"provider_id"}},
				"scope_domain_node":      {Visible: true, Required: true, Fields: []string{"zone_id", "subzone_id", "name", "slug", "primary_domain", "domains", "target_node_id", "build_node_id"}},
				"runtime_version":        {Visible: true, Required: false, Fields: []string{"runtime_version"}, Note: "Not required for Self-Contained Deployments (SCD); FDD requires ASP.NET Core Runtime only."},
				"source":                 {Visible: true, Required: true, Fields: []string{"source_type", "git_url", "git_ref", "archive", "binary_upload"}},
				"build_startup":          {Visible: true, Required: true, Fields: []string{"framework", "deployment_mode", "project_path", "entry_dll", "aspnetcore_environment", "migration_policy"}},
				"environment":            {Visible: true, Required: false, Fields: []string{"env_vars", "env_import"}},
				"port_process_resources": {Visible: true, Required: true, Fields: []string{"port", "worker_only", "kestrel_transport", "systemd_notify", "cpu_millicores", "memory_mb", "disk_gb", "tasks_max"}},
				"database_cache":         {Visible: true, Required: false, Fields: []string{"db_attachments"}},
				"ssl_nginx":              {Visible: true, Required: true, Fields: []string{"tls_enabled", "tls_challenge", "force_https", "hsts_enabled", "websocket_enabled", "grpc_enabled"}},
				"review_provision":       {Visible: true, Required: true, Fields: []string{"preflight", "config_preview"}},
			},
			ExtraFields: []WizardFieldSchema{
				{Name: "deployment_mode", StepID: "build_startup", Label: "Deployment Mode", Type: "select", Default: "fdd", Options: []string{"fdd", "scd", "source"}},
				{Name: "entry_dll", StepID: "build_startup", Label: "Entry Assembly DLL", Type: "string", Description: "Assembly filename for FDD deployments (e.g. App.dll)."},
				{Name: "aspnetcore_environment", StepID: "build_startup", Label: "ASPNETCORE_ENVIRONMENT", Type: "string", Default: "Production"},
				{Name: "kestrel_transport", StepID: "port_process_resources", Label: "Kestrel Transport", Type: "select", Default: "localhost", Options: []string{"localhost", "unix_socket"}},
				{Name: "systemd_notify", StepID: "port_process_resources", Label: "Use systemd Type=notify", Type: "boolean", Default: "false"},
			},
		},
		{
			ProviderID:             "static",
			DisplayName:            "Static Website / SPA",
			Description:            "Pure HTML/CSS/JS and compiled SPAs/SSGs served directly by Nginx with Brotli/Gzip, immutable asset caching, and zero background process footprint.",
			Category:               "static",
			RequiresRuntimeVersion: false,
			RequiresProcessUnit:    false,
			RequiresListenPort:     false,
			SupportsWorkerOnly:     false,
			SourceTypes:            []string{"git", "archive"},
			PackageManagers:        []string{"none", "npm", "pnpm", "yarn"},
			ProcessManagers:        []string{"none"},
			Frameworks: []FrameworkPreset{
				{
					ID:           "html",
					DisplayName:  "Plain HTML/CSS/JS",
					OutputDir:    ".",
					SPAFallback:  false,
					DefaultProbe: WizardProbeDefault{Type: "http", Path: "/", ExpectedStatusCode: 200, IntervalSec: 30, TimeoutSec: 3, FailureThreshold: 3},
				},
				{
					ID:             "vite",
					DisplayName:    "Vite / React / Vue SPA",
					InstallCommand: []string{"npm", "ci"},
					BuildCommand:   []string{"npm", "run", "build"},
					OutputDir:      "dist",
					SPAFallback:    true,
					DefaultProbe:   WizardProbeDefault{Type: "http", Path: "/", ExpectedStatusCode: 200, IntervalSec: 30, TimeoutSec: 3, FailureThreshold: 3},
				},
				{
					ID:             "react",
					DisplayName:    "React (CRA)",
					InstallCommand: []string{"npm", "ci"},
					BuildCommand:   []string{"npm", "run", "build"},
					OutputDir:      "build",
					SPAFallback:    true,
					DefaultProbe:   WizardProbeDefault{Type: "http", Path: "/", ExpectedStatusCode: 200, IntervalSec: 30, TimeoutSec: 3, FailureThreshold: 3},
				},
				{
					ID:             "vue",
					DisplayName:    "Vue SPA",
					InstallCommand: []string{"npm", "ci"},
					BuildCommand:   []string{"npm", "run", "build"},
					OutputDir:      "dist",
					SPAFallback:    true,
					DefaultProbe:   WizardProbeDefault{Type: "http", Path: "/", ExpectedStatusCode: 200, IntervalSec: 30, TimeoutSec: 3, FailureThreshold: 3},
				},
				{
					ID:           "hugo",
					DisplayName:  "Hugo",
					BuildCommand: []string{"hugo", "--minify"},
					OutputDir:    "public",
					SPAFallback:  false,
					DefaultProbe: WizardProbeDefault{Type: "http", Path: "/", ExpectedStatusCode: 200, IntervalSec: 30, TimeoutSec: 3, FailureThreshold: 3},
				},
				{
					ID:           "eleventy",
					DisplayName:  "Eleventy (11ty)",
					BuildCommand: []string{"npx", "@11ty/eleventy"},
					OutputDir:    "_site",
					SPAFallback:  false,
					DefaultProbe: WizardProbeDefault{Type: "http", Path: "/", ExpectedStatusCode: 200, IntervalSec: 30, TimeoutSec: 3, FailureThreshold: 3},
				},
				{
					ID:             "nextjs",
					DisplayName:    "Next.js Static Export",
					InstallCommand: []string{"npm", "ci"},
					BuildCommand:   []string{"npm", "run", "build"},
					OutputDir:      "out",
					SPAFallback:    false,
					DefaultProbe:   WizardProbeDefault{Type: "http", Path: "/", ExpectedStatusCode: 200, IntervalSec: 30, TimeoutSec: 3, FailureThreshold: 3},
				},
				{
					ID:             "astro",
					DisplayName:    "Astro Static",
					InstallCommand: []string{"npm", "ci"},
					BuildCommand:   []string{"npm", "run", "build"},
					OutputDir:      "dist",
					SPAFallback:    false,
					DefaultProbe:   WizardProbeDefault{Type: "http", Path: "/", ExpectedStatusCode: 200, IntervalSec: 30, TimeoutSec: 3, FailureThreshold: 3},
				},
			},
			DefaultProbe:     WizardProbeDefault{Type: "http", Path: "/", ExpectedStatusCode: 200, IntervalSec: 30, TimeoutSec: 3, FailureThreshold: 3},
			DefaultResources: WizardResourceDefaults{CPUMillicores: 100, MemoryMB: 64, DiskGB: 1, TasksMax: 32},
			StepVisibility: map[string]StepVisibilityRule{
				"application_type":       {Visible: true, Required: true, Fields: []string{"provider_id"}},
				"scope_domain_node":      {Visible: true, Required: true, Fields: []string{"zone_id", "subzone_id", "name", "slug", "primary_domain", "domains", "target_node_id"}},
				"runtime_version":        {Visible: false, Required: false, Note: "Static sites are served directly by Nginx with no runtime daemon."},
				"source":                 {Visible: true, Required: true, Fields: []string{"source_type", "git_url", "git_ref", "archive"}},
				"build_startup":          {Visible: true, Required: false, Fields: []string{"framework", "package_manager", "install_command", "build_command", "output_dir"}},
				"environment":            {Visible: true, Required: false, Fields: []string{"env_vars"}, Note: "Build-time environment variables only."},
				"port_process_resources": {Visible: false, Required: false, Note: "Zero background process footprint."},
				"database_cache":         {Visible: false, Required: false, Note: "Static websites do not attach runtime databases."},
				"ssl_nginx":              {Visible: true, Required: true, Fields: []string{"tls_enabled", "tls_challenge", "force_https", "hsts_enabled", "spa_fallback", "extra_headers"}},
				"review_provision":       {Visible: true, Required: true, Fields: []string{"preflight", "config_preview"}},
			},
			ExtraFields: []WizardFieldSchema{
				{Name: "output_dir", StepID: "build_startup", Label: "Publish Output Directory", Type: "string", Default: "dist"},
				{Name: "spa_fallback", StepID: "ssl_nginx", Label: "SPA Fallback (index.html)", Type: "boolean", Default: "true"},
			},
		},
		{
			ProviderID:             "proxy",
			DisplayName:            "Reverse Proxy",
			Description:            "Managed Nginx reverse proxy virtual hosts for external/internal upstream pools with WebSocket/gRPC forwarding, rate limiting, and ACME TLS.",
			Category:               "proxy",
			RequiresRuntimeVersion: false,
			RequiresProcessUnit:    false,
			RequiresListenPort:     false,
			SupportsWorkerOnly:     false,
			SourceTypes:            []string{"none"},
			PackageManagers:        []string{"none"},
			ProcessManagers:        []string{"none"},
			Frameworks: []FrameworkPreset{
				{
					ID:           "http-proxy",
					DisplayName:  "HTTP Reverse Proxy",
					DefaultProbe: WizardProbeDefault{Type: "http", Path: "/", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
				},
				{
					ID:           "load-balancer",
					DisplayName:  "Upstream Load-Balanced Pool",
					DefaultProbe: WizardProbeDefault{Type: "http", Path: "/", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
				},
				{
					ID:           "websocket-proxy",
					DisplayName:  "WebSocket Reverse Proxy",
					DefaultProbe: WizardProbeDefault{Type: "http", Path: "/", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
				},
				{
					ID:           "grpc-proxy",
					DisplayName:  "gRPC Reverse Proxy",
					DefaultProbe: WizardProbeDefault{Type: "tcp", IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
				},
			},
			DefaultProbe:     WizardProbeDefault{Type: "http", Path: "/", ExpectedStatusCode: 200, IntervalSec: 15, TimeoutSec: 3, FailureThreshold: 3},
			DefaultResources: WizardResourceDefaults{CPUMillicores: 100, MemoryMB: 64, DiskGB: 1, TasksMax: 32},
			StepVisibility: map[string]StepVisibilityRule{
				"application_type":       {Visible: true, Required: true, Fields: []string{"provider_id"}},
				"scope_domain_node":      {Visible: true, Required: true, Fields: []string{"zone_id", "subzone_id", "name", "slug", "primary_domain", "domains", "target_node_id"}},
				"runtime_version":        {Visible: false, Required: false, Note: "Managed reverse proxy uses host Nginx directly."},
				"source":                 {Visible: false, Required: false, Note: "Reverse proxy forwards to existing upstreams without source artifacts."},
				"build_startup":          {Visible: false, Required: false},
				"environment":            {Visible: false, Required: false},
				"port_process_resources": {Visible: false, Required: false, Note: "Zero background process footprint."},
				"database_cache":         {Visible: false, Required: false},
				"ssl_nginx":              {Visible: true, Required: true, Fields: []string{"pool_addresses", "upstream_host", "upstream_socket", "websocket_enabled", "grpc_enabled", "rate_limit_rps", "proxy_read_timeout_sec", "extra_headers", "tls_enabled", "tls_challenge", "force_https", "hsts_enabled"}},
				"review_provision":       {Visible: true, Required: true, Fields: []string{"preflight", "config_preview"}},
			},
			ExtraFields: []WizardFieldSchema{
				{Name: "pool_addresses", StepID: "ssl_nginx", Label: "Upstream Pool Addresses", Type: "string_list", Required: true, Description: "Upstream host:port targets (e.g. 10.0.1.10:8080,10.0.1.11:8080)."},
				{Name: "rate_limit_rps", StepID: "ssl_nginx", Label: "Rate Limit (req/s)", Type: "number", Default: "0"},
				{Name: "proxy_read_timeout_sec", StepID: "ssl_nginx", Label: "Proxy Read Timeout (s)", Type: "number", Default: "60"},
			},
		},
	}

	return NewWizardSchemaCatalogSnapshot("v1", steps, runtimes, generatedAt)
}
