package main

// TemplateVolume describes a persistent named volume template expanded per app as hp_<app_id>_<name>.
type TemplateVolume struct {
	Name     string `json:"name"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only,omitempty"`
}

// TemplateEnvDefault describes a suggested environment variable for a curated template.
type TemplateEnvDefault struct {
	Key         string `json:"key"`
	Value       string `json:"value"`
	IsSecret    bool   `json:"is_secret"`
	Description string `json:"description,omitempty"`
}

// AppTemplate defines a curated, hardened 1-click container application template.
type AppTemplate struct {
	ID                string               `json:"id"`
	Name              string               `json:"name"`
	Category          string               `json:"category"`
	Description       string               `json:"description"`
	DeployMode        string               `json:"deploy_mode"`
	Image             string               `json:"image"`
	ContainerPort     int                  `json:"container_port"`
	HealthPath        string               `json:"health_path,omitempty"`
	Command           []string             `json:"command,omitempty"`
	Volumes           []TemplateVolume     `json:"volumes,omitempty"`
	EnvDefaults       []TemplateEnvDefault `json:"env_defaults,omitempty"`
	Limits            ResourceLimits       `json:"limits"`
	RootlessCompliant bool                 `json:"rootless_compliant"`
	Tags              []string             `json:"tags,omitempty"`
}

var curatedTemplates = []AppTemplate{
	{
		ID:            "nginx-demo",
		Name:          "Nginx Web Server",
		Category:      "web",
		Description:   "Lightweight hardened Nginx 1.27 Alpine HTTP server ready for static assets or quick health verification.",
		DeployMode:    "image",
		Image:         "nginx:1.27-alpine",
		ContainerPort: 80,
		HealthPath:    "/",
		Limits: ResourceLimits{
			CPUs:      0.5,
			MemoryMB:  128,
			PIDsLimit: 128,
		},
		RootlessCompliant: true,
		Tags:              []string{"web", "http", "alpine", "starter"},
	},
	{
		ID:            "postgres-17",
		Name:          "PostgreSQL 17",
		Category:      "database",
		Description:   "PostgreSQL 17 Alpine relational database with scoped persistent data volume and non-privileged runtime profile.",
		DeployMode:    "image",
		Image:         "postgres:17-alpine",
		ContainerPort: 5432,
		Volumes: []TemplateVolume{
			{Name: "data", Target: "/var/lib/postgresql/data"},
		},
		EnvDefaults: []TemplateEnvDefault{
			{Key: "POSTGRES_DB", Value: "app", IsSecret: false, Description: "Initial database name"},
			{Key: "POSTGRES_USER", Value: "appuser", IsSecret: false, Description: "Database superuser role"},
			{Key: "POSTGRES_PASSWORD", Value: "", IsSecret: true, Description: "Encrypted database password"},
		},
		Limits: ResourceLimits{
			CPUs:      1.0,
			MemoryMB:  512,
			PIDsLimit: 256,
		},
		RootlessCompliant: true,
		Tags:              []string{"database", "sql", "postgres"},
	},
	{
		ID:            "valkey-8",
		Name:          "Valkey 8",
		Category:      "cache",
		Description:   "High-performance Redis-compatible Valkey 8 in-memory store with persistent volume backing.",
		DeployMode:    "image",
		Image:         "valkey/valkey:8-alpine",
		ContainerPort: 6379,
		Volumes: []TemplateVolume{
			{Name: "data", Target: "/data"},
		},
		Limits: ResourceLimits{
			CPUs:      0.5,
			MemoryMB:  256,
			PIDsLimit: 128,
		},
		RootlessCompliant: true,
		Tags:              []string{"cache", "kv", "valkey", "redis-compatible"},
	},
	{
		ID:            "minio",
		Name:          "MinIO Object Storage",
		Category:      "storage",
		Description:   "S3-compatible MinIO object storage server with persistent data volume and live readiness probe.",
		DeployMode:    "image",
		Image:         "minio/minio:latest",
		ContainerPort: 9000,
		HealthPath:    "/minio/health/live",
		Command:       []string{"server", "/data", "--console-address", ":9001"},
		Volumes: []TemplateVolume{
			{Name: "data", Target: "/data"},
		},
		EnvDefaults: []TemplateEnvDefault{
			{Key: "MINIO_ROOT_USER", Value: "minioadmin", IsSecret: false, Description: "MinIO root access key"},
			{Key: "MINIO_ROOT_PASSWORD", Value: "", IsSecret: true, Description: "Encrypted MinIO root secret key"},
		},
		Limits: ResourceLimits{
			CPUs:      1.0,
			MemoryMB:  512,
			PIDsLimit: 256,
		},
		RootlessCompliant: true,
		Tags:              []string{"s3", "storage", "object-storage"},
	},
	{
		ID:            "n8n",
		Name:          "n8n Workflow Automation",
		Category:      "automation",
		Description:   "Self-hosted n8n workflow automation engine with persistent SQLite/config storage under /home/node/.n8n.",
		DeployMode:    "image",
		Image:         "n8nio/n8n:latest",
		ContainerPort: 5678,
		HealthPath:    "/healthz",
		Volumes: []TemplateVolume{
			{Name: "data", Target: "/home/node/.n8n"},
		},
		EnvDefaults: []TemplateEnvDefault{
			{Key: "N8N_DIAGNOSTICS_ENABLED", Value: "false", IsSecret: false, Description: "Disable telemetry diagnostics"},
			{Key: "N8N_ENCRYPTION_KEY", Value: "", IsSecret: true, Description: "Encrypted n8n credential key"},
		},
		Limits: ResourceLimits{
			CPUs:      1.0,
			MemoryMB:  1024,
			PIDsLimit: 256,
		},
		RootlessCompliant: true,
		Tags:              []string{"automation", "workflows", "nocode"},
	},
	{
		ID:            "ghost",
		Name:          "Ghost CMS",
		Category:      "cms",
		Description:   "Modern Ghost 5 publishing platform on Alpine Linux with persistent content storage.",
		DeployMode:    "image",
		Image:         "ghost:5-alpine",
		ContainerPort: 2368,
		HealthPath:    "/",
		Volumes: []TemplateVolume{
			{Name: "content", Target: "/var/lib/ghost/content"},
		},
		EnvDefaults: []TemplateEnvDefault{
			{Key: "NODE_ENV", Value: "production", IsSecret: false, Description: "Node production mode"},
		},
		Limits: ResourceLimits{
			CPUs:      1.0,
			MemoryMB:  512,
			PIDsLimit: 256,
		},
		RootlessCompliant: true,
		Tags:              []string{"cms", "blog", "publishing"},
	},
	{
		ID:            "gitea",
		Name:          "Gitea Rootless",
		Category:      "devtools",
		Description:   "Self-hosted rootless Gitea 1.22 Git forge with persistent repository and state volume.",
		DeployMode:    "image",
		Image:         "gitea/gitea:1.22-rootless",
		ContainerPort: 3000,
		HealthPath:    "/api/healthz",
		Volumes: []TemplateVolume{
			{Name: "data", Target: "/var/lib/gitea"},
		},
		Limits: ResourceLimits{
			CPUs:      1.0,
			MemoryMB:  512,
			PIDsLimit: 256,
		},
		RootlessCompliant: true,
		Tags:              []string{"git", "forge", "rootless", "devtools"},
	},
	{
		ID:            "uptime-kuma",
		Name:          "Uptime Kuma",
		Category:      "monitoring",
		Description:   "Self-hosted Uptime Kuma status page and endpoint monitor with persistent SQLite volume.",
		DeployMode:    "image",
		Image:         "louislam/uptime-kuma:1",
		ContainerPort: 3001,
		HealthPath:    "/",
		Volumes: []TemplateVolume{
			{Name: "data", Target: "/app/data"},
		},
		Limits: ResourceLimits{
			CPUs:      0.5,
			MemoryMB:  256,
			PIDsLimit: 256,
		},
		RootlessCompliant: true,
		Tags:              []string{"monitoring", "uptime", "status-page"},
	},
}

// CatalogTemplates returns a deep defensive copy of all curated 1-click container templates.
func CatalogTemplates() []AppTemplate {
	out := make([]AppTemplate, len(curatedTemplates))
	for i, tpl := range curatedTemplates {
		out[i] = cloneAppTemplate(tpl)
	}
	return out
}

// LookupTemplate returns a defensive copy of the curated template matching id.
func LookupTemplate(id string) (AppTemplate, bool) {
	for _, tpl := range curatedTemplates {
		if tpl.ID == id {
			return cloneAppTemplate(tpl), true
		}
	}
	return AppTemplate{}, false
}

func cloneAppTemplate(tpl AppTemplate) AppTemplate {
	cp := tpl
	if len(tpl.Command) > 0 {
		cp.Command = append([]string(nil), tpl.Command...)
	}
	if len(tpl.Volumes) > 0 {
		cp.Volumes = append([]TemplateVolume(nil), tpl.Volumes...)
	}
	if len(tpl.EnvDefaults) > 0 {
		cp.EnvDefaults = append([]TemplateEnvDefault(nil), tpl.EnvDefaults...)
	}
	if len(tpl.Tags) > 0 {
		cp.Tags = append([]string(nil), tpl.Tags...)
	}
	return cp
}
