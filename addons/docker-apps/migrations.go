package main

import "github.com/hosting-panel/hosting-panel/pkg/sdk"

var _ sdk.MigrationProvider = (*DockerAppsAddon)(nil)

// Migrations returns the ordered isolated PostgreSQL schema migrations executed
// strictly within the `addon_docker_apps` schema.
//
// All SQL statements are pure, deterministic DDL with zero transaction-control
// keywords, zero dollar-quoted blocks, zero search_path mutations, and zero
// cross-schema references so they pass Hosting Panel's strict SQL lexer.
func (a *DockerAppsAddon) Migrations() []sdk.MigrationSpec {
	return []sdk.MigrationSpec{
		{
			Version: "0001_docker_apps_schema",
			SQL: `
CREATE TABLE IF NOT EXISTS docker_registries (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL CHECK (length(name) > 0),
	server TEXT NOT NULL CHECK (length(server) > 0),
	username TEXT NOT NULL DEFAULT '',
	password_ciphertext BYTEA NOT NULL,
	created_by TEXT NOT NULL DEFAULT '',
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	UNIQUE (server, username)
);

CREATE INDEX IF NOT EXISTS idx_docker_registries_server
	ON docker_registries (server);

CREATE TABLE IF NOT EXISTS docker_apps (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL CHECK (length(name) > 0),
	description TEXT NOT NULL DEFAULT '',
	node_id TEXT NOT NULL DEFAULT 'local' CHECK (length(node_id) > 0),
	deploy_mode TEXT NOT NULL CHECK (deploy_mode IN ('image', 'dockerfile', 'compose')),
	status TEXT NOT NULL DEFAULT 'created' CHECK (status IN ('created', 'deploying', 'running', 'stopped', 'failed', 'rolled_back')),
	image TEXT NOT NULL DEFAULT '',
	git_url TEXT NOT NULL DEFAULT '',
	git_ref TEXT NOT NULL DEFAULT '',
	dockerfile_path TEXT NOT NULL DEFAULT 'Dockerfile',
	context_dir TEXT NOT NULL DEFAULT '.',
	compose_yaml TEXT NOT NULL DEFAULT '',
	registry_id TEXT REFERENCES docker_registries(id) ON DELETE SET NULL,
	container_port INTEGER NOT NULL DEFAULT 80 CHECK (container_port >= 1 AND container_port <= 65535),
	host_port INTEGER NOT NULL DEFAULT 0 CHECK (host_port = 0 OR (host_port >= 10000 AND host_port <= 60000)),
	domain TEXT NOT NULL DEFAULT '',
	tls_enabled BOOLEAN NOT NULL DEFAULT FALSE,
	force_https BOOLEAN NOT NULL DEFAULT FALSE,
	tls_cert_path TEXT NOT NULL DEFAULT '',
	tls_key_path TEXT NOT NULL DEFAULT '',
	health_path TEXT NOT NULL DEFAULT '',
	command_json TEXT NOT NULL DEFAULT '[]',
	build_args_json TEXT NOT NULL DEFAULT '{}',
	cpus DOUBLE PRECISION NOT NULL DEFAULT 1.0 CHECK (cpus >= 0.1 AND cpus <= 64.0),
	memory_mb INTEGER NOT NULL DEFAULT 512 CHECK (memory_mb >= 32 AND memory_mb <= 65536),
	pids_limit INTEGER NOT NULL DEFAULT 256 CHECK (pids_limit >= 16 AND pids_limit <= 4096),
	client_max_body_mb INTEGER NOT NULL DEFAULT 64 CHECK (client_max_body_mb >= 1 AND client_max_body_mb <= 2048),
	template_id TEXT NOT NULL DEFAULT '',
	active_release_id TEXT NOT NULL DEFAULT '',
	container_name TEXT NOT NULL DEFAULT '',
	compose_project TEXT NOT NULL DEFAULT '',
	network_name TEXT NOT NULL DEFAULT '',
	nginx_config_path TEXT NOT NULL DEFAULT '',
	engine TEXT NOT NULL DEFAULT '',
	last_error TEXT NOT NULL DEFAULT '',
	created_by TEXT NOT NULL DEFAULT '',
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_docker_apps_node_status
	ON docker_apps (node_id, status);

CREATE INDEX IF NOT EXISTS idx_docker_apps_domain
	ON docker_apps (domain) WHERE domain <> '';

CREATE TABLE IF NOT EXISTS docker_deployments (
	id TEXT PRIMARY KEY,
	app_id TEXT NOT NULL REFERENCES docker_apps(id) ON DELETE CASCADE,
	release_number INTEGER NOT NULL CHECK (release_number >= 1),
	deploy_mode TEXT NOT NULL CHECK (deploy_mode IN ('image', 'dockerfile', 'compose')),
	action TEXT NOT NULL DEFAULT 'deploy' CHECK (action IN ('deploy', 'rollback')),
	status TEXT NOT NULL CHECK (status IN ('pending', 'running', 'succeeded', 'failed', 'rolled_back')),
	image TEXT NOT NULL DEFAULT '',
	git_url TEXT NOT NULL DEFAULT '',
	git_ref TEXT NOT NULL DEFAULT '',
	dockerfile_path TEXT NOT NULL DEFAULT '',
	context_dir TEXT NOT NULL DEFAULT '',
	compose_yaml TEXT NOT NULL DEFAULT '',
	container_name TEXT NOT NULL DEFAULT '',
	container_id TEXT NOT NULL DEFAULT '',
	compose_project TEXT NOT NULL DEFAULT '',
	host_port INTEGER NOT NULL DEFAULT 0 CHECK (host_port = 0 OR (host_port >= 10000 AND host_port <= 60000)),
	container_port INTEGER NOT NULL DEFAULT 80 CHECK (container_port >= 1 AND container_port <= 65535),
	domain TEXT NOT NULL DEFAULT '',
	nginx_config_path TEXT NOT NULL DEFAULT '',
	engine TEXT NOT NULL DEFAULT '',
	source_deployment_id TEXT NOT NULL DEFAULT '',
	message TEXT NOT NULL DEFAULT '',
	error_detail TEXT NOT NULL DEFAULT '',
	triggered_by TEXT NOT NULL DEFAULT '',
	started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	finished_at TIMESTAMPTZ,
	UNIQUE (app_id, release_number)
);

CREATE INDEX IF NOT EXISTS idx_docker_deployments_app_started
	ON docker_deployments (app_id, started_at DESC);

CREATE TABLE IF NOT EXISTS docker_env_vars (
	id TEXT PRIMARY KEY,
	app_id TEXT NOT NULL REFERENCES docker_apps(id) ON DELETE CASCADE,
	env_key TEXT NOT NULL CHECK (length(env_key) > 0),
	value_plain TEXT NOT NULL DEFAULT '',
	value_ciphertext BYTEA,
	is_secret BOOLEAN NOT NULL DEFAULT FALSE,
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	UNIQUE (app_id, env_key)
);

CREATE INDEX IF NOT EXISTS idx_docker_env_vars_app
	ON docker_env_vars (app_id, env_key);

CREATE TABLE IF NOT EXISTS docker_volumes (
	id TEXT PRIMARY KEY,
	app_id TEXT NOT NULL REFERENCES docker_apps(id) ON DELETE CASCADE,
	source TEXT NOT NULL CHECK (length(source) > 0),
	target TEXT NOT NULL CHECK (length(target) > 0),
	read_only BOOLEAN NOT NULL DEFAULT FALSE,
	driver TEXT NOT NULL DEFAULT 'local',
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	UNIQUE (app_id, target)
);

CREATE INDEX IF NOT EXISTS idx_docker_volumes_app
	ON docker_volumes (app_id);
`,
		},
	}
}
