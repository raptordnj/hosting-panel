package ops

import "github.com/hosting-panel/hosting-panel/pkg/sdk"

// NewFilesAddon returns the Tier-1 built-in addon for the isolated file manager & SFTP domain.
func NewFilesAddon(service any, probe HealthProbe) sdk.Addon {
	return newOpsAddon(opsAddonConfig{
		Domain:     "files",
		StatusPerm: "apps:read",
		Service:    service,
		Probe:      probe,
		DomainRoutes: []string{
			"/api/v1/apps/{id}/files/*",
		},
		Manifest: sdk.AddonManifest{
			ID:             IDFiles,
			Name:           "Isolated File Manager & SFTP",
			Version:        Version,
			Tier:           sdk.TierBuiltIn,
			Core:           true,
			Description:    "Jail-safe per-application file browser, atomic editor, archive management, and search over node-agent gRPC.",
			Author:         Author,
			MinCoreVersion: MinCoreVersion,
			Capabilities: sdk.CapabilitySpec{
				Permissions: []string{"apps:read", "apps:write"},
				Routes:      []string{"GET /status"},
				Events:      []string{"files.entry.written", "files.entry.deleted"},
				AgentOps: []string{
					"files.list_directory",
					"files.stat_entry",
					"files.read_file",
					"files.write_file_atomic",
					"files.create_entry",
					"files.move_entry",
					"files.copy_entry",
					"files.delete_entries",
					"files.chmod_entries",
					"files.compress_entries",
					"files.extract_archive",
					"files.search_files",
				},
			},
		},
	})
}

// NewAccessAddon returns the Tier-1 built-in addon for SSH/SFTP, FileZilla, and terminal access.
func NewAccessAddon(service any, probe HealthProbe) sdk.Addon {
	return newOpsAddon(opsAddonConfig{
		Domain:     "access",
		StatusPerm: "apps:write",
		Service:    service,
		Probe:      probe,
		DomainRoutes: []string{
			"/api/v1/apps/{id}/access/*",
			"/api/v1/apps/{id}/terminal/ws",
		},
		Manifest: sdk.AddonManifest{
			ID:             IDAccess,
			Name:           "SSH/SFTP & Deployment Access",
			Version:        Version,
			Tier:           sdk.TierBuiltIn,
			Core:           true,
			Description:    "Scoped SFTP/SSH/FTPS accounts, authorized SSH keys, FileZilla profiles, active session control, and WebSocket PTY terminal.",
			Author:         Author,
			MinCoreVersion: MinCoreVersion,
			Capabilities: sdk.CapabilitySpec{
				Permissions: []string{"apps:read", "apps:write"},
				Routes:      []string{"GET /status"},
				Events:      []string{"access.account.synced", "access.ssh_key.updated", "access.session.kicked"},
				AgentOps: []string{
					"access.sync_account",
					"access.delete_account",
					"access.sync_ssh_keys",
					"access.list_sessions",
					"access.kick_session",
					"access.open_terminal_stream",
				},
			},
		},
	})
}

// NewDomainsAddon returns the Tier-1 built-in addon for domains, redirects, Nginx tuning, and ACME TLS.
func NewDomainsAddon(service any, probe HealthProbe) sdk.Addon {
	return newOpsAddon(opsAddonConfig{
		Domain:     "domains",
		StatusPerm: "apps:read",
		Service:    service,
		Probe:      probe,
		DomainRoutes: []string{
			"/api/v1/apps/{id}/certificates*",
			"/api/v1/apps/{id}/redirects*",
			"/api/v1/apps/{id}/nginx*",
		},
		Manifest: sdk.AddonManifest{
			ID:             IDDomains,
			Name:           "Domains, DNS & ACME TLS",
			Version:        Version,
			Tier:           sdk.TierBuiltIn,
			Core:           true,
			Description:    "ACME and custom TLS certificate lifecycle, HTTP redirects, and validated per-application Nginx configuration.",
			Author:         Author,
			MinCoreVersion: MinCoreVersion,
			Capabilities: sdk.CapabilitySpec{
				Permissions: []string{"apps:read", "apps:write"},
				Routes:      []string{"GET /status"},
				Events:      []string{"domains.certificate.issued", "domains.nginx.updated"},
				Workflows:   []string{"domains.certificate.renew"},
				AgentOps: []string{
					"domains.stage_validate_nginx",
					"domains.remove_nginx_site",
					"domains.issue_acme_certificate",
				},
			},
		},
	})
}

// NewCronAddon returns the Tier-1 built-in addon for scheduled tasks and systemd timers.
func NewCronAddon(service any, probe HealthProbe) sdk.Addon {
	return newOpsAddon(opsAddonConfig{
		Domain:     "cron",
		StatusPerm: "apps:read",
		Service:    service,
		Probe:      probe,
		DomainRoutes: []string{
			"/api/v1/apps/{id}/cron*",
		},
		Manifest: sdk.AddonManifest{
			ID:             IDCron,
			Name:           "Scheduled Tasks & Systemd Timers",
			Version:        Version,
			Tier:           sdk.TierBuiltIn,
			Core:           true,
			Description:    "Per-application scheduled tasks executed via hardened systemd timers with live on-demand triggers and run history.",
			Author:         Author,
			MinCoreVersion: MinCoreVersion,
			Capabilities: sdk.CapabilitySpec{
				Permissions: []string{"apps:read", "apps:write"},
				Routes:      []string{"GET /status"},
				Events:      []string{"cron.job.applied", "cron.job.executed"},
				Workflows:   []string{"cron.job.dispatch"},
				AgentOps: []string{
					"cron.apply_unit",
					"cron.remove_unit",
					"cron.run_now",
				},
			},
		},
	})
}

// NewDatabasesAddon returns the Tier-1 built-in addon for managed PostgreSQL and MariaDB/MySQL databases.
func NewDatabasesAddon(service any, probe HealthProbe) sdk.Addon {
	return newOpsAddon(opsAddonConfig{
		Domain:     "databases",
		StatusPerm: "apps:read",
		Service:    service,
		Probe:      probe,
		DomainRoutes: []string{
			"/api/v1/apps/{id}/databases*",
		},
		Manifest: sdk.AddonManifest{
			ID:             IDDatabases,
			Name:           "Managed PostgreSQL & MariaDB",
			Version:        Version,
			Tier:           sdk.TierBuiltIn,
			Core:           true,
			Description:    "On-host PostgreSQL, MySQL, and MariaDB provisioning, encrypted credential rotation, and dump/restore operations.",
			Author:         Author,
			MinCoreVersion: MinCoreVersion,
			Capabilities: sdk.CapabilitySpec{
				Permissions: []string{"apps:read", "apps:write"},
				Routes:      []string{"GET /status"},
				Events:      []string{"databases.provisioned", "databases.password.rotated", "databases.restored"},
				Workflows:   []string{"databases.backup_dump", "databases.restore"},
				AgentOps: []string{
					"databases.provision",
					"databases.drop",
					"databases.dump",
					"databases.restore",
				},
			},
		},
	})
}

// NewBackupsAddon returns the Tier-1 built-in addon for encrypted snapshots, policies, and restore.
func NewBackupsAddon(service any, probe HealthProbe) sdk.Addon {
	return newOpsAddon(opsAddonConfig{
		Domain:     "backups",
		StatusPerm: "nodes:manage",
		Service:    service,
		Probe:      probe,
		DomainRoutes: []string{
			"/api/v1/backup-targets*",
			"/api/v1/apps/{id}/backup-policy",
			"/api/v1/apps/{id}/backups*",
		},
		Manifest: sdk.AddonManifest{
			ID:             IDBackups,
			Name:           "Encrypted Snapshots & Restore",
			Version:        Version,
			Tier:           sdk.TierBuiltIn,
			Core:           true,
			Description:    "Local and S3-compatible encrypted backup targets, retention policies, and application/database snapshot restore.",
			Author:         Author,
			MinCoreVersion: MinCoreVersion,
			Capabilities: sdk.CapabilitySpec{
				Permissions: []string{"apps:read", "apps:write", "nodes:manage"},
				Routes:      []string{"GET /status"},
				Events:      []string{"backups.snapshot.created", "backups.snapshot.restored"},
				Workflows:   []string{"backups.snapshot.create", "backups.snapshot.restore"},
				AgentOps: []string{
					"backups.create_app_backup",
					"backups.restore_app_backup",
				},
			},
		},
	})
}

// NewSecurityAddon returns the Tier-1 built-in addon for host firewall, Fail2ban, host services, site rules, and 2FA.
func NewSecurityAddon(service any, probe HealthProbe) sdk.Addon {
	return newOpsAddon(opsAddonConfig{
		Domain:     "security",
		StatusPerm: "nodes:manage",
		Service:    service,
		Probe:      probe,
		DomainRoutes: []string{
			"/api/v1/nodes/{nodeId}/firewall*",
			"/api/v1/nodes/{nodeId}/fail2ban*",
			"/api/v1/nodes/{nodeId}/services*",
			"/api/v1/apps/{id}/security/rules*",
			"/api/v1/auth/2fa/*",
		},
		Manifest: sdk.AddonManifest{
			ID:             IDSecurity,
			Name:           "Firewall, Fail2ban & Malware Guard",
			Version:        Version,
			Tier:           sdk.TierBuiltIn,
			Core:           true,
			Description:    "Host firewall rules, Fail2ban jail management, host service controls, per-site access rules, and TOTP 2FA enforcement.",
			Author:         Author,
			MinCoreVersion: MinCoreVersion,
			Capabilities: sdk.CapabilitySpec{
				Permissions: []string{"apps:read", "apps:write", "nodes:manage"},
				Routes:      []string{"GET /status"},
				Events:      []string{"security.firewall.updated", "security.fail2ban.unbanned", "security.totp.updated"},
				Workflows:   []string{"security.firewall.reconcile"},
				AgentOps: []string{
					"security.apply_firewall_rule",
					"security.delete_firewall_rule",
					"security.list_fail2ban_jails",
					"security.unban_ip",
					"security.list_host_services",
					"security.manage_host_service",
				},
			},
		},
	})
}

// NewObservabilityAddon returns the Tier-1 built-in addon for metrics, live logs, process status, and alerting.
func NewObservabilityAddon(service any, probe HealthProbe) sdk.Addon {
	return newOpsAddon(opsAddonConfig{
		Domain:     "observability",
		StatusPerm: "apps:read",
		Service:    service,
		Probe:      probe,
		DomainRoutes: []string{
			"/api/v1/apps/{id}/process/*",
			"/api/v1/apps/{id}/logs/stream",
			"/api/v1/apps/{id}/metrics*",
			"/api/v1/deployments/{id}/stream",
			"/api/v1/alert-rules*",
			"/api/v1/alerts/active",
		},
		Manifest: sdk.AddonManifest{
			ID:             IDObservability,
			Name:           "Metrics, Logs & Alerting",
			Version:        Version,
			Tier:           sdk.TierBuiltIn,
			Core:           true,
			Description:    "Application process telemetry, live SSE log and deployment streams, time-series metrics, and alert rule evaluation.",
			Author:         Author,
			MinCoreVersion: MinCoreVersion,
			Capabilities: sdk.CapabilitySpec{
				Permissions: []string{"apps:read", "apps:write", "apps:lifecycle", "logs:read"},
				Routes:      []string{"GET /status"},
				Events:      []string{"observability.alert.triggered", "observability.alert.resolved", "observability.process.controlled"},
				Workflows:   []string{"observability.deployment.stream"},
				AgentOps: []string{
					"observability.manage_process",
					"observability.run_health_probe",
					"observability.get_metrics",
					"observability.stream_logs",
				},
			},
		},
	})
}
