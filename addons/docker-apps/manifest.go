package main

import "github.com/hosting-panel/hosting-panel/pkg/sdk"

const (
	AddonID        = "docker-apps"
	AddonName      = "Docker Apps"
	AddonVersion   = "1.0.0"
	AddonAuthor    = "Hosting Panel"
	MinCoreVersion = "1.0.0"
	AddonDBSchema  = "addon_docker_apps"
)

// Manifest returns the least-privilege SDK manifest for the Tier-2 Docker Apps addon.
func (a *DockerAppsAddon) Manifest() sdk.AddonManifest {
	return sdk.AddonManifest{
		ID:             AddonID,
		Name:           AddonName,
		Version:        AddonVersion,
		Tier:           sdk.TierOutOfProcess,
		Core:           false,
		Description:    "Deploy and manage OCI container images, Git Dockerfiles, and hardened Compose stacks with blue/green rollouts, automatic Nginx SSL, encrypted secrets, and live diagnostics.",
		Author:         AddonAuthor,
		MinCoreVersion: MinCoreVersion,
		Capabilities: sdk.CapabilitySpec{
			DBSchema: AddonDBSchema,
			Permissions: []string{
				"apps:read",
				"apps:write",
				"apps:delete",
				"apps:secrets:read",
				"apps:secrets:write",
			},
			AgentOps: []string{
				opDockerDetect,
				opDockerInstallEngine,
				opDockerDeployImage,
				opDockerDeployDockerfile,
				opDockerDeployCompose,
				opDockerLifecycle,
				opDockerInspect,
				opDockerStats,
				opDockerLogs,
				opDockerExecOnce,
				opDockerVolumes,
			},
			UISlots: []sdk.UISlotID{
				sdk.SlotSidebarPrimary,
				sdk.SlotWizardAppTypes,
				sdk.SlotDashboardWidgets,
				sdk.SlotCommandPaletteActions,
			},
			Routes: []string{
				"GET /status",
				"GET /engine/status",
				"POST /engine/install",
				"GET /nodes",
				"GET /templates",
				"GET /apps",
				"POST /apps",
				"GET /apps/{id}",
				"PUT /apps/{id}",
				"DELETE /apps/{id}",
				"POST /apps/{id}/deploy",
				"POST /apps/{id}/start",
				"POST /apps/{id}/stop",
				"POST /apps/{id}/restart",
				"POST /apps/{id}/rollback",
				"GET /apps/{id}/deployments",
				"GET /apps/{id}/status",
				"GET /apps/{id}/stats",
				"GET /apps/{id}/logs",
				"POST /apps/{id}/exec",
				"GET /apps/{id}/env",
				"PUT /apps/{id}/env",
				"GET /apps/{id}/volumes",
				"GET /registries",
				"POST /registries",
				"DELETE /registries/{id}",
				"POST /validate/compose",
				"GET /ui/entry.js",
			},
			CgroupLimits: &sdk.CgroupLimits{
				CPUQuotaPercent: 100,
				MemoryMaxMB:     512,
				TasksMax:        128,
			},
		},
	}
}
