package main

import (
	_ "embed"

	"github.com/hosting-panel/hosting-panel/pkg/sdk"
)

//go:embed ui/entry.js
var embeddedUIEntryJS []byte

const uiEntryURL = "/api/v1/addons/docker-apps/ui/entry.js"

// UISlots declares the 4 typed micro-frontend UI slot contributions for Docker Apps.
func (a *DockerAppsAddon) UISlots() []sdk.UISlotContribution {
	return []sdk.UISlotContribution{
		{
			ID:                 "docker-apps-nav",
			Slot:               sdk.SlotSidebarPrimary,
			Title:              "Docker Apps",
			Icon:               "box",
			Order:              25,
			RequiredPermission: "apps:read",
			EntryURL:           uiEntryURL,
			AddonID:            AddonID,
			Schema: map[string]any{
				"kind":        "nav",
				"path":        "/addons/docker-apps/apps",
				"description": "Manage OCI container images, Dockerfiles, and Compose stacks.",
			},
		},
		{
			ID:                 "docker-app-type",
			Slot:               sdk.SlotWizardAppTypes,
			Title:              "Docker Container / Compose",
			Icon:               "box",
			Order:              10,
			RequiredPermission: "apps:write",
			EntryURL:           uiEntryURL,
			AddonID:            AddonID,
			Schema: map[string]any{
				"kind":        "wizard_type",
				"title":       "Docker Container / Compose",
				"description": "Deploy OCI images, Dockerfiles, or multi-service Compose stacks with automatic Nginx SSL.",
				"path":        "/addons/docker-apps/apps?create=1",
			},
		},
		{
			ID:                 "docker-apps-summary",
			Slot:               sdk.SlotDashboardWidgets,
			Title:              "Docker Apps",
			Icon:               "box",
			Order:              20,
			RequiredPermission: "apps:read",
			EntryURL:           uiEntryURL,
			AddonID:            AddonID,
			Schema: map[string]any{
				"kind":     "stats",
				"title":    "Docker Apps",
				"subtitle": "Container workloads, Compose stacks & engine health",
				"path":     "/addons/docker-apps/apps",
			},
		},
		{
			ID:                 "deploy-docker-app",
			Slot:               sdk.SlotCommandPaletteActions,
			Title:              "Deploy Docker App",
			Icon:               "box",
			Order:              15,
			RequiredPermission: "apps:write",
			EntryURL:           uiEntryURL,
			AddonID:            AddonID,
			Schema: map[string]any{
				"kind":        "action",
				"description": "Launch an image, Dockerfile, or Compose container app",
				"path":        "/addons/docker-apps/apps?create=1",
				"keywords":    "docker container compose image dockerfile deploy",
			},
		},
	}
}
