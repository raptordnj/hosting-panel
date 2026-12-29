package applications

import (
	"context"
	"fmt"
	"strings"
)

// RunPreflight executes the 10-step Application Creation Wizard preflight checks:
// 1. scope_auth (fail-closed: short-circuits on unauthorized scope to prevent probing)
// 2. domain_ownership (syntax + Zone/Subzone whitelist ownership)
// 3. node_assignment (target node online, role compatible, zone-assigned; optional split build node)
// 4. runtime_presence (runtime version installed on target/build node)
// 5. port_validity (managed localhost port range 10000-60000)
// 6. quota_headroom (Zone/Subzone capacity for apps/CPU/memory/disk)
func (s *Service) RunPreflight(ctx context.Context, userID string, req PreflightRequest) (PreflightReport, error) {
	report := PreflightReport{
		Ready:  true,
		Checks: make([]PreflightCheck, 0, 6),
	}
	addCheck := func(ch PreflightCheck) {
		if !ch.Passed {
			report.Ready = false
		}
		report.Checks = append(report.Checks, ch)
	}

	// 1. Scope authorization (fail-closed: never probe downstream resources when unauthorized).
	if strings.TrimSpace(req.ZoneID) == "" || s.authz == nil {
		addCheck(PreflightCheck{
			Name:    "scope_auth",
			Passed:  false,
			Code:    "SCOPE_UNAUTHORIZED",
			Message: "zone_id is required and caller must be authorized",
		})
		return report, nil
	}
	allowed, err := s.authz.CanAccess(ctx, userID, PermAppsWrite, req.ZoneID, req.SubzoneID)
	if err != nil {
		return PreflightReport{}, err
	}
	if !allowed {
		addCheck(PreflightCheck{
			Name:    "scope_auth",
			Passed:  false,
			Code:    "SCOPE_UNAUTHORIZED",
			Message: "caller is not authorized to provision applications in the requested zone/subzone",
		})
		return report, nil
	}
	addCheck(PreflightCheck{
		Name:    "scope_auth",
		Passed:  true,
		Message: "caller is authorized for the requested scope",
	})

	// 2. Domain syntax and Zone/Subzone ownership check.
	addCheck(s.checkPreflightDomains(ctx, req))

	// 3. Node assignment and role check.
	addCheck(s.checkPreflightNodes(ctx, req))

	// 4. Runtime presence check.
	addCheck(s.checkPreflightRuntime(ctx, req))

	// 5. Port validity check (10000-60000).
	addCheck(checkPreflightPort(req))

	// 6. Quota headroom check.
	addCheck(s.checkPreflightQuota(ctx, req))

	return report, nil
}

func (s *Service) checkPreflightDomains(ctx context.Context, req PreflightRequest) PreflightCheck {
	all := make([]string, 0, len(req.Domains)+1)
	if req.PrimaryDomain != "" {
		all = append(all, req.PrimaryDomain)
	}
	all = append(all, req.Domains...)

	if len(all) == 0 {
		if req.WorkerOnly {
			return PreflightCheck{
				Name:    "domain_ownership",
				Passed:  true,
				Message: "worker-only application requires no domains",
			}
		}
		return PreflightCheck{
			Name:    "domain_ownership",
			Passed:  false,
			Code:    "DOMAIN_REQUIRED",
			Message: "at least one domain is required for HTTP applications",
		}
	}

	for _, raw := range all {
		d, err := validateDomain(raw)
		if err != nil {
			return PreflightCheck{
				Name:    "domain_ownership",
				Passed:  false,
				Code:    "DOMAIN_INVALID",
				Message: err.Error(),
			}
		}
		if s.quota != nil {
			if err := s.quota.VerifyDomainAllowed(ctx, req.ZoneID, req.SubzoneID, d); err != nil {
				return PreflightCheck{
					Name:    "domain_ownership",
					Passed:  false,
					Code:    "DOMAIN_OUT_OF_SCOPE",
					Message: fmt.Sprintf("domain %q not allowed in scope: %v", d, err),
				}
			}
		}
	}
	return PreflightCheck{
		Name:    "domain_ownership",
		Passed:  true,
		Message: "all domains are valid and authorized for this scope",
	}
}

func (s *Service) checkPreflightNodes(ctx context.Context, req PreflightRequest) PreflightCheck {
	if strings.TrimSpace(req.TargetNodeID) == "" {
		return PreflightCheck{
			Name:    "node_assignment",
			Passed:  false,
			Code:    "NODE_REQUIRED",
			Message: "target_node_id is required",
		}
	}
	if s.nodes == nil {
		return PreflightCheck{
			Name:    "node_assignment",
			Passed:  false,
			Code:    "NODE_LOOKUP_UNAVAILABLE",
			Message: "node lookup service is unavailable",
		}
	}
	target, err := s.nodes.GetNode(ctx, req.TargetNodeID)
	if err != nil {
		return PreflightCheck{
			Name:    "node_assignment",
			Passed:  false,
			Code:    "TARGET_NODE_NOT_FOUND",
			Message: fmt.Sprintf("target node %q not found", req.TargetNodeID),
		}
	}
	if target.Status != "" && target.Status != "online" {
		return PreflightCheck{
			Name:    "node_assignment",
			Passed:  false,
			Code:    "TARGET_NODE_OFFLINE",
			Message: fmt.Sprintf("target node %q is %s", target.ID, target.Status),
		}
	}
	if target.Role != "" && target.Role != "runtime" && target.Role != "both" {
		return PreflightCheck{
			Name:    "node_assignment",
			Passed:  false,
			Code:    "TARGET_NODE_ROLE_MISMATCH",
			Message: fmt.Sprintf("target node %q has role %q and cannot host runtime workloads", target.ID, target.Role),
		}
	}
	if !nodeAllowsZone(target, req.ZoneID) {
		return PreflightCheck{
			Name:    "node_assignment",
			Passed:  false,
			Code:    "NODE_NOT_ASSIGNED_TO_ZONE",
			Message: fmt.Sprintf("target node %q is not assigned to zone %q", target.ID, req.ZoneID),
		}
	}

	if req.BuildNodeID != "" && req.BuildNodeID != req.TargetNodeID {
		buildNode, err := s.nodes.GetNode(ctx, req.BuildNodeID)
		if err != nil {
			return PreflightCheck{
				Name:    "node_assignment",
				Passed:  false,
				Code:    "BUILD_NODE_NOT_FOUND",
				Message: fmt.Sprintf("build node %q not found", req.BuildNodeID),
			}
		}
		if buildNode.Status != "" && buildNode.Status != "online" {
			return PreflightCheck{
				Name:    "node_assignment",
				Passed:  false,
				Code:    "BUILD_NODE_OFFLINE",
				Message: fmt.Sprintf("build node %q is %s", buildNode.ID, buildNode.Status),
			}
		}
		if buildNode.Role != "" && buildNode.Role != "build" && buildNode.Role != "both" {
			return PreflightCheck{
				Name:    "node_assignment",
				Passed:  false,
				Code:    "BUILD_NODE_ROLE_MISMATCH",
				Message: fmt.Sprintf("build node %q has role %q and cannot run builds", buildNode.ID, buildNode.Role),
			}
		}
		if !nodeAllowsZone(buildNode, req.ZoneID) {
			return PreflightCheck{
				Name:    "node_assignment",
				Passed:  false,
				Code:    "BUILD_NODE_NOT_ASSIGNED_TO_ZONE",
				Message: fmt.Sprintf("build node %q is not assigned to zone %q", buildNode.ID, req.ZoneID),
			}
		}
	}

	return PreflightCheck{
		Name:    "node_assignment",
		Passed:  true,
		Message: "target and build nodes are online, role-compatible, and assigned to the zone",
	}
}

func nodeAllowsZone(node NodeInfo, zoneID string) bool {
	if len(node.AllowedZoneIDs) == 0 {
		return true
	}
	for _, z := range node.AllowedZoneIDs {
		if z == zoneID {
			return true
		}
	}
	return false
}

func (s *Service) checkPreflightRuntime(ctx context.Context, req PreflightRequest) PreflightCheck {
	provider := strings.TrimSpace(req.ProviderID)
	if provider == "" {
		return PreflightCheck{
			Name:    "runtime_presence",
			Passed:  false,
			Code:    "PROVIDER_REQUIRED",
			Message: "provider_id is required",
		}
	}
	if req.SkipRuntimeCheck || provider == "static" || provider == "proxy" {
		return PreflightCheck{
			Name:    "runtime_presence",
			Passed:  true,
			Message: fmt.Sprintf("provider %q does not require a host runtime installation", provider),
		}
	}
	if strings.TrimSpace(req.RuntimeVersion) == "" {
		return PreflightCheck{
			Name:    "runtime_presence",
			Passed:  false,
			Code:    "RUNTIME_VERSION_REQUIRED",
			Message: "runtime_version is required for provider " + provider,
		}
	}
	if s.runtimes == nil {
		return PreflightCheck{
			Name:    "runtime_presence",
			Passed:  false,
			Code:    "RUNTIME_CATALOG_UNAVAILABLE",
			Message: "runtime catalog service is unavailable",
		}
	}
	installed, err := s.runtimes.IsVersionInstalled(ctx, req.TargetNodeID, provider, req.RuntimeVersion)
	if err != nil {
		return PreflightCheck{
			Name:    "runtime_presence",
			Passed:  false,
			Code:    "RUNTIME_CHECK_ERROR",
			Message: fmt.Sprintf("failed to inspect runtime %s@%s: %v", provider, req.RuntimeVersion, err),
		}
	}
	if !installed {
		return PreflightCheck{
			Name:    "runtime_presence",
			Passed:  false,
			Code:    "RUNTIME_NOT_INSTALLED",
			Message: fmt.Sprintf("runtime %s@%s is not installed on node %q", provider, req.RuntimeVersion, req.TargetNodeID),
		}
	}
	return PreflightCheck{
		Name:    "runtime_presence",
		Passed:  true,
		Message: fmt.Sprintf("runtime %s@%s is installed on target node %q", provider, req.RuntimeVersion, req.TargetNodeID),
	}
}

func checkPreflightPort(req PreflightRequest) PreflightCheck {
	if req.Port == 0 && (req.WorkerOnly || req.ProviderID == "static" || req.ProviderID == "proxy") {
		return PreflightCheck{
			Name:    "port_validity",
			Passed:  true,
			Message: "managed localhost port is not required for this workload",
		}
	}
	if req.Port < MinManagedPort || req.Port > MaxManagedPort {
		return PreflightCheck{
			Name:    "port_validity",
			Passed:  false,
			Code:    "PORT_OUT_OF_RANGE",
			Message: fmt.Sprintf("port %d must be within managed range %d-%d", req.Port, MinManagedPort, MaxManagedPort),
		}
	}
	return PreflightCheck{
		Name:    "port_validity",
		Passed:  true,
		Message: fmt.Sprintf("port %d is within managed range %d-%d", req.Port, MinManagedPort, MaxManagedPort),
	}
}

func (s *Service) checkPreflightQuota(ctx context.Context, req PreflightRequest) PreflightCheck {
	if s.quota == nil {
		return PreflightCheck{
			Name:    "quota_headroom",
			Passed:  true,
			Message: "quota checker not configured",
		}
	}
	q := req.Quota
	if q.Apps <= 0 {
		q.Apps = 1
	}
	if err := s.quota.CheckQuotaHeadroom(ctx, req.ZoneID, req.SubzoneID, q); err != nil {
		return PreflightCheck{
			Name:    "quota_headroom",
			Passed:  false,
			Code:    "QUOTA_EXCEEDED",
			Message: err.Error(),
		}
	}
	return PreflightCheck{
		Name:    "quota_headroom",
		Passed:  true,
		Message: "zone/subzone quota headroom verified",
	}
}
