package bdd_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/cucumber/godog"
	"github.com/hosting-panel/hosting-panel/internal/modules/applications"
	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
	"github.com/hosting-panel/hosting-panel/internal/modules/tenancy"
)

type rbacSteps struct {
	h *bddHarness

	seq      int64
	zones    map[string]tenancy.Zone    // logical name (e.g. "acme", "globex") -> Zone
	subzones map[string]tenancy.Subzone // logical name (e.g. "staging", "prod") -> Subzone
	apps     map[string]applications.AppSpec

	currentSess apiSession
}

func newRBACSteps(h *bddHarness) *rbacSteps {
	return &rbacSteps{
		h:        h,
		zones:    make(map[string]tenancy.Zone),
		subzones: make(map[string]tenancy.Subzone),
		apps:     make(map[string]applications.AppSpec),
	}
}

func (s *rbacSteps) register(ctx *godog.ScenarioContext) {
	ctx.Step(`^a tenancy hierarchy with Zone "([^"]*)" containing Subzones "([^"]*)" and "([^"]*)" and sibling Zone "([^"]*)"$`, s.givenTenancyHierarchy)
	ctx.Step(`^applications exist in direct Zone "([^"]*)", Subzone "([^"]*)", Subzone "([^"]*)", and Zone "([^"]*)"$`, s.givenApplicationsExist)

	ctx.Step(`^I authenticate as a "([^"]*)" user$`, s.whenAuthenticateAsGlobalRole)
	ctx.Step(`^I authenticate as a "([^"]*)" user for Zone "([^"]*)"$`, s.whenAuthenticateForZone)
	ctx.Step(`^I authenticate as a "([^"]*)" user for Subzone "([^"]*)" in Zone "([^"]*)"$`, s.whenAuthenticateForSubzone)
	ctx.Step(`^I authenticate as a composed "([^"]*)" user for Zone "([^"]*)" and Subzone "([^"]*)"$`, s.whenAuthenticateComposed)

	ctx.Step(`^I can view Zones "([^"]*)" and "([^"]*)" and Subzones "([^"]*)" and "([^"]*)"$`, s.thenCanViewAllZonesAndSubzones)
	ctx.Step(`^I can view applications "([^"]*)", "([^"]*)", "([^"]*)", and "([^"]*)"$`, s.thenCanViewFourApplications)
	ctx.Step(`^my visible applications are exactly "([^"]*)"$`, s.thenVisibleAppsAreExactly)
	ctx.Step(`^I can view Zone "([^"]*)" and its Subzones "([^"]*)" and "([^"]*)"$`, s.thenCanViewZoneAndItsSubzones)
	ctx.Step(`^requesting out-of-scope application "([^"]*)" returns HTTP (\d+)$`, s.thenOutOfScopeAppReturnsStatus)
	ctx.Step(`^requesting out-of-scope Zone "([^"]*)" returns HTTP (\d+)$`, s.thenOutOfScopeZoneReturnsStatus)
	ctx.Step(`^requesting out-of-scope Subzone "([^"]*)" in Zone "([^"]*)" returns HTTP (\d+)$`, s.thenOutOfScopeSubzoneReturnsStatus)
}

func (s *rbacSteps) givenTenancyHierarchy(zone1Name, sub1Name, sub2Name, zone2Name string) error {
	s.seq = s.h.nextSeq()
	z1Slug := fmt.Sprintf("%s-rbac-%d", zone1Name, s.seq)
	z2Slug := fmt.Sprintf("%s-rbac-%d", zone2Name, s.seq)

	z1Domain := fmt.Sprintf("%s.bdd.test", z1Slug)
	z2Domain := fmt.Sprintf("%s.bdd.test", z2Slug)

	z1, err := s.h.createZone(z1Slug, "Zone "+zone1Name, []string{z1Domain, "*." + z1Domain})
	if err != nil {
		return err
	}
	z2, err := s.h.createZone(z2Slug, "Zone "+zone2Name, []string{z2Domain, "*." + z2Domain})
	if err != nil {
		return err
	}

	sz1, err := s.h.createSubzone(z1.ID, sub1Name, "Subzone "+sub1Name, []string{fmt.Sprintf("*.%s.%s", sub1Name, z1Domain)})
	if err != nil {
		return err
	}
	sz2, err := s.h.createSubzone(z1.ID, sub2Name, "Subzone "+sub2Name, []string{fmt.Sprintf("*.%s.%s", sub2Name, z1Domain)})
	if err != nil {
		return err
	}

	s.zones[zone1Name] = z1
	s.zones[zone2Name] = z2
	s.subzones[sub1Name] = sz1
	s.subzones[sub2Name] = sz2
	return nil
}

func (s *rbacSteps) givenApplicationsExist(zone1Name, sub1Name, sub2Name, zone2Name string) error {
	z1 := s.zones[zone1Name]
	z2 := s.zones[zone2Name]
	sz1 := s.subzones[sub1Name]
	sz2 := s.subzones[sub2Name]

	z1Domain := fmt.Sprintf("%s.bdd.test", z1.Slug)
	z2Domain := fmt.Sprintf("%s.bdd.test", z2.Slug)

	specs := []struct {
		logicalName string
		req         applications.CreateAppRequest
	}{
		{
			logicalName: zone1Name + "-direct",
			req: applications.CreateAppRequest{
				Name:           zone1Name + "-direct",
				Slug:           zone1Name + "-direct",
				ZoneID:         z1.ID,
				TargetNodeID:   s.h.primaryNodeID,
				ProviderID:     "nodejs",
				RuntimeVersion: "22.14.0",
				Port:           12010 + int(s.seq%1000)*4,
				PrimaryDomain:  "root." + z1Domain,
				Resources:      applications.ResourceLimits{CPUMillicores: 250, MemoryMB: 256, DiskGB: 2, TasksMax: 64},
			},
		},
		{
			logicalName: sub1Name + "-api",
			req: applications.CreateAppRequest{
				Name:           sub1Name + "-api",
				Slug:           sub1Name + "-api",
				ZoneID:         z1.ID,
				SubzoneID:      strPtr(sz1.ID),
				TargetNodeID:   s.h.primaryNodeID,
				ProviderID:     "go",
				RuntimeVersion: "1.24.0",
				Port:           12011 + int(s.seq%1000)*4,
				PrimaryDomain:  fmt.Sprintf("api.%s.%s", sub1Name, z1Domain),
				Resources:      applications.ResourceLimits{CPUMillicores: 250, MemoryMB: 256, DiskGB: 2, TasksMax: 64},
			},
		},
		{
			logicalName: sub2Name + "-api",
			req: applications.CreateAppRequest{
				Name:           sub2Name + "-api",
				Slug:           sub2Name + "-api",
				ZoneID:         z1.ID,
				SubzoneID:      strPtr(sz2.ID),
				TargetNodeID:   s.h.primaryNodeID,
				ProviderID:     "python",
				RuntimeVersion: "3.13.0",
				Port:           12012 + int(s.seq%1000)*4,
				PrimaryDomain:  fmt.Sprintf("api.%s.%s", sub2Name, z1Domain),
				Resources:      applications.ResourceLimits{CPUMillicores: 250, MemoryMB: 256, DiskGB: 2, TasksMax: 64},
			},
		},
		{
			logicalName: zone2Name + "-direct",
			req: applications.CreateAppRequest{
				Name:           zone2Name + "-direct",
				Slug:           zone2Name + "-direct",
				ZoneID:         z2.ID,
				TargetNodeID:   s.h.primaryNodeID,
				ProviderID:     "php",
				RuntimeVersion: "8.3",
				Port:           12013 + int(s.seq%1000)*4,
				PrimaryDomain:  "root." + z2Domain,
				Resources:      applications.ResourceLimits{CPUMillicores: 250, MemoryMB: 256, DiskGB: 2, TasksMax: 64},
			},
		},
	}

	for _, item := range specs {
		created, err := s.h.createApp(item.req)
		if err != nil {
			return err
		}
		s.apps[item.logicalName] = created
	}
	return nil
}

func (s *rbacSteps) createAndLoginUser(label string, bindings []tenancy.CreateRoleBindingRequest) error {
	email := fmt.Sprintf("%s-%d@rbac.bdd.test", label, s.h.nextSeq())
	password := "RBACUserPass!2026"
	u, err := s.h.identitySvc.CreateUser(context.Background(), identity.CreateUserInput{
		Email:       email,
		DisplayName: label,
		Password:    password,
	})
	if err != nil {
		return fmt.Errorf("CreateUser(%s): %w", email, err)
	}

	for _, req := range bindings {
		req.UserID = u.ID
		status, _, body, err := s.h.doJSON(http.MethodPost, "/api/v1/role-bindings", nil, s.h.adminBearer, req)
		if err != nil {
			return err
		}
		if status != http.StatusCreated {
			return fmt.Errorf("POST /api/v1/role-bindings (%s): status=%d body=%s", label, status, string(body))
		}
	}

	sess, err := s.h.login(email, password)
	if err != nil {
		return err
	}
	s.currentSess = sess
	return nil
}

func (s *rbacSteps) whenAuthenticateAsGlobalRole(role string) error {
	if role != string(tenancy.RoleGlobalAdmin) {
		return fmt.Errorf("unsupported global role %q", role)
	}
	return s.createAndLoginUser("global-admin", []tenancy.CreateRoleBindingRequest{
		{
			ScopeType: tenancy.ScopeGlobal,
			Role:      tenancy.RoleGlobalAdmin,
		},
	})
}

func (s *rbacSteps) whenAuthenticateForZone(scopeName, zoneName string) error {
	z, ok := s.zones[zoneName]
	if !ok {
		return fmt.Errorf("unknown zone %q", zoneName)
	}
	var scope tenancy.ScopeType
	switch scopeName {
	case "zone_cascade":
		scope = tenancy.ScopeZoneCascade
	case "zone_only":
		scope = tenancy.ScopeZoneOnly
	default:
		return fmt.Errorf("unsupported zone scope %q", scopeName)
	}
	return s.createAndLoginUser(scopeName, []tenancy.CreateRoleBindingRequest{
		{
			ScopeType: scope,
			ZoneID:    strPtr(z.ID),
			Role:      tenancy.RoleOperator,
		},
	})
}

func (s *rbacSteps) whenAuthenticateForSubzone(scopeName, subzoneName, zoneName string) error {
	if scopeName != "subzone_only" {
		return fmt.Errorf("unsupported subzone scope %q", scopeName)
	}
	z, ok := s.zones[zoneName]
	if !ok {
		return fmt.Errorf("unknown zone %q", zoneName)
	}
	sz, ok := s.subzones[subzoneName]
	if !ok {
		return fmt.Errorf("unknown subzone %q", subzoneName)
	}
	return s.createAndLoginUser("subzone-only", []tenancy.CreateRoleBindingRequest{
		{
			ScopeType: tenancy.ScopeSubzoneOnly,
			ZoneID:    strPtr(z.ID),
			SubzoneID: strPtr(sz.ID),
			Role:      tenancy.RoleOperator,
		},
	})
}

func (s *rbacSteps) whenAuthenticateComposed(desc, zoneName, subzoneName string) error {
	if desc != "zone_only + subzone_only" {
		return fmt.Errorf("unexpected composed scope %q", desc)
	}
	z, ok := s.zones[zoneName]
	if !ok {
		return fmt.Errorf("unknown zone %q", zoneName)
	}
	sz, ok := s.subzones[subzoneName]
	if !ok {
		return fmt.Errorf("unknown subzone %q", subzoneName)
	}
	return s.createAndLoginUser("composed", []tenancy.CreateRoleBindingRequest{
		{
			ScopeType: tenancy.ScopeZoneOnly,
			ZoneID:    strPtr(z.ID),
			Role:      tenancy.RoleOperator,
		},
		{
			ScopeType: tenancy.ScopeSubzoneOnly,
			ZoneID:    strPtr(z.ID),
			SubzoneID: strPtr(sz.ID),
			Role:      tenancy.RoleOperator,
		},
	})
}

func (s *rbacSteps) thenCanViewAllZonesAndSubzones(z1Name, z2Name, sz1Name, sz2Name string) error {
	z1, z2 := s.zones[z1Name], s.zones[z2Name]
	sz1, sz2 := s.subzones[sz1Name], s.subzones[sz2Name]

	// List all zones and assert both z1 and z2 are present.
	status, _, body, err := s.h.doJSON(http.MethodGet, "/api/v1/zones", &s.currentSess, "", nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("GET /api/v1/zones: status=%d body=%s", status, string(body))
	}
	var zoneList struct {
		Items []tenancy.Zone `json:"items"`
	}
	if err := json.Unmarshal(body, &zoneList); err != nil {
		return err
	}
	seenZones := make(map[string]bool, len(zoneList.Items))
	for _, z := range zoneList.Items {
		seenZones[z.ID] = true
	}
	if !seenZones[z1.ID] || !seenZones[z2.ID] {
		return fmt.Errorf("expected global_admin zones list to contain %s and %s, got %+v", z1.ID, z2.ID, seenZones)
	}

	// Direct GET on each Zone and Subzone must return 200 OK.
	for _, z := range []tenancy.Zone{z1, z2} {
		st, _, b, err := s.h.doJSON(http.MethodGet, "/api/v1/zones/"+z.ID, &s.currentSess, "", nil)
		if err != nil || st != http.StatusOK {
			return fmt.Errorf("GET /api/v1/zones/%s: status=%d err=%v body=%s", z.ID, st, err, string(b))
		}
	}
	for _, sz := range []tenancy.Subzone{sz1, sz2} {
		st, _, b, err := s.h.doJSON(http.MethodGet, "/api/v1/zones/"+z1.ID+"/subzones/"+sz.ID, &s.currentSess, "", nil)
		if err != nil || st != http.StatusOK {
			return fmt.Errorf("GET subzone %s: status=%d err=%v body=%s", sz.ID, st, err, string(b))
		}
	}
	return nil
}

func (s *rbacSteps) thenCanViewFourApplications(a1, a2, a3, a4 string) error {
	status, _, body, err := s.h.doJSON(http.MethodGet, "/api/v1/apps", &s.currentSess, "", nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("GET /api/v1/apps: status=%d body=%s", status, string(body))
	}
	var listed []applications.AppSpec
	if err := json.Unmarshal(body, &listed); err != nil {
		return err
	}
	seen := make(map[string]bool, len(listed))
	for _, app := range listed {
		seen[app.ID] = true
	}

	for _, name := range []string{a1, a2, a3, a4} {
		app, ok := s.apps[name]
		if !ok {
			return fmt.Errorf("unknown app %q", name)
		}
		if !seen[app.ID] {
			return fmt.Errorf("expected app %q (%s) in GET /api/v1/apps list", name, app.ID)
		}
		st, _, b, err := s.h.doJSON(http.MethodGet, "/api/v1/apps/"+app.ID, &s.currentSess, "", nil)
		if err != nil || st != http.StatusOK {
			return fmt.Errorf("GET /api/v1/apps/%s (%s): status=%d err=%v body=%s", app.ID, name, st, err, string(b))
		}
	}
	return nil
}

func (s *rbacSteps) thenVisibleAppsAreExactly(csvNames string) error {
	wantNames := strings.Split(csvNames, ",")
	wantIDs := make([]string, 0, len(wantNames))
	for _, raw := range wantNames {
		name := strings.TrimSpace(raw)
		app, ok := s.apps[name]
		if !ok {
			return fmt.Errorf("unknown logical app %q", name)
		}
		wantIDs = append(wantIDs, app.ID)
	}
	sort.Strings(wantIDs)

	status, _, body, err := s.h.doJSON(http.MethodGet, "/api/v1/apps", &s.currentSess, "", nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("GET /api/v1/apps: status=%d body=%s", status, string(body))
	}
	var listed []applications.AppSpec
	if err := json.Unmarshal(body, &listed); err != nil {
		return err
	}
	gotIDs := make([]string, 0, len(listed))
	for _, app := range listed {
		gotIDs = append(gotIDs, app.ID)
	}
	sort.Strings(gotIDs)

	if len(gotIDs) != len(wantIDs) {
		return fmt.Errorf("visible apps count mismatch: got=%v want=%v (expected names=%q)", gotIDs, wantIDs, csvNames)
	}
	for i := range wantIDs {
		if gotIDs[i] != wantIDs[i] {
			return fmt.Errorf("visible apps mismatch: got=%v want=%v (expected names=%q)", gotIDs, wantIDs, csvNames)
		}
	}

	// Confirm every expected app is directly readable with HTTP 200.
	for _, id := range wantIDs {
		st, _, b, err := s.h.doJSON(http.MethodGet, "/api/v1/apps/"+id, &s.currentSess, "", nil)
		if err != nil || st != http.StatusOK {
			return fmt.Errorf("GET /api/v1/apps/%s expected 200, got status=%d err=%v body=%s", id, st, err, string(b))
		}
	}
	return nil
}

func (s *rbacSteps) thenCanViewZoneAndItsSubzones(zoneName, sz1Name, sz2Name string) error {
	z := s.zones[zoneName]
	sz1 := s.subzones[sz1Name]
	sz2 := s.subzones[sz2Name]

	st, _, b, err := s.h.doJSON(http.MethodGet, "/api/v1/zones/"+z.ID, &s.currentSess, "", nil)
	if err != nil || st != http.StatusOK {
		return fmt.Errorf("GET /api/v1/zones/%s: status=%d err=%v body=%s", z.ID, st, err, string(b))
	}

	st, _, b, err = s.h.doJSON(http.MethodGet, "/api/v1/zones/"+z.ID+"/subzones", &s.currentSess, "", nil)
	if err != nil || st != http.StatusOK {
		return fmt.Errorf("GET /api/v1/zones/%s/subzones: status=%d err=%v body=%s", z.ID, st, err, string(b))
	}
	var szList struct {
		Items []tenancy.Subzone `json:"items"`
	}
	if err := json.Unmarshal(b, &szList); err != nil {
		return err
	}
	seen := make(map[string]bool, len(szList.Items))
	for _, item := range szList.Items {
		seen[item.ID] = true
	}
	if len(szList.Items) != 2 || !seen[sz1.ID] || !seen[sz2.ID] {
		return fmt.Errorf("expected subzones {%s, %s}, got %+v", sz1.ID, sz2.ID, szList.Items)
	}
	return nil
}

func (s *rbacSteps) thenOutOfScopeAppReturnsStatus(appName string, wantStatus int) error {
	app, ok := s.apps[appName]
	if !ok {
		return fmt.Errorf("unknown app %q", appName)
	}
	st, _, b, err := s.h.doJSON(http.MethodGet, "/api/v1/apps/"+app.ID, &s.currentSess, "", nil)
	if err != nil {
		return err
	}
	if st != wantStatus {
		return fmt.Errorf("GET out-of-scope app %q (%s): status=%d, want %d (body=%s)", appName, app.ID, st, wantStatus, string(b))
	}
	return nil
}

func (s *rbacSteps) thenOutOfScopeZoneReturnsStatus(zoneName string, wantStatus int) error {
	z, ok := s.zones[zoneName]
	if !ok {
		return fmt.Errorf("unknown zone %q", zoneName)
	}
	st, _, b, err := s.h.doJSON(http.MethodGet, "/api/v1/zones/"+z.ID, &s.currentSess, "", nil)
	if err != nil {
		return err
	}
	if st != wantStatus {
		return fmt.Errorf("GET out-of-scope zone %q (%s): status=%d, want %d (body=%s)", zoneName, z.ID, st, wantStatus, string(b))
	}
	return nil
}

func (s *rbacSteps) thenOutOfScopeSubzoneReturnsStatus(subzoneName, zoneName string, wantStatus int) error {
	z, ok := s.zones[zoneName]
	if !ok {
		return fmt.Errorf("unknown zone %q", zoneName)
	}
	sz, ok := s.subzones[subzoneName]
	if !ok {
		return fmt.Errorf("unknown subzone %q", subzoneName)
	}
	st, _, b, err := s.h.doJSON(http.MethodGet, "/api/v1/zones/"+z.ID+"/subzones/"+sz.ID, &s.currentSess, "", nil)
	if err != nil {
		return err
	}
	if st != wantStatus {
		return fmt.Errorf("GET out-of-scope subzone %q (%s) in zone %q: status=%d, want %d (body=%s)",
			subzoneName, sz.ID, zoneName, st, wantStatus, string(b))
	}
	return nil
}
