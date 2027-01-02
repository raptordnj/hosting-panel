package hosting

import (
	"errors"
	"testing"
)

func TestEvaluateResellerPoolStrictVsOverselling(t *testing.T) {
	t.Run("strict mode rejects allocation exceeding disk pool", func(t *testing.T) {
		reseller := Reseller{
			ID:                   "res_1",
			MaxAccounts:          10,
			DiskQuotaMB:          10_000,
			BandwidthQuotaMB:     100_000,
			MaxDatabases:         -1,
			OversellingDisk:      false,
			OversellingBandwidth: false,
		}
		existingAlloc := PoolUsage{Accounts: 1, DiskMB: 6_000, BandwidthMB: 20_000}
		existingUsage := PoolUsage{Accounts: 1, DiskMB: 500, BandwidthMB: 1_000}
		delta := PackageLimits{DiskQuotaMB: 5_000, BandwidthQuotaMB: 10_000}

		err := EvaluateResellerPool(reseller, existingAlloc, existingUsage, delta)
		if !errors.Is(err, ErrQuotaExceeded) {
			t.Fatalf("expected ErrQuotaExceeded in strict disk mode (6000+5000 > 10000), got %v", err)
		}
	})

	t.Run("strict mode rejects allocation exceeding bandwidth pool", func(t *testing.T) {
		reseller := Reseller{
			ID:                   "res_1",
			MaxAccounts:          10,
			DiskQuotaMB:          10_000,
			BandwidthQuotaMB:     50_000,
			MaxDatabases:         -1,
			OversellingDisk:      false,
			OversellingBandwidth: false,
		}
		existingAlloc := PoolUsage{Accounts: 1, DiskMB: 2_000, BandwidthMB: 40_000}
		existingUsage := PoolUsage{Accounts: 1, DiskMB: 100, BandwidthMB: 500}
		delta := PackageLimits{DiskQuotaMB: 2_000, BandwidthQuotaMB: 15_000}

		err := EvaluateResellerPool(reseller, existingAlloc, existingUsage, delta)
		if !errors.Is(err, ErrQuotaExceeded) {
			t.Fatalf("expected ErrQuotaExceeded in strict bandwidth mode, got %v", err)
		}
	})

	t.Run("overselling disk allows allocation when measured usage fits", func(t *testing.T) {
		reseller := Reseller{
			ID:                   "res_1",
			MaxAccounts:          10,
			DiskQuotaMB:          10_000,
			BandwidthQuotaMB:     100_000,
			MaxDatabases:         -1,
			OversellingDisk:      true,
			OversellingBandwidth: false,
		}
		existingAlloc := PoolUsage{Accounts: 2, DiskMB: 12_000, BandwidthMB: 20_000}
		existingUsage := PoolUsage{Accounts: 2, DiskMB: 3_500, BandwidthMB: 1_000}
		delta := PackageLimits{DiskQuotaMB: 5_000, BandwidthQuotaMB: 10_000}

		if err := EvaluateResellerPool(reseller, existingAlloc, existingUsage, delta); err != nil {
			t.Fatalf("expected overselling disk allocation to succeed when measured usage (3500 <= 10000) and single pkg (5000 <= 10000), got %v", err)
		}
	})

	t.Run("overselling disk rejects single package larger than entire reseller pool", func(t *testing.T) {
		reseller := Reseller{
			ID:                   "res_1",
			MaxAccounts:          10,
			DiskQuotaMB:          10_000,
			BandwidthQuotaMB:     100_000,
			MaxDatabases:         -1,
			OversellingDisk:      true,
			OversellingBandwidth: true,
		}
		existingAlloc := PoolUsage{Accounts: 0}
		existingUsage := PoolUsage{Accounts: 0}
		delta := PackageLimits{DiskQuotaMB: 10_001, BandwidthQuotaMB: 10_000}

		err := EvaluateResellerPool(reseller, existingAlloc, existingUsage, delta)
		if !errors.Is(err, ErrQuotaExceeded) {
			t.Fatalf("expected ErrQuotaExceeded when single pkg (10001) > reseller.disk_quota_mb (10000), got %v", err)
		}
	})

	t.Run("overselling disk rejects when actual measured usage already exceeds pool", func(t *testing.T) {
		reseller := Reseller{
			ID:                   "res_1",
			MaxAccounts:          10,
			DiskQuotaMB:          10_000,
			BandwidthQuotaMB:     100_000,
			MaxDatabases:         -1,
			OversellingDisk:      true,
			OversellingBandwidth: true,
		}
		existingAlloc := PoolUsage{Accounts: 3, DiskMB: 18_000, BandwidthMB: 30_000}
		existingUsage := PoolUsage{Accounts: 3, DiskMB: 10_500, BandwidthMB: 1_000}
		delta := PackageLimits{DiskQuotaMB: 2_000, BandwidthQuotaMB: 5_000}

		err := EvaluateResellerPool(reseller, existingAlloc, existingUsage, delta)
		if !errors.Is(err, ErrQuotaExceeded) {
			t.Fatalf("expected ErrQuotaExceeded when measured usage exceeds oversold pool, got %v", err)
		}
	})

	t.Run("max accounts cap enforced regardless of overselling", func(t *testing.T) {
		reseller := Reseller{
			ID:                   "res_1",
			MaxAccounts:          2,
			DiskQuotaMB:          50_000,
			BandwidthQuotaMB:     500_000,
			MaxDatabases:         -1,
			OversellingDisk:      true,
			OversellingBandwidth: true,
		}
		existingAlloc := PoolUsage{Accounts: 2, DiskMB: 2_000, BandwidthMB: 2_000}
		existingUsage := PoolUsage{Accounts: 2, DiskMB: 100, BandwidthMB: 100}
		delta := PackageLimits{DiskQuotaMB: 1_000, BandwidthQuotaMB: 1_000}

		err := EvaluateResellerPool(reseller, existingAlloc, existingUsage, delta)
		if !errors.Is(err, ErrQuotaExceeded) {
			t.Fatalf("expected ErrQuotaExceeded when max_accounts reached, got %v", err)
		}
	})

	t.Run("unlimited max_accounts (-1) allows account creation within pool", func(t *testing.T) {
		reseller := Reseller{
			ID:               "res_1",
			MaxAccounts:      -1,
			DiskQuotaMB:      10_000,
			BandwidthQuotaMB: 100_000,
			MaxDatabases:     -1,
		}
		existingAlloc := PoolUsage{Accounts: 50, DiskMB: 8_000, BandwidthMB: 50_000}
		existingUsage := PoolUsage{Accounts: 50, DiskMB: 1_000, BandwidthMB: 1_000}
		delta := PackageLimits{DiskQuotaMB: 2_000, BandwidthQuotaMB: 50_000}

		if err := EvaluateResellerPool(reseller, existingAlloc, existingUsage, delta); err != nil {
			t.Fatalf("expected allocation at exact boundary to pass, got %v", err)
		}
	})
}

func TestMasterDisabledFeatureListOverridesResellerAndPackage(t *testing.T) {
	rootDisabled := DefaultRootDisabledFeatures()
	rootDisabled[FeatureSSHTerminal] = false
	rootDisabled[FeatureBackups] = false
	// Phase 2 features are already false in DefaultRootDisabledFeatures().

	pkgFeatures := DefaultFeatureListFeatures()
	pkgFeatures[FeatureSSHTerminal] = true
	pkgFeatures[FeatureBackups] = true
	pkgFeatures[FeatureDockerApps] = true
	pkgFeatures[FeatureGitDeploy] = true
	pkgFeatures[FeatureCronJobs] = false // disabled at package level

	acl := DefaultResellerACL()
	acl[ACLAddPkgShell] = true
	acl[ACLAddPkgDocker] = true
	acl[ACLBackupManage] = true

	eff := ResolveEffectiveFeatures(rootDisabled, pkgFeatures, acl)

	for _, mustBeFalse := range []string{
		FeatureSSHTerminal,
		FeatureBackups,
		FeatureDockerApps,
		FeatureGitDeploy,
		FeatureCronJobs,
	} {
		if eff[mustBeFalse] {
			t.Fatalf("expected feature %q to be false, got true", mustBeFalse)
		}
	}

	for _, mustBeTrue := range []string{
		FeatureDomains,
		FeatureSubdomains,
		FeatureDatabasesPG,
		FeatureValkeyCache,
		FeatureRuntimePHP,
	} {
		if !eff[mustBeTrue] {
			t.Fatalf("expected feature %q to be true, got false", mustBeTrue)
		}
	}

	t.Run("reseller ACL without add_pkg_shell blocks ssh_terminal even when root and pkg allow it", func(t *testing.T) {
		rd := DefaultRootDisabledFeatures()
		pf := DefaultFeatureListFeatures()
		pf[FeatureSSHTerminal] = true
		restrictedACL := DefaultResellerACL() // add_pkg_shell is false by default
		eff2 := ResolveEffectiveFeatures(rd, pf, restrictedACL)
		if eff2[FeatureSSHTerminal] {
			t.Fatal("expected ssh_terminal to be blocked when reseller lacks add_pkg_shell ACL")
		}
	})

	t.Run("non-nil reseller ACL missing backup_manage or ssl_manage fails closed", func(t *testing.T) {
		rd := DefaultRootDisabledFeatures()
		pf := DefaultFeatureListFeatures()
		minimalACL := ResellerACL{
			ACLCreateAcct: true,
		}
		effMinimal := ResolveEffectiveFeatures(rd, pf, minimalACL)
		for _, mustBeFalse := range []string{FeatureBackups, FeatureAutoSSL, FeatureCustomSSL, FeatureSSHTerminal, FeatureDockerApps} {
			if effMinimal[mustBeFalse] {
				t.Fatalf("expected feature %q to fail closed when omitted from non-nil ResellerACL", mustBeFalse)
			}
		}

		grantedACL := ResellerACL{
			ACLBackupManage: true,
			ACLSSLManage:    true,
		}
		effGranted := ResolveEffectiveFeatures(rd, pf, grantedACL)
		for _, mustBeTrue := range []string{FeatureBackups, FeatureAutoSSL, FeatureCustomSSL} {
			if !effGranted[mustBeTrue] {
				t.Fatalf("expected feature %q to be enabled when explicitly granted in ResellerACL", mustBeTrue)
			}
		}
	})

	t.Run("nil ACL (root-owned account) respects root ceiling and package features", func(t *testing.T) {
		rd := DefaultRootDisabledFeatures()
		pf := DefaultFeatureListFeatures()
		pf[FeatureSSHTerminal] = true
		pf[FeatureDockerApps] = true
		eff3 := ResolveEffectiveFeatures(rd, pf, nil)
		if !eff3[FeatureSSHTerminal] {
			t.Fatal("expected ssh_terminal enabled for root-owned account when enabled in root ceiling and pkg")
		}
		if eff3[FeatureDockerApps] {
			t.Fatal("expected docker_apps disabled by master ceiling even for root-owned account")
		}
	})
}

func TestNormalizeAndExtractETLDPlusOneRejectsIPAndPanelHost(t *testing.T) {
	reserved := []string{"hoist.envaysoft.com", "panel.example.org"}

	validCases := []struct {
		input    string
		wantFQDN string
		wantETLD string
	}{
		{"API.Shop.Co.UK.", "api.shop.co.uk", "shop.co.uk"},
		{"shop.co.uk", "shop.co.uk", "shop.co.uk"},
		{"blog.alice.com.bd", "blog.alice.com.bd", "alice.com.bd"},
		{"www.acme.com.au", "www.acme.com.au", "acme.com.au"},
		{"sub.deep.brand.com", "sub.deep.brand.com", "brand.com"},
		{"alicebrand.com", "alicebrand.com", "alicebrand.com"},
		{"other.envaysoft.com", "other.envaysoft.com", "envaysoft.com"},
	}

	for _, tc := range validCases {
		fqdn, etld, err := NormalizeAndExtractETLDPlusOne(tc.input, reserved)
		if err != nil {
			t.Fatalf("NormalizeAndExtractETLDPlusOne(%q) unexpected error: %v", tc.input, err)
		}
		if fqdn != tc.wantFQDN || etld != tc.wantETLD {
			t.Fatalf("NormalizeAndExtractETLDPlusOne(%q) = (%q, %q), want (%q, %q)", tc.input, fqdn, etld, tc.wantFQDN, tc.wantETLD)
		}
	}

	invalidCases := []string{
		"",
		"   ",
		"127.0.0.1",
		"192.168.1.10",
		"::1",
		"[::1]",
		"localhost",
		"sub.localhost",
		"mybox.local",
		"svc.internal",
		"hoist.envaysoft.com",
		"sub.hoist.envaysoft.com",
		"PANEL.EXAMPLE.ORG.",
		"co.uk",       // bare multi-part public suffix
		"com.bd",      // bare multi-part public suffix
		"-bad.com",    // leading hyphen
		"bad-.com",    // trailing hyphen
		"a..b.com",    // empty label
		"foo_bar.com", // underscore invalid in hostname
		"*.brand.com", // wildcard rejected
		"brand.com:80",
		"brand.123",
	}

	for _, raw := range invalidCases {
		fqdn, etld, err := NormalizeAndExtractETLDPlusOne(raw, reserved)
		if !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("NormalizeAndExtractETLDPlusOne(%q) = (%q, %q, %v), want ErrInvalidInput", raw, fqdn, etld, err)
		}
	}
}

func TestSuspensionStateMachineTruthTable(t *testing.T) {
	type tc struct {
		name         string
		beforeStatus AccountStatus
		beforeBy     SuspendedBy
		action       SuspensionAction
		wantStatus   AccountStatus
		wantBy       SuspendedBy
		wantChanged  bool
		wantErr      error
	}

	cases := []tc{
		{
			name:         "1. Reseller suspends active user",
			beforeStatus: AccountStatusActive,
			beforeBy:     SuspendedByNone,
			action:       SuspendActionResellerSuspend,
			wantStatus:   AccountStatusSuspended,
			wantBy:       SuspendedByReseller,
			wantChanged:  true,
		},
		{
			name:         "2. Root suspends active user",
			beforeStatus: AccountStatusActive,
			beforeBy:     SuspendedByNone,
			action:       SuspendActionRootSuspend,
			wantStatus:   AccountStatusSuspended,
			wantBy:       SuspendedByRoot,
			wantChanged:  true,
		},
		{
			name:         "3. Root suspends reseller cascade on active user",
			beforeStatus: AccountStatusActive,
			beforeBy:     SuspendedByNone,
			action:       SuspendActionRootResellerCascade,
			wantStatus:   AccountStatusSuspended,
			wantBy:       SuspendedByRootResellerCascade,
			wantChanged:  true,
		},
		{
			name:         "4. Root suspends reseller cascade preserves reseller-suspended user",
			beforeStatus: AccountStatusSuspended,
			beforeBy:     SuspendedByReseller,
			action:       SuspendActionRootResellerCascade,
			wantStatus:   AccountStatusSuspended,
			wantBy:       SuspendedByReseller,
			wantChanged:  false,
		},
		{
			name:         "5. Root unsuspends reseller reactivates cascade-suspended user",
			beforeStatus: AccountStatusSuspended,
			beforeBy:     SuspendedByRootResellerCascade,
			action:       SuspendActionRootResellerUnsuspend,
			wantStatus:   AccountStatusActive,
			wantBy:       SuspendedByNone,
			wantChanged:  true,
		},
		{
			name:         "6. Root unsuspends reseller preserves reseller-suspended user",
			beforeStatus: AccountStatusSuspended,
			beforeBy:     SuspendedByReseller,
			action:       SuspendActionRootResellerUnsuspend,
			wantStatus:   AccountStatusSuspended,
			wantBy:       SuspendedByReseller,
			wantChanged:  false,
		},
		{
			name:         "7a. Reseller tries to unsuspend root-suspended user -> ErrForbidden",
			beforeStatus: AccountStatusSuspended,
			beforeBy:     SuspendedByRoot,
			action:       SuspendActionResellerUnsuspend,
			wantErr:      ErrForbidden,
		},
		{
			name:         "7b. Reseller tries to unsuspend root_reseller_cascade user -> ErrForbidden",
			beforeStatus: AccountStatusSuspended,
			beforeBy:     SuspendedByRootResellerCascade,
			action:       SuspendActionResellerUnsuspend,
			wantErr:      ErrForbidden,
		},
		{
			name:         "8a. Monthly bandwidth exceeded suspends active user",
			beforeStatus: AccountStatusActive,
			beforeBy:     SuspendedByNone,
			action:       SuspendActionBandwidthExceeded,
			wantStatus:   AccountStatusSuspended,
			wantBy:       SuspendedByBandwidthLimit,
			wantChanged:  true,
		},
		{
			name:         "8b. 1st of next UTC month unsuspends bandwidth_limit user",
			beforeStatus: AccountStatusSuspended,
			beforeBy:     SuspendedByBandwidthLimit,
			action:       SuspendActionMonthlyBandwidthReset,
			wantStatus:   AccountStatusActive,
			wantBy:       SuspendedByNone,
			wantChanged:  true,
		},
		{
			name:         "8c. 1st of next UTC month never clears manual reseller suspension",
			beforeStatus: AccountStatusSuspended,
			beforeBy:     SuspendedByReseller,
			action:       SuspendActionMonthlyBandwidthReset,
			wantStatus:   AccountStatusSuspended,
			wantBy:       SuspendedByReseller,
			wantChanged:  false,
		},
		{
			name:         "8d. 1st of next UTC month never clears manual root suspension",
			beforeStatus: AccountStatusSuspended,
			beforeBy:     SuspendedByRoot,
			action:       SuspendActionMonthlyBandwidthReset,
			wantStatus:   AccountStatusSuspended,
			wantBy:       SuspendedByRoot,
			wantChanged:  false,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tr, err := EvaluateAccountSuspensionTransition(c.beforeStatus, c.beforeBy, c.action)
			if c.wantErr != nil {
				if !errors.Is(err, c.wantErr) {
					t.Fatalf("expected error %v, got (%+v, %v)", c.wantErr, tr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tr.NextStatus != c.wantStatus || tr.NextSuspendedBy != c.wantBy || tr.Changed != c.wantChanged {
				t.Fatalf("got transition %+v, want {Status:%s By:%s Changed:%v}", tr, c.wantStatus, c.wantBy, c.wantChanged)
			}
		})
	}
}

func TestValidateUsernameAllowlistAndReservedBlocklist(t *testing.T) {
	valid := []string{"alice", "bob01", "acme99", "a12", "abcdefghijklmnop"}
	for _, u := range valid {
		got, err := ValidateUsername(u)
		if err != nil || got != u {
			t.Fatalf("ValidateUsername(%q) = (%q, %v), want (%q, nil)", u, got, err, u)
		}
	}

	invalid := []string{
		"", "ab", "1alice", "alice_bob", "alice-bob", "abcdefghijklmnopq",
		"root", "admin", "daemon", "www-data", "nginx", "postgres", "mysql",
		"mariadb", "valkey", "redis", "docker", "ubuntu", "debian",
		"hosting-panel", "hoist", "nobody", "sshd", "mail", "ftp", "test",
	}
	for _, u := range invalid {
		if _, err := ValidateUsername(u); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("ValidateUsername(%q) expected ErrInvalidInput, got %v", u, err)
		}
	}
}

func TestResellerACLRejectsServerRootPermissions(t *testing.T) {
	acl := DefaultResellerACL()
	if err := acl.Validate(); err != nil {
		t.Fatalf("DefaultResellerACL() should be valid, got %v", err)
	}

	acl["nodes:manage"] = true
	if err := acl.Validate(); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for non-reseller root permission, got %v", err)
	}
}

func TestEvaluateResellerPoolOversellingRejectsUnlimitedDatabasesUnderFiniteCap(t *testing.T) {
	reseller := Reseller{
		ID:                   "res_dbcap",
		MaxAccounts:          10,
		DiskQuotaMB:          50_000,
		BandwidthQuotaMB:     500_000,
		MaxDatabases:         5,
		OversellingDisk:      true,
		OversellingBandwidth: true,
	}
	existingAlloc := PoolUsage{Accounts: 0, DiskMB: 0, BandwidthMB: 0, Databases: 0}
	existingUsage := PoolUsage{Accounts: 0, DiskMB: 0, BandwidthMB: 0, Databases: 0}
	unlimitedDBPkg := PackageLimits{
		DiskQuotaMB:      1_000,
		BandwidthQuotaMB: 10_000,
		MaxDatabases:     -1,
	}

	err := EvaluateResellerPool(reseller, existingAlloc, existingUsage, unlimitedDBPkg)
	if !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded when package has unlimited databases (-1) under finite reseller max_databases=5 in overselling mode, got %v", err)
	}
}

func TestZoneChainToETLD(t *testing.T) {
	cases := []struct {
		fqdn string
		etld string
		want []string
	}{
		{"brand.com", "brand.com", []string{"brand.com"}},
		{"awit.envaysoft.com", "envaysoft.com", []string{"awit.envaysoft.com", "envaysoft.com"}},
		{"a.b.envaysoft.com", "envaysoft.com", []string{"a.b.envaysoft.com", "b.envaysoft.com", "envaysoft.com"}},
		{"api.shop.co.uk", "shop.co.uk", []string{"api.shop.co.uk", "shop.co.uk"}},
	}
	for _, tc := range cases {
		got := ZoneChainToETLD(tc.fqdn, tc.etld)
		if len(got) != len(tc.want) {
			t.Fatalf("ZoneChainToETLD(%q, %q) = %v, want %v", tc.fqdn, tc.etld, got, tc.want)
		}
		for i := range tc.want {
			if got[i] != tc.want[i] {
				t.Fatalf("ZoneChainToETLD(%q, %q)[%d] = %q, want %q (full=%v)", tc.fqdn, tc.etld, i, got[i], tc.want[i], got)
			}
		}
	}
}
