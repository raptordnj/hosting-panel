package hosting

import (
	"fmt"
	"strings"
)

// V1 implemented end-user cPanel feature keys (22 features).
const (
	FeatureDomains        = "domains"
	FeatureSubdomains     = "subdomains"
	FeatureAliases        = "aliases"
	FeatureRedirects      = "redirects"
	FeatureAutoSSL        = "autossl"
	FeatureCustomSSL      = "custom_ssl"
	FeatureFileManager    = "file_manager"
	FeatureFTPAccounts    = "ftp_accounts"
	FeatureDatabasesPG    = "databases_pg"
	FeatureDatabasesMySQL = "databases_mysql"
	FeatureValkeyCache    = "valkey_cache"
	FeatureRuntimePHP     = "runtime_php"
	FeatureRuntimeNodeJS  = "runtime_nodejs"
	FeatureRuntimePython  = "runtime_python"
	FeatureRuntimeGo      = "runtime_go"
	FeatureRuntimeDotNet  = "runtime_dotnet"
	FeatureCronJobs       = "cron_jobs"
	FeatureSSHTerminal    = "ssh_terminal"
	FeatureBackups        = "backups"
	FeatureIPBlocker      = "ip_blocker"
	FeatureDirPrivacy     = "dir_privacy"
	FeatureMetrics        = "metrics"
)

// Phase 2 deferred feature keys (seeded false in Root's master 'disabled' ceiling for V1).
const (
	FeatureDockerApps = "docker_apps"
	FeatureGitDeploy  = "git_deploy"
)

// WHM Reseller ACL privilege keys (18 privileges; server-root permissions are strictly forbidden).
const (
	ACLCreateAcct     = "create_acct"
	ACLSuspendAcct    = "suspend_acct"
	ACLKillAcct       = "kill_acct"
	ACLUpgradeAcct    = "upgrade_acct"
	ACLModifyAcct     = "modify_acct"
	ACLPasswd         = "passwd"
	ACLQuota          = "quota"
	ACLAddPkg         = "add_pkg"
	ACLEditPkg        = "edit_pkg"
	ACLDeletePkg      = "delete_pkg"
	ACLAddPkgShell    = "add_pkg_shell"
	ACLAddPkgDocker   = "add_pkg_docker"
	ACLListAccts      = "list_accts"
	ACLShowBandwidth  = "show_bandwidth"
	ACLManageFeatures = "manage_features"
	ACLSSLManage      = "ssl_manage"
	ACLBackupManage   = "backup_manage"
	ACLCustomBranding = "custom_branding"
)

var (
	v1FeatureKeys = []string{
		FeatureDomains,
		FeatureSubdomains,
		FeatureAliases,
		FeatureRedirects,
		FeatureAutoSSL,
		FeatureCustomSSL,
		FeatureFileManager,
		FeatureFTPAccounts,
		FeatureDatabasesPG,
		FeatureDatabasesMySQL,
		FeatureValkeyCache,
		FeatureRuntimePHP,
		FeatureRuntimeNodeJS,
		FeatureRuntimePython,
		FeatureRuntimeGo,
		FeatureRuntimeDotNet,
		FeatureCronJobs,
		FeatureSSHTerminal,
		FeatureBackups,
		FeatureIPBlocker,
		FeatureDirPrivacy,
		FeatureMetrics,
	}

	phase2FeatureKeys = []string{
		FeatureDockerApps,
		FeatureGitDeploy,
	}

	knownFeatureSet = func() map[string]struct{} {
		m := make(map[string]struct{}, len(v1FeatureKeys)+len(phase2FeatureKeys))
		for _, k := range v1FeatureKeys {
			m[k] = struct{}{}
		}
		for _, k := range phase2FeatureKeys {
			m[k] = struct{}{}
		}
		return m
	}()

	phase2FeatureSet = map[string]struct{}{
		FeatureDockerApps: {},
		FeatureGitDeploy:  {},
	}

	knownACLKeys = []string{
		ACLCreateAcct,
		ACLSuspendAcct,
		ACLKillAcct,
		ACLUpgradeAcct,
		ACLModifyAcct,
		ACLPasswd,
		ACLQuota,
		ACLAddPkg,
		ACLEditPkg,
		ACLDeletePkg,
		ACLAddPkgShell,
		ACLAddPkgDocker,
		ACLListAccts,
		ACLShowBandwidth,
		ACLManageFeatures,
		ACLSSLManage,
		ACLBackupManage,
		ACLCustomBranding,
	}

	knownACLSet = func() map[string]struct{} {
		m := make(map[string]struct{}, len(knownACLKeys))
		for _, k := range knownACLKeys {
			m[k] = struct{}{}
		}
		return m
	}()
)

// V1FeatureKeys returns a copy of all 22 V1 cPanel feature keys.
func V1FeatureKeys() []string {
	out := make([]string, len(v1FeatureKeys))
	copy(out, v1FeatureKeys)
	return out
}

// Phase2FeatureKeys returns a copy of the 2 Phase 2 feature keys.
func Phase2FeatureKeys() []string {
	out := make([]string, len(phase2FeatureKeys))
	copy(out, phase2FeatureKeys)
	return out
}

// AllFeatureKeys returns a copy of all 24 recognized feature keys (22 V1 + 2 Phase 2).
func AllFeatureKeys() []string {
	out := make([]string, 0, len(v1FeatureKeys)+len(phase2FeatureKeys))
	out = append(out, v1FeatureKeys...)
	out = append(out, phase2FeatureKeys...)
	return out
}

// IsKnownFeature reports whether key is a recognized cPanel feature key.
func IsKnownFeature(key string) bool {
	_, ok := knownFeatureSet[key]
	return ok
}

// FeatureMap represents a feature key -> enabled boolean map.
type FeatureMap map[string]bool

// Enabled reports whether key is explicitly enabled in m.
func (m FeatureMap) Enabled(key string) bool {
	if len(m) == 0 {
		return false
	}
	return m[key]
}

// Clone returns a deep copy of FeatureMap.
func (m FeatureMap) Clone() FeatureMap {
	if m == nil {
		return nil
	}
	out := make(FeatureMap, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// Validate verifies that every key in m is a recognized cPanel feature key.
func (m FeatureMap) Validate() error {
	for k := range m {
		if !IsKnownFeature(k) {
			return fmt.Errorf("%w: unknown feature key %q", ErrInvalidInput, k)
		}
	}
	return nil
}

// DefaultRootDisabledFeatures returns the seeded Root master 'disabled' ceiling
// (all 22 V1 features true; docker_apps and git_deploy false).
func DefaultRootDisabledFeatures() FeatureMap {
	out := make(FeatureMap, len(v1FeatureKeys)+len(phase2FeatureKeys))
	for _, k := range v1FeatureKeys {
		out[k] = true
	}
	for _, k := range phase2FeatureKeys {
		out[k] = false
	}
	return out
}

// DefaultFeatureListFeatures returns the seeded Root 'default' feature list (all 22 V1 features enabled).
func DefaultFeatureListFeatures() FeatureMap {
	out := make(FeatureMap, len(v1FeatureKeys))
	for _, k := range v1FeatureKeys {
		out[k] = true
	}
	return out
}

// ResellerACL maps WHM Reseller privilege keys to boolean grants.
type ResellerACL map[string]bool

// Has reports whether perm is explicitly granted in a.
func (a ResellerACL) Has(perm string) bool {
	if len(a) == 0 {
		return false
	}
	return a[perm]
}

// Clone returns a deep copy of ResellerACL.
func (a ResellerACL) Clone() ResellerACL {
	if a == nil {
		return nil
	}
	out := make(ResellerACL, len(a))
	for k, v := range a {
		out[k] = v
	}
	return out
}

// Validate enforces the Spec §3.2 Hard Security Invariant: only recognized WHM Reseller ACL keys
// are permitted (never server-root permissions such as nodes:manage, runtimes:manage, or addons:manage).
func (a ResellerACL) Validate() error {
	for k := range a {
		if _, ok := knownACLSet[k]; !ok {
			return fmt.Errorf("%w: disallowed or unknown reseller ACL privilege %q", ErrInvalidInput, k)
		}
	}
	return nil
}

// DefaultResellerACL returns the seeded 'standard_reseller' WHM ACL privileges
// matching migrations/0004_cpanel_reseller_accounts.sql.
func DefaultResellerACL() ResellerACL {
	return ResellerACL{
		ACLCreateAcct:     true,
		ACLSuspendAcct:    true,
		ACLKillAcct:       true,
		ACLUpgradeAcct:    true,
		ACLModifyAcct:     true,
		ACLPasswd:         true,
		ACLQuota:          true,
		ACLAddPkg:         true,
		ACLEditPkg:        true,
		ACLDeletePkg:      true,
		ACLAddPkgShell:    false,
		ACLAddPkgDocker:   false,
		ACLListAccts:      true,
		ACLShowBandwidth:  true,
		ACLManageFeatures: true,
		ACLSSLManage:      true,
		ACLBackupManage:   true,
		ACLCustomBranding: true,
	}
}

// ResolveEffectiveFeatures computes the effective End-User feature bitmap:
//
//	effective[f] = root_disabled_ceiling[f] && reseller_acl_allows(f) && package_feature_list[f]
//
// Any feature set to false in Root's master 'disabled' ceiling is forcibly disabled for
// ALL Resellers and ALL End Users regardless of Reseller ACL or Package Feature List.
// Phase 2 features (docker_apps, git_deploy) fail closed unless explicitly true in rootDisabled.
// Passing a nil acl represents a root-owned account with no reseller ACL restriction.
func ResolveEffectiveFeatures(rootDisabled, pkgFeatures FeatureMap, acl ResellerACL) FeatureMap {
	effective := make(FeatureMap, len(v1FeatureKeys)+len(phase2FeatureKeys))

	for _, f := range AllFeatureKeys() {
		// 1. Root master 'disabled' ceiling.
		if !rootCeilingAllows(rootDisabled, f) {
			effective[f] = false
			continue
		}

		// 2. Reseller ACL gating (skipped when acl == nil for root-owned accounts).
		if !resellerACLAllowsFeature(acl, f) {
			effective[f] = false
			continue
		}

		// 3. Package feature list (fail-closed if absent or false).
		effective[f] = pkgFeatures.Enabled(f)
	}

	return effective
}

func rootCeilingAllows(rootDisabled FeatureMap, feature string) bool {
	if _, isPhase2 := phase2FeatureSet[feature]; isPhase2 {
		return rootDisabled != nil && rootDisabled[feature]
	}
	if rootDisabled == nil {
		return true
	}
	allowed, exists := rootDisabled[feature]
	if !exists {
		return true
	}
	return allowed
}

func resellerACLAllowsFeature(acl ResellerACL, feature string) bool {
	if acl == nil {
		return true
	}
	switch feature {
	case FeatureSSHTerminal:
		return acl.Has(ACLAddPkgShell)
	case FeatureDockerApps:
		return acl.Has(ACLAddPkgDocker)
	case FeatureBackups:
		if allowed, exists := acl[ACLBackupManage]; exists && !allowed {
			return false
		}
		return true
	case FeatureAutoSSL, FeatureCustomSSL:
		if allowed, exists := acl[ACLSSLManage]; exists && !allowed {
			return false
		}
		return true
	default:
		return true
	}
}

// RuntimeFeatureKey maps a non-static RuntimeType to its corresponding cPanel feature key.
func RuntimeFeatureKey(runtimeType string) string {
	switch strings.ToLower(strings.TrimSpace(runtimeType)) {
	case RuntimePHP:
		return FeatureRuntimePHP
	case RuntimeNodeJS:
		return FeatureRuntimeNodeJS
	case RuntimePython:
		return FeatureRuntimePython
	case RuntimeGo:
		return FeatureRuntimeGo
	case RuntimeDotNet:
		return FeatureRuntimeDotNet
	default:
		return ""
	}
}
