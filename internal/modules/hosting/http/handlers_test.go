package hostinghttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/hosting"
	hostinghttp "github.com/hosting-panel/hosting-panel/internal/modules/hosting/http"
	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
	"github.com/hosting-panel/hosting-panel/internal/platform/eventbus"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

// --- Minimal In-Memory Hosting Repository + Sub-Resource Store for HTTP Tests ---

type memTx struct {
	keys   []string
	tags   []string
	events []eventbus.Event
}

func (t *memTx) DeferEvict(keys, tags []string) {
	t.keys = append(t.keys, keys...)
	t.tags = append(t.tags, tags...)
}

func (t *memTx) DeferEvent(evt eventbus.Event) {
	t.events = append(t.events, evt)
}

type memHostingRepo struct {
	mu           sync.Mutex
	nextUID      int
	acls         map[string]hosting.ACLList
	resellers    map[string]hosting.Reseller
	featureLists map[string]hosting.FeatureList
	packages     map[string]hosting.Package
	accounts     map[string]hosting.Account
	usage        map[string]hosting.AccountUsage
	domains      map[string]hosting.Domain
	claims       map[string]hosting.ClaimedRootDomain
	envVars      map[string]map[string]hosting.DomainEnvVar
	redirects    map[string]hosting.DomainRedirect
	secRules     map[string]hosting.DomainSecurityRule
	dbs          map[string]hosting.UserDatabase
	dbUsers      map[string]hosting.UserDBUser
	dbPrivs      map[string]hosting.UserDBPrivilege
	ftps         map[string]hosting.FTPAccount
	crons        map[string]hosting.UserCronJob
	backups      map[string]hosting.AccountBackup
}

func newMemHostingRepo() *memHostingRepo {
	now := time.Now().UTC()
	r := &memHostingRepo{
		nextUID:      2000,
		acls:         make(map[string]hosting.ACLList),
		resellers:    make(map[string]hosting.Reseller),
		featureLists: make(map[string]hosting.FeatureList),
		packages:     make(map[string]hosting.Package),
		accounts:     make(map[string]hosting.Account),
		usage:        make(map[string]hosting.AccountUsage),
		domains:      make(map[string]hosting.Domain),
		claims:       make(map[string]hosting.ClaimedRootDomain),
		envVars:      make(map[string]map[string]hosting.DomainEnvVar),
		redirects:    make(map[string]hosting.DomainRedirect),
		secRules:     make(map[string]hosting.DomainSecurityRule),
		dbs:          make(map[string]hosting.UserDatabase),
		dbUsers:      make(map[string]hosting.UserDBUser),
		dbPrivs:      make(map[string]hosting.UserDBPrivilege),
		ftps:         make(map[string]hosting.FTPAccount),
		crons:        make(map[string]hosting.UserCronJob),
		backups:      make(map[string]hosting.AccountBackup),
	}
	r.acls[hosting.DefaultACLListID] = hosting.ACLList{
		ID:        hosting.DefaultACLListID,
		Name:      "standard_reseller",
		ACL:       hosting.DefaultResellerACL(),
		IsDefault: true,
		CreatedAt: now,
		UpdatedAt: now,
	}
	r.featureLists[hosting.RootDisabledFeatureListID] = hosting.FeatureList{
		ID:        hosting.RootDisabledFeatureListID,
		Name:      hosting.RootDisabledFeatureListName,
		IsSystem:  true,
		Features:  hosting.DefaultRootDisabledFeatures(),
		CreatedAt: now,
		UpdatedAt: now,
	}
	r.featureLists[hosting.RootDefaultFeatureListID] = hosting.FeatureList{
		ID:        hosting.RootDefaultFeatureListID,
		Name:      hosting.RootDefaultFeatureListName,
		IsSystem:  true,
		Features:  hosting.DefaultFeatureListFeatures(),
		CreatedAt: now,
		UpdatedAt: now,
	}
	return r
}

func (r *memHostingRepo) RunInTx(ctx context.Context, fn func(ctx context.Context, tx hosting.Tx) error) error {
	tx := &memTx{}
	return fn(ctx, tx)
}

func (r *memHostingRepo) CreateACLList(_ context.Context, l hosting.ACLList) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, ex := range r.acls {
		if strings.EqualFold(ex.Name, l.Name) {
			return hosting.ErrConflict
		}
	}
	r.acls[l.ID] = l.Clone()
	return nil
}

func (r *memHostingRepo) GetACLList(_ context.Context, id string) (hosting.ACLList, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	l, ok := r.acls[id]
	if !ok {
		return hosting.ACLList{}, hosting.ErrNotFound
	}
	return l.Clone(), nil
}

func (r *memHostingRepo) ListACLLists(_ context.Context) ([]hosting.ACLList, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]hosting.ACLList, 0, len(r.acls))
	for _, l := range r.acls {
		out = append(out, l.Clone())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (r *memHostingRepo) UpdateACLList(_ context.Context, l hosting.ACLList) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.acls[l.ID]; !ok {
		return hosting.ErrNotFound
	}
	r.acls[l.ID] = l.Clone()
	return nil
}

func (r *memHostingRepo) DeleteACLList(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.acls[id]; !ok {
		return hosting.ErrNotFound
	}
	delete(r.acls, id)
	return nil
}

func (r *memHostingRepo) CreateReseller(_ context.Context, res hosting.Reseller) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, ex := range r.resellers {
		if ex.Username == res.Username {
			return hosting.ErrConflict
		}
	}
	r.resellers[res.ID] = res.Clone()
	return nil
}

func (r *memHostingRepo) GetReseller(_ context.Context, id string) (hosting.Reseller, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	res, ok := r.resellers[id]
	if !ok {
		return hosting.Reseller{}, hosting.ErrNotFound
	}
	return res.Clone(), nil
}

func (r *memHostingRepo) GetResellerByUsername(_ context.Context, username string) (hosting.Reseller, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, res := range r.resellers {
		if res.Username == username {
			return res.Clone(), nil
		}
	}
	return hosting.Reseller{}, hosting.ErrNotFound
}

func (r *memHostingRepo) GetResellerForUpdate(ctx context.Context, id string) (hosting.Reseller, error) {
	return r.GetReseller(ctx, id)
}

func (r *memHostingRepo) ListResellers(_ context.Context) ([]hosting.Reseller, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]hosting.Reseller, 0, len(r.resellers))
	for _, res := range r.resellers {
		out = append(out, res.Clone())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out, nil
}

func (r *memHostingRepo) UpdateReseller(_ context.Context, res hosting.Reseller) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.resellers[res.ID]; !ok {
		return hosting.ErrNotFound
	}
	r.resellers[res.ID] = res.Clone()
	return nil
}

func (r *memHostingRepo) DeleteReseller(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.resellers[id]; !ok {
		return hosting.ErrNotFound
	}
	delete(r.resellers, id)
	return nil
}

func (r *memHostingRepo) GetResellerPoolAllocation(_ context.Context, resellerID string) (hosting.PoolUsage, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var u hosting.PoolUsage
	for _, a := range r.accounts {
		if a.OwnerResellerID != nil && *a.OwnerResellerID == resellerID && !a.IsResellerSelf && a.Status != hosting.AccountStatusTerminating {
			u.Accounts++
			if p, ok := r.packages[a.PackageID]; ok {
				u.DiskMB += p.DiskQuotaMB
				u.BandwidthMB += p.BandwidthQuotaMB
				if p.MaxDatabases > 0 {
					u.Databases += p.MaxDatabases
				}
			}
		}
	}
	return u, nil
}

func (r *memHostingRepo) GetResellerPoolMeasuredUsage(_ context.Context, resellerID string) (hosting.PoolUsage, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var u hosting.PoolUsage
	for _, a := range r.accounts {
		if a.OwnerResellerID != nil && *a.OwnerResellerID == resellerID && !a.IsResellerSelf && a.Status != hosting.AccountStatusTerminating {
			u.Accounts++
			if au, ok := r.usage[a.ID]; ok {
				u.DiskMB += au.TotalDiskMB()
				u.BandwidthMB += hosting.BytesToMBCeil(au.BandwidthBytes)
			}
		}
	}
	return u, nil
}

func (r *memHostingRepo) CreateFeatureList(_ context.Context, fl hosting.FeatureList) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.featureLists[fl.ID] = fl.Clone()
	return nil
}

func (r *memHostingRepo) GetFeatureList(_ context.Context, id string) (hosting.FeatureList, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	fl, ok := r.featureLists[id]
	if !ok {
		return hosting.FeatureList{}, hosting.ErrNotFound
	}
	return fl.Clone(), nil
}

func (r *memHostingRepo) GetFeatureListByOwnerAndName(_ context.Context, ownerResellerID *string, name string) (hosting.FeatureList, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, fl := range r.featureLists {
		sameOwner := (fl.OwnerResellerID == nil && ownerResellerID == nil) ||
			(fl.OwnerResellerID != nil && ownerResellerID != nil && *fl.OwnerResellerID == *ownerResellerID)
		if sameOwner && strings.EqualFold(fl.Name, name) {
			return fl.Clone(), nil
		}
	}
	return hosting.FeatureList{}, hosting.ErrNotFound
}

func (r *memHostingRepo) ListFeatureListsByOwner(_ context.Context, ownerResellerID *string) ([]hosting.FeatureList, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]hosting.FeatureList, 0)
	for _, fl := range r.featureLists {
		sameOwner := (fl.OwnerResellerID == nil && ownerResellerID == nil) ||
			(fl.OwnerResellerID != nil && ownerResellerID != nil && *fl.OwnerResellerID == *ownerResellerID)
		if sameOwner {
			out = append(out, fl.Clone())
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (r *memHostingRepo) UpdateFeatureList(_ context.Context, fl hosting.FeatureList) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.featureLists[fl.ID]; !ok {
		return hosting.ErrNotFound
	}
	r.featureLists[fl.ID] = fl.Clone()
	return nil
}

func (r *memHostingRepo) DeleteFeatureList(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.featureLists[id]; !ok {
		return hosting.ErrNotFound
	}
	delete(r.featureLists, id)
	return nil
}

func (r *memHostingRepo) CreatePackage(_ context.Context, pkg hosting.Package) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.packages[pkg.ID] = pkg.Clone()
	return nil
}

func (r *memHostingRepo) GetPackage(_ context.Context, id string) (hosting.Package, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.packages[id]
	if !ok {
		return hosting.Package{}, hosting.ErrNotFound
	}
	return p.Clone(), nil
}

func (r *memHostingRepo) GetPackageForUpdate(ctx context.Context, id string) (hosting.Package, error) {
	return r.GetPackage(ctx, id)
}

func (r *memHostingRepo) ListPackagesByOwner(_ context.Context, ownerResellerID *string, includeShared bool) ([]hosting.Package, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]hosting.Package, 0)
	for _, p := range r.packages {
		if ownerResellerID == nil {
			if p.OwnerResellerID == nil {
				out = append(out, p.Clone())
			}
		} else {
			if (p.OwnerResellerID != nil && *p.OwnerResellerID == *ownerResellerID) || (includeShared && p.OwnerResellerID == nil && p.SharedWithResellers) {
				out = append(out, p.Clone())
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (r *memHostingRepo) UpdatePackage(_ context.Context, pkg hosting.Package) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.packages[pkg.ID]; !ok {
		return hosting.ErrNotFound
	}
	r.packages[pkg.ID] = pkg.Clone()
	return nil
}

func (r *memHostingRepo) DeletePackage(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.packages[id]; !ok {
		return hosting.ErrNotFound
	}
	delete(r.packages, id)
	return nil
}

func (r *memHostingRepo) ListResellerIDsUsingPackage(_ context.Context, packageID string) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	seen := map[string]struct{}{}
	for _, a := range r.accounts {
		if a.PackageID == packageID && a.OwnerResellerID != nil && !a.IsResellerSelf && a.Status != hosting.AccountStatusTerminating {
			seen[*a.OwnerResellerID] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out, nil
}

func (r *memHostingRepo) ListAccountsByPackage(_ context.Context, packageID string) ([]hosting.Account, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]hosting.Account, 0)
	for _, a := range r.accounts {
		if a.PackageID == packageID && a.Status != hosting.AccountStatusTerminating {
			out = append(out, a.Clone())
		}
	}
	return out, nil
}

func (r *memHostingRepo) NextLinuxUID(_ context.Context) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	uid := r.nextUID
	r.nextUID++
	return uid, nil
}

func (r *memHostingRepo) CreateAccount(_ context.Context, acct hosting.Account) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, ex := range r.accounts {
		if ex.Username == acct.Username {
			return hosting.ErrConflict
		}
	}
	r.accounts[acct.ID] = acct.Clone()
	return nil
}

func (r *memHostingRepo) GetAccount(_ context.Context, id string) (hosting.Account, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.accounts[id]
	if !ok {
		return hosting.Account{}, hosting.ErrNotFound
	}
	return a.Clone(), nil
}

func (r *memHostingRepo) GetAccountByUsername(_ context.Context, username string) (hosting.Account, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, a := range r.accounts {
		if a.Username == username {
			return a.Clone(), nil
		}
	}
	return hosting.Account{}, hosting.ErrNotFound
}

func (r *memHostingRepo) GetAccountForUpdate(ctx context.Context, id string) (hosting.Account, error) {
	return r.GetAccount(ctx, id)
}

func (r *memHostingRepo) ListAccounts(_ context.Context, filter hosting.AccountFilter) ([]hosting.Account, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]hosting.Account, 0)
	for _, a := range r.accounts {
		if filter.OnlyRootOwned && a.OwnerResellerID != nil {
			continue
		}
		if filter.OwnerResellerID != nil && (a.OwnerResellerID == nil || *a.OwnerResellerID != *filter.OwnerResellerID) {
			continue
		}
		if filter.Status != "" && a.Status != filter.Status {
			continue
		}
		if filter.NodeID != "" && a.NodeID != filter.NodeID {
			continue
		}
		out = append(out, a.Clone())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out, nil
}

func (r *memHostingRepo) UpdateAccount(_ context.Context, acct hosting.Account) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.accounts[acct.ID]; !ok {
		return hosting.ErrNotFound
	}
	r.accounts[acct.ID] = acct.Clone()
	return nil
}

func (r *memHostingRepo) DeleteAccount(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.accounts[id]; !ok {
		return hosting.ErrNotFound
	}
	delete(r.accounts, id)
	for k, c := range r.claims {
		if c.AccountID == id {
			delete(r.claims, k)
		}
	}
	return nil
}

func (r *memHostingRepo) CascadeSuspendResellerAccounts(_ context.Context, resellerID, reason string, at time.Time) ([]hosting.Account, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]hosting.Account, 0)
	for id, a := range r.accounts {
		if a.OwnerResellerID != nil && *a.OwnerResellerID == resellerID && !a.IsResellerSelf && a.Status == hosting.AccountStatusActive {
			a.Status = hosting.AccountStatusSuspended
			a.SuspendedBy = hosting.SuspendedByRootResellerCascade
			a.SuspendReason = reason
			ts := at
			a.SuspendedAt = &ts
			a.UpdatedAt = at
			r.accounts[id] = a
			out = append(out, a.Clone())
		}
	}
	return out, nil
}

func (r *memHostingRepo) CascadeUnsuspendResellerAccounts(_ context.Context, resellerID string, at time.Time) ([]hosting.Account, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]hosting.Account, 0)
	for id, a := range r.accounts {
		if a.OwnerResellerID != nil && *a.OwnerResellerID == resellerID && !a.IsResellerSelf && a.Status == hosting.AccountStatusSuspended && a.SuspendedBy == hosting.SuspendedByRootResellerCascade {
			a.Status = hosting.AccountStatusActive
			a.SuspendedBy = hosting.SuspendedByNone
			a.SuspendReason = ""
			a.SuspendedAt = nil
			a.UpdatedAt = at
			r.accounts[id] = a
			out = append(out, a.Clone())
		}
	}
	return out, nil
}

func (r *memHostingRepo) GetAccountUsage(_ context.Context, accountID string) (hosting.AccountUsage, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if u, ok := r.usage[accountID]; ok {
		return u, nil
	}
	return hosting.AccountUsage{AccountID: accountID}, nil
}

func (r *memHostingRepo) CreateDomain(_ context.Context, d hosting.Domain) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.domains[d.ID] = d.Clone()
	return nil
}

func (r *memHostingRepo) GetDomain(_ context.Context, id string) (hosting.Domain, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.domains[id]
	if !ok {
		return hosting.Domain{}, hosting.ErrNotFound
	}
	return d.Clone(), nil
}

func (r *memHostingRepo) ListDomainsByAccount(_ context.Context, accountID string) ([]hosting.Domain, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]hosting.Domain, 0)
	for _, d := range r.domains {
		if d.AccountID == accountID {
			out = append(out, d.Clone())
		}
	}
	return out, nil
}

func (r *memHostingRepo) UpdateDomain(_ context.Context, d hosting.Domain) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	ex, ok := r.domains[d.ID]
	if !ok || ex.AccountID != d.AccountID {
		return hosting.ErrNotFound
	}
	r.domains[d.ID] = d.Clone()
	return nil
}

func (r *memHostingRepo) DeleteDomain(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.domains[id]; !ok {
		return hosting.ErrNotFound
	}
	delete(r.domains, id)
	return nil
}

func (r *memHostingRepo) ClaimRootDomain(_ context.Context, claim hosting.ClaimedRootDomain) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ex, ok := r.claims[claim.ETLDPlusOne]; ok && ex.AccountID != claim.AccountID {
		return hosting.ErrDomainConflict
	}
	r.claims[claim.ETLDPlusOne] = claim
	return nil
}

func (r *memHostingRepo) GetClaimedRootDomain(_ context.Context, etld string) (hosting.ClaimedRootDomain, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.claims[etld]
	if !ok {
		return hosting.ClaimedRootDomain{}, hosting.ErrNotFound
	}
	return c, nil
}

func (r *memHostingRepo) ReleaseRootDomainIfUnused(_ context.Context, etld, accountID string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, d := range r.domains {
		if d.AccountID == accountID && d.ETLDPlusOne == etld {
			return false, nil
		}
	}
	if c, ok := r.claims[etld]; ok && c.AccountID == accountID {
		delete(r.claims, etld)
		return true, nil
	}
	return false, nil
}

func (r *memHostingRepo) LockDomainTree(_ context.Context, _ string) error {
	return nil
}

func (r *memHostingRepo) GetDomainByFQDN(_ context.Context, fqdn string) (hosting.Domain, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	norm := strings.ToLower(strings.TrimSpace(fqdn))
	for _, d := range r.domains {
		if d.Domain == norm {
			return d.Clone(), nil
		}
	}
	return hosting.Domain{}, hosting.ErrNotFound
}

func (r *memHostingRepo) ListClaimedDomainsUnderTree(_ context.Context, treeRoot string) ([]hosting.ClaimedRootDomain, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	root := strings.ToLower(strings.TrimSpace(treeRoot))
	suffix := "." + root
	var out []hosting.ClaimedRootDomain
	for k, c := range r.claims {
		if k == root || strings.HasSuffix(k, suffix) {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i].ETLDPlusOne) != len(out[j].ETLDPlusOne) {
			return len(out[i].ETLDPlusOne) > len(out[j].ETLDPlusOne)
		}
		return out[i].ETLDPlusOne < out[j].ETLDPlusOne
	})
	return out, nil
}

func (r *memHostingRepo) ListClaimedDomainsByAccount(_ context.Context, accountID string) ([]hosting.ClaimedRootDomain, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []hosting.ClaimedRootDomain
	for _, c := range r.claims {
		if c.AccountID == accountID {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ETLDPlusOne < out[j].ETLDPlusOne })
	return out, nil
}

// Domain sub-resources
func (r *memHostingRepo) UpsertDomainEnvVar(_ context.Context, accountID string, v hosting.DomainEnvVar) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.domains[v.DomainID]
	if !ok || d.AccountID != accountID {
		return hosting.ErrNotFound
	}
	if r.envVars[v.DomainID] == nil {
		r.envVars[v.DomainID] = make(map[string]hosting.DomainEnvVar)
	}
	r.envVars[v.DomainID][v.EnvKey] = v
	return nil
}

func (r *memHostingRepo) ListDomainEnvVars(_ context.Context, accountID, domainID string) ([]hosting.DomainEnvVar, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.domains[domainID]
	if !ok || d.AccountID != accountID {
		return nil, hosting.ErrNotFound
	}
	out := make([]hosting.DomainEnvVar, 0)
	for _, v := range r.envVars[domainID] {
		out = append(out, v)
	}
	return out, nil
}

func (r *memHostingRepo) DeleteDomainEnvVar(_ context.Context, accountID, domainID, envKey string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.domains[domainID]
	if !ok || d.AccountID != accountID {
		return hosting.ErrNotFound
	}
	delete(r.envVars[domainID], envKey)
	return nil
}

func (r *memHostingRepo) CreateDomainRedirect(_ context.Context, accountID string, red hosting.DomainRedirect) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.domains[red.DomainID]
	if !ok || d.AccountID != accountID {
		return hosting.ErrNotFound
	}
	r.redirects[red.ID] = red
	return nil
}

func (r *memHostingRepo) ListDomainRedirects(_ context.Context, accountID, domainID string) ([]hosting.DomainRedirect, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.domains[domainID]
	if !ok || d.AccountID != accountID {
		return nil, hosting.ErrNotFound
	}
	out := make([]hosting.DomainRedirect, 0)
	for _, red := range r.redirects {
		if red.DomainID == domainID {
			out = append(out, red)
		}
	}
	return out, nil
}

func (r *memHostingRepo) DeleteDomainRedirect(_ context.Context, accountID, domainID, redirectID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.domains[domainID]
	if !ok || d.AccountID != accountID {
		return hosting.ErrNotFound
	}
	if _, ok := r.redirects[redirectID]; !ok {
		return hosting.ErrNotFound
	}
	delete(r.redirects, redirectID)
	return nil
}

func (r *memHostingRepo) CreateDomainSecurityRule(_ context.Context, accountID string, rule hosting.DomainSecurityRule) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.domains[rule.DomainID]
	if !ok || d.AccountID != accountID {
		return hosting.ErrNotFound
	}
	r.secRules[rule.ID] = rule
	return nil
}

func (r *memHostingRepo) ListDomainSecurityRules(_ context.Context, accountID, domainID string) ([]hosting.DomainSecurityRule, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.domains[domainID]
	if !ok || d.AccountID != accountID {
		return nil, hosting.ErrNotFound
	}
	out := make([]hosting.DomainSecurityRule, 0)
	for _, rule := range r.secRules {
		if rule.DomainID == domainID {
			out = append(out, rule)
		}
	}
	return out, nil
}

func (r *memHostingRepo) DeleteDomainSecurityRule(_ context.Context, accountID, domainID, ruleID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.domains[domainID]
	if !ok || d.AccountID != accountID {
		return hosting.ErrNotFound
	}
	if _, ok := r.secRules[ruleID]; !ok {
		return hosting.ErrNotFound
	}
	delete(r.secRules, ruleID)
	return nil
}

// ResourceRepository methods
func (r *memHostingRepo) CreateDatabase(_ context.Context, d hosting.UserDatabase) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.dbs[d.ID] = d
	return nil
}
func (r *memHostingRepo) GetDatabase(_ context.Context, accountID, id string) (hosting.UserDatabase, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.dbs[id]
	if !ok || d.AccountID != accountID {
		return hosting.UserDatabase{}, hosting.ErrNotFound
	}
	return d, nil
}
func (r *memHostingRepo) ListDatabasesByAccount(_ context.Context, accountID string) ([]hosting.UserDatabase, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]hosting.UserDatabase, 0)
	for _, d := range r.dbs {
		if d.AccountID == accountID {
			out = append(out, d)
		}
	}
	return out, nil
}
func (r *memHostingRepo) UpdateDatabaseSize(_ context.Context, accountID, id string, sizeBytes int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.dbs[id]
	if !ok || d.AccountID != accountID {
		return hosting.ErrNotFound
	}
	d.SizeBytes = sizeBytes
	r.dbs[id] = d
	return nil
}
func (r *memHostingRepo) DeleteDatabase(_ context.Context, accountID, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.dbs[id]
	if !ok || d.AccountID != accountID {
		return hosting.ErrNotFound
	}
	delete(r.dbs, id)
	return nil
}
func (r *memHostingRepo) CreateDBUser(_ context.Context, u hosting.UserDBUser) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.dbUsers[u.ID] = u
	return nil
}
func (r *memHostingRepo) GetDBUser(_ context.Context, accountID, id string) (hosting.UserDBUser, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.dbUsers[id]
	if !ok || u.AccountID != accountID {
		return hosting.UserDBUser{}, hosting.ErrNotFound
	}
	return u, nil
}
func (r *memHostingRepo) ListDBUsersByAccount(_ context.Context, accountID string) ([]hosting.UserDBUser, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]hosting.UserDBUser, 0)
	for _, u := range r.dbUsers {
		if u.AccountID == accountID {
			out = append(out, u)
		}
	}
	return out, nil
}
func (r *memHostingRepo) UpdateDBUser(_ context.Context, u hosting.UserDBUser) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.dbUsers[u.ID] = u
	return nil
}
func (r *memHostingRepo) DeleteDBUser(_ context.Context, accountID, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.dbUsers[id]
	if !ok || u.AccountID != accountID {
		return hosting.ErrNotFound
	}
	delete(r.dbUsers, id)
	return nil
}
func (r *memHostingRepo) GrantDBPrivilege(_ context.Context, _ string, p hosting.UserDBPrivilege) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.dbPrivs[p.DatabaseID+":"+p.DBUserID] = p
	return nil
}
func (r *memHostingRepo) ListDBPrivilegesByDatabase(_ context.Context, _, databaseID string) ([]hosting.UserDBPrivilege, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]hosting.UserDBPrivilege, 0)
	for _, p := range r.dbPrivs {
		if p.DatabaseID == databaseID {
			out = append(out, p)
		}
	}
	return out, nil
}
func (r *memHostingRepo) ListDBPrivilegesByAccount(_ context.Context, accountID string) ([]hosting.UserDBPrivilege, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]hosting.UserDBPrivilege, 0)
	for _, p := range r.dbPrivs {
		if d, ok := r.dbs[p.DatabaseID]; ok && d.AccountID == accountID {
			out = append(out, p)
		}
	}
	return out, nil
}
func (r *memHostingRepo) RevokeDBPrivilege(_ context.Context, _, databaseID, dbUserID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.dbPrivs, databaseID+":"+dbUserID)
	return nil
}
func (r *memHostingRepo) CreateFTPAccount(_ context.Context, f hosting.FTPAccount) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ftps[f.ID] = f
	return nil
}
func (r *memHostingRepo) GetFTPAccount(_ context.Context, accountID, id string) (hosting.FTPAccount, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f, ok := r.ftps[id]
	if !ok || f.AccountID != accountID {
		return hosting.FTPAccount{}, hosting.ErrNotFound
	}
	return f, nil
}
func (r *memHostingRepo) ListFTPAccountsByAccount(_ context.Context, accountID string) ([]hosting.FTPAccount, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]hosting.FTPAccount, 0)
	for _, f := range r.ftps {
		if f.AccountID == accountID {
			out = append(out, f)
		}
	}
	return out, nil
}
func (r *memHostingRepo) UpdateFTPAccount(_ context.Context, f hosting.FTPAccount) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ftps[f.ID] = f
	return nil
}
func (r *memHostingRepo) DeleteFTPAccount(_ context.Context, accountID, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	f, ok := r.ftps[id]
	if !ok || f.AccountID != accountID {
		return hosting.ErrNotFound
	}
	delete(r.ftps, id)
	return nil
}
func (r *memHostingRepo) CreateCronJob(_ context.Context, c hosting.UserCronJob) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.crons[c.ID] = c
	return nil
}
func (r *memHostingRepo) GetCronJob(_ context.Context, accountID, id string) (hosting.UserCronJob, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.crons[id]
	if !ok || c.AccountID != accountID {
		return hosting.UserCronJob{}, hosting.ErrNotFound
	}
	return c, nil
}
func (r *memHostingRepo) ListCronJobsByAccount(_ context.Context, accountID string) ([]hosting.UserCronJob, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]hosting.UserCronJob, 0)
	for _, c := range r.crons {
		if c.AccountID == accountID {
			out = append(out, c)
		}
	}
	return out, nil
}
func (r *memHostingRepo) UpdateCronJob(_ context.Context, c hosting.UserCronJob) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.crons[c.ID] = c
	return nil
}
func (r *memHostingRepo) RecordCronJobRun(_ context.Context, _, _ string, _ time.Time, _ int, _ string) error {
	return nil
}
func (r *memHostingRepo) DeleteCronJob(_ context.Context, accountID, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.crons[id]
	if !ok || c.AccountID != accountID {
		return hosting.ErrNotFound
	}
	delete(r.crons, id)
	return nil
}
func (r *memHostingRepo) CreateAccountBackup(_ context.Context, b hosting.AccountBackup) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.backups[b.ID] = b
	return nil
}
func (r *memHostingRepo) GetAccountBackup(_ context.Context, accountID, id string) (hosting.AccountBackup, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, ok := r.backups[id]
	if !ok || b.AccountID != accountID {
		return hosting.AccountBackup{}, hosting.ErrNotFound
	}
	return b, nil
}
func (r *memHostingRepo) ListAccountBackupsByAccount(_ context.Context, accountID string) ([]hosting.AccountBackup, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]hosting.AccountBackup, 0)
	for _, b := range r.backups {
		if b.AccountID == accountID {
			out = append(out, b)
		}
	}
	return out, nil
}
func (r *memHostingRepo) UpdateAccountBackupStatus(_ context.Context, accountID, id, status string, sizeBytes int64, sha256, errMsg string, completedAt *time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, ok := r.backups[id]
	if !ok || b.AccountID != accountID {
		return hosting.ErrNotFound
	}
	b.Status = status
	b.SizeBytes = sizeBytes
	b.SHA256 = sha256
	b.ErrorMessage = errMsg
	b.CompletedAt = completedAt
	r.backups[id] = b
	return nil
}
func (r *memHostingRepo) DeleteAccountBackup(_ context.Context, accountID, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, ok := r.backups[id]
	if !ok || b.AccountID != accountID {
		return hosting.ErrNotFound
	}
	delete(r.backups, id)
	return nil
}

type fakeFileMgr struct {
	mu    sync.Mutex
	files map[string][]byte
}

func newFakeFileMgr() *fakeFileMgr {
	return &fakeFileMgr{files: map[string][]byte{"public_html/index.html": []byte("<h1>hi</h1>")}}
}
func (f *fakeFileMgr) ListDir(_ context.Context, _, _ string, _ int, _ string) ([]hosting.UserFileEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]hosting.UserFileEntry, 0, len(f.files))
	for p, b := range f.files {
		out = append(out, hosting.UserFileEntry{Path: p, SizeBytes: int64(len(b))})
	}
	return out, nil
}
func (f *fakeFileMgr) ReadFile(_ context.Context, _, _ string, _ int, rel string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.files[rel]
	if !ok {
		return nil, hosting.ErrNotFound
	}
	return append([]byte(nil), b...), nil
}
func (f *fakeFileMgr) WriteFile(_ context.Context, _, _ string, _ int, rel string, data []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.files[rel] = append([]byte(nil), data...)
	return nil
}
func (f *fakeFileMgr) DeleteEntry(_ context.Context, _, _ string, _ int, rel string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.files[rel]; !ok {
		return hosting.ErrNotFound
	}
	delete(f.files, rel)
	return nil
}

type fakeBackupStream struct {
	mu    sync.Mutex
	blobs map[string][]byte
}

func (s *fakeBackupStream) OpenEncryptedBackup(_ context.Context, _, storagePath string) (io.ReadCloser, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, ok := s.blobs[storagePath]
	if !ok {
		return nil, hosting.ErrNotFound
	}
	return io.NopCloser(bytes.NewReader(raw)), nil
}

// --- Test Harness ---

type testEnv struct {
	t           *testing.T
	repo        *memHostingRepo
	identitySvc identity.Service
	hostingSvc  *hosting.Service
	handler     http.Handler
	globalAdmin map[string]bool
	masterKEK   []byte
	backupStm   *fakeBackupStream

	rootUser       identity.User
	rootSess       identity.CreatedSession
	rootNoRoleUser identity.User
	rootNoRoleSess identity.CreatedSession
	zoneUser       identity.User
	zoneSess       identity.CreatedSession
	resellerA      hosting.Reseller
	resellerASess  identity.CreatedSession
	resellerB      hosting.Reseller
	resellerBSess  identity.CreatedSession
	rootPkg        hosting.Package
	acctA          hosting.Account
	acctASess      identity.CreatedSession
	acctB          hosting.Account
	acctRoot       hosting.Account
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	ctx := context.Background()

	idRepo := identity.NewMemoryRepository()
	idSvc := identity.NewService(idRepo)
	hRepo := newMemHostingRepo()
	kek := bytes.Repeat([]byte{0x42}, 32)
	bStream := &fakeBackupStream{blobs: map[string][]byte{}}

	hSvc := hosting.NewService(
		hRepo,
		hRepo,
		hosting.WithIdentityGateway(idSvc),
		hosting.WithResourceRepository(hRepo),
		hosting.WithMasterKEK(kek),
		hosting.WithUserFileManagerGateway(newFakeFileMgr()),
		hosting.WithBackupStreamGateway(bStream),
	)

	globalAdmins := map[string]bool{}

	rootUser, err := idSvc.CreateUser(ctx, identity.CreateUserInput{
		Email:    "root@example.com",
		Username: "rootadm",
		Persona:  identity.PersonaRootAdmin,
		Password: "StrongPassword123!",
	})
	if err != nil {
		t.Fatalf("create root user: %v", err)
	}
	globalAdmins[rootUser.ID] = true

	rootNoRole, err := idSvc.CreateUser(ctx, identity.CreateUserInput{
		Email:    "rootnorole@example.com",
		Username: "rootnorole",
		Persona:  identity.PersonaRootAdmin,
		Password: "StrongPassword123!",
	})
	if err != nil {
		t.Fatalf("create rootNoRole: %v", err)
	}

	zoneUser, err := idSvc.CreateUser(ctx, identity.CreateUserInput{
		Email:    "zone@example.com",
		Persona:  identity.PersonaZoneUser,
		Password: "StrongPassword123!",
	})
	if err != nil {
		t.Fatalf("create zone user: %v", err)
	}

	rootActor := hosting.Actor{UserID: rootUser.ID, Persona: identity.PersonaRootAdmin, IsGlobalAdmin: true}
	rootPkg, err := hSvc.CreatePackage(ctx, rootActor, hosting.CreatePackageRequest{
		Name:                "starter",
		SharedWithResellers: true,
		FeatureListID:       hosting.RootDefaultFeatureListID,
		Limits: hosting.PackageLimits{
			DiskQuotaMB:      1024,
			BandwidthQuotaMB: 10240,
			MaxInodes:        50000,
			CPUMillicores:    1000,
			MemoryMB:         512,
			IOMbps:           20,
			MaxProcesses:     64,
			MaxAddonDomains:  5,
			MaxSubdomains:    10,
			MaxParkedDomains: 5,
			MaxDatabases:     5,
			MaxDBConnections: 25,
			MaxFTPAccounts:   5,
			MaxCronJobs:      5,
			ShellAccess:      hosting.ShellAccessDisabled,
			AllowedRuntimes:  []string{hosting.RuntimeStatic, hosting.RuntimePHP, hosting.RuntimeNodeJS},
		},
	})
	if err != nil {
		t.Fatalf("create rootPkg: %v", err)
	}

	resA, err := hSvc.CreateReseller(ctx, rootActor, hosting.CreateResellerRequest{
		Username:         "resellera",
		Email:            "resa@example.com",
		Password:         "ResellerPass123!",
		CompanyName:      "Reseller A Host",
		OwnsSelfAccount:  true,
		SelfPrimaryDomain: "resellera-host.com",
		SelfPackageID:    rootPkg.ID,
		SelfNodeID:       "node-1",
		SelfContactEmail: "resa@example.com",
		MaxAccounts:      10,
		DiskQuotaMB:      20480,
		BandwidthQuotaMB: 204800,
		MaxInodes:        500000,
		CPUMillicores:    4000,
		MemoryMB:         4096,
		MaxDatabases:     50,
	})
	if err != nil {
		t.Fatalf("create reseller A: %v", err)
	}

	resB, err := hSvc.CreateReseller(ctx, rootActor, hosting.CreateResellerRequest{
		Username:         "resellerb",
		Email:            "resb@example.com",
		Password:         "ResellerPass123!",
		CompanyName:      "Reseller B Host",
		MaxAccounts:      10,
		DiskQuotaMB:      20480,
		BandwidthQuotaMB: 204800,
		MaxInodes:        500000,
		CPUMillicores:    4000,
		MemoryMB:         4096,
		MaxDatabases:     50,
	})
	if err != nil {
		t.Fatalf("create reseller B: %v", err)
	}

	resAActor := hosting.Actor{UserID: resA.IdentityUserID, Persona: identity.PersonaReseller, ResellerID: resA.ID}
	acctA, err := hSvc.CreateAccount(ctx, resAActor, hosting.CreateAccountRequest{
		Username:      "alice",
		PrimaryDomain: "alice-site.com",
		ContactEmail:  "alice@example.com",
		Password:      "AlicePass123!",
		PackageID:     rootPkg.ID,
		NodeID:        "node-1",
	})
	if err != nil {
		t.Fatalf("create acctA: %v", err)
	}

	resBActor := hosting.Actor{UserID: resB.IdentityUserID, Persona: identity.PersonaReseller, ResellerID: resB.ID}
	acctB, err := hSvc.CreateAccount(ctx, resBActor, hosting.CreateAccountRequest{
		Username:      "bobuser",
		PrimaryDomain: "bob-site.com",
		ContactEmail:  "bob@example.com",
		Password:      "BobPass123!",
		PackageID:     rootPkg.ID,
		NodeID:        "node-1",
	})
	if err != nil {
		t.Fatalf("create acctB: %v", err)
	}

	acctRoot, err := hSvc.CreateAccount(ctx, rootActor, hosting.CreateAccountRequest{
		Username:      "charlie",
		PrimaryDomain: "charlie-site.com",
		ContactEmail:  "charlie@example.com",
		Password:      "CharliePass123!",
		PackageID:     rootPkg.ID,
		NodeID:        "node-1",
	})
	if err != nil {
		t.Fatalf("create acctRoot: %v", err)
	}

	mustSession := func(uid string) identity.CreatedSession {
		cs, err := idSvc.CreateSession(ctx, identity.CreateSessionInput{UserID: uid})
		if err != nil {
			t.Fatalf("CreateSession(%s): %v", uid, err)
		}
		return cs
	}

	mux := http.NewServeMux()
	hostinghttp.RegisterRoutes(mux, hostinghttp.Deps{
		Hosting:  hSvc,
		Identity: idSvc,
		IsGlobalAdmin: func(_ context.Context, userID string) (bool, error) {
			return globalAdmins[userID], nil
		},
		SecureCookie: false,
	})

	// Lightweight cookie-session + CSRF test middleware (mirrors identityhttp without importing it).
	authWrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("session")
		if err != nil || c.Value == "" {
			httpkit.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "authentication required")
			return
		}
		val, err := idSvc.ValidateSession(r.Context(), c.Value)
		if err != nil {
			httpkit.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "invalid session")
			return
		}
		if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodDelete || r.Method == http.MethodPatch {
			if r.Header.Get("X-CSRF-Token") != val.Session.CSRFToken {
				httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "invalid CSRF token")
				return
			}
		}
		ctx := httpkit.WithPrincipal(r.Context(), httpkit.Principal{UserID: val.User.ID, Email: val.User.Email})
		sessCopy := val.Session.Clone()
		ctx = hostinghttp.WithCallerContext(ctx, hostinghttp.CallerContext{
			User:    val.User,
			Session: &sessCopy,
		})
		mux.ServeHTTP(w, r.WithContext(ctx))
	})

	return &testEnv{
		t:              t,
		repo:           hRepo,
		identitySvc:    idSvc,
		hostingSvc:     hSvc,
		handler:        authWrapped,
		globalAdmin:    globalAdmins,
		masterKEK:      kek,
		backupStm:      bStream,
		rootUser:       rootUser,
		rootSess:       mustSession(rootUser.ID),
		rootNoRoleUser: rootNoRole,
		rootNoRoleSess: mustSession(rootNoRole.ID),
		zoneUser:       zoneUser,
		zoneSess:       mustSession(zoneUser.ID),
		resellerA:      resA,
		resellerASess:  mustSession(resA.IdentityUserID),
		resellerB:      resB,
		resellerBSess:  mustSession(resB.IdentityUserID),
		rootPkg:        rootPkg,
		acctA:          acctA,
		acctASess:      mustSession(acctA.IdentityUserID),
		acctB:          acctB,
		acctRoot:       acctRoot,
	}
}

func (e *testEnv) do(method, path string, sess identity.CreatedSession, body any, extraCookies ...*http.Cookie) *httptest.ResponseRecorder {
	e.t.Helper()
	var buf io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			e.t.Fatalf("marshal body: %v", err)
		}
		buf = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, buf)
	req.Header.Set("Content-Type", "application/json")
	if sess.RawToken != "" {
		req.AddCookie(&http.Cookie{Name: "session", Value: sess.RawToken})
		req.Header.Set("X-CSRF-Token", sess.Session.CSRFToken)
	}
	for _, c := range extraCookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func TestWHMRootPersonaAndRBACEnforcement(t *testing.T) {
	env := newTestEnv(t)

	whmPaths := []string{
		"/api/v1/whm/acl-lists",
		"/api/v1/whm/resellers",
		"/api/v1/whm/accounts",
		"/api/v1/whm/packages",
		"/api/v1/whm/features",
	}

	// 1. zone_user, reseller, end_user, and root_admin without global_admin role MUST receive 403 Forbidden.
	for _, tc := range []struct {
		name string
		sess identity.CreatedSession
	}{
		{"zone_user", env.zoneSess},
		{"reseller", env.resellerASess},
		{"end_user", env.acctASess},
		{"root_without_global_admin", env.rootNoRoleSess},
	} {
		for _, p := range whmPaths {
			rec := env.do(http.MethodGet, p, tc.sess, nil)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s GET %s: expected 403 Forbidden, got %d (%s)", tc.name, p, rec.Code, rec.Body.String())
			}
		}
	}

	// 2. root_admin + RoleGlobalAdmin succeeds on all WHM endpoints.
	for _, p := range whmPaths {
		rec := env.do(http.MethodGet, p, env.rootSess, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("root GET %s: expected 200 OK, got %d (%s)", p, rec.Code, rec.Body.String())
		}
	}
}

func TestCrossResellerIDORReturns404(t *testing.T) {
	env := newTestEnv(t)

	// Reseller A hitting Reseller B's account across read, mutate, and SSO MUST get 404 Not Found.
	targets := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/reseller/accounts/" + env.acctB.ID, nil},
		{http.MethodPut, "/api/v1/reseller/accounts/" + env.acctB.ID, map[string]any{"contact_email": "x@y.com"}},
		{http.MethodPost, "/api/v1/reseller/accounts/" + env.acctB.ID + "/suspend", map[string]any{"reason": "hack"}},
		{http.MethodPost, "/api/v1/reseller/accounts/" + env.acctB.ID + "/unsuspend", map[string]any{}},
		{http.MethodPost, "/api/v1/reseller/accounts/" + env.acctB.ID + "/upgrade", map[string]any{"package_id": env.rootPkg.ID}},
		{http.MethodPost, "/api/v1/reseller/accounts/" + env.acctB.ID + "/password", map[string]any{"password": "NewPassword123!"}},
		{http.MethodPost, "/api/v1/reseller/accounts/" + env.acctB.ID + "/terminate", map[string]any{}},
		{http.MethodPost, "/api/v1/reseller/accounts/" + env.acctB.ID + "/sso", map[string]any{}},
		// Root-owned account must also return 404 Not Found to Reseller A.
		{http.MethodGet, "/api/v1/reseller/accounts/" + env.acctRoot.ID, nil},
		{http.MethodPost, "/api/v1/reseller/accounts/" + env.acctRoot.ID + "/suspend", map[string]any{"reason": "hack"}},
		{http.MethodPost, "/api/v1/reseller/accounts/" + env.acctRoot.ID + "/sso", map[string]any{}},
	}
	for _, tc := range targets {
		rec := env.do(tc.method, tc.path, env.resellerASess, tc.body)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("Reseller A %s %s: expected 404 Not Found, got %d (%s)", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
}

func TestAuditedNonChainableSSOAndExit(t *testing.T) {
	env := newTestEnv(t)

	// 1. Root -> Reseller A SSO.
	rec := env.do(http.MethodPost, "/api/v1/whm/resellers/"+env.resellerA.ID+"/sso", env.rootSess, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("Root->Reseller SSO: expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store, max-age=0" {
		t.Fatalf("expected Cache-Control no-store, max-age=0, got %q", cc)
	}
	if pr := rec.Header().Get("Pragma"); pr != "no-cache" {
		t.Fatalf("expected Pragma no-cache, got %q", pr)
	}

	var ssoResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &ssoResp); err != nil {
		t.Fatalf("decode sso resp: %v", err)
	}
	var ssoCookie, returnCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "session" {
			ssoCookie = c
		}
		if c.Name == "sso_return_session" {
			returnCookie = c
		}
	}
	if ssoCookie == nil || ssoCookie.Value == "" {
		t.Fatal("expected session cookie to be set on SSO response")
	}
	if returnCookie == nil || returnCookie.Value != env.rootSess.RawToken {
		t.Fatal("expected sso_return_session cookie preserving original caller session")
	}

	impSess := identity.CreatedSession{
		RawToken: ssoCookie.Value,
		Session:  identity.Session{CSRFToken: ssoResp["csrf_token"].(string)},
	}

	// 2. Impersonated Root->Reseller session MUST NOT access /api/v1/whm/*.
	whmRec := env.do(http.MethodGet, "/api/v1/whm/resellers", impSess, nil)
	if whmRec.Code != http.StatusForbidden {
		t.Fatalf("impersonated session GET /api/v1/whm/resellers: expected 403, got %d", whmRec.Code)
	}

	// 3. Nested SSO (Root->Reseller->Account) MUST be rejected with 403 Forbidden.
	nestedRec := env.do(http.MethodPost, "/api/v1/reseller/accounts/"+env.acctA.ID+"/sso", impSess, nil)
	if nestedRec.Code != http.StatusForbidden {
		t.Fatalf("nested SSO: expected 403 Forbidden, got %d (%s)", nestedRec.Code, nestedRec.Body.String())
	}

	// 4. Mutation performed under SSO session MUST record BOTH actor_user_id and impersonator_user_id.
	mutRec := env.do(http.MethodPost, "/api/v1/reseller/accounts/"+env.acctA.ID+"/suspend", impSess, map[string]any{
		"reason": "sso-audit-check",
	})
	if mutRec.Code != http.StatusOK {
		t.Fatalf("SSO suspend account: expected 200, got %d (%s)", mutRec.Code, mutRec.Body.String())
	}

	logs, err := env.identitySvc.ListAuditLogs(context.Background(), identity.AuditLogFilter{
		ImpersonatorUserID: env.rootUser.ID,
	})
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	foundMutation := false
	for _, l := range logs {
		if l.Action == "hosting.account.suspend" &&
			l.ActorUserID == env.resellerA.IdentityUserID &&
			l.ImpersonatorUserID == env.rootUser.ID &&
			l.ResellerID == env.resellerA.ID &&
			l.AccountID == env.acctA.ID {
			foundMutation = true
			break
		}
	}
	if !foundMutation {
		t.Fatalf("expected audit log with actor_user_id=%s and impersonator_user_id=%s for hosting.account.suspend; got %+v",
			env.resellerA.IdentityUserID, env.rootUser.ID, logs)
	}

	// 5. POST /api/v1/auth/sso/exit revokes impersonation session and restores original Root session.
	exitRec := env.do(http.MethodPost, "/api/v1/auth/sso/exit", impSess, nil, returnCookie)
	if exitRec.Code != http.StatusOK {
		t.Fatalf("SSO exit: expected 200, got %d (%s)", exitRec.Code, exitRec.Body.String())
	}
	if cc := exitRec.Header().Get("Cache-Control"); cc != "no-store, max-age=0" {
		t.Fatalf("SSO exit Cache-Control: got %q", cc)
	}
	var exitResp map[string]any
	if err := json.Unmarshal(exitRec.Body.Bytes(), &exitResp); err != nil {
		t.Fatalf("decode exit resp: %v", err)
	}
	if exitResp["restored"] != true {
		t.Fatalf("expected restored=true, got %+v", exitResp)
	}

	// Impersonation token MUST now be rejected (revoked).
	afterExitRec := env.do(http.MethodGet, "/api/v1/reseller/overview", impSess, nil)
	if afterExitRec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked SSO session: expected 401, got %d", afterExitRec.Code)
	}
}

func TestCPanelHotPathSuspensionAndFeatureGateMiddleware(t *testing.T) {
	env := newTestEnv(t)

	// 1. Active account can access /cpanel/account, /cpanel/usage (no-store), /cpanel/files, and /cpanel/valkey/rotate (no-store).
	accRec := env.do(http.MethodGet, "/api/v1/cpanel/account", env.acctASess, nil)
	if accRec.Code != http.StatusOK {
		t.Fatalf("GET /cpanel/account: expected 200, got %d (%s)", accRec.Code, accRec.Body.String())
	}
	useRec := env.do(http.MethodGet, "/api/v1/cpanel/usage", env.acctASess, nil)
	if useRec.Code != http.StatusOK {
		t.Fatalf("GET /cpanel/usage: expected 200, got %d (%s)", useRec.Code, useRec.Body.String())
	}
	if cc := useRec.Header().Get("Cache-Control"); cc != "no-store, max-age=0" {
		t.Fatalf("GET /cpanel/usage Cache-Control: got %q", cc)
	}

	valkeyRec := env.do(http.MethodPost, "/api/v1/cpanel/valkey/rotate", env.acctASess, nil)
	if valkeyRec.Code != http.StatusOK {
		t.Fatalf("POST /cpanel/valkey/rotate: expected 200, got %d (%s)", valkeyRec.Code, valkeyRec.Body.String())
	}
	if cc := valkeyRec.Header().Get("Cache-Control"); cc != "no-store, max-age=0" {
		t.Fatalf("POST /cpanel/valkey/rotate Cache-Control: got %q", cc)
	}

	// File Manager works when enabled.
	filesRec := env.do(http.MethodGet, "/api/v1/cpanel/files", env.acctASess, nil)
	if filesRec.Code != http.StatusOK {
		t.Fatalf("GET /cpanel/files: expected 200, got %d (%s)", filesRec.Code, filesRec.Body.String())
	}

	// 2. Disable valkey_cache via Root's master 'disabled' feature list -> cPanel valkey rotate returns 403.
	disabledFeatures := hosting.DefaultRootDisabledFeatures()
	disabledFeatures[hosting.FeatureValkeyCache] = false
	updRec := env.do(http.MethodPut, "/api/v1/whm/features/"+hosting.RootDisabledFeatureListID, env.rootSess, map[string]any{
		"features": disabledFeatures,
	})
	if updRec.Code != http.StatusOK {
		t.Fatalf("PUT /whm/features/fl_root_disabled: expected 200, got %d (%s)", updRec.Code, updRec.Body.String())
	}
	blockedValkey := env.do(http.MethodPost, "/api/v1/cpanel/valkey/rotate", env.acctASess, nil)
	if blockedValkey.Code != http.StatusForbidden {
		t.Fatalf("disabled feature POST /cpanel/valkey/rotate: expected 403, got %d (%s)", blockedValkey.Code, blockedValkey.Body.String())
	}

	// 3. Suspend acctA (without revoking our test session or create a fresh session to test middleware):
	// First suspend via Reseller A, then create a session as if still cached/active to exercise middleware directly.
	suspRec := env.do(http.MethodPost, "/api/v1/reseller/accounts/"+env.acctA.ID+"/suspend", env.resellerASess, map[string]any{
		"reason": "billing",
	})
	if suspRec.Code != http.StatusOK {
		t.Fatalf("suspend acctA: expected 200, got %d (%s)", suspRec.Code, suspRec.Body.String())
	}
	// Mint a session for suspended end-user (or inspect via Root->Account SSO) to verify cPanel suspension banner endpoints.
	ssoAcctRec := env.do(http.MethodPost, "/api/v1/whm/accounts/"+env.acctA.ID+"/sso", env.rootSess, nil)
	if ssoAcctRec.Code != http.StatusOK {
		t.Fatalf("Root->Account SSO: expected 200, got %d (%s)", ssoAcctRec.Code, ssoAcctRec.Body.String())
	}
	var ssoBody map[string]any
	_ = json.Unmarshal(ssoAcctRec.Body.Bytes(), &ssoBody)
	var acctImpToken string
	for _, c := range ssoAcctRec.Result().Cookies() {
		if c.Name == "session" {
			acctImpToken = c.Value
		}
	}
	acctImpSess := identity.CreatedSession{
		RawToken: acctImpToken,
		Session:  identity.Session{CSRFToken: ssoBody["csrf_token"].(string)},
	}

	// Read-only account & usage endpoints MUST succeed (200) so suspended banner renders!
	if r := env.do(http.MethodGet, "/api/v1/cpanel/account", acctImpSess, nil); r.Code != http.StatusOK {
		t.Fatalf("suspended GET /cpanel/account: expected 200, got %d (%s)", r.Code, r.Body.String())
	}
	if r := env.do(http.MethodGet, "/api/v1/cpanel/usage", acctImpSess, nil); r.Code != http.StatusOK {
		t.Fatalf("suspended GET /cpanel/usage: expected 200, got %d (%s)", r.Code, r.Body.String())
	}
	// Mutating / operational cPanel endpoints MUST return 403 Forbidden when suspended!
	if r := env.do(http.MethodGet, "/api/v1/cpanel/files", acctImpSess, nil); r.Code != http.StatusForbidden {
		t.Fatalf("suspended GET /cpanel/files: expected 403, got %d (%s)", r.Code, r.Body.String())
	}
	if r := env.do(http.MethodPost, "/api/v1/cpanel/databases", acctImpSess, map[string]any{"engine": "postgres", "name": "app"}); r.Code != http.StatusForbidden {
		t.Fatalf("suspended POST /cpanel/databases: expected 403, got %d (%s)", r.Code, r.Body.String())
	}
}

func TestCPanelNoStoreBackupDownloadAndResellerSelfAccount(t *testing.T) {
	env := newTestEnv(t)

	// Reseller A has owns_self_account=true -> can access /api/v1/cpanel/account directly.
	selfRec := env.do(http.MethodGet, "/api/v1/cpanel/account", env.resellerASess, nil)
	if selfRec.Code != http.StatusOK {
		t.Fatalf("reseller self-account GET /cpanel/account: expected 200, got %d (%s)", selfRec.Code, selfRec.Body.String())
	}

	// Reseller overview emits no-store.
	ovRec := env.do(http.MethodGet, "/api/v1/reseller/overview", env.resellerASess, nil)
	if ovRec.Code != http.StatusOK {
		t.Fatalf("GET /reseller/overview: expected 200, got %d (%s)", ovRec.Code, ovRec.Body.String())
	}
	if cc := ovRec.Header().Get("Cache-Control"); cc != "no-store, max-age=0" {
		t.Fatalf("GET /reseller/overview Cache-Control: got %q", cc)
	}

	// Unknown JSON field rejected with 400 RFC 9457 Problem Details.
	badRec := env.do(http.MethodPost, "/api/v1/whm/acl-lists", env.rootSess, map[string]any{
		"name":          "strict_test",
		"unknown_field": true,
	})
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("DisallowUnknownFields: expected 400, got %d (%s)", badRec.Code, badRec.Body.String())
	}

	// Encrypted backup download streams decrypted bytes with Cache-Control: no-store, max-age=0.
	bkpKey, err := hosting.DeriveAccountBackupKey(env.masterKEK, env.acctA.ID)
	if err != nil {
		t.Fatalf("DeriveAccountBackupKey: %v", err)
	}
	var encBuf bytes.Buffer
	plain := []byte("portable-tar-gz-payload-bytes")
	aad := []byte(hosting.AccountBackupAAD(env.acctA.ID, env.acctA.Username))
	if _, err := crypto.EncryptStreamAEAD(bkpKey, aad, bytes.NewReader(plain), &encBuf); err != nil {
		t.Fatalf("EncryptStreamAEAD: %v", err)
	}
	storagePath := hosting.AccountBackupRootDir + "/" + env.acctA.Username + "/bkp_1.tar.gz.enc"
	env.backupStm.blobs[storagePath] = encBuf.Bytes()
	now := time.Now().UTC()
	_ = env.repo.CreateAccountBackup(context.Background(), hosting.AccountBackup{
		ID:          "bkp_1",
		AccountID:   env.acctA.ID,
		Kind:        "full",
		Status:      "completed",
		StoragePath: storagePath,
		SizeBytes:   int64(encBuf.Len()),
		CreatedAt:   now,
		CompletedAt: &now,
	})

	dlRec := env.do(http.MethodGet, "/api/v1/cpanel/backups/bkp_1/download", env.acctASess, nil)
	if dlRec.Code != http.StatusOK {
		t.Fatalf("GET /cpanel/backups/bkp_1/download: expected 200, got %d (%s)", dlRec.Code, dlRec.Body.String())
	}
	if cc := dlRec.Header().Get("Cache-Control"); cc != "no-store, max-age=0" {
		t.Fatalf("backup download Cache-Control: got %q", cc)
	}
	if !bytes.Equal(dlRec.Body.Bytes(), plain) {
		t.Fatalf("decrypted backup download mismatch: got %q, want %q", dlRec.Body.String(), string(plain))
	}

	// Password reset emits no-store and updates password cleanly.
	pwRec := env.do(http.MethodPost, "/api/v1/reseller/accounts/"+env.acctA.ID+"/password", env.resellerASess, map[string]any{
		"password": "RotatedStrongPassword99!",
	})
	if pwRec.Code != http.StatusOK && pwRec.Code != http.StatusNoContent {
		t.Fatalf("POST /reseller/accounts/{id}/password: expected 200/204, got %d (%s)", pwRec.Code, pwRec.Body.String())
	}
	if cc := pwRec.Header().Get("Cache-Control"); cc != "no-store, max-age=0" {
		t.Fatalf("password reset Cache-Control: got %q", cc)
	}
	if _, err := env.identitySvc.AuthenticateIdentifier(context.Background(), env.acctA.Username, "RotatedStrongPassword99!"); err != nil {
		t.Fatalf("expected login with rotated password to succeed: %v", err)
	}
	if _, err := env.identitySvc.AuthenticateIdentifier(context.Background(), env.acctA.Username, "AlicePass123!"); !errors.Is(err, identity.ErrInvalidCredentials) {
		t.Fatalf("expected old password to be rejected, got %v", err)
	}
}

func TestFullThreePersonaRESTSurfaceCRUD(t *testing.T) {
	env := newTestEnv(t)

	// 1. WHM ACL list create/update/delete.
	aclRec := env.do(http.MethodPost, "/api/v1/whm/acl-lists", env.rootSess, map[string]any{
		"name": "custom_gold",
		"acl":  hosting.DefaultResellerACL(),
	})
	if aclRec.Code != http.StatusCreated {
		t.Fatalf("POST /whm/acl-lists: expected 201, got %d (%s)", aclRec.Code, aclRec.Body.String())
	}
	var createdACL hosting.ACLList
	_ = json.Unmarshal(aclRec.Body.Bytes(), &createdACL)
	if r := env.do(http.MethodPut, "/api/v1/whm/acl-lists/"+createdACL.ID, env.rootSess, map[string]any{
		"name": "custom_platinum",
		"acl":  hosting.DefaultResellerACL(),
	}); r.Code != http.StatusOK {
		t.Fatalf("PUT /whm/acl-lists/{id}: expected 200, got %d (%s)", r.Code, r.Body.String())
	}
	if r := env.do(http.MethodDelete, "/api/v1/whm/acl-lists/"+createdACL.ID, env.rootSess, nil); r.Code != http.StatusNoContent {
		t.Fatalf("DELETE /whm/acl-lists/{id}: expected 204, got %d (%s)", r.Code, r.Body.String())
	}

	// 2. WHM Reseller detail + branding update on Reseller portal.
	if r := env.do(http.MethodGet, "/api/v1/whm/resellers/"+env.resellerA.ID, env.rootSess, nil); r.Code != http.StatusOK {
		t.Fatalf("GET /whm/resellers/{id}: expected 200, got %d (%s)", r.Code, r.Body.String())
	}
	if r := env.do(http.MethodPut, "/api/v1/reseller/branding", env.resellerASess, map[string]any{
		"company_name": "Reseller A Cloud",
		"nameservers":  []string{"ns1.resa.test", "ns2.resa.test"},
		"branding":     map[string]any{"company_name": "Reseller A Cloud", "support_url": "https://help.resa.test"},
	}); r.Code != http.StatusOK {
		t.Fatalf("PUT /reseller/branding: expected 200, got %d (%s)", r.Code, r.Body.String())
	}
	if r := env.do(http.MethodGet, "/api/v1/reseller/branding", env.resellerASess, nil); r.Code != http.StatusOK {
		t.Fatalf("GET /reseller/branding: expected 200, got %d (%s)", r.Code, r.Body.String())
	}

	// 3. Reseller feature list + package CRUD + account detail/modify.
	flRec := env.do(http.MethodPost, "/api/v1/reseller/features", env.resellerASess, map[string]any{
		"name":     "gold_features",
		"features": hosting.DefaultFeatureListFeatures(),
	})
	if flRec.Code != http.StatusCreated {
		t.Fatalf("POST /reseller/features: expected 201, got %d (%s)", flRec.Code, flRec.Body.String())
	}
	var createdFL hosting.FeatureList
	_ = json.Unmarshal(flRec.Body.Bytes(), &createdFL)

	pkgRec := env.do(http.MethodPost, "/api/v1/reseller/packages", env.resellerASess, map[string]any{
		"name":            "gold",
		"feature_list_id": createdFL.ID,
		"limits": map[string]any{
			"disk_quota_mb":      2048,
			"bandwidth_quota_mb": 20480,
			"max_inodes":         100000,
			"cpu_millicores":     1000,
			"memory_mb":          512,
			"io_mbps":            20,
			"max_processes":      64,
			"max_addon_domains":  5,
			"max_subdomains":     10,
			"max_parked_domains": 5,
			"max_databases":      5,
			"max_db_connections": 25,
			"max_ftp_accounts":   5,
			"max_cron_jobs":      5,
			"shell_access":       "disabled",
			"allowed_runtimes":   []string{"static", "php"},
		},
	})
	if pkgRec.Code != http.StatusCreated {
		t.Fatalf("POST /reseller/packages: expected 201, got %d (%s)", pkgRec.Code, pkgRec.Body.String())
	}
	var createdPkg hosting.Package
	_ = json.Unmarshal(pkgRec.Body.Bytes(), &createdPkg)

	if r := env.do(http.MethodGet, "/api/v1/reseller/accounts/"+env.acctA.ID, env.resellerASess, nil); r.Code != http.StatusOK {
		t.Fatalf("GET /reseller/accounts/{id}: expected 200, got %d (%s)", r.Code, r.Body.String())
	}
	if r := env.do(http.MethodPut, "/api/v1/reseller/accounts/"+env.acctA.ID, env.resellerASess, map[string]any{
		"contact_email": "alice-new@example.com",
	}); r.Code != http.StatusOK {
		t.Fatalf("PUT /reseller/accounts/{id}: expected 200, got %d (%s)", r.Code, r.Body.String())
	}
	if r := env.do(http.MethodPost, "/api/v1/reseller/accounts/"+env.acctA.ID+"/upgrade", env.resellerASess, map[string]any{
		"package_id": createdPkg.ID,
	}); r.Code != http.StatusOK {
		t.Fatalf("POST /reseller/accounts/{id}/upgrade: expected 200, got %d (%s)", r.Code, r.Body.String())
	}

	// 4. cPanel Domains, Env (no-store), Redirects, Security Rules.
	domRec := env.do(http.MethodPost, "/api/v1/cpanel/domains", env.acctASess, map[string]any{
		"domain":          "addon-alice.com",
		"kind":            "addon",
		"docroot_relpath": "domains/addon-alice.com/public_html",
		"runtime_type":    "php",
		"runtime_version": "8.3",
	})
	if domRec.Code != http.StatusCreated {
		t.Fatalf("POST /cpanel/domains: expected 201, got %d (%s)", domRec.Code, domRec.Body.String())
	}
	var dom hosting.Domain
	_ = json.Unmarshal(domRec.Body.Bytes(), &dom)

	envPut := env.do(http.MethodPut, "/api/v1/cpanel/domains/"+dom.ID+"/env", env.acctASess, map[string]any{
		"env": map[string]string{"APP_ENV": "production"},
	})
	if envPut.Code != http.StatusOK || envPut.Header().Get("Cache-Control") != "no-store, max-age=0" {
		t.Fatalf("PUT /cpanel/domains/{id}/env: status=%d cc=%q body=%s", envPut.Code, envPut.Header().Get("Cache-Control"), envPut.Body.String())
	}
	envGet := env.do(http.MethodGet, "/api/v1/cpanel/domains/"+dom.ID+"/env", env.acctASess, nil)
	if envGet.Code != http.StatusOK || envGet.Header().Get("Cache-Control") != "no-store, max-age=0" {
		t.Fatalf("GET /cpanel/domains/{id}/env: status=%d cc=%q", envGet.Code, envGet.Header().Get("Cache-Control"))
	}

	redRec := env.do(http.MethodPost, "/api/v1/cpanel/domains/"+dom.ID+"/redirects", env.acctASess, map[string]any{
		"source_path": "/old",
		"target_url":  "https://addon-alice.com/new",
		"status_code": 301,
	})
	if redRec.Code != http.StatusCreated {
		t.Fatalf("POST /cpanel/domains/{id}/redirects: expected 201, got %d (%s)", redRec.Code, redRec.Body.String())
	}
	var red hosting.DomainRedirect
	_ = json.Unmarshal(redRec.Body.Bytes(), &red)
	if r := env.do(http.MethodDelete, "/api/v1/cpanel/domains/"+dom.ID+"/redirects/"+red.ID, env.acctASess, nil); r.Code != http.StatusNoContent {
		t.Fatalf("DELETE redirect: expected 204, got %d", r.Code)
	}

	secRec := env.do(http.MethodPost, "/api/v1/cpanel/domains/"+dom.ID+"/security", env.acctASess, map[string]any{
		"kind":        "ip_deny",
		"path_prefix": "/admin",
		"value":       "203.0.113.5/32",
	})
	if secRec.Code != http.StatusCreated {
		t.Fatalf("POST /cpanel/domains/{id}/security: expected 201, got %d (%s)", secRec.Code, secRec.Body.String())
	}

	// 5. cPanel Databases, DB Users, Privileges, FTP, Cron, File Manager write/read/delete.
	dbRec := env.do(http.MethodPost, "/api/v1/cpanel/databases", env.acctASess, map[string]any{"engine": "postgres", "name": "shop"})
	if dbRec.Code != http.StatusCreated {
		t.Fatalf("POST /cpanel/databases: expected 201, got %d (%s)", dbRec.Code, dbRec.Body.String())
	}
	var dbObj hosting.UserDatabase
	_ = json.Unmarshal(dbRec.Body.Bytes(), &dbObj)

	dbuRec := env.do(http.MethodPost, "/api/v1/cpanel/db-users", env.acctASess, map[string]any{
		"engine":   "postgres",
		"username": "shopu",
		"password": "ShopDBPassword123!",
	})
	if dbuRec.Code != http.StatusCreated {
		t.Fatalf("POST /cpanel/db-users: expected 201, got %d (%s)", dbuRec.Code, dbuRec.Body.String())
	}
	var dbuObj hosting.UserDBUser
	_ = json.Unmarshal(dbuRec.Body.Bytes(), &dbuObj)

	if r := env.do(http.MethodPost, "/api/v1/cpanel/db-privileges", env.acctASess, map[string]any{
		"database_id": dbObj.ID,
		"db_user_id":  dbuObj.ID,
		"privileges":  []string{"SELECT", "INSERT"},
	}); r.Code != http.StatusOK {
		t.Fatalf("POST /cpanel/db-privileges: expected 200, got %d (%s)", r.Code, r.Body.String())
	}

	if r := env.do(http.MethodPost, "/api/v1/cpanel/ftp", env.acctASess, map[string]any{
		"subuser":      "deploy",
		"home_relpath": "public_html",
		"password":     "DeployFTPPass123!",
	}); r.Code != http.StatusCreated {
		t.Fatalf("POST /cpanel/ftp: expected 201, got %d (%s)", r.Code, r.Body.String())
	}

	if r := env.do(http.MethodPost, "/api/v1/cpanel/cron", env.acctASess, map[string]any{
		"name":         "nightly",
		"schedule":     "0 2 * * *",
		"command_argv": []string{"/usr/bin/php", "/home/alice/public_html/artisan", "schedule:run"},
	}); r.Code != http.StatusCreated {
		t.Fatalf("POST /cpanel/cron: expected 201, got %d (%s)", r.Code, r.Body.String())
	}

	if r := env.do(http.MethodPut, "/api/v1/cpanel/files", env.acctASess, map[string]any{
		"path":    "public_html/hello.txt",
		"content": "hello cpanel",
	}); r.Code != http.StatusOK {
		t.Fatalf("PUT /cpanel/files: expected 200, got %d (%s)", r.Code, r.Body.String())
	}
	readRec := env.do(http.MethodGet, "/api/v1/cpanel/files/content?path=public_html/hello.txt", env.acctASess, nil)
	if readRec.Code != http.StatusOK || !strings.Contains(readRec.Body.String(), "hello cpanel") {
		t.Fatalf("GET /cpanel/files/content: status=%d body=%s", readRec.Code, readRec.Body.String())
	}
	if r := env.do(http.MethodDelete, "/api/v1/cpanel/files?path=public_html/hello.txt", env.acctASess, nil); r.Code != http.StatusNoContent {
		t.Fatalf("DELETE /cpanel/files: expected 204, got %d (%s)", r.Code, r.Body.String())
	}
}

type countingHostingRepo struct {
	*memHostingRepo
	tc *cache.TwoTierCache

	countMu       sync.Mutex
	gateAndIDHits int
	totalReads    int
}

func (c *countingHostingRepo) RunInTx(ctx context.Context, fn func(ctx context.Context, tx hosting.Tx) error) error {
	tx := &memTx{}
	if err := fn(ctx, tx); err != nil {
		return err
	}
	if c.tc != nil && (len(tx.keys) > 0 || len(tx.tags) > 0) {
		c.tc.DeleteLocal(tx.keys, tx.tags)
	}
	return nil
}

func (c *countingHostingRepo) resetCounts() {
	c.countMu.Lock()
	c.gateAndIDHits = 0
	c.totalReads = 0
	c.countMu.Unlock()
}

func (c *countingHostingRepo) counts() (gateAndID, total int) {
	c.countMu.Lock()
	defer c.countMu.Unlock()
	return c.gateAndIDHits, c.totalReads
}

func (c *countingHostingRepo) bump(isGateOrID bool) {
	c.countMu.Lock()
	c.totalReads++
	if isGateOrID {
		c.gateAndIDHits++
	}
	c.countMu.Unlock()
}

func (c *countingHostingRepo) GetReseller(ctx context.Context, id string) (hosting.Reseller, error) {
	c.bump(true)
	return c.memHostingRepo.GetReseller(ctx, id)
}

func (c *countingHostingRepo) ListResellers(ctx context.Context) ([]hosting.Reseller, error) {
	c.bump(true)
	return c.memHostingRepo.ListResellers(ctx)
}

func (c *countingHostingRepo) GetAccount(ctx context.Context, id string) (hosting.Account, error) {
	c.bump(true)
	return c.memHostingRepo.GetAccount(ctx, id)
}

func (c *countingHostingRepo) ListAccounts(ctx context.Context, f hosting.AccountFilter) ([]hosting.Account, error) {
	c.bump(true)
	return c.memHostingRepo.ListAccounts(ctx, f)
}

func (c *countingHostingRepo) GetPackage(ctx context.Context, id string) (hosting.Package, error) {
	c.bump(true)
	return c.memHostingRepo.GetPackage(ctx, id)
}

func (c *countingHostingRepo) GetFeatureList(ctx context.Context, id string) (hosting.FeatureList, error) {
	c.bump(true)
	return c.memHostingRepo.GetFeatureList(ctx, id)
}

func (c *countingHostingRepo) GetFeatureListByOwnerAndName(ctx context.Context, owner *string, name string) (hosting.FeatureList, error) {
	c.bump(true)
	return c.memHostingRepo.GetFeatureListByOwnerAndName(ctx, owner, name)
}

func (c *countingHostingRepo) ListDomainsByAccount(ctx context.Context, accountID string) ([]hosting.Domain, error) {
	c.bump(false)
	return c.memHostingRepo.ListDomainsByAccount(ctx, accountID)
}

func TestHotPathMiddlewareZeroDBQueries(t *testing.T) {
	ctx := context.Background()
	idSvc := identity.NewService(identity.NewMemoryRepository())
	tc := cache.NewTwoTierCache(nil, cache.Options{MaxEntries: 1024})
	hCache := hosting.NewTwoTierHostingCache(tc)
	repo := &countingHostingRepo{
		memHostingRepo: newMemHostingRepo(),
		tc:             tc,
	}
	kek := bytes.Repeat([]byte{0x24}, 32)
	hSvc := hosting.NewService(
		repo,
		repo,
		hosting.WithHostingCache(hCache),
		hosting.WithIdentityGateway(idSvc),
		hosting.WithResourceRepository(repo),
		hosting.WithMasterKEK(kek),
	)

	rootActor := hosting.Actor{UserID: "usr_root", Persona: identity.PersonaRootAdmin, IsGlobalAdmin: true}
	fl, err := hSvc.CreateFeatureList(ctx, rootActor, hosting.CreateFeatureListRequest{
		Name: "hotpath_fl",
		Features: hosting.FeatureMap{
			hosting.FeatureDomains:     true,
			hosting.FeatureFTPAccounts: false,
		},
	})
	if err != nil {
		t.Fatalf("CreateFeatureList: %v", err)
	}
	pkg, err := hSvc.CreatePackage(ctx, rootActor, hosting.CreatePackageRequest{
		Name:                "hotpath_pkg",
		SharedWithResellers: true,
		FeatureListID:       fl.ID,
		Limits: hosting.PackageLimits{
			DiskQuotaMB:      1024,
			BandwidthQuotaMB: 10240,
			MaxInodes:        50000,
			CPUMillicores:    1000,
			MemoryMB:         512,
			IOMbps:           20,
			MaxProcesses:     64,
			MaxAddonDomains:  5,
			MaxSubdomains:    10,
			MaxParkedDomains: 5,
			MaxDatabases:     5,
			MaxDBConnections: 25,
			MaxFTPAccounts:   5,
			MaxCronJobs:      5,
			ShellAccess:      hosting.ShellAccessDisabled,
			AllowedRuntimes:  []string{"static", "php"},
		},
	})
	if err != nil {
		t.Fatalf("CreatePackage: %v", err)
	}
	resA, err := hSvc.CreateReseller(ctx, rootActor, hosting.CreateResellerRequest{
		Username:         "hotres",
		Email:            "hotres@example.com",
		Password:         "StrongPass123!",
		CompanyName:      "Hot Reseller",
		MaxAccounts:      10,
		DiskQuotaMB:      20480,
		BandwidthQuotaMB: 204800,
		MaxInodes:        500000,
		CPUMillicores:    4000,
		MemoryMB:         4096,
		MaxDatabases:     20,
		AllowedNodeIDs:   []string{"node-1"},
	})
	if err != nil {
		t.Fatalf("CreateReseller: %v", err)
	}
	resID := resA.ID
	acctA, err := hSvc.CreateAccount(ctx, rootActor, hosting.CreateAccountRequest{
		Username:        "hotalice",
		PrimaryDomain:   "hotalice.example.com",
		ContactEmail:    "hotalice@example.com",
		Password:        "StrongPass123!",
		PackageID:       pkg.ID,
		NodeID:          "node-1",
		OwnerResellerID: &resID,
	})
	if err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}

	resSess, err := idSvc.CreateSession(ctx, identity.CreateSessionInput{UserID: resA.IdentityUserID})
	if err != nil {
		t.Fatalf("CreateSession reseller: %v", err)
	}
	acctSess, err := idSvc.CreateSession(ctx, identity.CreateSessionInput{UserID: acctA.IdentityUserID})
	if err != nil {
		t.Fatalf("CreateSession account: %v", err)
	}

	mux := http.NewServeMux()
	hostinghttp.RegisterRoutes(mux, hostinghttp.Deps{
		Hosting:  hSvc,
		Identity: idSvc,
		IsGlobalAdmin: func(_ context.Context, uid string) (bool, error) {
			return uid == "usr_root", nil
		},
	})

	doReq := func(method, path string, sess identity.CreatedSession) *httptest.ResponseRecorder {
		validated, verr := idSvc.ValidateSession(ctx, sess.RawToken)
		if verr != nil {
			t.Fatalf("ValidateSession: %v", verr)
		}
		req := httptest.NewRequest(method, path, nil)
		s := validated.Session.Clone()
		req = req.WithContext(hostinghttp.WithCallerContext(req.Context(), hostinghttp.CallerContext{
			User:    validated.User,
			Session: &s,
		}))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// 1. Reseller hot path: warm cache on 1st GET /api/v1/reseller/branding, then 2nd request must do 0 DB queries!
	if rec := doReq(http.MethodGet, "/api/v1/reseller/branding", resSess); rec.Code != http.StatusOK {
		t.Fatalf("1st GET /reseller/branding: status=%d body=%s", rec.Code, rec.Body.String())
	}
	repo.resetCounts()
	if rec := doReq(http.MethodGet, "/api/v1/reseller/branding", resSess); rec.Code != http.StatusOK {
		t.Fatalf("2nd GET /reseller/branding: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if gateHits, total := repo.counts(); gateHits != 0 || total != 0 {
		t.Fatalf("expected 0 DB queries on steady-state GET /reseller/branding, got gate/id=%d total=%d", gateHits, total)
	}

	// 2. cPanel hot path: warm cache on 1st request, then repeat requests must execute 0 identity/gate DB queries!
	if rec := doReq(http.MethodGet, "/api/v1/cpanel/ftp", acctSess); rec.Code != http.StatusForbidden {
		t.Fatalf("1st GET /cpanel/ftp (feature disabled): status=%d want 403", rec.Code)
	}
	repo.resetCounts()
	if rec := doReq(http.MethodGet, "/api/v1/cpanel/ftp", acctSess); rec.Code != http.StatusForbidden {
		t.Fatalf("2nd GET /cpanel/ftp (feature disabled): status=%d want 403", rec.Code)
	}
	if gateHits, total := repo.counts(); gateHits != 0 || total != 0 {
		t.Fatalf("expected 0 DB queries on steady-state cPanel middleware hit, got gate/id=%d total=%d", gateHits, total)
	}

	// Also verify active cPanel handler route executes 0 middleware identity/gate queries on repeat hits.
	if rec := doReq(http.MethodGet, "/api/v1/cpanel/domains", acctSess); rec.Code != http.StatusOK {
		t.Fatalf("GET /cpanel/domains: status=%d body=%s", rec.Code, rec.Body.String())
	}
	repo.resetCounts()
	if rec := doReq(http.MethodGet, "/api/v1/cpanel/domains", acctSess); rec.Code != http.StatusOK {
		t.Fatalf("2nd GET /cpanel/domains: status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Only ListDomainsByAccount (total=1, gateAndID=0) is allowed for GET /cpanel/domains.
	if gateHits, _ := repo.counts(); gateHits != 0 {
		t.Fatalf("expected 0 identity/gate DB queries on steady-state GET /cpanel/domains, got %d", gateHits)
	}

	// 3. Post-commit invalidation: suspending account evicts AccountTag so next cPanel call sees suspended immediately.
	if _, err := hSvc.SuspendAccount(ctx, rootActor, acctA.ID, "abuse"); err != nil {
		t.Fatalf("SuspendAccount: %v", err)
	}
	// Re-mint a session (SuspendAccount revokes prior sessions) and confirm middleware sees suspended immediately.
	acctSess2, err := idSvc.CreateSession(ctx, identity.CreateSessionInput{UserID: acctA.IdentityUserID})
	if err != nil {
		t.Fatalf("CreateSession account 2: %v", err)
	}
	if rec := doReq(http.MethodGet, "/api/v1/cpanel/domains", acctSess2); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 after post-commit suspension eviction, got %d (%s)", rec.Code, rec.Body.String())
	}
}

func TestSuspendedResellerBlockedInMiddlewareAndSSO(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	// Suspend Reseller A via WHM Root (without cascading to acctA so acctA stays active).
	suspRec := env.do(http.MethodPost, "/api/v1/whm/resellers/"+env.resellerA.ID+"/suspend", env.rootSess, map[string]any{
		"reason":           "billing delinquency",
		"cascade_accounts": false,
	})
	if suspRec.Code != http.StatusOK {
		t.Fatalf("POST /whm/resellers/{id}/suspend: status=%d body=%s", suspRec.Code, suspRec.Body.String())
	}

	// Mint a fresh session for the suspended reseller (simulating an API token or race).
	freshResSess, err := env.identitySvc.CreateSession(ctx, identity.CreateSessionInput{
		UserID: env.resellerA.IdentityUserID,
	})
	if err != nil {
		t.Fatalf("CreateSession suspended reseller: %v", err)
	}

	// 1. Direct reseller endpoints MUST fail closed with 403 Forbidden in requireReseller.
	for _, ep := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/reseller/overview"},
		{http.MethodGet, "/api/v1/reseller/branding"},
		{http.MethodGet, "/api/v1/reseller/accounts"},
	} {
		rec := env.do(ep.method, ep.path, freshResSess, nil)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("suspended reseller %s %s: expected 403 Forbidden, got %d (%s)", ep.method, ep.path, rec.Code, rec.Body.String())
		}
	}

	// 2. Suspended reseller attempting Reseller->Account SSO MUST fail closed with 403 Forbidden.
	ssoRec := env.do(http.MethodPost, "/api/v1/reseller/accounts/"+env.acctA.ID+"/sso", freshResSess, nil)
	if ssoRec.Code != http.StatusForbidden {
		t.Fatalf("suspended reseller POST /reseller/accounts/{id}/sso: expected 403 Forbidden, got %d (%s)", ssoRec.Code, ssoRec.Body.String())
	}
}
