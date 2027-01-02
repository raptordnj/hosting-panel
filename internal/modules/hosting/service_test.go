package hosting

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
	"github.com/hosting-panel/hosting-panel/internal/platform/eventbus"
)

// --- Thread-safe transactional in-memory Repository & TxRunner for unit tests ---

type memTxKey struct{}

type memSnapshot struct {
	aclLists       map[string]ACLList
	resellers      map[string]Reseller
	featureLists   map[string]FeatureList
	packages       map[string]Package
	accounts       map[string]Account
	accountUsage   map[string]AccountUsage
	domains        map[string]Domain
	claimedDomains map[string]ClaimedRootDomain
	nextUID        int
}

func newMemSnapshot() *memSnapshot {
	now := time.Now().UTC()
	s := &memSnapshot{
		aclLists:       make(map[string]ACLList),
		resellers:      make(map[string]Reseller),
		featureLists:   make(map[string]FeatureList),
		packages:       make(map[string]Package),
		accounts:       make(map[string]Account),
		accountUsage:   make(map[string]AccountUsage),
		domains:        make(map[string]Domain),
		claimedDomains: make(map[string]ClaimedRootDomain),
		nextUID:        2000,
	}
	s.featureLists[RootDisabledFeatureListID] = FeatureList{
		ID:        RootDisabledFeatureListID,
		Name:      RootDisabledFeatureListName,
		IsSystem:  true,
		Features:  DefaultRootDisabledFeatures(),
		CreatedAt: now,
		UpdatedAt: now,
	}
	s.featureLists[RootDefaultFeatureListID] = FeatureList{
		ID:        RootDefaultFeatureListID,
		Name:      RootDefaultFeatureListName,
		IsSystem:  true,
		Features:  DefaultFeatureListFeatures(),
		CreatedAt: now,
		UpdatedAt: now,
	}
	s.aclLists[DefaultACLListID] = ACLList{
		ID:        DefaultACLListID,
		Name:      "standard_reseller",
		ACL:       DefaultResellerACL(),
		IsDefault: true,
		CreatedAt: now,
		UpdatedAt: now,
	}
	return s
}

func (s *memSnapshot) clone() *memSnapshot {
	out := &memSnapshot{
		aclLists:       make(map[string]ACLList, len(s.aclLists)),
		resellers:      make(map[string]Reseller, len(s.resellers)),
		featureLists:   make(map[string]FeatureList, len(s.featureLists)),
		packages:       make(map[string]Package, len(s.packages)),
		accounts:       make(map[string]Account, len(s.accounts)),
		accountUsage:   make(map[string]AccountUsage, len(s.accountUsage)),
		domains:        make(map[string]Domain, len(s.domains)),
		claimedDomains: make(map[string]ClaimedRootDomain, len(s.claimedDomains)),
		nextUID:        s.nextUID,
	}
	for k, v := range s.aclLists {
		out.aclLists[k] = v.Clone()
	}
	for k, v := range s.resellers {
		out.resellers[k] = v.Clone()
	}
	for k, v := range s.featureLists {
		out.featureLists[k] = v.Clone()
	}
	for k, v := range s.packages {
		out.packages[k] = v.Clone()
	}
	for k, v := range s.accounts {
		out.accounts[k] = v.Clone()
	}
	for k, v := range s.accountUsage {
		out.accountUsage[k] = v
	}
	for k, v := range s.domains {
		out.domains[k] = v.Clone()
	}
	for k, v := range s.claimedDomains {
		out.claimedDomains[k] = v
	}
	return out
}

type memTx struct {
	repo   *memRepo
	staged *memSnapshot
	keys   []string
	tags   []string
	events []eventbus.Event
}

func (t *memTx) DeferEvict(keys, tags []string) {
	t.keys = append(t.keys, keys...)
	t.tags = append(t.tags, tags...)
}

func (t *memTx) DeferEvent(evt eventbus.Event) {
	if evt != nil {
		t.events = append(t.events, evt)
	}
}

type memRepo struct {
	txMu            sync.Mutex
	mu              sync.RWMutex
	snap            *memSnapshot
	l1              *cache.TwoTierCache
	evictedKeys     []string
	evictedTags     []string
	publishedEvents []eventbus.Event
	accountReads    atomic.Int32
}

func newMemRepo(l1 *cache.TwoTierCache) *memRepo {
	return &memRepo{
		snap: newMemSnapshot(),
		l1:   l1,
	}
}

func (r *memRepo) RunInTx(ctx context.Context, fn func(ctx context.Context, tx Tx) error) error {
	r.txMu.Lock()
	defer r.txMu.Unlock()

	r.mu.RLock()
	staged := r.snap.clone()
	r.mu.RUnlock()

	tx := &memTx{repo: r, staged: staged}
	txCtx := context.WithValue(ctx, memTxKey{}, tx)
	if err := fn(txCtx, tx); err != nil {
		return err
	}

	r.mu.Lock()
	r.snap = staged
	r.evictedKeys = append(r.evictedKeys, tx.keys...)
	r.evictedTags = append(r.evictedTags, tx.tags...)
	r.publishedEvents = append(r.publishedEvents, tx.events...)
	r.mu.Unlock()

	if r.l1 != nil && (len(tx.keys) > 0 || len(tx.tags) > 0) {
		r.l1.DeleteLocal(tx.keys, tx.tags)
	}
	return nil
}

func (r *memRepo) read(ctx context.Context, fn func(*memSnapshot) error) error {
	if tx, ok := ctx.Value(memTxKey{}).(*memTx); ok && tx != nil && tx.repo == r {
		return fn(tx.staged)
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return fn(r.snap)
}

func (r *memRepo) write(ctx context.Context, fn func(*memSnapshot) error) error {
	if tx, ok := ctx.Value(memTxKey{}).(*memTx); ok && tx != nil && tx.repo == r {
		return fn(tx.staged)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return fn(r.snap)
}

func (r *memRepo) CreateACLList(ctx context.Context, list ACLList) error {
	return r.write(ctx, func(s *memSnapshot) error {
		for _, existing := range s.aclLists {
			if strings.EqualFold(existing.Name, list.Name) {
				return ErrConflict
			}
		}
		s.aclLists[list.ID] = list.Clone()
		return nil
	})
}

func (r *memRepo) GetACLList(ctx context.Context, id string) (ACLList, error) {
	var out ACLList
	err := r.read(ctx, func(s *memSnapshot) error {
		v, ok := s.aclLists[id]
		if !ok {
			return ErrNotFound
		}
		out = v.Clone()
		return nil
	})
	return out, err
}

func (r *memRepo) ListACLLists(ctx context.Context) ([]ACLList, error) {
	var out []ACLList
	err := r.read(ctx, func(s *memSnapshot) error {
		for _, v := range s.aclLists {
			out = append(out, v.Clone())
		}
		return nil
	})
	return out, err
}

func (r *memRepo) UpdateACLList(ctx context.Context, list ACLList) error {
	return r.write(ctx, func(s *memSnapshot) error {
		if _, ok := s.aclLists[list.ID]; !ok {
			return ErrNotFound
		}
		s.aclLists[list.ID] = list.Clone()
		return nil
	})
}

func (r *memRepo) DeleteACLList(ctx context.Context, id string) error {
	return r.write(ctx, func(s *memSnapshot) error {
		if _, ok := s.aclLists[id]; !ok {
			return ErrNotFound
		}
		delete(s.aclLists, id)
		return nil
	})
}

func (r *memRepo) CreateReseller(ctx context.Context, res Reseller) error {
	return r.write(ctx, func(s *memSnapshot) error {
		for _, existing := range s.resellers {
			if existing.Username == res.Username || existing.IdentityUserID == res.IdentityUserID {
				return ErrConflict
			}
		}
		s.resellers[res.ID] = res.Clone()
		return nil
	})
}

func (r *memRepo) GetReseller(ctx context.Context, id string) (Reseller, error) {
	var out Reseller
	err := r.read(ctx, func(s *memSnapshot) error {
		v, ok := s.resellers[id]
		if !ok {
			return ErrNotFound
		}
		out = v.Clone()
		return nil
	})
	return out, err
}

func (r *memRepo) GetResellerByUsername(ctx context.Context, username string) (Reseller, error) {
	var out Reseller
	err := r.read(ctx, func(s *memSnapshot) error {
		for _, v := range s.resellers {
			if v.Username == username {
				out = v.Clone()
				return nil
			}
		}
		return ErrNotFound
	})
	return out, err
}

func (r *memRepo) GetResellerForUpdate(ctx context.Context, id string) (Reseller, error) {
	return r.GetReseller(ctx, id)
}

func (r *memRepo) ListResellers(ctx context.Context) ([]Reseller, error) {
	var out []Reseller
	err := r.read(ctx, func(s *memSnapshot) error {
		for _, v := range s.resellers {
			out = append(out, v.Clone())
		}
		return nil
	})
	return out, err
}

func (r *memRepo) UpdateReseller(ctx context.Context, res Reseller) error {
	return r.write(ctx, func(s *memSnapshot) error {
		if _, ok := s.resellers[res.ID]; !ok {
			return ErrNotFound
		}
		s.resellers[res.ID] = res.Clone()
		return nil
	})
}

func (r *memRepo) DeleteReseller(ctx context.Context, id string) error {
	return r.write(ctx, func(s *memSnapshot) error {
		if _, ok := s.resellers[id]; !ok {
			return ErrNotFound
		}
		delete(s.resellers, id)
		return nil
	})
}

func (r *memRepo) GetResellerPoolAllocation(ctx context.Context, resellerID string) (PoolUsage, error) {
	var usage PoolUsage
	err := r.read(ctx, func(s *memSnapshot) error {
		for _, acct := range s.accounts {
			if acct.IsResellerSelf || acct.Status == AccountStatusTerminating {
				continue
			}
			if acct.OwnerResellerID == nil || *acct.OwnerResellerID != resellerID {
				continue
			}
			usage.Accounts++
			if pkg, ok := s.packages[acct.PackageID]; ok {
				usage.DiskMB += pkg.DiskQuotaMB
				usage.BandwidthMB += pkg.BandwidthQuotaMB
				if pkg.MaxDatabases > 0 {
					usage.Databases += pkg.MaxDatabases
				}
			}
		}
		return nil
	})
	return usage, err
}

func (r *memRepo) GetResellerPoolMeasuredUsage(ctx context.Context, resellerID string) (PoolUsage, error) {
	var usage PoolUsage
	err := r.read(ctx, func(s *memSnapshot) error {
		for _, acct := range s.accounts {
			if acct.IsResellerSelf || acct.Status == AccountStatusTerminating {
				continue
			}
			if acct.OwnerResellerID == nil || *acct.OwnerResellerID != resellerID {
				continue
			}
			usage.Accounts++
			if u, ok := s.accountUsage[acct.ID]; ok {
				usage.DiskMB += u.TotalDiskMB()
				usage.BandwidthMB += BytesToMBCeil(u.BandwidthBytes)
			}
		}
		return nil
	})
	return usage, err
}

func (r *memRepo) CreateFeatureList(ctx context.Context, fl FeatureList) error {
	return r.write(ctx, func(s *memSnapshot) error {
		for _, existing := range s.featureLists {
			if ptrEqual(existing.OwnerResellerID, fl.OwnerResellerID) && strings.EqualFold(existing.Name, fl.Name) {
				return ErrConflict
			}
		}
		s.featureLists[fl.ID] = fl.Clone()
		return nil
	})
}

func (r *memRepo) GetFeatureList(ctx context.Context, id string) (FeatureList, error) {
	var out FeatureList
	err := r.read(ctx, func(s *memSnapshot) error {
		v, ok := s.featureLists[id]
		if !ok {
			return ErrNotFound
		}
		out = v.Clone()
		return nil
	})
	return out, err
}

func (r *memRepo) GetFeatureListByOwnerAndName(ctx context.Context, ownerResellerID *string, name string) (FeatureList, error) {
	var out FeatureList
	err := r.read(ctx, func(s *memSnapshot) error {
		for _, v := range s.featureLists {
			if ptrEqual(v.OwnerResellerID, ownerResellerID) && strings.EqualFold(v.Name, name) {
				out = v.Clone()
				return nil
			}
		}
		return ErrNotFound
	})
	return out, err
}

func (r *memRepo) ListFeatureListsByOwner(ctx context.Context, ownerResellerID *string) ([]FeatureList, error) {
	var out []FeatureList
	err := r.read(ctx, func(s *memSnapshot) error {
		for _, v := range s.featureLists {
			if ptrEqual(v.OwnerResellerID, ownerResellerID) {
				out = append(out, v.Clone())
			}
		}
		return nil
	})
	return out, err
}

func (r *memRepo) UpdateFeatureList(ctx context.Context, fl FeatureList) error {
	return r.write(ctx, func(s *memSnapshot) error {
		if _, ok := s.featureLists[fl.ID]; !ok {
			return ErrNotFound
		}
		s.featureLists[fl.ID] = fl.Clone()
		return nil
	})
}

func (r *memRepo) DeleteFeatureList(ctx context.Context, id string) error {
	return r.write(ctx, func(s *memSnapshot) error {
		if _, ok := s.featureLists[id]; !ok {
			return ErrNotFound
		}
		delete(s.featureLists, id)
		return nil
	})
}

func (r *memRepo) CreatePackage(ctx context.Context, pkg Package) error {
	return r.write(ctx, func(s *memSnapshot) error {
		for _, existing := range s.packages {
			if ptrEqual(existing.OwnerResellerID, pkg.OwnerResellerID) && strings.EqualFold(existing.Name, pkg.Name) {
				return ErrConflict
			}
		}
		s.packages[pkg.ID] = pkg.Clone()
		return nil
	})
}

func (r *memRepo) GetPackage(ctx context.Context, id string) (Package, error) {
	var out Package
	err := r.read(ctx, func(s *memSnapshot) error {
		v, ok := s.packages[id]
		if !ok {
			return ErrNotFound
		}
		out = v.Clone()
		return nil
	})
	return out, err
}

func (r *memRepo) GetPackageForUpdate(ctx context.Context, id string) (Package, error) {
	return r.GetPackage(ctx, id)
}

func (r *memRepo) ListPackagesByOwner(ctx context.Context, ownerResellerID *string, includeShared bool) ([]Package, error) {
	var out []Package
	err := r.read(ctx, func(s *memSnapshot) error {
		for _, v := range s.packages {
			if ptrEqual(v.OwnerResellerID, ownerResellerID) {
				out = append(out, v.Clone())
			} else if includeShared && v.OwnerResellerID == nil && v.SharedWithResellers {
				out = append(out, v.Clone())
			}
		}
		return nil
	})
	return out, err
}

func (r *memRepo) UpdatePackage(ctx context.Context, pkg Package) error {
	return r.write(ctx, func(s *memSnapshot) error {
		if _, ok := s.packages[pkg.ID]; !ok {
			return ErrNotFound
		}
		s.packages[pkg.ID] = pkg.Clone()
		return nil
	})
}

func (r *memRepo) DeletePackage(ctx context.Context, id string) error {
	return r.write(ctx, func(s *memSnapshot) error {
		if _, ok := s.packages[id]; !ok {
			return ErrNotFound
		}
		delete(s.packages, id)
		return nil
	})
}

func (r *memRepo) ListResellerIDsUsingPackage(ctx context.Context, packageID string) ([]string, error) {
	var out []string
	err := r.read(ctx, func(s *memSnapshot) error {
		seen := make(map[string]struct{})
		for _, acct := range s.accounts {
			if acct.IsResellerSelf || acct.Status == AccountStatusTerminating || acct.PackageID != packageID || acct.OwnerResellerID == nil {
				continue
			}
			if _, ok := seen[*acct.OwnerResellerID]; !ok {
				seen[*acct.OwnerResellerID] = struct{}{}
				out = append(out, *acct.OwnerResellerID)
			}
		}
		sort.Strings(out)
		return nil
	})
	return out, err
}

func (r *memRepo) ListAccountsByPackage(ctx context.Context, packageID string) ([]Account, error) {
	var out []Account
	err := r.read(ctx, func(s *memSnapshot) error {
		for _, acct := range s.accounts {
			if acct.Status != AccountStatusTerminating && acct.PackageID == packageID {
				out = append(out, acct.Clone())
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
		return nil
	})
	return out, err
}

func (r *memRepo) NextLinuxUID(ctx context.Context) (int, error) {
	var uid int
	err := r.write(ctx, func(s *memSnapshot) error {
		if s.nextUID > 60000 {
			return ErrQuotaExceeded
		}
		uid = s.nextUID
		s.nextUID++
		return nil
	})
	return uid, err
}

func (r *memRepo) CreateAccount(ctx context.Context, acct Account) error {
	return r.write(ctx, func(s *memSnapshot) error {
		for _, existing := range s.accounts {
			if existing.Username == acct.Username || existing.PrimaryDomain == acct.PrimaryDomain || existing.LinuxUID == acct.LinuxUID {
				return ErrConflict
			}
		}
		s.accounts[acct.ID] = acct.Clone()
		return nil
	})
}

func (r *memRepo) GetAccount(ctx context.Context, id string) (Account, error) {
	r.accountReads.Add(1)
	var out Account
	err := r.read(ctx, func(s *memSnapshot) error {
		v, ok := s.accounts[id]
		if !ok {
			return ErrNotFound
		}
		out = v.Clone()
		return nil
	})
	return out, err
}

func (r *memRepo) GetAccountByUsername(ctx context.Context, username string) (Account, error) {
	var out Account
	err := r.read(ctx, func(s *memSnapshot) error {
		for _, v := range s.accounts {
			if v.Username == username {
				out = v.Clone()
				return nil
			}
		}
		return ErrNotFound
	})
	return out, err
}

func (r *memRepo) GetAccountForUpdate(ctx context.Context, id string) (Account, error) {
	return r.GetAccount(ctx, id)
}

func (r *memRepo) ListAccounts(ctx context.Context, filter AccountFilter) ([]Account, error) {
	var out []Account
	err := r.read(ctx, func(s *memSnapshot) error {
		for _, v := range s.accounts {
			if filter.OnlyRootOwned && v.OwnerResellerID != nil {
				continue
			}
			if filter.OwnerResellerID != nil {
				if v.OwnerResellerID == nil || *v.OwnerResellerID != *filter.OwnerResellerID {
					continue
				}
			}
			if filter.Status != "" && v.Status != filter.Status {
				continue
			}
			out = append(out, v.Clone())
		}
		return nil
	})
	return out, err
}

func (r *memRepo) UpdateAccount(ctx context.Context, acct Account) error {
	return r.write(ctx, func(s *memSnapshot) error {
		if _, ok := s.accounts[acct.ID]; !ok {
			return ErrNotFound
		}
		s.accounts[acct.ID] = acct.Clone()
		return nil
	})
}

func (r *memRepo) DeleteAccount(ctx context.Context, id string) error {
	return r.write(ctx, func(s *memSnapshot) error {
		if _, ok := s.accounts[id]; !ok {
			return ErrNotFound
		}
		delete(s.accounts, id)
		for domID, d := range s.domains {
			if d.AccountID == id {
				delete(s.domains, domID)
			}
		}
		for etld, claim := range s.claimedDomains {
			if claim.AccountID == id {
				delete(s.claimedDomains, etld)
			}
		}
		return nil
	})
}

func (r *memRepo) CascadeSuspendResellerAccounts(ctx context.Context, resellerID, reason string, at time.Time) ([]Account, error) {
	var affected []Account
	err := r.write(ctx, func(s *memSnapshot) error {
		for id, acct := range s.accounts {
			if acct.IsResellerSelf || acct.OwnerResellerID == nil || *acct.OwnerResellerID != resellerID {
				continue
			}
			tr, terr := EvaluateAccountSuspensionTransition(acct.Status, acct.SuspendedBy, SuspendActionRootResellerCascade)
			if terr != nil || !tr.Changed {
				continue
			}
			acct.Status = tr.NextStatus
			acct.SuspendedBy = tr.NextSuspendedBy
			acct.SuspendReason = reason
			ts := at
			acct.SuspendedAt = &ts
			acct.UpdatedAt = at
			s.accounts[id] = acct
			affected = append(affected, acct.Clone())
		}
		return nil
	})
	return affected, err
}

func (r *memRepo) CascadeUnsuspendResellerAccounts(ctx context.Context, resellerID string, at time.Time) ([]Account, error) {
	var affected []Account
	err := r.write(ctx, func(s *memSnapshot) error {
		for id, acct := range s.accounts {
			if acct.IsResellerSelf || acct.OwnerResellerID == nil || *acct.OwnerResellerID != resellerID {
				continue
			}
			tr, terr := EvaluateAccountSuspensionTransition(acct.Status, acct.SuspendedBy, SuspendActionRootResellerUnsuspend)
			if terr != nil || !tr.Changed {
				continue
			}
			acct.Status = tr.NextStatus
			acct.SuspendedBy = tr.NextSuspendedBy
			acct.SuspendReason = ""
			acct.SuspendedAt = nil
			acct.UpdatedAt = at
			s.accounts[id] = acct
			affected = append(affected, acct.Clone())
		}
		return nil
	})
	return affected, err
}

func (r *memRepo) GetAccountUsage(ctx context.Context, accountID string) (AccountUsage, error) {
	var out AccountUsage
	err := r.read(ctx, func(s *memSnapshot) error {
		if u, ok := s.accountUsage[accountID]; ok {
			out = u
			return nil
		}
		out = AccountUsage{AccountID: accountID}
		return nil
	})
	return out, err
}

func (r *memRepo) CreateDomain(ctx context.Context, d Domain) error {
	return r.write(ctx, func(s *memSnapshot) error {
		for _, existing := range s.domains {
			if existing.Domain == d.Domain {
				return ErrConflict
			}
			if d.Kind == DomainKindPrimary && existing.AccountID == d.AccountID && existing.Kind == DomainKindPrimary {
				return ErrConflict
			}
		}
		s.domains[d.ID] = d.Clone()
		return nil
	})
}

func (r *memRepo) GetDomain(ctx context.Context, id string) (Domain, error) {
	var out Domain
	err := r.read(ctx, func(s *memSnapshot) error {
		v, ok := s.domains[id]
		if !ok {
			return ErrNotFound
		}
		out = v.Clone()
		return nil
	})
	return out, err
}

func (r *memRepo) ListDomainsByAccount(ctx context.Context, accountID string) ([]Domain, error) {
	var out []Domain
	err := r.read(ctx, func(s *memSnapshot) error {
		for _, v := range s.domains {
			if v.AccountID == accountID {
				out = append(out, v.Clone())
			}
		}
		return nil
	})
	return out, err
}

func (r *memRepo) DeleteDomain(ctx context.Context, id string) error {
	return r.write(ctx, func(s *memSnapshot) error {
		if _, ok := s.domains[id]; !ok {
			return ErrNotFound
		}
		delete(s.domains, id)
		return nil
	})
}

func (r *memRepo) ClaimRootDomain(ctx context.Context, claim ClaimedRootDomain) error {
	return r.write(ctx, func(s *memSnapshot) error {
		if existing, ok := s.claimedDomains[claim.ETLDPlusOne]; ok {
			if existing.AccountID != claim.AccountID {
				return ErrDomainConflict
			}
			return nil
		}
		s.claimedDomains[claim.ETLDPlusOne] = claim
		return nil
	})
}

func (r *memRepo) GetClaimedRootDomain(ctx context.Context, etld string) (ClaimedRootDomain, error) {
	var out ClaimedRootDomain
	err := r.read(ctx, func(s *memSnapshot) error {
		v, ok := s.claimedDomains[etld]
		if !ok {
			return ErrNotFound
		}
		out = v
		return nil
	})
	return out, err
}

func (r *memRepo) ReleaseRootDomainIfUnused(ctx context.Context, etld, accountID string) (bool, error) {
	var released bool
	err := r.write(ctx, func(s *memSnapshot) error {
		for _, d := range s.domains {
			if d.AccountID == accountID && d.ETLDPlusOne == etld {
				return nil
			}
		}
		if existing, ok := s.claimedDomains[etld]; ok && existing.AccountID == accountID {
			delete(s.claimedDomains, etld)
			released = true
		}
		return nil
	})
	return released, err
}

func (r *memRepo) LockDomainTree(_ context.Context, _ string) error {
	return nil
}

func (r *memRepo) GetDomainByFQDN(ctx context.Context, fqdn string) (Domain, error) {
	norm := strings.ToLower(strings.TrimSpace(fqdn))
	var out Domain
	err := r.read(ctx, func(s *memSnapshot) error {
		for _, d := range s.domains {
			if d.Domain == norm {
				out = d.Clone()
				return nil
			}
		}
		return ErrNotFound
	})
	return out, err
}

func (r *memRepo) ListClaimedDomainsUnderTree(ctx context.Context, treeRoot string) ([]ClaimedRootDomain, error) {
	root := strings.ToLower(strings.TrimSpace(treeRoot))
	suffix := "." + root
	var out []ClaimedRootDomain
	err := r.read(ctx, func(s *memSnapshot) error {
		for k, c := range s.claimedDomains {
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
		return nil
	})
	return out, err
}

func (r *memRepo) ListClaimedDomainsByAccount(ctx context.Context, accountID string) ([]ClaimedRootDomain, error) {
	var out []ClaimedRootDomain
	err := r.read(ctx, func(s *memSnapshot) error {
		for _, c := range s.claimedDomains {
			if c.AccountID == accountID {
				out = append(out, c)
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].ETLDPlusOne < out[j].ETLDPlusOne })
		return nil
	})
	return out, err
}

type fakeIdentityGateway struct {
	mu             sync.Mutex
	usersByEmail   map[string]identity.User
	revokedUserIDs []string
	seq            int
}

func newFakeIdentityGateway() *fakeIdentityGateway {
	return &fakeIdentityGateway{usersByEmail: make(map[string]identity.User)}
}

func (g *fakeIdentityGateway) CreateUser(_ context.Context, input identity.CreateUserInput) (identity.User, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, exists := g.usersByEmail[input.Email]; exists {
		return identity.User{}, identity.ErrAlreadyExists
	}
	g.seq++
	u := identity.User{
		ID:              fmt.Sprintf("uid_%d", g.seq),
		Email:           input.Email,
		Username:        input.Username,
		Persona:         input.Persona,
		OwnerResellerID: input.OwnerResellerID,
		Status:          identity.UserStatusActive,
	}
	g.usersByEmail[input.Email] = u
	return u, nil
}

func (g *fakeIdentityGateway) RevokeUserSessions(_ context.Context, userID string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.revokedUserIDs = append(g.revokedUserIDs, userID)
	return nil
}

func ptrEqual(a, b *string) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func newTestService(t *testing.T) (*Service, *memRepo, *fakeIdentityGateway) {
	t.Helper()
	l1 := cache.NewTwoTierCache(nil, cache.Options{MaxEntries: 1024})
	repo := newMemRepo(l1)
	idGW := newFakeIdentityGateway()
	svc := NewService(
		repo,
		repo,
		WithHostingCache(NewTwoTierHostingCache(l1)),
		WithIdentityGateway(idGW),
		WithReservedHosts([]string{"hoist.envaysoft.com"}),
	)
	return svc, repo, idGW
}

func rootActor() Actor {
	return Actor{
		UserID:        "root_1",
		Persona:       identity.PersonaRootAdmin,
		IsGlobalAdmin: true,
	}
}

func TestResellerSelfAccountIsolationAndCrossResellerIDOR(t *testing.T) {
	ctx := context.Background()
	svc, repo, _ := newTestService(t)
	root := rootActor()

	// Root creates a default shared package for self-account creation.
	rootPkg, err := svc.CreatePackage(ctx, root, CreatePackageRequest{
		Name:                "RootSelf",
		SharedWithResellers: false,
		FeatureListID:       RootDefaultFeatureListID,
		Limits: PackageLimits{
			DiskQuotaMB:      10_000,
			BandwidthQuotaMB: 100_000,
			MaxInodes:        250_000,
			CPUMillicores:    1000,
			MemoryMB:         1024,
			IOMbps:           50,
			MaxProcesses:     64,
			MaxAddonDomains:  5,
			MaxSubdomains:    10,
			MaxParkedDomains: 5,
			MaxDatabases:     5,
			MaxDBConnections: 25,
			MaxFTPAccounts:   5,
			MaxCronJobs:      10,
			ShellAccess:      ShellAccessDisabled,
			AllowedRuntimes:  []string{RuntimeStatic, RuntimePHP},
		},
	})
	if err != nil {
		t.Fatalf("CreatePackage root: %v", err)
	}

	// Create Reseller A WITH personal cPanel self-account (pool allows only 1 customer account & 5000MB disk).
	resA, err := svc.CreateReseller(ctx, root, CreateResellerRequest{
		Username:          "acme",
		IdentityUserID:    "usr_acme",
		CompanyName:       "Acme Hosting",
		OwnsSelfAccount:   true,
		SelfPrimaryDomain: "acmehost.com",
		SelfPackageID:     rootPkg.ID,
		SelfNodeID:        "node_1",
		SelfContactEmail:  "ops@acmehost.com",
		ACLListID:         strPtr(DefaultACLListID),
		MaxAccounts:       1,
		DiskQuotaMB:       5_000,
		BandwidthQuotaMB:  50_000,
		MaxDatabases:      -1,
	})
	if err != nil {
		t.Fatalf("CreateReseller A: %v", err)
	}
	if !resA.OwnsSelfAccount || resA.SelfAccountID == nil {
		t.Fatalf("expected Reseller A to have SelfAccountID, got %+v", resA)
	}

	selfAcct, err := repo.GetAccount(ctx, *resA.SelfAccountID)
	if err != nil {
		t.Fatalf("GetAccount self: %v", err)
	}
	if !selfAcct.IsResellerSelf || selfAcct.OwnerResellerID != nil {
		t.Fatalf("self-account MUST have is_reseller_self=true and owner_reseller_id=nil, got %+v", selfAcct)
	}

	// Create standalone Reseller B (no personal cPanel account).
	resB, err := svc.CreateReseller(ctx, root, CreateResellerRequest{
		Username:         "beta",
		IdentityUserID:   "usr_beta",
		CompanyName:      "Beta Hosting",
		OwnsSelfAccount:  false,
		ACLListID:        strPtr(DefaultACLListID),
		MaxAccounts:      5,
		DiskQuotaMB:      20_000,
		BandwidthQuotaMB: 200_000,
		MaxDatabases:     -1,
	})
	if err != nil {
		t.Fatalf("CreateReseller B: %v", err)
	}

	actorA := Actor{UserID: resA.IdentityUserID, Persona: identity.PersonaReseller, ResellerID: resA.ID}
	actorB := Actor{UserID: resB.IdentityUserID, Persona: identity.PersonaReseller, ResellerID: resB.ID}

	// Reseller A cannot modify/suspend/terminate their own root-owned self_account_id.
	if _, err := svc.ModifyAccount(ctx, actorA, selfAcct.ID, ModifyAccountRequest{ContactEmail: "hack@acme.test"}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("reseller modifying own self-account expected ErrForbidden, got %v", err)
	}
	if _, err := svc.SuspendAccount(ctx, actorA, selfAcct.ID, "self"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("reseller suspending own self-account expected ErrForbidden, got %v", err)
	}

	// Reseller A creates a 5000MB package and 1 customer account: MUST SUCCEED because self-account (10000MB) is excluded from sales pool!
	pkgA, err := svc.CreatePackage(ctx, actorA, CreatePackageRequest{
		Name:          "Starter",
		FeatureListID: RootDefaultFeatureListID,
		Limits: PackageLimits{
			DiskQuotaMB:      5_000,
			BandwidthQuotaMB: 50_000,
			MaxInodes:        250_000,
			CPUMillicores:    1000,
			MemoryMB:         1024,
			IOMbps:           50,
			MaxProcesses:     64,
			MaxAddonDomains:  2,
			MaxSubdomains:    5,
			MaxParkedDomains: 2,
			MaxDatabases:     5,
			MaxDBConnections: 25,
			MaxFTPAccounts:   5,
			MaxCronJobs:      10,
			ShellAccess:      ShellAccessDisabled,
			AllowedRuntimes:  []string{RuntimeStatic, RuntimePHP},
		},
	})
	if err != nil {
		t.Fatalf("Reseller A CreatePackage: %v", err)
	}
	if pkgA.Name != "acme_Starter" {
		t.Fatalf("expected canonical package name acme_Starter, got %q", pkgA.Name)
	}

	acctAlice, err := svc.CreateAccount(ctx, actorA, CreateAccountRequest{
		Username:      "alice",
		PrimaryDomain: "alicebrand.com",
		ContactEmail:  "owner@agency.test",
		Password:      "S3curePass!123",
		PackageID:     pkgA.ID,
		NodeID:        "node_1",
	})
	if err != nil {
		t.Fatalf("Reseller A CreateAccount alice failed (self-account should not count against pool): %v", err)
	}

	// Cross-Reseller IDOR: Reseller B trying to touch Reseller A's account, package, or root's self-account MUST get ErrNotFound!
	if _, err := svc.ModifyAccount(ctx, actorB, acctAlice.ID, ModifyAccountRequest{ContactEmail: "x@y.com"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("IDOR ModifyAccount expected ErrNotFound, got %v", err)
	}
	if _, err := svc.SuspendAccount(ctx, actorB, acctAlice.ID, "idor"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("IDOR SuspendAccount expected ErrNotFound, got %v", err)
	}
	if _, err := svc.UnsuspendAccount(ctx, actorB, acctAlice.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("IDOR UnsuspendAccount expected ErrNotFound, got %v", err)
	}
	if _, err := svc.UpgradeAccountPackage(ctx, actorB, acctAlice.ID, rootPkg.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("IDOR UpgradeAccountPackage expected ErrNotFound, got %v", err)
	}
	if err := svc.TerminateAccount(ctx, actorB, acctAlice.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("IDOR TerminateAccount expected ErrNotFound, got %v", err)
	}
	if _, err := svc.UpdatePackage(ctx, actorB, pkgA.ID, UpdatePackageRequest{Name: "pwn", FeatureListID: RootDefaultFeatureListID, Limits: pkgA.PackageLimits}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("IDOR UpdatePackage expected ErrNotFound, got %v", err)
	}
	if _, err := svc.ModifyAccount(ctx, actorB, selfAcct.ID, ModifyAccountRequest{ContactEmail: "x@y.com"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("IDOR ModifyAccount on root-owned account expected ErrNotFound, got %v", err)
	}
}

func TestEditPackageQuotaCheckGrandfatheringAndOutboxEvent(t *testing.T) {
	ctx := context.Background()
	svc, repo, _ := newTestService(t)
	root := rootActor()

	res, err := svc.CreateReseller(ctx, root, CreateResellerRequest{
		Username:         "acme",
		IdentityUserID:   "usr_acme",
		ACLListID:        strPtr(DefaultACLListID),
		MaxAccounts:      5,
		DiskQuotaMB:      10_000,
		BandwidthQuotaMB: 100_000,
		MaxDatabases:     -1,
		OversellingDisk:  false,
	})
	if err != nil {
		t.Fatalf("CreateReseller: %v", err)
	}
	actorRes := Actor{UserID: res.IdentityUserID, Persona: identity.PersonaReseller, ResellerID: res.ID}

	baseLimits := PackageLimits{
		DiskQuotaMB:      4_000,
		BandwidthQuotaMB: 20_000,
		MaxInodes:        250_000,
		CPUMillicores:    1000,
		MemoryMB:         1024,
		IOMbps:           50,
		MaxProcesses:     64,
		MaxAddonDomains:  5,
		MaxSubdomains:    5,
		MaxParkedDomains: 2,
		MaxDatabases:     5,
		MaxDBConnections: 25,
		MaxFTPAccounts:   5,
		MaxCronJobs:      10,
		ShellAccess:      ShellAccessDisabled,
		AllowedRuntimes:  []string{RuntimeStatic, RuntimePHP},
	}

	pkg, err := svc.CreatePackage(ctx, actorRes, CreatePackageRequest{
		Name:          "Pro",
		FeatureListID: RootDefaultFeatureListID,
		Limits:        baseLimits,
	})
	if err != nil {
		t.Fatalf("CreatePackage: %v", err)
	}

	acct1, err := svc.CreateAccount(ctx, actorRes, CreateAccountRequest{
		Username: "alice", PrimaryDomain: "alice.com", ContactEmail: "a@test.com", Password: "pw1", PackageID: pkg.ID, NodeID: "node_1",
	})
	if err != nil {
		t.Fatalf("CreateAccount 1: %v", err)
	}
	_, err = svc.CreateAccount(ctx, actorRes, CreateAccountRequest{
		Username: "bob01", PrimaryDomain: "bob01.com", ContactEmail: "b@test.com", Password: "pw2", PackageID: pkg.ID, NodeID: "node_1",
	})
	if err != nil {
		t.Fatalf("CreateAccount 2: %v", err)
	}

	// Warm account gate cache before package edit.
	gateBefore, err := svc.ResolveEffectiveAccountGate(ctx, acct1.ID)
	if err != nil || gateBefore.Limits.DiskQuotaMB != 4_000 {
		t.Fatalf("ResolveEffectiveAccountGate before: %+v err=%v", gateBefore, err)
	}

	// Raising disk from 4000 -> 6000 for 2 accounts = 12000 > 10000 non-oversold pool -> MUST FAIL ErrQuotaExceeded!
	tooBig := baseLimits
	tooBig.DiskQuotaMB = 6_000
	if _, err := svc.UpdatePackage(ctx, actorRes, pkg.ID, UpdatePackageRequest{
		Name:          pkg.Name,
		FeatureListID: pkg.FeatureListID,
		Limits:        tooBig,
	}); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded when raising in-use package past non-oversold reseller pool, got %v", err)
	}

	// Lowering disk from 4000 -> 2000 grandfathers existing accounts, evicts cache, and emits hosting.package.updated outbox event!
	smaller := baseLimits
	smaller.DiskQuotaMB = 2_000
	smaller.MaxAddonDomains = 0
	if _, err := svc.UpdatePackage(ctx, actorRes, pkg.ID, UpdatePackageRequest{
		Name:          pkg.Name,
		FeatureListID: pkg.FeatureListID,
		Limits:        smaller,
	}); err != nil {
		t.Fatalf("lowering in-use package should grandfather and succeed, got %v", err)
	}

	// Verify hosting.package.updated outbox event was emitted with both accounts.
	foundEvt := false
	for _, evt := range repo.publishedEvents {
		if evt.EventName() == EventPackageUpdated {
			pe, ok := evt.(PackageUpdatedEvent)
			if !ok {
				t.Fatalf("expected PackageUpdatedEvent, got %T", evt)
			}
			if pe.PackageID == pkg.ID && len(pe.AffectedAccountIDs) == 2 {
				foundEvt = true
			}
		}
	}
	if !foundEvt {
		t.Fatalf("expected hosting.package.updated outbox event with 2 affected accounts, got events: %+v", repo.publishedEvents)
	}

	// Verify cache was invalidated post-commit and gate reflects 2000MB.
	gateAfter, err := svc.ResolveEffectiveAccountGate(ctx, acct1.ID)
	if err != nil || gateAfter.Limits.DiskQuotaMB != 2_000 {
		t.Fatalf("expected updated gate 2000MB after package update, got %+v err=%v", gateAfter, err)
	}
}

func TestResellerCascadeSuspendUnsuspendAndDomainOwnershipLock(t *testing.T) {
	ctx := context.Background()
	svc, _, idGW := newTestService(t)
	root := rootActor()

	res, err := svc.CreateReseller(ctx, root, CreateResellerRequest{
		Username:         "acme",
		IdentityUserID:   "usr_acme",
		ACLListID:        strPtr(DefaultACLListID),
		MaxAccounts:      10,
		DiskQuotaMB:      50_000,
		BandwidthQuotaMB: 500_000,
		MaxDatabases:     -1,
	})
	if err != nil {
		t.Fatalf("CreateReseller: %v", err)
	}
	actorRes := Actor{UserID: res.IdentityUserID, Persona: identity.PersonaReseller, ResellerID: res.ID}

	pkg, err := svc.CreatePackage(ctx, actorRes, CreatePackageRequest{
		Name:          "Std",
		FeatureListID: RootDefaultFeatureListID,
		Limits: PackageLimits{
			DiskQuotaMB:      5_000,
			BandwidthQuotaMB: 50_000,
			MaxInodes:        250_000,
			CPUMillicores:    1000,
			MemoryMB:         1024,
			IOMbps:           50,
			MaxProcesses:     64,
			MaxAddonDomains:  2,
			MaxSubdomains:    2,
			MaxParkedDomains: 2,
			MaxDatabases:     5,
			MaxDBConnections: 25,
			MaxFTPAccounts:   5,
			MaxCronJobs:      10,
			ShellAccess:      ShellAccessDisabled,
			AllowedRuntimes:  []string{RuntimeStatic, RuntimePHP},
		},
	})
	if err != nil {
		t.Fatalf("CreatePackage: %v", err)
	}

	alice, err := svc.CreateAccount(ctx, actorRes, CreateAccountRequest{
		Username: "alice", PrimaryDomain: "brand.com", ContactEmail: "owner@agency.test", Password: "pw", PackageID: pkg.ID, NodeID: "node_1",
	})
	if err != nil {
		t.Fatalf("CreateAccount alice: %v", err)
	}
	bob, err := svc.CreateAccount(ctx, actorRes, CreateAccountRequest{
		Username: "bob01", PrimaryDomain: "bobsite.org", ContactEmail: "owner@agency.test", Password: "pw", PackageID: pkg.ID, NodeID: "node_1",
	})
	if err != nil {
		t.Fatalf("CreateAccount bob: %v", err)
	}

	// Cross-account eTLD+1 lock: bob cannot add brand.com or api.brand.com!
	actorBob := Actor{UserID: bob.IdentityUserID, Persona: identity.PersonaEndUser, AccountID: bob.ID}
	if _, err := svc.CreateDomain(ctx, actorBob, bob.ID, CreateDomainRequest{
		Domain: "brand.com", Kind: DomainKindAddon, DocrootRelpath: "domains/brand.com/public_html", RuntimeType: RuntimeStatic,
	}); !errors.Is(err, ErrDomainConflict) {
		t.Fatalf("expected ErrDomainConflict when bob claims alice's brand.com, got %v", err)
	}
	if _, err := svc.CreateDomain(ctx, actorBob, bob.ID, CreateDomainRequest{
		Domain: "api.brand.com", Kind: DomainKindAddon, DocrootRelpath: "domains/api.brand.com/public_html", RuntimeType: RuntimeStatic,
	}); !errors.Is(err, ErrDomainConflict) {
		t.Fatalf("expected ErrDomainConflict when bob claims api.brand.com, got %v", err)
	}

	// Alice adds addon shop.co.uk and subdomain api.shop.co.uk, then deletes both -> releases shop.co.uk for Bob.
	actorAlice := Actor{UserID: alice.IdentityUserID, Persona: identity.PersonaEndUser, AccountID: alice.ID}
	addon, err := svc.CreateDomain(ctx, actorAlice, alice.ID, CreateDomainRequest{
		Domain: "shop.co.uk", Kind: DomainKindAddon, DocrootRelpath: "domains/shop.co.uk/public_html", RuntimeType: RuntimePHP,
	})
	if err != nil {
		t.Fatalf("alice CreateDomain addon: %v", err)
	}
	sub, err := svc.CreateDomain(ctx, actorAlice, alice.ID, CreateDomainRequest{
		Domain: "api.shop.co.uk", Kind: DomainKindSubdomain, ParentDomainID: &addon.ID, DocrootRelpath: "subdomains/api", RuntimeType: RuntimeStatic,
	})
	if err != nil {
		t.Fatalf("alice CreateDomain subdomain: %v", err)
	}
	if err := svc.DeleteDomain(ctx, actorAlice, alice.ID, sub.ID); err != nil {
		t.Fatalf("DeleteDomain sub: %v", err)
	}
	if err := svc.DeleteDomain(ctx, actorAlice, alice.ID, addon.ID); err != nil {
		t.Fatalf("DeleteDomain addon: %v", err)
	}
	if _, err := svc.CreateDomain(ctx, actorBob, bob.ID, CreateDomainRequest{
		Domain: "shop.co.uk", Kind: DomainKindAddon, DocrootRelpath: "domains/shop.co.uk/public_html", RuntimeType: RuntimeStatic,
	}); err != nil {
		t.Fatalf("bob should be able to claim shop.co.uk after alice released it, got %v", err)
	}

	// Reseller suspends bob manually first, then Root cascade-suspends Reseller.
	if _, err := svc.SuspendAccount(ctx, actorRes, bob.ID, "non-payment"); err != nil {
		t.Fatalf("reseller suspend bob: %v", err)
	}
	if _, err := svc.SuspendReseller(ctx, root, res.ID, SuspendResellerRequest{Reason: "abuse", CascadeAccounts: true}); err != nil {
		t.Fatalf("root suspend reseller: %v", err)
	}

	// Alice must be suspended by root_reseller_cascade; Bob must retain suspended_by=reseller!
	gateAlice, err := svc.ResolveEffectiveAccountGate(ctx, alice.ID)
	if err != nil || gateAlice.Status != AccountStatusSuspended || gateAlice.SuspendedBy != SuspendedByRootResellerCascade {
		t.Fatalf("expected alice cascade-suspended, got %+v err=%v", gateAlice, err)
	}
	if err := svc.CheckFeatureGate(ctx, alice.ID, FeatureDomains); !errors.Is(err, ErrAccountSuspended) {
		t.Fatalf("expected ErrAccountSuspended for suspended alice, got %v", err)
	}
	gateBob, err := svc.ResolveEffectiveAccountGate(ctx, bob.ID)
	if err != nil || gateBob.Status != AccountStatusSuspended || gateBob.SuspendedBy != SuspendedByReseller {
		t.Fatalf("expected bob to preserve reseller suspension, got %+v err=%v", gateBob, err)
	}

	// Verify sessions were revoked on suspend.
	if len(idGW.revokedUserIDs) == 0 {
		t.Fatal("expected identity sessions to be revoked upon account/reseller suspension")
	}

	// Root unsuspends Reseller: Alice becomes active, Bob stays suspended by reseller!
	if _, err := svc.UnsuspendReseller(ctx, root, res.ID); err != nil {
		t.Fatalf("root unsuspend reseller: %v", err)
	}
	gateAlice2, err := svc.ResolveEffectiveAccountGate(ctx, alice.ID)
	if err != nil || gateAlice2.Status != AccountStatusActive || gateAlice2.SuspendedBy != SuspendedByNone {
		t.Fatalf("expected alice reactivated after reseller unsuspend, got %+v err=%v", gateAlice2, err)
	}
	gateBob2, err := svc.ResolveEffectiveAccountGate(ctx, bob.ID)
	if err != nil || gateBob2.Status != AccountStatusSuspended || gateBob2.SuspendedBy != SuspendedByReseller {
		t.Fatalf("expected bob to stay suspended by reseller after reseller unsuspend, got %+v err=%v", gateBob2, err)
	}
}

func TestRootDisabledFeatureUpdateInvalidatesAccountGatesAndTransfers(t *testing.T) {
	ctx := context.Background()
	svc, repo, _ := newTestService(t)
	root := rootActor()

	resA, err := svc.CreateReseller(ctx, root, CreateResellerRequest{
		Username:         "acme",
		IdentityUserID:   "usr_acme",
		ACLListID:        strPtr(DefaultACLListID),
		MaxAccounts:      5,
		DiskQuotaMB:      10_000,
		BandwidthQuotaMB: 100_000,
		MaxDatabases:     -1,
	})
	if err != nil {
		t.Fatalf("CreateReseller A: %v", err)
	}
	resB, err := svc.CreateReseller(ctx, root, CreateResellerRequest{
		Username:         "beta",
		IdentityUserID:   "usr_beta",
		ACLListID:        strPtr(DefaultACLListID),
		MaxAccounts:      5,
		DiskQuotaMB:      10_000,
		BandwidthQuotaMB: 100_000,
		MaxDatabases:     -1,
	})
	if err != nil {
		t.Fatalf("CreateReseller B: %v", err)
	}
	actorA := Actor{UserID: resA.IdentityUserID, Persona: identity.PersonaReseller, ResellerID: resA.ID}
	actorB := Actor{UserID: resB.IdentityUserID, Persona: identity.PersonaReseller, ResellerID: resB.ID}

	// Reseller A creates a custom feature list; Reseller B cannot update it (ErrNotFound).
	flA, err := svc.CreateFeatureList(ctx, actorA, CreateFeatureListRequest{
		Name:     "custom",
		Features: DefaultFeatureListFeatures(),
	})
	if err != nil {
		t.Fatalf("CreateFeatureList A: %v", err)
	}
	if _, err := svc.UpdateFeatureList(ctx, actorB, flA.ID, UpdateFeatureListRequest{Features: DefaultFeatureListFeatures()}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("IDOR UpdateFeatureList expected ErrNotFound, got %v", err)
	}
	if _, err := svc.UpdateFeatureList(ctx, actorB, RootDisabledFeatureListID, UpdateFeatureListRequest{Features: DefaultRootDisabledFeatures()}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("reseller editing root disabled list expected ErrNotFound, got %v", err)
	}

	smallPkg, err := svc.CreatePackage(ctx, actorA, CreatePackageRequest{
		Name:          "Small",
		FeatureListID: flA.ID,
		Limits: PackageLimits{
			DiskQuotaMB: 4_000, BandwidthQuotaMB: 20_000, MaxInodes: 250_000,
			CPUMillicores: 1000, MemoryMB: 1024, IOMbps: 50, MaxProcesses: 64,
			MaxAddonDomains: 2, MaxSubdomains: 2, MaxParkedDomains: 2, MaxDatabases: 5,
			MaxDBConnections: 25, MaxFTPAccounts: 5, MaxCronJobs: 10,
			ShellAccess: ShellAccessDisabled, AllowedRuntimes: []string{RuntimeStatic, RuntimePHP},
		},
	})
	if err != nil {
		t.Fatalf("CreatePackage Small: %v", err)
	}
	hugePkg, err := svc.CreatePackage(ctx, actorA, CreatePackageRequest{
		Name:          "Huge",
		FeatureListID: flA.ID,
		Limits: PackageLimits{
			DiskQuotaMB: 12_000, BandwidthQuotaMB: 20_000, MaxInodes: 250_000,
			CPUMillicores: 1000, MemoryMB: 1024, IOMbps: 50, MaxProcesses: 64,
			MaxAddonDomains: 2, MaxSubdomains: 2, MaxParkedDomains: 2, MaxDatabases: 5,
			MaxDBConnections: 25, MaxFTPAccounts: 5, MaxCronJobs: 10,
			ShellAccess: ShellAccessDisabled, AllowedRuntimes: []string{RuntimeStatic, RuntimePHP},
		},
	})
	if err != nil {
		t.Fatalf("CreatePackage Huge: %v", err)
	}

	acct, err := svc.CreateAccount(ctx, actorA, CreateAccountRequest{
		Username: "carol", PrimaryDomain: "carol.io", ContactEmail: "c@test.com", Password: "pw", PackageID: smallPkg.ID, NodeID: "node_1",
	})
	if err != nil {
		t.Fatalf("CreateAccount carol: %v", err)
	}

	// Steady-state cached feature gate hit -> 0 extra repo account reads.
	beforeReads := repo.accountReads.Load()
	if err := svc.CheckFeatureGate(ctx, acct.ID, FeatureBackups); err != nil {
		t.Fatalf("expected backups enabled before root disables it: %v", err)
	}
	if err := svc.CheckFeatureGate(ctx, acct.ID, FeatureBackups); err != nil {
		t.Fatalf("second cached CheckFeatureGate failed: %v", err)
	}
	if got := repo.accountReads.Load() - beforeReads; got != 1 {
		t.Fatalf("expected 1 repo read across 2 CheckFeatureGate calls, got %d", got)
	}

	// Root disables 'backups' globally in master 'disabled' ceiling -> evicts cpanel:features:disabled -> immediately blocked!
	newCeiling := DefaultRootDisabledFeatures()
	newCeiling[FeatureBackups] = false
	if _, err := svc.UpdateFeatureList(ctx, root, RootDisabledFeatureListID, UpdateFeatureListRequest{Features: newCeiling}); err != nil {
		t.Fatalf("Root UpdateFeatureList disabled: %v", err)
	}
	if err := svc.CheckFeatureGate(ctx, acct.ID, FeatureBackups); !errors.Is(err, ErrFeatureDisabled) {
		t.Fatalf("expected ErrFeatureDisabled after Root updated disabled ceiling, got %v", err)
	}

	// Failed UpgradeAccountPackage rolls back without emitting evictions or events.
	evictCountBefore := len(repo.evictedKeys)
	eventCountBefore := len(repo.publishedEvents)
	if _, err := svc.UpgradeAccountPackage(ctx, actorA, acct.ID, hugePkg.ID); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded upgrading past reseller pool, got %v", err)
	}
	if len(repo.evictedKeys) != evictCountBefore || len(repo.publishedEvents) != eventCountBefore {
		t.Fatal("failed transaction must not emit cache evictions or outbox events")
	}

	// Root raises Reseller A pool via UpdateReseller, then transfers carol to Reseller B using a compatible Root package.
	if _, err := svc.UpdateReseller(ctx, root, resA.ID, UpdateResellerRequest{
		CompanyName:      resA.CompanyName,
		MaxAccounts:      10,
		DiskQuotaMB:      50_000,
		BandwidthQuotaMB: 500_000,
		MaxDatabases:     -1,
		OversellingDisk:  true,
	}); err != nil {
		t.Fatalf("UpdateReseller: %v", err)
	}
	rootSharedPkg, err := svc.CreatePackage(ctx, root, CreatePackageRequest{
		Name:                "GlobalSmall",
		SharedWithResellers: true,
		FeatureListID:       RootDefaultFeatureListID,
		Limits:              smallPkg.PackageLimits,
	})
	if err != nil {
		t.Fatalf("CreatePackage rootSharedPkg: %v", err)
	}

	// Transferring carol while still on Reseller A's private package without a compatible targetPackageID MUST fail.
	if _, err := svc.TransferAccountOwner(ctx, root, acct.ID, &resB.ID); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput when transferring account on another reseller's private package, got %v", err)
	}

	transferred, err := svc.TransferAccountOwner(ctx, root, acct.ID, &resB.ID, rootSharedPkg.ID)
	if err != nil {
		t.Fatalf("TransferAccountOwner: %v", err)
	}
	if transferred.OwnerResellerID == nil || *transferred.OwnerResellerID != resB.ID || transferred.PackageID != rootSharedPkg.ID {
		t.Fatalf("expected owner %s and pkg %s, got %+v", resB.ID, rootSharedPkg.ID, transferred)
	}
	// Reseller A can no longer touch carol (must receive ErrNotFound!).
	if _, err := svc.ModifyAccount(ctx, actorA, acct.ID, ModifyAccountRequest{ContactEmail: "stale@test.com"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old reseller touching transferred account expected ErrNotFound, got %v", err)
	}
}

func TestResellerRuntimeAndShellClampingOnSharedPackagesAndUpdateReseller(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newTestService(t)
	root := rootActor()

	// Root creates a shared package with NodeJS + jailed_shell.
	sharedNodeShellPkg, err := svc.CreatePackage(ctx, root, CreatePackageRequest{
		Name:                "SharedNodeShell",
		SharedWithResellers: true,
		FeatureListID:       RootDefaultFeatureListID,
		Limits: PackageLimits{
			DiskQuotaMB: 2_000, BandwidthQuotaMB: 20_000, MaxInodes: 250_000,
			CPUMillicores: 1000, MemoryMB: 1024, IOMbps: 50, MaxProcesses: 64,
			MaxAddonDomains: 2, MaxSubdomains: 2, MaxParkedDomains: 2, MaxDatabases: 5,
			MaxDBConnections: 25, MaxFTPAccounts: 5, MaxCronJobs: 10,
			ShellAccess:     ShellAccessJailedShell,
			AllowedRuntimes: []string{RuntimeStatic, RuntimePHP, RuntimeNodeJS},
		},
	})
	if err != nil {
		t.Fatalf("CreatePackage sharedNodeShellPkg: %v", err)
	}

	// Reseller restricted to static+php only and without add_pkg_shell.
	restrictedACL := DefaultResellerACL()
	restrictedACL[ACLAddPkgShell] = false
	res, err := svc.CreateReseller(ctx, root, CreateResellerRequest{
		Username:         "limited",
		IdentityUserID:   "usr_limited",
		ACL:              restrictedACL,
		MaxAccounts:      5,
		DiskQuotaMB:      20_000,
		BandwidthQuotaMB: 200_000,
		MaxDatabases:     -1,
		AllowedRuntimes:  []string{RuntimeStatic, RuntimePHP},
	})
	if err != nil {
		t.Fatalf("CreateReseller limited: %v", err)
	}
	actorRes := Actor{UserID: res.IdentityUserID, Persona: identity.PersonaReseller, ResellerID: res.ID}

	// 1. Reseller cannot bypass AllowedRuntimes / add_pkg_shell via Root shared package on CreateAccount.
	if _, err := svc.CreateAccount(ctx, actorRes, CreateAccountRequest{
		Username: "bypass1", PrimaryDomain: "bypass1.com", ContactEmail: "b@test.com", Password: "pw",
		PackageID: sharedNodeShellPkg.ID, NodeID: "node_1",
	}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden when reseller assigns shared package exceeding reseller runtimes/shell, got %v", err)
	}

	// Create reseller with full runtimes + add_pkg_shell, create account on sharedNodeShellPkg,
	// then Root tightens reseller via UpdateReseller -> gate MUST clamp AllowedRuntimes, ShellAccess, and runtime_nodejs/ssh_terminal!
	fullACL := DefaultResellerACL()
	fullACL[ACLAddPkgShell] = true
	resFull, err := svc.CreateReseller(ctx, root, CreateResellerRequest{
		Username:         "fullres",
		IdentityUserID:   "usr_fullres",
		ACL:              fullACL,
		MaxAccounts:      5,
		DiskQuotaMB:      20_000,
		BandwidthQuotaMB: 200_000,
		MaxDatabases:     -1,
		AllowedRuntimes:  []string{RuntimeStatic, RuntimePHP, RuntimeNodeJS},
	})
	if err != nil {
		t.Fatalf("CreateReseller fullres: %v", err)
	}
	actorFull := Actor{UserID: resFull.IdentityUserID, Persona: identity.PersonaReseller, ResellerID: resFull.ID}

	// Also verify UpgradeAccountPackage blocks upgrading a restricted reseller's account to sharedNodeShellPkg.
	basicPkg, err := svc.CreatePackage(ctx, actorRes, CreatePackageRequest{
		Name:          "Basic",
		FeatureListID: RootDefaultFeatureListID,
		Limits: PackageLimits{
			DiskQuotaMB: 1_000, BandwidthQuotaMB: 10_000, MaxInodes: 250_000,
			CPUMillicores: 1000, MemoryMB: 512, IOMbps: 50, MaxProcesses: 64,
			MaxAddonDomains: 2, MaxSubdomains: 2, MaxParkedDomains: 2, MaxDatabases: 5,
			MaxDBConnections: 25, MaxFTPAccounts: 5, MaxCronJobs: 10,
			ShellAccess:     ShellAccessDisabled,
			AllowedRuntimes: []string{RuntimeStatic, RuntimePHP},
		},
	})
	if err != nil {
		t.Fatalf("CreatePackage Basic: %v", err)
	}
	limitedAcct, err := svc.CreateAccount(ctx, actorRes, CreateAccountRequest{
		Username: "limuser", PrimaryDomain: "limuser.com", ContactEmail: "l@test.com", Password: "pw",
		PackageID: basicPkg.ID, NodeID: "node_1",
	})
	if err != nil {
		t.Fatalf("CreateAccount limuser: %v", err)
	}
	if _, err := svc.UpgradeAccountPackage(ctx, actorRes, limitedAcct.ID, sharedNodeShellPkg.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden when reseller upgrades to shared package exceeding runtimes/shell, got %v", err)
	}

	acct, err := svc.CreateAccount(ctx, actorFull, CreateAccountRequest{
		Username: "nodeusr", PrimaryDomain: "nodeusr.com", ContactEmail: "n@test.com", Password: "pw",
		PackageID: sharedNodeShellPkg.ID, NodeID: "node_1",
	})
	if err != nil {
		t.Fatalf("CreateAccount nodeusr: %v", err)
	}

	// Verify gate initially permits nodejs and jailed_shell.
	gateBefore, err := svc.ResolveEffectiveAccountGate(ctx, acct.ID)
	if err != nil || !gateBefore.HasFeature(FeatureRuntimeNodeJS) || !gateBefore.HasFeature(FeatureSSHTerminal) || gateBefore.Limits.ShellAccess != ShellAccessJailedShell {
		t.Fatalf("expected nodejs + jailed_shell before UpdateReseller clamp, got %+v err=%v", gateBefore, err)
	}

	// Root revokes nodejs and add_pkg_shell via UpdateReseller.
	revokedACL := DefaultResellerACL()
	revokedACL[ACLAddPkgShell] = false
	if _, err := svc.UpdateReseller(ctx, root, resFull.ID, UpdateResellerRequest{
		CompanyName:      resFull.CompanyName,
		ACL:              revokedACL,
		MaxAccounts:      5,
		DiskQuotaMB:      20_000,
		BandwidthQuotaMB: 200_000,
		MaxDatabases:     -1,
		AllowedRuntimes:  []string{RuntimeStatic, RuntimePHP},
	}); err != nil {
		t.Fatalf("UpdateReseller revoke nodejs/shell: %v", err)
	}

	gateAfter, err := svc.ResolveEffectiveAccountGate(ctx, acct.ID)
	if err != nil {
		t.Fatalf("ResolveEffectiveAccountGate after clamp: %v", err)
	}
	if gateAfter.Limits.ShellAccess != ShellAccessDisabled {
		t.Fatalf("expected clamped ShellAccess=disabled, got %s", gateAfter.Limits.ShellAccess)
	}
	if gateAfter.HasFeature(FeatureSSHTerminal) {
		t.Fatal("expected ssh_terminal disabled after reseller add_pkg_shell revoked")
	}
	if gateAfter.HasFeature(FeatureRuntimeNodeJS) {
		t.Fatal("expected runtime_nodejs disabled after nodejs removed from reseller AllowedRuntimes")
	}
	for _, rt := range gateAfter.Limits.AllowedRuntimes {
		if rt == RuntimeNodeJS {
			t.Fatalf("expected nodejs clamped out of gate.Limits.AllowedRuntimes, got %v", gateAfter.Limits.AllowedRuntimes)
		}
	}
}

func TestDeleteDomainRejectedWhenAccountSuspended(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newTestService(t)
	root := rootActor()

	pkg, err := svc.CreatePackage(ctx, root, CreatePackageRequest{
		Name:          "RootStd",
		FeatureListID: RootDefaultFeatureListID,
		Limits: PackageLimits{
			DiskQuotaMB: 5_000, BandwidthQuotaMB: 50_000, MaxInodes: 250_000,
			CPUMillicores: 1000, MemoryMB: 1024, IOMbps: 50, MaxProcesses: 64,
			MaxAddonDomains: 2, MaxSubdomains: 2, MaxParkedDomains: 2, MaxDatabases: 5,
			MaxDBConnections: 25, MaxFTPAccounts: 5, MaxCronJobs: 10,
			ShellAccess: ShellAccessDisabled, AllowedRuntimes: []string{RuntimeStatic, RuntimePHP},
		},
	})
	if err != nil {
		t.Fatalf("CreatePackage: %v", err)
	}

	acct, err := svc.CreateAccount(ctx, root, CreateAccountRequest{
		Username: "suspdom", PrimaryDomain: "suspdom.com", ContactEmail: "s@test.com", Password: "pw",
		PackageID: pkg.ID, NodeID: "node_1",
	})
	if err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	actorUser := Actor{UserID: acct.IdentityUserID, Persona: identity.PersonaEndUser, AccountID: acct.ID}
	addon, err := svc.CreateDomain(ctx, actorUser, acct.ID, CreateDomainRequest{
		Domain: "extra.org", Kind: DomainKindAddon, DocrootRelpath: "domains/extra.org/public_html", RuntimeType: RuntimeStatic,
	})
	if err != nil {
		t.Fatalf("CreateDomain: %v", err)
	}

	if _, err := svc.SuspendAccount(ctx, root, acct.ID, "abuse"); err != nil {
		t.Fatalf("SuspendAccount: %v", err)
	}
	if err := svc.DeleteDomain(ctx, actorUser, acct.ID, addon.ID); !errors.Is(err, ErrAccountSuspended) {
		t.Fatalf("expected ErrAccountSuspended when deleting domain on suspended account, got %v", err)
	}
}

func TestCreateResellerNoOrphanIdentityAndPureDowngradeAndScopedEvictions(t *testing.T) {
	ctx := context.Background()
	svc, repo, idGW := newTestService(t)
	root := rootActor()

	// 1. Important #3: CreateReseller failing inside tx (invalid ACLListID) MUST NOT create an identity_users row.
	if _, err := svc.CreateReseller(ctx, root, CreateResellerRequest{
		Username:         "orphan1",
		Email:            "orphan1@test.com",
		Password:         "S3cure!Pass",
		ACLListID:        strPtr("acl_does_not_exist"),
		MaxAccounts:      5,
		DiskQuotaMB:      10_000,
		BandwidthQuotaMB: 100_000,
		MaxDatabases:     -1,
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for nonexistent ACLListID, got %v", err)
	}
	if len(idGW.usersByEmail) != 0 {
		t.Fatalf("expected 0 identity users created after failed CreateReseller tx, got %d", len(idGW.usersByEmail))
	}

	// Create valid reseller with overselling_disk=true and 2 accounts, then exceed measured usage
	// and verify Important #4 (pure downgrade still succeeds) and Important #2 (scoped evictions only).
	res, err := svc.CreateReseller(ctx, root, CreateResellerRequest{
		Username:         "overres",
		IdentityUserID:   "usr_overres",
		ACLListID:        strPtr(DefaultACLListID),
		MaxAccounts:      2,
		DiskQuotaMB:      10_000,
		BandwidthQuotaMB: 100_000,
		MaxDatabases:     -1,
		OversellingDisk:  true,
	})
	if err != nil {
		t.Fatalf("CreateReseller overres: %v", err)
	}
	actorRes := Actor{UserID: res.IdentityUserID, Persona: identity.PersonaReseller, ResellerID: res.ID}

	largePkg, err := svc.CreatePackage(ctx, actorRes, CreatePackageRequest{
		Name:          "Large",
		FeatureListID: RootDefaultFeatureListID,
		Limits: PackageLimits{
			DiskQuotaMB: 8_000, BandwidthQuotaMB: 50_000, MaxInodes: 250_000,
			CPUMillicores: 1000, MemoryMB: 1024, IOMbps: 50, MaxProcesses: 64,
			MaxAddonDomains: 2, MaxSubdomains: 2, MaxParkedDomains: 2, MaxDatabases: 5,
			MaxDBConnections: 25, MaxFTPAccounts: 5, MaxCronJobs: 10,
			ShellAccess: ShellAccessDisabled, AllowedRuntimes: []string{RuntimeStatic, RuntimePHP},
		},
	})
	if err != nil {
		t.Fatalf("CreatePackage Large: %v", err)
	}
	smallPkg, err := svc.CreatePackage(ctx, actorRes, CreatePackageRequest{
		Name:          "Small",
		FeatureListID: RootDefaultFeatureListID,
		Limits: PackageLimits{
			DiskQuotaMB: 2_000, BandwidthQuotaMB: 10_000, MaxInodes: 250_000,
			CPUMillicores: 1000, MemoryMB: 512, IOMbps: 50, MaxProcesses: 64,
			MaxAddonDomains: 1, MaxSubdomains: 1, MaxParkedDomains: 1, MaxDatabases: 2,
			MaxDBConnections: 25, MaxFTPAccounts: 5, MaxCronJobs: 10,
			ShellAccess: ShellAccessDisabled, AllowedRuntimes: []string{RuntimeStatic, RuntimePHP},
		},
	})
	if err != nil {
		t.Fatalf("CreatePackage Small: %v", err)
	}

	acct1, err := svc.CreateAccount(ctx, actorRes, CreateAccountRequest{
		Username: "downg1", PrimaryDomain: "downg1.com", ContactEmail: "d1@test.com", Password: "pw", PackageID: largePkg.ID, NodeID: "node_1",
	})
	if err != nil {
		t.Fatalf("CreateAccount downg1: %v", err)
	}
	acct2, err := svc.CreateAccount(ctx, actorRes, CreateAccountRequest{
		Username: "downg2", PrimaryDomain: "downg2.com", ContactEmail: "d2@test.com", Password: "pw", PackageID: largePkg.ID, NodeID: "node_1",
	})
	if err != nil {
		t.Fatalf("CreateAccount downg2: %v", err)
	}

	// Simulate oversold measured usage > reseller pool (12 GiB > 10000 MB) AND grandfathered MaxAccounts=1 (< 2 existing).
	repo.mu.Lock()
	repo.snap.accountUsage[acct1.ID] = AccountUsage{AccountID: acct1.ID, FSDiskBytes: 12 * (1 << 30)}
	resRow := repo.snap.resellers[res.ID]
	resRow.MaxAccounts = 1
	repo.snap.resellers[res.ID] = resRow
	repo.mu.Unlock()

	// Warm both accounts in cache, then record evicted tags slice start.
	_, _ = svc.ResolveEffectiveAccountGate(ctx, acct1.ID)
	_, _ = svc.ResolveEffectiveAccountGate(ctx, acct2.ID)
	tagsBefore := len(repo.evictedTags)

	// Important #4: Pure downgrade from Large -> Small MUST SUCCEED despite oversold/grandfathered pool.
	if _, err := svc.UpgradeAccountPackage(ctx, actorRes, acct1.ID, smallPkg.ID); err != nil {
		t.Fatalf("pure package downgrade should succeed even when oversold/grandfathered, got %v", err)
	}

	// Important #2: UpgradeAccountPackage must evict ONLY AccountTag(acct1.ID), NOT PackageTag(largePkg) or PackageTag(smallPkg).
	newTags := repo.evictedTags[tagsBefore:]
	for _, tag := range newTags {
		if tag == PackageTag(largePkg.ID) || tag == PackageTag(smallPkg.ID) {
			t.Fatalf("UpgradeAccountPackage over-broadly evicted package tag %q (all tags: %v)", tag, newTags)
		}
	}

	// Important #5: TransferAccountOwner rejects terminating accounts and evicts ONLY AccountTag(acct).
	rootPkg, err := svc.CreatePackage(ctx, root, CreatePackageRequest{
		Name:                "RootTransfer",
		SharedWithResellers: true,
		FeatureListID:       RootDefaultFeatureListID,
		Limits:              smallPkg.PackageLimits,
	})
	if err != nil {
		t.Fatalf("CreatePackage RootTransfer: %v", err)
	}
	// Important #6: Creating a Root package must emit SharedPackagesTag eviction.
	foundSharedTag := false
	for _, tag := range repo.evictedTags {
		if tag == SharedPackagesTag {
			foundSharedTag = true
			break
		}
	}
	if !foundSharedTag {
		t.Fatalf("expected Root CreatePackage to evict %q, got tags %v", SharedPackagesTag, repo.evictedTags)
	}

	tagsBeforeTransfer := len(repo.evictedTags)
	if _, err := svc.TransferAccountOwner(ctx, root, acct1.ID, nil, rootPkg.ID); err != nil {
		t.Fatalf("TransferAccountOwner to root with rootPkg failed: %v", err)
	}
	transferTags := repo.evictedTags[tagsBeforeTransfer:]
	for _, tag := range transferTags {
		if tag == ResellerTag(res.ID) {
			t.Fatalf("TransferAccountOwner over-broadly evicted reseller tag %q (all tags: %v)", tag, transferTags)
		}
	}

	// Mark acct2 terminating and confirm TransferAccountOwner rejects it.
	repo.mu.Lock()
	a2 := repo.snap.accounts[acct2.ID]
	a2.Status = AccountStatusTerminating
	repo.snap.accounts[acct2.ID] = a2
	repo.mu.Unlock()
	if _, err := svc.TransferAccountOwner(ctx, root, acct2.ID, nil, rootPkg.ID); !errors.Is(err, ErrInvalidStateTransition) {
		t.Fatalf("expected ErrInvalidStateTransition transferring terminating account, got %v", err)
	}
}

func TestLimitsIncreasedUnlimitedToFiniteDowngradeAndSelfAccountInvariants(t *testing.T) {
	// 1. limitsIncreased: -1 (unlimited) -> finite (5) is a downgrade (false), NOT an increase!
	base := PackageLimits{
		DiskQuotaMB:      2000,
		BandwidthQuotaMB: 20000,
		MaxInodes:        100000,
		CPUMillicores:    1000,
		MemoryMB:         1024,
		MaxDatabases:     -1,
	}
	finite := base
	finite.MaxDatabases = 5
	if limitsIncreased(base, finite) {
		t.Fatal("expected limitsIncreased(-1 -> 5) to be false (downgrade)")
	}
	if !limitsIncreased(finite, base) {
		t.Fatal("expected limitsIncreased(5 -> -1) to be true (upgrade to unlimited)")
	}
	larger := finite
	larger.MaxDatabases = 10
	if !limitsIncreased(finite, larger) {
		t.Fatal("expected limitsIncreased(5 -> 10) to be true")
	}
	if limitsIncreased(larger, finite) {
		t.Fatal("expected limitsIncreased(10 -> 5) to be false")
	}
	if limitsIncreased(base, base) {
		t.Fatal("expected limitsIncreased(-1 -> -1) to be false")
	}

	// 2. CreateReseller OwnsSelfAccount enforces root-owned selfPkg and UID bounds [MinLinuxUID..MaxLinuxUID].
	ctx := context.Background()
	svc, repo, _ := newTestService(t)
	root := rootActor()

	ownerRes, err := svc.CreateReseller(ctx, root, CreateResellerRequest{
		Username:         "pkgowner",
		IdentityUserID:   "usr_pkgowner",
		ACLListID:        strPtr(DefaultACLListID),
		MaxAccounts:      5,
		DiskQuotaMB:      20_000,
		BandwidthQuotaMB: 200_000,
		MaxDatabases:     -1,
	})
	if err != nil {
		t.Fatalf("CreateReseller pkgowner: %v", err)
	}
	resActor := Actor{UserID: ownerRes.IdentityUserID, Persona: identity.PersonaReseller, ResellerID: ownerRes.ID}
	resOwnedPkg, err := svc.CreatePackage(ctx, resActor, CreatePackageRequest{
		Name:          "ResPrivate",
		FeatureListID: RootDefaultFeatureListID,
		Limits: PackageLimits{
			DiskQuotaMB: 1_000, BandwidthQuotaMB: 10_000, MaxInodes: 250_000,
			CPUMillicores: 1000, MemoryMB: 512, IOMbps: 50, MaxProcesses: 64,
			MaxAddonDomains: 2, MaxSubdomains: 2, MaxParkedDomains: 2, MaxDatabases: 5,
			MaxDBConnections: 25, MaxFTPAccounts: 5, MaxCronJobs: 10,
			ShellAccess: ShellAccessDisabled, AllowedRuntimes: []string{RuntimeStatic, RuntimePHP},
		},
	})
	if err != nil {
		t.Fatalf("CreatePackage ResPrivate: %v", err)
	}

	// Assigning a reseller-owned package to a new reseller's root-owned self-account MUST fail.
	if _, err := svc.CreateReseller(ctx, root, CreateResellerRequest{
		Username:          "badself1",
		IdentityUserID:    "usr_badself1",
		OwnsSelfAccount:   true,
		SelfPrimaryDomain: "badself1.example.com",
		SelfPackageID:     resOwnedPkg.ID,
		SelfNodeID:        "node_1",
		SelfContactEmail:  "self@badself1.example.com",
		ACLListID:         strPtr(DefaultACLListID),
		MaxAccounts:       5,
		DiskQuotaMB:       20_000,
		BandwidthQuotaMB:  200_000,
		MaxDatabases:      -1,
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput when OwnsSelfAccount uses reseller-owned package, got %v", err)
	}

	// Out-of-bounds NextLinuxUID (> MaxLinuxUID) MUST fail with ErrQuotaExceeded.
	rootPkg, err := svc.CreatePackage(ctx, root, CreatePackageRequest{
		Name:          "RootSelfPkg",
		FeatureListID: RootDefaultFeatureListID,
		Limits:        resOwnedPkg.PackageLimits,
	})
	if err != nil {
		t.Fatalf("CreatePackage RootSelfPkg: %v", err)
	}
	repo.mu.Lock()
	repo.snap.nextUID = MaxLinuxUID + 1
	repo.mu.Unlock()

	if _, err := svc.CreateReseller(ctx, root, CreateResellerRequest{
		Username:          "badself2",
		IdentityUserID:    "usr_badself2",
		OwnsSelfAccount:   true,
		SelfPrimaryDomain: "badself2.example.com",
		SelfPackageID:     rootPkg.ID,
		SelfNodeID:        "node_1",
		SelfContactEmail:  "self@badself2.example.com",
		ACLListID:         strPtr(DefaultACLListID),
		MaxAccounts:       5,
		DiskQuotaMB:       20_000,
		BandwidthQuotaMB:  200_000,
		MaxDatabases:      -1,
	}); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded when NextLinuxUID exceeds MaxLinuxUID for self-account, got %v", err)
	}
}

type fakeNodeDirectory struct {
	nodes []HostingNode
}

func (f fakeNodeDirectory) ListHostingNodes(_ context.Context) ([]HostingNode, error) {
	out := make([]HostingNode, len(f.nodes))
	copy(out, f.nodes)
	return out, nil
}

type countingIdentityGateway struct {
	created []identity.CreateUserInput
}

func (g *countingIdentityGateway) CreateUser(_ context.Context, input identity.CreateUserInput) (identity.User, error) {
	g.created = append(g.created, input)
	return identity.User{
		ID:       fmt.Sprintf("usr_%d", len(g.created)),
		Email:    input.Email,
		Username: input.Username,
		Persona:  input.Persona,
		Status:   identity.UserStatusActive,
	}, nil
}

func (g *countingIdentityGateway) UpdateUserPassword(_ context.Context, _, _ string) error {
	return nil
}

func (g *countingIdentityGateway) RevokeUserSessions(_ context.Context, _ string) error {
	return nil
}

func TestResellerOverviewAvailableNodesAndCreateAccountAutoNodeResolution(t *testing.T) {
	ctx := context.Background()
	repo := newMemRepo(nil)
	idGW := &countingIdentityGateway{}
	nodeDir := fakeNodeDirectory{
		nodes: []HostingNode{
			{ID: "node_offline", Name: "standby-1", Status: "offline"},
			{ID: "node_9de5e48c9979", Name: "vm-nano", Status: "online"},
		},
	}
	svc := NewService(repo, repo, WithIdentityGateway(idGW), WithNodeDirectory(nodeDir))
	root := Actor{UserID: "usr_root", Persona: identity.PersonaRootAdmin, IsGlobalAdmin: true}

	// Reseller with empty AllowedNodeIDs (= all server nodes permitted).
	res, err := svc.CreateReseller(ctx, root, CreateResellerRequest{
		Username:         "raptor",
		Email:            "raptor@example.com",
		Password:         "ResellerPass!2027",
		ACLListID:        strPtr(DefaultACLListID),
		MaxAccounts:      25,
		DiskQuotaMB:      51200,
		BandwidthQuotaMB: 512000,
		MaxDatabases:     -1,
	})
	if err != nil {
		t.Fatalf("CreateReseller: %v", err)
	}
	resActor := Actor{UserID: res.IdentityUserID, Persona: identity.PersonaReseller, ResellerID: res.ID}

	pkg, err := svc.CreatePackage(ctx, resActor, CreatePackageRequest{
		Name:          "raptor_2GB",
		FeatureListID: RootDefaultFeatureListID,
		Limits: PackageLimits{
			DiskQuotaMB: 2048, BandwidthQuotaMB: 20480, MaxInodes: 250000,
			CPUMillicores: 1000, MemoryMB: 1024, IOMbps: 50, MaxProcesses: 64,
			MaxAddonDomains: 3, MaxSubdomains: 10, MaxParkedDomains: 2, MaxDatabases: 5,
			MaxDBConnections: 25, MaxFTPAccounts: 5, MaxCronJobs: 10,
			ShellAccess: ShellAccessDisabled, AllowedRuntimes: []string{RuntimeStatic, RuntimePHP},
		},
	})
	if err != nil {
		t.Fatalf("CreatePackage: %v", err)
	}

	// 1. GetResellerOverview must expose all nodes when AllowedNodeIDs is empty (online nodes first).
	ov, err := svc.GetResellerOverview(ctx, resActor, res.ID)
	if err != nil {
		t.Fatalf("GetResellerOverview: %v", err)
	}
	if len(ov.AvailableNodes) != 2 || ov.AvailableNodes[0].ID != "node_9de5e48c9979" {
		t.Fatalf("expected AvailableNodes with online node_9de5e48c9979 first, got %+v", ov.AvailableNodes)
	}

	// 2. CreateAccount with unknown NodeID ("node-1") MUST fail fast with ErrInvalidInput BEFORE creating identity user!
	createdBefore := len(idGW.created)
	if _, err := svc.CreateAccount(ctx, resActor, CreateAccountRequest{
		Username:      "waleed",
		PrimaryDomain: "awit.envaysoft.com",
		ContactEmail:  "waleed@awit.envaysoft.com",
		Password:      "WaleedPass!2027",
		PackageID:     pkg.ID,
		NodeID:        "node-1",
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for unknown node-1, got %v", err)
	}
	if len(idGW.created) != createdBefore {
		t.Fatalf("expected 0 orphaned identity users created on unknown node_id, got %d", len(idGW.created)-createdBefore)
	}

	// 3. CreateAccount with empty NodeID ("") MUST auto-resolve to online node_9de5e48c9979.
	acct, err := svc.CreateAccount(ctx, resActor, CreateAccountRequest{
		Username:      "waleed",
		PrimaryDomain: "awit.envaysoft.com",
		ContactEmail:  "waleed@awit.envaysoft.com",
		Password:      "WaleedPass!2027",
		PackageID:     pkg.ID,
		NodeID:        "",
	})
	if err != nil {
		t.Fatalf("CreateAccount with auto node_id: %v", err)
	}
	if acct.NodeID != "node_9de5e48c9979" {
		t.Fatalf("expected auto-resolved NodeID=node_9de5e48c9979, got %q", acct.NodeID)
	}
}

func TestSubdomainAsPrimaryDomainAcrossAccountsAndResellers(t *testing.T) {
	ctx := context.Background()
	tc := cache.NewTwoTierCache(nil, cache.Options{MaxEntries: 1024})
	hc := NewTwoTierHostingCache(tc)
	repo := newMemRepo(tc)
	idGW := &countingIdentityGateway{}
	svc := NewService(
		repo,
		repo,
		WithHostingCache(hc),
		WithIdentityGateway(idGW),
		WithReservedHosts([]string{"hpanel.envaysoft.com"}),
	)
	root := rootActor()

	stdLimits := PackageLimits{
		DiskQuotaMB: 2048, BandwidthQuotaMB: 20480, MaxInodes: 250000,
		CPUMillicores: 1000, MemoryMB: 1024, IOMbps: 50, MaxProcesses: 64,
		MaxAddonDomains: 3, MaxSubdomains: 10, MaxParkedDomains: 2, MaxDatabases: 5,
		MaxDBConnections: 25, MaxFTPAccounts: 5, MaxCronJobs: 10,
		ShellAccess: ShellAccessDisabled, AllowedRuntimes: []string{RuntimeStatic, RuntimePHP},
	}

	rootPkg, err := svc.CreatePackage(ctx, root, CreatePackageRequest{
		Name:                "root_shared",
		SharedWithResellers: true,
		FeatureListID:       RootDefaultFeatureListID,
		Limits:              stdLimits,
	})
	if err != nil {
		t.Fatalf("CreatePackage root_shared: %v", err)
	}

	res1, err := svc.CreateReseller(ctx, root, CreateResellerRequest{
		Username:         "raptor",
		Email:            "raptor@envaysoft.com",
		Password:         "ResellerPass!2027",
		ACLListID:        strPtr(DefaultACLListID),
		MaxAccounts:      25,
		DiskQuotaMB:      51200,
		BandwidthQuotaMB: 512000,
		MaxDatabases:     -1,
	})
	if err != nil {
		t.Fatalf("CreateReseller res1: %v", err)
	}
	actorRes1 := Actor{UserID: res1.IdentityUserID, Persona: identity.PersonaReseller, ResellerID: res1.ID}

	// Panel hostname itself and its children MUST be rejected as reserved.
	for _, reservedDom := range []string{"hpanel.envaysoft.com", "sub.hpanel.envaysoft.com"} {
		if _, err := svc.CreateAccount(ctx, actorRes1, CreateAccountRequest{
			Username: "badhost", PrimaryDomain: reservedDom, ContactEmail: "a@b.test",
			Password: "Password!2027", PackageID: rootPkg.ID, NodeID: "node_1",
		}); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for reserved host %q, got %v", reservedDom, err)
		}
	}

	// 1. Sibling subdomain primary domains under the same reseller MUST both succeed.
	waleed, err := svc.CreateAccount(ctx, actorRes1, CreateAccountRequest{
		Username: "waleed", PrimaryDomain: "awit.envaysoft.com", ContactEmail: "waleed@awit.envaysoft.com",
		Password: "Password!2027", PackageID: rootPkg.ID, NodeID: "node_1",
	})
	if err != nil {
		t.Fatalf("CreateAccount(waleed, awit.envaysoft.com): %v", err)
	}
	crmuser, err := svc.CreateAccount(ctx, actorRes1, CreateAccountRequest{
		Username: "crmuser", PrimaryDomain: "crm.envaysoft.com", ContactEmail: "crm@crm.envaysoft.com",
		Password: "Password!2027", PackageID: rootPkg.ID, NodeID: "node_1",
	})
	if err != nil {
		t.Fatalf("CreateAccount(crmuser, crm.envaysoft.com): %v", err)
	}

	// 2. Reseller 2 with personal cPanel self-account on a sibling subdomain + customer on another sibling subdomain MUST succeed.
	res2, err := svc.CreateReseller(ctx, root, CreateResellerRequest{
		Username:          "partner",
		Email:             "partner@envaysoft.com",
		Password:          "PartnerPass!2027",
		OwnsSelfAccount:   true,
		SelfPrimaryDomain: "res2.envaysoft.com",
		SelfPackageID:     rootPkg.ID,
		SelfNodeID:        "node_1",
		SelfContactEmail:  "partner@res2.envaysoft.com",
		ACLListID:         strPtr(DefaultACLListID),
		MaxAccounts:       25,
		DiskQuotaMB:       51200,
		BandwidthQuotaMB:  512000,
		MaxDatabases:      -1,
	})
	if err != nil {
		t.Fatalf("CreateReseller(res2 self res2.envaysoft.com): %v", err)
	}
	actorRes2 := Actor{UserID: res2.IdentityUserID, Persona: identity.PersonaReseller, ResellerID: res2.ID}
	if _, err := svc.CreateAccount(ctx, actorRes2, CreateAccountRequest{
		Username: "shopuser", PrimaryDomain: "shop.envaysoft.com", ContactEmail: "shop@shop.envaysoft.com",
		Password: "Password!2027", PackageID: rootPkg.ID, NodeID: "node_1",
	}); err != nil {
		t.Fatalf("CreateAccount(shopuser, shop.envaysoft.com): %v", err)
	}

	// 3. Account 1 creates child subdomain blog.awit.envaysoft.com; Account 2 creates api.crm.envaysoft.com — both MUST succeed!
	actorWaleed := Actor{UserID: waleed.IdentityUserID, Persona: identity.PersonaEndUser, AccountID: waleed.ID}
	actorCRM := Actor{UserID: crmuser.IdentityUserID, Persona: identity.PersonaEndUser, AccountID: crmuser.ID}
	waleedDoms, err := repo.ListDomainsByAccount(ctx, waleed.ID)
	if err != nil || len(waleedDoms) != 1 {
		t.Fatalf("expected 1 primary domain for waleed, got %+v err=%v", waleedDoms, err)
	}
	crmDoms, err := repo.ListDomainsByAccount(ctx, crmuser.ID)
	if err != nil || len(crmDoms) != 1 {
		t.Fatalf("expected 1 primary domain for crmuser, got %+v err=%v", crmDoms, err)
	}

	if _, err := svc.CreateDomain(ctx, actorWaleed, waleed.ID, CreateDomainRequest{
		Domain: "blog.awit.envaysoft.com", Kind: DomainKindSubdomain,
		ParentDomainID: &waleedDoms[0].ID, DocrootRelpath: "subdomains/blog", RuntimeType: RuntimePHP,
	}); err != nil {
		t.Fatalf("waleed CreateDomain(blog.awit.envaysoft.com): %v", err)
	}
	if _, err := svc.CreateDomain(ctx, actorCRM, crmuser.ID, CreateDomainRequest{
		Domain: "api.crm.envaysoft.com", Kind: DomainKindSubdomain,
		ParentDomainID: &crmDoms[0].ID, DocrootRelpath: "subdomains/api", RuntimeType: RuntimePHP,
	}); err != nil {
		t.Fatalf("crmuser CreateDomain(api.crm.envaysoft.com): %v", err)
	}

	// 4. Cross-account anti-hijack in cPanel CreateDomain: crmuser MUST NOT claim awit.envaysoft.com,
	// sub.awit.envaysoft.com, envaysoft.com, or hijack.envaysoft.com.
	for _, hijackDom := range []string{"awit.envaysoft.com", "sub.awit.envaysoft.com", "envaysoft.com", "hijack.envaysoft.com"} {
		if _, err := svc.CreateDomain(ctx, actorCRM, crmuser.ID, CreateDomainRequest{
			Domain: hijackDom, Kind: DomainKindAddon, DocrootRelpath: "domains/" + hijackDom, RuntimeType: RuntimeStatic,
		}); !errors.Is(err, ErrDomainConflict) {
			t.Fatalf("expected ErrDomainConflict when crmuser adds %q, got %v", hijackDom, err)
		}
	}

	// 5. Cross-reseller apex anti-hijack vs same-owner subdomain delegation:
	// Reseller 1 owns apex brandlock.com -> Reseller 2 MUST fail with ErrDomainConflict on sub.brandlock.com,
	// whereas Reseller 1 (same owner) delegating sub.brandlock.com MUST succeed, and thereafter brandlock.com's
	// cPanel user MUST be blocked from claiming sub.brandlock.com or api.sub.brandlock.com.
	brandAcct, err := svc.CreateAccount(ctx, actorRes1, CreateAccountRequest{
		Username: "brandowner", PrimaryDomain: "brandlock.com", ContactEmail: "owner@brandlock.com",
		Password: "Password!2027", PackageID: rootPkg.ID, NodeID: "node_1",
	})
	if err != nil {
		t.Fatalf("CreateAccount(brandowner, brandlock.com): %v", err)
	}
	if _, err := svc.CreateAccount(ctx, actorRes2, CreateAccountRequest{
		Username: "hijackres2", PrimaryDomain: "sub.brandlock.com", ContactEmail: "bad@brandlock.com",
		Password: "Password!2027", PackageID: rootPkg.ID, NodeID: "node_1",
	}); !errors.Is(err, ErrDomainConflict) {
		t.Fatalf("expected ErrDomainConflict when reseller 2 creates sub.brandlock.com under reseller 1 apex, got %v", err)
	}
	if _, err := svc.CreateAccount(ctx, actorRes1, CreateAccountRequest{
		Username: "subbrand", PrimaryDomain: "sub.brandlock.com", ContactEmail: "sub@brandlock.com",
		Password: "Password!2027", PackageID: rootPkg.ID, NodeID: "node_1",
	}); err != nil {
		t.Fatalf("expected same reseller 1 to delegate sub.brandlock.com into dedicated account, got %v", err)
	}
	actorBrand := Actor{UserID: brandAcct.IdentityUserID, Persona: identity.PersonaEndUser, AccountID: brandAcct.ID}
	brandDoms, err := repo.ListDomainsByAccount(ctx, brandAcct.ID)
	if err != nil || len(brandDoms) != 1 {
		t.Fatalf("expected 1 primary domain for brandAcct, got %+v err=%v", brandDoms, err)
	}
	for _, blocked := range []string{"sub.brandlock.com", "api.sub.brandlock.com"} {
		if _, err := svc.CreateDomain(ctx, actorBrand, brandAcct.ID, CreateDomainRequest{
			Domain: blocked, Kind: DomainKindSubdomain,
			ParentDomainID: &brandDoms[0].ID, DocrootRelpath: "subdomains/blocked", RuntimeType: RuntimeStatic,
		}); !errors.Is(err, ErrDomainConflict) {
			t.Fatalf("expected ErrDomainConflict when brandowner tries to shadow delegated %q, got %v", blocked, err)
		}
	}

	// 6. GetDomainOwner resolves hierarchical subdomain owner with Two-Tier caching,
	// and TerminateAccount evicts cache + releases awit.envaysoft.com for re-provisioning.
	owner, err := svc.GetDomainOwner(ctx, "blog.awit.envaysoft.com")
	if err != nil {
		t.Fatalf("GetDomainOwner(blog.awit.envaysoft.com): %v", err)
	}
	if owner.AccountID != waleed.ID || owner.ETLDPlusOne != "awit.envaysoft.com" {
		t.Fatalf("unexpected GetDomainOwner(blog.awit.envaysoft.com): %+v", owner)
	}
	if err := svc.TerminateAccount(ctx, actorRes1, waleed.ID); err != nil {
		t.Fatalf("TerminateAccount(waleed): %v", err)
	}
	if _, err := svc.GetDomainOwner(ctx, "awit.envaysoft.com"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after TerminateAccount(waleed), got %v", err)
	}
	if _, err := svc.CreateAccount(ctx, actorRes1, CreateAccountRequest{
		Username: "waleed2", PrimaryDomain: "awit.envaysoft.com", ContactEmail: "waleed2@awit.envaysoft.com",
		Password: "Password!2027", PackageID: rootPkg.ID, NodeID: "node_1",
	}); err != nil {
		t.Fatalf("expected re-provisioning awit.envaysoft.com after termination to succeed, got %v", err)
	}
}

func strPtr(s string) *string { return &s }
