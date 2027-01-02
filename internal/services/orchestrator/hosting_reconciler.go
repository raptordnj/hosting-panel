package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/hosting"
	"github.com/hosting-panel/hosting-panel/internal/platform/coordination"
	"github.com/hosting-panel/hosting-panel/internal/platform/outbox"
	"github.com/hosting-panel/hosting-panel/internal/platform/queue"
)

const (
	DefaultHostingBandwidthInterval    = 5 * time.Minute
	DefaultHostingEventsGroup          = "orchestrator-hosting-v1"
	DefaultHostingEventsDLQStream      = "panel:events:dlq:v1"
	DefaultHostingLeaderLeaseName      = "orchestrator:hosting:bandwidth"
	DefaultHostingEventsClaimMinIdle   = 30 * time.Second
	DefaultHostingEventsClaimInterval  = 10 * time.Second
	DefaultHostingEventsMaxDeliveries  = 5
)

// HostingReconcilerStore is the narrow persistence boundary required by HostingReconciler
// (satisfied by *hostingrepo.PostgresRepository).
type HostingReconcilerStore interface {
	GetReseller(ctx context.Context, id string) (hosting.Reseller, error)
	GetPackage(ctx context.Context, id string) (hosting.Package, error)
	GetAccount(ctx context.Context, id string) (hosting.Account, error)
	ListAccounts(ctx context.Context, filter hosting.AccountFilter) ([]hosting.Account, error)
	ListAccountsByPackage(ctx context.Context, packageID string) ([]hosting.Account, error)
	UpdateAccount(ctx context.Context, acct hosting.Account) error
	ListDomainsByAccount(ctx context.Context, accountID string) ([]hosting.Domain, error)
	GetAccountUsage(ctx context.Context, accountID string) (hosting.AccountUsage, error)
	UpsertAccountUsage(ctx context.Context, u hosting.AccountUsage) error
}

// HostingLeaderRunner executes background bandwidth sweeps exclusively while holding
// a durable leader lease (satisfied by *coordination.Elector).
type HostingLeaderRunner interface {
	RunAsLeader(ctx context.Context, onElected func(ctx context.Context, lease coordination.Lease) error) error
}

// HostingReconcilerConfig configures async hosting.package.updated fan-out and
// leader-elected 5-minute bandwidth auto-suspension + 1st-of-month UTC reset.
type HostingReconcilerConfig struct {
	Store             HostingReconcilerStore
	Dialer            AgentDialer
	Invalidator       CacheInvalidator
	Queue             queue.DurableQueue
	Elector           HostingLeaderRunner
	EventsStream      string
	DLQStream         string
	ConsumerGroup     string
	ConsumerName      string
	ClaimMinIdle      time.Duration
	ClaimInterval     time.Duration
	MaxDeliveries     int
	BandwidthInterval time.Duration
	Clock             func() time.Time
	RevokeSessions    func(ctx context.Context, userID string) error
	Logger            *slog.Logger
}

// HostingReconciler reconciles package limit updates asynchronously to node-agents
// and runs the leader-elected 5-minute bandwidth accounting, 509 auto-suspension,
// and 1st-of-month UTC reset worker.
type HostingReconciler struct {
	store             HostingReconcilerStore
	dialer            AgentDialer
	invalidator       CacheInvalidator
	queue             queue.DurableQueue
	elector           HostingLeaderRunner
	eventsStream      string
	dlqStream         string
	consumerGroup     string
	consumerName      string
	claimMinIdle      time.Duration
	claimInterval     time.Duration
	maxDeliveries     int
	bandwidthInterval time.Duration
	now               func() time.Time
	revokeSessions    func(ctx context.Context, userID string) error
	logger            *slog.Logger

	deliveries map[string]int
}

// NewHostingReconciler constructs a validated HostingReconciler.
func NewHostingReconciler(cfg HostingReconcilerConfig) (*HostingReconciler, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("%w: hosting reconciler store is required", ErrValidation)
	}
	if cfg.Dialer == nil {
		return nil, fmt.Errorf("%w: hosting reconciler agent dialer is required", ErrValidation)
	}
	stream := strings.TrimSpace(cfg.EventsStream)
	if stream == "" {
		stream = outbox.DefaultStream
	}
	dlqStream := strings.TrimSpace(cfg.DLQStream)
	if dlqStream == "" {
		dlqStream = DefaultHostingEventsDLQStream
	}
	group := strings.TrimSpace(cfg.ConsumerGroup)
	if group == "" {
		group = DefaultHostingEventsGroup
	}
	consumer := strings.TrimSpace(cfg.ConsumerName)
	if consumer == "" {
		consumer = "orchestrator-hosting"
	}
	claimMinIdle := cfg.ClaimMinIdle
	if claimMinIdle <= 0 {
		claimMinIdle = DefaultHostingEventsClaimMinIdle
	}
	claimInterval := cfg.ClaimInterval
	if claimInterval <= 0 {
		claimInterval = DefaultHostingEventsClaimInterval
	}
	maxDeliveries := cfg.MaxDeliveries
	if maxDeliveries <= 0 {
		maxDeliveries = DefaultHostingEventsMaxDeliveries
	}
	interval := cfg.BandwidthInterval
	if interval <= 0 {
		interval = DefaultHostingBandwidthInterval
	}
	clk := cfg.Clock
	if clk == nil {
		clk = func() time.Time { return time.Now().UTC() }
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	return &HostingReconciler{
		store:             cfg.Store,
		dialer:            cfg.Dialer,
		invalidator:       cfg.Invalidator,
		queue:             cfg.Queue,
		elector:           cfg.Elector,
		eventsStream:      stream,
		dlqStream:         dlqStream,
		consumerGroup:     group,
		consumerName:      consumer,
		claimMinIdle:      claimMinIdle,
		claimInterval:     claimInterval,
		maxDeliveries:     maxDeliveries,
		bandwidthInterval: interval,
		now:               clk,
		revokeSessions:    cfg.RevokeSessions,
		logger:            logger,
		deliveries:        make(map[string]int),
	}, nil
}

// Run starts both the outbox events stream consumer (for hosting.package.updated)
// and the leader-elected 5-minute bandwidth worker until ctx is canceled.
func (r *HostingReconciler) Run(ctx context.Context) error {
	errCh := make(chan error, 2)
	workers := 0

	if r.queue != nil {
		workers++
		go func() {
			errCh <- r.runEventsConsumer(ctx)
		}()
	}

	if r.elector != nil {
		workers++
		go func() {
			errCh <- r.elector.RunAsLeader(ctx, func(leaderCtx context.Context, _ coordination.Lease) error {
				return r.runBandwidthLoop(leaderCtx)
			})
		}()
	}

	if workers == 0 {
		<-ctx.Done()
		return nil
	}

	var errs []error
	for i := 0; i < workers; i++ {
		if err := <-errCh; err != nil && !errors.Is(err, context.Canceled) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (r *HostingReconciler) runEventsConsumer(ctx context.Context) error {
	if err := r.queue.EnsureGroup(ctx, r.eventsStream, r.consumerGroup); err != nil {
		return fmt.Errorf("hosting reconciler ensure group: %w", err)
	}

	// Startup recovery pass for any orphaned/failed PEL entries.
	if err := r.reclaimPendingEvents(ctx); err != nil && ctx.Err() == nil {
		r.logger.Warn("hosting reconciler initial AutoClaim failed", "error", err)
	}

	claimTicker := time.NewTicker(r.claimInterval)
	defer claimTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-claimTicker.C:
			if err := r.reclaimPendingEvents(ctx); err != nil && ctx.Err() == nil {
				r.logger.Warn("hosting reconciler periodic AutoClaim failed", "error", err)
			}
		default:
		}

		msgs, err := r.queue.ReadGroup(ctx, r.eventsStream, r.consumerGroup, r.consumerName, 16, 250*time.Millisecond)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			r.logger.Warn("hosting reconciler stream read failed", "error", err)
			if sleepErr := Sleep(ctx, 250*time.Millisecond); sleepErr != nil {
				return nil
			}
			continue
		}
		for _, msg := range msgs {
			if ctx.Err() != nil {
				return nil
			}
			r.processEventMessage(ctx, msg)
		}
	}
}

func (r *HostingReconciler) reclaimPendingEvents(ctx context.Context) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	msgs, err := r.queue.AutoClaim(ctx, r.eventsStream, r.consumerGroup, r.consumerName, r.claimMinIdle, 16)
	if err != nil {
		return err
	}
	for _, msg := range msgs {
		if ctx.Err() != nil {
			return nil
		}
		r.processEventMessage(ctx, msg)
	}
	return nil
}

func (r *HostingReconciler) processEventMessage(ctx context.Context, msg queue.Message) {
	var env outbox.Envelope
	if uerr := json.Unmarshal(msg.Payload, &env); uerr != nil {
		// Poison or non-envelope message on shared events stream; move to DLQ and ack.
		r.dlqAndAckEvent(ctx, msg, fmt.Sprintf("unmarshal outbox envelope: %v", uerr))
		return
	}
	if env.EventName != hosting.EventPackageUpdated {
		r.ackEvent(ctx, msg.ID)
		return
	}

	r.deliveries[msg.ID]++
	if herr := r.HandleOutboxEnvelope(ctx, env); herr != nil {
		if ctx.Err() != nil {
			return
		}
		attempts := r.deliveries[msg.ID]
		r.logger.Warn("hosting package update fan-out failed",
			"msg_id", msg.ID,
			"event_id", env.ID,
			"attempt", attempts,
			"max_deliveries", r.maxDeliveries,
			"error", herr,
		)
		if attempts >= r.maxDeliveries {
			r.dlqAndAckEvent(ctx, msg, fmt.Sprintf("hosting package update failed after %d deliveries: %v", attempts, herr))
		}
		return
	}
	r.ackEvent(ctx, msg.ID)
}

func (r *HostingReconciler) ackEvent(ctx context.Context, msgID string) {
	ackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := r.queue.Ack(ackCtx, r.eventsStream, r.consumerGroup, msgID); err != nil {
		r.logger.Warn("hosting reconciler XACK failed", "msg_id", msgID, "error", err)
		return
	}
	delete(r.deliveries, msgID)
}

func (r *HostingReconciler) dlqAndAckEvent(ctx context.Context, msg queue.Message, reason string) {
	if ctx.Err() != nil {
		return
	}
	opCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, err := r.queue.MoveToDLQ(opCtx, r.dlqStream, msg.ID, msg.Payload, reason); err != nil {
		r.logger.Error("hosting reconciler MoveToDLQ failed", "msg_id", msg.ID, "error", err)
		return
	}
	r.ackEvent(opCtx, msg.ID)
}

func (r *HostingReconciler) runBandwidthLoop(ctx context.Context) error {
	if err := r.RunBandwidthCycle(ctx); err != nil && ctx.Err() == nil {
		r.logger.Warn("hosting bandwidth cycle failed", "error", err)
	}
	ticker := time.NewTicker(r.bandwidthInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := r.RunBandwidthCycle(ctx); err != nil && ctx.Err() == nil {
				r.logger.Warn("hosting bandwidth cycle failed", "error", err)
			}
		}
	}
}

// HandleOutboxEnvelope processes hosting.package.updated outbox events by fanning out
// UpdateHostingUserLimits gRPC calls to every non-terminating account using that package.
func (r *HostingReconciler) HandleOutboxEnvelope(ctx context.Context, env outbox.Envelope) error {
	if env.EventName != hosting.EventPackageUpdated {
		return nil
	}
	var evt hosting.PackageUpdatedEvent
	if err := json.Unmarshal(env.Payload, &evt); err != nil {
		return fmt.Errorf("hosting reconciler decode PackageUpdatedEvent: %w", err)
	}

	var accounts []hosting.Account
	if len(evt.AffectedAccountIDs) > 0 {
		for _, id := range evt.AffectedAccountIDs {
			acct, err := r.store.GetAccount(ctx, id)
			if err != nil {
				if errors.Is(err, hosting.ErrNotFound) {
					continue
				}
				return err
			}
			accounts = append(accounts, acct)
		}
	} else if strings.TrimSpace(evt.PackageID) != "" {
		var err error
		accounts, err = r.store.ListAccountsByPackage(ctx, evt.PackageID)
		if err != nil {
			return err
		}
	}

	var errs []error
	for _, acct := range accounts {
		if acct.Status == hosting.AccountStatusTerminating {
			continue
		}
		if err := r.pushAccountLimits(ctx, acct, evt.Limits); err != nil {
			errs = append(errs, fmt.Errorf("account %s (%s): %w", acct.ID, acct.Username, err))
		}
	}
	return errors.Join(errs...)
}

func (r *HostingReconciler) pushAccountLimits(ctx context.Context, acct hosting.Account, limits hosting.PackageLimits) error {
	sliceLimits := &agentv1.HostingSliceLimits{
		CpuMillicores: int32(limits.CPUMillicores),
		MemoryMb:      int64(limits.MemoryMB),
		IoMbps:        int32(limits.IOMbps),
		MaxProcesses:  int32(limits.MaxProcesses),
	}
	if acct.OwnerResellerID != nil && strings.TrimSpace(*acct.OwnerResellerID) != "" {
		if res, err := r.store.GetReseller(ctx, *acct.OwnerResellerID); err == nil {
			sliceLimits.ResellerUsername = res.Username
			sliceLimits.ResellerCpuMillicores = int32(res.CPUMillicores)
			sliceLimits.ResellerMemoryMb = res.MemoryMB
		}
	}

	var phpVersions []string
	if doms, err := r.store.ListDomainsByAccount(ctx, acct.ID); err == nil {
		seen := map[string]struct{}{}
		for _, d := range doms {
			if d.RuntimeType == hosting.RuntimePHP && strings.TrimSpace(d.RuntimeVersion) != "" {
				v := strings.TrimSpace(d.RuntimeVersion)
				if _, ok := seen[v]; !ok {
					seen[v] = struct{}{}
					phpVersions = append(phpVersions, v)
				}
			}
		}
		sort.Strings(phpVersions)
	}

	shellAccess := agentv1.HostingShellAccess_HOSTING_SHELL_ACCESS_DISABLED
	if limits.ShellAccess == hosting.ShellAccessJailedShell {
		shellAccess = agentv1.HostingShellAccess_HOSTING_SHELL_ACCESS_JAILED_SHELL
	}

	client, closeConn, err := r.dialer.Dial(ctx, acct.NodeID)
	if err != nil {
		return err
	}
	defer func() { _ = closeConn() }()

	_, err = client.UpdateHostingUserLimits(ctx, &agentv1.UpdateHostingUserLimitsRequest{
		AccountId:   acct.ID,
		Username:    acct.Username,
		Uid:         int32(acct.LinuxUID),
		SliceLimits: sliceLimits,
		QuotaLimits: &agentv1.HostingQuotaLimits{
			DiskQuotaBytes: limits.DiskQuotaMB * (1 << 20),
			MaxInodes:      limits.MaxInodes,
		},
		ShellAccess: shellAccess,
		PhpVersions: phpVersions,
	})
	return err
}

// RunBandwidthCycle executes one complete leader-elected pass:
//  1. 1st-of-month UTC reset: unsuspends ONLY accounts suspended with suspended_by='bandwidth_limit'
//     whose usage month (or suspension month) precedes currentMonth, leaving 'reseller', 'root',
//     and 'root_reseller_cascade' suspensions strictly intact.
//  2. Per-node usage polling via MeasureHostingUsage, persisting hosting_account_usage and
//     auto-suspending over-limit active accounts with suspended_by='bandwidth_limit' & 509 template.
func (r *HostingReconciler) RunBandwidthCycle(ctx context.Context) error {
	now := r.now().UTC()
	currentMonth := now.Format("2006-01")

	allAccounts, err := r.store.ListAccounts(ctx, hosting.AccountFilter{})
	if err != nil {
		return fmt.Errorf("hosting reconciler list accounts: %w", err)
	}

	var errs []error

	// Step 1: Monthly UTC bandwidth auto-unsuspend pass (strictly bandwidth_limit only).
	for i := range allAccounts {
		acct := allAccounts[i]
		if acct.Status != hosting.AccountStatusSuspended || acct.SuspendedBy != hosting.SuspendedByBandwidthLimit {
			continue
		}
		usage, uerr := r.store.GetAccountUsage(ctx, acct.ID)
		if uerr != nil && !errors.Is(uerr, hosting.ErrNotFound) {
			errs = append(errs, uerr)
			continue
		}
		priorMonth := (usage.BandwidthMonth != "" && usage.BandwidthMonth != currentMonth) ||
			(acct.SuspendedAt != nil && acct.SuspendedAt.UTC().Format("2006-01") != currentMonth)
		if !priorMonth {
			continue
		}

		tr, terr := hosting.EvaluateAccountSuspensionTransition(acct.Status, acct.SuspendedBy, hosting.SuspendActionMonthlyBandwidthReset)
		if terr != nil || !tr.Changed {
			continue
		}

		// Apply node-agent unsuspend BEFORE mutating PostgreSQL so transient node-agent
		// failures leave DB state intact and retry cleanly on the next cycle.
		if err := r.applyNodeSuspendState(ctx, acct, false, agentv1.HostingSuspendTemplateKind_HOSTING_SUSPEND_TEMPLATE_KIND_UNSPECIFIED, ""); err != nil {
			errs = append(errs, fmt.Errorf("node unsuspend %s: %w", acct.Username, err))
			continue
		}

		acct.Status = tr.NextStatus
		acct.SuspendedBy = tr.NextSuspendedBy
		acct.SuspendReason = ""
		acct.SuspendedAt = nil
		acct.UpdatedAt = now
		if err := r.store.UpdateAccount(ctx, acct); err != nil {
			errs = append(errs, fmt.Errorf("unsuspend bandwidth account %s: %w", acct.ID, err))
			continue
		}
		usage.AccountID = acct.ID
		usage.BandwidthMonth = currentMonth
		usage.BandwidthBytes = 0
		usage.MeasuredAt = now
		_ = r.store.UpsertAccountUsage(ctx, usage)

		if r.invalidator != nil {
			_ = r.invalidator.Evict(ctx, []string{hosting.AccountGateCacheKey(acct.ID)}, []string{hosting.AccountTag(acct.ID)})
		}
		allAccounts[i] = acct
	}

	// Step 2: Group non-terminating accounts by NodeID and poll MeasureHostingUsage per node.
	byNode := make(map[string][]hosting.Account)
	acctByID := make(map[string]hosting.Account, len(allAccounts))
	acctByUsername := make(map[string]hosting.Account, len(allAccounts))
	for _, a := range allAccounts {
		if a.Status == hosting.AccountStatusTerminating || strings.TrimSpace(a.NodeID) == "" {
			continue
		}
		byNode[a.NodeID] = append(byNode[a.NodeID], a)
		acctByID[a.ID] = a
		acctByUsername[a.Username] = a
	}

	nodeIDs := make([]string, 0, len(byNode))
	for nid := range byNode {
		nodeIDs = append(nodeIDs, nid)
	}
	sort.Strings(nodeIDs)

	for _, nodeID := range nodeIDs {
		nodeAccounts := byNode[nodeID]
		usernames := make([]string, 0, len(nodeAccounts))
		for _, a := range nodeAccounts {
			usernames = append(usernames, a.Username)
		}

		client, closeConn, err := r.dialer.Dial(ctx, nodeID)
		if err != nil {
			errs = append(errs, fmt.Errorf("dial node %s: %w", nodeID, err))
			continue
		}
		resp, merr := client.MeasureHostingUsage(ctx, &agentv1.MeasureHostingUsageRequest{
			Usernames:        usernames,
			BandwidthMonth:   currentMonth,
			IncludeDatabases: true,
			IncludeBackups:   true,
			IncludeBandwidth: true,
		})
		_ = closeConn()
		if merr != nil {
			errs = append(errs, fmt.Errorf("measure hosting usage on %s: %w", nodeID, merr))
			continue
		}

		for _, rep := range resp.GetReports() {
			acct, ok := acctByID[rep.GetAccountId()]
			if !ok {
				acct, ok = acctByUsername[rep.GetUsername()]
			}
			if !ok {
				continue
			}

			pkg, perr := r.store.GetPackage(ctx, acct.PackageID)
			if perr != nil {
				errs = append(errs, fmt.Errorf("load package %s for %s: %w", acct.PackageID, acct.ID, perr))
				continue
			}

			totalDiskBytes := rep.GetFsDiskBytes() + rep.GetDbDiskBytes() + rep.GetBackupDiskBytes()
			overDisk := pkg.DiskQuotaMB > 0 && totalDiskBytes > pkg.DiskQuotaMB*(1<<20)
			bwMonth := strings.TrimSpace(rep.GetBandwidthMonth())
			if bwMonth == "" {
				bwMonth = currentMonth
			}

			usage := hosting.AccountUsage{
				AccountID:       acct.ID,
				FSDiskBytes:     rep.GetFsDiskBytes(),
				DBDiskBytes:     rep.GetDbDiskBytes(),
				BackupDiskBytes: rep.GetBackupDiskBytes(),
				InodesUsed:      rep.GetInodesUsed(),
				BandwidthMonth:  bwMonth,
				BandwidthBytes:  rep.GetBandwidthBytes(),
				OverDiskQuota:   overDisk,
				MeasuredAt:      now,
			}
			if err := r.store.UpsertAccountUsage(ctx, usage); err != nil {
				errs = append(errs, fmt.Errorf("upsert usage %s: %w", acct.ID, err))
				continue
			}

			// Bandwidth auto-suspension check (only transitions active -> suspended/bandwidth_limit).
			if pkg.BandwidthQuotaMB > 0 && usage.BandwidthBytes > pkg.BandwidthQuotaMB*(1<<20) {
				tr, terr := hosting.EvaluateAccountSuspensionTransition(acct.Status, acct.SuspendedBy, hosting.SuspendActionBandwidthExceeded)
				if terr != nil || !tr.Changed {
					continue
				}
				reason := fmt.Sprintf("Monthly bandwidth limit exceeded (%d / %d MiB)", hosting.BytesToMBCeil(usage.BandwidthBytes), pkg.BandwidthQuotaMB)
				// Apply node-agent 509 suspension BEFORE mutating PostgreSQL so transient
				// node-agent errors do not leave DB suspended while host vhosts stay active.
				if err := r.applyNodeSuspendState(ctx, acct, true, agentv1.HostingSuspendTemplateKind_HOSTING_SUSPEND_TEMPLATE_KIND_BANDWIDTH_EXCEEDED_509, reason); err != nil {
					errs = append(errs, fmt.Errorf("node suspend 509 %s: %w", acct.Username, err))
					continue
				}
				acct.Status = tr.NextStatus
				acct.SuspendedBy = tr.NextSuspendedBy
				acct.SuspendReason = reason
				ts := now
				acct.SuspendedAt = &ts
				acct.UpdatedAt = now
				if err := r.store.UpdateAccount(ctx, acct); err != nil {
					errs = append(errs, fmt.Errorf("auto-suspend bandwidth account %s: %w", acct.ID, err))
					continue
				}
				if r.revokeSessions != nil && acct.IdentityUserID != "" {
					_ = r.revokeSessions(ctx, acct.IdentityUserID)
				}
				if r.invalidator != nil {
					_ = r.invalidator.Evict(ctx, []string{hosting.AccountGateCacheKey(acct.ID)}, []string{hosting.AccountTag(acct.ID)})
				}
			}
		}
	}

	return errors.Join(errs...)
}

func (r *HostingReconciler) applyNodeSuspendState(
	ctx context.Context,
	acct hosting.Account,
	suspended bool,
	templateKind agentv1.HostingSuspendTemplateKind,
	reason string,
) error {
	var domainNames []string
	if doms, err := r.store.ListDomainsByAccount(ctx, acct.ID); err == nil {
		for _, d := range doms {
			domainNames = append(domainNames, d.Domain)
		}
	}
	if len(domainNames) == 0 && acct.PrimaryDomain != "" {
		domainNames = []string{acct.PrimaryDomain}
	}

	branding := &agentv1.HostingSuspendBranding{Reason: reason}
	if acct.OwnerResellerID != nil && strings.TrimSpace(*acct.OwnerResellerID) != "" {
		if res, err := r.store.GetReseller(ctx, *acct.OwnerResellerID); err == nil {
			branding.CompanyName = res.Branding.CompanyName
			if branding.CompanyName == "" {
				branding.CompanyName = res.CompanyName
			}
			branding.SupportUrl = res.Branding.SupportURL
			branding.LogoUrl = res.Branding.LogoURL
		}
	}

	client, closeConn, err := r.dialer.Dial(ctx, acct.NodeID)
	if err != nil {
		return err
	}
	defer func() { _ = closeConn() }()

	_, err = client.SetHostingUserSuspended(ctx, &agentv1.SetHostingUserSuspendedRequest{
		AccountId:       acct.ID,
		Username:        acct.Username,
		Uid:             int32(acct.LinuxUID),
		Suspended:       suspended,
		TemplateKind:    templateKind,
		Domains:         domainNames,
		Branding:        branding,
		LockShellAndFtp: suspended,
	})
	return err
}
