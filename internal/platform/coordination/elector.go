package coordination

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	// DefaultLeaseTTL is the default durable lease lifetime (<10s for fast failover).
	DefaultLeaseTTL = 5 * time.Second
)

var (
	// ErrLeaseLost is returned when a lease has expired or been superseded by another leader.
	ErrLeaseLost = errors.New("coordination: lease lost or expired")
	// ErrNilExecutor is returned when NewElector receives a nil database executor.
	ErrNilExecutor = errors.New("coordination: query executor must not be nil")
	// ErrEmptyLeaseName is returned when Config.LeaseName is empty.
	ErrEmptyLeaseName = errors.New("coordination: lease name must not be empty")
	// ErrInvalidTiming is returned when RenewInterval >= LeaseTTL.
	ErrInvalidTiming = errors.New("coordination: renew interval must be less than lease TTL")
)

// QueryExecutor is the minimal PostgreSQL interface required by Elector
// (satisfied by *pgxpool.Pool, *pgx.Conn, and pgx.Tx).
type QueryExecutor interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// Lease represents an acquired durable leader lease carrying a monotonically
// increasing fencing token to protect downstream state against stale leaders.
type Lease struct {
	LeaseName    string
	HolderID     string
	FencingToken int64
	ExpiresAt    time.Time
	UpdatedAt    time.Time
}

// Config configures a PostgreSQL-backed Elector.
type Config struct {
	LeaseName     string
	HolderID      string
	LeaseTTL      time.Duration
	RenewInterval time.Duration
	RetryInterval time.Duration
	Clock         Clock
	OnError       func(error)
}

// Elector provides durable PostgreSQL-backed leader election over core_leader_leases
// with monotonically increasing fencing tokens.
type Elector struct {
	db            QueryExecutor
	leaseName     string
	holderID      string
	leaseTTL      time.Duration
	renewInterval time.Duration
	retryInterval time.Duration
	clock         Clock
	onError       func(error)

	mu          sync.RWMutex
	active      bool
	activeLease Lease
}

// NewElector constructs a PostgreSQL-backed Elector.
func NewElector(db QueryExecutor, cfg Config) (*Elector, error) {
	if db == nil {
		return nil, ErrNilExecutor
	}
	leaseName := strings.TrimSpace(cfg.LeaseName)
	if leaseName == "" {
		return nil, ErrEmptyLeaseName
	}

	holderID := strings.TrimSpace(cfg.HolderID)
	if holderID == "" {
		generated, err := generateHolderID()
		if err != nil {
			return nil, fmt.Errorf("coordination: generate holder id: %w", err)
		}
		holderID = generated
	}

	ttl := cfg.LeaseTTL
	if ttl <= 0 {
		ttl = DefaultLeaseTTL
	}

	renewInterval := cfg.RenewInterval
	if renewInterval <= 0 {
		renewInterval = ttl / 3
		if renewInterval <= 0 {
			renewInterval = time.Millisecond
		}
	}
	if renewInterval >= ttl {
		return nil, fmt.Errorf("%w (renew=%s, ttl=%s)", ErrInvalidTiming, renewInterval, ttl)
	}

	retryInterval := cfg.RetryInterval
	if retryInterval <= 0 {
		retryInterval = renewInterval
	}

	clk := cfg.Clock
	if clk == nil {
		clk = SystemClock{}
	}

	return &Elector{
		db:            db,
		leaseName:     leaseName,
		holderID:      holderID,
		leaseTTL:      ttl,
		renewInterval: renewInterval,
		retryInterval: retryInterval,
		clock:         clk,
		onError:       cfg.OnError,
	}, nil
}

// LeaseName returns the configured lease name.
func (e *Elector) LeaseName() string {
	return e.leaseName
}

// HolderID returns the unique identifier for this contender.
func (e *Elector) HolderID() string {
	return e.holderID
}

// IsLeader reports whether RunAsLeader currently holds an active lease.
func (e *Elector) IsLeader() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.active && e.clock.Now().UTC().Before(e.activeLease.ExpiresAt)
}

// CurrentLease returns the locally held active lease if RunAsLeader currently holds leadership.
func (e *Elector) CurrentLease() (Lease, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if !e.active || !e.clock.Now().UTC().Before(e.activeLease.ExpiresAt) {
		return Lease{}, false
	}
	return e.activeLease, true
}

// TryAcquire atomically acquires or takes over the lease if it does not exist,
// has expired (expires_at <= now), or is already held by this holder_id.
// Every acquisition/takeover atomically increments fencing_token.
func (e *Elector) TryAcquire(ctx context.Context) (Lease, bool, error) {
	now := e.clock.Now().UTC()
	expiresAt := now.Add(e.leaseTTL)

	const q = `
		INSERT INTO core_leader_leases (lease_name, holder_id, fencing_token, expires_at, updated_at)
		VALUES ($1, $2, 1, $3, $4)
		ON CONFLICT (lease_name) DO UPDATE
		SET holder_id     = EXCLUDED.holder_id,
		    fencing_token = core_leader_leases.fencing_token + 1,
		    expires_at    = EXCLUDED.expires_at,
		    updated_at    = EXCLUDED.updated_at
		WHERE core_leader_leases.expires_at <= EXCLUDED.updated_at
		   OR core_leader_leases.holder_id = EXCLUDED.holder_id
		RETURNING lease_name, holder_id, fencing_token, expires_at, updated_at
	`

	var lease Lease
	err := e.db.QueryRow(ctx, q, e.leaseName, e.holderID, expiresAt, now).Scan(
		&lease.LeaseName,
		&lease.HolderID,
		&lease.FencingToken,
		&lease.ExpiresAt,
		&lease.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Lease{}, false, nil
		}
		return Lease{}, false, fmt.Errorf("coordination: try acquire %q: %w", e.leaseName, err)
	}
	return lease, true, nil
}

// Renew extends an active lease while preserving its fencing_token.
// Returns ErrLeaseLost if the lease has expired or been taken over by another holder.
func (e *Elector) Renew(ctx context.Context, lease Lease) (Lease, error) {
	if lease.LeaseName == "" {
		lease.LeaseName = e.leaseName
	}
	if lease.LeaseName != e.leaseName || lease.HolderID != e.holderID || lease.FencingToken < 1 {
		return Lease{}, ErrLeaseLost
	}

	now := e.clock.Now().UTC()
	expiresAt := now.Add(e.leaseTTL)

	const q = `
		UPDATE core_leader_leases
		SET expires_at = $4,
		    updated_at = $5
		WHERE lease_name = $1
		  AND holder_id = $2
		  AND fencing_token = $3
		  AND expires_at > $5
		RETURNING lease_name, holder_id, fencing_token, expires_at, updated_at
	`

	var renewed Lease
	err := e.db.QueryRow(ctx, q, lease.LeaseName, lease.HolderID, lease.FencingToken, expiresAt, now).Scan(
		&renewed.LeaseName,
		&renewed.HolderID,
		&renewed.FencingToken,
		&renewed.ExpiresAt,
		&renewed.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Lease{}, ErrLeaseLost
		}
		return Lease{}, fmt.Errorf("coordination: renew %q: %w", lease.LeaseName, err)
	}
	return renewed, nil
}

// Release immediately expires the currently held lease without deleting the row so
// subsequent acquisitions continue strictly monotonically incrementing fencing_token.
// Returns ErrLeaseLost if this lease is no longer active or no longer owned.
func (e *Elector) Release(ctx context.Context, lease Lease) error {
	if lease.LeaseName == "" {
		lease.LeaseName = e.leaseName
	}
	if lease.LeaseName != e.leaseName || lease.HolderID != e.holderID || lease.FencingToken < 1 {
		return ErrLeaseLost
	}

	now := e.clock.Now().UTC()

	const q = `
		UPDATE core_leader_leases
		SET expires_at = $4,
		    updated_at = $4
		WHERE lease_name = $1
		  AND holder_id = $2
		  AND fencing_token = $3
		  AND expires_at > $4
	`

	tag, err := e.db.Exec(ctx, q, lease.LeaseName, lease.HolderID, lease.FencingToken, now)
	if err != nil {
		return fmt.Errorf("coordination: release %q: %w", lease.LeaseName, err)
	}
	if tag.RowsAffected() == 0 {
		return ErrLeaseLost
	}
	return nil
}

// Inspect returns the current stored lease record from PostgreSQL, if any exists.
func (e *Elector) Inspect(ctx context.Context) (Lease, bool, error) {
	const q = `
		SELECT lease_name, holder_id, fencing_token, expires_at, updated_at
		FROM core_leader_leases
		WHERE lease_name = $1
	`
	var lease Lease
	err := e.db.QueryRow(ctx, q, e.leaseName).Scan(
		&lease.LeaseName,
		&lease.HolderID,
		&lease.FencingToken,
		&lease.ExpiresAt,
		&lease.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Lease{}, false, nil
		}
		return Lease{}, false, fmt.Errorf("coordination: inspect %q: %w", e.leaseName, err)
	}
	return lease, true, nil
}

// RunAsLeader continuously contends for the lease and invokes onElected(leaderCtx, lease)
// exclusively while holding a valid lease. If the lease is lost or fails to renew before
// expiration, leaderCtx is cancelled immediately, RunAsLeader waits for onElected to unwind,
// and then resumes contending for leadership until parent ctx is cancelled.
// If onElected returns while this node still holds a valid lease (without ctx cancellation),
// RunAsLeader releases the lease cleanly and returns onElected's error.
func (e *Elector) RunAsLeader(ctx context.Context, onElected func(ctx context.Context, lease Lease) error) error {
	if onElected == nil {
		return errors.New("coordination: onElected callback must not be nil")
	}

	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		lease, acquired, err := e.TryAcquire(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			e.reportError(err)
			if !e.sleep(ctx, e.retryInterval) {
				return ctx.Err()
			}
			continue
		}
		if !acquired {
			if !e.sleep(ctx, e.retryInterval) {
				return ctx.Err()
			}
			continue
		}

		lostLease, callbackErr := e.leadSession(ctx, lease, onElected)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !lostLease {
			return callbackErr
		}
		if !e.sleep(ctx, e.retryInterval) {
			return ctx.Err()
		}
	}
}

func (e *Elector) leadSession(
	ctx context.Context,
	lease Lease,
	onElected func(ctx context.Context, lease Lease) error,
) (lostLease bool, callbackErr error) {
	e.setActiveLease(lease)
	defer e.clearActiveLease()

	leaderCtx, cancelLeader := context.WithCancel(ctx)
	defer cancelLeader()

	callbackDone := make(chan error, 1)
	go func() {
		callbackDone <- onElected(leaderCtx, lease)
	}()

	callbackFinished := false
	nextWait := e.renewInterval

	for !callbackFinished {
		now := e.clock.Now().UTC()
		untilExpiry := lease.ExpiresAt.Sub(now)
		if untilExpiry <= 0 {
			lostLease = true
			e.clearActiveLease()
			cancelLeader()
			callbackErr = <-callbackDone
			callbackFinished = true
			break
		}

		waitDur := nextWait
		if untilExpiry < waitDur {
			waitDur = untilExpiry
		}

		select {
		case <-ctx.Done():
			e.clearActiveLease()
			cancelLeader()
			callbackErr = <-callbackDone
			callbackFinished = true
		case callbackErr = <-callbackDone:
			e.clearActiveLease()
			callbackFinished = true
		case <-e.clock.After(waitDur):
			remaining := lease.ExpiresAt.Sub(e.clock.Now().UTC())
			if remaining <= 0 {
				lostLease = true
				e.clearActiveLease()
				cancelLeader()
				callbackErr = <-callbackDone
				callbackFinished = true
				break
			}
			renewCtx, renewCancel := context.WithTimeout(leaderCtx, remaining)
			renewed, err := e.Renew(renewCtx, lease)
			renewCancel()
			if err != nil {
				if ctx.Err() != nil {
					e.clearActiveLease()
					cancelLeader()
					callbackErr = <-callbackDone
					callbackFinished = true
					break
				}
				if errors.Is(err, ErrLeaseLost) || !e.clock.Now().UTC().Before(lease.ExpiresAt) {
					lostLease = true
					e.clearActiveLease()
					cancelLeader()
					callbackErr = <-callbackDone
					callbackFinished = true
					break
				}
				// Transient DB failure while lease still has remaining TTL: report and retry sooner.
				e.reportError(err)
				nextWait = e.renewInterval / 2
				if nextWait <= 0 {
					nextWait = time.Millisecond
				}
				continue
			}
			lease = renewed
			nextWait = e.renewInterval
			e.setActiveLease(lease)
		}
	}

	cancelLeader()
	if !lostLease {
		relCtx, relCancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		_ = e.Release(relCtx, lease)
		relCancel()
	}
	return lostLease, callbackErr
}

func (e *Elector) setActiveLease(lease Lease) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.active = true
	e.activeLease = lease
}

func (e *Elector) clearActiveLease() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.active = false
	e.activeLease = Lease{}
}

func (e *Elector) sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-e.clock.After(d):
		return true
	}
}

func (e *Elector) reportError(err error) {
	if e.onError != nil && err != nil {
		e.onError(err)
	}
}

func generateHolderID() (string, error) {
	host, _ := os.Hostname()
	host = strings.TrimSpace(host)
	if host == "" {
		host = "node"
	}
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return host + "-" + hex.EncodeToString(buf[:]), nil
}
