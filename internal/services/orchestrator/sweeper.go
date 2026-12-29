package orchestrator

import (
	"context"
	"errors"
	"sync"
	"time"
)

// Sweeper continuously scans for workflows whose lease has expired while RUNNING
// (e.g., after an orchestrator crash), atomically reclaims the lease under this
// healthy orchestrator instance, and resumes or rolls back the workflow cleanly.
type Sweeper struct {
	orch      *Orchestrator
	interval  time.Duration
	batchSize int
	sem       chan struct{}
	wg        sync.WaitGroup
}

func newSweeper(orch *Orchestrator, interval time.Duration, batchSize, maxConcurrent int) *Sweeper {
	if interval <= 0 {
		interval = 5 * time.Second
	}
	if batchSize <= 0 {
		batchSize = 50
	}
	if maxConcurrent <= 0 {
		maxConcurrent = 16
	}
	return &Sweeper{
		orch:      orch,
		interval:  interval,
		batchSize: batchSize,
		sem:       make(chan struct{}, maxConcurrent),
	}
}

// Run executes the crash-recovery sweep loop until ctx is canceled, then waits
// for all in-flight reclaimed workflows to settle before returning.
func (s *Sweeper) Run(ctx context.Context) error {
	_, _ = s.SweepOnce(ctx)

	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			s.wg.Wait()
			return nil
		case <-ticker.C:
			_, _ = s.SweepOnce(ctx)
		}
	}
}

// SweepOnce performs a single scan for expired RUNNING leases, atomically reclaims
// each orphaned workflow, and dispatches idempotent resume or compensating rollback.
func (s *Sweeper) SweepOnce(ctx context.Context) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	now := s.orch.clock.Now()
	expired, err := s.orch.deps.Store.FindExpiredLeases(ctx, now, s.batchSize)
	if err != nil {
		return 0, err
	}

	reclaimedCount := 0
	for _, wf := range expired {
		if ctx.Err() != nil {
			break
		}
		claimedWf, ok, claimErr := s.orch.deps.Store.ClaimLease(
			ctx,
			wf.ID,
			s.orch.cfg.InstanceID,
			s.orch.cfg.LeaseTTL,
			s.orch.clock.Now(),
		)
		if claimErr != nil {
			if errors.Is(claimErr, ErrLeaseConflict) {
				// Another healthy orchestrator won the atomic lease claim.
				continue
			}
			continue
		}
		if !ok {
			continue
		}

		select {
		case s.sem <- struct{}{}:
		case <-ctx.Done():
			return reclaimedCount, ctx.Err()
		}

		reclaimedCount++
		s.wg.Add(1)
		go func(target Workflow) {
			defer func() {
				<-s.sem
				s.wg.Done()
			}()
			_, _ = s.orch.ResumeClaimedWorkflow(ctx, target)
		}(claimedWf)
	}

	return reclaimedCount, nil
}

// Wait blocks until all workflows launched asynchronously by SweepOnce complete.
func (s *Sweeper) Wait() {
	s.wg.Wait()
}
