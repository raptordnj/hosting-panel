package linux

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	// ErrInvalidLockName indicates a lock identifier failed safe filename validation.
	ErrInvalidLockName = errors.New("invalid lock name")

	lockNameRe = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
)

// FlockManager provides host-level mutual exclusion via Linux kernel flock(2).
type FlockManager struct {
	PollInterval time.Duration
}

// NewFlockManager returns a FlockManager with a short non-blocking poll interval.
func NewFlockManager() *FlockManager {
	return &FlockManager{
		PollInterval: 10 * time.Millisecond,
	}
}

// Lock acquires an exclusive kernel flock(2) on <lockDir>/<name>.lock using
// LOCK_EX | LOCK_NB with context cancellation support. The returned unlock
// function is idempotent and safe to invoke via defer even across panics.
func (m *FlockManager) Lock(ctx context.Context, lockDir, name string) (func() error, error) {
	if err := validateSafePath(lockDir); err != nil {
		return nil, fmt.Errorf("lockDir: %w", err)
	}
	if !lockNameRe.MatchString(name) || strings.Contains(name, "..") {
		return nil, fmt.Errorf("%w: %q", ErrInvalidLockName, name)
	}

	if err := os.MkdirAll(lockDir, 0o750); err != nil {
		return nil, fmt.Errorf("create lock dir: %w", err)
	}

	fileName := name
	if !strings.HasSuffix(fileName, ".lock") {
		fileName += ".lock"
	}
	lockPath := filepath.Join(lockDir, fileName)

	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o640)
	if err != nil {
		return nil, fmt.Errorf("open lock file %s: %w", lockPath, err)
	}

	poll := m.PollInterval
	if poll <= 0 {
		poll = 10 * time.Millisecond
	}

	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			_ = f.Close()
			return nil, fmt.Errorf("flock %s: %w", lockPath, err)
		}

		timer := time.NewTimer(poll)
		select {
		case <-ctx.Done():
			timer.Stop()
			_ = f.Close()
			return nil, fmt.Errorf("acquire lock %s: %w", name, ctx.Err())
		case <-timer.C:
		}
	}

	var once sync.Once
	unlock := func() error {
		var releaseErr error
		once.Do(func() {
			unErr := syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
			closeErr := f.Close()
			releaseErr = errors.Join(unErr, closeErr)
		})
		return releaseErr
	}

	return unlock, nil
}
