package coordination

import (
	"sort"
	"sync"
	"time"
)

// Clock supplies current UTC wall-clock time and delay channels so lease TTLs,
// renewals, and failover loops can be tested deterministically without real sleeps.
type Clock interface {
	Now() time.Time
	After(d time.Duration) <-chan time.Time
}

// SystemClock implements Clock using the standard runtime wall clock and timers.
type SystemClock struct{}

// Now returns the current UTC time.
func (SystemClock) Now() time.Time {
	return time.Now().UTC()
}

// After waits for duration d to elapse and sends the current time on the returned channel.
func (SystemClock) After(d time.Duration) <-chan time.Time {
	return time.After(d)
}

type fakeTimer struct {
	deadline time.Time
	ch       chan time.Time
}

// FakeClock is a thread-safe controllable Clock for fast deterministic tests.
type FakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []fakeTimer
}

// NewFakeClock constructs a FakeClock initialized to start (or a fixed UTC epoch if zero).
func NewFakeClock(start time.Time) *FakeClock {
	if start.IsZero() {
		start = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	return &FakeClock{now: start.UTC()}
}

// Now returns the current simulated UTC time.
func (c *FakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// After returns a channel that receives once the simulated clock reaches Now()+d.
func (c *FakeClock) After(d time.Duration) <-chan time.Time {
	ch := make(chan time.Time, 1)
	c.mu.Lock()
	defer c.mu.Unlock()

	if d <= 0 {
		ch <- c.now
		return ch
	}
	c.timers = append(c.timers, fakeTimer{
		deadline: c.now.Add(d),
		ch:       ch,
	})
	return ch
}

// Advance moves the simulated clock forward by d and fires all due timers.
func (c *FakeClock) Advance(d time.Duration) {
	if d < 0 {
		return
	}
	c.mu.Lock()
	c.now = c.now.Add(d)
	due := c.collectDueLocked()
	now := c.now
	c.mu.Unlock()

	for _, t := range due {
		select {
		case t.ch <- now:
		default:
		}
	}
}

// Set moves the simulated clock to t (UTC) and fires any timers with deadline <= t.
func (c *FakeClock) Set(t time.Time) {
	c.mu.Lock()
	c.now = t.UTC()
	due := c.collectDueLocked()
	now := c.now
	c.mu.Unlock()

	for _, timer := range due {
		select {
		case timer.ch <- now:
		default:
		}
	}
}

// PendingTimers returns the number of unfired timers currently registered on this clock.
func (c *FakeClock) PendingTimers() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.timers)
}

// WaitForTimers waits up to timeout for at least n pending timers to be registered.
func (c *FakeClock) WaitForTimers(n int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if c.PendingTimers() >= n {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(time.Millisecond)
	}
}

func (c *FakeClock) collectDueLocked() []fakeTimer {
	if len(c.timers) == 0 {
		return nil
	}
	var due []fakeTimer
	remaining := c.timers[:0]
	for _, t := range c.timers {
		if !t.deadline.After(c.now) {
			due = append(due, t)
		} else {
			remaining = append(remaining, t)
		}
	}
	c.timers = remaining
	sort.Slice(due, func(i, j int) bool {
		return due[i].deadline.Before(due[j].deadline)
	})
	return due
}
