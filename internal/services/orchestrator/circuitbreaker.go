package orchestrator

import (
	"sync"
	"time"
)

// CircuitState represents the state of a per-node circuit breaker.
type CircuitState string

const (
	CircuitClosed   CircuitState = "CLOSED"
	CircuitOpen     CircuitState = "OPEN"
	CircuitHalfOpen CircuitState = "HALF_OPEN"
)

// CircuitBreakerConfig configures threshold and cooldown behavior for per-node breakers.
type CircuitBreakerConfig struct {
	FailureThreshold  int
	Cooldown          time.Duration
	SuccessThreshold  int
	HalfOpenMaxProbes int
	Clock             Clock
}

func (c CircuitBreakerConfig) withDefaults() CircuitBreakerConfig {
	if c.FailureThreshold <= 0 {
		c.FailureThreshold = 5
	}
	if c.Cooldown <= 0 {
		c.Cooldown = 30 * time.Second
	}
	if c.SuccessThreshold <= 0 {
		c.SuccessThreshold = 1
	}
	if c.HalfOpenMaxProbes <= 0 {
		c.HalfOpenMaxProbes = 1
	}
	if c.Clock == nil {
		c.Clock = RealClock{}
	}
	return c
}

// CircuitBreaker protects a single managed node from cascading RPC failures:
// Closed -> Open (after N consecutive failures) -> HalfOpen (after Cooldown) ->
// Closed (on probe success) or Open (on probe failure).
type CircuitBreaker struct {
	mu                  sync.Mutex
	cfg                 CircuitBreakerConfig
	state               CircuitState
	consecutiveFailures int
	openedAt            time.Time
	halfOpenInFlight    int
	halfOpenSuccesses   int
}

// NewCircuitBreaker creates a single CircuitBreaker starting in CircuitClosed.
func NewCircuitBreaker(cfg CircuitBreakerConfig) *CircuitBreaker {
	return &CircuitBreaker{
		cfg:   cfg.withDefaults(),
		state: CircuitClosed,
	}
}

// State returns the current breaker state.
func (cb *CircuitBreaker) State() CircuitState {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	return cb.state
}

// Allow checks whether a request is permitted to proceed to the node.
// When Open and Cooldown has elapsed, Allow transitions to HalfOpen and reserves a probe slot.
func (cb *CircuitBreaker) Allow() error {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	now := cb.cfg.Clock.Now()
	switch cb.state {
	case CircuitClosed:
		return nil
	case CircuitOpen:
		if now.Sub(cb.openedAt) >= cb.cfg.Cooldown {
			cb.state = CircuitHalfOpen
			cb.halfOpenInFlight = 1
			cb.halfOpenSuccesses = 0
			return nil
		}
		return ErrCircuitOpen
	case CircuitHalfOpen:
		if cb.halfOpenInFlight >= cb.cfg.HalfOpenMaxProbes {
			return ErrCircuitOpen
		}
		cb.halfOpenInFlight++
		return nil
	default:
		return ErrCircuitOpen
	}
}

// RecordSuccess records a successful node interaction.
func (cb *CircuitBreaker) RecordSuccess() {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	switch cb.state {
	case CircuitClosed:
		cb.consecutiveFailures = 0
	case CircuitHalfOpen:
		if cb.halfOpenInFlight > 0 {
			cb.halfOpenInFlight--
		}
		cb.halfOpenSuccesses++
		if cb.halfOpenSuccesses >= cb.cfg.SuccessThreshold {
			cb.state = CircuitClosed
			cb.consecutiveFailures = 0
			cb.halfOpenSuccesses = 0
			cb.halfOpenInFlight = 0
		}
	}
}

// RecordFailure records a node failure and trips Open when threshold is reached or a probe fails.
func (cb *CircuitBreaker) RecordFailure() {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	now := cb.cfg.Clock.Now()
	switch cb.state {
	case CircuitClosed:
		cb.consecutiveFailures++
		if cb.consecutiveFailures >= cb.cfg.FailureThreshold {
			cb.state = CircuitOpen
			cb.openedAt = now
		}
	case CircuitHalfOpen:
		cb.state = CircuitOpen
		cb.openedAt = now
		cb.halfOpenInFlight = 0
		cb.halfOpenSuccesses = 0
	case CircuitOpen:
		cb.openedAt = now
	}
}

// RecordNeutral releases a HalfOpen probe slot without tripping the breaker
// (used when a node responded cleanly with a caller-side validation error).
func (cb *CircuitBreaker) RecordNeutral() {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	if cb.state == CircuitHalfOpen && cb.halfOpenInFlight > 0 {
		cb.halfOpenInFlight--
	}
}

// Execute guards fn with the circuit breaker, ensuring probe slots are never leaked on panic.
func (cb *CircuitBreaker) Execute(isNodeFailure func(error) bool, fn func() error) error {
	if err := cb.Allow(); err != nil {
		return err
	}

	completed := false
	defer func() {
		if !completed {
			// A panic unwinds here; release any half-open probe slot without hiding the panic.
			cb.RecordNeutral()
		}
	}()

	err := fn()
	completed = true

	if err == nil {
		cb.RecordSuccess()
		return nil
	}
	if isNodeFailure != nil && isNodeFailure(err) {
		cb.RecordFailure()
	} else {
		cb.RecordNeutral()
	}
	return err
}

// NodeCircuitBreakerRegistry manages an isolated CircuitBreaker per managed node ID.
type NodeCircuitBreakerRegistry struct {
	mu       sync.RWMutex
	cfg      CircuitBreakerConfig
	breakers map[string]*CircuitBreaker
}

// NewNodeCircuitBreakerRegistry creates a thread-safe per-node circuit breaker registry.
func NewNodeCircuitBreakerRegistry(cfg CircuitBreakerConfig) *NodeCircuitBreakerRegistry {
	return &NodeCircuitBreakerRegistry{
		cfg:      cfg.withDefaults(),
		breakers: make(map[string]*CircuitBreaker),
	}
}

// ForNode returns (lazily creating) the CircuitBreaker dedicated to nodeID.
func (r *NodeCircuitBreakerRegistry) ForNode(nodeID string) *CircuitBreaker {
	r.mu.RLock()
	cb, ok := r.breakers[nodeID]
	r.mu.RUnlock()
	if ok {
		return cb
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if cb, ok = r.breakers[nodeID]; ok {
		return cb
	}
	cb = NewCircuitBreaker(r.cfg)
	r.breakers[nodeID] = cb
	return cb
}

// Allow checks whether nodeID's circuit breaker allows an RPC.
func (r *NodeCircuitBreakerRegistry) Allow(nodeID string) error {
	return r.ForNode(nodeID).Allow()
}

// RecordSuccess records a successful RPC against nodeID.
func (r *NodeCircuitBreakerRegistry) RecordSuccess(nodeID string) {
	r.ForNode(nodeID).RecordSuccess()
}

// RecordFailure records an infrastructure failure against nodeID.
func (r *NodeCircuitBreakerRegistry) RecordFailure(nodeID string) {
	r.ForNode(nodeID).RecordFailure()
}

// State returns the current state of nodeID's circuit breaker.
func (r *NodeCircuitBreakerRegistry) State(nodeID string) CircuitState {
	return r.ForNode(nodeID).State()
}

// Execute runs fn guarded by nodeID's circuit breaker.
func (r *NodeCircuitBreakerRegistry) Execute(nodeID string, isNodeFailure func(error) bool, fn func() error) error {
	return r.ForNode(nodeID).Execute(isNodeFailure, fn)
}
