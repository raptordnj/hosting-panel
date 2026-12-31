package httpkit

import (
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultRateLimitMaxKeys = 10_000
	defaultRateLimitIdleTTL = 10 * time.Minute
)

// RateLimitConfig configures a per-key token-bucket rate limiter.
type RateLimitConfig struct {
	// RequestsPerSecond is the sustained token refill rate per key.
	RequestsPerSecond float64
	// Burst is the maximum token capacity per key (minimum 1).
	Burst int
	// KeyFunc extracts the rate-limiting key from the request.
	// Defaults to DefaultRateLimitKey (authenticated Principal.UserID, else ClientIP).
	KeyFunc func(r *http.Request) string
	// MaxKeys caps the number of tracked keys in memory (default 10_000).
	MaxKeys int
	// IdleTTL evicts inactive key buckets after this duration (default 10m).
	IdleTTL time.Duration
	// Now provides the clock source; defaults to time.Now.
	Now func() time.Time
}

type tokenBucket struct {
	tokens     float64
	lastRefill time.Time
	lastSeen   time.Time
}

// RateLimiter implements a bounded, thread-safe per-key token-bucket limiter.
type RateLimiter struct {
	rps     float64
	burst   float64
	keyFunc func(r *http.Request) string
	maxKeys int
	idleTTL time.Duration
	nowFn   func() time.Time

	mu      sync.Mutex
	buckets map[string]*tokenBucket
}

// ClientIP extracts the remote host IP from r.RemoteAddr without trusting spoofable
// forwarded headers by default.
func ClientIP(r *http.Request) string {
	if r == nil {
		return "unknown"
	}
	raw := strings.TrimSpace(r.RemoteAddr)
	if raw == "" {
		return "unknown"
	}
	if host, _, err := net.SplitHostPort(raw); err == nil && host != "" {
		return host
	}
	return raw
}

// DefaultRateLimitKey keys authenticated requests by Principal.UserID and
// unauthenticated requests by ClientIP.
func DefaultRateLimitKey(r *http.Request) string {
	if r != nil {
		if p, ok := PrincipalFromContext(r.Context()); ok && strings.TrimSpace(p.UserID) != "" {
			return "principal:" + strings.TrimSpace(p.UserID)
		}
	}
	return "ip:" + ClientIP(r)
}

// NewRateLimiter creates a bounded token-bucket RateLimiter.
func NewRateLimiter(cfg RateLimitConfig) *RateLimiter {
	rps := cfg.RequestsPerSecond
	if rps <= 0 {
		rps = 10
	}
	burst := cfg.Burst
	if burst < 1 {
		burst = int(math.Ceil(rps))
		if burst < 1 {
			burst = 1
		}
	}
	keyFn := cfg.KeyFunc
	if keyFn == nil {
		keyFn = DefaultRateLimitKey
	}
	maxKeys := cfg.MaxKeys
	if maxKeys <= 0 {
		maxKeys = defaultRateLimitMaxKeys
	}
	idleTTL := cfg.IdleTTL
	if idleTTL <= 0 {
		idleTTL = defaultRateLimitIdleTTL
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &RateLimiter{
		rps:     rps,
		burst:   float64(burst),
		keyFunc: keyFn,
		maxKeys: maxKeys,
		idleTTL: idleTTL,
		nowFn:   nowFn,
		buckets: make(map[string]*tokenBucket),
	}
}

// Allow checks whether key may consume 1 token right now. If rejected, retryAfter
// indicates how long the caller should wait before retrying.
func (rl *RateLimiter) Allow(key string) (allowed bool, retryAfter time.Duration) {
	if key == "" {
		key = "default"
	}
	now := rl.nowFn()

	rl.mu.Lock()
	defer rl.mu.Unlock()

	b, ok := rl.buckets[key]
	if !ok {
		if len(rl.buckets) >= rl.maxKeys {
			rl.evictStaleLocked(now)
		}
		if len(rl.buckets) >= rl.maxKeys {
			rl.evictOldestLocked()
		}
		b = &tokenBucket{
			tokens:     rl.burst,
			lastRefill: now,
			lastSeen:   now,
		}
		rl.buckets[key] = b
	} else {
		if elapsed := now.Sub(b.lastRefill).Seconds(); elapsed > 0 {
			b.tokens += elapsed * rl.rps
			if b.tokens > rl.burst {
				b.tokens = rl.burst
			}
			b.lastRefill = now
		}
		b.lastSeen = now
	}

	if b.tokens >= 1.0 {
		b.tokens -= 1.0
		return true, 0
	}

	missing := 1.0 - b.tokens
	waitSeconds := missing / rl.rps
	wait := time.Duration(math.Ceil(waitSeconds * float64(time.Second)))
	if wait < time.Second {
		wait = time.Second
	}
	return false, wait
}

// TrackedKeys returns the number of active key buckets currently retained in memory.
func (rl *RateLimiter) TrackedKeys() int {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	return len(rl.buckets)
}

func (rl *RateLimiter) evictStaleLocked(now time.Time) {
	for k, b := range rl.buckets {
		if now.Sub(b.lastSeen) > rl.idleTTL {
			delete(rl.buckets, k)
		}
	}
}

func (rl *RateLimiter) evictOldestLocked() {
	var oldestKey string
	var oldestTime time.Time
	first := true
	for k, b := range rl.buckets {
		if first || b.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = b.lastSeen
			first = false
		}
	}
	if !first {
		delete(rl.buckets, oldestKey)
	}
}

// Middleware wraps next with per-key token-bucket rate limiting.
// Rejected requests receive RFC 9457 429 Too Many Requests + Retry-After + Cache-Control: no-store.
func (rl *RateLimiter) Middleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			key := rl.keyFunc(r)
			allowed, retryAfter := rl.Allow(key)
			if !allowed {
				retrySecs := int(math.Ceil(retryAfter.Seconds()))
				if retrySecs < 1 {
					retrySecs = 1
				}
				w.Header().Set("Cache-Control", "no-store, max-age=0")
				w.Header().Set("Pragma", "no-cache")
				w.Header().Set("Retry-After", strconv.Itoa(retrySecs))
				WriteProblem(w, http.StatusTooManyRequests, "Too Many Requests", "rate limit exceeded; retry later")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RateLimitMiddleware constructs a per-route token-bucket rate limiting middleware.
func RateLimitMiddleware(cfg RateLimitConfig) func(http.Handler) http.Handler {
	return NewRateLimiter(cfg).Middleware()
}

// BulkheadConfig configures a concurrency-semaphore bulkhead middleware.
type BulkheadConfig struct {
	// MaxConcurrent is the maximum number of requests allowed in-flight simultaneously (minimum 1).
	MaxConcurrent int
	// WaitTimeout optionally allows queued requests to wait briefly for a slot before failing with 503.
	// When <= 0, saturated requests are rejected immediately.
	WaitTimeout time.Duration
}

// Bulkhead enforces a bounded concurrency limit using a buffered channel semaphore.
type Bulkhead struct {
	sem         chan struct{}
	waitTimeout time.Duration
}

// NewBulkhead creates a fail-fast Bulkhead allowing at most maxConcurrent in-flight requests.
func NewBulkhead(maxConcurrent int) *Bulkhead {
	return NewBulkheadWithConfig(BulkheadConfig{MaxConcurrent: maxConcurrent})
}

// NewBulkheadWithConfig creates a Bulkhead with explicit concurrency and wait-timeout settings.
func NewBulkheadWithConfig(cfg BulkheadConfig) *Bulkhead {
	maxConc := cfg.MaxConcurrent
	if maxConc < 1 {
		maxConc = 1
	}
	return &Bulkhead{
		sem:         make(chan struct{}, maxConc),
		waitTimeout: cfg.WaitTimeout,
	}
}

// Capacity returns the maximum allowed concurrent requests.
func (b *Bulkhead) Capacity() int {
	return cap(b.sem)
}

// InFlight returns the instantaneous number of occupied concurrency slots.
func (b *Bulkhead) InFlight() int {
	return len(b.sem)
}

// Middleware wraps next with concurrency bulkhead protection.
// When saturated, it rejects requests with RFC 9457 503 Service Unavailable + Cache-Control: no-store.
func (b *Bulkhead) Middleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !b.acquire(r) {
				w.Header().Set("Cache-Control", "no-store, max-age=0")
				w.Header().Set("Pragma", "no-cache")
				w.Header().Set("Retry-After", "1")
				WriteProblem(w, http.StatusServiceUnavailable, "Service Unavailable", "concurrency limit exceeded; retry later")
				return
			}
			defer func() { <-b.sem }()
			next.ServeHTTP(w, r)
		})
	}
}

func (b *Bulkhead) acquire(r *http.Request) bool {
	// Fast path: non-blocking acquire.
	select {
	case b.sem <- struct{}{}:
		return true
	default:
	}

	if b.waitTimeout <= 0 {
		return false
	}

	timer := time.NewTimer(b.waitTimeout)
	defer timer.Stop()

	select {
	case b.sem <- struct{}{}:
		return true
	case <-r.Context().Done():
		return false
	case <-timer.C:
		return false
	}
}

// BulkheadMiddleware constructs a fail-fast concurrency bulkhead middleware for a route.
func BulkheadMiddleware(maxConcurrent int) func(http.Handler) http.Handler {
	return NewBulkhead(maxConcurrent).Middleware()
}

// BulkheadMiddlewareWithConfig constructs a bulkhead middleware with explicit BulkheadConfig.
func BulkheadMiddlewareWithConfig(cfg BulkheadConfig) func(http.Handler) http.Handler {
	return NewBulkheadWithConfig(cfg).Middleware()
}
