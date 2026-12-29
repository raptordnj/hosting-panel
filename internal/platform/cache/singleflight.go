package cache

import "sync"

// SingleFlightStripes is the fixed number of mutex stripes used to coalesce
// concurrent cache misses per key without global lock contention.
const SingleFlightStripes = 128

// SingleFlightCache provides 128-stripe per-key mutual exclusion using FNV-1a hashing.
type SingleFlightCache struct {
	stripes [SingleFlightStripes]sync.Mutex
}

// StripeIndex deterministically maps a cache key to one of the 128 stripes
// using 64-bit FNV-1a hashing with zero heap allocations.
func (s *SingleFlightCache) StripeIndex(key string) int {
	return int(fnv1a64(key) % SingleFlightStripes)
}

// Lock acquires the mutex stripe for key and returns its unlock function.
func (s *SingleFlightCache) Lock(key string) func() {
	mu := &s.stripes[s.StripeIndex(key)]
	mu.Lock()
	return mu.Unlock
}

// fnv1a64 computes the standard 64-bit FNV-1a hash of s without allocating.
func fnv1a64(s string) uint64 {
	const (
		offset64 uint64 = 14695981039346656037
		prime64  uint64 = 1099511628211
	)
	h := offset64
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= prime64
	}
	return h
}
