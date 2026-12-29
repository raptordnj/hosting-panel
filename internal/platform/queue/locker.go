package queue

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

var (
	// ErrLockHeld is returned when another holder currently owns the distributed lock.
	ErrLockHeld = errors.New("queue: lock already held")
	// ErrLockNotOwned is returned when releasing or extending a lock whose token no longer matches.
	ErrLockNotOwned = errors.New("queue: lock not owned or expired")
)

var (
	luaCompareAndDelete = redis.NewScript(`
if redis.call("GET", KEYS[1]) == ARGV[1] then
	return redis.call("DEL", KEYS[1])
end
return 0
`)

	luaCompareAndExtend = redis.NewScript(`
if redis.call("GET", KEYS[1]) == ARGV[1] then
	return redis.call("PEXPIRE", KEYS[1], ARGV[2])
end
return 0
`)
)

// LockLease represents an owned distributed lock lease with atomic token verification.
type LockLease interface {
	Key() string
	Token() string
	Release(ctx context.Context) error
	Extend(ctx context.Context, ttl time.Duration) error
}

// DistributedLocker acquires mutually exclusive distributed leases in durable Valkey.
type DistributedLocker interface {
	Acquire(ctx context.Context, key string, ttl time.Duration) (LockLease, error)
}

// RedisLocker implements DistributedLocker using SET NX PX and compare-and-delete Lua scripts.
type RedisLocker struct {
	client *redis.Client
}

// NewRedisLocker constructs a DistributedLocker backed by the durable Valkey instance.
func NewRedisLocker(client *redis.Client) *RedisLocker {
	return &RedisLocker{client: client}
}

// Acquire attempts to acquire key for ttl, returning ErrLockHeld if already owned.
func (l *RedisLocker) Acquire(ctx context.Context, key string, ttl time.Duration) (LockLease, error) {
	if l.client == nil {
		return nil, errors.New("queue: redis client is nil")
	}
	if key == "" {
		return nil, errors.New("queue: lock key must not be empty")
	}
	if ttl <= 0 {
		return nil, errors.New("queue: lock ttl must be positive")
	}

	token, err := generateLockToken()
	if err != nil {
		return nil, fmt.Errorf("queue: generate lock token: %w", err)
	}

	acquired, err := l.client.SetNX(ctx, key, token, ttl).Result()
	if err != nil {
		return nil, fmt.Errorf("queue: acquire lock %q: %w", key, err)
	}
	if !acquired {
		return nil, ErrLockHeld
	}

	return &redisLockLease{
		client: l.client,
		key:    key,
		token:  token,
	}, nil
}

type redisLockLease struct {
	client *redis.Client
	key    string
	token  string
}

func (r *redisLockLease) Key() string   { return r.key }
func (r *redisLockLease) Token() string { return r.token }

// Release atomically deletes the lock only if its stored token still matches this lease.
func (r *redisLockLease) Release(ctx context.Context) error {
	deleted, err := luaCompareAndDelete.Run(ctx, r.client, []string{r.key}, r.token).Int64()
	if err != nil {
		return fmt.Errorf("queue: release lock %q: %w", r.key, err)
	}
	if deleted == 0 {
		return ErrLockNotOwned
	}
	return nil
}

// Extend atomically extends the lock TTL only if its stored token still matches this lease.
func (r *redisLockLease) Extend(ctx context.Context, ttl time.Duration) error {
	if ttl <= 0 {
		return errors.New("queue: extend ttl must be positive")
	}
	ttlMs := ttl.Milliseconds()
	if ttlMs < 1 {
		ttlMs = 1
	}
	extended, err := luaCompareAndExtend.Run(ctx, r.client, []string{r.key}, r.token, ttlMs).Int64()
	if err != nil {
		return fmt.Errorf("queue: extend lock %q: %w", r.key, err)
	}
	if extended == 0 {
		return ErrLockNotOwned
	}
	return nil
}

func generateLockToken() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}
