package cache

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
)

// InvalidationChannel is the Cache Valkey Pub/Sub channel used to broadcast
// L1 cache evictions across all stateless control-plane replicas.
const InvalidationChannel = "panel:cache:invalidate:v1"

const (
	defaultSubscriberHealthCheckInterval = 3 * time.Second
	reconnectBackoffInitial              = 50 * time.Millisecond
	reconnectBackoffMax                  = 2 * time.Second
)

// Invalidator evicts L2 cache keys/tags and broadcasts L1 invalidations to peers.
type Invalidator interface {
	Evict(ctx context.Context, keys []string, tags []string) error
	StartSubscriber(ctx context.Context) error
}

// InvalidationMessage is the JSON wire payload published over InvalidationChannel.
type InvalidationMessage struct {
	InstanceID string   `json:"instance_id"`
	Keys       []string `json:"keys,omitempty"`
	Tags       []string `json:"tags,omitempty"`
}

// RedisInvalidator implements Invalidator over Cache Valkey L2 + Pub/Sub.
type RedisInvalidator struct {
	cache   *TwoTierCache
	client  *redis.Client
	channel string

	mu                  sync.Mutex
	started             bool
	healthCheckInterval time.Duration
	selfEchoIgnored     atomic.Int64
	remoteInvalidations atomic.Int64
	reconnectFlushes    atomic.Int64
}

// NewRedisInvalidator wires an Invalidator to a local TwoTierCache and Cache Valkey client.
func NewRedisInvalidator(c *TwoTierCache, client *redis.Client) *RedisInvalidator {
	return &RedisInvalidator{
		cache:               c,
		client:              client,
		channel:             InvalidationChannel,
		healthCheckInterval: defaultSubscriberHealthCheckInterval,
	}
}

// SelfEchoIgnoredCount returns the number of self-originated Pub/Sub broadcasts ignored.
func (r *RedisInvalidator) SelfEchoIgnoredCount() int64 {
	return r.selfEchoIgnored.Load()
}

// RemoteInvalidationsCount returns the number of remote peer invalidations applied to L1.
func (r *RedisInvalidator) RemoteInvalidationsCount() int64 {
	return r.remoteInvalidations.Load()
}

// ReconnectFlushesCount returns the number of full local L1 flushes triggered by
// Valkey Pub/Sub reconnections after transient disconnects or network partitions.
func (r *RedisInvalidator) ReconnectFlushesCount() int64 {
	return r.reconnectFlushes.Load()
}

// Evict drops local L1 entries, removes direct and tag-indexed keys from L2 Valkey,
// and broadcasts the invalidation message over Pub/Sub for sibling replicas.
func (r *RedisInvalidator) Evict(ctx context.Context, keys []string, tags []string) error {
	cleanKeys := dedupeNonEmpty(keys)
	cleanTags := dedupeNonEmpty(tags)
	if len(cleanKeys) == 0 && len(cleanTags) == 0 {
		return nil
	}

	// Immediately drop local L1 entries on the originating replica.
	if r.cache != nil {
		r.cache.DeleteLocal(cleanKeys, cleanTags)
	}

	if r.client == nil {
		return nil
	}

	toUnlinkSet := make(map[string]struct{}, len(cleanKeys)+len(cleanTags))
	for _, k := range cleanKeys {
		toUnlinkSet[k] = struct{}{}
	}

	for _, tag := range cleanTags {
		tKey := tagSetKey(tag)
		toUnlinkSet[tKey] = struct{}{}

		members, err := r.client.SMembers(ctx, tKey).Result()
		if err != nil {
			return fmt.Errorf("cache: read tag set %q: %w", tag, err)
		}
		for _, m := range members {
			if m != "" {
				toUnlinkSet[m] = struct{}{}
			}
		}
	}

	if len(toUnlinkSet) > 0 {
		toUnlink := make([]string, 0, len(toUnlinkSet))
		for k := range toUnlinkSet {
			toUnlink = append(toUnlink, k)
		}
		if err := r.client.Unlink(ctx, toUnlink...).Err(); err != nil {
			return fmt.Errorf("cache: unlink L2 keys: %w", err)
		}
	}

	instanceID := ""
	if r.cache != nil {
		instanceID = r.cache.InstanceID()
	}
	payload, err := json.Marshal(InvalidationMessage{
		InstanceID: instanceID,
		Keys:       cleanKeys,
		Tags:       cleanTags,
	})
	if err != nil {
		return fmt.Errorf("cache: marshal invalidation message: %w", err)
	}

	if err := r.client.Publish(ctx, r.channel, payload).Err(); err != nil {
		return fmt.Errorf("cache: publish invalidation: %w", err)
	}
	return nil
}

// StartSubscriber subscribes to the Valkey invalidation channel, confirms subscription
// readiness before returning, and spawns a background goroutine that drops local L1
// entries on remote peer broadcasts while ignoring self-originated instance_id echoes.
// Whenever the Pub/Sub subscription reconnects after a disconnect or transient error,
// it atomically invokes cache.FlushLocal() and increments ReconnectFlushesCount() so
// missed broadcasts during network partitions can never leave stale L1 entries behind.
// Cancelling ctx cleanly stops the subscriber and closes the underlying PubSub connection.
func (r *RedisInvalidator) StartSubscriber(ctx context.Context) error {
	if r.client == nil {
		return nil
	}

	r.mu.Lock()
	if r.started {
		r.mu.Unlock()
		return nil
	}
	r.started = true
	hcInterval := r.healthCheckInterval
	r.mu.Unlock()

	if hcInterval <= 0 {
		hcInterval = defaultSubscriberHealthCheckInterval
	}

	pubsub := r.client.Subscribe(ctx, r.channel)
	if _, err := pubsub.Receive(ctx); err != nil {
		_ = pubsub.Close()
		r.mu.Lock()
		r.started = false
		r.mu.Unlock()
		return fmt.Errorf("cache: subscribe %q: %w", r.channel, err)
	}

	subCh := pubsub.ChannelWithSubscriptions(
		redis.WithChannelHealthCheckInterval(hcInterval),
	)

	go func() {
		defer func() {
			_ = pubsub.Close()
			r.mu.Lock()
			r.started = false
			r.mu.Unlock()
		}()
		for {
			select {
			case <-ctx.Done():
				return
			case raw, ok := <-subCh:
				if !ok {
					if ctx.Err() != nil {
						return
					}
					nextPubSub, nextCh, reconnected := r.resubscribe(ctx, hcInterval)
					if !reconnected {
						return
					}
					_ = pubsub.Close()
					pubsub = nextPubSub
					subCh = nextCh
					r.flushOnReconnect()
					continue
				}

				switch msg := raw.(type) {
				case *redis.Subscription:
					// The initial subscribe confirmation was already consumed before
					// spawning this goroutine; any subsequent "subscribe" confirmation
					// means go-redis reconnected after a disconnect or network partition.
					if msg.Kind == "subscribe" {
						r.flushOnReconnect()
					}
				case *redis.Message:
					r.handleInvalidationMessage(msg)
				}
			}
		}
	}()

	return nil
}

func (r *RedisInvalidator) handleInvalidationMessage(msg *redis.Message) {
	if msg == nil {
		return
	}
	var inv InvalidationMessage
	if err := json.Unmarshal([]byte(msg.Payload), &inv); err != nil {
		return
	}
	if r.cache != nil && inv.InstanceID != "" && inv.InstanceID == r.cache.InstanceID() {
		r.selfEchoIgnored.Add(1)
		return
	}
	if r.cache != nil {
		r.cache.DeleteLocal(inv.Keys, inv.Tags)
	}
	r.remoteInvalidations.Add(1)
}

func (r *RedisInvalidator) flushOnReconnect() {
	if r.cache != nil {
		r.cache.FlushLocal()
	}
	r.reconnectFlushes.Add(1)
}

func (r *RedisInvalidator) resubscribe(ctx context.Context, hcInterval time.Duration) (*redis.PubSub, <-chan any, bool) {
	backoff := reconnectBackoffInitial
	for {
		if ctx.Err() != nil {
			return nil, nil, false
		}
		ps := r.client.Subscribe(ctx, r.channel)
		if _, err := ps.Receive(ctx); err == nil {
			ch := ps.ChannelWithSubscriptions(
				redis.WithChannelHealthCheckInterval(hcInterval),
			)
			return ps, ch, true
		}
		_ = ps.Close()

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, nil, false
		case <-timer.C:
		}
		backoff *= 2
		if backoff > reconnectBackoffMax {
			backoff = reconnectBackoffMax
		}
	}
}
