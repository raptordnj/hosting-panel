package cache

import (
	"container/list"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	// DefaultL1TTL is the default in-process L1 TTL for cache hits.
	DefaultL1TTL = 30 * time.Second
	// DefaultL2TTL is the default distributed L2 Cache Valkey TTL for cache hits.
	DefaultL2TTL = 15 * time.Minute
	// DefaultMissTTL is the default short TTL for negative cache hits (Found == false).
	DefaultMissTTL = 30 * time.Second
	// DefaultMaxEntries is the default bounded L1 entry capacity.
	DefaultMaxEntries = 10_000

	tagSetKeyPrefix = "panel:cache:tag:v1:"
)

// CachedBox wraps nullable/optional lookups so misses (Found == false) are
// explicitly cached with a short MissTTL (negative caching).
// Callers must treat T as deeply immutable when stored in L1.
type CachedBox[T any] struct {
	Found bool `json:"found"`
	Value T    `json:"value"`
}

// EntryOptions configures per-key L1/L2/miss TTLs, L1-only mode, and invalidation tags.
type EntryOptions struct {
	L1TTL     time.Duration
	L2TTL     time.Duration
	MissTTL   time.Duration
	DisableL2 bool
	Tags      []string
}

// Options configures a TwoTierCache instance.
type Options struct {
	MaxEntries int
	InstanceID string
}

type l1Entry struct {
	key       string
	value     any
	expiresAt time.Time
	tags      []string
	elem      *list.Element
}

// TwoTierCache implements the Global High-RPS two-tier cache:
// bounded zero-copy in-process L1 + distributed LRU Valkey L2 + 128-stripe SingleFlight.
type TwoTierCache struct {
	instanceID string
	l2         *redis.Client
	sf         SingleFlightCache

	mu         sync.RWMutex
	maxEntries int
	entries    map[string]*l1Entry
	order      *list.List
	tagIndex   map[string]map[string]struct{}
}

// NewTwoTierCache creates a bounded TwoTierCache backed by an optional LRU Valkey L2 client.
func NewTwoTierCache(l2 *redis.Client, opts Options) *TwoTierCache {
	maxEntries := opts.MaxEntries
	if maxEntries <= 0 {
		maxEntries = DefaultMaxEntries
	}
	instanceID := opts.InstanceID
	if instanceID == "" {
		instanceID = generateInstanceID()
	}
	return &TwoTierCache{
		instanceID: instanceID,
		l2:         l2,
		maxEntries: maxEntries,
		entries:    make(map[string]*l1Entry),
		order:      list.New(),
		tagIndex:   make(map[string]map[string]struct{}),
	}
}

// InstanceID returns the unique per-process identifier used to ignore self-originated
// Valkey Pub/Sub invalidation broadcasts.
func (c *TwoTierCache) InstanceID() string {
	return c.instanceID
}

// DeleteLocal evicts direct keys and all keys associated with tags from the local L1 cache.
func (c *TwoTierCache) DeleteLocal(keys []string, tags []string) {
	if len(keys) == 0 && len(tags) == 0 {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	for _, tag := range tags {
		if tag == "" {
			continue
		}
		taggedKeys, ok := c.tagIndex[tag]
		if !ok {
			continue
		}
		// Copy keys first because removeEntryLocked mutates tagIndex.
		toDelete := make([]string, 0, len(taggedKeys))
		for k := range taggedKeys {
			toDelete = append(toDelete, k)
		}
		for _, k := range toDelete {
			c.removeEntryLocked(k)
		}
		delete(c.tagIndex, tag)
	}

	for _, k := range keys {
		if k == "" {
			continue
		}
		c.removeEntryLocked(k)
	}
}

func (c *TwoTierCache) getLocal(key string) (any, bool) {
	c.mu.RLock()
	entry, ok := c.entries[key]
	if !ok {
		c.mu.RUnlock()
		return nil, false
	}
	if !time.Now().Before(entry.expiresAt) {
		c.mu.RUnlock()
		return nil, false
	}
	val := entry.value
	c.mu.RUnlock()
	return val, true
}

func (c *TwoTierCache) setLocal(key string, value any, ttl time.Duration, tags []string) {
	if key == "" || ttl <= 0 {
		return
	}
	cleanTags := dedupeNonEmpty(tags)
	now := time.Now()
	expiresAt := now.Add(ttl)

	c.mu.Lock()
	defer c.mu.Unlock()

	c.removeEntryLocked(key)

	for len(c.entries) >= c.maxEntries && c.order.Len() > 0 {
		oldest := c.order.Front()
		if oldest == nil {
			break
		}
		oldEntry := oldest.Value.(*l1Entry)
		c.removeEntryLocked(oldEntry.key)
	}

	entry := &l1Entry{
		key:       key,
		value:     value,
		expiresAt: expiresAt,
		tags:      cleanTags,
	}
	entry.elem = c.order.PushBack(entry)
	c.entries[key] = entry

	for _, tag := range cleanTags {
		set, ok := c.tagIndex[tag]
		if !ok {
			set = make(map[string]struct{})
			c.tagIndex[tag] = set
		}
		set[key] = struct{}{}
	}
}

func (c *TwoTierCache) removeEntryLocked(key string) {
	entry, ok := c.entries[key]
	if !ok {
		return
	}
	delete(c.entries, key)
	if entry.elem != nil {
		c.order.Remove(entry.elem)
		entry.elem = nil
	}
	for _, tag := range entry.tags {
		if set, exists := c.tagIndex[tag]; exists {
			delete(set, key)
			if len(set) == 0 {
				delete(c.tagIndex, tag)
			}
		}
	}
}

// ProbeOnly checks L1 (zero-copy) and then L2 (unless DisableL2 is set) without
// acquiring single-flight locks or invoking any underlying data loader.
func ProbeOnly[T any](ctx context.Context, c *TwoTierCache, key string, opts ...EntryOptions) (CachedBox[T], bool, error) {
	var opt EntryOptions
	if len(opts) > 0 {
		opt = opts[0]
	}

	if raw, ok := c.getLocal(key); ok {
		if box, typeOK := raw.(CachedBox[T]); typeOK {
			return box, true, nil
		}
	}

	if opt.DisableL2 || c.l2 == nil {
		return CachedBox[T]{}, false, nil
	}

	pipe := c.l2.Pipeline()
	getCmd := pipe.Get(ctx, key)
	pttlCmd := pipe.PTTL(ctx, key)
	_, err := pipe.Exec(ctx)
	if err != nil && !errors.Is(err, redis.Nil) {
		return CachedBox[T]{}, false, fmt.Errorf("cache: L2 probe %q: %w", key, err)
	}

	payload, err := getCmd.Bytes()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return CachedBox[T]{}, false, nil
		}
		return CachedBox[T]{}, false, fmt.Errorf("cache: L2 probe %q: %w", key, err)
	}

	var box CachedBox[T]
	if err := json.Unmarshal(payload, &box); err != nil {
		// Corrupted or incompatible wire payload: treat as miss rather than crashing.
		return CachedBox[T]{}, false, nil
	}

	l1TTL := effectiveL1TTL(opt)
	if !box.Found {
		l1TTL = effectiveMissTTL(opt)
	}
	if rem, pttlErr := pttlCmd.Result(); pttlErr == nil && rem > 0 && rem < l1TTL {
		l1TTL = rem
	}
	c.setLocal(key, box, l1TTL, opt.Tags)
	return box, true, nil
}

// GetOrLoad resolves key from L1/L2 lock-free via ProbeOnly, coalescing concurrent
// misses under a 128-stripe SingleFlight mutex with a double-check ProbeOnly before
// calling loader and caching the resulting CachedBox[T].
func GetOrLoad[T any](
	ctx context.Context,
	c *TwoTierCache,
	key string,
	opts EntryOptions,
	loader func(ctx context.Context) (T, bool, error),
) (CachedBox[T], error) {
	if box, hit, err := ProbeOnly[T](ctx, c, key, opts); err != nil {
		return CachedBox[T]{}, err
	} else if hit {
		return box, nil
	}

	unlock := c.sf.Lock(key)
	defer unlock()

	// Double-check after acquiring the stripe lock so coalesced waiters avoid redundant loads.
	if box, hit, err := ProbeOnly[T](ctx, c, key, opts); err != nil {
		return CachedBox[T]{}, err
	} else if hit {
		return box, nil
	}

	if err := ctx.Err(); err != nil {
		return CachedBox[T]{}, err
	}

	val, found, err := loader(ctx)
	if err != nil {
		return CachedBox[T]{}, err
	}

	box := CachedBox[T]{
		Found: found,
		Value: val,
	}

	var l1TTL, l2TTL time.Duration
	if found {
		l1TTL = effectiveL1TTL(opts)
		l2TTL = effectiveL2TTL(opts)
	} else {
		missTTL := effectiveMissTTL(opts)
		l1TTL = missTTL
		l2TTL = missTTL
	}

	c.setLocal(key, box, l1TTL, opts.Tags)

	if !opts.DisableL2 && c.l2 != nil && l2TTL > 0 {
		encoded, err := json.Marshal(box)
		if err != nil {
			return CachedBox[T]{}, fmt.Errorf("cache: marshal %q: %w", key, err)
		}

		cleanTags := dedupeNonEmpty(opts.Tags)
		tagTTL := l2TTL + time.Minute
		if tagTTL < time.Hour {
			tagTTL = time.Hour
		}

		pipe := c.l2.Pipeline()
		pipe.Set(ctx, key, encoded, l2TTL)
		for _, tag := range cleanTags {
			tKey := tagSetKey(tag)
			pipe.SAdd(ctx, tKey, key)
			pipe.PExpire(ctx, tKey, tagTTL)
		}
		if _, err := pipe.Exec(ctx); err != nil {
			return CachedBox[T]{}, fmt.Errorf("cache: L2 write %q: %w", key, err)
		}
	}

	return box, nil
}

func effectiveL1TTL(opts EntryOptions) time.Duration {
	if opts.L1TTL > 0 {
		return opts.L1TTL
	}
	return DefaultL1TTL
}

func effectiveL2TTL(opts EntryOptions) time.Duration {
	if opts.L2TTL > 0 {
		return opts.L2TTL
	}
	return DefaultL2TTL
}

func effectiveMissTTL(opts EntryOptions) time.Duration {
	if opts.MissTTL > 0 {
		return opts.MissTTL
	}
	return DefaultMissTTL
}

func tagSetKey(tag string) string {
	return tagSetKeyPrefix + tag
}

func dedupeNonEmpty(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		if item == "" {
			continue
		}
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	return out
}

func generateInstanceID() string {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return fmt.Sprintf("inst-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf[:])
}
