package cache

import (
	"container/list"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"sync"
	"sync/atomic"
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
	// DefaultMaxEntries is the default bounded L1 entry capacity across all shards.
	DefaultMaxEntries = 10_000
	// DefaultMaxMemoryBytes is the default approximate L1 byte budget (64 MiB).
	DefaultMaxMemoryBytes int64 = 64 << 20

	// NumShards is the number of FNV-1a lock-striped L1 shards.
	NumShards = 64
	numShards = NumShards

	entryBaseOverhead int64 = 128
	tagSetKeyPrefix         = "panel:cache:tag:v1:"
)

// ByteSizer may optionally be implemented by cached values to report an exact
// memory footprint in bytes without reflection overhead.
type ByteSizer interface {
	EstimatedBytes() int64
}

// CachedBox wraps nullable/optional lookups so misses (Found == false) are
// explicitly cached with a short MissTTL (negative caching).
// Callers must treat T as deeply immutable when stored in L1.
type CachedBox[T any] struct {
	Found bool `json:"found"`
	Value T    `json:"value"`
}

type boxByteSizer interface {
	cachedBoxEstimatedBytes() (int64, bool)
}

func (b CachedBox[T]) cachedBoxEstimatedBytes() (int64, bool) {
	if !b.Found {
		return 16, true
	}
	if sizer, ok := any(b.Value).(ByteSizer); ok {
		if n := sizer.EstimatedBytes(); n > 0 {
			return 16 + n, true
		}
		return 16, true
	}
	return 0, false
}

// EntryOptions configures per-key L1/L2/miss TTLs, L1-only mode, local-write suppression, and invalidation tags.
type EntryOptions struct {
	L1TTL                  time.Duration
	L2TTL                  time.Duration
	MissTTL                time.Duration
	DisableL2              bool
	DisableLocalCacheWrite bool
	Tags                   []string
}

// Options configures a TwoTierCache instance.
type Options struct {
	MaxEntries     int
	MaxMemoryBytes int64
	InstanceID     string
}

// Stats holds an atomic point-in-time snapshot of TwoTierCache counters and occupancy.
type Stats struct {
	L1Hits      int64
	L1Misses    int64
	L2Hits      int64
	L2Misses    int64
	Evictions   int64
	Entries     int64
	ApproxBytes int64
}

type l1Entry struct {
	key       string
	value     any
	expiresAt time.Time
	tags      []string
	elem      *list.Element
	seq       uint64
	sizeBytes int64
}

type l1Shard struct {
	mu        sync.RWMutex
	entries   map[string]*l1Entry
	order     *list.List
	tagIndex  map[string]map[string]struct{}
	bytes     int64
	oldestSeq atomic.Uint64
	_         [64]byte // pad to reduce false sharing across shards under high RPS
}

func (s *l1Shard) init() {
	s.entries = make(map[string]*l1Entry)
	s.order = list.New()
	s.tagIndex = make(map[string]map[string]struct{})
}

func (s *l1Shard) refreshOldestSeq() {
	if front := s.order.Front(); front != nil {
		s.oldestSeq.Store(front.Value.(*l1Entry).seq)
	} else {
		s.oldestSeq.Store(0)
	}
}

// TwoTierCache implements the Global High-RPS two-tier cache:
// 64-shard byte-bounded zero-copy in-process L1 + distributed LRU Valkey L2 + 128-stripe SingleFlight.
type TwoTierCache struct {
	instanceID     string
	l2             *redis.Client
	sf             SingleFlightCache
	maxEntries     int
	maxMemoryBytes int64

	shards [numShards]l1Shard

	insertSeq    atomic.Uint64
	l1Hits       atomic.Int64
	l1Misses     atomic.Int64
	l2Hits       atomic.Int64
	l2Misses     atomic.Int64
	evictions    atomic.Int64
	totalEntries atomic.Int64
	totalBytes   atomic.Int64
}

// NewTwoTierCache creates a 64-shard bounded TwoTierCache backed by an optional LRU Valkey L2 client.
func NewTwoTierCache(l2 *redis.Client, opts Options) *TwoTierCache {
	maxEntries := opts.MaxEntries
	if maxEntries <= 0 {
		maxEntries = DefaultMaxEntries
	}
	maxMemoryBytes := opts.MaxMemoryBytes
	if maxMemoryBytes <= 0 {
		maxMemoryBytes = DefaultMaxMemoryBytes
	}
	instanceID := opts.InstanceID
	if instanceID == "" {
		instanceID = generateInstanceID()
	}
	c := &TwoTierCache{
		instanceID:     instanceID,
		l2:             l2,
		maxEntries:     maxEntries,
		maxMemoryBytes: maxMemoryBytes,
	}
	for i := range c.shards {
		c.shards[i].init()
	}
	return c
}

// InstanceID returns the unique per-process identifier used to ignore self-originated
// Valkey Pub/Sub invalidation broadcasts.
func (c *TwoTierCache) InstanceID() string {
	return c.instanceID
}

// Stats returns an atomic point-in-time snapshot of cache hit/miss/eviction counters
// and current L1 entry count and estimated byte usage.
func (c *TwoTierCache) Stats() Stats {
	return Stats{
		L1Hits:      c.l1Hits.Load(),
		L1Misses:    c.l1Misses.Load(),
		L2Hits:      c.l2Hits.Load(),
		L2Misses:    c.l2Misses.Load(),
		Evictions:   c.evictions.Load(),
		Entries:     c.totalEntries.Load(),
		ApproxBytes: c.totalBytes.Load(),
	}
}

// FlushLocal atomically clears all 64 L1 shards in canonical lock order.
func (c *TwoTierCache) FlushLocal() {
	for i := range c.shards {
		c.shards[i].mu.Lock()
	}
	for i := range c.shards {
		s := &c.shards[i]
		clear(s.entries)
		s.order.Init()
		clear(s.tagIndex)
		s.bytes = 0
		s.oldestSeq.Store(0)
	}
	c.totalEntries.Store(0)
	c.totalBytes.Store(0)
	for i := numShards - 1; i >= 0; i-- {
		c.shards[i].mu.Unlock()
	}
}

// DeleteLocal evicts direct keys and all keys associated with tags from the local L1 cache.
func (c *TwoTierCache) DeleteLocal(keys []string, tags []string) {
	if len(keys) == 0 && len(tags) == 0 {
		return
	}

	cleanTags := dedupeNonEmpty(tags)
	if len(cleanTags) > 0 {
		for i := range c.shards {
			s := &c.shards[i]
			s.mu.Lock()
			for _, tag := range cleanTags {
				taggedKeys, ok := s.tagIndex[tag]
				if !ok {
					continue
				}
				toDelete := make([]string, 0, len(taggedKeys))
				for k := range taggedKeys {
					toDelete = append(toDelete, k)
				}
				for _, k := range toDelete {
					c.removeEntryLocked(s, k)
				}
				delete(s.tagIndex, tag)
			}
			s.mu.Unlock()
		}
	}

	for _, k := range keys {
		if k == "" {
			continue
		}
		s := &c.shards[shardIndex(k)]
		s.mu.Lock()
		c.removeEntryLocked(s, k)
		s.mu.Unlock()
	}
}

func shardIndex(key string) uint64 {
	return fnv1a64(key) & (numShards - 1)
}

func (c *TwoTierCache) getLocal(key string) (any, bool) {
	s := &c.shards[shardIndex(key)]
	s.mu.RLock()
	entry, ok := s.entries[key]
	if !ok {
		s.mu.RUnlock()
		return nil, false
	}
	if !time.Now().Before(entry.expiresAt) {
		s.mu.RUnlock()
		return nil, false
	}
	val := entry.value
	s.mu.RUnlock()
	return val, true
}

func (c *TwoTierCache) setLocal(key string, value any, ttl time.Duration, tags []string) {
	if key == "" || ttl <= 0 {
		return
	}
	cleanTags := dedupeNonEmpty(tags)
	sizeBytes := estimateEntryBytes(key, value, cleanTags)
	now := time.Now()
	expiresAt := now.Add(ttl)

	s := &c.shards[shardIndex(key)]
	s.mu.Lock()
	c.removeEntryLocked(s, key)

	// Never insert a single entry whose estimated footprint exceeds the entire L1 byte budget.
	if c.maxMemoryBytes > 0 && sizeBytes > c.maxMemoryBytes {
		s.mu.Unlock()
		c.evictions.Add(1)
		return
	}

	entry := &l1Entry{
		key:       key,
		value:     value,
		expiresAt: expiresAt,
		tags:      cleanTags,
		seq:       c.insertSeq.Add(1),
		sizeBytes: sizeBytes,
	}
	entry.elem = s.order.PushBack(entry)
	s.entries[key] = entry
	s.bytes += sizeBytes
	s.refreshOldestSeq()

	for _, tag := range cleanTags {
		set, ok := s.tagIndex[tag]
		if !ok {
			set = make(map[string]struct{})
			s.tagIndex[tag] = set
		}
		set[key] = struct{}{}
	}

	c.totalEntries.Add(1)
	c.totalBytes.Add(sizeBytes)
	s.mu.Unlock()

	if c.needsEviction() {
		c.evictUntilWithinBudget()
	}
}

func (c *TwoTierCache) needsEviction() bool {
	if c.totalEntries.Load() > int64(c.maxEntries) {
		return true
	}
	if c.maxMemoryBytes > 0 && c.totalBytes.Load() > c.maxMemoryBytes {
		return true
	}
	return false
}

func (c *TwoTierCache) evictUntilWithinBudget() {
	for c.needsEviction() {
		victimIdx := -1
		var minSeq uint64 = math.MaxUint64
		for i := range c.shards {
			seq := c.shards[i].oldestSeq.Load()
			if seq != 0 && seq < minSeq {
				minSeq = seq
				victimIdx = i
			}
		}
		if victimIdx < 0 {
			return
		}
		s := &c.shards[victimIdx]
		s.mu.Lock()
		if s.order.Len() > 0 && c.needsEviction() {
			oldest := s.order.Front()
			oldEntry := oldest.Value.(*l1Entry)
			c.removeEntryLocked(s, oldEntry.key)
			c.evictions.Add(1)
		}
		s.mu.Unlock()
	}
}

func (c *TwoTierCache) removeEntryLocked(s *l1Shard, key string) {
	entry, ok := s.entries[key]
	if !ok {
		return
	}
	delete(s.entries, key)
	if entry.elem != nil {
		s.order.Remove(entry.elem)
		entry.elem = nil
	}
	s.bytes -= entry.sizeBytes
	if s.bytes < 0 {
		s.bytes = 0
	}
	s.refreshOldestSeq()
	c.totalEntries.Add(-1)
	c.totalBytes.Add(-entry.sizeBytes)

	for _, tag := range entry.tags {
		if set, exists := s.tagIndex[tag]; exists {
			delete(set, key)
			if len(set) == 0 {
				delete(s.tagIndex, tag)
			}
		}
	}
}

// TryGetLocal performs a zero-copy L1 lookup without touching L2 or recording L1 miss stats.
// On an L1 hit, it increments L1Hits and returns (box, true).
func TryGetLocal[T any](c *TwoTierCache, key string) (CachedBox[T], bool) {
	if raw, ok := c.getLocal(key); ok {
		if box, typeOK := raw.(CachedBox[T]); typeOK {
			c.l1Hits.Add(1)
			return box, true
		}
	}
	return CachedBox[T]{}, false
}

// SetLocal writes box directly into the local L1 shard with its full tag set and effective TTL,
// without touching L2 or creating a DeleteLocal visibility gap.
func SetLocal[T any](c *TwoTierCache, key string, box CachedBox[T], opts EntryOptions) {
	l1TTL := effectiveL1TTL(opts)
	if !box.Found {
		l1TTL = effectiveMissTTL(opts)
	}
	c.setLocal(key, box, l1TTL, opts.Tags)
}

// Write persists box to L1 (unless DisableLocalCacheWrite is set) and to L2 (unless DisableL2
// is set or L2 is unconfigured) with full tag indexing.
func Write[T any](ctx context.Context, c *TwoTierCache, key string, box CachedBox[T], opts EntryOptions) error {
	var l1TTL, l2TTL time.Duration
	if box.Found {
		l1TTL = effectiveL1TTL(opts)
		l2TTL = effectiveL2TTL(opts)
	} else {
		missTTL := effectiveMissTTL(opts)
		l1TTL = missTTL
		l2TTL = missTTL
	}

	if !opts.DisableLocalCacheWrite {
		c.setLocal(key, box, l1TTL, opts.Tags)
	}

	if !opts.DisableL2 && c.l2 != nil && l2TTL > 0 {
		encoded, err := json.Marshal(box)
		if err != nil {
			return fmt.Errorf("cache: marshal %q: %w", key, err)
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
			return fmt.Errorf("cache: L2 write %q: %w", key, err)
		}
	}
	return nil
}

// ProbeOnly checks L1 (zero-copy) and then L2 (unless DisableL2 is set) without
// acquiring single-flight locks or invoking any underlying data loader.
func ProbeOnly[T any](ctx context.Context, c *TwoTierCache, key string, opts ...EntryOptions) (CachedBox[T], bool, error) {
	var opt EntryOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	return probeOnly[T](ctx, c, key, opt, true)
}

func probeOnly[T any](ctx context.Context, c *TwoTierCache, key string, opt EntryOptions, recordStats bool) (CachedBox[T], bool, error) {
	if raw, ok := c.getLocal(key); ok {
		if box, typeOK := raw.(CachedBox[T]); typeOK {
			if recordStats {
				c.l1Hits.Add(1)
			}
			return box, true, nil
		}
	}
	if recordStats {
		c.l1Misses.Add(1)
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
			if recordStats {
				c.l2Misses.Add(1)
			}
			return CachedBox[T]{}, false, nil
		}
		return CachedBox[T]{}, false, fmt.Errorf("cache: L2 probe %q: %w", key, err)
	}

	var box CachedBox[T]
	if err := json.Unmarshal(payload, &box); err != nil {
		// Corrupted or incompatible wire payload: treat as miss rather than crashing.
		if recordStats {
			c.l2Misses.Add(1)
		}
		return CachedBox[T]{}, false, nil
	}

	if recordStats {
		c.l2Hits.Add(1)
	}

	if !opt.DisableLocalCacheWrite {
		l1TTL := effectiveL1TTL(opt)
		if !box.Found {
			l1TTL = effectiveMissTTL(opt)
		}
		if rem, pttlErr := pttlCmd.Result(); pttlErr == nil && rem > 0 && rem < l1TTL {
			l1TTL = rem
		}
		c.setLocal(key, box, l1TTL, opt.Tags)
	}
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
	if box, hit, err := probeOnly[T](ctx, c, key, opts, true); err != nil {
		return CachedBox[T]{}, err
	} else if hit {
		return box, nil
	}

	unlock := c.sf.Lock(key)
	defer unlock()

	// Double-check after acquiring the stripe lock so coalesced waiters avoid redundant loads.
	if box, hit, err := probeOnly[T](ctx, c, key, opts, false); err != nil {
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

	if err := Write(ctx, c, key, box, opts); err != nil {
		return CachedBox[T]{}, err
	}

	return box, nil
}

func estimateEntryBytes(key string, value any, tags []string) int64 {
	total := entryBaseOverhead + int64(len(key))
	for _, tag := range tags {
		total += int64(len(tag)) + 16
	}
	total += estimateValueBytes(value)
	return total
}

func estimateValueBytes(value any) int64 {
	if value == nil {
		return 0
	}
	if bSizer, ok := value.(boxByteSizer); ok {
		if n, handled := bSizer.cachedBoxEstimatedBytes(); handled {
			return n
		}
	}
	if sizer, ok := value.(ByteSizer); ok {
		if n := sizer.EstimatedBytes(); n > 0 {
			return n
		}
		return 0
	}
	switch v := value.(type) {
	case string:
		return 16 + int64(len(v))
	case []byte:
		return 24 + int64(len(v))
	case CachedBox[string]:
		return 24 + int64(len(v.Value))
	case CachedBox[[]byte]:
		return 32 + int64(len(v.Value))
	}
	return estimateReflectBytes(reflect.ValueOf(value), 0)
}

func estimateReflectBytes(v reflect.Value, depth int) int64 {
	if !v.IsValid() || depth > 4 {
		return 0
	}
	base := int64(v.Type().Size())
	switch v.Kind() {
	case reflect.String:
		return base + int64(v.Len())
	case reflect.Slice:
		if v.IsNil() {
			return base
		}
		n := v.Len()
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return base + int64(n)
		}
		const maxSample = 32
		if n == 0 {
			return base
		}
		sample := n
		if sample > maxSample {
			sample = maxSample
		}
		var sampled int64
		for i := 0; i < sample; i++ {
			sampled += estimateReflectBytes(v.Index(i), depth+1)
		}
		if sample < n {
			sampled = (sampled * int64(n)) / int64(sample)
		}
		return base + sampled
	case reflect.Array:
		n := v.Len()
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return base
		}
		var extra int64
		limit := n
		if limit > 32 {
			limit = 32
		}
		for i := 0; i < limit; i++ {
			extra += estimateReflectBytes(v.Index(i), depth+1) - int64(v.Type().Elem().Size())
		}
		if extra < 0 {
			extra = 0
		}
		return base + extra
	case reflect.Map:
		if v.IsNil() {
			return base
		}
		n := v.Len()
		if n == 0 {
			return base
		}
		const maxSample = 32
		iter := v.MapRange()
		var sampled int64
		count := 0
		for iter.Next() && count < maxSample {
			sampled += estimateReflectBytes(iter.Key(), depth+1) + estimateReflectBytes(iter.Value(), depth+1) + 16
			count++
		}
		if count > 0 && count < n {
			sampled = (sampled * int64(n)) / int64(count)
		}
		return base + sampled
	case reflect.Struct:
		var extra int64
		nf := v.NumField()
		for i := 0; i < nf; i++ {
			f := v.Field(i)
			child := estimateReflectBytes(f, depth+1)
			fieldBase := int64(f.Type().Size())
			if child > fieldBase {
				extra += child - fieldBase
			}
		}
		return base + extra
	case reflect.Pointer, reflect.Interface:
		if v.IsNil() {
			return base
		}
		return base + estimateReflectBytes(v.Elem(), depth+1)
	default:
		return base
	}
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
