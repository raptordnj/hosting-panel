package addons

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"sync"

	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
	"github.com/hosting-panel/hosting-panel/internal/platform/eventbus"
	"github.com/hosting-panel/hosting-panel/internal/platform/telemetry"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
)

var nonPromIdentChar = regexp.MustCompile(`[^a-zA-Z0-9_]`)

func buildHostServices(addonID string, m sdk.AddonManifest, cfg RegistryConfig) sdk.HostServices {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	var dbSchema *sdk.DBSchemaInfo
	if m.Capabilities.DBSchema != "" {
		dbSchema = &sdk.DBSchemaInfo{
			SchemaName: m.Capabilities.DBSchema,
			AddonID:    addonID,
		}
	}

	var addonCfg map[string]string
	if cfg.AddonConfigs != nil {
		addonCfg = cfg.AddonConfigs[addonID]
	}

	return sdk.HostServices{
		AddonID:   addonID,
		Logger:    logger.With("addon_id", addonID),
		DBSchema:  dbSchema,
		Cache:     newScopedCache(addonID, cfg.Cache, cfg.CacheInvalidator),
		Events:    newScopedEventPublisher(addonID, m.Capabilities.Events, cfg.OutboxPublisher, cfg.EventBus),
		Telemetry: newScopedTelemetry(addonID, cfg.Telemetry),
		Config:    sdk.NewMapConfig(addonCfg),
	}
}

type scopedCache struct {
	prefix      string
	twoTier     *cache.TwoTierCache
	invalidator cache.Invalidator

	// Fallback thread-safe memory store when TwoTierCache is nil (unit tests).
	mu       sync.RWMutex
	fallback map[string][]byte
}

func newScopedCache(addonID string, twoTier *cache.TwoTierCache, inv cache.Invalidator) sdk.ScopedCache {
	c := &scopedCache{
		prefix:      "addon:" + addonID + ":",
		twoTier:     twoTier,
		invalidator: inv,
	}
	if twoTier == nil {
		c.fallback = make(map[string][]byte)
	}
	return c
}

func (c *scopedCache) Prefix() string { return c.prefix }

func (c *scopedCache) checkKey(key string) error {
	if !strings.HasPrefix(key, c.prefix) || len(key) == len(c.prefix) {
		return fmt.Errorf("%w: cache key %q outside addon prefix %q", ErrScopeViolation, key, c.prefix)
	}
	return nil
}

func (c *scopedCache) checkTags(tags []string) error {
	for _, t := range tags {
		if !strings.HasPrefix(t, c.prefix) || len(t) == len(c.prefix) {
			return fmt.Errorf("%w: cache tag %q outside addon prefix %q", ErrScopeViolation, t, c.prefix)
		}
	}
	return nil
}

func (c *scopedCache) Get(ctx context.Context, key string) ([]byte, bool, error) {
	if err := c.checkKey(key); err != nil {
		return nil, false, err
	}
	if c.twoTier == nil {
		c.mu.RLock()
		val, ok := c.fallback[key]
		c.mu.RUnlock()
		if !ok {
			return nil, false, nil
		}
		cp := make([]byte, len(val))
		copy(cp, val)
		return cp, true, nil
	}

	box, hit, err := cache.ProbeOnly[[]byte](ctx, c.twoTier, key)
	if err != nil || !hit || !box.Found {
		return nil, false, err
	}
	cp := make([]byte, len(box.Value))
	copy(cp, box.Value)
	return cp, true, nil
}

func (c *scopedCache) Set(ctx context.Context, key string, value []byte, opts sdk.CacheEntryOptions) error {
	if err := c.checkKey(key); err != nil {
		return err
	}
	if err := c.checkTags(opts.Tags); err != nil {
		return err
	}
	cp := make([]byte, len(value))
	copy(cp, value)

	if c.twoTier == nil {
		c.mu.Lock()
		c.fallback[key] = cp
		c.mu.Unlock()
		return nil
	}

	// Evict prior local value so GetOrLoad deterministically writes the new immutable snapshot.
	c.twoTier.DeleteLocal([]string{key}, nil)
	if c.invalidator != nil {
		_ = c.invalidator.Evict(ctx, []string{key}, nil)
	}

	_, err := cache.GetOrLoad[[]byte](ctx, c.twoTier, key, cache.EntryOptions{
		L1TTL:     opts.L1TTL,
		L2TTL:     opts.L2TTL,
		MissTTL:   opts.MissTTL,
		DisableL2: opts.DisableL2,
		Tags:      append([]string(nil), opts.Tags...),
	}, func(context.Context) ([]byte, bool, error) {
		return cp, true, nil
	})
	return err
}

func (c *scopedCache) Evict(ctx context.Context, keys []string, tags []string) error {
	for _, k := range keys {
		if err := c.checkKey(k); err != nil {
			return err
		}
	}
	if err := c.checkTags(tags); err != nil {
		return err
	}
	if c.twoTier == nil {
		c.mu.Lock()
		for _, k := range keys {
			delete(c.fallback, k)
		}
		c.mu.Unlock()
		return nil
	}
	if c.invalidator != nil {
		return c.invalidator.Evict(ctx, keys, tags)
	}
	c.twoTier.DeleteLocal(keys, tags)
	return nil
}

type addonDomainEvent struct {
	name    string
	addonID string
	evt     sdk.OutboxEvent
	traceID string
}

func (e addonDomainEvent) EventName() string       { return e.name }
func (e addonDomainEvent) AggregateID() string     { return e.evt.AggregateID }
func (e addonDomainEvent) IdempotencyKey() string  { return e.evt.IdempotencyKey }
func (e addonDomainEvent) TraceID() string         { return e.traceID }
func (e addonDomainEvent) PayloadJSON() ([]byte, error) {
	if len(e.evt.PayloadJSON) == 0 {
		return []byte(`{}`), nil
	}
	if !json.Valid(e.evt.PayloadJSON) {
		return nil, fmt.Errorf("addons: invalid JSON payload for event %q", e.name)
	}
	return append([]byte(nil), e.evt.PayloadJSON...), nil
}

type scopedEventPublisher struct {
	addonID         string
	allowedEvents   map[string]struct{}
	outboxPublisher func(ctx context.Context, evt sdk.OutboxEvent) error
	bus             *eventbus.Bus
}

func newScopedEventPublisher(
	addonID string,
	declaredEvents []string,
	outboxPub func(ctx context.Context, evt sdk.OutboxEvent) error,
	bus *eventbus.Bus,
) sdk.EventPublisher {
	return &scopedEventPublisher{
		addonID:         addonID,
		allowedEvents:   toStringSet(declaredEvents),
		outboxPublisher: outboxPub,
		bus:             bus,
	}
}

func (p *scopedEventPublisher) Publish(ctx context.Context, evt sdk.OutboxEvent) error {
	name := strings.TrimSpace(evt.EventName)
	if name == "" {
		return fmt.Errorf("%w: event name must not be empty", ErrScopeViolation)
	}
	if _, ok := p.allowedEvents[name]; !ok {
		return fmt.Errorf("%w: addon %q attempted to publish undeclared event %q", ErrScopeViolation, p.addonID, name)
	}
	if len(evt.PayloadJSON) > 0 && !json.Valid(evt.PayloadJSON) {
		return fmt.Errorf("%w: invalid JSON payload for event %q", ErrInvalidManifest, name)
	}

	if p.outboxPublisher != nil {
		if err := p.outboxPublisher(ctx, evt); err != nil {
			return err
		}
	}
	if p.bus != nil {
		domainEvt := addonDomainEvent{
			name:    name,
			addonID: p.addonID,
			evt:     evt,
			traceID: telemetry.TraceIDFromContext(ctx),
		}
		return p.bus.Publish(ctx, domainEvt)
	}
	return nil
}

type scopedTelemetry struct {
	prefix string
	reg    *telemetry.Registry
}

func newScopedTelemetry(addonID string, reg *telemetry.Registry) sdk.Telemetry {
	slug := nonPromIdentChar.ReplaceAllString(strings.ReplaceAll(addonID, "-", "_"), "_")
	return &scopedTelemetry{
		prefix: "panel_addon_" + slug + "_",
		reg:    reg,
	}
}

func (t *scopedTelemetry) metricName(name string) string {
	sanitized := nonPromIdentChar.ReplaceAllString(strings.TrimSpace(name), "_")
	if sanitized == "" {
		sanitized = "unnamed"
	}
	return t.prefix + sanitized
}

func (t *scopedTelemetry) IncCounter(name string, labels ...string) {
	if t.reg == nil {
		return
	}
	c := t.reg.NewCounter(t.metricName(name), "Addon counter "+name, labelNamesForCount(len(labels))...)
	c.Inc(labels...)
}

func (t *scopedTelemetry) SetGauge(name string, value float64, labels ...string) {
	if t.reg == nil {
		return
	}
	g := t.reg.NewGauge(t.metricName(name), "Addon gauge "+name, labelNamesForCount(len(labels))...)
	g.Set(value, labels...)
}

func (t *scopedTelemetry) ObserveHistogram(name string, value float64, labels ...string) {
	if t.reg == nil {
		return
	}
	h := t.reg.NewHistogram(t.metricName(name), "Addon histogram "+name, telemetry.DefaultLatencyBuckets, labelNamesForCount(len(labels))...)
	h.Observe(value, labels...)
}

func labelNamesForCount(n int) []string {
	if n <= 0 {
		return nil
	}
	out := make([]string, n)
	for i := 0; i < n; i++ {
		out[i] = fmt.Sprintf("l%d", i)
	}
	return out
}
