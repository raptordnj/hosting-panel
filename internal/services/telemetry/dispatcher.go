package telemetry

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// HeaderWebhookSignature carries the optional HMAC-SHA256 signature ("sha256=<hex>").
	HeaderWebhookSignature = "X-Telemetry-Signature"
	// HeaderEventID carries the alert event ID for idempotent downstream receivers.
	HeaderEventID = "X-Telemetry-Event-ID"
	// HeaderDedupKey carries the deterministic alert deduplication key.
	HeaderDedupKey = "X-Telemetry-Dedup-Key"

	defaultWebhookTimeout = 5 * time.Second
	defaultMaxAttempts    = 3
	defaultInitialBackoff = 100 * time.Millisecond
	defaultMaxBackoff     = 5 * time.Second
	defaultBackoffMult    = 2.0
	defaultQueueSize      = 256
	defaultWorkers        = 1
)

// ComputeHMACSHA256 computes a "sha256=<hex>" HMAC-SHA256 signature over payload.
func ComputeHMACSHA256(secret string, payload []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(payload)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifyHMACSHA256 checks signature against payload in constant time.
func VerifyHMACSHA256(secret string, payload []byte, signature string) bool {
	if secret == "" || !strings.HasPrefix(signature, "sha256=") {
		return false
	}
	expected := ComputeHMACSHA256(secret, payload)
	return hmac.Equal([]byte(expected), []byte(signature))
}

// DeliveryError describes a failed sink delivery attempt and whether it should be retried.
type DeliveryError struct {
	StatusCode int
	Retryable  bool
	Err        error
}

func (e *DeliveryError) Error() string {
	if e.StatusCode > 0 {
		return fmt.Sprintf("delivery failed with status %d: %v", e.StatusCode, e.Err)
	}
	return fmt.Sprintf("delivery failed: %v", e.Err)
}

func (e *DeliveryError) Unwrap() error {
	return e.Err
}

// AlertSink delivers AlertEvents to a downstream channel (e.g., Webhook, Slack, SMTP, PagerDuty).
type AlertSink interface {
	Name() string
	Send(ctx context.Context, event AlertEvent) error
}

// WebhookConfig configures a WebhookSink.
type WebhookConfig struct {
	Name    string
	URL     string
	Secret  string
	Timeout time.Duration
	Headers map[string]string
	Client  *http.Client
}

// WebhookSink sends AlertEvents via HTTP POST with optional HMAC-SHA256 payload signing.
type WebhookSink struct {
	name    string
	url     string
	secret  string
	timeout time.Duration
	headers map[string]string
	client  *http.Client
}

// NewWebhookSink validates cfg and constructs a WebhookSink.
func NewWebhookSink(cfg WebhookConfig) (*WebhookSink, error) {
	if cfg.URL == "" {
		return nil, fmt.Errorf("%w: url is required", ErrInvalidWebhookConfig)
	}
	u, err := url.Parse(cfg.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("%w: invalid url %q", ErrInvalidWebhookConfig, cfg.URL)
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultWebhookTimeout
	}
	name := cfg.Name
	if name == "" {
		name = "webhook"
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{
			Timeout: timeout,
		}
	}
	return &WebhookSink{
		name:    name,
		url:     cfg.URL,
		secret:  cfg.Secret,
		timeout: timeout,
		headers: cloneStringMap(cfg.Headers),
		client:  client,
	}, nil
}

// Name returns the logical name of the webhook sink.
func (w *WebhookSink) Name() string {
	return w.name
}

// Send marshals event as JSON and delivers it via HTTP POST with optional HMAC-SHA256 signature.
func (w *WebhookSink) Send(ctx context.Context, event AlertEvent) error {
	payload, err := json.Marshal(event)
	if err != nil {
		return &DeliveryError{Retryable: false, Err: fmt.Errorf("marshal alert event: %w", err)}
	}

	reqCtx, cancel := context.WithTimeout(ctx, w.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, w.url, bytes.NewReader(payload))
	if err != nil {
		return &DeliveryError{Retryable: false, Err: fmt.Errorf("create webhook request: %w", err)}
	}

	req.Header.Set("Content-Type", "application/json")
	if event.ID != "" {
		req.Header.Set(HeaderEventID, event.ID)
	}
	if event.DeduplicationKey != "" {
		req.Header.Set(HeaderDedupKey, event.DeduplicationKey)
	}
	for k, v := range w.headers {
		req.Header.Set(k, v)
	}
	if w.secret != "" {
		req.Header.Set(HeaderWebhookSignature, ComputeHMACSHA256(w.secret, payload))
	}

	resp, err := w.client.Do(req)
	if err != nil {
		return &DeliveryError{Retryable: true, Err: err}
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}

	retryable := resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusRequestTimeout
	return &DeliveryError{
		StatusCode: resp.StatusCode,
		Retryable:  retryable,
		Err:        fmt.Errorf("webhook returned HTTP %d", resp.StatusCode),
	}
}

// DeadLetterEntry records an alert that exhausted delivery retries or failed permanently.
type DeadLetterEntry struct {
	Event        AlertEvent `json:"event"`
	SinkName     string     `json:"sink_name"`
	Attempts     int        `json:"attempts"`
	LastError    string     `json:"last_error"`
	DeadLettered time.Time  `json:"dead_lettered_at"`
}

// DLQSink persists dead-lettered alert events after retry exhaustion.
type DLQSink interface {
	Write(ctx context.Context, entry DeadLetterEntry) error
}

// MemoryDLQSink is a thread-safe in-memory DLQSink suitable for tests and fallback buffering.
type MemoryDLQSink struct {
	mu      sync.Mutex
	entries []DeadLetterEntry
}

// NewMemoryDLQSink creates an empty in-memory DLQ sink.
func NewMemoryDLQSink() *MemoryDLQSink {
	return &MemoryDLQSink{}
}

// Write appends entry to the in-memory dead-letter queue.
func (m *MemoryDLQSink) Write(_ context.Context, entry DeadLetterEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entries = append(m.entries, entry)
	return nil
}

// Entries returns a copy of all dead-lettered entries.
func (m *MemoryDLQSink) Entries() []DeadLetterEntry {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]DeadLetterEntry, len(m.entries))
	copy(out, m.entries)
	return out
}

// Len returns the number of entries recorded in the DLQ.
func (m *MemoryDLQSink) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.entries)
}

// DispatcherConfig configures retry backoff, concurrency, and queue depth for Dispatcher.
type DispatcherConfig struct {
	MaxAttempts       int
	InitialBackoff    time.Duration
	MaxBackoff        time.Duration
	BackoffMultiplier float64
	QueueSize         int
	Workers           int
	Sleep             func(ctx context.Context, d time.Duration) error
	Now               func() time.Time
}

// DispatcherStats reports atomic delivery counters for observability and verification.
type DispatcherStats struct {
	Delivered       uint64
	Retries         uint64
	DeadLettered    uint64
	PanicsRecovered uint64
}

// Dispatcher reliably dispatches AlertEvents to an AlertSink using exponential backoff retries,
// panic-safe worker goroutines, and DLQSink routing on exhaustion.
type Dispatcher struct {
	sink AlertSink
	dlq  DLQSink
	cfg  DispatcherConfig

	queue   chan AlertEvent
	closing chan struct{}

	closeMu   sync.RWMutex
	closed    bool
	startOnce sync.Once
	closeOnce sync.Once
	wg        sync.WaitGroup

	delivered       atomic.Uint64
	retries         atomic.Uint64
	deadLettered    atomic.Uint64
	panicsRecovered atomic.Uint64
}

// NewDispatcher creates a fault-tolerant alert Dispatcher.
func NewDispatcher(sink AlertSink, dlq DLQSink, cfg DispatcherConfig) (*Dispatcher, error) {
	if sink == nil {
		return nil, ErrNilSink
	}
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = defaultMaxAttempts
	}
	if cfg.InitialBackoff <= 0 {
		cfg.InitialBackoff = defaultInitialBackoff
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = defaultMaxBackoff
	}
	if cfg.MaxBackoff < cfg.InitialBackoff {
		cfg.MaxBackoff = cfg.InitialBackoff
	}
	if cfg.BackoffMultiplier < 1.0 {
		cfg.BackoffMultiplier = defaultBackoffMult
	}
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = defaultQueueSize
	}
	if cfg.Workers <= 0 {
		cfg.Workers = defaultWorkers
	}
	if cfg.Sleep == nil {
		cfg.Sleep = defaultSleep
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}

	return &Dispatcher{
		sink:    sink,
		dlq:     dlq,
		cfg:     cfg,
		queue:   make(chan AlertEvent, cfg.QueueSize),
		closing: make(chan struct{}),
	}, nil
}

// Start launches the configured pool of panic-safe background worker goroutines.
// Calling Start more than once is a no-op.
func (d *Dispatcher) Start(ctx context.Context) {
	d.startOnce.Do(func() {
		for i := 0; i < d.cfg.Workers; i++ {
			d.wg.Add(1)
			go d.workerLoop(ctx)
		}
	})
}

// Enqueue submits an AlertEvent for asynchronous delivery by the worker pool.
func (d *Dispatcher) Enqueue(ctx context.Context, event AlertEvent) error {
	d.closeMu.RLock()
	defer d.closeMu.RUnlock()

	if d.closed {
		return ErrDispatcherClosed
	}

	select {
	case d.queue <- event:
		return nil
	case <-d.closing:
		return ErrDispatcherClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close stops accepting new alerts, drains already-enqueued events, and waits for all workers to exit.
func (d *Dispatcher) Close() {
	d.closeOnce.Do(func() {
		close(d.closing)
		d.closeMu.Lock()
		d.closed = true
		close(d.queue)
		d.closeMu.Unlock()
		d.wg.Wait()
	})
}

// Stats returns a snapshot of dispatcher delivery counters.
func (d *Dispatcher) Stats() DispatcherStats {
	return DispatcherStats{
		Delivered:       d.delivered.Load(),
		Retries:         d.retries.Load(),
		DeadLettered:    d.deadLettered.Load(),
		PanicsRecovered: d.panicsRecovered.Load(),
	}
}

// Dispatch synchronously delivers a single AlertEvent with exponential backoff retries,
// panic recovery, and DLQ routing when delivery fails permanently or exhausts MaxAttempts.
func (d *Dispatcher) Dispatch(ctx context.Context, event AlertEvent) error {
	var lastErr error
	attempts := 0

	for attempt := 1; attempt <= d.cfg.MaxAttempts; attempt++ {
		attempts = attempt
		err := d.safeSend(ctx, event)
		if err == nil {
			d.delivered.Add(1)
			return nil
		}
		lastErr = err

		if !isRetryable(err) || attempt == d.cfg.MaxAttempts {
			break
		}

		backoff := d.backoffForAttempt(attempt)
		d.retries.Add(1)
		if sleepErr := d.cfg.Sleep(ctx, backoff); sleepErr != nil {
			lastErr = sleepErr
			break
		}
	}

	d.routeToDLQ(ctx, event, attempts, lastErr)
	return lastErr
}

func (d *Dispatcher) workerLoop(ctx context.Context) {
	defer d.wg.Done()
	for event := range d.queue {
		d.safeWorkerDispatch(ctx, event)
	}
}

func (d *Dispatcher) safeWorkerDispatch(ctx context.Context, event AlertEvent) {
	defer func() {
		if r := recover(); r != nil {
			d.panicsRecovered.Add(1)
			d.routeToDLQ(ctx, event, 1, fmt.Errorf("worker panic: %v", r))
		}
	}()
	_ = d.Dispatch(ctx, event)
}

func (d *Dispatcher) safeSend(ctx context.Context, event AlertEvent) (err error) {
	defer func() {
		if r := recover(); r != nil {
			d.panicsRecovered.Add(1)
			err = &DeliveryError{
				Retryable: true,
				Err:       fmt.Errorf("sink panicked: %v", r),
			}
		}
	}()
	return d.sink.Send(ctx, event)
}

func (d *Dispatcher) routeToDLQ(ctx context.Context, event AlertEvent, attempts int, lastErr error) {
	d.deadLettered.Add(1)
	if d.dlq == nil {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			d.panicsRecovered.Add(1)
		}
	}()
	errMsg := ""
	if lastErr != nil {
		errMsg = lastErr.Error()
	}
	_ = d.dlq.Write(ctx, DeadLetterEntry{
		Event:        event,
		SinkName:     d.sink.Name(),
		Attempts:     attempts,
		LastError:    errMsg,
		DeadLettered: d.cfg.Now(),
	})
}

func (d *Dispatcher) backoffForAttempt(attempt int) time.Duration {
	delay := float64(d.cfg.InitialBackoff)
	for i := 1; i < attempt; i++ {
		delay *= d.cfg.BackoffMultiplier
		if delay >= float64(d.cfg.MaxBackoff) {
			return d.cfg.MaxBackoff
		}
	}
	out := time.Duration(delay)
	if out > d.cfg.MaxBackoff {
		return d.cfg.MaxBackoff
	}
	return out
}

func isRetryable(err error) bool {
	var delErr *DeliveryError
	if errors.As(err, &delErr) {
		return delErr.Retryable
	}
	return true
}

func defaultSleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
