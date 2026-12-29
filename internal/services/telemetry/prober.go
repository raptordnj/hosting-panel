package telemetry

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
)

const (
	defaultProbeTimeout = 5 * time.Second
	defaultMaxBodyBytes = 1 << 20 // 1 MiB safety cap for HTTP probe bodies
)

// AgentProber delegates command health probes to a remote or local Node Agent.
type AgentProber interface {
	RunCommandProbe(ctx context.Context, spec ProbeSpec) (ProbeResult, error)
}

// GRPCAgentProber adapts a generated agentv1.NodeAgentServiceClient to AgentProber.
type GRPCAgentProber struct {
	client agentv1.NodeAgentServiceClient
}

// NewGRPCAgentProber wraps a NodeAgentServiceClient for command probe execution.
func NewGRPCAgentProber(client agentv1.NodeAgentServiceClient) *GRPCAgentProber {
	return &GRPCAgentProber{client: client}
}

// RunCommandProbe invokes NodeAgentService.RunHealthProbe with PROBE_TYPE_COMMAND.
func (g *GRPCAgentProber) RunCommandProbe(ctx context.Context, spec ProbeSpec) (ProbeResult, error) {
	if g == nil || g.client == nil {
		return ProbeResult{}, ErrNilAgentProber
	}

	timeoutMs := int32(spec.Timeout.Milliseconds())
	if timeoutMs <= 0 {
		timeoutMs = int32(defaultProbeTimeout.Milliseconds())
	}

	resp, err := g.client.RunHealthProbe(ctx, &agentv1.RunHealthProbeRequest{
		AppId:     spec.AppID,
		ProbeType: agentv1.ProbeType_PROBE_TYPE_COMMAND,
		Command:   spec.Command(),
		TimeoutMs: timeoutMs,
	})
	if err != nil {
		return ProbeResult{}, err
	}

	checkedAt := time.Now().UTC()
	if ms := resp.GetCheckedAtUnixMs(); ms > 0 {
		checkedAt = time.UnixMilli(ms).UTC()
	}

	res := ProbeResult{
		ProbeID:    spec.ID,
		AppID:      spec.AppID,
		Kind:       spec.Kind,
		Type:       spec.Type,
		Healthy:    resp.GetHealthy(),
		StatusCode: int(resp.GetStatusCode()),
		Latency:    time.Duration(resp.GetLatencyMs()) * time.Millisecond,
		Message:    resp.GetMessage(),
		CheckedAt:  checkedAt,
	}
	if !res.Healthy && res.Err == "" {
		res.Err = res.Message
	}
	return res, nil
}

// ProberOption configures a Prober instance.
type ProberOption func(*Prober)

// WithHTTPClient sets a custom HTTP client for HTTP health probes.
func WithHTTPClient(client *http.Client) ProberOption {
	return func(p *Prober) {
		if client != nil {
			p.httpClient = client
		}
	}
}

// WithAgentProber sets the AgentProber used for command health probes.
func WithAgentProber(agent AgentProber) ProberOption {
	return func(p *Prober) {
		p.agent = agent
	}
}

// WithDefaultTimeout overrides the fallback per-probe timeout when spec.Timeout is zero.
func WithDefaultTimeout(d time.Duration) ProberOption {
	return func(p *Prober) {
		if d > 0 {
			p.defaultTimeout = d
		}
	}
}

// WithClock overrides the clock used to timestamp probe results.
func WithClock(now func() time.Time) ProberOption {
	return func(p *Prober) {
		if now != nil {
			p.now = now
		}
	}
}

// WithMaxBodyBytes overrides the maximum HTTP response body size read for body assertions.
func WithMaxBodyBytes(n int64) ProberOption {
	return func(p *Prober) {
		if n > 0 {
			p.maxBodyBytes = n
		}
	}
}

// Prober executes fault-tolerant HTTP, TCP, and delegated Command readiness/liveness probes
// with per-probe timeouts and thread-safe consecutive-failure tracking.
type Prober struct {
	httpClient     *http.Client
	agent          AgentProber
	defaultTimeout time.Duration
	maxBodyBytes   int64
	now            func() time.Time

	mu       sync.Mutex
	failures map[string]int
}

// NewProber constructs a Prober with safe defaults.
func NewProber(opts ...ProberOption) *Prober {
	p := &Prober{
		httpClient: &http.Client{
			Transport: &http.Transport{
				MaxIdleConns:        64,
				IdleConnTimeout:     30 * time.Second,
				DisableKeepAlives:   false,
				TLSHandshakeTimeout: 5 * time.Second,
			},
		},
		defaultTimeout: defaultProbeTimeout,
		maxBodyBytes:   defaultMaxBodyBytes,
		now:            func() time.Time { return time.Now().UTC() },
		failures:       make(map[string]int),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(p)
		}
	}
	return p
}

// Run executes a single probe according to spec, enforcing its per-probe timeout and updating
// consecutive failure tracking atomically. Run never panics.
func (p *Prober) Run(ctx context.Context, spec ProbeSpec) ProbeResult {
	start := p.now()
	res := ProbeResult{
		ProbeID:   spec.ID,
		AppID:     spec.AppID,
		Kind:      spec.Kind,
		Type:      spec.Type,
		CheckedAt: start,
	}

	if err := spec.Validate(); err != nil {
		res.Healthy = false
		res.Err = err.Error()
		res.Message = "invalid probe specification"
		res.ConsecutiveFailures = p.recordOutcome(spec.TrackingKey(), false)
		return res
	}

	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = p.defaultTimeout
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	switch spec.Type {
	case ProbeTypeHTTP:
		res = p.runHTTP(probeCtx, spec, start)
	case ProbeTypeTCP:
		res = p.runTCP(probeCtx, spec, start)
	case ProbeTypeCommand:
		res = p.runCommand(probeCtx, spec, start)
	default:
		res.Healthy = false
		res.Err = fmt.Sprintf("unsupported probe type %q", spec.Type)
	}

	res.ConsecutiveFailures = p.recordOutcome(spec.TrackingKey(), res.Healthy)
	return res
}

// ConsecutiveFailures returns the current consecutive failure count for the given probe tracking key.
func (p *Prober) ConsecutiveFailures(key string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.failures[key]
}

// ResetFailures resets consecutive failure tracking for the given probe tracking key.
func (p *Prober) ResetFailures(key string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.failures, key)
}

func (p *Prober) recordOutcome(key string, healthy bool) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if healthy {
		p.failures[key] = 0
		return 0
	}
	p.failures[key]++
	return p.failures[key]
}

func (p *Prober) runHTTP(ctx context.Context, spec ProbeSpec, start time.Time) ProbeResult {
	res := ProbeResult{
		ProbeID:   spec.ID,
		AppID:     spec.AppID,
		Kind:      spec.Kind,
		Type:      spec.Type,
		CheckedAt: start,
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, spec.URL, nil)
	if err != nil {
		res.Latency = p.now().Sub(start)
		if res.Latency < 0 {
			res.Latency = 0
		}
		res.Err = fmt.Sprintf("build http request: %v", err)
		return res
	}
	for k, v := range spec.Headers() {
		req.Header.Set(k, v)
	}

	resp, err := p.httpClient.Do(req)
	res.Latency = p.now().Sub(start)
	if res.Latency < 0 {
		res.Latency = 0
	}
	if err != nil {
		res.Err = fmt.Sprintf("http request failed: %v", err)
		return res
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	res.StatusCode = resp.StatusCode

	// Verify status code.
	statusOK := false
	if spec.ExpectedStatusCode > 0 {
		statusOK = resp.StatusCode == spec.ExpectedStatusCode
	} else {
		statusOK = resp.StatusCode >= 200 && resp.StatusCode < 300
	}
	if !statusOK {
		res.Healthy = false
		res.Err = fmt.Sprintf("unexpected status code %d", resp.StatusCode)
		res.Message = res.Err
		return res
	}

	// Verify optional body substring within bounded read limit.
	if spec.ExpectedBodySubstring != "" {
		bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, p.maxBodyBytes))
		if readErr != nil {
			res.Healthy = false
			res.Err = fmt.Sprintf("read http response body: %v", readErr)
			return res
		}
		if !strings.Contains(string(bodyBytes), spec.ExpectedBodySubstring) {
			res.Healthy = false
			res.Err = fmt.Sprintf("response body missing expected substring %q", spec.ExpectedBodySubstring)
			res.Message = res.Err
			return res
		}
	}

	res.Healthy = true
	res.Message = fmt.Sprintf("http %d ok", resp.StatusCode)
	return res
}

func (p *Prober) runTCP(ctx context.Context, spec ProbeSpec, start time.Time) ProbeResult {
	res := ProbeResult{
		ProbeID:   spec.ID,
		AppID:     spec.AppID,
		Kind:      spec.Kind,
		Type:      spec.Type,
		CheckedAt: start,
	}

	addr := net.JoinHostPort(spec.Host, strconv.Itoa(spec.Port))
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	res.Latency = p.now().Sub(start)
	if res.Latency < 0 {
		res.Latency = 0
	}
	if err != nil {
		res.Healthy = false
		res.Err = fmt.Sprintf("tcp dial %s failed: %v", addr, err)
		res.Message = res.Err
		return res
	}
	_ = conn.Close()

	res.Healthy = true
	res.Message = fmt.Sprintf("tcp %s connected", addr)
	return res
}

func (p *Prober) runCommand(ctx context.Context, spec ProbeSpec, start time.Time) (res ProbeResult) {
	res = ProbeResult{
		ProbeID:   spec.ID,
		AppID:     spec.AppID,
		Kind:      spec.Kind,
		Type:      spec.Type,
		CheckedAt: start,
	}

	if p.agent == nil {
		res.Healthy = false
		res.Err = ErrNilAgentProber.Error()
		res.Message = res.Err
		return res
	}

	defer func() {
		if r := recover(); r != nil {
			res.Healthy = false
			res.Latency = p.now().Sub(start)
			if res.Latency < 0 {
				res.Latency = 0
			}
			res.Err = fmt.Sprintf("agent prober panicked: %v", r)
			res.Message = res.Err
		}
	}()

	agentRes, err := p.agent.RunCommandProbe(ctx, spec)
	elapsed := p.now().Sub(start)
	if elapsed < 0 {
		elapsed = 0
	}
	if err != nil {
		res.Healthy = false
		res.Latency = elapsed
		res.Err = fmt.Sprintf("command probe failed: %v", err)
		res.Message = res.Err
		return res
	}

	if agentRes.ProbeID == "" {
		agentRes.ProbeID = spec.ID
	}
	if agentRes.AppID == "" {
		agentRes.AppID = spec.AppID
	}
	if agentRes.Kind == "" {
		agentRes.Kind = spec.Kind
	}
	if agentRes.Type == "" {
		agentRes.Type = spec.Type
	}
	if agentRes.CheckedAt.IsZero() {
		agentRes.CheckedAt = start
	}
	if agentRes.Latency == 0 {
		agentRes.Latency = elapsed
	}
	return agentRes
}
