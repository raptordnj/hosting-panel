package rpc

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	addonv1 "github.com/hosting-panel/hosting-panel/gen/addon/v1"
	"github.com/hosting-panel/hosting-panel/internal/core/addons"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
	"github.com/hosting-panel/hosting-panel/internal/platform/telemetry"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
	"github.com/hosting-panel/hosting-panel/pkg/sdk/addonrpc"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

const (
	defaultRPCTimeout       = 5 * time.Second
	defaultHTTPRPCTimeout   = 5 * time.Minute
	defaultUISlotsTimeout   = 1500 * time.Millisecond
	defaultMaxHTTPBodyBytes = addonrpc.DefaultMaxMessageBytes
)

var hopByHopHeaders = map[string]struct{}{
	"Connection":          {},
	"Keep-Alive":          {},
	"Proxy-Authenticate":  {},
	"Proxy-Authorization": {},
	"Te":                  {},
	"Trailer":             {},
	"Trailers":            {},
	"Transfer-Encoding":   {},
	"Upgrade":             {},
}

// ProxyConfig configures a Tier-2 out-of-process ProxyAddon implementing pkg/sdk.Addon.
type ProxyConfig struct {
	// Bundle is the cryptographically verified bundle metadata (optional for direct-client tests).
	Bundle *VerifiedBundle
	// Supervisor manages the OS daemon process over a 0600 Unix domain socket (optional when Client or RemoteAddr is set).
	Supervisor *Supervisor
	// Client optionally injects a pre-dialed gRPC client (useful for unit tests or custom mTLS dials).
	Client addonv1.AddonServiceClient
	// RemoteAddr + TLSConfig optionally configure a remote mTLS Tier-2 addon target instead of a local Unix socket.
	RemoteAddr string
	TLSConfig  *tls.Config
	// SafeMode loads manifest metadata without launching the OS daemon process.
	SafeMode bool
	// DBDSN is the least-privilege PostgreSQL DSN bound to addon_role_<slug> forwarded during Init.
	DBDSN string
	// HostBroker optionally owns the per-addon 0600 Unix-socket HostBrokerServer,
	// closed and unlinked automatically on ShutdownProcess.
	HostBroker *HostBrokerServer
	// HostBrokerSocket overrides the HostBrokerService socket path forwarded in InitRequest
	// (defaults to HostBroker.SocketPath() when HostBroker is set).
	HostBrokerSocket string
	// RPCTimeout caps fast control/lifecycle gRPC calls (default 5s).
	RPCTimeout time.Duration
	// HTTPRPCTimeout caps proxied HandleHTTP gRPC calls (default 5m, allowing
	// long-running engine installs and container pulls/builds without aborting at 5s).
	// When unset and RPCTimeout is explicitly configured, falls back to RPCTimeout.
	HTTPRPCTimeout time.Duration
	// MaxHTTPBodyBytes caps proxied HTTP request/response bodies (default 4 MiB).
	MaxHTTPBodyBytes int64
	Logger           *slog.Logger
}

// ProxyAddon implements pkg/sdk.Addon and pkg/sdk.MigrationProvider by proxying all
// lifecycle, HTTP, hook, event, workflow, health, and UI slot operations over gRPC
// to an isolated Tier-2 out-of-process daemon.
type ProxyAddon struct {
	cfg    ProxyConfig
	logger *slog.Logger

	mu               sync.RWMutex
	manifest         sdk.AddonManifest
	routesMeta       []addonrpc.RouteMeta
	hooksMeta        []addonrpc.SyncHookMeta
	eventsMeta       []addonrpc.AsyncEventMeta
	workflowsMeta    []addonrpc.WorkflowMeta
	migrations       []sdk.MigrationSpec
	cachedUISlots    []sdk.UISlotContribution
	conn             *grpc.ClientConn
	client           addonv1.AddonServiceClient
	lastHost         *sdk.HostServices
	initialized      bool
	started          bool
	lastRestartError string
}

var (
	_ sdk.Addon             = (*ProxyAddon)(nil)
	_ sdk.MigrationProvider = (*ProxyAddon)(nil)
)

// NewProxyAddon constructs a ProxyAddon, starting its supervisor (unless SafeMode is true),
// dialing gRPC, discovering routes/hooks/events/workflows/UI slots via GetManifest & GetUISlots,
// and verifying consistency against the signed BundleManifest when provided.
func NewProxyAddon(ctx context.Context, cfg ProxyConfig) (*ProxyAddon, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	explicitRPCTimeout := cfg.RPCTimeout > 0
	if cfg.RPCTimeout <= 0 {
		cfg.RPCTimeout = defaultRPCTimeout
	}
	if cfg.HTTPRPCTimeout <= 0 {
		if explicitRPCTimeout {
			cfg.HTTPRPCTimeout = cfg.RPCTimeout
		} else {
			cfg.HTTPRPCTimeout = defaultHTTPRPCTimeout
		}
	}
	if cfg.MaxHTTPBodyBytes <= 0 {
		cfg.MaxHTTPBodyBytes = defaultMaxHTTPBodyBytes
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	p := &ProxyAddon{
		cfg:    cfg,
		logger: logger,
	}
	if cfg.Bundle != nil {
		p.manifest = cfg.Bundle.SDKManifest
	}

	if cfg.Supervisor != nil {
		cfg.Supervisor.SetCallbacks(p.handleProcessCrash, p.handleProcessRestart)
	}

	// In SafeMode, never spawn the external OS binary; return a valid stopped proxy from signed metadata.
	if cfg.SafeMode {
		if cfg.Bundle == nil {
			return nil, errors.New("addonrpc: SafeMode requires verified Bundle metadata")
		}
		return p, nil
	}

	if err := p.ensureConnectedAndDiscover(ctx); err != nil {
		_ = p.closeConn()
		return nil, err
	}
	return p, nil
}

// Supervisor returns the underlying OS daemon supervisor, or nil for remote/direct clients.
func (p *ProxyAddon) Supervisor() *Supervisor { return p.cfg.Supervisor }

// PID returns the live OS PID of the supervised daemon, or 0 if not running.
func (p *ProxyAddon) PID() int {
	if p.cfg.Supervisor == nil {
		return 0
	}
	return p.cfg.Supervisor.PID()
}

// RestartCount returns the number of daemon restarts performed by the supervisor.
func (p *ProxyAddon) RestartCount() int {
	if p.cfg.Supervisor == nil {
		return 0
	}
	return p.cfg.Supervisor.RestartCount()
}

// SocketPath returns the Unix domain socket path for a supervised daemon.
func (p *ProxyAddon) SocketPath() string {
	if p.cfg.Supervisor == nil {
		return ""
	}
	return p.cfg.Supervisor.SocketPath()
}

// HostBrokerSocketPath returns the per-addon 0600 Unix domain socket path for HostBrokerService, if configured.
func (p *ProxyAddon) HostBrokerSocketPath() string {
	if s := strings.TrimSpace(p.cfg.HostBrokerSocket); s != "" {
		return s
	}
	if p.cfg.HostBroker != nil {
		return p.cfg.HostBroker.SocketPath()
	}
	return ""
}

// ShutdownProcess forcefully ensures any supervised daemon, gRPC connection, and per-addon
// HostBrokerServer socket are closed and unlinked (used during Kernel.Close or when persisted
// state disables an external addon).
func (p *ProxyAddon) ShutdownProcess(ctx context.Context) error {
	_ = p.closeConn()
	var supErr, brokerErr error
	if p.cfg.Supervisor != nil {
		supErr = p.cfg.Supervisor.Stop(ctx)
	}
	if p.cfg.HostBroker != nil {
		brokerErr = p.cfg.HostBroker.Close()
	}
	return errors.Join(supErr, brokerErr)
}

// Manifest returns the verified sdk.AddonManifest for registration in addons.Registry.
func (p *ProxyAddon) Manifest() sdk.AddonManifest {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.manifest
}

// Migrations returns any isolated schema migrations advertised by the Tier-2 addon.
func (p *ProxyAddon) Migrations() []sdk.MigrationSpec {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if len(p.migrations) == 0 {
		return nil
	}
	out := make([]sdk.MigrationSpec, len(p.migrations))
	copy(out, p.migrations)
	return out
}

// Init invokes AddonService.Init over gRPC, forwarding addon ID, isolated DB schema/DSN, and config.
func (p *ProxyAddon) Init(ctx context.Context, host sdk.HostServices) error {
	hostCopy := host
	p.mu.Lock()
	p.lastHost = &hostCopy
	p.mu.Unlock()

	if err := p.ensureConnectedAndDiscover(ctx); err != nil {
		return err
	}
	if err := p.sendInit(ctx, hostCopy); err != nil {
		return err
	}
	p.mu.Lock()
	p.initialized = true
	p.mu.Unlock()
	return nil
}

// Start ensures the external process is running & connected, replays Init if needed,
// invokes AddonService.Start over gRPC, and refreshes UI slots.
func (p *ProxyAddon) Start(ctx context.Context) error {
	restartedProcess := p.cfg.Supervisor != nil && !p.cfg.Supervisor.Running()
	if err := p.ensureConnectedAndDiscover(ctx); err != nil {
		return err
	}

	p.mu.RLock()
	host := p.lastHost
	wasInit := p.initialized
	p.mu.RUnlock()

	if restartedProcess && host != nil {
		if err := p.sendInit(ctx, *host); err != nil {
			return err
		}
		p.mu.Lock()
		p.initialized = true
		p.mu.Unlock()
	} else if !wasInit && host != nil {
		if err := p.sendInit(ctx, *host); err != nil {
			return err
		}
		p.mu.Lock()
		p.initialized = true
		p.mu.Unlock()
	}

	client, err := p.currentClient()
	if err != nil {
		return err
	}
	rpcCtx, cancel := p.withTimeout(ctx)
	defer cancel()

	resp, err := client.Start(rpcCtx, &addonv1.StartRequest{})
	if err != nil {
		return fmt.Errorf("addonrpc: start %q: %w", p.Manifest().ID, err)
	}
	if !resp.GetOk() && resp.GetError() != "" {
		return fmt.Errorf("addonrpc: start %q: %s", p.Manifest().ID, resp.GetError())
	}

	p.mu.Lock()
	p.started = true
	p.lastRestartError = ""
	p.mu.Unlock()

	_ = p.refreshUISlots(ctx)
	return nil
}

func isAddonAlreadyGoneErr(err error) bool {
	if err == nil {
		return false
	}
	if status.Code(err) == codes.Unavailable {
		return true
	}
	return errors.Is(err, syscall.ENOENT) ||
		errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, net.ErrClosed)
}

// Stop invokes AddonService.Stop over gRPC, closes the gRPC client connection,
// gracefully shuts down the supervised OS process (SIGTERM -> SIGKILL), and closes
// + unlinks the per-addon HostBrokerServer socket (restarted automatically on Start).
func (p *ProxyAddon) Stop(ctx context.Context) error {
	p.mu.Lock()
	p.started = false
	p.mu.Unlock()

	var rpcErr error
	daemonRunning := p.cfg.Supervisor == nil || p.cfg.Supervisor.Running()
	if daemonRunning {
		if client, err := p.currentClient(); err == nil {
			rpcCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			_, rpcErr = client.Stop(rpcCtx, &addonv1.StopRequest{})
			cancel()
			if isAddonAlreadyGoneErr(rpcErr) {
				rpcErr = nil
			}
		}
	}
	_ = p.closeConn()

	var supErr error
	if p.cfg.Supervisor != nil {
		supErr = p.cfg.Supervisor.Stop(ctx)
	}
	var brokerErr error
	if p.cfg.HostBroker != nil {
		brokerErr = p.cfg.HostBroker.Close()
	}
	return errors.Join(rpcErr, supErr, brokerErr)
}

// Health probes the live Tier-2 daemon via AddonService.Health and enriches admin diagnostics
// with supervised OS PID and restart count. If the daemon process is dead or unreachable,
// returns HealthDegraded immediately so /readyz reports degraded without blocking core.
func (p *ProxyAddon) Health(ctx context.Context) sdk.HealthStatus {
	now := time.Now().UTC()

	if p.cfg.Supervisor != nil && !p.cfg.Supervisor.Running() {
		msg := "external addon process is not running"
		if exitErr := p.cfg.Supervisor.LastExitError(); exitErr != nil {
			msg = fmt.Sprintf("external addon process exited: %v", exitErr)
		}
		return sdk.HealthStatus{
			State:   sdk.HealthDegraded,
			Message: msg,
			Details: map[string]string{
				"pid":      "0",
				"restarts": strconv.Itoa(p.cfg.Supervisor.RestartCount()),
			},
			CheckedAt: now,
		}
	}

	client, err := p.currentClient()
	if err != nil {
		return sdk.HealthStatus{
			State:     sdk.HealthDegraded,
			Message:   err.Error(),
			CheckedAt: now,
		}
	}

	rpcCtx, cancel := p.withTimeout(ctx)
	defer cancel()

	resp, err := client.Health(rpcCtx, &addonv1.HealthRequest{})
	if err != nil {
		return sdk.HealthStatus{
			State:   sdk.HealthDegraded,
			Message: fmt.Sprintf("gRPC health probe failed: %v", err),
			Details: p.supervisorDetails(),
			CheckedAt: now,
		}
	}

	h := addonrpc.HealthFromProto(resp)
	if h.Details == nil {
		h.Details = make(map[string]string)
	}
	for k, v := range p.supervisorDetails() {
		h.Details[k] = v
	}
	if h.CheckedAt.IsZero() {
		h.CheckedAt = now
	}
	return h
}

// Routes returns pkg/sdk.RouteSpecs whose handlers proxy authenticated HTTP requests
// to AddonService.HandleHTTP with bounded body sizes, header sanitization, and fail-closed errors.
func (p *ProxyAddon) Routes() []sdk.RouteSpec {
	p.mu.RLock()
	metas := append([]addonrpc.RouteMeta(nil), p.routesMeta...)
	p.mu.RUnlock()

	routes := make([]sdk.RouteSpec, 0, len(metas))
	for _, meta := range metas {
		policy := meta.CachePolicy
		routes = append(routes, sdk.RouteSpec{
			Method:             meta.Method,
			Path:               meta.Path,
			RequiredPermission: meta.RequiredPermission,
			CachePolicy:        policy,
			Handler:            p.makeProxyHTTPHandler(policy),
		})
	}
	return routes
}

// SyncHooks returns pkg/sdk.SyncHookSpecs forwarding to AddonService.InvokeSyncHook.
func (p *ProxyAddon) SyncHooks() []sdk.SyncHookSpec {
	p.mu.RLock()
	metas := append([]addonrpc.SyncHookMeta(nil), p.hooksMeta...)
	p.mu.RUnlock()

	out := make([]sdk.SyncHookSpec, 0, len(metas))
	for _, meta := range metas {
		hookName := meta.Name
		out = append(out, sdk.SyncHookSpec{
			Name:          meta.Name,
			Priority:      meta.Priority,
			Timeout:       meta.Timeout,
			FailurePolicy: meta.FailurePolicy,
			Handler: func(ctx context.Context, evt sdk.HookEvent) (sdk.HookResult, error) {
				client, err := p.currentClient()
				if err != nil {
					return sdk.HookResult{}, err
				}
				evt.Name = hookName
				req, err := addonrpc.HookEventToProto(evt)
				if err != nil {
					return sdk.HookResult{}, err
				}
				rpcCtx, cancel := p.withTimeout(ctx)
				defer cancel()
				resp, err := client.InvokeSyncHook(rpcCtx, req)
				if err != nil {
					return sdk.HookResult{}, err
				}
				return addonrpc.HookResultFromProto(resp)
			},
		})
	}
	return out
}

// AsyncEvents returns pkg/sdk.AsyncEventSpecs forwarding to AddonService.HandleEvent.
func (p *ProxyAddon) AsyncEvents() []sdk.AsyncEventSpec {
	p.mu.RLock()
	metas := append([]addonrpc.AsyncEventMeta(nil), p.eventsMeta...)
	p.mu.RUnlock()

	out := make([]sdk.AsyncEventSpec, 0, len(metas))
	for _, meta := range metas {
		out = append(out, sdk.AsyncEventSpec{
			EventName: meta.EventName,
			Group:     meta.Group,
			Handler: func(ctx context.Context, evt sdk.OutboxEvent) error {
				client, err := p.currentClient()
				if err != nil {
					return err
				}
				rpcCtx, cancel := p.withTimeout(ctx)
				defer cancel()
				resp, err := client.HandleEvent(rpcCtx, addonrpc.EventToProto(evt))
				if err != nil {
					return err
				}
				if !resp.GetOk() && resp.GetError() != "" {
					return errors.New(resp.GetError())
				}
				return nil
			},
		})
	}
	return out
}

// WorkflowHandlers returns pkg/sdk.WorkflowHandlerSpecs forwarding Execute and Compensate
// to AddonService.ExecuteWorkflow.
func (p *ProxyAddon) WorkflowHandlers() []sdk.WorkflowHandlerSpec {
	p.mu.RLock()
	metas := append([]addonrpc.WorkflowMeta(nil), p.workflowsMeta...)
	p.mu.RUnlock()

	out := make([]sdk.WorkflowHandlerSpec, 0, len(metas))
	for _, meta := range metas {
		stepType := meta.StepType
		spec := sdk.WorkflowHandlerSpec{
			Name:     meta.Name,
			StepType: meta.StepType,
			Timeout:  meta.Timeout,
			Execute: func(ctx context.Context, in sdk.WorkflowStepInput) (sdk.WorkflowStepOutput, error) {
				return p.callWorkflow(ctx, stepType, in, false)
			},
		}
		if meta.HasCompensate {
			spec.Compensate = func(ctx context.Context, in sdk.WorkflowStepInput) (sdk.WorkflowStepOutput, error) {
				return p.callWorkflow(ctx, stepType, in, true)
			}
		}
		out = append(out, spec)
	}
	return out
}

// UISlots queries live UI slot contributions over gRPC (with a short bounded timeout)
// when the daemon is active so dynamic state changes reflect immediately in /api/v1/ui/manifest,
// falling back safely to the last cached slots if unavailable.
func (p *ProxyAddon) UISlots() []sdk.UISlotContribution {
	if p.cfg.Supervisor == nil || p.cfg.Supervisor.Running() {
		ctx, cancel := context.WithTimeout(context.Background(), defaultUISlotsTimeout)
		_ = p.refreshUISlots(ctx)
		cancel()
	}

	p.mu.RLock()
	defer p.mu.RUnlock()
	return cloneUISlots(p.cachedUISlots)
}

func (p *ProxyAddon) makeProxyHTTPHandler(policy sdk.CachePolicy) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p.proxyHTTPHandler(w, r, policy)
	}
}

func (p *ProxyAddon) proxyHTTPHandler(w http.ResponseWriter, r *http.Request, policy sdk.CachePolicy) {
	if p.cfg.Supervisor != nil && !p.cfg.Supervisor.Running() {
		writeProxyUnavailable(w, "external addon daemon is unavailable")
		return
	}

	client, err := p.currentClient()
	if err != nil {
		writeProxyUnavailable(w, "external addon client unavailable")
		return
	}

	var body []byte
	if r.Body != nil {
		limited, readErr := io.ReadAll(io.LimitReader(r.Body, p.cfg.MaxHTTPBodyBytes+1))
		if readErr != nil {
			w.Header().Set("Cache-Control", "no-store, max-age=0")
			w.Header().Set("Pragma", "no-cache")
			httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "failed to read request body")
			return
		}
		if int64(len(limited)) > p.cfg.MaxHTTPBodyBytes {
			w.Header().Set("Cache-Control", "no-store, max-age=0")
			w.Header().Set("Pragma", "no-cache")
			httpkit.WriteProblem(w, http.StatusRequestEntityTooLarge, "Payload Too Large", "request body exceeds addon limit")
			return
		}
		body = limited
	}

	fwdHeaders := sanitizeForwardHeaders(r.Header)
	var principalID, principalEmail string
	if principal, ok := httpkit.PrincipalFromContext(r.Context()); ok {
		principalID = principal.UserID
		principalEmail = principal.Email
	}
	traceID := telemetry.TraceIDFromContext(r.Context())

	rpcCtx, cancel := p.withHTTPTimeout(r.Context())
	defer cancel()

	resp, err := client.HandleHTTP(rpcCtx, &addonv1.HTTPRequest{
		Method:          r.Method,
		Path:            r.URL.Path,
		RawQuery:        r.URL.RawQuery,
		Headers:         addonrpc.HTTPHeadersToProto(fwdHeaders),
		Body:            body,
		PrincipalUserId: principalID,
		PrincipalEmail:  principalEmail,
		TraceId:         traceID,
	})
	if err != nil {
		writeProxyUnavailable(w, "external addon RPC failed")
		return
	}

	if int64(len(resp.GetBody())) > p.cfg.MaxHTTPBodyBytes {
		w.Header().Set("Cache-Control", "no-store, max-age=0")
		w.Header().Set("Pragma", "no-cache")
		httpkit.WriteProblem(w, http.StatusBadGateway, "Bad Gateway", "external addon response exceeds maximum size")
		return
	}

	statusCode := int(resp.GetStatusCode())
	if statusCode < 100 || statusCode > 599 {
		statusCode = http.StatusBadGateway
	}
	enforceNoStore := statusCode >= http.StatusBadRequest || policy.EffectiveMode() != sdk.CachePolicyTwoTier

	respHeaders := addonrpc.HTTPHeadersFromProto(resp.GetHeaders())
	isUIAsset := isAddonUIAssetPath(r.URL.Path)
	for k, vals := range respHeaders {
		canon := http.CanonicalHeaderKey(k)
		if _, hop := hopByHopHeaders[canon]; hop {
			continue
		}
		// Never allow external addons to mint/mutate control-plane cookies, spoof framing
		// length, or override same-origin security/CORS response headers.
		if isBlockedAddonResponseHeader(canon) {
			continue
		}
		if enforceNoStore && (canon == "Cache-Control" || canon == "Pragma") {
			continue
		}
		for _, v := range vals {
			w.Header().Add(canon, v)
		}
	}

	w.Header().Set("X-Content-Type-Options", "nosniff")
	if isUIAsset {
		sanitizeUIAssetResponseHeaders(w.Header(), r.URL.Path, statusCode)
	}

	if enforceNoStore {
		w.Header().Set("Cache-Control", "no-store, max-age=0")
		w.Header().Set("Pragma", "no-cache")
	}

	w.WriteHeader(statusCode)
	if len(resp.GetBody()) > 0 {
		_, _ = w.Write(resp.GetBody())
	}
}

func (p *ProxyAddon) callWorkflow(ctx context.Context, stepType string, in sdk.WorkflowStepInput, compensate bool) (sdk.WorkflowStepOutput, error) {
	client, err := p.currentClient()
	if err != nil {
		return sdk.WorkflowStepOutput{}, err
	}
	rpcCtx, cancel := p.withTimeout(ctx)
	defer cancel()
	resp, err := client.ExecuteWorkflow(rpcCtx, addonrpc.WorkflowInputToProto(stepType, in, compensate))
	if err != nil {
		return sdk.WorkflowStepOutput{}, err
	}
	return sdk.WorkflowStepOutput{
		Payload: json.RawMessage(append([]byte(nil), resp.GetPayloadJson()...)),
	}, nil
}

func (p *ProxyAddon) sendInit(ctx context.Context, host sdk.HostServices) error {
	client, err := p.currentClient()
	if err != nil {
		return err
	}
	var dbSchema string
	var dbReadOnly bool
	if host.DBSchema != nil {
		dbSchema = host.DBSchema.SchemaName
		dbReadOnly = host.DBSchema.ReadOnly
	}
	var cfgMap map[string]string
	if host.Config != nil {
		cfgMap = host.Config.All()
	}

	rpcCtx, cancel := p.withTimeout(ctx)
	defer cancel()
	resp, err := client.Init(rpcCtx, &addonv1.InitRequest{
		AddonId:          p.Manifest().ID,
		DbSchema:         dbSchema,
		DbReadOnly:       dbReadOnly,
		DbDsn:            p.cfg.DBDSN,
		Config:           cfgMap,
		HostBrokerSocket: p.HostBrokerSocketPath(),
	})
	if err != nil {
		return fmt.Errorf("addonrpc: init %q: %w", p.Manifest().ID, err)
	}
	if !resp.GetOk() && resp.GetError() != "" {
		return fmt.Errorf("addonrpc: init %q: %s", p.Manifest().ID, resp.GetError())
	}
	return nil
}

func (p *ProxyAddon) ensureConnectedAndDiscover(ctx context.Context) error {
	if p.cfg.HostBroker != nil && !p.cfg.HostBroker.Running() {
		if err := p.cfg.HostBroker.Start(); err != nil {
			return err
		}
	}
	if p.cfg.Supervisor != nil && !p.cfg.Supervisor.Running() {
		if err := p.cfg.Supervisor.Start(ctx); err != nil {
			return err
		}
	}

	p.mu.RLock()
	hasClient := p.client != nil
	p.mu.RUnlock()

	if !hasClient {
		if err := p.dialClient(); err != nil {
			return err
		}
	}

	client, err := p.currentClient()
	if err != nil {
		return err
	}
	rpcCtx, cancel := p.withTimeout(ctx)
	defer cancel()

	manResp, err := client.GetManifest(rpcCtx, &addonv1.GetManifestRequest{})
	if err != nil {
		return fmt.Errorf("addonrpc: GetManifest failed: %w", err)
	}
	payload, err := addonrpc.ManifestFromProto(manResp)
	if err != nil {
		return err
	}

	finalManifest := payload.Manifest
	if p.cfg.Bundle != nil {
		if err := verifyDaemonMatchesBundle(payload.Manifest, p.cfg.Bundle.Manifest); err != nil {
			return err
		}
		// Preserve the cryptographically signed SDK manifest from addon.json.
		finalManifest = p.cfg.Bundle.SDKManifest
	}

	p.mu.Lock()
	p.manifest = finalManifest
	p.routesMeta = payload.Routes
	p.hooksMeta = payload.SyncHooks
	p.eventsMeta = payload.AsyncEvents
	p.workflowsMeta = payload.WorkflowHandlers
	p.migrations = payload.Migrations
	p.mu.Unlock()

	_ = p.refreshUISlots(ctx)
	return nil
}

func (p *ProxyAddon) dialClient() error {
	if p.cfg.Client != nil {
		p.mu.Lock()
		p.client = p.cfg.Client
		p.mu.Unlock()
		return nil
	}

	var (
		conn *grpc.ClientConn
		err  error
	)
	switch {
	case p.cfg.Supervisor != nil:
		conn, err = dialUnixSocket(p.cfg.Supervisor.SocketPath())
	case strings.TrimSpace(p.cfg.RemoteAddr) != "":
		if p.cfg.TLSConfig == nil {
			return errors.New("addonrpc: remote TCP Tier-2 addons require mTLS TLSConfig")
		}
		conn, err = grpc.NewClient(
			strings.TrimSpace(p.cfg.RemoteAddr),
			grpc.WithTransportCredentials(credentials.NewTLS(p.cfg.TLSConfig)),
			grpc.WithDefaultCallOptions(
				grpc.MaxCallRecvMsgSize(addonrpc.DefaultMaxMessageBytes),
				grpc.MaxCallSendMsgSize(addonrpc.DefaultMaxMessageBytes),
			),
		)
	default:
		return errors.New("addonrpc: ProxyConfig requires Supervisor, Client, or RemoteAddr+TLSConfig")
	}
	if err != nil {
		return fmt.Errorf("addonrpc: dial external addon: %w", err)
	}

	p.mu.Lock()
	oldConn := p.conn
	p.conn = conn
	p.client = addonv1.NewAddonServiceClient(conn)
	p.mu.Unlock()

	if oldConn != nil {
		_ = oldConn.Close()
	}
	return nil
}

func (p *ProxyAddon) closeConn() error {
	p.mu.Lock()
	conn := p.conn
	p.conn = nil
	if p.cfg.Client == nil {
		p.client = nil
	}
	p.mu.Unlock()
	if conn != nil {
		return conn.Close()
	}
	return nil
}

func (p *ProxyAddon) currentClient() (addonv1.AddonServiceClient, error) {
	p.mu.RLock()
	c := p.client
	p.mu.RUnlock()
	if c == nil {
		return nil, errors.New("addonrpc: gRPC client is not connected")
	}
	return c, nil
}

func (p *ProxyAddon) refreshUISlots(ctx context.Context) error {
	client, err := p.currentClient()
	if err != nil {
		return err
	}
	rpcCtx, cancel := p.withTimeout(ctx)
	defer cancel()

	resp, err := client.GetUISlots(rpcCtx, &addonv1.GetUISlotsRequest{})
	if err != nil {
		return err
	}
	slots, err := addonrpc.UISlotsFromProto(resp)
	if err != nil {
		return err
	}

	p.mu.RLock()
	manifest := p.manifest
	p.mu.RUnlock()

	declared := make(map[sdk.UISlotID]struct{}, len(manifest.Capabilities.UISlots))
	for _, s := range manifest.Capabilities.UISlots {
		declared[s] = struct{}{}
	}
	seen := make(map[string]struct{}, len(slots))
	filtered := make([]sdk.UISlotContribution, 0, len(slots))
	for _, ui := range slots {
		if err := sdk.ValidateUISlotContribution(ui); err != nil {
			p.logger.Warn("rejected invalid dynamic UI slot from external addon",
				"addon_id", manifest.ID,
				"slot_id", ui.ID,
				"slot", ui.Slot,
				"error", err,
			)
			continue
		}
		if _, allowed := declared[ui.Slot]; !allowed {
			p.logger.Warn("rejected undeclared dynamic UI slot from external addon",
				"addon_id", manifest.ID,
				"slot_id", ui.ID,
				"slot", ui.Slot,
			)
			continue
		}
		dupKey := string(ui.Slot) + ":" + ui.ID
		if _, dup := seen[dupKey]; dup {
			continue
		}
		seen[dupKey] = struct{}{}
		filtered = append(filtered, ui)
	}

	p.mu.Lock()
	p.cachedUISlots = cloneUISlots(filtered)
	p.mu.Unlock()
	return nil
}

func (p *ProxyAddon) handleProcessCrash(err error) {
	p.mu.Lock()
	if err != nil {
		p.lastRestartError = err.Error()
	} else {
		p.lastRestartError = "process exited unexpectedly"
	}
	p.mu.Unlock()
}

func (p *ProxyAddon) handleProcessRestart(ctx context.Context) error {
	if err := p.dialClient(); err != nil {
		return err
	}

	p.mu.RLock()
	host := p.lastHost
	wasInit := p.initialized
	wasStarted := p.started
	p.mu.RUnlock()

	if wasInit && host != nil {
		if err := p.sendInit(ctx, *host); err != nil {
			return err
		}
	}
	if wasStarted {
		client, err := p.currentClient()
		if err != nil {
			return err
		}
		rpcCtx, cancel := p.withTimeout(ctx)
		resp, startErr := client.Start(rpcCtx, &addonv1.StartRequest{})
		cancel()
		if startErr != nil {
			return startErr
		}
		if !resp.GetOk() && resp.GetError() != "" {
			return errors.New(resp.GetError())
		}
		_ = p.refreshUISlots(ctx)
	}

	p.mu.Lock()
	p.lastRestartError = ""
	p.mu.Unlock()
	return nil
}

func (p *ProxyAddon) withTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, p.cfg.RPCTimeout)
}

func (p *ProxyAddon) withHTTPTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, p.cfg.HTTPRPCTimeout)
}

func (p *ProxyAddon) supervisorDetails() map[string]string {
	if p.cfg.Supervisor == nil {
		return nil
	}
	return map[string]string{
		"pid":      strconv.Itoa(p.cfg.Supervisor.PID()),
		"restarts": strconv.Itoa(p.cfg.Supervisor.RestartCount()),
	}
}

func verifyDaemonMatchesBundle(daemonManifest sdk.AddonManifest, bundle BundleManifest) error {
	if daemonManifest.ID != bundle.ID {
		return fmt.Errorf("%w: daemon reported id %q != signed bundle id %q", addons.ErrInvalidManifest, daemonManifest.ID, bundle.ID)
	}
	if daemonManifest.Version != bundle.Version {
		return fmt.Errorf("%w: daemon reported version %q != signed bundle version %q", addons.ErrInvalidManifest, daemonManifest.Version, bundle.Version)
	}
	if daemonManifest.Tier != sdk.TierOutOfProcess {
		return fmt.Errorf("%w: daemon reported tier %q != %q", addons.ErrInvalidManifest, daemonManifest.Tier, sdk.TierOutOfProcess)
	}
	if daemonManifest.Capabilities.DBSchema != bundle.Capabilities.DBSchema {
		return fmt.Errorf("%w: daemon db_schema %q != signed bundle db_schema %q", addons.ErrInvalidManifest, daemonManifest.Capabilities.DBSchema, bundle.Capabilities.DBSchema)
	}
	return nil
}

func sanitizeForwardHeaders(in http.Header) http.Header {
	out := make(http.Header, len(in))
	userIDHdr := http.CanonicalHeaderKey(addonrpc.HeaderPrincipalUserID)
	userEmailHdr := http.CanonicalHeaderKey(addonrpc.HeaderPrincipalEmail)
	traceHdr := http.CanonicalHeaderKey(addonrpc.HeaderTraceID)
	for k, vals := range in {
		canon := http.CanonicalHeaderKey(k)
		if _, hop := hopByHopHeaders[canon]; hop {
			continue
		}
		// Never leak control-plane credentials or allow client-forged principal/trace headers.
		if canon == "Cookie" || canon == "Authorization" || canon == "X-Csrf-Token" ||
			canon == userIDHdr || canon == userEmailHdr || canon == traceHdr {
			continue
		}
		cp := make([]string, len(vals))
		copy(cp, vals)
		out[canon] = cp
	}
	return out
}

func writeProxyUnavailable(w http.ResponseWriter, detail string) {
	w.Header().Set("Cache-Control", "no-store, max-age=0")
	w.Header().Set("Pragma", "no-cache")
	httpkit.WriteProblem(w, http.StatusServiceUnavailable, "Service Unavailable", detail)
}

func isAddonUIAssetPath(p string) bool {
	return p == "/ui" || strings.HasPrefix(p, "/ui/")
}

func isBlockedAddonResponseHeader(canon string) bool {
	switch canon {
	case "Set-Cookie",
		"Content-Length",
		"X-Content-Type-Options",
		"Content-Security-Policy",
		"Content-Security-Policy-Report-Only",
		"Strict-Transport-Security":
		return true
	}
	return strings.HasPrefix(canon, "Access-Control-")
}

func sanitizeUIAssetResponseHeaders(hdr http.Header, path string, statusCode int) {
	lowerPath := strings.ToLower(path)
	cur := strings.TrimSpace(hdr.Get("Content-Type"))
	mediaType := strings.ToLower(strings.TrimSpace(strings.SplitN(cur, ";", 2)[0]))

	if statusCode >= http.StatusOK && statusCode < http.StatusBadRequest {
		switch {
		case strings.HasSuffix(lowerPath, ".js"), strings.HasSuffix(lowerPath, ".mjs"):
			hdr.Set("Content-Type", "application/javascript; charset=utf-8")
			return
		case strings.HasSuffix(lowerPath, ".css"):
			hdr.Set("Content-Type", "text/css; charset=utf-8")
			return
		case strings.HasSuffix(lowerPath, ".json"):
			hdr.Set("Content-Type", "application/json; charset=utf-8")
			return
		case strings.HasSuffix(lowerPath, ".wasm"):
			hdr.Set("Content-Type", "application/wasm")
			return
		case strings.HasSuffix(lowerPath, ".svg"), mediaType == "image/svg+xml":
			hdr.Set("Content-Type", "image/svg+xml")
			hdr.Set("Content-Security-Policy", "default-src 'none'; sandbox")
			return
		}
		if mediaType == "" || mediaType == "text/html" || mediaType == "application/xhtml+xml" ||
			strings.HasSuffix(lowerPath, ".html") || strings.HasSuffix(lowerPath, ".htm") || strings.HasSuffix(lowerPath, ".xhtml") {
			hdr.Set("Content-Type", "text/plain; charset=utf-8")
		}
		return
	}

	// Never serve active HTML/XHTML/SVG documents on /ui/* error responses either.
	if mediaType == "text/html" || mediaType == "application/xhtml+xml" || mediaType == "image/svg+xml" {
		hdr.Set("Content-Type", "text/plain; charset=utf-8")
	}
}

func cloneUISlots(in []sdk.UISlotContribution) []sdk.UISlotContribution {
	if len(in) == 0 {
		return nil
	}
	out := make([]sdk.UISlotContribution, len(in))
	for i, s := range in {
		cp := s
		if s.Schema != nil {
			schemaCopy := make(map[string]any, len(s.Schema))
			maps.Copy(schemaCopy, s.Schema)
			cp.Schema = schemaCopy
		}
		out[i] = cp
	}
	return out
}
