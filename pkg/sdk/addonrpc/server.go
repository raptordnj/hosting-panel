package addonrpc

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	addonv1 "github.com/hosting-panel/hosting-panel/gen/addon/v1"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	// EnvSocketPath is the Unix domain socket path injected by the panel supervisor.
	EnvSocketPath = "PANEL_ADDON_SOCKET"
	// EnvAddonID is the addon identifier injected by the panel supervisor.
	EnvAddonID = "PANEL_ADDON_ID"
	// EnvDBSchema is the isolated PostgreSQL schema name (addon_<slug>) injected if declared.
	EnvDBSchema = "PANEL_ADDON_DB_SCHEMA"
	// EnvDBDSN is the least-privilege PostgreSQL DSN bound to addon_role_<slug> if provisioned.
	EnvDBDSN = "PANEL_ADDON_DB_DSN"
	// EnvHostBrokerSocket is the 0600 Unix domain socket path for the per-addon HostBrokerService.
	EnvHostBrokerSocket = "PANEL_HOST_BROKER_SOCKET"
	// ConfigKeyHostBrokerSocket is the HostServices.Config key populated with HostBrokerService's socket path.
	ConfigKeyHostBrokerSocket = "host_broker_socket"

	// HeaderPrincipalUserID carries the authenticated caller's user ID across HandleHTTP.
	HeaderPrincipalUserID = "X-Panel-User-ID"
	// HeaderPrincipalEmail carries the authenticated caller's email across HandleHTTP.
	HeaderPrincipalEmail = "X-Panel-User-Email"
	// HeaderTraceID carries the W3C trace ID across HandleHTTP.
	HeaderTraceID = "X-Trace-Id"

	// DefaultMaxMessageBytes caps gRPC request/response payloads at 4 MiB.
	DefaultMaxMessageBytes = 4 << 20

	gracefulStopTimeout = 3 * time.Second
)

type grpcAddonServer struct {
	addonv1.UnimplementedAddonServiceServer

	addon  sdk.Addon
	logger *slog.Logger

	mu        sync.RWMutex
	routeMux  *http.ServeMux
	hooks     map[string]sdk.SyncHookSpec
	events    map[string]sdk.AsyncEventSpec
	workflows map[string]sdk.WorkflowHandlerSpec
}

// NewGRPCServer wraps any pkg/sdk.Addon as an addonv1.AddonServiceServer suitable
// for serving over a Unix domain socket or mTLS gRPC listener.
func NewGRPCServer(addon sdk.Addon) addonv1.AddonServiceServer {
	s := &grpcAddonServer{
		addon:  addon,
		logger: slog.Default(),
	}
	if addon != nil {
		s.rebuildDispatchTables()
	}
	return s
}

func (s *grpcAddonServer) rebuildDispatchTables() {
	mux := http.NewServeMux()
	for _, r := range s.addon.Routes() {
		if r.Handler == nil {
			continue
		}
		pattern := strings.ToUpper(strings.TrimSpace(r.Method)) + " " + r.Path
		func(p string, h http.HandlerFunc) {
			defer func() { _ = recover() }()
			mux.HandleFunc(p, h)
		}(pattern, r.Handler)
	}

	hooks := make(map[string]sdk.SyncHookSpec)
	for _, h := range s.addon.SyncHooks() {
		hooks[h.Name] = h
	}

	events := make(map[string]sdk.AsyncEventSpec)
	for _, e := range s.addon.AsyncEvents() {
		events[e.EventName] = e
	}

	wfs := make(map[string]sdk.WorkflowHandlerSpec)
	for _, w := range s.addon.WorkflowHandlers() {
		if w.StepType != "" {
			wfs[w.StepType] = w
		}
		if w.Name != "" {
			wfs[w.Name] = w
		}
	}

	s.mu.Lock()
	s.routeMux = mux
	s.hooks = hooks
	s.events = events
	s.workflows = wfs
	s.mu.Unlock()
}

func (s *grpcAddonServer) GetManifest(_ context.Context, _ *addonv1.GetManifestRequest) (*addonv1.GetManifestResponse, error) {
	if s.addon == nil {
		return nil, status.Error(codes.FailedPrecondition, "addon is nil")
	}
	resp, err := ManifestToProto(s.addon)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "%v", err)
	}
	return resp, nil
}

func (s *grpcAddonServer) Init(ctx context.Context, req *addonv1.InitRequest) (*addonv1.InitResponse, error) {
	if s.addon == nil {
		return nil, status.Error(codes.FailedPrecondition, "addon is nil")
	}
	addonID := strings.TrimSpace(req.GetAddonId())
	if addonID == "" {
		addonID = s.addon.Manifest().ID
	}

	var dbSchema *sdk.DBSchemaInfo
	if schemaName := strings.TrimSpace(req.GetDbSchema()); schemaName != "" {
		dbSchema = &sdk.DBSchemaInfo{
			SchemaName: schemaName,
			AddonID:    addonID,
			ReadOnly:   req.GetDbReadOnly(),
		}
	}

	cfgValues := make(map[string]string, len(req.GetConfig())+2)
	maps.Copy(cfgValues, req.GetConfig())
	if dsn := strings.TrimSpace(req.GetDbDsn()); dsn != "" {
		cfgValues["db_dsn"] = dsn
	}
	if brokerSock := strings.TrimSpace(req.GetHostBrokerSocket()); brokerSock != "" {
		cfgValues[ConfigKeyHostBrokerSocket] = brokerSock
	} else if strings.TrimSpace(cfgValues[ConfigKeyHostBrokerSocket]) == "" {
		if envSock := strings.TrimSpace(os.Getenv(EnvHostBrokerSocket)); envSock != "" {
			cfgValues[ConfigKeyHostBrokerSocket] = envSock
		}
	}

	host := sdk.HostServices{
		AddonID:   addonID,
		Logger:    s.logger.With("addon_id", addonID),
		DBSchema:  dbSchema,
		Cache:     newLocalScopedCache("addon:" + addonID + ":"),
		Events:    noopEventPublisher{},
		Telemetry: noopTelemetry{},
		Config:    sdk.NewMapConfig(cfgValues),
	}

	if err := callSafely(func() error { return s.addon.Init(ctx, host) }); err != nil {
		return &addonv1.InitResponse{Ok: false, Error: err.Error()}, status.Errorf(codes.Internal, "init failed: %v", err)
	}
	s.rebuildDispatchTables()
	return &addonv1.InitResponse{Ok: true}, nil
}

func (s *grpcAddonServer) Start(ctx context.Context, _ *addonv1.StartRequest) (*addonv1.StartResponse, error) {
	if s.addon == nil {
		return nil, status.Error(codes.FailedPrecondition, "addon is nil")
	}
	if err := callSafely(func() error { return s.addon.Start(ctx) }); err != nil {
		return &addonv1.StartResponse{Ok: false, Error: err.Error()}, status.Errorf(codes.Internal, "start failed: %v", err)
	}
	s.rebuildDispatchTables()
	return &addonv1.StartResponse{Ok: true}, nil
}

func (s *grpcAddonServer) Stop(ctx context.Context, _ *addonv1.StopRequest) (*addonv1.StopResponse, error) {
	if s.addon == nil {
		return nil, status.Error(codes.FailedPrecondition, "addon is nil")
	}
	if err := callSafely(func() error { return s.addon.Stop(ctx) }); err != nil {
		return &addonv1.StopResponse{Ok: false, Error: err.Error()}, status.Errorf(codes.Internal, "stop failed: %v", err)
	}
	return &addonv1.StopResponse{Ok: true}, nil
}

func (s *grpcAddonServer) Health(ctx context.Context, _ *addonv1.HealthRequest) (*addonv1.HealthResponse, error) {
	if s.addon == nil {
		return nil, status.Error(codes.FailedPrecondition, "addon is nil")
	}
	var h sdk.HealthStatus
	if err := callSafely(func() error {
		h = s.addon.Health(ctx)
		return nil
	}); err != nil {
		return HealthToProto(sdk.HealthStatus{
			State:     sdk.HealthDegraded,
			Message:   err.Error(),
			CheckedAt: time.Now().UTC(),
		}), nil
	}
	return HealthToProto(h), nil
}

func (s *grpcAddonServer) HandleHTTP(ctx context.Context, req *addonv1.HTTPRequest) (*addonv1.HTTPResponse, error) {
	if s.addon == nil {
		return nil, status.Error(codes.FailedPrecondition, "addon is nil")
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "http request is nil")
	}
	if len(req.GetBody()) > DefaultMaxMessageBytes {
		return nil, status.Errorf(codes.ResourceExhausted, "request body exceeds %d bytes", DefaultMaxMessageBytes)
	}

	method := strings.ToUpper(strings.TrimSpace(req.GetMethod()))
	if method == "" {
		method = http.MethodGet
	}
	reqPath := req.GetPath()
	if !strings.HasPrefix(reqPath, "/") {
		reqPath = "/" + reqPath
	}
	if err := sdk.ValidateRoutePath(reqPath); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid path: %v", err)
	}

	u := &url.URL{
		Scheme:   "http",
		Host:     "addon.local",
		Path:     reqPath,
		RawQuery: req.GetRawQuery(),
	}
	httpReq, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(req.GetBody()))
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "construct http request: %v", err)
	}
	httpReq.Header = HTTPHeadersFromProto(req.GetHeaders())
	// Unconditionally strip any forged principal identity headers before binding
	// authenticated identity fields from the gRPC envelope.
	httpReq.Header.Del(HeaderPrincipalUserID)
	httpReq.Header.Del(HeaderPrincipalEmail)
	if uid := strings.TrimSpace(req.GetPrincipalUserId()); uid != "" {
		httpReq.Header.Set(HeaderPrincipalUserID, uid)
	}
	if email := strings.TrimSpace(req.GetPrincipalEmail()); email != "" {
		httpReq.Header.Set(HeaderPrincipalEmail, email)
	}
	if traceID := strings.TrimSpace(req.GetTraceId()); traceID != "" {
		httpReq.Header.Set(HeaderTraceID, traceID)
	}

	s.mu.RLock()
	mux := s.routeMux
	s.mu.RUnlock()
	if mux == nil {
		return nil, status.Error(codes.FailedPrecondition, "route table not initialized")
	}

	rec := httptest.NewRecorder()
	if err := callSafely(func() error {
		mux.ServeHTTP(rec, httpReq)
		return nil
	}); err != nil {
		return nil, status.Errorf(codes.Internal, "http handler panicked: %v", err)
	}

	result := rec.Result()
	defer func() { _ = result.Body.Close() }()

	bodyBytes, err := io.ReadAll(io.LimitReader(result.Body, DefaultMaxMessageBytes+1))
	if err != nil {
		return nil, status.Errorf(codes.Internal, "read response body: %v", err)
	}
	if len(bodyBytes) > DefaultMaxMessageBytes {
		return nil, status.Errorf(codes.ResourceExhausted, "response body exceeds %d bytes", DefaultMaxMessageBytes)
	}

	return &addonv1.HTTPResponse{
		StatusCode: int32(result.StatusCode),
		Headers:    HTTPHeadersToProto(result.Header),
		Body:       bodyBytes,
	}, nil
}

func (s *grpcAddonServer) InvokeSyncHook(ctx context.Context, req *addonv1.SyncHookRequest) (*addonv1.SyncHookResponse, error) {
	if s.addon == nil {
		return nil, status.Error(codes.FailedPrecondition, "addon is nil")
	}
	evt, err := HookEventFromProto(req)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "%v", err)
	}

	s.mu.RLock()
	spec, ok := s.hooks[evt.Name]
	s.mu.RUnlock()
	if !ok || spec.Handler == nil {
		return nil, status.Errorf(codes.NotFound, "sync hook %q not registered", evt.Name)
	}

	var res sdk.HookResult
	if err := callSafely(func() error {
		var callErr error
		res, callErr = spec.Handler(ctx, evt)
		return callErr
	}); err != nil {
		return nil, status.Errorf(codes.Internal, "sync hook %q failed: %v", evt.Name, err)
	}

	resp, err := HookResultToProto(res)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "%v", err)
	}
	return resp, nil
}

func (s *grpcAddonServer) HandleEvent(ctx context.Context, req *addonv1.EventRequest) (*addonv1.EventResponse, error) {
	if s.addon == nil {
		return nil, status.Error(codes.FailedPrecondition, "addon is nil")
	}
	evt := EventFromProto(req)
	s.mu.RLock()
	spec, ok := s.events[evt.EventName]
	s.mu.RUnlock()
	if !ok || spec.Handler == nil {
		return &addonv1.EventResponse{Ok: false, Error: "event handler not found"}, status.Errorf(codes.NotFound, "event %q not registered", evt.EventName)
	}
	if err := callSafely(func() error { return spec.Handler(ctx, evt) }); err != nil {
		return &addonv1.EventResponse{Ok: false, Error: err.Error()}, status.Errorf(codes.Internal, "handle event %q: %v", evt.EventName, err)
	}
	return &addonv1.EventResponse{Ok: true}, nil
}

func (s *grpcAddonServer) ExecuteWorkflow(ctx context.Context, req *addonv1.WorkflowRequest) (*addonv1.WorkflowResponse, error) {
	if s.addon == nil {
		return nil, status.Error(codes.FailedPrecondition, "addon is nil")
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "workflow request is nil")
	}
	s.mu.RLock()
	spec, ok := s.workflows[req.GetStepType()]
	if !ok && req.GetStepName() != "" {
		spec, ok = s.workflows[req.GetStepName()]
	}
	s.mu.RUnlock()
	if !ok {
		return nil, status.Errorf(codes.NotFound, "workflow handler %q (%q) not registered", req.GetStepType(), req.GetStepName())
	}

	fn := spec.Execute
	if req.GetCompensate() {
		fn = spec.Compensate
		if fn == nil {
			return &addonv1.WorkflowResponse{}, nil
		}
	}
	if fn == nil {
		return nil, status.Errorf(codes.FailedPrecondition, "workflow handler %q has nil executor", spec.Name)
	}

	input := WorkflowInputFromProto(req)
	var out sdk.WorkflowStepOutput
	if err := callSafely(func() error {
		var callErr error
		out, callErr = fn(ctx, input)
		return callErr
	}); err != nil {
		return nil, status.Errorf(codes.Internal, "workflow step %q failed: %v", spec.Name, err)
	}
	return &addonv1.WorkflowResponse{
		PayloadJson: append([]byte(nil), out.Payload...),
	}, nil
}

func (s *grpcAddonServer) GetUISlots(_ context.Context, _ *addonv1.GetUISlotsRequest) (*addonv1.GetUISlotsResponse, error) {
	if s.addon == nil {
		return nil, status.Error(codes.FailedPrecondition, "addon is nil")
	}
	var slots []sdk.UISlotContribution
	if err := callSafely(func() error {
		slots = s.addon.UISlots()
		return nil
	}); err != nil {
		return nil, status.Errorf(codes.Internal, "get ui slots panicked: %v", err)
	}
	resp, err := UISlotsToProto(slots)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "%v", err)
	}
	return resp, nil
}

// ServeUnix binds a 0600 Unix domain socket at socketPath (safely removing any stale
// socket file first), serves addon over AddonService gRPC, gracefully stops when ctx is
// cancelled, and removes the socket file upon shutdown.
func ServeUnix(ctx context.Context, socketPath string, addon sdk.Addon) error {
	if addon == nil {
		return errors.New("addonrpc: addon must not be nil")
	}
	socketPath = strings.TrimSpace(socketPath)
	if socketPath == "" {
		return errors.New("addonrpc: socket path must not be empty")
	}
	cleanPath := filepath.Clean(socketPath)

	parentDir := filepath.Dir(cleanPath)
	if err := os.MkdirAll(parentDir, 0o700); err != nil {
		return fmt.Errorf("addonrpc: create socket dir %q: %w", parentDir, err)
	}

	// Refuse to remove or replace anything that is not a Unix domain socket.
	if info, err := os.Lstat(cleanPath); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("addonrpc: refusing to overwrite non-socket file %q", cleanPath)
		}
		if rmErr := os.Remove(cleanPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return fmt.Errorf("addonrpc: remove stale socket %q: %w", cleanPath, rmErr)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("addonrpc: stat socket %q: %w", cleanPath, err)
	}

	// Bind a short temporary sibling socket in the 0700 parent dir, chmod 0600 BEFORE
	// publishing via atomic os.Rename so cleanPath is never observable with umask-default
	// world/group bits.
	var randBuf [4]byte
	if _, err := rand.Read(randBuf[:]); err != nil {
		return fmt.Errorf("addonrpc: generate temp socket suffix: %w", err)
	}
	tmpPath := filepath.Join(parentDir, ".s-"+hex.EncodeToString(randBuf[:]))

	ln, err := net.Listen("unix", tmpPath)
	if err != nil {
		return fmt.Errorf("addonrpc: listen unix %q: %w", tmpPath, err)
	}
	if ul, ok := ln.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("addonrpc: chmod 0600 %q: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, cleanPath); err != nil {
		_ = ln.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("addonrpc: publish socket %q: %w", cleanPath, err)
	}
	defer func() {
		_ = os.Remove(cleanPath)
	}()

	return Serve(ctx, ln, addon)
}

// Serve serves addon over an existing net.Listener (Unix socket or mTLS TCP listener)
// and shuts down gracefully when ctx is cancelled.
func Serve(ctx context.Context, ln net.Listener, addon sdk.Addon) error {
	if addon == nil {
		return errors.New("addonrpc: addon must not be nil")
	}
	if ln == nil {
		return errors.New("addonrpc: listener must not be nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	grpcServer := grpc.NewServer(
		grpc.MaxRecvMsgSize(DefaultMaxMessageBytes),
		grpc.MaxSendMsgSize(DefaultMaxMessageBytes),
	)
	addonv1.RegisterAddonServiceServer(grpcServer, NewGRPCServer(addon))

	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- grpcServer.Serve(ln)
	}()

	select {
	case err := <-serveErrCh:
		if err != nil && !errors.Is(err, grpc.ErrServerStopped) && !errors.Is(err, net.ErrClosed) {
			return err
		}
		return nil
	case <-ctx.Done():
		stopped := make(chan struct{})
		go func() {
			grpcServer.GracefulStop()
			close(stopped)
		}()
		select {
		case <-stopped:
		case <-time.After(gracefulStopTimeout):
			grpcServer.Stop()
		}
		err := <-serveErrCh
		if err != nil && !errors.Is(err, grpc.ErrServerStopped) && !errors.Is(err, net.ErrClosed) {
			return err
		}
		return nil
	}
}

// RunMain is a standard main() entrypoint helper for Tier-2 out-of-process Go addons.
// It parses `--socket` (falling back to PANEL_ADDON_SOCKET), supports `--manifest` to
// print the addon's canonical sdk.AddonManifest JSON and exit, handles SIGINT/SIGTERM,
// and serves AddonService over the 0600 Unix domain socket.
func RunMain(addon sdk.Addon) error {
	if addon == nil {
		return errors.New("addonrpc: addon must not be nil")
	}
	fs := flag.NewFlagSet(addon.Manifest().ID, flag.ContinueOnError)
	socketFlag := fs.String("socket", "", "Unix domain socket path (defaults to PANEL_ADDON_SOCKET)")
	printManifest := fs.Bool("manifest", false, "Print addon manifest JSON and exit")
	if err := fs.Parse(os.Args[1:]); err != nil {
		return err
	}

	if *printManifest {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(addon.Manifest())
	}

	sockPath := strings.TrimSpace(*socketFlag)
	if sockPath == "" {
		sockPath = strings.TrimSpace(os.Getenv(EnvSocketPath))
	}
	if sockPath == "" {
		return fmt.Errorf("addonrpc: --socket flag or %s environment variable is required", EnvSocketPath)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return ServeUnix(ctx, sockPath, addon)
}

func callSafely(fn func() error) (retErr error) {
	defer func() {
		if r := recover(); r != nil {
			retErr = fmt.Errorf("panic recovered: %v", r)
		}
	}()
	return fn()
}

type localScopedCache struct {
	prefix string
	mu     sync.RWMutex
	items  map[string][]byte
}

func newLocalScopedCache(prefix string) sdk.ScopedCache {
	return &localScopedCache{
		prefix: prefix,
		items:  make(map[string][]byte),
	}
}

func (c *localScopedCache) Prefix() string { return c.prefix }

func (c *localScopedCache) Get(_ context.Context, key string) ([]byte, bool, error) {
	if !strings.HasPrefix(key, c.prefix) {
		return nil, false, fmt.Errorf("addonrpc: cache key %q outside prefix %q", key, c.prefix)
	}
	c.mu.RLock()
	val, ok := c.items[key]
	c.mu.RUnlock()
	if !ok {
		return nil, false, nil
	}
	cp := make([]byte, len(val))
	copy(cp, val)
	return cp, true, nil
}

func (c *localScopedCache) Set(_ context.Context, key string, value []byte, _ sdk.CacheEntryOptions) error {
	if !strings.HasPrefix(key, c.prefix) {
		return fmt.Errorf("addonrpc: cache key %q outside prefix %q", key, c.prefix)
	}
	cp := make([]byte, len(value))
	copy(cp, value)
	c.mu.Lock()
	c.items[key] = cp
	c.mu.Unlock()
	return nil
}

func (c *localScopedCache) Evict(_ context.Context, keys []string, _ []string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, k := range keys {
		if !strings.HasPrefix(k, c.prefix) {
			return fmt.Errorf("addonrpc: cache key %q outside prefix %q", k, c.prefix)
		}
		delete(c.items, k)
	}
	return nil
}

type noopEventPublisher struct{}

func (noopEventPublisher) Publish(context.Context, sdk.OutboxEvent) error { return nil }

type noopTelemetry struct{}

func (noopTelemetry) IncCounter(string, ...string)                {}
func (noopTelemetry) SetGauge(string, float64, ...string)         {}
func (noopTelemetry) ObserveHistogram(string, float64, ...string) {}
