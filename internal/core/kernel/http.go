package kernel

import (
	"context"
	"net/http"
	"strings"

	"github.com/hosting-panel/hosting-panel/internal/core/addons"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
	"github.com/hosting-panel/hosting-panel/internal/platform/telemetry"
)

// HTTPConfig supplies route registrars and middleware hooks for BuildHTTPHandler.
type HTTPConfig struct {
	// RegisterPublicRoutes registers unauthenticated / self-authenticated routes
	// directly on the root ServeMux (e.g. /api/v1/auth/login, /api/v1/auth/session, /api/v1/audit).
	RegisterPublicRoutes func(mux *http.ServeMux)

	// RegisterAuthedRoutes registers authenticated /api/v1/* module routes on the
	// protected ServeMux wrapped by AuthMiddleware, Bulkhead, and RateLimit.
	RegisterAuthedRoutes func(mux *http.ServeMux)

	// AuthMiddleware authenticates requests routed to the protected /api/v1/* mux.
	// When nil, requests pass directly to the protected mux.
	AuthMiddleware func(http.Handler) http.Handler

	// BypassAuth optionally exempts specific requests (such as verified mTLS node
	// heartbeat/drift callbacks) from user session/token AuthMiddleware.
	BypassAuth func(r *http.Request) bool

	// FallbackHandler handles non-/api routes (e.g. embedded React SPA).
	// When nil, non-API unknown paths return RFC 9457 404 Not Found with no-store headers.
	FallbackHandler http.Handler

	// IsSensitiveNoStore optionally extends the kernel's strict Cache-Control: no-store
	// path matcher with domain-specific sensitive paths.
	IsSensitiveNoStore func(path string) bool

	// AddonHTTP configures permission checks and UI manifest permission resolution for
	// /api/v1/addons, /api/v1/addons/{id}/*, and /api/v1/ui/manifest.
	AddonHTTP addons.HTTPConfig
}

// BuildHTTPHandler constructs the unified microkernel HTTP handler with:
//   - W3C Trace Context propagation (telemetry.TraceMiddleware)
//   - HTTP latency & status metrics (telemetry.HTTPMetricsMiddleware)
//   - Path traversal / NUL rejection before mux canonicalization
//   - Strict Cache-Control: no-store boundaries on sensitive endpoints
//   - /healthz, /readyz (with safe_mode & addon health summary), and /metrics (when MetricsEnabled)
//   - API RateLimitMiddleware & BulkheadMiddleware protecting /api/v1/*
//   - Authenticated /api/v1/* routes, addon routes, RFC 9457 404/405 responses, and SPA fallback.
func (k *Kernel) BuildHTTPHandler(hcfg HTTPConfig) http.Handler {
	rootMux := http.NewServeMux()

	rootMux.Handle("/healthz", httpkit.NoStoreMiddleware(http.HandlerFunc(k.handleHealthz)))
	rootMux.Handle("/readyz", httpkit.NoStoreMiddleware(http.HandlerFunc(k.handleReadyz)))
	if k.cfg.MetricsEnabled {
		rootMux.Handle("/metrics", httpkit.NoStoreMiddleware(http.HandlerFunc(k.handleMetrics)))
	} else {
		rootMux.Handle("/metrics", httpkit.NoStoreMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			httpkit.WriteProblem(w, http.StatusNotFound, "Not Found", "metrics endpoint is disabled")
		})))
	}

	if hcfg.RegisterPublicRoutes != nil {
		hcfg.RegisterPublicRoutes(rootMux)
	}

	authedMux := http.NewServeMux()
	if hcfg.RegisterAuthedRoutes != nil {
		hcfg.RegisterAuthedRoutes(authedMux)
	}
	if k.addonRegistry != nil {
		addons.RegisterRoutes(authedMux, k.addonRegistry, hcfg.AddonHTTP)
	}

	// Protect authenticated API routes with concurrency bulkhead + per-principal rate limiting.
	rateLimitMW := k.rateLimiter.Middleware()
	bulkheadMW := k.bulkhead.Middleware()
	guardedAuthed := bulkheadMW(rateLimitMW(authedMux))

	protectedAPI := authOrBypassMiddleware(hcfg.AuthMiddleware, hcfg.BypassAuth, guardedAuthed)
	protectedMethodNotAllowed := authOrBypassMiddleware(hcfg.AuthMiddleware, hcfg.BypassAuth, httpkit.NoStoreMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h, _ := authedMux.Handler(r)
		probe := newStatusProbeWriter()
		h.ServeHTTP(probe, r)
		if allow := probe.Header().Get("Allow"); allow != "" {
			w.Header().Set("Allow", allow)
		}
		httpkit.WriteProblem(w, http.StatusMethodNotAllowed, "Method Not Allowed", "method not allowed")
	})))

	rootMux.Handle("/api/v1/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h, pattern := authedMux.Handler(r)
		if pattern == "" {
			probe := newStatusProbeWriter()
			h.ServeHTTP(probe, r)
			if probe.status == http.StatusMethodNotAllowed {
				protectedMethodNotAllowed.ServeHTTP(w, r)
				return
			}
			setNoStoreHeaders(w)
			httpkit.WriteProblem(w, http.StatusNotFound, "Not Found", "unknown API endpoint")
			return
		}
		protectedAPI.ServeHTTP(w, r)
	}))

	apiNotFound := httpkit.NoStoreMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		httpkit.WriteProblem(w, http.StatusNotFound, "Not Found", "unknown API endpoint")
	}))
	rootMux.Handle("/api", apiNotFound)
	rootMux.Handle("/api/", apiNotFound)

	if hcfg.FallbackHandler != nil {
		rootMux.Handle("/", hcfg.FallbackHandler)
	} else {
		rootMux.Handle("/", httpkit.NoStoreMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			httpkit.WriteProblem(w, http.StatusNotFound, "Not Found", "resource not found")
		})))
	}

	// Guard public /api/v1/auth/* (non-2fa) and /api/v1/audit endpoints registered on rootMux
	// without double-charging routes that fall through to authedMux.
	publicGuardedRoot := k.publicAPIGuardMiddleware(rootMux, bulkheadMW, rateLimitMW)

	chain := k.sensitiveNoStoreMiddleware(hcfg.IsSensitiveNoStore, publicGuardedRoot)
	chain = rejectPathTraversalMiddleware(chain)
	chain = telemetry.HTTPMetricsMiddleware(k.telemetry)(chain)
	chain = telemetry.TraceMiddleware(chain)
	return chain
}

func (k *Kernel) publicAPIGuardMiddleware(
	next http.Handler,
	bulkheadMW func(http.Handler) http.Handler,
	rateLimitMW func(http.Handler) http.Handler,
) http.Handler {
	guarded := bulkheadMW(rateLimitMW(next))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if isPublicRootAPIPath(p) {
			guarded.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func isPublicRootAPIPath(p string) bool {
	if p == "/api/v1/audit" {
		return true
	}
	if p == "/api/v1/auth" || strings.HasPrefix(p, "/api/v1/auth/") {
		// /api/v1/auth/2fa/* and /api/v1/auth/sso/exit routes are registered on authedMux and guarded there.
		if p == "/api/v1/auth/2fa" || strings.HasPrefix(p, "/api/v1/auth/2fa/") || p == "/api/v1/auth/sso/exit" {
			return false
		}
		return true
	}
	return false
}

func (k *Kernel) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		httpkit.WriteProblem(w, http.StatusMethodNotAllowed, "Method Not Allowed", "only GET and HEAD are supported")
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{
		"status":      "ok",
		"service":     k.serviceLabel,
		"instance_id": k.InstanceID(),
	})
}

func (k *Kernel) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		httpkit.WriteProblem(w, http.StatusMethodNotAllowed, "Method Not Allowed", "only GET and HEAD are supported")
		return
	}
	if k.closed.Load() {
		httpkit.WriteProblem(w, http.StatusServiceUnavailable, "Service Unavailable", "panel-server is shutting down")
		return
	}

	checkCtx, cancel := context.WithTimeout(r.Context(), readyzCheckTimeout)
	defer cancel()

	var checks map[string]string
	if k.coreCheck != nil {
		var err error
		checks, err = k.coreCheck(checkCtx)
		if err != nil {
			httpkit.WriteProblem(w, http.StatusServiceUnavailable, "Service Unavailable", err.Error())
			return
		}
	}
	if checks == nil {
		checks = map[string]string{}
	}

	addonsSummary := emptyAddonHealthSummary()
	if k.addonHealth != nil {
		addonsSummary = normalizeAddonHealthSummary(k.addonHealth.HealthSummary(checkCtx))
	} else if k.addonRegistry != nil {
		addonsSummary = addonHealthSummaryFromReport(k.addonRegistry.HealthReport(checkCtx))
	}

	httpkit.WriteJSON(w, http.StatusOK, map[string]any{
		"status":      "ready",
		"service":     k.serviceLabel,
		"instance_id": k.InstanceID(),
		"safe_mode":   k.cfg.SafeMode,
		"checks":      checks,
		"addons":      addonsSummary,
	})
}

func (k *Kernel) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		httpkit.WriteProblem(w, http.StatusMethodNotAllowed, "Method Not Allowed", "only GET and HEAD are supported")
		return
	}
	if k.telemetry == nil {
		httpkit.WriteProblem(w, http.StatusServiceUnavailable, "Service Unavailable", "telemetry registry not initialized")
		return
	}
	k.telemetry.Handler().ServeHTTP(w, r)
}

func normalizeAddonHealthSummary(s AddonHealthSummary) AddonHealthSummary {
	if s.DegradedIDs == nil {
		s.DegradedIDs = []string{}
	}
	if s.IsolatedIDs == nil {
		s.IsolatedIDs = []string{}
	}
	return s
}

func authOrBypassMiddleware(
	authMiddleware func(http.Handler) http.Handler,
	bypass func(r *http.Request) bool,
	next http.Handler,
) http.Handler {
	if authMiddleware == nil {
		return next
	}
	authed := authMiddleware(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if bypass != nil && bypass(r) {
			next.ServeHTTP(w, r)
			return
		}
		authed.ServeHTTP(w, r)
	})
}

func (k *Kernel) sensitiveNoStoreMiddleware(extra func(string) bool, next http.Handler) http.Handler {
	noStoreNext := httpkit.NoStoreMiddleware(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if isCoreSensitiveNoStorePath(p) || (extra != nil && extra(p)) {
			noStoreNext.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func isCoreSensitiveNoStorePath(p string) bool {
	if p == "/healthz" || p == "/readyz" || p == "/metrics" || p == "/api/v1/audit" || p == "/api/v1/ui/manifest" {
		return true
	}
	if p == "/api/v1/auth" || strings.HasPrefix(p, "/api/v1/auth/") {
		return true
	}
	if p == "/api/v1/addons" {
		return true
	}
	if rest, ok := strings.CutPrefix(p, "/api/v1/addons/"); ok {
		// Enforce no-store on addon management endpoints (/api/v1/addons/{id}, /enable, /disable)
		// while allowing custom addon routes (/api/v1/addons/{id}/...) to enforce their own
		// fail-closed or validated cache policy inside internal/core/addons.
		if !strings.Contains(rest, "/") {
			return true
		}
		if _, suffix, hasSlash := strings.Cut(rest, "/"); hasSlash {
			if suffix == "enable" || suffix == "disable" {
				return true
			}
		}
	}
	return false
}

type statusProbeWriter struct {
	header http.Header
	status int
}

func newStatusProbeWriter() *statusProbeWriter {
	return &statusProbeWriter{header: make(http.Header)}
}

func (p *statusProbeWriter) Header() http.Header         { return p.header }
func (p *statusProbeWriter) WriteHeader(code int)        { p.status = code }
func (p *statusProbeWriter) Write(b []byte) (int, error) { return len(b), nil }

func setNoStoreHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store, max-age=0")
	w.Header().Set("Pragma", "no-cache")
}

// rejectPathTraversalMiddleware rejects traversal/NUL attempts before http.ServeMux can
// canonicalize and 301-redirect them into a benign SPA path.
func rejectPathTraversalMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hasUnsafePath(r) {
			setNoStoreHeaders(w)
			httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid request path")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func hasUnsafePath(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return true
	}
	if containsUnsafePathChars(r.URL.Path) || hasDotDotSegment(r.URL.Path) {
		return true
	}
	if raw := r.URL.RawPath; raw != "" {
		if containsUnsafePathChars(raw) {
			return true
		}
		lower := strings.ToLower(raw)
		if strings.Contains(lower, "%00") || strings.Contains(lower, "%5c") {
			return true
		}
		normalized := strings.ReplaceAll(lower, "%2f", "/")
		normalized = strings.ReplaceAll(normalized, "%2e", ".")
		if hasDotDotSegment(normalized) {
			return true
		}
	}
	return false
}

func containsUnsafePathChars(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x20 || b == 0x7f || b == '\\' {
			return true
		}
	}
	return false
}

func hasDotDotSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}
