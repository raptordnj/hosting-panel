package addons

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
)

const (
	// DefaultAdminPermission is the default permission required to manage addons via /api/v1/addons.
	DefaultAdminPermission = "addons:manage"
)

// PermissionChecker reports whether the authenticated caller in r is allowed to perform permission.
// Return (true, nil) to allow or (false, nil) to deny with 403 Forbidden.
type PermissionChecker func(ctx context.Context, r *http.Request, permission string) (bool, error)

// UserPermissionsResolver returns the effective permission list for the authenticated caller in r
// (used to filter UI slots in GET /api/v1/ui/manifest).
type UserPermissionsResolver func(ctx context.Context, r *http.Request) ([]string, error)

// HTTPConfig decouples addon HTTP handlers from concrete identity/tenancy modules.
type HTTPConfig struct {
	// AdminPermission overrides the permission required on /api/v1/addons management endpoints.
	// Defaults to DefaultAdminPermission ("addons:manage").
	AdminPermission string
	// CheckPermission validates caller permissions; nil fails closed with 403 Forbidden.
	CheckPermission PermissionChecker
	// ResolveUserPermissions resolves caller permissions for GET /api/v1/ui/manifest.
	// If nil, only public (unrestricted) UI slots are returned.
	ResolveUserPermissions UserPermissionsResolver
}

var errAddonHTTP5xx = errors.New("addons: route handler returned 5xx status")

type httpHandler struct {
	reg       *Registry
	adminPerm string
	checkPerm PermissionChecker
	userPerms UserPermissionsResolver
}

// RegisterRoutes mounts the addon lifecycle API, UI manifest endpoint, and dynamic
// per-addon route dispatcher onto mux:
//   - GET    /api/v1/addons                 (no-store)
//   - GET    /api/v1/addons/{id}            (no-store)
//   - POST   /api/v1/addons/{id}/enable     (no-store)
//   - POST   /api/v1/addons/{id}/disable    (no-store)
//   - DELETE /api/v1/addons/{id}            (no-store)
//   - GET    /api/v1/ui/manifest            (no-store)
//   - *      /api/v1/addons/{id}/{path...}  (fail-closed no-store unless opted into validated cache policy,
//                                            wrapped with bulkhead + panic recovery + circuit breaker)
func RegisterRoutes(mux *http.ServeMux, reg *Registry, cfg HTTPConfig) {
	adminPerm := strings.TrimSpace(cfg.AdminPermission)
	if adminPerm == "" {
		adminPerm = DefaultAdminPermission
	}
	h := &httpHandler{
		reg:       reg,
		adminPerm: adminPerm,
		checkPerm: cfg.CheckPermission,
		userPerms: cfg.ResolveUserPermissions,
	}

	mux.Handle("GET /api/v1/addons", httpkit.NoStoreMiddleware(http.HandlerFunc(h.handleList)))
	mux.Handle("GET /api/v1/addons/{id}", httpkit.NoStoreMiddleware(http.HandlerFunc(h.handleGet)))
	mux.Handle("POST /api/v1/addons/{id}/enable", httpkit.NoStoreMiddleware(http.HandlerFunc(h.handleEnable)))
	mux.Handle("POST /api/v1/addons/{id}/disable", httpkit.NoStoreMiddleware(http.HandlerFunc(h.handleDisable)))
	mux.Handle("DELETE /api/v1/addons/{id}", httpkit.NoStoreMiddleware(http.HandlerFunc(h.handleUninstall)))
	mux.Handle("GET /api/v1/ui/manifest", httpkit.NoStoreMiddleware(http.HandlerFunc(h.handleUIManifest)))

	// Dynamic per-addon route mount: enforces fail-closed cache headers, permission check,
	// concurrency bulkhead, panic recovery, and circuit breaker isolation.
	mux.Handle("/api/v1/addons/{id}/{path...}", http.HandlerFunc(h.handleAddonRoute))
}

// NewHTTPHandler constructs a standalone http.Handler with all addon routes mounted.
func NewHTTPHandler(reg *Registry, cfg HTTPConfig) http.Handler {
	mux := http.NewServeMux()
	RegisterRoutes(mux, reg, cfg)
	return mux
}

func (h *httpHandler) requireAuthAndPerm(w http.ResponseWriter, r *http.Request, perm string) bool {
	if p, ok := httpkit.PrincipalFromContext(r.Context()); !ok || strings.TrimSpace(p.UserID) == "" {
		enforceNoStoreHeaders(w)
		httpkit.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "authentication required")
		return false
	}
	if perm == "" {
		return true
	}
	if h.checkPerm == nil {
		enforceNoStoreHeaders(w)
		httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "permission checker not configured")
		return false
	}
	allowed, err := h.checkPerm(r.Context(), r, perm)
	if err != nil {
		enforceNoStoreHeaders(w)
		httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "failed to evaluate permissions")
		return false
	}
	if !allowed {
		enforceNoStoreHeaders(w)
		httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "insufficient permissions for requested operation")
		return false
	}
	return true
}

func (h *httpHandler) handleList(w http.ResponseWriter, r *http.Request) {
	if !h.requireAuthAndPerm(w, r, h.adminPerm) {
		return
	}
	views, err := h.reg.List(r.Context())
	if err != nil {
		writeAddonError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{
		"addons":    views,
		"safe_mode": h.reg.SafeMode(),
	})
}

func (h *httpHandler) handleGet(w http.ResponseWriter, r *http.Request) {
	if !h.requireAuthAndPerm(w, r, h.adminPerm) {
		return
	}
	id := r.PathValue("id")
	view, err := h.reg.Get(r.Context(), id)
	if err != nil {
		writeAddonError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, view)
}

func (h *httpHandler) handleEnable(w http.ResponseWriter, r *http.Request) {
	if !h.requireAuthAndPerm(w, r, h.adminPerm) {
		return
	}
	id := r.PathValue("id")
	view, err := h.reg.Enable(r.Context(), id)
	if err != nil {
		writeAddonError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, view)
}

func (h *httpHandler) handleDisable(w http.ResponseWriter, r *http.Request) {
	if !h.requireAuthAndPerm(w, r, h.adminPerm) {
		return
	}
	id := r.PathValue("id")
	view, err := h.reg.Disable(r.Context(), id)
	if err != nil {
		writeAddonError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, view)
}

func (h *httpHandler) handleUninstall(w http.ResponseWriter, r *http.Request) {
	if !h.requireAuthAndPerm(w, r, h.adminPerm) {
		return
	}
	id := r.PathValue("id")
	if err := h.reg.Uninstall(r.Context(), id); err != nil {
		writeAddonError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *httpHandler) handleUIManifest(w http.ResponseWriter, r *http.Request) {
	if p, ok := httpkit.PrincipalFromContext(r.Context()); !ok || strings.TrimSpace(p.UserID) == "" {
		httpkit.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "authentication required")
		return
	}
	var perms []string
	if h.userPerms != nil {
		resolved, err := h.userPerms(r.Context(), r)
		if err != nil {
			httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "failed to resolve user permissions")
			return
		}
		perms = resolved
	}
	manifest := h.reg.UIManifest(r.Context(), perms)
	httpkit.WriteJSON(w, http.StatusOK, manifest)
}

func (h *httpHandler) handleAddonRoute(w http.ResponseWriter, r *http.Request) {
	// Require authenticated caller for all mounted addon API routes.
	if !h.requireAuthAndPerm(w, r, "") {
		return
	}

	addonID := r.PathValue("id")
	subPath := r.PathValue("path")

	// Reserved lifecycle subpaths only accept POST.
	if subPath == "enable" || subPath == "disable" {
		enforceNoStoreHeaders(w)
		w.Header().Set("Allow", http.MethodPost)
		httpkit.WriteProblem(w, http.StatusMethodNotAllowed, "Method Not Allowed", "method not allowed")
		return
	}

	entry, ok := h.reg.lookupEntry(addonID)
	if !ok {
		enforceNoStoreHeaders(w)
		httpkit.WriteProblem(w, http.StatusNotFound, "Not Found", "addon not found")
		return
	}

	h.reg.mu.RLock()
	status := entry.status
	started := entry.started
	routeMux := entry.routeMux
	routesByKey := entry.routesByKey
	breaker := entry.breaker
	h.reg.mu.RUnlock()

	if !started || status == sdk.StatusDisabled || status == sdk.StatusInstalled {
		enforceNoStoreHeaders(w)
		httpkit.WriteProblem(w, http.StatusServiceUnavailable, "Service Unavailable", "addon is currently unavailable")
		return
	}

	// Build a shallow request clone routed to "/<subPath>" against the addon's sub-mux.
	relPath := "/" + strings.TrimPrefix(subPath, "/")
	subReq := r.Clone(r.Context())
	urlCopy := *r.URL
	urlCopy.Path = relPath
	urlCopy.RawPath = ""
	subReq.URL = &urlCopy

	matchedHandler, pattern := routeMux.Handler(subReq)
	if pattern == "" {
		enforceNoStoreHeaders(w)
		// Distinguish 405 Method Not Allowed from 404 Not Found.
		probe := newStatusProbe()
		matchedHandler.ServeHTTP(probe, subReq)
		if probe.status == http.StatusMethodNotAllowed {
			if allow := probe.header.Get("Allow"); allow != "" {
				w.Header().Set("Allow", allow)
			}
			httpkit.WriteProblem(w, http.StatusMethodNotAllowed, "Method Not Allowed", "method not allowed")
			return
		}
		httpkit.WriteProblem(w, http.StatusNotFound, "Not Found", "addon route not found")
		return
	}

	routeSpec, specFound := routesByKey[pattern]
	if !specFound {
		enforceNoStoreHeaders(w)
		httpkit.WriteProblem(w, http.StatusNotFound, "Not Found", "addon route not found")
		return
	}

	// Enforce route-level RequiredPermission before entering bulkhead/addon code.
	if routeSpec.RequiredPermission != "" {
		if !h.requireAuthAndPerm(w, r, routeSpec.RequiredPermission) {
			return
		}
	}

	// Prepare fail-closed cache header wrapper.
	policy := routeSpec.CachePolicy
	cw := &addonResponseWriter{
		ResponseWriter: w,
		policy:         policy,
		statusCode:     http.StatusOK,
	}
	if policy.EffectiveMode() == sdk.CachePolicyNoStore {
		enforceNoStoreHeaders(w)
	}

	// Execute addon route behind per-addon bulkhead semaphore, panic recovery, and circuit breaker.
	// Dispatch via routeMux.ServeHTTP so Go 1.22+ path parameters (r.PathValue) are populated.
	execErr := breaker.Execute(r.Context(), func(_ context.Context) error {
		routeMux.ServeHTTP(cw, subReq)
		if cw.statusCode >= http.StatusInternalServerError {
			return errAddonHTTP5xx
		}
		return nil
	})

	if execErr == nil || errors.Is(execErr, errAddonHTTP5xx) {
		// If the handler returned without calling Write/WriteHeader (implicit 200 OK),
		// still enforce cache headers so a no-store handler cannot bypass them by mutating
		// ResponseWriter.Header() and returning an empty body.
		if !cw.wroteHeader {
			cw.applyCacheHeaders(http.StatusOK)
		}
		return
	}

	if cw.wroteHeader {
		// Response headers already flushed; nothing more we can safely write.
		return
	}

	enforceNoStoreHeaders(w)
	switch {
	case errors.Is(execErr, ErrAddonIsolated):
		w.Header().Set("Retry-After", "5")
		httpkit.WriteProblem(w, http.StatusServiceUnavailable, "Service Unavailable", "addon is temporarily isolated by circuit breaker")
	case errors.Is(execErr, ErrBulkheadSaturated):
		w.Header().Set("Retry-After", "1")
		httpkit.WriteProblem(w, http.StatusServiceUnavailable, "Service Unavailable", "addon concurrency limit exceeded; retry later")
	default:
		var pe *PanicError
		if errors.As(execErr, &pe) {
			httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "addon handler recovered from panic")
			return
		}
		httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "addon request failed")
	}
}

func buildAddonRouteMux(routes []sdk.RouteSpec) (*http.ServeMux, map[string]sdk.RouteSpec, error) {
	mux := http.NewServeMux()
	byPattern := make(map[string]sdk.RouteSpec, len(routes))

	for _, r := range routes {
		method := strings.ToUpper(strings.TrimSpace(r.Method))
		pattern := method + " " + r.Path
		if _, dup := byPattern[pattern]; dup {
			return nil, nil, fmt.Errorf("%w: duplicate route pattern %q", ErrInvalidManifest, pattern)
		}
		handler := r.Handler
		if err := registerMuxPatternSafe(mux, pattern, handler); err != nil {
			return nil, nil, err
		}
		byPattern[pattern] = r
	}
	return mux, byPattern, nil
}

func registerMuxPatternSafe(mux *http.ServeMux, pattern string, handler http.HandlerFunc) (retErr error) {
	defer func() {
		if rec := recover(); rec != nil {
			retErr = fmt.Errorf("%w: invalid HTTP route pattern %q: %v", ErrInvalidManifest, pattern, rec)
		}
	}()
	mux.HandleFunc(pattern, handler)
	return nil
}

type addonResponseWriter struct {
	http.ResponseWriter
	policy      sdk.CachePolicy
	statusCode  int
	wroteHeader bool
}

func (w *addonResponseWriter) applyCacheHeaders(statusCode int) {
	// Always fail closed to no-store on any error response (>= 400) or CachePolicyNoStore.
	if statusCode >= http.StatusBadRequest || w.policy.EffectiveMode() != sdk.CachePolicyTwoTier {
		enforceNoStoreHeaders(w.ResponseWriter)
		return
	}
	// Validated CachePolicyTwoTier on 2xx/3xx GET/HEAD response.
	if w.Header().Get("Cache-Control") == "" {
		if w.policy.HTTPMaxAgeSeconds > 0 {
			w.Header().Set("Cache-Control", "private, max-age="+strconv.Itoa(w.policy.HTTPMaxAgeSeconds))
		} else {
			w.Header().Set("Cache-Control", "private, no-cache")
		}
	}
}

func (w *addonResponseWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.statusCode = code
		w.wroteHeader = true
		w.applyCacheHeaders(code)
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *addonResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func (w *addonResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

type statusProbe struct {
	header http.Header
	status int
}

func newStatusProbe() *statusProbe {
	return &statusProbe{header: make(http.Header)}
}

func (p *statusProbe) Header() http.Header         { return p.header }
func (p *statusProbe) WriteHeader(code int)        { p.status = code }
func (p *statusProbe) Write(b []byte) (int, error) { return len(b), nil }

func enforceNoStoreHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store, max-age=0")
	w.Header().Set("Pragma", "no-cache")
}

func writeAddonError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrAddonNotFound):
		httpkit.WriteProblem(w, http.StatusNotFound, "Not Found", err.Error())
	case errors.Is(err, ErrAddonAlreadyRegistered), errors.Is(err, ErrDependencyConflict):
		httpkit.WriteProblem(w, http.StatusConflict, "Conflict", err.Error())
	case errors.Is(err, ErrInvalidManifest), errors.Is(err, ErrInvalidSignature),
		errors.Is(err, ErrDependencyMissing), errors.Is(err, ErrDependencyCycle),
		errors.Is(err, ErrInvalidSchemaName), errors.Is(err, ErrSchemaEscapeAttempt):
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", err.Error())
	case errors.Is(err, ErrAddonIsolated), errors.Is(err, ErrBulkheadSaturated), errors.Is(err, ErrAddonDisabled):
		httpkit.WriteProblem(w, http.StatusServiceUnavailable, "Service Unavailable", err.Error())
	default:
		httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "internal error")
	}
}
