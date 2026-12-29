package httpkit

import (
	"context"
	"encoding/json"
	"net/http"
)

type contextKey int

const principalContextKey contextKey = iota

// Principal represents the authenticated caller attached to an HTTP request context.
type Principal struct {
	UserID      string
	Email       string
	TokenScopes []string
}

func clonePrincipal(p Principal) Principal {
	out := Principal{
		UserID: p.UserID,
		Email:  p.Email,
	}
	if len(p.TokenScopes) > 0 {
		out.TokenScopes = make([]string, len(p.TokenScopes))
		copy(out.TokenScopes, p.TokenScopes)
	}
	return out
}

// WithPrincipal attaches a defensive copy of p to ctx.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalContextKey, clonePrincipal(p))
}

// PrincipalFromContext retrieves a defensive copy of the Principal from ctx.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	if ctx == nil {
		return Principal{}, false
	}
	p, ok := ctx.Value(principalContextKey).(Principal)
	if !ok {
		return Principal{}, false
	}
	return clonePrincipal(p), true
}

type noStoreResponseWriter struct {
	http.ResponseWriter
	wroteHeader bool
}

func (w *noStoreResponseWriter) enforceNoStore() {
	w.Header().Set("Cache-Control", "no-store, max-age=0")
	w.Header().Set("Pragma", "no-cache")
}

func (w *noStoreResponseWriter) WriteHeader(statusCode int) {
	if !w.wroteHeader {
		w.enforceNoStore()
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *noStoreResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

// Unwrap allows http.ResponseController (e.g. Flusher/Hijacker) to access the underlying writer.
func (w *noStoreResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// NoStoreMiddleware enforces strict Cache-Control: no-store, max-age=0 and Pragma: no-cache
// headers on sensitive routes (auth sessions, secrets, live process status, streams, alerts).
func NoStoreMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nw := &noStoreResponseWriter{ResponseWriter: w}
		nw.enforceNoStore()
		next.ServeHTTP(nw, r)
	})
}

// ProblemDetail represents an RFC 9457 Problem Details JSON response.
type ProblemDetail struct {
	Type   string `json:"type"`
	Title  string `json:"title"`
	Status int    `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// WriteProblem writes an RFC 9457 application/problem+json error response.
func WriteProblem(w http.ResponseWriter, status int, title, detail string) {
	payload := ProblemDetail{
		Type:   "about:blank",
		Title:  title,
		Status: status,
		Detail: detail,
	}
	b, err := json.Marshal(payload)
	if err != nil {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"type":"about:blank","title":"Internal Server Error","status":500}` + "\n"))
		return
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

// WriteJSON encodes v as JSON and writes it with the given HTTP status code.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "failed to encode JSON response")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}
