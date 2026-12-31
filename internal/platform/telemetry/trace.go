package telemetry

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	// HeaderTraceparent is the W3C Trace Context Level 1 header name.
	HeaderTraceparent = "Traceparent"
	// HeaderTraceID is the companion correlation header emitted on responses and accepted as fallback.
	HeaderTraceID = "X-Trace-Id"

	defaultTraceFlags = "01"
	traceIDHexLen     = 32
	spanIDHexLen      = 16
	zeroTraceID       = "00000000000000000000000000000000"
	zeroSpanID        = "0000000000000000"
)

type traceContextKey struct{}

// TraceContext holds W3C Trace Context identifiers associated with a request/operation.
type TraceContext struct {
	TraceID      string
	SpanID       string
	ParentSpanID string
	TraceFlags   string
}

// Traceparent formats tc as a W3C traceparent header value ("00-<trace-id>-<span-id>-<flags>").
func (tc TraceContext) Traceparent() string {
	flags := tc.TraceFlags
	if len(flags) != 2 || !isLowerHex(flags) {
		flags = defaultTraceFlags
	}
	return "00-" + tc.TraceID + "-" + tc.SpanID + "-" + flags
}

// WithTraceContext attaches tc to ctx.
func WithTraceContext(ctx context.Context, tc TraceContext) context.Context {
	return context.WithValue(ctx, traceContextKey{}, tc)
}

// TraceFromContext retrieves TraceContext from ctx, if present.
func TraceFromContext(ctx context.Context) (TraceContext, bool) {
	if ctx == nil {
		return TraceContext{}, false
	}
	tc, ok := ctx.Value(traceContextKey{}).(TraceContext)
	if !ok || tc.TraceID == "" {
		return TraceContext{}, false
	}
	return tc, true
}

// TraceIDFromContext returns the active trace ID or an empty string if none is set.
func TraceIDFromContext(ctx context.Context) string {
	tc, ok := TraceFromContext(ctx)
	if !ok {
		return ""
	}
	return tc.TraceID
}

// NewTraceID generates a cryptographically random, non-zero 16-byte W3C trace ID (32 lowercase hex chars).
func NewTraceID() string {
	var buf [16]byte
	for {
		if _, err := rand.Read(buf[:]); err != nil {
			// Fallback to timestamp entropy if OS CSPRNG ever fails.
			now := uint64(time.Now().UnixNano())
			for i := 0; i < 8; i++ {
				buf[i] = byte(now >> (8 * i))
				buf[8+i] = byte((now ^ 0x9e3779b97f4a7c15) >> (8 * i))
			}
		}
		id := hex.EncodeToString(buf[:])
		if id != zeroTraceID {
			return id
		}
	}
}

// NewSpanID generates a cryptographically random, non-zero 8-byte W3C span ID (16 lowercase hex chars).
func NewSpanID() string {
	var buf [8]byte
	for {
		if _, err := rand.Read(buf[:]); err != nil {
			now := uint64(time.Now().UnixNano())
			for i := 0; i < 8; i++ {
				buf[i] = byte(now >> (8 * i))
			}
		}
		id := hex.EncodeToString(buf[:])
		if id != zeroSpanID {
			return id
		}
	}
}

// ParseTraceparent parses and validates a W3C Trace Context traceparent header.
// Format: "<version>-<trace-id>-<parent-id>-<trace-flags>".
func ParseTraceparent(header string) (traceID, parentSpanID, flags string, ok bool) {
	trimmed := strings.TrimSpace(header)
	if trimmed == "" {
		return "", "", "", false
	}
	parts := strings.Split(trimmed, "-")
	if len(parts) < 4 {
		return "", "", "", false
	}
	version := strings.ToLower(parts[0])
	if len(version) != 2 || !isLowerHex(version) || version == "ff" {
		return "", "", "", false
	}
	// Version 00 mandates exactly 4 fields.
	if version == "00" && len(parts) != 4 {
		return "", "", "", false
	}

	tid := strings.ToLower(parts[1])
	pid := strings.ToLower(parts[2])
	flg := strings.ToLower(parts[3])

	if len(tid) != traceIDHexLen || !isLowerHex(tid) || tid == zeroTraceID {
		return "", "", "", false
	}
	if len(pid) != spanIDHexLen || !isLowerHex(pid) || pid == zeroSpanID {
		return "", "", "", false
	}
	if len(flg) != 2 || !isLowerHex(flg) {
		return "", "", "", false
	}
	return tid, pid, flg, true
}

// InjectHeaders writes the active TraceContext from ctx into outbound HTTP headers.
func InjectHeaders(ctx context.Context, h http.Header) {
	if h == nil {
		return
	}
	tc, ok := TraceFromContext(ctx)
	if !ok {
		return
	}
	h.Set(HeaderTraceparent, tc.Traceparent())
	h.Set(HeaderTraceID, tc.TraceID)
}

// TraceMiddleware extracts W3C traceparent (or falls back to a valid X-Trace-Id, or generates
// a fresh trace ID), creates a new span ID for this hop, attaches TraceContext to the request
// context, and emits Traceparent and X-Trace-Id headers on the HTTP response.
func TraceMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tc := TraceContext{
			SpanID:     NewSpanID(),
			TraceFlags: defaultTraceFlags,
		}

		if tid, pid, flags, ok := ParseTraceparent(r.Header.Get(HeaderTraceparent)); ok {
			tc.TraceID = tid
			tc.ParentSpanID = pid
			tc.TraceFlags = flags
		} else if rawID := strings.ToLower(strings.TrimSpace(r.Header.Get(HeaderTraceID))); len(rawID) == traceIDHexLen && isLowerHex(rawID) && rawID != zeroTraceID {
			tc.TraceID = rawID
		} else {
			tc.TraceID = NewTraceID()
		}

		w.Header().Set(HeaderTraceparent, tc.Traceparent())
		w.Header().Set(HeaderTraceID, tc.TraceID)

		ctx := WithTraceContext(r.Context(), tc)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

type statusCapturingResponseWriter struct {
	http.ResponseWriter
	statusCode  int
	wroteHeader bool
}

func (w *statusCapturingResponseWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.statusCode = code
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCapturingResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

// Unwrap exposes the underlying ResponseWriter for http.ResponseController (Flusher/Hijacker).
func (w *statusCapturingResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// HTTPMetricsMiddleware instruments HTTP requests into reg.HTTPRequestsTotal and
// reg.HTTPRequestDurationSeconds. If reg is nil, next is invoked directly.
func HTTPMetricsMiddleware(reg *Registry) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if reg == nil {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			sw := &statusCapturingResponseWriter{
				ResponseWriter: w,
				statusCode:     http.StatusOK,
			}
			next.ServeHTTP(sw, r)

			path := r.Pattern
			if path == "" {
				path = r.URL.Path
			}
			elapsed := time.Since(start).Seconds()
			reg.HTTPRequestsTotal.Inc(r.Method, path, strconv.Itoa(sw.statusCode))
			reg.HTTPRequestDurationSeconds.Observe(elapsed, r.Method, path)
		})
	}
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
