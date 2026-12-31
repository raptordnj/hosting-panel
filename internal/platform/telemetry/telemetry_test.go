package telemetry_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/hosting-panel/hosting-panel/internal/platform/telemetry"
)

func TestParseTraceparent(t *testing.T) {
	tid, pid, flags, ok := telemetry.ParseTraceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	if !ok {
		t.Fatal("expected valid traceparent")
	}
	if tid != "4bf92f3577b34da6a3ce929d0e0e4736" || pid != "00f067aa0ba902b7" || flags != "01" {
		t.Fatalf("unexpected parse result: tid=%q pid=%q flags=%q", tid, pid, flags)
	}

	invalid := []string{
		"",
		"invalid",
		"ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		"00-00000000000000000000000000000000-00f067aa0ba902b7-01",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra",
		"00-zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-00f067aa0ba902b7-01",
	}
	for _, h := range invalid {
		if _, _, _, ok := telemetry.ParseTraceparent(h); ok {
			t.Fatalf("expected traceparent %q to be rejected", h)
		}
	}
}

func TestTraceMiddlewarePropagatesAndGeneratesTraceContext(t *testing.T) {
	t.Run("propagates incoming W3C traceparent", func(t *testing.T) {
		var captured telemetry.TraceContext
		h := telemetry.TraceMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var ok bool
			captured, ok = telemetry.TraceFromContext(r.Context())
			if !ok {
				t.Error("expected TraceContext on request context")
			}
			w.WriteHeader(http.StatusNoContent)
		}))

		req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
		req.Header.Set("Traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if captured.TraceID != "4bf92f3577b34da6a3ce929d0e0e4736" {
			t.Fatalf("expected propagated TraceID, got %q", captured.TraceID)
		}
		if captured.ParentSpanID != "00f067aa0ba902b7" {
			t.Fatalf("expected ParentSpanID preserved, got %q", captured.ParentSpanID)
		}
		if captured.SpanID == "" || captured.SpanID == "00f067aa0ba902b7" {
			t.Fatalf("expected fresh non-empty SpanID, got %q", captured.SpanID)
		}
		if got := rec.Header().Get(telemetry.HeaderTraceID); got != captured.TraceID {
			t.Fatalf("expected response X-Trace-Id=%q, got %q", captured.TraceID, got)
		}
		if got := rec.Header().Get(telemetry.HeaderTraceparent); got != captured.Traceparent() {
			t.Fatalf("expected response Traceparent=%q, got %q", captured.Traceparent(), got)
		}
	})

	t.Run("falls back to valid X-Trace-Id", func(t *testing.T) {
		const incomingID = "abcdef0123456789abcdef0123456789"
		var gotID string
		h := telemetry.TraceMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotID = telemetry.TraceIDFromContext(r.Context())
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodGet, "/api/v1/apps", nil)
		req.Header.Set("X-Trace-Id", strings.ToUpper(incomingID))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if gotID != incomingID {
			t.Fatalf("expected normalized TraceID %q, got %q", incomingID, gotID)
		}
	})

	t.Run("generates fresh trace ID when missing or malformed", func(t *testing.T) {
		var captured telemetry.TraceContext
		h := telemetry.TraceMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			captured, _ = telemetry.TraceFromContext(r.Context())
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodGet, "/api/v1/apps", nil)
		req.Header.Set("Traceparent", "not-valid")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if len(captured.TraceID) != 32 || len(captured.SpanID) != 16 {
			t.Fatalf("expected generated 32-hex trace ID and 16-hex span ID, got %+v", captured)
		}
		if _, _, _, ok := telemetry.ParseTraceparent(rec.Header().Get(telemetry.HeaderTraceparent)); !ok {
			t.Fatalf("response Traceparent %q is not valid W3C format", rec.Header().Get(telemetry.HeaderTraceparent))
		}
	})
}

func TestInjectHeaders(t *testing.T) {
	tc := telemetry.TraceContext{
		TraceID:    telemetry.NewTraceID(),
		SpanID:     telemetry.NewSpanID(),
		TraceFlags: "01",
	}
	ctx := telemetry.WithTraceContext(context.Background(), tc)
	hdr := make(http.Header)
	telemetry.InjectHeaders(ctx, hdr)

	if hdr.Get(telemetry.HeaderTraceID) != tc.TraceID {
		t.Fatalf("expected X-Trace-Id=%q, got %q", tc.TraceID, hdr.Get(telemetry.HeaderTraceID))
	}
	if hdr.Get(telemetry.HeaderTraceparent) != tc.Traceparent() {
		t.Fatalf("expected Traceparent=%q, got %q", tc.Traceparent(), hdr.Get(telemetry.HeaderTraceparent))
	}
}

func TestRegistryPrometheusHandlerAndStandardMetrics(t *testing.T) {
	reg := telemetry.NewRegistryWithService("hosting-panel-test")
	if reg.ServiceName() != "hosting-panel-test" {
		t.Fatalf("unexpected service name: %q", reg.ServiceName())
	}

	reg.RegisterCollector(func(r *telemetry.Registry) {
		r.CacheL1HitsTotal.SetAtLeast(42)
		r.CacheL1MissesTotal.SetAtLeast(7)
		r.DBPoolConns.Set(5, "acquired")
		r.DBPoolConns.Set(10, "idle")
	})

	reg.HTTPRequestsTotal.Inc("GET", "/api/v1/zones", "200")
	reg.HTTPRequestsTotal.Add(2, "GET", "/api/v1/zones", "200")
	reg.HTTPRequestDurationSeconds.Observe(0.012, "GET", "/api/v1/zones")
	reg.HTTPRequestDurationSeconds.Observe(0.350, "GET", "/api/v1/zones")
	reg.OutboxPending.Set(3)
	reg.AddonCircuitState.Set(2, "dns-cloudflare")

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	reg.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain; version=0.0.4") {
		t.Fatalf("expected Prometheus text content type, got %q", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("expected Cache-Control: no-store, got %q", cc)
	}

	body := rec.Body.String()
	expectedLines := []string{
		"# TYPE panel_http_requests_total counter",
		`panel_http_requests_total{method="GET",path="/api/v1/zones",status="200"} 3`,
		"# TYPE panel_http_request_duration_seconds histogram",
		`panel_http_request_duration_seconds_bucket{method="GET",path="/api/v1/zones",le="0.025"} 1`,
		`panel_http_request_duration_seconds_bucket{method="GET",path="/api/v1/zones",le="0.5"} 2`,
		`panel_http_request_duration_seconds_bucket{method="GET",path="/api/v1/zones",le="+Inf"} 2`,
		`panel_http_request_duration_seconds_count{method="GET",path="/api/v1/zones"} 2`,
		"# TYPE panel_cache_l1_hits_total counter",
		"panel_cache_l1_hits_total 42",
		"# TYPE panel_cache_l1_misses_total counter",
		"panel_cache_l1_misses_total 7",
		"# TYPE panel_outbox_pending gauge",
		"panel_outbox_pending 3",
		"# TYPE panel_addon_circuit_state gauge",
		`panel_addon_circuit_state{addon="dns-cloudflare"} 2`,
		"# TYPE panel_db_pool_conns gauge",
		`panel_db_pool_conns{state="acquired"} 5`,
		`panel_db_pool_conns{state="idle"} 10`,
	}
	for _, want := range expectedLines {
		if !strings.Contains(body, want) {
			t.Fatalf("expected Prometheus output to contain %q\nfull output:\n%s", want, body)
		}
	}
}

func TestHTTPMetricsMiddlewareAndConcurrency(t *testing.T) {
	reg := telemetry.NewRegistry()
	mw := telemetry.HTTPMetricsMiddleware(reg)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("ok"))
	}))

	const goroutines = 16
	const reqsEach = 20
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for range goroutines {
		go func() {
			defer wg.Done()
			for range reqsEach {
				rec := httptest.NewRecorder()
				req := httptest.NewRequest(http.MethodPost, "/api/v1/apps", nil)
				handler.ServeHTTP(rec, req)
				if rec.Code != http.StatusCreated {
					t.Errorf("expected 201, got %d", rec.Code)
				}
			}
		}()
	}
	// Scrape concurrently while recording metrics to verify race-freedom.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 20 {
			_ = reg.Text()
		}
	}()
	wg.Wait()

	want := float64(goroutines * reqsEach)
	if got := reg.HTTPRequestsTotal.Value("POST", "/api/v1/apps", "201"); got != want {
		t.Fatalf("expected HTTPRequestsTotal=%v, got %v", want, got)
	}
	snap := reg.HTTPRequestDurationSeconds.Snapshot("POST", "/api/v1/apps")
	if snap.Count != uint64(goroutines*reqsEach) {
		t.Fatalf("expected histogram count=%d, got %d", goroutines*reqsEach, snap.Count)
	}
}
