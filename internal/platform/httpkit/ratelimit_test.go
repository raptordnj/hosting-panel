package httpkit_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

func TestRateLimitMiddlewareBurstRefillAndRFC9457(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	var calls atomic.Int32
	mw := httpkit.RateLimitMiddleware(httpkit.RateLimitConfig{
		RequestsPerSecond: 2,
		Burst:             2,
		Now:               clock,
	})
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		httpkit.WriteJSON(w, http.StatusOK, map[string]string{"ok": "true"})
	}))

	// First 2 requests consume burst=2 and succeed.
	for i := range 2 {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/apps", nil)
		req.RemoteAddr = "203.0.113.10:41234"
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d: expected 200, got %d", i+1, rec.Code)
		}
	}

	// 3rd request immediately exceeds bucket -> 429 + Retry-After + no-store + RFC 9457.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/apps", nil)
	req.RemoteAddr = "203.0.113.10:41235"
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 Too Many Requests, got %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/problem+json" {
		t.Fatalf("expected application/problem+json, got %q", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("expected Cache-Control no-store, got %q", cc)
	}
	retryAfter, err := strconv.Atoi(rec.Header().Get("Retry-After"))
	if err != nil || retryAfter < 1 {
		t.Fatalf("expected Retry-After >= 1, got %q (err=%v)", rec.Header().Get("Retry-After"), err)
	}
	var problem httpkit.ProblemDetail
	if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil {
		t.Fatalf("decode problem detail: %v", err)
	}
	if problem.Status != http.StatusTooManyRequests || problem.Title != "Too Many Requests" {
		t.Fatalf("unexpected problem detail: %+v", problem)
	}

	// Different IP gets its own independent bucket and succeeds immediately.
	recOther := httptest.NewRecorder()
	reqOther := httptest.NewRequest(http.MethodGet, "/api/v1/apps", nil)
	reqOther.RemoteAddr = "198.51.100.77:55555"
	handler.ServeHTTP(recOther, reqOther)
	if recOther.Code != http.StatusOK {
		t.Fatalf("expected independent IP to succeed with 200, got %d", recOther.Code)
	}

	// Advance clock by 500ms -> 2 rps * 0.5s = 1 token refilled -> original IP succeeds again.
	advance(500 * time.Millisecond)
	recRefilled := httptest.NewRecorder()
	reqRefilled := httptest.NewRequest(http.MethodGet, "/api/v1/apps", nil)
	reqRefilled.RemoteAddr = "203.0.113.10:41236"
	handler.ServeHTTP(recRefilled, reqRefilled)
	if recRefilled.Code != http.StatusOK {
		t.Fatalf("expected refilled request to succeed with 200, got %d", recRefilled.Code)
	}
	if got := calls.Load(); got != 4 {
		t.Fatalf("expected 4 handler calls, got %d", got)
	}
}

func TestRateLimitMiddlewareKeysByPrincipalWhenAuthenticated(t *testing.T) {
	mw := httpkit.RateLimitMiddleware(httpkit.RateLimitConfig{
		RequestsPerSecond: 1,
		Burst:             1,
	})
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Two authenticated principals sharing the exact same client IP get distinct buckets.
	reqA := httptest.NewRequest(http.MethodGet, "/api/v1/apps", nil)
	reqA.RemoteAddr = "10.0.0.1:1234"
	reqA = reqA.WithContext(httpkit.WithPrincipal(reqA.Context(), httpkit.Principal{UserID: "usr_alpha"}))
	recA := httptest.NewRecorder()
	handler.ServeHTTP(recA, reqA)
	if recA.Code != http.StatusOK {
		t.Fatalf("expected principal A 1st req=200, got %d", recA.Code)
	}

	reqB := httptest.NewRequest(http.MethodGet, "/api/v1/apps", nil)
	reqB.RemoteAddr = "10.0.0.1:1234"
	reqB = reqB.WithContext(httpkit.WithPrincipal(reqB.Context(), httpkit.Principal{UserID: "usr_beta"}))
	recB := httptest.NewRecorder()
	handler.ServeHTTP(recB, reqB)
	if recB.Code != http.StatusOK {
		t.Fatalf("expected principal B 1st req=200, got %d", recB.Code)
	}

	// Principal A's 2nd immediate request is rate-limited even from a different IP.
	reqA2 := httptest.NewRequest(http.MethodGet, "/api/v1/apps", nil)
	reqA2.RemoteAddr = "10.0.0.99:9999"
	reqA2 = reqA2.WithContext(httpkit.WithPrincipal(reqA2.Context(), httpkit.Principal{UserID: "usr_alpha"}))
	recA2 := httptest.NewRecorder()
	handler.ServeHTTP(recA2, reqA2)
	if recA2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected principal A 2nd req=429, got %d", recA2.Code)
	}
}

func TestRateLimiterBoundsTrackedKeys(t *testing.T) {
	rl := httpkit.NewRateLimiter(httpkit.RateLimitConfig{
		RequestsPerSecond: 10,
		Burst:             10,
		MaxKeys:           5,
	})
	for i := range 20 {
		rl.Allow("ip:192.0.2." + strconv.Itoa(i))
	}
	if got := rl.TrackedKeys(); got > 5 {
		t.Fatalf("expected TrackedKeys <= 5, got %d", got)
	}
}

func TestBulkheadMiddlewareSaturationAndRelease(t *testing.T) {
	bh := httpkit.NewBulkhead(2)
	if bh.Capacity() != 2 {
		t.Fatalf("expected Capacity=2, got %d", bh.Capacity())
	}

	entered := make(chan struct{}, 2)
	release := make(chan struct{})

	handler := bh.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		<-release
		w.WriteHeader(http.StatusOK)
	}))

	var wg sync.WaitGroup
	wg.Add(2)
	for range 2 {
		go func() {
			defer wg.Done()
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/api/v1/deploy", nil)
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Errorf("expected in-flight request to succeed with 200, got %d", rec.Code)
			}
		}()
	}

	// Wait until both slots are occupied.
	<-entered
	<-entered
	if bh.InFlight() != 2 {
		t.Fatalf("expected InFlight=2, got %d", bh.InFlight())
	}

	// 3rd concurrent request must fail fast with RFC 9457 503 Service Unavailable.
	recSat := httptest.NewRecorder()
	reqSat := httptest.NewRequest(http.MethodPost, "/api/v1/deploy", nil)
	handler.ServeHTTP(recSat, reqSat)

	if recSat.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 Service Unavailable when saturated, got %d", recSat.Code)
	}
	if ct := recSat.Header().Get("Content-Type"); ct != "application/problem+json" {
		t.Fatalf("expected application/problem+json, got %q", ct)
	}
	if cc := recSat.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("expected Cache-Control no-store, got %q", cc)
	}
	var problem httpkit.ProblemDetail
	if err := json.Unmarshal(recSat.Body.Bytes(), &problem); err != nil {
		t.Fatalf("decode problem detail: %v", err)
	}
	if problem.Status != http.StatusServiceUnavailable || problem.Title != "Service Unavailable" {
		t.Fatalf("unexpected problem detail: %+v", problem)
	}

	// Release in-flight requests and verify slots drain cleanly to 0.
	close(release)
	wg.Wait()
	if bh.InFlight() != 0 {
		t.Fatalf("expected InFlight=0 after completion, got %d", bh.InFlight())
	}

	// Subsequent request succeeds once capacity is free.
	bhSimple := httpkit.BulkheadMiddleware(1)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	recAfter := httptest.NewRecorder()
	bhSimple.ServeHTTP(recAfter, httptest.NewRequest(http.MethodGet, "/api/v1/deploy", nil))
	if recAfter.Code != http.StatusOK {
		t.Fatalf("expected 200 after bulkhead drained, got %d", recAfter.Code)
	}
}

func TestBulkheadMiddlewareReleasesSlotOnPanic(t *testing.T) {
	bh := httpkit.NewBulkhead(1)
	handler := bh.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("boom")
	}))

	func() {
		defer func() { _ = recover() }()
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/panic", nil))
	}()

	if bh.InFlight() != 0 {
		t.Fatalf("expected bulkhead slot released on panic, got InFlight=%d", bh.InFlight())
	}
}

func TestBulkheadMiddlewareWithWaitTimeout(t *testing.T) {
	mw := httpkit.BulkheadMiddlewareWithConfig(httpkit.BulkheadConfig{
		MaxConcurrent: 1,
		WaitTimeout:   150 * time.Millisecond,
	})
	started := make(chan struct{})
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		time.Sleep(40 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/slow", nil))
	}()

	<-started
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/slow", nil))
	wg.Wait()

	if rec2.Code != http.StatusOK {
		t.Fatalf("expected queued request to acquire slot within WaitTimeout and return 200, got %d", rec2.Code)
	}
}
