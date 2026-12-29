package bdd_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cucumber/godog"
	"github.com/hosting-panel/hosting-panel/internal/modules/applications"
	"github.com/hosting-panel/hosting-panel/internal/modules/workflows"
	"github.com/hosting-panel/hosting-panel/internal/services/orchestrator"
)

var proxyPassPortRe = regexp.MustCompile(`proxy_pass\s+http://127\.0\.0\.1:(\d+);`)

func parseNginxProxyPassPort(confPath string) (int32, error) {
	raw, err := os.ReadFile(confPath)
	if err != nil {
		return 0, err
	}
	m := proxyPassPortRe.FindSubmatch(raw)
	if len(m) != 2 {
		return 0, fmt.Errorf("nginx config %s missing proxy_pass http://127.0.0.1:<port>", confPath)
	}
	p, err := strconv.Atoi(string(m[1]))
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("invalid proxy_pass port %q in %s", string(m[1]), confPath)
	}
	return int32(p), nil
}

type releaseHTTPServer struct {
	release string
	port    int32
	healthy bool
	srv     *http.Server
	stopped atomic.Bool
	once    sync.Once
}

func startReleaseHTTPServer(release string, port int32, healthy bool) (*releaseHTTPServer, error) {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return nil, fmt.Errorf("listen release %s on 127.0.0.1:%d: %w", release, port, err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Release", release)
		if !healthy {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(fmt.Sprintf(`{"release":%q,"status":"unhealthy","error":"readiness probe failed"}`, release)))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(fmt.Sprintf(`{"release":%q,"status":"ready"}`, release)))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Release", release)
		if !healthy {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("broken=" + release))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("release=" + release))
	})
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 2 * time.Second,
	}
	rs := &releaseHTTPServer{
		release: release,
		port:    port,
		healthy: healthy,
		srv:     srv,
	}
	go func() { _ = srv.Serve(ln) }()
	return rs, nil
}

func (s *releaseHTTPServer) Stop() {
	if s == nil {
		return
	}
	s.once.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = s.srv.Shutdown(ctx)
		cancel()
		s.stopped.Store(true)
	})
}

func (s *releaseHTTPServer) IsStopped() bool {
	return s != nil && s.stopped.Load()
}

type routedBackend struct {
	port      int32
	proxy     *httputil.ReverseProxy
	transport *http.Transport
	inFlight  sync.WaitGroup
}

func newRoutedBackend(port int32) (*routedBackend, error) {
	u, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     5 * time.Second,
	}
	rp := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(u)
		},
		Transport: tr,
	}
	return &routedBackend{
		port:      port,
		proxy:     rp,
		transport: tr,
	}, nil
}

// nginxDrivenReverseProxy is a real local HTTP reverse proxy whose upstream port is
// switched atomically by watching the actual managed Nginx site configuration file
// promoted by node-agent.AtomicCutover. In-flight requests on the previous backend
// drain cleanly before invoking onDrain (mirroring `nginx -s reload` graceful drain).
type nginxDrivenReverseProxy struct {
	confPath   string
	srv        *httptest.Server
	routeMu    sync.RWMutex
	active     *routedBackend
	activePort atomic.Int32
	onDrain    func(oldPort int32)

	watchCancel context.CancelFunc
	watchWG     sync.WaitGroup
	closeOnce   sync.Once
}

func startNginxDrivenReverseProxy(confPath string, onDrain func(oldPort int32)) (*nginxDrivenReverseProxy, error) {
	initialPort, err := parseNginxProxyPassPort(confPath)
	if err != nil {
		return nil, fmt.Errorf("read initial nginx config %s: %w", confPath, err)
	}
	initialBE, err := newRoutedBackend(initialPort)
	if err != nil {
		return nil, err
	}

	p := &nginxDrivenReverseProxy{
		confPath: confPath,
		active:   initialBE,
		onDrain:  onDrain,
	}
	p.activePort.Store(initialPort)

	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.routeMu.RLock()
		be := p.active
		if be != nil {
			be.inFlight.Add(1)
		}
		p.routeMu.RUnlock()
		if be == nil {
			http.Error(w, "no active backend", http.StatusServiceUnavailable)
			return
		}
		defer be.inFlight.Done()
		be.proxy.ServeHTTP(w, r)
	}))

	watchCtx, cancel := context.WithCancel(context.Background())
	p.watchCancel = cancel
	p.watchWG.Add(1)
	go func() {
		defer p.watchWG.Done()
		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-watchCtx.Done():
				return
			case <-ticker.C:
				port, err := parseNginxProxyPassPort(p.confPath)
				if err != nil || port == p.activePort.Load() {
					continue
				}
				_ = p.switchPort(port)
			}
		}
	}()

	return p, nil
}

func (p *nginxDrivenReverseProxy) switchPort(newPort int32) error {
	nextBE, err := newRoutedBackend(newPort)
	if err != nil {
		return err
	}

	p.routeMu.Lock()
	oldBE := p.active
	if oldBE != nil && oldBE.port == newPort {
		p.routeMu.Unlock()
		nextBE.transport.CloseIdleConnections()
		return nil
	}
	p.active = nextBE
	p.activePort.Store(newPort)
	p.routeMu.Unlock()

	if oldBE != nil {
		// All goroutines holding oldBE incremented oldBE.inFlight BEFORE routeMu.Lock() completed.
		oldBE.inFlight.Wait()
		oldBE.transport.CloseIdleConnections()
		if p.onDrain != nil {
			p.onDrain(oldBE.port)
		}
	}
	return nil
}

func (p *nginxDrivenReverseProxy) URL() string {
	if p == nil || p.srv == nil {
		return ""
	}
	return p.srv.URL
}

func (p *nginxDrivenReverseProxy) ActivePort() int32 {
	if p == nil {
		return 0
	}
	return p.activePort.Load()
}

func (p *nginxDrivenReverseProxy) Close() {
	if p == nil {
		return
	}
	p.closeOnce.Do(func() {
		if p.watchCancel != nil {
			p.watchCancel()
		}
		p.watchWG.Wait()
		if p.srv != nil {
			p.srv.Close()
		}
		p.routeMu.RLock()
		be := p.active
		p.routeMu.RUnlock()
		if be != nil {
			be.transport.CloseIdleConnections()
		}
	})
}

type httpLoadPoller struct {
	cancel        context.CancelFunc
	wg            sync.WaitGroup
	stopOnce      sync.Once
	totalReqs     atomic.Int64
	status5xx     atomic.Int64
	transportErrs atomic.Int64

	hitsMu        sync.Mutex
	hitsByRelease map[string]int64
}

func startHTTPLoadPoller(targetURL string, workers int) *httpLoadPoller {
	ctx, cancel := context.WithCancel(context.Background())
	lp := &httpLoadPoller{
		cancel:        cancel,
		hitsByRelease: make(map[string]int64),
	}
	for i := 0; i < workers; i++ {
		lp.wg.Add(1)
		go func() {
			defer lp.wg.Done()
			cli := &http.Client{Timeout: 2 * time.Second}
			for ctx.Err() == nil {
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL+"/", nil)
				if err != nil {
					return
				}
				resp, err := cli.Do(req)
				if err != nil {
					if ctx.Err() != nil {
						return
					}
					lp.transportErrs.Add(1)
					continue
				}
				body, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				lp.totalReqs.Add(1)
				if resp.StatusCode >= 500 {
					lp.status5xx.Add(1)
				}
				rel := strings.TrimSpace(resp.Header.Get("X-Release"))
				if rel == "" {
					if r, ok := strings.CutPrefix(strings.TrimSpace(string(body)), "release="); ok {
						rel = r
					}
				}
				if rel != "" && resp.StatusCode == http.StatusOK {
					lp.hitsMu.Lock()
					lp.hitsByRelease[rel]++
					lp.hitsMu.Unlock()
				}
				time.Sleep(2 * time.Millisecond)
			}
		}()
	}
	return lp
}

func (lp *httpLoadPoller) Hits(release string) int64 {
	if lp == nil {
		return 0
	}
	lp.hitsMu.Lock()
	defer lp.hitsMu.Unlock()
	return lp.hitsByRelease[release]
}

func (lp *httpLoadPoller) Stop() {
	if lp == nil {
		return
	}
	lp.stopOnce.Do(func() {
		lp.cancel()
		lp.wg.Wait()
	})
}

type deploySteps struct {
	h *bddHarness

	scenarioSeq   int64
	app           applications.AppSpec
	portA         int32
	portB         int32
	serversByPort map[int32]*releaseHTTPServer
	serversByRel  map[string]*releaseHTTPServer
	srvMu         sync.Mutex

	proxy               *nginxDrivenReverseProxy
	poller              *httpLoadPoller
	lastWorkflowID      string
	lastDeployedRelease string
}

func (s *deploySteps) durableReleaseID(logicalRel string) string {
	return fmt.Sprintf("%s-s%d", logicalRel, s.scenarioSeq)
}

func newDeploySteps(h *bddHarness) *deploySteps {
	return &deploySteps{
		h:             h,
		serversByPort: make(map[int32]*releaseHTTPServer),
		serversByRel:  make(map[string]*releaseHTTPServer),
	}
}

func (s *deploySteps) cleanup() {
	if s.poller != nil {
		s.poller.Stop()
		s.poller = nil
	}
	if s.proxy != nil {
		s.proxy.Close()
		s.proxy = nil
	}
	s.srvMu.Lock()
	srvs := make([]*releaseHTTPServer, 0, len(s.serversByRel))
	for _, srv := range s.serversByRel {
		srvs = append(srvs, srv)
	}
	s.serversByPort = make(map[int32]*releaseHTTPServer)
	s.serversByRel = make(map[string]*releaseHTTPServer)
	s.srvMu.Unlock()
	for _, srv := range srvs {
		srv.Stop()
	}
}

func (s *deploySteps) register(ctx *godog.ScenarioContext) {
	ctx.Step(`^a healthy "([^"]*)" application named "([^"]*)" is running release "([^"]*)" behind the live reverse proxy$`, s.givenHealthyAppRunningRelease)
	ctx.Step(`^continuous concurrent HTTP polling is active against "([^"]*)"$`, s.givenContinuousPollingActive)
	ctx.Step(`^I deploy healthy release "([^"]*)" of "([^"]*)"$`, s.whenDeployHealthyRelease)
	ctx.Step(`^the deployment workflow succeeds on the alternate port$`, s.thenWorkflowSucceedsOnAlternatePort)
	ctx.Step(`^the reverse proxy switches atomically to release "([^"]*)"$`, s.thenProxySwitchesAtomicallyToRelease)
	ctx.Step(`^zero HTTP (\d+)xx errors are observed during the cutover$`, s.thenZeroHTTP5xxObserved)
	ctx.Step(`^release "([^"]*)" is gracefully drained and stopped while release "([^"]*)" serves live traffic$`, s.thenOldReleaseDrainedAndNewServes)
	ctx.Step(`^I deploy broken release "([^"]*)" of "([^"]*)" whose readiness probe fails$`, s.whenDeployBrokenRelease)
	ctx.Step(`^the deployment workflow is marked "([^"]*)"$`, s.thenWorkflowMarkedStatus)
	ctx.Step(`^"([^"]*)" continues serving active release "([^"]*)" with zero HTTP (\d+)xx errors$`, s.thenAppContinuesServingReleaseWithZero5xx)
	ctx.Step(`^failure diagnostics for the rolled-back deployment are accessible via the panel-server API$`, s.thenFailureDiagnosticsAccessible)
}

func (s *deploySteps) registerServer(srv *releaseHTTPServer) {
	s.srvMu.Lock()
	defer s.srvMu.Unlock()
	s.serversByPort[srv.port] = srv
	s.serversByRel[srv.release] = srv
}

func (s *deploySteps) serverForRelease(rel string) *releaseHTTPServer {
	s.srvMu.Lock()
	defer s.srvMu.Unlock()
	return s.serversByRel[rel]
}

func (s *deploySteps) drainPort(oldPort int32) {
	s.srvMu.Lock()
	srv := s.serversByPort[oldPort]
	s.srvMu.Unlock()
	if srv != nil {
		srv.Stop()
	}
}

func (s *deploySteps) givenHealthyAppRunningRelease(providerID, appName, releaseID string) error {
	seq := s.h.nextSeq()
	s.scenarioSeq = seq
	zoneSlug := fmt.Sprintf("zd-%s-%d", appName, seq)
	domainRoot := fmt.Sprintf("%s.bdd.test", zoneSlug)

	zone, err := s.h.createZone(zoneSlug, "Zero-Downtime Zone "+zoneSlug, []string{domainRoot, "*." + domainRoot})
	if err != nil {
		return err
	}

	portA, err := s.h.allocateManagedPort()
	if err != nil {
		return err
	}
	portB, err := s.h.allocateManagedPort(portA)
	if err != nil {
		return err
	}
	s.portA = portA
	s.portB = portB

	app, err := s.h.createApp(applications.CreateAppRequest{
		Name:           appName,
		Slug:           appName,
		ZoneID:         zone.ID,
		TargetNodeID:   s.h.primaryNodeID,
		ProviderID:     providerID,
		RuntimeVersion: "22.14.0",
		Port:           int(portA),
		PrimaryDomain:  fmt.Sprintf("%s.%s", appName, domainRoot),
		Resources: applications.ResourceLimits{
			CPUMillicores: 1000,
			MemoryMB:      512,
			DiskGB:        5,
			TasksMax:      128,
		},
	})
	if err != nil {
		return err
	}
	s.app = app

	status, hdr, body, err := s.h.doJSON(http.MethodPut, "/api/v1/apps/"+app.ID+"/secrets", nil, s.h.adminBearer, map[string]string{
		"NODE_ENV": "production",
		"APP_NAME": appName,
	})
	if err != nil {
		return err
	}
	if status != http.StatusNoContent {
		return fmt.Errorf("PUT secrets for %s: status=%d body=%s", appName, status, string(body))
	}
	if err := s.h.assertNoStore(hdr, "PUT /api/v1/apps/{id}/secrets"); err != nil {
		return err
	}

	srvV1, err := startReleaseHTTPServer(releaseID, portA, true)
	if err != nil {
		return err
	}
	s.registerServer(srvV1)

	wfID, err := s.submitDeploy(releaseID)
	if err != nil {
		return err
	}
	if _, err := s.h.pollWorkflow(wfID, workflows.StatusSucceeded, 15*time.Second); err != nil {
		return fmt.Errorf("initial %s deploy failed: %w", releaseID, err)
	}

	nginxConf := filepath.Join(s.h.primaryNode.nginxManagedDir, app.ID+".conf")
	proxy, err := startNginxDrivenReverseProxy(nginxConf, s.drainPort)
	if err != nil {
		return err
	}
	s.proxy = proxy

	resp, err := http.Get(s.proxy.URL() + "/")
	if err != nil {
		return fmt.Errorf("initial GET through live proxy: %w", err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(raw) != "release="+releaseID {
		return fmt.Errorf("initial live proxy check failed: status=%d body=%q", resp.StatusCode, string(raw))
	}
	return nil
}

func (s *deploySteps) submitDeploy(logicalRelease string) (string, error) {
	ctx := context.Background()
	durableRel := s.durableReleaseID(logicalRelease)
	blobKey := fmt.Sprintf("apps/%s/releases/%s.js", s.app.ID, durableRel)
	artifact := fmt.Sprintf("// storefront release %s\nconsole.log(%q);\n", durableRel, logicalRelease)
	meta, err := s.h.blobStore.Put(ctx, blobKey, bytes.NewReader([]byte(artifact)))
	if err != nil {
		return "", fmt.Errorf("blobStore.Put %s: %w", blobKey, err)
	}

	idemKey := fmt.Sprintf("bdd-deploy-%s-%s-%d", s.app.ID, durableRel, s.h.nextSeq())
	status, hdr, body, err := s.h.doJSON(http.MethodPost, "/api/v1/apps/"+s.app.ID+"/deploy", nil, s.h.adminBearer, workflows.DeployRequest{
		IdempotencyKey: idemKey,
		ReleaseID:      durableRel,
		ArtifactBlobID: blobKey,
		ArtifactSHA256: meta.SHA256,
		ArtifactType:   "blob",
		SkipBuild:      true,
		Port:           s.portA,
		AlternatePort:  s.portB,
		ExecStart:      []string{"/usr/bin/env", "node", "server.js"},
		ReadinessProbe: &workflows.ReadinessProbe{
			ProbeType:             "http",
			Host:                  "127.0.0.1",
			Path:                  "/healthz",
			ExpectedStatusCode:    200,
			ExpectedBodySubstring: `"ready"`,
			TimeoutMS:             2000,
		},
	})
	if err != nil {
		return "", err
	}
	if status != http.StatusAccepted {
		return "", fmt.Errorf("POST /api/v1/apps/%s/deploy (%s): status=%d body=%s", s.app.ID, durableRel, status, string(body))
	}
	if err := s.h.assertNoStore(hdr, "POST /api/v1/apps/{id}/deploy"); err != nil {
		return "", err
	}
	var wf workflows.Workflow
	if err := json.Unmarshal(body, &wf); err != nil {
		return "", fmt.Errorf("decode deploy workflow: %w", err)
	}
	s.lastWorkflowID = wf.ID
	s.lastDeployedRelease = logicalRelease
	return wf.ID, nil
}

func (s *deploySteps) givenContinuousPollingActive(appName string) error {
	if s.app.Name != appName {
		return fmt.Errorf("expected app %q, have %q", appName, s.app.Name)
	}
	if s.proxy == nil {
		return fmt.Errorf("live reverse proxy not initialized")
	}
	s.poller = startHTTPLoadPoller(s.proxy.URL(), 4)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if s.poller.Hits("v1") >= 10 {
			if s.poller.status5xx.Load() != 0 {
				return fmt.Errorf("unexpected 5xx errors during baseline v1 polling: %d", s.poller.status5xx.Load())
			}
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for baseline v1 hits (got %d)", s.poller.Hits("v1"))
}

func (s *deploySteps) whenDeployHealthyRelease(releaseID, appName string) error {
	if s.app.Name != appName {
		return fmt.Errorf("expected app %q, have %q", appName, s.app.Name)
	}
	srv, err := startReleaseHTTPServer(releaseID, s.portB, true)
	if err != nil {
		return err
	}
	s.registerServer(srv)
	_, err = s.submitDeploy(releaseID)
	return err
}

func (s *deploySteps) thenWorkflowSucceedsOnAlternatePort() error {
	if _, err := s.h.pollWorkflow(s.lastWorkflowID, workflows.StatusSucceeded, 15*time.Second); err != nil {
		return err
	}
	rel, ok, err := s.h.orchStore.GetActiveRelease(context.Background(), s.app.ID)
	if err != nil {
		return fmt.Errorf("GetActiveRelease: %w", err)
	}
	if !ok {
		return fmt.Errorf("no active release recorded for %s", s.app.ID)
	}
	wantDurableRel := s.durableReleaseID(s.lastDeployedRelease)
	if rel.ReleaseID != wantDurableRel {
		return fmt.Errorf("active release = %q, want %q", rel.ReleaseID, wantDurableRel)
	}
	if rel.Port != s.portB {
		return fmt.Errorf("active release port = %d, want alternate port %d", rel.Port, s.portB)
	}

	currentLink := filepath.Join(s.h.primaryNode.appsRoot, s.app.ID, "current")
	wantDir := filepath.Join(s.h.primaryNode.appsRoot, s.app.ID, "releases", wantDurableRel)
	target, err := os.Readlink(currentLink)
	if err != nil {
		return fmt.Errorf("readlink %s: %w", currentLink, err)
	}
	if target != wantDir {
		return fmt.Errorf("current symlink = %q, want %q", target, wantDir)
	}

	nginxConf := filepath.Join(s.h.primaryNode.nginxManagedDir, s.app.ID+".conf")
	nginxPort, err := parseNginxProxyPassPort(nginxConf)
	if err != nil {
		return err
	}
	if nginxPort != s.portB {
		return fmt.Errorf("managed nginx config proxy_pass port = %d, want alternate port %d", nginxPort, s.portB)
	}
	return nil
}

func (s *deploySteps) thenProxySwitchesAtomicallyToRelease(releaseID string) error {
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if s.proxy.ActivePort() == s.portB && s.poller.Hits(releaseID) >= 10 {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return fmt.Errorf("reverse proxy did not switch atomically to %s on port %d (activePort=%d hits=%d)",
		releaseID, s.portB, s.proxy.ActivePort(), s.poller.Hits(releaseID))
}

func (s *deploySteps) thenZeroHTTP5xxObserved(codeClass int) error {
	if codeClass != 5 {
		return fmt.Errorf("unexpected error class %dxx", codeClass)
	}
	if got := s.poller.status5xx.Load(); got != 0 {
		return fmt.Errorf("observed %d HTTP 5xx errors during cutover (total=%d)", got, s.poller.totalReqs.Load())
	}
	if got := s.poller.transportErrs.Load(); got != 0 {
		return fmt.Errorf("observed %d HTTP transport errors during cutover (total=%d)", got, s.poller.totalReqs.Load())
	}
	if total := s.poller.totalReqs.Load(); total < 20 {
		return fmt.Errorf("expected >= 20 polled HTTP requests during cutover, got %d", total)
	}
	return nil
}

func (s *deploySteps) thenOldReleaseDrainedAndNewServes(oldRelease, newRelease string) error {
	oldSrv := s.serverForRelease(oldRelease)
	if oldSrv == nil {
		return fmt.Errorf("missing server record for old release %q", oldRelease)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if oldSrv.IsStopped() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !oldSrv.IsStopped() {
		return fmt.Errorf("old release %s on port %d was not drained and stopped", oldRelease, oldSrv.port)
	}

	// Verify old port is genuinely closed on loopback.
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", oldSrv.port), 150*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		return fmt.Errorf("old release %s port %d still accepts TCP connections after drain", oldRelease, oldSrv.port)
	}

	// Stop poller cleanly and verify final zero-error cutover stats.
	s.poller.Stop()
	if got := s.poller.status5xx.Load(); got != 0 {
		return fmt.Errorf("expected 0 HTTP 5xx errors across entire cutover, got %d", got)
	}
	if got := s.poller.transportErrs.Load(); got != 0 {
		return fmt.Errorf("expected 0 HTTP transport errors across entire cutover, got %d", got)
	}
	if s.poller.Hits(oldRelease) == 0 || s.poller.Hits(newRelease) == 0 {
		return fmt.Errorf("expected traffic on both %s (%d) and %s (%d)",
			oldRelease, s.poller.Hits(oldRelease), newRelease, s.poller.Hits(newRelease))
	}

	// Confirm live proxy serves newRelease cleanly right now.
	resp, err := http.Get(s.proxy.URL() + "/")
	if err != nil {
		return fmt.Errorf("GET live proxy after cutover: %w", err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(raw) != "release="+newRelease {
		return fmt.Errorf("post-cutover live proxy response: status=%d body=%q, want 200 release=%s",
			resp.StatusCode, string(raw), newRelease)
	}
	return nil
}

func (s *deploySteps) whenDeployBrokenRelease(releaseID, appName string) error {
	if s.app.Name != appName {
		return fmt.Errorf("expected app %q, have %q", appName, s.app.Name)
	}
	srv, err := startReleaseHTTPServer(releaseID, s.portB, false)
	if err != nil {
		return err
	}
	s.registerServer(srv)
	_, err = s.submitDeploy(releaseID)
	return err
}

func (s *deploySteps) thenWorkflowMarkedStatus(wantStatus string) error {
	_, err := s.h.pollWorkflow(s.lastWorkflowID, workflows.WorkflowStatus(strings.ToUpper(wantStatus)), 15*time.Second)
	return err
}

func (s *deploySteps) thenAppContinuesServingReleaseWithZero5xx(appName, activeRelease string, codeClass int) error {
	if s.app.Name != appName {
		return fmt.Errorf("expected app %q, have %q", appName, s.app.Name)
	}
	if codeClass != 5 {
		return fmt.Errorf("unexpected HTTP error class %dxx", codeClass)
	}

	// Keep polling briefly after rollback completes to prove activeRelease keeps serving cleanly.
	hitsBefore := s.poller.Hits(activeRelease)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if s.poller.Hits(activeRelease) >= hitsBefore+10 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.poller.Stop()

	if got := s.poller.status5xx.Load(); got != 0 {
		return fmt.Errorf("expected 0 HTTP 5xx errors during automatic rollback, got %d", got)
	}
	if got := s.poller.transportErrs.Load(); got != 0 {
		return fmt.Errorf("expected 0 HTTP transport errors during automatic rollback, got %d", got)
	}
	if s.poller.Hits(activeRelease) < hitsBefore+10 {
		return fmt.Errorf("expected continued %s traffic after rollback (before=%d after=%d)",
			activeRelease, hitsBefore, s.poller.Hits(activeRelease))
	}
	if badHits := s.poller.Hits(s.lastDeployedRelease); badHits != 0 {
		return fmt.Errorf("broken release %s must never receive live proxy traffic, got %d hits", s.lastDeployedRelease, badHits)
	}

	// Verify active release in PostgreSQL, atomic current symlink, and managed Nginx config remain on activeRelease.
	wantDurableActive := s.durableReleaseID(activeRelease)
	rel, ok, err := s.h.orchStore.GetActiveRelease(context.Background(), s.app.ID)
	if err != nil || !ok || rel.ReleaseID != wantDurableActive || rel.Port != s.portA {
		return fmt.Errorf("expected active release %s on port %d after rollback, got ok=%v rel=%+v err=%v",
			wantDurableActive, s.portA, ok, rel, err)
	}
	currentLink := filepath.Join(s.h.primaryNode.appsRoot, s.app.ID, "current")
	wantDir := filepath.Join(s.h.primaryNode.appsRoot, s.app.ID, "releases", wantDurableActive)
	target, err := os.Readlink(currentLink)
	if err != nil || target != wantDir {
		return fmt.Errorf("after rollback, current symlink = %q (err=%v), want %q", target, err, wantDir)
	}
	nginxPort, err := parseNginxProxyPassPort(filepath.Join(s.h.primaryNode.nginxManagedDir, s.app.ID+".conf"))
	if err != nil || nginxPort != s.portA {
		return fmt.Errorf("after rollback, nginx proxy_pass port = %d (err=%v), want %d", nginxPort, err, s.portA)
	}

	// Cleanly shut down the broken release server.
	if badSrv := s.serverForRelease(s.lastDeployedRelease); badSrv != nil {
		badSrv.Stop()
	}
	return nil
}

func (s *deploySteps) thenFailureDiagnosticsAccessible() error {
	// 1. Verify panel-server GET /api/v1/workflows/{id} returns ROLLED_BACK with strict no-store headers.
	status, hdr, body, err := s.h.doJSON(http.MethodGet, "/api/v1/workflows/"+s.lastWorkflowID, nil, s.h.adminBearer, nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("GET /api/v1/workflows/%s: status=%d body=%s", s.lastWorkflowID, status, string(body))
	}
	if err := s.h.assertNoStore(hdr, "GET /api/v1/workflows/{id}"); err != nil {
		return err
	}
	var wf workflows.Workflow
	if err := json.Unmarshal(body, &wf); err != nil {
		return err
	}
	if wf.Status != workflows.StatusRolledBack {
		return fmt.Errorf("panel-server workflow status = %s, want ROLLED_BACK", wf.Status)
	}

	// 2. Verify panel-server GET /api/v1/apps/{id}/workflows exposes the rolled-back workflow in app history.
	status, hdr, body, err = s.h.doJSON(http.MethodGet, "/api/v1/apps/"+s.app.ID+"/workflows", nil, s.h.adminBearer, nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("GET /api/v1/apps/%s/workflows: status=%d body=%s", s.app.ID, status, string(body))
	}
	if err := s.h.assertNoStore(hdr, "GET /api/v1/apps/{id}/workflows"); err != nil {
		return err
	}
	var appWfs []workflows.Workflow
	if err := json.Unmarshal(body, &appWfs); err != nil {
		return err
	}
	foundInList := false
	for _, item := range appWfs {
		if item.ID == s.lastWorkflowID && item.Status == workflows.StatusRolledBack {
			foundInList = true
			break
		}
	}
	if !foundInList {
		return fmt.Errorf("rolled-back workflow %s not found in GET /api/v1/apps/%s/workflows", s.lastWorkflowID, s.app.ID)
	}

	// 3. Verify durable step-level diagnostics in PostgreSQL orchestrator_workflows & orchestrator_workflow_steps.
	orchWf, err := s.h.orchStore.GetWorkflow(context.Background(), s.lastWorkflowID)
	if err != nil {
		return fmt.Errorf("orchStore.GetWorkflow(%s): %w", s.lastWorkflowID, err)
	}
	if !strings.Contains(orchWf.LastError, "readiness probe unhealthy") || !strings.Contains(orchWf.LastError, "503") {
		return fmt.Errorf("expected workflow last_error to contain readiness probe 503 failure, got %q", orchWf.LastError)
	}

	steps, err := s.h.orchStore.ListSteps(context.Background(), s.lastWorkflowID)
	if err != nil {
		return fmt.Errorf("orchStore.ListSteps(%s): %w", s.lastWorkflowID, err)
	}
	var bootProbeDiag bool
	for _, st := range steps {
		if st.StageName == orchestrator.StageBootProbe &&
			(st.Status == orchestrator.StepFailed || st.Status == orchestrator.StepRolledBack) {
			if strings.Contains(st.ErrorMessage, "readiness probe unhealthy") && strings.Contains(st.ErrorMessage, "503") {
				bootProbeDiag = true
			}
		}
	}
	if !bootProbeDiag {
		return fmt.Errorf("expected rolled-back/failed BOOT_PROBE step diagnostic mentioning 503 readiness failure, got steps=%+v", steps)
	}
	return nil
}
