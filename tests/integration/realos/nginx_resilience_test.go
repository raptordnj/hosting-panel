package realos_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	agentexec "github.com/hosting-panel/hosting-panel/internal/agent/exec"
	"github.com/hosting-panel/hosting-panel/internal/agent/nginx"
)

func allocateLocalPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free local TCP port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func startUpstreamBackend(t *testing.T, label string) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream %s: %v", label, err)
	}
	port := ln.Addr().(*net.TCPAddr).Port

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("X-Backend", label)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok-"+label)
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 3 * time.Second,
	}
	go func() { _ = srv.Serve(ln) }()

	stop := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(ctx)
		cancel()
	}
	t.Cleanup(stop)
	return port, stop
}

func sha256HexFile(t *testing.T, path string) ([]byte, string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read file %s: %v", path, err)
	}
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

// realNginxTestRunner executes real `nginx -t -c <wrapper>` via agentexec.OSRunner
// and redirects `-s reload` to the isolated test nginx master config once started.
type realNginxTestRunner struct {
	osRunner       *agentexec.OSRunner
	nginxBin       string
	masterConfPath string
	prefixDir      string
	reloadEnabled  atomic.Bool
	testCalls      atomic.Int64
	reloadCalls    atomic.Int64
}

func (r *realNginxTestRunner) Run(ctx context.Context, spec agentexec.CmdSpec, sink agentexec.LogSink) error {
	if len(spec.Args) >= 2 && spec.Args[0] == "-t" {
		r.testCalls.Add(1)
		return r.osRunner.Run(ctx, agentexec.CmdSpec{
			Binary:  r.nginxBin,
			Args:    spec.Args,
			Timeout: 10 * time.Second,
		}, sink)
	}
	if len(spec.Args) == 2 && spec.Args[0] == "-s" && spec.Args[1] == "reload" {
		if !r.reloadEnabled.Load() {
			return nil
		}
		r.reloadCalls.Add(1)
		return r.osRunner.Run(ctx, agentexec.CmdSpec{
			Binary:  r.nginxBin,
			Args:    []string{"-c", r.masterConfPath, "-p", r.prefixDir, "-s", "reload"},
			Timeout: 10 * time.Second,
		}, sink)
	}
	return fmt.Errorf("unexpected nginx runner invocation: %s %v", spec.Binary, spec.Args)
}

// strictFallbackNginxRunner is used ONLY when no real `nginx` binary exists on PATH.
// It genuinely parses the staged wrapper & included site config from disk with a strict
// Nginx lexer/parser (never mocking success) and atomically reloads a live Go reverse proxy.
type strictFallbackNginxRunner struct {
	liveConfPath string
	onReload     func(liveConfPath string) error
	testCalls    atomic.Int64
	reloadCalls  atomic.Int64
}

func (r *strictFallbackNginxRunner) Run(_ context.Context, spec agentexec.CmdSpec, sink agentexec.LogSink) error {
	if len(spec.Args) >= 3 && spec.Args[0] == "-t" && spec.Args[1] == "-c" {
		r.testCalls.Add(1)
		if err := validateNginxConfigFileStrict(spec.Args[2]); err != nil {
			if sink != nil {
				sink.WriteLog("stderr", []byte(err.Error()+"\n"))
			}
			return err
		}
		return nil
	}
	if len(spec.Args) == 2 && spec.Args[0] == "-s" && spec.Args[1] == "reload" {
		r.reloadCalls.Add(1)
		if r.onReload != nil {
			return r.onReload(r.liveConfPath)
		}
		return nil
	}
	return fmt.Errorf("unexpected nginx runner invocation: %s %v", spec.Binary, spec.Args)
}

var allowedNginxDirectives = map[string]struct{}{
	"pid":                  {},
	"error_log":            {},
	"access_log":           {},
	"events":               {},
	"http":                 {},
	"include":              {},
	"server":               {},
	"listen":               {},
	"server_name":          {},
	"client_max_body_size": {},
	"location":             {},
	"proxy_pass":           {},
	"proxy_http_version":   {},
	"proxy_set_header":     {},
	"proxy_read_timeout":   {},
	"add_header":           {},
	"return":               {},
	"root":                 {},
	"index":                {},
	"try_files":            {},
	"gzip":                 {},
	"gzip_vary":            {},
	"gzip_min_length":      {},
	"gzip_types":           {},
	"upstream":             {},
	"least_conn":           {},
	"keepalive":            {},
	"limit_req_zone":       {},
	"limit_req":            {},
	"ssl_certificate":      {},
	"ssl_certificate_key":  {},
	"ssl_protocols":        {},
	"alias":                {},
	"expires":              {},
	"default_type":         {},
}

var nginxBlockDirectives = map[string]struct{}{
	"events":   {},
	"http":     {},
	"server":   {},
	"location": {},
	"upstream": {},
}

func validateNginxConfigFileStrict(path string) error {
	return validateNginxFileDepth(path, 0, "main")
}

func validateNginxFileDepth(path string, depth int, parentCtx string) error {
	if depth > 4 {
		return errors.New("nginx: include nesting too deep")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("nginx: read %s: %w", path, err)
	}
	if bytes.IndexByte(raw, 0) >= 0 {
		return errors.New("nginx: config contains NUL byte")
	}

	tokens, err := lexNginxTokens(string(raw))
	if err != nil {
		return err
	}

	ctxStack := []string{parentCtx}
	stmt := make([]string, 0, 8)

	for _, tok := range tokens {
		switch tok {
		case "{":
			if len(stmt) == 0 {
				return errors.New("nginx: unexpected '{' without directive")
			}
			dir := stmt[0]
			if _, ok := nginxBlockDirectives[dir]; !ok {
				return fmt.Errorf("nginx: directive %q cannot open a block", dir)
			}
			curCtx := ctxStack[len(ctxStack)-1]
			if !validNginxBlockContext(curCtx, dir) {
				return fmt.Errorf("nginx: %q directive is not allowed inside %q", dir, curCtx)
			}
			ctxStack = append(ctxStack, dir)
			stmt = stmt[:0]

		case "}":
			if len(stmt) > 0 {
				return fmt.Errorf("nginx: missing ';' before '}' after %q", strings.Join(stmt, " "))
			}
			if len(ctxStack) <= 1 {
				return errors.New("nginx: unexpected '}' with no matching '{'")
			}
			ctxStack = ctxStack[:len(ctxStack)-1]

		case ";":
			if len(stmt) == 0 {
				return errors.New("nginx: empty directive ';'")
			}
			dir := stmt[0]
			if _, ok := allowedNginxDirectives[dir]; !ok {
				return fmt.Errorf("nginx: unknown or forbidden directive %q", dir)
			}
			if _, isBlock := nginxBlockDirectives[dir]; isBlock {
				return fmt.Errorf("nginx: block directive %q terminated with ';'", dir)
			}
			if dir == "include" {
				if len(stmt) != 2 {
					return fmt.Errorf("nginx: invalid include arguments: %v", stmt)
				}
				if err := validateNginxFileDepth(stmt[1], depth+1, ctxStack[len(ctxStack)-1]); err != nil {
					return err
				}
			}
			if dir == "listen" && len(stmt) > 2 {
				// Catch missing semicolon causing two directives to merge (e.g. `listen 80 server_name foo;`)
				for _, arg := range stmt[1:] {
					if _, isDir := allowedNginxDirectives[arg]; isDir {
						return fmt.Errorf("nginx: invalid parameter %q in listen directive (missing ';'?)", arg)
					}
				}
			}
			stmt = stmt[:0]

		default:
			stmt = append(stmt, tok)
		}
	}

	if len(stmt) > 0 {
		return fmt.Errorf("nginx: unexpected end of file after %q (missing ';' or '{')", strings.Join(stmt, " "))
	}
	if len(ctxStack) != 1 {
		return fmt.Errorf("nginx: unexpected end of file, expecting '}' to close %q", ctxStack[len(ctxStack)-1])
	}
	return nil
}

func validNginxBlockContext(parent, child string) bool {
	switch child {
	case "events", "http":
		return parent == "main"
	case "server", "upstream":
		return parent == "http"
	case "location":
		return parent == "server" || parent == "location"
	default:
		return false
	}
}

func lexNginxTokens(src string) ([]string, error) {
	var tokens []string
	var cur strings.Builder
	inQuote := byte(0)

	flush := func() {
		if cur.Len() > 0 {
			tokens = append(tokens, cur.String())
			cur.Reset()
		}
	}

	for i := 0; i < len(src); i++ {
		ch := src[i]
		if inQuote != 0 {
			if ch == '\\' && i+1 < len(src) {
				i++
				cur.WriteByte(src[i])
				continue
			}
			if ch == inQuote {
				inQuote = 0
				flush()
				continue
			}
			cur.WriteByte(ch)
			continue
		}

		switch ch {
		case '#':
			flush()
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case '"', '\'':
			flush()
			inQuote = ch
		case '{', '}', ';':
			flush()
			tokens = append(tokens, string(ch))
		case ' ', '\t', '\r', '\n':
			flush()
		default:
			cur.WriteByte(ch)
		}
	}
	if inQuote != 0 {
		return nil, errors.New("nginx: unterminated quoted string")
	}
	flush()
	return tokens, nil
}

type fallbackProxyConfig struct {
	proxy      *httputil.ReverseProxy
	addHeaders map[string]string
}

var (
	proxyPassRe = regexp.MustCompile(`proxy_pass\s+(http://[^;\s]+);`)
	addHeaderRe = regexp.MustCompile(`add_header\s+([A-Za-z0-9-]+)\s+"([^"]+)"`)
)

func parseFallbackProxyConfig(confPath string) (*fallbackProxyConfig, error) {
	raw, err := os.ReadFile(confPath)
	if err != nil {
		return nil, err
	}
	m := proxyPassRe.FindSubmatch(raw)
	if len(m) != 2 {
		return nil, fmt.Errorf("missing proxy_pass in %s", confPath)
	}
	targetURL, err := url.Parse(string(m[1]))
	if err != nil {
		return nil, err
	}
	headers := make(map[string]string)
	for _, hm := range addHeaderRe.FindAllSubmatch(raw, -1) {
		if len(hm) == 3 {
			headers[string(hm[1])] = string(hm[2])
		}
	}
	return &fallbackProxyConfig{
		proxy:      httputil.NewSingleHostReverseProxy(targetURL),
		addHeaders: headers,
	}, nil
}

func startRealLiveNginxDaemon(t *testing.T, nginxBin, liveDir, baseDir string) (masterConfPath, prefixDir string) {
	t.Helper()

	prefixDir = filepath.Join(baseDir, "nginx-prefix")
	logsDir := filepath.Join(prefixDir, "logs")
	tmpDir := filepath.Join(prefixDir, "tmp")
	for _, dir := range []string{
		logsDir,
		filepath.Join(tmpDir, "body"),
		filepath.Join(tmpDir, "proxy"),
		filepath.Join(tmpDir, "fastcgi"),
		filepath.Join(tmpDir, "uwsgi"),
		filepath.Join(tmpDir, "scgi"),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	pidPath := filepath.Join(prefixDir, "nginx.pid")
	masterErrLog := filepath.Join(logsDir, "master-error.log")
	httpAccessLog := filepath.Join(logsDir, "http-access.log")
	masterConfPath = filepath.Join(prefixDir, "nginx.conf")

	masterConf := fmt.Sprintf(`pid %s;
error_log %s notice;
worker_processes 1;
events {
    worker_connections 256;
}
http {
    access_log %s;
    client_body_temp_path %s;
    proxy_temp_path %s;
    fastcgi_temp_path %s;
    uwsgi_temp_path %s;
    scgi_temp_path %s;
    keepalive_timeout 2s;
    include %s/*.conf;
}
`, pidPath, masterErrLog, httpAccessLog,
		filepath.Join(tmpDir, "body"),
		filepath.Join(tmpDir, "proxy"),
		filepath.Join(tmpDir, "fastcgi"),
		filepath.Join(tmpDir, "uwsgi"),
		filepath.Join(tmpDir, "scgi"),
		liveDir,
	)

	if err := os.WriteFile(masterConfPath, []byte(masterConf), 0o644); err != nil {
		t.Fatalf("write master nginx.conf: %v", err)
	}

	startCmd := exec.Command(nginxBin, "-c", masterConfPath, "-p", prefixDir)
	if out, err := startCmd.CombinedOutput(); err != nil {
		errLog, _ := os.ReadFile(masterErrLog)
		t.Fatalf("start live nginx daemon failed: %v\noutput: %s\nerror_log: %s", err, string(out), string(errLog))
	}

	t.Cleanup(func() {
		quitCmd := exec.Command(nginxBin, "-c", masterConfPath, "-p", prefixDir, "-s", "quit")
		_ = quitCmd.Run()

		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			pidRaw, err := os.ReadFile(pidPath)
			if err != nil {
				return
			}
			var pid int
			if _, scanErr := fmt.Sscanf(strings.TrimSpace(string(pidRaw)), "%d", &pid); scanErr != nil || pid <= 0 {
				return
			}
			if err := syscall.Kill(pid, 0); err != nil {
				return
			}
			time.Sleep(30 * time.Millisecond)
		}
		if pidRaw, err := os.ReadFile(pidPath); err == nil {
			var pid int
			if _, scanErr := fmt.Sscanf(strings.TrimSpace(string(pidRaw)), "%d", &pid); scanErr == nil && pid > 0 {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	})

	return masterConfPath, prefixDir
}

func renderUnprivilegedSiteConfig(t *testing.T, mgr *nginx.Manager, spec nginx.SiteSpec, proxyPort int) string {
	t.Helper()
	rendered, err := mgr.RenderSite(spec)
	if err != nil {
		t.Fatalf("RenderSite(%s): %v", spec.AppID, err)
	}
	const defaultListen = "    listen 80;\n    listen [::]:80;\n"
	if !strings.Contains(rendered, defaultListen) {
		t.Fatalf("rendered nginx site config missing expected listen block:\n%s", rendered)
	}
	return strings.Replace(rendered, defaultListen, fmt.Sprintf("    listen 127.0.0.1:%d;\n", proxyPort), 1)
}

func TestNginxAtomicReloadAndBadConfigResilienceUnderLiveTraffic(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 1. Start TWO real live HTTP upstream backends (v1 and v2) on real localhost TCP listeners.
	backendV1Port, _ := startUpstreamBackend(t, "v1")
	backendV2Port, _ := startUpstreamBackend(t, "v2")

	baseDir := t.TempDir()
	stagingDir := filepath.Join(baseDir, "nginx-staging")
	liveDir := filepath.Join(baseDir, "nginx-live")
	siteLogsDir := filepath.Join(baseDir, "site-logs")
	for _, dir := range []string{stagingDir, liveDir, siteLogsDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	const (
		appID      = "app_resil01"
		serverName = "resil.realos.test"
	)
	liveConfPath := filepath.Join(liveDir, appID+".conf")
	accessLogPath := filepath.Join(siteLogsDir, "access.log")
	errorLogPath := filepath.Join(siteLogsDir, "error.log")

	var (
		proxyPort int
		mgr       *nginx.Manager
		realRun   *realNginxTestRunner
		fbRun     *strictFallbackNginxRunner
		useReal   bool
	)

	nginxBin, lookErr := exec.LookPath("nginx")
	if lookErr == nil {
		useReal = true
		proxyPort = allocateLocalPort(t)
		realRun = &realNginxTestRunner{
			osRunner: agentexec.NewOSRunner(),
			nginxBin: nginxBin,
		}
		mgr = nginx.NewManager(stagingDir, liveDir, realRun)
		mgr.NginxBinary = nginxBin
		t.Logf("using real nginx binary %s for nginx -t and live reverse proxy", nginxBin)
	} else {
		var activeProxy atomic.Pointer[fallbackProxyConfig]
		proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen fallback reverse proxy: %v", err)
		}
		proxyPort = proxyLn.Addr().(*net.TCPAddr).Port

		proxySrv := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				cfg := activeProxy.Load()
				if cfg == nil {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				for k, v := range cfg.addHeaders {
					w.Header().Set(k, v)
				}
				cfg.proxy.ServeHTTP(w, r)
			}),
			ReadHeaderTimeout: 3 * time.Second,
		}
		go func() { _ = proxySrv.Serve(proxyLn) }()
		t.Cleanup(func() {
			sctx, scancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = proxySrv.Shutdown(sctx)
			scancel()
		})

		fbRun = &strictFallbackNginxRunner{
			liveConfPath: liveConfPath,
			onReload: func(path string) error {
				parsed, err := parseFallbackProxyConfig(path)
				if err != nil {
					return err
				}
				activeProxy.Store(parsed)
				return nil
			},
		}
		mgr = nginx.NewManager(stagingDir, liveDir, fbRun)
		t.Log("nginx binary not on PATH; using strict disk syntax validator + live Go reverse proxy")
	}

	// 2. Stage, validate, and atomically activate valid v1 config.
	v1Config := renderUnprivilegedSiteConfig(t, mgr, nginx.SiteSpec{
		AppID:         appID,
		ServerNames:   []string{serverName},
		UpstreamKind:  nginx.UpstreamHTTP,
		UpstreamHost:  "127.0.0.1",
		UpstreamPort:  backendV1Port,
		AccessLogPath: accessLogPath,
		ErrorLogPath:  errorLogPath,
		ExtraHeaders:  map[string]string{"X-Release": "v1"},
	}, proxyPort)

	stagedV1, err := mgr.StageAndValidate(ctx, appID, v1Config)
	if err != nil {
		t.Fatalf("StageAndValidate v1 failed: %v", err)
	}
	if err := mgr.PromoteAndReload(ctx, appID, stagedV1); err != nil {
		t.Fatalf("PromoteAndReload v1 failed: %v", err)
	}

	if useReal {
		masterConf, prefixDir := startRealLiveNginxDaemon(t, nginxBin, liveDir, baseDir)
		realRun.masterConfPath = masterConf
		realRun.prefixDir = prefixDir
		realRun.reloadEnabled.Store(true)
	}

	proxyURL := fmt.Sprintf("http://127.0.0.1:%d/healthz", proxyPort)
	waitClient := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}

	// Wait until live reverse proxy serves HTTP 200 from v1 upstream.
	waitDeadline := time.Now().Add(5 * time.Second)
	ready := false
	for time.Now().Before(waitDeadline) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, proxyURL, nil)
		req.Host = serverName
		resp, err := waitClient.Do(req)
		if err == nil {
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && strings.TrimSpace(string(body)) == "ok-v1" && resp.Header.Get("X-Release") == "v1" {
				ready = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("live reverse proxy at %s did not become ready with v1 upstream", proxyURL)
	}

	// 3. Start continuous background HTTP poller across the entire reload + bad-config failure window.
	var (
		totalReqs  atomic.Int64
		connErrs   atomic.Int64
		status5xx  atomic.Int64
		non200     atomic.Int64
		sawV1      atomic.Bool
		sawV2      atomic.Bool
		errSamples []string
		errMu      sync.Mutex
	)
	recordErr := func(msg string) {
		errMu.Lock()
		defer errMu.Unlock()
		if len(errSamples) < 10 {
			errSamples = append(errSamples, msg)
		}
	}

	pollStop := make(chan struct{})
	var pollWG sync.WaitGroup
	for worker := 0; worker < 2; worker++ {
		pollWG.Add(1)
		disableKeepAlive := worker == 0
		go func(noKeepAlive bool) {
			defer pollWG.Done()
			// Worker 0 tests fresh TCP connections; Worker 1 tests pooled HTTP/1.1 keep-alive connections across live reload.
			client := &http.Client{
				Timeout: 2 * time.Second,
				Transport: &http.Transport{
					DisableKeepAlives:   noKeepAlive,
					MaxIdleConnsPerHost: 2,
				},
			}
			for {
				select {
				case <-pollStop:
					return
				default:
				}
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, proxyURL, nil)
				if err != nil {
					connErrs.Add(1)
					recordErr(err.Error())
					continue
				}
				req.Host = serverName
				resp, err := client.Do(req)
				totalReqs.Add(1)
				if err != nil {
					connErrs.Add(1)
					recordErr("request error: " + err.Error())
					continue
				}
				body, readErr := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if readErr != nil {
					connErrs.Add(1)
					recordErr("read error: " + readErr.Error())
					continue
				}
				if resp.StatusCode >= 500 && resp.StatusCode <= 599 {
					status5xx.Add(1)
					recordErr(fmt.Sprintf("HTTP %d body=%q", resp.StatusCode, string(body)))
				}
				if resp.StatusCode != http.StatusOK {
					non200.Add(1)
					recordErr(fmt.Sprintf("non-200 HTTP %d body=%q", resp.StatusCode, string(body)))
				} else {
					switch resp.Header.Get("X-Release") {
					case "v1":
						sawV1.Store(true)
					case "v2":
						sawV2.Store(true)
					}
				}
				time.Sleep(5 * time.Millisecond)
			}
		}(disableKeepAlive)
	}

	// Ensure v1 traffic is flowing before reload.
	v1Deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(v1Deadline) && (!sawV1.Load() || totalReqs.Load() < 15) {
		time.Sleep(15 * time.Millisecond)
	}
	if !sawV1.Load() {
		close(pollStop)
		pollWG.Wait()
		t.Fatal("background HTTP poller did not observe v1 responses before reload")
	}

	// 4. Perform valid live atomic reload v1 -> v2 under continuous HTTP traffic.
	v2Config := renderUnprivilegedSiteConfig(t, mgr, nginx.SiteSpec{
		AppID:         appID,
		ServerNames:   []string{serverName},
		UpstreamKind:  nginx.UpstreamHTTP,
		UpstreamHost:  "127.0.0.1",
		UpstreamPort:  backendV2Port,
		AccessLogPath: accessLogPath,
		ErrorLogPath:  errorLogPath,
		ExtraHeaders:  map[string]string{"X-Release": "v2"},
	}, proxyPort)

	stagedV2, err := mgr.StageAndValidate(ctx, appID, v2Config)
	if err != nil {
		close(pollStop)
		pollWG.Wait()
		t.Fatalf("StageAndValidate v2 failed: %v", err)
	}
	if err := mgr.PromoteAndReload(ctx, appID, stagedV2); err != nil {
		close(pollStop)
		pollWG.Wait()
		t.Fatalf("PromoteAndReload v2 failed: %v", err)
	}

	v2Deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(v2Deadline) && !sawV2.Load() {
		time.Sleep(20 * time.Millisecond)
	}
	if !sawV2.Load() {
		close(pollStop)
		pollWG.Wait()
		t.Fatal("background HTTP poller did not observe v2 responses after live atomic reload")
	}

	// Capture exact live config bytes & SHA-256 of active valid v2 config.
	validLiveBytes, validLiveSHA := sha256HexFile(t, liveConfPath)
	if string(validLiveBytes) != v2Config {
		close(pollStop)
		pollWG.Wait()
		t.Fatalf("live config on disk does not match promoted v2 config")
	}

	// 5. Verify template sanitization rejects injected Nginx directives fail-closed.
	if _, err := mgr.RenderSite(nginx.SiteSpec{
		AppID:        appID,
		ServerNames:  []string{"evil.test; return 500;"},
		UpstreamKind: nginx.UpstreamHTTP,
		UpstreamHost: "127.0.0.1",
		UpstreamPort: backendV2Port,
	}); !errors.Is(err, nginx.ErrInvalidSiteSpec) {
		close(pollStop)
		pollWG.Wait()
		t.Fatalf("expected ErrInvalidSiteSpec for semicolon server_name injection, got %v", err)
	}

	// 6. Inject malformed custom Nginx directives through the real StageAndValidate path
	//    while live HTTP polling continues unabated!
	badConfigs := []struct {
		name    string
		content string
	}{
		{
			name: "broken unclosed braces",
			content: fmt.Sprintf(
				"server {\n    listen 127.0.0.1:%d;\n    server_name %s;\n    access_log %s;\n    error_log %s;\n    location / {\n        proxy_pass http://127.0.0.1:%d;\n",
				proxyPort, serverName, accessLogPath, errorLogPath, backendV2Port,
			),
		},
		{
			name: "forbidden unknown directive",
			content: fmt.Sprintf(
				"server {\n    listen 127.0.0.1:%d;\n    server_name %s;\n    access_log %s;\n    error_log %s;\n    forbidden_arbitrary_exec \"/bin/sh\";\n    location / {\n        proxy_pass http://127.0.0.1:%d;\n    }\n}\n",
				proxyPort, serverName, accessLogPath, errorLogPath, backendV2Port,
			),
		},
		{
			name: "missing semicolon syntax error",
			content: fmt.Sprintf(
				"server {\n    listen 127.0.0.1:%d\n    server_name %s;\n    access_log %s;\n    error_log %s;\n    location / {\n        proxy_pass http://127.0.0.1:%d;\n    }\n}\n",
				proxyPort, serverName, accessLogPath, errorLogPath, backendV2Port,
			),
		},
		{
			name: "disallowed events block inside server",
			content: fmt.Sprintf(
				"server {\n    listen 127.0.0.1:%d;\n    server_name %s;\n    events {}\n}\n",
				proxyPort, serverName,
			),
		},
	}

	reqsBeforeFailures := totalReqs.Load()
	for _, tc := range badConfigs {
		stagedBad, err := mgr.StageAndValidate(ctx, appID, tc.content)
		if err == nil {
			close(pollStop)
			pollWG.Wait()
			t.Fatalf("malformed nginx config %q was unexpectedly accepted (staged=%s)", tc.name, stagedBad)
		}
		// Deployment aborts: staged bad file must be cleaned up and never promoted.
		if _, statErr := os.Stat(filepath.Join(stagingDir, appID+".conf")); !errors.Is(statErr, os.ErrNotExist) {
			close(pollStop)
			pollWG.Wait()
			t.Fatalf("failed staged file for %q was not removed from staging dir (statErr=%v)", tc.name, statErr)
		}
		// Active live config file on disk MUST be 100% byte-identical to valid v2 config!
		gotLiveBytes, gotLiveSHA := sha256HexFile(t, liveConfPath)
		if !bytes.Equal(gotLiveBytes, validLiveBytes) || gotLiveSHA != validLiveSHA {
			close(pollStop)
			pollWG.Wait()
			t.Fatalf("live config mutated during rejected %q: sha got=%s want=%s", tc.name, gotLiveSHA, validLiveSHA)
		}
	}

	// Keep polling live traffic across a post-failure stability window.
	time.Sleep(150 * time.Millisecond)
	close(pollStop)
	pollWG.Wait()

	// 7. Assert zero dropped connections, zero HTTP 5xx, continuous traffic across failure window,
	//    and genuine nginx -t / reload invocations.
	if useReal {
		if realRun.testCalls.Load() < 6 {
			t.Fatalf("expected >= 6 real nginx -t invocations (v1 + v2 + 4 bad), got %d", realRun.testCalls.Load())
		}
		if realRun.reloadCalls.Load() != 1 {
			t.Fatalf("expected exactly 1 live nginx -s reload (v1->v2, aborted on all bad configs), got %d", realRun.reloadCalls.Load())
		}
	} else {
		if fbRun.testCalls.Load() < 6 {
			t.Fatalf("expected >= 6 strict syntax validation calls, got %d", fbRun.testCalls.Load())
		}
		if fbRun.reloadCalls.Load() != 2 {
			t.Fatalf("expected exactly 2 proxy reloads (v1 + v2, aborted on all bad configs), got %d", fbRun.reloadCalls.Load())
		}
	}

	finalLiveBytes, finalLiveSHA := sha256HexFile(t, liveConfPath)
	if !bytes.Equal(finalLiveBytes, validLiveBytes) || finalLiveSHA != validLiveSHA {
		t.Fatalf("final live nginx config differs from valid v2 config")
	}

	total := totalReqs.Load()
	duringAndAfterFail := total - reqsBeforeFailures
	if total < 40 || duringAndAfterFail < 15 {
		t.Fatalf("insufficient live HTTP polling coverage: total=%d duringAndAfterFail=%d", total, duringAndAfterFail)
	}
	if connErrs.Load() != 0 || status5xx.Load() != 0 || non200.Load() != 0 {
		errMu.Lock()
		samples := append([]string(nil), errSamples...)
		errMu.Unlock()
		t.Fatalf("live traffic impacted during reload/bad-config window: total=%d connErrs=%d status5xx=%d non200=%d samples=%v",
			total, connErrs.Load(), status5xx.Load(), non200.Load(), samples)
	}

	// Verify real Nginx access log recorded successful 200 traffic when real nginx ran.
	if useReal {
		f, err := os.Open(accessLogPath)
		if err != nil {
			t.Fatalf("open real nginx access log %s: %v", accessLogPath, err)
		}
		defer func() { _ = f.Close() }()
		lineCount := 0
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if strings.TrimSpace(sc.Text()) != "" {
				lineCount++
			}
		}
		if lineCount == 0 {
			t.Fatalf("expected real nginx access log %s to contain served requests, got 0 lines", accessLogPath)
		}
	}

	t.Logf("Nginx resilience passed (realNginx=%v): %d live requests, 0 dropped connections, 0 HTTP 5xx, 4 bad configs rejected with live config 100%% byte-identical",
		useReal, total)
}

func TestStrictFallbackNginxValidatorRejectsMalformedConfigs(t *testing.T) {
	dir := t.TempDir()

	// Validate real nginx.Manager.RenderSite output through the strict fallback validator & proxy parser.
	mgr := nginx.NewManager(filepath.Join(dir, "stage"), filepath.Join(dir, "live"), nil)
	rendered := renderUnprivilegedSiteConfig(t, mgr, nginx.SiteSpec{
		AppID:         "app_fb01",
		ServerNames:   []string{"fb.realos.test"},
		UpstreamKind:  nginx.UpstreamHTTP,
		UpstreamHost:  "127.0.0.1",
		UpstreamPort:  18081,
		AccessLogPath: filepath.Join(dir, "access.log"),
		ErrorLogPath:  filepath.Join(dir, "error.log"),
		ExtraHeaders:  map[string]string{"X-Release": "v1"},
	}, 18080)

	validSite := filepath.Join(dir, "valid.conf")
	if err := os.WriteFile(validSite, []byte(rendered), 0o644); err != nil {
		t.Fatal(err)
	}
	validWrapper := filepath.Join(dir, "wrapper.conf")
	if err := os.WriteFile(validWrapper, []byte(fmt.Sprintf("pid %s/a.pid;\nerror_log %s/a.err;\nevents {}\nhttp {\n    include %s;\n}\n", dir, dir, validSite)), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := validateNginxConfigFileStrict(validWrapper); err != nil {
		t.Fatalf("expected valid rendered site config to pass strict validator, got %v", err)
	}
	parsedCfg, err := parseFallbackProxyConfig(validSite)
	if err != nil || parsedCfg.addHeaders["X-Release"] != "v1" {
		t.Fatalf("parseFallbackProxyConfig failed: cfg=%+v err=%v", parsedCfg, err)
	}

	invalidCases := map[string]string{
		"unclosed brace":        "server { listen 127.0.0.1:18080; location / { proxy_pass http://127.0.0.1:18081; ",
		"extra closing brace":   "server { listen 127.0.0.1:18080; } }",
		"unknown directive":     "server { listen 127.0.0.1:18080; evil_directive 1; }",
		"missing semicolon":     "server { listen 127.0.0.1:18080 server_name a.test; }",
		"unterminated quote":    "server { add_header X-Foo \"unterminated; }",
		"invalid block nesting": "server { events {} }",
	}
	for name, bad := range invalidCases {
		badSite := filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+".conf")
		if err := os.WriteFile(badSite, []byte(bad), 0o644); err != nil {
			t.Fatal(err)
		}
		badWrapper := filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+"_wrap.conf")
		if err := os.WriteFile(badWrapper, []byte(fmt.Sprintf("pid %s/a.pid;\nerror_log %s/a.err;\nevents {}\nhttp {\n    include %s;\n}\n", dir, dir, badSite)), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := validateNginxConfigFileStrict(badWrapper); err == nil {
			t.Fatalf("strict validator unexpectedly accepted malformed case %q", name)
		}
	}
}
