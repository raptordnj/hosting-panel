package http_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/access"
	accesshttp "github.com/hosting-panel/hosting-panel/internal/modules/access/http"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

type httpAuthz struct {
	scopes map[string]access.ScopeFilter
	perms  map[string]map[string]bool
}

func (a *httpAuthz) AllowedScope(_ context.Context, userID string) (access.ScopeFilter, error) {
	return a.scopes[userID].Clone(), nil
}

func (a *httpAuthz) CanAccess(_ context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error) {
	if !a.scopes[userID].Allows(zoneID, subzoneID) {
		return false, nil
	}
	return a.perms[userID][perm], nil
}

type httpApps map[string]access.AppInfo

func (m httpApps) GetApp(_ context.Context, appID string) (access.AppInfo, error) {
	a, ok := m[appID]
	if !ok {
		return access.AppInfo{}, access.ErrNotFound
	}
	return a.Clone(), nil
}

// fakeTerminalStream simulates a real node-agent bidirectional OpenTerminalStream RPC.
type fakeTerminalStream struct {
	ctx        context.Context
	recvCh     chan *agentv1.TerminalOutput
	mu         sync.Mutex
	sent       []*agentv1.TerminalInput
	sendClosed bool
	onInput    func(in *agentv1.TerminalInput, outCh chan<- *agentv1.TerminalOutput)
}

func newFakeTerminalStream(ctx context.Context, onInput func(*agentv1.TerminalInput, chan<- *agentv1.TerminalOutput)) *fakeTerminalStream {
	return &fakeTerminalStream{
		ctx:     ctx,
		recvCh:  make(chan *agentv1.TerminalOutput, 32),
		onInput: onInput,
	}
}

func (s *fakeTerminalStream) Send(in *agentv1.TerminalInput) error {
	s.mu.Lock()
	if s.sendClosed {
		s.mu.Unlock()
		return io.EOF
	}
	s.sent = append(s.sent, in)
	cb := s.onInput
	s.mu.Unlock()
	if cb != nil {
		cb(in, s.recvCh)
	}
	return nil
}

func (s *fakeTerminalStream) Recv() (*agentv1.TerminalOutput, error) {
	select {
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	case out, ok := <-s.recvCh:
		if !ok {
			return nil, io.EOF
		}
		return out, nil
	}
}

func (s *fakeTerminalStream) CloseSend() error {
	s.mu.Lock()
	s.sendClosed = true
	s.mu.Unlock()
	return nil
}

func (s *fakeTerminalStream) Header() (metadata.MD, error) { return nil, nil }
func (s *fakeTerminalStream) Trailer() metadata.MD         { return nil }
func (s *fakeTerminalStream) Context() context.Context     { return s.ctx }
func (s *fakeTerminalStream) SendMsg(any) error            { return nil }
func (s *fakeTerminalStream) RecvMsg(any) error            { return nil }

func (s *fakeTerminalStream) sentInputs() []*agentv1.TerminalInput {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*agentv1.TerminalInput, len(s.sent))
	copy(out, s.sent)
	return out
}

type mockAccessAgent struct {
	agentv1.NodeAgentServiceClient

	mu           sync.Mutex
	lastStream   *fakeTerminalStream
	onTermInput  func(*agentv1.TerminalInput, chan<- *agentv1.TerminalOutput)
	streamClosed atomic.Int32
}

func (m *mockAccessAgent) SyncAccessAccount(_ context.Context, in *agentv1.SyncAccessAccountRequest, _ ...grpc.CallOption) (*agentv1.SyncAccessAccountResponse, error) {
	return &agentv1.SyncAccessAccountResponse{Username: in.GetUsername(), SshReloaded: true}, nil
}

func (m *mockAccessAgent) DeleteAccessAccount(_ context.Context, _ *agentv1.DeleteAccessAccountRequest, _ ...grpc.CallOption) (*agentv1.DeleteAccessAccountResponse, error) {
	return &agentv1.DeleteAccessAccountResponse{Deleted: true}, nil
}

func (m *mockAccessAgent) SyncSSHKeys(_ context.Context, in *agentv1.SyncSSHKeysRequest, _ ...grpc.CallOption) (*agentv1.SyncSSHKeysResponse, error) {
	return &agentv1.SyncSSHKeysResponse{KeyCount: int32(len(in.GetKeys()))}, nil
}

func (m *mockAccessAgent) ListActiveAccessSessions(_ context.Context, _ *agentv1.ListActiveAccessSessionsRequest, _ ...grpc.CallOption) (*agentv1.ListActiveAccessSessionsResponse, error) {
	return &agentv1.ListActiveAccessSessionsResponse{
		Sessions: []*agentv1.ActiveAccessSession{
			{SessionId: "sess-1", Username: "sftp_u1", Protocol: agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP, RemoteIp: "198.51.100.7", Pid: 2048, ConnectedSinceUnixMs: time.Now().UnixMilli()},
		},
	}, nil
}

func (m *mockAccessAgent) KickAccessSession(_ context.Context, _ *agentv1.KickAccessSessionRequest, _ ...grpc.CallOption) (*agentv1.KickAccessSessionResponse, error) {
	return &agentv1.KickAccessSessionResponse{Terminated: true, Message: "kicked"}, nil
}

func (m *mockAccessAgent) OpenTerminalStream(ctx context.Context, _ ...grpc.CallOption) (grpc.BidiStreamingClient[agentv1.TerminalInput, agentv1.TerminalOutput], error) {
	m.mu.Lock()
	cb := m.onTermInput
	st := newFakeTerminalStream(ctx, cb)
	m.lastStream = st
	m.mu.Unlock()
	return st, nil
}

type mockAccessDialer struct{ agent *mockAccessAgent }

func (d mockAccessDialer) Dial(_ context.Context, _ string) (agentv1.NodeAgentServiceClient, func() error, error) {
	return d.agent, func() error {
		d.agent.streamClosed.Add(1)
		return nil
	}, nil
}

func setupAccessHTTP(t *testing.T) (*http.ServeMux, *mockAccessAgent) {
	t.Helper()
	subID := "sub-1"
	agent := &mockAccessAgent{}
	store := access.NewMemoryStore()
	c := access.NewMemoryAccountCache(access.AccountsCacheL1TTL, access.AccountsCacheMissTTL)
	svc := access.NewService(access.Dependencies{
		Store: store,
		Authorizer: &httpAuthz{
			scopes: map[string]access.ScopeFilter{
				"admin":      {All: true},
				"sub1-op":    {SubzoneOnly: []access.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}}},
				"sub1-view":  {SubzoneOnly: []access.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}}},
				"zone1-only": {ZoneOnlyIDs: []string{"zone-1"}},
				"zone2-op":   {ZoneCascadeIDs: []string{"zone-2"}},
			},
			perms: map[string]map[string]bool{
				"admin":      {access.PermAccessRead: true, access.PermAccessWrite: true},
				"sub1-op":    {access.PermAccessRead: true, access.PermAccessWrite: true},
				"sub1-view":  {access.PermAccessRead: true, access.PermAccessWrite: false},
				"zone1-only": {access.PermAccessRead: true, access.PermAccessWrite: true},
				"zone2-op":   {access.PermAccessRead: true, access.PermAccessWrite: true},
			},
		},
		AppLookup: httpApps{
			"app-1": {
				AppID:         "app-1",
				TargetNodeID:  "node-1",
				ZoneID:        "zone-1",
				SubzoneID:     &subID,
				ShortID:       "a1",
				PrimaryDomain: "app1.acme.test",
				NodeHost:      "node1.acme.test",
			},
		},
		Dialer:     mockAccessDialer{agent: agent},
		Cache:      c,
		TxRunner:   access.NewMemoryTxRunner(store, c),
		BcryptCost: bcrypt.MinCost,
	})
	mux := http.NewServeMux()
	accesshttp.RegisterRoutes(mux, svc)
	return mux, agent
}

func doReq(mux *http.ServeMux, method, target, userID string, body any) *httptest.ResponseRecorder {
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, target, r)
	if userID != "" {
		req = req.WithContext(httpkit.WithPrincipal(req.Context(), httpkit.Principal{UserID: userID, Email: userID + "@test.local"}))
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func assertNoStore(t *testing.T, label string, rec *httptest.ResponseRecorder) {
	t.Helper()
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store, max-age=0" {
		t.Fatalf("%s: expected Cache-Control 'no-store, max-age=0', got %q", label, cc)
	}
	if pr := rec.Header().Get("Pragma"); pr != "no-cache" {
		t.Fatalf("%s: expected Pragma 'no-cache', got %q", label, pr)
	}
}

func mustEd25519Key(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

func TestAccessHTTPRoutesNoStoreRBACIDORAndFileZilla(t *testing.T) {
	mux, _ := setupAccessHTTP(t)

	// Unauth -> 401
	rec := doReq(mux, http.MethodGet, "/api/v1/apps/app-1/access/accounts", "", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth expected 401, got %d", rec.Code)
	}

	// Cross-zone & zone_only IDOR -> 404 Not Found
	for _, user := range []string{"zone2-op", "zone1-only"} {
		rec = doReq(mux, http.MethodGet, "/api/v1/apps/app-1/access/accounts", user, nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s IDOR expected 404, got %d", user, rec.Code)
		}
	}

	// Create account -> 201 + no-store + zero password_hash in body
	rec = doReq(mux, http.MethodPost, "/api/v1/apps/app-1/access/accounts", "sub1-op", map[string]any{
		"username": "sftp_u1",
		"protocol": "sftp",
		"password": "Str0ngPassword!",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST accounts expected 201, got %d (%s)", rec.Code, rec.Body.String())
	}
	assertNoStore(t, "create-account", rec)
	if strings.Contains(rec.Body.String(), "password_hash") || strings.Contains(rec.Body.String(), "$2a$") {
		t.Fatalf("password_hash leaked in create response: %s", rec.Body.String())
	}
	var acct access.AccessAccount
	if err := json.Unmarshal(rec.Body.Bytes(), &acct); err != nil {
		t.Fatalf("unmarshal account: %v", err)
	}

	// GET accounts -> 200 (cacheable metadata, zero password_hash)
	rec = doReq(mux, http.MethodGet, "/api/v1/apps/app-1/access/accounts", "sub1-view", nil)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "password_hash") {
		t.Fatalf("GET accounts unexpected: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// PATCH account -> 200 + no-store
	rec = doReq(mux, http.MethodPatch, "/api/v1/apps/app-1/access/accounts/"+acct.ID, "sub1-op", map[string]any{
		"read_only": true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH account expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	assertNoStore(t, "patch-account", rec)

	// POST rotate-password -> 200 + no-store + returns generated password once
	rec = doReq(mux, http.MethodPost, "/api/v1/apps/app-1/access/accounts/"+acct.ID+"/rotate-password", "sub1-op", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST rotate-password expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	assertNoStore(t, "rotate-password", rec)
	var rotResp access.RotatePasswordResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &rotResp); err != nil || rotResp.Password == "" {
		t.Fatalf("unexpected rotate response: %s", rec.Body.String())
	}

	// GET filezilla -> 200 + application/xml + no-store + zero password
	rec = doReq(mux, http.MethodGet, "/api/v1/apps/app-1/access/accounts/"+acct.ID+"/filezilla", "sub1-view", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET filezilla expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	assertNoStore(t, "filezilla", rec)
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/xml") {
		t.Fatalf("expected application/xml Content-Type, got %q", ct)
	}
	if strings.Contains(rec.Body.String(), "<Pass") || strings.Contains(rec.Body.String(), rotResp.Password) {
		t.Fatalf("FileZilla XML embedded a password: %s", rec.Body.String())
	}

	// SSH keys: POST + GET + DELETE (all no-store)
	rec = doReq(mux, http.MethodPost, "/api/v1/apps/app-1/access/ssh-keys", "sub1-op", map[string]any{
		"account_id": acct.ID,
		"label":      "CI Key",
		"public_key": mustEd25519Key(t),
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST ssh-keys expected 201, got %d (%s)", rec.Code, rec.Body.String())
	}
	assertNoStore(t, "add-ssh-key", rec)
	var key access.SSHKey
	if err := json.Unmarshal(rec.Body.Bytes(), &key); err != nil {
		t.Fatalf("unmarshal ssh key: %v", err)
	}

	rec = doReq(mux, http.MethodGet, "/api/v1/apps/app-1/access/ssh-keys", "sub1-view", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET ssh-keys expected 200, got %d", rec.Code)
	}
	assertNoStore(t, "list-ssh-keys", rec)

	rec = doReq(mux, http.MethodDelete, "/api/v1/apps/app-1/access/ssh-keys/"+key.ID, "sub1-op", nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE ssh-keys expected 204, got %d", rec.Code)
	}
	assertNoStore(t, "delete-ssh-key", rec)

	// Sessions list & kick (both strict no-store)
	rec = doReq(mux, http.MethodGet, "/api/v1/apps/app-1/access/sessions", "sub1-view", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET sessions expected 200, got %d", rec.Code)
	}
	assertNoStore(t, "list-sessions", rec)

	rec = doReq(mux, http.MethodPost, "/api/v1/apps/app-1/access/sessions/2048/kick", "sub1-op", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST kick expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	assertNoStore(t, "kick-session", rec)

	// DELETE account -> 204 + no-store
	rec = doReq(mux, http.MethodDelete, "/api/v1/apps/app-1/access/accounts/"+acct.ID, "sub1-op", nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE account expected 204, got %d", rec.Code)
	}
	assertNoStore(t, "delete-account", rec)
}

// --- Minimal RFC 6455 Client Helper for Live TCP WebSocket PTY Bridge Tests ---

func writeClientMaskedFrame(w io.Writer, fin bool, opcode byte, payload []byte) error {
	var b0 byte
	if fin {
		b0 = 0x80
	}
	b0 |= opcode & 0x0f

	var hdr [14]byte
	hdr[0] = b0
	n := len(payload)
	idx := 2
	switch {
	case n <= 125:
		hdr[1] = 0x80 | byte(n)
	case n <= 65535:
		hdr[1] = 0x80 | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		idx = 4
	default:
		hdr[1] = 0x80 | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		idx = 10
	}

	var mask [4]byte
	_, _ = rand.Read(mask[:])
	copy(hdr[idx:idx+4], mask[:])
	idx += 4

	if _, err := w.Write(hdr[:idx]); err != nil {
		return err
	}
	masked := make([]byte, n)
	for i := range payload {
		masked[i] = payload[i] ^ mask[i&3]
	}
	if n > 0 {
		if _, err := w.Write(masked); err != nil {
			return err
		}
	}
	return nil
}

func readServerFrame(r *bufio.Reader) (byte, []byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	opcode := hdr[0] & 0x0f
	if (hdr[1] & 0x80) != 0 {
		return 0, nil, errors.New("server frame must not be masked")
	}
	length := uint64(hdr[1] & 0x7f)
	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}
	payload := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
	}
	return opcode, payload, nil
}

func dialWS(t *testing.T, serverURL, path, userHeader, origin string) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	u, err := url.Parse(serverURL)
	if err != nil {
		t.Fatalf("parse server url: %v", err)
	}
	conn, err := net.DialTimeout("tcp", u.Host, 3*time.Second)
	if err != nil {
		t.Fatalf("tcp dial %s: %v", u.Host, err)
	}

	rawKey := make([]byte, 16)
	_, _ = rand.Read(rawKey)
	wsKey := base64.StdEncoding.EncodeToString(rawKey)

	var reqBuf strings.Builder
	reqBuf.WriteString("GET " + path + " HTTP/1.1\r\n")
	reqBuf.WriteString("Host: " + u.Host + "\r\n")
	reqBuf.WriteString("Connection: keep-alive, Upgrade\r\n")
	reqBuf.WriteString("Upgrade: websocket\r\n")
	reqBuf.WriteString("Sec-WebSocket-Version: 13\r\n")
	reqBuf.WriteString("Sec-WebSocket-Key: " + wsKey + "\r\n")
	if origin != "" {
		reqBuf.WriteString("Origin: " + origin + "\r\n")
	}
	if userHeader != "" {
		reqBuf.WriteString("X-Test-User: " + userHeader + "\r\n")
	}
	reqBuf.WriteString("\r\n")

	if _, err := io.WriteString(conn, reqBuf.String()); err != nil {
		_ = conn.Close()
		t.Fatalf("write upgrade request: %v", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = conn.Close()
		t.Fatalf("read upgrade response: %v", err)
	}

	if resp.StatusCode == http.StatusSwitchingProtocols {
		h := sha1.New()
		_, _ = io.WriteString(h, wsKey+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
		wantAccept := base64.StdEncoding.EncodeToString(h.Sum(nil))
		if got := resp.Header.Get("Sec-WebSocket-Accept"); got != wantAccept {
			_ = conn.Close()
			t.Fatalf("Sec-WebSocket-Accept mismatch: got %q want %q", got, wantAccept)
		}
		if cc := resp.Header.Get("Cache-Control"); cc != "no-store, max-age=0" {
			_ = conn.Close()
			t.Fatalf("101 response expected Cache-Control no-store, got %q", cc)
		}
	}
	return conn, br, resp
}

func TestTerminalWSAuthOriginRBACLiveBridgeAndZeroGoroutineLeak(t *testing.T) {
	mux, agent := setupAccessHTTP(t)

	// Configure fake node-agent PTY behavior: echo stdin back as stdout, exit on "exit\n".
	agent.onTermInput = func(in *agentv1.TerminalInput, outCh chan<- *agentv1.TerminalOutput) {
		switch p := in.Payload.(type) {
		case *agentv1.TerminalInput_StdinData:
			text := string(p.StdinData)
			if text == "exit\n" {
				outCh <- &agentv1.TerminalOutput{Exited: true, ExitCode: 0}
				return
			}
			outCh <- &agentv1.TerminalOutput{StdoutData: []byte("echo:" + text)}
		}
	}

	// Test auth middleware injecting Principal from X-Test-User header.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u := r.Header.Get("X-Test-User"); u != "" {
			r = r.WithContext(httpkit.WithPrincipal(r.Context(), httpkit.Principal{UserID: u, Email: u + "@test.local"}))
		}
		mux.ServeHTTP(w, r)
	}))
	defer srv.Close()

	// 1. Missing Origin -> 403 Forbidden + no-store
	conn, _, resp := dialWS(t, srv.URL, "/api/v1/apps/app-1/terminal/ws", "sub1-op", "")
	_ = conn.Close()
	if resp.StatusCode != http.StatusForbidden || resp.Header.Get("Cache-Control") != "no-store, max-age=0" {
		t.Fatalf("missing Origin expected 403+no-store, got %d cc=%q", resp.StatusCode, resp.Header.Get("Cache-Control"))
	}

	// 2. Cross-origin attacker -> 403 Forbidden
	conn, _, resp = dialWS(t, srv.URL, "/api/v1/apps/app-1/terminal/ws", "sub1-op", "https://evil.example.com")
	_ = conn.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin expected 403, got %d", resp.StatusCode)
	}

	// 3. Unauthenticated -> 401 Unauthorized
	conn, _, resp = dialWS(t, srv.URL, "/api/v1/apps/app-1/terminal/ws", "", srv.URL)
	_ = conn.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth expected 401, got %d", resp.StatusCode)
	}

	// 4. Cross-zone IDOR -> 404 Not Found
	conn, _, resp = dialWS(t, srv.URL, "/api/v1/apps/app-1/terminal/ws", "zone2-op", srv.URL)
	_ = conn.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-zone WS IDOR expected 404, got %d", resp.StatusCode)
	}

	// 5. Viewer role -> 403 Forbidden
	conn, _, resp = dialWS(t, srv.URL, "/api/v1/apps/app-1/terminal/ws", "sub1-view", srv.URL)
	_ = conn.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer WS expected 403, got %d", resp.StatusCode)
	}

	// 5b. Non-WebSocket GET request with valid auth + Origin -> 400 Bad Request + no-store
	plainReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/apps/app-1/terminal/ws", nil)
	plainReq.Header.Set("Origin", srv.URL)
	plainReq.Header.Set("X-Test-User", "sub1-op")
	plainResp, err := http.DefaultClient.Do(plainReq)
	if err != nil {
		t.Fatalf("plain WS request failed: %v", err)
	}
	_ = plainResp.Body.Close()
	if plainResp.StatusCode != http.StatusBadRequest || plainResp.Header.Get("Cache-Control") != "no-store, max-age=0" {
		t.Fatalf("non-upgrade WS expected 400+no-store, got %d cc=%q", plainResp.StatusCode, plainResp.Header.Get("Cache-Control"))
	}

	// Baseline goroutines before live WS sessions.
	runtime.GC()
	time.Sleep(30 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	// 6. Live RFC 6455 PTY Bridge: input, resize, fragmented message, ping/pong, and clean exit!
	var br *bufio.Reader
	conn, br, resp = dialWS(t, srv.URL, "/api/v1/apps/app-1/terminal/ws?cols=100&rows=30", "sub1-op", srv.URL)
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = conn.Close()
		t.Fatalf("valid WS upgrade expected 101, got %d", resp.StatusCode)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	// Test RFC 6455 Ping -> Pong
	if err := writeClientMaskedFrame(conn, true, 0x9, []byte("ping-42")); err != nil {
		t.Fatalf("write ping: %v", err)
	}
	op, payload, err := readServerFrame(br)
	if err != nil || op != 0xA || string(payload) != "ping-42" {
		t.Fatalf("expected pong 'ping-42', got op=%x payload=%q err=%v", op, string(payload), err)
	}

	// Test fragmented JSON input frame: {"type":"input","data":"uname\n"}
	fullInput := `{"type":"input","data":"uname\n"}`
	if err := writeClientMaskedFrame(conn, false, 0x1, []byte(fullInput[:12])); err != nil {
		t.Fatalf("write frag1: %v", err)
	}
	if err := writeClientMaskedFrame(conn, true, 0x0, []byte(fullInput[12:])); err != nil {
		t.Fatalf("write frag2: %v", err)
	}

	op, payload, err = readServerFrame(br)
	if err != nil || op != 0x1 {
		t.Fatalf("read output frame: op=%x err=%v", op, err)
	}
	var outMsg map[string]any
	if err := json.Unmarshal(payload, &outMsg); err != nil || outMsg["type"] != "output" || outMsg["data"] != "echo:uname\n" {
		t.Fatalf("unexpected output JSON frame: %s", string(payload))
	}

	// Test resize frame
	if err := writeClientMaskedFrame(conn, true, 0x1, []byte(`{"type":"resize","cols":120,"rows":36}`)); err != nil {
		t.Fatalf("write resize: %v", err)
	}

	// Trigger exit frame from fake PTY
	if err := writeClientMaskedFrame(conn, true, 0x1, []byte(`{"type":"input","data":"exit\n"}`)); err != nil {
		t.Fatalf("write exit input: %v", err)
	}
	op, payload, err = readServerFrame(br)
	if err != nil || op != 0x1 {
		t.Fatalf("read exit frame: op=%x err=%v", op, err)
	}
	var exitMsg struct {
		Type string `json:"type"`
		Code int    `json:"code"`
	}
	if err := json.Unmarshal(payload, &exitMsg); err != nil || exitMsg.Type != "exit" || exitMsg.Code != 0 {
		t.Fatalf("unexpected exit JSON frame: %s", string(payload))
	}
	_ = conn.Close()

	// Verify agent received Init(100x30), Stdin("uname\n"), Resize(120x36), Stdin("exit\n")
	agent.mu.Lock()
	st := agent.lastStream
	agent.mu.Unlock()
	inputs := st.sentInputs()
	var sawInit, sawResize bool
	for _, in := range inputs {
		if init := in.GetInit(); init != nil && init.GetCols() == 100 && init.GetRows() == 30 {
			sawInit = true
		}
		if rz := in.GetResize(); rz != nil && rz.GetCols() == 120 && rz.GetRows() == 36 {
			sawResize = true
		}
	}
	if !sawInit || !sawResize {
		t.Fatalf("expected TerminalInit(100x30) and TerminalResize(120x36) sent to agent; sawInit=%v sawResize=%v", sawInit, sawResize)
	}

	// 7. Test abrupt TCP disconnect cleans up gRPC stream + closes conn cleanly with zero goroutine leaks!
	beforeClosed := agent.streamClosed.Load()
	conn2, _, resp2 := dialWS(t, srv.URL, "/api/v1/apps/app-1/terminal/ws", "sub1-op", srv.URL)
	if resp2.StatusCode != http.StatusSwitchingProtocols {
		_ = conn2.Close()
		t.Fatalf("second WS upgrade expected 101, got %d", resp2.StatusCode)
	}
	_ = conn2.Close() // Abrupt disconnect without Close frame

	deadline := time.Now().Add(2 * time.Second)
	for agent.streamClosed.Load() <= beforeClosed {
		if time.Now().After(deadline) {
			t.Fatalf("gRPC connection was not closed after abrupt WebSocket disconnect")
		}
		time.Sleep(15 * time.Millisecond)
	}

	// 7b. Unmasked client frame violates RFC 6455 §5.1 -> server replies Close(1002) and tears down.
	conn3, br3, resp3 := dialWS(t, srv.URL, "/api/v1/apps/app-1/terminal/ws", "sub1-op", srv.URL)
	if resp3.StatusCode != http.StatusSwitchingProtocols {
		_ = conn3.Close()
		t.Fatalf("third WS upgrade expected 101, got %d", resp3.StatusCode)
	}
	_ = conn3.SetDeadline(time.Now().Add(3 * time.Second))
	// Raw unmasked text frame: FIN=1 opcode=1 (0x81), MASK=0 len=2 (0x02), "hi"
	if _, err := conn3.Write([]byte{0x81, 0x02, 'h', 'i'}); err != nil {
		t.Fatalf("write unmasked frame: %v", err)
	}
	closeOp, closePayload, err := readServerFrame(br3)
	if err != nil || closeOp != 0x8 || len(closePayload) < 2 || binary.BigEndian.Uint16(closePayload[:2]) != 1002 {
		t.Fatalf("expected Close(1002) for unmasked client frame, got op=%x payload=%x err=%v", closeOp, closePayload, err)
	}
	_ = conn3.Close()

	// Verify zero leaked goroutines after all WS sessions tore down.
	leakDeadline := time.Now().Add(2 * time.Second)
	for {
		runtime.GC()
		cur := runtime.NumGoroutine()
		if cur <= baseGoroutines+2 {
			break
		}
		if time.Now().After(leakDeadline) {
			t.Fatalf("goroutine leak detected: baseline=%d current=%d", baseGoroutines, cur)
		}
		time.Sleep(25 * time.Millisecond)
	}
}
