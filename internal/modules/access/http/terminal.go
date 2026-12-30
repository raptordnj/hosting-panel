package http

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/access"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

const defaultWSPingInterval = 30 * time.Second

type wsClientMessage struct {
	Type string `json:"type"`
	Data string `json:"data,omitempty"`
	Cols uint32 `json:"cols,omitempty"`
	Rows uint32 `json:"rows,omitempty"`
}

type wsServerMessage struct {
	Type  string `json:"type"`
	Data  string `json:"data,omitempty"`
	Code  *int32 `json:"code,omitempty"`
	Error string `json:"error,omitempty"`
}

func validateSameOrigin(r *http.Request, allowedOrigins []string) error {
	rawOrigin := strings.TrimSpace(r.Header.Get("Origin"))
	if rawOrigin == "" {
		return errors.New("Origin header is required")
	}
	originURL, err := url.Parse(rawOrigin)
	if err != nil || originURL.Host == "" || originURL.User != nil ||
		originURL.RawQuery != "" || originURL.Fragment != "" ||
		(originURL.Path != "" && originURL.Path != "/") {
		return errors.New("malformed Origin header")
	}

	scheme := strings.ToLower(originURL.Scheme)
	if scheme != "http" && scheme != "https" {
		return errors.New("Origin scheme must be http or https")
	}

	if len(allowedOrigins) > 0 {
		originNorm := scheme + "://" + normalizeHostPort(scheme, originURL.Host)
		for _, candidate := range allowedOrigins {
			cu, cerr := url.Parse(strings.TrimSpace(candidate))
			if cerr != nil || cu.Host == "" {
				continue
			}
			cs := strings.ToLower(cu.Scheme)
			if originNorm == cs+"://"+normalizeHostPort(cs, cu.Host) {
				return nil
			}
		}
		return errors.New("Origin not in allowed origins list")
	}

	// Reject HTTPS -> HTTP downgrade when serving directly over TLS.
	if r.TLS != nil && scheme != "https" {
		return errors.New("Origin scheme mismatch")
	}

	reqHost := strings.TrimSpace(r.Host)
	if reqHost == "" {
		return errors.New("missing Host header")
	}

	reqScheme := scheme
	if r.TLS != nil {
		reqScheme = "https"
	} else if xfProto := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))); xfProto == "http" || xfProto == "https" {
		if xfProto == "https" && scheme != "https" {
			return errors.New("Origin scheme mismatch")
		}
		reqScheme = xfProto
	}

	if !strings.EqualFold(normalizeHostPort(scheme, originURL.Host), normalizeHostPort(reqScheme, reqHost)) {
		return errors.New("Origin host does not match request Host")
	}
	return nil
}

func normalizeHostPort(scheme, hostport string) string {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		// No explicit port; strip IPv6 brackets if present.
		host = strings.Trim(hostport, "[]")
		switch strings.ToLower(scheme) {
		case "https":
			port = "443"
		default:
			port = "80"
		}
	}
	return net.JoinHostPort(strings.ToLower(host), port)
}

func parseOptionalUint32(raw string) (uint32, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, nil
	}
	v, err := strconv.ParseUint(trimmed, 10, 32)
	if err != nil {
		return 0, err
	}
	return uint32(v), nil
}

func (h *Handler) handleTerminalWS(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}

	// 1. Strict Same-Origin verification to block Cross-Site WebSocket Hijacking (CSWSH).
	if err := validateSameOrigin(r, h.allowedOrigins); err != nil {
		httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "cross-origin WebSocket rejected: "+err.Error())
		return
	}

	// 2. Validate RFC 6455 Upgrade headers before opening any node-agent PTY stream.
	wsKey, err := validateWebSocketHandshake(r)
	if err != nil {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	// 3. Parse optional initial terminal dimensions and options.
	q := r.URL.Query()
	cols, err := parseOptionalUint32(q.Get("cols"))
	if err != nil {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "cols must be a positive integer")
		return
	}
	rows, err := parseOptionalUint32(q.Get("rows"))
	if err != nil {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "rows must be a positive integer")
		return
	}

	// 4. Enforce 4-scope RBAC (fail-closed 404 for cross-zone IDOR, 403 for read-only callers)
	// and establish the node-agent OpenTerminalStream BEFORE upgrading the HTTP socket.
	bridgeCtx, bridgeCancel := context.WithCancel(r.Context())
	sess, err := h.svc.OpenTerminal(bridgeCtx, p.UserID, r.PathValue("id"), access.TerminalInitOptions{
		Username:   q.Get("username"),
		WorkingDir: q.Get("working_dir"),
		Cols:       cols,
		Rows:       rows,
	})
	if err != nil {
		bridgeCancel()
		writeServiceError(w, err)
		return
	}

	// 5. Upgrade to RFC 6455 WebSocket via http.ResponseController.Hijack (unwraps NoStoreMiddleware).
	ws, err := upgradeWebSocket(w, wsKey)
	if err != nil {
		bridgeCancel()
		_ = sess.Stream.CloseSend()
		if sess.CloseConn != nil {
			_ = sess.CloseConn()
		}
		return
	}

	h.bridgeTerminal(bridgeCtx, bridgeCancel, ws, sess)
}

func (h *Handler) bridgeTerminal(
	bridgeCtx context.Context,
	bridgeCancel context.CancelFunc,
	ws *wsConn,
	sess *access.TerminalSession,
) {
	defer func() {
		bridgeCancel()
		_ = ws.Close()
		if sess.CloseConn != nil {
			_ = sess.CloseConn()
		}
	}()

	var (
		wg       sync.WaitGroup
		sendMu   sync.Mutex
		sendDone bool
	)

	sendStream := func(msg *agentv1.TerminalInput) error {
		sendMu.Lock()
		defer sendMu.Unlock()
		if sendDone {
			return io.EOF
		}
		return sess.Stream.Send(msg)
	}
	closeStreamSend := func() {
		sendMu.Lock()
		if !sendDone {
			sendDone = true
			_ = sess.Stream.Send(&agentv1.TerminalInput{
				Payload: &agentv1.TerminalInput_Close{Close: true},
			})
			_ = sess.Stream.CloseSend()
		}
		sendMu.Unlock()
	}

	writeJSONFrame := func(msg wsServerMessage) error {
		b, err := json.Marshal(msg)
		if err != nil {
			return err
		}
		return ws.WriteText(b)
	}

	// Goroutine 1: Keepalive ping + guaranteed socket close on context cancellation so the
	// WebSocket reader unblocks promptly when the remote PTY exits or the server shuts down.
	pingInterval := h.wsPingInterval
	if pingInterval <= 0 {
		pingInterval = defaultWSPingInterval
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(pingInterval)
		defer ticker.Stop()
		for {
			select {
			case <-bridgeCtx.Done():
				_ = ws.Close()
				return
			case <-ticker.C:
				if err := ws.WritePing(nil); err != nil {
					bridgeCancel()
					_ = ws.Close()
					return
				}
			}
		}
	}()

	// Goroutine 2: Node-agent PTY output stream -> WebSocket JSON frames.
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer bridgeCancel()

		for {
			out, err := sess.Stream.Recv()
			if err != nil {
				if errors.Is(err, io.EOF) {
					_ = ws.WriteClose(wsCloseNormal, "terminal closed")
				} else if bridgeCtx.Err() == nil {
					_ = writeJSONFrame(wsServerMessage{
						Type:  "error",
						Error: "terminal stream interrupted",
					})
					_ = ws.WriteClose(wsCloseInternalError, "stream interrupted")
				}
				return
			}

			if data := out.GetStdoutData(); len(data) > 0 {
				if err := writeJSONFrame(wsServerMessage{
					Type: "output",
					Data: string(data),
				}); err != nil {
					return
				}
			}
			if errMsg := out.GetErrorMessage(); errMsg != "" {
				if err := writeJSONFrame(wsServerMessage{
					Type:  "error",
					Error: errMsg,
				}); err != nil {
					return
				}
			}
			if out.GetExited() {
				code := out.GetExitCode()
				_ = writeJSONFrame(wsServerMessage{
					Type: "exit",
					Code: &code,
				})
				_ = ws.WriteClose(wsCloseNormal, "process exited")
				return
			}
		}
	}()

	// Goroutine 3: WebSocket client JSON frames -> Node-agent PTY input/resize stream.
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer func() {
			closeStreamSend()
			bridgeCancel()
		}()

		for {
			op, payload, err := ws.ReadMessage()
			if err != nil {
				return
			}
			if op != wsOpText {
				continue
			}

			var msg wsClientMessage
			if err := json.Unmarshal(payload, &msg); err != nil {
				_ = writeJSONFrame(wsServerMessage{
					Type:  "error",
					Error: "invalid JSON terminal frame",
				})
				continue
			}

			switch msg.Type {
			case "input":
				if err := sendStream(&agentv1.TerminalInput{
					Payload: &agentv1.TerminalInput_StdinData{
						StdinData: []byte(msg.Data),
					},
				}); err != nil {
					return
				}
			case "resize":
				if msg.Cols == 0 || msg.Rows == 0 || msg.Cols > access.MaxTerminalDim || msg.Rows > access.MaxTerminalDim {
					_ = writeJSONFrame(wsServerMessage{
						Type:  "error",
						Error: "invalid terminal resize dimensions",
					})
					continue
				}
				if err := sendStream(&agentv1.TerminalInput{
					Payload: &agentv1.TerminalInput_Resize{
						Resize: &agentv1.TerminalResize{
							Cols: msg.Cols,
							Rows: msg.Rows,
						},
					},
				}); err != nil {
					return
				}
			case "ping":
				_ = writeJSONFrame(wsServerMessage{Type: "pong"})
			case "close":
				return
			}
		}
	}()

	wg.Wait()
}
