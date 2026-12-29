package telemetry_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/services/telemetry"
)

// --- Local TCP Mock SMTP Server ---

type mockSMTPMessage struct {
	From string
	To   []string
	Data string
}

type mockSMTPServer struct {
	addr     string
	ln       net.Listener
	tlsCfg   *tls.Config
	mu       sync.Mutex
	messages []mockSMTPMessage
	usedTLS  atomic.Bool
	wg       sync.WaitGroup
}

func startMockSMTPServer(t *testing.T, tlsCfg *tls.Config) *mockSMTPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock smtp: %v", err)
	}
	srv := &mockSMTPServer{
		addr:   ln.Addr().String(),
		ln:     ln,
		tlsCfg: tlsCfg,
	}
	srv.wg.Add(1)
	go func() {
		defer srv.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			srv.wg.Add(1)
			go func(c net.Conn) {
				defer srv.wg.Done()
				srv.handleConn(c)
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		srv.wg.Wait()
	})
	return srv
}

func (s *mockSMTPServer) HostPort() (string, int) {
	host, portStr, _ := net.SplitHostPort(s.addr)
	var port int
	_, _ = fmt.Sscanf(portStr, "%d", &port)
	return host, port
}

func (s *mockSMTPServer) Messages() []mockSMTPMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]mockSMTPMessage, len(s.messages))
	copy(out, s.messages)
	return out
}

func (s *mockSMTPServer) handleConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
	writeLine := func(line string) error {
		if _, err := rw.WriteString(line + "\r\n"); err != nil {
			return err
		}
		return rw.Flush()
	}

	if err := writeLine("220 mock.smtp.local ESMTP"); err != nil {
		return
	}

	var cur mockSMTPMessage
	for {
		line, err := rw.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		upper := strings.ToUpper(line)

		switch {
		case strings.HasPrefix(upper, "EHLO ") || strings.HasPrefix(upper, "HELO "):
			if s.tlsCfg != nil && !s.usedTLS.Load() {
				_ = writeLine("250-mock.smtp.local")
				_ = writeLine("250-STARTTLS")
				_ = writeLine("250 AUTH PLAIN")
			} else {
				_ = writeLine("250-mock.smtp.local")
				_ = writeLine("250 AUTH PLAIN")
			}
		case upper == "STARTTLS":
			if s.tlsCfg == nil {
				_ = writeLine("454 TLS not available")
				continue
			}
			_ = writeLine("220 Ready to start TLS")
			tlsConn := tls.Server(conn, s.tlsCfg)
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			s.usedTLS.Store(true)
			conn = tlsConn
			rw = bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
		case strings.HasPrefix(upper, "AUTH "):
			_ = writeLine("235 Authentication successful")
		case strings.HasPrefix(upper, "MAIL FROM:"):
			cur = mockSMTPMessage{
				From: strings.Trim(strings.TrimSpace(line[len("MAIL FROM:"):]), "<>"),
			}
			_ = writeLine("250 OK")
		case strings.HasPrefix(upper, "RCPT TO:"):
			rcpt := strings.Trim(strings.TrimSpace(line[len("RCPT TO:"):]), "<>")
			cur.To = append(cur.To, rcpt)
			_ = writeLine("250 OK")
		case upper == "DATA":
			_ = writeLine("354 Start mail input; end with <CRLF>.<CRLF>")
			var body strings.Builder
			for {
				dline, err := rw.ReadString('\n')
				if err != nil {
					return
				}
				if dline == ".\r\n" || dline == ".\n" {
					break
				}
				if strings.HasPrefix(dline, "..") {
					dline = dline[1:]
				}
				body.WriteString(dline)
			}
			cur.Data = body.String()
			s.mu.Lock()
			s.messages = append(s.messages, cur)
			s.mu.Unlock()
			_ = writeLine("250 Queued")
		case upper == "RSET":
			cur = mockSMTPMessage{}
			_ = writeLine("250 OK")
		case upper == "QUIT":
			_ = writeLine("221 Bye")
			return
		default:
			_ = writeLine("500 Unknown command")
		}
	}
}

func generateSelfSignedTLSConfig(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return &tls.Config{Certificates: []tls.Certificate{cert}}, pool
}

func sampleAlertEvent() telemetry.AlertEvent {
	return telemetry.AlertEvent{
		ID:               "evt-100",
		AppID:            "app-checkout",
		NodeID:           "node-eu-1",
		Condition:        telemetry.ConditionOOMKill,
		Severity:         telemetry.SeverityCritical,
		DeduplicationKey: "app-checkout:OOM_KILL",
		Summary:          "application app-checkout experienced 1 new cgroup OOM kill(s)",
		Detail:           "oom_kill_count increased from 0 to 1 (memory=536870912/536870912)",
		Value:            1,
		Threshold:        1,
		FiredAt:          time.Date(2026, 12, 29, 16, 0, 0, 0, time.UTC),
	}
}

// --- 1. SlackSink Tests ---

func TestSlackSinkDeliversFormattedPayload(t *testing.T) {
	var mu sync.Mutex
	var payloads []map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			t.Errorf("expected application/json, got %q", r.Header.Get("Content-Type"))
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		var doc map[string]any
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Errorf("invalid JSON payload: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		payloads = append(payloads, doc)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	sink, err := telemetry.NewSlackSink(telemetry.SlackConfig{
		WebhookURL: srv.URL,
		Timeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewSlackSink: %v", err)
	}
	if sink.Name() != "slack" {
		t.Fatalf("expected default name slack, got %q", sink.Name())
	}

	severities := []telemetry.AlertSeverity{
		telemetry.SeverityCritical,
		telemetry.SeverityWarning,
		telemetry.SeverityInfo,
	}
	for _, sev := range severities {
		evt := sampleAlertEvent()
		evt.Severity = sev
		if err := sink.Send(context.Background(), evt); err != nil {
			t.Fatalf("SlackSink.Send(%s): %v", sev, err)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(payloads) != 3 {
		t.Fatalf("expected 3 Slack payloads, got %d", len(payloads))
	}

	seenColors := make(map[string]bool)
	for i, doc := range payloads {
		raw, _ := json.Marshal(doc)
		s := string(raw)
		if !strings.Contains(s, "app-checkout") || !strings.Contains(s, "node-eu-1") || !strings.Contains(s, "OOM_KILL") || !strings.Contains(s, "experienced 1 new cgroup OOM kill") {
			t.Fatalf("payload[%d] missing expected fields: %s", i, s)
		}
		blocks, ok := doc["blocks"].([]any)
		if !ok || len(blocks) == 0 {
			t.Fatalf("payload[%d] missing header block: %s", i, s)
		}
		header, _ := blocks[0].(map[string]any)
		if header["type"] != "header" {
			t.Fatalf("payload[%d] expected first block type=header, got %v", i, header["type"])
		}
		atts, ok := doc["attachments"].([]any)
		if !ok || len(atts) == 0 {
			t.Fatalf("payload[%d] missing attachments for severity color: %s", i, s)
		}
		att, _ := atts[0].(map[string]any)
		color, _ := att["color"].(string)
		if color == "" {
			t.Fatalf("payload[%d] empty attachment color", i)
		}
		seenColors[color] = true
	}
	if len(seenColors) != 3 {
		t.Fatalf("expected distinct severity colors for critical/warning/info, got %v", seenColors)
	}
}

func TestSlackSinkTimeoutAndNon2xxRetryableError(t *testing.T) {
	t.Run("non-2xx is retryable", func(t *testing.T) {
		for _, status := range []int{http.StatusBadRequest, http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusServiceUnavailable} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(status)
			}))
			sink, err := telemetry.NewSlackSink(telemetry.SlackConfig{
				WebhookURL: srv.URL,
				Timeout:    time.Second,
			})
			if err != nil {
				srv.Close()
				t.Fatalf("NewSlackSink: %v", err)
			}
			err = sink.Send(context.Background(), sampleAlertEvent())
			srv.Close()
			if err == nil {
				t.Fatalf("status %d: expected error, got nil", status)
			}
			var delErr *telemetry.DeliveryError
			if !errors.As(err, &delErr) {
				t.Fatalf("status %d: expected *DeliveryError, got %T: %v", status, err, err)
			}
			if !delErr.Retryable || delErr.StatusCode != status {
				t.Fatalf("status %d: expected retryable DeliveryError with status=%d, got %+v", status, status, delErr)
			}
		}
	})

	t.Run("enforces HTTP timeout", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-time.After(300 * time.Millisecond):
				w.WriteHeader(http.StatusOK)
			case <-r.Context().Done():
			}
		}))
		defer srv.Close()

		sink, err := telemetry.NewSlackSink(telemetry.SlackConfig{
			WebhookURL: srv.URL,
			Timeout:    30 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewSlackSink: %v", err)
		}
		err = sink.Send(context.Background(), sampleAlertEvent())
		if err == nil {
			t.Fatal("expected timeout error, got nil")
		}
		var delErr *telemetry.DeliveryError
		if !errors.As(err, &delErr) || !delErr.Retryable {
			t.Fatalf("expected retryable DeliveryError on timeout, got %v", err)
		}
	})

	t.Run("rejects invalid config", func(t *testing.T) {
		if _, err := telemetry.NewSlackSink(telemetry.SlackConfig{}); err == nil {
			t.Fatal("expected error for empty Slack webhook URL")
		}
		if _, err := telemetry.NewSlackSink(telemetry.SlackConfig{WebhookURL: "ftp://invalid.test/hook"}); err == nil {
			t.Fatal("expected error for non-http Slack webhook URL")
		}
	})
}

// --- 2. PagerDutySink Tests ---

func TestPagerDutySinkEventsAPIv2PayloadAndSeverityMapping(t *testing.T) {
	var mu sync.Mutex
	var received []map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		var doc map[string]any
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Errorf("invalid PagerDuty JSON: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		received = append(received, doc)
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"status":"success","dedup_key":"ok"}`))
	}))
	defer srv.Close()

	sink, err := telemetry.NewPagerDutySink(telemetry.PagerDutyConfig{
		RoutingKey: "pd-routing-key-123",
		EventsURL:  srv.URL,
		Timeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewPagerDutySink: %v", err)
	}
	if sink.Name() != "pagerduty" {
		t.Fatalf("expected default name pagerduty, got %q", sink.Name())
	}

	cases := []struct {
		in   telemetry.AlertSeverity
		want string
	}{
		{telemetry.SeverityCritical, "critical"},
		{telemetry.SeverityWarning, "warning"},
		{telemetry.SeverityInfo, "info"},
		{telemetry.AlertSeverity("unknown"), "error"},
	}

	for _, tc := range cases {
		evt := sampleAlertEvent()
		evt.Severity = tc.in
		if err := sink.Send(context.Background(), evt); err != nil {
			t.Fatalf("PagerDutySink.Send(%s): %v", tc.in, err)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != len(cases) {
		t.Fatalf("expected %d payloads, got %d", len(cases), len(received))
	}

	for i, tc := range cases {
		doc := received[i]
		if doc["routing_key"] != "pd-routing-key-123" {
			t.Fatalf("case %d: unexpected routing_key: %v", i, doc["routing_key"])
		}
		if doc["event_action"] != "trigger" {
			t.Fatalf("case %d: expected event_action=trigger, got %v", i, doc["event_action"])
		}
		if doc["dedup_key"] != "app-checkout:OOM_KILL" {
			t.Fatalf("case %d: unexpected dedup_key: %v", i, doc["dedup_key"])
		}
		payload, ok := doc["payload"].(map[string]any)
		if !ok {
			t.Fatalf("case %d: missing payload object", i)
		}
		if payload["severity"] != tc.want {
			t.Fatalf("case %d: expected severity %q, got %v", i, tc.want, payload["severity"])
		}
		if payload["source"] != "node-eu-1" {
			t.Fatalf("case %d: expected source node-eu-1, got %v", i, payload["source"])
		}
		if payload["summary"] == "" {
			t.Fatalf("case %d: empty summary", i)
		}
		details, ok := payload["custom_details"].(map[string]any)
		if !ok || details["app_id"] != "app-checkout" || details["condition"] != "OOM_KILL" {
			t.Fatalf("case %d: unexpected custom_details: %+v", i, payload["custom_details"])
		}
	}
}

func TestPagerDutySinkNon2xxAndInvalidConfig(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	sink, err := telemetry.NewPagerDutySink(telemetry.PagerDutyConfig{
		RoutingKey: "pd-key",
		EventsURL:  srv.URL,
		Timeout:    time.Second,
	})
	if err != nil {
		t.Fatalf("NewPagerDutySink: %v", err)
	}
	err = sink.Send(context.Background(), sampleAlertEvent())
	if err == nil {
		t.Fatal("expected error on 429 response")
	}
	var delErr *telemetry.DeliveryError
	if !errors.As(err, &delErr) || !delErr.Retryable || delErr.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected retryable 429 DeliveryError, got %v", err)
	}

	if _, err := telemetry.NewPagerDutySink(telemetry.PagerDutyConfig{}); err == nil {
		t.Fatal("expected error when routing key is empty")
	}
	if _, err := telemetry.NewPagerDutySink(telemetry.PagerDutyConfig{RoutingKey: "k", EventsURL: "://bad"}); err == nil {
		t.Fatal("expected error for invalid EventsURL")
	}
}

// --- 3. SMTPSink Tests (Real Local TCP Mock SMTP + STARTTLS + Header Injection) ---

func TestSMTPSinkRealLocalTCPMockServer(t *testing.T) {
	srv := startMockSMTPServer(t, nil)
	host, port := srv.HostPort()

	sink, err := telemetry.NewSMTPSink(telemetry.SMTPConfig{
		Host:          host,
		Port:          port,
		From:          "alerts@hosting-panel.test",
		To:            []string{"ops@hosting-panel.test", "oncall@hosting-panel.test"},
		SubjectPrefix: "[HostingPanel]",
		Timeout:       2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewSMTPSink: %v", err)
	}
	if sink.Name() != "smtp" {
		t.Fatalf("expected default name smtp, got %q", sink.Name())
	}

	evt := sampleAlertEvent()
	if err := sink.Send(context.Background(), evt); err != nil {
		t.Fatalf("SMTPSink.Send: %v", err)
	}

	msgs := srv.Messages()
	if len(msgs) != 1 {
		t.Fatalf("expected 1 SMTP message delivered, got %d", len(msgs))
	}
	msg := msgs[0]
	if msg.From != "alerts@hosting-panel.test" {
		t.Fatalf("unexpected MAIL FROM: %q", msg.From)
	}
	if len(msg.To) != 2 || msg.To[0] != "ops@hosting-panel.test" || msg.To[1] != "oncall@hosting-panel.test" {
		t.Fatalf("unexpected RCPT TO: %v", msg.To)
	}
	for _, want := range []string{
		"From: alerts@hosting-panel.test\r\n",
		"To: ops@hosting-panel.test, oncall@hosting-panel.test\r\n",
		"Subject: [HostingPanel] [CRITICAL] OOM_KILL: application app-checkout experienced 1 new cgroup OOM kill(s)\r\n",
		"MIME-Version: 1.0\r\n",
		"Content-Type: text/plain; charset=\"UTF-8\"\r\n",
		"app-checkout",
		"node-eu-1",
		"oom_kill_count increased from 0 to 1",
	} {
		if !strings.Contains(msg.Data, want) {
			t.Errorf("SMTP message missing %q\nFull message:\n%s", want, msg.Data)
		}
	}
}

func TestSMTPSinkStartTLSWithLocalMockServer(t *testing.T) {
	serverTLS, clientPool := generateSelfSignedTLSConfig(t)
	srv := startMockSMTPServer(t, serverTLS)
	host, port := srv.HostPort()

	sink, err := telemetry.NewSMTPSink(telemetry.SMTPConfig{
		Host:       host,
		Port:       port,
		Username:   "smtp-user",
		Password:   "smtp-pass",
		From:       "alerts@hosting-panel.test",
		To:         []string{"ops@hosting-panel.test"},
		StartTLS:   true,
		RequireTLS: true,
		TLSConfig:  &tls.Config{RootCAs: clientPool, ServerName: host},
		Timeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewSMTPSink: %v", err)
	}

	if err := sink.Send(context.Background(), sampleAlertEvent()); err != nil {
		t.Fatalf("SMTPSink.Send over STARTTLS: %v", err)
	}
	if !srv.usedTLS.Load() {
		t.Fatal("expected SMTP connection to upgrade via STARTTLS")
	}
	if len(srv.Messages()) != 1 {
		t.Fatalf("expected 1 message over STARTTLS, got %d", len(srv.Messages()))
	}
}

func TestSMTPSinkHeaderInjectionRejectedFailClosed(t *testing.T) {
	t.Run("config-time injection rejection", func(t *testing.T) {
		badConfigs := []struct {
			name string
			cfg  telemetry.SMTPConfig
		}{
			{
				name: "CRLF in From",
				cfg: telemetry.SMTPConfig{
					Host: "127.0.0.1", Port: 2525,
					From: "alerts@example.com\r\nBcc: evil@attacker.test",
					To:   []string{"ops@example.com"},
				},
			},
			{
				name: "LF in To",
				cfg: telemetry.SMTPConfig{
					Host: "127.0.0.1", Port: 2525,
					From: "alerts@example.com",
					To:   []string{"ops@example.com", "ok@example.com\nBcc: evil@attacker.test"},
				},
			},
			{
				name: "NUL in To",
				cfg: telemetry.SMTPConfig{
					Host: "127.0.0.1", Port: 2525,
					From: "alerts@example.com",
					To:   []string{"ops@example.com\x00"},
				},
			},
			{
				name: "CRLF in SubjectPrefix",
				cfg: telemetry.SMTPConfig{
					Host: "127.0.0.1", Port: 2525,
					From:          "alerts@example.com",
					To:            []string{"ops@example.com"},
					SubjectPrefix: "[Panel]\r\nBcc: evil@attacker.test",
				},
			},
			{
				name: "CR in Host",
				cfg: telemetry.SMTPConfig{
					Host: "smtp.example.com\r", Port: 2525,
					From: "alerts@example.com",
					To:   []string{"ops@example.com"},
				},
			},
		}

		for _, tc := range badConfigs {
			t.Run(tc.name, func(t *testing.T) {
				_, err := telemetry.NewSMTPSink(tc.cfg)
				if err == nil {
					t.Fatalf("expected error for %s, got nil", tc.name)
				}
				if !errors.Is(err, telemetry.ErrSMTPHeaderInjection) {
					t.Fatalf("expected ErrSMTPHeaderInjection for %s, got %v", tc.name, err)
				}
			})
		}
	})

	t.Run("event-time injection rejection never invokes SendMail", func(t *testing.T) {
		var sendCalled atomic.Bool
		sink, err := telemetry.NewSMTPSink(telemetry.SMTPConfig{
			Host: "127.0.0.1",
			Port: 2525,
			From: "alerts@example.com",
			To:   []string{"ops@example.com"},
			SendMail: func(context.Context, string, smtp.Auth, string, []string, []byte) error {
				sendCalled.Store(true)
				return nil
			},
		})
		if err != nil {
			t.Fatalf("NewSMTPSink: %v", err)
		}

		mutators := []struct {
			name string
			fn   func(*telemetry.AlertEvent)
		}{
			{"CRLF in Summary", func(e *telemetry.AlertEvent) { e.Summary = "alert\r\nBcc: evil@attacker.test" }},
			{"LF in AppID", func(e *telemetry.AlertEvent) { e.AppID = "app-1\nBcc: evil@attacker.test" }},
			{"CR in NodeID", func(e *telemetry.AlertEvent) { e.NodeID = "node-1\rX-Evil: 1" }},
			{"NUL in Condition", func(e *telemetry.AlertEvent) { e.Condition = telemetry.AlertCondition("OOM\x00KILL") }},
			{"CRLF in ID", func(e *telemetry.AlertEvent) { e.ID = "id-1\r\nX-Injected: true" }},
			{"LF in DeduplicationKey", func(e *telemetry.AlertEvent) { e.DeduplicationKey = "key\nInjected" }},
			{"NUL in Detail", func(e *telemetry.AlertEvent) { e.Detail = "bad\x00detail" }},
		}

		for _, m := range mutators {
			t.Run(m.name, func(t *testing.T) {
				sendCalled.Store(false)
				evt := sampleAlertEvent()
				m.fn(&evt)

				err := sink.Send(context.Background(), evt)
				if err == nil {
					t.Fatalf("expected rejection for %s", m.name)
				}
				if !errors.Is(err, telemetry.ErrSMTPHeaderInjection) {
					t.Fatalf("expected ErrSMTPHeaderInjection for %s, got %v", m.name, err)
				}
				var delErr *telemetry.DeliveryError
				if !errors.As(err, &delErr) || delErr.Retryable {
					t.Fatalf("expected non-retryable DeliveryError for %s, got %v", m.name, err)
				}
				if sendCalled.Load() {
					t.Fatalf("SendMail must NEVER be invoked when header injection is detected (%s)", m.name)
				}
			})
		}
	})
}

// --- 4. MultiSink Failure Isolation + Dispatcher Retry/DLQ Tests ---

func TestMultiSinkFailureIsolationAndStructuredError(t *testing.T) {
	var slackCalls, pdCalls, webhookCalls atomic.Int32

	slackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		slackCalls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer slackSrv.Close()

	pdSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		pdCalls.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer pdSrv.Close()

	webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		webhookCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer webhookSrv.Close()

	smtpSrv := startMockSMTPServer(t, nil)
	smtpHost, smtpPort := smtpSrv.HostPort()

	slackSink, err := telemetry.NewSlackSink(telemetry.SlackConfig{Name: "slack", WebhookURL: slackSrv.URL, Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewSlackSink: %v", err)
	}
	pdSink, err := telemetry.NewPagerDutySink(telemetry.PagerDutyConfig{Name: "pagerduty", RoutingKey: "rk", EventsURL: pdSrv.URL, Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewPagerDutySink: %v", err)
	}
	webhookSink, err := telemetry.NewWebhookSink(telemetry.WebhookConfig{Name: "webhook", URL: webhookSrv.URL, Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewWebhookSink: %v", err)
	}
	smtpSink, err := telemetry.NewSMTPSink(telemetry.SMTPConfig{
		Name:    "smtp",
		Host:    smtpHost,
		Port:    smtpPort,
		From:    "alerts@example.com",
		To:      []string{"ops@example.com"},
		Timeout: time.Second,
	})
	if err != nil {
		t.Fatalf("NewSMTPSink: %v", err)
	}

	multi, err := telemetry.NewMultiSink("multi", slackSink, pdSink, webhookSink, smtpSink)
	if err != nil {
		t.Fatalf("NewMultiSink: %v", err)
	}

	err = multi.Send(context.Background(), sampleAlertEvent())
	if err == nil {
		t.Fatal("expected MultiSinkError when Slack fails")
	}

	// Verify all healthy channels still received the alert despite Slack failing!
	if slackCalls.Load() != 1 {
		t.Fatalf("expected 1 slack attempt, got %d", slackCalls.Load())
	}
	if pdCalls.Load() != 1 {
		t.Fatalf("expected PagerDuty to deliver despite Slack failure, got %d", pdCalls.Load())
	}
	if webhookCalls.Load() != 1 {
		t.Fatalf("expected Webhook to deliver despite Slack failure, got %d", webhookCalls.Load())
	}
	if len(smtpSrv.Messages()) != 1 {
		t.Fatalf("expected SMTP to deliver despite Slack failure, got %d", len(smtpSrv.Messages()))
	}

	var multiErr *telemetry.MultiSinkError
	if !errors.As(err, &multiErr) {
		t.Fatalf("expected *telemetry.MultiSinkError, got %T: %v", err, err)
	}
	failed := multiErr.FailedChannels()
	if len(failed) != 1 || failed[0] != "slack" {
		t.Fatalf("expected only [slack] in FailedChannels, got %v (full err: %v)", failed, err)
	}
}

type panicTestSink struct{ name string }

func (p panicTestSink) Name() string { return p.name }
func (p panicTestSink) Send(context.Context, telemetry.AlertEvent) error {
	panic("unexpected sink crash")
}

func TestMultiSinkWithDispatcherRetryAndDLQ(t *testing.T) {
	var slackAttempts atomic.Int32
	var pdCalls atomic.Int32

	slackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		slackAttempts.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer slackSrv.Close()

	pdSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		pdCalls.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer pdSrv.Close()

	slackSink, _ := telemetry.NewSlackSink(telemetry.SlackConfig{Name: "slack", WebhookURL: slackSrv.URL, Timeout: time.Second})
	pdSink, _ := telemetry.NewPagerDutySink(telemetry.PagerDutyConfig{Name: "pagerduty", RoutingKey: "rk", EventsURL: pdSrv.URL, Timeout: time.Second})

	multi, err := telemetry.NewMultiSink("multi-alert", slackSink, pdSink, panicTestSink{name: "panicker"})
	if err != nil {
		t.Fatalf("NewMultiSink: %v", err)
	}

	dlq := telemetry.NewMemoryDLQSink()
	disp, err := telemetry.NewDispatcher(multi, dlq, telemetry.DispatcherConfig{
		MaxAttempts:    3,
		InitialBackoff: time.Millisecond,
		MaxBackoff:     5 * time.Millisecond,
		Sleep:          func(context.Context, time.Duration) error { return nil },
	})
	if err != nil {
		t.Fatalf("NewDispatcher: %v", err)
	}

	err = disp.Dispatch(context.Background(), sampleAlertEvent())
	if err == nil {
		t.Fatal("expected dispatch error when Slack and panicker fail")
	}

	if slackAttempts.Load() != 3 {
		t.Fatalf("expected 3 attempts on Slack, got %d", slackAttempts.Load())
	}
	if pdCalls.Load() != 3 {
		t.Fatalf("expected PagerDuty isolated from panicker/Slack on every attempt, got %d", pdCalls.Load())
	}
	if dlq.Len() != 1 {
		t.Fatalf("expected 1 DLQ entry, got %d", dlq.Len())
	}
	entry := dlq.Entries()[0]
	if entry.Attempts != 3 || !strings.Contains(entry.LastError, "slack") || !strings.Contains(entry.LastError, "panicker") || strings.Contains(entry.LastError, "pagerduty") {
		t.Fatalf("expected DLQ LastError to list only failed channels (slack, panicker), got: %+v", entry)
	}
}
