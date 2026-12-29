package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/services/telemetry"
)

func mapGetenv(env map[string]string) func(string) string {
	return func(k string) string { return env[k] }
}

func startLocalTestSMTP(t *testing.T) (host string, port int, delivered *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen smtp: %v", err)
	}
	count := &atomic.Int32{}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				rw := bufio.NewReadWriter(bufio.NewReader(c), bufio.NewWriter(c))
				write := func(s string) {
					_, _ = rw.WriteString(s + "\r\n")
					_ = rw.Flush()
				}
				write("220 test.smtp ESMTP")
				for {
					line, err := rw.ReadString('\n')
					if err != nil {
						return
					}
					u := strings.ToUpper(strings.TrimRight(line, "\r\n"))
					switch {
					case strings.HasPrefix(u, "EHLO "), strings.HasPrefix(u, "HELO "):
						write("250 test.smtp")
					case strings.HasPrefix(u, "MAIL FROM:"), strings.HasPrefix(u, "RCPT TO:"):
						write("250 OK")
					case u == "DATA":
						write("354 Go ahead")
						for {
							d, err := rw.ReadString('\n')
							if err != nil {
								return
							}
							if d == ".\r\n" || d == ".\n" {
								break
							}
						}
						count.Add(1)
						write("250 Queued")
					case u == "QUIT":
						write("221 Bye")
						return
					default:
						write("250 OK")
					}
				}
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	h, pStr, _ := net.SplitHostPort(ln.Addr().String())
	var p int
	_, _ = fmt.Sscanf(pStr, "%d", &p)
	return h, p, count
}

func TestBuildAlertSinkFromEnvSingleChannels(t *testing.T) {
	t.Run("webhook only returns single WebhookSink", func(t *testing.T) {
		sink, err := BuildAlertSinkFromEnv(mapGetenv(map[string]string{
			"WEBHOOK_URL":    "https://hooks.example.test/alerts",
			"WEBHOOK_SECRET": "sec-123",
		}))
		if err != nil {
			t.Fatalf("BuildAlertSinkFromEnv: %v", err)
		}
		if _, ok := sink.(*telemetry.WebhookSink); !ok {
			t.Fatalf("expected *telemetry.WebhookSink, got %T", sink)
		}
	})

	t.Run("slack only returns single SlackSink", func(t *testing.T) {
		sink, err := BuildAlertSinkFromEnv(mapGetenv(map[string]string{
			"SLACK_WEBHOOK_URL": "https://hooks.slack.com/services/T00/B00/XXX",
		}))
		if err != nil {
			t.Fatalf("BuildAlertSinkFromEnv: %v", err)
		}
		if _, ok := sink.(*telemetry.SlackSink); !ok {
			t.Fatalf("expected *telemetry.SlackSink, got %T", sink)
		}
	})

	t.Run("pagerduty only returns single PagerDutySink", func(t *testing.T) {
		sink, err := BuildAlertSinkFromEnv(mapGetenv(map[string]string{
			"PAGERDUTY_ROUTING_KEY": "pd-key-abc",
			"PAGERDUTY_EVENTS_URL":  "https://events.pagerduty.com/v2/enqueue",
		}))
		if err != nil {
			t.Fatalf("BuildAlertSinkFromEnv: %v", err)
		}
		if _, ok := sink.(*telemetry.PagerDutySink); !ok {
			t.Fatalf("expected *telemetry.PagerDutySink, got %T", sink)
		}
	})

	t.Run("smtp only returns single SMTPSink", func(t *testing.T) {
		sink, err := BuildAlertSinkFromEnv(mapGetenv(map[string]string{
			"SMTP_HOST": "127.0.0.1",
			"SMTP_PORT": "2525",
			"SMTP_FROM": "alerts@example.com",
			"SMTP_TO":   "ops@example.com, oncall@example.com",
		}))
		if err != nil {
			t.Fatalf("BuildAlertSinkFromEnv: %v", err)
		}
		if _, ok := sink.(*telemetry.SMTPSink); !ok {
			t.Fatalf("expected *telemetry.SMTPSink, got %T", sink)
		}
	})
}

func TestBuildAlertSinkFromEnvMultiSinkAssemblyAndDelivery(t *testing.T) {
	var webhookHits, slackHits, pdHits atomic.Int32

	webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		webhookHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer webhookSrv.Close()

	slackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		slackHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer slackSrv.Close()

	pdSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		pdHits.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer pdSrv.Close()

	smtpHost, smtpPort, smtpHits := startLocalTestSMTP(t)

	sink, err := BuildAlertSinkFromEnv(mapGetenv(map[string]string{
		"WEBHOOK_URL":           webhookSrv.URL,
		"WEBHOOK_SECRET":        "whsec-multi",
		"SLACK_WEBHOOK_URL":     slackSrv.URL,
		"PAGERDUTY_ROUTING_KEY": "pd-routing-key",
		"PAGERDUTY_EVENTS_URL":  pdSrv.URL,
		"SMTP_HOST":             smtpHost,
		"SMTP_PORT":             fmt.Sprintf("%d", smtpPort),
		"SMTP_FROM":             "alerts@example.com",
		"SMTP_TO":               "ops@example.com, sre@example.com",
	}))
	if err != nil {
		t.Fatalf("BuildAlertSinkFromEnv: %v", err)
	}

	multi, ok := sink.(*telemetry.MultiSink)
	if !ok {
		t.Fatalf("expected *telemetry.MultiSink for 4 channels, got %T", sink)
	}
	if len(multi.Sinks()) != 4 {
		t.Fatalf("expected 4 configured sinks, got %d", len(multi.Sinks()))
	}

	err = multi.Send(context.Background(), telemetry.AlertEvent{
		ID:               "evt-env-1",
		AppID:            "app-prod",
		NodeID:           "node-1",
		Condition:        telemetry.ConditionCrashLoopBackoff,
		Severity:         telemetry.SeverityCritical,
		DeduplicationKey: "app-prod:CRASH_LOOP_BACKOFF",
		Summary:          "app-prod entered CRASH_LOOP_BACKOFF",
		FiredAt:          time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("MultiSink.Send failed: %v", err)
	}

	if webhookHits.Load() != 1 || slackHits.Load() != 1 || pdHits.Load() != 1 || smtpHits.Load() != 1 {
		t.Fatalf("expected 1 hit on every channel: webhook=%d slack=%d pd=%d smtp=%d",
			webhookHits.Load(), slackHits.Load(), pdHits.Load(), smtpHits.Load())
	}
}

func TestBuildAlertSinkFromEnvRejectsInvalidSMTPHeadersFailClosed(t *testing.T) {
	cases := []struct {
		name    string
		env     map[string]string
		wantErr error
	}{
		{
			name: "no channels configured",
			env:  map[string]string{},
		},
		{
			name: "CRLF injection in SMTP_FROM",
			env: map[string]string{
				"SMTP_HOST": "smtp.example.com",
				"SMTP_PORT": "587",
				"SMTP_FROM": "alerts@example.com\r\nBcc: evil@attacker.test",
				"SMTP_TO":   "ops@example.com",
			},
			wantErr: telemetry.ErrSMTPHeaderInjection,
		},
		{
			name: "trailing CRLF in SMTP_FROM must not be silently trimmed",
			env: map[string]string{
				"SMTP_HOST": "smtp.example.com",
				"SMTP_PORT": "587",
				"SMTP_FROM": "alerts@example.com\r\n",
				"SMTP_TO":   "ops@example.com",
			},
			wantErr: telemetry.ErrSMTPHeaderInjection,
		},
		{
			name: "LF injection in SMTP_TO",
			env: map[string]string{
				"SMTP_HOST": "smtp.example.com",
				"SMTP_PORT": "587",
				"SMTP_FROM": "alerts@example.com",
				"SMTP_TO":   "ops@example.com, victim@example.com\nBcc: evil@attacker.test",
			},
			wantErr: telemetry.ErrSMTPHeaderInjection,
		},
		{
			name: "NUL byte in SMTP_HOST",
			env: map[string]string{
				"SMTP_HOST": "smtp.example.com\x00evil",
				"SMTP_PORT": "587",
				"SMTP_FROM": "alerts@example.com",
				"SMTP_TO":   "ops@example.com",
			},
			wantErr: telemetry.ErrSMTPHeaderInjection,
		},
		{
			name: "invalid SMTP_PORT",
			env: map[string]string{
				"SMTP_HOST": "smtp.example.com",
				"SMTP_PORT": "not-a-port",
				"SMTP_FROM": "alerts@example.com",
				"SMTP_TO":   "ops@example.com",
			},
		},
		{
			name: "incomplete SMTP config missing SMTP_TO",
			env: map[string]string{
				"SMTP_HOST": "smtp.example.com",
				"SMTP_FROM": "alerts@example.com",
			},
		},
		{
			name: "PAGERDUTY_EVENTS_URL without PAGERDUTY_ROUTING_KEY",
			env: map[string]string{
				"PAGERDUTY_EVENTS_URL": "https://events.pagerduty.com/v2/enqueue",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := BuildAlertSinkFromEnv(mapGetenv(tc.env))
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected error wrapping %v, got: %v", tc.wantErr, err)
			}
		})
	}
}
