package main

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/hosting-panel/hosting-panel/internal/services/telemetry"
)

// BuildAlertSinkFromEnv inspects channel environment variables (Webhook, Slack, PagerDuty, SMTP),
// validates all channel configurations fail-closed at startup (including SMTP header-injection checks),
// and returns either a single AlertSink or a telemetry.MultiSink fanning out across all enabled channels.
func BuildAlertSinkFromEnv(getenv func(string) string) (telemetry.AlertSink, error) {
	if getenv == nil {
		getenv = os.Getenv
	}

	var sinks []telemetry.AlertSink

	// 1. Generic HMAC Webhook
	webhookURL := strings.TrimSpace(getenv("WEBHOOK_URL"))
	webhookSecret := strings.TrimSpace(getenv("WEBHOOK_SECRET"))
	if webhookURL != "" {
		ws, err := telemetry.NewWebhookSink(telemetry.WebhookConfig{
			Name:    "webhook",
			URL:     webhookURL,
			Secret:  webhookSecret,
			Timeout: defaultWebhookTimeout,
		})
		if err != nil {
			return nil, fmt.Errorf("telemetry-service: configure webhook sink: %w", err)
		}
		sinks = append(sinks, ws)
	}

	// 2. Slack Incoming Webhook
	slackURL := strings.TrimSpace(getenv("SLACK_WEBHOOK_URL"))
	if slackURL != "" {
		ss, err := telemetry.NewSlackSink(telemetry.SlackConfig{
			Name:       "slack",
			WebhookURL: slackURL,
			Timeout:    defaultWebhookTimeout,
		})
		if err != nil {
			return nil, fmt.Errorf("telemetry-service: configure slack sink: %w", err)
		}
		sinks = append(sinks, ss)
	}

	// 3. PagerDuty Events API v2
	pdKey := strings.TrimSpace(getenv("PAGERDUTY_ROUTING_KEY"))
	pdURL := strings.TrimSpace(getenv("PAGERDUTY_EVENTS_URL"))
	if pdKey != "" || pdURL != "" {
		if pdKey == "" {
			return nil, errors.New("telemetry-service: PAGERDUTY_ROUTING_KEY is required when PAGERDUTY_EVENTS_URL is set")
		}
		ps, err := telemetry.NewPagerDutySink(telemetry.PagerDutyConfig{
			Name:       "pagerduty",
			RoutingKey: pdKey,
			EventsURL:  pdURL,
			Timeout:    defaultWebhookTimeout,
		})
		if err != nil {
			return nil, fmt.Errorf("telemetry-service: configure pagerduty sink: %w", err)
		}
		sinks = append(sinks, ps)
	}

	// 4. SMTP Email — preserve CR/LF/NUL characters so header injection is caught fail-closed.
	smtpHost := getenv("SMTP_HOST")
	smtpPortRaw := getenv("SMTP_PORT")
	smtpFrom := getenv("SMTP_FROM")
	smtpToRaw := getenv("SMTP_TO")
	smtpUser := getenv("SMTP_USER")
	smtpPass := getenv("SMTP_PASS")

	if smtpHost != "" || smtpPortRaw != "" || smtpFrom != "" || smtpToRaw != "" || smtpUser != "" || smtpPass != "" {
		port := 587
		if trimmedPort := strings.Trim(smtpPortRaw, " \t"); trimmedPort != "" {
			if strings.ContainsAny(smtpPortRaw, "\r\n\x00") {
				return nil, fmt.Errorf("telemetry-service: invalid SMTP_PORT: %w", telemetry.ErrSMTPHeaderInjection)
			}
			parsedPort, err := strconv.Atoi(trimmedPort)
			if err != nil || parsedPort < 1 || parsedPort > 65535 {
				return nil, fmt.Errorf("telemetry-service: invalid SMTP_PORT %q", smtpPortRaw)
			}
			port = parsedPort
		}

		var recipients []string
		if smtpToRaw != "" {
			for _, part := range strings.Split(smtpToRaw, ",") {
				trimmed := strings.Trim(part, " \t")
				if trimmed == "" {
					continue
				}
				recipients = append(recipients, trimmed)
			}
		}

		ms, err := telemetry.NewSMTPSink(telemetry.SMTPConfig{
			Name:     "smtp",
			Host:     smtpHost,
			Port:     port,
			From:     smtpFrom,
			To:       recipients,
			Username: smtpUser,
			Password: smtpPass,
			Timeout:  defaultWebhookTimeout,
			StartTLS: true,
		})
		if err != nil {
			return nil, fmt.Errorf("telemetry-service: configure smtp sink: %w", err)
		}
		sinks = append(sinks, ms)
	}

	if len(sinks) == 0 {
		return nil, errors.New("telemetry-service: at least one alert channel (WEBHOOK_URL, SLACK_WEBHOOK_URL, PAGERDUTY_ROUTING_KEY, or SMTP_*) must be configured")
	}
	if len(sinks) == 1 {
		return sinks[0], nil
	}

	multi, err := telemetry.NewMultiSink("multi", sinks...)
	if err != nil {
		return nil, fmt.Errorf("telemetry-service: assemble multi-sink: %w", err)
	}
	return multi, nil
}
