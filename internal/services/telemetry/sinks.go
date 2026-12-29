package telemetry

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultPagerDutyEventsURL is the PagerDuty Events API v2 enqueue endpoint.
	DefaultPagerDutyEventsURL = "https://events.pagerduty.com/v2/enqueue"

	defaultSMTPPort     = 587
	maxPagerDutySummary = 1024
)

var (
	// ErrInvalidSlackConfig indicates a malformed or incomplete Slack sink configuration.
	ErrInvalidSlackConfig = errors.New("telemetry: invalid slack configuration")
	// ErrInvalidPagerDutyConfig indicates a malformed or incomplete PagerDuty sink configuration.
	ErrInvalidPagerDutyConfig = errors.New("telemetry: invalid pagerduty configuration")
	// ErrInvalidSMTPConfig indicates a malformed or incomplete SMTP sink configuration.
	ErrInvalidSMTPConfig = errors.New("telemetry: invalid smtp configuration")
	// ErrSMTPHeaderInjection indicates a prohibited CR, LF, or NUL character was detected in an SMTP field.
	ErrSMTPHeaderInjection = errors.New("telemetry: smtp header injection rejected")
	// ErrEmptyMultiSink indicates a MultiSink was constructed with no child sinks.
	ErrEmptyMultiSink = errors.New("telemetry: multi-sink requires at least one sink")
)

// --- SlackSink ---

// SlackConfig configures a SlackSink delivering alerts to a Slack Incoming Webhook.
type SlackConfig struct {
	Name       string
	WebhookURL string
	Channel    string
	Username   string
	Timeout    time.Duration
	Client     *http.Client
}

// SlackSink implements AlertSink for Slack Incoming Webhooks.
type SlackSink struct {
	name       string
	webhookURL string
	channel    string
	username   string
	timeout    time.Duration
	client     *http.Client
}

type slackTextObject struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type slackBlock struct {
	Type string           `json:"type"`
	Text *slackTextObject `json:"text,omitempty"`
}

type slackAttachmentField struct {
	Title string `json:"title"`
	Value string `json:"value"`
	Short bool   `json:"short"`
}

type slackAttachment struct {
	Color  string                 `json:"color"`
	Title  string                 `json:"title,omitempty"`
	Text   string                 `json:"text,omitempty"`
	Fields []slackAttachmentField `json:"fields,omitempty"`
	Footer string                 `json:"footer,omitempty"`
	Ts     int64                  `json:"ts,omitempty"`
}

type slackPayload struct {
	Text        string            `json:"text"`
	Channel     string            `json:"channel,omitempty"`
	Username    string            `json:"username,omitempty"`
	Blocks      []slackBlock      `json:"blocks,omitempty"`
	Attachments []slackAttachment `json:"attachments,omitempty"`
}

// NewSlackSink validates cfg and constructs a SlackSink.
func NewSlackSink(cfg SlackConfig) (*SlackSink, error) {
	if err := validateHTTPURL(cfg.WebhookURL); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSlackConfig, err)
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultWebhookTimeout
	}
	name := strings.TrimSpace(cfg.Name)
	if name == "" {
		name = "slack"
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	return &SlackSink{
		name:       name,
		webhookURL: cfg.WebhookURL,
		channel:    strings.TrimSpace(cfg.Channel),
		username:   strings.TrimSpace(cfg.Username),
		timeout:    timeout,
		client:     client,
	}, nil
}

// Name returns the logical name of the Slack sink.
func (s *SlackSink) Name() string {
	return s.name
}

// Send formats event as a Slack Incoming Webhook JSON payload and delivers it via HTTP POST.
// Network errors, timeouts, and any non-2xx HTTP responses are returned as retryable DeliveryErrors.
func (s *SlackSink) Send(ctx context.Context, event AlertEvent) error {
	payloadBytes, err := json.Marshal(s.buildPayload(event))
	if err != nil {
		return &DeliveryError{Retryable: false, Err: fmt.Errorf("marshal slack payload: %w", err)}
	}

	reqCtx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, s.webhookURL, bytes.NewReader(payloadBytes))
	if err != nil {
		return &DeliveryError{Retryable: false, Err: fmt.Errorf("create slack request: %w", err)}
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.client.Do(req)
	if err != nil {
		return &DeliveryError{Retryable: true, Err: err}
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	return &DeliveryError{
		StatusCode: resp.StatusCode,
		Retryable:  true,
		Err:        fmt.Errorf("slack webhook returned HTTP %d", resp.StatusCode),
	}
}

func (s *SlackSink) buildPayload(event AlertEvent) slackPayload {
	color, emoji, sevLabel := slackSeverityStyle(event.Severity)
	cond := string(event.Condition)
	if cond == "" {
		cond = "ALERT"
	}
	summary := strings.TrimSpace(event.Summary)
	if summary == "" {
		summary = fmt.Sprintf("%s triggered for %s", cond, event.AppID)
	}
	message := summary
	if detail := strings.TrimSpace(event.Detail); detail != "" {
		message = summary + " — " + detail
	}

	appVal := event.AppID
	if appVal == "" {
		appVal = "n/a"
	}
	nodeVal := event.NodeID
	if nodeVal == "" {
		nodeVal = "n/a"
	}

	headerText := fmt.Sprintf("%s [%s] %s", emoji, sevLabel, cond)
	att := slackAttachment{
		Color: color,
		Title: summary,
		Text:  event.Detail,
		Fields: []slackAttachmentField{
			{Title: "App", Value: appVal, Short: true},
			{Title: "Node", Value: nodeVal, Short: true},
			{Title: "Condition", Value: cond, Short: true},
			{Title: "Severity", Value: strings.ToLower(sevLabel), Short: true},
			{Title: "Message", Value: message, Short: false},
		},
		Footer: "Hosting Panel Telemetry",
	}
	if !event.FiredAt.IsZero() {
		att.Ts = event.FiredAt.UTC().Unix()
	}

	return slackPayload{
		Text:     fmt.Sprintf("%s [%s] %s: %s", emoji, sevLabel, appVal, summary),
		Channel:  s.channel,
		Username: s.username,
		Blocks: []slackBlock{
			{
				Type: "header",
				Text: &slackTextObject{
					Type: "plain_text",
					Text: headerText,
				},
			},
		},
		Attachments: []slackAttachment{att},
	}
}

func slackSeverityStyle(sev AlertSeverity) (color, emoji, label string) {
	switch sev {
	case SeverityCritical:
		return "#dc2626", ":rotating_light:", "CRITICAL"
	case SeverityWarning:
		return "#f59e0b", ":warning:", "WARNING"
	case SeverityInfo:
		return "#2563eb", ":information_source:", "INFO"
	default:
		return "#6b7280", ":bell:", "ALERT"
	}
}

// --- PagerDutySink ---

// PagerDutyConfig configures a PagerDutySink delivering alerts to PagerDuty Events API v2.
type PagerDutyConfig struct {
	Name       string
	RoutingKey string
	EventsURL  string
	Timeout    time.Duration
	Client     *http.Client
}

// PagerDutySink implements AlertSink for PagerDuty Events API v2.
type PagerDutySink struct {
	name       string
	routingKey string
	eventsURL  string
	timeout    time.Duration
	client     *http.Client
}

type pagerDutyPayload struct {
	Summary       string         `json:"summary"`
	Severity      string         `json:"severity"`
	Source        string         `json:"source"`
	Timestamp     string         `json:"timestamp,omitempty"`
	Component     string         `json:"component,omitempty"`
	CustomDetails map[string]any `json:"custom_details,omitempty"`
}

type pagerDutyRequest struct {
	RoutingKey  string           `json:"routing_key"`
	EventAction string           `json:"event_action"`
	DedupKey    string           `json:"dedup_key,omitempty"`
	Payload     pagerDutyPayload `json:"payload"`
}

// NewPagerDutySink validates cfg and constructs a PagerDutySink.
func NewPagerDutySink(cfg PagerDutyConfig) (*PagerDutySink, error) {
	routingKey := strings.TrimSpace(cfg.RoutingKey)
	if routingKey == "" {
		return nil, fmt.Errorf("%w: routing_key is required", ErrInvalidPagerDutyConfig)
	}
	eventsURL := strings.TrimSpace(cfg.EventsURL)
	if eventsURL == "" {
		eventsURL = DefaultPagerDutyEventsURL
	}
	if err := validateHTTPURL(eventsURL); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPagerDutyConfig, err)
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultWebhookTimeout
	}
	name := strings.TrimSpace(cfg.Name)
	if name == "" {
		name = "pagerduty"
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	return &PagerDutySink{
		name:       name,
		routingKey: routingKey,
		eventsURL:  eventsURL,
		timeout:    timeout,
		client:     client,
	}, nil
}

// Name returns the logical name of the PagerDuty sink.
func (p *PagerDutySink) Name() string {
	return p.name
}

// Send posts an Events API v2 trigger payload to PagerDuty and fails on non-2xx responses.
func (p *PagerDutySink) Send(ctx context.Context, event AlertEvent) error {
	payloadBytes, err := json.Marshal(p.buildRequest(event))
	if err != nil {
		return &DeliveryError{Retryable: false, Err: fmt.Errorf("marshal pagerduty payload: %w", err)}
	}

	reqCtx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, p.eventsURL, bytes.NewReader(payloadBytes))
	if err != nil {
		return &DeliveryError{Retryable: false, Err: fmt.Errorf("create pagerduty request: %w", err)}
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.client.Do(req)
	if err != nil {
		return &DeliveryError{Retryable: true, Err: err}
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}

	retryable := resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusRequestTimeout
	return &DeliveryError{
		StatusCode: resp.StatusCode,
		Retryable:  retryable,
		Err:        fmt.Errorf("pagerduty events API returned HTTP %d", resp.StatusCode),
	}
}

func (p *PagerDutySink) buildRequest(event AlertEvent) pagerDutyRequest {
	source := strings.TrimSpace(event.NodeID)
	if source == "" {
		source = strings.TrimSpace(event.AppID)
	}
	if source == "" {
		source = "hosting-panel"
	}

	summary := strings.TrimSpace(event.Summary)
	if summary == "" {
		summary = fmt.Sprintf("[%s] %s on %s", p.mapSeverity(event.Severity), event.Condition, source)
	}
	summary = truncateRunes(summary, maxPagerDutySummary)

	dedupKey := strings.TrimSpace(event.DeduplicationKey)
	if dedupKey == "" && event.AppID != "" && event.Condition != "" {
		dedupKey = fmt.Sprintf("%s:%s", event.AppID, event.Condition)
	} else if dedupKey == "" {
		dedupKey = strings.TrimSpace(event.ID)
	}

	details := map[string]any{
		"event_id":          event.ID,
		"app_id":            event.AppID,
		"node_id":           event.NodeID,
		"condition":         string(event.Condition),
		"deduplication_key": dedupKey,
		"detail":            event.Detail,
		"value":             event.Value,
		"threshold":         event.Threshold,
	}

	pdPayload := pagerDutyPayload{
		Summary:       summary,
		Severity:      p.mapSeverity(event.Severity),
		Source:        source,
		Component:     event.AppID,
		CustomDetails: details,
	}
	if !event.FiredAt.IsZero() {
		pdPayload.Timestamp = event.FiredAt.UTC().Format(time.RFC3339)
	}

	return pagerDutyRequest{
		RoutingKey:  p.routingKey,
		EventAction: "trigger",
		DedupKey:    dedupKey,
		Payload:     pdPayload,
	}
}

func (p *PagerDutySink) mapSeverity(sev AlertSeverity) string {
	switch sev {
	case SeverityCritical:
		return "critical"
	case SeverityWarning:
		return "warning"
	case SeverityInfo:
		return "info"
	default:
		return "error"
	}
}

// --- SMTPSink ---

// SendMailFunc allows injecting a custom mail delivery function for SMTPSink tests or transports.
type SendMailFunc func(ctx context.Context, addr string, auth smtp.Auth, from string, to []string, msg []byte) error

// SMTPConfig configures an SMTPSink delivering RFC 5322 alert emails.
type SMTPConfig struct {
	Name          string
	Host          string
	Port          int
	Username      string
	Password      string
	From          string
	To            []string
	SubjectPrefix string
	Timeout       time.Duration
	UseTLS        bool
	StartTLS      bool
	RequireTLS    bool
	TLSConfig     *tls.Config
	Dialer        *net.Dialer
	SendMail      SendMailFunc
}

// SMTPSink implements AlertSink over SMTP with strict fail-closed header-injection protection.
type SMTPSink struct {
	name          string
	host          string
	port          int
	username      string
	password      string
	fromHeader    string
	fromAddr      string
	toHeaders     []string
	toAddrs       []string
	subjectPrefix string
	timeout       time.Duration
	useTLS        bool
	startTLS      bool
	requireTLS    bool
	tlsConfig     *tls.Config
	dialer        *net.Dialer
	sendMail      SendMailFunc
}

// NewSMTPSink validates cfg fail-closed (rejecting CR/LF/NUL header injection) and constructs an SMTPSink.
func NewSMTPSink(cfg SMTPConfig) (*SMTPSink, error) {
	if err := validateNoHeaderInjection("host", cfg.Host); err != nil {
		return nil, err
	}
	host := strings.TrimSpace(cfg.Host)
	if host == "" {
		return nil, fmt.Errorf("%w: host is required", ErrInvalidSMTPConfig)
	}

	port := cfg.Port
	if port == 0 {
		port = defaultSMTPPort
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("%w: invalid port %d", ErrInvalidSMTPConfig, port)
	}

	fromHeader, fromAddr, err := validateSMTPAddress("from", cfg.From)
	if err != nil {
		return nil, err
	}

	if len(cfg.To) == 0 {
		return nil, fmt.Errorf("%w: at least one recipient is required", ErrInvalidSMTPConfig)
	}
	toHeaders := make([]string, 0, len(cfg.To))
	toAddrs := make([]string, 0, len(cfg.To))
	for i, rawTo := range cfg.To {
		hdr, addr, err := validateSMTPAddress(fmt.Sprintf("to[%d]", i), rawTo)
		if err != nil {
			return nil, err
		}
		toHeaders = append(toHeaders, hdr)
		toAddrs = append(toAddrs, addr)
	}

	if err := validateNoHeaderInjection("subject_prefix", cfg.SubjectPrefix); err != nil {
		return nil, err
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultWebhookTimeout
	}
	name := strings.TrimSpace(cfg.Name)
	if name == "" {
		name = "smtp"
	}

	var tlsCfg *tls.Config
	if cfg.TLSConfig != nil {
		tlsCfg = cfg.TLSConfig.Clone()
	}

	return &SMTPSink{
		name:          name,
		host:          host,
		port:          port,
		username:      cfg.Username,
		password:      cfg.Password,
		fromHeader:    fromHeader,
		fromAddr:      fromAddr,
		toHeaders:     toHeaders,
		toAddrs:       toAddrs,
		subjectPrefix: strings.TrimSpace(cfg.SubjectPrefix),
		timeout:       timeout,
		useTLS:        cfg.UseTLS,
		startTLS:      cfg.StartTLS,
		requireTLS:    cfg.RequireTLS,
		tlsConfig:     tlsCfg,
		dialer:        cfg.Dialer,
		sendMail:      cfg.SendMail,
	}, nil
}

// Name returns the logical name of the SMTP sink.
func (s *SMTPSink) Name() string {
	return s.name
}

// BuildMessage validates all event fields fail-closed against header injection and renders an RFC 5322 message.
func (s *SMTPSink) BuildMessage(event AlertEvent) ([]byte, error) {
	if err := validateEventForSMTP(event); err != nil {
		return nil, err
	}

	sev := strings.ToUpper(string(event.Severity))
	if sev == "" {
		sev = "ALERT"
	}
	cond := string(event.Condition)
	if cond == "" {
		cond = "ALERT"
	}
	summary := strings.TrimSpace(event.Summary)
	if summary == "" {
		summary = fmt.Sprintf("%s on %s", cond, event.AppID)
	}

	var subject string
	if s.subjectPrefix != "" {
		subject = fmt.Sprintf("%s [%s] %s: %s", s.subjectPrefix, sev, cond, summary)
	} else {
		subject = fmt.Sprintf("[%s] %s: %s", sev, cond, summary)
	}
	if err := validateNoHeaderInjection("subject", subject); err != nil {
		return nil, err
	}

	firedAt := event.FiredAt
	if firedAt.IsZero() {
		firedAt = time.Now().UTC()
	}

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "From: %s\r\n", s.fromHeader)
	fmt.Fprintf(&buf, "To: %s\r\n", strings.Join(s.toHeaders, ", "))
	fmt.Fprintf(&buf, "Subject: %s\r\n", subject)
	fmt.Fprintf(&buf, "Date: %s\r\n", firedAt.UTC().Format(time.RFC1123Z))
	buf.WriteString("MIME-Version: 1.0\r\n")
	buf.WriteString("Content-Type: text/plain; charset=\"UTF-8\"\r\n")
	if event.ID != "" {
		fmt.Fprintf(&buf, "X-Telemetry-Event-ID: %s\r\n", event.ID)
	}
	if event.Severity != "" {
		fmt.Fprintf(&buf, "X-Telemetry-Severity: %s\r\n", event.Severity)
	}
	if event.Condition != "" {
		fmt.Fprintf(&buf, "X-Telemetry-Condition: %s\r\n", event.Condition)
	}
	buf.WriteString("\r\n")

	fmt.Fprintf(&buf, "Alert ID: %s\r\n", event.ID)
	fmt.Fprintf(&buf, "Application: %s\r\n", event.AppID)
	if event.NodeID != "" {
		fmt.Fprintf(&buf, "Node: %s\r\n", event.NodeID)
	}
	fmt.Fprintf(&buf, "Severity: %s\r\n", event.Severity)
	fmt.Fprintf(&buf, "Condition: %s\r\n", event.Condition)
	if event.DeduplicationKey != "" {
		fmt.Fprintf(&buf, "Deduplication Key: %s\r\n", event.DeduplicationKey)
	}
	fmt.Fprintf(&buf, "Summary: %s\r\n", summary)
	if event.Detail != "" {
		fmt.Fprintf(&buf, "Detail: %s\r\n", event.Detail)
	}
	fmt.Fprintf(&buf, "Fired At: %s\r\n", firedAt.UTC().Format(time.RFC3339))

	return buf.Bytes(), nil
}

// Send validates and renders event as an RFC 5322 message and delivers it via SMTP.
func (s *SMTPSink) Send(ctx context.Context, event AlertEvent) error {
	msg, err := s.BuildMessage(event)
	if err != nil {
		return &DeliveryError{Retryable: false, Err: err}
	}

	reqCtx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	addr := net.JoinHostPort(s.host, strconv.Itoa(s.port))
	var auth smtp.Auth
	if s.username != "" || s.password != "" {
		auth = smtp.PlainAuth("", s.username, s.password, s.host)
	}

	toCopy := make([]string, len(s.toAddrs))
	copy(toCopy, s.toAddrs)

	if s.sendMail != nil {
		if err := s.sendMail(reqCtx, addr, auth, s.fromAddr, toCopy, msg); err != nil {
			return classifySMTPError(err)
		}
		return nil
	}

	if err := s.sendViaDialer(reqCtx, addr, auth, msg); err != nil {
		return classifySMTPError(err)
	}
	return nil
}

func (s *SMTPSink) sendViaDialer(ctx context.Context, addr string, auth smtp.Auth, msg []byte) error {
	dialer := s.dialer
	if dialer == nil {
		dialer = &net.Dialer{Timeout: s.timeout}
	}

	tlsCfg := s.effectiveTLSConfig()

	var (
		conn net.Conn
		err  error
	)
	if s.useTLS {
		tlsDialer := &tls.Dialer{
			NetDialer: dialer,
			Config:    tlsCfg,
		}
		conn, err = tlsDialer.DialContext(ctx, "tcp", addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("dial smtp %s: %w", addr, err)
	}

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	client, err := smtp.NewClient(conn, s.host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("create smtp client: %w", err)
	}
	defer func() { _ = client.Close() }()

	if !s.useTLS && (s.startTLS || s.requireTLS) {
		if ok, _ := client.Extension("STARTTLS"); ok {
			if err := client.StartTLS(tlsCfg); err != nil {
				return fmt.Errorf("smtp STARTTLS: %w", err)
			}
		} else if s.requireTLS {
			return errors.New("smtp server does not support required STARTTLS")
		}
	}

	if auth != nil {
		if ok, _ := client.Extension("AUTH"); ok {
			if err := client.Auth(auth); err != nil {
				return fmt.Errorf("smtp AUTH: %w", err)
			}
		}
	}

	if err := client.Mail(s.fromAddr); err != nil {
		return fmt.Errorf("smtp MAIL FROM: %w", err)
	}
	for _, rcpt := range s.toAddrs {
		if err := client.Rcpt(rcpt); err != nil {
			return fmt.Errorf("smtp RCPT TO %q: %w", rcpt, err)
		}
	}

	wc, err := client.Data()
	if err != nil {
		return fmt.Errorf("smtp DATA: %w", err)
	}
	if _, err := wc.Write(msg); err != nil {
		_ = wc.Close()
		return fmt.Errorf("smtp write body: %w", err)
	}
	if err := wc.Close(); err != nil {
		return fmt.Errorf("smtp close data: %w", err)
	}

	if err := client.Quit(); err != nil {
		return fmt.Errorf("smtp QUIT: %w", err)
	}
	return nil
}

func (s *SMTPSink) effectiveTLSConfig() *tls.Config {
	if s.tlsConfig != nil {
		cfg := s.tlsConfig.Clone()
		if cfg.ServerName == "" {
			cfg.ServerName = s.host
		}
		if cfg.MinVersion == 0 {
			cfg.MinVersion = tls.VersionTLS12
		}
		return cfg
	}
	return &tls.Config{
		ServerName: s.host,
		MinVersion: tls.VersionTLS12,
	}
}

func classifySMTPError(err error) error {
	var delErr *DeliveryError
	if errors.As(err, &delErr) {
		return err
	}
	var protoErr *textproto.Error
	if errors.As(err, &protoErr) {
		retryable := protoErr.Code < 500 || protoErr.Code >= 600
		return &DeliveryError{
			StatusCode: protoErr.Code,
			Retryable:  retryable,
			Err:        err,
		}
	}
	return &DeliveryError{Retryable: true, Err: err}
}

func validateNoHeaderInjection(field, value string) error {
	if strings.ContainsAny(value, "\r\n\x00") {
		return fmt.Errorf("%w: %s contains prohibited control character", ErrSMTPHeaderInjection, field)
	}
	return nil
}

func validateSMTPAddress(field, raw string) (headerVal string, bareAddr string, err error) {
	if err := validateNoHeaderInjection(field, raw); err != nil {
		return "", "", err
	}
	trimmed := strings.Trim(raw, " \t")
	if trimmed == "" {
		return "", "", fmt.Errorf("%w: %s address is required", ErrInvalidSMTPConfig, field)
	}
	parsed, err := mail.ParseAddress(trimmed)
	if err != nil {
		return "", "", fmt.Errorf("%w: invalid %s address %q: %v", ErrInvalidSMTPConfig, field, trimmed, err)
	}
	if err := validateNoHeaderInjection(field, parsed.Address); err != nil {
		return "", "", err
	}
	if strings.ContainsAny(parsed.Address, " \t") {
		return "", "", fmt.Errorf("%w: invalid whitespace in %s address %q", ErrInvalidSMTPConfig, field, parsed.Address)
	}
	return trimmed, parsed.Address, nil
}

func validateEventForSMTP(event AlertEvent) error {
	checks := [][2]string{
		{"event.id", event.ID},
		{"event.app_id", event.AppID},
		{"event.node_id", event.NodeID},
		{"event.condition", string(event.Condition)},
		{"event.severity", string(event.Severity)},
		{"event.deduplication_key", event.DeduplicationKey},
		{"event.summary", event.Summary},
		{"event.detail", event.Detail},
	}
	for _, c := range checks {
		if err := validateNoHeaderInjection(c[0], c[1]); err != nil {
			return err
		}
	}
	return nil
}

// --- MultiSink ---

// ChannelError records a delivery failure for a single named AlertSink inside a MultiSink.
type ChannelError struct {
	Channel string
	Err     error
}

// MultiSinkError aggregates failures from one or more channels in a MultiSink fan-out.
// Only failed channels are recorded so healthy channels remain isolated and Diagnostics/DLQ stay accurate.
type MultiSinkError struct {
	Failures []ChannelError
}

func (e *MultiSinkError) Error() string {
	if len(e.Failures) == 0 {
		return "multi-sink delivery failed"
	}
	names := make([]string, len(e.Failures))
	parts := make([]string, len(e.Failures))
	for i, f := range e.Failures {
		names[i] = f.Channel
		parts[i] = fmt.Sprintf("%s: %v", f.Channel, f.Err)
	}
	return fmt.Sprintf("multi-sink delivery failed for channels [%s]: %s", strings.Join(names, ", "), strings.Join(parts, "; "))
}

// FailedChannels returns the deterministic list of failed channel names.
func (e *MultiSinkError) FailedChannels() []string {
	out := make([]string, len(e.Failures))
	for i, f := range e.Failures {
		out[i] = f.Channel
	}
	return out
}

// Unwrap returns underlying channel errors, ordering retryable errors before permanent errors
// so Dispatcher retry logic retries whenever at least one failed channel is retryable.
func (e *MultiSinkError) Unwrap() []error {
	var retryable []error
	var permanent []error
	for _, f := range e.Failures {
		if f.Err == nil {
			continue
		}
		if isRetryable(f.Err) {
			retryable = append(retryable, f.Err)
		} else {
			permanent = append(permanent, f.Err)
		}
	}
	if len(retryable) > 0 && len(permanent) > 0 {
		var delErr *DeliveryError
		if !errors.As(retryable[0], &delErr) {
			retryable[0] = &DeliveryError{Retryable: true, Err: retryable[0]}
		}
	}
	return append(retryable, permanent...)
}

// MultiSink fans out an AlertEvent across multiple named AlertSinks with strict per-channel isolation.
type MultiSink struct {
	name  string
	sinks []AlertSink
}

// NewMultiSink creates a MultiSink fanning out to sinks.
func NewMultiSink(name string, sinks ...AlertSink) (*MultiSink, error) {
	if len(sinks) == 0 {
		return nil, ErrEmptyMultiSink
	}
	copied := make([]AlertSink, len(sinks))
	for i, s := range sinks {
		if s == nil {
			return nil, fmt.Errorf("%w: sink at index %d is nil", ErrNilSink, i)
		}
		copied[i] = s
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = "multi"
	}
	return &MultiSink{
		name:  name,
		sinks: copied,
	}, nil
}

// Name returns the logical name of the MultiSink.
func (m *MultiSink) Name() string {
	return m.name
}

// Sinks returns a defensive copy of the child AlertSinks.
func (m *MultiSink) Sinks() []AlertSink {
	out := make([]AlertSink, len(m.sinks))
	copy(out, m.sinks)
	return out
}

// Send concurrently fans out event to every configured AlertSink.
// A failing or panicking sink never prevents other channels from delivering.
// Returns *MultiSinkError listing only the channels that failed, or nil if all succeeded.
func (m *MultiSink) Send(ctx context.Context, event AlertEvent) error {
	errs := make([]error, len(m.sinks))
	var wg sync.WaitGroup
	wg.Add(len(m.sinks))

	for i, sink := range m.sinks {
		go func(idx int, s AlertSink) {
			defer wg.Done()
			defer func() {
				if r := recover(); r != nil {
					errs[idx] = &DeliveryError{
						Retryable: true,
						Err:       fmt.Errorf("sink panicked: %v", r),
					}
				}
			}()
			errs[idx] = s.Send(ctx, event)
		}(i, sink)
	}
	wg.Wait()

	var failures []ChannelError
	for i, err := range errs {
		if err != nil {
			chName := m.sinks[i].Name()
			if chName == "" {
				chName = fmt.Sprintf("sink-%d", i)
			}
			failures = append(failures, ChannelError{
				Channel: chName,
				Err:     err,
			})
		}
	}
	if len(failures) == 0 {
		return nil
	}
	return &MultiSinkError{Failures: failures}
}

func validateHTTPURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errors.New("url is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid http/https url %q", raw)
	}
	return nil
}

func truncateRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max])
}
