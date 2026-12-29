package telemetry

import (
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"time"
)

var (
	// ErrInvalidProbeSpec indicates a malformed or incomplete probe specification.
	ErrInvalidProbeSpec = errors.New("telemetry: invalid probe specification")
	// ErrNilAgentProber indicates a command probe was executed without an AgentProber configured.
	ErrNilAgentProber = errors.New("telemetry: agent prober is not configured")
	// ErrInvalidWebhookConfig indicates an invalid webhook sink configuration.
	ErrInvalidWebhookConfig = errors.New("telemetry: invalid webhook configuration")
	// ErrNilSink indicates a dispatcher was constructed with a nil AlertSink.
	ErrNilSink = errors.New("telemetry: alert sink must not be nil")
	// ErrDispatcherClosed indicates Enqueue was called after the dispatcher closed.
	ErrDispatcherClosed = errors.New("telemetry: dispatcher is closed")
)

// ProbeType identifies the transport/mechanism used by a health probe.
type ProbeType string

const (
	ProbeTypeHTTP    ProbeType = "http"
	ProbeTypeTCP     ProbeType = "tcp"
	ProbeTypeCommand ProbeType = "command"
)

// ProbeKind identifies whether a probe gates cutover readiness or monitors ongoing liveness.
type ProbeKind string

const (
	ProbeKindReadiness ProbeKind = "readiness"
	ProbeKindLiveness  ProbeKind = "liveness"
)

// ProbeSpec is an immutable specification for an HTTP, TCP, or Command health probe.
// Slice and map fields are unexported and defensively copied on construction and access.
type ProbeSpec struct {
	ID                    string
	AppID                 string
	Kind                  ProbeKind
	Type                  ProbeType
	URL                   string
	Host                  string
	Port                  int
	ExpectedStatusCode    int
	ExpectedBodySubstring string
	Timeout               time.Duration
	FailureThreshold      int

	command []string
	headers map[string]string
}

// NewHTTPProbeSpec creates an immutable HTTP GET probe specification.
func NewHTTPProbeSpec(
	id, appID string,
	kind ProbeKind,
	rawURL string,
	expectedStatusCode int,
	expectedBodySubstring string,
	timeout time.Duration,
	headers map[string]string,
) (ProbeSpec, error) {
	spec := ProbeSpec{
		ID:                    id,
		AppID:                 appID,
		Kind:                  kind,
		Type:                  ProbeTypeHTTP,
		URL:                   rawURL,
		ExpectedStatusCode:    expectedStatusCode,
		ExpectedBodySubstring: expectedBodySubstring,
		Timeout:               timeout,
		FailureThreshold:      3,
		headers:               cloneStringMap(headers),
	}
	if err := spec.Validate(); err != nil {
		return ProbeSpec{}, err
	}
	return spec, nil
}

// NewTCPProbeSpec creates an immutable TCP dial probe specification.
func NewTCPProbeSpec(
	id, appID string,
	kind ProbeKind,
	host string,
	port int,
	timeout time.Duration,
) (ProbeSpec, error) {
	spec := ProbeSpec{
		ID:               id,
		AppID:            appID,
		Kind:             kind,
		Type:             ProbeTypeTCP,
		Host:             host,
		Port:             port,
		Timeout:          timeout,
		FailureThreshold: 3,
	}
	if err := spec.Validate(); err != nil {
		return ProbeSpec{}, err
	}
	return spec, nil
}

// NewCommandProbeSpec creates an immutable argv command probe specification delegated to a Node Agent.
func NewCommandProbeSpec(
	id, appID string,
	kind ProbeKind,
	command []string,
	timeout time.Duration,
) (ProbeSpec, error) {
	spec := ProbeSpec{
		ID:               id,
		AppID:            appID,
		Kind:             kind,
		Type:             ProbeTypeCommand,
		Timeout:          timeout,
		FailureThreshold: 3,
		command:          slices.Clone(command),
	}
	if err := spec.Validate(); err != nil {
		return ProbeSpec{}, err
	}
	return spec, nil
}

// Command returns a defensive copy of the probe argv slice.
func (s ProbeSpec) Command() []string {
	return slices.Clone(s.command)
}

// Headers returns a defensive copy of the HTTP request headers map.
func (s ProbeSpec) Headers() map[string]string {
	return cloneStringMap(s.headers)
}

// TrackingKey returns a stable key for consecutive-failure tracking.
func (s ProbeSpec) TrackingKey() string {
	if s.ID != "" {
		return s.ID
	}
	return fmt.Sprintf("%s:%s:%s", s.AppID, s.Kind, s.Type)
}

// Validate verifies that the ProbeSpec is well-formed for its ProbeType.
func (s ProbeSpec) Validate() error {
	if s.AppID == "" {
		return fmt.Errorf("%w: app_id is required", ErrInvalidProbeSpec)
	}
	if s.Kind != ProbeKindReadiness && s.Kind != ProbeKindLiveness {
		return fmt.Errorf("%w: unsupported probe kind %q", ErrInvalidProbeSpec, s.Kind)
	}
	if s.Timeout < 0 {
		return fmt.Errorf("%w: timeout must not be negative", ErrInvalidProbeSpec)
	}

	switch s.Type {
	case ProbeTypeHTTP:
		if s.URL == "" {
			return fmt.Errorf("%w: http probe requires url", ErrInvalidProbeSpec)
		}
		u, err := url.Parse(s.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("%w: invalid http probe url %q", ErrInvalidProbeSpec, s.URL)
		}
		if s.ExpectedStatusCode < 0 || s.ExpectedStatusCode > 599 {
			return fmt.Errorf("%w: invalid expected status code %d", ErrInvalidProbeSpec, s.ExpectedStatusCode)
		}
	case ProbeTypeTCP:
		if s.Host == "" {
			return fmt.Errorf("%w: tcp probe requires host", ErrInvalidProbeSpec)
		}
		if s.Port <= 0 || s.Port > 65535 {
			return fmt.Errorf("%w: invalid tcp port %d", ErrInvalidProbeSpec, s.Port)
		}
	case ProbeTypeCommand:
		if len(s.command) == 0 || s.command[0] == "" {
			return fmt.Errorf("%w: command probe requires non-empty argv", ErrInvalidProbeSpec)
		}
	default:
		return fmt.Errorf("%w: unsupported probe type %q", ErrInvalidProbeSpec, s.Type)
	}
	return nil
}

// ProbeResult captures the immutable outcome of a single health probe execution.
type ProbeResult struct {
	ProbeID             string        `json:"probe_id"`
	AppID               string        `json:"app_id"`
	Kind                ProbeKind     `json:"kind"`
	Type                ProbeType     `json:"type"`
	Healthy             bool          `json:"healthy"`
	StatusCode          int           `json:"status_code,omitempty"`
	Latency             time.Duration `json:"latency_ns"`
	Message             string        `json:"message,omitempty"`
	Err                 string        `json:"error,omitempty"`
	ConsecutiveFailures int           `json:"consecutive_failures"`
	CheckedAt           time.Time     `json:"checked_at"`
}

// ProcessState represents the observed systemd supervision state of an application.
type ProcessState string

const (
	ProcessStateActive           ProcessState = "ACTIVE"
	ProcessStateInactive         ProcessState = "INACTIVE"
	ProcessStateFailed           ProcessState = "FAILED"
	ProcessStateCrashLoopBackoff ProcessState = "CRASH_LOOP_BACKOFF"
)

// TelemetrySample is an immutable point-in-time operational snapshot for an application.
type TelemetrySample struct {
	AppID                       string       `json:"app_id"`
	NodeID                      string       `json:"node_id"`
	ProcessState                ProcessState `json:"process_state"`
	RestartCount                int          `json:"restart_count"`
	CPUUsageUsec                uint64       `json:"cpu_usage_usec"`
	MemoryCurrentBytes          uint64       `json:"memory_current_bytes"`
	MemoryMaxBytes              uint64       `json:"memory_max_bytes"`
	OOMKillCount                uint64       `json:"oom_kill_count"`
	ConsecutiveLivenessFailures int          `json:"consecutive_liveness_failures"`
	HTTP5xxRate                 float64      `json:"http_5xx_rate"`      // percentage in [0, 100]
	TLSEnabled                  bool         `json:"tls_enabled"`        // true when app has managed TLS certificate
	TLSDaysRemaining            float64      `json:"tls_days_remaining"` // negative or 0 indicates expired cert
	DiskUsagePercent            float64      `json:"disk_usage_percent"` // percentage in [0, 100]
	DriftCount                  int          `json:"drift_count"`        // number of drifted managed assets
	CollectedAt                 time.Time    `json:"collected_at"`
}

// AlertSeverity classifies the urgency of a fired AlertEvent.
type AlertSeverity string

const (
	SeverityInfo     AlertSeverity = "info"
	SeverityWarning  AlertSeverity = "warning"
	SeverityCritical AlertSeverity = "critical"
)

func (s AlertSeverity) rank() int {
	switch s {
	case SeverityInfo:
		return 1
	case SeverityWarning:
		return 2
	case SeverityCritical:
		return 3
	default:
		return 0
	}
}

// AlertCondition identifies one of the deterministic alert conditions evaluated over telemetry samples.
type AlertCondition string

const (
	ConditionCrashLoopBackoff AlertCondition = "CRASH_LOOP_BACKOFF"
	ConditionOOMKill          AlertCondition = "OOM_KILL"
	ConditionLivenessFailed   AlertCondition = "LIVENESS_PROBE_FAILED"
	ConditionTLSExpiry        AlertCondition = "TLS_CERT_EXPIRY"
	ConditionHTTP5xxSpike     AlertCondition = "HTTP_5XX_SPIKE"
	ConditionDiskQuota        AlertCondition = "DISK_QUOTA_HIGH"
	ConditionDriftDetected    AlertCondition = "DRIFT_DETECTED"
)

// AlertRule configures thresholds and severity for a single AlertCondition.
type AlertRule struct {
	Condition         AlertCondition `json:"condition"`
	Enabled           bool           `json:"enabled"`
	Threshold         float64        `json:"threshold"`
	CriticalThreshold float64        `json:"critical_threshold,omitempty"`
	Severity          AlertSeverity  `json:"severity"`
	Description       string         `json:"description"`
}

// DefaultAlertRules returns the standard 7 alert rules defined in §9.2 of the architecture spec.
func DefaultAlertRules() []AlertRule {
	return []AlertRule{
		{
			Condition:   ConditionCrashLoopBackoff,
			Enabled:     true,
			Threshold:   1,
			Severity:    SeverityCritical,
			Description: "Application process entered CRASH_LOOP_BACKOFF after exceeding StartLimitBurst",
		},
		{
			Condition:   ConditionOOMKill,
			Enabled:     true,
			Threshold:   1,
			Severity:    SeverityCritical,
			Description: "Cgroup memory.events recorded new OOM kill(s)",
		},
		{
			Condition:   ConditionLivenessFailed,
			Enabled:     true,
			Threshold:   3,
			Severity:    SeverityCritical,
			Description: "Consecutive liveness probe failures reached threshold",
		},
		{
			Condition:         ConditionTLSExpiry,
			Enabled:           true,
			Threshold:         14,
			CriticalThreshold: 3,
			Severity:          SeverityWarning,
			Description:       "TLS certificate expires in fewer than 14 days (critical <= 3 days)",
		},
		{
			Condition:   ConditionHTTP5xxSpike,
			Enabled:     true,
			Threshold:   5.0,
			Severity:    SeverityWarning,
			Description: "HTTP 5xx error rate exceeded threshold percentage",
		},
		{
			Condition:   ConditionDiskQuota,
			Enabled:     true,
			Threshold:   85.0,
			Severity:    SeverityWarning,
			Description: "Disk quota usage exceeded 85%",
		},
		{
			Condition:   ConditionDriftDetected,
			Enabled:     true,
			Threshold:   1,
			Severity:    SeverityWarning,
			Description: "Managed host asset configuration drift detected",
		},
	}
}

// AlertEvent is an immutable, JSON-serializable structured alert emitted by the Evaluator.
type AlertEvent struct {
	ID               string         `json:"id"`
	AppID            string         `json:"app_id"`
	NodeID           string         `json:"node_id,omitempty"`
	Condition        AlertCondition `json:"condition"`
	Severity         AlertSeverity  `json:"severity"`
	DeduplicationKey string         `json:"deduplication_key"`
	Summary          string         `json:"summary"`
	Detail           string         `json:"detail,omitempty"`
	Value            float64        `json:"value,omitempty"`
	Threshold        float64        `json:"threshold,omitempty"`
	FiredAt          time.Time      `json:"fired_at"`
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	maps.Copy(out, in)
	return out
}
