package telemetry

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// canonicalRuleOrder defines the deterministic evaluation order of alert conditions.
var canonicalRuleOrder = []AlertCondition{
	ConditionCrashLoopBackoff,
	ConditionOOMKill,
	ConditionLivenessFailed,
	ConditionTLSExpiry,
	ConditionHTTP5xxSpike,
	ConditionDiskQuota,
	ConditionDriftDetected,
}

type activeAlertState struct {
	severity AlertSeverity
	firedAt  time.Time
}

// EvaluatorOption configures an Evaluator.
type EvaluatorOption func(*Evaluator)

// WithRules overrides one or more alert rules by condition.
func WithRules(rules []AlertRule) EvaluatorOption {
	return func(e *Evaluator) {
		for _, r := range rules {
			e.rules[r.Condition] = r
		}
	}
}

// WithEvaluatorClock injects a deterministic clock for alert timestamps and dedup windows.
func WithEvaluatorClock(now func() time.Time) EvaluatorOption {
	return func(e *Evaluator) {
		if now != nil {
			e.now = now
		}
	}
}

// WithDedupWindow sets an optional cooldown after which a continuously firing alert may re-emit.
// When zero (default), active alerts stay deduplicated until resolved or escalated in severity.
func WithDedupWindow(d time.Duration) EvaluatorOption {
	return func(e *Evaluator) {
		if d >= 0 {
			e.dedupWindow = d
		}
	}
}

// WithIDGenerator overrides the alert event ID generator.
func WithIDGenerator(fn func() string) EvaluatorOption {
	return func(e *Evaluator) {
		if fn != nil {
			e.nextID = fn
		}
	}
}

// Evaluator deterministically evaluates TelemetrySamples against configured AlertRules
// and emits deduplicated AlertEvents.
type Evaluator struct {
	rules       map[AlertCondition]AlertRule
	now         func() time.Time
	dedupWindow time.Duration
	nextID      func() string

	seq atomic.Uint64

	mu           sync.Mutex
	prevOOMKills map[string]uint64
	activeAlerts map[string]activeAlertState
}

// NewEvaluator constructs an Evaluator loaded with DefaultAlertRules.
func NewEvaluator(opts ...EvaluatorOption) *Evaluator {
	e := &Evaluator{
		rules:        make(map[AlertCondition]AlertRule, len(canonicalRuleOrder)),
		now:          func() time.Time { return time.Now().UTC() },
		prevOOMKills: make(map[string]uint64),
		activeAlerts: make(map[string]activeAlertState),
	}
	e.nextID = func() string {
		n := e.seq.Add(1)
		return fmt.Sprintf("alert-%d", n)
	}
	for _, r := range DefaultAlertRules() {
		e.rules[r.Condition] = r
	}
	for _, opt := range opts {
		if opt != nil {
			opt(e)
		}
	}
	return e
}

// Evaluate inspects sample against all enabled rules in canonical order and returns
// any newly fired or escalated AlertEvents. Repeated identical firing conditions are
// deduplicated until the condition resolves, escalates in severity, or passes DedupWindow.
func (e *Evaluator) Evaluate(sample TelemetrySample) []AlertEvent {
	e.mu.Lock()
	defer e.mu.Unlock()

	ts := sample.CollectedAt
	if ts.IsZero() {
		ts = e.now()
	}

	var events []AlertEvent

	for _, cond := range canonicalRuleOrder {
		rule, ok := e.rules[cond]
		if !ok || !rule.Enabled {
			continue
		}

		switch cond {
		case ConditionCrashLoopBackoff:
			triggered := sample.ProcessState == ProcessStateCrashLoopBackoff
			if evt, emit := e.evalLevelCondition(
				sample, rule, triggered, rule.Severity,
				float64(sample.RestartCount), rule.Threshold,
				fmt.Sprintf("application %s entered CRASH_LOOP_BACKOFF", sample.AppID),
				fmt.Sprintf("process state=%s restarts=%d", sample.ProcessState, sample.RestartCount),
				ts,
			); emit {
				events = append(events, evt)
			}

		case ConditionOOMKill:
			prev := e.prevOOMKills[sample.AppID]
			e.prevOOMKills[sample.AppID] = sample.OOMKillCount
			if sample.OOMKillCount > prev {
				delta := sample.OOMKillCount - prev
				dedupKey := dedupKeyFor(sample.AppID, ConditionOOMKill)
				events = append(events, AlertEvent{
					ID:               e.nextID(),
					AppID:            sample.AppID,
					NodeID:           sample.NodeID,
					Condition:        ConditionOOMKill,
					Severity:         rule.Severity,
					DeduplicationKey: dedupKey,
					Summary:          fmt.Sprintf("application %s experienced %d new cgroup OOM kill(s)", sample.AppID, delta),
					Detail:           fmt.Sprintf("oom_kill_count increased from %d to %d (memory=%d/%d)", prev, sample.OOMKillCount, sample.MemoryCurrentBytes, sample.MemoryMaxBytes),
					Value:            float64(delta),
					Threshold:        rule.Threshold,
					FiredAt:          ts,
				})
			}

		case ConditionLivenessFailed:
			threshold := int(rule.Threshold)
			if threshold <= 0 {
				threshold = 1
			}
			triggered := sample.ConsecutiveLivenessFailures >= threshold
			if evt, emit := e.evalLevelCondition(
				sample, rule, triggered, rule.Severity,
				float64(sample.ConsecutiveLivenessFailures), float64(threshold),
				fmt.Sprintf("application %s failed %d consecutive liveness probes", sample.AppID, sample.ConsecutiveLivenessFailures),
				fmt.Sprintf("consecutive_liveness_failures=%d threshold=%d", sample.ConsecutiveLivenessFailures, threshold),
				ts,
			); emit {
				events = append(events, evt)
			}

		case ConditionTLSExpiry:
			hasTLS := sample.TLSEnabled || sample.TLSDaysRemaining != 0
			triggered := hasTLS && sample.TLSDaysRemaining < rule.Threshold
			sev := rule.Severity
			if triggered && sample.TLSDaysRemaining <= rule.CriticalThreshold {
				sev = SeverityCritical
			}
			if evt, emit := e.evalLevelCondition(
				sample, rule, triggered, sev,
				sample.TLSDaysRemaining, rule.Threshold,
				fmt.Sprintf("TLS certificate for %s expires in %.1f days", sample.AppID, sample.TLSDaysRemaining),
				fmt.Sprintf("tls_days_remaining=%.2f warn_threshold=%.0f critical_threshold=%.0f", sample.TLSDaysRemaining, rule.Threshold, rule.CriticalThreshold),
				ts,
			); emit {
				events = append(events, evt)
			}

		case ConditionHTTP5xxSpike:
			triggered := sample.HTTP5xxRate > rule.Threshold
			if evt, emit := e.evalLevelCondition(
				sample, rule, triggered, rule.Severity,
				sample.HTTP5xxRate, rule.Threshold,
				fmt.Sprintf("application %s HTTP 5xx error rate spiked to %.2f%%", sample.AppID, sample.HTTP5xxRate),
				fmt.Sprintf("http_5xx_rate=%.2f%% threshold=%.2f%%", sample.HTTP5xxRate, rule.Threshold),
				ts,
			); emit {
				events = append(events, evt)
			}

		case ConditionDiskQuota:
			triggered := sample.DiskUsagePercent > rule.Threshold
			if evt, emit := e.evalLevelCondition(
				sample, rule, triggered, rule.Severity,
				sample.DiskUsagePercent, rule.Threshold,
				fmt.Sprintf("application %s disk quota usage reached %.1f%%", sample.AppID, sample.DiskUsagePercent),
				fmt.Sprintf("disk_usage_percent=%.2f%% threshold=%.2f%%", sample.DiskUsagePercent, rule.Threshold),
				ts,
			); emit {
				events = append(events, evt)
			}

		case ConditionDriftDetected:
			threshold := int(rule.Threshold)
			if threshold <= 0 {
				threshold = 1
			}
			triggered := sample.DriftCount >= threshold
			if evt, emit := e.evalLevelCondition(
				sample, rule, triggered, rule.Severity,
				float64(sample.DriftCount), float64(threshold),
				fmt.Sprintf("managed asset drift detected for %s (%d item(s))", sample.AppID, sample.DriftCount),
				fmt.Sprintf("drift_count=%d threshold=%d", sample.DriftCount, threshold),
				ts,
			); emit {
				events = append(events, evt)
			}
		}
	}

	return events
}

// ResetApp clears cached baseline and deduplication state for an application.
func (e *Evaluator) ResetApp(appID string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.prevOOMKills, appID)
	for _, cond := range canonicalRuleOrder {
		delete(e.activeAlerts, dedupKeyFor(appID, cond))
	}
}

func (e *Evaluator) evalLevelCondition(
	sample TelemetrySample,
	rule AlertRule,
	triggered bool,
	severity AlertSeverity,
	value, threshold float64,
	summary, detail string,
	ts time.Time,
) (AlertEvent, bool) {
	dedupKey := dedupKeyFor(sample.AppID, rule.Condition)
	if !triggered {
		delete(e.activeAlerts, dedupKey)
		return AlertEvent{}, false
	}

	if prev, active := e.activeAlerts[dedupKey]; active {
		escalated := severity.rank() > prev.severity.rank()
		cooldownExpired := e.dedupWindow > 0 && ts.Sub(prev.firedAt) >= e.dedupWindow
		if !escalated && !cooldownExpired {
			return AlertEvent{}, false
		}
	}

	e.activeAlerts[dedupKey] = activeAlertState{
		severity: severity,
		firedAt:  ts,
	}

	return AlertEvent{
		ID:               e.nextID(),
		AppID:            sample.AppID,
		NodeID:           sample.NodeID,
		Condition:        rule.Condition,
		Severity:         severity,
		DeduplicationKey: dedupKey,
		Summary:          summary,
		Detail:           detail,
		Value:            value,
		Threshold:        threshold,
		FiredAt:          ts,
	}, true
}

func dedupKeyFor(appID string, cond AlertCondition) string {
	return fmt.Sprintf("%s:%s", appID, cond)
}
