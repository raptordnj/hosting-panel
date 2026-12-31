package orchestrator

import (
	"context"
	"errors"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"syscall"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// BackoffPolicy configures exponential backoff with bounded jitter for transient retries.
type BackoffPolicy struct {
	InitialDelay time.Duration
	MaxDelay     time.Duration
	Multiplier   float64
	// JitterRatio bounds random jitter to [base*(1-JitterRatio), min(MaxDelay, base*(1+JitterRatio))].
	JitterRatio float64
	// RandFloat64 optionally overrides the RNG returning values in [0.0, 1.0).
	RandFloat64 func() float64
}

// DefaultBackoffPolicy returns safe production backoff defaults.
func DefaultBackoffPolicy() BackoffPolicy {
	return BackoffPolicy{
		InitialDelay: 100 * time.Millisecond,
		MaxDelay:     30 * time.Second,
		Multiplier:   2.0,
		JitterRatio:  0.25,
	}
}

func (p BackoffPolicy) withDefaults() BackoffPolicy {
	if p.InitialDelay <= 0 {
		p.InitialDelay = 100 * time.Millisecond
	}
	if p.MaxDelay <= 0 {
		p.MaxDelay = 30 * time.Second
	}
	if p.MaxDelay < p.InitialDelay {
		p.MaxDelay = p.InitialDelay
	}
	if p.Multiplier < 1.0 {
		p.Multiplier = 2.0
	}
	if p.JitterRatio < 0 {
		p.JitterRatio = 0
	}
	if p.JitterRatio > 1.0 {
		p.JitterRatio = 1.0
	}
	return p
}

// Delay computes the backoff duration for 1-based attempt using exponential growth
// capped at MaxDelay with symmetric bounded jitter.
func (p BackoffPolicy) Delay(attempt int) time.Duration {
	p = p.withDefaults()
	if attempt <= 0 {
		attempt = 1
	}

	exp := math.Pow(p.Multiplier, float64(attempt-1))
	baseFloat := float64(p.InitialDelay) * exp
	if math.IsInf(baseFloat, 0) || math.IsNaN(baseFloat) || baseFloat > float64(p.MaxDelay) {
		baseFloat = float64(p.MaxDelay)
	}

	if p.JitterRatio == 0 {
		return time.Duration(baseFloat)
	}

	rng := p.RandFloat64
	if rng == nil {
		rng = rand.Float64
	}
	u := rng()
	if u < 0 {
		u = 0
	}
	if u >= 1 {
		u = math.Nextafter(1.0, 0.0)
	}

	jitterSpan := baseFloat * p.JitterRatio
	jittered := baseFloat + (2*u-1)*jitterSpan
	if jittered < 0 {
		jittered = 0
	}
	if jittered > float64(p.MaxDelay) {
		jittered = float64(p.MaxDelay)
	}
	return time.Duration(jittered)
}

// Sleep waits for d or returns early if ctx is cancelled.
func Sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// ErrorClass categorizes errors for retry and circuit-breaker decisions.
type ErrorClass string

const (
	ErrorClassTransient    ErrorClass = "TRANSIENT"
	ErrorClassNonRetryable ErrorClass = "NON_RETRYABLE"
	ErrorClassCanceled     ErrorClass = "CANCELED"
)

type classifiedError struct {
	class ErrorClass
	err   error
}

func (e *classifiedError) Error() string { return e.err.Error() }
func (e *classifiedError) Unwrap() error { return e.err }

// MarkTransient explicitly marks err as retryable.
func MarkTransient(err error) error {
	if err == nil {
		return nil
	}
	return &classifiedError{class: ErrorClassTransient, err: err}
}

// MarkNonRetryable explicitly marks err as terminal / non-retryable.
func MarkNonRetryable(err error) error {
	if err == nil {
		return nil
	}
	return &classifiedError{class: ErrorClassNonRetryable, err: err}
}

// ClassifyError inspects err to distinguish transient network/RPC errors from
// non-retryable validation/schema/domain errors and context cancellations.
func ClassifyError(err error) ErrorClass {
	if err == nil {
		return ErrorClassNonRetryable
	}

	var ce *classifiedError
	if errors.As(err, &ce) {
		return ce.class
	}

	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return ErrorClassCanceled
	}

	if errors.Is(err, ErrValidation) ||
		errors.Is(err, ErrReleaseNotFound) ||
		errors.Is(err, ErrWorkflowNotFound) ||
		errors.Is(err, ErrLeaseConflict) ||
		errors.Is(err, ErrPanicRecovered) ||
		errors.Is(err, ErrCircuitOpen) ||
		errors.Is(err, ErrDuplicateIdempotencyKey) ||
		errors.Is(err, ErrWorkflowHandlerExists) ||
		errors.Is(err, ErrWorkflowHandlerNotFound) ||
		errors.Is(err, ErrWorkflowTimeout) ||
		errors.Is(err, ErrHookAborted) ||
		errors.Is(err, ErrHookTimeout) ||
		errors.Is(err, ErrHookFailClosed) {
		return ErrorClassNonRetryable
	}

	if errors.Is(err, ErrLockHeld) || errors.Is(err, io.ErrUnexpectedEOF) {
		return ErrorClassTransient
	}

	if st, ok := status.FromError(err); ok {
		switch st.Code() {
		case codes.Unavailable, codes.ResourceExhausted, codes.Aborted, codes.DeadlineExceeded:
			return ErrorClassTransient
		case codes.Canceled:
			return ErrorClassCanceled
		case codes.InvalidArgument,
			codes.FailedPrecondition,
			codes.PermissionDenied,
			codes.Unauthenticated,
			codes.NotFound,
			codes.AlreadyExists,
			codes.OutOfRange,
			codes.Unimplemented,
			codes.DataLoss:
			return ErrorClassNonRetryable
		}
	}

	var netErr net.Error
	if errors.As(err, &netErr) {
		if netErr.Timeout() {
			return ErrorClassTransient
		}
	}
	if errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ETIMEDOUT) ||
		errors.Is(err, syscall.EPIPE) {
		return ErrorClassTransient
	}

	return ErrorClassNonRetryable
}

// IsRetryable reports whether err is transient and safe to retry with backoff.
func IsRetryable(err error) bool {
	return ClassifyError(err) == ErrorClassTransient
}

// IsNodeInfrastructureFailure reports whether err represents a node/transport outage
// that should count toward tripping a node's circuit breaker (excluding caller validation errors).
func IsNodeInfrastructureFailure(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrLockHeld) || errors.Is(err, ErrCircuitOpen) {
		return false
	}
	return ClassifyError(err) == ErrorClassTransient
}
