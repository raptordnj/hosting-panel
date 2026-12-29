package repo

import (
	"context"
	"errors"
	"strings"

	"github.com/hosting-panel/hosting-panel/internal/modules/workflows"
	"github.com/hosting-panel/hosting-panel/internal/platform/queue"
)

var _ workflows.WorkflowEnqueuer = (*StreamEnqueuer)(nil)

// StreamEnqueuer adapts platform/queue.DurableQueue (*queue.RedisStreamQueue) to
// workflows.WorkflowEnqueuer, publishing durable workflow envelopes onto panel:workflows:v1.
type StreamEnqueuer struct {
	queue         queue.DurableQueue
	defaultStream string
}

// NewStreamEnqueuer constructs a WorkflowEnqueuer backed by a durable Valkey Streams queue.
func NewStreamEnqueuer(q queue.DurableQueue) *StreamEnqueuer {
	return &StreamEnqueuer{
		queue:         q,
		defaultStream: workflows.WorkflowStreamName,
	}
}

// Enqueue appends payload onto stream (defaulting to panel:workflows:v1) via XADD.
func (e *StreamEnqueuer) Enqueue(ctx context.Context, stream string, payload []byte) (string, error) {
	if e == nil || e.queue == nil {
		return "", errors.New("workflows/repo: stream queue is nil")
	}
	target := strings.TrimSpace(stream)
	if target == "" {
		target = e.defaultStream
	}
	if target == "" {
		target = workflows.WorkflowStreamName
	}
	return e.queue.Enqueue(ctx, target, payload)
}
