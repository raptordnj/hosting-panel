package queue

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	// PolicyAllKeysLRU is the required maxmemory-policy for the ephemeral Cache Valkey instance.
	PolicyAllKeysLRU = "allkeys-lru"
	// PolicyNoEviction is the required maxmemory-policy for the durable Queue/Lock Valkey instance.
	PolicyNoEviction = "noeviction"
)

// VerifyValkeyPolicy executes CONFIG GET maxmemory-policy and fails fast when the
// connected Valkey/Redis server does not match expectedPolicy.
func VerifyValkeyPolicy(ctx context.Context, client *redis.Client, expectedPolicy string) error {
	if client == nil {
		return errors.New("queue: redis client is nil")
	}
	expected := strings.ToLower(strings.TrimSpace(expectedPolicy))
	if expected == "" {
		return errors.New("queue: expectedPolicy must not be empty")
	}

	res, err := client.ConfigGet(ctx, "maxmemory-policy").Result()
	if err != nil {
		return fmt.Errorf("queue: CONFIG GET maxmemory-policy failed: %w", err)
	}

	var actual string
	for k, v := range res {
		if strings.EqualFold(k, "maxmemory-policy") {
			actual = strings.ToLower(strings.TrimSpace(v))
			break
		}
	}
	if actual == "" {
		return fmt.Errorf("queue: maxmemory-policy not returned by server (want %q)", expected)
	}
	if actual != expected {
		return fmt.Errorf("queue: valkey maxmemory-policy mismatch: got %q, want %q", actual, expected)
	}
	return nil
}

// Message represents a durable stream entry delivered by Valkey Streams.
type Message struct {
	ID      string
	Stream  string
	Payload []byte
	Fields  map[string]string
}

// ConsumeConfig configures the blocking stream consumer loop.
type ConsumeConfig struct {
	Stream    string
	Group     string
	Consumer  string
	BatchSize int64
	Block     time.Duration
}

// DurableQueue provides durable Valkey Streams consumer-group operations and DLQ routing.
type DurableQueue interface {
	Enqueue(ctx context.Context, stream string, payload []byte) (string, error)
	EnsureGroup(ctx context.Context, stream, group string) error
	ReadGroup(ctx context.Context, stream, group, consumer string, count int64, block time.Duration) ([]Message, error)
	Ack(ctx context.Context, stream, group string, ids ...string) error
	AutoClaim(ctx context.Context, stream, group, consumer string, minIdle time.Duration, count int64) ([]Message, error)
	MoveToDLQ(ctx context.Context, dlqStream string, msgID string, payload []byte, reason string) (string, error)
	Consume(ctx context.Context, cfg ConsumeConfig, handler func(context.Context, Message) error) error
}

// RedisStreamQueue implements DurableQueue over durable AOF Valkey Streams.
type RedisStreamQueue struct {
	client *redis.Client
}

// NewRedisStreamQueue constructs a DurableQueue backed by a durable Valkey client.
func NewRedisStreamQueue(client *redis.Client) *RedisStreamQueue {
	return &RedisStreamQueue{client: client}
}

// Enqueue appends payload to stream via XADD and returns the generated stream message ID.
func (q *RedisStreamQueue) Enqueue(ctx context.Context, stream string, payload []byte) (string, error) {
	if q.client == nil {
		return "", errors.New("queue: redis client is nil")
	}
	if stream == "" {
		return "", errors.New("queue: stream must not be empty")
	}

	id, err := q.client.XAdd(ctx, &redis.XAddArgs{
		Stream: stream,
		Values: map[string]any{
			"payload": payload,
		},
	}).Result()
	if err != nil {
		return "", fmt.Errorf("queue: XADD %q: %w", stream, err)
	}
	return id, nil
}

// EnsureGroup idempotently creates consumer group on stream via XGROUP CREATE ... MKSTREAM.
func (q *RedisStreamQueue) EnsureGroup(ctx context.Context, stream, group string) error {
	if q.client == nil {
		return errors.New("queue: redis client is nil")
	}
	if stream == "" || group == "" {
		return errors.New("queue: stream and group must not be empty")
	}

	err := q.client.XGroupCreateMkStream(ctx, stream, group, "0").Err()
	if err != nil && !strings.Contains(err.Error(), "BUSYGROUP") {
		return fmt.Errorf("queue: XGROUP CREATE %q/%q: %w", stream, group, err)
	}
	return nil
}

// ReadGroup reads new messages for consumer in group via XREADGROUP.
func (q *RedisStreamQueue) ReadGroup(
	ctx context.Context,
	stream, group, consumer string,
	count int64,
	block time.Duration,
) ([]Message, error) {
	if q.client == nil {
		return nil, errors.New("queue: redis client is nil")
	}
	if count <= 0 {
		count = 1
	}

	streams, err := q.client.XReadGroup(ctx, &redis.XReadGroupArgs{
		Group:    group,
		Consumer: consumer,
		Streams:  []string{stream, ">"},
		Count:    count,
		Block:    block,
	}).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, nil
		}
		return nil, fmt.Errorf("queue: XREADGROUP %q/%q: %w", stream, group, err)
	}

	var out []Message
	for _, s := range streams {
		for _, xm := range s.Messages {
			out = append(out, toMessage(s.Stream, xm))
		}
	}
	return out, nil
}

// Ack acknowledges processed stream message IDs via XACK.
func (q *RedisStreamQueue) Ack(ctx context.Context, stream, group string, ids ...string) error {
	if q.client == nil {
		return errors.New("queue: redis client is nil")
	}
	if len(ids) == 0 {
		return nil
	}
	if err := q.client.XAck(ctx, stream, group, ids...).Err(); err != nil {
		return fmt.Errorf("queue: XACK %q/%q: %w", stream, group, err)
	}
	return nil
}

// AutoClaim reclaims orphaned pending messages idle longer than minIdle via XAUTOCLAIM.
func (q *RedisStreamQueue) AutoClaim(
	ctx context.Context,
	stream, group, consumer string,
	minIdle time.Duration,
	count int64,
) ([]Message, error) {
	if q.client == nil {
		return nil, errors.New("queue: redis client is nil")
	}
	if count <= 0 {
		count = 10
	}

	xmsgs, _, err := q.client.XAutoClaim(ctx, &redis.XAutoClaimArgs{
		Stream:   stream,
		Group:    group,
		Consumer: consumer,
		MinIdle:  minIdle,
		Start:    "0-0",
		Count:    count,
	}).Result()
	if err != nil {
		return nil, fmt.Errorf("queue: XAUTOCLAIM %q/%q: %w", stream, group, err)
	}

	out := make([]Message, 0, len(xmsgs))
	for _, xm := range xmsgs {
		out = append(out, toMessage(stream, xm))
	}
	return out, nil
}

// MoveToDLQ records a failed/poison message into dlqStream with its original ID and failure reason.
func (q *RedisStreamQueue) MoveToDLQ(
	ctx context.Context,
	dlqStream string,
	msgID string,
	payload []byte,
	reason string,
) (string, error) {
	if q.client == nil {
		return "", errors.New("queue: redis client is nil")
	}
	if dlqStream == "" {
		return "", errors.New("queue: dlqStream must not be empty")
	}

	id, err := q.client.XAdd(ctx, &redis.XAddArgs{
		Stream: dlqStream,
		Values: map[string]any{
			"original_msg_id":  msgID,
			"payload":          payload,
			"reason":           reason,
			"dead_lettered_at": time.Now().UTC().Format(time.RFC3339Nano),
		},
	}).Result()
	if err != nil {
		return "", fmt.Errorf("queue: XADD DLQ %q: %w", dlqStream, err)
	}
	return id, nil
}

// Consume ensures the consumer group exists and continuously reads and dispatches
// messages to handler until ctx is cancelled, acknowledging messages whose handler returns nil.
func (q *RedisStreamQueue) Consume(
	ctx context.Context,
	cfg ConsumeConfig,
	handler func(context.Context, Message) error,
) error {
	if handler == nil {
		return errors.New("queue: consume handler must not be nil")
	}
	if err := q.EnsureGroup(ctx, cfg.Stream, cfg.Group); err != nil {
		return err
	}

	batchSize := cfg.BatchSize
	if batchSize <= 0 {
		batchSize = 10
	}
	block := cfg.Block
	if block <= 0 {
		block = time.Second
	}

	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		msgs, err := q.ReadGroup(ctx, cfg.Stream, cfg.Group, cfg.Consumer, batchSize, block)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}

		for _, msg := range msgs {
			if err := handler(ctx, msg); err == nil {
				if ackErr := q.Ack(ctx, cfg.Stream, cfg.Group, msg.ID); ackErr != nil {
					return ackErr
				}
			}
		}
	}
}

func toMessage(stream string, xm redis.XMessage) Message {
	fields := make(map[string]string, len(xm.Values))
	var payload []byte
	for k, v := range xm.Values {
		var str string
		switch typed := v.(type) {
		case string:
			str = typed
		case []byte:
			str = string(typed)
		default:
			str = fmt.Sprint(typed)
		}
		fields[k] = str
		if k == "payload" {
			payload = []byte(str)
		}
	}
	return Message{
		ID:      xm.ID,
		Stream:  stream,
		Payload: payload,
		Fields:  fields,
	}
}
