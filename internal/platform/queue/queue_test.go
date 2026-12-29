package queue_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/platform/queue"
	"github.com/redis/go-redis/v9"
)

func startEphemeralValkey(t *testing.T, policy string, appendOnly bool) *redis.Client {
	t.Helper()

	bin, err := exec.LookPath("valkey-server")
	if err != nil {
		t.Fatalf("valkey-server is required for queue tests: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	aof := "no"
	if appendOnly {
		aof = "yes"
	}

	args := []string{
		"--bind", "127.0.0.1",
		"--port", strconv.Itoa(port),
		"--maxmemory-policy", policy,
		"--appendonly", aof,
		"--dir", t.TempDir(),
		"--loglevel", "warning",
	}
	if !appendOnly {
		args = append(args, "--save", "")
	}

	cmd := exec.Command(bin, args...)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start valkey-server: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	client := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { _ = client.Close() })

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		err := client.Ping(ctx).Err()
		cancel()
		if err == nil {
			return client
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("valkey-server (%s) did not become ready in time", addr)
	return nil
}

func TestVerifyValkeyPolicyRejectsWrongEvictionPolicy(t *testing.T) {
	ctx := context.Background()
	durableClient := startEphemeralValkey(t, "noeviction", true)
	cacheClient := startEphemeralValkey(t, "allkeys-lru", false)

	if err := queue.VerifyValkeyPolicy(ctx, durableClient, queue.PolicyNoEviction); err != nil {
		t.Fatalf("expected durable Valkey to pass noeviction check: %v", err)
	}
	if err := queue.VerifyValkeyPolicy(ctx, cacheClient, queue.PolicyAllKeysLRU); err != nil {
		t.Fatalf("expected cache Valkey to pass allkeys-lru check: %v", err)
	}

	if err := queue.VerifyValkeyPolicy(ctx, cacheClient, queue.PolicyNoEviction); err == nil {
		t.Fatalf("expected error when queue client points to allkeys-lru server")
	}
	if err := queue.VerifyValkeyPolicy(ctx, durableClient, queue.PolicyAllKeysLRU); err == nil {
		t.Fatalf("expected error when cache client points to noeviction server")
	}
}

func TestDistributedLockerMutualExclusionAndTokenRelease(t *testing.T) {
	ctx := context.Background()
	client := startEphemeralValkey(t, "noeviction", true)
	locker := queue.NewRedisLocker(client)

	lease1, err := locker.Acquire(ctx, "lock:app:app_1", 250*time.Millisecond)
	if err != nil {
		t.Fatalf("first Acquire failed: %v", err)
	}

	// Second concurrent acquire must fail with ErrLockHeld.
	if _, err := locker.Acquire(ctx, "lock:app:app_1", 250*time.Millisecond); !errors.Is(err, queue.ErrLockHeld) {
		t.Fatalf("expected ErrLockHeld on contended lock, got %v", err)
	}

	// Extend succeeds for active holder.
	if err := lease1.Extend(ctx, 200*time.Millisecond); err != nil {
		t.Fatalf("Extend failed: %v", err)
	}

	// Wait for lease1 to expire naturally, then acquire lease2.
	time.Sleep(260 * time.Millisecond)

	lease2, err := locker.Acquire(ctx, "lock:app:app_1", 5*time.Second)
	if err != nil {
		t.Fatalf("second Acquire after expiry failed: %v", err)
	}

	// Expired lease1 MUST NOT unlock or extend lease2's lock (Lua token check).
	if err := lease1.Release(ctx); !errors.Is(err, queue.ErrLockNotOwned) {
		t.Fatalf("expected ErrLockNotOwned when releasing expired lease1, got %v", err)
	}
	if err := lease1.Extend(ctx, 5*time.Second); !errors.Is(err, queue.ErrLockNotOwned) {
		t.Fatalf("expected ErrLockNotOwned when extending expired lease1, got %v", err)
	}

	// Lock must still be held by lease2.
	if _, err := locker.Acquire(ctx, "lock:app:app_1", 5*time.Second); !errors.Is(err, queue.ErrLockHeld) {
		t.Fatalf("expected lock to remain held by lease2, got %v", err)
	}

	// Valid release of lease2 frees the lock immediately.
	if err := lease2.Release(ctx); err != nil {
		t.Fatalf("lease2 Release failed: %v", err)
	}
	lease3, err := locker.Acquire(ctx, "lock:app:app_1", 5*time.Second)
	if err != nil {
		t.Fatalf("third Acquire after release failed: %v", err)
	}
	_ = lease3.Release(ctx)
}

func TestDurableQueueStreamsGroupAutoClaimAndDLQ(t *testing.T) {
	ctx := context.Background()
	client := startEphemeralValkey(t, "noeviction", true)
	q := queue.NewRedisStreamQueue(client)

	const (
		stream    = "panel:workflows:v1"
		dlqStream = "panel:workflows:dlq:v1"
		group     = "orchestrator"
	)

	// EnsureGroup must be idempotent.
	if err := q.EnsureGroup(ctx, stream, group); err != nil {
		t.Fatalf("first EnsureGroup failed: %v", err)
	}
	if err := q.EnsureGroup(ctx, stream, group); err != nil {
		t.Fatalf("second EnsureGroup failed: %v", err)
	}

	// Enqueue two messages.
	id1, err := q.Enqueue(ctx, stream, []byte(`{"workflow_id":"wf-1"}`))
	if err != nil || id1 == "" {
		t.Fatalf("Enqueue 1 failed: id=%q err=%v", id1, err)
	}
	id2, err := q.Enqueue(ctx, stream, []byte(`{"workflow_id":"wf-2"}`))
	if err != nil || id2 == "" {
		t.Fatalf("Enqueue 2 failed: id=%q err=%v", id2, err)
	}

	// Consumer 1 reads both messages, acks msg 1, and "crashes" before acking msg 2.
	msgs, err := q.ReadGroup(ctx, stream, group, "worker-1", 10, 500*time.Millisecond)
	if err != nil {
		t.Fatalf("ReadGroup failed: %v", err)
	}
	if len(msgs) != 2 {
		t.Fatalf("expected 2 messages, got %d", len(msgs))
	}
	if string(msgs[0].Payload) != `{"workflow_id":"wf-1"}` || string(msgs[1].Payload) != `{"workflow_id":"wf-2"}` {
		t.Fatalf("unexpected payloads: %q, %q", msgs[0].Payload, msgs[1].Payload)
	}

	if err := q.Ack(ctx, stream, group, msgs[0].ID); err != nil {
		t.Fatalf("Ack msg 1 failed: %v", err)
	}

	// Wait briefly so msg 2 exceeds minIdle, then worker-2 reclaims it via XAUTOCLAIM.
	time.Sleep(80 * time.Millisecond)
	reclaimed, err := q.AutoClaim(ctx, stream, group, "worker-2", 40*time.Millisecond, 10)
	if err != nil {
		t.Fatalf("AutoClaim failed: %v", err)
	}
	if len(reclaimed) != 1 || reclaimed[0].ID != id2 {
		t.Fatalf("expected to reclaim orphaned msg %q, got %+v", id2, reclaimed)
	}

	// Move reclaimed poison message to DLQ and ack it on the source stream.
	dlqID, err := q.MoveToDLQ(ctx, dlqStream, reclaimed[0].ID, reclaimed[0].Payload, "max attempts exceeded")
	if err != nil || dlqID == "" {
		t.Fatalf("MoveToDLQ failed: id=%q err=%v", dlqID, err)
	}
	if err := q.Ack(ctx, stream, group, reclaimed[0].ID); err != nil {
		t.Fatalf("Ack msg 2 failed: %v", err)
	}

	// Verify DLQ stream contains the dead-lettered entry with metadata.
	dlqEntries, err := client.XRange(ctx, dlqStream, "-", "+").Result()
	if err != nil {
		t.Fatalf("XRange DLQ failed: %v", err)
	}
	if len(dlqEntries) != 1 {
		t.Fatalf("expected 1 DLQ entry, got %d", len(dlqEntries))
	}
	if dlqEntries[0].Values["original_msg_id"] != id2 {
		t.Fatalf("expected original_msg_id=%q, got %v", id2, dlqEntries[0].Values["original_msg_id"])
	}
	if dlqEntries[0].Values["reason"] != "max attempts exceeded" {
		t.Fatalf("unexpected DLQ reason: %v", dlqEntries[0].Values["reason"])
	}
	if dlqEntries[0].Values["payload"] != `{"workflow_id":"wf-2"}` {
		t.Fatalf("unexpected DLQ payload: %v", dlqEntries[0].Values["payload"])
	}

	// Confirm 0 pending messages remain in consumer group.
	pending, err := client.XPending(ctx, stream, group).Result()
	if err != nil {
		t.Fatalf("XPending failed: %v", err)
	}
	if pending.Count != 0 {
		t.Fatalf("expected 0 pending messages after DLQ + Ack, got %d", pending.Count)
	}

	// Verify Consume loop processes, acknowledges, and shuts down cleanly on cancel.
	consumeCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	gotPayload := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- q.Consume(consumeCtx, queue.ConsumeConfig{
			Stream:    "panel:alerts:v1",
			Group:     "telemetry",
			Consumer:  "dispatcher-1",
			BatchSize: 5,
			Block:     50 * time.Millisecond,
		}, func(_ context.Context, msg queue.Message) error {
			gotPayload <- string(msg.Payload)
			return nil
		})
	}()

	if _, err := q.Enqueue(ctx, "panel:alerts:v1", []byte(`{"alert":"oom"}`)); err != nil {
		t.Fatalf("Enqueue alert failed: %v", err)
	}

	select {
	case p := <-gotPayload:
		if p != `{"alert":"oom"}` {
			t.Fatalf("unexpected consumed payload: %q", p)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for Consume handler")
	}
	cancel()
	if err := <-errCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from Consume, got %v", err)
	}
}
