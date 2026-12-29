package eventbus_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/hosting-panel/hosting-panel/internal/platform/eventbus"
)

type sampleEvent struct {
	name string
	id   string
}

func (e sampleEvent) EventName() string { return e.name }

func TestBusDispatchesToSubscribersByName(t *testing.T) {
	bus := eventbus.New()

	var countA atomic.Int32
	var countB atomic.Int32
	var countOther atomic.Int32

	bus.Subscribe("deployment.cutover", func(_ context.Context, evt eventbus.Event) error {
		if evt.(sampleEvent).id == "dep_1" {
			countA.Add(1)
		}
		return nil
	})
	bus.Subscribe("deployment.cutover", func(_ context.Context, evt eventbus.Event) error {
		countB.Add(1)
		return nil
	})
	bus.Subscribe("tenancy.zone.updated", func(_ context.Context, _ eventbus.Event) error {
		countOther.Add(1)
		return nil
	})

	if err := bus.Publish(context.Background(), sampleEvent{name: "deployment.cutover", id: "dep_1"}); err != nil {
		t.Fatalf("Publish failed: %v", err)
	}

	if countA.Load() != 1 || countB.Load() != 1 {
		t.Fatalf("expected both matching subscribers to fire once, got A=%d B=%d", countA.Load(), countB.Load())
	}
	if countOther.Load() != 0 {
		t.Fatalf("expected non-matching subscriber not to fire, got %d", countOther.Load())
	}
}

func TestBusConcurrentSubscribeAndPublish(t *testing.T) {
	bus := eventbus.New()

	var handled atomic.Int64
	var wg sync.WaitGroup

	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			bus.Subscribe("node.drift", func(_ context.Context, _ eventbus.Event) error {
				handled.Add(1)
				return nil
			})
		}()
	}

	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = bus.Publish(context.Background(), sampleEvent{name: "node.drift", id: "n1"})
		}()
	}

	wg.Wait()
	if err := bus.Publish(context.Background(), sampleEvent{name: "node.drift", id: "final"}); err != nil {
		t.Fatalf("final publish failed: %v", err)
	}
	if handled.Load() < 16 {
		t.Fatalf("expected at least 16 handler invocations, got %d", handled.Load())
	}
}
