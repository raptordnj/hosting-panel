package eventbus

import (
	"context"
	"errors"
	"sync"
)

// ErrNilEvent is returned when Publish is called with a nil event.
var ErrNilEvent = errors.New("eventbus: event must not be nil")

// Event represents a typed domain event dispatched post-commit.
type Event interface {
	EventName() string
}

// HandlerFunc handles a published domain event.
type HandlerFunc func(ctx context.Context, evt Event) error

// Bus is a thread-safe in-process domain event bus.
type Bus struct {
	mu       sync.RWMutex
	handlers map[string][]HandlerFunc
}

// New creates an initialized in-process Bus.
func New() *Bus {
	return &Bus{
		handlers: make(map[string][]HandlerFunc),
	}
}

// Subscribe registers fn for events matching name.
func (b *Bus) Subscribe(name string, fn HandlerFunc) {
	if name == "" || fn == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.handlers[name] = append(b.handlers[name], fn)
}

// Publish synchronously dispatches evt to all handlers registered for evt.EventName().
// Handlers execute outside the internal lock so they may safely subscribe or publish.
func (b *Bus) Publish(ctx context.Context, evt Event) error {
	if evt == nil {
		return ErrNilEvent
	}

	name := evt.EventName()
	b.mu.RLock()
	registered := b.handlers[name]
	snapshot := make([]HandlerFunc, len(registered))
	copy(snapshot, registered)
	b.mu.RUnlock()

	var errs []error
	for _, fn := range snapshot {
		if err := fn(ctx, evt); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
