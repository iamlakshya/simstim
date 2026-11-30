package sdk

import (
	"context"
	"errors"
	"io"
	"sync"

	"github.com/iamlakshya/simstim/schema"
)

// EventStream reads live `events.event` notifications for an active
// `events.watch` subscription. Call Close when finished to cancel the
// subscription on the server.
type EventStream struct {
	client *Client

	closeOnce sync.Once

	mu     sync.Mutex
	subID  string
	ch     chan schema.Event
	closed bool
	err    error
}

func newEventStream(client *Client, bufSize int) *EventStream {
	if bufSize <= 0 {
		bufSize = DefaultEventBuffer
	}
	return &EventStream{
		client: client,
		// Bounded channel so a slow consumer never wedges the JSON-RPC reader loop.
		ch: make(chan schema.Event, bufSize),
	}
}

// SubscriptionID returns the server-assigned identifier for this subscription.
func (s *EventStream) SubscriptionID() string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.subID
}

// Events returns a receive-only channel of live events. The channel closes when
// the subscription is cancelled, overflows or the client disconnects. Inspect
// Err after the channel closes to distinguish clean shutdown from failure.
func (s *EventStream) Events() <-chan schema.Event {
	if s == nil {
		return nil
	}
	return s.ch
}

// Next returns the next live event, or blocks until an event arrives, the
// stream ends or ctx is cancelled. Clean closure returns io.EOF; unexpected
// disconnection or buffer overflow returns the stream error.
func (s *EventStream) Next(ctx context.Context) (schema.Event, error) {
	if s == nil {
		return schema.Event{}, io.EOF
	}
	if ctx == nil {
		return schema.Event{}, errors.New("sdk: nil context. Try: pass context.Background() or a cancellable context")
	}
	// Prefer an already-buffered event even if ctx is concurrently cancelled.
	select {
	case ev, ok := <-s.ch:
		if !ok {
			if err := s.Err(); err != nil {
				return schema.Event{}, err
			}
			return schema.Event{}, io.EOF
		}
		return ev, nil
	default:
	}
	select {
	case ev, ok := <-s.ch:
		if !ok {
			if err := s.Err(); err != nil {
				return schema.Event{}, err
			}
			return schema.Event{}, io.EOF
		}
		return ev, nil
	case <-ctx.Done():
		return schema.Event{}, ctx.Err()
	}
}

// Err returns the non-EOF error that terminated the stream, or nil if the
// stream is still active or closed cleanly via Close.
func (s *EventStream) Err() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

// Close cancels the live subscription with `events.unwatch` and closes Events.
// Close is safe to call more than once; subsequent calls are no-ops.
func (s *EventStream) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}
	var closeErr error
	s.closeOnce.Do(func() {
		subID := s.SubscriptionID()
		if subID != "" && s.client != nil {
			s.client.removeSubscription(subID)
		}
		s.terminate(nil)
		if subID == "" || s.client == nil || s.client.isClosed() {
			return
		}
		_, err := s.client.UnwatchEvents(ctx, UnwatchEventsOptions{SubscriptionID: subID})
		if err != nil && s.client.isClosed() {
			return
		}
		closeErr = err
	})
	return closeErr
}

func (s *EventStream) setSubscriptionID(id string) {
	s.mu.Lock()
	s.subID = id
	s.mu.Unlock()
}

func (s *EventStream) deliver(ev schema.Event) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return true
	}
	select {
	case s.ch <- ev:
		return true
	default:
		return false
	}
}

func (s *EventStream) terminate(err error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	if err != nil && s.err == nil {
		s.err = err
	}
	close(s.ch)
	s.mu.Unlock()
}

func (c *Client) registerSubscription(id string, stream *EventStream) {
	stream.setSubscriptionID(id)
	c.subMu.Lock()
	c.subs[id] = stream
	c.subMu.Unlock()
}

func (c *Client) removeSubscription(id string) {
	c.subMu.Lock()
	delete(c.subs, id)
	c.subMu.Unlock()
}

func (c *Client) closeAllStreams(err error) {
	c.subMu.Lock()
	all := make([]*EventStream, 0, len(c.subs))
	for _, st := range c.subs {
		all = append(all, st)
	}
	clear(c.subs)
	c.subMu.Unlock()
	for _, st := range all {
		st.terminate(err)
	}
}
