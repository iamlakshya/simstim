package sdk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iamlakshya/simstim/schema"
)

const (
	abandonedUnwatchAttempts = 3
	abandonedUnwatchBackoff  = 50 * time.Millisecond
)

// EventStream reads live `events.event` notifications for an active
// `events.watch` subscription. Call Close when finished to cancel the
// subscription on the server.
type EventStream struct {
	client *Client

	closeLocalOnce sync.Once

	// unwatchSem serialises Close calls issuing events.unwatch while allowing
	// concurrent callers to honour their own context deadline or client close.
	// remoteClosed is atomic so readLoop can mark remote closure without waiting.
	unwatchSem   chan struct{}
	remoteClosed atomic.Bool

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
		client:     client,
		unwatchSem: make(chan struct{}, 1),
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
// the subscription is cancelled, ends on the server, overflows or the client
// disconnects. Inspect Err after the channel closes to distinguish clean
// shutdown from failure.
func (s *EventStream) Events() <-chan schema.Event {
	if s == nil {
		return nil
	}
	return s.ch
}

// Next returns the next live event, or blocks until an event arrives, the
// stream ends or ctx is cancelled. Clean closure returns io.EOF; server watch
// failure, unexpected disconnection or buffer overflow returns the stream error.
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
// stream is still active or closed cleanly via Close or clean server end.
func (s *EventStream) Err() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

// Close closes the local Events channel and cancels the live subscription on
// the server with `events.unwatch`. When ctx is nil or already cancelled, Close
// uses a short fallback timeout so `defer stream.Close(ctx)` still releases the
// server subscription. If `events.unwatch` fails transiently, subsequent Close
// calls retry it; once unwatch succeeds or the server already ended the stream,
// subsequent Close calls are no-ops.
func (s *EventStream) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}
	subID := s.SubscriptionID()
	s.closeLocalOnce.Do(func() {
		if subID != "" && s.client != nil {
			s.client.removeSubscription(subID)
		}
		s.terminate(nil)
	})
	if subID == "" || s.client == nil || s.client.isClosed() || s.remoteClosed.Load() {
		return nil
	}

	unwatchCtx, cancel := cleanupContext(ctx, fallbackUnwatchTimeout)
	defer cancel()

	select {
	case s.unwatchSem <- struct{}{}:
		defer func() { <-s.unwatchSem }()
	case <-unwatchCtx.Done():
		if s.client.isClosed() || s.remoteClosed.Load() {
			return nil
		}
		return unwatchCtx.Err()
	case <-s.client.closedCh:
		s.remoteClosed.Store(true)
		return nil
	}
	if s.remoteClosed.Load() || s.client.isClosed() {
		return nil
	}
	_, err := s.client.UnwatchEvents(unwatchCtx, UnwatchEventsOptions{SubscriptionID: subID})
	if err != nil {
		if s.client.isClosed() || s.remoteClosed.Load() {
			s.remoteClosed.Store(true)
			return nil
		}
		return err
	}
	s.remoteClosed.Store(true)
	return nil
}

func (s *EventStream) markRemoteClosed() {
	s.remoteClosed.Store(true)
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
	c.subMu.Lock()
	stream.setSubscriptionID(id)
	c.subs[id] = stream
	c.subMu.Unlock()
}

func (c *Client) removeSubscription(id string) {
	c.subMu.Lock()
	delete(c.subs, id)
	c.subMu.Unlock()
}

func (c *Client) takeSubscription(id string) *EventStream {
	c.subMu.Lock()
	stream := c.subs[id]
	delete(c.subs, id)
	c.subMu.Unlock()
	return stream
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
		st.markRemoteClosed()
		st.terminate(err)
	}
}

func (c *Client) handleEvent(baseCtx context.Context, raw json.RawMessage) {
	var notif schema.APIEventNotification
	if err := json.Unmarshal(raw, &notif); err != nil || notif.SubscriptionID == "" {
		return
	}
	c.subMu.Lock()
	stream := c.subs[notif.SubscriptionID]
	c.subMu.Unlock()
	if stream == nil {
		return
	}
	if !stream.deliver(notif.Event) {
		c.removeSubscription(notif.SubscriptionID)
		stream.terminate(ErrStreamOverflow)
		c.unwatchAbandonedAsync(baseCtx, notif.SubscriptionID, stream)
	}
}

func (c *Client) handleEventClosed(raw json.RawMessage) {
	var notif schema.APIEventClosedNotification
	if err := json.Unmarshal(raw, &notif); err != nil || notif.SubscriptionID == "" {
		return
	}
	stream := c.takeSubscription(notif.SubscriptionID)
	if stream == nil {
		return
	}
	stream.markRemoteClosed()
	var termErr error
	if notif.Error != nil {
		rawData, _ := json.Marshal(notif.Error)
		termErr = parseRPCError(CodeDomainError, notif.Error.Message, rawData)
	}
	stream.terminate(termErr)
}

func (c *Client) unwatchAbandonedAsync(ctx context.Context, subID string, stream *EventStream) {
	if subID == "" {
		return
	}
	c.cleanupMu.Lock()
	if c.cleanupClosed || c.isClosed() {
		c.cleanupMu.Unlock()
		return
	}
	c.cleanupWG.Add(1)
	c.cleanupMu.Unlock()
	go func() {
		defer c.cleanupWG.Done()
		c.cleanupAbandonedSubscription(ctx, subID, stream)
	}()
}

func (c *Client) cleanupAbandonedSubscription(ctx context.Context, subID string, stream *EventStream) {
	if subID == "" || c.isClosed() {
		return
	}
	baseCtx := context.WithoutCancel(ctx)
	var lastErr error
	for attempt := range abandonedUnwatchAttempts {
		if c.isClosed() || (stream != nil && stream.remoteClosed.Load()) {
			return
		}
		if attempt > 0 {
			timer := time.NewTimer(abandonedUnwatchBackoff * time.Duration(attempt))
			select {
			case <-timer.C:
			case <-c.closedCh:
				timer.Stop()
				return
			}
		}
		unwatchCtx, cancel := context.WithTimeout(baseCtx, fallbackUnwatchTimeout)
		_, err := c.UnwatchEvents(unwatchCtx, UnwatchEventsOptions{SubscriptionID: subID})
		cancel()
		if err == nil {
			if stream != nil {
				stream.markRemoteClosed()
			}
			return
		}
		lastErr = err
		if c.isClosed() || (stream != nil && stream.remoteClosed.Load()) {
			return
		}
		if !isRetryableUnwatchError(err) {
			break
		}
	}
	if c.isClosed() || (stream != nil && stream.remoteClosed.Load()) {
		return
	}
	c.failCleanupTransport(subID, lastErr)
}

func isRetryableUnwatchError(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	if re, ok := AsRPCError(err); ok {
		return re.Code == CodeInternalError ||
			re.ErrorCode() == "server_busy" ||
			re.Kind() == "timeout" ||
			re.Kind() == "cancelled"
	}
	return false
}

func (c *Client) failCleanupTransport(subID string, err error) {
	if c.isClosed() {
		return
	}
	termErr := fmt.Errorf("sdk: failed to unwatch abandoned subscription %q: %w. Try: reopen the Client", subID, err)
	if err != nil && strings.Contains(err.Error(), "Try:") {
		termErr = fmt.Errorf("sdk: failed to unwatch abandoned subscription %q: %w", subID, err)
	}
	c.setCloseErr(termErr)
	_ = c.shutdownOutput()
	_ = c.interruptInput()
	c.closeAllStreams(termErr)
}

// cleanupContext returns a bounded, non-cancelled cleanup context so teardown
// RPCs still reach the server after cancellation or when a caller passes nil,
// and never block indefinitely when ctx has no deadline.
func cleanupContext(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if ctx == nil {
		return context.WithTimeout(context.Background(), timeout)
	}
	if ctx.Err() != nil {
		return context.WithTimeout(context.WithoutCancel(ctx), timeout)
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		return context.WithTimeout(ctx, timeout)
	}
	return ctx, func() {}
}
