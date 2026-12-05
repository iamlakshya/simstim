package egress

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/proto"
)

// Client is the supervisor's handle to a running egress process over one end
// of their socket pair. It sends init and live policy updates on ctl, receives
// audit and hold-state events, and opens egress and dns streams for guest flows.
type Client struct {
	sess      *link.Session
	ctl       *link.Stream
	writer    *proto.Writer
	writeTurn chan struct{}
	audit     AuditSink
	caCertPEM string

	nextID   atomic.Uint64
	mu       sync.Mutex
	holdSink HoldSink
	pending  map[uint64]chan proto.Response
	closed   bool
	readErr  error
	done     chan struct{}
}

// NewClient attaches to conn (the supervisor's end of the egress socket pair),
// opens the ctl stream, runs the init handshake, and starts dispatching audit
// events to auditSink.
func NewClient(ctx context.Context, conn net.Conn, args StartArgs, auditSink AuditSink) (*Client, error) {
	sess := link.New(conn, link.Supervisor, link.Options{Opener: EgressOpener()})
	ctl, err := sess.Open(ctx, link.KindCtl, nil)
	if err != nil {
		_ = sess.Close()
		return nil, fmt.Errorf("egress client: open ctl stream: %w. Try: verify the egress process started", err)
	}
	c := &Client{
		sess:      sess,
		ctl:       ctl,
		writer:    proto.NewWriter(ctl),
		writeTurn: make(chan struct{}, 1),
		audit:     auditSink,
		pending:   map[uint64]chan proto.Response{},
		done:      make(chan struct{}),
	}
	go c.readLoop(bufio.NewReader(ctl))

	feedData := args.FeedData
	args.FeedData = nil
	for off := 0; off < len(feedData); off += egressFeedChunkBytes {
		end := min(off+egressFeedChunkBytes, len(feedData))
		if _, err := c.call(ctx, "feed.chunk", FeedChunkArgs{Data: feedData[off:end]}); err != nil {
			_ = c.Close()
			return nil, err
		}
	}

	raw, err := c.call(ctx, "init", args)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	if len(raw) > 0 {
		var res InitResult
		if err := json.Unmarshal(raw, &res); err != nil {
			_ = c.Close()
			return nil, fmt.Errorf("egress client: decode init result: %w. Try: restart the session or upgrade the host helper", err)
		}
		c.caCertPEM = res.CACertPEM
	}
	return c, nil
}

// CACertPEM returns the session's public CA certificate PEM received at init.
// It never contains private key material.
func (c *Client) CACertPEM() string {
	if c == nil {
		return ""
	}
	return c.caCertPEM
}

// SetHoldSink registers a callback for held-request state transitions emitted
// by the egress process on ctl.
func (c *Client) SetHoldSink(fn HoldSink) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.holdSink = fn
	c.mu.Unlock()
}

func (c *Client) readLoop(r *bufio.Reader) {
	defer close(c.done)
	for {
		frame, err := proto.Read(r)
		if err != nil {
			c.failPending(err)
			_ = c.ctl.Close()
			_ = c.sess.Close()
			return
		}
		switch frame.Type {
		case proto.TResponse:
			if err := c.handleResponse(frame.Payload); err != nil {
				c.failPending(err)
				_ = c.ctl.Close()
				_ = c.sess.Close()
				return
			}
		case proto.TEvent:
			c.handleEvent(frame.Payload)
		default:
		}
	}
}

func (c *Client) handleResponse(payload []byte) error {
	var resp proto.Response
	if err := json.Unmarshal(payload, &resp); err != nil {
		return fmt.Errorf("egress client: decode ctl response: %w. Try: restart the session or upgrade the host helper", err)
	}
	c.mu.Lock()
	ch, ok := c.pending[resp.ID]
	if ok {
		delete(c.pending, resp.ID)
	}
	c.mu.Unlock()
	if ok {
		ch <- resp
	}
	return nil
}

func (c *Client) handleEvent(payload []byte) {
	var kindHdr struct {
		Kind string `json:"kind"`
	}
	if json.Unmarshal(payload, &kindHdr) == nil && kindHdr.Kind == "hold_state" {
		c.mu.Lock()
		hs := c.holdSink
		c.mu.Unlock()
		if hs != nil {
			var ev HoldStateEvent
			if json.Unmarshal(payload, &ev) == nil {
				hs(ev)
			}
		}
		return
	}
	if c.audit == nil {
		return
	}
	var ev AuditEvent
	if err := json.Unmarshal(payload, &ev); err == nil {
		c.audit(ev)
	}
}

func (c *Client) failPending(err error) {
	c.mu.Lock()
	c.closed = true
	c.readErr = err
	for id, ch := range c.pending {
		delete(c.pending, id)
		close(ch)
	}
	c.mu.Unlock()
}

func (c *Client) call(ctx context.Context, op string, args any) (json.RawMessage, error) {
	var raw json.RawMessage
	if args != nil {
		b, err := json.Marshal(args)
		if err != nil {
			return nil, fmt.Errorf("egress client: marshal %s args: %w", op, err)
		}
		raw = b
	}
	id := c.nextID.Add(1)
	ch := make(chan proto.Response, 1)
	c.mu.Lock()
	if c.closed {
		err := c.readErr
		c.mu.Unlock()
		return nil, fmt.Errorf("egress client: %s after egress stopped: %w. Try: restart the session", op, err)
	}
	c.pending[id] = ch
	c.mu.Unlock()

	if err := c.writeRequest(ctx, proto.Request{ID: id, Op: op, Args: raw}); err != nil {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return nil, fmt.Errorf("egress client: send %s: %w. Try: check that the egress process is running", op, err)
	}

	select {
	case resp, ok := <-ch:
		if !ok {
			c.mu.Lock()
			readErr := c.readErr
			c.mu.Unlock()
			if readErr != nil {
				if strings.Contains(readErr.Error(), "Try:") {
					return nil, fmt.Errorf("egress client: %s: %w", op, readErr)
				}
				return nil, fmt.Errorf("egress client: %s: %w. Try: check the session log", op, readErr)
			}
			return nil, errors.New("egress client: egress process closed before answering. Try: check the session log")
		}
		if !resp.OK {
			if resp.Error != nil {
				return nil, resp.Error
			}
			return nil, fmt.Errorf("egress client: %s failed. Try: check the session policy", op)
		}
		return resp.Result, nil
	case <-ctx.Done():
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return nil, ctx.Err()
	}
}

// writeRequest writes one control request frame while bounding the underlying
// link stream write by ctx's deadline and cancellation. If a write fails once
// started, it closes the owned link so subsequent calls cannot resume on a
// partially framed stream.
func (c *Client) writeRequest(ctx context.Context, req proto.Request) error {
	select {
	case c.writeTurn <- struct{}{}:
	case <-c.done:
		return errors.New("ctl stream closed")
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-c.writeTurn }()
	if err := ctx.Err(); err != nil {
		return err
	}

	var (
		dlMu        sync.Mutex
		writeDone   bool
		hasDeadline bool
	)
	if dl, ok := ctx.Deadline(); ok {
		hasDeadline = true
		_ = c.ctl.SetWriteDeadline(dl)
	} else {
		_ = c.ctl.SetWriteDeadline(time.Time{})
	}
	stopAfter := context.AfterFunc(ctx, func() {
		dlMu.Lock()
		if !writeDone {
			_ = c.ctl.SetWriteDeadline(time.Unix(1, 0))
		}
		dlMu.Unlock()
	})

	err := c.writer.WriteJSONCtx(ctx, proto.TRequest, req)

	dlMu.Lock()
	writeDone = true
	_ = c.ctl.SetWriteDeadline(time.Time{})
	dlMu.Unlock()
	stopAfter()

	if err != nil {
		if !errors.Is(err, proto.ErrFrameTooBig) {
			_ = c.ctl.Close()
			_ = c.sess.Close()
		}
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if hasDeadline && errors.Is(err, os.ErrDeadlineExceeded) {
			return context.DeadlineExceeded
		}
		return err
	}
	return nil
}

// OpenEgress opens a new network flow stream to the egress process.
func (c *Client) OpenEgress(ctx context.Context, hdr StreamHeader) (*link.Stream, error) {
	return c.sess.Open(ctx, link.KindEgress, hdr)
}

// OpenDNS opens a new DNS query stream to the egress process.
func (c *Client) OpenDNS(ctx context.Context) (*link.Stream, error) {
	return c.sess.Open(ctx, link.KindDNS, nil)
}

// Done closes when the egress process link ends.
func (c *Client) Done() <-chan struct{} { return c.sess.Done() }

// Close shuts down the link to the egress process.
func (c *Client) Close() error {
	_ = c.ctl.Close()
	err := c.sess.Close()
	<-c.done
	return err
}
