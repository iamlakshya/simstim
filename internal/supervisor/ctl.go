package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/proto"
)

// The ctl channel: requests to the guest init and the loop that reads its
// answers and events.

type ctlPending struct {
	ch       chan proto.Response
	maxBytes int
}

func (s *Supervisor) ctlCall(ctx context.Context, op string, args any) (proto.Response, error) {
	return s.ctlCallWithMax(ctx, op, args, MaxCtlEventBytes)
}

func (s *Supervisor) ctlCallWithMax(ctx context.Context, op string, args any, maxBytes int) (proto.Response, error) {
	if maxBytes <= 0 {
		maxBytes = MaxCtlEventBytes
	}
	id := s.ctlNext.Add(1)
	ch := make(chan proto.Response, 1)
	s.ctlMu.Lock()
	s.pending[id] = ctlPending{ch: ch, maxBytes: maxBytes}
	s.ctlMu.Unlock()
	defer func() {
		s.ctlMu.Lock()
		delete(s.pending, id)
		s.ctlMu.Unlock()
	}()

	req := proto.Request{ID: id, Op: op}
	if args != nil {
		b, err := json.Marshal(args)
		if err != nil {
			return proto.Response{}, fmt.Errorf("encode ctl %s: %w", op, err)
		}
		req.Args = b
	}
	if err := s.writeCtlRequest(ctx, req); err != nil {
		return proto.Response{}, fmt.Errorf("send ctl %s: %w", op, err)
	}
	select {
	case resp := <-ch:
		return resp, nil
	case <-s.ctlDone:
		return proto.Response{}, errors.New("ctl stream closed")
	case <-ctx.Done():
		return proto.Response{}, ctx.Err()
	}
}

func (s *Supervisor) ctlWriteTurnCh() chan struct{} {
	s.ctlMu.Lock()
	if s.ctlWriteTurn == nil {
		s.ctlWriteTurn = make(chan struct{}, 1)
	}
	ch := s.ctlWriteTurn
	s.ctlMu.Unlock()
	return ch
}

// writeCtlRequest writes one control request frame while bounding the
// underlying stream write by ctx's deadline and cancellation. If a write fails
// once started, it closes the control link so subsequent calls cannot resume on
// a partially framed stream.
func (s *Supervisor) writeCtlRequest(ctx context.Context, req proto.Request) error {
	turn := s.ctlWriteTurnCh()
	select {
	case turn <- struct{}{}:
	case <-s.ctlDone:
		return errors.New("ctl stream closed")
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-turn }()
	if err := ctx.Err(); err != nil {
		return err
	}

	ctl := s.ctl
	var (
		dlMu        sync.Mutex
		writeDone   bool
		hasDeadline bool
		stopAfter   func() bool
	)
	if ctl != nil {
		var dl time.Time
		if dl, hasDeadline = ctx.Deadline(); hasDeadline {
			_ = ctl.SetWriteDeadline(dl)
		} else {
			_ = ctl.SetWriteDeadline(time.Time{})
		}
		stopAfter = context.AfterFunc(ctx, func() {
			dlMu.Lock()
			if !writeDone {
				_ = ctl.SetWriteDeadline(time.Unix(1, 0))
			}
			dlMu.Unlock()
		})
	}

	err := s.ctlW.WriteJSONCtx(ctx, proto.TRequest, req)

	if ctl != nil {
		dlMu.Lock()
		writeDone = true
		_ = ctl.SetWriteDeadline(time.Time{})
		dlMu.Unlock()
		if stopAfter != nil {
			stopAfter()
		}
	}
	if err != nil {
		if !errors.Is(err, proto.ErrFrameTooBig) {
			if s.link != nil {
				_ = s.link.Close()
			} else if ctl != nil {
				_ = ctl.CloseRefused()
			}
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

func (s *Supervisor) maxPendingCtlBytes() int {
	limit := MaxCtlEventBytes
	s.ctlMu.Lock()
	for _, p := range s.pending {
		if p.maxBytes > limit {
			limit = p.maxBytes
		}
	}
	s.ctlMu.Unlock()
	return limit
}

func (s *Supervisor) handleCtlResponseFrame(f proto.Frame) bool {
	if len(f.Payload) > s.maxPendingCtlBytes() {
		s.refuseFrame("guest-ctl", f.Type)
		_ = s.link.Close()
		return false
	}
	var resp proto.Response
	if json.Unmarshal(f.Payload, &resp) != nil {
		return true
	}
	s.ctlMu.Lock()
	pend, ok := s.pending[resp.ID]
	s.ctlMu.Unlock()
	if ok && len(f.Payload) > pend.maxBytes {
		s.refuseFrame("guest-ctl", f.Type)
		_ = s.link.Close()
		return false
	}
	if ok && pend.ch != nil {
		select {
		case pend.ch <- resp:
		default:
		}
	}
	return true
}

func (s *Supervisor) ctlReadLoop() {
	defer s.wg.Done()
	defer close(s.ctlDone)
	r := bufio.NewReaderSize(s.ctl, 64<<10)
	for {
		f, err := proto.Read(r)
		if err != nil {
			return
		}
		switch f.Type {
		case proto.TResponse:
			if !s.handleCtlResponseFrame(f) {
				return
			}
		case proto.TEvent:
			if len(f.Payload) > MaxCtlEventBytes {
				s.log.Warn("dropped oversized ctl event", "bytes", len(f.Payload))
				continue
			}
			if !s.allowCtlEventFrame(f.Payload, time.Now()) {
				continue
			}
			ev, err := ParseEvent(f.Payload)
			if err != nil {
				s.log.Warn("dropped invalid ctl event", "err", err)
				continue
			}
			s.applyGuestEvent(ev)
		default:
			s.refuseFrame("guest-ctl", f.Type)
			_ = s.link.Close()
			return
		}
	}
}
