package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/iamlakshya/simstim/internal/proto"
)

// The ctl channel: requests to the guest init and the loop that reads its
// answers and events.

func (s *Supervisor) ctlCall(ctx context.Context, op string, args any) (proto.Response, error) {
	id := s.ctlNext.Add(1)
	ch := make(chan proto.Response, 1)
	s.ctlMu.Lock()
	s.pending[id] = ch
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
	if err := s.ctlW.WriteJSONCtx(ctx, proto.TRequest, req); err != nil {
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
			if len(f.Payload) > MaxCtlEventBytes {
				s.refuseFrame("guest-ctl", f.Type)
				_ = s.link.Close()
				return
			}
			var resp proto.Response
			if json.Unmarshal(f.Payload, &resp) != nil {
				continue
			}
			s.ctlMu.Lock()
			ch := s.pending[resp.ID]
			s.ctlMu.Unlock()
			if ch != nil {
				select {
				case ch <- resp:
				default:
				}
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
