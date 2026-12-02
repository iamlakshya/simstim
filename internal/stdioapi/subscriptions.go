package stdioapi

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/schema"
)

type eventSubscription struct {
	id           string
	cancel       context.CancelFunc
	started      chan struct{}
	stopped      bool // guarded by Server.subMu
	explicitStop bool // guarded by Server.subMu
}

func (s *Server) startSubscription(srvCtx, reqCtx context.Context, target engine.WatchTarget) (*eventSubscription, error) {
	s.subMu.Lock()
	if s.subClosed || srvCtx.Err() != nil || reqCtx.Err() != nil {
		s.subMu.Unlock()
		if err := reqCtx.Err(); err != nil {
			return nil, err
		}
		if err := srvCtx.Err(); err != nil {
			return nil, err
		}
		return nil, context.Canceled
	}
	if len(s.subs) >= MaxSubscriptions {
		s.subMu.Unlock()
		return nil, newDomainRPCError(schema.Error{
			Code:    "too_many_subscriptions",
			Kind:    client.KindRefused.String(),
			Message: fmt.Sprintf("maximum of %d concurrent event subscriptions reached", MaxSubscriptions),
			Try:     "Cancel an existing subscription with events.unwatch before opening another.",
			Exit:    engine.ExitCode(client.KindRefused),
		})
	}
	id := fmt.Sprintf("sub-%d", s.subSeq.Add(1))
	subCtx, cancel := context.WithCancel(srvCtx)
	sub := &eventSubscription{
		id:      id,
		cancel:  cancel,
		started: make(chan struct{}),
	}
	s.subs[id] = sub
	s.subWG.Add(1)
	s.subMu.Unlock()

	go func() {
		defer s.subWG.Done()
		defer func() {
			cancel()
			s.removeSubscription(id, sub)
		}()
		select {
		case <-sub.started:
			if subCtx.Err() != nil {
				return
			}
		case <-subCtx.Done():
			return
		}
		_, werr := s.engine.WatchEventsResolved(subCtx, target, func(ev api.WatchEvent) error {
			return s.writeNotification("events.event", schema.APIEventNotification{
				V:              schema.Version,
				SubscriptionID: id,
				Event:          engine.MapWatchEvent(ev),
			})
		})
		s.subMu.Lock()
		shouldEmitClosed := !sub.explicitStop && !s.subClosed && srvCtx.Err() == nil
		if shouldEmitClosed {
			sub.stopped = true
		}
		s.subMu.Unlock()
		if shouldEmitClosed {
			notif := schema.APIEventClosedNotification{
				V:              schema.Version,
				SubscriptionID: id,
			}
			if werr != nil && subCtx.Err() == nil {
				se := engine.FromError(werr).SchemaError()
				notif.Error = &se
			}
			_ = s.writeNotification("events.closed", notif)
		}
	}()
	return sub, nil
}

func (s *Server) removeSubscription(id string, sub *eventSubscription) {
	s.subMu.Lock()
	if s.subs[id] == sub {
		delete(s.subs, id)
	}
	s.subMu.Unlock()
}

func (s *Server) stopSubscription(id string) bool {
	s.subMu.Lock()
	sub, ok := s.subs[id]
	if !ok || sub.stopped {
		s.subMu.Unlock()
		return false
	}
	sub.stopped = true
	sub.explicitStop = true
	s.subMu.Unlock()
	sub.cancel()
	return true
}

func (s *Server) closeSubscriptions() {
	s.subMu.Lock()
	s.subClosed = true
	all := make([]*eventSubscription, 0, len(s.subs))
	for _, sub := range s.subs {
		sub.stopped = true
		sub.explicitStop = true
		all = append(all, sub)
	}
	s.subMu.Unlock()
	for _, sub := range all {
		sub.cancel()
	}
}

// rpcObserver adapts engine.Observer steps into `api.progress` notifications
// and answers non-interactive prompts using the shared engine prompt policy.
type rpcObserver struct {
	server *Server
	reqID  json.RawMessage
}

func (o *rpcObserver) Step(st engine.Step) {
	if o == nil || o.server == nil || o.server.writer == nil {
		return
	}
	var detail map[string]any
	if len(st.Detail) > 0 {
		detail = maps.Clone(st.Detail)
	}
	_ = o.server.writeNotification("api.progress", schema.APIProgressNotification{
		V:         schema.Version,
		RequestID: o.reqID,
		ID:        st.ID,
		State:     string(st.State),
		Message:   st.Message,
		Detail:    detail,
	})
}

func (o *rpcObserver) Ask(_ context.Context, q engine.Question) (engine.Answer, error) {
	return engine.AskNonInteractive(o, q)
}
