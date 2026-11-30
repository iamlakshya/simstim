package stdioapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/schema"
)

// Server serves the experimental newline-delimited JSON-RPC 2.0 API over
// explicit stdin and stdout streams using one shared *engine.Engine.
type Server struct {
	// EOFDrainTimeout bounds how long Serve waits for in-flight requests after
	// stdin reaches EOF. Zero defaults to DefaultEOFDrainTimeout.
	EOFDrainTimeout time.Duration

	engine   *engine.Engine
	version  string
	protocol string

	methods map[string]methodSpec
	order   []string

	writer *lineWriter

	sem chan struct{}

	inFlightMu sync.Mutex
	inFlight   map[string]context.CancelFunc

	subMu     sync.Mutex
	subClosed bool
	subSeq    atomic.Uint64
	subs      map[string]*eventSubscription
	subWG     sync.WaitGroup
}

type methodCall struct {
	server   *Server
	obs      engine.Observer
	hasID    bool
	startSub func(reqCtx context.Context, target engine.WatchTarget) (*eventSubscription, error)
}

type eventSubscription struct {
	id      string
	cancel  context.CancelFunc
	started chan struct{}
}

// New constructs a stdio JSON-RPC Server backed by eng.
func New(eng *engine.Engine, version, protocol string) *Server {
	if eng == nil {
		eng = engine.New(engine.Deps{})
	}
	s := &Server{
		engine:   eng,
		version:  version,
		protocol: protocol,
		sem:      make(chan struct{}, MaxInFlight),
		inFlight: make(map[string]context.CancelFunc),
		subs:     make(map[string]*eventSubscription),
	}
	s.registerMethods()
	return s
}

// Serve reads newline-delimited JSON-RPC 2.0 requests from in and writes
// JSON-RPC 2.0 responses and notifications to out until in reaches EOF or ctx
// is cancelled. On EOF, Serve stops reading new requests, closes live event
// subscriptions, and waits up to EOFDrainTimeout (default
// DefaultEOFDrainTimeout) for in-flight requests to finish and write their
// responses before exiting. When ctx is cancelled (for example on SIGINT or
// SIGTERM), active requests and subscriptions are cancelled immediately and
// drained before Serve returns.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	srvCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	drainLimit := s.EOFDrainTimeout
	if drainLimit <= 0 {
		drainLimit = DefaultEOFDrainTimeout
	}

	s.subMu.Lock()
	s.subClosed = false
	s.subMu.Unlock()

	s.writer = &lineWriter{w: out}
	reader := bufio.NewReaderSize(in, 64<<10)

	var reqWG sync.WaitGroup
	drainOnEOF := false
	defer func() {
		s.closeSubscriptions()
		if drainOnEOF {
			waitRequestsBounded(ctx, cancel, &reqWG, drainLimit)
		} else {
			cancel()
			reqWG.Wait()
		}
		cancel()
		s.closeSubscriptions()
		s.subWG.Wait()
	}()

	for {
		if srvCtx.Err() != nil {
			return nil
		}
		line, err := readBoundedLine(reader, MaxLineBytes)
		if errors.Is(err, io.EOF) {
			drainOnEOF = true
			return nil
		}
		if errors.Is(err, errLineTooLong) {
			if werr := s.writeError(nullID, &rpcError{
				Code:    errCodeInvalidRequest,
				Message: fmt.Sprintf("request exceeds maximum line size of %d bytes", MaxLineBytes),
			}); werr != nil {
				return werr
			}
			continue
		}
		if err != nil {
			if srvCtx.Err() != nil {
				return nil
			}
			return fmt.Errorf("read JSON-RPC input: %w", err)
		}
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		if werr := s.handleLine(srvCtx, line, &reqWG); werr != nil {
			return werr
		}
	}
}

func waitRequestsBounded(ctx context.Context, cancel context.CancelFunc, reqWG *sync.WaitGroup, limit time.Duration) {
	done := make(chan struct{})
	go func() {
		reqWG.Wait()
		close(done)
	}()
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case <-done:
	case <-ctx.Done():
		cancel()
		<-done
	case <-timer.C:
		cancel()
		<-done
	}
}

func (s *Server) handleLine(srvCtx context.Context, line []byte, reqWG *sync.WaitGroup) error {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return nil
	}
	if trimmed[0] != '{' {
		return s.writeError(nullID, &rpcError{
			Code:    errCodeInvalidRequest,
			Message: "JSON-RPC message must be a single JSON object (batch arrays are not supported)",
		})
	}
	var req rpcRequest
	if err := json.Unmarshal(trimmed, &req); err != nil {
		return s.writeError(nullID, &rpcError{
			Code:    errCodeParseError,
			Message: "parse error: " + err.Error(),
		})
	}
	reqID, hasID, idErr := validateRequestID(req.ID)
	if idErr != nil {
		return s.writeError(nullID, idErr)
	}
	if req.JSONRPC != jsonRPCVersion || req.Method == "" {
		if !hasID {
			return nil
		}
		return s.writeError(reqID, &rpcError{
			Code:    errCodeInvalidRequest,
			Message: "request requires jsonrpc \"2.0\" and a non-empty method",
		})
	}

	// Client cancellation notifications run inline without taking a worker slot
	// so callers can always cancel even when MaxInFlight requests are active.
	if req.Method == "$/cancelRequest" {
		s.handleCancelRequest(req.Params)
		return nil
	}

	spec, ok := s.methods[req.Method]
	if !ok {
		if !hasID {
			return nil
		}
		return s.writeError(reqID, &rpcError{
			Code:    errCodeMethodNotFound,
			Message: fmt.Sprintf("unknown method %q", req.Method),
		})
	}

	select {
	case s.sem <- struct{}{}:
	case <-srvCtx.Done():
		return nil
	}

	reqCtx, reqCancel := context.WithCancel(srvCtx)
	idKey, trackCancel := canonicalIDKey(reqID)
	if hasID && trackCancel {
		s.registerInFlight(idKey, reqCancel)
	}

	reqWG.Add(1)
	go func() {
		defer reqWG.Done()
		defer func() {
			reqCancel()
			if hasID && trackCancel {
				s.unregisterInFlight(idKey)
			}
			<-s.sem
		}()
		s.runRequest(srvCtx, reqCtx, spec, reqID, hasID, req.Params)
	}()
	return nil
}

func (s *Server) runRequest(srvCtx, reqCtx context.Context, spec methodSpec, reqID json.RawMessage, hasID bool, params json.RawMessage) {
	call := methodCall{
		server: s,
		obs:    &rpcObserver{server: s, reqID: reqID},
		hasID:  hasID,
		startSub: func(callCtx context.Context, target engine.WatchTarget) (*eventSubscription, error) {
			return s.startSubscription(srvCtx, callCtx, target)
		},
	}
	var (
		res       any
		afterSend func(delivered bool)
		err       error
	)
	func() {
		defer func() {
			if r := recover(); r != nil {
				err = &rpcError{
					Code:    errCodeInternalError,
					Message: fmt.Sprintf("internal error: %v", r),
				}
			}
		}()
		res, afterSend, err = spec.handler(reqCtx, call, params)
	}()

	delivered := false
	if hasID {
		if err != nil {
			_ = s.writeError(reqID, toRPCError(err))
		} else if werr := s.writeResult(reqID, res); werr == nil {
			delivered = true
		}
	}
	if afterSend != nil {
		afterSend(delivered)
	}
}

func (s *Server) handleCancelRequest(params json.RawMessage) {
	p, err := decodeParams[schema.APICancelRequestParams](params)
	if err != nil {
		return
	}
	key, ok := canonicalIDKey(p.ID)
	if !ok {
		return
	}
	s.inFlightMu.Lock()
	cancel := s.inFlight[key]
	s.inFlightMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (s *Server) registerInFlight(key string, cancel context.CancelFunc) {
	s.inFlightMu.Lock()
	s.inFlight[key] = cancel
	s.inFlightMu.Unlock()
}

func (s *Server) unregisterInFlight(key string) {
	s.inFlightMu.Lock()
	delete(s.inFlight, key)
	s.inFlightMu.Unlock()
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
			s.subMu.Lock()
			delete(s.subs, id)
			s.subMu.Unlock()
		}()
		select {
		case <-sub.started:
		case <-subCtx.Done():
			return
		}
		_, _ = s.engine.WatchEventsResolved(subCtx, target, func(ev api.WatchEvent) error {
			return s.writeNotification("events.event", schema.APIEventNotification{
				V:              schema.Version,
				SubscriptionID: id,
				Event:          engine.MapWatchEvent(ev),
			})
		})
	}()
	return sub, nil
}

func (s *Server) stopSubscription(id string) bool {
	s.subMu.Lock()
	sub, ok := s.subs[id]
	if ok {
		delete(s.subs, id)
	}
	s.subMu.Unlock()
	if !ok {
		return false
	}
	sub.cancel()
	return true
}

func (s *Server) closeSubscriptions() {
	s.subMu.Lock()
	s.subClosed = true
	all := make([]*eventSubscription, 0, len(s.subs))
	for _, sub := range s.subs {
		all = append(all, sub)
	}
	clear(s.subs)
	s.subMu.Unlock()
	for _, sub := range all {
		sub.cancel()
	}
}

func (s *Server) writeResult(id json.RawMessage, result any) error {
	return s.writer.writeJSON(rpcResponse{
		JSONRPC: jsonRPCVersion,
		ID:      id,
		Result:  result,
	})
}

func (s *Server) writeError(id json.RawMessage, err *rpcError) error {
	if len(id) == 0 {
		id = nullID
	}
	return s.writer.writeJSON(rpcResponse{
		JSONRPC: jsonRPCVersion,
		ID:      id,
		Error:   err,
	})
}

func (s *Server) writeNotification(method string, params any) error {
	return s.writer.writeJSON(rpcNotification{
		JSONRPC: jsonRPCVersion,
		Method:  method,
		Params:  params,
	})
}

// rpcObserver adapts engine.Observer steps into `api.progress` notifications
// and answers non-interactive prompts using the canonical prompt table rules.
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
	if q.Prompt.Keep {
		o.Step(engine.Step{
			ID:      q.Prompt.ID,
			State:   engine.StepSkipped,
			Message: "Input is off; kept the safe default.",
			Detail:  map[string]any{"field": q.Prompt.Field, "default": q.Prompt.Default},
		})
		return engine.Answer{Confirmed: q.Prompt.Default, UsedDefault: true}, nil
	}
	return engine.Answer{}, engine.NewNeedsAnswer(q)
}
