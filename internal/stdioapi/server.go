package stdioapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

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
	// MaxLineBytes bounds inbound and outbound JSON-RPC line sizes. Zero
	// defaults to the package MaxLineBytes constant (4 MiB).
	MaxLineBytes int
	// InterruptInput optionally interrupts a blocking in.Read during
	// cancellation or shutdown when in implements neither SetReadDeadline nor
	// io.Closer.
	InterruptInput func()

	engine   *engine.Engine
	version  string
	protocol string

	methods map[string]methodSpec
	order   []string

	writer *lineWriter

	sem chan struct{}

	inFlightMu sync.Mutex
	inFlight   map[string]*inFlightEntry

	subMu     sync.Mutex
	subClosed bool
	subSeq    atomic.Uint64
	subs      map[string]*eventSubscription
	subWG     sync.WaitGroup

	fatalMu     sync.Mutex
	fatalErr    error
	abortServer context.CancelFunc
}

type inFlightEntry struct {
	cancel context.CancelFunc
}

type methodCall struct {
	server   *Server
	obs      engine.Observer
	hasID    bool
	startSub func(reqCtx context.Context, target engine.WatchTarget) (*eventSubscription, error)
}

type readResult struct {
	line []byte
	err  error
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
		inFlight: make(map[string]*inFlightEntry),
		subs:     make(map[string]*eventSubscription),
	}
	s.registerMethods()
	return s
}

func (s *Server) effectiveMaxLineBytes() int {
	if s.MaxLineBytes > 0 {
		return s.MaxLineBytes
	}
	return MaxLineBytes
}

func (s *Server) failTransport(err error) {
	if err == nil {
		return
	}
	s.fatalMu.Lock()
	if s.fatalErr == nil {
		s.fatalErr = err
	}
	cancel := s.abortServer
	s.fatalMu.Unlock()
	if s.writer != nil {
		s.writer.abort()
	}
	if cancel != nil {
		cancel()
	}
}

func (s *Server) getFatalErr() error {
	s.fatalMu.Lock()
	defer s.fatalMu.Unlock()
	return s.fatalErr
}

// Serve reads newline-delimited JSON-RPC 2.0 requests from in and writes
// JSON-RPC 2.0 responses and notifications to out until in reaches EOF, ctx
// is cancelled, or stdout fails fatally. On EOF, Serve stops reading new
// requests, closes live event subscriptions, and waits up to EOFDrainTimeout
// (default DefaultEOFDrainTimeout) for in-flight requests to finish and write
// their responses before exiting. When ctx is cancelled (for example on SIGINT
// or SIGTERM), stdin reading, active requests, blocked stdout writes and
// subscriptions are cancelled immediately and drained before Serve returns.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) (retErr error) {
	srvCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	drainLimit := s.EOFDrainTimeout
	if drainLimit <= 0 {
		drainLimit = DefaultEOFDrainTimeout
	}
	maxBytes := s.effectiveMaxLineBytes()

	s.subMu.Lock()
	s.subClosed = false
	s.subMu.Unlock()

	s.fatalMu.Lock()
	s.fatalErr = nil
	s.abortServer = cancel
	s.fatalMu.Unlock()

	s.writer = &lineWriter{w: out, maxBytes: maxBytes}
	var interruptInOnce sync.Once
	var readerInterrupted atomic.Bool
	doInterruptIn := func() {
		interruptInOnce.Do(func() {
			if s.InterruptInput != nil {
				s.InterruptInput()
				readerInterrupted.Store(true)
				return
			}
			if interruptReader(in) {
				readerInterrupted.Store(true)
			}
		})
	}
	interruptDone := make(chan struct{})
	stopInterrupt := context.AfterFunc(srvCtx, func() {
		defer close(interruptDone)
		doInterruptIn()
		s.writer.abort()
	})
	lineCh, readerDone := startInputReader(srvCtx, in, maxBytes)

	var reqWG sync.WaitGroup
	drainOnEOF := false
	defer func() {
		s.shutdownServe(ctx, cancel, drainOnEOF, drainLimit, stopInterrupt, interruptDone, doInterruptIn, &readerInterrupted, readerDone, &reqWG)
		if retErr == nil && ctx.Err() == nil {
			retErr = s.getFatalErr()
		}
	}()

	drainOnEOF, retErr = s.serveLoop(srvCtx, lineCh, maxBytes, &reqWG)
	if retErr != nil && ctxCanceled(srvCtx) && s.getFatalErr() == nil {
		retErr = nil
	}
	return retErr
}

func startInputReader(srvCtx context.Context, in io.Reader, maxBytes int) (<-chan readResult, <-chan struct{}) {
	bufSize := min(64<<10, max(16, maxBytes+1))
	reader := bufio.NewReaderSize(in, bufSize)
	lineCh := make(chan readResult)
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			line, err := readBoundedLine(reader, maxBytes, maxBytes)
			select {
			case lineCh <- readResult{line: line, err: err}:
			case <-srvCtx.Done():
				return
			}
			if err != nil && !errors.Is(err, errLineTooLong) {
				return
			}
		}
	}()
	return lineCh, readerDone
}

func (s *Server) shutdownServe(
	ctx context.Context,
	cancel context.CancelFunc,
	drainOnEOF bool,
	drainLimit time.Duration,
	stopInterrupt func() bool,
	interruptDone <-chan struct{},
	doInterruptIn func(),
	readerInterrupted *atomic.Bool,
	readerDone <-chan struct{},
	reqWG *sync.WaitGroup,
) {
	s.closeSubscriptions()
	if drainOnEOF {
		if !stopInterrupt() {
			<-interruptDone
		}
		drainDeadline := time.Now().Add(drainLimit)
		waitRequestsBounded(ctx, cancel, s.writer.abort, reqWG, drainLimit)
		cancel()
		s.closeSubscriptions()
		if s.writer.aborted.Load() {
			waitGroupWithAbort(&s.subWG, s.writer.interrupted.Load())
		} else {
			waitRequestsBounded(ctx, cancel, s.writer.abort, &s.subWG, max(time.Until(drainDeadline), 10*time.Millisecond))
		}
		<-readerDone
		return
	}
	cancel()
	doInterruptIn()
	if !stopInterrupt() {
		<-interruptDone
	}
	interrupted := s.writer.abort()
	waitGroupWithAbort(reqWG, interrupted)
	s.closeSubscriptions()
	waitGroupWithAbort(&s.subWG, interrupted)
	if readerInterrupted.Load() {
		if s.InterruptInput != nil {
			<-readerDone
		} else {
			waitChanBounded(readerDone, 200*time.Millisecond)
		}
	}
}

func (s *Server) serveLoop(srvCtx context.Context, lineCh <-chan readResult, maxBytes int, reqWG *sync.WaitGroup) (bool, error) {
	for {
		select {
		case <-srvCtx.Done():
			return false, nil
		case res := <-lineCh:
			if ctxCanceled(srvCtx) {
				return false, nil
			}
			drainOnEOF, done, err := s.dispatchReadResult(srvCtx, res, maxBytes, reqWG)
			if done || err != nil {
				return drainOnEOF, err
			}
		}
	}
}

func (s *Server) dispatchReadResult(srvCtx context.Context, res readResult, maxBytes int, reqWG *sync.WaitGroup) (drainOnEOF, done bool, err error) {
	if errors.Is(res.err, io.EOF) {
		return true, true, nil
	}
	if errors.Is(res.err, errLineTooLong) {
		werr := s.deliverError(nullID, &rpcError{
			Code:    errCodeInvalidRequest,
			Message: fmt.Sprintf("request exceeds maximum line size of %d bytes. Try: send a smaller JSON-RPC message.", maxBytes),
		})
		return false, werr != nil, werr
	}
	if errors.Is(res.err, errLineDrainExceeded) {
		_ = s.deliverError(nullID, &rpcError{
			Code:    errCodeInvalidRequest,
			Message: fmt.Sprintf("request exceeds maximum line size of %d bytes and did not end with a newline. Try: send newline-delimited JSON-RPC messages within the size limit.", maxBytes),
		})
		return false, true, res.err
	}
	if res.err != nil {
		if ctxCanceled(srvCtx) {
			return false, true, nil
		}
		return false, true, fmt.Errorf("read JSON-RPC input: %w", res.err)
	}
	if len(bytes.TrimSpace(res.line)) == 0 {
		return false, false, nil
	}
	if werr := s.handleLine(srvCtx, res.line, maxBytes, reqWG); werr != nil {
		return false, true, werr
	}
	return false, false, nil
}

func (s *Server) handleLine(srvCtx context.Context, line []byte, maxBytes int, reqWG *sync.WaitGroup) error {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return nil
	}
	if trimmed[0] != '{' {
		return s.deliverError(nullID, &rpcError{
			Code:    errCodeInvalidRequest,
			Message: "JSON-RPC message must be a single JSON object (batch arrays are not supported). Try: send one JSON object per line.",
		})
	}
	var req rpcRequest
	if err := json.Unmarshal(trimmed, &req); err != nil {
		return s.deliverError(nullID, &rpcError{
			Code:    errCodeParseError,
			Message: "parse error: " + truncateForError(err.Error(), maxErrorDetailBytes) + ". Try: send valid compact JSON on a single line.",
		})
	}
	reqID, hasID, idErr := validateRequestID(req.ID, maxRequestIDBytesFor(maxBytes))
	if idErr != nil {
		return s.deliverError(nullID, idErr)
	}
	if req.JSONRPC != jsonRPCVersion || req.Method == "" {
		errID := reqID
		if !hasID {
			errID = nullID
		}
		return s.deliverError(errID, &rpcError{
			Code:    errCodeInvalidRequest,
			Message: "request requires jsonrpc \"2.0\" and a non-empty method. Try: set \"jsonrpc\":\"2.0\" and call api.discover to list valid methods.",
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
		return s.deliverError(reqID, &rpcError{
			Code:    errCodeMethodNotFound,
			Message: fmt.Sprintf("unknown method %q. Try: call api.discover to list supported methods.", truncateForError(req.Method, maxErrorDetailBytes)),
		})
	}

	select {
	case s.sem <- struct{}{}:
	default:
		if !hasID {
			return nil
		}
		return s.deliverError(reqID, newDomainRPCError(schema.Error{
			Code:    "server_busy",
			Kind:    client.KindRefused.String(),
			Message: fmt.Sprintf("maximum of %d concurrent requests reached", MaxInFlight),
			Try:     "Wait for an in-flight request to finish or cancel one with $/cancelRequest before retrying.",
			Exit:    engine.ExitCode(client.KindRefused),
		}))
	}

	reqCtx, reqCancel := context.WithCancel(srvCtx)
	idKey, trackCancel := schema.CanonicalJSONRPCID(reqID)
	var entry *inFlightEntry
	if hasID && trackCancel {
		var registered bool
		entry, registered = s.registerInFlight(idKey, reqCancel)
		if !registered {
			reqCancel()
			<-s.sem
			return s.deliverError(reqID, &rpcError{
				Code:    errCodeInvalidRequest,
				Message: fmt.Sprintf("duplicate in-flight request id %s. Try: use a unique id for each concurrent request.", truncateForError(string(reqID), maxErrorDetailBytes)),
			})
		}
	}

	reqWG.Add(1)
	go func() {
		defer reqWG.Done()
		defer func() {
			reqCancel()
			if entry != nil {
				s.unregisterInFlight(idKey, entry)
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
					Message: fmt.Sprintf("internal error: %v. Try: retry the request or capture a debug bundle.", r),
				}
			}
		}()
		res, afterSend, err = spec.handler(reqCtx, call, params)
	}()

	// Do not activate a live subscription if the watch request was cancelled
	// just before the server wrote its result.
	if err == nil && afterSend != nil && reqCtx.Err() != nil {
		err = reqCtx.Err()
	}

	delivered := false
	if hasID {
		delivered = s.deliverResponse(reqID, res, err)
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
	key, ok := schema.CanonicalJSONRPCID(p.ID)
	if !ok {
		return
	}
	s.inFlightMu.Lock()
	entry := s.inFlight[key]
	s.inFlightMu.Unlock()
	if entry != nil {
		entry.cancel()
	}
}

func (s *Server) registerInFlight(key string, cancel context.CancelFunc) (*inFlightEntry, bool) {
	s.inFlightMu.Lock()
	defer s.inFlightMu.Unlock()
	if _, exists := s.inFlight[key]; exists {
		return nil, false
	}
	entry := &inFlightEntry{cancel: cancel}
	s.inFlight[key] = entry
	return entry, true
}

func (s *Server) unregisterInFlight(key string, entry *inFlightEntry) {
	s.inFlightMu.Lock()
	if s.inFlight[key] == entry {
		delete(s.inFlight, key)
	}
	s.inFlightMu.Unlock()
}
