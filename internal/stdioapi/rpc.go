// Package stdioapi implements the experimental newline-delimited JSON-RPC 2.0
// adapter (`api --stdio`) over internal/engine (decisions 0066, 0068, 0069).
//
// It reads one compact JSON-RPC 2.0 message per line from stdin and writes
// JSON-RPC 2.0 responses and notifications to stdout. Nothing listens on any
// network port or Unix socket.
package stdioapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/schema"
)

// Protocol limits and standard JSON-RPC 2.0 error codes.
const (
	// MaxLineBytes bounds a single inbound or outbound JSON-RPC line (4 MiB).
	MaxLineBytes = 4 << 20
	// MaxInFlight bounds concurrent JSON-RPC request handlers.
	MaxInFlight = 16
	// MaxSubscriptions bounds concurrent live events.watch streams.
	MaxSubscriptions = 16
	// DefaultEOFDrainTimeout bounds how long Serve waits for in-flight requests
	// to finish after stdin reaches EOF when an individual request has no
	// shorter deadline.
	DefaultEOFDrainTimeout = 30 * time.Minute

	jsonRPCVersion = "2.0"

	errCodeParseError     = -32700
	errCodeInvalidRequest = -32600
	errCodeMethodNotFound = -32601
	errCodeInvalidParams  = -32602
	errCodeInternalError  = -32603
	errCodeDomainError    = -32000
)

var (
	errLineTooLong       = errors.New("JSON-RPC line exceeds maximum allowed size")
	errLineDrainExceeded = errors.New("JSON-RPC oversized line exceeded resynchronisation drain limit")
	errEncodeMessage     = errors.New("encode JSON-RPC message")
	errResponseTooLarge  = errors.New("JSON-RPC response exceeds maximum line size")
	errTransportWrite    = errors.New("write JSON-RPC line")
	errTransportClosed   = errors.New("JSON-RPC output stream closed")
	nullID               = json.RawMessage("null")
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcNotification struct {
	JSONRPC string `json:"jsonrpc"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

func (e *rpcError) Error() string { return e.Message }

type lineWriter struct {
	mu          sync.Mutex
	w           io.Writer
	maxBytes    int
	aborted     atomic.Bool
	abortOnce   sync.Once
	interrupted atomic.Bool
}

func (lw *lineWriter) encodeJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errEncodeMessage, err)
	}
	safe := api.JSONSafe(raw)
	limit := lw.maxBytes
	if limit <= 0 {
		limit = MaxLineBytes
	}
	if len(safe)+1 > limit {
		return nil, fmt.Errorf("%w (%d bytes, limit %d bytes)", errResponseTooLarge, len(safe)+1, limit)
	}
	line := make([]byte, len(safe)+1)
	copy(line, safe)
	line[len(safe)] = '\n'
	return line, nil
}

func (lw *lineWriter) writeLine(line []byte) error {
	if lw.aborted.Load() {
		return errTransportClosed
	}
	lw.mu.Lock()
	defer lw.mu.Unlock()
	if lw.aborted.Load() {
		return errTransportClosed
	}
	if _, err := lw.w.Write(line); err != nil {
		return fmt.Errorf("%w: %w", errTransportWrite, err)
	}
	return nil
}

func (lw *lineWriter) writeJSON(v any) error {
	line, err := lw.encodeJSON(v)
	if err != nil {
		return err
	}
	return lw.writeLine(line)
}

func (lw *lineWriter) abort() bool {
	lw.aborted.Store(true)
	lw.abortOnce.Do(func() {
		lw.interrupted.Store(interruptWriter(lw.w))
	})
	return lw.interrupted.Load()
}

func isTransportWriteError(err error) bool {
	return errors.Is(err, errTransportWrite)
}

func interruptReader(r io.Reader) bool {
	if d, ok := r.(interface{ SetReadDeadline(time.Time) error }); ok {
		if d.SetReadDeadline(time.Now()) == nil {
			return true
		}
	}
	if c, ok := r.(io.Closer); ok {
		_ = c.Close()
		return true
	}
	return false
}

func interruptWriter(w io.Writer) bool {
	interrupted := false
	if d, ok := w.(interface{ SetWriteDeadline(time.Time) error }); ok {
		if d.SetWriteDeadline(time.Now()) == nil {
			interrupted = true
		}
	}
	if c, ok := w.(io.Closer); ok {
		_ = c.Close()
		interrupted = true
	}
	return interrupted
}

// readBoundedLine reads one '\n'-delimited line up to maxBytes. When a line
// exceeds maxBytes, it drains up to maxDrain additional bytes looking for '\n'
// (or EOF): if found within maxDrain it returns errLineTooLong so the server
// can reply and continue; otherwise it returns errLineDrainExceeded.
func readBoundedLine(r *bufio.Reader, maxBytes, maxDrain int) ([]byte, error) {
	var buf bytes.Buffer
	oversized := false
	drained := 0

	for {
		chunk, err := r.ReadSlice('\n')
		switch {
		case oversized:
			drained += len(chunk)
		case buf.Len()+len(chunk) > maxBytes:
			oversized = true
			drained = buf.Len() + len(chunk) - maxBytes
			buf.Reset()
		default:
			_, _ = buf.Write(chunk)
		}

		if oversized && drained > maxDrain {
			return nil, errLineDrainExceeded
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err == nil {
			if oversized {
				return nil, errLineTooLong
			}
			return bytes.TrimRight(buf.Bytes(), "\r\n"), nil
		}
		if !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("read JSON-RPC line: %w", err)
		}
		if oversized {
			return nil, errLineTooLong
		}
		if buf.Len() == 0 {
			return nil, io.EOF
		}
		return bytes.TrimRight(buf.Bytes(), "\r\n"), nil
	}
}

func validateRequestID(raw json.RawMessage) (id json.RawMessage, hasID bool, err *rpcError) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, false, nil
	}
	if bytes.Equal(trimmed, nullID) {
		return nullID, true, &rpcError{
			Code:    errCodeInvalidRequest,
			Message: "request id must be a string or number, not null. Try: set id to a string or integer.",
		}
	}
	switch trimmed[0] {
	case '"':
		var s string
		if uerr := json.Unmarshal(trimmed, &s); uerr != nil {
			return nullID, true, &rpcError{
				Code:    errCodeInvalidRequest,
				Message: "invalid string request id. Try: set id to a valid JSON string or integer.",
			}
		}
		return trimmed, true, nil
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		var n json.Number
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if uerr := dec.Decode(&n); uerr != nil {
			return nullID, true, &rpcError{
				Code:    errCodeInvalidRequest,
				Message: "invalid numeric request id. Try: set id to a valid JSON integer or string.",
			}
		}
		return trimmed, true, nil
	default:
		return nullID, true, &rpcError{
			Code:    errCodeInvalidRequest,
			Message: "request id must be a string or number. Try: set id to a JSON string or integer.",
		}
	}
}

func canonicalIDKey(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, nullID) {
		return "", false
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, trimmed); err != nil {
		return "", false
	}
	return compact.String(), true
}

// decodeParams strictly decodes a JSON-RPC object params payload into T,
// rejecting non-objects, unknown fields and trailing data with -32602.
func decodeParams[T any](raw json.RawMessage) (T, *rpcError) {
	var zero T
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, nullID) {
		return zero, nil
	}
	if trimmed[0] != '{' {
		return zero, &rpcError{
			Code:    errCodeInvalidParams,
			Message: "params must be a JSON object. Try: pass named fields in a JSON object.",
		}
	}
	var out T
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return zero, &rpcError{
			Code:    errCodeInvalidParams,
			Message: "invalid params: " + strings.TrimPrefix(err.Error(), "json: ") + ". Try: call api.discover to check the accepted fields.",
		}
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return zero, &rpcError{
			Code:    errCodeInvalidParams,
			Message: "invalid params: unexpected trailing data. Try: send a single JSON object in params.",
		}
	}
	return out, nil
}

func invalidParamsError(msg, try string) *rpcError {
	if try != "" {
		msg = strings.TrimRight(msg, ".") + ". Try: " + try
	}
	return &rpcError{
		Code:    errCodeInvalidParams,
		Message: msg,
	}
}

func toRPCError(err error) *rpcError {
	if err == nil {
		return nil
	}
	var re *rpcError
	if errors.As(err, &re) {
		return re
	}
	ee := engine.FromError(err)
	se := ee.SchemaError()
	return &rpcError{
		Code:    errCodeDomainError,
		Message: se.Message,
		Data:    se,
	}
}

func newDomainRPCError(se schema.Error) *rpcError {
	return &rpcError{
		Code:    errCodeDomainError,
		Message: se.Message,
		Data:    se,
	}
}

func (s *Server) deliverResponse(reqID json.RawMessage, res any, err error) bool {
	if err != nil {
		s.deliverError(reqID, toRPCError(err))
		return false
	}
	werr := s.writeResult(reqID, res)
	if werr == nil {
		return true
	}
	switch {
	case errors.Is(werr, errResponseTooLarge):
		s.deliverError(reqID, newDomainRPCError(schema.Error{
			Code:    "response_too_large",
			Kind:    client.KindFailed.String(),
			Message: fmt.Sprintf("response exceeds maximum frame size of %d bytes", s.effectiveMaxLineBytes()),
			Try:     "Narrow the request (for example filter by host or pass a smaller limit or max_bytes).",
			Exit:    engine.ExitCode(client.KindFailed),
		}))
	case errors.Is(werr, errEncodeMessage):
		s.deliverError(reqID, &rpcError{
			Code:    errCodeInternalError,
			Message: "internal error: failed to encode response. Try: retry the request or narrow the query.",
		})
	case isTransportWriteError(werr):
		if !s.writer.aborted.Load() {
			s.failTransport(werr)
		}
	}
	return false
}

func (s *Server) deliverError(reqID json.RawMessage, re *rpcError) {
	werr := s.writeError(reqID, re)
	if werr == nil {
		return
	}
	if errors.Is(werr, errEncodeMessage) || errors.Is(werr, errResponseTooLarge) {
		werr = s.writeError(reqID, &rpcError{
			Code:    errCodeInternalError,
			Message: "internal error: failed to encode error response. Try: retry the request.",
		})
	}
	if isTransportWriteError(werr) && !s.writer.aborted.Load() {
		s.failTransport(werr)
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
	err := s.writer.writeJSON(rpcNotification{
		JSONRPC: jsonRPCVersion,
		Method:  method,
		Params:  params,
	})
	if isTransportWriteError(err) && !s.writer.aborted.Load() {
		s.failTransport(err)
	}
	return err
}

func ctxCanceled(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return true
	default:
		return false
	}
}

func waitRequestsBounded(ctx context.Context, cancel context.CancelFunc, abortWrite func() bool, reqWG *sync.WaitGroup, limit time.Duration) {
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
		interrupted := abortWrite != nil && abortWrite()
		waitDoneAfterAbort(done, interrupted)
	case <-timer.C:
		cancel()
		interrupted := abortWrite != nil && abortWrite()
		waitDoneAfterAbort(done, interrupted)
	}
}

func waitGroupWithAbort(wg *sync.WaitGroup, writerInterrupted bool) {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	waitDoneAfterAbort(done, writerInterrupted)
}

func waitDoneAfterAbort(done <-chan struct{}, writerInterrupted bool) {
	if writerInterrupted {
		<-done
		return
	}
	waitChanBounded(done, 200*time.Millisecond)
}

func waitChanBounded(ch <-chan struct{}, d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
	}
}
