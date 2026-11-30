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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/schema"
)

// Protocol limits and standard JSON-RPC 2.0 error codes.
const (
	// MaxLineBytes bounds a single inbound JSON-RPC request line (4 MiB).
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
	errLineTooLong = errors.New("JSON-RPC line exceeds maximum allowed size")
	nullID         = json.RawMessage("null")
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
	mu sync.Mutex
	w  io.Writer
}

func (lw *lineWriter) writeJSON(v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("encode JSON-RPC message: %w", err)
	}
	safe := api.JSONSafe(raw)
	line := make([]byte, len(safe)+1)
	copy(line, safe)
	line[len(safe)] = '\n'

	lw.mu.Lock()
	defer lw.mu.Unlock()
	if _, err := lw.w.Write(line); err != nil {
		return fmt.Errorf("write JSON-RPC line: %w", err)
	}
	return nil
}

// readBoundedLine reads one '\n'-delimited line up to maxBytes. When a line
// exceeds maxBytes, it drains up to the next '\n' (or EOF) and returns
// errLineTooLong so the server can reject the oversized message and continue.
func readBoundedLine(r *bufio.Reader, maxBytes int) ([]byte, error) {
	var buf []byte
	oversized := false
	for {
		chunk, err := r.ReadSlice('\n')
		if !oversized {
			if len(buf)+len(chunk) > maxBytes {
				oversized = true
				buf = nil
			} else {
				buf = append(buf, chunk...)
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if oversized {
					return nil, errLineTooLong
				}
				if len(buf) == 0 {
					return nil, io.EOF
				}
				return bytes.TrimRight(buf, "\r\n"), nil
			}
			return nil, fmt.Errorf("read JSON-RPC line: %w", err)
		}
		if oversized {
			return nil, errLineTooLong
		}
		return bytes.TrimRight(buf, "\r\n"), nil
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
			Message: "request id must be a string or number, not null",
		}
	}
	switch trimmed[0] {
	case '"':
		var s string
		if uerr := json.Unmarshal(trimmed, &s); uerr != nil {
			return nullID, true, &rpcError{Code: errCodeInvalidRequest, Message: "invalid string request id"}
		}
		return trimmed, true, nil
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		var n json.Number
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if uerr := dec.Decode(&n); uerr != nil {
			return nullID, true, &rpcError{Code: errCodeInvalidRequest, Message: "invalid numeric request id"}
		}
		return trimmed, true, nil
	default:
		return nullID, true, &rpcError{
			Code:    errCodeInvalidRequest,
			Message: "request id must be a string or number",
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
			Message: "params must be a JSON object",
		}
	}
	var out T
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return zero, &rpcError{
			Code:    errCodeInvalidParams,
			Message: "invalid params: " + strings.TrimPrefix(err.Error(), "json: "),
		}
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return zero, &rpcError{
			Code:    errCodeInvalidParams,
			Message: "invalid params: unexpected trailing data",
		}
	}
	return out, nil
}

func invalidParamsError(msg string) *rpcError {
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
