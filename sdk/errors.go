package sdk

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/iamlakshya/simstim/schema"
)

// Standard JSON-RPC 2.0 error codes and the server domain error code used by
// `api --stdio` (decision 0069).
const (
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603
	CodeDomainError    = -32000
)

var (
	// ErrClosed is returned when a call is made on a closed Client or after the
	// underlying `api --stdio` stream ends.
	ErrClosed = errors.New("sdk: client is closed. Try: open a new Client with sdk.Open")

	// ErrStreamOverflow is returned by EventStream when inbound events outpace
	// the consumer and fill the bounded stream buffer.
	ErrStreamOverflow = errors.New("sdk: event stream buffer is full. Try: read events faster or increase WatchEventsOptions.BufferSize")
)

// RPCError represents a JSON-RPC 2.0 error returned by `api --stdio`.
// For engine, host and policy failures (Code == CodeDomainError), Domain holds
// the structured schema.Error payload.
type RPCError struct {
	Code    int
	Message string
	RawData json.RawMessage
	Domain  *schema.Error
}

// Error implements the error interface, preserving any Try: hint from Domain.
func (e *RPCError) Error() string {
	if e == nil {
		return "<nil>"
	}
	msg := strings.TrimSpace(e.Message)
	if e.Domain != nil && strings.TrimSpace(e.Domain.Message) != "" {
		msg = strings.TrimSpace(e.Domain.Message)
	}
	if msg == "" {
		msg = fmt.Sprintf("JSON-RPC error %d", e.Code)
	}
	if e.Domain != nil {
		if hint := strings.TrimSpace(e.Domain.Try); hint != "" {
			if strings.Contains(msg, "Try:") {
				return msg
			}
			return fmt.Sprintf("%s. Try: %s", strings.TrimSuffix(msg, "."), hint)
		}
	}
	if strings.Contains(msg, "Try:") {
		return fmt.Sprintf("sdk: rpc error %d: %s", e.Code, msg)
	}
	return fmt.Sprintf("sdk: rpc error %d: %s. Try: inspect the request parameters or run api.discover", e.Code, msg)
}

// ErrorCode returns the stable machine-readable domain error code (such as
// "needs_answer", "not_found" or "wall_floor"), or "" for protocol errors.
func (e *RPCError) ErrorCode() string {
	if e == nil || e.Domain == nil {
		return ""
	}
	return e.Domain.Code
}

// Kind returns the domain error category (such as "usage", "not_found",
// "needs_answer", "refused", "timeout" or "cancelled"), or "" for protocol
// errors.
func (e *RPCError) Kind() string {
	if e == nil || e.Domain == nil {
		return ""
	}
	return e.Domain.Kind
}

// ExitCode returns the CLI exit code corresponding to the domain error, or 1
// for protocol errors.
func (e *RPCError) ExitCode() int {
	if e == nil || e.Domain == nil || e.Domain.Exit == 0 {
		return 1
	}
	return e.Domain.Exit
}

// TryHint returns the suggested next step from Domain, or "" if none was sent.
func (e *RPCError) TryHint() string {
	if e == nil || e.Domain == nil {
		return ""
	}
	return e.Domain.Try
}

// IsNeedsAnswer reports whether the server rejected the call because an
// explicit confirmation or answer parameter is required (exit code 4).
func (e *RPCError) IsNeedsAnswer() bool {
	if e == nil || e.Domain == nil {
		return false
	}
	return e.Domain.Kind == "needs_answer" || e.Domain.Code == "needs_answer"
}

// NeedsAnswer decodes the structured NeedsAnswerData payload from Domain.Data
// when IsNeedsAnswer is true.
func (e *RPCError) NeedsAnswer() (schema.NeedsAnswerData, bool) {
	if !e.IsNeedsAnswer() || len(bytes.TrimSpace(e.Domain.Data)) == 0 {
		return schema.NeedsAnswerData{}, false
	}
	var out schema.NeedsAnswerData
	if err := json.Unmarshal(e.Domain.Data, &out); err != nil {
		return schema.NeedsAnswerData{}, false
	}
	return out, true
}

// AsRPCError extracts an *RPCError from err using errors.As.
func AsRPCError(err error) (*RPCError, bool) {
	var re *RPCError
	if errors.As(err, &re) {
		return re, true
	}
	return nil, false
}

func parseRPCError(code int, message string, rawData json.RawMessage) *RPCError {
	re := &RPCError{
		Code:    code,
		Message: message,
		RawData: append(json.RawMessage(nil), rawData...),
	}
	if code == CodeDomainError && len(bytes.TrimSpace(rawData)) > 0 {
		var se schema.Error
		if err := json.Unmarshal(rawData, &se); err == nil && (se.Code != "" || se.Kind != "" || se.Message != "") {
			re.Domain = &se
		}
	}
	return re
}
