package sdk

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/schema"
)

const jsonRPCVersion = "2.0"

var errLineTooLong = errors.New("JSON-RPC line exceeds maximum allowed size")

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  any             `json:"params,omitempty"`
}

type rpcNotification struct {
	JSONRPC string `json:"jsonrpc"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type rpcWireError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcWireError   `json:"error,omitempty"`
}

type pendingCall struct {
	ch         chan rpcMessage
	onProgress func(schema.APIProgressNotification)
	onResult   func(json.RawMessage)
}

// Call sends a raw JSON-RPC 2.0 request to `api --stdio` and unmarshals the
// result into result when non-nil. Use Call for newly discovered experimental
// methods before a typed wrapper exists.
func (c *Client) Call(ctx context.Context, method string, params any, result any) error {
	if c == nil {
		return ErrClosed
	}
	if strings.TrimSpace(method) == "" {
		return errors.New("sdk: method name is required. Try: call Discover to list supported methods")
	}
	return c.call(ctx, method, params, nil, nil, result)
}

func (c *Client) call(
	ctx context.Context,
	method string,
	params any,
	onProgress func(schema.APIProgressNotification),
	onResult func(json.RawMessage),
	out any,
) error {
	if c == nil {
		return ErrClosed
	}
	if ctx == nil {
		return errors.New("sdk: nil context. Try: pass context.Background() or a cancellable context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.isClosed() {
		return c.transportError()
	}

	idStr := strconv.FormatUint(c.nextID.Add(1), 10)
	idRaw := json.RawMessage(idStr)
	pc := &pendingCall{
		ch:         make(chan rpcMessage, 1),
		onProgress: onProgress,
		onResult:   onResult,
	}

	c.pendingMu.Lock()
	if c.isClosed() {
		c.pendingMu.Unlock()
		return c.transportError()
	}
	c.pending[idStr] = pc
	c.pendingMu.Unlock()

	if err := c.writeJSON(rpcRequest{
		JSONRPC: jsonRPCVersion,
		ID:      idRaw,
		Method:  method,
		Params:  params,
	}); err != nil {
		c.removePending(idStr)
		return fmt.Errorf("sdk: send %s request: %w. Try: check whether the api --stdio process is still running", method, err)
	}

	select {
	case msg := <-pc.ch:
		return decodeCallResult(method, msg, out)
	case <-ctx.Done():
		c.removePending(idStr)
		c.sendCancel(idRaw)
		return ctx.Err()
	case <-c.closedCh:
		c.removePending(idStr)
		select {
		case msg := <-pc.ch:
			return decodeCallResult(method, msg, out)
		default:
			return c.transportError()
		}
	}
}

func decodeCallResult(method string, msg rpcMessage, out any) error {
	if msg.Error != nil {
		return parseRPCError(msg.Error.Code, msg.Error.Message, msg.Error.Data)
	}
	if out == nil || len(bytes.TrimSpace(msg.Result)) == 0 {
		return nil
	}
	if err := json.Unmarshal(msg.Result, out); err != nil {
		return fmt.Errorf("sdk: decode %s result: %w. Try: verify client and server schema versions with api.discover", method, err)
	}
	return nil
}

func (c *Client) removePending(idKey string) {
	c.pendingMu.Lock()
	delete(c.pending, idKey)
	c.pendingMu.Unlock()
}

func (c *Client) sendCancel(id json.RawMessage) {
	if c.isClosed() {
		return
	}
	_ = c.writeJSON(rpcNotification{
		JSONRPC: jsonRPCVersion,
		Method:  "$/cancelRequest",
		Params:  schema.APICancelRequestParams{ID: id},
	})
}

func (c *Client) writeJSON(v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("encode JSON-RPC message: %w", err)
	}
	line := make([]byte, len(raw)+1)
	copy(line, raw)
	line[len(raw)] = '\n'

	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if _, err := c.out.Write(line); err != nil {
		return fmt.Errorf("write JSON-RPC line: %w", err)
	}
	return nil
}

func (c *Client) readLoop() {
	defer close(c.readDone)
	reader := bufio.NewReaderSize(c.in, 64<<10)
	for {
		line, err := readBoundedLine(reader, c.maxLineBytes)
		if err != nil {
			c.finishReader(err)
			return
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}
		var msg rpcMessage
		if err := json.Unmarshal(trimmed, &msg); err != nil {
			c.finishReader(fmt.Errorf("sdk: invalid JSON-RPC message from api --stdio: %w. Try: ensure stdout carries only api --stdio traffic", err))
			return
		}
		c.dispatchMessage(msg)
	}
}

func (c *Client) finishReader(readErr error) {
	var termErr error
	switch {
	case c.isClosed():
		termErr = ErrClosed
	case errors.Is(readErr, io.EOF):
		if c.waitDone != nil {
			// Give cmd.Wait a brief moment to finish copying the child's
			// stderr buffer before reading the diagnostic tail.
			timer := time.NewTimer(100 * time.Millisecond)
			select {
			case <-c.waitDone:
				timer.Stop()
			case <-timer.C:
			}
		}
		if tail := c.stderrTail(); tail != "" {
			termErr = fmt.Errorf("sdk: api --stdio closed stdout unexpectedly (%s). Try: check client logs or reopen the Client", tail)
		} else {
			termErr = fmt.Errorf("sdk: api --stdio closed stdout unexpectedly: %w. Try: reopen the Client or inspect Options.Stderr", io.ErrUnexpectedEOF)
		}
	case errors.Is(readErr, errLineTooLong):
		termErr = fmt.Errorf("sdk: inbound JSON-RPC message exceeded %d bytes. Try: increase Options.MaxLineBytes or request a smaller response", c.maxLineBytes)
	default:
		termErr = fmt.Errorf("sdk: read from api --stdio: %w. Try: reopen the Client or inspect Options.Stderr", readErr)
	}
	c.setCloseErr(termErr)
	_ = c.shutdownOutput()
	c.closeAllStreams(termErr)
}

func (c *Client) dispatchMessage(msg rpcMessage) {
	idKey, hasID := canonicalIDKey(msg.ID)
	if hasID {
		c.pendingMu.Lock()
		pc := c.pending[idKey]
		delete(c.pending, idKey)
		c.pendingMu.Unlock()
		if pc == nil {
			return
		}
		if msg.Error == nil && pc.onResult != nil {
			pc.onResult(msg.Result)
		}
		pc.ch <- msg
		return
	}
	if msg.Method == "" {
		return
	}
	switch msg.Method {
	case "api.progress":
		c.handleProgress(msg.Params)
	case "events.event":
		c.handleEvent(msg.Params)
	}
}

func (c *Client) handleProgress(raw json.RawMessage) {
	var notif schema.APIProgressNotification
	if err := json.Unmarshal(raw, &notif); err != nil {
		return
	}
	var perCall func(schema.APIProgressNotification)
	if key, ok := canonicalIDKey(notif.RequestID); ok {
		c.pendingMu.Lock()
		if pc := c.pending[key]; pc != nil {
			perCall = pc.onProgress
		}
		c.pendingMu.Unlock()
	}
	if perCall != nil {
		perCall(notif)
	}
	if c.onProgress != nil {
		c.onProgress(notif)
	}
}

func (c *Client) handleEvent(raw json.RawMessage) {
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
	}
}

func canonicalIDKey(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", false
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, trimmed); err != nil {
		return "", false
	}
	return compact.String(), true
}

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
