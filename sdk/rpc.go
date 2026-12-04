package sdk

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/iamlakshya/simstim/schema"
)

const jsonRPCVersion = "2.0"

var (
	errLineTooLong     = errors.New("JSON-RPC line exceeds maximum allowed size")
	errInvalidJSON     = errors.New("invalid JSON-RPC message")
	errInvalidEnvelope = errors.New("invalid JSON-RPC 2.0 envelope")
)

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
	ch           chan rpcMessage
	onProgress   func(schema.APIProgressNotification)
	onGlobalProg func(schema.APIProgressNotification)
	onResult     func(json.RawMessage)
	onLateResult func(json.RawMessage)

	progMu     sync.Mutex
	progCh     chan schema.APIProgressNotification
	progDone   chan struct{}
	progClosed bool
}

func (pc *pendingCall) enqueueProgress(notif schema.APIProgressNotification) {
	if pc.onProgress == nil && pc.onGlobalProg == nil {
		return
	}
	pc.progMu.Lock()
	if pc.progClosed {
		pc.progMu.Unlock()
		return
	}
	if pc.progCh == nil {
		pc.progCh = make(chan schema.APIProgressNotification, 64)
		pc.progDone = make(chan struct{})
		go func(ch <-chan schema.APIProgressNotification, done chan struct{}, perCall, global func(schema.APIProgressNotification)) {
			defer close(done)
			for p := range ch {
				if perCall != nil {
					perCall(p)
				}
				if global != nil {
					global(p)
				}
			}
		}(pc.progCh, pc.progDone, pc.onProgress, pc.onGlobalProg)
	}
	select {
	case pc.progCh <- notif:
	default:
	}
	pc.progMu.Unlock()
}

func (pc *pendingCall) finishProgress() <-chan struct{} {
	pc.progMu.Lock()
	if !pc.progClosed {
		pc.progClosed = true
		if pc.progCh != nil {
			close(pc.progCh)
		}
	}
	done := pc.progDone
	pc.progMu.Unlock()
	return done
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
	return c.call(ctx, method, params, nil, nil, nil, result)
}

func (c *Client) call(
	ctx context.Context,
	method string,
	params any,
	onProgress func(schema.APIProgressNotification),
	onResult func(json.RawMessage),
	onLateResult func(json.RawMessage),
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

	select {
	case c.callSem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	case <-c.closedCh:
		return c.transportError()
	}
	defer func() { <-c.callSem }()

	idStr := strconv.FormatUint(c.nextID.Add(1), 10)
	idRaw := json.RawMessage(idStr)
	idKey, _ := schema.CanonicalJSONRPCID(idRaw)
	pc := &pendingCall{
		ch:           make(chan rpcMessage, 1),
		onProgress:   onProgress,
		onGlobalProg: c.onProgress,
		onResult:     onResult,
		onLateResult: onLateResult,
	}

	c.pendingMu.Lock()
	if c.isClosed() {
		c.pendingMu.Unlock()
		return c.transportError()
	}
	c.pending[idKey] = pc
	c.pendingMu.Unlock()

	if err := c.writeJSON(ctx, rpcRequest{
		JSONRPC: jsonRPCVersion,
		ID:      idRaw,
		Method:  method,
		Params:  params,
	}, idRaw); err != nil {
		return c.handleCallWriteError(ctx, idKey, method, pc, err, out)
	}

	select {
	case msg := <-pc.ch:
		return c.finishCallResponse(ctx, method, pc, msg, out)
	case <-ctx.Done():
		removed := c.abandonPending(idKey, pc, true)
		if !removed {
			<-pc.ch
		}
		pc.finishProgress()
		if removed {
			c.sendCancel(ctx, idRaw)
		}
		return ctx.Err()
	case <-c.closedCh:
		if !c.abandonPending(idKey, pc, false) {
			return c.finishCallResponseClosed(method, pc, <-pc.ch, out)
		}
		pc.finishProgress()
		return c.transportError()
	}
}

func (c *Client) handleCallWriteError(ctx context.Context, idKey, method string, pc *pendingCall, err error, out any) error {
	canceled := errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
	if !c.abandonPending(idKey, pc, canceled) {
		msg := <-pc.ch
		if canceled {
			pc.finishProgress()
			return err
		}
		return c.finishCallResponse(ctx, method, pc, msg, out)
	}
	pc.finishProgress()
	if canceled {
		return err
	}
	if strings.Contains(err.Error(), "Try:") {
		return fmt.Errorf("sdk: send %s request: %w", method, err)
	}
	return fmt.Errorf("sdk: send %s request: %w. Try: check whether the api --stdio process is still running", method, err)
}

func (c *Client) finishCallResponse(ctx context.Context, method string, pc *pendingCall, msg rpcMessage, out any) error {
	if done := pc.finishProgress(); done != nil {
		select {
		case <-done:
		default:
			select {
			case <-done:
			case <-ctx.Done():
				return ctx.Err()
			case <-c.closedCh:
				return c.transportError()
			}
		}
	}
	return decodeCallResult(method, msg, out)
}

func (c *Client) finishCallResponseClosed(method string, pc *pendingCall, msg rpcMessage, out any) error {
	if done := pc.finishProgress(); done != nil {
		select {
		case <-done:
		default:
		}
	}
	return decodeCallResult(method, msg, out)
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

func (c *Client) abandonPending(idKey string, pc *pendingCall, trackLate bool) bool {
	c.pendingMu.Lock()
	defer c.pendingMu.Unlock()
	if c.pending[idKey] != pc {
		return false
	}
	delete(c.pending, idKey)
	if !trackLate || pc.onLateResult == nil {
		return true
	}
	for len(c.abandoned) >= maxAbandonedCalls && len(c.abandonedOrder) > 0 {
		oldest := c.abandonedOrder[0]
		c.abandonedOrder = c.abandonedOrder[1:]
		delete(c.abandoned, oldest)
	}
	c.abandoned[idKey] = pc.onLateResult
	c.abandonedOrder = append(c.abandonedOrder, idKey)
	return true
}

func (c *Client) sendCancel(ctx context.Context, id json.RawMessage) {
	if c.isClosed() {
		return
	}
	cancelCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cancelWriteTimeout)
	defer cancel()
	_ = c.writeJSON(cancelCtx, rpcNotification{
		JSONRPC: jsonRPCVersion,
		Method:  "$/cancelRequest",
		Params:  schema.APICancelRequestParams{ID: id},
	}, nil)
}

func (c *Client) dispatchMessage(baseCtx context.Context, msg rpcMessage) {
	idKey, hasID := schema.CanonicalJSONRPCID(msg.ID)
	if hasID {
		c.pendingMu.Lock()
		pc := c.pending[idKey]
		delete(c.pending, idKey)
		var late func(json.RawMessage)
		if pc == nil {
			late = c.abandoned[idKey]
			if late != nil {
				delete(c.abandoned, idKey)
				if idx := slices.Index(c.abandonedOrder, idKey); idx >= 0 {
					c.abandonedOrder = slices.Delete(c.abandonedOrder, idx, idx+1)
				}
			}
		}
		c.pendingMu.Unlock()
		if pc != nil {
			if msg.Error == nil && pc.onResult != nil {
				pc.onResult(msg.Result)
			}
			pc.finishProgress()
			pc.ch <- msg
			return
		}
		if late != nil && msg.Error == nil {
			late(msg.Result)
		}
		return
	}
	if msg.Method == "" {
		return
	}
	switch msg.Method {
	case "api.progress":
		c.handleProgress(msg.Params)
	case "events.event":
		c.handleEvent(baseCtx, msg.Params)
	case "events.closed":
		c.handleEventClosed(msg.Params)
	}
}

func (c *Client) handleProgress(raw json.RawMessage) {
	var notif schema.APIProgressNotification
	if err := json.Unmarshal(raw, &notif); err != nil {
		return
	}
	if key, ok := schema.CanonicalJSONRPCID(notif.RequestID); ok {
		c.pendingMu.Lock()
		pc := c.pending[key]
		c.pendingMu.Unlock()
		if pc != nil {
			pc.enqueueProgress(notif)
			return
		}
	}
	c.enqueueGlobalProgress(notif)
}

func (c *Client) enqueueGlobalProgress(notif schema.APIProgressNotification) {
	if c.onProgress == nil {
		return
	}
	c.globalProgMu.Lock()
	if c.globalProgClosed {
		c.globalProgMu.Unlock()
		return
	}
	if c.globalProgCh == nil {
		c.globalProgCh = make(chan schema.APIProgressNotification, 256)
		go func(ch <-chan schema.APIProgressNotification, fn func(schema.APIProgressNotification)) {
			for p := range ch {
				fn(p)
			}
		}(c.globalProgCh, c.onProgress)
	}
	select {
	case c.globalProgCh <- notif:
	default:
	}
	c.globalProgMu.Unlock()
}

func (c *Client) closeGlobalProgress() {
	c.globalProgMu.Lock()
	if !c.globalProgClosed {
		c.globalProgClosed = true
		if c.globalProgCh != nil {
			close(c.globalProgCh)
		}
	}
	c.globalProgMu.Unlock()
}
