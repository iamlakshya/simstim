package sdk

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"sync/atomic"
	"time"

	"github.com/iamlakshya/simstim/schema"
)

const (
	writePending int32 = iota
	writeCompleted
	writeCallerCanceled
)

var errWriteCancelled = errors.New("sdk: write cancelled before transmission")

type writeReq struct {
	line     []byte
	done     chan error
	state    *atomic.Int32
	cancelID json.RawMessage
}

func (c *Client) writeLoop() {
	defer close(c.writeDone)
	for {
		select {
		case <-c.closedCh:
			return
		case req := <-c.writeCh:
			if req.state != nil && req.state.Load() == writeCallerCanceled {
				req.done <- errWriteCancelled
				continue
			}
			if c.isClosed() {
				req.done <- c.transportError()
				return
			}
			if _, err := c.out.Write(req.line); err != nil {
				req.done <- fmt.Errorf("write JSON-RPC line: %w", err)
				c.failWriteTransport(err)
				return
			}
			callerCanceled := req.state != nil && !req.state.CompareAndSwap(writePending, writeCompleted)
			req.done <- nil
			if callerCanceled && len(req.cancelID) > 0 && !c.isClosed() {
				if err := c.writeCancelInline(req.cancelID); err != nil {
					c.failWriteTransport(err)
					return
				}
			}
		}
	}
}

// jsonLineSize checks that payloadLen+1 cannot overflow int and fits within
// maxLineBytes before allocating a framed JSON-RPC line.
func jsonLineSize(payloadLen, maxLineBytes int) (int, error) {
	if payloadLen < 0 || maxLineBytes <= 0 || maxLineBytes > math.MaxInt-1 || payloadLen > math.MaxInt-1 || payloadLen > maxLineBytes-1 {
		var framed uint64
		if payloadLen >= 0 {
			framed = uint64(payloadLen) + 1
		}
		return 0, fmt.Errorf("sdk: outbound JSON-RPC message exceeds %d bytes (%d bytes). Try: send a smaller request or increase Options.MaxLineBytes", maxLineBytes, framed)
	}
	return payloadLen + 1, nil
}

func frameJSONLine(raw []byte, maxLineBytes int) ([]byte, error) {
	size, err := jsonLineSize(len(raw), maxLineBytes)
	if err != nil {
		return nil, err
	}
	line := make([]byte, size)
	copy(line, raw)
	line[len(raw)] = '\n'
	return line, nil
}

func (c *Client) writeCancelInline(id json.RawMessage) error {
	raw, err := json.Marshal(rpcNotification{
		JSONRPC: jsonRPCVersion,
		Method:  "$/cancelRequest",
		Params:  schema.APICancelRequestParams{ID: id},
	})
	if err == nil {
		if line, ferr := frameJSONLine(raw, c.maxLineBytes); ferr == nil {
			if _, werr := c.out.Write(line); werr != nil {
				return fmt.Errorf("write $/cancelRequest: %w", werr)
			}
		}
	}
	return nil
}

func (c *Client) failWriteTransport(err error) {
	if c.isClosed() {
		return
	}
	termErr := fmt.Errorf("sdk: write to api --stdio failed: %w. Try: reopen the Client or inspect Options.Stderr", err)
	c.setCloseErr(termErr)
	c.closeClosedCh()
	_ = c.closeOut()
	c.closeAllStreams(termErr)
}

func (c *Client) interruptInput() bool {
	c.interruptInOnce.Do(func() {
		interrupted := false
		if c.closeInput != nil {
			_ = c.closeInput()
			interrupted = true
		}
		if d, ok := c.in.(interface{ SetReadDeadline(time.Time) error }); ok {
			if d.SetReadDeadline(time.Now()) == nil {
				interrupted = true
			}
		}
		if closer, ok := c.in.(io.Closer); ok {
			_ = closer.Close()
			interrupted = true
		}
		c.inputInterrupted.Store(interrupted)
	})
	return c.inputInterrupted.Load()
}

func (c *Client) closeClosedCh() {
	c.closeChOnce.Do(func() {
		close(c.closedCh)
	})
}

func (c *Client) closeOut() error {
	c.closeOutOnce.Do(func() {
		c.closeOutErr = c.out.Close()
	})
	return c.closeOutErr
}

func (c *Client) shutdownOutput() error {
	var werr error
	c.shutdownOnce.Do(func() {
		c.closeClosedCh()
		idleTimer := time.NewTimer(20 * time.Millisecond)
		select {
		case <-c.writeDone:
			idleTimer.Stop()
		case <-idleTimer.C:
			if d, ok := c.out.(interface{ SetWriteDeadline(time.Time) error }); ok {
				_ = d.SetWriteDeadline(time.Now())
			}
		}
		err := c.closeOut()
		if err != nil && !errors.Is(err, os.ErrClosed) && !errors.Is(err, io.ErrClosedPipe) {
			werr = fmt.Errorf("sdk: close api --stdio stdin: %w. Try: inspect whether the child process exited early", err)
		}
		waitChanBounded(c.writeDone, 200*time.Millisecond)
	})
	return werr
}

func (c *Client) writeJSON(ctx context.Context, v any, cancelID json.RawMessage) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("encode JSON-RPC message: %w", err)
	}
	line, err := frameJSONLine(raw, c.maxLineBytes)
	if err != nil {
		return err
	}

	state := &atomic.Int32{}
	req := writeReq{
		line:     line,
		done:     make(chan error, 1),
		state:    state,
		cancelID: cancelID,
	}
	select {
	case c.writeCh <- req:
	case <-ctx.Done():
		state.Store(writeCallerCanceled)
		return ctx.Err()
	case <-c.closedCh:
		state.Store(writeCallerCanceled)
		return c.transportError()
	}

	select {
	case err := <-req.done:
		if errors.Is(err, errWriteCancelled) {
			return ctx.Err()
		}
		return err
	default:
	}

	select {
	case err := <-req.done:
		if errors.Is(err, errWriteCancelled) {
			return ctx.Err()
		}
		return err
	case <-ctx.Done():
		if !state.CompareAndSwap(writePending, writeCallerCanceled) {
			err := <-req.done
			if errors.Is(err, errWriteCancelled) {
				return ctx.Err()
			}
			return err
		}
		return ctx.Err()
	case <-c.closedCh:
		if !state.CompareAndSwap(writePending, writeCallerCanceled) {
			err := <-req.done
			if errors.Is(err, errWriteCancelled) {
				return c.transportError()
			}
			return err
		}
		return c.transportError()
	}
}

func (c *Client) readLoop(baseCtx context.Context) {
	defer close(c.readDone)
	bufSize := 64 << 10
	if c.maxLineBytes < bufSize {
		bufSize = max(16, c.maxLineBytes+1)
	}
	reader := bufio.NewReaderSize(c.in, bufSize)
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
			c.finishReader(fmt.Errorf("%w from api --stdio: %w", errInvalidJSON, err))
			return
		}
		if err := validateIncomingMessage(msg); err != nil {
			c.finishReader(err)
			return
		}
		c.dispatchMessage(baseCtx, msg)
	}
}

func validateIncomingMessage(msg rpcMessage) error {
	if msg.JSONRPC != jsonRPCVersion {
		return fmt.Errorf("%w from api --stdio: jsonrpc version %q, want %q", errInvalidEnvelope, msg.JSONRPC, jsonRPCVersion)
	}
	idTrim := bytes.TrimSpace(msg.ID)
	hasResult := len(bytes.TrimSpace(msg.Result)) > 0
	hasError := msg.Error != nil
	if len(idTrim) > 0 {
		if msg.Method != "" {
			return fmt.Errorf("%w from api --stdio: unexpected server request %q", errInvalidEnvelope, msg.Method)
		}
		if _, ok := schema.CanonicalJSONRPCID(idTrim); !ok {
			return fmt.Errorf("%w from api --stdio: invalid response id", errInvalidEnvelope)
		}
		if hasResult == hasError {
			return fmt.Errorf("%w from api --stdio: response must contain exactly one of result or error", errInvalidEnvelope)
		}
		return nil
	}
	if msg.Method == "" {
		return fmt.Errorf("%w from api --stdio: message must include an id or method", errInvalidEnvelope)
	}
	if hasResult || hasError {
		return fmt.Errorf("%w from api --stdio: notification must not include result or error", errInvalidEnvelope)
	}
	return nil
}

func (c *Client) finishReader(readErr error) {
	var termErr error
	switch {
	case c.isClosed():
		termErr = c.transportError()
	case errors.Is(readErr, io.EOF):
		if c.waitDone != nil {
			// Give cmd.Wait and stderrRelay a brief moment to finish copying
			// the child's stderr buffer before reading the diagnostic tail.
			waitChanBounded(c.waitDone, 100*time.Millisecond)
		}
		if c.stderr != nil {
			waitChanBounded(c.stderr.drainDone, 100*time.Millisecond)
		}
		if tail := c.stderrTail(); tail != "" {
			termErr = fmt.Errorf("sdk: api --stdio closed stdout unexpectedly (%s). Try: check client logs or reopen the Client", tail)
		} else {
			termErr = fmt.Errorf("sdk: api --stdio closed stdout unexpectedly: %w. Try: reopen the Client or inspect Options.Stderr", io.ErrUnexpectedEOF)
		}
	case errors.Is(readErr, errLineTooLong):
		termErr = fmt.Errorf("sdk: inbound JSON-RPC message exceeded %d bytes. Try: increase Options.MaxLineBytes or request a smaller response", c.maxLineBytes)
	case errors.Is(readErr, errInvalidJSON), errors.Is(readErr, errInvalidEnvelope):
		termErr = fmt.Errorf("sdk: %w. Try: ensure stdout carries only api --stdio traffic", readErr)
	default:
		termErr = fmt.Errorf("sdk: read from api --stdio: %w. Try: reopen the Client or inspect Options.Stderr", readErr)
	}
	c.setCloseErr(termErr)
	_ = c.shutdownOutput()
	if !errors.Is(readErr, io.EOF) {
		_ = c.interruptInput()
	}
	c.closeAllStreams(termErr)
}

func readBoundedLine(r *bufio.Reader, maxBytes int) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if maxBytes < len(buf) || len(chunk) > maxBytes-len(buf) {
			return nil, errLineTooLong
		}
		buf = append(buf, chunk...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err == nil {
			return bytes.TrimRight(buf, "\r\n"), nil
		}
		if errors.Is(err, io.EOF) {
			if len(buf) == 0 {
				return nil, io.EOF
			}
			return bytes.TrimRight(buf, "\r\n"), nil
		}
		return nil, fmt.Errorf("read JSON-RPC line: %w", err)
	}
}
