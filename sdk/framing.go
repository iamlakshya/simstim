package sdk

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

func (c *Client) writeCancelInline(id json.RawMessage) error {
	raw, err := json.Marshal(rpcNotification{
		JSONRPC: jsonRPCVersion,
		Method:  "$/cancelRequest",
		Params:  schema.APICancelRequestParams{ID: id},
	})
	if err == nil && len(raw)+1 <= c.maxLineBytes {
		line := make([]byte, len(raw)+1)
		copy(line, raw)
		line[len(raw)] = '\n'
		if _, werr := c.out.Write(line); werr != nil {
			return fmt.Errorf("write $/cancelRequest: %w", werr)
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
	_ = c.out.Close()
	c.closeAllStreams(termErr)
}

func (c *Client) writeJSON(ctx context.Context, v any, cancelID json.RawMessage) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("encode JSON-RPC message: %w", err)
	}
	if len(raw)+1 > c.maxLineBytes {
		return fmt.Errorf("sdk: outbound JSON-RPC message exceeds %d bytes (%d bytes). Try: send a smaller request or increase Options.MaxLineBytes", c.maxLineBytes, len(raw)+1)
	}
	line := make([]byte, len(raw)+1)
	copy(line, raw)
	line[len(raw)] = '\n'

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
	bufSize := min(64<<10, max(16, c.maxLineBytes+1))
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
			c.finishReader(fmt.Errorf("sdk: invalid JSON-RPC message from api --stdio: %w. Try: ensure stdout carries only api --stdio traffic", err))
			return
		}
		c.dispatchMessage(baseCtx, msg)
	}
}

func (c *Client) finishReader(readErr error) {
	var termErr error
	switch {
	case c.isClosed():
		termErr = ErrClosed
	case errors.Is(readErr, io.EOF):
		if c.waitDone != nil {
			// Give cmd.Wait and stderrRelay a brief moment to finish copying
			// the child's stderr buffer before reading the diagnostic tail.
			waitChanBounded(c.waitDone, 100*time.Millisecond)
		}
		if c.stderr != nil {
			waitChanBounded(c.stderr.done, 100*time.Millisecond)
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
	if !errors.Is(readErr, io.EOF) {
		_ = c.interruptInput()
	}
	c.closeAllStreams(termErr)
}

func readBoundedLine(r *bufio.Reader, maxBytes int) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if len(buf)+len(chunk) > maxBytes {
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
