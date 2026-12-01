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
)

type writeReq struct {
	line      []byte
	done      chan error
	cancelled *atomic.Bool
}

func (c *Client) writeLoop() {
	defer close(c.writeDone)
	for {
		select {
		case <-c.closedCh:
			return
		case req := <-c.writeCh:
			if req.cancelled != nil && req.cancelled.Load() {
				req.done <- context.Canceled
				continue
			}
			if c.isClosed() {
				req.done <- c.transportError()
				return
			}
			if _, err := c.out.Write(req.line); err != nil {
				req.done <- fmt.Errorf("write JSON-RPC line: %w", err)
				continue
			}
			req.done <- nil
		}
	}
}

func (c *Client) writeJSON(ctx context.Context, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("encode JSON-RPC message: %w", err)
	}
	line := make([]byte, len(raw)+1)
	copy(line, raw)
	line[len(raw)] = '\n'

	cancelled := &atomic.Bool{}
	req := writeReq{
		line:      line,
		done:      make(chan error, 1),
		cancelled: cancelled,
	}
	select {
	case c.writeCh <- req:
	case <-ctx.Done():
		cancelled.Store(true)
		return ctx.Err()
	case <-c.closedCh:
		cancelled.Store(true)
		return c.transportError()
	}

	select {
	case err := <-req.done:
		return err
	default:
	}

	select {
	case err := <-req.done:
		return err
	case <-ctx.Done():
		cancelled.Store(true)
		select {
		case err := <-req.done:
			return err
		default:
			return ctx.Err()
		}
	case <-c.closedCh:
		cancelled.Store(true)
		select {
		case err := <-req.done:
			return err
		default:
			return c.transportError()
		}
	}
}

func (c *Client) readLoop() {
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
