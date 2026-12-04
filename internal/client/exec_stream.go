package client

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/proto"
)

// readExecStartResponse reads and validates the initial TResponse frame from
// ssh-exec or sandbox exec while respecting ctx cancellation.
func readExecStartResponse(ctx context.Context, r *bufio.Reader, onCancel func(), label, hostName string) error {
	f, err := readFrameCtx(ctx, r, onCancel)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("%s did not answer: %w", label, err)
	}
	if f.Type != proto.TResponse {
		return fmt.Errorf("%s sent unexpected frame %#02x", label, byte(f.Type))
	}
	var resp proto.Response
	if err := json.Unmarshal(f.Payload, &resp); err != nil {
		return fmt.Errorf("decode %s reply: %w", label, err)
	}
	if !resp.OK {
		if resp.Error != nil {
			if hostName != "" {
				return hostErrorOn(hostName, resp.Error)
			}
			return hostError(resp.Error)
		}
		return fmt.Errorf("%s refused to start", label)
	}
	return nil
}

func newRemoteExecStream(r *bufio.Reader, w *proto.Writer, stopTransport func(), waitTransport func() error) *remoteExecStream {
	outR, outW := io.Pipe()
	errR, errW := io.Pipe()
	es := &remoteExecStream{
		stopTransport: stopTransport,
		waitTransport: waitTransport,
		w:             w,
		outR:          outR,
		errR:          errR,
		done:          make(chan struct{}),
	}
	es.stdin = &protoStdinWriter{w: w}
	go es.readLoop(r, outW, errW)
	return es
}

type protoStdinWriter struct {
	mu     sync.Mutex
	w      *proto.Writer
	closed bool
}

func (p *protoStdinWriter) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return 0, io.ErrClosedPipe
	}
	for off := 0; off < len(b); off += 32 << 10 {
		end := min(off+32<<10, len(b))
		if err := p.w.Write(proto.TInput, b[off:end]); err != nil {
			return off, err
		}
	}
	return len(b), nil
}

func (p *protoStdinWriter) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	return p.w.Write(proto.TInput, nil)
}

type remoteExecStream struct {
	stopTransport func()
	waitTransport func() error
	w             *proto.Writer
	stdin         *protoStdinWriter
	outR          *io.PipeReader
	errR          *io.PipeReader

	done      chan struct{}
	exitCode  int
	readErr   error
	closing   atomic.Bool
	closeOnce sync.Once
	closeErr  error
}

func (e *remoteExecStream) readLoop(r *bufio.Reader, outW, errW *io.PipeWriter) {
	defer close(e.done)
	defer outW.Close()
	defer errW.Close()
	e.exitCode = 1
	for {
		f, err := proto.Read(r)
		if err != nil {
			if errors.Is(err, io.EOF) {
				e.recordReadErr(fmt.Errorf("exec stream closed before exit status: %w", io.ErrUnexpectedEOF))
			} else {
				e.recordReadErr(fmt.Errorf("read exec stream: %w", err))
			}
			return
		}
		if e.handleFrame(f, outW, errW) {
			return
		}
	}
}

func (e *remoteExecStream) handleFrame(f proto.Frame, outW, errW *io.PipeWriter) (stop bool) {
	switch f.Type {
	case proto.TOutput:
		return e.handleOutputFrame(f.Payload, outW, errW)
	case proto.TError:
		e.handleErrorFrame(f.Payload)
		return false
	case proto.TEnded:
		var ended proto.Ended
		if err := json.Unmarshal(f.Payload, &ended); err != nil {
			e.recordReadErr(fmt.Errorf("decode exec exit status: %w", err))
			return true
		}
		e.exitCode = ended.ExitCode
		return true
	default:
		return false
	}
}

func (e *remoteExecStream) handleOutputFrame(payload []byte, outW, errW *io.PipeWriter) (stop bool) {
	if len(payload) < 2 {
		return false
	}
	var dst *io.PipeWriter
	switch payload[0] {
	case 1:
		dst = outW
	case 2:
		dst = errW
	default:
		return false
	}
	_, werr := dst.Write(payload[1:])
	return werr != nil && e.closing.Load()
}

func (e *remoteExecStream) handleErrorFrame(payload []byte) {
	var pe proto.Error
	if err := json.Unmarshal(payload, &pe); err != nil {
		e.recordReadErr(fmt.Errorf("decode exec error frame: %w", err))
		return
	}
	e.recordReadErr(hostError(&pe))
}

func (e *remoteExecStream) recordReadErr(err error) {
	if e.readErr == nil {
		e.readErr = err
	}
}

func (e *remoteExecStream) Stdin() io.WriteCloser { return e.stdin }
func (e *remoteExecStream) Stdout() io.Reader     { return e.outR }
func (e *remoteExecStream) Stderr() io.Reader     { return e.errR }

func (e *remoteExecStream) Resize(cols, rows int) error {
	return e.w.WriteJSON(proto.TResize, proto.Resize{Cols: cols, Rows: rows})
}

func (e *remoteExecStream) Signal(name string) error {
	if e.closing.Load() {
		return io.ErrClosedPipe
	}
	return e.w.WriteJSON(proto.TEvent, api.SSHSignalEvent{Signal: name})
}

func (e *remoteExecStream) Wait() (int, error) {
	<-e.done
	if e.readErr != nil {
		return 1, e.readErr
	}
	return e.exitCode, nil
}

func (e *remoteExecStream) Close() error {
	e.closeOnce.Do(func() {
		e.closing.Store(true)
		// Unblock readLoop if it is blocked writing to unread output pipes,
		// stop the remote transport to unblock proto.Read, and join readLoop
		// before calling waitTransport (which invokes cmd.Wait).
		_ = e.outR.Close()
		_ = e.errR.Close()
		if e.stopTransport != nil {
			e.stopTransport()
		}
		<-e.done
		if e.waitTransport != nil {
			e.closeErr = e.waitTransport()
		}
	})
	return e.closeErr
}
