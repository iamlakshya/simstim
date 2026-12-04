package host

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/keys"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/term"
	"github.com/iamlakshya/simstim/internal/version"
)

// pickEscFlush is how long the input filter may hold an unfinished key
// sequence before it goes to the session as it is. A lone ESC never waits.
const pickEscFlush = 15 * time.Millisecond

// pickDoubleTap is how long a single detach-key press waits for a second press
// (which sends the key itself to the session) before detaching, matching the
// laptop client's attach pump.
const pickDoubleTap = 400 * time.Millisecond

const (
	// pickHelloTimeout bounds the THello handshake so a stalled holder never
	// freezes the user's terminal in raw mode.
	pickHelloTimeout = 5 * time.Second
	// pickWriteTimeout bounds each socket write from the pump's select loop.
	pickWriteTimeout = 5 * time.Second
)

// pickDetach is the default key that detaches. Phones send it as the legacy byte.
var pickDetach = keys.Key{Code: '\\', Mods: keys.ModCtrl}

// pickPump carries one attach between a terminal and a holder's socket. The
// session's bytes reach the terminal unchanged; only the detach key is kept back.
type pickPump struct {
	conn         io.ReadWriter
	out          io.Writer
	size         func() (cols, rows int)
	winch        <-chan os.Signal
	detach       keys.Key
	doubleTap    time.Duration
	helloTimeout time.Duration
	writeTimeout time.Duration

	w       *proto.Writer
	filter  *keys.Filter
	tracker *term.Tracker
	cu      term.Catchup
	swallow bool
}

func (p *pickPump) helloDeadline() time.Duration {
	if p.helloTimeout > 0 {
		return p.helloTimeout
	}
	return pickHelloTimeout
}

func (p *pickPump) writeDeadline() time.Duration {
	if p.writeTimeout > 0 {
		return p.writeTimeout
	}
	return pickWriteTimeout
}

func (p *pickPump) writeInput(payload []byte) error {
	if wd, ok := p.conn.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = wd.SetWriteDeadline(time.Now().Add(p.writeDeadline()))
		defer func() { _ = wd.SetWriteDeadline(time.Time{}) }()
	}
	if err := p.w.Write(proto.TInput, payload); err != nil {
		return fmt.Errorf("write to session: %w", err)
	}
	return nil
}

func (p *pickPump) writeJSON(typ proto.Type, v any) error {
	if wd, ok := p.conn.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = wd.SetWriteDeadline(time.Now().Add(p.writeDeadline()))
		defer func() { _ = wd.SetWriteDeadline(time.Time{}) }()
	}
	if err := p.w.WriteJSON(typ, v); err != nil {
		return fmt.Errorf("write to session: %w", err)
	}
	return nil
}

// pickEnd says how an attach ended: the user detached, or the program ended.
type pickEnd struct {
	ended *proto.Ended
}

// run attaches to session id and pumps until the user detaches, the input
// ends or the session ends. It then undoes the modes the session turned on in
// the terminal, without RIS, so the scrollback stays.
func (p *pickPump) run(id string, input <-chan []byte) (pickEnd, error) {
	r := bufio.NewReaderSize(p.conn, 64<<10)
	p.w = proto.NewWriter(p.conn)
	dk := p.detach
	if dk == (keys.Key{}) {
		dk = pickDetach
	}
	dt := p.doubleTap
	if dt <= 0 {
		dt = pickDoubleTap
	}
	p.filter = keys.New(dk)
	p.tracker = term.NewTracker()
	defer func() { _, _ = p.out.Write(p.tracker.M.ResetSequence()) }()
	if err := p.hello(r); err != nil {
		return pickEnd{}, err
	}
	cols, rows := p.size()
	if err := p.writeJSON(proto.TAttach, proto.Attach{Session: id, Cols: cols, Rows: rows, Client: brand.Name + "-pick", LastOffset: -1}); err != nil {
		return pickEnd{}, fmt.Errorf("attach: %w", err)
	}
	quit := make(chan struct{})
	frames, readDone := readPickFrames(r, quit)
	defer func() {
		close(quit)
		if c, ok := p.conn.(io.Closer); ok {
			_ = c.Close()
		}
		<-readDone
	}()
	return p.pumpLoop(frames, input, dt)
}

func (p *pickPump) pumpLoop(frames <-chan proto.Frame, input <-chan []byte, dt time.Duration) (pickEnd, error) {
	var flush, detachTimer <-chan time.Time
	for {
		select {
		case f, ok := <-frames:
			if !ok {
				return pickEnd{}, errors.New("the session's holder went away")
			}
			if end, done, err := p.frame(f); done || err != nil {
				return end, err
			}
		case b, ok := <-input:
			done, err := p.handleInput(b, ok, dt, &detachTimer, &flush)
			if done || err != nil {
				return pickEnd{}, err
			}
		case <-detachTimer:
			return pickEnd{}, nil
		case <-flush:
			flush = nil
			if err := p.flushPendingInput(); err != nil {
				return pickEnd{}, err
			}
		case <-p.winch:
			c, r := p.size()
			if err := p.writeJSON(proto.TResize, proto.Resize{Cols: c, Rows: r}); err != nil {
				return pickEnd{}, err
			}
		}
	}
}

func (p *pickPump) handleInput(b []byte, ok bool, dt time.Duration, detachTimer, flush *<-chan time.Time) (bool, error) {
	if !ok {
		return true, p.flushPendingInput()
	}
	if err := p.keys(b, dt, detachTimer); err != nil {
		return true, err
	}
	*flush = nil
	if p.filter.Pending() {
		*flush = time.After(pickEscFlush)
	}
	return false, nil
}

func (p *pickPump) flushPendingInput() error {
	if pending := p.filter.Flush(); len(pending) > 0 {
		return p.writeInput(pending)
	}
	return nil
}

func readPickFrames(r *bufio.Reader, quit <-chan struct{}) (<-chan proto.Frame, <-chan struct{}) {
	// Buffered to 64 frames so bursts of terminal output from the holder do not
	// block the socket reader while pickPump handles input or resizes.
	frames := make(chan proto.Frame, 64)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer close(frames)
		for {
			f, err := proto.Read(r)
			if err != nil {
				return
			}
			select {
			case frames <- f:
			case <-quit:
				return
			}
		}
	}()
	return frames, done
}

func (p *pickPump) hello(r *bufio.Reader) error {
	if dl, ok := p.conn.(interface{ SetDeadline(time.Time) error }); ok {
		_ = dl.SetDeadline(time.Now().Add(p.helloDeadline()))
		defer func() { _ = dl.SetDeadline(time.Time{}) }()
	}
	if err := p.w.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "pick"}); err != nil {
		return fmt.Errorf("hello: %w", err)
	}
	f, err := proto.Read(r)
	if err != nil || f.Type != proto.THello {
		return errors.New("the session's holder did not answer")
	}
	return nil
}

// frame handles one frame from the holder. done is true when the attach is over.
func (p *pickPump) frame(f proto.Frame) (end pickEnd, done bool, err error) {
	switch f.Type {
	case proto.TAttached:
		var att proto.Attached
		if err := json.Unmarshal(f.Payload, &att); err != nil {
			return end, true, fmt.Errorf("attach: %w", err)
		}
		p.cu.Offset = att.From
		p.cu.History(att.Live)
		// Keep what the terminal shows in its scrollback, then start clean.
		_, rows := p.size()
		if err := p.write([]byte(fmt.Sprintf("\x1b[%d;1H%s\x1b[H", rows, newlines(rows)))); err != nil {
			return end, true, fmt.Errorf("write terminal output: %w", err)
		}
	case proto.TSnapshot:
		if err := p.write(f.Payload); err != nil {
			return end, true, fmt.Errorf("write terminal output: %w", err)
		}
		p.tracker.Feed(f.Payload)
	case proto.TOutput:
		// A frame that does not decode is skipped; the next one goes on.
		if off, data, derr := proto.DecodeOutput(f.Payload); derr == nil {
			if show, fresh := p.cu.Feed(off, data); fresh != nil {
				if err := p.write(show); err != nil {
					return end, true, fmt.Errorf("write terminal output: %w", err)
				}
				p.tracker.Feed(fresh)
			}
		}
	case proto.TEnded:
		var e proto.Ended
		_ = json.Unmarshal(f.Payload, &e)
		return pickEnd{ended: &e}, true, nil
	case proto.TError:
		var pe proto.Error
		if err := json.Unmarshal(f.Payload, &pe); err != nil || (pe.Code == "" && pe.Message == "") {
			return end, true, errors.New("the session's holder returned a malformed error")
		}
		return end, true, &pe
	default:
		// Other frames do not change the terminal.
	}
	return end, false, nil
}

// keys sends typed bytes to the session, arming detachTimer on a single detach
// key press and sending the key itself on a double tap within dt.
func (p *pickPump) keys(b []byte, dt time.Duration, detachTimer *<-chan time.Time) error {
	for _, pc := range p.filter.Feed(b) {
		if pc.Kind == keys.Match {
			if err := p.handleDetachKey(pc, dt, detachTimer); err != nil {
				return err
			}
			continue
		}
		if err := p.writeInput(pc.Raw); err != nil {
			return err
		}
	}
	return nil
}

func (p *pickPump) handleDetachKey(pc keys.Piece, dt time.Duration, detachTimer *<-chan time.Time) error {
	if pc.Release || pc.Repeat {
		if !p.swallow {
			return p.writeInput(pc.Raw)
		}
		return nil
	}
	if *detachTimer != nil {
		// Second press within dt: send the key itself to the session.
		*detachTimer = nil
		p.swallow = false
		return p.writeInput(pc.Raw)
	}
	p.swallow = true
	*detachTimer = time.After(dt)
	return nil
}

func (p *pickPump) write(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	_, err := p.out.Write(b)
	return err
}

func newlines(n int) string {
	b := make([]byte, max(n, 0))
	for i := range b {
		b[i] = '\n'
	}
	return string(b)
}
