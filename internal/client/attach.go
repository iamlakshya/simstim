package client

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	xterm "golang.org/x/term"

	"github.com/iamlakshya/simstim/internal/diag"
	"github.com/iamlakshya/simstim/internal/keys"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/term"
)

// AttachState is what the client remembers about the last session attached in
// this terminal, so the next attach can continue from the exact byte the
// terminal already shows instead of redrawing everything. A session that was
// on the alternate screen is drawn again: detach left that screen, and the
// terminal does not keep it.
type AttachState struct {
	Key    string // host/session
	Offset int64
	Modes  term.Modes
	Valid  bool
}

// AttachOptions configures one attach.
type AttachOptions struct {
	Host     Host
	Session  string
	Settings Settings
	State    *AttachState
	// Interactive allows SSH prompts on the first connection.
	Interactive bool
	// Walled marks a session known to run behind a supervisor and guest init.
	Walled  bool
	In, Out *os.File
	Err     io.Writer
}

// AttachResult says how an attach ended.
type AttachResult struct {
	Detached           bool
	Ended              *proto.Ended
	Missed             int64 // bytes replayed after reconnects
	Reconnects         int
	ReaderStuck        bool
	Observed           TerminalObserved  // risky sequences observed in session output
	TerminalAdvisories []supply.Advisory // matched laptop_terminal advisories at attach
}

// Heartbeat timings.
const (
	pingEvery   = 5 * time.Second
	deadAfter   = 15 * time.Second
	bannerAfter = 3 * time.Second
	doubleTap   = 400 * time.Millisecond
	watchEvery  = 5 * time.Second
	wakeGap     = 4 * time.Second
)

// escFlush is how long the input filter may hold an unfinished key sequence
// before it goes to the agent as it is. A lone Esc never waits. Tests change it.
var escFlush = 15 * time.Millisecond

type attacher struct {
	o            AttachOptions
	conn         *Conn
	writer       *attachWriter
	ssh          *SSH
	fd           int
	tracker      *term.Tracker
	cu           term.Catchup // where the terminal is in the session's output
	filter       *keys.Filter
	in           *attachInput
	inCh         chan []byte
	res          AttachResult
	key          string
	started      bool
	needSnapshot bool
	// swallow holds watched keys whose press we consumed, so their release is swallowed too.
	swallow map[int]bool
	// seen is the last known state of each session on this host, for notifications.
	seen map[string]string
	tr   *attachTrace // the debug trace (trace.go), or nil
	// dropped says why the attach dropped its connection, for the debug
	// mode: "" when the connection closed by itself.
	droppedMu sync.Mutex
	dropped   string
	guard     *pasteGuard     // reads every byte to the terminal for clipboard writes, and checks drops
	obs       *outputObserver // reads session output only, counting risky sequences (spec 7.7)
	held      []heldNotice    // notices that wait until the terminal is between sequences
	// clipUnread says that the paste guard could not read the clipboard in
	// this attach, which its debug log said once.
	clipUnread bool
	// clipImageToolNoted says that we already warned once in this attach that
	// no Linux clipboard image tool is installed.
	clipImageToolNoted bool
	// walled is true when the attached session runs behind a supervisor.
	walled        bool
	bgWG          sync.WaitGroup
	watchInFlight atomic.Bool
}

// Attach connects to a session and runs it in this terminal until the user
// detaches, the session ends, or ctx is cancelled. The session keeps running.
func Attach(ctx context.Context, o AttachOptions) (AttachResult, error) {
	if o.In == nil {
		o.In = os.Stdin
	}
	if o.Out == nil {
		o.Out = os.Stdout
	}
	if err := checkAttachInput(o.In); err != nil {
		return AttachResult{}, err
	}
	var termAdvs []supply.Advisory
	if o.Interactive {
		termAdvs = CheckLaptopTerminal(ctx, o.In, o.Out, attachErrOut(o.Err), ActiveAdvisories())
		if err := checkAttachInput(o.In); err != nil {
			return AttachResult{}, err
		}
	}
	if o.State == nil {
		o.State = &AttachState{}
	}
	dk, err := keys.Parse(o.Settings.Attach.DetachKey)
	if err != nil {
		return AttachResult{}, &UserError{Msg: "bad detach key: " + err.Error(), Hint: "Fix attach.detach_key in the config.", Code: "bad_config", Kind: KindUsage}
	}
	pk, err := keys.Parse(o.Settings.Attach.ImagePasteKey)
	if err != nil {
		return AttachResult{}, &UserError{Msg: "bad image paste key: " + err.Error(), Hint: "Fix attach.image_paste_key in the config.", Code: "bad_config", Kind: KindUsage}
	}
	tr := openAttachTrace(o.Session)
	ctx = withTrace(ctx, tr)
	st := storeFromContext(ctx)
	a := &attacher{o: o, ssh: NewSSH(ctx, o.Host, o.Interactive), fd: int(o.In.Fd()), tracker: term.NewTracker(), filter: keys.New(dk, pk),
		key: o.Host.Name + "/" + o.Session, swallow: map[int]bool{}, tr: tr, obs: newOutputObserver(o.Host.Name)}
	a.res.TerminalAdvisories = termAdvs
	attachCtx, attachCancel := context.WithCancel(ctx)
	defer func() {
		attachCancel()
		a.bgWG.Wait()
	}()

	last := int64(-1)
	// Detach left the alternate screen, and the terminal threw its cells away:
	// the screen must be drawn again, not continued from the offset.
	if o.State.Valid && o.State.Key == a.key && !o.State.Modes.AltScreen {
		last = o.State.Offset
	}
	conn, err := Dial(attachCtx, o.Host, o.Interactive)
	if err != nil {
		return AttachResult{}, err
	}
	a.setConn(conn)
	defer func() {
		a.conn.Close()
		a.closeWriter()
	}()
	a.launchMasterState(attachCtx, "attach")
	cols, rows, xpx, ypx := a.size()
	att, err := a.handshake(attachCtx, last, cols, rows, xpx, ypx, false)
	if err != nil {
		return AttachResult{}, err
	}
	a.walled = o.Walled || att.Walled
	DebugLog().Debug("attached", diag.CatKey, diag.CatAttach, "mode", att.Mode, "from", att.From, "live", att.Live)
	releaseAttach := st.RegisterLocalAttach(o.Host.Name, o.Session)
	defer releaseAttach()
	stopPorts := func() {}
	defer func() { stopPorts() }()

	original, err := xterm.GetState(a.fd)
	if err != nil {
		return AttachResult{}, fmt.Errorf("save the terminal state: %w", err)
	}
	var restoreOnce sync.Once
	var restoreErr error
	doRestore := func() error {
		restoreOnce.Do(func() { restoreErr = attachTermRestore(a.fd, original) })
		return restoreErr
	}
	defer func() { _ = doRestore() }()
	a.inCh = make(chan []byte, 1)
	a.in, err = startAttachInput(o.In, a.inCh, a.tr)
	if err != nil {
		return AttachResult{}, err
	}
	if _, err := xterm.MakeRaw(a.fd); err != nil {
		a.in.finish()
		return AttachResult{}, fmt.Errorf("cannot put the terminal in raw mode: %w", err)
	}
	a.in.ask()

	// The paste guard takes the terminal's state that the last attach in
	// this process left only now, when nothing more can fail before the
	// detach gives it back.
	a.guard = newPasteGuard(st.clipMemory())
	// Remember the title, to put it back on detach. While attached the
	// title is the agent's: the client draws nothing of its own.
	runErr := a.write(attachCtx, []byte("\x1b[22;0t"))
	if runErr == nil {
		runErr = a.begin(attachCtx, att, o.State, rows)
	}
	if runErr == nil {
		var portNotices <-chan string
		portNotices, stopPorts = a.startPortForwarding(attachCtx)
		runErr = a.loop(attachCtx, portNotices)
	}

	return a.finish(ctx, o.State, runErr, doRestore)
}

// finish stops the input reader, resets terminal modes, records replay state
// and restores the terminal from raw mode.
func (a *attacher) finish(ctx context.Context, st *AttachState, runErr error, doRestore func() error) (AttachResult, error) {
	// Stop the reader before its files are closed, and before anything else
	// reads the terminal. A read that could not be stopped stays open rather
	// than race with its close.
	a.res.ReaderStuck = a.in.finish()
	// Record replay eligibility before cleanup sequences abort any in-progress
	// escape sequence or UTF-8 rune on the terminal.
	canReplay := a.canReplay(runErr)
	// Put the terminal back exactly as we found it: undo the session's modes,
	// never with RIS, which would wipe the scrollback.
	cleanupCtx := context.WithoutCancel(ctx)
	_ = a.write(cleanupCtx, a.tracker.M.ResetSequence())
	a.endGuard(cleanupCtx)
	_ = a.write(cleanupCtx, []byte("\x1b]9;4;0\x1b\\\x1b[23;0t"))
	a.res.Observed = a.obs.result()

	if a.started {
		st.Key, st.Offset, st.Modes, st.Valid = a.key, a.cu.Offset, a.tracker.M, canReplay
	} else if runErr != nil {
		st.Valid = false
	}
	if a.res.Ended != nil {
		st.Valid = false
	}
	if rerr := doRestore(); rerr != nil {
		st.Valid = false
		if runErr != nil {
			runErr = joinAttachTerminalRestoreError(runErr, rerr)
		} else {
			runErr = attachTerminalRestoreError(rerr)
		}
	}
	return a.res, runErr
}

// canReplay reports whether the terminal ended on a clean sequence and UTF-8
// boundary with no buffered replay sanitiser bytes, so the next attach can
// safely resume from a.cu.Offset instead of requesting a redraw. Must be
// checked before detach writes cleanup sequences.
func (a *attacher) canReplay(runErr error) bool {
	return a.started && runErr == nil && a.res.Ended == nil &&
		!a.needSnapshot && a.guard.idle() && !a.tracker.Pending() && !a.cu.Pending()
}

// write sends bytes to the terminal: the client's own, and the session's
// title and modes that it sends again. The paste guard reads every byte that
// the terminal gets, and only reads it.
func (a *attacher) write(ctx context.Context, b []byte) error {
	if len(b) == 0 {
		return nil
	}
	a.guard.observe(ctx, b)
	n, err := a.o.Out.Write(b)
	if err != nil {
		return fmt.Errorf("write to terminal: %w", err)
	}
	if n < len(b) {
		return fmt.Errorf("write to terminal: %w", io.ErrShortWrite)
	}
	return nil
}

// show sends the session's bytes to the terminal, unchanged, then any
// notice that waited for the terminal to be between sequences.
func (a *attacher) show(ctx context.Context, b []byte) error {
	a.obs.observe(b)
	if err := a.write(ctx, b); err != nil {
		return err
	}
	return a.writeHeld(ctx)
}

func (a *attacher) size() (cols, rows, xpx, ypx int) { return termSize(a.o.Out) }

// begin prepares the screen for the bytes that follow.
func (a *attacher) begin(ctx context.Context, att proto.Attached, st *AttachState, rows int) error {
	a.cu.Reset(att.From, att.Live)
	if att.Mode == "replay" && st.Valid && st.Key == a.key {
		// The terminal still shows this session up to st.Offset: put its modes back and continue.
		a.tracker = &term.Tracker{M: st.Modes}
		if err := a.write(ctx, st.Modes.RestoreSequence()); err != nil {
			return err
		}
		a.needSnapshot = false
		a.started = true
		return nil
	}
	// A full redraw. Keep what is on screen in the scrollback, then start clean.
	a.tracker = term.NewTracker()
	// For "snapshot", a TSnapshot frame redraws the screen as of From, and the
	// output from From follows; bytes before Live are history and are sanitised.
	var seq []byte
	if a.o.Settings.Attach.Scrollback == "clear" {
		seq = []byte("\x1b[H\x1b[2J\x1b[3J")
	} else {
		seq = []byte(fmt.Sprintf("\x1b[%d;1H%s\x1b[H", rows, strings.Repeat("\n", rows)))
	}
	if err := a.write(ctx, seq); err != nil {
		return err
	}
	a.needSnapshot = att.Mode == "snapshot"
	a.started = true
	return nil
}

// output shows bytes from offset off, skipping any the terminal already has.
func (a *attacher) output(ctx context.Context, off int64, data []byte) error {
	prevOffset := a.cu.Offset
	show, fresh := a.cu.Feed(off, data)
	if fresh == nil {
		return nil // the terminal already shows it
	}
	a.obs.observe(show)
	if err := a.write(ctx, show); err != nil {
		a.cu.Offset = prevOffset
		return err
	}
	a.tracker.Feed(fresh)
	return a.writeHeld(ctx)
}

func (a *attacher) loop(ctx context.Context, portNotices <-chan string) error {
	winch, stopWinch := watchResize(a.o.Out)
	defer stopWinch()
	heart := time.NewTicker(a.tr.pingEvery())
	defer heart.Stop()
	watch := time.NewTicker(watchEvery)
	defer watch.Stop()
	// A gap in this ticker means the process was frozen, as by laptop sleep:
	// the connection is almost surely dead, so reconnect at once rather than
	// wait for the heartbeat to time out.
	wake := time.NewTicker(time.Second)
	defer wake.Stop()
	lastTick := time.Now()
	others := make(chan []Session, 1)
	var detachTimer, flushTimer <-chan time.Time
	for {
		select {
		case now := <-wake.C:
			gap := now.Sub(lastTick)
			lastTick = now
			if gap > wakeGap {
				a.setDropped("the laptop slept")
				a.conn.abortWrite()
			}
		case <-watch.C:
			a.watchOthers(ctx, others)
		case list := <-others:
			if err := a.notifyOthers(ctx, list); err != nil {
				return err
			}
		case msg := <-portNotices:
			if err := a.notify(ctx, msg); err != nil {
				return err
			}
		case f := <-a.conn.Stream():
			if done, err := a.frame(ctx, f); done || err != nil {
				return err
			}
		case b, ok := <-a.inCh:
			if done, err := a.onKeys(ctx, b, ok, &detachTimer, &flushTimer); done || err != nil {
				return err
			}
			a.in.ask()
		case <-flushTimer:
			flushTimer = nil
			if b := a.filter.Flush(); len(b) > 0 {
				a.sendInput(b)
			}
		case <-detachTimer:
			a.res.Detached = true
			return nil
		case <-winch:
			c, r, x, y := a.size()
			a.sendResize(c, r, x, y)
		case <-heart.C:
			a.heartbeat()
		case <-a.conn.Done():
			if detached, err := a.reconnect(ctx); detached || err != nil {
				a.res.Detached = detached
				return err
			}
		case <-ctx.Done():
			a.res.Detached = true
			return nil
		}
	}
}

// heartbeat pings the host, and drops a connection that stopped answering.
func (a *attacher) heartbeat() {
	a.sendPing()
	if time.Since(a.conn.LastRecv()) > deadAfter {
		a.setDropped("no answer from the host")
		a.conn.abortWrite()
	}
}

// frame handles one frame from the host. done is true when the attach is over.
func (a *attacher) frame(ctx context.Context, f proto.Frame) (done bool, err error) {
	switch f.Type {
	case proto.TOutput:
		off, data, err := proto.DecodeOutput(f.Payload)
		if err != nil {
			DebugLog().Debug("dropped malformed output frame", diag.CatKey, diag.CatAttach, "err", err)
			return false, nil
		}
		if err := a.output(ctx, off, data); err != nil {
			return true, err
		}
		if a.tr != nil {
			a.tr.drawn(off, len(data))
		}
	case proto.TSnapshot:
		// A redraw of the current screen, made by the host's terminal emulator.
		// It contains no queries, so it goes straight to the terminal.
		a.obs.observe(f.Payload)
		if err := a.write(ctx, f.Payload); err != nil {
			return true, err
		}
		a.needSnapshot = false
		a.tracker.Feed(f.Payload)
		if err := a.writeHeld(ctx); err != nil {
			return true, err
		}
	case proto.TEnded:
		e, err := decodeAttachEnded(a.o.Host.Name, f.Payload)
		if err != nil {
			return true, err
		}
		// The signal's name is drawn, in the notice at the end of an attach.
		e.Signal = CleanLine(e.Signal)
		a.res.Ended = &e
		return true, nil
	case proto.TError:
		pe, err := decodeAttachError(a.o.Host.Name, f.Payload)
		if err != nil {
			return true, err
		}
		if pe.Code == "session_gone" {
			a.res.Ended = &proto.Ended{ExitCode: -1}
			return true, nil
		}
		return true, hostError(&pe)
	default:
		// Other frames need nothing from an attached client.
	}
	return false, nil
}
