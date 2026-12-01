package client

import (
	"context"
	"fmt"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
)

// watchOthers asks the host for its sessions in the background, so the
// loop can notify about the others; a slow answer is dropped and at most one
// poll runs at a time.
func (a *attacher) watchOthers(ctx context.Context, others chan<- []Session) {
	if !a.watchInFlight.CompareAndSwap(false, true) {
		return
	}
	conn := a.conn
	a.bgWG.Add(1)
	go func() {
		defer a.bgWG.Done()
		defer a.watchInFlight.Store(false)
		pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if list, err := conn.Sessions(pctx); err == nil {
			select {
			case others <- list:
			case <-ctx.Done():
			default:
			}
		}
	}()
}

// notifyOthers shows a desktop notification, through the local terminal, when
// another session on this host starts to need the user or ends.
func (a *attacher) notifyOthers(ctx context.Context, list []Session) error {
	if a.seen == nil {
		a.seen = make(map[string]string, len(list))
		for _, s := range list {
			a.seen[s.ID] = s.State
		}
		return nil
	}
	next := make(map[string]string, len(list))
	for _, s := range list {
		before, known := a.seen[s.ID]
		next[s.ID] = s.State
		if s.ID == a.o.Session || !known || before == s.State {
			continue
		}
		var body string
		switch s.State {
		case "needs_input":
			body = s.Name + " needs you"
			if s.Reason != "" {
				body += ": " + s.Reason
			}
		case "exited", "errored":
			body = s.Name + " ended"
		default:
			continue
		}
		title := brand.DisplayName + " · " + a.o.Host.Name
		if err := a.notice(ctx, []byte("\x1b]777;notify;"+OSCText(title)+";"+OSCText(body)+"\x1b\\"), false); err != nil {
			a.seen = next
			return err
		}
	}
	a.seen = next
	return nil
}

// notify raises a system notification (OSC 777) about something that the
// user did, such as an upload. It draws nothing on the screen, so the
// session keeps every row and column. Its text is the client's own, and names
// every file of a drop, so it is cleaned but not cut. Text from the host in it
// is cut where it enters.
func (a *attacher) notify(ctx context.Context, msg string) error {
	title := brand.DisplayName + " · " + a.o.Host.Name
	return a.notice(ctx, []byte("\x1b]777;notify;"+OSCText(title)+";"+oscText(msg, len(msg))+"\x1b\\"), true)
}

const (
	// maxBackground is how many notices about other sessions wait at most for
	// the terminal. The others are dropped.
	maxBackground = 8
	// maxHeldKeep caps user-action notices queued while the terminal stays
	// inside an unfinished sequence so a stuck sequence cannot grow a.held
	// without bound; when full, the oldest user-action notice is evicted.
	maxHeldKeep = 32
)

// heldNotice is a notice that waits for the terminal.
type heldNotice struct {
	seq  []byte
	keep bool // a notice of the user's own action, kept up to maxHeldKeep
}

// notice writes a notice when the terminal is between sequences and
// characters. Otherwise it holds the notice until the session's output gets
// there, so the notice never cuts a sequence of the session's.
func (a *attacher) notice(ctx context.Context, seq []byte, keep bool) error {
	if a.guard.idle() {
		return a.write(ctx, seq)
	}
	if keep {
		n, firstKeep := 0, -1
		for i, h := range a.held {
			if h.keep {
				if firstKeep < 0 {
					firstKeep = i
				}
				n++
			}
		}
		if n >= maxHeldKeep && firstKeep >= 0 {
			a.held = append(a.held[:firstKeep], a.held[firstKeep+1:]...)
		}
	} else {
		n := 0
		for _, h := range a.held {
			if !h.keep {
				n++
			}
		}
		if n >= maxBackground {
			return nil
		}
	}
	a.held = append(a.held, heldNotice{seq: seq, keep: keep})
	return nil
}

// writeHeld writes the notices that waited, once the terminal is between
// sequences.
func (a *attacher) writeHeld(ctx context.Context) error {
	if len(a.held) == 0 || !a.guard.idle() {
		return nil
	}
	held := a.held
	a.held = nil
	for _, n := range held {
		if err := a.write(ctx, n.seq); err != nil {
			return err
		}
	}
	return nil
}

// endGuard runs at detach, after the reset of the session's modes. It ends
// an iTerm2 copy that the session left running, which records it. A kitty
// transfer that has not ended counts as a write as far as it went, and its
// state waits for the next attach in this process. Then it writes the
// notices that still wait, and waits for the clipboard writes to reach the
// shared file.
func (a *attacher) endGuard(ctx context.Context) {
	if a.guard == nil {
		return
	}
	if a.guard.copying() {
		_ = a.write(ctx, []byte("\x1b]1337;EndCopy\a"))
	}
	a.guard.detach(ctx)
	for _, n := range a.held {
		_ = a.write(ctx, n.seq)
	}
	a.held = nil
	a.guard.mem.flush(ctx, guardFlushWait)
}

// flash shows the reconnect notice on the bottom row: the one thing the
// client draws while attached, and only while the link is down.
func (a *attacher) flash(ctx context.Context, msg string) error {
	_, rows, _, _ := a.size()
	return a.write(ctx, []byte(fmt.Sprintf("\x1b7\x1b[%d;1H\x1b[2K\x1b[2m %s · %s\x1b[0m\x1b8", rows, brand.DisplayName, msg)))
}

func (a *attacher) clearFlash(ctx context.Context) error {
	_, rows, _, _ := a.size()
	return a.write(ctx, []byte(fmt.Sprintf("\x1b7\x1b[%d;1H\x1b[2K\x1b8", rows)))
}
