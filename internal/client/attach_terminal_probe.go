package client

import (
	"bytes"
	"context"
	"io"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/muesli/cancelreader"
	xterm "golang.org/x/term"

	"github.com/iamlakshya/simstim/internal/keyread"
	"github.com/iamlakshya/simstim/internal/keys"
	"github.com/iamlakshya/simstim/internal/supply"
)

// XTVersionProbeTimeout bounds the pre-attach XTVERSION + DA1 terminal query.
// Tests whose fake terminal does not answer queries may shorten it.
var XTVersionProbeTimeout = 150 * time.Millisecond

const maxXTVersionReplyBytes = 1024

var da1ReplyPattern = regexp.MustCompile(`\x1b\[\?[\d;]*c`)

// newTerminalProbeReader wraps cancelreader.NewReader so tests can exercise
// non-cancellable terminal reads and keyread.HoldStuck behaviour.
var newTerminalProbeReader = func(f *os.File) (cancelreader.CancelReader, error) {
	return cancelreader.NewReader(f)
}

// CheckLaptopTerminal queries the local terminal with XTVERSION + DA1 before
// attaching and warns on warn if the terminal matches any laptop_terminal
// advisory in list (isolation spec 7.7 and 20.9 #3). It is a no-op when list
// contains no laptop_terminal entries or in/out are not terminals.
func CheckLaptopTerminal(ctx context.Context, in, out *os.File, warn io.Writer, list []supply.Advisory) []supply.Advisory {
	if in == nil || out == nil || !hasKindAdvisory(list, supply.KindLaptopTerminal) {
		return nil
	}
	fd := int(in.Fd())
	if !xterm.IsTerminal(fd) || !xterm.IsTerminal(int(out.Fd())) {
		return nil
	}
	if err := keyread.CheckStuck(in); err != nil {
		return nil
	}
	orig, err := xterm.GetState(fd)
	if err != nil {
		return nil
	}
	restore := sync.OnceFunc(func() { _ = xterm.Restore(fd, orig) })
	defer restore()
	cr, err := newTerminalProbeReader(in)
	if err != nil {
		return nil
	}
	pr := &terminalProbeReader{cr: cr}
	defer pr.finish(in)
	if _, err := xterm.MakeRaw(fd); err != nil {
		return nil
	}
	_, _ = out.WriteString("\x1b[>0q\x1b[c")
	tctx, cancel := context.WithTimeout(ctx, XTVersionProbeTimeout)
	defer cancel()
	var buf bytes.Buffer
	_ = keys.ReadUntil(tctx, pr, func(b []byte) bool {
		if rem := maxXTVersionReplyBytes - buf.Len(); rem > 0 {
			if len(b) > rem {
				b = b[:rem]
			}
			buf.Write(b)
		}
		return buf.Len() < maxXTVersionReplyBytes && !da1ReplyPattern.Match(buf.Bytes())
	})
	pr.finish(in)
	restore()
	return CheckXTVersionReply(buf.String(), warn, list)
}

// terminalProbeReader tracks an in-flight XTVERSION read so cancelreader.Close
// never races an active Read and an uncancelled read registers keyread.HoldStuck.
type terminalProbeReader struct {
	cr         cancelreader.CancelReader
	mu         sync.Mutex
	reading    bool
	stopping   bool
	readDone   chan struct{}
	cancelOnce sync.Once
	cancelOK   bool
	finishOnce sync.Once
	closeOnce  sync.Once
}

func (r *terminalProbeReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	if r.stopping {
		r.mu.Unlock()
		return 0, cancelreader.ErrCanceled
	}
	done := make(chan struct{})
	r.reading, r.readDone = true, done
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		r.reading = false
		close(done)
		r.mu.Unlock()
	}()
	return r.cr.Read(p) //nolint:wrapcheck // a reader passes its reader's errors on as they are
}

func (r *terminalProbeReader) Cancel() bool {
	r.cancelOnce.Do(func() {
		r.mu.Lock()
		r.stopping = true
		r.mu.Unlock()
		r.cancelOK = r.cr.Cancel()
	})
	return r.cancelOK
}

func (r *terminalProbeReader) finish(f *os.File) {
	r.finishOnce.Do(func() {
		cancelled := r.Cancel()
		r.mu.Lock()
		reading, done := r.reading, r.readDone
		r.mu.Unlock()
		if !reading {
			_ = r.close()
			return
		}
		cause := keyread.ErrCannotCancel
		if cancelled {
			cause = keyread.ErrReadGoesOn
		}
		keyread.HoldStuck(f, r.close, done, cause)
	})
}

func (r *terminalProbeReader) close() error {
	r.closeOnce.Do(func() { _ = r.cr.Close() })
	return nil
}

func hasKindAdvisory(list []supply.Advisory, kind string) bool {
	for _, a := range list {
		if strings.EqualFold(a.Kind, kind) {
			return true
		}
	}
	return false
}
