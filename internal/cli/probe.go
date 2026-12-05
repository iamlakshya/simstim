package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/keyread"
	"github.com/iamlakshya/simstim/internal/keys"
	"github.com/iamlakshya/simstim/internal/supply"
)

// probeQueries asks the terminal about everything the pass-through relies on.
// DA1 goes last: every terminal answers it, so its reply marks the end.
var probeQueries = strings.Join([]string{
	"\x1b[>0q",        // XTVERSION: name and version
	"\x1b[?u",         // kitty keyboard protocol flags
	"\x1b[?2026$p",    // synchronized output
	"\x1b[?2027$p",    // grapheme clustering
	"\x1b[?2031$p",    // colour-scheme change reports
	"\x1b[?2004$p",    // bracketed paste
	"\x1b[?1004$p",    // focus reports
	"\x1b]10;?\x1b\\", // foreground colour
	"\x1b]11;?\x1b\\", // background colour
	"\x1b[c",          // DA1, the end marker
}, "")

type capability struct {
	id, name, detail string
	ok               bool
}

type terminalProbeReport struct {
	terminal   string
	xtversion  bool
	advisories []string
	term       string
	colorterm  string
	background string
	caps       []capability
}

type terminalProbeOps struct {
	checkStuck func(*os.File) error
	getState   func(int) (*term.State, error)
	makeRaw    func(int) (*term.State, error)
	restore    func(int, *term.State) error
	openInput  func(io.Reader) (keys.CancelReader, func(), error)
	readReply  func(context.Context, keys.CancelReader, time.Duration) ([]byte, error)
}

func defaultTerminalProbeOps() terminalProbeOps {
	return terminalProbeOps{
		checkStuck: keyread.CheckStuck,
		getState:   term.GetState,
		makeRaw:    term.MakeRaw,
		restore:    term.Restore,
		openInput:  inputOf,
		readReply:  readUntilDA1,
	}
}

func probeTerminalError(err error) error {
	if errors.Is(err, keyread.ErrStuck) {
		return terminalReadError(err)
	}
	return &client.UserError{
		Msg:  "cannot read the terminal safely: " + err.Error(),
		Hint: "Open a new terminal and run " + brand.Name + " doctor terminal again.",
		Code: "terminal_failed",
	}
}

func combineProbeRestoreError(primaryErr, restoreErr error) error {
	if restoreErr == nil {
		return primaryErr
	}
	if primaryErr == nil {
		return terminalRestoreError(restoreErr)
	}
	const resetHint = "Run `stty sane` or `reset`, or open a new terminal."
	if errors.Is(primaryErr, context.Canceled) {
		return &combinedReportError{
			rep: report{
				msg:         "cancelled; could not restore the terminal from raw mode: " + client.CleanLine(restoreErr.Error()),
				try:         resetHint,
				fallbackTry: resetHint,
				code:        "cancelled",
				kind:        client.KindCancelled,
				user:        true,
			},
			primary:  primaryErr,
			cleanErr: restoreErr,
		}
	}
	if errors.Is(primaryErr, context.DeadlineExceeded) {
		return &combinedReportError{
			rep: report{
				msg:         "checking the terminal timed out; could not restore the terminal from raw mode: " + client.CleanLine(restoreErr.Error()),
				try:         resetHint,
				fallbackTry: resetHint,
				code:        "probe_timeout",
				kind:        client.KindTimeout,
				user:        true,
			},
			primary:  primaryErr,
			cleanErr: restoreErr,
		}
	}
	return joinTerminalRestoreError(primaryErr, restoreErr)
}

// terminalProbe asks the terminal what it supports. A signal ends its wait
// for the answers.
func terminalProbe(ctx context.Context) error {
	return runTerminalProbe(ctx, ioFrom(ctx), false)
}

func runTerminalProbe(ctx context.Context, ios *IOStreams, asJSON bool) error {
	return runTerminalProbeWith(ctx, ios, asJSON, defaultTerminalProbeOps())
}

func runTerminalProbeWith(ctx context.Context, ios *IOStreams, asJSON bool, ops terminalProbeOps) error {
	ios = ios.normalized()
	inFile := ios.InFile()
	if inFile == nil {
		return &client.UserError{Msg: "the terminal check needs a terminal", Hint: "Run it in your terminal.", Code: "no_terminal", Kind: client.KindUsage}
	}
	ctrlW := ios.Out
	if asJSON {
		w, closeCtrl, err := openTTYControl(inFile)
		if err != nil {
			return &client.UserError{Msg: "the terminal check needs a terminal", Hint: "Run it in your terminal.", Code: "no_terminal", Kind: client.KindUsage}
		}
		defer closeCtrl()
		ctrlW = w
	} else if !ios.IsTerminal() {
		return &client.UserError{Msg: "the terminal check needs a terminal", Hint: "Run it in your terminal.", Code: "no_terminal", Kind: client.KindUsage}
	}
	fd := int(inFile.Fd())
	if err := ops.checkStuck(inFile); err != nil {
		return probeTerminalError(err)
	}
	original, err := ops.getState(fd)
	if err != nil {
		return probeTerminalError(err)
	}
	restored := false
	restoreTerm := func() error {
		if restored {
			return nil
		}
		if rerr := ops.restore(fd, original); rerr != nil {
			return rerr
		}
		restored = true
		return nil
	}
	restoreWithRetry := func() error {
		if rerr := restoreTerm(); rerr != nil {
			return restoreTerm()
		}
		return nil
	}
	defer func() { _ = restoreTerm() }()

	in, done, err := ops.openInput(inFile)
	if err != nil {
		return err
	}
	defer done()

	if _, err := ops.makeRaw(fd); err != nil {
		return probeTerminalError(err)
	}
	// Opening a Windows console reader can flush queued replies. Own it
	// before sending queries, and start reading only after raw mode is set.
	if _, err := io.WriteString(ctrlW, probeQueries); err != nil {
		done()
		return combineProbeRestoreError(fmt.Errorf("send terminal capability queries: %w", err), restoreWithRetry())
	}
	reply, rerr := ops.readReply(ctx, in, 2*time.Second)
	done()
	restoreErr := restoreWithRetry()
	if ctx.Err() != nil {
		return combineProbeRestoreError(fmt.Errorf("check the terminal: %w", ctx.Err()), restoreErr)
	}
	if rerr != nil {
		var primary error
		if errors.Is(rerr, context.Canceled) || errors.Is(rerr, context.DeadlineExceeded) {
			primary = fmt.Errorf("check the terminal: %w", rerr)
		} else {
			primary = probeTerminalError(rerr)
		}
		return combineProbeRestoreError(primary, restoreErr)
	}
	if restoreErr != nil {
		return terminalRestoreError(restoreErr)
	}

	rep := parseTerminalProbeReply(reply)
	if asJSON {
		return writeJSON(ios.Out, mapDoctorTerminalResult(rep))
	}
	out := &errWriter{w: ios.Out}
	fmt.Fprintf(out, "What this terminal supports. %s passes all of it through to agents unchanged.\n\n", brand.DisplayName)
	for _, c := range rep.caps {
		mark := "✓"
		if !c.ok {
			mark = "✕"
		}
		fmt.Fprintf(out, "  %s %-26s %s\n", mark, c.name, c.detail)
	}
	return out.err
}

func parseTerminalProbeReply(reply []byte) terminalProbeReport {
	r := string(reply)
	mode := func(n int) (string, bool) {
		m := regexp.MustCompile(fmt.Sprintf(`\x1b\[\?%d;(\d)\$y`, n)).FindStringSubmatch(r)
		if m == nil {
			return "no answer", false
		}
		switch m[1] {
		case "1", "2":
			return "supported", true
		case "3", "4":
			return "always on or off", true
		}
		return "not supported", false
	}
	rep := terminalProbeReport{
		term:      os.Getenv("TERM"),
		colorterm: os.Getenv("COLORTERM"),
	}
	if m := regexp.MustCompile(`\x1bP>\|([^\x1b]*)\x1b\\`).FindStringSubmatch(r); m != nil {
		rep.xtversion = true
		rep.terminal = m[1]
		if _, _, advs := supply.MatchXTVersion(m[1], client.ActiveAdvisories()); len(advs) > 0 {
			rep.advisories = make([]string, 0, len(advs))
			for _, a := range advs {
				if id := strings.TrimSpace(a.ID); id != "" {
					rep.advisories = append(rep.advisories, id)
				}
			}
			rep.caps = append(rep.caps, capability{"terminal", "terminal", client.CleanLine(m[1]) + " (known advisory: " + client.AdvisoryIDs(advs) + "; update your terminal)", false})
		} else {
			rep.caps = append(rep.caps, capability{"terminal", "terminal", client.CleanLine(m[1]), true})
		}
	} else {
		tp := os.Getenv("TERM_PROGRAM")
		rep.terminal = tp
		rep.caps = append(rep.caps, capability{"terminal", "terminal", client.CleanLine(tp) + " (no XTVERSION answer)", true})
	}
	if regexp.MustCompile(`\x1b\[\?\d+u`).MatchString(r) {
		rep.caps = append(rep.caps, capability{"kitty_keyboard", "kitty keyboard protocol", "supported: Shift+Enter and every key reach the agent", true})
	} else {
		rep.caps = append(rep.caps, capability{"kitty_keyboard", "kitty keyboard protocol", "not supported: agents fall back to legacy keys (Shift+Enter may act as Enter)", false})
	}
	for _, x := range []struct {
		n    int
		id   string
		name string
	}{
		{2026, "synchronized_output", "synchronized output"},
		{2027, "grapheme_clustering", "grapheme clustering"},
		{2031, "colour_scheme_reports", "colour-scheme reports"},
		{2004, "bracketed_paste", "bracketed paste"},
		{1004, "focus_reports", "focus reports"},
	} {
		d, ok := mode(x.n)
		rep.caps = append(rep.caps, capability{x.id, x.name, d, ok})
	}
	if bg := regexp.MustCompile(`\x1b\]11;rgb:([0-9a-fA-F/]+)`).FindStringSubmatch(r); bg != nil {
		rep.background = "rgb:" + bg[1]
		rep.caps = append(rep.caps, capability{"background_colour", "background colour", rep.background, true})
	} else {
		rep.caps = append(rep.caps, capability{"background_colour", "background colour", "no answer (light or dark cannot be detected)", false})
	}
	rep.caps = append(rep.caps, capability{"truecolour", "truecolour", "COLORTERM=" + client.CleanLine(rep.colorterm), rep.colorterm == "truecolor" || rep.colorterm == "24bit"})
	rep.caps = append(rep.caps, capability{"term", "TERM", client.CleanLine(rep.term), rep.term != ""})
	return rep
}

// readUntilDA1 reads replies from the already-owned in until the DA1 answer,
// the timeout, the end of ctx or a signal. Its caller owns the reader and
// terminal modes, so this helper never opens or closes another reader.
// Only an intentional probe timeout (without caller cancellation or signal)
// returns the partial bytes without error; terminal I/O errors and cancellation
// are returned to the caller.
func readUntilDA1(ctx context.Context, in keys.CancelReader, timeout time.Duration) ([]byte, error) {
	sctx, cancel := stopping(ctx)
	defer cancel()
	tctx, stop := context.WithTimeout(sctx, timeout)
	defer stop()
	var buf bytes.Buffer
	da1 := regexp.MustCompile(`\x1b\[\?[\d;]*c`)
	err := keys.ReadUntil(tctx, in, func(b []byte) bool {
		buf.Write(b)
		return !da1.Match(buf.Bytes())
	})
	if err != nil && !da1.Match(buf.Bytes()) {
		if errors.Is(err, context.DeadlineExceeded) && sctx.Err() == nil {
			return buf.Bytes(), nil
		}
		if sctx.Err() != nil {
			return nil, sctx.Err()
		}
		return nil, fmt.Errorf("read terminal capability reply: %w", err)
	}
	return buf.Bytes(), nil
}
