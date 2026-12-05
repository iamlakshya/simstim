package host

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/muesli/cancelreader"
	xterm "golang.org/x/term"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/keyread"
	"github.com/iamlakshya/simstim/internal/keys"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

var (
	openPickReader  = cancelreader.NewReader
	pickReleaseWait = 5 * time.Second
)

// The phone path (decision 0019, launched under decision 0067 DX 4) is the
// host helper command `pick`, run from any SSH app:
// `ssh -t host ~/.local/share/<brand>/bin/current/<host-binary> pick`.
// It shows the user's running sessions as a plain numbered menu (putting
// sessions waiting for input first), then attaches the terminal to the one
// picked until the detach key (Ctrl+\ by default; double-tap sends the key).

// PickOptions configures RunPickOptions.
type PickOptions struct {
	DetachKey    keys.Key
	HasDetachKey bool
	Session      string
}

const pickUsage = `Usage: %[1]s pick [session] [--detach-key key]

Shows running sessions as a plain numbered menu that fits a 40-column phone
screen, with sessions waiting for input first. Type a number, name or ID to
attach (or pass [session] to attach straight away). Press Ctrl+\ (or the key
given to --detach-key) to detach back to the menu, or press it twice to send
the key itself to the session. Type q to quit.
`

// ParsePickArgs parses arguments for `<host-binary> pick`.
func ParsePickArgs(args []string) (opts PickOptions, showHelp bool, err error) {
	endFlags := false
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		if !endFlags && arg == "--" {
			endFlags = true
			continue
		}
		if !endFlags && (arg == "-h" || arg == "--help") {
			return PickOptions{}, true, nil
		}
		if !endFlags && (arg == "--detach-key" || strings.HasPrefix(arg, "--detach-key=")) {
			val, hasEq := strings.CutPrefix(arg, "--detach-key=")
			if !hasEq {
				if len(args) == 0 {
					return PickOptions{}, false, UserError("usage", "--detach-key needs a value", `Pass a key such as --detach-key 'ctrl+]'.`)
				}
				val = args[0]
				args = args[1:]
			}
			k, perr := keys.Parse(val)
			if perr != nil {
				return PickOptions{}, false, UserError("usage", fmt.Sprintf("invalid --detach-key %q: %v", val, perr), `Use a key such as ctrl+\ or ctrl+].`)
			}
			opts.DetachKey = k
			opts.HasDetachKey = true
			continue
		}
		if !endFlags && strings.HasPrefix(arg, "-") {
			return PickOptions{}, false, UserError("usage", fmt.Sprintf("pick has no flag %q", arg), "Run "+brand.HostBinary+" pick --help.")
		}
		if opts.Session != "" {
			return PickOptions{}, false, UserError("usage", fmt.Sprintf("pick takes at most one session, got %q", arg), "Run "+brand.HostBinary+" pick --help.")
		}
		opts.Session = arg
	}
	return opts, false, nil
}

// RunPickArgs parses args and runs the phone session picker on in and out.
func RunPickArgs(args []string, in, out *os.File) error {
	opts, showHelp, err := ParsePickArgs(args)
	if err != nil {
		return err
	}
	if showHelp {
		fmt.Fprintf(out, pickUsage, brand.HostBinary)
		return nil
	}
	return RunPickOptions(in, out, opts)
}

// RunPick runs the menu on in and out until the user quits.
func RunPick(in, out *os.File) error {
	return RunPickOptions(in, out, PickOptions{})
}

// RunPickOptions runs the menu on in and out with custom detach key or initial session.
func RunPickOptions(in, out *os.File, opts PickOptions) error {
	signal.Ignore(syscall.SIGQUIT) // Ctrl+\ at the menu must not stop the program
	detach := pickDetach
	if opts.HasDetachKey {
		detach = opts.DetachKey
	}
	detachLabel := formatPickDetachKey(detach)
	r := bufio.NewReader(in)
	host, _ := os.Hostname()
	initial := strings.TrimSpace(opts.Session)
	for {
		list, err := List()
		if err != nil {
			return fmt.Errorf("list sessions: %w", err)
		}
		sessions := pickable(list)
		if len(sessions) == 0 {
			fmt.Fprintf(out, "No sessions are running on %s.\n", cleanPickText(host))
			return nil
		}
		var i int
		if initial != "" {
			idx, perr := resolvePickSession(initial, sessions)
			if perr != nil {
				return UserError("not_found", perr.Error(), "Run "+brand.HostBinary+" pick to see the running sessions.")
			}
			i = idx
			initial = ""
		} else {
			if err := keyread.CheckStuck(in); err != nil {
				return err
			}
			cols, _ := ttySize(out)
			fmt.Fprint(out, menu(host, sessions, time.Now(), cols))
			var ok bool
			i, ok = readChoice(r, out, sessions)
			if !ok {
				return nil
			}
		}
		s := sessions[i]
		name := cleanPickText(s.Name)
		fmt.Fprintf(out, "Attaching to %s. %s detaches.\n", name, detachLabel)
		end, err := attachTerminal(r, in, out, s.ID, detach)
		switch {
		case errors.Is(err, keyread.ErrStuck):
			fmt.Fprintf(out, "\r\nCould not release the terminal after %s: %s\n", name, cleanPickText(err.Error()))
			return err
		case err != nil:
			fmt.Fprintf(out, "\r\nCould not attach to %s: %s\n\n", name, formatPickAttachError(err))
		case end.ended != nil:
			fmt.Fprintf(out, "\r\n%s ended (exit code %d).\n\n", name, end.ended.ExitCode)
		default:
			fmt.Fprintf(out, "\r\nDetached. %s keeps running.\n\n", name)
		}
	}
}

func formatPickDetachKey(k keys.Key) string {
	parts := strings.Split(k.String(), "+")
	for i := range len(parts) - 1 {
		if len(parts[i]) > 0 {
			parts[i] = strings.ToUpper(parts[i][:1]) + parts[i][1:]
		}
	}
	return strings.Join(parts, "+")
}

// pickable keeps the sessions whose holder runs, putting sessions waiting for
// input first so answering an alert from a phone is pick 1.
func pickable(list []SessionInfo) []SessionInfo {
	var out []SessionInfo
	for _, s := range list {
		if s.Alive {
			out = append(out, s)
		}
	}
	slices.SortStableFunc(out, func(a, b SessionInfo) int {
		aw := a.State == StateNeedsInput
		bw := b.State == StateNeedsInput
		switch {
		case aw && !bw:
			return -1
		case !aw && bw:
			return 1
		default:
			return 0
		}
	})
	return out
}

// menu draws the numbered list in plain text, fitted to width columns.
func menu(host string, sessions []SessionInfo, now time.Time, width int) string {
	if width <= 0 {
		width = 80
	}
	// "nn  name  agent  state  age": everything but the name has a fixed
	// width. A phone held upright has no room for the agent.
	agentW := 7
	if width < 50 {
		agentW = 0
	}
	fixed := 2 + 2 + 11 + 2 + 3 + 2
	if agentW > 0 {
		fixed += agentW + 2
	}
	nameW := max(width-fixed-1, 6)
	var b strings.Builder
	fmt.Fprintf(&b, "\nSessions on %s\n", cleanPickText(host))
	for i, s := range sessions {
		age := "-"
		if !s.CreatedAt.IsZero() {
			age = shortAge(now.Sub(s.CreatedAt))
		}
		agent := ""
		if agentW > 0 {
			agent = fmt.Sprintf("%-*s  ", agentW, clip(s.Agent, agentW))
		}
		fmt.Fprintf(&b, "%2d  %-*s  %s%-11s  %3s\n", i+1, nameW, clip(s.Name, nameW), agent,
			strings.ReplaceAll(cleanPickText(s.State), "_", " "), age)
	}
	return b.String()
}

func cleanPickText(s string) string {
	return api.CleanText(s, len(s))
}

func formatPickAttachError(err error) string {
	var pe *proto.Error
	if errors.As(err, &pe) && pe != nil {
		msg := cleanPickText(pe.Message)
		hint := cleanPickText(pe.Hint)
		if hint == "" {
			hint = "Run " + brand.HostBinary + " pick to choose another session."
		}
		return fmt.Sprintf("%s. Try: %s", strings.TrimSuffix(msg, "."), hint)
	}
	msg := cleanPickText(err.Error())
	return fmt.Sprintf("%s. Try: Run %s pick to choose another session.", strings.TrimSuffix(msg, "."), brand.HostBinary)
}

func clip(s string, n int) string {
	s = api.CleanText(s, max(len(s), n))
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

// shortAge writes d in at most three cells: 42s, 7m, 3h, 12d (99d at most).
func shortAge(d time.Duration) string {
	switch {
	case d < time.Minute:
		return strconv.Itoa(int(d.Seconds())) + "s"
	case d < time.Hour:
		return strconv.Itoa(int(d.Minutes())) + "m"
	case d < 48*time.Hour:
		return strconv.Itoa(int(d.Hours())) + "h"
	}
	return strconv.Itoa(min(int(d.Hours()/24), 99)) + "d"
}

// readChoice asks until it gets a session or the user quits. ok is false to quit.
func readChoice(r *bufio.Reader, out io.Writer, sessions []SessionInfo) (i int, ok bool) {
	for {
		fmt.Fprintf(out, "Pick 1-%d, or q to quit: ", len(sessions))
		line, err := r.ReadString('\n')
		if err != nil && line == "" {
			fmt.Fprintln(out)
			return 0, false
		}
		i, quit, perr := parseChoice(line, sessions)
		if quit {
			return 0, false
		}
		if perr == nil {
			return i, true
		}
		fmt.Fprintln(out, perr)
	}
}

// parseChoice reads a menu answer: a number, a session's ID or name, or q.
func parseChoice(line string, sessions []SessionInfo) (i int, quit bool, err error) {
	s := strings.TrimSpace(line)
	switch strings.ToLower(s) {
	case "q", "quit", "exit":
		return 0, true, nil
	case "":
		return 0, false, errors.New("type a number")
	}
	idx, perr := resolvePickSession(s, sessions)
	return idx, false, perr
}

// resolvePickSession resolves a positional session selector or non-quit menu
// entry by 1-based number or api.MatchSession without treating "q", "quit" or
// "exit" as quit commands.
func resolvePickSession(ref string, sessions []SessionInfo) (int, error) {
	s := strings.TrimSpace(ref)
	if s == "" {
		return 0, errors.New("type a number")
	}
	if n, err := strconv.Atoi(s); err == nil {
		if n < 1 || n > len(sessions) {
			return 0, fmt.Errorf("pick a number from 1 to %d", len(sessions))
		}
		return n - 1, nil
	}
	match, matches, ok := api.MatchSession(sessions, s)
	if ok {
		for j, x := range sessions {
			if x.ID == match.ID {
				return j, nil
			}
		}
	}
	if len(matches) > 1 {
		return 0, fmt.Errorf("more than one session is named %s; pick its number", cleanPickText(s))
	}
	return 0, fmt.Errorf("no session %s; pick a number from 1 to %d", cleanPickText(s), len(sessions))
}

// attachTerminal attaches this terminal to session id, in raw mode, until the
// user detaches or the session ends. r holds anything typed after the choice.
func attachTerminal(r *bufio.Reader, in, out *os.File, id string, detach keys.Key) (end pickEnd, err error) {
	if err := keyread.CheckStuck(in); err != nil {
		return pickEnd{}, err
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	conn, err := d.DialContext(context.Background(), "unix", paths.Socket(id))
	if err != nil {
		return pickEnd{}, errors.New("the session is not running")
	}
	defer conn.Close()
	if fd := int(in.Fd()); xterm.IsTerminal(fd) {
		old, err := xterm.MakeRaw(fd)
		if err != nil {
			return pickEnd{}, fmt.Errorf("raw mode: %w", err)
		}
		defer func() { _ = xterm.Restore(fd, old) }()
	}
	cr, err := openPickReader(in)
	if err != nil {
		return pickEnd{}, fmt.Errorf("read the terminal: %w", err)
	}
	// Keys typed after the choice wait in r; they go first.
	var first []byte
	if n := r.Buffered(); n > 0 {
		b, _ := r.Peek(n)
		first = append(first, b...)
		_, _ = r.Discard(n)
	}
	// Buffered to 64 chunks so fast terminal paste bursts do not stall
	// cancelreader while pickPump writes output to the tty.
	input := make(chan []byte, 64)
	stop, done := make(chan struct{}), make(chan struct{})
	go readInput(first, cr, input, stop, done)
	defer func() {
		// Stop the reader before the menu reads the terminal again. If the
		// reader cannot be stopped, keep it recorded in keyread.HoldStuck
		// without closing cr and return an error wrapping keyread.ErrStuck so
		// RunPickOptions refuses to hand the terminal back to the menu.
		close(stop)
		var stuckCause error
		if cr.Cancel() {
			select {
			case <-done:
				_ = cr.Close()
				return
			case <-time.After(pickReleaseWait):
				stuckCause = keyread.ErrReadGoesOn
			}
		} else {
			select {
			case <-done:
				_ = cr.Close()
				return
			case <-time.After(20 * time.Millisecond):
				stuckCause = keyread.ErrCannotCancel
			}
		}
		keyread.HoldStuck(in, cr.Close, done, stuckCause)
		if err == nil {
			err = fmt.Errorf("%w: %w", keyread.ErrStuck, stuckCause)
		} else {
			err = fmt.Errorf("%w (%w: %w)", err, keyread.ErrStuck, stuckCause)
		}
	}()

	winch := make(chan os.Signal, 1)
	signal.Notify(winch, syscall.SIGWINCH)
	defer signal.Stop(winch)
	p := &pickPump{conn: conn, out: out, winch: winch, detach: detach, size: func() (int, int) { return ttySize(out) }}
	return p.run(id, input)
}

// readInput sends what the user types to input, first then what r reads,
// until r fails or stop closes. It closes done when it returns.
func readInput(first []byte, r io.Reader, input chan<- []byte, stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	defer close(input)
	send := func(b []byte) bool {
		select {
		case input <- append([]byte(nil), b...):
			return true
		case <-stop:
			return false
		}
	}
	if len(first) > 0 && !send(first) {
		return
	}
	buf := make([]byte, 32<<10)
	for {
		n, err := r.Read(buf)
		if n > 0 && !send(buf[:n]) {
			return
		}
		if err != nil {
			return
		}
	}
}

func ttySize(f *os.File) (cols, rows int) {
	c, r, err := xterm.GetSize(int(f.Fd()))
	if err != nil || c <= 0 || r <= 0 {
		return 80, 24
	}
	return c, r
}
