package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/schema"
)

var errOwnedGroupCleanup = errors.New("clean up command process group")

// Laptop hook event names raised on this computer (decision 0066).
const (
	LaptopHookDetach = "detach"
	LaptopHookExited = "exited"
	LaptopHookFailed = "failed"
	LaptopHookPull   = "pull"
	LaptopHookStart  = "start"
	LaptopHookStop   = "stop"
	LaptopHookRm     = "rm"
)

var laptopHookEvents = []string{
	LaptopHookDetach,
	LaptopHookExited,
	LaptopHookFailed,
	LaptopHookPull,
	LaptopHookStart,
	LaptopHookStop,
	LaptopHookRm,
}

// LaptopHookEventNames returns a copy of every event name accepted under
// [[hooks]].events in config.toml.
func LaptopHookEventNames() []string {
	return slices.Clone(laptopHookEvents)
}

// Laptop hook runtime bounds.
const (
	DefaultLaptopHookTimeout = 10 * time.Second
	MaxLaptopHookTimeout     = 60 * time.Second
	maxLaptopHookOutput      = 1024
)

// HookConfig defines one laptop hook entry under [[hooks]] in config.toml.
// Hooks run shell commands on this computer only when client-side session
// events happen; nothing listens on a port or socket.
type HookConfig struct {
	// Events names the client events that run this hook: "detach", "exited",
	// "failed", "pull", "start", "stop" or "rm". Leave empty to run on every
	// client event.
	Events []string `toml:"events"`
	// Run sets the shell command executed on this laptop when a matching event
	// occurs. The event arrives as one JSON line on stdin (schema alert_event)
	// and in environment variables; event fields are never placed in run.
	Run string `toml:"run"`
	// Timeout caps how long one hook run may take, such as "10s" or "30s"
	// (default "10s", maximum "60s").
	Timeout string `toml:"timeout"`
}

// KnownLaptopHookEvent reports whether name is a supported [[hooks]] event.
func KnownLaptopHookEvent(name string) bool {
	return slices.Contains(laptopHookEvents, name)
}

// CheckHookTimeout validates a [[hooks]].timeout value and returns its
// resolved duration. An empty string selects DefaultLaptopHookTimeout.
func CheckHookTimeout(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return DefaultLaptopHookTimeout, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid timeout %q: use a duration such as \"10s\" or \"30s\"", s)
	}
	if d <= 0 {
		return 0, fmt.Errorf("timeout %q must be greater than zero", s)
	}
	if d > MaxLaptopHookTimeout {
		return 0, fmt.Errorf("timeout %q exceeds the maximum of %s", s, MaxLaptopHookTimeout)
	}
	return d, nil
}

// HookInput holds the structured facts used to build a laptop hook AlertEvent.
type HookInput struct {
	Event    string
	Host     string
	Session  schema.AlertEventSession
	Time     time.Time
	ExitCode *int
	Signal   string
	Reason   string
	Summary  string
}

// HookSession converts a client.Session into an alert_event session block.
func HookSession(s Session) schema.AlertEventSession {
	return schema.AlertEventSession{
		ID:    s.ID,
		Name:  s.Name,
		Agent: s.Agent,
		Dir:   s.Cwd,
	}
}

// AttachHookInput converts an attach outcome into the matching laptop hook
// event (detach, exited or failed).
func AttachHookInput(host string, sess schema.AlertEventSession, res AttachResult) HookInput {
	in := HookInput{
		Host:    host,
		Session: sess,
	}
	if res.Ended == nil {
		in.Event = LaptopHookDetach
		return in
	}
	e := res.Ended
	if e.ExitCode == 0 && e.Signal == "" && !e.OOM {
		code := 0
		in.Event = LaptopHookExited
		in.ExitCode = &code
		return in
	}
	in.Event = LaptopHookFailed
	if e.ExitCode >= 0 {
		code := e.ExitCode
		in.ExitCode = &code
	}
	in.Signal = e.Signal
	switch {
	case e.OOM:
		in.Reason = "oom"
	case e.ExitCode == -1:
		in.Reason = "stopped"
	}
	return in
}

// BuildHookEvent constructs a versioned schema.AlertEvent for a laptop hook.
func BuildHookEvent(in HookInput) schema.AlertEvent {
	at := in.Time
	if at.IsZero() {
		at = time.Now()
	}
	at = at.UTC().Truncate(time.Second)
	ev := schema.AlertEvent{
		V:        schema.Version,
		Event:    in.Event,
		Host:     in.Host,
		Session:  in.Session,
		Time:     at,
		ExitCode: in.ExitCode,
		Signal:   in.Signal,
		Reason:   in.Reason,
		Summary:  in.Summary,
	}
	if ev.Summary == "" {
		ev.Summary = hookEventSummary(ev)
	}
	return ev
}

func hookEventSummary(ev schema.AlertEvent) string {
	name := ev.Session.Name
	if name == "" {
		name = ev.Session.ID
	}
	on := name + " on " + ev.Host
	switch ev.Event {
	case LaptopHookDetach:
		return "Detached from " + on
	case LaptopHookExited:
		return on + " ended"
	case LaptopHookFailed:
		return on + " failed (" + hookExitText(ev) + ")"
	case LaptopHookPull:
		s := "Pulled " + name + " from " + ev.Host
		if ev.Reason != "" {
			s += " (" + ev.Reason + ")"
		}
		return s
	case LaptopHookStart:
		return name + " started on " + ev.Host
	case LaptopHookStop:
		s := name + " stopped on " + ev.Host
		if ev.Reason != "" {
			s += " (" + ev.Reason + ")"
		}
		return s
	case LaptopHookRm:
		return name + " deleted on " + ev.Host
	default:
		return on + ": " + ev.Event
	}
}

func hookExitText(ev schema.AlertEvent) string {
	switch {
	case ev.Signal != "":
		return "signal: " + ev.Signal
	case ev.ExitCode != nil:
		return "exit " + strconv.Itoa(*ev.ExitCode)
	default:
		return "no exit code"
	}
}

// HookEventEnv builds the <BRAND>_* environment variables delivered to a
// laptop hook. Values go only into the environment and stdin, never into a
// shell command string.
func HookEventEnv(ev schema.AlertEvent, binPath string) []string {
	vars := [][2]string{
		{"EVENT", ev.Event},
		{"EVENT_VERSION", strconv.Itoa(ev.V)},
		{"HOST", ev.Host},
		{"SESSION_ID", ev.Session.ID},
		{"SESSION_NAME", ev.Session.Name},
		{"SESSION_AGENT", ev.Session.Agent},
		{"SESSION_DIR", ev.Session.Dir},
		{"TIME", ev.Time.UTC().Format(time.RFC3339)},
		{"SUMMARY", ev.Summary},
		{"SIGNAL", ev.Signal},
		{"DETAIL", ev.Detail},
		{"API_LEVEL", strconv.Itoa(schema.APILevel)},
		{"IN_HOOK", "1"},
	}
	if binPath != "" {
		vars = append(vars, [2]string{"BIN", binPath})
	}
	if ev.DetailFrom != "" {
		vars = append(vars, [2]string{"DETAIL_FROM", ev.DetailFrom})
	}
	if ev.Reason != "" {
		vars = append(vars, [2]string{"REASON", ev.Reason})
	}
	if ev.ExitCode != nil {
		vars = append(vars, [2]string{"EXIT_CODE", strconv.Itoa(*ev.ExitCode)})
	}
	out := make([]string, 0, len(vars))
	for _, kv := range vars {
		// The kernel cannot pass a NUL byte in an environment variable.
		out = append(out, brand.Env(kv[0])+"="+strings.ReplaceAll(kv[1], "\x00", ""))
	}
	return out
}

// SelfBin returns the resolved path to the currently running client executable
// for <BRAND>_BIN, falling back to argv[0] via PATH when needed.
func SelfBin() string {
	if exe, err := os.Executable(); err == nil && exe != "" {
		return exe
	}
	if len(os.Args) > 0 && os.Args[0] != "" {
		if p, err := exec.LookPath(os.Args[0]); err == nil {
			return p
		}
		return os.Args[0]
	}
	return ""
}

// InHookEnv reports whether this process is already executing inside a laptop
// hook (<BRAND>_IN_HOOK set to a truthy value).
func InHookEnv() bool {
	v := strings.TrimSpace(DefaultStore().Getenv(brand.Env("IN_HOOK")))
	return v != "" && v != "0" && !strings.EqualFold(v, "false")
}

// HookRunOptions supplies explicit execution context for RunLaptopHooks so
// package client never reads os.Environ or process globals directly.
type HookRunOptions struct {
	Env     []string
	Dir     string
	BinPath string
	InHook  bool
	Timeout time.Duration
}

// HookFailure records one laptop hook that exited non-zero or timed out.
type HookFailure struct {
	Index   int
	Command string
	Output  string
	Err     error
}

// Message formats a single-line warning safe for stderr or JSON warning lines.
func (f HookFailure) Message() string {
	base := fmt.Sprintf("laptop hook #%d (%s) failed: %s", f.Index+1, HookTarget(f.Command), CleanLine(f.Err.Error()))
	if out := strings.TrimSpace(CleanLine(f.Output)); out != "" {
		return base + ": " + out
	}
	return base
}

// HookTarget compacts a hook command line to one safe line of at most 60 runes
// for warnings and logs.
func HookTarget(run string) string {
	s := strings.Join(strings.Fields(CleanLine(run)), " ")
	runes := []rune(s)
	if len(runes) > 60 {
		return string(runes[:57]) + "…"
	}
	return s
}

// RunLaptopHooks runs every hook in hooks matching ev.Event on this computer
// and returns any non-fatal failures. Hooks never write to the caller's stdout
// or stderr and never execute when opts.InHook is true (recursion guard).
func RunLaptopHooks(ctx context.Context, hooks []HookConfig, ev schema.AlertEvent, opts HookRunOptions) []HookFailure {
	if opts.InHook || len(hooks) == 0 {
		return nil
	}
	payload, err := json.Marshal(ev)
	if err != nil {
		return []HookFailure{{Index: 0, Command: "", Err: fmt.Errorf("encode hook event: %w", err)}}
	}
	payload = append(payload, '\n')
	env := mergeHookEnv(opts.Env, HookEventEnv(ev, opts.BinPath))

	var failures []HookFailure
	for i, h := range hooks {
		if ctx.Err() != nil {
			break
		}
		if strings.TrimSpace(h.Run) == "" {
			continue
		}
		if len(h.Events) > 0 && !slices.Contains(h.Events, ev.Event) {
			continue
		}
		timeout := opts.Timeout
		if timeout <= 0 {
			d, terr := CheckHookTimeout(h.Timeout)
			if terr != nil {
				failures = append(failures, HookFailure{
					Index:   i,
					Command: h.Run,
					Err:     fmt.Errorf("invalid timeout %q (%w); using %s", h.Timeout, terr, DefaultLaptopHookTimeout),
				})
				d = DefaultLaptopHookTimeout
			}
			timeout = d
		}
		out, rerr := runOneLaptopHook(ctx, h.Run, payload, env, opts.Dir, timeout)
		if rerr != nil {
			failures = append(failures, HookFailure{
				Index:   i,
				Command: h.Run,
				Output:  out,
				Err:     rerr,
			})
		}
	}
	return failures
}

func runOneLaptopHook(ctx context.Context, run string, payload []byte, env []string, dir string, timeout time.Duration) (string, error) {
	hctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := hookShellCommand(hctx, run)
	cmd.Env = env
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Stdin = bytes.NewReader(payload)
	var outBuf bytes.Buffer
	out := &limitedBuffer{buf: &outBuf, max: maxLaptopHookOutput}
	cmd.Stdout = out
	cmd.Stderr = out
	err := runHookCmd(cmd)
	text := strings.TrimSpace(out.StringEllipsis())
	switch {
	case errors.Is(hctx.Err(), context.DeadlineExceeded):
		return text, fmt.Errorf("timed out after %s", timeout)
	case errors.Is(err, exec.ErrWaitDelay) && !errors.Is(err, errOwnedGroupCleanup):
		// The hook exited cleanly and its process group was cleaned up after
		// a background child held stdio open.
		return text, nil
	case err != nil:
		return text, fmt.Errorf("run laptop hook: %w", err)
	default:
		return text, nil
	}
}

func mergeHookEnv(base, extra []string) []string {
	override := make(map[string]struct{}, len(extra))
	for _, kv := range extra {
		if k, _, ok := strings.Cut(kv, "="); ok {
			override[envKeyNorm(k)] = struct{}{}
		}
	}
	out := make([]string, 0, len(base)+len(extra))
	for _, kv := range base {
		if k, _, ok := strings.Cut(kv, "="); ok {
			if _, drop := override[envKeyNorm(k)]; drop {
				continue
			}
		}
		out = append(out, kv)
	}
	return append(out, extra...)
}

func envKeyNorm(k string) string {
	if runtime.GOOS == "windows" {
		return strings.ToUpper(k)
	}
	return k
}
