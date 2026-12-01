package client

import (
	"context"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

// DefaultNotifyMinTurn is the shortest completed turn that sends a turn_done
// desktop notification by default, matching host alerts.toml (60s).
const DefaultNotifyMinTurn = time.Minute

const (
	notifySendTimeout  = 10 * time.Second
	maxNotifyDetailLen = 160
	maxTrackedTurns    = 4096
)

// DesktopNotification is one native OS notification sent by `events --follow --notify`.
type DesktopNotification struct {
	Title  string
	Body   string
	Urgent bool
}

// DesktopNotifier delivers native desktop notifications on the laptop.
type DesktopNotifier interface {
	Send(ctx context.Context, n DesktopNotification) error
}

// DesktopNotifyCommand builds the OS-native notification command and arguments
// for goos without interpolating untrusted text into code or shell syntax.
func DesktopNotifyCommand(goos string, n DesktopNotification) (name string, args []string, err error) {
	title := CleanLine(n.Title)
	body := CleanLine(n.Body)
	switch goos {
	case "darwin":
		return "osascript", []string{
			"-e", "on run argv",
			"-e", "display notification (item 1 of argv) with title (item 2 of argv)",
			"-e", "end run",
			"--", body, title,
		}, nil
	case "linux":
		urgency := "normal"
		if n.Urgent {
			urgency = "critical"
		}
		return "notify-send", []string{
			"--app-name=" + brand.DisplayName,
			"--urgency=" + urgency,
			"--", title, body,
		}, nil
	default:
		return "", nil, &UserError{
			Msg:  "native laptop notifications are not supported on " + goos,
			Hint: "Use host alerts (" + brand.Name + " host alerts) instead.",
			Code: "unsupported_os",
		}
	}
}

type systemNotifier struct {
	goos string
	run  func(ctx context.Context, name string, args ...string) error
}

// NewSystemNotifier checks that the local platform's native notification tool
// (`osascript` on macOS, `notify-send` on Linux) is available and returns a
// DesktopNotifier backed by it.
func NewSystemNotifier(
	goos string,
	lookPath func(string) (string, error),
	run func(ctx context.Context, name string, args ...string) error,
) (DesktopNotifier, error) {
	if goos == "" {
		goos = runtime.GOOS
	}
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	if run == nil {
		run = runNotifyCommand
	}
	bin, _, err := DesktopNotifyCommand(goos, DesktopNotification{Title: brand.DisplayName, Body: "check"})
	if err != nil {
		return nil, err
	}
	if _, err := lookPath(bin); err != nil {
		hint := "Install " + bin + " and try again."
		if goos == "linux" {
			hint = "Install libnotify (for example `sudo apt install libnotify-bin`) and try again."
		}
		return nil, &UserError{
			Msg:  bin + " is not installed, so laptop notifications cannot be shown",
			Hint: hint,
			Code: "notifier_missing",
		}
	}
	return &systemNotifier{goos: goos, run: run}, nil
}

func runNotifyCommand(ctx context.Context, name string, args ...string) error {
	cctx, cancel := context.WithTimeout(ctx, notifySendTimeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, name, args...)
	cmd.WaitDelay = 2 * time.Second
	out, err := runBoundedCombinedOutput(cmd, maxLocalCmdOutputBytes)
	if err != nil {
		detail := CleanLine(string(out))
		if detail != "" {
			return fmt.Errorf("%s: %s: %w", name, detail, err)
		}
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

func (s *systemNotifier) Send(ctx context.Context, n DesktopNotification) error {
	name, args, err := DesktopNotifyCommand(s.goos, n)
	if err != nil {
		return err
	}
	return s.run(ctx, name, args...)
}

// NotifyFilterOptions configures which streamed WatchEvents become native
// desktop notifications.
type NotifyFilterOptions struct {
	MinTurn  time.Duration
	Attached func(host, session string) bool
	Present  func() bool
}

// NotifyFilter turns streamed session events into desktop notifications while
// skipping sessions attached on this laptop, suppressing alerts when a presence
// file exists, and enforcing MinTurn on turn_done events.
type NotifyFilter struct {
	mu       sync.Mutex
	minTurn  time.Duration
	attached func(host, session string) bool
	present  func() bool
	working  map[string]time.Time
}

// NewNotifyFilter creates a NotifyFilter with the supplied options.
func NewNotifyFilter(opts NotifyFilterOptions) *NotifyFilter {
	return &NotifyFilter{
		minTurn:  opts.MinTurn,
		attached: opts.Attached,
		present:  opts.Present,
		working:  make(map[string]time.Time),
	}
}

// Evaluate decides whether ev should raise a native desktop notification.
func (f *NotifyFilter) Evaluate(ev api.WatchEvent) (DesktopNotification, bool) {
	key := ev.Host + "/" + ev.Session
	if ev.Event == api.EventStateChanged {
		f.mu.Lock()
		f.trackWorkingState(key, ev)
		f.mu.Unlock()
		return DesktopNotification{}, false
	}

	f.mu.Lock()
	turn := f.consumeTurnDuration(key, ev)
	f.mu.Unlock()

	if f.suppressed(ev) {
		return DesktopNotification{}, false
	}
	return f.buildNotification(ev, turn)
}

func (f *NotifyFilter) trackWorkingState(key string, ev api.WatchEvent) {
	if ev.Session == "" {
		return
	}
	if ev.State == "working" {
		if _, exists := f.working[key]; !exists && len(f.working) >= maxTrackedTurns {
			f.evictOldestWorking()
		}
		ts := ev.Time
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		f.working[key] = ts
		return
	}
	if ev.State != "idle" {
		delete(f.working, key)
	}
}

func (f *NotifyFilter) evictOldestWorking() {
	var oldestKey string
	var oldestTime time.Time
	first := true
	for k, ts := range f.working {
		if first || ts.Before(oldestTime) || (ts.Equal(oldestTime) && k < oldestKey) {
			oldestKey = k
			oldestTime = ts
			first = false
		}
	}
	if !first {
		delete(f.working, oldestKey)
	}
}

func (f *NotifyFilter) consumeTurnDuration(key string, ev api.WatchEvent) time.Duration {
	if ev.Event != api.EventTurnDone {
		return 0
	}
	started, ok := f.working[key]
	delete(f.working, key)
	if ev.TurnMS > 0 {
		return time.Duration(ev.TurnMS) * time.Millisecond
	}
	if ok && !ev.Time.IsZero() && ev.Time.After(started) {
		return ev.Time.Sub(started)
	}
	return 0
}

func (f *NotifyFilter) suppressed(ev api.WatchEvent) bool {
	if f.present != nil && f.present() {
		return true
	}
	if ev.Session != "" && f.attached != nil && f.attached(ev.Host, ev.Session) {
		return true
	}
	return false
}

func (f *NotifyFilter) buildNotification(ev api.WatchEvent, turn time.Duration) (DesktopNotification, bool) {
	title := notifyTitle(ev.Host)
	who := notifySessionLabel(ev)
	switch ev.Event {
	case api.EventNeedsInput:
		body := who + " needs you"
		if detail := trimNotifyDetail(ev.Detail); detail != "" {
			body += ": " + detail
		}
		return DesktopNotification{Title: title, Body: body}, true
	case api.EventTurnDone:
		if f.minTurn > 0 && turn < f.minTurn {
			return DesktopNotification{}, false
		}
		body := who + " finished a turn"
		if turn >= time.Second {
			body += " (" + formatShortTurn(turn) + ")"
		}
		return DesktopNotification{Title: title, Body: body}, true
	case api.EventOOM:
		return DesktopNotification{Title: title, Body: who + " ran out of memory", Urgent: true}, true
	case api.EventEnded:
		return evaluateEndedNotification(title, who, ev)
	case api.EventSandboxError:
		return evaluateSandboxErrorNotification(title, who, ev)
	default:
		return DesktopNotification{}, false
	}
}

func evaluateEndedNotification(title, who string, ev api.WatchEvent) (DesktopNotification, bool) {
	if ev.OOM || ev.Reason == "oom" {
		return DesktopNotification{Title: title, Body: who + " ran out of memory", Urgent: true}, true
	}
	if ev.Signal != "" {
		return DesktopNotification{
			Title:  title,
			Body:   fmt.Sprintf("%s failed (%s)", who, CleanLine(ev.Signal)),
			Urgent: true,
		}, true
	}
	if ev.ExitCode != nil && *ev.ExitCode != 0 {
		return DesktopNotification{
			Title:  title,
			Body:   fmt.Sprintf("%s failed (exit %d)", who, *ev.ExitCode),
			Urgent: true,
		}, true
	}
	return DesktopNotification{}, false
}

func evaluateSandboxErrorNotification(title, who string, ev api.WatchEvent) (DesktopNotification, bool) {
	if ev.OOM || ev.Reason == "oom" {
		return DesktopNotification{Title: title, Body: who + " ran out of memory", Urgent: true}, true
	}
	detail := trimNotifyDetail(ev.Detail)
	if detail == "" {
		detail = trimNotifyDetail(ev.Reason)
	}
	body := who + " failed"
	if detail != "" {
		body += ": " + detail
	}
	return DesktopNotification{Title: title, Body: body, Urgent: true}, true
}

func notifyTitle(host string) string {
	h := CleanLine(host)
	if h == "" {
		return brand.DisplayName
	}
	return brand.DisplayName + " · " + h
}

func notifySessionLabel(ev api.WatchEvent) string {
	if name := CleanLine(ev.Name); name != "" {
		return name
	}
	if id := CleanLine(ev.Session); id != "" {
		return id
	}
	return "session"
}

func trimNotifyDetail(raw string) string {
	s := strings.TrimSpace(CleanLine(raw))
	r := []rune(s)
	if len(r) > maxNotifyDetailLen {
		return string(r[:maxNotifyDetailLen-1]) + "…"
	}
	return s
}

func formatShortTurn(d time.Duration) string {
	totalSec := int64(d.Round(time.Second) / time.Second)
	h := totalSec / 3600
	m := (totalSec % 3600) / 60
	s := totalSec % 60
	switch {
	case h > 0:
		return fmt.Sprintf("%dh %dm", h, m)
	case m > 0 && s > 0:
		return fmt.Sprintf("%dm %ds", m, s)
	case m > 0:
		return fmt.Sprintf("%dm", m)
	default:
		return fmt.Sprintf("%ds", s)
	}
}
