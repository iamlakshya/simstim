package client_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

func TestDesktopNotifyCommandInjectionSafeAndUrgency(t *testing.T) {
	hostile := client.DesktopNotification{
		Title:  `box" & do shell script "id` + "\x1b[31m\nline2",
		Body:   `-u critical "Approve \"rm -rf /\"?"` + "\r\n",
		Urgent: true,
	}

	bin, args, err := client.DesktopNotifyCommand("darwin", hostile)
	if err != nil {
		t.Fatalf("darwin command: %v", err)
	}
	if bin != "osascript" {
		t.Fatalf("darwin bin = %q, want osascript", bin)
	}
	sep := slices.Index(args, "--")
	if sep < 0 || sep+2 >= len(args) {
		t.Fatalf("darwin args missing -- argv passing: %q", args)
	}
	for _, scriptArg := range args[:sep] {
		if strings.Contains(scriptArg, "rm -rf") || strings.Contains(scriptArg, "do shell script") {
			t.Fatalf("untrusted text interpolated into AppleScript: %q", scriptArg)
		}
	}
	for _, val := range args[sep+1:] {
		if strings.ContainsAny(val, "\x1b\r\n") {
			t.Fatalf("darwin argv retained control chars: %q", val)
		}
	}

	bin, args, err = client.DesktopNotifyCommand("linux", hostile)
	if err != nil {
		t.Fatalf("linux command: %v", err)
	}
	if bin != "notify-send" {
		t.Fatalf("linux bin = %q, want notify-send", bin)
	}
	if !slices.Contains(args, "--app-name="+brand.DisplayName) || !slices.Contains(args, "--urgency=critical") {
		t.Fatalf("linux args missing app-name or critical urgency: %q", args)
	}
	sep = slices.Index(args, "--")
	if sep < 0 || len(args[sep+1:]) != 2 {
		t.Fatalf("linux args missing -- separator before title/body: %q", args)
	}

	_, _, err = client.DesktopNotifyCommand("windows", hostile)
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "unsupported_os" || ue.Hint == "" {
		t.Fatalf("windows err = %v, want unsupported_os UserError with hint", err)
	}
}

func TestNewSystemNotifierChecksBinaryAndSends(t *testing.T) {
	missing := func(string) (string, error) { return "", errors.New("not found") }
	_, err := client.NewSystemNotifier("linux", missing, nil)
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "notifier_missing" || !strings.Contains(ue.Hint, "libnotify") {
		t.Fatalf("missing notify-send err = %v, want notifier_missing with libnotify hint", err)
	}

	var gotBin string
	var gotArgs []string
	n, err := client.NewSystemNotifier("linux",
		func(bin string) (string, error) { return "/usr/bin/" + bin, nil },
		func(_ context.Context, name string, args ...string) error {
			gotBin = name
			gotArgs = append([]string(nil), args...)
			return nil
		},
	)
	if err != nil {
		t.Fatalf("NewSystemNotifier: %v", err)
	}
	if err := n.Send(context.Background(), client.DesktopNotification{Title: "t", Body: "b"}); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if gotBin != "notify-send" || !slices.Contains(gotArgs, "--urgency=normal") {
		t.Fatalf("Send ran %s %q", gotBin, gotArgs)
	}
}

func TestNotifyFilterRulesMinTurnAttachedAndPresence(t *testing.T) {
	base := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	attachedMap := map[string]bool{}
	present := false
	f := client.NewNotifyFilter(client.NotifyFilterOptions{
		MinTurn:  time.Minute,
		Attached: func(host, sess string) bool { return attachedMap[host+"/"+sess] },
		Present:  func() bool { return present },
	})

	// 1. needs_input notifies with detail.
	n, ok := f.Evaluate(api.WatchEvent{
		Event: api.EventNeedsInput, Host: "box", Session: "s1", Name: "auth", Detail: "Allow write?", Time: base,
	})
	if !ok || n.Title != brand.DisplayName+" · box" || n.Body != "auth needs you: Allow write?" || n.Urgent {
		t.Fatalf("needs_input = %+v ok=%v", n, ok)
	}

	// 2. turn_done below min_turn is skipped; above min_turn notifies with duration.
	if _, ok := f.Evaluate(api.WatchEvent{
		Event: api.EventTurnDone, Host: "box", Session: "s1", Name: "auth", TurnMS: 30_000, Time: base.Add(30 * time.Second),
	}); ok {
		t.Fatal("short turn_done should be skipped under min_turn=1m")
	}
	n, ok = f.Evaluate(api.WatchEvent{
		Event: api.EventTurnDone, Host: "box", Session: "s1", Name: "auth", TurnMS: 135_000, Time: base.Add(135 * time.Second),
	})
	if !ok || n.Body != "auth finished a turn (2m 15s)" || n.Urgent {
		t.Fatalf("long turn_done = %+v ok=%v", n, ok)
	}

	// 3. Fallback turn duration from state_changed -> working when TurnMS is 0 (older helper).
	_, _ = f.Evaluate(api.WatchEvent{Event: api.EventStateChanged, Host: "box", Session: "s2", Name: "old", State: "working", Time: base})
	n, ok = f.Evaluate(api.WatchEvent{Event: api.EventTurnDone, Host: "box", Session: "s2", Name: "old", Time: base.Add(90 * time.Second)})
	if !ok || n.Body != "old finished a turn (1m 30s)" {
		t.Fatalf("fallback turn_done = %+v ok=%v", n, ok)
	}

	// 4. Clean exit 0 is skipped; non-zero exit and signal notify urgently; OOM notifies urgently.
	zero, failCode := 0, 2
	if _, ok := f.Evaluate(api.WatchEvent{Event: api.EventEnded, Host: "box", Session: "s1", Name: "auth", ExitCode: &zero}); ok {
		t.Fatal("clean exit 0 should not notify")
	}
	n, ok = f.Evaluate(api.WatchEvent{Event: api.EventEnded, Host: "box", Session: "s1", Name: "auth", ExitCode: &failCode})
	if !ok || !n.Urgent || n.Body != "auth failed (exit 2)" {
		t.Fatalf("failed exit = %+v ok=%v", n, ok)
	}
	n, ok = f.Evaluate(api.WatchEvent{Event: api.EventEnded, Host: "box", Session: "s1", Name: "auth", OOM: true, Signal: "killed"})
	if !ok || !n.Urgent || n.Body != "auth ran out of memory" {
		t.Fatalf("ended oom = %+v ok=%v", n, ok)
	}
	n, ok = f.Evaluate(api.WatchEvent{Event: api.EventOOM, Host: "box", Session: "s1", Name: "auth", OOM: true})
	if !ok || !n.Urgent || n.Body != "auth ran out of memory" {
		t.Fatalf("child oom = %+v ok=%v", n, ok)
	}
	n, ok = f.Evaluate(api.WatchEvent{Event: api.EventSandboxError, Host: "box", Session: "s1", Name: "auth", Detail: "wall exited"})
	if !ok || !n.Urgent || n.Body != "auth failed: wall exited" {
		t.Fatalf("sandbox_error = %+v ok=%v", n, ok)
	}

	// 5. Locally attached session is skipped; another session still notifies.
	attachedMap["box/s1"] = true
	if _, ok := f.Evaluate(api.WatchEvent{Event: api.EventNeedsInput, Host: "box", Session: "s1", Name: "auth"}); ok {
		t.Fatal("attached session should be skipped")
	}
	if _, ok := f.Evaluate(api.WatchEvent{Event: api.EventNeedsInput, Host: "box", Session: "s2", Name: "other"}); !ok {
		t.Fatal("unattached session should notify while s1 is attached")
	}
	attachedMap["box/s1"] = false

	// 6. Presence file suppresses all notifications while active.
	present = true
	if _, ok := f.Evaluate(api.WatchEvent{Event: api.EventNeedsInput, Host: "box", Session: "s2", Name: "other"}); ok {
		t.Fatal("presence file should suppress notifications")
	}
}
