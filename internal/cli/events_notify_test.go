package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/schema"
)

type recordingNotifier struct {
	mu   sync.Mutex
	sent []client.DesktopNotification
	ch   chan client.DesktopNotification
}

func (r *recordingNotifier) Send(_ context.Context, n client.DesktopNotification) error {
	r.mu.Lock()
	r.sent = append(r.sent, n)
	r.mu.Unlock()
	if r.ch != nil {
		r.ch <- n
	}
	return nil
}

func TestEventsNotifyFlagValidation(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"events", "--notify"}, "--notify needs --follow"},
		{[]string{"events", "--install"}, "--install needs --notify"},
		{[]string{"events", "--uninstall"}, "--uninstall needs --notify"},
		{[]string{"events", "--notify", "--install", "--uninstall"}, "--install and --uninstall cannot go together"},
		{[]string{"events", "--min-turn", "30s"}, "--min-turn and --presence-file apply only with --notify"},
		{[]string{"events", "--presence-file", "/tmp/x"}, "--min-turn and --presence-file apply only with --notify"},
		{[]string{"events", "--follow", "--notify", "--min-turn", "-1s"}, "--min-turn cannot be negative"},
		{[]string{"events", "--notify", "--install", "--json"}, "--json is not supported with --install or --uninstall"},
		{[]string{"events", "--notify", "--uninstall", "my-vps"}, "--uninstall takes no host or session target"},
		{[]string{"events", "--notify", "--uninstall", "--min-turn", "30s"}, "--min-turn and --presence-file cannot be used with --uninstall"},
		{[]string{"events", "--notify", "--uninstall", "--presence-file", "/tmp/p"}, "--min-turn and --presence-file cannot be used with --uninstall"},
	}
	for _, tc := range cases {
		got, code := lineErr(t, tc.args...)
		if code != 2 || !strings.Contains(got, tc.want) || !strings.Contains(got, "Try: ") {
			t.Errorf("%v -> code=%d out=%q, want code 2 containing %q and Try:", tc.args, code, got, tc.want)
		}
	}
}

func TestEventsFollowNotifyStreamsFiltersAndSuppresses(t *testing.T) {
	th := newTestHost(t)
	rec := &recordingNotifier{ch: make(chan client.DesktopNotification, 16)}
	origFactory := eventsNotifierFactory
	eventsNotifierFactory = func() (client.DesktopNotifier, error) { return rec, nil }
	t.Cleanup(func() { eventsNotifierFactory = origFactory })

	presencePath := filepath.Join(t.TempDir(), "present")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pr, pw := io.Pipe()
	lines := make(chan string, 64)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(pr)
		for sc.Scan() {
			lines <- sc.Text()
		}
	}()
	waitLine := func(substr string) {
		t.Helper()
		deadline := time.After(5 * time.Second)
		for {
			select {
			case l, ok := <-lines:
				if !ok {
					t.Fatalf("event stdout closed before %q", substr)
				}
				if strings.Contains(l, substr) {
					return
				}
			case <-deadline:
				t.Fatalf("timed out waiting for stdout line containing %q", substr)
			}
		}
	}

	before := len(th.tr.Remotes())
	cmd := Root()
	cmd.SetContext(ctx)
	cmd.SetOut(pw)
	cmd.SetArgs([]string{"events", "box", "--follow", "--notify", "--min-turn", "30s", "--presence-file", presencePath})
	done := make(chan error, 1)
	go func() {
		err := cmd.Execute()
		_ = pw.Close()
		done <- err
	}()

	hosttest.WaitFor(t, 5*time.Second, "events.watch stream opened", func() bool {
		return len(th.tr.Remotes()) > before
	})

	// Warm up until the bridge's follow subscription is live.
	warmupDeadline := time.Now().Add(5 * time.Second)
	for subscribed := false; !subscribed; {
		if time.Now().After(warmupDeadline) {
			t.Fatal("timed out waiting for events.watch subscription warmup")
		}
		host.RecordWatchEvent(api.WatchEvent{Event: api.EventSandboxReady, Session: "warm2345", Name: "warmup"})
		select {
		case l := <-lines:
			if strings.Contains(l, "warmup") {
				subscribed = true
			}
		case <-time.After(50 * time.Millisecond):
		}
	}

	// Record an active local attach on att12345 so it is skipped.
	relAttach := client.RegisterLocalAttach("box", "att12345")
	defer relAttach()

	// 1. Attached session needs_input (must be skipped).
	host.RecordWatchEvent(api.WatchEvent{Event: api.EventNeedsInput, Session: "att12345", Name: "attached-s", Detail: "Should skip"})
	// 2. Unattached session needs_input (must notify).
	host.RecordWatchEvent(api.WatchEvent{Event: api.EventNeedsInput, Session: "oth23456", Name: "auth", Detail: "Proceed?"})
	// 3. Short turn_done (below 30s, must be skipped) and long turn_done (above 30s, must notify).
	host.RecordWatchEvent(api.WatchEvent{Event: api.EventTurnDone, Session: "oth23456", Name: "auth", TurnMS: 5_000})
	host.RecordWatchEvent(api.WatchEvent{Event: api.EventTurnDone, Session: "oth23456", Name: "auth", TurnMS: 90_000})
	// 4. Failed exit and OOM (both urgent).
	failCode := 2
	host.RecordWatchEvent(api.WatchEvent{Event: api.EventEnded, Session: "oth23456", Name: "auth", ExitCode: &failCode})
	host.RecordWatchEvent(api.WatchEvent{Event: api.EventOOM, Session: "oth23456", Name: "auth", OOM: true})

	var got []client.DesktopNotification
	deadline := time.After(5 * time.Second)
	for len(got) < 4 {
		select {
		case n := <-rec.ch:
			got = append(got, n)
		case <-deadline:
			t.Fatalf("timed out waiting for 4 notifications, got %d: %+v", len(got), got)
		}
	}

	// Verify presence file suppresses subsequent events until removed.
	if err := os.WriteFile(presencePath, []byte("active\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	host.RecordWatchEvent(api.WatchEvent{Event: api.EventNeedsInput, Session: "oth23456", Name: "auth", Detail: "Suppressed while present"})
	waitLine("Suppressed while present")
	select {
	case extra := <-rec.ch:
		t.Fatalf("unexpected notification while presence file active: %+v", extra)
	default:
	}

	if err := os.Remove(presencePath); err != nil {
		t.Fatal(err)
	}
	host.RecordWatchEvent(api.WatchEvent{Event: api.EventNeedsInput, Session: "oth23456", Name: "auth", Detail: "After presence cleared"})

	select {
	case n := <-rec.ch:
		got = append(got, n)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for notification after presence file removed")
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("events --follow --notify returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("events --follow --notify did not exit on cancel")
	}

	wantBodies := []string{
		"auth needs you: Proceed?",
		"auth finished a turn (1m 30s)",
		"auth failed (exit 2)",
		"auth ran out of memory",
		"auth needs you: After presence cleared",
	}
	if len(got) != len(wantBodies) {
		t.Fatalf("got %d notifications %+v, want %d", len(got), got, len(wantBodies))
	}
	for i, want := range wantBodies {
		if got[i].Title != brand.DisplayName+" · box" || got[i].Body != want {
			t.Errorf("notification[%d] = %+v, want title=%q body=%q", i, got[i], brand.DisplayName+" · box", want)
		}
	}
	if !got[2].Urgent || !got[3].Urgent || got[0].Urgent || got[1].Urgent {
		t.Errorf("unexpected urgency flags: %+v", got)
	}
}

func TestEventsNotifyInstallAndUninstallCLI(t *testing.T) {
	hosttest.New(t)
	if err := client.SaveHosts(context.Background(), []client.Host{{Name: "my-vps", SSH: "dev@my-vps"}}); err != nil {
		t.Fatal(err)
	}
	origFactory := eventsNotifierFactory
	origInstall := eventsServiceInstall
	origUninstall := eventsServiceUninstall
	t.Cleanup(func() {
		eventsNotifierFactory = origFactory
		eventsServiceInstall = origInstall
		eventsServiceUninstall = origUninstall
	})

	eventsNotifierFactory = func() (client.DesktopNotifier, error) { return &recordingNotifier{}, nil }
	var captured client.NotifyServiceConfig
	eventsServiceInstall = func(_ context.Context, cfg client.NotifyServiceConfig) (client.NotifyServiceResult, error) {
		captured = cfg
		return client.NotifyServiceResult{Manager: "systemd", Unit: brand.Name + "-notify.service", Path: "/tmp/unit"}, nil
	}
	eventsServiceUninstall = func(_ context.Context, _ client.NotifyServiceConfig) (client.NotifyServiceResult, error) {
		return client.NotifyServiceResult{Manager: "systemd", Unit: brand.Name + "-notify.service", Path: "/tmp/unit", Removed: true}, nil
	}

	out, errOut, code := mainRun(t, "events", "my-vps", "--follow", "--notify", "--min-turn", "45s", "--presence-file", "/tmp/p", "--install")
	if code != 0 || out != "" || !strings.Contains(errOut, "Installed systemd login notification service") {
		t.Fatalf("install: code=%d out=%q err=%q", code, out, errOut)
	}
	if captured.Target != "my-vps" || captured.MinTurn != 45*time.Second || !captured.MinTurnSet || captured.PresenceFile != "/tmp/p" {
		t.Fatalf("captured config = %+v", captured)
	}

	out, errOut, code = mainRun(t, "events", "--notify", "--uninstall")
	if code != 0 || out != "" || !strings.Contains(errOut, "Removed systemd login notification service") {
		t.Fatalf("uninstall: code=%d out=%q err=%q", code, out, errOut)
	}

	helpOut, _, helpCode := mainRun(t, "events", "--help")
	if helpCode != 0 || strings.Contains(helpOut, "--install[=") {
		t.Fatalf("events --help rendered malformed --install flag:\n%s", helpOut)
	}
}

func TestEventsNotifyStartsWithNoHostsAndWaitsForRefresh(t *testing.T) {
	origFactory := eventsNotifierFactory
	t.Cleanup(func() { eventsNotifierFactory = origFactory })
	eventsNotifierFactory = func() (client.DesktopNotifier, error) { return &recordingNotifier{}, nil }

	cfg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfg)
	t.Setenv("XDG_STATE_HOME", t.TempDir())

	ctx, cancel := context.WithCancel(context.Background())
	cmd := Root()
	cmd.SetArgs([]string{"events", "--follow", "--notify"})
	cmd.SetContext(ctx)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)

	done := make(chan error, 1)
	go func() { done <- cmd.Execute() }()
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("events --follow --notify with empty hosts returned %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("events --follow --notify with empty hosts did not exit on cancel")
	}
}

type failingEventWriter struct{ err error }

func (w failingEventWriter) Write([]byte) (int, error) { return 0, w.err }

func TestEventsSnapshotTextPropagatesWriteError(t *testing.T) {
	th := newTestHost(t)
	newSession(t, "evsnap", "sleep", "60")
	host.RecordWatchEvent(api.WatchEvent{Event: api.EventSandboxReady, Session: "abcd2345", Name: "evsnap"})

	wantErr := errors.New("disk full")
	ios := &IOStreams{In: strings.NewReader(""), Out: failingEventWriter{err: wantErr}, ErrOut: io.Discard}
	a := defaultApp()
	ctx := withIO(withApp(context.Background(), a), ios)
	err := runEventsSnapshot(ctx, a.engine, engine.WatchEventsRequest{
		Hosts:      []client.Host{th.ch},
		SingleHost: true,
	}, false)
	if !errors.Is(err, wantErr) {
		t.Fatalf("runEventsSnapshot(text) err = %v, want wrapped %v", err, wantErr)
	}

	// Multi-host `events --json` must emit structured JSON warning lines on
	// stderr when one host is unreachable while another succeeds.
	badHost := client.Host{
		Name:    "offline-box",
		Machine: &client.Machine{Provider: "missing-provider", ID: "m1"},
	}
	if err := client.SaveHosts(context.Background(), []client.Host{th.ch, badHost}); err != nil {
		t.Fatal(err)
	}
	var outBuf, errBuf bytes.Buffer
	cmd := Root()
	cmd.SetOut(&outBuf)
	cmd.SetErr(&errBuf)
	cmd.SetArgs([]string{"events", "--json"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("events --json multi-host: %v\nstderr=%s", err, errBuf.String())
	}
	var events []schema.Event
	if err := json.Unmarshal(outBuf.Bytes(), &events); err != nil {
		t.Fatalf("events --json stdout invalid JSON: %v\n%s", err, outBuf.String())
	}
	errLines := strings.Split(strings.TrimSpace(errBuf.String()), "\n")
	if len(errLines) == 0 || errLines[0] == "" {
		t.Fatal("events --json multi-host emitted no stderr warning for unreachable host")
	}
	var foundHostWarn bool
	for _, line := range errLines {
		var wl schema.WarningLine
		if err := json.Unmarshal([]byte(line), &wl); err != nil {
			t.Fatalf("events --json emitted non-JSON stderr line %q: %v", line, err)
		}
		if wl.V == schema.Version && wl.Warning.Code == "host_events_failed" && strings.Contains(wl.Warning.Message, "offline-box") {
			foundHostWarn = true
		}
	}
	if !foundHostWarn {
		t.Fatalf("events --json stderr warnings missing host_events_failed for offline-box:\n%s", errBuf.String())
	}
}

func TestEventsNotifyInstallRejectsInvalidAndUnknownTargets(t *testing.T) {
	hosttest.New(t)
	if err := client.SaveHosts(context.Background(), []client.Host{{Name: "my-vps", SSH: "dev@my-vps"}}); err != nil {
		t.Fatal(err)
	}
	origFactory := eventsNotifierFactory
	origInstall := eventsServiceInstall
	t.Cleanup(func() {
		eventsNotifierFactory = origFactory
		eventsServiceInstall = origInstall
	})
	eventsNotifierFactory = func() (client.DesktopNotifier, error) { return &recordingNotifier{}, nil }
	installCalls := 0
	var lastCfg client.NotifyServiceConfig
	eventsServiceInstall = func(_ context.Context, cfg client.NotifyServiceConfig) (client.NotifyServiceResult, error) {
		installCalls++
		lastCfg = cfg
		return client.NotifyServiceResult{Manager: "systemd", Unit: brand.Name + "-notify.service", Path: "/tmp/unit"}, nil
	}

	cases := []struct {
		name     string
		args     []string
		wantCode int
	}{
		{name: "leading dash", args: []string{"events", "--follow", "--notify", "--install", "--", "--evil"}, wantCode: 2},
		{name: "invalid host chars", args: []string{"events", "--follow", "--notify", "--install", "bad;host"}, wantCode: 2},
		{name: "space in bare host", args: []string{"events", "--follow", "--notify", "--install", "bad host"}, wantCode: 2},
		{name: "empty session part", args: []string{"events", "--follow", "--notify", "--install", "my-vps/"}, wantCode: 2},
		{name: "extra slash", args: []string{"events", "--follow", "--notify", "--install", "my-vps/a/b"}, wantCode: 2},
		{name: "unknown host", args: []string{"events", "--follow", "--notify", "--install", "ghost"}, wantCode: 3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, code := lineErr(t, tc.args...)
			if code != tc.wantCode || !strings.Contains(got, "Try: ") {
				t.Errorf("%v -> code=%d out=%q, want code %d with Try:", tc.args, code, got, tc.wantCode)
			}
		})
	}
	if installCalls != 0 {
		t.Fatalf("eventsServiceInstall called %d times on invalid targets, want 0", installCalls)
	}

	// Valid session names containing spaces must be accepted and preserved as
	// one target argument for service installation.
	okSaid(t, "events", "--follow", "--notify", "--install", "my-vps/my task")
	if installCalls != 1 || lastCfg.Target != "my-vps/my task" {
		t.Fatalf("spaced session target install = (calls=%d target=%q), want (1, %q)", installCalls, lastCfg.Target, "my-vps/my task")
	}
}
