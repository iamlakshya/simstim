package client

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestAttachPortForwarderBusyPortFallbackAndNotices(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())

	origPoll, origDelay := attachPortPollInterval, attachPortInitialDelay
	origFree, origPick := attachPortIsFree, attachPickFreePort
	origDial, origPorts, origStart := attachDialForPorts, attachSessionPorts, attachStartForward
	t.Cleanup(func() {
		attachPortPollInterval, attachPortInitialDelay = origPoll, origDelay
		attachPortIsFree, attachPickFreePort = origFree, origPick
		attachDialForPorts, attachSessionPorts, attachStartForward = origDial, origPorts, origStart
	})
	attachPortPollInterval = 25 * time.Millisecond
	attachPortInitialDelay = 0

	var mu sync.Mutex
	currentPorts := []Port{
		{Port: 3000, Address: "127.0.0.1"},
		{Port: 8080, Address: "::1"},
	}
	var started []ForwardPair
	var notices []string
	var stopped []int

	attachDialForPorts = func(context.Context, Host) (*Conn, error) {
		closed := make(chan struct{})
		close(closed)
		return &Conn{stdin: nopWriteCloser{}, done: closed, err: ErrClosed}, nil
	}
	attachSessionPorts = func(context.Context, *Conn, string) ([]Port, error) {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(currentPorts), nil
	}
	// Mark 8080 as busy so the forwarder picks a free local port instead.
	attachPortIsFree = func(_ context.Context, port int) bool {
		return port != 8080
	}
	attachPickFreePort = func(context.Context) int {
		return 43210
	}
	attachStartForward = func(ctx context.Context, _ Host, pair ForwardPair) (chan struct{}, error) {
		mu.Lock()
		started = append(started, pair)
		mu.Unlock()
		done := make(chan struct{})
		go func() {
			<-ctx.Done()
			mu.Lock()
			stopped = append(stopped, pair.Local)
			mu.Unlock()
			close(done)
		}()
		return done, nil
	}

	h := Host{Name: "box", SSH: "dev@box"}
	stop := startAttachPortForwarder(context.Background(), h, "abcd2345", false, func(pair ForwardPair, busy bool) {
		mu.Lock()
		notices = append(notices, FormatPortForwardNotice(pair, busy))
		mu.Unlock()
	}, nil, nil)

	waitUntil(t, 5*time.Second, "ports 3000 and 8080 forwarded", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(started) == 2 && len(notices) == 2
	})

	mu.Lock()
	gotStarted := slices.Clone(started)
	gotNotices := slices.Clone(notices)
	mu.Unlock()

	if gotStarted[0] != (ForwardPair{Local: 3000, RemoteHost: "127.0.0.1", Remote: 3000}) {
		t.Fatalf("first pair = %+v, want 3000 -> 127.0.0.1:3000", gotStarted[0])
	}
	if gotStarted[1] != (ForwardPair{Local: 43210, RemoteHost: "[::1]", Remote: 8080}) {
		t.Fatalf("second pair = %+v, want 43210 -> [::1]:8080", gotStarted[1])
	}
	if gotNotices[0] != "3000 → http://127.0.0.1:3000" {
		t.Errorf("notice[0] = %q", gotNotices[0])
	}
	if gotNotices[1] != "8080 → http://127.0.0.1:43210 (port 8080 was busy)" {
		t.Errorf("notice[1] = %q", gotNotices[1])
	}

	// Both active forwards must be discoverable via LookupActiveForward.
	if rec, ok := LookupActiveForward("box", "abcd2345", 3000); !ok || rec.LocalPort != 3000 {
		t.Fatalf("LookupActiveForward(3000) = %+v, %v", rec, ok)
	}
	if rec, ok := LookupActiveForward("box", "abcd2345", 8080); !ok || rec.LocalPort != 43210 {
		t.Fatalf("LookupActiveForward(8080) = %+v, %v", rec, ok)
	}

	// Add port 5173 dynamically while attached.
	mu.Lock()
	currentPorts = append(currentPorts, Port{Port: 5173, Address: "0.0.0.0"})
	mu.Unlock()
	waitUntil(t, 5*time.Second, "port 5173 forwarded", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(started) == 3 && len(notices) == 3
	})

	// Drop port 3000 while attached and verify it tears down and clears its active marker.
	mu.Lock()
	currentPorts = []Port{
		{Port: 5173, Address: "0.0.0.0"},
		{Port: 8080, Address: "::1"},
	}
	mu.Unlock()
	waitUntil(t, 5*time.Second, "port 3000 torn down", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return slices.Contains(stopped, 3000)
	})
	if _, ok := LookupActiveForward("box", "abcd2345", 3000); ok {
		t.Error("active forward marker for stopped port 3000 still exists")
	}

	// Stopping the forwarder tears down all remaining forwards and markers.
	stop()
	mu.Lock()
	gotStopped := slices.Clone(stopped)
	mu.Unlock()
	for _, want := range []int{3000, 43210, 5173} {
		if !slices.Contains(gotStopped, want) {
			t.Errorf("stopped = %v, missing local port %d", gotStopped, want)
		}
	}
	for _, rp := range []int{3000, 8080, 5173} {
		if _, ok := LookupActiveForward("box", "abcd2345", rp); ok {
			t.Errorf("active forward marker for remote port %d survived stop()", rp)
		}
	}
}

func TestForwardPortsEnabled(t *testing.T) {
	for mode, want := range map[string]bool{
		"":                       true,
		api.ForwardPortsAttached: true,
		"ATTACHED":               true,
		api.ForwardPortsOff:      false,
		"  OFF  ":                false,
	} {
		if got := forwardPortsEnabled(mode); got != want {
			t.Errorf("forwardPortsEnabled(%q) = %v, want %v", mode, got, want)
		}
	}
}

func TestActiveForwardRegistryAndStaleCleanup(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())

	if _, ok := LookupActiveForward("box", "abcd2345", 3000); ok {
		t.Fatal("expected no active forward initially")
	}

	release := RegisterActiveForward("box", "abcd2345", 3000, 45123)
	rec, ok := LookupActiveForward("box", "abcd2345", 3000)
	if !ok || rec.LocalPort != 45123 || rec.RemotePort != 3000 || rec.Host != "box" || rec.Session != "abcd2345" {
		t.Fatalf("LookupActiveForward = %+v, %v", rec, ok)
	}
	if _, ok := LookupActiveForward("box", "abcd2345", 8080); ok {
		t.Fatal("unexpected match for unrelated port")
	}

	// Write an unlocked stale marker file simulating a SIGKILL'd process.
	staleJSON := filepath.Join(activeForwardsDir(), "999999-1.json")
	staleLock := filepath.Join(activeForwardsDir(), "999999-1.lock")
	if err := os.WriteFile(staleLock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staleJSON, []byte(`{"host":"box","session":"abcd2345","remote_port":9000,"local_port":9000,"pid":999999}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := LookupActiveForward("box", "abcd2345", 9000); ok {
		t.Fatal("stale unlocked marker was treated as active")
	}
	if _, err := os.Stat(staleJSON); !os.IsNotExist(err) {
		t.Fatalf("stale unlocked json marker was not removed: %v", err)
	}
	if _, err := os.Stat(staleLock); !os.IsNotExist(err) {
		t.Fatalf("stale unlocked lock file was not removed: %v", err)
	}

	release()
	if _, ok := LookupActiveForward("box", "abcd2345", 3000); ok {
		t.Fatal("active forward still found after release")
	}
}

func TestAttachPortForwarderFailedStartBacksOffWithoutNoticeSpam(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())

	origPoll, origDelay, origRetry := attachPortPollInterval, attachPortInitialDelay, attachPortRetryBase
	origFree, origDial, origPorts, origStart := attachPortIsFree, attachDialForPorts, attachSessionPorts, attachStartForward
	origBindTimeout, origBindPoll, origSettle := attachForwardBindTimeout, attachForwardBindPoll, attachForwardSettleDelay
	t.Cleanup(func() {
		attachPortPollInterval, attachPortInitialDelay, attachPortRetryBase = origPoll, origDelay, origRetry
		attachPortIsFree, attachDialForPorts, attachSessionPorts, attachStartForward = origFree, origDial, origPorts, origStart
		attachForwardBindTimeout, attachForwardBindPoll, attachForwardSettleDelay = origBindTimeout, origBindPoll, origSettle
	})
	attachPortPollInterval = 15 * time.Millisecond
	attachPortInitialDelay = 0
	attachPortRetryBase = 2 * time.Second
	attachForwardBindTimeout = 200 * time.Millisecond
	attachForwardBindPoll = 10 * time.Millisecond
	attachForwardSettleDelay = 10 * time.Millisecond

	// First verify waitSSHForwardReady returns an error when ssh exits early
	// before binding, and succeeds when the local port becomes bound while ssh stays alive.
	exited := make(chan struct{})
	close(exited)
	attachPortIsFree = func(context.Context, int) bool { return true }
	if err := waitSSHForwardReady(context.Background(), 3000, exited); err == nil {
		t.Fatal("waitSSHForwardReady succeeded on already-exited ssh process")
	}
	alive := make(chan struct{})
	attachPortIsFree = func(context.Context, int) bool { return false }
	if err := waitSSHForwardReady(context.Background(), 3000, alive); err != nil {
		t.Fatalf("waitSSHForwardReady failed when local port was bound and ssh stayed alive: %v", err)
	}

	// Verify that when attachStartForward fails (e.g. ssh exited before binding),
	// no OSC 777 notice is emitted, no active forward marker is created, and
	// repeated polls back off instead of retrying every poll interval.
	var mu sync.Mutex
	attempts := 0
	notices := 0

	attachPortIsFree = func(context.Context, int) bool { return true }
	attachDialForPorts = func(context.Context, Host) (*Conn, error) {
		closed := make(chan struct{})
		close(closed)
		return &Conn{stdin: nopWriteCloser{}, done: closed, err: ErrClosed}, nil
	}
	attachSessionPorts = func(context.Context, *Conn, string) ([]Port, error) {
		return []Port{{Port: 3000, Address: "127.0.0.1"}}, nil
	}
	attachStartForward = func(ctx context.Context, _ Host, pair ForwardPair) (chan struct{}, error) {
		mu.Lock()
		attempts++
		mu.Unlock()
		done := make(chan struct{})
		close(done)
		if err := waitSSHForwardReady(ctx, pair.Local, done); err != nil {
			return nil, err
		}
		return done, nil
	}

	h := Host{Name: "box", SSH: "dev@box"}
	stop := startAttachPortForwarder(context.Background(), h, "abcd2345", false, func(ForwardPair, bool) {
		mu.Lock()
		notices++
		mu.Unlock()
	}, nil, nil)
	waitUntil(t, 2*time.Second, "initial forward attempt", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return attempts >= 1
	})
	// Let several 15ms poll ticks pass during the 2s backoff window.
	time.Sleep(120 * time.Millisecond)
	stop()

	mu.Lock()
	gotAttempts := attempts
	gotNotices := notices
	mu.Unlock()
	if gotNotices != 0 {
		t.Fatalf("notices = %d, want 0 when ssh forward exits before binding", gotNotices)
	}
	if gotAttempts != 1 {
		t.Fatalf("attempts = %d during backoff window, want 1 (must not spin every poll)", gotAttempts)
	}
	if _, ok := LookupActiveForward("box", "abcd2345", 3000); ok {
		t.Fatal("active forward marker left behind after failed start")
	}
}

func TestForwardOriginURLAndBrowserCommand(t *testing.T) {
	u, err := ForwardOriginURL("abcd2345", 3000)
	if err != nil || u != "http://abcd2345.localhost:3000" {
		t.Fatalf("ForwardOriginURL = %q, %v", u, err)
	}
	if _, err := ForwardOriginURL("bad/id", 3000); err == nil {
		t.Error("expected error for invalid session ID")
	}
	if _, err := ForwardOriginURL("abcd2345", 0); err == nil {
		t.Error("expected error for port 0")
	}
	if _, err := ForwardOriginURL("abcd2345", 70000); err == nil {
		t.Error("expected error for port 70000")
	}

	look := func(name string) (string, error) { return "/usr/bin/" + name, nil }
	for _, tc := range []struct {
		goos     string
		wantBin  string
		wantArgs []string
	}{
		{"darwin", "/usr/bin/open", []string{"http://abcd2345.localhost:3000"}},
		{"linux", "/usr/bin/xdg-open", []string{"http://abcd2345.localhost:3000"}},
		{"windows", "/usr/bin/rundll32", []string{"url.dll,FileProtocolHandler", "http://abcd2345.localhost:3000"}},
	} {
		bin, args, err := browserOpenCommand(tc.goos, "http://abcd2345.localhost:3000", look)
		if err != nil || bin != tc.wantBin || !slices.Equal(args, tc.wantArgs) {
			t.Errorf("browserOpenCommand(%s) = %q, %v, %v", tc.goos, bin, args, err)
		}
	}

	// Missing browser opener returns a UserError naming the URL in Try:.
	missingLook := func(string) (string, error) { return "", errors.New("not found") }
	_, _, err = browserOpenCommand("linux", "http://abcd2345.localhost:3000", missingLook)
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "no_browser" || !strings.Contains(ue.Hint, "http://abcd2345.localhost:3000") {
		t.Fatalf("missing opener err = %+v", err)
	}

	// Non-localhost or unexpected URLs are refused.
	for _, bad := range []string{"https://example.com:3000", "http://127.0.0.1:3000", "file:///etc/passwd", "http://abcd2345.localhost:3000/path"} {
		if _, _, err := browserOpenCommand("linux", bad, look); err == nil {
			t.Errorf("expected bad URL %q to be rejected", bad)
		}
	}

	// Cancelled OpenBrowser preserves context.Canceled instead of browser_failed.
	if runtime.GOOS != "windows" {
		binDir := t.TempDir()
		name := "xdg-open"
		if runtime.GOOS == "darwin" {
			name = "open"
		}
		if err := os.WriteFile(filepath.Join(binDir, name), []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
		cctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := OpenBrowser(cctx, "http://abcd2345.localhost:3000"); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled OpenBrowser = %v, want context.Canceled", err)
		}
	}
}

type nopWriteCloser struct{}

func (nopWriteCloser) Write(p []byte) (int, error) { return len(p), nil }
func (nopWriteCloser) Close() error                { return nil }

func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}
