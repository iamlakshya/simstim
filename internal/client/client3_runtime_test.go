package client

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/schema"
)

func TestCorruptConfigFailsClosedOnDeferredMemoryAndLogRedactor(t *testing.T) {
	st := NewStore(Roots{ConfigDir: t.TempDir(), StateDir: t.TempDir()})
	if err := os.WriteFile(st.SettingsPath(), []byte("[broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := WithStore(t.Context(), st)

	if _, err := withMemoryMaxContext(ctx, NewArgs{}); err == nil {
		t.Fatal("withMemoryMaxContext succeeded with corrupt config.toml, want error")
	}

	if _, err := NewHostLogRedactorStrict(ctx, Host{Name: "box"}, nil); err == nil {
		t.Fatal("NewHostLogRedactorStrict succeeded with corrupt config.toml, want error")
	}

	conn := dialStubBridgeConn(t, "box", []string{api.FeatureSeed}, func(req proto.Request) (any, *proto.Error) {
		t.Fatalf("unexpected RPC %s despite corrupt config.toml", req.Op)
		return nil, nil
	})
	_, err := conn.StartDeferred(ctx, api.SessionStartArgs{
		ID:      "s1",
		Secrets: map[string]api.Secret{"API_KEY": "secret"},
	})
	if err == nil {
		t.Fatal("StartDeferred succeeded with corrupt config.toml, want error")
	}
}

type stubLeaser struct {
	mu       sync.Mutex
	renewErr error
	renews   int
	onRenew  func(context.Context, time.Duration) error
}

func (s *stubLeaser) Leases() (busy, idle time.Duration) {
	return time.Hour, 15 * time.Minute
}

func (s *stubLeaser) Renew(ctx context.Context, d time.Duration) error {
	s.mu.Lock()
	s.renews++
	fn := s.onRenew
	err := s.renewErr
	s.mu.Unlock()
	if fn != nil {
		return fn(ctx, d)
	}
	return err
}

func (s *stubLeaser) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.renews
}

func TestKeepLeaseSurfacesErrorsAndStopsOnClose(t *testing.T) {
	renewErr := errors.New("provider auth expired")
	errCh := make(chan error, 4)
	recovered := make(chan struct{}, 1)

	leaser := &stubLeaser{renewErr: renewErr}
	var calls atomic.Int32
	leaser.onRenew = func(ctx context.Context, _ time.Duration) error {
		n := calls.Add(1)
		if n == 1 {
			return renewErr
		}
		select {
		case recovered <- struct{}{}:
		default:
		}
		return nil
	}

	conn := dialStubBridgeConn(t, "cloud", nil, func(req proto.Request) (any, *proto.Error) {
		if req.Op == api.OpLs {
			return []Session{}, nil
		}
		return nil, &proto.Error{Code: "bad_request", Message: "unexpected op " + req.Op}
	})
	conn.SetLeaseErrorHandler(func(err error) {
		select {
		case errCh <- err:
		default:
		}
	})

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		keepLease(ctx, conn, leaser, 15*time.Millisecond)
	}()

	select {
	case got := <-errCh:
		if !errors.Is(got, renewErr) {
			t.Fatalf("lease error handler got %v, want %v", got, renewErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for lease renewal error callback")
	}

	select {
	case <-recovered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for second lease renewal")
	}
	// Poll briefly until recordLeaseResult(nil) clears LastLeaseError.
	deadline := time.Now().Add(2 * time.Second)
	for conn.LastLeaseError() != nil && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if err := conn.LastLeaseError(); err != nil {
		t.Fatalf("LastLeaseError after recovery = %v, want nil", err)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("keepLease did not exit on ctx cancel")
	}

	// Closing Conn mid-Sessions must not call Renew after disconnect.
	leaser2 := &stubLeaser{}
	inLs := make(chan struct{}, 1)
	releaseLs := make(chan struct{})
	conn2 := dialStubBridgeConn(t, "cloud2", nil, func(req proto.Request) (any, *proto.Error) {
		if req.Op == api.OpLs {
			select {
			case inLs <- struct{}{}:
			default:
			}
			<-releaseLs
			return []Session{}, nil
		}
		return nil, &proto.Error{Code: "bad_request", Message: "unexpected op " + req.Op}
	})
	leaseCtx2, cancelLease2 := context.WithCancel(context.Background())
	defer cancelLease2()
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		keepLease(leaseCtx2, conn2, leaser2, 10*time.Millisecond)
	}()
	select {
	case <-inLs:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for keepLease Sessions call")
	}
	go func() {
		<-conn2.Done()
		cancelLease2()
		close(releaseLs)
	}()
	conn2.Close()
	select {
	case <-done2:
	case <-time.After(2 * time.Second):
		t.Fatal("keepLease did not stop after Conn.Close()")
	}
	if got := leaser2.count(); got != 0 {
		t.Fatalf("keepLease called Renew %d times after Conn.Close(), want 0", got)
	}
}

func TestRunLaptopHooksReportsBadTimeoutHonorsCancelAndKillsDescendants(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell hook test")
	}
	ev := BuildHookEvent(HookInput{
		Event:   LaptopHookDetach,
		Host:    "dev",
		Session: schema.AlertEventSession{ID: "s1", Name: "w1", Agent: "shell"},
	})

	// 1. Invalid timeout emits a HookFailure warning instead of silently using default.
	fails := RunLaptopHooks(t.Context(), []HookConfig{
		{Run: "true", Timeout: "bogus"},
	}, ev, HookRunOptions{Env: os.Environ()})
	if len(fails) != 1 || !strings.Contains(fails[0].Message(), "invalid timeout") {
		t.Fatalf("invalid timeout failures = %+v, want 1 invalid timeout failure", fails)
	}

	// 2. Pre-cancelled context stops before running hooks.
	cctx, cancel := context.WithCancel(t.Context())
	cancel()
	marker := filepath.Join(t.TempDir(), "ran")
	if fails := RunLaptopHooks(cctx, []HookConfig{
		{Run: "touch " + marker},
	}, ev, HookRunOptions{Env: os.Environ()}); len(fails) != 0 {
		t.Fatalf("cancelled hooks returned unexpected failures: %+v", fails)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("hook executed despite cancelled context")
	}
}

func TestWatchEventsReconnectPropagatesConsumerErrorAndReportsRefreshError(t *testing.T) {
	// 1. Consumer OnEvent error cancels sibling watchers, joins them, and returns the consumer error.
	consumerErr := errors.New("broken stdout pipe")
	var siblingCancelled atomic.Bool
	var attempts atomic.Int32
	betaStarted := make(chan struct{})
	var betaOnce sync.Once
	err := WatchEventsReconnect(t.Context(), NotifyWatchOptions{
		Hosts: []Host{
			{Name: "alpha", SSH: "me@alpha"},
			{Name: "beta", SSH: "me@beta"},
		},
		InitialBackoff: 5 * time.Millisecond,
		Watch: func(wctx context.Context, h Host, _ api.EventsWatchArgs, emit func(api.WatchEvent) error) error {
			attempts.Add(1)
			if h.Name == "alpha" {
				select {
				case <-betaStarted:
				case <-wctx.Done():
					return wctx.Err()
				}
				return emit(api.WatchEvent{Event: api.EventNeedsInput, Host: "alpha", Session: "s1"})
			}
			betaOnce.Do(func() { close(betaStarted) })
			<-wctx.Done()
			siblingCancelled.Store(true)
			return wctx.Err()
		},
		OnEvent: func(api.WatchEvent) error {
			return consumerErr
		},
	})
	if !errors.Is(err, consumerErr) {
		t.Fatalf("WatchEventsReconnect err = %v, want %v", err, consumerErr)
	}
	if !siblingCancelled.Load() {
		t.Fatal("sibling host watcher was not cancelled after consumer error")
	}
	if got := attempts.Load(); got > 2 {
		t.Fatalf("Watch called %d times after consumer error, want <= 2 (no reconnect loop)", got)
	}

	// 2. LoadHosts failure during refresh loop is reported once via OnError("", err).
	ctx, cancel := context.WithCancel(t.Context())
	loadErr := errors.New("hosts.toml unreadable")
	var (
		mu       sync.Mutex
		loadErrs []error
	)
	gotLoadErr := make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() {
		done <- WatchEventsReconnect(ctx, NotifyWatchOptions{
			LoadHosts: func() ([]Host, error) {
				return nil, loadErr
			},
			RefreshEvery: 10 * time.Millisecond,
			OnError: func(host string, err error) {
				if host == "" {
					mu.Lock()
					loadErrs = append(loadErrs, err)
					mu.Unlock()
					select {
					case gotLoadErr <- struct{}{}:
					default:
					}
				}
			},
		})
	}()
	select {
	case <-gotLoadErr:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("timed out waiting for LoadHosts refresh error callback")
	}
	time.Sleep(40 * time.Millisecond)
	cancel()
	if werr := <-done; werr != nil {
		t.Fatalf("WatchEventsReconnect err = %v, want nil", werr)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(loadErrs) != 1 || !errors.Is(loadErrs[0], loadErr) {
		t.Fatalf("LoadHosts OnError calls = %v, want 1 rate-limited %v", loadErrs, loadErr)
	}
}

func TestUninstallNotifyServiceReportsStopFailureAndKeepsFile(t *testing.T) {
	for _, tc := range []struct {
		goos      string
		failOut   string
		absentOut string
	}{
		{
			goos:      "linux",
			failOut:   "Failed to connect to bus: No medium found",
			absentOut: "Unit " + NotifyServiceLabel("linux") + " does not exist.",
		},
		{
			goos:      "darwin",
			failOut:   "Boot-out failed: 1: Operation not permitted",
			absentOut: "Boot-out failed: 3: No such process",
		},
	} {
		t.Run(tc.goos, func(t *testing.T) {
			root := t.TempDir()
			cfg := NotifyServiceConfig{
				ExePath:   "/usr/local/bin/tool",
				HomeDir:   root,
				ConfigDir: filepath.Join(root, ".config"),
				StateDir:  filepath.Join(root, ".state"),
				UID:       501,
				GOOS:      tc.goos,
				Run: func(context.Context, string, ...string) ([]byte, error) {
					return nil, nil
				},
			}
			res, err := InstallNotifyService(t.Context(), cfg)
			if err != nil {
				t.Fatalf("InstallNotifyService: %v", err)
			}

			// Non-absent stop failure must return service_remove_failed AND keep the unit/plist file.
			cfg.Run = func(context.Context, string, ...string) ([]byte, error) {
				return []byte(tc.failOut), errors.New("exit status 1")
			}
			_, err = UninstallNotifyService(t.Context(), cfg)
			var ue *UserError
			if !errors.As(err, &ue) || ue.Code != "service_remove_failed" {
				t.Fatalf("uninstall stop failure err = %v, want service_remove_failed", err)
			}
			if _, statErr := os.Stat(res.Path); statErr != nil {
				t.Fatalf("service file %s removed despite failed stop: %v", res.Path, statErr)
			}

			// Confirmed absent service error is treated as harmless and removes the file.
			cfg.Run = func(_ context.Context, _ string, args ...string) ([]byte, error) {
				if len(args) > 0 && args[len(args)-1] == "daemon-reload" {
					return nil, nil
				}
				return []byte(tc.absentOut), errors.New("exit status 1")
			}
			ures, err := UninstallNotifyService(t.Context(), cfg)
			if err != nil || !ures.Removed {
				t.Fatalf("uninstall with absent service = (%+v, %v), want Removed=true, nil", ures, err)
			}
			if _, statErr := os.Stat(res.Path); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("service file %s still exists after uninstall: %v", res.Path, statErr)
			}
		})
	}
}

func TestRunBoundedCombinedOutputCapsMemory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test")
	}
	cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", "dd if=/dev/zero bs=1024 count=200 2>/dev/null | tr '\\0' 'A'")
	out, err := runBoundedCombinedOutput(cmd, maxLocalCmdOutputBytes)
	if err != nil {
		t.Fatalf("runBoundedCombinedOutput: %v", err)
	}
	if len(out) != maxLocalCmdOutputBytes {
		t.Fatalf("captured len = %d, want exact cap %d", len(out), maxLocalCmdOutputBytes)
	}
}

func TestNotifyFilterReleasesLockDuringIOAndEvictsOldestAtCap(t *testing.T) {
	inPresent := make(chan struct{})
	releasePresent := make(chan struct{})
	var firstPresent atomic.Bool

	f := NewNotifyFilter(NotifyFilterOptions{
		MinTurn: time.Minute,
		Present: func() bool {
			if firstPresent.CompareAndSwap(false, true) {
				close(inPresent)
				<-releasePresent
			}
			return false
		},
	})

	done := make(chan bool, 1)
	go func() {
		_, ok := f.Evaluate(api.WatchEvent{Event: api.EventNeedsInput, Host: "h1", Session: "s1", Name: "one"})
		done <- ok
	}()

	select {
	case <-inPresent:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Present callback")
	}

	// While Present is blocked on I/O, a concurrent state_changed evaluation must not deadlock on f.mu.
	concurrentDone := make(chan struct{})
	go func() {
		f.Evaluate(api.WatchEvent{
			Event:   api.EventStateChanged,
			Host:    "h2",
			Session: "s2",
			State:   "working",
			Time:    time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC),
		})
		close(concurrentDone)
	}()
	select {
	case <-concurrentDone:
	case <-time.After(2 * time.Second):
		close(releasePresent)
		t.Fatal("NotifyFilter.Evaluate held mutex across Present I/O callback")
	}
	close(releasePresent)
	if !<-done {
		t.Fatal("expected needs_input notification")
	}

	// Filling past maxTrackedTurns must evict only the oldest entry, keeping newer turns intact.
	f2 := NewNotifyFilter(NotifyFilterOptions{MinTurn: 30 * time.Second})
	base := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	for i := range maxTrackedTurns {
		f2.Evaluate(api.WatchEvent{
			Event:   api.EventStateChanged,
			Host:    "h",
			Session: fmt.Sprintf("s%04d", i),
			State:   "working",
			Time:    base.Add(time.Duration(i) * time.Second),
		})
	}
	// Insert one more entry; only s0000 (oldest) should be evicted.
	f2.Evaluate(api.WatchEvent{
		Event:   api.EventStateChanged,
		Host:    "h",
		Session: "s_new",
		State:   "working",
		Time:    base.Add(time.Duration(maxTrackedTurns) * time.Second),
	})
	if len(f2.working) != maxTrackedTurns {
		t.Fatalf("len(working) = %d, want %d", len(f2.working), maxTrackedTurns)
	}
	if _, ok := f2.working["h/s0000"]; ok {
		t.Fatal("oldest working entry h/s0000 was not evicted at cap")
	}
	if _, ok := f2.working["h/s0001"]; !ok {
		t.Fatal("newer working entry h/s0001 was wiped instead of single-entry eviction")
	}
	if _, ok := f2.working["h/s_new"]; !ok {
		t.Fatal("newly inserted working entry h/s_new missing")
	}
}
