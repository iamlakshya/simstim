package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/redact"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall/chv"
)

func waitCond(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

type stubRollbackSandbox struct {
	mu        sync.Mutex
	guestConn net.Conn
	done      chan struct{}
	snapErr   error
	resumeErr error
	killed    bool
}

func newStubRollbackSandbox(snapErr, resumeErr error) *stubRollbackSandbox {
	return &stubRollbackSandbox{
		done:      make(chan struct{}),
		snapErr:   snapErr,
		resumeErr: resumeErr,
	}
}

func (f *stubRollbackSandbox) Start(context.Context) (net.Conn, error) {
	a, b := net.Pipe()
	f.mu.Lock()
	f.guestConn = b
	f.mu.Unlock()
	return a, nil
}

func (f *stubRollbackSandbox) Stop(context.Context, time.Duration) error { return f.Kill() }

func (f *stubRollbackSandbox) Kill() error {
	f.mu.Lock()
	if !f.killed {
		f.killed = true
		close(f.done)
		if f.guestConn != nil {
			_ = f.guestConn.Close()
		}
	}
	f.mu.Unlock()
	return nil
}

func (f *stubRollbackSandbox) Destroy() error { return f.Kill() }

func (f *stubRollbackSandbox) Wait() Exit {
	<-f.done
	return Exit{}
}

func (f *stubRollbackSandbox) PauseAndSnapshot(context.Context, string) error {
	return f.snapErr
}

func (f *stubRollbackSandbox) ResumeVM(context.Context) error {
	return f.resumeErr
}

func (f *stubRollbackSandbox) ShutdownVMM(context.Context) error {
	return f.Kill()
}

func startStubRollbackGuest(t *testing.T, sb *stubRollbackSandbox, failCancelPause bool) {
	t.Helper()
	var gc net.Conn
	waitCond(t, 3*time.Second, "sandbox Start called", func() bool {
		sb.mu.Lock()
		gc = sb.guestConn
		sb.mu.Unlock()
		return gc != nil
	})
	sess := link.New(gc, link.Guest, link.Options{})
	t.Cleanup(func() { _ = sess.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctl, err := sess.Accept(ctx)
	if err != nil {
		t.Fatalf("accept ctl: %v", err)
	}
	w := proto.NewWriter(ctl)
	r := bufio.NewReader(ctl)
	go func() {
		for {
			f, err := proto.Read(r)
			if err != nil {
				return
			}
			if f.Type != proto.TRequest {
				continue
			}
			var req proto.Request
			if json.Unmarshal(f.Payload, &req) != nil {
				continue
			}
			switch req.Op {
			case "start":
				res, _ := json.Marshal(guest.StartResp{HolderPID: 100, AgentPID: 200, Cols: 80, Rows: 24})
				_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
			case "prepare_pause":
				res, _ := json.Marshal(guest.PauseResp{Frozen: true})
				_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
			case "cancel_pause":
				if failCancelPause {
					_ = w.WriteJSON(proto.TResponse, proto.Response{
						ID:    req.ID,
						OK:    false,
						Error: &proto.Error{Code: "thaw_failed", Message: "guest filesystem remained frozen"},
					})
				} else {
					_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: json.RawMessage(`{}`)})
				}
			case "stop":
				_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: json.RawMessage(`{}`)})
				_ = ctl.Close()
				_ = sb.Kill()
				return
			default:
				_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: json.RawMessage(`{}`)})
			}
		}
	}()
}

func seedRollbackMicroVMManifest(t *testing.T, id string) {
	t.Helper()
	now := time.Now().UTC()
	m := &host.Manifest{
		Schema:      1,
		ID:          id,
		Name:        "rollback-" + id,
		CreatedAt:   now,
		HostVersion: version.Version,
		Agent:       host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh", "-c", "sleep 60"}},
		Cwd:         t.TempDir(),
		Env:         []string{"USER=agent"},
		Term:        host.TermInfo{Term: "xterm-256color", Cols: 80, Rows: 24},
		Limits:      host.Limits{CPUs: 2, MemoryMax: 512 << 20},
		Run:         host.Runtime{Socket: paths.Socket(id), BootID: host.BootID()},
		Status:      host.Status{State: host.StateStarting, Since: now},
		Wall:        &host.WallRecord{Level: api.LevelMicroVM, Driver: chv.DriverName, Version: "55.0", At: now},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
}

func TestPauseMemoryRollbackFailureStopsSandbox(t *testing.T) {
	for _, tc := range []struct {
		name            string
		resumeErr       error
		failCancelPause bool
		wantStage       string
	}{
		{
			name:      "resume_vm_failed",
			resumeErr: errors.New("vmm resume ioctl failed"),
			wantStage: "resume_vm",
		},
		{
			name:            "cancel_pause_failed",
			failCancelPause: true,
			wantStage:       "cancel_pause",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := testhome.TempDir(t, "pm-rb")
			t.Setenv("HOME", home)
			t.Setenv("XDG_RUNTIME_DIR", home)
			id := host.NewID()
			seedRollbackMicroVMManifest(t, id)

			sb := newStubRollbackSandbox(errors.New("snapshot write failed"), tc.resumeErr)
			done := make(chan error, 1)
			go func() {
				done <- RunWith(id, sb, Options{
					HeartbeatTimeout: 5 * time.Second,
					TickInterval:     50 * time.Millisecond,
					StopGrace:        200 * time.Millisecond,
					DiskUsageFunc:    func(string) (int64, int64, bool) { return 50 << 30, 100 << 30, true },
				})
			}()
			startStubRollbackGuest(t, sb, tc.failCancelPause)
			waitCond(t, 5*time.Second, "supervisor ready", func() bool {
				_, err := host.HolderRequest(id, "info", nil, time.Second)
				return err == nil
			})

			_, err := host.HolderRequest(id, api.OpStop, api.StopArgs{ID: id, KeepMemory: true}, 5*time.Second)
			if err == nil || !strings.Contains(err.Error(), "recovery failed") {
				t.Fatalf("expected recovery failure error, got: %v", err)
			}

			// Supervisor must stop the sandbox instead of clearing pausing and staying up.
			select {
			case runErr := <-done:
				if runErr != nil {
					t.Fatalf("RunWith returned error: %v", runErr)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("supervisor stayed running after memory pause rollback failed")
			}

			m, err := host.LoadManifest(id)
			if err != nil {
				t.Fatalf("LoadManifest: %v", err)
			}
			if m.Status.State != host.StateStopped {
				t.Fatalf("manifest state = %q, want %q", m.Status.State, host.StateStopped)
			}
			if m.Wall != nil && m.Wall.MemoryKept {
				t.Fatal("manifest marked MemoryKept=true after failed snapshot rollback")
			}
			rawAudit, err := os.ReadFile(paths.AuditLog(id))
			if err != nil {
				t.Fatalf("read audit log: %v", err)
			}
			if !strings.Contains(string(rawAudit), `"event":"pause_memory_rollback_failed"`) || !strings.Contains(string(rawAudit), tc.wantStage) {
				t.Fatalf("audit log missing rollback failure for %s:\n%s", tc.wantStage, string(rawAudit))
			}
		})
	}
}

func TestHasMemorySnapshotRoomUsesDefaultDiskUsageFunc(t *testing.T) {
	orig := DefaultDiskUsageFunc
	DefaultDiskUsageFunc = func(string) (int64, int64, bool) {
		return 128 << 20, 100 << 30, true
	}
	t.Cleanup(func() { DefaultDiskUsageFunc = orig })

	s := &Supervisor{}
	avail, need, ok := s.hasMemorySnapshotRoom(t.TempDir(), 512<<20)
	if ok {
		t.Fatalf("hasMemorySnapshotRoom = true (avail=%d need=%d), want false via DefaultDiskUsageFunc", avail, need)
	}
	if avail != 128<<20 {
		t.Fatalf("avail = %d, want %d", avail, 128<<20)
	}
}

func TestFinishPauseMemoryClearsSecretRulesAndSSHConnections(t *testing.T) {
	home := testhome.TempDir(t, "pm-tail")
	t.Setenv("HOME", home)
	t.Setenv("XDG_RUNTIME_DIR", home)
	id := host.NewID()
	seedRollbackMicroVMManifest(t, id)
	m, err := host.LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	m.SSHConnections = 2

	a, b := net.Pipe()
	defer b.Close()
	ln := link.New(a, link.Supervisor, link.Options{})
	acceptDone := make(chan struct{})
	close(acceptDone)

	sb := newStubRollbackSandbox(nil, nil)
	s := &Supervisor{
		id:          id,
		opt:         Options{StopGrace: 100 * time.Millisecond},
		log:         slog.New(slog.DiscardHandler),
		sb:          sb,
		link:        ln,
		m:           m,
		sessions:    map[string]*sandboxSession{id: {id: id, m: m}},
		secretRules: []redact.Rule{{Needle: []byte("top-secret"), With: []byte("[REDACTED]")}},
		doneCh:      make(chan struct{}),
		acceptDone:  acceptDone,
		conns:       map[net.Conn]struct{}{},
		portGrants:  map[int]*portGrant{},
	}

	if err := s.finishPauseMemory(stopRequest{kind: stopKindPauseMemory, reason: "paused"}, nil); err != nil {
		t.Fatalf("finishPauseMemory: %v", err)
	}

	s.mu.Lock()
	rulesLen := len(s.secretRules)
	sshConns := s.m.SSHConnections
	memKept := s.m.Wall != nil && s.m.Wall.MemoryKept
	s.mu.Unlock()
	if rulesLen != 0 {
		t.Fatalf("secretRules len = %d after finishPauseMemory, want 0", rulesLen)
	}
	if sshConns != 0 {
		t.Fatalf("SSHConnections = %d after finishPauseMemory, want 0", sshConns)
	}
	if !memKept {
		t.Fatal("MemoryKept = false after finishPauseMemory, want true")
	}
}

func TestPreparePauseAmbiguousErrorSendsCancelPause(t *testing.T) {
	origTimeout := pausePrepareTimeoutForTest
	pausePrepareTimeoutForTest = 120 * time.Millisecond
	t.Cleanup(func() { pausePrepareTimeoutForTest = origTimeout })

	for _, tc := range []struct {
		name            string
		refusePrepare   bool
		timeoutPrepare  bool
		failCancelPause bool
		wantCancel      bool
		wantStopped     bool
	}{
		{
			name:          "explicit_refusal_clears_pausing_without_cancel_pause",
			refusePrepare: true,
			wantCancel:    false,
			wantStopped:   false,
		},
		{
			name:            "timeout_recovers_via_cancel_pause",
			timeoutPrepare:  true,
			failCancelPause: false,
			wantCancel:      true,
			wantStopped:     false,
		},
		{
			name:            "timeout_stops_sandbox_when_cancel_pause_fails",
			timeoutPrepare:  true,
			failCancelPause: true,
			wantCancel:      true,
			wantStopped:     true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := testhome.TempDir(t, "pm-prep")
			t.Setenv("HOME", home)
			t.Setenv("XDG_RUNTIME_DIR", home)
			id := host.NewID()
			seedRollbackMicroVMManifest(t, id)

			sb := newStubRollbackSandbox(nil, nil)
			done := make(chan error, 1)
			go func() {
				done <- RunWith(id, sb, Options{
					HeartbeatTimeout: 5 * time.Second,
					TickInterval:     50 * time.Millisecond,
					StopGrace:        200 * time.Millisecond,
					DiskUsageFunc:    func(string) (int64, int64, bool) { return 50 << 30, 100 << 30, true },
				})
			}()

			var gc net.Conn
			waitCond(t, 3*time.Second, "sandbox Start called", func() bool {
				sb.mu.Lock()
				gc = sb.guestConn
				sb.mu.Unlock()
				return gc != nil
			})
			sess := link.New(gc, link.Guest, link.Options{})
			t.Cleanup(func() { _ = sess.Close() })
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			ctl, err := sess.Accept(ctx)
			if err != nil {
				t.Fatalf("accept ctl: %v", err)
			}
			w := proto.NewWriter(ctl)
			r := bufio.NewReader(ctl)

			var opsMu sync.Mutex
			var ops []string
			go func() {
				for {
					f, err := proto.Read(r)
					if err != nil {
						return
					}
					if f.Type != proto.TRequest {
						continue
					}
					var req proto.Request
					if json.Unmarshal(f.Payload, &req) != nil {
						continue
					}
					opsMu.Lock()
					ops = append(ops, req.Op)
					opsMu.Unlock()
					switch req.Op {
					case "start":
						res, _ := json.Marshal(guest.StartResp{HolderPID: 100, AgentPID: 200, Cols: 80, Rows: 24})
						_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
					case "prepare_pause":
						if tc.timeoutPrepare {
							// Simulate ambiguous timeout after guest may have started freezing.
							continue
						}
						if tc.refusePrepare {
							_ = w.WriteJSON(proto.TResponse, proto.Response{
								ID:    req.ID,
								OK:    false,
								Error: &proto.Error{Code: "busy", Message: "guest busy"},
							})
							continue
						}
						res, _ := json.Marshal(guest.PauseResp{Frozen: true})
						_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
					case "cancel_pause":
						if tc.failCancelPause {
							_ = w.WriteJSON(proto.TResponse, proto.Response{
								ID:    req.ID,
								OK:    false,
								Error: &proto.Error{Code: "thaw_failed", Message: "guest still frozen"},
							})
						} else {
							_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: json.RawMessage(`{}`)})
						}
					case "stop":
						_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: json.RawMessage(`{}`)})
						_ = ctl.Close()
						_ = sb.Kill()
						return
					default:
						_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: json.RawMessage(`{}`)})
					}
				}
			}()

			waitCond(t, 5*time.Second, "supervisor ready", func() bool {
				_, err := host.HolderRequest(id, "info", nil, time.Second)
				return err == nil
			})

			_, err = host.HolderRequest(id, api.OpStop, api.StopArgs{ID: id, KeepMemory: true}, 5*time.Second)
			if err == nil {
				t.Fatal("expected keep-memory stop to fail, got nil")
			}

			opsMu.Lock()
			gotCancel := false
			for _, op := range ops {
				if op == "cancel_pause" {
					gotCancel = true
				}
			}
			opsCopy := append([]string(nil), ops...)
			opsMu.Unlock()
			if gotCancel != tc.wantCancel {
				t.Fatalf("ops = %v, cancel_pause sent = %v, want %v", opsCopy, gotCancel, tc.wantCancel)
			}

			if tc.wantStopped {
				if !strings.Contains(err.Error(), "recovery failed") {
					t.Fatalf("err = %v, want recovery failed", err)
				}
				select {
				case runErr := <-done:
					if runErr != nil {
						t.Fatalf("RunWith returned error: %v", runErr)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("supervisor stayed running after cancel_pause recovery failed")
				}
				return
			}

			// Sandbox must remain healthy and running after clean refusal or cancel_pause recovery.
			if _, infoErr := host.HolderRequest(id, "info", nil, 2*time.Second); infoErr != nil {
				t.Fatalf("sandbox not healthy after pause rollback: %v", infoErr)
			}
			_, _ = host.HolderRequest(id, api.OpStop, api.StopArgs{ID: id}, 5*time.Second)
			select {
			case runErr := <-done:
				if runErr != nil {
					t.Fatalf("RunWith returned error: %v", runErr)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("supervisor did not exit after plain stop")
			}
		})
	}
}

type wedgedPauseSandbox struct {
	shutdownErr  error
	killErr      error
	done         chan struct{}
	killCalls    atomic.Int32
	destroyCalls atomic.Int32
	retryKillCh  chan struct{}
}

func (*wedgedPauseSandbox) Start(context.Context) (net.Conn, error)        { return nil, nil }
func (*wedgedPauseSandbox) Stop(context.Context, time.Duration) error      { return nil }
func (*wedgedPauseSandbox) PauseAndSnapshot(context.Context, string) error { return nil }
func (*wedgedPauseSandbox) ResumeVM(context.Context) error                 { return nil }
func (w *wedgedPauseSandbox) ShutdownVMM(context.Context) error            { return w.shutdownErr }

func (w *wedgedPauseSandbox) Kill() error {
	if n := w.killCalls.Add(1); n >= 2 && w.retryKillCh != nil {
		select {
		case w.retryKillCh <- struct{}{}:
		default:
		}
	}
	return w.killErr
}

func (w *wedgedPauseSandbox) Wait() Exit {
	<-w.done
	return Exit{Code: 1}
}

func (w *wedgedPauseSandbox) Destroy() error {
	w.destroyCalls.Add(1)
	return nil
}

func TestFinishPauseMemoryUnconfirmedExitDefersDestroyUntilWaitJoins(t *testing.T) {
	origRetry := stoppedCleanupRetryIntervalForTest
	stoppedCleanupRetryIntervalForTest = 10 * time.Millisecond
	t.Cleanup(func() { stoppedCleanupRetryIntervalForTest = origRetry })

	home := testhome.TempDir(t, "pm-unc")
	t.Setenv("HOME", home)
	t.Setenv("XDG_RUNTIME_DIR", home)
	id := host.NewID()
	seedRollbackMicroVMManifest(t, id)
	m, err := host.LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	m.Run.HolderPID = 5151
	m.Run.AgentPID = 5252
	m.Run.Unit = "session-pmunc.service"
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	aud, err := openAuditLog(paths.AuditLog(id))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = aud.Close() })

	sock := paths.Socket(id)
	if err := os.MkdirAll(filepath.Dir(sock), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := host.ListenPrivate(sock, "test pause socket")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(sock) })

	a, b := net.Pipe()
	defer b.Close()
	supLink := link.New(a, link.Supervisor, link.Options{})
	acceptDone := make(chan struct{})
	close(acceptDone)

	sb := &wedgedPauseSandbox{
		shutdownErr: errors.New("ch-remote shutdown-vmm failed"),
		killErr:     errors.New("vmm still wedged"),
		done:        make(chan struct{}),
		retryKillCh: make(chan struct{}, 1),
	}
	sbExit := make(chan Exit, 1)
	go func() { sbExit <- sb.Wait() }()
	var closeOnce sync.Once
	releaseVMM := func() {
		closeOnce.Do(func() { close(sb.done) })
	}
	t.Cleanup(func() {
		releaseVMM()
		stoppedCleanups.wg.Wait()
	})

	s := &Supervisor{
		id:                 id,
		opt:                Options{StopGrace: 30 * time.Millisecond},
		sbExitWaitOverride: 30 * time.Millisecond,
		log:                slog.New(slog.DiscardHandler),
		audit:              aud,
		ln:                 ln,
		sb:                 sb,
		link:               supLink,
		m:                  m,
		sessions:           map[string]*sandboxSession{id: {id: id, m: m}},
		doneCh:             make(chan struct{}),
		acceptDone:         acceptDone,
		conns:              map[net.Conn]struct{}{},
		portGrants:         map[int]*portGrant{},
	}

	err = s.finishPauseMemory(stopRequest{kind: stopKindPauseMemory, reason: "paused"}, sbExit)
	if err == nil || !strings.Contains(err.Error(), "did not confirm exit") {
		t.Fatalf("finishPauseMemory err = %v, want unconfirmed exit error", err)
	}
	if got := sb.destroyCalls.Load(); got != 0 {
		t.Fatalf("destroyCalls before VMM exit = %d, want 0 (control sockets must remain intact)", got)
	}
	reloaded, lerr := host.LoadManifest(id)
	if lerr != nil {
		t.Fatal(lerr)
	}
	if reloaded.Status.State != host.StateErrored || reloaded.Run.HolderPID != 5151 || reloaded.Run.Unit != "session-pmunc.service" {
		t.Fatalf("manifest after unconfirmed pause = (%q, %+v), want StateErrored with preserved Run ownership", reloaded.Status.State, reloaded.Run)
	}
	if _, statErr := os.Stat(sock); statErr != nil {
		t.Fatalf("socket file removed on unconfirmed pause: %v", statErr)
	}

	// Verify the retained owner retries Kill() while Wait() is still blocked.
	select {
	case <-sb.retryKillCh:
	case <-time.After(3 * time.Second):
		t.Fatal("retained cleanup owner did not retry Kill() while VMM remained unconfirmed")
	}
	if got := sb.destroyCalls.Load(); got != 0 {
		t.Fatalf("destroyCalls before Wait() returned = %d, want 0", got)
	}

	// Once Wait() confirms VMM exit, the retained owner calls Destroy() and finishes.
	releaseVMM()
	stoppedCleanups.wg.Wait()
	if got := sb.destroyCalls.Load(); got != 1 {
		t.Fatalf("destroyCalls after late VMM exit = %d, want 1", got)
	}
}
