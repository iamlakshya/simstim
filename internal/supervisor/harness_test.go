package supervisor_test

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/supervisor"
	"github.com/iamlakshya/simstim/internal/version"
)

func TestMain(m *testing.M) {
	// Fail fast if any supervisor test invokes RunWith without Options.DiskUsageFunc
	// or hosttest.New(t), so tests never silently read the real host filesystem and
	// flake when a developer machine is under 5% free. Helper child processes and
	// hosttest.New(t) install their own abundant DefaultDiskUsageFunc hook.
	supervisor.DefaultDiskUsageFunc = func(path string) (int64, int64, bool) {
		panic("supervisor test read real host disk for " + path + "; set Options.DiskUsageFunc or use runSupervisorBG / runTestSupervisor")
	}
	hosttest.Main(m)
}

// fakeSandbox connects the supervisor directly to an in-process test guest
// over a Unix socket pair, so tests can inject forged claims or hostile frames.
type fakeSandbox struct {
	guestConn net.Conn
	hostConn  net.Conn
	done      chan struct{}
	exitOnce  sync.Once
	once      sync.Once
	mu        sync.Mutex
	exit      supervisor.Exit
}

func newFakeSandbox(t *testing.T) *fakeSandbox {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	toConn := func(fd int) net.Conn {
		f := os.NewFile(uintptr(fd), "pair")
		c, err := net.FileConn(f)
		_ = f.Close()
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	return &fakeSandbox{
		hostConn:  toConn(fds[0]),
		guestConn: toConn(fds[1]),
		done:      make(chan struct{}),
	}
}

func (f *fakeSandbox) Start(context.Context) (net.Conn, error) { return f.hostConn, nil }
func (f *fakeSandbox) Stop(context.Context, time.Duration) error {
	return f.Kill()
}
func (f *fakeSandbox) Kill() error {
	return f.killWith(supervisor.Exit{})
}
func (f *fakeSandbox) exitGuest(ex supervisor.Exit) {
	f.exitOnce.Do(func() {
		f.mu.Lock()
		f.exit = ex
		f.mu.Unlock()
		_ = f.guestConn.Close()
		close(f.done)
	})
}

func (f *fakeSandbox) killWith(ex supervisor.Exit) error {
	f.exitGuest(ex)
	f.once.Do(func() {
		_ = f.hostConn.Close()
	})
	return nil
}
func (f *fakeSandbox) Wait() supervisor.Exit {
	<-f.done
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.exit
}
func (f *fakeSandbox) Destroy() error { return nil }

func seedWalledManifest(t *testing.T, id, agentKind string) {
	t.Helper()
	now := time.Now().UTC()
	m := &host.Manifest{
		Schema: 1, ID: id, Name: "test-" + id, CreatedAt: now, HostVersion: version.Version,
		Agent:  host.AgentInfo{Kind: agentKind, Argv: []string{"/bin/sh"}},
		Cwd:    t.TempDir(),
		Env:    []string{"USER=agent"},
		Term:   host.TermInfo{Term: "xterm-256color", Cols: 80, Rows: 24},
		Run:    host.Runtime{Socket: paths.Socket(id), BootID: host.BootID()},
		Status: host.Status{State: host.StateStarting, Since: now},
		Wall:   &host.WallRecord{Level: "none", Driver: "plain", Version: version.Version, At: now},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
}

func startFakeGuestLink(t *testing.T, sb *fakeSandbox) (*link.Session, *proto.Writer) {
	t.Helper()
	sess := link.New(sb.guestConn, link.Guest, link.Options{})
	t.Cleanup(func() { _ = sess.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), hosttest.DefaultWaitTimeout)
	defer cancel()
	ctl, err := sess.Accept(ctx)
	if err != nil {
		t.Fatalf("accept ctl: %v", err)
	}
	r := bufio.NewReader(ctl)
	w := proto.NewWriter(ctl)
	f, err := proto.Read(r)
	if err != nil || f.Type != proto.TRequest {
		t.Fatalf("read start request: %v (%v)", f, err)
	}
	var req proto.Request
	if err := json.Unmarshal(f.Payload, &req); err != nil || req.Op != "start" {
		t.Fatalf("expected start op, got %+v (%v)", req, err)
	}
	res, _ := json.Marshal(guest.StartResp{HolderPID: 100, AgentPID: 101, Cols: 80, Rows: 24})
	if err := w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res}); err != nil {
		t.Fatal(err)
	}
	// Keep reading future ctl requests (such as stop) in the background.
	go func() {
		for {
			f, err := proto.Read(r)
			if err != nil {
				return
			}
			if f.Type == proto.TRequest {
				var req proto.Request
				if json.Unmarshal(f.Payload, &req) == nil && req.Op == "stop" {
					_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: json.RawMessage(`{}`)})
					// Flush the stop reply and exit the guest end just as wall-init does
					// so finishStopReq sees the clean exit instead of waiting StopGrace+2s
					// to escalate to Stop/Kill.
					_ = ctl.Close()
					sb.exitGuest(supervisor.Exit{})
					return
				}
			}
		}
	}()
	return sess, w
}

// abundantTestDiskUsage returns a healthy 50% free reading (50 GiB of 100 GiB)
// so harness-started supervisors do not trip the real 5% disk_full guard on a
// nearly full developer disk.
func abundantTestDiskUsage(string) (int64, int64, bool) { return 50 << 30, 100 << 30, true }

// testSupervisorOptions fills Options.DiskUsageFunc with abundantTestDiskUsage
// when the caller did not set one explicitly.
func testSupervisorOptions(opt supervisor.Options) supervisor.Options {
	if opt.DiskUsageFunc == nil {
		opt.DiskUsageFunc = abundantTestDiskUsage
	}
	return opt
}

// runTestSupervisor invokes supervisor.RunWith with hermetic disk-usage defaults
// so tests never read the real host filesystem unless they supply DiskUsageFunc.
func runTestSupervisor(id string, sb supervisor.Sandbox, opt supervisor.Options) error {
	return supervisor.RunWith(id, sb, testSupervisorOptions(opt))
}

// diskFullReason returns the session's disk_full stop reason from its manifest
// or audit log, or "" if the sandbox did not stop for disk_full.
func diskFullReason(id string) string {
	if m, err := host.LoadManifest(id); err == nil && strings.Contains(m.Status.Reason, "disk_full") {
		return m.Status.Reason
	}
	if raw, err := os.ReadFile(paths.AuditLog(id)); err == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			if !strings.Contains(line, `"event":"disk_full"`) {
				continue
			}
			var entry struct {
				Event  string `json:"event"`
				Detail string `json:"detail"`
			}
			if json.Unmarshal([]byte(line), &entry) == nil && entry.Event == "disk_full" {
				if entry.Detail != "" {
					return "disk_full: " + entry.Detail
				}
				return "disk_full"
			}
		}
	}
	return ""
}

func formatSupervisorErr(id, op string, err error) string {
	if reason := diskFullReason(id); reason != "" {
		return op + " failed because sandbox " + id + " stopped for " + reason + " (err=" + err.Error() + ")"
	}
	return op + ": " + err.Error()
}

func runSupervisorBG(t *testing.T, id string, sb supervisor.Sandbox, opt supervisor.Options) <-chan error {
	t.Helper()
	callerSetDisk := opt.DiskUsageFunc != nil
	opt = testSupervisorOptions(opt)
	done := make(chan error, 1)
	go func() {
		done <- supervisor.RunWith(id, sb, opt)
		close(done)
	}()
	t.Cleanup(func() {
		_, _ = host.HolderRequest(id, "kill", nil, 5*time.Second)
		_ = sb.Kill()
		select {
		case <-done:
		case <-time.After(hosttest.DefaultWaitTimeout):
			t.Errorf("supervisor %s did not exit in cleanup", id)
		}
		if reason := diskFullReason(id); reason != "" && (t.Failed() || !callerSetDisk) {
			t.Errorf("supervisor %s stopped for disk_full: %s", id, reason)
		}
		// Remove the session dir so hosttest.cleanup does not try to reap
		// os.Getpid() (the in-process supervisor's PID).
		_ = os.RemoveAll(paths.SessionDir(id))
	})
	return done
}

// waitSupervisorDone waits up to hosttest.DefaultWaitTimeout for RunWith to
// return on done, failing the test if it times out or returns a non-nil error.
func waitSupervisorDone(t *testing.T, done <-chan error, what string) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunWith returned error (%s): %v", what, err)
		}
	case <-time.After(hosttest.DefaultWaitTimeout):
		t.Fatalf("timed out after %s waiting for %s", hosttest.DefaultWaitTimeout, what)
	}
}

// waitSupervisorRunning waits until supervisor id has started its agent and
// answers "info", failing fast if supDone reports an early exit. It accepts
// any live post-starting state (including StateIdle, which a quiet agent
// reaches after 3 s under CPU load) rather than requiring StateWorking.
func waitSupervisorRunning(t *testing.T, id string, supDone <-chan error) {
	t.Helper()
	deadline := time.Now().Add(hosttest.DefaultWaitTimeout)
	for {
		if raw, err := host.HolderRequest(id, "info", nil, 3*time.Second); err == nil {
			var lm host.Manifest
			if json.Unmarshal(raw, &lm) == nil {
				if strings.Contains(lm.Status.Reason, "disk_full") {
					t.Fatalf("supervisor %s stopped for disk_full: %s", id, lm.Status.Reason)
				}
				if lm.Run.AgentPID != 0 &&
					lm.Status.State != host.StateStarting &&
					!api.StatusEnded(lm.Status.State, lm.Status.Source) {
					return
				}
			}
		}
		if reason := diskFullReason(id); reason != "" {
			t.Fatalf("supervisor %s stopped for disk_full: %s", id, reason)
		}
		if supDone != nil {
			select {
			case err := <-supDone:
				if reason := diskFullReason(id); reason != "" {
					t.Fatalf("supervisor %s exited before becoming ready (%s): %v", id, reason, err)
				}
				t.Fatalf("supervisor %s exited before becoming ready: %v", id, err)
			default:
			}
		}
		if time.Now().After(deadline) {
			if reason := diskFullReason(id); reason != "" {
				t.Fatalf("supervisor %s stopped for disk_full while starting: %s", id, reason)
			}
			lm, lerr := host.LoadManifest(id)
			t.Fatalf("timed out after %s waiting for supervisor %s running (manifest=%+v err=%v)", hosttest.DefaultWaitTimeout, id, lm, lerr)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func dialSupervisor(t *testing.T, id string) (net.Conn, *bufio.Reader, *proto.Writer) {
	t.Helper()
	conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(context.Background(), "unix", paths.Socket(id))
	if err != nil {
		t.Fatal(formatSupervisorErr(id, "dial supervisor", err))
	}
	r := bufio.NewReader(conn)
	w := proto.NewWriter(conn)
	if err := w.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Role: "bridge"}); err != nil {
		_ = conn.Close()
		t.Fatal(formatSupervisorErr(id, "write hello", err))
	}
	if f, err := proto.Read(r); err != nil || f.Type != proto.THello {
		_ = conn.Close()
		if err != nil {
			t.Fatal(formatSupervisorErr(id, "read hello", err))
		}
		t.Fatalf("hello reply = %v, want THello", f)
	}
	return conn, r, w
}
