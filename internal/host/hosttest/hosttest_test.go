package hosttest

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/testhome"
)

// A test host's folders are its own, the sockets of shared SSH
// connections too, and a session's socket in its runtime folder fits in
// the 103 bytes that macOS allows. That holds also where the temporary
// folder is a short link to a long folder: the length of a test host's
// folder counts with its links resolved.
func TestATestHostsSocketFits(t *testing.T) {
	for _, linked := range []bool{false, true} {
		if linked {
			long := filepath.Join(t.TempDir(), strings.Repeat("x", 40))
			links, err := os.MkdirTemp("/tmp", "l")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = testhome.RemoveAll(links) })
			link := filepath.Join(links, "t")
			if err := os.MkdirAll(long, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(long, link); err != nil {
				t.Fatal(err)
			}
			t.Setenv("TMPDIR", link)
		}
		h := New(t)
		if resolved, err := filepath.EvalSymlinks(h.Root); err != nil || resolved != h.Root {
			t.Errorf("the test host's folder %s is not as its links resolve it: %s, %v", h.Root, resolved, err)
		}
		for _, d := range []string{paths.StateDir(), paths.ConfigDir(), paths.RuntimeDir(), client.ControlDir()} {
			if !strings.HasPrefix(d, h.Root+"/") {
				t.Errorf("linked %v: %s is not in the test host's folder %s", linked, d, h.Root)
			}
		}
		if s := paths.Socket(host.NewID()); len(s) > 103 {
			t.Errorf("linked %v: a session's socket %s has %d bytes, more than 103", linked, s, len(s))
		}
	}
}

type cleanupProbeTB struct {
	testing.TB
	failed bool
	mu     sync.Mutex
	logs   []string
	errs   []string
}

func (p *cleanupProbeTB) Failed() bool { return p.failed }

func (p *cleanupProbeTB) Log(args ...any) {
	p.mu.Lock()
	p.logs = append(p.logs, fmt.Sprint(args...))
	p.mu.Unlock()
}

func (p *cleanupProbeTB) Logf(format string, args ...any) {
	p.mu.Lock()
	p.logs = append(p.logs, fmt.Sprintf(format, args...))
	p.mu.Unlock()
}

func (p *cleanupProbeTB) Error(args ...any) {
	p.mu.Lock()
	p.errs = append(p.errs, fmt.Sprint(args...))
	p.mu.Unlock()
}

func (p *cleanupProbeTB) Errorf(format string, args ...any) {
	p.mu.Lock()
	p.errs = append(p.errs, fmt.Sprintf(format, args...))
	p.mu.Unlock()
}

// TestCleanupDeletesPrimaryAndSandboxChildrenCleanly verifies that parallel
// Host.cleanup collects logs for every session (including SandboxOf children)
// before deleting, and deletes only top-level sessions plus orphaned children
// so primary deleteSandboxChildren never races with a child's host.Delete.
func TestCleanupDeletesPrimaryAndSandboxChildrenCleanly(t *testing.T) {
	h := New(t)
	now := time.Now().UTC()

	writeSess := func(id, sandboxOf, holderLog string) {
		t.Helper()
		if err := paths.EnsurePrivateDir(paths.SessionDir(id)); err != nil {
			t.Fatal(err)
		}
		m := &host.Manifest{
			Schema:    1,
			ID:        id,
			Name:      "s-" + id,
			CreatedAt: now,
			SandboxOf: sandboxOf,
			Status:    host.Status{State: host.StateStopped, Since: now},
		}
		if err := m.Save(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(paths.HolderLog(id), []byte(holderLog), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	primaryID := host.NewID()
	child1ID := host.NewID()
	child2ID := host.NewID()
	orphanID := host.NewID()
	missingParentID := host.NewID()

	writeSess(primaryID, "", "primary-log-"+primaryID)
	writeSess(child1ID, primaryID, "child1-log-"+child1ID)
	writeSess(child2ID, primaryID, "child2-log-"+child2ID)
	writeSess(orphanID, missingParentID, "orphan-log-"+orphanID)

	probe := &cleanupProbeTB{TB: t, failed: true}
	hCopy := *h
	hCopy.t = probe
	hCopy.cleanup()

	if len(probe.errs) > 0 {
		t.Fatalf("cleanup recorded unexpected errors: %v", probe.errs)
	}
	joinedLogs := strings.Join(probe.logs, "\n")
	for _, want := range []string{"primary-log-" + primaryID, "child1-log-" + child1ID, "child2-log-" + child2ID, "orphan-log-" + orphanID} {
		if !strings.Contains(joinedLogs, want) {
			t.Errorf("cleanup missing expected log %q in:\n%s", want, joinedLogs)
		}
	}
	for _, id := range []string{primaryID, child1ID, child2ID, orphanID} {
		if _, err := os.Stat(paths.SessionDir(id)); !os.IsNotExist(err) {
			t.Errorf("session dir %s still exists after cleanup (err=%v)", id, err)
		}
	}
}

func TestHosttestNoInitSideEffectsAndScopedRestore(t *testing.T) {
	if host.SkipManifestSync {
		t.Fatal("host.SkipManifestSync was already mutated on import")
	}
	origTick := host.HolderTickInterval
	t.Run("inside_new", func(t *testing.T) {
		New(t)
		if !host.SkipManifestSync {
			t.Fatal("host.SkipManifestSync = false inside hosttest.New")
		}
		if host.HolderTickInterval != 100*time.Millisecond {
			t.Fatalf("host.HolderTickInterval = %v, want 100ms", host.HolderTickInterval)
		}
	})
	if host.SkipManifestSync {
		t.Fatal("host.SkipManifestSync was not restored after hosttest.New cleanup")
	}
	if host.HolderTickInterval != origTick {
		t.Fatalf("host.HolderTickInterval = %v after cleanup, want %v", host.HolderTickInterval, origTick)
	}
}

func TestScreenDoesNotLeakGoroutines(t *testing.T) {
	runtime.GC()
	before := runtime.NumGoroutine()
	for range 25 {
		lines, _ := Screen([]byte("hello\x1b[6nworld"), 40, 5)
		if len(lines) != 5 || !strings.Contains(lines[0], "helloworld") {
			t.Fatalf("unexpected Screen lines: %q", lines)
		}
	}
	runtime.GC()
	time.Sleep(10 * time.Millisecond)
	after := runtime.NumGoroutine()
	if after > before+2 {
		t.Fatalf("Screen leaked goroutines: before=%d after=%d", before, after)
	}
}

func TestReapTimeoutKillsAndReapsWithoutLeakingGoroutines(t *testing.T) {
	runtime.GC()
	before := runtime.NumGoroutine()
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sleep: %v", err)
	}
	pid := cmd.Process.Pid
	err := Reap(pid, 20*time.Millisecond)
	if err == nil {
		t.Fatal("expected timeout error from Reap")
	}
	if kerr := syscall.Kill(pid, 0); kerr == nil {
		t.Fatalf("process %d still alive after Reap timeout", pid)
	}
	runtime.GC()
	time.Sleep(10 * time.Millisecond)
	after := runtime.NumGoroutine()
	if after > before+2 {
		t.Fatalf("Reap leaked goroutines on timeout: before=%d after=%d", before, after)
	}
}

func TestTerminalOutputBoundedWithTail(t *testing.T) {
	term := newTerminalWithLimit(t, 80, 24, 256, false)
	payload := strings.Repeat("A", 512) + "TAILMARKER"
	if _, err := term.TTY.Write([]byte(payload)); err != nil {
		t.Fatalf("write tty: %v", err)
	}
	Eventually(t, "bounded terminal tail", func() bool {
		return term.Overflowed() && strings.Contains(string(term.Output()), "TAILMARKER")
	})
	out := term.Output()
	if len(out) > 256 {
		t.Fatalf("len(Output) = %d, want <= 256", len(out))
	}
	if !strings.HasSuffix(string(out), "TAILMARKER") {
		t.Fatalf("tail did not preserve end marker: %q", string(out))
	}
}

func TestBridgeProcWaitPropagatesHelperError(t *testing.T) {
	New(t)
	tr := &Transport{}
	p, err := tr.Start(context.Background(), "helper sftp nonexistent-session")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	werr := p.Wait()
	if werr == nil {
		t.Fatalf("Wait() = nil, want helper error (stderr=%q)", p.Stderr())
	}
	if p.Stderr() == "" {
		t.Fatal("expected non-empty stderr on helper failure")
	}
}

func TestTransportDropJoinsHelperGoroutine(t *testing.T) {
	New(t)
	tr := &Transport{}
	p, err := tr.Start(context.Background(), "helper bridge")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	bp := p.(*bridgeProc)
	if n := tr.Drop(); n != 1 {
		t.Fatalf("Drop() = %d, want 1", n)
	}
	select {
	case <-bp.done:
	default:
		t.Fatal("bridgeProc goroutine still running after Transport.Drop returned")
	}
	if open := tr.Open(); open != 0 {
		t.Fatalf("Open() = %d, want 0", open)
	}
}

func TestSplitRemoteArgsPOSIXQuoting(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{
			in:   `helper sftp 'a'\''b'`,
			want: []string{"helper", "sftp", "a'b"},
		},
		{
			in:   `helper dial-port "hello \"world\"" path\ with\ spaces`,
			want: []string{"helper", "dial-port", `hello "world"`, "path with spaces"},
		},
		{
			in:   `helper pull-bundle ''`,
			want: []string{"helper", "pull-bundle", ""},
		},
	}
	for _, tc := range cases {
		if got := splitRemoteArgs(tc.in); !slices.Equal(got, tc.want) {
			t.Errorf("splitRemoteArgs(%q) = %#v, want %#v", tc.in, got, tc.want)
		}
	}
}
