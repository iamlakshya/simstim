//go:build unix

package none

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/wall"
)

func TestMain(m *testing.M) {
	if len(os.Args) >= 2 && os.Args[1] == "wall-init" {
		runFakeWallInit(os.Args[2:])
		os.Exit(0)
	}
	os.Exit(m.Run())
}

type probePayload struct {
	Args       []string          `json:"args"`
	PID        int               `json:"pid"`
	RunDir     string            `json:"run_dir"`
	Namespaces map[string]string `json:"namespaces,omitempty"`
}

func runFakeWallInit(args []string) {
	f := os.NewFile(3, "link")
	if f == nil {
		_, _ = os.Stderr.WriteString("missing fd 3\n")
		os.Exit(2)
	}
	defer f.Close()
	out := probePayload{
		Args:   args,
		PID:    os.Getpid(),
		RunDir: os.Getenv(brand.Env("GUEST_RUN_DIR")),
	}
	if runtime.GOOS == "linux" {
		out.Namespaces = readNamespaces(os.Getpid())
	}
	b, _ := json.Marshal(out)
	_, _ = f.Write(append(b, '\n'))
	// Block until the supervisor closes the socket or signals us.
	buf := make([]byte, 16)
	_, _ = f.Read(buf)
}

func readNamespaces(pid int) map[string]string {
	dir := filepath.Join("/proc", "self", "ns")
	if pid > 0 && pid != os.Getpid() {
		dir = filepath.Join("/proc", itoa(pid), "ns")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	ns := make(map[string]string, len(entries))
	for _, e := range entries {
		if target, err := os.Readlink(filepath.Join(dir, e.Name())); err == nil {
			ns[e.Name()] = target
		}
	}
	return ns
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func TestDriverMetadataProbeAndPrepareOpen(t *testing.T) {
	d := Driver{}
	if d.Name() != api.LevelNone {
		t.Fatalf("Name() = %q, want %q", d.Name(), api.LevelNone)
	}
	if d.Level() != wall.None {
		t.Fatalf("Level() = %v, want wall.None", d.Level())
	}
	p := d.Probe(context.Background())
	if !p.OK || p.Driver != api.LevelNone || p.Level != wall.None || p.Version == "" {
		t.Fatalf("Probe() = %+v, want OK driver=none level=none with version", p)
	}

	// Ordered at wall.None when sorted via wall.SortDrivers.
	sorted := wall.SortDrivers([]wall.Driver{d})
	if len(sorted) != 1 || sorted[0].Name() != DriverName || sorted[0].Level() != wall.None {
		t.Fatalf("wall.SortDrivers([none]) = %+v", sorted)
	}

	if _, err := d.Prepare(context.Background(), wall.Spec{}); err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("Prepare(empty) = %v, want error with Try:", err)
	}
	if _, err := d.Open(context.Background(), t.TempDir()); err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("Open(missing) = %v, want error with Try:", err)
	}

	sessDir := filepath.Join(t.TempDir(), "s1")
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
	sb, err := d.Prepare(context.Background(), wall.Spec{
		ID:         "abcd2345",
		SessionDir: sessDir,
		Helper:     "/usr/local/bin/helper",
	})
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if got, want := sb.Abilities().Freeze, runtime.GOOS == "linux"; got != want {
		t.Fatalf("Abilities().Freeze = %v, want %v on %s", got, want, runtime.GOOS)
	}
	if _, err := os.Stat(filepath.Join(sessDir, "work")); !os.IsNotExist(err) {
		t.Fatalf("Prepare created unexpected work clone: %v", err)
	}

	reopened, err := d.Open(context.Background(), sessDir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	ns, ok := reopened.(*Sandbox)
	if !ok {
		t.Fatalf("Open returned %T, want *Sandbox", reopened)
	}
	if ns.spec.SessionID != "abcd2345" || ns.spec.HelperExe != "/usr/local/bin/helper" {
		t.Fatalf("reopened spec = %+v", ns.spec)
	}
}

func TestSandboxStartsWallInitNoneInSameNamespaces(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	rtDir := testhome.TempDir(t, "rt")
	t.Setenv("XDG_RUNTIME_DIR", rtDir)
	sessDir := filepath.Join(t.TempDir(), "sess")

	sb, err := (Driver{}).Prepare(context.Background(), wall.Spec{
		ID:         "none2345",
		SessionDir: sessDir,
		Helper:     exe,
	})
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	ns := sb.(*Sandbox)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := ns.Start(ctx)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		_ = conn.Close()
		_ = ns.Stop(context.Background(), 2*time.Second)
		_ = ns.Destroy()
	}()

	// Second Start fails cleanly with Try: hint.
	if _, err := ns.Start(ctx); err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("second Start = %v, want error with Try:", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 8192)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read from fd 3 link: %v (stderr=%q)", err, ns.Stderr())
	}
	var got probePayload
	if err := json.Unmarshal(buf[:n], &got); err != nil {
		t.Fatalf("decode payload %q: %v", string(buf[:n]), err)
	}
	if len(got.Args) != 2 || got.Args[0] != "--wall" || got.Args[1] != "none" {
		t.Fatalf("wall-init args = %q, want [--wall none]", got.Args)
	}
	if ns.ChildPID() != got.PID || got.PID <= 0 {
		t.Fatalf("ChildPID() = %d, payload PID = %d", ns.ChildPID(), got.PID)
	}
	fi, err := os.Stat(got.RunDir)
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatalf("RunDir %q = (%v, %v), want 0700 dir", got.RunDir, fi, err)
	}
	if runtime.GOOS == "linux" {
		parentNS := readNamespaces(os.Getpid())
		if len(parentNS) == 0 || len(got.Namespaces) == 0 {
			t.Fatalf("expected /proc/<pid>/ns/* entries on Linux: parent=%v child=%v", parentNS, got.Namespaces)
		}
		for k, wantVal := range parentNS {
			if gotVal := got.Namespaces[k]; gotVal != wantVal {
				t.Errorf("namespace %s differs: supervisor=%s guest-init=%s", k, wantVal, gotVal)
			}
		}
	}

	if got, want := ns.Abilities().Freeze, runtime.GOOS == "linux"; got != want {
		t.Fatalf("Abilities().Freeze = %v, want %v on %s", got, want, runtime.GOOS)
	}
	if ns.Abilities().Freeze {
		if err := ns.Freeze(ctx); err != nil {
			t.Fatalf("Freeze: %v", err)
		}
		if err := ns.Thaw(); err != nil {
			t.Fatalf("Thaw: %v", err)
		}
	}

	_ = conn.Close()
	if err := ns.Stop(ctx, 2*time.Second); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	ex := ns.Wait()
	if ex.Code != 0 && ex.Signal == "" {
		t.Fatalf("unexpected Wait exit: %+v", ex)
	}
	if err := ns.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if _, err := os.Stat(got.RunDir); !os.IsNotExist(err) {
		t.Fatalf("Destroy left RunDir %q behind: %v", got.RunDir, err)
	}
}

func TestNoneSandboxKillTerminatesSetsidDescendantAndPostReapIsSafe(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux process-tree kill test")
	}
	if _, err := exec.LookPath("setsid"); err != nil {
		t.Skip("setsid not found")
	}
	tmp := testhome.TempDir(t, "nonekill")
	pidFile := filepath.Join(tmp, "desc.pid")
	script := filepath.Join(tmp, "fake-wall-init.sh")
	body := "#!/bin/sh\n" +
		"trap '' HUP\n" +
		"setsid /bin/sh -c 'trap \"\" HUP; exec sleep 60' </dev/null >/dev/null 2>&1 &\n" +
		"echo $! > " + pidFile + "\n" +
		"wait\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatalf("write fake-wall-init.sh: %v", err)
	}

	runDir := filepath.Join(tmp, "run")
	ns := NewSandbox(Spec{SessionID: "killtest", HelperExe: script, RunDir: runDir})
	ctx := context.Background()
	conn, err := ns.Start(ctx)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer conn.Close()

	var descPID int
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(pidFile); err == nil {
			if p, perr := strconv.Atoi(strings.TrimSpace(string(b))); perr == nil && p > 1 {
				descPID = p
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if descPID <= 1 {
		t.Fatalf("setsid descendant PID never written to %s", pidFile)
	}
	t.Cleanup(func() {
		_ = syscall.Kill(-descPID, syscall.SIGKILL)
		_ = syscall.Kill(descPID, syscall.SIGKILL)
	})
	if err := syscall.Kill(descPID, 0); err != nil {
		t.Fatalf("descendant %d not alive before Kill: %v", descPID, err)
	}

	if err := ns.Kill(); err != nil {
		t.Fatalf("Kill: %v", err)
	}
	_ = ns.Wait()
	if got := ns.ChildPID(); got != 0 {
		t.Fatalf("ChildPID() after reap = %d, want 0", got)
	}
	if err := syscall.Kill(descPID, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("setsid descendant %d survived Sandbox.Kill (kill(0) = %v)", descPID, err)
	}

	// Post-reap calls must short-circuit cleanly without signaling recycled PIDs.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ns.Stop(cctx, time.Second); err != nil {
		t.Fatalf("post-reap Stop: %v", err)
	}
	if err := ns.Kill(); err != nil {
		t.Fatalf("post-reap Kill: %v", err)
	}
	if err := ns.Freeze(context.Background()); err == nil {
		t.Fatal("post-reap Freeze = nil, want error")
	}
	if err := ns.Thaw(); err != nil {
		t.Fatalf("post-reap Thaw: %v", err)
	}
	if err := ns.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
}

func TestNoneSandboxStopAndKillUnblockWhenDescendantHoldsStderr(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("POSIX process-group test")
	}
	tmp := testhome.TempDir(t, "nonestderr")
	pidFile := filepath.Join(tmp, "grandchild.pid")
	script := filepath.Join(tmp, "fake-wall-init.sh")
	// Spawn a descendant that inherits stderr (fd 2) and exit leader immediately.
	body := "#!/bin/sh\n" +
		"sleep 30 </dev/null >/dev/null &\n" +
		"echo $! > " + pidFile + "\n" +
		"exit 0\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatalf("write fake-wall-init.sh: %v", err)
	}

	ns := NewSandbox(Spec{SessionID: "stderrhold", HelperExe: script, RunDir: filepath.Join(tmp, "run")})
	conn, err := ns.Start(context.Background())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer conn.Close()

	var descPID int
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if b, rerr := os.ReadFile(pidFile); rerr == nil {
			if p, perr := strconv.Atoi(strings.TrimSpace(string(b))); perr == nil && p > 1 {
				descPID = p
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if descPID <= 1 {
		t.Fatalf("descendant PID never written to %s", pidFile)
	}
	t.Cleanup(func() {
		_ = syscall.Kill(descPID, syscall.SIGKILL)
	})

	// Give leader time to exit so ProcessGuard.Reap enters cmd.Wait() blocked on stderr.
	waitExited := time.Now().Add(2 * time.Second)
	for ns.ChildPID() != 0 && time.Now().Before(waitExited) {
		time.Sleep(10 * time.Millisecond)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := ns.Stop(ctx, 100*time.Millisecond); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("Stop hung for %v with descendant holding stderr", elapsed)
	}
	_ = ns.Wait()
	reapDeadline := time.Now().Add(time.Second)
	for time.Now().Before(reapDeadline) {
		if errors.Is(syscall.Kill(descPID, 0), syscall.ESRCH) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := syscall.Kill(descPID, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("descendant %d survived Stop/Kill (kill(0) = %v)", descPID, err)
	}
	if err := ns.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
}

func TestNoneSandboxWaitDelayBoundsDetachedStderrHolder(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux setsid WaitDelay test")
	}
	if _, err := exec.LookPath("setsid"); err != nil {
		t.Skip("setsid not found")
	}
	oldDelay := stderrWaitDelay
	stderrWaitDelay = 150 * time.Millisecond
	t.Cleanup(func() { stderrWaitDelay = oldDelay })

	tmp := testhome.TempDir(t, "nonedelay")
	pidFile := filepath.Join(tmp, "detached.pid")
	script := filepath.Join(tmp, "fake-wall-init.sh")
	body := "#!/bin/sh\n" +
		"setsid sleep 30 </dev/null >/dev/null &\n" +
		"echo $! > " + pidFile + "\n" +
		"exit 0\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatalf("write fake-wall-init.sh: %v", err)
	}

	ns := NewSandbox(Spec{SessionID: "waitdelay", HelperExe: script, RunDir: filepath.Join(tmp, "run")})
	conn, err := ns.Start(context.Background())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer conn.Close()
	t.Cleanup(func() {
		if b, rerr := os.ReadFile(pidFile); rerr == nil {
			if p, perr := strconv.Atoi(strings.TrimSpace(string(b))); perr == nil && p > 1 {
				_ = syscall.Kill(-p, syscall.SIGKILL)
				_ = syscall.Kill(p, syscall.SIGKILL)
			}
		}
		_ = ns.Destroy()
	})

	start := time.Now()
	_ = ns.Wait()
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Wait hung for %v despite WaitDelay=%v", elapsed, stderrWaitDelay)
	}
}

func TestNoneSandboxKillDoesNotSignalAfterProcessGuardInvalidated(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("POSIX process-group test")
	}
	tmp := testhome.TempDir(t, "nonepostguard")
	script := filepath.Join(tmp, "fake-wall-init.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexec sleep 30\n"), 0o700); err != nil {
		t.Fatalf("write fake-wall-init.sh: %v", err)
	}

	ns := NewSandbox(Spec{SessionID: "postguard", HelperExe: script, RunDir: filepath.Join(tmp, "run")})
	conn, err := ns.Start(context.Background())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer conn.Close()

	livePID := ns.ChildPID()
	if livePID <= 1 {
		t.Fatalf("ChildPID() = %d, want live PID > 1", livePID)
	}
	t.Cleanup(func() {
		_ = syscall.Kill(-livePID, syscall.SIGKILL)
		_ = ns.Wait()
		_ = ns.Destroy()
	})

	// Invalidate ProcessGuard via an already-exited command while livePID is
	// still alive and ns.done is still open. This models the post-reap window
	// where cmd.Wait has already reaped the leader PID (allowing the OS to
	// reuse its PGID) while still draining inherited stderr.
	dummy := exec.Command("/bin/sh", "-c", "exit 0")
	if err := dummy.Start(); err != nil {
		t.Fatalf("start dummy: %v", err)
	}
	if err := ns.proc.Reap(dummy); err != nil {
		t.Fatalf("Reap(dummy): %v", err)
	}
	if got := ns.ChildPID(); got != 0 {
		t.Fatalf("ChildPID() after guard invalidation = %d, want 0", got)
	}

	killDone := make(chan error, 1)
	go func() {
		killDone <- ns.Kill()
	}()

	// Wait briefly and confirm Kill did not bypass ProcessGuard to signal -livePID.
	select {
	case err := <-killDone:
		t.Fatalf("Kill returned early (%v) after ProcessGuard invalidation; check whether -%d was killed outside ProcessGuard", err, livePID)
	case <-time.After(200 * time.Millisecond):
	}
	if err := syscall.Kill(livePID, 0); err != nil {
		t.Fatalf("live process group %d was signalled after ProcessGuard invalidation (kill(0) = %v)", livePID, err)
	}

	// Terminate the real child so reap closes ns.done and Kill unblocks cleanly.
	_ = syscall.Kill(-livePID, syscall.SIGKILL)
	select {
	case err := <-killDone:
		if err != nil {
			t.Fatalf("Kill: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Kill did not return after child exited")
	}
}
