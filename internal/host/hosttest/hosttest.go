// Package hosttest runs the host side in tests, on this machine: a host's
// folders in a temporary place, session holders as real child processes,
// and the real bridge in the test's own process. Only tests import it.
//
// The holders are the test binary itself, started again with the helper's
// own arguments ("holder <id>", "hook <event>"), and so are the children
// that run git ("git-op <op>"): a test binary that uses this package calls
// Main from its TestMain. No systemd is used: holders start detached, as
// they do in a container, and git runs without a scope.
package hosttest

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/image/imagetest"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/supervisor"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func applyTestHooks() func() {
	origPull := host.WalledPullBundle
	origSFTP := host.WalledStoppedSFTP
	origDisk := supervisor.DefaultDiskUsageFunc
	origSync := host.SkipManifestSync
	origTick := host.HolderTickInterval

	host.WalledPullBundle = supervisor.PullBundle
	host.WalledStoppedSFTP = supervisor.ServeStoppedSFTPWithCancel
	// Keep harness-started supervisors independent of the test machine's free
	// disk percentage; guard tests pass an explicit supervisor.Options.DiskUsageFunc.
	supervisor.DefaultDiskUsageFunc = func(string) (int64, int64, bool) {
		return 50 << 30, 100 << 30, true
	}
	host.SkipManifestSync = true
	host.HolderTickInterval = 100 * time.Millisecond

	return func() {
		host.WalledPullBundle = origPull
		host.WalledStoppedSFTP = origSFTP
		supervisor.DefaultDiskUsageFunc = origDisk
		host.SkipManifestSync = origSync
		host.HolderTickInterval = origTick
	}
}

// Main runs the tests, or acts as the host helper when the binary was
// started as one: "holder <id>", "hook <event> [args]", "git-op <op>" or
// "keytest". Call it from TestMain. The tests run in a home of their own
// (testhome), so no test reads or writes the user's real folders.
func Main(m *testing.M) {
	if handled := runHelperSubcommand(os.Args[1:]); handled {
		os.Exit(0)
	}
	done, err := testhome.Isolate()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	flag.Parse()
	// Child processes write their coverage where this binary writes its
	// own, so `go test -cover` counts the code that holders run too.
	if f := flag.Lookup("test.gocoverdir"); f != nil && f.Value.String() != "" {
		_ = os.Setenv("GOCOVERDIR", f.Value.String())
	}
	code := m.Run()
	imagetest.Cleanup()
	done()
	os.Exit(ExitCode(code))
}

func runHelperSubcommand(args []string) bool {
	if len(args) == 0 {
		return false
	}
	switch args[0] {
	case "bridge":
		applyTestHooks()
		mustRun(host.RunBridge(host.BridgeInput(os.Stdin, args[1:]), os.Stdout))
		return true
	case "wall-init":
		applyTestHooks()
		mustRun(guest.RunArgs(args[1:]))
		return true
	case "keytest":
		if len(args) == 1 {
			applyTestHooks()
			mustRun(host.KeyTest())
			return true
		}
		return false
	}
	if len(args) < 2 {
		return false
	}
	switch args[0] {
	case "holder", "supervise", "egress", "hook", "rm-as-caller", "git-op", "sftp", "ssh-exec", "dial-port", "pull-bundle":
		applyTestHooks()
	default:
		return false
	}
	switch args[0] {
	case "holder":
		mustRun(host.RunHolder(args[1]))
	case "supervise":
		mustRun(supervisor.Run(args[1]))
	case "egress":
		mustRun(egress.Run(args[1]))
	case "hook":
		host.RunHook(args[1], args[2:])
	case "rm-as-caller":
		rmAsCaller(args[1:])
	case "git-op":
		mustRun(host.RunGitOp(args[1:], os.Stdin, os.Stdout))
	case "sftp":
		if len(args) >= 3 && args[1] == "--stage" {
			mustRun(host.RunStageSFTP(args[2], os.Stdin, os.Stdout))
		} else {
			mustRun(host.RunSFTP(args[1], os.Stdin, os.Stdout))
		}
	case "ssh-exec":
		mustRun(host.RunSSHExec(args[1], os.Stdin, os.Stdout))
	case "dial-port":
		mustRun(host.RunDialPort(args[1:], os.Stdin, os.Stdout))
	case "pull-bundle":
		mustRun(host.RunPullBundle(args[1], os.Stdin, os.Stdout))
	}
	return true
}

func mustRun(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// ExitCode is the test binary's exit code for the code of its tests' run.
// A package whose test binary also stands in for a command, in a child,
// sets it: so a failed child says so with a code of its own.
var ExitCode = func(code int) int { return code }

// Host is one host's folders, in a temporary place that the test owns.
type Host struct {
	// Root holds everything below: the home folder, the runtime folder and
	// the race detector's reports from child processes.
	Root string
	// Home is $HOME. The XDG folders are their defaults under it.
	Home string
	t    testing.TB
}

// New points $HOME, the XDG folders and $SHELL at a new temporary host, for
// the rest of the test, and leaves only the system's programs on $PATH. At
// the end of the test every session is deleted and its holder waited for.
func New(t testing.TB) *Host {
	t.Helper()
	root := shortTempDir(t)
	h := &Host{Root: root, Home: filepath.Join(root, "home"), t: t}
	run := filepath.Join(root, "run")
	for _, d := range []string{h.Home, run} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", h.Home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(h.Home, ".config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(h.Home, ".local", "share"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(h.Home, ".local", "state"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(h.Home, ".cache"))
	t.Setenv("XDG_RUNTIME_DIR", run)
	// No systemd user manager can be reached from here, so holders start
	// as detached processes.
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
	t.Setenv("SHELL", "/bin/sh")
	// No agent the developer installed is found, or run, by a test. A test
	// that needs a program of its own puts it in a folder of its own.
	t.Setenv("PATH", systemPath())
	// A data race in a holder is written here, and fails the test. The
	// race detector's pause at exit would slow every holder down.
	t.Setenv("GORACE", "log_path="+filepath.Join(root, "race")+" atexit_sleep_ms=0")
	// Registered before the cleanup below, so they are undone after it: the
	// cleanup deletes the sessions from outside every session with test hooks active.
	t.Cleanup(applyTestHooks())
	outside(t)
	t.Cleanup(h.cleanup)
	return h
}

// rmAsCaller is a test's stand-in for a program that runs the helper's rm:
// "rm-as-caller <id> <manager namespace or none>". It prints its own view of
// its cgroup, waits for a line on stdin, then deletes session id as rm does,
// with its real cgroup and namespace, and the user manager's namespace from
// its argument. It prints the result, and exits.
func rmAsCaller(args []string) {
	if len(args) != 2 {
		os.Exit(2)
	}
	manager := args[1]
	if manager == "none" {
		manager = ""
	}
	host.CgroupNamespaces = func() (string, string, error) {
		self, err := os.Readlink("/proc/self/ns/cgroup")
		return self, manager, err
	}
	self, _ := os.ReadFile("/proc/self/cgroup")
	fmt.Printf("SELF %q\n", strings.TrimSpace(string(self)))
	_, _ = io.ReadAll(io.LimitReader(os.Stdin, 1))
	if _, err := host.Delete(args[0]); err != nil {
		fmt.Printf("RESULT %v\n", err)
	} else {
		fmt.Println("RESULT deleted")
	}
	os.Exit(0)
}

// outside makes this test's process look, to the helper's own check
// (host.CheckCaller), like a login shell outside every session, on a host
// with a systemd user manager, until the test ends. So the tests pass even
// when they run inside a session's unit. InSession says otherwise.
func outside(t testing.TB) {
	uid := os.Getuid()
	cgroup := fmt.Sprintf("0::/user.slice/user-%d.slice/session-1.scope\n", uid)
	self, ns := host.SelfCgroup, host.CgroupNamespaces
	host.SelfCgroup = func() ([]byte, error) { return []byte(cgroup), nil }
	host.CgroupNamespaces = func() (string, string, error) { return "cgroup:[1]", "cgroup:[1]", nil }
	t.Cleanup(func() { host.SelfCgroup, host.CgroupNamespaces = self, ns })
}

// systemPath is a $PATH of the system's folders, and of the folders of the
// programs that tests run, wherever this machine keeps them.
func systemPath() string {
	dirs := []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"}
	for _, name := range []string{"git", "infocmp", "tic", "stty"} {
		if p, err := exec.LookPath(name); err == nil && !slices.Contains(dirs, filepath.Dir(p)) {
			dirs = append(dirs, filepath.Dir(p))
		}
	}
	return strings.Join(dirs, string(os.PathListSeparator))
}

// shortTempDir makes a temporary folder with a short path: a socket's path
// must fit in about 100 bytes, and t.TempDir's names are long.
func shortTempDir(t testing.TB) string {
	t.Helper()
	return testhome.TempDir(t, "ht")
}

// Install puts a copy of the test binary where the client installs the
// helper, under version, makes it the current one, and returns its path.
// With vt, the shadow terminal goes next to it, as the client installs it.
func (h *Host) Install(version, vt string) string {
	h.t.Helper()
	exe, err := os.Executable()
	if err != nil {
		h.t.Fatal(err)
	}
	dir := filepath.Join(paths.BinDir(), version)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		h.t.Fatal(err)
	}
	dst := filepath.Join(dir, brand.HostBinary)
	if err := linkOrCopy(exe, dst); err != nil {
		h.t.Fatal(err)
	}
	if vt != "" {
		if err := linkOrCopy(vt, filepath.Join(dir, brand.VTBinary)); err != nil {
			h.t.Fatal(err)
		}
	}
	cur := filepath.Join(paths.BinDir(), "current")
	_ = os.Remove(cur)
	if err := os.Symlink(version, cur); err != nil {
		h.t.Fatal(err)
	}
	return dst
}

// linkOrCopy makes dst the same file as src: a hard link when it can, so
// that the copy is instant, or else a copy. Never a symbolic link: Linux
// names a process's executable by the link's target.
func linkOrCopy(src, dst string) error {
	_ = os.Remove(dst)
	if os.Link(src, dst) == nil {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// HolderLog returns the log of a session's holder.
func (h *Host) HolderLog(id string) string {
	b, _ := os.ReadFile(paths.HolderLog(id))
	return string(b)
}

// cleanup stops every session as `rm` does, and waits for each holder to
// exit, so that none outlives the test and each writes its coverage.
func (h *Host) cleanup() {
	entries, _ := os.ReadDir(paths.SessionsDir())
	manifests := make(map[string]*host.Manifest, len(entries))
	ids := make([]string, 0, len(entries))
	for _, e := range entries {
		id := e.Name()
		m, err := host.LoadManifest(id)
		if err != nil {
			continue
		}
		manifests[id] = m
		ids = append(ids, id)
	}

	// Collect failure diagnostics before deleting any session so a primary
	// session's deleteSandboxChildren never races with reading a child's logs.
	if h.t.Failed() {
		h.logFailedSessions(ids, manifests)
	}

	// Delete only top-level sessions and orphaned children whose parent is not
	// present; each primary removes its own SandboxOf children inside host.Delete.
	var (
		mu   sync.Mutex
		wg   sync.WaitGroup
		errs []string
	)
	for _, id := range ids {
		m := manifests[id]
		if m.SandboxOf != "" && m.SandboxOf != id {
			if _, hasParent := manifests[m.SandboxOf]; hasParent {
				continue
			}
		}
		wg.Add(1)
		go func(id string, holderPID int) {
			defer wg.Done()
			pid := holderPID
			if p := livePID(id); p > 0 {
				pid = p
			}
			if _, err := host.Delete(id); err != nil {
				mu.Lock()
				errs = append(errs, fmt.Sprintf("delete %s: %v", id, err))
				mu.Unlock()
			}
			if err := Reap(pid, 10*time.Second); err != nil {
				mu.Lock()
				errs = append(errs, fmt.Sprintf("session %s: %v", id, err))
				mu.Unlock()
			}
		}(id, m.Run.HolderPID)
	}
	wg.Wait()
	for _, msg := range errs {
		h.t.Error(msg)
	}
	reapEnvChildren(h.Root, 5*time.Second)
	reports, _ := filepath.Glob(filepath.Join(h.Root, "race.*"))
	for _, r := range reports {
		b, _ := os.ReadFile(r)
		h.t.Errorf("a child process found a data race:\n%s", b)
	}
}

func (h *Host) logFailedSessions(ids []string, manifests map[string]*host.Manifest) {
	for _, id := range ids {
		m := manifests[id]
		if strings.Contains(m.Status.Reason, "disk_full") {
			h.t.Errorf("session %s stopped for disk_full: %s", id, m.Status.Reason)
		}
		if log := h.HolderLog(id); log != "" {
			h.t.Logf("holder log of %s:\n%s", id, log)
		}
		if b, err := os.ReadFile(paths.SupervisorLog(id)); err == nil && len(b) > 0 {
			h.t.Logf("supervisor log of %s:\n%s", id, b)
		}
	}
}

// HolderPID asks a session's holder for its process ID. The manifest on
// disk can lag behind: the holder writes it once it has started the agent.
func HolderPID(t testing.TB, id string) int {
	t.Helper()
	pid := livePID(id)
	if pid <= 0 {
		t.Fatalf("the holder of %s did not say its process ID", id)
	}
	return pid
}

// livePID is the process ID that a session's holder reports, or 0.
func livePID(id string) int {
	raw, err := host.HolderRequest(id, "info", nil, 3*time.Second)
	if err != nil {
		return 0
	}
	var m host.Manifest
	if json.Unmarshal(raw, &m) != nil {
		return 0
	}
	return m.Run.HolderPID
}

// OldName gives the session id the name name in its manifest, as a helper
// before names were checked could: a name that new and rename now refuse,
// such as one that looks like an ID. It stops the session's holder first,
// so that no later save of the holder puts the old name back. The session
// stays, with its agent ended.
func OldName(t testing.TB, id, name string) {
	t.Helper()
	if pid := livePID(id); pid > 0 {
		_, _ = host.HolderRequest(id, "kill", nil, 3*time.Second)
		if err := Reap(pid, 10*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	m, err := host.LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	m.Name = name
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
}

// SkipOnGit254 skips a test whose session makes a worktree, or counts the
// changed files of its repository, when this machine's git is 2.54.x: the
// helper refuses that git for a step that fires hooks (spec 19.3).
func SkipOnGit254(t testing.TB) {
	t.Helper()
	out, _ := exec.CommandContext(context.Background(), "git", "version").Output()
	if regexp.MustCompile(`^git version 2\.54(\.|\s|$)`).Match(out) {
		t.Skip("the helper refuses git 2.54 for a step that fires hooks")
	}
}

// Script writes an executable shell script into a folder of the test's own,
// and returns its path.
func (h *Host) Script(name, body string) string {
	h.t.Helper()
	dir := filepath.Join(h.Root, "bin")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		h.t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if !strings.HasPrefix(body, "#!") {
		body = "#!/bin/sh\n" + body
	}
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		h.t.Fatal(err)
	}
	return p
}

// InSession makes this test's process look, to the helper's own check
// (host.CheckCaller), like a program in the unit of session id, until the
// test ends. It overrides New's outside. Holders that the test starts are
// other processes: they keep their own cgroup.
func InSession(t testing.TB, id string) {
	t.Helper()
	uid := os.Getuid()
	cgroup := fmt.Sprintf("0::/user.slice/user-%d.slice/user@%d.service/%s/%s\n", uid, uid, brand.Slice, host.UnitName(id))
	old := host.SelfCgroup
	host.SelfCgroup = func() ([]byte, error) { return []byte(cgroup), nil }
	t.Cleanup(func() { host.SelfCgroup = old })
}
