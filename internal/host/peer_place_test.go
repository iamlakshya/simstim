package host

import (
	"bufio"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/ring"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/version"
)

func TestPlaceIn(t *testing.T) {
	unit := UnitName("abcd2345")
	other := UnitName("other234")
	slice := "0::" + userMgr + brand.Slice + "/"
	for _, tc := range []struct {
		name, file string
		want       peerPlace
	}{
		{"the session's own unit", slice + unit + "\n", placeOwn},
		{"below the session's own unit", slice + unit + "/tool\n", placeOwn},
		{"another session's unit", slice + other + "\n", placeInside},
		{"a group named after the session, inside another session's unit", slice + other + "/" + unit + "\n", placeInside},
		{"a slice named again inside another session's unit", slice + other + "/" + brand.Slice + "/" + unit + "\n", placeInside},
		{"a git scope", slice + brand.Name + "-git-0123abcd.scope\n", placeInside},
		{"the slice itself", "0::" + userMgr + brand.Slice + "\n", placeInside},
		{"an SSH login", "0::/user.slice/user-1000.slice/session-3.scope\n", placeOutside},
		{"another unit of the user's", "0::" + userMgr + "app.slice/other.service\n", placeOutside},
		{"a unit that only looks like the session's", "0::" + userMgr + "app.slice/" + unit + "\n", placeOutside},
		{"a v2 root alone", "0::/\n", placeInside},
		{"cgroup v1 and v2, the session's own", "12:memory:/user.slice\n1:name=systemd:" + userMgr + brand.Slice + "/" + unit + "\n" + slice + unit + "\n", placeOwn},
		{"cgroup v1 and v2, another session", "12:memory:/user.slice\n1:name=systemd:" + userMgr + brand.Slice + "/" + other + "\n" + slice + unit + "\n", placeInside},
		{"cgroup v1, an SSH login", "4:memory:/\n1:name=systemd:/user.slice/user-1000.slice/session-3.scope\n", placeOutside},
		// cgroup v1 shows "/" for a process that is exiting, wherever it was.
		{"cgroup v1, only roots, as for a process that exits", "12:memory:/\n4:pids:/\n1:name=systemd:/\n", placeInside},
		// The same, with an unused v2 hierarchy mounted beside it.
		{"cgroup v1 roots beside an unused v2 root", "12:memory:/\n1:name=systemd:/\n0::/\n", placeInside},
		{"empty", "", placeInside},
		{"not a cgroup file", "garbage\nmore: garbage\n", placeInside},
	} {
		if got := placeIn([]byte(tc.file), unit); got != tc.want {
			t.Errorf("%s: place %d, want %d", tc.name, got, tc.want)
		}
	}
}

// The holder turns the peer check on only in its own unit, which a systemd
// user manager gives it, with cgroup v2 or v1.
func TestThePeerCheckIsOnInTheSessionsOwnUnit(t *testing.T) {
	id := "abcd2345"
	for _, tc := range []struct {
		name, self string
		on         bool
	}{
		{"cgroup v2", "0::" + userMgr + brand.Slice + "/" + UnitName(id) + "\n", true},
		{"cgroup v1", "4:memory:/user.slice\n1:name=systemd:" + userMgr + brand.Slice + "/" + UnitName(id) + "\n", true},
		{"another session's unit", "0::" + userMgr + brand.Slice + "/" + UnitName("other234") + "\n", false},
		{"no systemd user manager", "0::/user.slice/user-1000.slice/session-3.scope\n", false},
		{"no cgroup file", "", false},
	} {
		files := map[string]string{}
		if tc.self != "" {
			files["self/cgroup"] = tc.self
		}
		fakeProc(t, files)
		if got := inOwnUnit(id); got != tc.on {
			t.Errorf("%s: peer check %v, want %v", tc.name, got, tc.on)
		}
	}
}

// Only ENOPROTOOPT, from a kernel before Linux 6.5, lets a peer pass without
// a pidfd. Every other error refuses it.
func TestPidfdAnswer(t *testing.T) {
	for _, tc := range []struct {
		err           error
		pidfd, refuse bool
	}{
		{nil, true, false},
		{syscall.ENOPROTOOPT, false, false},
		{fmt.Errorf("getsockopt: %w", syscall.ENOPROTOOPT), false, false},
		{syscall.EINVAL, false, true},
		{syscall.ENODATA, false, true},
		{syscall.EMFILE, false, true},
	} {
		if pidfd, refuse := pidfdAnswer(tc.err); pidfd != tc.pidfd || refuse != tc.refuse {
			t.Errorf("%v: pidfd %v, refuse %v", tc.err, pidfd, refuse)
		}
	}
	// Only ESRCH says that the process has gone.
	for err, want := range map[error]bool{nil: true, syscall.ESRCH: false, syscall.EPERM: true} {
		if got := pidfdAlive(err); got != want {
			t.Errorf("alive after %v: %v", err, got)
		}
	}
}

func TestSocketsCheck(t *testing.T) {
	c := socketsCheck(true, nil)
	if !c.OK || c.Name != "session sockets" || !strings.Contains(c.Detail, "systemd-run --user") || !strings.Contains(c.Detail, "cgroup.procs") {
		t.Errorf("with systemd: %+v", c)
	}
	c = socketsCheck(false, nil)
	if c.OK || !strings.HasPrefix(c.Detail, "weak") || !strings.Contains(c.Fix, "systemd") {
		t.Errorf("without systemd: %+v", c)
	}
	c = socketsCheck(true, []string{"app (abcd2345)"})
	if c.OK || !strings.HasPrefix(c.Detail, "weak: 1 session still runs") || !strings.Contains(c.Detail, "app (abcd2345)") || !strings.HasPrefix(c.Fix, "resume them") {
		t.Errorf("with an older holder: %+v", c)
	}
}

// session makes a session's folder and manifest, with the name.
func sessionFolder(t *testing.T, name string) string {
	t.Helper()
	id := NewID()
	if err := paths.EnsurePrivateDir(paths.SessionDir(id)); err != nil {
		t.Fatal(err)
	}
	if err := (&Manifest{Schema: 1, ID: id, Name: name}).Save(); err != nil {
		t.Fatal(err)
	}
	return id
}

// serveHolder starts a holder in this process for the session id, with its
// sockets open and its peer check as check, and serves its session socket.
func serveHolder(t *testing.T, id string, check bool) {
	t.Helper()
	m, err := LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	h := &Holder{id: id, m: m, log: slog.New(slog.DiscardHandler), ring: ring.New(1 << 16), clients: map[*hclient]struct{}{}}
	if err := h.listen(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.closeSockets)
	h.peerCheck = check
	go h.acceptLoop(h.ln, false)
}

// serveOlderHolder stands in for a holder from an older helper at sock: it
// answers the hello, and "unknown request" to any request.
func serveOlderHolder(t *testing.T, sock string) {
	t.Helper()
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r, w := bufio.NewReader(c), proto.NewWriter(c)
				if _, err := proto.Read(r); err != nil {
					return
				}
				_ = w.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Role: "holder"})
				f, err := proto.Read(r)
				if err != nil {
					return
				}
				var req proto.Request
				_ = json.Unmarshal(f.Payload, &req)
				_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, Error: &proto.Error{Code: "unknown_op", Message: "unknown request " + req.Op}})
			}()
		}
	}()
}

// The doctor asks each running holder whether it checks its peers. Neither
// a hook socket file nor the host's systemd says so.
func TestTheDoctorAsksEachHolder(t *testing.T) {
	secretHome(t)
	fakePeer(t, outsideCgroup(""), nil) // the doctor runs outside every session
	// A holder with the peer check.
	serveHolder(t, sessionFolder(t, "checked"), true)
	// A holder that started without a systemd user manager. The manager
	// came back since, but this holder still runs without the check.
	unchecked := sessionFolder(t, "unchecked")
	serveHolder(t, unchecked, false)
	// A holder from an older helper, beside a hook socket that a newer
	// holder of the same session left behind, as after a rollback.
	old := sessionFolder(t, "before")
	for _, sock := range []string{paths.Socket(old), paths.HookSocket(old)} {
		if err := paths.EnsurePrivateDir(filepath.Dir(sock)); err != nil {
			t.Fatal(err)
		}
	}
	serveOlderHolder(t, paths.Socket(old))
	stale, err := net.Listen("unix", paths.HookSocket(old))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stale.Close() })
	// A session whose holder has stopped is no concern.
	sessionFolder(t, "stopped")

	got := weakHolders()
	want := []string{"before (" + old + ", an older helper)", "unchecked (" + unchecked + ", started without systemd's user manager)"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("weak holders = %q, want %q", got, want)
	}
	if c := socketsCheck(true, got); c.OK || !strings.HasPrefix(c.Detail, "weak: 2 sessions still run") {
		t.Errorf("the doctor calls the sockets protected: %+v", c)
	}
}

func TestWithHookSocket(t *testing.T) {
	env := withHookSocket([]string{"PATH=/bin", brand.Env("SOCK") + "=/old.sock", brand.Env("SESSION") + "=abcd2345", brand.Env("HOOK_SOCK") + "=/stale.sock"}, "abcd2345")
	want := []string{"PATH=/bin", brand.Env("SESSION") + "=abcd2345", brand.Env("HOOK_SOCK") + "=" + paths.HookSocket("abcd2345")}
	if strings.Join(env, "\n") != strings.Join(want, "\n") {
		t.Errorf("env = %q, want %q", env, want)
	}
}

// The hook socket fits wherever the session socket fits: a holder that can
// open its session socket at the longest path the system allows opens its
// hook socket too.
func TestTheHookSocketFitsWhereTheSessionSocketFits(t *testing.T) {
	alertHome(t)
	most := len(syscall.RawSockaddrUnix{}.Path) - 1 // 107 on Linux, 103 on macOS
	id := NewID()
	base := testhome.TempDir(t, "sl")
	tail := len("/" + brand.Name + "/s/" + id + ".sock")
	runtime := filepath.Join(base, strings.Repeat("r", most-tail-len(base)-1))
	if err := os.Mkdir(runtime, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_RUNTIME_DIR", runtime)
	if n := len(paths.Socket(id)); n != most {
		t.Fatalf("the session socket's path has %d bytes, want %d", n, most)
	}
	if len(paths.HookSocket(id)) > len(paths.Socket(id)) {
		t.Fatalf("the hook socket %s is longer than the session socket %s", paths.HookSocket(id), paths.Socket(id))
	}
	h := &Holder{id: id, log: slog.New(slog.DiscardHandler)}
	if err := h.listen(); err != nil {
		t.Fatalf("at the longest path: %v", err)
	}
	h.closeSockets()
	// One byte more, and the session socket itself does not fit: the limit
	// above is the system's.
	longer := runtime + "x"
	if err := os.Mkdir(longer, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_RUNTIME_DIR", longer)
	h = &Holder{id: id, log: slog.New(slog.DiscardHandler)}
	if err := h.listen(); err == nil {
		h.closeSockets()
		t.Fatal("a path one byte over the limit worked")
	}
}

// userManager sets what CheckCaller reads of the cgroup namespaces: this
// process's, and the user manager's ("" for no manager), or err.
func userManager(t *testing.T, self, manager string, err error) {
	t.Helper()
	old := CgroupNamespaces
	CgroupNamespaces = func() (string, string, error) { return self, manager, err }
	t.Cleanup(func() { CgroupNamespaces = old })
}

func TestMapUID(t *testing.T) {
	for _, tc := range []struct {
		name   string
		uid    int
		uidMap string
		want   int
	}{
		{"initial user namespace", 1000, "         0          0 4294967295\n", 1000},
		{"unshare --map-root-user", 0, "         0       1000          1\n", 1000},
		{"subuid range", 5, "         0     100000      65536\n", 100005},
		{"empty map keeps uid", 1000, "", 1000},
		{"unmapped uid keeps uid", 500, "         0       1000          1\n", 500},
	} {
		if got := mapUID(tc.uid, []byte(tc.uidMap)); got != tc.want {
			t.Errorf("%s: mapUID(%d) = %d, want %d", tc.name, tc.uid, got, tc.want)
		}
	}
}

// TestCgroupNamespacesChecksManagerAliveAfterReadlink verifies Agy #18.
func TestCgroupNamespacesChecksManagerAliveAfterReadlink(t *testing.T) {
	home := testhome.TempDir(t, "cgns-")
	fakeProc := filepath.Join(home, "proc")
	for _, sub := range []string{filepath.Join("self", "ns"), filepath.Join("4321", "ns")} {
		if err := os.MkdirAll(filepath.Join(fakeProc, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("cgroup:[10]", filepath.Join(fakeProc, "self", "ns", "cgroup")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := os.Symlink("cgroup:[10]", filepath.Join(fakeProc, "4321", "ns", "cgroup")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	// Listen on a fake systemd private socket under XDG_RUNTIME_DIR.
	runDir := filepath.Join(home, "run")
	sockPath := filepath.Join(runDir, "systemd", "private")
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err == nil {
			time.Sleep(100 * time.Millisecond)
			_ = c.Close()
		}
	}()

	oldProc, oldReadPeer, oldSock := procRoot, readPeer, systemdPrivateSocket
	procRoot = fakeProc
	systemdPrivateSocket = func() string { return sockPath }
	readPeer = func(net.Conn) (peer, error) {
		return peer{pid: 4321, alive: func() bool { return false }}, nil
	}
	t.Cleanup(func() {
		procRoot, readPeer, systemdPrivateSocket = oldProc, oldReadPeer, oldSock
	})

	_, _, err = CgroupNamespaces()
	if err == nil || !strings.Contains(err.Error(), "user manager exited") {
		t.Fatalf("CgroupNamespaces(dead peer) = %v, want error on exited user manager", err)
	}
}
